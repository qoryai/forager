package wall

import (
	"archive/tar"
	"context"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/qoryai/forager/accesskey"
)

// homeFilePlace is where the agent's container binds a [HomeFile]: dst, its place
// inside; found, whether the image has a file there; and mk, the directories between
// the home and dst that the image does not have, outermost first.
type homeFilePlace struct {
	dst   string
	found bool
	mk    []string
}

// placeHomeFile works out the place of f for a launch with the environment env: Under
// below the agent's home, [dockerEnclosure.home], with f.Nest deciding the home as for
// a transcript, or Under itself when it is absolute. A place at or inside /qory is
// refused. Each name from / down to the place, read out of the image, must be no
// symbolic link, since the engine follows a link inside the image and the bind could
// land in another place; each one above the place a directory; and the place, when the
// image has it, a regular file. A directory the image does not have, and every one below
// it, is made: by the engine, owned by root, above the home and for an absolute Under,
// and by copyDirs, owned by the agent's user, below the home. A place in the mount f.In
// is that mount's, which hides the image's, so the image is not read.
func (e *dockerEnclosure) placeHomeFile(ctx context.Context, env []string, f HomeFile) (*homeFilePlace, error) {
	if f.Under == "" || f.Under == "/" || path.Clean(f.Under) != f.Under || slices.Contains(strings.Split(f.Under, "/"), "..") {
		return nil, fmt.Errorf("wall docker: set the home file's place to a clean path below the home or below /: %s is not one", accesskey.ShownValue(f.Under, true))
	}
	home := "/"
	if !path.IsAbs(f.Under) {
		var err error
		if home, err = e.home(ctx, env, f.Nest); err != nil {
			return nil, err
		}
	}
	p := &homeFilePlace{dst: path.Join(home, f.Under)}
	if under(qoryDir, p.dst) {
		return nil, fmt.Errorf("wall docker: set the runtime's home to a directory outside /qory: the wall binds a runtime's file at %s, and mounts its helper, hooks and bundle at /qory", accesskey.ShownValue(p.dst, true))
	}
	if f.In != "" {
		if !path.IsAbs(f.Under) || f.In == p.dst || !under(f.In, p.dst) {
			return nil, fmt.Errorf("wall docker: set the home file's place to an absolute path in the mount at %s: %s is not in it", accesskey.ShownValue(f.In, true), accesskey.ShownValue(f.Under, true))
		}
		p.found = true
		return p, nil
	}
	var names []string
	for q := p.dst; q != "/"; q = path.Dir(q) {
		names = append([]string{q}, names...)
	}
	missing := len(names)
	for i, q := range names {
		h, err := e.imageHeader(ctx, q)
		if err != nil {
			return nil, err
		}
		if h == nil {
			missing = i
			break
		}
		shown := accesskey.ShownValue(q, true)
		switch last := q == p.dst; {
		case h.Typeflag == tar.TypeSymlink:
			return nil, fmt.Errorf("wall docker: make %s no symbolic link in the image: the engine follows it, and the bind of %s could land in another place", shown, accesskey.ShownValue(p.dst, true))
		case !last && h.Typeflag != tar.TypeDir:
			return nil, fmt.Errorf("wall docker: make %s a directory in the image: the wall binds %s below it", shown, accesskey.ShownValue(p.dst, true))
		case last && h.Typeflag != tar.TypeReg:
			return nil, fmt.Errorf("wall docker: make %s a regular file in the image, or remove it: the wall binds a file there", shown)
		case last:
			p.found = true
		}
	}
	for q := path.Dir(f.Under); q != "." && !path.IsAbs(f.Under); q = path.Dir(q) {
		if at := path.Join(home, q); slices.Index(names, at) >= missing {
			p.mk = append([]string{at}, p.mk...)
		}
	}
	return p, nil
}

// ReadHomeFile returns the content of the image's file at the place of f, as
// [dockerEnclosure.placeHomeFile] works it out, read out of the image as [copyOut]
// reads one; nil when the image has none. A file over [fileLimit] is an error.
func (e *dockerEnclosure) ReadHomeFile(ctx context.Context, env []string, f HomeFile) ([]byte, error) {
	p, err := e.placeHomeFile(ctx, env, f)
	if err != nil || !p.found {
		return nil, err
	}
	b, err := e.imageFile(ctx, p.dst)
	if err != nil {
		return nil, err
	}
	if b == nil {
		b = []byte{}
	}
	return b, nil
}

// homeFileBinds is what the agent's container binds of a launch's HomeFiles: the
// --mount values, read-only, and the directories between the home and their places
// that the image does not have, outermost first, which copyDirs makes owned by uid and
// gid, the agent's user and group inside.
type homeFileBinds struct {
	mounts   []string
	mk       []string
	uid, gid int
}

// homeFileMounts binds each of l.HomeFiles read-only at its place, as
// [dockerEnclosure.placeHomeFile] works it out with l.Nest. A file that is no absolute,
// clean path, and a place that is, contains or lies inside a mount's place inside, the
// transcript's place or another home file's place, are refused, so no bind hides part
// of another. The one exception is the read-only mount with the Target f.In, whose file
// the home file replaces. Directories to make need a wall's user that is a uid.
//
// The file has the hooks of the file it replaces too, and such a hook may refuse a tool
// call, so it matters whether the agent can rename the folder around the file and put
// another file there:
//   - a folder in a read-only mount: no, a mount point does not move, and
//     [dockerEnclosure.targetLinks] fails a launch whose agent can rename a folder above;
//   - a folder that the image does not have, for an absolute place: no, the engine makes
//     it, owned by root;
//   - a folder of the image: only when the image lets the agent's user do it, and then
//     that user can change the image's hooks there without this bind too.
//
// shortcut: no rename walk for the last case, so an image that gives the agent's user
// the folder gives it the hooks. Replace it when the wall must keep the image's hooks
// from the agent.
func (e *dockerEnclosure) homeFileMounts(ctx context.Context, l Launch, transcript *transcriptPlace) (homeFileBinds, error) {
	var out homeFileBinds
	if len(l.HomeFiles) == 0 {
		return out, nil
	}
	// holds reports whether the mount at d is the read-only one whose file f replaces.
	holds := func(f HomeFile, d string) bool {
		return f.In == d && slices.ContainsFunc(l.Mounts, func(m Mount) bool {
			return m.ReadOnly && m.Target != "" && filepath.Clean(m.Target) == d
		})
	}
	var dsts []string
	for _, m := range l.Mounts {
		if m.Target != "" {
			dsts = append(dsts, filepath.Clean(m.Target))
		} else {
			dsts = append(dsts, m.Path)
		}
	}
	if transcript != nil && transcript.dst != "" {
		dsts = append(dsts, transcript.dst)
	}
	for _, f := range l.HomeFiles {
		if !filepath.IsAbs(f.Path) || filepath.Clean(f.Path) != f.Path {
			return out, fmt.Errorf("wall docker: the home file %s is not an absolute, clean path", accesskey.ShownValue(f.Path, true))
		}
		f.Nest = l.Nest
		p, err := e.placeHomeFile(ctx, l.Env, f)
		if err != nil {
			return out, err
		}
		for _, d := range dsts {
			if (under(d, p.dst) || under(p.dst, d)) && !holds(f, d) {
				return out, fmt.Errorf("wall docker: remove the mount at, around or inside %s: the wall binds a runtime's file there, and it overlaps %s",
					accesskey.ShownValue(p.dst, true), accesskey.ShownValue(d, true))
			}
		}
		dsts = append(dsts, p.dst)
		m, err := mount(f.Path, p.dst, true)
		if err != nil {
			return out, err
		}
		out.mounts = append(out.mounts, m)
		for _, d := range p.mk {
			if !slices.Contains(out.mk, d) {
				out.mk = append(out.mk, d)
			}
		}
	}
	if len(out.mk) == 0 {
		return out, nil
	}
	u, g, hasGroup := strings.Cut(e.user, ":")
	uid, err := strconv.Atoi(u)
	if err != nil {
		return out, fmt.Errorf("wall docker: make %s in the image, or set the wall's user to a uid: the wall makes it owned by the agent's user", accesskey.ShownValue(out.mk[0], true))
	}
	gid, err := e.groupOf(ctx, u, g, hasGroup)
	if err != nil {
		return out, err
	}
	out.uid, out.gid = uid, gid
	return out, nil
}
