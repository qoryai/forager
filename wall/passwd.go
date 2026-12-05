package wall

import (
	"archive/tar"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/qoryai/forager/accesskey"
)

// The files that name users and groups, which tools such as whoami, git, ssh and Node's
// os.userInfo read the agent's user and group from.
const (
	passwdFile = "/etc/passwd"
	groupFile  = "/etc/group"
)

// etcFile is what the wall read of /etc/passwd or /etc/group of the run's image: its
// content, empty when the image has no such file, and whether the wall may bind a copy
// over it.
type etcFile struct {
	content  []byte
	bindable bool
}

// userMounts are the read-only binds over /etc/passwd and /etc/group of a container of
// the run's image, for the wall's user when it is uid:gid in numbers: a copy of the
// image's file with one line added when no line of it has that uid, or that gid. The
// wall's uid and gid alone decide the line; the image's files decide only whether one is
// added, and its name. The passwd line's home is the HOME the container's process gets,
// [dockerEnclosure.home], since the engine sets HOME from it when neither the launch nor
// the image sets one. root says the container starts as the enclosure's root, the
// agent's container with nested Docker. name tells the copies of one container from the
// others', as for [dockerEnclosure.envFile]. A file is not bound when a mount of the
// launch shows something at it, or the image's file cannot take a copy
// ([dockerEnclosure.imageEtc]). A wall's user that is a name, or a uid alone, gets no
// line: the image's files resolve it, and the engine would take the uid's group from the
// added line.
func (e *dockerEnclosure) userMounts(ctx context.Context, name string, l Launch, root bool) ([]string, error) {
	if !numericUser(e.user) {
		return nil, nil
	}
	u, g, _ := strings.Cut(e.user, ":")
	uid, err := strconv.Atoi(u)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(g)
	if err != nil {
		return nil, err
	}
	if err := e.imageEtc(ctx); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range []string{passwdFile, groupFile} {
		f := e.etc[p]
		if !f.bindable || shownAt(l.Mounts, p) {
			continue
		}
		var content []byte
		if p == passwdFile {
			if !hasID(f.content, uid) {
				home, err := e.home(ctx, l.Env, root)
				// The engine gives a user with no line the home /: a home the field
				// cannot hold, or none read, keeps that.
				if err != nil || strings.ContainsAny(home, ":\r\n") {
					home = "/"
				}
				content = withLine(f.content, fmt.Sprintf("%s:x:%d:%d::%s:/bin/sh", freeName(f.content, uid), uid, gid, home))
			}
		} else if !hasID(f.content, gid) {
			content = withLine(f.content, fmt.Sprintf("%s:x:%d:", freeName(f.content, gid), gid))
		}
		if content == nil {
			continue
		}
		if err := e.makeTemp(); err != nil {
			return nil, err
		}
		file := filepath.Join(e.temp, name+"-"+filepath.Base(p))
		if err := os.WriteFile(file, content, 0o644); err != nil {
			return nil, accesskey.ShownError(err)
		}
		m, err := mount(file, p, true)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// imageEtc reads /etc/passwd and /etc/group of the run's image into e.etc, once. A file
// the image does not have is empty and bindable: the engine makes the bind's place. A
// file that is a symbolic link, or lies in an /etc that is one, is not bindable: the
// engine follows the link inside the image, and the bind could land elsewhere. A file
// that is no regular file, or is over [fileLimit], is not bindable either: a copy of
// part of it would hide the image's other users. Any other failure to read is an error.
//
// shortcut: an image whose /etc/passwd or /etc/group is a symbolic link gets no line, as
// before the wall added any; replace this when such an image needs the line.
func (e *dockerEnclosure) imageEtc(ctx context.Context) error {
	if e.etc != nil {
		return nil
	}
	etc, err := e.imageHeader(ctx, "/etc")
	if err != nil {
		return err
	}
	linked := etc != nil && etc.Typeflag == tar.TypeSymlink
	files := map[string]etcFile{}
	for _, p := range []string{passwdFile, groupFile} {
		if linked {
			files[p] = etcFile{}
			continue
		}
		h, err := e.imageHeader(ctx, p)
		switch {
		case err != nil:
			return err
		case h == nil:
			files[p] = etcFile{bindable: true}
			continue
		case h.Typeflag != tar.TypeReg:
			files[p] = etcFile{}
			continue
		}
		container, err := e.filesContainer(ctx)
		if err != nil {
			return err
		}
		b, over, err := e.copyOut(ctx, container, p)
		if err != nil {
			return fmt.Errorf("wall docker: reading %s of the image: %w", p, err)
		}
		files[p] = etcFile{content: b, bindable: !over}
	}
	e.etc = files
	return nil
}

// shownAt reports whether a mount of the launch shows something at p: its place inside,
// its Target or else its Path, is p or holds it.
func shownAt(mounts []Mount, p string) bool {
	for _, m := range mounts {
		at := m.Path
		if m.Target != "" {
			at = filepath.Clean(m.Target)
		}
		if under(at, p) {
			return true
		}
	}
	return false
}

// hasID reports whether a line of file, an /etc/passwd or /etc/group, has id as its
// third field, read as a number, as the C library reads it.
func hasID(file []byte, id int) bool {
	for _, line := range strings.Split(string(file), "\n") {
		f := strings.Split(strings.TrimSuffix(line, "\r"), ":")
		if len(f) < 3 {
			continue
		}
		if n, err := strconv.Atoi(f[2]); err == nil && n == id {
			return true
		}
	}
	return false
}

// freeName is the name of the line the wall adds to file for id: qory, or qory-<id> when
// a line of file already has the name qory.
func freeName(file []byte, id int) string {
	for _, line := range strings.Split(string(file), "\n") {
		if n, _, _ := strings.Cut(line, ":"); n == "qory" {
			return "qory-" + strconv.Itoa(id)
		}
	}
	return "qory"
}

// withLine is file with line added at its end, after a line break when file does not
// end with one. Every line of file stays as it is.
func withLine(file []byte, line string) []byte {
	out := append([]byte(nil), file...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return append(out, line+"\n"...)
}
