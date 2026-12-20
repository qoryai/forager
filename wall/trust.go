package wall

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
)

// TrustStore is one place a program reads the authorities it trusts from: an entry of
// contracts/forager/v1/trust-stores.json, or of [Docker.CATrust]. Encoding is how the
// place holds the authorities: pem, the only encoding today. An entry has Path or
// Variable, never both.
//
// Path is a file of the run's image, such as /etc/ssl/certs/ca-certificates.crt. For a
// run with an authority, the Docker wall binds a copy of that file with the run's
// certificate added, read-only, over the file, when the file passes the checks of
// [storeFile]. Variable is a variable that the wall sets to [BundlePath]
// for a run with an authority, such as SSL_CERT_FILE.
type TrustStore struct {
	Encoding string `json:"encoding"`
	Path     string `json:"path,omitempty"`
	Variable string `json:"variable,omitempty"`
}

// shippedStores are the entries of trust-stores.json, read and checked once, when the
// package starts. A test reads the same file, so it reads without an error.
var shippedStores = func() []TrustStore {
	b, err := fs.ReadFile(contracts.FS, contracts.TrustStoresFile)
	if err != nil {
		panic(err)
	}
	var list []TrustStore
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&list); err != nil {
		panic(contracts.TrustStoresFile + ": " + err.Error())
	}
	if err := checkStores(list, contracts.TrustStoresFile); err != nil {
		panic(err)
	}
	return list
}()

// varNameShape is the shape of a variable's name.
var varNameShape = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// checkStores refuses a list of trust stores with an entry that the wall cannot use:
// an encoding other than pem, both a path and a variable or neither, a path that is not
// absolute and clean, lies in /qory or holds a comma, a quote or a line break, which a
// bind's place cannot hold, or a variable with no variable's name. from names the list
// in the error, and the error counts its entries from 1.
func checkStores(list []TrustStore, from string) error {
	for i, s := range list {
		n := i + 1
		switch {
		case s.Encoding != "pem":
			return fmt.Errorf("wall docker: set the encoding of trust store %d of %s to pem: %s is not an encoding the wall writes", n, from, accesskey.ShownValue(s.Encoding, true))
		case (s.Path == "") == (s.Variable == ""):
			return fmt.Errorf("wall docker: give trust store %d of %s a path or a variable, not both", n, from)
		case s.Path != "" && (!path.IsAbs(s.Path) || path.Clean(s.Path) != s.Path || under(qoryDir, s.Path) || strings.ContainsAny(s.Path, ",\"\r\n")):
			return fmt.Errorf("wall docker: give trust store %d of %s an absolute, clean path outside %s, with no comma, quote or line break: %s", n, from, qoryDir, accesskey.ShownValue(s.Path, true))
		case s.Variable != "" && !varNameShape.MatchString(s.Variable):
			return fmt.Errorf("wall docker: give trust store %d of %s a variable's name of letters, digits and _: %s", n, from, accesskey.ShownName(s.Variable, true))
		}
	}
	return nil
}

// storePaths are the paths of the entries of list, in order.
func storePaths(list []TrustStore) []string {
	var out []string
	for _, s := range list {
		if s.Path != "" {
			out = append(out, s.Path)
		}
	}
	return out
}

// storeVariables are the variables of the entries of list, in order.
func storeVariables(list []TrustStore) []string {
	var out []string
	for _, s := range list {
		if s.Variable != "" {
			out = append(out, s.Variable)
		}
	}
	return out
}

// storeBind is the bind of one trust store's copy: the place of the image's file, and
// the --mount value that binds the copy there, read-only.
type storeBind struct {
	place, mount string
}

// maxLinks is how many symbolic links the wall follows on the way to a store's file:
// Linux follows at most 40 in one path.
const maxLinks = 40

// storeBinds writes a copy of each trust store's file in the run's private directory,
// mode 0644, and returns their binds, for a run with the authority ca: the paths of
// trust-stores.json and then of CATrust, in order. A copy is the image's file, then ca.
// The place of each is the file the path leads to in the image, [storeFile]; a path that
// leads to no place gets no bind. Two paths that lead to one file get one bind. A file
// that is over [fileLimit] when it is read gets none, as storeFile decides from its
// header. Each copy is named by its entry's number, never by a path of the image.
// An error is a read of the image that failed, or a copy that was not written.
func (e *dockerEnclosure) storeBinds(ctx context.Context, ca []byte) ([]storeBind, error) {
	ids, err := e.newRenamer(ctx, Launch{})
	if err != nil {
		return nil, err
	}
	heads := map[string]*tar.Header{}
	head := func(q string) (*tar.Header, error) {
		if h, ok := heads[q]; ok {
			return h, nil
		}
		h, err := e.imageHeader(ctx, q)
		if err == nil {
			heads[q] = h
		}
		return h, err
	}
	var out []storeBind
	for i, p := range storePaths(slices.Concat(shippedStores, e.d.CATrust)) {
		place, err := storeFile(p, ids, head)
		if err != nil {
			return nil, err
		}
		if place == "" || slices.ContainsFunc(out, func(b storeBind) bool { return b.place == place }) {
			continue
		}
		container, err := e.filesContainer(ctx)
		if err != nil {
			return nil, err
		}
		b, over, err := e.copyOut(ctx, container, place)
		if err != nil {
			return nil, fmt.Errorf("wall docker: reading the trust store %s of the image: %w", accesskey.ShownValue(place, true), err)
		}
		if over {
			continue
		}
		if len(b) > 0 && !bytes.HasSuffix(b, []byte("\n")) {
			b = append(b, '\n')
		}
		if err := e.makeTemp(); err != nil {
			return nil, err
		}
		file := filepath.Join(e.temp, "trust-store-"+strconv.Itoa(i+1)+".pem")
		if err := os.WriteFile(file, append(b, ca...), 0o644); err != nil {
			return nil, accesskey.ShownError(err)
		}
		m, err := mount(file, place, true)
		if err != nil {
			return nil, err
		}
		out = append(out, storeBind{place, m})
	}
	return out, nil
}

// storeFile is the one place that decides whether the wall binds a trust store: the
// place in the image to bind the store's copy at, or empty to leave the store as the
// image has it. p is the store's path, ids the wall's user as the rename check of
// [dockerEnclosure.targetLinks] takes it, and head reads the first tar header of a path
// of the image without following a symbolic link at it, nil when the image has nothing
// there. A store is bound only when all of these hold:
//
//   - p leads to a regular file of the image. Each name of p is read from / down, and a
//     symbolic link on the way is followed inside the image, as the engine follows it,
//     at most [maxLinks] of them. The place is the file at the end, so no name on the way
//     to it is a symbolic link.
//   - The place lies outside /qory, /proc, /sys and /dev, and is not /etc/passwd or
//     /etc/group, over which the wall binds copies with a line for the wall's user.
//   - The file is at most [fileLimit] bytes: a copy of part of it would drop the image's
//     authorities.
//   - The wall's user cannot write the file ([renamer.writes]).
//   - The wall's user cannot rename a folder on the way to the file, which would move
//     the bind ([renamer.renames]). The file's folder is not checked for its entry of the
//     file: that entry is a mount point once the copy is bound, and no rename moves it.
//
// A store that fails a check is no error, and the variables still point at
// [BundlePath]. An error is a read of the image that failed.
func storeFile(p string, ids *renamer, head func(string) (*tar.Header, error)) (string, error) {
	at, last := "/", (*tar.Header)(nil)
	rest, links := strings.Split(p, "/"), 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			at, last = path.Dir(at), nil
			continue
		}
		next := path.Join(at, name)
		h, err := head(next)
		if err != nil {
			return "", err
		}
		if h == nil {
			return "", nil
		}
		if h.Typeflag == tar.TypeSymlink {
			if links++; links > maxLinks {
				return "", nil
			}
			// An absolute link starts again at the image's /, and a relative one at the
			// folder that holds it; ".." of a folder already read is its folder in the
			// image, as the kernel takes it.
			if path.IsAbs(h.Linkname) {
				at = "/"
			}
			rest, last = append(strings.Split(h.Linkname, "/"), rest...), nil
			continue
		}
		// A name below a file is not read: the image has nothing there.
		if len(rest) > 0 && h.Typeflag != tar.TypeDir {
			return "", nil
		}
		at, last = next, h
	}
	switch {
	case last == nil || last.Typeflag != tar.TypeReg, last.Size > fileLimit:
		return "", nil
	case under(qoryDir, at), under("/proc", at), under("/sys", at), under("/dev", at), at == passwdFile, at == groupFile:
		return "", nil
	case ids.writes(last):
		return "", nil
	}
	var names []string
	for q := path.Dir(at); q != "/"; q = path.Dir(q) {
		names = append([]string{q}, names...)
	}
	names = append(names, at)
	for k := 0; k+2 < len(names); k++ {
		h, err := head(names[k])
		if err != nil {
			return "", err
		}
		next, err := head(names[k+1])
		if err != nil {
			return "", err
		}
		if ids.renames(h, next) != "" {
			return "", nil
		}
	}
	return at, nil
}

// trustMounts are the --mount flags of the run's store binds for a container whose
// docker command so far is args: each bind of [dockerEnclosure.storeBinds] whose place
// no --mount of args is at, above or below. Such a mount hides the image's file or
// would be hidden by the bind. Nothing for a run without an authority.
func (e *dockerEnclosure) trustMounts(args []string) []string {
	var places []string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "--mount" {
			places = append(places, mountPlace(args[i+1]))
		}
	}
	var out []string
	for _, b := range e.stores {
		if slices.ContainsFunc(places, func(at string) bool { return at != "" && (under(at, b.place) || under(b.place, at)) }) {
			continue
		}
		out = append(out, "--mount", b.mount)
	}
	return out
}

// mountPlace is the place inside of a --mount value, its dst, destination or target
// field, clean; empty when it has none.
func mountPlace(value string) string {
	for _, f := range strings.Split(value, ",") {
		k, v, _ := strings.Cut(f, "=")
		switch k {
		case "dst", "destination", "target":
			return path.Clean(v)
		}
	}
	return ""
}

// writes reports whether the agent can write the file of the image whose tar header is
// h: as its owner, who may change its mode with no capability, or through the write bit
// of its group or of the others. With ids not known, a file owned by a user other than
// root, or with the write bit of its group or of the others, counts as one the agent
// writes.
func (a *renamer) writes(h *tar.Header) bool {
	if a.uid < 0 {
		return h.Uid != 0 || h.Mode&0o022 != 0
	}
	return h.Uid == a.uid || h.Mode&0o002 != 0 || (h.Mode&0o020 != 0 && (a.anyGroup || h.Gid == a.gid))
}
