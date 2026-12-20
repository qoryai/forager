package wall

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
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
// place holds the authorities, one the wall writes ([encoders]): pem, the only one
// today. An entry has Path or Variable, never both.
//
// Path is a file of the run's image, such as /etc/ssl/certs/ca-certificates.crt. For a
// run with an authority, the Docker wall binds a copy of that file with the run's
// certificate added in the entry's encoding, read-only, over the file, when the file
// passes the checks of [storeFile]. Variable, of a pem entry, is a variable that the
// wall sets to [BundlePath] for a run with an authority, such as SSL_CERT_FILE.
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

// encoders are the encodings the wall writes a store's copy in, by name: each returns
// the copy, from the image's file and the run's certificate as PEM. A next encoding,
// such as pkcs12 for a JVM's cacerts, is one more entry here and its entries in the
// data.
var encoders = map[string]func(store, ca []byte) []byte{
	// pem is the image's file, then the run's certificate on a line of its own.
	"pem": func(store, ca []byte) []byte {
		out := slices.Clone(store)
		if len(out) > 0 && !bytes.HasSuffix(out, []byte("\n")) {
			out = append(out, '\n')
		}
		return append(out, ca...)
	},
}

// varNameShape is the shape of a variable's name.
var varNameShape = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// checkStores refuses a list of trust stores with an entry that the wall cannot use:
// an encoding with no encoder of [encoders], both a path and a variable or neither, a path that is not
// absolute and clean, lies in /qory or holds a comma, a quote or a line break, which a
// bind's place cannot hold, or a variable with no variable's name. from names the list
// in the error, and the error counts its entries from 1.
func checkStores(list []TrustStore, from string) error {
	for i, s := range list {
		n := i + 1
		switch {
		case encoders[s.Encoding] == nil:
			return fmt.Errorf("wall docker: set the encoding of trust store %d of %s to one the wall writes, %s: %s is not one", n, from, strings.Join(slices.Sorted(maps.Keys(encoders)), ", "), accesskey.ShownValue(s.Encoding, true))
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

// storePaths are the paths of the pem entries of list, in order: the files that hold
// authorities as PEM.
func storePaths(list []TrustStore) []string {
	var out []string
	for _, s := range list {
		if s.Path != "" && s.Encoding == "pem" {
			out = append(out, s.Path)
		}
	}
	return out
}

// storeVariables are the variables of the pem entries of list, in order: those that
// point at [BundlePath], a PEM file.
func storeVariables(list []TrustStore) []string {
	var out []string
	for _, s := range list {
		if s.Variable != "" && s.Encoding == "pem" {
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
// mode 0644, and returns their binds, for a run with the authority ca: the path entries
// of trust-stores.json and then of CATrust, in order. A copy is the image's file with ca
// added by the entry's encoder ([encoders]). The place of each is the file the path
// leads to in the image, [storeFile]; a path that leads to no place gets no bind. Two
// paths that lead to one file get one bind. A file that is over [fileLimit] when it is
// read gets none, as storeFile decides from its header. The headers and the files are
// read out of the container of the run's image that is never started, so they are the
// image's and none that the engine puts in a container that runs. Each copy is named
// trust-store-<n>, n the entry's number in trust-stores.json and then CATrust, never by
// a path of the image. An error is a read of the image that failed, or a copy that was
// not written.
func (e *dockerEnclosure) storeBinds(ctx context.Context, ca []byte) ([]storeBind, error) {
	ids, err := e.newRenamer(ctx, Launch{})
	if err != nil {
		return nil, err
	}
	if err := e.createImage(ctx); err != nil {
		return nil, err
	}
	container := e.image()
	heads := map[string]*tar.Header{}
	head := func(q string) (*tar.Header, error) {
		if h, ok := heads[q]; ok {
			return h, nil
		}
		h, err := e.headerIn(ctx, container, q)
		if err == nil {
			heads[q] = h
		}
		return h, err
	}
	var out []storeBind
	for i, s := range slices.Concat(shippedStores, e.d.CATrust) {
		if s.Path == "" {
			continue
		}
		place, err := storeFile(s.Path, ids, head)
		if err != nil {
			return nil, err
		}
		if place == "" || slices.ContainsFunc(out, func(b storeBind) bool { return b.place == place }) {
			continue
		}
		b, over, err := e.copyOut(ctx, container, place)
		if err != nil {
			return nil, fmt.Errorf("wall docker: reading the trust store %s of the image: %w", accesskey.ShownValue(place, true), err)
		}
		if over {
			continue
		}
		if err := e.makeTemp(); err != nil {
			return nil, err
		}
		file := filepath.Join(e.temp, "trust-store-"+strconv.Itoa(i+1))
		if err := os.WriteFile(file, encoders[s.Encoding](b, ca), 0o644); err != nil {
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
//   - The place lies outside /qory, /run/qory, /proc, /sys and /dev, where the wall,
//     the helper and the kernel keep files. It is none of [notStores]: /etc/passwd and
//     /etc/group, over which the wall binds copies with a line for the wall's user, and
//     the files the engine binds in each container that runs, /etc/hosts,
//     /etc/resolv.conf and /etc/hostname.
//   - The place holds no comma, quote or line break, which a bind's place cannot hold.
//   - The file is at most [fileLimit] bytes: a copy of part of it would drop the image's
//     authorities.
//   - The wall's user can read the file ([renamer.reads]), so the copy shows nothing the
//     image keeps from that user.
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
	case under(qoryDir, at), under(helperRun, at), under("/proc", at), under("/sys", at), under("/dev", at), slices.Contains(notStores, at):
		return "", nil
	case strings.ContainsAny(at, ",\"\r\n"):
		return "", nil
	case !ids.reads(last), ids.writes(last):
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

// helperRun is where the helper keeps its files in a container: nest's docker
// configuration, the daemon's socket and the app container's hold.
const helperRun = "/run/qory"

// notStores are the files of an image that are never a trust store's place: /etc/passwd
// and /etc/group, which the wall binds, and the files the engine binds in a container
// that runs.
var notStores = []string{passwdFile, groupFile, "/etc/hosts", "/etc/resolv.conf", "/etc/hostname"}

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

// reads reports whether the agent can read the file of the image whose tar header is h,
// as Linux decides it: by the group's read bit alone when the file's group is the
// agent's, and by the others' read bit when it is not. When the agent may be in the
// file's group, with ids not known or anyGroup, both bits must be set. The owner's bit
// is not read: a file the agent owns is one it writes ([renamer.writes]).
func (a *renamer) reads(h *tar.Header) bool {
	group, others := h.Mode&0o040 != 0, h.Mode&0o004 != 0
	switch {
	case a.uid >= 0 && h.Gid == a.gid:
		return group
	case a.uid < 0 || a.anyGroup:
		return group && others
	}
	return others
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
