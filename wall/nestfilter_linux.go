package wall

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// nestServe is the filter, which [Nest] starts as the enclosure's root with its socket
// as the file descriptor 3: it serves the agent's docker command on that socket for the
// working folder dir, and returns only on an error.
func nestServe(dir string) error {
	logger := log.New(os.Stderr, "qory filter: ", log.LstdFlags)
	socket := os.NewFile(3, NestSocket)
	if socket == nil {
		return errors.New("nest: the filter has no socket")
	}
	ln, err := net.FileListener(socket)
	socket.Close()
	if err != nil {
		return fmt.Errorf("nest: the filter's socket: %w", err)
	}
	// The working folder is opened once, before the agent starts, so a link the agent
	// puts in its place later changes nothing.
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return fmt.Errorf("nest: the filter opens the working folder %s: %w", dir, err)
	}
	b := &nestBinder{dir: dir, fd: fd, root: nestBinds}
	f := &nestFilter{dir: dir, bind: b.bind}
	srv := &http.Server{Handler: f.handler(nestDaemonSocket, logger), ErrorLog: logger}
	return fmt.Errorf("nest: the filter: %w", srv.Serve(ln))
}

// nestBinder makes the binds of the containers the agent creates: each in root, of a
// path the binder opens in the working folder, dir, opened as fd.
type nestBinder struct {
	dir  string
	fd   int
	root string
	n    atomic.Int64
}

// bind opens rel in the working folder without following a symbolic link or leaving
// the folder, binds what it opened, recursively, at a new path in b.root, and returns
// that path and the function that removes the bind. A read-write bind that is or holds
// a read-only path is removed and refused. What the daemon mounts is what was opened and
// checked: a link the agent puts at rel afterwards changes nothing.
func (b *nestBinder) bind(rel string, readOnly bool) (string, func(), error) {
	src := path.Join(b.dir, rel)
	fd, err := unix.Openat2(b.fd, rel, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	switch {
	case errors.Is(err, unix.ENOENT):
		return "", nil, nestRefusal(fmt.Sprintf("qory: %s does not exist; create it, then bind it", src))
	case errors.Is(err, unix.ELOOP):
		return "", nil, nestRefusal(fmt.Sprintf("qory: a bind of %s is not allowed in this session; its path has a symbolic link", src))
	case err != nil:
		return "", nil, nestRefusal(fmt.Sprintf("qory: %s cannot be bound: %v", src, err))
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", nil, err
	}
	target := filepath.Join(b.root, strconv.FormatInt(b.n.Add(1), 10))
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		err = os.Mkdir(target, 0o700)
	} else {
		var f *os.File
		if f, err = os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600); err == nil {
			err = f.Close()
		}
	}
	if err != nil {
		return "", nil, err
	}
	if err := unix.Mount("/proc/self/fd/"+strconv.Itoa(fd), target, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		os.Remove(target)
		return "", nil, fmt.Errorf("the bind of %s: %w", src, err)
	}
	remove := func() {
		unix.Unmount(target, unix.MNT_DETACH)
		os.Remove(target)
	}
	if !readOnly {
		info, err := os.ReadFile("/proc/self/mountinfo")
		if err == nil {
			err = readOnlyUnder(parseMountinfo(info), target, src)
		}
		if err != nil {
			remove()
			return "", nil, err
		}
	}
	return target, remove, nil
}
