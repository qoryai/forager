package wall

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// nestServe is the filter, which [Nest] starts as the enclosure's root with its socket
// as the file descriptor 3: it serves the agent's docker command on that socket for the
// working folder dir and gives agent what the containers it started leave in their
// binds. On SIGTERM, which Nest sends once the launch ended, it takes no new connection,
// stops the containers that still run and returns nil once their binds are handed back,
// [nestFilter.stopAll]. Otherwise it returns only on an error.
func nestServe(dir string, agent nestOwner) error {
	start := time.Now()
	logger := log.New(os.Stderr, "qory filter: ", log.LstdFlags)
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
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
	b := &nestBinder{dir: dir, fd: fd, root: nestBinds, agent: agent}
	f := &nestFilter{dir: dir, bind: b.bind, handBack: func(target string, skip []string) {
		if err := handBack(target, agent, skip); err != nil {
			logger.Printf("giving the agent what a container left in %s: %v", target, err)
		}
	}, refused: keepRefusal(nestRefused, logger)}
	stop := make(chan struct{})
	defer close(stop)
	go f.watch(nestDaemonSocket, start, logger, stop)
	stopping, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		<-term
		close(stopping)
		ln.Close()
		f.stopAll(daemonClient(nestDaemonSocket, (nestStopTime+10)*time.Second), logger)
		close(stopped)
	}()
	srv := &http.Server{Handler: f.handler(nestDaemonSocket, logger), ErrorLog: logger}
	err = srv.Serve(ln)
	select {
	case <-stopping:
		<-stopped
		return nil
	default:
		return fmt.Errorf("nest: the filter: %w", err)
	}
}

// refusalLimit is the most bytes of a refusal's text that [keepRefusal] writes: the text
// may have a path as long as a request. It writes longRefusal for a longer one, never a
// part of it, in which the run's masker might not find a secret.
const (
	refusalLimit = 1024
	longRefusal  = "qory: it has a very long value"
)

// keepRefusal returns the function that writes the last refusal's text to file, where
// [dockerEnclosure.AppRefused] reads it.
func keepRefusal(file string, logger *log.Logger) func(string) {
	var mu sync.Mutex
	return func(text string) {
		if len(text) > refusalLimit {
			text = longRefusal
		}
		mu.Lock()
		defer mu.Unlock()
		if err := writeRootFile(file, []byte(text)); err != nil {
			logger.Printf("keeping a refusal: %v", err)
		}
	}
}

// nestBinder makes the binds of the containers the agent creates: each in root, of a
// path the binder opens in the working folder, dir, opened as fd. The folders it
// creates for a bind are agent's.
type nestBinder struct {
	dir   string
	fd    int
	root  string
	agent nestOwner
	n     atomic.Int64
}

// bind opens rel in the working folder without following a symbolic link or leaving
// the folder, first creating it and the folders above it that are missing when create is
// set, binds what it opened, recursively, at a new path in b.root, and returns that
// path and the function that removes the bind. A read-write bind that is or holds
// a read-only path is removed and refused. What the daemon mounts is what was opened and
// checked: a link the agent puts at rel afterwards changes nothing.
func (b *nestBinder) bind(rel string, readOnly, create bool) (string, func(), error) {
	src := path.Join(b.dir, rel)
	if create {
		if err := mkdirBeneath(b.fd, rel, b.agent); err != nil {
			if errors.Is(err, unix.ELOOP) {
				return "", nil, nestRefusal(fmt.Sprintf("qory: a bind of %q is not allowed in this session; its path has a symbolic link", src))
			}
			return "", nil, nestRefusal(fmt.Sprintf("qory: %q cannot be bound: %v", src, err))
		}
	}
	fd, err := unix.Openat2(b.fd, rel, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	switch {
	case errors.Is(err, unix.ELOOP):
		return "", nil, nestRefusal(fmt.Sprintf("qory: a bind of %q is not allowed in this session; its path has a symbolic link", src))
	case err != nil:
		return "", nil, nestRefusal(fmt.Sprintf("qory: %q cannot be bound: %v", src, err))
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

// handBack gives agent every entry under target, the bind the filter made, that another
// user or group owns: what a container left there as root or as a user of its image.
// It opens each entry by its name in the directory opened before it, without following
// a symbolic link and without entering another mount, and changes the owner of what it
// opened, a link itself included. A link the container left is the agent's afterwards,
// and what it points to is unchanged. It goes on past an entry it cannot change, such
// as one on a read-only mount, and returns the first error. It leaves out the entries
// at the paths in skip, relative to target, and what is under them.
func handBack(target string, agent nestOwner, skip []string) error {
	fd, err := unix.Openat2(unix.AT_FDCWD, target, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return err
	}
	left := map[string]bool{}
	for _, p := range skip {
		left[p] = true
	}
	return handBackAt(fd, agent, ".", left)
}

// handBackAt is [handBack] of what fd, opened with O_PATH, refers to, at rel in the
// bind; it closes fd.
func handBackAt(fd int, agent nestOwner, rel string, skip map[string]bool) error {
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	var first error
	if int(st.Uid) != agent.uid || int(st.Gid) != agent.gid {
		first = unix.Fchownat(fd, "", agent.uid, agent.gid, unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return first
	}
	dir, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return errors.Join(first, err)
	}
	f := os.NewFile(uintptr(dir), "")
	names, err := f.Readdirnames(-1)
	if err != nil {
		f.Close()
		return errors.Join(first, err)
	}
	for _, name := range names {
		childRel := path.Join(rel, name)
		if skip[childRel] {
			continue
		}
		child, err := unix.Openat2(int(f.Fd()), name, &unix.OpenHow{
			Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
		})
		if errors.Is(err, unix.EXDEV) || errors.Is(err, unix.ENOENT) {
			// Another mount, or an entry removed since the directory was read.
			continue
		}
		if err == nil {
			err = handBackAt(child, agent, childRel, skip)
		}
		if first == nil {
			first = err
		}
	}
	f.Close()
	return first
}

// mkdirBeneath creates the folders of rel, a path in the folder dirfd refers to, that are
// missing, each owned by agent with mode 0755 under the umask, as Docker creates a bind's
// missing source. It goes down one name at a time from dirfd, creating each folder by
// the folder above it and opening it without following a symbolic link, so it creates
// nothing outside dirfd's folder. A name that exists is left as it is.
func mkdirBeneath(dirfd int, rel string, agent nestOwner) error {
	cur := dirfd
	defer func() {
		if cur != dirfd {
			unix.Close(cur)
		}
	}()
	for _, name := range strings.Split(path.Clean(rel), "/") {
		if name == "" || name == "." {
			continue
		}
		open := func() (int, error) {
			return unix.Openat2(cur, name, &unix.OpenHow{
				Flags:   unix.O_PATH | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
			})
		}
		next, err := open()
		if errors.Is(err, unix.ENOENT) {
			if err := unix.Mkdirat(cur, name, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {
				return err
			}
			if next, err = open(); err == nil {
				err = unix.Fchownat(next, "", agent.uid, agent.gid, unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW)
			}
		}
		if cur != dirfd {
			unix.Close(cur)
		}
		cur = next
		if err != nil {
			if next >= 0 {
				unix.Close(next)
			}
			cur = dirfd
			return err
		}
	}
	return nil
}
