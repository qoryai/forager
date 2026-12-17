package wall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/qoryai/forager/accesskey"
	"golang.org/x/sys/unix"
)

// nest starts the daemon and the filter, filter the command line that runs it, and
// becomes the agent: see [Nest].
func nest(user string, argv, filter []string) error {
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return fmt.Errorf("nest: %w", err)
	}
	if err := userNamespaced(string(uidMap)); err != nil {
		return err
	}
	if os.Getuid() != 0 {
		return fmt.Errorf("nest: the enclosure starts as uid %d, not as its root; the wall starts it as 0:0 under a runtime that maps it to a user of the machine's", os.Getuid())
	}
	uid, gid, err := nestIDs(user, passwd)
	if err != nil {
		return err
	}
	dockerd, err := findDaemon(daemonDirs)
	if err != nil {
		return err
	}
	command, err := exec.LookPath(argv[0])
	if err != nil {
		return fmt.Errorf("nest: the launch: %w", accesskey.ShownError(err))
	}
	log, err := os.OpenFile(NestLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("nest: the daemon's log: %w", err)
	}
	bundle := ""
	if info, err := os.Stat(BundlePath); err == nil && info.Mode().IsRegular() {
		bundle = BundlePath
	}
	root := nestOwner{0, 0}
	if err := os.MkdirAll("/run", 0o755); err != nil {
		return fmt.Errorf("nest: %w", err)
	}
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{filepath.Dir(nestDaemonDir), 0o755}, {nestDaemonDir, 0o700}, {nestBinds, 0o700}} {
		if err := nestDir(d.path, d.mode, root); err != nil {
			return fmt.Errorf("nest: the daemon's directory: %w", err)
		}
	}
	if err := writeRootFile(nestDaemonConfig, nestDaemonSettings); err != nil {
		return fmt.Errorf("nest: the daemon's configuration: %w", err)
	}
	socket, err := nestListen(gid)
	if err != nil {
		return fmt.Errorf("nest: the filter's socket: %w", err)
	}
	filterCmd := exec.Command("/proc/self/exe")
	filterCmd.Args = append(filter, "--owner", strconv.Itoa(uid)+":"+strconv.Itoa(gid))
	filterCmd.Dir, filterCmd.Stdout, filterCmd.Stderr = "/", log, log
	filterCmd.Env = []string{"PATH=" + strings.Join(daemonDirs, ":")}
	filterCmd.ExtraFiles = []*os.File{socket}
	filterCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = filterCmd.Start()
	socket.Close()
	if err != nil {
		return fmt.Errorf("nest: the filter: %w", err)
	}
	exited := make(chan error, 2)
	go func() { exited <- fmt.Errorf("the filter exited: %v", filterCmd.Wait()) }()

	daemon := exec.Command(dockerd, "--host=unix://"+nestDaemonSocket, "--config-file="+nestDaemonConfig)
	daemon.Dir, daemon.Stdout, daemon.Stderr = "/", log, log
	daemon.Env = daemonEnv(os.Getenv, bundle)
	daemon.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := daemon.Start(); err != nil {
		return fmt.Errorf("nest: dockerd: %w", err)
	}
	log.Close()
	go func() { exited <- fmt.Errorf("dockerd exited: %v", daemon.Wait()) }()
	if err := nestAnswers(exited); err != nil {
		tail, _ := os.ReadFile(NestLog)
		if len(tail) > 2048 {
			tail = tail[len(tail)-2048:]
		}
		return fmt.Errorf("%w; the daemon said:\n%s", err, accesskey.ShownValue(string(bytes.TrimSpace(tail)), false))
	}

	env, err := nestAgentEnv(os.Environ(), func() (bool, error) {
		config, err := nestProxies(os.Getenv, net.LookupHost)
		if err != nil || config == nil {
			return false, err
		}
		if err := writeNestConfig(nestConfig, config, root, nestOwner{uid, gid}); err != nil {
			return false, fmt.Errorf("nest: the agent's docker configuration: %w", err)
		}
		return true, nil
	})
	if err != nil {
		return err
	}

	// Capabilities belong to a thread: the bounding set is dropped on the thread that
	// executes the launch. Changing the user drops the permitted and effective sets, on
	// every thread; the inheritable and ambient sets are cleared after it.
	runtime.LockOSThread()
	last := 63
	if b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			last = n
		}
	}
	for c := 0; c <= last; c++ {
		if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("nest: dropping capability %d: %w", c, err)
		}
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("nest: setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("nest: setgid: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("nest: setuid: %w", err)
	}
	// Changing the user clears the permitted, effective and ambient sets, not the
	// inheritable one: it is cleared here, and the ambient set with it, on the thread
	// that executes the launch.
	var none [2]unix.CapUserData
	if err := unix.Capset(&unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, &none[0]); err != nil {
		return fmt.Errorf("nest: clearing the inheritable capabilities: %w", err)
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
		return fmt.Errorf("nest: clearing the ambient capabilities: %w", err)
	}
	return fmt.Errorf("nest: exec %s: %w", accesskey.ShownValue(command, false), syscall.Exec(command, argv, env))
}

// nestAnswers waits until the daemon answers through the filter on [NestSocket], or the
// daemon or the filter exits, or the time runs out.
func nestAnswers(exited <-chan error) error {
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", NestSocket)
		},
	}}
	deadline := time.Now().Add(nestWait * time.Second)
	for {
		if resp, err := client.Get("http://docker/_ping"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		select {
		case err := <-exited:
			return fmt.Errorf("nest: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("nest: dockerd did not answer on %s within %d seconds", NestSocket, nestWait)
		}
	}
}

// writeRootFile writes data to the file p anew, root's with mode 0600. A link at p is
// removed, not followed.
func writeRootFile(p string, data []byte) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// nestListen makes the filter's socket, [NestSocket], in the group gid with mode 0660,
// and returns it as a file for the filter. The agent starts after it is made.
func nestListen(gid int) (*os.File, error) {
	if err := os.Remove(NestSocket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: NestSocket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	defer ln.Close()
	if err := os.Chown(NestSocket, 0, gid); err != nil {
		return nil, err
	}
	if err := os.Chmod(NestSocket, 0o660); err != nil {
		return nil, err
	}
	return ln.File()
}
