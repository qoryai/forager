package wall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/qoryai/forager/accesskey"
	"golang.org/x/sys/unix"
)

// nest starts the daemon when daemon is true, and becomes the agent: see [Nest].
func nest(daemon bool, user string, argv []string) error {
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
	command, err := exec.LookPath(argv[0])
	if err != nil {
		return fmt.Errorf("nest: the launch: %w", accesskey.ShownError(err))
	}
	env := os.Environ()
	if daemon {
		if env, err = startDaemon(uid, gid); err != nil {
			return err
		}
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

// startDaemon starts dockerd for the agent's group gid, waits until it answers and
// writes the agent's docker configuration, owned by uid and gid. It returns the agent's
// environment, [nestAgentEnv].
func startDaemon(uid, gid int) ([]string, error) {
	dockerd, err := findDaemon(daemonDirs)
	if err != nil {
		return nil, err
	}
	log, err := os.OpenFile(NestLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("nest: the daemon's log: %w", err)
	}
	bundle := ""
	if info, err := os.Stat(BundlePath); err == nil && info.Mode().IsRegular() {
		bundle = BundlePath
	}
	daemon := exec.Command(dockerd, "--host=unix://"+NestSocket, "--group", strconv.Itoa(gid))
	daemon.Dir, daemon.Stdout, daemon.Stderr = "/", log, log
	daemon.Env = daemonEnv(os.Getenv, bundle)
	daemon.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := daemon.Start(); err != nil {
		return nil, fmt.Errorf("nest: dockerd: %w", err)
	}
	log.Close()
	exited := make(chan error, 1)
	go func() { exited <- daemon.Wait() }()
	if err := nestAnswers(exited); err != nil {
		tail, _ := os.ReadFile(NestLog)
		if len(tail) > 2048 {
			tail = tail[len(tail)-2048:]
		}
		return nil, fmt.Errorf("%w; the daemon said:\n%s", err, accesskey.ShownValue(string(bytes.TrimSpace(tail)), false))
	}
	return nestAgentEnv(os.Environ(), func() (bool, error) {
		config, err := nestProxies(os.Getenv, net.LookupHost)
		if err != nil || config == nil {
			return false, err
		}
		if err := writeNestConfig(nestConfig, config, nestOwner{0, 0}, nestOwner{uid, gid}); err != nil {
			return false, fmt.Errorf("nest: the agent's docker configuration: %w", err)
		}
		return true, nil
	})
}

// nestAnswers waits until the daemon answers on its socket, or exits, or the time runs
// out.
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
			return fmt.Errorf("nest: dockerd exited: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("nest: dockerd did not answer on %s within %d seconds", NestSocket, nestWait)
		}
	}
}
