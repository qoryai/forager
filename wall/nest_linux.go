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

// nest starts the daemon and becomes the agent: see [Nest].
func nest(n nestArgs) error {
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
	uid, gid, err := nestIDs(n.user, passwd)
	if err != nil {
		return err
	}
	dockerd, err := findDaemon(daemonDirs)
	if err != nil {
		return err
	}
	// The app's command may be one of its files, which arrive during the hold.
	lookPath := func() (string, error) {
		command, err := exec.LookPath(n.argv[0])
		if err != nil {
			return "", fmt.Errorf("nest: the launch: %w", accesskey.ShownError(err))
		}
		return command, nil
	}
	var command string
	if n.hold == "" {
		if command, err = lookPath(); err != nil {
			return err
		}
	}
	bundle := ""
	if info, err := os.Stat(BundlePath); err == nil && info.Mode().IsRegular() {
		bundle = BundlePath
	}
	d, err := startDaemon(dockerd, gid, bundle)
	if err != nil {
		return err
	}
	if n.hold != "" {
		if err := nestApp(n, d, func() (*daemonProc, error) { return startDaemon(dockerd, gid, bundle) }, nestOwner{uid, gid}); err != nil {
			return err
		}
		if command, err = lookPath(); err != nil {
			return err
		}
	}

	env, err := nestAgentEnv(os.Environ(), func() (bool, error) {
		config, err := nestProxies(os.Getenv, net.LookupHost)
		if err != nil || config == nil {
			return false, err
		}
		if err := writeNestConfig(nestConfig, config, nestOwner{0, 0}, nestOwner{uid, gid}); err != nil {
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
	return fmt.Errorf("nest: exec %s: %w", accesskey.ShownValue(command, false), syscall.Exec(command, n.argv, env))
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

// daemonProc is a dockerd that nest started: exited gets its end.
type daemonProc struct {
	cmd    *exec.Cmd
	exited chan error
}

// startDaemon starts dockerd on [NestSocket] alone, in a session of its own, with its
// socket in the group gid and [daemonEnv]'s environment, and returns once it answers.
func startDaemon(dockerd string, gid int, bundle string) (*daemonProc, error) {
	log, err := os.OpenFile(NestLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("nest: the daemon's log: %w", err)
	}
	daemon := exec.Command(dockerd, "--host=unix://"+NestSocket, "--group", strconv.Itoa(gid))
	daemon.Dir, daemon.Stdout, daemon.Stderr = "/", log, log
	daemon.Env = daemonEnv(os.Getenv, bundle)
	daemon.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	err = daemon.Start()
	log.Close()
	if err != nil {
		return nil, fmt.Errorf("nest: dockerd: %w", err)
	}
	d := &daemonProc{cmd: daemon, exited: make(chan error, 1)}
	go func() { d.exited <- daemon.Wait() }()
	if err := nestAnswers(d.exited); err != nil {
		tail, _ := os.ReadFile(NestLog)
		if len(tail) > 2048 {
			tail = tail[len(tail)-2048:]
		}
		return nil, fmt.Errorf("%w; the daemon said:\n%s", err, accesskey.ShownValue(string(bytes.TrimSpace(tail)), false))
	}
	return d, nil
}

// daemonStopWait is how long dockerd has to end after SIGTERM, and its containerd after
// dockerd, before SIGKILL.
const daemonStopWait = 30 * time.Second

// stopDaemon ends d with SIGTERM, then SIGKILL after daemonStopWait, and then every
// containerd process left in the container, which dockerd started.
func stopDaemon(d *daemonProc) error {
	d.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-d.exited:
	case <-time.After(daemonStopWait):
		d.cmd.Process.Kill()
		<-d.exited
	}
	deadline := time.Now().Add(daemonStopWait)
	for {
		left := processesNamed("containerd")
		if len(left) == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			for _, pid := range left {
				syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		if time.Now().After(deadline.Add(5 * time.Second)) {
			return fmt.Errorf("nest: containerd still runs as process %d after dockerd stopped", left[0])
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// processesNamed lists the processes whose command name, /proc/<pid>/comm, is name.
func processesNamed(name string) []int {
	entries, _ := os.ReadDir("/proc")
	var out []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if comm, err := os.ReadFile("/proc/" + e.Name() + "/comm"); err == nil && strings.TrimSpace(string(comm)) == name {
			out = append(out, pid)
		}
	}
	return out
}

// nestApp is the app container's part of nest, between the daemon's start and the
// launch: the pulls of n.pull through d; when there were any, d's stop and the start of
// another daemon with restart, so no process holds a token the pulls got; the results
// in [appPulled]; the wait for n.hold; and n.own given to agent.
func nestApp(n nestArgs, d *daemonProc, restart func() (*daemonProc, error), agent nestOwner) error {
	pulls := nestPulls(nestClient(), n.pull)
	if len(n.pull) > 0 {
		if err := stopDaemon(d); err != nil {
			return err
		}
		if _, err := restart(); err != nil {
			return err
		}
	}
	if err := writeAppPulled(appPulled, pulls); err != nil {
		return fmt.Errorf("nest: the pulls' results: %w", err)
	}
	if _, err := waitFile(n.hold, 100*time.Millisecond); err != nil {
		return err
	}
	if err := ownTree(n.own, agent.uid, agent.gid); err != nil {
		return fmt.Errorf("nest: giving %s to the agent's user: %w", accesskey.ShownValue(n.own, false), err)
	}
	return nil
}
