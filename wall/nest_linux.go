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
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/qoryai/forager/accesskey"
	"golang.org/x/sys/unix"
)

// nest becomes the agent when n.daemon is false. For the app container, n.hold set, it
// starts the daemon with no filter, pulls, waits for the hold and becomes the agent.
// Otherwise it starts the daemon and the filter, filter the command line that runs it,
// and then the launch as the agent, and exits with the launch's status once the filter
// handed back what the containers the agent left running wrote: see [Nest].
func nest(n nestArgs, filter []string) error {
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return fmt.Errorf("nest: %w", err)
	}
	if err := userNamespaced(string(uidMap)); err != nil {
		return err
	}
	if n.outer != "" {
		if err := separateUserns(usernsID(), n.outer); err != nil {
			return err
		}
	}
	if os.Getuid() != 0 {
		return fmt.Errorf("nest: the enclosure starts as uid %d, not as its root; the wall starts it as 0:0 under a runtime that maps it to a user of the machine's", os.Getuid())
	}
	uid, gid, err := nestIDs(n.user, passwd)
	if err != nil {
		return err
	}
	if n.hold != "" {
		return nestAppLaunch(n, uid, gid)
	}
	command, err := nestLookPath(n.argv[0])
	if err != nil {
		return err
	}
	if !n.daemon {
		return nestExec(uid, gid, command, n.argv, os.Environ())
	}
	env, filterCmd, filterDone, err := startDaemon(uid, gid, filter)
	if err != nil {
		return err
	}

	launch := &exec.Cmd{Path: command, Args: n.argv, Env: env, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	// The launch runs in a separate process group, as docker-init starts it. On a
	// terminal whose foreground group is nest's, that group becomes the launch's: the
	// terminal's signals reach the launch alone, and the ones docker-init passes on reach
	// it through nest, once each.
	launch.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}},
		Setpgid:    true,
	}
	if pgrp, err := unix.IoctlGetInt(0, unix.TIOCGPGRP); err == nil && pgrp == syscall.Getpgrp() {
		launch.SysProcAttr.Foreground, launch.SysProcAttr.Ctty = true, 0
	}
	signals := make(chan os.Signal, 32)
	for _, sig := range nestForwarded {
		if !signal.Ignored(sig) {
			signal.Notify(signals, sig)
		}
	}
	if err := nestStart(launch); err != nil {
		return fmt.Errorf("nest: start %s: %w", accesskey.ShownValue(command, false), err)
	}
	status := nestForward(launch, signals)
	// The containers the agent left running are stopped, and their binds handed back,
	// before the enclosure ends: the filter does it on SIGTERM and then exits.
	filterCmd.Process.Signal(syscall.SIGTERM)
	<-filterDone
	os.Exit(nestExitCode(status))
	return nil
}

// nestLookPath is the path of the launch's command.
func nestLookPath(name string) (string, error) {
	command, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("nest: the launch: %w", accesskey.ShownError(err))
	}
	return command, nil
}

// nestAppLaunch is nest in the app container, for the agent's user uid and group gid: it
// starts the daemon with no filter, [nestApp] pulls, starts it again and waits for the
// hold, and then it executes the launch as the agent, with no capability.
func nestAppLaunch(n nestArgs, uid, gid int) error {
	dockerd, err := findDaemon(daemonDirs)
	if err != nil {
		return err
	}
	bundle := ""
	if info, err := os.Stat(BundlePath); err == nil && info.Mode().IsRegular() {
		bundle = BundlePath
	}
	d, err := startAppDaemon(dockerd, gid, bundle)
	if err != nil {
		return err
	}
	pull := func(images []string) []AppPull { return nestPulls(nestClient(), images) }
	restart := func() error {
		if err := stopDaemon(d, func() []int { return processesNamed("containerd") }); err != nil {
			return err
		}
		_, err := startAppDaemon(dockerd, gid, bundle)
		return err
	}
	if err := nestApp(n, pull, restart, appPulled, nestOwner{uid, gid}); err != nil {
		return err
	}
	// The app's command may be one of its files, which arrive during the hold.
	command, err := nestLookPath(n.argv[0])
	if err != nil {
		return err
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
	return nestExec(uid, gid, command, n.argv, env)
}

// nestForward passes each signal from signals on to the started launch until it exits,
// and returns its status.
func nestForward(launch *exec.Cmd, signals <-chan os.Signal) syscall.WaitStatus {
	waited := make(chan struct{})
	go func() {
		launch.Wait()
		close(waited)
	}()
	for {
		select {
		case sig := <-signals:
			launch.Process.Signal(sig)
		case <-waited:
			return launch.ProcessState.Sys().(syscall.WaitStatus)
		}
	}
}

// startDaemon starts the filter, filter the command line that runs it, for the agent's
// group gid, and dockerd behind it, waits until the daemon answers through the filter and
// writes the agent's docker configuration, owned by uid and gid. It returns the agent's
// environment, [nestAgentEnv], the filter's process and a channel closed when it exits.
func startDaemon(uid, gid int, filter []string) ([]string, *exec.Cmd, <-chan struct{}, error) {
	dockerd, err := findDaemon(daemonDirs)
	if err != nil {
		return nil, nil, nil, err
	}
	log, err := os.OpenFile(NestLog, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("nest: the daemon's log: %w", err)
	}
	bundle := ""
	if info, err := os.Stat(BundlePath); err == nil && info.Mode().IsRegular() {
		bundle = BundlePath
	}
	root := nestOwner{0, 0}
	if err := os.MkdirAll("/run", 0o755); err != nil {
		return nil, nil, nil, fmt.Errorf("nest: %w", err)
	}
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{filepath.Dir(nestDaemonDir), 0o755}, {nestDaemonDir, 0o700}, {nestBinds, 0o700}} {
		if err := nestDir(d.path, d.mode, root); err != nil {
			return nil, nil, nil, fmt.Errorf("nest: the daemon's directory: %w", err)
		}
	}
	if err := writeRootFile(nestDaemonConfig, nestDaemonSettings); err != nil {
		return nil, nil, nil, fmt.Errorf("nest: the daemon's configuration: %w", err)
	}
	socket, err := nestListen(gid)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("nest: the filter's socket: %w", err)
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
		return nil, nil, nil, fmt.Errorf("nest: the filter: %w", err)
	}
	exited, filterDone := make(chan error, 2), make(chan struct{})
	go func() {
		err := filterCmd.Wait()
		close(filterDone)
		exited <- fmt.Errorf("the filter exited: %v", err)
	}()

	daemon := exec.Command(dockerd, "--host=unix://"+nestDaemonSocket, "--config-file="+nestDaemonConfig)
	daemon.Dir, daemon.Stdout, daemon.Stderr = "/", log, log
	daemon.Env = daemonEnv(os.Getenv, bundle)
	daemon.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := daemon.Start(); err != nil {
		return nil, nil, nil, fmt.Errorf("nest: dockerd: %w", err)
	}
	log.Close()
	go func() { exited <- fmt.Errorf("dockerd exited: %v", daemon.Wait()) }()
	if err := nestAnswers(exited); err != nil {
		tail, _ := os.ReadFile(NestLog)
		if len(tail) > 2048 {
			tail = tail[len(tail)-2048:]
		}
		return nil, nil, nil, fmt.Errorf("%w; the daemon said:\n%s", err, accesskey.ShownValue(string(bytes.TrimSpace(tail)), false))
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
		return nil, nil, nil, err
	}
	return env, filterCmd, filterDone, nil
}

// nestStart starts the launch, whose SysProcAttr sets the agent's user, with no
// capability. The bounding set belongs to a thread, and a child gets the sets of the
// thread that forks it: the launch is forked from a thread whose bounding, inheritable and
// ambient sets are cleared, and Go runs nothing more on that thread. Changing the user,
// in the child, clears the permitted, effective and ambient sets. nest's other threads
// keep their capabilities.
func nestStart(launch *exec.Cmd) error {
	started := make(chan error, 1)
	go func() {
		// The goroutine ends locked to its thread, so Go ends the thread, or parks it for
		// good when it is the main thread.
		runtime.LockOSThread()
		started <- func() error {
			last := 63
			if b, err := os.ReadFile("/proc/sys/kernel/cap_last_cap"); err == nil {
				if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
					last = n
				}
			}
			for c := 0; c <= last; c++ {
				if err := unix.Prctl(unix.PR_CAPBSET_DROP, uintptr(c), 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
					return fmt.Errorf("dropping capability %d: %w", c, err)
				}
			}
			header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
			var sets [2]unix.CapUserData
			if err := unix.Capget(&header, &sets[0]); err != nil {
				return fmt.Errorf("reading the capabilities: %w", err)
			}
			sets[0].Inheritable, sets[1].Inheritable = 0, 0
			if err := unix.Capset(&header, &sets[0]); err != nil {
				return fmt.Errorf("clearing the inheritable capabilities: %w", err)
			}
			if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil && !errors.Is(err, unix.EINVAL) {
				return fmt.Errorf("clearing the ambient capabilities: %w", err)
			}
			return launch.Start()
		}()
	}()
	return <-started
}

// nestExec becomes the agent's user, uid and gid, with no capability, and executes the
// launch, command with argv and env. It returns only on an error.
func nestExec(uid, gid int, command string, argv, env []string) error {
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

// nestAnswers waits until the daemon answers on [NestSocket], through the filter or, in
// the app container, itself, or the daemon or the filter exits, or the time runs out.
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

// daemonProc is a dockerd that nest started: exited gets its end.
type daemonProc struct {
	cmd    *exec.Cmd
	exited chan error
}

// startAppDaemon starts the app container's dockerd on [NestSocket] alone, with no
// filter, in a session of its own, with its socket in the group gid and [daemonEnv]'s
// environment, and returns once it answers.
func startAppDaemon(dockerd string, gid int, bundle string) (*daemonProc, error) {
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
	go func() { d.exited <- fmt.Errorf("dockerd exited: %v", daemon.Wait()) }()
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
var daemonStopWait = 30 * time.Second

// stopDaemon ends d with SIGTERM, then SIGKILL after daemonStopWait, and then every
// containerd process left in the container, which dockerd started: left lists them.
func stopDaemon(d *daemonProc, left func() []int) error {
	d.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-d.exited:
	case <-time.After(daemonStopWait):
		d.cmd.Process.Kill()
		<-d.exited
	}
	deadline := time.Now().Add(daemonStopWait)
	for {
		left := left()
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
