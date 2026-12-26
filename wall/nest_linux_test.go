package wall

import (
	"bufio"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// TestNestStartsTheLaunchWithNoCapability pins how nest starts the launch: as the
// agent's user and group, with every capability set empty, the bounding set included,
// while the thread that starts it keeps root's. It needs root.
func TestNestStartsTheLaunchWithNoCapability(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("changing the user needs root")
	}
	var out strings.Builder
	launch := &exec.Cmd{Path: "/bin/sh", Args: []string{"sh", "-c", "grep -E '^(Uid|Gid|Groups|Cap...):' /proc/self/status"}, Stdout: &out, Stderr: &out}
	launch.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 1000, Gid: 1001, Groups: []uint32{1001}}, Setpgid: true}
	// This goroutine stays on its thread, so the launch is forked from another.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := nestStart(launch); err != nil {
		t.Fatal(err)
	}
	if err := launch.Wait(); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	got := strings.Join(strings.Fields(out.String()), " ")
	want := "Uid: 1000 1000 1000 1000 Gid: 1001 1001 1001 1001 Groups: 1001 CapInh: 0000000000000000 CapPrm: 0000000000000000 CapEff: 0000000000000000 CapBnd: 0000000000000000 CapAmb: 0000000000000000"
	if got != want {
		t.Errorf("the launch has\n%s\nwant\n%s", got, want)
	}
	self, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(self), "CapBnd:\t0000000000000000") || strings.Contains(string(self), "CapEff:\t0000000000000000") {
		t.Errorf("nest lost its capabilities:\n%s", self)
	}
}

// TestNestPassesOnTheSignals pins that nest passes a signal on to the launch and returns
// its status: the exit code of a launch that traps TERM, and TERM for one that does not.
func TestNestPassesOnTheSignals(t *testing.T) {
	for _, c := range []struct {
		script string
		want   int
	}{
		{"trap 'exit 7' TERM; echo ready; while :; do sleep 0.05; done", 7},
		{"echo ready; exec sleep 100", 143},
	} {
		launch := exec.Command("/bin/sh", "-c", c.script)
		out, err := launch.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := launch.Start(); err != nil {
			t.Fatal(err)
		}
		if line, err := bufio.NewReader(out).ReadString('\n'); line != "ready\n" {
			t.Fatalf("%s: the launch printed %q, %v", c.script, line, err)
		}
		signals := make(chan os.Signal, 1)
		signals <- syscall.SIGTERM
		if got := nestExitCode(nestForward(launch, signals)); got != c.want {
			t.Errorf("%s: exits %d, want %d", c.script, got, c.want)
		}
	}
}

// startProc starts argv as a daemon of nest's would be: exited gets its end.
func startProc(t *testing.T, argv ...string) *daemonProc {
	t.Helper()
	return startProcTo(t, nil, argv...)
}

// startProcTo is startProc with the process's standard output on stdout.
func startProcTo(t *testing.T, stdout *os.File, argv ...string) *daemonProc {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	if stdout != nil {
		cmd.Stdout = stdout
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	d := &daemonProc{cmd: cmd, exited: make(chan error, 1)}
	go func() { d.exited <- cmd.Wait() }()
	t.Cleanup(func() { cmd.Process.Kill() })
	return d
}

// startIgnoringTerm starts a shell that ignores SIGTERM and returns once its trap is
// set: a SIGTERM sent before that would end it.
func startIgnoringTerm(t *testing.T) *daemonProc {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	d := startProcTo(t, w, "sh", "-c", `trap "" TERM; echo ready; while :; do sleep 0.05; done`)
	w.Close()
	if line, err := bufio.NewReader(r).ReadString('\n'); line != "ready\n" {
		t.Fatalf("the shell said %q, %v", line, err)
	}
	return d
}

// TestNestStopsTheDaemon pins stopDaemon: dockerd ends on SIGTERM, or on SIGKILL when it
// stays past daemonStopWait, and the stop waits until no containerd is left, killing
// those that stay past daemonStopWait.
func TestNestStopsTheDaemon(t *testing.T) {
	wait := daemonStopWait
	daemonStopWait = 300 * time.Millisecond
	t.Cleanup(func() { daemonStopWait = wait })

	// A containerd that ends by itself.
	var lists atomic.Int32
	d := startProc(t, "sleep", "60")
	if err := stopDaemon(d, func() []int {
		if lists.Add(1) < 3 {
			return []int{d.cmd.Process.Pid}
		}
		return nil
	}); err != nil || lists.Load() != 3 {
		t.Fatalf("got %v after %d lists of containerd", err, lists.Load())
	}

	// A dockerd and a containerd that stay until they are killed.
	d = startIgnoringTerm(t)
	containerd := startIgnoringTerm(t)
	var gone atomic.Bool
	go func() { <-containerd.exited; gone.Store(true) }()
	start := time.Now()
	if err := stopDaemon(d, func() []int {
		if gone.Load() {
			return nil
		}
		return []int{containerd.cmd.Process.Pid}
	}); err != nil {
		t.Fatal(err)
	}
	if !gone.Load() || d.cmd.ProcessState == nil || time.Since(start) < 2*daemonStopWait {
		t.Errorf("after %s the containerd is gone %v, the daemon ended %v", time.Since(start), gone.Load(), d.cmd.ProcessState)
	}
}

// TestNestRefusesTheNamespaceItGets pins that nest reads its user namespace and refuses
// to start in the one that --outer-userns names. It needs a user namespace whose root is
// not the machine's root, such as a pod's, since nest refuses any other first.
func TestNestRefusesTheNamespaceItGets(t *testing.T) {
	id, uidMap := hostSystem{}.userns()
	if id == "" {
		t.Fatal("/proc/self/ns/user cannot be read")
	}
	if err := userNamespaced(uidMap); err != nil {
		t.Skipf("needs a pod with a user namespace: %v", err)
	}
	if err := nest(nestArgs{user: "1000:1000", outer: id, argv: []string{"true"}}, nil); err == nil || !strings.Contains(err.Error(), "no separate user namespace") {
		t.Errorf("got %v", err)
	}
}
