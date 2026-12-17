package wall

import (
	"os/exec"
	"sync/atomic"
	"testing"
	"time"
)

// startProc starts argv as a daemon of nest's would be: exited gets its end.
func startProc(t *testing.T, argv ...string) *daemonProc {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	d := &daemonProc{cmd: cmd, exited: make(chan error, 1)}
	go func() { d.exited <- cmd.Wait() }()
	t.Cleanup(func() { cmd.Process.Kill() })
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
	d = startProc(t, "sh", "-c", `trap "" TERM; while :; do sleep 0.05; done`)
	containerd := startProc(t, "sh", "-c", `trap "" TERM; while :; do sleep 0.05; done`)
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
