package wall

import (
	"bufio"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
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
