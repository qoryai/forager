package session

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// TestTheAfterHelperStopsWhenItCannotBeUndumpable pins the first step of Exec's
// --after-only mode: when prctl cannot clear its dumpable flag, it exits 125 without
// connecting or starting After, and the line on stderr starts with the fix.
func TestTheAfterHelperStopsWhenItCannotBeUndumpable(t *testing.T) {
	was := prctl
	defer func() { prctl = was }()
	prctl = func(option int, _, _, _, _ uintptr) error {
		if option == unix.PR_SET_DUMPABLE {
			return unix.EPERM
		}
		return nil
	}
	var stderr strings.Builder
	code := Exec([]string{"--after-only", "--after-timeout", "1000", "--after-word", "true"}, &stderr)
	if want := "exec: allow prctl(PR_SET_DUMPABLE) in the wall's seccomp profile.\n"; code != setupRunnerFailed || !strings.HasPrefix(stderr.String(), want) {
		t.Errorf("Exec: %d, %q; want 125 and a line that starts %q", code, stderr.String(), want)
	}
}

// TestTheCommandsOfTheProgramAreRaised pins the processes whose oom_score_adj the
// helper's exec raises, with this test as the program: a command in a separate group, one
// in a separate session, and what they start; not the program, nor a launcher and its
// program in the program's group. A value already higher stays.
func TestTheCommandsOfTheProgramAreRaised(t *testing.T) {
	base, err := oomScoreAdj(os.Getpid())
	if err != nil || base+commandOOMRaise > 1000 {
		t.Skipf("the test's oom_score_adj is %d, %v", base, err)
	}
	// start starts a shell that prints the pid of a child, and returns both.
	start := func(script string, attr *syscall.SysProcAttr) (int, int) {
		t.Helper()
		cmd := exec.Command("sh", "-c", script+"sleep 60 & echo $!; wait")
		cmd.SysProcAttr = attr
		out, err := cmd.StdoutPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			t.Fatal(err)
		}
		var child int
		if _, err := fmt.Fscan(out, &child); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			syscall.Kill(child, syscall.SIGKILL)
			cmd.Process.Kill()
			cmd.Wait()
		})
		return cmd.Process.Pid, child
	}
	raised := base + commandOOMRaise
	want := map[int]int{os.Getpid(): base}
	launcher, its := start("", nil)
	want[launcher], want[its] = base, base
	command, grandchild := start("", &syscall.SysProcAttr{Setpgid: true})
	want[command], want[grandchild] = raised, raised
	command, grandchild = start("", &syscall.SysProcAttr{Setsid: true})
	want[command], want[grandchild] = raised, raised
	higher, its := start("echo 1000 > /proc/$$/oom_score_adj; ", &syscall.SysProcAttr{Setpgid: true})
	want[higher], want[its] = 1000, 1000

	raiseCommands(os.Getpid(), os.Getpid())
	for pid, adj := range want {
		if got, err := oomScoreAdj(pid); err != nil || got != adj {
			t.Errorf("the process %d has %d, %v; want %d", pid, got, err, adj)
		}
	}
}
