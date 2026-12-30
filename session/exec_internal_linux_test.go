package session

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/wall"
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

// TestTheCommandsAreTheProcessesOutsideTheProgramsGroup pins the processes that
// [raiseCommands] raises, in a container with nested Docker's parents of the helper: a
// command in a separate group, what it starts, and one whose parent ended, a child of
// PID 1; not the program, what shares its group, the helper or its ancestors. With no
// program there is none.
func TestTheCommandsAreTheProcessesOutsideTheProgramsGroup(t *testing.T) {
	const nest, helper, program = 7, 20, 21
	procs := map[int]procStat{
		1: {0, 1}, nest: {1, 7}, helper: {nest, 20}, program: {helper, 21},
		22: {program, 21}, // the program a launcher starts
		30: {program, 30}, 31: {30, 30}, 32: {31, 32},
		40: {1, 39}, 41: {40, 39}, // the shell that led group 39 ended
	}
	got := commands(procs, helper, program)
	slices.Sort(got)
	if want := []int{30, 31, 32, 40, 41}; !slices.Equal(got, want) {
		t.Errorf("the commands %v, want %v", got, want)
	}
	delete(procs, program)
	if got := commands(procs, helper, program); len(got) > 0 {
		t.Errorf("without the program: %v", got)
	}
}

// TestAMountIsFoundByItsWholePath pins the mount that tells PID 1 of the wall's
// container from another's: one at the path itself.
func TestAMountIsFoundByItsWholePath(t *testing.T) {
	const line = "36 35 98:0 /src %s ro,relatime - ext4 /dev/root rw\n"
	for at, want := range map[string]bool{wall.HelperPath: true, wall.HelperPath + "/x": false, "/work" + wall.HelperPath: false} {
		if got := mounted(fmt.Sprintf(line, "/")+fmt.Sprintf(line, at), wall.HelperPath); got != want {
			t.Errorf("with a mount at %s: %v", at, got)
		}
	}
}
