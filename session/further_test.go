package session_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// The tests of this file pin a further setup, [session.SetupSpec.Name]: a setup
// container that starts after a join, on a fresh folder, and serves the joins that
// name it.

// furtherWall is a setupWall that notes each setup by its name: the launch of its start,
// its commands, and its removals. A command whose first word is block runs until its
// context ends.
type furtherWall struct {
	setupWall
	started map[string]wall.Launch
	ran     []string
	removed []string
}

func (w *furtherWall) Prepare(ctx context.Context, req wall.Request) (wall.Enclosure, error) {
	w.openWall.Prepare(ctx, req)
	return w, nil
}

// Unwrap removes the agent's container as its session ends, so ContainerKept stays false.
func (w *furtherWall) Unwrap(context.Context) error { return nil }

func (w *furtherWall) StartSetup(ctx context.Context, l wall.Launch) error {
	w.mu.Lock()
	if w.started == nil {
		w.started = map[string]wall.Launch{}
	}
	w.started[l.Setup] = l
	w.mu.Unlock()
	return w.setupWall.StartSetup(ctx, l)
}

func (w *furtherWall) ExecSetup(ctx context.Context, name string, args []string, stdout, stderr io.Writer) (int, error) {
	w.mu.Lock()
	w.ran = append(w.ran, name+": "+strings.Join(args, " "))
	w.mu.Unlock()
	if args[0] == "block" {
		<-ctx.Done()
		return -1, ctx.Err()
	}
	return w.setupWall.ExecSetup(ctx, name, args, stdout, stderr)
}

func (w *furtherWall) RemoveSetup(ctx context.Context, name string) error {
	w.mu.Lock()
	w.removed = append(w.removed, name)
	w.mu.Unlock()
	return w.setupWall.RemoveSetup(ctx, name)
}

// openWithJoin opens a run with a push credential behind w, with a first setup on the
// spec's folder, and joins it once.
func openWithJoin(t *testing.T, w *furtherWall, env ...string) (runSpec, *session.Run) {
	t.Helper()
	sp, g := specGateway(t, append([]string{"FAKE_EXIT=0"}, env...)...)
	withPush(g, true)
	sp.Wall, sp.Image = w, "example.com/agent:1"
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands[:1]}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	return sp, r
}

// TestAFurtherSetupServesTheJoinThatNamesIt pins a further setup after a join, on
// another folder: it starts with its name in the wall's launch, on that folder alone
// and with the run's forwarder; a join that names it works in that folder on its
// network; RemoveFurtherSetup removes it and not the first setup; an agent's join after it is
// on the first setup's network; and a join that names it after its removal is refused.
func TestAFurtherSetupServesTheJoinThatNamesIt(t *testing.T) {
	w := &furtherWall{}
	sp, r := openWithJoin(t, w)
	ctx := context.Background()
	fresh := t.TempDir()
	if err := r.Setup(ctx, session.SetupSpec{Name: "verify-3", Dir: fresh, Commands: twoCommands, Timeout: time.Minute}); err != nil {
		t.Fatal(err)
	}
	got := w.started["verify-3"]
	first := w.started[""]
	if got.Dir != fresh || !slices.Equal(got.Mounts, []wall.Mount{{Path: fresh}}) || got.Proxy != first.Proxy || got.ProxyToken != first.ProxyToken || got.ProxyPeer != first.ProxyPeer {
		t.Errorf("the setup verify-3 started with %+v; the first with %+v", got, first)
	}
	if want := []string{": make deps", "verify-3: make deps", "verify-3: sh -c pg_ctl start >/tmp/pg.log 2>&1"}; !slices.Equal(w.ran, want) {
		t.Errorf("the commands %q, want %q", w.ran, want)
	}
	checks := sp.SessionSpec
	checks.Dir, checks.SetupName = fresh, "verify-3"
	if _, err := r.Join(ctx, checks); err != nil {
		t.Fatal(err)
	}
	if w.got.Setup != "verify-3" || !slices.ContainsFunc(w.got.Mounts, func(m wall.Mount) bool { return m.Path == fresh && !m.ReadOnly }) {
		t.Errorf("the join that names verify-3 got %q, mounts %v", w.got.Setup, w.got.Mounts)
	}
	if err := r.RemoveFurtherSetup(ctx, "verify-3"); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveFurtherSetup(ctx, "verify-3"); err != nil {
		t.Errorf("a second RemoveFurtherSetup: %v", err)
	}
	if !slices.Equal(w.removed, []string{"verify-3"}) {
		t.Errorf("removed %q, want verify-3 alone", w.removed)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	if w.got.Setup != "" {
		t.Errorf("the agent's join after the removal is on the network of %q", w.got.Setup)
	}
	_, err := r.Join(ctx, checks)
	if want := "Start a setup with another name for the join: the setup verify-3 was removed."; err == nil || err.Error() != want {
		t.Errorf("a join that names the removed setup: %v, want %q", err, want)
	}
	if err := r.Setup(ctx, session.SetupSpec{Name: "verify-3", Dir: t.TempDir(), Commands: twoCommands}); err == nil || !strings.Contains(err.Error(), "ran in this run already") {
		t.Errorf("a setup with a used name: %v", err)
	}
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	var walls []string
	for _, s := range steps(t, events(t, &session.Result{Dir: r.Dir()})) {
		if s.started["kind"] == event.StepWall && strings.Contains(s.started["name"].(string), "setup") {
			walls = append(walls, s.started["name"].(string)+" "+s.exited["state"].(string))
		}
	}
	want := []string{"start the setup container succeeded", "start the setup container verify-3 succeeded", "remove the setup container verify-3 succeeded"}
	if !slices.Equal(walls, want) {
		t.Errorf("the setup's wall steps %q, want %q", walls, want)
	}
}

// TestAFurtherSetupStartsWithNoFirstSetupRunning pins a further setup when the first
// setup was removed, and when none ran.
func TestAFurtherSetupStartsWithNoFirstSetupRunning(t *testing.T) {
	ctx := context.Background()
	w := &furtherWall{}
	_, r := openWithJoin(t, w)
	if err := r.RemoveSetup(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.Setup(ctx, session.SetupSpec{Name: "verify-1", Dir: t.TempDir(), Commands: twoCommands}); err != nil {
		t.Errorf("after the first setup's removal: %v", err)
	}
	r.Close(ctx, session.Outcome{State: event.StateSucceeded})

	sp, _ := specGateway(t, "FAKE_EXIT=0")
	w = &furtherWall{}
	sp.Wall, sp.Image = w, "example.com/agent:1"
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	if err := r.Setup(ctx, session.SetupSpec{Name: "verify-1", Dir: t.TempDir(), Commands: twoCommands}); err == nil || !strings.HasPrefix(err.Error(), "Join the run before the setup verify-1") {
		t.Errorf("before any join: %v", err)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	if err := r.Setup(ctx, session.SetupSpec{Name: "verify-1", Dir: t.TempDir(), Commands: twoCommands}); err != nil {
		t.Errorf("with no first setup: %v", err)
	}
}

// TestAFurtherSetupsFolderIsItsOwn pins the places of a further setup: one whose folder
// a session wrote, or that lies inside or holds such a place, is refused; so is a bad or
// used name. A join that names it works in its folder and binds
// nothing the run wrote; any other join or setup binds no further setup's folder.
func TestAFurtherSetupsFolderIsItsOwn(t *testing.T) {
	ctx := context.Background()
	w := &furtherWall{}
	sp, r := openWithJoin(t, w)
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	inside := filepath.Join(sp.Dir, "fresh")
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		spec session.SetupSpec
		want string
	}{
		"the workspace":        {session.SetupSpec{Name: "a", Dir: sp.Dir}, "Start the setup a in a folder that no session, setup or step of this run wrote"},
		"inside the workspace": {session.SetupSpec{Name: "a", Dir: inside}, "Start the setup a in a folder that no session, setup or step of this run wrote"},
		"a name with capitals": {session.SetupSpec{Name: "Verify", Dir: t.TempDir()}, "Name the setup with 1 to 32 of a-z, 0-9 and -"},
		"a name of Forager's":  {session.SetupSpec{Name: "qory-setup", Dir: t.TempDir()}, "Name the setup with 1 to 32 of a-z, 0-9 and -"},
		"a long name":          {session.SetupSpec{Name: strings.Repeat("a", 33), Dir: t.TempDir()}, "Name the setup with 1 to 32 of a-z, 0-9 and -"},
	} {
		c.spec.Commands = twoCommands
		if err := r.Setup(ctx, c.spec); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// A folder that holds a place a join bound writable.
	outer := t.TempDir()
	inner := filepath.Join(outer, "inner")
	if err := os.Mkdir(inner, 0o755); err != nil {
		t.Fatal(err)
	}
	mounted := sp.SessionSpec
	mounted.Mounts = []wall.Mount{{Path: inner}}
	if _, err := r.Join(ctx, mounted); err != nil {
		t.Fatal(err)
	}
	if err := r.Setup(ctx, session.SetupSpec{Name: "a", Dir: outer, Commands: twoCommands}); err == nil || !strings.HasPrefix(err.Error(), "Start the setup a in a folder that no session, setup or step of this run wrote") {
		t.Errorf("holding a place a join wrote: %v", err)
	}
	fresh := t.TempDir()
	if err := r.Setup(ctx, session.SetupSpec{Name: "verify-3", Dir: fresh, Commands: twoCommands}); err != nil {
		t.Fatal(err)
	}
	if err := r.Setup(ctx, session.SetupSpec{Name: "verify-4", Dir: fresh, Commands: twoCommands}); err == nil || !strings.Contains(err.Error(), "the folder of the setup verify-3") {
		t.Errorf("a second further setup on the folder of verify-3: %v", err)
	}
	checks := sp.SessionSpec
	checks.Dir, checks.SetupName = t.TempDir(), "verify-3"
	if _, err := r.Join(ctx, checks); err == nil || !strings.HasPrefix(err.Error(), "Set SessionSpec.Dir to ") {
		t.Errorf("a join that names verify-3 elsewhere: %v", err)
	}
	checks.Dir = fresh
	checks.Mounts = []wall.Mount{{Path: sp.Dir, ReadOnly: true}}
	if _, err := r.Join(ctx, checks); err == nil || !strings.HasPrefix(err.Error(), "Leave "+sp.Dir+" out of the join that names the setup verify-3") {
		t.Errorf("a join that names verify-3 and binds the workspace: %v", err)
	}
	agent := sp.SessionSpec
	agent.Mounts = []wall.Mount{{Path: fresh, ReadOnly: true}}
	if _, err := r.Join(ctx, agent); err == nil || !strings.Contains(err.Error(), "the folder of the setup verify-3") {
		t.Errorf("another join that binds the folder of verify-3: %v", err)
	}
	checks.SetupName = "verify-9"
	checks.Mounts = nil
	if _, err := r.Join(ctx, checks); err == nil || !strings.HasPrefix(err.Error(), "Start the setup \"verify-9\" with Setup") {
		t.Errorf("a join that names no setup of the run: %v", err)
	}
	if err := r.RemoveSetup(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PushProxy(); err == nil || err.Error() != "Call RemoveFurtherSetup for the setup verify-3 before PushProxy: that setup container can still write the run's binds." {
		t.Errorf("PushProxy beside the setup verify-3: %v", err)
	}
	if _, err := r.RunStep(ctx, session.StepSpec{Name: "step first/x", Dir: t.TempDir(), Command: []string{"true"}}); err == nil || !strings.Contains(err.Error(), "verify-3") {
		t.Errorf("a step beside the setup verify-3: %v", err)
	}
}

// TestAFailedFurtherSetupStopsOnlyItsJoins pins a further setup whose command fails:
// a join that names it is refused, and the agent's join still runs.
func TestAFailedFurtherSetupStopsOnlyItsJoins(t *testing.T) {
	ctx := context.Background()
	w := &furtherWall{setupWall: setupWall{codes: map[string]int{"sh": 3}}}
	sp, r := openWithJoin(t, w)
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	fresh := t.TempDir()
	var failed *session.SetupError
	if err := r.Setup(ctx, session.SetupSpec{Name: "verify-3", Dir: fresh, Commands: twoCommands}); !errors.As(err, &failed) || failed.ExitCode != 3 {
		t.Fatalf("Setup: %v", err)
	}
	checks := sp.SessionSpec
	checks.Dir, checks.SetupName = fresh, "verify-3"
	if _, err := r.Join(ctx, checks); err == nil || !strings.HasPrefix(err.Error(), "Start a setup with another name for the join: step ") {
		t.Errorf("a join that names the failed setup: %v", err)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Errorf("the agent's join after the failed setup verify-3: %v", err)
	}
}

// TestAFurtherSetupPastItsTimeLimitIsRemoved pins SetupSpec.Timeout: the command that
// runs at the limit ends cancelled with the reason timeout, the setup container is
// removed with its wall step, Setup returns a *SetupTimeoutError, and the first setup
// stays.
func TestAFurtherSetupPastItsTimeLimitIsRemoved(t *testing.T) {
	ctx := context.Background()
	w := &furtherWall{}
	sp, r := openWithJoin(t, w)
	fresh := t.TempDir()
	err := r.Setup(ctx, session.SetupSpec{Name: "verify-3", Dir: fresh, Timeout: 50 * time.Millisecond,
		Commands: []session.SetupCommand{{Name: "checks", Args: []string{"block"}}}})
	var timeout *session.SetupTimeoutError
	if !errors.As(err, &timeout) || timeout.Name != "verify-3" || timeout.Timeout != 50*time.Millisecond {
		t.Fatalf("Setup: %v", err)
	}
	if !slices.Equal(w.removed, []string{"verify-3"}) {
		t.Errorf("removed %q, want verify-3 alone", w.removed)
	}
	checks := sp.SessionSpec
	checks.Dir, checks.SetupName = fresh, "verify-3"
	if _, err := r.Join(ctx, checks); err == nil {
		t.Error("a join that names the setup past its limit got no error")
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Errorf("the agent's join: %v", err)
	}
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range steps(t, events(t, &session.Result{Dir: r.Dir()})) {
		if n := s.started["name"]; n == "checks" || n == "remove the setup container verify-3" {
			got = append(got, n.(string)+" "+s.exited["state"].(string)+" "+exitReason(s.exited))
		}
	}
	want := []string{"checks cancelled timeout", "remove the setup container verify-3 succeeded "}
	if !slices.Equal(got, want) {
		t.Errorf("the steps %q, want %q", got, want)
	}
	if timeout.Step == 0 {
		t.Error("the timeout names no step")
	}
}

// exitReason is the reason of a step_exited's data, empty for none.
func exitReason(exited map[string]any) string {
	reason, _ := exited["reason"].(string)
	return reason
}

// TestAFurtherSetupOfAnImageByReferenceWorksAtWorkspace pins a further setup in a run
// whose image is a reference: its folder is shown at /workspace, as the first setup's
// is, and a command's path into it is written there.
func TestAFurtherSetupOfAnImageByReferenceWorksAtWorkspace(t *testing.T) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	byReference(g)
	w := &furtherWall{}
	sp.Wall, sp.Image, sp.ImagesAllow = w, "example.com/agent:1", []string{"registry.example/"}
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	fresh := t.TempDir()
	checks := session.SetupCommand{Name: "checks", Args: []string{"sh", filepath.Join(fresh, "checks.sh")}}
	if err := r.Setup(ctx, session.SetupSpec{Name: "verify-3", Dir: fresh, Commands: []session.SetupCommand{checks}}); err != nil {
		t.Fatal(err)
	}
	got := w.started["verify-3"]
	if got.Dir != "/workspace" || !slices.Equal(got.Mounts, []wall.Mount{{Path: fresh, Target: "/workspace"}}) {
		t.Errorf("the setup verify-3 works in %q with %v", got.Dir, got.Mounts)
	}
	if want := []string{"verify-3: sh /workspace/checks.sh"}; !slices.Equal(w.ran, want) {
		t.Errorf("the commands %q, want %q", w.ran, want)
	}
}

// TestAFurtherSetupThatStaysStopsOnlyItsJoins pins a removal of a further setup that
// fails: a container that may still run fails the wall step, ContainerKept is true, and
// a join that names the setup is refused while a join that names none runs; a relay or
// network that stays, which matches wall.ErrNoContainerKept, is no failure.
func TestAFurtherSetupThatStaysStopsOnlyItsJoins(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name string
		err  error
		kept bool
	}{
		{name: "the container stays", err: errors.New("docker rm: the engine cannot be reached"), kept: true},
		{name: "the relay stays", err: fmt.Errorf("docker rm of the relay: %w", wall.ErrNoContainerKept)},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &furtherWall{}
			sp, r := openWithJoin(t, w)
			defer r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1})
			fresh := t.TempDir()
			if err := r.Setup(ctx, session.SetupSpec{Name: "verify-3", Dir: fresh, Commands: twoCommands}); err != nil {
				t.Fatal(err)
			}
			w.mu.Lock()
			w.removeErr = c.err
			w.mu.Unlock()
			err := r.RemoveFurtherSetup(ctx, "verify-3")
			if c.kept != (err != nil) || r.ContainerKept() != c.kept {
				t.Fatalf("RemoveFurtherSetup: %v; ContainerKept %v", err, r.ContainerKept())
			}
			if c.kept && !strings.HasPrefix(err.Error(), "Close the run: the setup container verify-3 may still run, so no session can join it: ") {
				t.Errorf("RemoveFurtherSetup: %v", err)
			}
			checks := sp.SessionSpec
			checks.Dir, checks.SetupName = fresh, "verify-3"
			if _, err := r.Join(ctx, checks); err == nil {
				t.Error("a join that names verify-3 after its removal got no error")
			}
			if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
				t.Errorf("a join that names no setup: %v", err)
			}
		})
	}
}
