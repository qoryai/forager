package session_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// runAfterWall is an appWall, which runs setup, step and app containers, whose enclosure
// also starts After's container as the afterWall does. aw notes the calls in order, the
// setup container's removal among them.
type runAfterWall struct {
	*appWall
	aw *afterWall
	// failUnwrapAfter, when set, is what UnwrapAfter returns.
	failUnwrapAfter error
}

func newRunAfterWall(t *testing.T) *runAfterWall {
	w := &runAfterWall{appWall: newAppWall(t), aw: &afterWall{}}
	w.exit = wall.StepExit{Started: true}
	return w
}

func (w *runAfterWall) Prepare(ctx context.Context, req wall.Request) (wall.Enclosure, error) {
	w.openWall.Prepare(ctx, req)
	return w, nil
}

func (w *runAfterWall) RemoveSetup(ctx context.Context, name string) error {
	w.aw.note("remove setup")
	return w.appWall.RemoveSetup(ctx, name)
}

func (w *runAfterWall) WrapAfter(ctx context.Context, l wall.Launch) (wall.Launch, error) {
	return w.aw.WrapAfter(ctx, l)
}

func (w *runAfterWall) UnwrapAfter(ctx context.Context) error {
	w.aw.UnwrapAfter(ctx)
	return w.failUnwrapAfter
}

// afterOf is an AfterSpec of sp's workspace that runs line in a shell, with its lines
// discarded.
func afterOf(sp runSpec, line string) session.AfterSpec {
	return session.AfterSpec{Command: []string{"/bin/sh", "-c", line}, Dir: sp.Dir, Timeout: 10 * time.Second, Exec: sp.Exec,
		Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}}
}

// TestRunAfterRunsBetweenJoins pins RunAfter between two joins: one step of kind after,
// named after, outside every session, whose lines have step and no session, reach the
// terminal, and mask the run's secrets; its container gets the workspace alone, the
// relay's token and no variable; and the next join runs.
func TestRunAfterRunsBetweenJoins(t *testing.T) {
	const secret = "a-run-secret-value"
	w := newRunAfterWall(t)
	sp, r := openStepRun(t, w, secret)
	ctx := context.Background()
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	spec := afterOf(sp, "echo tested "+secret+"; echo a warning >&2")
	spec.Mounts, spec.Stdout, spec.Stderr = []wall.Mount{{Path: t.TempDir(), ReadOnly: true}}, &out, &errs
	res, err := r.RunAfter(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	evs := events(t, &session.Result{Dir: r.Dir()})
	all := steps(t, evs)
	last := all[len(all)-1]
	if last.started["kind"] != event.StepAfter || last.started["name"] != "after" || last.exited["state"] != event.StateSucceeded || last.exited["exit_code"] != 0.0 {
		t.Errorf("the last step %+v", last)
	}
	if want := (session.AfterResult{Step: int(last.started["step"].(float64)), State: event.StateSucceeded}); *res != want {
		t.Errorf("the result %+v, want %+v", *res, want)
	}
	lines := streamsOf(evs, res.Step)
	slices.Sort(lines)
	if len(lines) != 2 || lines[0] != "stderr a warning" || !strings.HasPrefix(lines[1], "stdout tested ") || strings.Contains(lines[1], secret) {
		t.Errorf("the step's lines %q; want two, masked, with no session", lines)
	}
	if got := "stdout " + strings.TrimSpace(out.String()); got != lines[1] || errs.String() != "a warning\n" {
		t.Errorf("the terminal got %q and %q", out.String(), errs.String())
	}
	if exited := ofType(evs, event.SessionExited); len(exited) != 1 || slices.IndexFunc(evs, func(e map[string]any) bool { return e["type"] == event.SessionExited }) > slices.IndexFunc(evs, func(e map[string]any) bool { return data(e)["kind"] == event.StepAfter }) {
		t.Errorf("%d session exits; want one, before the after step", len(exited))
	}
	l := w.aw.after
	if len(l.Mounts) != 1 || l.Mounts[0].Path != sp.Dir || l.Dir != sp.Dir || l.Socket == "" || len(l.Env) != 0 || l.ProxyToken != w.got.ProxyToken || l.ProxyPassword != "" {
		t.Errorf("After's launch %+v; want the workspace's mount alone, a socket, the relay's token, no password and no variable", l)
	}
	if got, want := w.aw.calls(), []string{"wrap after", "unwrap after"}; !slices.Equal(got, want) {
		t.Errorf("the wall's calls %q, want %q", got, want)
	}
	if res, err := r.Join(ctx, sp.SessionSpec); err != nil || res.ExitCode != 0 || res.Session != 2 {
		t.Errorf("the next join: %+v, %v", res, err)
	}
}
