package session_test

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/internal/linktest"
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
	// onRemoveSetup, when set, runs as the setup container is removed.
	onRemoveSetup func()
	// late, when set, runs as WrapAfter returns, and After's container appears half a
	// second after its launch started.
	late func()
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
	if w.onRemoveSetup != nil {
		w.onRemoveSetup()
	}
	return w.appWall.RemoveSetup(ctx, name)
}

func (w *runAfterWall) WrapAfter(ctx context.Context, l wall.Launch) (wall.Launch, error) {
	out, err := w.aw.WrapAfter(ctx, l)
	if w.late != nil && err == nil {
		out.Args[1] = "sleep 0.5; " + out.Args[1]
		w.late()
	}
	return out, err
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
// relay's token, the spec's limits and no variable; and the next join runs.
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
	spec.Limits = wall.Limits{Memory: "1g"}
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
	if len(l.Mounts) != 1 || l.Mounts[0].Path != sp.Dir || l.Dir != sp.Dir || l.Socket == "" || l.Limits != spec.Limits || len(l.Env) != 0 || l.ProxyToken != w.got.ProxyToken || l.ProxyPassword != "" {
		t.Errorf("After's launch %+v; want the workspace's mount alone, a socket, the spec's limits, the relay's token, no password and no variable", l)
	}
	if got, want := w.aw.calls(), []string{"wrap after", "unwrap after"}; !slices.Equal(got, want) {
		t.Errorf("the wall's calls %q, want %q", got, want)
	}
	if res, err := r.Join(ctx, sp.SessionSpec); err != nil || res.ExitCode != 0 || res.Session != 2 {
		t.Errorf("the next join: %+v, %v", res, err)
	}
}

// TestRunAfterEndsTheStepAsTheCommandEnded pins the exits of RunAfter: ResultExit ends the
// step succeeded with its status, another status failed, the time limit cancelled with
// timeout, and a container that cannot start failed with -1 and its cause as a line. Each
// is in the result, with a nil error, and the run takes the next step.
func TestRunAfterEndsTheStepAsTheCommandEnded(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, line string
		timeout    time.Duration
		wrapErr    error
		want       session.AfterResult
		stderr     string
	}{
		{name: "the result exit", line: "exit 4", want: session.AfterResult{State: event.StateSucceeded, ExitCode: 4}},
		{name: "another exit", line: "exit 5", want: session.AfterResult{State: event.StateFailed, ExitCode: 5}},
		{name: "the time limit", line: "sleep 30", timeout: 300 * time.Millisecond, want: session.AfterResult{State: event.StateCancelled, ExitCode: 143, Reason: event.ReasonTimeout}},
		{name: "no container", line: "touch after-ran", wrapErr: errors.New("told to fail"), want: session.AfterResult{State: event.StateFailed, ExitCode: -1},
			stderr: "Check that the run's image is on this machine and that the wall's engine runs.\nAfter did not run: its container could not be set up: told to fail."},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newRunAfterWall(t)
			w.aw.failWrapAfter = c.wrapErr
			sp, r := openStepRun(t, w)
			spec := afterOf(sp, c.line)
			spec.ResultExit, spec.Timeout = 4, cmp.Or(c.timeout, spec.Timeout)
			res, err := r.RunAfter(ctx, spec)
			if err != nil {
				t.Fatal(err)
			}
			c.want.Step = 1
			if *res != c.want {
				t.Errorf("the result %+v, want %+v", *res, c.want)
			}
			d := stepExited(t, r, 1)
			if reason, _ := d["reason"].(string); d["state"] != c.want.State || d["exit_code"] != float64(c.want.ExitCode) || reason != c.want.Reason {
				t.Errorf("step_exited %v", d)
			}
			if got := steps(t, events(t, &session.Result{Dir: r.Dir()}))[0].logs["stderr"]; strings.TrimSpace(got) != c.stderr {
				t.Errorf("the step's stderr %q, want %q", got, c.stderr)
			}
			w.aw.failWrapAfter = nil
			if res, err := r.RunAfter(ctx, afterOf(sp, "exit 0")); err != nil || res.State != event.StateSucceeded || res.Step != 2 {
				t.Errorf("the next RunAfter: %+v, %v", res, err)
			}
		})
	}
}

// TestRunAfterEndsTheWindow pins the credentials of RunAfter after a step container and
// after an app container: the relay starts again with a new token, which After's launch
// gets, and its connections are not marked from then on. A second RunAfter starts it no
// more. A failed restart is the error, with the run's secrets masked. SetRunAPICheck is
// refused after a RunAfter.
func TestRunAfterEndsTheWindow(t *testing.T) {
	const secret = "a-run-secret-value"
	ctx := context.Background()
	w := newRunAfterWall(t)
	sp, r := openStepRun(t, w, secret)
	w.run = r
	step := func() {
		t.Helper()
		if _, err := r.RunStep(ctx, session.StepSpec{Name: "check", Command: []string{"true"}, Dir: sp.Dir}); err != nil {
			t.Fatal(err)
		}
		if !session.Marking(r) {
			t.Fatal("no window after a step container")
		}
	}
	after := func(restarts int) {
		t.Helper()
		if res, err := r.RunAfter(ctx, afterOf(sp, "exit 0")); err != nil || res.State != event.StateSucceeded {
			t.Fatalf("RunAfter: %+v, %v", res, err)
		}
		if session.Marking(r) || len(w.restarts) != restarts {
			t.Fatalf("marked %v, %d restarts; want unmarked and %d", session.Marking(r), len(w.restarts), restarts)
		}
		if restarts > 0 && w.aw.after.ProxyToken != w.restarts[restarts-1] {
			t.Error("After's launch does not have the relay's new token")
		}
	}
	after(0)
	if err := r.SetRunAPICheck(func(context.Context, session.RunAPIRequest) (*session.RunAPIRefusal, error) { return nil, nil }); err == nil || err.Error() != "Call SetRunAPICheck before RunAfter: the after step ran." {
		t.Errorf("SetRunAPICheck after RunAfter: %v", err)
	}
	step()
	after(1)
	after(1)
	step()
	w.mu.Lock()
	w.stepWall.restartErr = errors.New("docker start: told to fail with " + secret)
	w.mu.Unlock()
	before := len(stepOrder(events(t, &session.Result{Dir: r.Dir()})))
	if res, err := r.RunAfter(ctx, afterOf(sp, "exit 0")); res != nil || err == nil || err.Error() != "Run the after step again, or close the run: the relay did not start again after the steps.\ndocker start: told to fail with ***" {
		t.Errorf("RunAfter whose restart fails: %+v, %v", res, err)
	}
	if n := len(stepOrder(events(t, &session.Result{Dir: r.Dir()}))); n != before {
		t.Errorf("the failed restart wrote %d lines of the record", n-before)
	}
	w.mu.Lock()
	w.stepWall.restartErr = nil
	w.mu.Unlock()
	after(3)
}

// TestRunAfterClosesTheHostProxies pins the push, host and stack proxies across RunAfter:
// it closes the open ones before its container starts, and new ones open after it.
func TestRunAfterClosesTheHostProxies(t *testing.T) {
	ctx := context.Background()
	sp, g := specGateway(t, "FAKE_EXIT=0")
	withPush(g, true)
	w := newRunAfterWall(t)
	sp.Wall, sp.Image = w, "example.com/agent:1"
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	open := map[string]func() (session.HostProxy, error){"push": r.PushProxy, "host": r.HostProxy, "stack": r.StackProxy}
	addrs := map[string]string{}
	for name, start := range open {
		p, err := start()
		if err != nil {
			t.Fatal(err)
		}
		_, addrs[name] = hostParts(t, p)
	}
	// The command waits until the test has tried each address.
	taken := make(chan []string, 1)
	go func() {
		var got []string
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if _, err := os.Stat(filepath.Join(sp.Dir, "running")); err == nil {
				for name, addr := range addrs {
					if c, err := net.Dial("tcp", addr); err == nil {
						c.Close()
						got = append(got, name)
					}
				}
				break
			}
		}
		taken <- got
		os.WriteFile(filepath.Join(sp.Dir, "tried"), nil, 0o600)
	}()
	res, err := r.RunAfter(ctx, afterOf(sp, "touch running; while [ ! -e tried ]; do sleep 0.01; done"))
	if err != nil || res.State != event.StateSucceeded {
		t.Fatalf("RunAfter: %+v, %v", res, err)
	}
	if got := <-taken; len(got) > 0 {
		t.Errorf("the proxies %q take a connection while the command runs", got)
	}
	for name, start := range open {
		if _, err := start(); err != nil {
			t.Errorf("the %s proxy after RunAfter: %v", name, err)
		}
	}
}

// TestRunAfterRemovesTheSetupContainer pins a setup container that still runs: its wall
// step comes before the after step, and one that cannot be removed ends the after step
// failed with no container, and no session joins.
func TestRunAfterRemovesTheSetupContainer(t *testing.T) {
	ctx := context.Background()
	for _, removeErr := range []error{nil, errors.New("engine down")} {
		t.Run(fmt.Sprint(removeErr), func(t *testing.T) {
			w := newRunAfterWall(t)
			w.setupWall.removeErr = removeErr
			t.Setenv("XDG_STATE_HOME", t.TempDir())
			sp, r := openStepRun(t, w)
			if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands[:1]}); err != nil {
				t.Fatal(err)
			}
			res, err := r.RunAfter(ctx, afterOf(sp, "exit 0"))
			if err != nil {
				t.Fatal(err)
			}
			want, calls := event.StateSucceeded, []string{"remove setup", "wrap after", "unwrap after"}
			if removeErr != nil {
				want, calls = event.StateFailed, calls[:1]
			}
			if got := w.aw.calls(); res.State != want || !slices.Equal(got, calls) || r.ContainerKept() != (removeErr != nil) {
				t.Errorf("the result %+v, the calls %q, kept %v; want %s after %q", res, got, r.ContainerKept(), want, calls)
			}
			all := steps(t, events(t, &session.Result{Dir: r.Dir()}))
			if n := len(all); all[n-2].started["name"] != "remove the setup container" || all[n-1].started["kind"] != event.StepAfter {
				t.Errorf("the last steps %v, %v", all[n-2].started, all[n-1].started)
			}
			if _, err := r.Join(ctx, sp.SessionSpec); (err != nil) != (removeErr != nil) {
				t.Errorf("a join after it: %v", err)
			}
		})
	}
}

// TestRunAfterRefuses pins the refusals of RunAfter: an error, no container and nothing in
// the record.
func TestRunAfterRefuses(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name   string
		before func(t *testing.T, w *runAfterWall, sp runSpec, r *session.Run)
		spec   func(*session.AfterSpec)
		want   string
	}{
		{name: "a host step open", before: func(t *testing.T, _ *runAfterWall, _ runSpec, r *session.Run) {
			if _, err := r.StartStep(event.StepMerge, "merge main"); err != nil {
				t.Fatal(err)
			}
		}, want: "Exit step 1 before the step: one host step is open at a time."},
		{name: "a closed run", before: func(t *testing.T, _ *runAfterWall, _ runSpec, r *session.Run) {
			if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
				t.Fatal(err)
			}
		}, want: "Open another run to run a step: the run is closed."},
		{name: "the app up", before: func(t *testing.T, w *runAfterWall, _ runSpec, r *session.Run) {
			if _, err := r.StartApp(ctx, appSpec(t)); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { r.RemoveApp(ctx) })
		}, want: "Call RemoveApp before the after step: the app container runs without credentials."},
		{name: "an unprivileged setup up", before: func(t *testing.T, _ *runAfterWall, sp runSpec, r *session.Run) {
			if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands, Unprivileged: true}); err != nil {
				t.Fatal(err)
			}
		}, want: "Call RemoveSetup before the after step: the setup container runs with Unprivileged."},
		{name: "no command", spec: func(s *session.AfterSpec) { s.Command = nil }, want: "Give AfterSpec.Command a program: it is empty."},
		{name: "no exec", spec: func(s *session.AfterSpec) { s.Exec = nil }, want: `Set AfterSpec.Exec to the helper's exec, such as {wall.HelperPath, "exec"}: the after step runs through it.`},
		{name: "an empty program in Exec", spec: func(s *session.AfterSpec) { s.Exec = []string{""} }, want: "Exec's program is empty"},
		{name: "no timeout", spec: func(s *session.AfterSpec) { s.Timeout = 0 }, want: "Set AfterSpec.Timeout above zero: it is how long AfterSpec.Command may run."},
		{name: "a reserved exit", spec: func(s *session.AfterSpec) { s.ResultExit = 126 }, want: "Set AfterSpec.ResultExit from 1 to 255, but not 125, 126 or 127: 126 is not one.\nExec exits with 125, 126 and 127 when After cannot run."},
		{name: "a relative harness home", spec: func(s *session.AfterSpec) { s.HarnessHome = "home" }, want: "Set AfterSpec.HarnessHome to an absolute path: the harness home \"home\" is not an absolute path."},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newRunAfterWall(t)
			sp, r := openAppRunWith(t, w)
			if c.before != nil {
				c.before(t, w, sp, r)
			}
			spec := afterOf(sp, "exit 0")
			if c.spec != nil {
				c.spec(&spec)
			}
			before := len(stepOrder(events(t, &session.Result{Dir: r.Dir()})))
			if res, err := r.RunAfter(ctx, spec); res != nil || err == nil || err.Error() != c.want || slices.Contains(w.aw.calls(), "wrap after") {
				t.Errorf("RunAfter: %+v, %v, the calls %q; want %q", res, err, w.aw.calls(), c.want)
			}
			if n := len(stepOrder(events(t, &session.Result{Dir: r.Dir()}))); n != before {
				t.Errorf("the refusal wrote %d lines of the record", n-before)
			}
		})
	}
	t.Run("an ended context", func(t *testing.T) {
		w := newRunAfterWall(t)
		sp, r := openStepRun(t, w)
		ended, cancel := context.WithCancel(ctx)
		cancel()
		if res, err := r.RunAfter(ended, afterOf(sp, "exit 0")); res != nil || !errors.Is(err, context.Canceled) || len(w.aw.calls()) != 0 {
			t.Errorf("RunAfter: %+v, %v, the calls %q", res, err, w.aw.calls())
		}
	})
	t.Run("no wall", func(t *testing.T) {
		sp, _ := specGateway(t, "FAKE_EXIT=0")
		r, err := session.Open(ctx, opened(sp))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
		if res, err := r.RunAfter(ctx, afterOf(sp, "exit 0")); res != nil || err == nil || !strings.HasPrefix(err.Error(), "Open the run with a wall to run the after step") {
			t.Errorf("RunAfter: %+v, %v", res, err)
		}
	})
	t.Run("ForagerFiles and Written", func(t *testing.T) {
		w := newRunAfterWall(t)
		sp, r := openStepRun(t, w)
		spec := afterOf(sp, "exit 0")
		spec.ForagerFiles = []string{mkdirs(t, filepath.Join(sp.Dir, "config"))}
		_, err := r.RunAfter(ctx, spec)
		refusalOf(t, "mount_contains_forager_files", err)
		repo := t.TempDir()
		link := filepath.Join(repo, "wt")
		symlink(t, t.TempDir(), link)
		spec = afterOf(sp, "exit 0")
		spec.Dir, spec.Written = link, []string{repo}
		_, err = r.RunAfter(ctx, spec)
		throughLink(t, err, link, link, repo)
		if n := len(steps(t, events(t, &session.Result{Dir: r.Dir()}))); n != 0 || len(w.aw.calls()) != 0 {
			t.Errorf("%d steps, the calls %q; want none", n, w.aw.calls())
		}
	})
	t.Run("a wall that starts no After container", func(t *testing.T) {
		sp, r := openStepRun(t, newStepWall(t))
		if res, err := r.RunAfter(ctx, afterOf(sp, "exit 0")); res != nil || err == nil || !strings.HasPrefix(err.Error(), "Use a wall that is a wall.AfterWrapper for RunAfter.\n") {
			t.Errorf("RunAfter: %+v, %v", res, err)
		}
	})
}

// pullingAfterWall is a runAfterWall that fetches a run's image by reference.
type pullingAfterWall struct{ *runAfterWall }

func (w pullingAfterWall) Prepare(ctx context.Context, req wall.Request) (wall.Enclosure, error) {
	w.openWall.Prepare(ctx, req)
	return w, nil
}

func (pullingAfterWall) Pull(context.Context, wall.Request, []byte, []string, func(context.Context) (string, error)) error {
	return nil
}

// TestRunAfterOfAnImageByReferenceWorksAtWorkspace pins RunAfter in a run whose image is
// a reference: the workspace's bind alone, shown at /workspace, with the working folder
// and a path of the command's written there. The run's entry among the walled runs lists
// that bind and not another mount of the spec.
func TestRunAfterOfAnImageByReferenceWorksAtWorkspace(t *testing.T) {
	ctx := context.Background()
	sp, g := specGateway(t, "FAKE_EXIT=0")
	byReference(g)
	w := pullingAfterWall{newRunAfterWall(t)}
	// No /workspace is on this machine: the launch is read, not started.
	w.aw.failWrapAfter = errors.New("told to fail")
	sp.Wall, sp.Image, sp.ImagesAllow, sp.RunID = w, "example.com/agent:1", []string{"registry.example/"}, event.NewRunID()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	if err := r.FetchImage(ctx); err != nil {
		t.Fatal(err)
	}
	other, sub := t.TempDir(), mkdirs(t, filepath.Join(sp.Dir, "app"))
	spec := afterOf(sp, "test -f "+filepath.Join(sub, "go.mod"))
	spec.Dir, spec.Mounts = sub, []wall.Mount{{Path: sp.Dir}, {Path: other}}
	if _, err := r.RunAfter(ctx, spec); err != nil {
		t.Fatal(err)
	}
	l := w.aw.after
	if l.Dir != "/workspace/app" || !slices.Equal(l.Mounts, []wall.Mount{{Path: sp.Dir, Target: "/workspace"}}) || l.Args[len(l.Args)-1] != "test -f /workspace/app/go.mod" {
		t.Errorf("After's launch works in %q with %v and %q", l.Dir, l.Mounts, l.Args)
	}
	entry, err := os.ReadFile(filepath.Join(registry(t), sp.RunID))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(entry), sp.Dir) || strings.Contains(string(entry), other) {
		t.Errorf("the run's entry; want %s and not %s:\n%s", sp.Dir, other, entry)
	}
}

// TestRunAfterWritesNoPathOfTheMachine pins RunAfter behind a separate gateway: a failure
// line has <home> in the record and the harness home's path on the terminal, and / is
// refused as the harness home.
func TestRunAfterWritesNoPathOfTheMachine(t *testing.T) {
	ctx := context.Background()
	sp, _, _ := remoteSpec(t, 0)
	w := newRunAfterWall(t)
	sp.Wall, sp.Image, sp.Runtime, sp.RuntimeInstall = w, "example.com/agent:1", nil, nil
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	spec := afterOf(sp, "exit 0")
	spec.HarnessHome = "/"
	if _, err := r.RunAfter(ctx, spec); err == nil || !strings.HasPrefix(err.Error(), "Set the harness home to a directory below /.\n") {
		t.Errorf("the home /: %v", err)
	}
	home := t.TempDir()
	w.aw.failWrapAfter = errors.New("no " + home + "/skills")
	var errs bytes.Buffer
	spec.HarnessHome, spec.Stderr = home, &errs
	if _, err := r.RunAfter(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if got := steps(t, events(t, &session.Result{Dir: r.Dir()}))[0].logs["stderr"]; !strings.Contains(got, "no <home>/skills") || !strings.Contains(errs.String(), home) {
		t.Errorf("the record %q, the terminal %q", got, errs.String())
	}
}

// openAppRunWith is openAppRun with w as the run's wall.
func openAppRunWith(t *testing.T, w *runAfterWall) (runSpec, *session.Run) {
	t.Helper()
	sp, g := specGateway(t, "FAKE_EXIT=0")
	hasRunAPI(g)
	sp.Wall, sp.Image, sp.Images = w, "with-docker", images
	sp.RunID = event.NewRunID()
	r, err := session.Open(context.Background(), opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(context.Background(), session.Outcome{State: event.StateSucceeded}) })
	w.run = r
	return sp, r
}

// longAfter runs RunAfter with a command of 30 seconds in the background, waits until the
// command runs, and returns the channel of its result.
func longAfter(t *testing.T, ctx context.Context, sp runSpec, r *session.Run) <-chan *session.AfterResult {
	t.Helper()
	got := make(chan *session.AfterResult, 1)
	go func() {
		spec := afterOf(sp, "touch after-started; sleep 30; touch after-ended")
		spec.Timeout = time.Minute
		res, err := r.RunAfter(ctx, spec)
		if err != nil {
			t.Errorf("RunAfter: %v", err)
		}
		got <- res
	}()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(filepath.Join(sp.Dir, "after-started")); err == nil {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatal("the command did not start")
		}
	}
}

// TestRunAfterIsStopped pins the three stops of RunAfter while its command runs: Close,
// which waits for it, the end of its context, and the run's end at the gateway. Each
// removes the container at once and ends the step cancelled with -1 in the result; the
// run takes a join after a context's end alone, and no RunAfter after the gateway's end.
func TestRunAfterIsStopped(t *testing.T) {
	cancelled := session.AfterResult{Step: 1, State: event.StateCancelled, ExitCode: -1}
	check := func(t *testing.T, w *runAfterWall, got <-chan *session.AfterResult, begin time.Time) {
		t.Helper()
		res := <-got
		if res == nil || *res != cancelled {
			t.Errorf("the result %+v, want %+v", res, cancelled)
		}
		if took := time.Since(begin); took > 10*time.Second {
			t.Errorf("the stop took %s", took)
		}
		if !slices.Contains(w.aw.calls(), "unwrap after") {
			t.Errorf("the wall's calls %q; want the container's removal", w.aw.calls())
		}
	}
	ctx := context.Background()
	t.Run("Close", func(t *testing.T) {
		w := newRunAfterWall(t)
		sp, r := openStepRun(t, w)
		got := longAfter(t, ctx, sp, r)
		begin := time.Now()
		if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
			t.Fatal(err)
		}
		check(t, w, got, begin)
		if d := stepExited(t, r, 1); d["state"] != event.StateCancelled {
			t.Errorf("step_exited %v", d)
		}
	})
	t.Run("the context", func(t *testing.T) {
		w := newRunAfterWall(t)
		sp, r := openStepRun(t, w)
		stopped, cancel := context.WithCancel(ctx)
		defer cancel()
		got := longAfter(t, stopped, sp, r)
		begin := time.Now()
		cancel()
		check(t, w, got, begin)
		if res, err := r.Join(ctx, sp.SessionSpec); err != nil || res.ExitCode != 0 {
			t.Errorf("a join after it: %+v, %v", res, err)
		}
	})
	t.Run("the gateway", func(t *testing.T) {
		sp, g, _ := remoteSpec(t, 0)
		w := newRunAfterWall(t)
		sp.Wall, sp.Image, sp.Runtime, sp.RuntimeInstall = w, "example.com/agent:1", nil, nil
		g.SetInterval(1)
		g.OnBatch(func([]map[string]any) linktest.Reply {
			if _, err := os.Stat(filepath.Join(sp.Dir, "after-started")); err != nil {
				return linktest.Reply{Status: 200}
			}
			return *gone("stopped", "cancelled", "no_longer_needed")
		})
		r, err := session.Open(ctx, opened(sp))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
		check(t, w, longAfter(t, ctx, sp, r), time.Now())
		var refused *session.Refusal
		if res, err := r.RunAfter(ctx, afterOf(sp, "exit 0")); res != nil || !errors.As(err, &refused) || refused.Code != "stopped" {
			t.Errorf("RunAfter after the run's end: %+v, %v; want the refusal stopped", res, err)
		}
	})
}

// TestRunAfterRemovesAContainerThatAppearsAfterTheStop pins a stop that comes after the
// launch started and before its container exists: the first removal finds no container,
// a later one ends the command, and the step ends cancelled with -1.
func TestRunAfterRemovesAContainerThatAppearsAfterTheStop(t *testing.T) {
	w := newRunAfterWall(t)
	sp, r := openStepRun(t, w)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.late = cancel
	spec := afterOf(sp, "sleep 30; touch after-ended")
	spec.Timeout = time.Minute
	res, err := r.RunAfter(ctx, spec)
	if want := (session.AfterResult{Step: 1, State: event.StateCancelled, ExitCode: -1}); err != nil || *res != want {
		t.Errorf("RunAfter: %+v, %v; want %+v", res, err, want)
	}
	if _, err := os.Stat(filepath.Join(sp.Dir, "after-ended")); err == nil {
		t.Error("the command ran to its end")
	}
}

// TestRunAfterOfAnEndedRunIsItsRefusal pins a run that the gateway ended after a step
// container: RunAfter returns the refusal with the end's code and does not start the
// relay again.
func TestRunAfterOfAnEndedRunIsItsRefusal(t *testing.T) {
	ctx := context.Background()
	sp, g, _ := remoteSpec(t, 0)
	w := newRunAfterWall(t)
	sp.Wall, sp.Image, sp.Runtime, sp.RuntimeInstall = w, "example.com/agent:1", nil, nil
	g.SetInterval(1)
	var stop atomic.Bool
	g.OnBatch(func([]map[string]any) linktest.Reply {
		if !stop.Load() {
			return linktest.Reply{Status: 200}
		}
		return *gone("stopped", "cancelled", "no_longer_needed")
	})
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	if _, err := r.RunStep(ctx, session.StepSpec{Name: "check", Command: []string{"true"}, Dir: sp.Dir}); err != nil {
		t.Fatal(err)
	}
	stop.Store(true)
	for deadline := time.Now().Add(20 * time.Second); !session.Ended(r); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the gateway did not end the run")
		}
	}
	res, err := r.RunAfter(ctx, afterOf(sp, "exit 0"))
	if res != nil {
		t.Errorf("the result %+v", res)
	}
	refusalOf(t, "stopped", err)
	if len(w.restarts) != 0 {
		t.Errorf("the relay started again %d times", len(w.restarts))
	}
}

// TestAKeptRunAfterContainerStopsTheRun pins a container of RunAfter that could not be
// removed: the step keeps the command's outcome, ContainerKept is true, and the run takes
// no join, no RunAfter and no push proxy.
func TestAKeptRunAfterContainerStopsTheRun(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	ctx := context.Background()
	w := newRunAfterWall(t)
	w.failUnwrapAfter = errors.New("docker rm: told to fail")
	sp, r := openStepRun(t, w)
	if res, err := r.RunAfter(ctx, afterOf(sp, "exit 0")); err != nil || res.State != event.StateSucceeded || !r.ContainerKept() {
		t.Fatalf("RunAfter: %+v, %v, kept %v", res, err, r.ContainerKept())
	}
	if _, err := r.Join(ctx, sp.SessionSpec); !errors.Is(err, wall.ErrContainerKept) {
		t.Errorf("a join: %v", err)
	}
	if _, err := r.RunAfter(ctx, afterOf(sp, "exit 0")); !errors.Is(err, wall.ErrContainerKept) {
		t.Errorf("RunAfter again: %v", err)
	}
	if _, err := r.HostProxy(); !errors.Is(err, wall.ErrContainerKept) {
		t.Errorf("HostProxy: %v", err)
	}
}

// TestRunAfterMasksAHiddenHarness pins the lines of RunAfter in a run whose harness is
// hidden: the record and the terminal have [harness text: <path>] in place of its text.
func TestRunAfterMasksAHiddenHarness(t *testing.T) {
	w := newRunAfterWall(t)
	sp, r := openHarnessStepRun(t, w, true)
	home := harnessHome(t)
	spec := afterOf(sp, `cat "`+home+`/skills/implement/SKILL.md"; echo the step ends`)
	var out bytes.Buffer
	spec.HarnessHome, spec.Stdout = home, &out
	if res, err := r.RunAfter(context.Background(), spec); err != nil || res.State != event.StateSucceeded {
		t.Fatalf("RunAfter: %+v, %v", res, err)
	}
	record := steps(t, events(t, &session.Result{Dir: r.Dir()}))[0].logs["stdout"]
	for name, text := range map[string]string{"the record": record, "the terminal": out.String()} {
		if slices.ContainsFunc(harnessLines, func(l string) bool { return strings.Contains(text, l) }) || !strings.Contains(text, implementPut) || !strings.Contains(text, "the step ends\n") {
			t.Errorf("%s: %q", name, text)
		}
	}
}

// TestRunAfterFailsOnAPlaceThatChanged pins the second check of the places, after the
// setup container's removal: a workspace that the setup container's end replaced with a
// link ends the step failed, and no container starts.
func TestRunAfterFailsOnAPlaceThatChanged(t *testing.T) {
	ctx := context.Background()
	w := newRunAfterWall(t)
	sp, r := openStepRun(t, w)
	dir := filepath.Join(sp.Dir, "clone")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands[:1]}); err != nil {
		t.Fatal(err)
	}
	w.onRemoveSetup = func() {
		os.Rename(dir, dir+"-moved")
		os.Symlink(t.TempDir(), dir)
	}
	spec := afterOf(sp, "exit 0")
	spec.Dir = dir
	res, err := r.RunAfter(ctx, spec)
	if err != nil || res.State != event.StateFailed || res.ExitCode != -1 || slices.Contains(w.aw.calls(), "wrap after") {
		t.Fatalf("RunAfter: %+v, %v, the calls %q", res, err, w.aw.calls())
	}
	all := steps(t, events(t, &session.Result{Dir: r.Dir()}))
	if got := all[len(all)-1].logs["stderr"]; !strings.Contains(got, "After did not run: the second check of its places") {
		t.Errorf("the step's line %q", got)
	}
}
