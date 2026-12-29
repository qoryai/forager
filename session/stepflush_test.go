package session_test

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/internal/linktest"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// accepted is the events of the batches that a fake gateway answered 200, as a gateway
// has them in its events.jsonl.
type accepted struct {
	mu  sync.Mutex
	evs []map[string]any
}

func (a *accepted) add(evs []map[string]any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.evs = append(a.evs, evs...)
}

// step returns the lines of step n and the state of its step_exited, "" without one.
func (a *accepted) step(n int) (lines []string, state string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range ofType(a.evs, event.StepExited) {
		if d := data(e); d["step"] == float64(n) {
			state, _ = d["state"].(string)
		}
	}
	return streamsOf(a.evs, n), state
}

// TestAStepReturnsOnceTheGatewayHasItsEvents pins the end of RunAfter and RunStep with a
// gateway that takes each batch 300 ms late: right after the return, for every end of the
// step, the gateway has the step's lines and its step_exited.
func TestAStepReturnsOnceTheGatewayHasItsEvents(t *testing.T) {
	printed := []string{"stdout printed"}
	after := func(line string, timeout time.Duration) func(context.Context, runSpec, *session.Run) (int, error) {
		return func(ctx context.Context, sp runSpec, r *session.Run) (int, error) {
			spec := afterOf(sp, line)
			spec.Timeout = timeout
			res, err := r.RunAfter(ctx, spec)
			if err != nil {
				return 0, err
			}
			return res.Step, nil
		}
	}
	for _, c := range []struct {
		name string
		// stop ends the caller's context as After's container is about to start.
		stop  bool
		run   func(context.Context, runSpec, *session.Run) (int, error)
		lines []string
		state string
	}{
		{"RunAfter", false, after("echo printed", 10*time.Second), printed, event.StateSucceeded},
		{"RunAfter failed", false, after("echo printed; exit 5", 10*time.Second), printed, event.StateFailed},
		{"RunAfter at its time limit", false, after("echo printed; sleep 30", time.Second), printed, event.StateCancelled},
		{"RunAfter whose context ended", true, after("sleep 30", time.Minute), nil, event.StateCancelled},
		{"RunStep", false, func(ctx context.Context, sp runSpec, r *session.Run) (int, error) {
			res, err := r.RunStep(ctx, session.StepSpec{Name: "check", Command: []string{"echo", "printed"}, Dir: sp.Dir})
			if err != nil {
				return 0, err
			}
			return res.Step, nil
		}, printed, event.StateSucceeded},
	} {
		t.Run(c.name, func(t *testing.T) {
			sp, g := specGateway(t, "FAKE_EXIT=0")
			hasRunAPI(g)
			w := newRunAfterWall(t)
			sp.Wall, sp.Image, sp.RunID = w, "example.com/agent:1", event.NewRunID()
			var got accepted
			g.OnBatch(func(evs []map[string]any) linktest.Reply {
				time.Sleep(300 * time.Millisecond)
				got.add(evs)
				return linktest.Reply{Status: 200}
			})
			r, err := session.Open(context.Background(), opened(sp))
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close(context.Background(), session.Outcome{State: event.StateSucceeded})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if c.stop {
				w.late = cancel
			}
			n, err := c.run(ctx, sp, r)
			if err != nil {
				t.Fatal(err)
			}
			if lines, state := got.step(n); !slices.Equal(lines, c.lines) || state != c.state {
				t.Errorf("at the return the gateway has the lines %q and the end %q of step %d; want %q and %q", lines, state, n, c.lines, c.state)
			}
		})
	}
}

// TestAStepReturnsWithoutTheGatewaysAnswer pins the end of RunAfter and RunStep with a
// separate gateway that stops answering: each returns the step's result after the wait,
// with a report line. The next join's request is sent once the gateway took the events.
func TestAStepReturnsWithoutTheGatewaysAnswer(t *testing.T) {
	const wait = 300 * time.Millisecond
	old := session.SetCloseWait(wait)
	t.Cleanup(func() { session.SetCloseWait(old) })
	t.Cleanup(session.SetJoinRetry(10*time.Second, 100*time.Millisecond, 200*time.Millisecond, 400*time.Millisecond))
	ctx := context.Background()
	sp, g, reports := remoteSpec(t, 0)
	w := newRunAfterWall(t)
	w.exit = wall.StepExit{Started: true, ExitCode: 3}
	sp.Wall, sp.Image, sp.Runtime, sp.RuntimeInstall = w, "example.com/agent:1", nil, nil
	var got accepted
	var mu sync.Mutex
	away, atJoin := true, ""
	g.OnBatch(func(evs []map[string]any) linktest.Reply {
		mu.Lock()
		defer mu.Unlock()
		if away {
			return linktest.Reply{Drop: true}
		}
		got.add(evs)
		return linktest.Reply{Status: 200}
	})
	g.OnJoin(func(linktest.Join) linktest.Reply {
		_, state := got.step(2)
		mu.Lock()
		defer mu.Unlock()
		atJoin = state
		return linktest.Reply{Status: 200, Body: map[string]any{"version": 1, "session": 1}}
	})
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	returned := func(what string, begin time.Time) {
		t.Helper()
		if took := time.Since(begin); took < wait || took > 10*time.Second {
			t.Errorf("%s returned after %s; want the wait of %s", what, took, wait)
		}
	}
	begin := time.Now()
	after, err := r.RunAfter(ctx, afterOf(sp, "exit 5"))
	if want := (session.AfterResult{Step: 1, State: event.StateFailed, ExitCode: 5}); err != nil || *after != want {
		t.Fatalf("RunAfter: %+v, %v; want %+v", after, err, want)
	}
	returned("RunAfter", begin)
	begin = time.Now()
	step, err := r.RunStep(ctx, session.StepSpec{Name: "check", Command: []string{"echo", "printed"}, Dir: sp.Dir})
	if err != nil || step.Step != 2 || step.ExitCode != 3 {
		t.Fatalf("RunStep: %+v, %v; want step 2 with exit status 3", step, err)
	}
	returned("RunStep", begin)
	for _, n := range []string{"1", "2"} {
		if want := "the gateway did not accept step " + n + "'s last events within 300ms; its record may not have them yet"; !slices.Contains(reports(), want) {
			t.Errorf("the reports %q; want %q", strings.Join(reports(), "\n"), want)
		}
	}
	back := time.AfterFunc(500*time.Millisecond, func() { mu.Lock(); away = false; mu.Unlock() })
	defer back.Stop()
	if res, err := r.Join(ctx, sp.SessionSpec); err != nil || res.Session != 1 {
		t.Fatalf("the join after the steps: %+v, %v", res, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if atJoin != event.StateFailed {
		t.Errorf("at the join request the gateway had the end %q of step 2, want %q", atJoin, event.StateFailed)
	}
}
