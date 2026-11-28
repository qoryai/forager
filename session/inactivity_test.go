package session_test

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/session/internal/socket"
	"github.com/qoryai/forager/session/runtimes"
)

// inactivity is the limit of these tests: six times the 100 ms between two signs of
// progress in the scripts that make progress, which run for 1.2 s.
const inactivity = 600 * time.Millisecond

// progressLoop is a shell loop that runs step 12 times, 100 ms apart.
func progressLoop(step string) string {
	return `i=0; while [ $i -lt 12 ]; do ` + step + `; sleep 0.1; i=$((i+1)); done`
}

// TestSilenceStopsTheRuntimeAtTheInactivityLimit pins a runtime with no progress for
// SessionSpec.Inactivity: the session stops it as at the time limit, Result.Inactive is
// true, TimedOut and Cancelled are false, and the runtime's exit decides
// dev.qory.session.exited, with no reason: failed for one the stop killed, succeeded for
// one that exits 0 at the stop.
func TestSilenceStopsTheRuntimeAtTheInactivityLimit(t *testing.T) {
	for name, c := range map[string]struct{ script, state string }{
		"killed by the stop": {"sleep 30", "failed"},
		"exit 0 at the stop": {`trap 'exit 0' TERM; while :; do sleep 0.05; done`, "succeeded"},
	} {
		t.Run(name, func(t *testing.T) {
			sp := shellSpec(t, c.script)
			sp.Inactivity = 300 * time.Millisecond
			res, err := run(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			if !res.Inactive || res.TimedOut || res.Cancelled || res.RunClosed || res.State != c.state || res.Reason != "" {
				t.Errorf("result %+v", res)
			}
			if state, reason, _ := endedWith(t, res); state != c.state || reason != "" {
				t.Errorf("session.exited %s %q", state, reason)
			}
		})
	}
}

// TestNoInactivityLimitNeverStops pins SessionSpec.Inactivity 0: a runtime silent for
// 1 s exits by itself.
func TestNoInactivityLimitNeverStops(t *testing.T) {
	sp := shellSpec(t, "sleep 1")
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if res.Inactive || res.State != "succeeded" {
		t.Errorf("result %+v", res)
	}
}

// TestTheTimeLimitWinsOverTheInactivityLimit pins a time limit that falls before the
// inactivity limit: TimedOut, not Inactive.
func TestTheTimeLimitWinsOverTheInactivityLimit(t *testing.T) {
	sp := shellSpec(t, "sleep 30")
	sp.Timeout, sp.Inactivity = 300*time.Millisecond, 5*time.Second
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut || res.Inactive || res.Reason != "timeout" {
		t.Errorf("result %+v", res)
	}
}

// TestANegativeInactivityIsRefused pins a negative SessionSpec.Inactivity: Join
// returns an error before the runtime starts.
func TestANegativeInactivityIsRefused(t *testing.T) {
	sp := shellSpec(t, "exit 0")
	sp.Inactivity = -time.Second
	if _, err := run(context.Background(), sp); err == nil || !strings.Contains(err.Error(), "inactivity") {
		t.Errorf("Run returned %v", err)
	}
}

// TestProgressResetsTheInactivityLimit pins each sign of progress: output, a record on
// the run socket, the main transcript's growth and a subagent transcript's growth each
// keep a runtime that makes progress every 100 ms for 1.2 s running past a limit of
// 600 ms, to its exit 0.
func TestProgressResetsTheInactivityLimit(t *testing.T) {
	// The hook case prints lines until the sender of the hooks has started, which may
	// take longer than the limit, then makes progress with hooks alone for 1.2 s. Its
	// runtime has no transcript. The shell stops the sender, which may stay after its
	// last hook.
	hooks := shellSpec(t, `FAKE_HOOK_TICKS=hooks-started `+shellQuote(os.Args[0])+` >/dev/null 2>&1 & `+
		`while [ ! -f hooks-started ]; do echo waiting; sleep 0.05; done; sleep 1.3; kill $! 2>/dev/null; exit 0`)
	hooks.Runtime, hooks.RuntimeInstall = nil, nil
	const start = `echo '{"type":"start","session_id":"` + resumeID + `","source":"startup"}'; `
	for name, sp := range map[string]runSpec{
		"output": shellSpec(t, progressLoop("echo tick")),
		"a hook": hooks,
		"the main transcript": transcriptSpec(t, start+`f="$HOME/.resumer/$SLUG/`+resumeID+`.jsonl"; mkdir -p "${f%/*}"; `+
			progressLoop(`echo '{"line":1}' >> "$f"`)),
		"a subagent transcript": transcriptSpec(t, start+`f="$HOME/.resumer/$SLUG/`+resumeID+`/subagents/agent-a1.jsonl"; mkdir -p "${f%/*}"; `+
			progressLoop(`echo '{"line":1}' >> "$f"`)),
	} {
		t.Run(name, func(t *testing.T) {
			sp.Inactivity = inactivity
			res, err := run(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			if res.Inactive || res.State != "succeeded" || res.ExitCode != 0 {
				t.Errorf("result %+v", res)
			}
		})
	}
}

// TestASilentTranscriptRuntimeIsStopped pins the control of the transcript cases: the
// same runtime with a transcript that does not grow is stopped at the limit.
func TestASilentTranscriptRuntimeIsStopped(t *testing.T) {
	sp := transcriptSpec(t, `echo '{"type":"start","session_id":"`+resumeID+`","source":"startup"}'; sleep 1.2`)
	sp.Inactivity = inactivity
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Inactive || res.State != "failed" {
		t.Errorf("result %+v", res)
	}
}

// resumeID is the session id of the transcript cases.
const resumeID = "0b5f4c1e-2d3a-4b6c-8d7e-9f0a1b2c3d4e"

// transcriptSpec is a session of the resumer runtime, whose transcript lies under
// ~/.resumer/, running script with a home no other session has, read every 50 ms.
func transcriptSpec(t *testing.T, script string) runSpec {
	t.Helper()
	sp := spec(t)
	rt, err := runtimes.Described("resumer.yaml", []byte(resumer), nil)
	if err != nil {
		t.Fatal(err)
	}
	sp.Runtime, sp.Forwarder, sp.RuntimeInstall = rt, nil, nil
	sp.Command, sp.Args = installedShell, []string{"-c", script}
	sp.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "SLUG=" + cwdSlugOf(sp.Dir)}
	session.SetTranscriptPoll(&sp.SessionSpec, 50*time.Millisecond)
	return sp
}

// shellQuote is s in single quotes for a shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// fakeHookTicks sends a record of the hooks source to the run socket 12 times, 100 ms
// apart, each over a new connection, as a runtime's hook does on each event. It
// creates the file FAKE_HOOK_TICKS after the first.
func fakeHookTicks() int {
	rec := runtimes.Record{Source: runtimes.SourceHooks, Record: map[string]any{"hook_event_name": "Notification"}}
	for i := range 12 {
		if err := socket.Send(context.Background(), os.Getenv(session.EnvSocket), []runtimes.Record{rec}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 82
		}
		if i == 0 {
			if err := os.WriteFile(os.Getenv("FAKE_HOOK_TICKS"), nil, 0o644); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 83
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return 0
}

// TestDurationIsTheSessionsDuration pins Result.Duration: the duration_ms of the
// session's dev.qory.session.exited, on a session that ends by itself and on one the
// inactivity limit stopped.
func TestDurationIsTheSessionsDuration(t *testing.T) {
	for name, c := range map[string]struct {
		script     string
		inactivity time.Duration
	}{
		"an exit":        {"sleep 0.3", 0},
		"the inactivity": {"sleep 30", 300 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			sp := shellSpec(t, c.script)
			sp.Inactivity = c.inactivity
			res, err := run(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			exited := ofType(events(t, res), "dev.qory.session.exited")
			if len(exited) != 1 {
				t.Fatalf("session.exited %v", exited)
			}
			if ms := data(exited[0])["duration_ms"]; res.Duration < 300*time.Millisecond || ms != float64(res.Duration.Milliseconds()) {
				t.Errorf("Duration %v, duration_ms %v", res.Duration, ms)
			}
		})
	}
}
