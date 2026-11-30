package session_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/internal/linktest"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/session/internal/socket"
	"github.com/qoryai/forager/session/runtimes"
	"github.com/qoryai/forager/wall"
)

// inactivity is the limit of these tests: six times the 100 ms between two signs of
// progress in the scripts that make progress, which run for 1.2 s.
const inactivity = 600 * time.Millisecond

// progressLoop is a shell loop that runs step 12 times, 100 ms apart.
func progressLoop(step string) string {
	return `i=0; while [ $i -lt 12 ]; do ` + step + `; sleep 0.1; i=$((i+1)); done`
}

// heldClock sets the clock of sp's inactivity limit: it stands still until the file
// ready exists in sp.Dir, then is an hour on. The limit passes only once the runtime
// created the file, at the next check of the limit, so a runtime that sets a trap first
// has it before the stop.
func heldClock(sp *runSpec) {
	base, ready := time.Now(), filepath.Join(sp.Dir, "ready")
	session.SetIdleClock(&sp.SessionSpec, func() time.Time {
		if _, err := os.Stat(ready); err == nil {
			return base.Add(time.Hour)
		}
		return base
	})
}

// onFile calls f once the file exists, or never when the test ends first.
func onFile(t *testing.T, file string, f func()) {
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			if _, err := os.Stat(file); err == nil {
				f()
				return
			}
			select {
			case <-done:
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()
}

// TestSilenceStopsTheRuntimeAtTheInactivityLimit pins a runtime with no progress for
// SessionSpec.Inactivity: the session stops it as at the time limit, Result.Inactive is
// true, TimedOut and Cancelled are false, and the runtime's exit decides
// dev.qory.session.exited, with no reason: failed for one the stop killed, succeeded for
// one that exits 0 at the stop. As at the time limit, the session writes no heartbeat
// to post before the exit. The limit passes only once the runtime is ready
// ([heldClock]), its trap set.
func TestSilenceStopsTheRuntimeAtTheInactivityLimit(t *testing.T) {
	for name, c := range map[string]struct{ script, state string }{
		"killed by the stop": {"touch ready; sleep 30", "failed"},
		"exit 0 at the stop": {`trap 'exit 0' TERM; touch ready; while :; do sleep 0.05; done`, "succeeded"},
	} {
		t.Run(name, func(t *testing.T) {
			sp := shellSpec(t, c.script)
			sp.Inactivity = 300 * time.Millisecond
			heldClock(&sp)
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
			if beats := ofType(events(t, res), event.RunHeartbeat); len(beats) != 0 {
				t.Errorf("heartbeats %v", beats)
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

// TestProgressResetsTheInactivityLimit pins each sign of progress: output, a part of a
// line included, a record on the run socket, the main transcript's growth and a
// subagent transcript's growth, under another working directory's slug too, as after a
// resume, each keep a runtime that makes progress every 100 ms for 1.2 s running past
// a limit of 600 ms, to its exit 0.
func TestProgressResetsTheInactivityLimit(t *testing.T) {
	// The hook case prints lines until the sender of the hooks has started, which may
	// take longer than the limit, then makes progress with hooks alone for 1.2 s. Its
	// runtime has no transcript. GORACE keeps a sender built with the race detector
	// from sleeping 1 s before it exits, which would be 1 s with no progress.
	hooks := shellSpec(t, `GORACE=atexit_sleep_ms=0 FAKE_HOOK_TICKS=hooks-started `+shellQuote(os.Args[0])+` & `+
		`while [ ! -f hooks-started ]; do echo waiting; sleep 0.05; done; wait $!`)
	hooks.Runtime, hooks.RuntimeInstall = nil, nil
	// The main transcript became shorter once, which ends the session's reads of it; its
	// growth after that still counts.
	shorter := resumerStart + `f="$HOME/.resumer/$SLUG/` + resumeID + `.jsonl"; mkdir -p "${f%/*}"; ` +
		`echo '{"line":1}' >> "$f"; echo '{"line":2}' >> "$f"; sleep 0.2; echo '{}' > "$f"; ` +
		progressLoop(`echo '{"line":1}' >> "$f"`)
	for name, sp := range map[string]runSpec{
		"output":                               shellSpec(t, progressLoop("echo tick")),
		"output with no newline":               shellSpec(t, progressLoop("printf .")),
		"output on stderr":                     shellSpec(t, progressLoop("printf . >&2")),
		"a hook":                               hooks,
		"the main transcript":                  transcriptSpec(t, mainGrows),
		"the main transcript after its reads":  transcriptSpec(t, shorter),
		"a subagent transcript":                transcriptSpec(t, subagentGrows),
		"a subagent transcript of another dir": transcriptSpec(t, strings.ReplaceAll(subagentGrows, "$SLUG", "-another-dir")),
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
	sp := transcriptSpec(t, resumerStart+`sleep 1.2`)
	sp.Inactivity = inactivity
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Inactive || res.State != "failed" {
		t.Errorf("result %+v", res)
	}
}

// TestAWalledSubagentTranscriptResetsTheInactivityLimit pins a walled run: the growth of
// a subagent's transcript in the session's transcript directory, every 100 ms for 3 s,
// keeps the runtime running past a limit of 1.5 s, to its exit 0. The launch starts
// through the test binary as the helper's exec, which may take over a second to start
// when it is built with the race detector; GORACE keeps it from sleeping 1 s before it
// exits.
func TestAWalledSubagentTranscriptResetsTheInactivityLimit(t *testing.T) {
	t.Setenv("QORY_TEST_HOST_ONLY", "1")
	t.Setenv("GORACE", "atexit_sleep_ms=0")
	sp := transcriptSpec(t, strings.Replace(subagentGrows, "-lt 12", "-lt 30", 1))
	sp.Wall, sp.Image, sp.Mounts = &transcriptWall{home: homeOf(sp)}, "example.com/agent:1", []wall.Mount{{Path: sp.Dir}}
	sp.Inactivity = 1500 * time.Millisecond
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if res.Inactive || res.State != "succeeded" || res.ExitCode != 0 {
		t.Errorf("result %+v", res)
	}
}

// TestTheInactivityLimitIsNoCancel pins the inactivity limit: Inactive, never Cancelled,
// also when the context ends after the limit, while the runtime has its grace to leave.
// The runtime's trap writes the file termed at the stop, and the context ends then.
func TestTheInactivityLimitIsNoCancel(t *testing.T) {
	sp := shellSpec(t, `trap 'touch termed' TERM; touch ready; while :; do sleep 0.05; done`)
	sp.Inactivity, sp.StopGrace = 300*time.Millisecond, 3*time.Second
	heldClock(&sp)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	onFile(t, filepath.Join(sp.Dir, "termed"), cancel)
	res, err := run(ctx, sp)
	if err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("the context did not end during the run")
	}
	if !res.Inactive || res.Cancelled || res.TimedOut || res.Signal != "SIGKILL" {
		t.Errorf("a context that ended within the limit's grace: %+v", res)
	}
}

// TestASharedSubagentPathCountsOnlyNewFiles pins a resume.subagent_path without
// {session_id}, without a wall: a matching file that existed before the runtime's
// start, such as another session's, does not count when it grows, and a new one does.
func TestASharedSubagentPathCountsOnlyNewFiles(t *testing.T) {
	grow := func(name string) string {
		return resumerStart + `f="$HOME/.resumer/$SLUG/` + name + `"; ` + progressLoop(`echo '{"line":1}' >> "$f"`)
	}
	for name, c := range map[string]struct {
		file     string
		inactive bool
	}{
		"a file from before the start": {"child-old.jsonl", true},
		"a new file":                   {"child-new.jsonl", false},
	} {
		t.Run(name, func(t *testing.T) {
			sp := describedSpec(t, sharedResumer, grow(c.file))
			old := filepath.Join(homeOf(sp), ".resumer", cwdSlugOf(sp.Dir), "child-old.jsonl")
			if err := os.MkdirAll(filepath.Dir(old), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(old, []byte("{}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			sp.Inactivity = inactivity
			res, err := run(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			if res.Inactive != c.inactive {
				t.Errorf("result %+v, want Inactive %v", res, c.inactive)
			}
		})
	}
}

// resumeID is the session id of the transcript cases.
const resumeID = "0b5f4c1e-2d3a-4b6c-8d7e-9f0a1b2c3d4e"

// resumerStart prints the resumer's start, with resumeID.
const resumerStart = `echo '{"type":"start","session_id":"` + resumeID + `","source":"startup"}'; `

// mainGrows and subagentGrows print the resumer's start, then append a line every
// 100 ms for 1.2 s to the main transcript, or to a subagent's in the folder named after
// it, as Claude Code writes them.
const (
	mainGrows = resumerStart + `f="$HOME/.resumer/$SLUG/` + resumeID + `.jsonl"; mkdir -p "${f%/*}"; ` +
		`i=0; while [ $i -lt 12 ]; do echo '{"line":1}' >> "$f"; sleep 0.1; i=$((i+1)); done`
	subagentGrows = resumerStart + `f="$HOME/.resumer/$SLUG/` + resumeID + `/subagents/agent-a1.jsonl"; mkdir -p "${f%/*}"; ` +
		`i=0; while [ $i -lt 12 ]; do echo '{"line":1}' >> "$f"; sleep 0.1; i=$((i+1)); done`
)

// homeOf is the HOME of sp's environment.
func homeOf(sp runSpec) string {
	for _, kv := range sp.Env {
		if home, ok := strings.CutPrefix(kv, "HOME="); ok {
			return home
		}
	}
	return ""
}

// subagentResumer is the resumer with resume.subagent_path: a subagent's transcript
// lies in the folder named after the main one, as Claude Code writes it.
var subagentResumer = strings.Replace(resumer, "  prefix: ~/.resumer/\n",
	"  prefix: ~/.resumer/\n  subagent_path: ~/.resumer/{cwd_slug}/{session_id}/subagents/agent-*.jsonl\n", 1)

// sharedResumer is the resumer with a resume.subagent_path without {session_id}, as
// Codex's: every file of the slug's folder whose name starts with child-.
var sharedResumer = strings.Replace(resumer, "  prefix: ~/.resumer/\n",
	"  prefix: ~/.resumer/\n  subagent_path: ~/.resumer/{cwd_slug}/child-*.jsonl\n", 1)

// transcriptSpec is a session of the resumer runtime with resume.subagent_path, whose
// transcript lies under ~/.resumer/, running script with a home no other session has,
// read every 50 ms.
func transcriptSpec(t *testing.T, script string) runSpec {
	t.Helper()
	return describedSpec(t, subagentResumer, script)
}

// describedSpec is transcriptSpec with the runtime of the descriptor doc.
func describedSpec(t *testing.T, doc, script string) runSpec {
	t.Helper()
	sp := spec(t)
	rt, err := runtimes.Described("resumer.yaml", []byte(doc), nil)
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
// apart, each over a new connection, as a runtime's hook does on each event; of the
// measure source with FAKE_HOOK_SOURCE=measure. It creates the file FAKE_HOOK_TICKS
// after the first.
func fakeHookTicks() int {
	rec := runtimes.Record{Source: runtimes.SourceHooks, Record: map[string]any{"hook_event_name": "Notification"}}
	if os.Getenv("FAKE_HOOK_SOURCE") == "measure" {
		rec = runtimes.Record{Source: runtimes.SourceMeasure, Record: map[string]any{"peak_memory_bytes": 1}}
	}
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

// TestAHookOfARuntimeWithATranscript pins a hook record of a runtime whose transcript
// the session reads: the socket's goroutine reaches the transcript with no data race,
// which the race detector checks.
func TestAHookOfARuntimeWithATranscript(t *testing.T) {
	hook := `{"source":"hooks","record":{"hook_event_name":"Notification"}}`
	sp := shellSpec(t, `GORACE=atexit_sleep_ms=0 FAKE_SOCKET_RECORDS=`+shellQuote(hook)+` `+shellQuote(os.Args[0]))
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if res.State != "succeeded" {
		t.Errorf("result %+v", res)
	}
}

// TestAStopInABatchAfterTheInactivityLimitChangesNothing pins a stop in a batch's answer
// that comes while the runtime has its grace after the inactivity limit: the limit came
// first, so the result, dev.qory.session.exited and the reports agree, with no reason
// and no report of the stop.
func TestAStopInABatchAfterTheInactivityLimitChangesNothing(t *testing.T) {
	sp, g, reports := remoteSpec(t, 0)
	sp.Args = []string{"-c", `trap 'trap "" TERM; echo termed; sleep 0.5; exit 143' TERM; touch ready; while :; do sleep 0.05; done`}
	sp.Inactivity, sp.StopGrace = 300*time.Millisecond, 5*time.Second
	heldClock(&sp)
	g.OnBatch(func(evs []map[string]any) linktest.Reply {
		if hasLog(evs, "termed") {
			return keyStop
		}
		return linktest.Reply{Status: 200}
	})
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Inactive || res.State != "failed" || res.Reason != "" || res.ExitCode != 143 {
		t.Errorf("result %+v", res)
	}
	if state, reason, code := endedWith(t, res); state != "failed" || reason != "" || code != 143 {
		t.Errorf("session.exited %s %q %d", state, reason, code)
	}
	for _, r := range reports() {
		if strings.Contains(r, "stopped") {
			t.Errorf("report %q", r)
		}
	}
}

// TestAnExitBeforeTheInactivityStopIsDecidedByTheExit pins a runtime that exited by
// itself before the limit's stop signal, its output still open past the limit: not
// Inactive, decided by its exit, as at the time limit.
func TestAnExitBeforeTheInactivityStopIsDecidedByTheExit(t *testing.T) {
	sp := shellSpec(t, `(sleep 1) & exit 3`)
	sp.Inactivity = 300 * time.Millisecond
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if res.Inactive || res.State != "failed" || res.ExitCode != 3 || res.Signal != "" {
		t.Errorf("result %+v", res)
	}
}

// TestASetupCommandPastTheInactivityLimitIsCancelled pins a setup command with no
// progress past the limit: the stop reaches it, its step ends cancelled, the runtime
// never starts, and the session is Inactive, decided by the setup runner's exit.
func TestASetupCommandPastTheInactivityLimitIsCancelled(t *testing.T) {
	sp := preparedSpec(t, "touch runtime-ran")
	sp.SessionSpec.Setup = []session.SetupCommand{{Name: "install", Args: []string{"/bin/sh", "-c", "touch ready; exec sleep 30"}}}
	sp.Inactivity = 300 * time.Millisecond
	heldClock(&sp)
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Inactive || res.TimedOut || res.State != "failed" || res.Reason != "" || res.ExitCode != 128+15 {
		t.Errorf("result %+v", res)
	}
	if _, err := os.Stat(filepath.Join(sp.Dir, "runtime-ran")); err == nil {
		t.Error("the runtime started after a stop during the setup")
	}
	all := steps(t, events(t, res))
	if len(all) != 3 || all[2].exited["state"] != "cancelled" || all[2].exited["exit_code"] != float64(128+15) {
		t.Errorf("the steps %+v", all)
	}
	// A setup command that ignores SIGTERM is killed at the end of the grace, with its
	// runner: its step ends cancelled with -1.
	sp = preparedSpec(t, "touch runtime-ran")
	sp.SessionSpec.Setup = []session.SetupCommand{{Name: "install", Args: []string{"/bin/sh", "-c", "trap '' TERM; touch ready; sleep 30"}}}
	sp.Inactivity, sp.StopGrace = 300*time.Millisecond, 300*time.Millisecond
	heldClock(&sp)
	if res, err = run(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	all = steps(t, events(t, res))
	if !res.Inactive || len(all) != 3 || all[2].exited["state"] != "cancelled" || all[2].exited["exit_code"] != -1.0 {
		t.Errorf("a setup command that ignores SIGTERM: result %+v, the steps %+v", res, all)
	}
}

// TestARunClosedDuringTheInactivityGraceIsNotInactive pins a run closed from outside
// while the runtime has its grace after the inactivity limit: the close decides, and
// Inactive is false.
func TestARunClosedDuringTheInactivityGraceIsNotInactive(t *testing.T) {
	sp, g, _ := remoteSpec(t, 0)
	sp.Args = []string{"-c", `trap 'touch termed' TERM; touch ready; while :; do sleep 0.05; done`}
	sp.Inactivity, sp.StopGrace = 300*time.Millisecond, 3*time.Second
	heldClock(&sp)
	g.SetInterval(1)
	g.OnBatch(func([]map[string]any) linktest.Reply {
		if _, err := os.Stat(filepath.Join(sp.Dir, "termed")); err != nil {
			return linktest.Reply{Status: 200}
		}
		return *gone("stopped", "cancelled", "no_longer_needed")
	})
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if res.Inactive || !res.RunClosed || res.State != "cancelled" || res.Reason != "no_longer_needed" {
		t.Errorf("result %+v", res)
	}
}

// TestAMeasureRecordIsNoProgress pins the measure records on the run socket: they do
// not reset the limit, so a runtime that only sends them is stopped once it is ready,
// at the next check.
func TestAMeasureRecordIsNoProgress(t *testing.T) {
	sp := shellSpec(t, `GORACE=atexit_sleep_ms=0 FAKE_HOOK_SOURCE=measure FAKE_HOOK_TICKS=ready `+shellQuote(os.Args[0])+` & wait $!`)
	sp.Runtime, sp.RuntimeInstall = nil, nil
	sp.Inactivity = 300 * time.Millisecond
	heldClock(&sp)
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Inactive {
		t.Errorf("result %+v", res)
	}
}

// TestASubagentPathBelowAHomeVariableResetsTheInactivityLimit pins resume.subagent_path
// below resume.home_var, as Codex's below CODEX_HOME: the session reads it with the
// variable's value, so a child's rollout that grows every 100 ms for 1.2 s keeps the
// runtime running past a limit of 600 ms, to its exit 0.
func TestASubagentPathBelowAHomeVariableResetsTheInactivityLimit(t *testing.T) {
	doc := strings.Replace(homer, "  prefix: ${HOMER_HOME}/sessions/\n",
		"  prefix: ${HOMER_HOME}/sessions/\n  subagent_path: ${HOMER_HOME}/sessions/*/*/*/child-*.jsonl\n", 1)
	script := `echo '{"type":"start","session_id":"` + rolloutID + `"}'; f="$HOMER_HOME/sessions/2026/11/13/child-1.jsonl"; mkdir -p "${f%/*}"; ` +
		progressLoop(`echo '{"line":1}' >> "$f"`)
	sp := describedSpec(t, doc, script)
	sp.Env = append(sp.Env, "HOMER_HOME="+t.TempDir())
	sp.Inactivity = inactivity
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if res.Inactive || res.State != "succeeded" || res.ExitCode != 0 {
		t.Errorf("result %+v", res)
	}
}
