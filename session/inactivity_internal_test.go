package session

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestIdleFiresAfterTheLimitWithNoProgress pins the timer of the inactivity limit on a
// clock of the test's: progress moves the end of the limit, and the timer fires once,
// when the limit passed since the last progress.
func TestIdleFiresAfterTheLimitWithNoProgress(t *testing.T) {
	now := time.Unix(1000, 0)
	w := newIdle(time.Hour, func() time.Time { return now })
	var fired atomic.Int32
	w.arm(func() { fired.Add(1) })
	defer w.stop()

	now = now.Add(30 * time.Minute)
	w.progress()
	now = now.Add(40 * time.Minute)
	w.check()
	if fired.Load() != 0 {
		t.Fatal("the timer fired 40 minutes after progress, within the limit of an hour")
	}
	now = now.Add(20 * time.Minute)
	w.check()
	if fired.Load() != 1 {
		t.Fatalf("the timer fired %d times an hour after the last progress, want 1", fired.Load())
	}
	now = now.Add(2 * time.Hour)
	w.check()
	if fired.Load() != 1 {
		t.Errorf("the timer fired %d times, want 1", fired.Load())
	}
}

// TestIdleCountsFromArm pins the start of the limit: arm, not newIdle, so the time
// before the runtime starts does not count.
func TestIdleCountsFromArm(t *testing.T) {
	now := time.Unix(1000, 0)
	w := newIdle(time.Hour, func() time.Time { return now })
	now = now.Add(2 * time.Hour)
	var fired atomic.Int32
	w.arm(func() { fired.Add(1) })
	defer w.stop()
	w.check()
	if fired.Load() != 0 {
		t.Error("the timer fired at arm for the time before it")
	}
}

// TestIdleStopped pins a stopped timer: it does not fire, also when its time falls.
func TestIdleStopped(t *testing.T) {
	now := time.Unix(1000, 0)
	w := newIdle(time.Minute, func() time.Time { return now })
	var fired atomic.Int32
	w.arm(func() { fired.Add(1) })
	w.stop()
	now = now.Add(time.Hour)
	w.check()
	if fired.Load() != 0 {
		t.Error("a stopped timer fired")
	}
}

// TestIdleZeroIsNoLimit pins a limit of 0: no timer, and its methods do nothing.
func TestIdleZeroIsNoLimit(t *testing.T) {
	w := newIdle(0, time.Now)
	if w != nil {
		t.Fatalf("newIdle(0) = %v, want nil", w)
	}
	w.progress()
	w.arm(func() { t.Error("a limit of 0 fired") })
	w.stop()
}

// TestSizesBelow pins the measure of a watch: each regular file below the start, by its
// path, at most maxWatchDepth directories down, through no symbolic link, and no files
// for a start that does not exist.
func TestSizesBelow(t *testing.T) {
	base := t.TempDir()
	write := func(rel, text string) {
		t.Helper()
		p := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("s/main.jsonl", "abc")
	write("s/a/subagents/agent-1.jsonl", "abcdef")
	write("s/1/2/3/4/5/6/7/8/deep.jsonl", "x")
	write("s/1/2/3/4/5/6/7/8/9/deeper.jsonl", "x")
	write("outside/secret.jsonl", "abcdefgh")
	if err := os.Symlink(filepath.Join(base, "outside"), filepath.Join(base, "s", "linked")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "outside", "secret.jsonl"), filepath.Join(base, "s", "linked.jsonl")); err != nil {
		t.Fatal(err)
	}
	got, err := sizesBelow(base, "s", 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"main.jsonl": 3, "a/subagents/agent-1.jsonl": 6, "1/2/3/4/5/6/7/8/deep.jsonl": 1}
	if !maps.Equal(got, want) {
		t.Errorf("sizes %v, want %v", got, want)
	}
	if _, err := sizesBelow(base, "s", 5); !errors.Is(err, errTooManyEntries) {
		t.Errorf("a limit of 5 entries: %v, want errTooManyEntries", err)
	}
	got, err = sizesBelow(base, "missing/s", 0)
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("a missing start: %v %v, want no files", got, err)
	}
	if _, err := sizesBelow(base, "s/linked", 0); err == nil {
		t.Error("a start through a symbolic link was measured")
	}
}

// TestASearchOpensLiteralNames pins a search of a pattern with names that match one
// name alone: it opens them without listing their directory, so only the folder of the
// * counts against the cap, and a session id that is no single name finds nothing.
func TestASearchOpensLiteralNames(t *testing.T) {
	base := t.TempDir()
	for _, rel := range []string{"proj/abc/subagents/agent-1.jsonl", "proj/other/x.jsonl", "x/subagents/agent-1.jsonl"} {
		p := filepath.Join(base, "p", rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tmpl := "{cwd_slug}/{session_id}/subagents/agent-*.jsonl"
	var opened []string
	s := &search{pattern: newPathPattern(tmpl, "abc", "proj", false), limit: 1, stop: 10,
		beforeOpen: func(_ int, name string) { opened = append(opened, name) }}
	if err := s.run(base, "p", false); err != nil {
		t.Fatal(err)
	}
	if want := []string{"proj/abc/subagents/agent-1.jsonl"}; !slices.Equal(s.found, want) || s.listed != 1 {
		t.Errorf("found %v after %d entries, want %v after 1", s.found, s.listed, want)
	}
	if want := []string{"proj", "abc", "subagents"}; !slices.Equal(opened, want) {
		t.Errorf("opened %v, want %v", opened, want)
	}
	for _, id := range []string{"../x", "..", "."} {
		s := &search{pattern: newPathPattern(tmpl, id, "proj", false), stop: 10}
		if err := s.run(base, "p", false); err != nil || len(s.found) != 0 {
			t.Errorf("session id %q: found %v, %v", id, s.found, err)
		}
	}
}

// watchedTranscript is a transcript of rolloutResume with a resume.subagent_path of
// Codex's shape, with a wall or without one, whose watch counts its progress in n and
// whose quiet is quiet. It returns the transcript, its lines and the directory of the
// rollouts.
func watchedTranscript(t *testing.T, walled bool, n *int, quiet *bool) (*transcript, *sentTranscript, string) {
	t.Helper()
	rs := rolloutResume
	rs.SubagentPath = "~/.rollouts/sessions/*/*/*/rollout-*.jsonl"
	dir, s := t.TempDir(), &sentTranscript{}
	send, line := func(m map[string]any) { s.events = append(s.events, m) }, func(l string) { s.lines = append(s.lines, l) }
	tr, at := newTranscript(rs, dir, "/workspace", func(l string) string { return l }, send, line), filepath.Join(dir, ".rollouts/sessions")
	if walled {
		tr, at = newWalledTranscript(rs, dir, "", "/workspace", func(l string) string { return l }, send, line), dir
	}
	makeDir(t, at)
	tr.progress, tr.quiet = func() { *n++ }, func() bool { return *quiet }
	return tr, s, at
}

// TestAWatchPastTheEntryCapListsEveryEntry pins a watch whose folders hold more than
// maxFindEntries entries, with a wall and without one: one line, and the watches go on
// with no cap, so a new rollout still counts at its first growth.
func TestAWatchPastTheEntryCapListsEveryEntry(t *testing.T) {
	for _, walled := range []bool{false, true} {
		t.Run(fmt.Sprint("walled ", walled), func(t *testing.T) {
			n, quiet := 0, true
			tr, s, at := watchedTranscript(t, walled, &n, &quiet)
			for i := range maxFindEntries + 1 {
				f, err := os.Create(filepath.Join(at, fmt.Sprintf("e%05d", i)))
				if err != nil {
					t.Fatal(err)
				}
				f.Close()
			}
			tr.watch()
			tr.watch()
			if n != 0 {
				t.Errorf("%d progress with no growth", n)
			}
			appendTo(t, at, rolloutRel, []byte("{}\n"))
			tr.watch()
			want := "Keep at most 10000 entries in the directories below ~/.rollouts/sessions/ where the runtime writes transcripts. To check the inactivity limit, the session now lists every entry there each time it checks"
			if n != 1 || !slices.Equal(s.lines, []string{want}) {
				t.Errorf("%d progress, lines %q; want 1 and %q", n, s.lines, want)
			}
		})
	}
}

// TestAFailedWatchIsProgress pins a watch that cannot measure: the main transcript
// replaced by a symbolic link. Each such watch counts as progress, so the limit never
// stops the runtime for it, and the first writes one line.
func TestAFailedWatchIsProgress(t *testing.T) {
	n, quiet := 0, true
	tr, s, at := watchedTranscript(t, false, &n, &quiet)
	if err := os.Symlink("elsewhere", filepath.Join(at, "main.jsonl")); err != nil {
		t.Fatal(err)
	}
	tr.rel = ".rollouts/sessions/main.jsonl"
	tr.watch()
	tr.watch()
	if n != 2 || len(s.lines) != 1 || !strings.HasPrefix(s.lines[0], "Check that the session can read the directories below ~/.rollouts/sessions/ where the runtime writes transcripts. The inactivity limit does not stop the runtime while they cannot be read: ") {
		t.Errorf("%d progress, lines %q", n, s.lines)
	}
}

// TestAWatchMeasuresOnlyWhenQuiet pins the watch's measures: the first only measures,
// so a file that existed before it does not count; then no measure while quiet is
// false; and growth from before a measure that quiet allows still counts, the main
// transcript's too, whatever the reads of it came to.
func TestAWatchMeasuresOnlyWhenQuiet(t *testing.T) {
	n, quiet := 0, true
	tr, _, at := watchedTranscript(t, false, &n, &quiet)
	appendTo(t, at, rolloutRel, []byte("{}\n"))
	appendTo(t, at, "main.jsonl", []byte("{}\n"))
	tr.rel, tr.ended = ".rollouts/sessions/main.jsonl", true
	tr.watch()
	tr.watch()
	if n != 0 {
		t.Fatalf("%d progress for files from before the first watch", n)
	}
	quiet = false
	appendTo(t, at, rolloutRel, []byte("{}\n"))
	tr.watch()
	if n != 0 {
		t.Fatalf("%d progress while not quiet", n)
	}
	quiet = true
	tr.watch()
	appendTo(t, at, "main.jsonl", []byte("{}\n"))
	tr.watch()
	if n != 2 {
		t.Errorf("%d progress, want 2", n)
	}
}
