package session

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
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
	for _, follow := range []bool{false, true} {
		got, err := sizesBelow(base, "s", follow)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]int64{"main.jsonl": 3, "a/subagents/agent-1.jsonl": 6, "1/2/3/4/5/6/7/8/deep.jsonl": 1}
		if !maps.Equal(got, want) {
			t.Errorf("follow %v: sizes %v, want %v", follow, got, want)
		}
	}
	got, err := sizesBelow(base, "missing/s", false)
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("a missing start: %v %v, want no files", got, err)
	}
	if _, err := sizesBelow(base, "s/linked", false); err == nil {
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
