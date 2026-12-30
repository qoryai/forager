package session

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/qoryai/forager/session/runtimes"
	"github.com/qoryai/forager/session/runtimes/codex"
)

// The lines of a rollout that end and start a turn, and one that n says apart.
const (
	turnStarts = `{"type":"event_msg","payload":{"type":"task_started"}}` + "\n"
	turnEnds   = `{"type":"event_msg","payload":{"type":"task_complete"}}` + "\n"
	turnAborts = `{"type":"event_msg","payload":{"type":"turn_aborted"}}` + "\n"
)

func numbered(n int) string { return fmt.Sprintf(`{"n":%d}`+"\n", n) }

// rolloutReads is a reader of Codex's session files on a transcript with a wall or
// without one, and the numbers of the lines it passed on.
type rolloutReads struct {
	*sessionFiles
	t   *testing.T
	dir string
	got []int
}

func newRolloutReads(t *testing.T, walled bool) *rolloutReads {
	t.Helper()
	rt, err := codex.New()
	if err != nil {
		t.Fatal(err)
	}
	source, ok := rt.(runtimes.SessionFiles).SessionFile()
	if !ok {
		t.Fatal("Codex has no session file source")
	}
	n, quiet := 0, false
	tr, s, dir := watchedTranscript(t, walled, &n, &quiet)
	r := &rolloutReads{t: t, dir: dir}
	r.sessionFiles = newSessionFiles(tr, source, func(rec runtimes.Record) {
		if n, ok := rec.Record["n"].(float64); ok && rec.Source == runtimes.SourceSessionFile {
			r.got = append(r.got, int(n))
		}
	})
	t.Cleanup(func() {
		if len(s.lines) != 0 {
			t.Errorf("lines %q; want none", s.lines)
		}
	})
	return r
}

func (r *rolloutReads) write(rel, text string) { appendTo(r.t, r.dir, rel, []byte(text)) }

// named is a hook whose input contains the path of rel.
func (r *rolloutReads) named(rel string) {
	r.hook(runtimes.Record{Source: runtimes.SourceHooks, Record: map[string]any{"transcript_path": r.sessionFiles.t.resume.Prefix + rel}})
}

func (r *rolloutReads) want(what string, want ...int) {
	r.t.Helper()
	if !reflect.DeepEqual(r.got, want) {
		r.t.Errorf("%s: lines %v; want %v", what, r.got, want)
	}
	r.got = nil
}

// TestASessionFileIsReadWhileTheRuntimeRuns pins what the reader passes on, with a wall
// and without one: whole lines alone, each once, a half line once its end is written;
// nothing of a file no hook named; a subagent's new file from its first line; no line
// between a turn's end and the next start, each file for itself; and no line that is
// not a JSON object.
func TestASessionFileIsReadWhileTheRuntimeRuns(t *testing.T) {
	for _, walled := range []bool{false, true} {
		t.Run(fmt.Sprint("walled ", walled), func(t *testing.T) {
			r := newRolloutReads(t, walled)
			parent, child := rolloutAt("parent"), rolloutAt("child")
			r.named(parent)
			r.write(parent, turnStarts+numbered(1)+`{"n":`)
			r.write(child, numbered(9))
			r.read()
			r.want("a half line, and a file no hook named", 1)
			r.write(parent, "2}\nnot JSON\n[3]\nnull\n"+numbered(4))
			r.named(parent)
			r.want("the line's end", 2, 4)
			r.named(child)
			r.want("a subagent's file", 9)
			r.write(parent, turnEnds+numbered(5))
			r.write(child, numbered(10))
			r.read()
			r.want("after the parent's turn", 10)
			r.write(parent, numbered(6)+turnStarts+numbered(7)+turnAborts+numbered(8))
			r.read()
			r.want("the next turn", 7)
		})
	}
}

// TestAHookReadsTheFileOfEachAgent pins that a hook of a subagent's end, whose input has
// the path of its parent's file, also reads the subagent's file.
func TestAHookReadsTheFileOfEachAgent(t *testing.T) {
	r := newRolloutReads(t, true)
	parent, child := rolloutAt("parent"), rolloutAt("child")
	r.write(parent, turnStarts)
	r.write(child, turnStarts)
	r.named(parent)
	r.named(child)
	r.write(child, numbered(1))
	r.named(parent)
	r.want("the subagent's last line", 1)
}

// TestAResumedSessionFileIsReadFromItsLength pins a file that was there before the
// launch: the reader passes on only the lines after it.
func TestAResumedSessionFileIsReadFromItsLength(t *testing.T) {
	for _, walled := range []bool{false, true} {
		t.Run(fmt.Sprint("walled ", walled), func(t *testing.T) {
			r := newRolloutReads(t, walled)
			rel := rolloutAt("resumed")
			r.write(rel, turnStarts+numbered(1))
			r.sessionFiles.t.codexBaseline()
			r.write(rel, numbered(2))
			r.named(rel)
			r.want("a resumed session", 2)
		})
	}
}

// TestASessionFileThatChangesIsReadNoMore pins the files the reader leaves, whatever is
// written there later: one that became shorter, one with another in its place, one over
// 64 MiB, one with a line over 8 MiB, a symbolic link, and behind a wall one with a
// second hard link. No case writes a line of the run's log.
func TestASessionFileThatChangesIsReadNoMore(t *testing.T) {
	rel := rolloutAt("changed")
	check := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	for name, change := range map[string]func(p string) error{
		"shorter": func(p string) error { return os.WriteFile(p, []byte(numbered(2)), 0o644) },
		"replaced": func(p string) error {
			check(os.WriteFile(p+".new", []byte(numbered(1)+turnStarts+numbered(2)+numbered(3)), 0o644))
			return os.Rename(p+".new", p)
		},
		"too large": func(p string) error { return os.Truncate(p, maxTranscript+1) },
		"long line": func(p string) error {
			return os.WriteFile(p, []byte(numbered(1)+turnStarts+strings.Repeat("x", maxTranscriptLine+1)+"\n"+numbered(2)), 0o644)
		},
		"linked":    func(p string) error { check(os.Rename(p, p+".old")); return os.Symlink(p+".old", p) },
		"two links": func(p string) error { return os.Link(p, p+".other") },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRolloutReads(t, true)
			r.write(rel, numbered(1)+turnStarts)
			r.named(rel)
			r.want("before", 1)
			check(change(filepath.Join(r.dir, rel)))
			r.read()
			if name != "linked" {
				r.write(rel, "\n"+numbered(4))
			}
			r.read()
			r.want("after")
		})
	}
}

// TestASessionFileOfNewlinesAndHalfLinesIsCheap pins what a read costs: a million empty
// lines take no allocation each, and a half line is not read again until the file has
// grown, and is then passed on whole.
func TestASessionFileOfNewlinesAndHalfLinesIsCheap(t *testing.T) {
	r := newRolloutReads(t, true)
	rel := rolloutAt("newlines")
	r.write(rel, numbered(1))
	r.named(rel)
	r.want("the first line", 1)
	r.write(rel, strings.Repeat("\n", 1<<20)+`{"pad":"`+strings.Repeat("x", 4<<20))
	cost := func() (allocs, size uint64) {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		r.read()
		runtime.ReadMemStats(&after)
		return after.Mallocs - before.Mallocs, after.TotalAlloc - before.TotalAlloc
	}
	if n, _ := cost(); n > 1<<16 {
		t.Errorf("%d allocations for a million empty lines", n)
	}
	if _, n := cost(); n > 1<<20 {
		t.Errorf("%d bytes for a read of a file that did not grow", n)
	}
	r.want("a half line")
	r.write(rel, `","n":2}`+"\n")
	r.read()
	r.want("the line's end", 2)
}

// TestASessionFileIsOneThatTheDescriptorNames pins the paths a hook can name: one of
// resume.subagent_path alone, and at most 256 of them.
func TestASessionFileIsOneThatTheDescriptorNames(t *testing.T) {
	r := newRolloutReads(t, true)
	for _, rel := range []string{"2026/11/notes.jsonl", "2026/11/18/notes.jsonl", "2026/11/18/x/rollout-a.jsonl"} {
		r.write(rel, numbered(1))
		r.named(rel)
	}
	r.named("../" + rolloutAt("a"))
	r.hook(runtimes.Record{Source: runtimes.SourceHooks, Record: map[string]any{"transcript_path": filepath.Join(r.dir, rolloutAt("a"))}})
	r.hook(runtimes.Record{Source: runtimes.SourceHooks, Record: map[string]any{}})
	r.want("other paths")
	for i := range maxSessionFiles + 1 {
		rel := rolloutAt(fmt.Sprint(i))
		if i >= maxSessionFiles-1 {
			r.write(rel, numbered(i))
		}
		r.named(rel)
	}
	r.want("257 files", maxSessionFiles-1)
}
