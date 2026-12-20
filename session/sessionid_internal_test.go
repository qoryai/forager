package session

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/qoryai/forager/session/runtimes"
)

// TestAWalledTranscriptReadsAMixedCaseID pins a session id with upper-case letters and
// _: the session reads the transcript under it.
func TestAWalledTranscriptReadsAMixedCaseID(t *testing.T) {
	tr, s, root := newWalledTestTranscript(t)
	appendTo(t, root, "-workspace/Thread_7Kx.jsonl", []byte("{\"a\":1}\n"))
	tr.started("Thread_7Kx")
	tr.finish()
	if got, ok := s.file(t, "~/.claude/projects/-workspace/Thread_7Kx.jsonl"); !ok || string(got) != "{\"a\":1}\n" || len(s.lines) != 0 {
		t.Errorf("sent %q %v, lines %q", got, ok, s.lines)
	}
}

// TestASessionIDMemberIsRead pins resume.session_id_from and resume.path_from: the
// session takes the id, and without a wall the path, from the members they name,
// dotted ones too, and not from session_id.
func TestASessionIDMemberIsRead(t *testing.T) {
	rs := claudeResume
	rs.SessionIDFrom, rs.PathFrom = "sessionId", "hook.transcriptPath"
	t.Run("walled", func(t *testing.T) {
		root, s := t.TempDir(), &sentTranscript{}
		tr := newWalledTranscript(rs, root, "", "/workspace", func(l string) string { return l }, func(m map[string]any) { s.events = append(s.events, m) }, func(l string) { s.lines = append(s.lines, l) })
		appendTo(t, root, walledRel, []byte("{\"a\":1}\n"))
		tr.record(runtimes.Record{Source: runtimes.SourceHooks, Record: map[string]any{"sessionId": walledID, "session_id": "other"}})
		tr.finish()
		if got, ok := s.file(t, "~/.claude/projects/"+walledRel); !ok || string(got) != "{\"a\":1}\n" || len(s.lines) != 0 {
			t.Errorf("sent %q %v, lines %q", got, ok, s.lines)
		}
	})
	t.Run("no wall", func(t *testing.T) {
		home, s := t.TempDir(), &sentTranscript{}
		tr := newTranscript(rs, home, "/workspace", func(l string) string { return l }, func(m map[string]any) { s.events = append(s.events, m) }, func(l string) { s.lines = append(s.lines, l) })
		appendTo(t, home, ".claude/projects/-real/Thread_7Kx.jsonl", []byte("{\"a\":1}\n"))
		tr.record(runtimes.Record{Source: runtimes.SourceHooks, Record: map[string]any{"sessionId": "Thread_7Kx", "hook": map[string]any{"transcriptPath": filepath.Join(home, ".claude/projects/-real/Thread_7Kx.jsonl")}}})
		tr.finish()
		got, ok := s.file(t, "~/.claude/projects/-real/Thread_7Kx.jsonl")
		if !ok || string(got) != "{\"a\":1}\n" || len(s.lines) != 0 || s.events[0]["session_id"] != "Thread_7Kx" {
			t.Errorf("sent %q %v, events %v, lines %q", got, ok, s.events, s.lines)
		}
	})
}

// TestACaseOnlyClashStopsTheTranscript pins a session id that equals, in all but case,
// the id of a transcript file below resume.prefix, or another walled session's id of
// the run: one line, and nothing sent. The same id twice is no clash.
func TestACaseOnlyClashStopsTheTranscript(t *testing.T) {
	const want = `Use session ids that differ by more than letter case. Id "Thread-A" matches transcript "~/.claude/projects/-workspace/thread-a.jsonl" in all but case.`
	t.Run("a file", func(t *testing.T) {
		tr, s, root := newWalledTestTranscript(t)
		appendTo(t, root, "-workspace/thread-a.jsonl", []byte("{\"other\":1}\n"))
		tr.started("Thread-A")
		tr.started("thread-a")
		tr.finish()
		if len(s.events) != 0 || len(s.lines) != 1 || s.lines[0] != want {
			t.Errorf("%d events, lines %q; want %q", len(s.events), s.lines, want)
		}
	})
	t.Run("an id of the run", func(t *testing.T) {
		r := &Run{}
		first, s1, _ := newWalledTestTranscript(t)
		second, s2, _ := newWalledTestTranscript(t)
		same, s3, _ := newWalledTestTranscript(t)
		first.claim, second.claim, same.claim = r.claimID, r.claimID, r.claimID
		first.started("thread-a")
		second.started("Thread-A")
		same.started("thread-a")
		if len(s1.lines) != 0 || len(s3.lines) != 0 || first.sessionID != "thread-a" || same.sessionID != "thread-a" {
			t.Errorf("lines %q %q, ids %q %q", s1.lines, s3.lines, first.sessionID, same.sessionID)
		}
		if len(s2.lines) != 1 || s2.lines[0] != want || second.sessionID != "" {
			t.Errorf("lines %q, id %q; want %q", s2.lines, second.sessionID, want)
		}
	})
}

// TestCaseClashListsTheDirectory pins [caseClash] as a restore uses it, with any slug:
// a file whose id differs only in case, a Unicode letter that folds to an ASCII one
// included, is found by listing, and the file of the id itself is not.
func TestCaseClashListsTheDirectory(t *testing.T) {
	const below = "{cwd_slug}/{session_id}.jsonl"
	for _, c := range []struct{ file, id, want string }{
		{"-x/THREAD-a.jsonl", "Thread-A", "-x/THREAD-a.jsonl"},
		{"-x/Thread-A.jsonl", "Thread-A", ""},
		{"-x/\u212a1.jsonl", "k1", "-x/\u212a1.jsonl"},
		{"-x/Thread-B.jsonl", "Thread-A", ""},
	} {
		root := t.TempDir()
		appendTo(t, root, c.file, []byte("{}\n"))
		if got, err := caseClash(root, "", below, c.id, "", true); err != nil || got != c.want {
			t.Errorf("%s with id %s: %q, %v; want %q", c.file, c.id, got, err, c.want)
		}
	}
}

// TestASubagentPathMatchesNoUnsafeID pins resume.subagent_path with {session_id}
// without a wall: an id with ., *, / or NUL matches no file, and a mixed-case id
// matches its own.
func TestASubagentPathMatchesNoUnsafeID(t *testing.T) {
	rs := claudeResume
	rs.SubagentPath = "~/.claude/projects/{cwd_slug}/{session_id}/subagents/agent-*.jsonl"
	home := t.TempDir()
	tr := newTranscript(rs, home, "/workspace", func(l string) string { return l }, func(map[string]any) {}, func(string) {})
	for _, id := range []string{"a.b", "a*", "Ab_1"} {
		dir := filepath.Join(home, ".claude/projects/-workspace", id, "subagents")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "agent-1.jsonl"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"a.b", "a*", "a\x00b", "-workspace/Ab_1", "Ab_1"} {
		sizes, err := tr.files(id, "", 0)
		want := 0
		if id == "Ab_1" {
			want = 1
		}
		if err != nil || len(sizes) != want {
			t.Errorf("id %q: %v, %v; want %d files", id, sizes, err, want)
		}
	}
}
