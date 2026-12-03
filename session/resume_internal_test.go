package session

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/session/runtimes"
)

// TestResumeAtFollowsAfter pins where the resume arguments go: right after the first
// argument equal to resume.after, else at the end.
func TestResumeAtFollowsAfter(t *testing.T) {
	args := []string{"exec", "--json", "exec"}
	for after, want := range map[string]int{"exec": 1, "--json": 2, "": 3, "resume": 3} {
		if got := resumeAt(args, after); got != want {
			t.Errorf("after %q: %d; want %d", after, got, want)
		}
	}
	if got := resumeAt(nil, "exec"); got != 0 {
		t.Errorf("no arguments: %d", got)
	}
}

// TestResumePlaceBeforeLast pins resume.place before_last: the resume
// arguments go right before the first -- after resume.after, else right before the last
// argument; with no argument after resume.after, or none equal to it, there is no place.
// Without place, they go right after resume.after.
func TestResumePlaceBeforeLast(t *testing.T) {
	before := runtimes.Resume{After: "exec", Place: runtimes.PlaceBeforeLast}
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"exec", "--json", "--add-dir", "/in", "Say hi"}, 4},
		{[]string{"exec", "--json", "--", "Say hi"}, 2},
		{[]string{"--", "exec", "--json", "--", "--x", "--"}, 3},
		{[]string{"exec", "Say hi"}, 1},
		{[]string{"--model", "m", "exec", "--json", "Say hi"}, 4},
	} {
		if got, ok := resumePlace(c.args, before); !ok || got != c.want {
			t.Errorf("%q: %d, %v; want %d", c.args, got, ok, c.want)
		}
	}
	for _, args := range [][]string{{"exec"}, {"--json", "exec"}, {"--json", "Say hi"}, nil} {
		if got, ok := resumePlace(args, before); ok {
			t.Errorf("%q: %d; want no place", args, got)
		}
	}
	if got, ok := resumePlace([]string{"exec", "--json", "Say hi"}, runtimes.Resume{After: "exec"}); !ok || got != 1 {
		t.Errorf("without place: %d, %v; want 1", got, ok)
	}
}

// TestAWalledRestoreMatchesResumePath pins the shape check of a walled restore's
// resume.path below resume.prefix: Claude Code's <slug>/<session id>.jsonl with a
// slug of any working directory, and a pattern with *, each with the run
// configuration's session id. Other shapes, another session id and a . or .. name fail.
func TestAWalledRestoreMatchesResumePath(t *testing.T) {
	const id = "0b5f4c1e-2d3a-4b6c-8d7e-9f0a1b2c3d4e"
	claude := newPathPattern("{cwd_slug}/{session_id}.jsonl", id, "", true)
	for rel, want := range map[string]bool{
		"-paused/" + id + ".jsonl":                      true,
		"-workspace/probe.jsonl":                        false,
		id + ".jsonl":                                   false,
		"-w/x/" + id + ".jsonl":                         false,
		"../" + id + ".jsonl":                           false,
		"-w/5d0c6a51-3b2e-4f7a-9c1d-8e6f4a2b0c37.jsonl": false,
		"-w/" + strings.ToUpper(id) + ".jsonl":          false,
		"we!rd/" + id + ".jsonl":                        false,
		strings.Repeat("a", 256) + "/" + id + ".jsonl":  false,
		strings.Repeat("a", 255) + "/" + id + ".jsonl":  true,
	} {
		if got := claude.matches(rel); got != want {
			t.Errorf("Claude Code's, %s: %v; want %v", rel, got, want)
		}
	}
	rollout := newPathPattern("*/*/*/rollout-*-{session_id}.jsonl", id, "", true)
	for rel, want := range map[string]bool{
		"2026/11/13/rollout-2026-11-13T10-00-00-" + id + ".jsonl": true,
		"2026/11/rollout-a-" + id + ".jsonl":                      false,
		"2026/../13/rollout-a-" + id + ".jsonl":                   false,
	} {
		if got := rollout.matches(rel); got != want {
			t.Errorf("a pattern, %s: %v; want %v", rel, got, want)
		}
	}
}

// TestResumedArgsLeaveOutTheSettingsArguments pins the arguments the second check gets:
// the launch's arguments without the settings arguments in front of them, with the
// resume arguments at their place, or in front when that place lies among the settings
// arguments.
func TestResumedArgsLeaveOutTheSettingsArguments(t *testing.T) {
	base := []string{"exec", "--json", "--enable", "-cx=y"}
	added := []string{"resume", "s"}
	for _, c := range []struct {
		n, at int
		want  []string
	}{
		{2, 5, []string{"exec", "--json", "--enable", "resume", "s", "-cx=y"}},
		{0, 3, []string{"exec", "--json", "--enable", "resume", "s", "-cx=y"}},
		{2, 6, []string{"exec", "--json", "--enable", "-cx=y", "resume", "s"}},
		{2, 1, []string{"resume", "s", "exec", "--json", "--enable", "-cx=y"}},
	} {
		if got := resumedArgs(base, c.n, c.at, added); !slices.Equal(got, c.want) {
			t.Errorf("n %d, at %d: %q; want %q", c.n, c.at, got, c.want)
		}
	}
}

// TestResumeDataIsNeutralMaskedAndCut pins the data of dev.qory.session.resume: the
// fix and the cause of not_restored go through neutral, then the run's masker, and are
// cut to 2048 bytes at the end of a character; the other states have neither.
func TestResumeDataIsNeutralMaskedAndCut(t *testing.T) {
	m := &mask.Masker{}
	if err := m.AddSecret([]byte("sk-fake-resume-secret")); err != nil {
		t.Fatal(err)
	}
	r := &Run{masker: m}
	neutral := func(s string) string { return strings.ReplaceAll(s, "/srv/runs/r1", "<run>") }
	long := strings.Repeat("é", 1500)
	got := r.resumeData(2, notRestored("Check the session's transcript directory /srv/runs/r1/transcripts/2", "the write of sk-fake-resume-secret failed: "+long), neutral)
	cause := "the write of " + mask.Secret + " failed: " + long
	cause = cause[:2047]
	want := map[string]any{"session": 2, "state": event.ResumeNotRestored, "fix": "Check the session's transcript directory <run>/transcripts/2", "cause": cause}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the data %v; want %v", got, want)
	}
	if c := got["cause"].(string); len(c) > maxResumeText || !utf8.ValidString(c) {
		t.Errorf("the cause has %d bytes, valid %v", len(c), utf8.ValidString(c))
	}
	for _, state := range []string{event.ResumeRestored, event.ResumeNotAsked} {
		if got := r.resumeData(1, resumeOutcome{state: state}, neutral); !reflect.DeepEqual(got, map[string]any{"session": 1, "state": state}) {
			t.Errorf("%s: the data %v", state, got)
		}
	}
}
