package codex

import (
	"fmt"
	"strings"
	"testing"

	"github.com/qoryai/forager/session/runtimes"
)

// TestUsageLinesStartWithTheFix pins each line of a launch whose result has no usage:
// the fix and a period on the first line, at most 100 characters, the cause on the
// second, and the numbers of the fixes those of the caps.
func TestUsageLinesStartWithTheFix(t *testing.T) {
	fixes := []string{fixRolloutEntries, fixRolloutFolders, fixRolloutCount, fixRolloutBytes, fixRolloutLinked, fixRolloutHardLinks,
		fixRolloutSize, fixRolloutRead, fixThreadOne, fixThreadShape, fixThreadMissing, fixRolloutDepth, fixRolloutCounts, fixRolloutMeta, fixNoTranscript}
	for _, fix := range fixes {
		l := noUsage(fix, "a cause")
		first, second, ok := strings.Cut(l, "\n")
		if !ok || len(first) > 100 || first != fix+"." || strings.Contains(second, "\n") {
			t.Errorf("line %q; want the fix on the first line, at most 100 characters, and the cause on the second", l)
		}
	}
	for _, l := range []string{clampedUsage, noTranscriptUsage} {
		if first, _, _ := strings.Cut(l, "\n"); len(first) > 100 || strings.Count(l, "\n") != 1 {
			t.Errorf("line %q; want two lines, the first at most 100 characters", l)
		}
	}
	for fix, n := range map[string]int{fixRolloutEntries: runtimes.MaxEntries, fixRolloutCount: maxRollouts, fixRolloutBytes: maxRolloutBytes >> 20, fixRolloutSize: runtimes.MaxFileSize >> 20, fixRolloutDepth: MaxDepth} {
		if !strings.Contains(fix, fmt.Sprint(" ", n, " ")) {
			t.Errorf("%q has no %d", fix, n)
		}
	}
}

// TestUsageWithNoFilesHasTheNoTranscriptLine pins a launch for which the session reads
// no transcript: no usage, and the line that says so.
func TestUsageWithNoFilesHasTheNoTranscriptLine(t *testing.T) {
	if u, line := (results{}).Usage(nil, nil, "a"); u != nil || line != noTranscriptUsage {
		t.Errorf("usage %v, line %q; want none and %q", u, line, noTranscriptUsage)
	}
}

// namedFiles is a [runtimes.Files] whose ByID matches a path to an id when its name
// ends in -<id>.jsonl; it has no other method.
type namedFiles struct{ runtimes.Files }

func (namedFiles) ByID(rels []string, ids map[string]bool) map[string][]int {
	byID := map[string][]int{}
	for id := range ids {
		for k, rel := range rels {
			if strings.HasSuffix(rel, "-"+id+".jsonl") {
				byID[id] = append(byID[id], k)
			}
		}
	}
	return byID
}

// TestUnreadChildTakesTheFirstSpawnedID pins the line of the files the session could
// not read: that of the first file of the first id, in the order of the spawns, that
// has a file. An id spawned again keeps the place of its first spawn. An id that has
// no file, an empty id and one longer than 128 bytes match none; with no such id there
// is no line.
func TestUnreadChildTakesTheFirstSpawnedID(t *testing.T) {
	const childA, childB, childC = "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444", "55555555-5555-4555-8555-555555555555"
	long := strings.Repeat("a", runtimes.MaxSessionID+1)
	unread := []unreadRollout{
		{rel: "2026/11/18/rollout-x-" + childA + ".jsonl", line: "first"},
		{rel: "2026/11/19/rollout-y-" + childA + ".jsonl", line: "second"},
		{rel: "2026/11/19/rollout-z-" + long + ".jsonl", line: "long"},
		{rel: "2026/11/20/rollout-w-" + childC + ".jsonl", line: "third"},
	}
	f := namedFiles{}
	if got := unreadChild(f, unread, []Rollout{{Spawned: []string{"", long, childB}}, {Spawned: []string{childA}}}); got != "first" {
		t.Errorf("the line %q; want first", got)
	}
	if got := unreadChild(f, unread, []Rollout{{Spawned: []string{childC, childA}}, {Spawned: []string{childA, childC}}}); got != "third" {
		t.Errorf("an id spawned again: the line %q; want third", got)
	}
	if got := unreadChild(f, unread, []Rollout{{Spawned: []string{"", long, childB}}}); got != "" {
		t.Errorf("no id with a file: the line %q; want none", got)
	}
}
