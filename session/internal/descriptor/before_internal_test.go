package descriptor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io/fs"
	"path"
	"slices"
	"testing"

	"github.com/qoryai/forager/contracts"
)

// mapBefore is Map as it was before a record could produce the events of more than
// one each path: the first rule that matches produces every event of the record.
func (d *Descriptor) mapBefore(r Record) []Event {
	for i := range d.Rules {
		rule := &d.Rules[i]
		if rule.Source != r.Source {
			continue
		}
		if rule.Each == "" {
			if matches(rule.Match, r.Record, nil) {
				return []Event{rule.event(r.Record, nil)}
			}
			continue
		}
		list, _ := lookup(r.Record, rule.Each)
		elements, _ := list.([]any)
		if !slices.ContainsFunc(elements, func(e any) bool { return matches(rule.Match, r.Record, &e) }) {
			continue
		}
		var events []Event
		for k := range elements {
			element := &elements[k]
			for j := i; j < len(d.Rules); j++ {
				other := &d.Rules[j]
				if other.Source == r.Source && other.Each == rule.Each && matches(other.Match, r.Record, element) {
					events = append(events, other.event(r.Record, element))
					break
				}
			}
		}
		return events
	}
	return nil
}

// fixtureRecords is every record of every fixture of the runtime's descriptor under
// runtimes/<name>, with the descriptor, the fixture's name and the record's number.
func fixtureRecords(t *testing.T, name string) (*Descriptor, []fixtureRecord) {
	t.Helper()
	dir := path.Join("runtimes", name)
	b, err := fs.ReadFile(contracts.FS, path.Join(dir, "descriptor.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := Parse("descriptor.yaml", b)
	if err != nil {
		t.Fatal(err)
	}
	cases, err := fs.ReadDir(contracts.FS, path.Join(dir, "fixtures"))
	if err != nil || len(cases) == 0 {
		t.Fatalf("no fixtures under %s: %v", dir, err)
	}
	var out []fixtureRecord
	for _, c := range cases {
		b, err := fs.ReadFile(contracts.FS, path.Join(dir, "fixtures", c.Name(), "records.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		s := bufio.NewScanner(bytes.NewReader(b))
		s.Buffer(nil, 1<<20)
		for n := 1; s.Scan(); n++ {
			if len(bytes.TrimSpace(s.Bytes())) == 0 {
				continue
			}
			var r Record
			if err := json.Unmarshal(s.Bytes(), &r); err != nil {
				t.Fatal(err)
			}
			out = append(out, fixtureRecord{c.Name(), n, r})
		}
	}
	if len(out) == 0 {
		t.Fatalf("the fixtures under %s have no record", dir)
	}
	return d, out
}

type fixtureRecord struct {
	fixture string
	n       int
	record  Record
}

// TestCodexGivesTheSameEventsAsBefore pins that a descriptor of another runtime, Codex,
// produces the same events with Map as before a record could produce the events of
// more than one each path: for every record of every Codex fixture, the JSON of Map's
// events is byte for byte that of mapBefore's.
func TestCodexGivesTheSameEventsAsBefore(t *testing.T) {
	d, records := fixtureRecords(t, "codex")
	for _, f := range records {
		got, err := json.Marshal(d.Map(f.record))
		if err != nil {
			t.Fatal(err)
		}
		want, err := json.Marshal(d.mapBefore(f.record))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s, record %d:\n got %s\nwant %s", f.fixture, f.n, got, want)
		}
	}
}

// TestClaudeCodeAddsOnlyDenials pins the change on the Claude Code descriptor: for
// every record of every Claude Code fixture, Map's events start with mapBefore's, byte
// for byte, and each event after them is a dev.qory.runtime.tool_denied of a record with
// a tool_result_meta element whose permission_decision.decision is reject.
func TestClaudeCodeAddsOnlyDenials(t *testing.T) {
	d, records := fixtureRecords(t, "claude")
	added := 0
	for _, f := range records {
		got, before := d.Map(f.record), d.mapBefore(f.record)
		if len(got) < len(before) {
			t.Errorf("%s, record %d: %d events, fewer than the %d before", f.fixture, f.n, len(got), len(before))
			continue
		}
		g, err := json.Marshal(got[:len(before)])
		if err != nil {
			t.Fatal(err)
		}
		w, err := json.Marshal(before)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(g, w) {
			t.Errorf("%s, record %d:\n got %s\nwant %s first", f.fixture, f.n, g, w)
		}
		for _, e := range got[len(before):] {
			added++
			if e.Type != "dev.qory.runtime.tool_denied" || !rejected(f.record) {
				t.Errorf("%s, record %d: added %s %v", f.fixture, f.n, e.Type, e.Data)
			}
		}
	}
	if added == 0 {
		t.Error("no fixture added a tool_denied")
	}
}

// rejected reports whether the record has a tool_result_meta element whose
// permission_decision.decision is reject.
func rejected(r Record) bool {
	list, _ := r.Record["tool_result_meta"].([]any)
	for _, e := range list {
		m, _ := e.(map[string]any)
		if v, _ := lookup(m, "permission_decision.decision"); v == "reject" {
			return true
		}
	}
	return false
}
