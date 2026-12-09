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

// TestCodexGivesTheSameEventsAsBefore pins that a descriptor of another runtime, Codex,
// produces the same events with Map as before a record could produce the events of
// more than one each path: for every record of every Codex fixture, the JSON of Map's events is
// byte for byte that of mapBefore's.
func TestCodexGivesTheSameEventsAsBefore(t *testing.T) {
	const dir = "runtimes/codex"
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
	records := 0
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
			records++
			got, err := json.Marshal(d.Map(r))
			if err != nil {
				t.Fatal(err)
			}
			want, err := json.Marshal(d.mapBefore(r))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s, record %d:\n got %s\nwant %s", c.Name(), n, got, want)
			}
		}
	}
	if records == 0 {
		t.Fatal("the Codex fixtures have no record")
	}
}
