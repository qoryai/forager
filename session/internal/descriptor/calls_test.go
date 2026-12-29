package descriptor_test

import (
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/session/internal/descriptor"
)

// pathsDoc is a descriptor whose rules read two arrays of a user line, the blocks of
// message.content and the elements of meta, after a rule without each for a system
// line and before one for any user line.
const pathsDoc = `version: 1
runtime: amp
sources: {output: {format: jsonl}}
rules:
  - source: output
    match: {type: system}
    type: dev.qory.runtime.notification
    data: {session_id: session_id, kind: subtype}
  - source: output
    match: {type: user, each.type: text}
    each: message.content
    type: dev.qory.runtime.text
    data: {session_id: session_id, text: each.text, kind: each.type}
  - source: output
    match: {each.decision: reject}
    each: meta
    type: dev.qory.runtime.tool_denied
    data: {session_id: session_id, tool_use_id: each.id, tool: each.tool}
  - source: output
    match: {type: user, each.type: tool_result}
    each: message.content
    type: dev.qory.runtime.tool_result
    data: {session_id: session_id, tool_use_id: each.tool_use_id, content: each.content}
  - source: output
    match: {type: user}
    type: dev.qory.runtime.notification
    data: {session_id: session_id, kind: type}
`

// TestARecordGivesTheEventsOfEachEachPath pins how one record meets rules of two each
// paths. A user line with text blocks, a tool result and two rejected elements of meta
// produces the events of message.content, each block by the first rule of that path from
// the first one that matched, and then those of meta, in the order of the paths' first
// rules that match; the rule without each after them produces nothing. A line whose
// blocks match no rule produces the events of meta alone. A line that matches no rule
// with each produces the event of the rule without each. A rule without each that
// matches first produces its event
// alone, though a rule with each matches the line too.
func TestARecordGivesTheEventsOfEachEachPath(t *testing.T) {
	d := parse(t, pathsDoc)
	denied := func(id string) descriptor.Event {
		return descriptor.Event{Type: "dev.qory.runtime.tool_denied", Data: map[string]any{"session_id": "s1", "tool_use_id": id, "tool": "Bash"}}
	}
	for _, c := range []struct {
		name, line string
		want       []descriptor.Event
	}{
		{"both paths", `{"type":"user","session_id":"s1",
			"message":{"content":[{"type":"text","text":"one"},{"type":"tool_result","tool_use_id":"t1","content":"no"},{"type":"text","text":"two"}]},
			"meta":[{"id":"t1","decision":"reject","tool":"Bash"},{"id":"t2","decision":"accept","tool":"Bash"},{"id":"t3","decision":"reject","tool":"Bash"}]}`,
			[]descriptor.Event{
				{Type: "dev.qory.runtime.text", Data: map[string]any{"session_id": "s1", "text": "one", "kind": "text"}},
				{Type: "dev.qory.runtime.tool_result", Data: map[string]any{"session_id": "s1", "tool_use_id": "t1", "content": "no"}},
				{Type: "dev.qory.runtime.text", Data: map[string]any{"session_id": "s1", "text": "two", "kind": "text"}},
				denied("t1"),
				denied("t3"),
			}},
		{"meta alone", `{"type":"user","session_id":"s1","message":{"content":[{"type":"image"}]},"meta":[{"id":"t1","decision":"reject","tool":"Bash"}]}`,
			[]descriptor.Event{denied("t1")}},
		{"neither path", `{"type":"user","session_id":"s1","message":{"content":[{"type":"image"}]},"meta":[{"id":"t1","decision":"accept"}]}`,
			[]descriptor.Event{{Type: "dev.qory.runtime.notification", Data: map[string]any{"session_id": "s1", "kind": "user"}}}},
		{"no each first", `{"type":"system","subtype":"init","session_id":"s1","meta":[{"id":"t1","decision":"reject","tool":"Bash"}]}`,
			[]descriptor.Event{{Type: "dev.qory.runtime.notification", Data: map[string]any{"session_id": "s1", "kind": "init"}}}},
	} {
		if got := d.Map(output(t, c.line)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: Map =\n %+v\nwant\n %+v", c.name, got, c.want)
		}
	}
}

// callsDoc is a descriptor whose calls open a call at a tool_use block and end it at a
// tool_result block, and whose rule copies the tool's name from the call.
const callsDoc = `version: 1
runtime: amp
sources: {output: {format: jsonl}}
calls:
  - source: output
    match: {type: assistant, each.type: tool_use}
    each: message.content
    tool_use_id: each.id
    data: {tool: each.name, agent_type: subagent_type}
  - source: output
    match: {type: user, each.type: tool_result}
    each: message.content
    tool_use_id: each.tool_use_id
    data: {message: each.content}
rules:
  - source: output
    match: {type: user, each.decision: reject}
    each: meta
    type: dev.qory.runtime.tool_denied
    data: {session_id: session_id, tool_use_id: each.id}
    from_call: [tool, agent_type, message]
`

// TestCallFieldsReadsTheCalls pins CallFields: each block of an entry's array that
// matches the entry sets the entry's fields of the call of its id, with Opens for the
// first entry and Ends for the last. A field whose value is no string, number or bool,
// or whose path does not exist, is left out; a block whose id is empty, null or no
// string sets nothing; a record of another source, and a descriptor without calls,
// set nothing. Map produces the rule's event with its from_call, and no field from it.
func TestCallFieldsReadsTheCalls(t *testing.T) {
	d := parse(t, callsDoc)
	got := d.CallFields(output(t, `{"type":"assistant","subagent_type":"Explore","message":{"content":[
		{"type":"text","text":"one"},
		{"type":"tool_use","id":"t1","name":"Read"},
		{"type":"tool_use","id":"","name":"Read"},
		{"type":"tool_use","id":null,"name":"Read"},
		{"type":"tool_use","id":7,"name":"Read"},
		{"type":"tool_use","id":"t2","name":["Read"]}]}}`))
	want := []descriptor.CallFields{
		{ToolUseID: "t1", Fields: map[string]any{"tool": "Read", "agent_type": "Explore"}, Opens: true},
		{ToolUseID: "t2", Fields: map[string]any{"agent_type": "Explore"}, Opens: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("CallFields of a tool_use line =\n %+v\nwant\n %+v", got, want)
	}
	got = d.CallFields(output(t, `{"type":"user","message":{"content":[
		{"type":"tool_result","tool_use_id":"t1","content":"denied"},
		{"type":"tool_result","tool_use_id":"t2","content":[{"type":"text","text":"a block"}]},
		{"type":"tool_result","tool_use_id":"t3","content":42},
		{"type":"tool_result","tool_use_id":"t4","content":false}]}}`))
	want = []descriptor.CallFields{
		{ToolUseID: "t1", Fields: map[string]any{"message": "denied"}, Ends: true},
		{ToolUseID: "t2", Fields: map[string]any{}, Ends: true},
		{ToolUseID: "t3", Fields: map[string]any{"message": float64(42)}, Ends: true},
		{ToolUseID: "t4", Fields: map[string]any{"message": false}, Ends: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("CallFields of a tool_result line =\n %+v\nwant\n %+v", got, want)
	}
	hooks := descriptor.Record{Source: descriptor.SourceHooks, Record: map[string]any{"type": "assistant", "message": map[string]any{"content": []any{map[string]any{"type": "tool_use", "id": "t1", "name": "Read"}}}}}
	if got := d.CallFields(hooks); got != nil {
		t.Errorf("a record of another source set %+v", got)
	}
	if got := parse(t, eachDoc).CallFields(output(t, `{"type":"assistant","message":{"content":[{"type":"tool_use","id":"t1","name":"Read"}]}}`)); got != nil {
		t.Errorf("a descriptor without calls set %+v", got)
	}
	events := d.Map(output(t, `{"type":"user","session_id":"s1","meta":[{"id":"t1","decision":"reject"}]}`))
	wantEvents := []descriptor.Event{{Type: "dev.qory.runtime.tool_denied", Data: map[string]any{"session_id": "s1", "tool_use_id": "t1"}, FromCall: []string{"tool", "agent_type", "message"}}}
	if !reflect.DeepEqual(events, wantEvents) {
		t.Errorf("Map =\n %+v\nwant\n %+v", events, wantEvents)
	}
}

// TestAnEntryOfCallsWithoutEachReadsTheRecord pins an entry without each: a record that
// matches it sets fields of one call, and an entry that is first and last both opens and ends it.
func TestAnEntryOfCallsWithoutEachReadsTheRecord(t *testing.T) {
	d := parse(t, `version: 1
runtime: amp
sources: {hooks: {install: claude-settings, events: [PreToolUse]}}
calls:
  - source: hooks
    match: {hook_event_name: PreToolUse}
    tool_use_id: tool_use_id
    data: {tool: tool_name}
rules:
  - source: hooks
    match: {hook_event_name: PreToolUse}
    type: dev.qory.runtime.tool_denied
    data: {session_id: session_id, tool_use_id: tool_use_id}
    from_call: [tool]
`)
	got := d.CallFields(descriptor.Record{Source: descriptor.SourceHooks, Record: map[string]any{"hook_event_name": "PreToolUse", "tool_use_id": "t1", "tool_name": "Bash"}})
	want := []descriptor.CallFields{{ToolUseID: "t1", Fields: map[string]any{"tool": "Bash"}, Opens: true, Ends: true}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("CallFields =\n %+v\nwant\n %+v", got, want)
	}
}

// TestFromCallIsChecked pins what the session refuses of calls and from_call: a rule
// with from_call and no tool_use_id in data, a field of from_call that no entry of
// calls sets, a field in both data and from_call, and, by the schema, a from_call or
// a field of an entry's data that is tool_use_id, session or dotted, and an entry
// without tool_use_id.
func TestFromCallIsChecked(t *testing.T) {
	for _, c := range []struct {
		from, to, want string
	}{
		{"data: {session_id: session_id, tool_use_id: each.id}", "data: {session_id: session_id}", "add tool_use_id to data"},
		{"from_call: [tool, agent_type, message]", "from_call: [tool, kind]", "add kind to the data of an entry of calls"},
		{"data: {session_id: session_id, tool_use_id: each.id}", "data: {session_id: session_id, tool_use_id: each.id, tool: each.name}", "set the field tool in one of data, sum, text, set, from_started or from_call, not in data and from_call"},
		{"from_call: [tool, agent_type, message]", "from_call: [tool_use_id]", "from_call"},
		{"data: {message: each.content}", "data: {session: each.content}", "invalid propertyName 'session'"},
		{"data: {message: each.content}", "data: {message.text: each.content}", "invalid propertyName 'message.text'"},
		{"    tool_use_id: each.tool_use_id\n", "", "calls"},
	} {
		doc := strings.Replace(callsDoc, c.from, c.to, 1)
		if doc == callsDoc {
			t.Fatalf("%q is not in the document", c.from)
		}
		_, err := descriptor.Parse("amp.yaml", []byte(doc))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v; want %q", c.to, err, c.want)
		}
	}
	none := strings.Replace(callsDoc, callsDoc[strings.Index(callsDoc, "calls:"):strings.Index(callsDoc, "rules:")], "", 1)
	if _, err := descriptor.Parse("amp.yaml", []byte(none)); err == nil || !strings.Contains(err.Error(), "add tool to the data of an entry of calls") {
		t.Errorf("from_call without calls: %v", err)
	}
}

// TestTheCallsFixturesAreRefused pins the contract's refused fixtures of calls and
// from_call: each fails Parse, the schema ones by the schema and the beyond-schema ones
// by the session's check of from_call.
func TestTheCallsFixturesAreRefused(t *testing.T) {
	for name, want := range map[string]string{
		"descriptor-from-call-tool-use-id.yaml":                  "at '/rules/0/from_call/1': 'not' failed",
		"descriptor-calls-data-dotted.yaml":                      "invalid propertyName 'tool.name'",
		"descriptor-calls-no-tool-use-id.yaml":                   "missing property 'tool_use_id'",
		"descriptor-beyond-schema-from-call-no-tool-use-id.yaml": "add tool_use_id to data",
		"descriptor-beyond-schema-from-call-unset.yaml":          "add message to the data of an entry of calls",
	} {
		b, err := fs.ReadFile(contracts.FS, "fixtures/invalid/"+name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := descriptor.Parse(name, b); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %q", name, err, want)
		}
	}
}
