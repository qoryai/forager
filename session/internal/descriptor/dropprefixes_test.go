package descriptor_test

import (
	"testing"

	"github.com/qoryai/forager/session/internal/descriptor"
)

// TestTheToolOfAnEventHasNoPrefix pins tools.drop_prefixes: the longest prefix goes, a
// name that is only a prefix stays, and so does an MCP tool's name and a name with a
// prefix inside. A rule's match and a call's fields: the match sees the record's name,
// and the fields have the name without the prefix.
func TestTheToolOfAnEventHasNoPrefix(t *testing.T) {
	d, err := descriptor.Parse("amp.yaml", []byte(`version: 1
runtime: amp
sources: {output: {format: jsonl}}
tools:
  drop_prefixes: [agent, agent_v1, age]
  summary: {Bash: command}
calls:
  - source: output
    match: {type: call}
    tool_use_id: id
    data: {tool: name}
rules:
  - source: output
    match: {type: call, name: agentonly}
    type: dev.qory.runtime.notification
    data: {session_id: session_id, message: name}
  - source: output
    match: {type: call}
    type: dev.qory.runtime.tool_started
    data: {session_id: session_id, tool: name, tool_use_id: id, input: input}
`))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"agentwait": "wait", "agent_v1wait": "wait", "agent_v1": "agent_v1", "agent": "agent",
		"mcp__agent__wait": "mcp__agent__wait", "Bash": "Bash", "wait_agent": "wait_agent",
	} {
		rec := descriptor.Record{Source: "output", Record: map[string]any{"type": "call", "session_id": "s1", "name": name, "id": "t1", "input": map[string]any{}}}
		if got := d.Map(rec); len(got) != 1 || got[0].Data["tool"] != want {
			t.Errorf("%s: %v; want the tool %s", name, got, want)
		}
		if got := d.CallFields(rec); len(got) != 1 || got[0].Fields["tool"] != want {
			t.Errorf("%s: the call's fields are %v; want the tool %s", name, got, want)
		}
		if rec.Record["name"] != name {
			t.Errorf("%s: the record has %v", name, rec.Record["name"])
		}
	}
	rec := map[string]any{"type": "call", "session_id": "s1", "name": "agentonly", "id": "t1"}
	if got := d.Map(descriptor.Record{Source: "output", Record: rec}); len(got) != 1 || got[0].Data["message"] != "agentonly" {
		t.Errorf("a match on the name with its prefix gives %v", got)
	}
}
