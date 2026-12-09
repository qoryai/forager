package parents_test

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/qoryai/forager/session/internal/descriptor"
	"github.com/qoryai/forager/session/internal/parents"
)

// callsDoc is a descriptor whose calls open a call at a tool_use block and end it at a
// tool_result block, whose denial rule copies the tool, the agent's type and the result
// text from the call, and whose hooks report tool calls and subagent starts.
const callsDoc = `version: 1
runtime: amp
sources: {output: {format: jsonl}}
parent:
  source: output
  match: {agent_id: {present: true}}
  agent_id: agent_id
  tool_use_id: parent_tool_use_id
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
  - source: hooks
    match: {hook_event_name: PreToolUse}
    type: dev.qory.runtime.tool_started
    data: {session_id: session_id, tool: tool_name, tool_use_id: tool_use_id, input: tool_input, agent_id: agent_id}
  - source: hooks
    match: {hook_event_name: SubagentStart}
    type: dev.qory.runtime.subagent_started
    data: {session_id: session_id, agent_id: agent_id, agent_type: agent_type}
  - source: output
    match: {type: user, each.type: tool_result}
    each: message.content
    type: dev.qory.runtime.tool_result
    data: {session_id: session_id, agent_id: agent_id, tool_use_id: each.tool_use_id, content: each.content}
  - source: output
    match: {type: user, each.decision: reject}
    each: meta
    type: dev.qory.runtime.tool_denied
    data: {session_id: session_id, agent_id: agent_id, tool_use_id: each.id}
    from_call: [tool, agent_type, message]
`

// callsSession is a mapper of callsDoc and every event it wrote.
type callsSession struct {
	t      *testing.T
	m      *parents.Mapper
	events []descriptor.Event
}

func newCallsSession(t *testing.T) *callsSession {
	t.Helper()
	d, err := descriptor.Parse("amp.yaml", []byte(callsDoc))
	if err != nil {
		t.Fatal(err)
	}
	s := &callsSession{t: t}
	s.m = parents.New(d, func(e descriptor.Event) { s.events = append(s.events, e) }, &clock{})
	return s
}

func (s *callsSession) record(source, js string) {
	s.t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(js), &m); err != nil {
		s.t.Fatal(err)
	}
	s.m.Handle(descriptor.Record{Source: source, Record: m})
}

// use is a tool_use block of the agent, "" for the main conversation, with a
// subagent's type when the agent is one.
func (s *callsSession) use(agent, id, tool string) {
	if agent == "" {
		s.record("output", fmt.Sprintf(`{"type":"assistant","session_id":"s1","message":{"content":[{"type":"tool_use","id":%q,"name":%q,"input":{}}]}}`, id, tool))
		return
	}
	s.record("output", fmt.Sprintf(`{"type":"assistant","session_id":"s1","agent_id":%q,"subagent_type":"Explore","message":{"content":[{"type":"tool_use","id":%q,"name":%q,"input":{}}]}}`, agent, id, tool))
}

// result is the tool_result line of the call, with its content as JSON and a meta
// element with the decision.
func (s *callsSession) result(id, content, decision string) {
	s.record("output", fmt.Sprintf(`{"type":"user","session_id":"s1","message":{"content":[{"type":"tool_result","tool_use_id":%q,"content":%s}]},"meta":[{"id":%q,"decision":%q}]}`, id, content, id, decision))
}

// denials is the data of each tool_denied the mapper wrote.
func (s *callsSession) denials() []map[string]any {
	var out []map[string]any
	for _, e := range s.events {
		if e.Type == "dev.qory.runtime.tool_denied" {
			out = append(out, e.Data)
		}
	}
	return out
}

// TestADenialTakesItsToolFromTheCall pins from_call: a rejected call of the main
// conversation gets the tool's name and the result text from its call, and no
// agent_type, which its tool_use line does not have; a subagent's call gets the
// subagent's type too. The tool_result comes before the denial, both from the result
// line. A call that was accepted gets no denial.
func TestADenialTakesItsToolFromTheCall(t *testing.T) {
	s := newCallsSession(t)
	s.use("", "t1", "Read")
	s.result("t1", `"File is denied."`, "reject")
	s.use("a1", "t2", "Bash")
	s.result("t2", `"Denied by a hook."`, "reject")
	s.use("", "t3", "Bash")
	s.result("t3", `"Exit code 1"`, "accept")
	want := []map[string]any{
		{"session_id": "s1", "tool_use_id": "t1", "tool": "Read", "message": "File is denied."},
		{"session_id": "s1", "tool_use_id": "t2", "tool": "Bash", "agent_type": "Explore", "message": "Denied by a hook."},
	}
	if got := s.denials(); !reflect.DeepEqual(got, want) {
		t.Errorf("denials:\n %v\nwant\n %v", got, want)
	}
	var types []string
	for _, e := range s.events {
		types = append(types, e.Type)
	}
	wantTypes := []string{
		"dev.qory.runtime.tool_result", "dev.qory.runtime.tool_denied",
		"dev.qory.runtime.tool_result", "dev.qory.runtime.tool_denied",
		"dev.qory.runtime.tool_result",
	}
	if !reflect.DeepEqual(types, wantTypes) {
		t.Errorf("types %v, want %v", types, wantTypes)
	}
}

// TestADenialOfAnUnknownCallIsNotWritten pins that the mapper writes no event of a rule
// with from_call when no call of its id is open: a call whose tool_use line never came,
// and a call that its first result line ended, which a second result line names again.
func TestADenialOfAnUnknownCallIsNotWritten(t *testing.T) {
	s := newCallsSession(t)
	s.result("t1", `"denied"`, "reject")
	s.use("", "t2", "Bash")
	s.result("t2", `"Exit code 1"`, "accept")
	s.result("t2", `"denied"`, "reject")
	if got := s.denials(); got != nil {
		t.Errorf("denials %v; want none", got)
	}
	if len(s.events) != 3 {
		t.Errorf("%d events, want the 3 tool_result", len(s.events))
	}
}

// TestADenialWithResultBlocksHasNoMessage pins that a result of blocks, no string,
// sets no message of the call: the denial is written without one.
func TestADenialWithResultBlocksHasNoMessage(t *testing.T) {
	s := newCallsSession(t)
	s.use("", "t1", "Bash")
	s.result("t1", `[{"type":"text","text":"denied"}]`, "reject")
	want := []map[string]any{{"session_id": "s1", "tool_use_id": "t1", "tool": "Bash"}}
	if got := s.denials(); !reflect.DeepEqual(got, want) {
		t.Errorf("denials %v; want %v", got, want)
	}
}

// TestACallSetsNoParent pins that calls leave parent_agent_id to tool_started: the
// tool_use block of a subagent's call sets no parent for the subagent the call
// starts, and a tool_started's agent still sets one after its call has ended.
func TestACallSetsNoParent(t *testing.T) {
	s := newCallsSession(t)
	s.record("output", `{"type":"system","subtype":"init","session_id":"s1"}`)
	s.use("a1", "toolu_A", "Agent")
	s.record("output", `{"type":"user","session_id":"s1","agent_id":"a2","parent_tool_use_id":"toolu_A","message":{"content":[]}}`)
	s.record("hooks", `{"hook_event_name":"SubagentStart","session_id":"s1","agent_id":"a2","agent_type":"Explore"}`)
	s.use("a1", "toolu_B", "Agent")
	s.record("hooks", `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Agent","tool_use_id":"toolu_B","tool_input":{},"agent_id":"a1"}`)
	s.result("toolu_B", `"started"`, "accept")
	s.record("output", `{"type":"user","session_id":"s1","agent_id":"a3","parent_tool_use_id":"toolu_B","message":{"content":[]}}`)
	s.record("hooks", `{"hook_event_name":"SubagentStart","session_id":"s1","agent_id":"a3","agent_type":"Explore"}`)
	var parents []any
	for _, e := range s.events {
		if e.Type == "dev.qory.runtime.subagent_started" {
			parents = append(parents, e.Data["parent_agent_id"])
		}
	}
	if want := []any{nil, "a1"}; !reflect.DeepEqual(parents, want) {
		t.Errorf("parents %v, want %v", parents, want)
	}
}

// TestAMainAgentCallLeavesTheMapAtItsResult pins that the mapper forgets a call of the
// main agent at its tool_result line, with a tool_started of the main agent or none,
// and keeps a call whose tool_started reported a subagent, for parent_agent_id.
func TestAMainAgentCallLeavesTheMapAtItsResult(t *testing.T) {
	s := newCallsSession(t)
	s.use("", "t1", "Read")
	s.record("hooks", `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Bash","tool_use_id":"t2","tool_input":{}}`)
	s.use("", "t2", "Bash")
	s.use("a1", "t3", "Agent")
	s.record("hooks", `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"Agent","tool_use_id":"t3","tool_input":{},"agent_id":"a1"}`)
	if n := parents.KnownCalls(s.m); n != 3 {
		t.Fatalf("%d calls before the results, want 3", n)
	}
	s.result("t1", `"ok"`, "accept")
	s.result("t2", `"ok"`, "accept")
	s.result("t3", `"ok"`, "accept")
	if n := parents.KnownCalls(s.m); n != 1 {
		t.Errorf("%d calls after the results, want 1, the subagent's", n)
	}
}
