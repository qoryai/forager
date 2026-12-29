package parents_test

import (
	"fmt"
	"io/fs"
	"reflect"
	"testing"

	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/session/internal/descriptor"
	"github.com/qoryai/forager/session/internal/parents"
)

// codexCalls gives a mapper of Codex's descriptor the hooks and the failures of calls,
// and lists each event as its type and the call's id, and its error if it has one.
type codexCalls struct {
	m    *parents.Mapper
	seen []string
	last descriptor.Event
}

func newCodexCalls(t *testing.T) *codexCalls {
	t.Helper()
	b, err := fs.ReadFile(contracts.FS, "runtimes/codex/descriptor.yaml")
	if err != nil {
		t.Fatal(err)
	}
	d, err := descriptor.Parse("descriptor.yaml", b)
	if err != nil {
		t.Fatal(err)
	}
	c := &codexCalls{}
	c.m = parents.New(d, func(e descriptor.Event) {
		s := fmt.Sprint(e.Type[len("dev.qory.runtime."):], " ", e.Data["tool_use_id"])
		if text, ok := e.Data["error"]; ok {
			s += fmt.Sprintf(" %q", text)
		}
		c.seen, c.last = append(c.seen, s), e
	}, &clock{})
	return c
}

func (c *codexCalls) hook(event, id string) {
	c.m.Handle(descriptor.Record{Source: "hooks", Record: map[string]any{"hook_event_name": event, "session_id": "s1", "agent_id": "a1",
		"agent_type": "reader", "tool_name": "Bash", "tool_use_id": id, "tool_input": map[string]any{"command": "x"}, "tool_response": ""}})
}

func (c *codexCalls) failed(id string, code float64, output string) {
	c.m.Handle(descriptor.Record{Source: "session_file", Record: map[string]any{"type": "event_msg", "payload": map[string]any{"type": "item_completed",
		"item": map[string]any{"type": "CommandExecution", "id": id, "status": "failed", "exit_code": code, "aggregated_output": output}}}})
}

// TestAFailureFromASessionFileIsTheEndOfItsCall pins one end per call, with the data of
// its start: a failure before the PostToolUse takes its place, one after it gives
// nothing, a second one gives nothing, one read before the start follows the start, one
// of a call that no hook started gives nothing, and exit code 1 with no output leaves
// the call finished.
func TestAFailureFromASessionFileIsTheEndOfItsCall(t *testing.T) {
	c := newCodexCalls(t)
	c.hook("PreToolUse", "t1")
	c.failed("t1", 3, "oops\n")
	want := map[string]any{"session_id": "s1", "agent_id": "a1", "agent_type": "reader", "tool": "Bash", "tool_use_id": "t1",
		"input": map[string]any{"command": "x"}, "error": "Exit code 3\noops"}
	if !reflect.DeepEqual(c.last.Data, want) {
		t.Errorf("the failure's data is %v; want %v", c.last.Data, want)
	}
	c.failed("t1", 3, "oops\n")
	c.hook("PostToolUse", "t1")

	c.hook("PreToolUse", "t2")
	c.hook("PostToolUse", "t2")
	c.failed("t2", 3, "")

	c.failed("t3", 127, "not found")
	c.hook("PreToolUse", "t3")
	c.hook("PostToolUse", "t3")

	c.failed("nobody", 3, "")

	c.hook("PreToolUse", "t4")
	c.failed("t4", 1, "")
	c.hook("PostToolUse", "t4")
	c.m.Close()
	if want := []string{
		"tool_started t1", `tool_failed t1 "Exit code 3\noops"`,
		"tool_started t2", "tool_finished t2",
		"tool_started t3", `tool_failed t3 "Exit code 127\nnot found"`,
		"tool_started t4", "tool_finished t4",
	}; !reflect.DeepEqual(c.seen, want) {
		t.Errorf("events\n %q\nwant\n %q", c.seen, want)
	}
}

// TestTheMapperKeepsAtMost256EarlyFailures pins the limit: the failure of the 257th call
// read before its start is dropped, and the call finishes as its hook says.
func TestTheMapperKeepsAtMost256EarlyFailures(t *testing.T) {
	c := newCodexCalls(t)
	for i := range 257 {
		c.failed(fmt.Sprint("t", i), 3, "")
	}
	for _, id := range []string{"t255", "t256"} {
		c.hook("PreToolUse", id)
		c.hook("PostToolUse", id)
	}
	if want := []string{"tool_started t255", `tool_failed t255 "Exit code 3"`, "tool_started t256", "tool_finished t256"}; !reflect.DeepEqual(c.seen, want) {
		t.Errorf("events %q; want %q", c.seen, want)
	}
}
