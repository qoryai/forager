package parents_test

import (
	"fmt"
	"io/fs"
	"reflect"
	"strings"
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

// TestTheFirstTextOfAnEarlyFailureCounts pins an MCP call that failed with two texts,
// read before the call's start: the error is the first text, as after the start.
func TestTheFirstTextOfAnEarlyFailureCounts(t *testing.T) {
	c := newCodexCalls(t)
	text := func(s string) any { return map[string]any{"type": "text", "text": s} }
	c.m.Handle(descriptor.Record{Source: "session_file", Record: map[string]any{"type": "event_msg", "payload": map[string]any{"type": "item_completed",
		"item": map[string]any{"type": "McpToolCall", "id": "t1", "status": "failed", "result": map[string]any{"content": []any{text("first"), text("second")}}}}}})
	c.hook("PreToolUse", "t1")
	if want := []string{"tool_started t1", `tool_failed t1 "first"`}; !reflect.DeepEqual(c.seen, want) {
		t.Errorf("events %q; want %q", c.seen, want)
	}
}

// TestADeniedCallHasNoFailure pins a ToolDenied that a hook reports, after the call's
// start and before it: a failure of the call gives nothing, before the start too, while a
// second denial and a PostToolUse pass on.
func TestADeniedCallHasNoFailure(t *testing.T) {
	c := newCodexCalls(t)
	c.hook("PreToolUse", "t1")
	c.hook("ToolDenied", "t1")
	c.failed("t1", 3, "")
	c.hook("ToolDenied", "t1")
	c.hook("PostToolUse", "t1")

	c.failed("t2", 3, "")
	c.hook("ToolDenied", "t2")
	c.failed("t2", 3, "")
	c.hook("PreToolUse", "t2")
	c.failed("t2", 3, "")
	if want := []string{"tool_started t1", "tool_denied t1", "tool_denied t1", "tool_finished t1", "tool_denied t2", "tool_started t2"}; !reflect.DeepEqual(c.seen, want) {
		t.Errorf("events %q; want %q", c.seen, want)
	}
}

// TestEachEventOfACallHasTheToolWithoutItsPrefix pins tools.drop_prefixes on a call's
// start, end, failure and denial.
func TestEachEventOfACallHasTheToolWithoutItsPrefix(t *testing.T) {
	c := newCodexCalls(t)
	hook := func(event, id string) {
		c.m.Handle(descriptor.Record{Source: "hooks", Record: map[string]any{"hook_event_name": event, "session_id": "s1",
			"tool_name": "collaborationwait_agent", "tool_use_id": id, "tool_input": map[string]any{}, "reason": "no"}})
		if c.last.Data["tool"] != "wait_agent" {
			t.Errorf("%s has the tool %v; want wait_agent", c.last.Type, c.last.Data["tool"])
		}
	}
	hook("PreToolUse", "t1")
	hook("PostToolUse", "t1")
	hook("PreToolUse", "t2")
	c.failed("t2", 3, "")
	if c.last.Type != "dev.qory.runtime.tool_failed" || c.last.Data["tool"] != "wait_agent" {
		t.Errorf("the failure is %v; want a tool_failed of wait_agent", c.last)
	}
	hook("ToolDenied", "t3")
}

// TestTheMapperKeepsCallsUpToItsLimits pins the limits of the starts and of the early
// failures the mapper keeps, 1024 of each and 16 MiB together: the failure of a call
// past one gives nothing, and the call finishes as its hook says. The end or the
// denial of a call makes room, and the failure of a call that has an end takes none.
func TestTheMapperKeepsCallsUpToItsLimits(t *testing.T) {
	large := map[string]any{"nested": []any{strings.Repeat("x", 1<<20)}}
	small := map[string]any{"command": "x"}
	start := func(c *codexCalls, id string, input map[string]any) {
		c.m.Handle(descriptor.Record{Source: "hooks", Record: map[string]any{"hook_event_name": "PreToolUse", "session_id": "s1",
			"tool_name": "Bash", "tool_use_id": id, "tool_input": input}})
	}
	for name, l := range map[string]struct {
		n     int
		input map[string]any
	}{"1024 starts": {1024, small}, "16 MiB of starts": {15, large}} {
		t.Run(name, func(t *testing.T) {
			c := newCodexCalls(t)
			for i := range l.n {
				start(c, fmt.Sprint("t", i), l.input)
			}
			c.seen = nil
			start(c, "past", l.input)
			c.failed("past", 3, "")
			c.hook("PostToolUse", "past")
			c.failed("t0", 3, "")
			start(c, "next", l.input)
			c.failed("next", 3, "")
			if want := []string{"tool_started past", "tool_finished past", `tool_failed t0 "Exit code 3"`,
				"tool_started next", `tool_failed next "Exit code 3"`}; !reflect.DeepEqual(c.seen, want) {
				t.Errorf("events %q; want %q", c.seen, want)
			}
		})
	}
	t.Run("1024 denied calls", func(t *testing.T) {
		c := newCodexCalls(t)
		for i := range 1024 {
			before, after := fmt.Sprint("before", i), fmt.Sprint("after", i)
			c.hook("ToolDenied", before)
			c.hook("PreToolUse", before)
			c.hook("PreToolUse", after)
			c.hook("ToolDenied", after)
		}
		c.seen = nil
		c.hook("PreToolUse", "next")
		c.failed("next", 3, "")
		if want := []string{"tool_started next", `tool_failed next "Exit code 3"`}; !reflect.DeepEqual(c.seen, want) {
			t.Errorf("events %q; want %q", c.seen, want)
		}
	})
	t.Run("1024 early failures", func(t *testing.T) {
		c := newCodexCalls(t)
		for i := range 1024 {
			id := fmt.Sprint("ended", i)
			c.hook("PreToolUse", id)
			c.hook("PostToolUse", id)
			c.failed(id, 3, "")
		}
		for i := range 1025 {
			c.failed(fmt.Sprint("t", i), 3, "")
		}
		c.seen = nil
		for _, id := range []string{"t1023", "t1024"} {
			c.hook("PreToolUse", id)
			c.hook("PostToolUse", id)
		}
		if want := []string{"tool_started t1023", `tool_failed t1023 "Exit code 3"`, "tool_started t1024", "tool_finished t1024"}; !reflect.DeepEqual(c.seen, want) {
			t.Errorf("events %q; want %q", c.seen, want)
		}
	})
}
