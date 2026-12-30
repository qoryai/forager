// Package parents maps a session's records to its runtime's events and sets
// parent_agent_id on each dev.qory.runtime.subagent_started whose subagent another
// subagent started.
//
// A runtime that implements [Linker] reports, in some records, a subagent's id and the
// id of the tool call that started it: a link. The [Mapper] keeps, for each
// dev.qory.runtime.tool_started it wrote, the agent that made the call, so the agent of
// a link's call is the subagent's parent when that agent is a subagent. The link may
// come after the subagent's start: once the mapper has read a record of the output
// source, it keeps a subagent's start and the hook events after it back until the
// subagent's link arrives, for at most [Hold], and then writes them in their order.
// The mapper returns at once while it keeps events back; a timer writes them.
//
// The mapper sets line on each event of a record of the output source, the record's
// line on the runtime's standard output, and leaves line out of every other event,
// whatever the runtime's Map returns.
//
// For an event whose rule lists fields in from_started, the mapper copies each from
// the last dev.qory.runtime.started of the main agent it mapped, the one without
// agent_id. It writes no such event before that start, or when the start has no
// such field: the event would lack a field its rule gives it.
//
// A runtime that implements [Caller] reports fields of a tool call, such as the tool's
// name, in some records, by the call's id: the first entry of its calls opens the call
// and the last ends it. The mapper keeps the fields of each open call, and for an event
// whose rule lists fields in from_call, copies each the call has from the open call
// with the event's tool_use_id. It writes no such event when no call of that id is
// open. A record's fields count for the events of the same record, and a call the
// record ends is closed after them.
//
// A runtime that implements [Filer] also reports its failed calls and its subagents' texts
// in its session files. A text whose agent_id is the session_id of that start is the main
// agent's, which the output has, and the mapper writes none.
// A call has one end. The mapper gives a failure the data of its call's
// dev.qory.runtime.tool_started, so it writes none for a call that no hook started, and
// after it leaves out the call's dev.qory.runtime.tool_finished. A call that was denied
// has no failure.
package parents

import (
	"maps"
	"sync"
	"time"

	"github.com/qoryai/forager/session/internal/descriptor"
)

// Hold is how long the mapper keeps a subagent's start back when the subagent's link
// has not arrived.
const Hold = 5 * time.Second

// The event types and fields the mapper reads and writes.
const (
	runtimeStarted  = "dev.qory.runtime.started"
	runtimeText     = "dev.qory.runtime.text"
	toolStarted     = "dev.qory.runtime.tool_started"
	toolFinished    = "dev.qory.runtime.tool_finished"
	toolDenied      = "dev.qory.runtime.tool_denied"
	subagentStarted = "dev.qory.runtime.subagent_started"
	fieldToolUseID  = "tool_use_id"
	fieldAgentID    = "agent_id"
	fieldSessionID  = "session_id"
	fieldParent     = "parent_agent_id"
	fieldLine       = "line"
	fieldError      = "error"
)

// maxHeld is the most calls without an end whose tool_started the mapper keeps for a
// failure, and the most failures it keeps until the tool_started of their call: the hook
// of a call reaches the session beside the session file. maxHeldSize is the most bytes
// of both together, by [size]. Past a limit it keeps no more: the call then has the end
// that its hooks give, and its failure gives none.
const (
	maxHeld     = 1024
	maxHeldSize = 16 << 20
)

// Runtime is what the mapper maps a record with.
type Runtime interface {
	Map(descriptor.Record) []descriptor.Event
}

// Linker is implemented by a runtime whose records report which tool call started a
// subagent: Link returns the subagent's id, the call's id and true for such a record.
type Linker interface {
	Link(descriptor.Record) (agentID, toolUseID string, ok bool)
}

// Caller is implemented by a runtime whose records report fields of a tool call:
// CallFields returns what one record sets of each call.
type Caller interface {
	CallFields(descriptor.Record) []descriptor.CallFields
}

// Filer is implemented by a runtime whose session files report its failed calls and its
// subagents' texts.
type Filer interface {
	SessionFile() (descriptor.SessionFile, bool)
}

// Clock starts a timer that calls f once d has passed; the returned stop prevents the
// call when it has not happened yet.
type Clock interface {
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

// Real is the clock of package time.
var Real Clock = realClock{}

type realClock struct{}

// AfterFunc is time.AfterFunc, and the stop is its timer's Stop.
func (realClock) AfterFunc(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop }

// Mapper maps the records of one session. Handle and Close may be called from several
// goroutines; write is called with one event at a time, in the order the session
// writes them.
type Mapper struct {
	mu     sync.Mutex
	rt     Runtime
	linker Linker
	caller Caller
	write  func(descriptor.Event)
	clock  Clock
	// output is true once a record of the output source was read: only then does the
	// mapper keep events back.
	output bool
	closed bool
	// calls is each tool call the mapper knows, by the call's id.
	calls map[string]*call
	// links is the id of the tool call that started each subagent, by the subagent's id.
	links map[string]string
	// queue is the hook events kept back, in their order.
	queue []*kept
	// started is the data of the last dev.qory.runtime.started of the main agent, nil
	// before one.
	started map[string]any
	// files is true for a runtime with session files. For one without, the four maps
	// below stay empty.
	files bool
	// open is the tool_started of each call without an end, by the call's id.
	open map[string]held
	// early is the first failure of each call read before its tool_started.
	early map[string]held
	// heldSize is the bytes of open and early.
	heldSize int
	// failed is the calls whose end is a failure from a session file.
	failed map[string]bool
	// denied is the calls with a tool_denied, which may come before their tool_started.
	denied map[string]bool
}

// call is one tool call the mapper knows: the agent that made it, from its
// tool_started, and its fields while it is open.
type call struct {
	// agent is the subagent a tool_started reported for the call; empty for a call of
	// the main agent, and before a tool_started.
	agent string
	// fields is the call's fields while it is open; nil when it is not.
	fields map[string]any
}

// held is an event that open or early keeps, and its [size].
type held struct {
	event descriptor.Event
	size  int
}

// kept is one event the mapper keeps back. held is true for a subagent's start whose
// link has not arrived and whose time has not run out.
type kept struct {
	event descriptor.Event
	agent string
	held  bool
	stop  func() bool
}

// New is a mapper that maps records with rt and writes each event with write. When rt
// is no [Linker], the mapper writes each event as it maps it and sets no parent.
func New(rt Runtime, write func(descriptor.Event), clock Clock) *Mapper {
	m := &Mapper{rt: rt, write: write, clock: clock, calls: map[string]*call{}, links: map[string]string{},
		open: map[string]held{}, early: map[string]held{}, failed: map[string]bool{}, denied: map[string]bool{}}
	if f, ok := rt.(Filer); ok {
		_, m.files = f.SessionFile()
	}
	if l, ok := rt.(Linker); ok {
		m.linker = l
	}
	if c, ok := rt.(Caller); ok {
		m.caller = c
	}
	return m
}

// Handle maps one record. It writes the record's events, or keeps a hook record's
// events back behind a held subagent's start, and returns before a timer or a later
// record writes them.
func (m *Mapper) Handle(rec descriptor.Record) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec.Source == descriptor.SourceOutput {
		m.output = true
	}
	if m.linker != nil {
		if agent, call, ok := m.linker.Link(rec); ok {
			m.linked(agent, call)
			m.flush()
		}
	}
	var ended []string
	if m.caller != nil {
		ended = m.called(m.caller.CallFields(rec))
	}
	for _, e := range m.rt.Map(rec) {
		if rec.Source == descriptor.SourceSessionFile {
			if e.Type == runtimeText {
				m.text(e)
			} else {
				m.fail(e)
			}
			continue
		}
		e.Data = lined(e.Data, rec)
		if !m.fromStarted(&e) || !m.fromCall(&e) {
			continue
		}
		id, _ := e.Data[fieldToolUseID].(string)
		if m.files && e.Type == toolFinished {
			if m.failed[id] {
				continue
			}
			m.take(m.open, id)
		}
		if m.files && e.Type == toolDenied {
			m.denied[id] = true
			m.take(m.open, id)
		}
		k := &kept{event: e}
		switch e.Type {
		case runtimeStarted:
			if _, sub := e.Data[fieldAgentID]; !sub {
				m.started = maps.Clone(e.Data)
			}
		case toolStarted:
			if id != "" {
				c := m.calls[id]
				if c == nil {
					c = &call{}
					m.calls[id] = c
				}
				c.agent, _ = e.Data[fieldAgentID].(string)
			}
		case subagentStarted:
			k.agent, _ = e.Data[fieldAgentID].(string)
			if k.agent != "" && m.linker != nil {
				if call, ok := m.links[k.agent]; ok {
					m.parent(k, call)
				} else if m.output && !m.closed && rec.Source == descriptor.SourceHooks {
					k.held = true
					k.stop = m.clock.AfterFunc(Hold, func() { m.expire(k) })
				}
			}
		}
		if rec.Source == descriptor.SourceHooks && !m.closed {
			m.queue = append(m.queue, k)
			m.flush()
		} else {
			m.write(k.event)
		}
		if m.files && e.Type == toolStarted && id != "" && !m.denied[id] {
			early, failed := m.take(m.early, id)
			m.hold(m.open, id, descriptor.Event{Type: e.Type, Data: maps.Clone(e.Data)})
			if failed {
				m.fail(early)
			}
		}
	}
	for _, id := range ended {
		m.end(id)
	}
}

// text writes e, a subagent's text from its session file, and nothing for a text of the
// main agent or of no agent.
func (m *Mapper) text(e descriptor.Event) {
	agent, _ := e.Data[fieldAgentID].(string)
	if !m.fromStarted(&e) || agent == "" || agent == e.Data[fieldSessionID] {
		return
	}
	m.queue = append(m.queue, &kept{event: e})
	m.flush()
}

// fail writes e, a failure from a session file, as the end of its call, with the data of
// the call's tool_started. It writes nothing for a call that has an end or was denied, or
// whose tool_started it does not keep, and for a failure with no id or no text, and keeps
// the first of a call that has not started yet.
func (m *Mapper) fail(e descriptor.Event) {
	id, _ := e.Data[fieldToolUseID].(string)
	if _, ok := e.Data[fieldError].(string); !ok || id == "" || m.failed[id] {
		return
	}
	start, ok := m.take(m.open, id)
	if !ok {
		if m.calls[id] == nil {
			m.hold(m.early, id, e)
		}
		return
	}
	m.failed[id] = true
	maps.Copy(start.Data, e.Data)
	m.queue = append(m.queue, &kept{event: descriptor.Event{Type: e.Type, Data: start.Data}})
	m.flush()
}

// hold keeps e in, m.open or m.early, for the call id, unless it has an event of that
// call or a limit is reached.
func (m *Mapper) hold(in map[string]held, id string, e descriptor.Event) {
	n := size(e.Data)
	if _, ok := in[id]; ok || len(in) == maxHeld || m.heldSize+n > maxHeldSize {
		return
	}
	in[id] = held{e, n}
	m.heldSize += n
}

// take removes the event that from, m.open or m.early, has for the call id, and returns
// it and true, or false for none.
func (m *Mapper) take(from map[string]held, id string) (descriptor.Event, bool) {
	h, ok := from[id]
	delete(from, id)
	m.heldSize -= h.size
	return h.event, ok
}

// size is about the memory that v, a value of a JSON record, takes: the bytes of its
// strings, and 64 for each value.
func size(v any) int {
	n := 64
	switch v := v.(type) {
	case string:
		n += len(v)
	case []any:
		for _, e := range v {
			n += size(e)
		}
	case map[string]any:
		for k, e := range v {
			n += len(k) + size(e)
		}
	}
	return n
}

// Close writes every event still kept back, without a parent for a start still held,
// and stops the timers. Events of records handled after Close are written as
// they are mapped.
func (m *Mapper) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for _, k := range m.queue {
		if k.held {
			k.held = false
			k.stop()
		}
	}
	m.flush()
}

// linked records the link of a subagent and sets the parent of its start when that
// start is held. A subagent's first link is the one that counts.
func (m *Mapper) linked(agent, call string) {
	if _, ok := m.links[agent]; ok {
		return
	}
	m.links[agent] = call
	for _, k := range m.queue {
		if k.held && k.agent == agent {
			k.held = false
			k.stop()
			m.parent(k, call)
		}
	}
}

// parent sets the start's parent_agent_id to the agent of the call, when the call is
// one a tool_started reported and its agent is a subagent other than this one.
func (m *Mapper) parent(k *kept, call string) {
	if c := m.calls[call]; c != nil && c.agent != "" && c.agent != k.agent {
		if k.event.Data == nil {
			k.event.Data = map[string]any{}
		}
		k.event.Data[fieldParent] = c.agent
	}
}

// expire ends the hold of a start whose time ran out: it is written without a parent.
func (m *Mapper) expire(k *kept) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !k.held {
		return
	}
	k.held = false
	m.flush()
}

// flush writes the kept events from the first up to the first held start.
func (m *Mapper) flush() {
	i := 0
	for ; i < len(m.queue) && !m.queue[i].held; i++ {
		m.write(m.queue[i].event)
		m.queue[i] = nil
	}
	m.queue = m.queue[i:]
}

// fromStarted copies the fields of e.FromStarted from the main agent's last start
// into e's data, and reports false when the start, or one of its fields, is missing.
func (m *Mapper) fromStarted(e *descriptor.Event) bool {
	for _, f := range e.FromStarted {
		v, ok := m.started[f]
		if !ok {
			return false
		}
		e.Data[f] = v
	}
	return true
}

// called applies what one record sets of tool calls: an entry that opens a call sets
// its fields, and a later entry adds its fields to an open call. It returns the ids of the
// calls the record ends.
func (m *Mapper) called(given []descriptor.CallFields) []string {
	var ended []string
	for _, g := range given {
		c := m.calls[g.ToolUseID]
		switch {
		case g.Opens:
			if c == nil {
				c = &call{}
				m.calls[g.ToolUseID] = c
			}
			c.fields = map[string]any{}
			maps.Copy(c.fields, g.Fields)
		case c != nil && c.fields != nil:
			maps.Copy(c.fields, g.Fields)
		}
		if g.Ends {
			ended = append(ended, g.ToolUseID)
		}
	}
	return ended
}

// end closes the call: its fields go, and the call goes too when no tool_started
// reported a subagent for it.
func (m *Mapper) end(id string) {
	c := m.calls[id]
	if c == nil {
		return
	}
	c.fields = nil
	if c.agent == "" {
		delete(m.calls, id)
	}
}

// fromCall copies the fields of e.FromCall that the open call with e's tool_use_id has
// into e's data, and reports false when no call of that id is open.
func (m *Mapper) fromCall(e *descriptor.Event) bool {
	if len(e.FromCall) == 0 {
		return true
	}
	id, _ := e.Data[fieldToolUseID].(string)
	c := m.calls[id]
	if c == nil || c.fields == nil {
		return false
	}
	for _, f := range e.FromCall {
		if v, ok := c.fields[f]; ok {
			e.Data[f] = v
		}
	}
	return true
}

// lined is a copy of data with the record's line as line, for a record of the output
// source with a line, and without line for any other record.
func lined(data map[string]any, rec descriptor.Record) map[string]any {
	out := maps.Clone(data)
	if out == nil {
		out = map[string]any{}
	}
	delete(out, fieldLine)
	if rec.Source == descriptor.SourceOutput && rec.Line > 0 {
		out[fieldLine] = rec.Line
	}
	return out
}
