// Package event is the CloudEvents envelope Forager emits and the emitter that
// numbers events within a run.
//
// An [Event] is one event of the contract, contracts/forager/v1/event.schema.json, as Go
// sees it: the fixed attributes, the sequence extension and a data value that encodes to
// a JSON object. An [Emitter] belongs to one run and hands out ids, times and the
// contiguous sequence; every event of a run goes through it, so the order the sinks see
// is the order of the run. The type constants are the contract's type names.
package event

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// Base is the contract's base URI; dataschema is Base plus the type's schema path.
const Base = "https://qory.dev/contracts/forager/v1"

// The event types of the contract. A type name is stable; a breaking change to its data
// is a new type. RunRegistered is the gateway's own record of a run's accepted
// registration, the first event of its record: record-only, it is never posted.
const (
	RunRegistered = "dev.qory.run.registered"
	RunStarted    = "dev.qory.run.started"
	RunHeartbeat  = "dev.qory.run.heartbeat"
	RunLog        = "dev.qory.run.log"
	RunResized    = "dev.qory.run.resized"
	RunEgress     = "dev.qory.run.egress"
	PolicyApplied = "dev.qory.run.policy_applied"
	RunExited     = "dev.qory.run.exited"
	RunRefused    = "dev.qory.run.refused"
	// SessionStarted and SessionExited mark one session of a run: its join, before
	// the runtime starts, and its end.
	SessionStarted = "dev.qory.session.started"
	SessionExited  = "dev.qory.session.exited"
	// SessionTranscript is one chunk of the transcript file of a runtime's session, for
	// a runtime whose descriptor has resume.
	SessionTranscript = "dev.qory.session.transcript"
	// SessionResume is whether a session restored the conversation of the paused run
	// its run continues: at most one per session, right before the launch starts.
	SessionResume = "dev.qory.session.resume"
	// StepStarted and StepExited mark one step of a run's host work, such as a fetch
	// or a compose: its start, and its end with an outcome.
	StepStarted = "dev.qory.run.step_started"
	StepExited  = "dev.qory.run.step_exited"
	// RunBuilt is the result of a build of an image that the run's caller writes:
	// the image by its digest, its size, the commit it was built from and the
	// environment it is for.
	RunBuilt = "dev.qory.run.built"
	// RunTargetWrite is one state of one write the run sent through the gateway's
	// proxy to a place in another system, such as a git push; the gateway writes it.
	RunTargetWrite = "dev.qory.run.target_write"
	// RunEgressEnded is the end of one connection or request whose dev.qory.run.egress
	// is connected: the bytes each way and how long it lasted; the gateway writes it.
	RunEgressEnded = "dev.qory.run.egress_ended"
)

// The kinds of a step, the kind of dev.qory.run.step_started: a fetch of a source, a
// compose of the harness, a fetch of the run's image, a setup command, the join of a
// session, the start of a wall or the start or the removal of a setup container, a
// build of an image, host work that sends the run's commits, the start of the machine
// the run runs on, host work that copies the session's work out of the wall, host work
// that brings the change up to date with its base (for a repository, a merge of the
// base into the change's branch), host work that records what a session left in the
// workspace and checks it (for a repository, a commit of the files the session left
// uncommitted; qory checks that commit), the command SessionSpec.After runs inside the
// wall once the runtime exits or RunAfter runs there outside every session, a command in a step container of the wall, the build
// join: the session that builds the run's image, from its join until it exits, with no
// session number, the start of the app container, from its creation until its port
// opens, and other host work of the caller's, outside every session, that no other kind
// covers; the step's name describes the work.
const (
	StepFetch     = "fetch"
	StepCompose   = "compose"
	StepImage     = "image"
	StepSetup     = "setup"
	StepJoin      = "join"
	StepWall      = "wall"
	StepBuild     = "build"
	StepPush      = "push"
	StepMachine   = "machine"
	StepCopy      = "copy"
	StepMerge     = "merge"
	StepCommit    = "commit"
	StepAfter     = "after"
	StepContainer = "container"
	StepBuildJoin = "build_join"
	StepApp       = "app"
	StepHost      = "host"
)

// The states of a write, the state of dev.qory.run.target_write: it began, the system
// reported it done, the system reported it not done, or it ended with no report the
// gateway could read.
const (
	WriteStarted = "started"
	WriteChanged = "changed"
	WriteRefused = "refused"
	WriteCut     = "cut"
)

// OpenedByRun is the opened_by of dev.qory.run.started that the contract accepts:
// Forager's open of a run at its gateway, before any session joins it.
const OpenedByRun = "run"

// MachineNone is the machine of dev.qory.run.started when no adapter made the run's
// machine.
const MachineNone = "none"

// The places of a run's setup commands, the setup of dev.qory.run.started: in a
// container apart from the agent's, or in the agent's container.
const (
	SetupOutside = "outside"
	SetupInside  = "inside"
)

// Forager's own reasons of dev.qory.run.exited, why a run ended other than by the
// runtime's own exit. A reason is an open code: one of these, or the code the run's
// starter gave, carried as given. Forager's codes are reserved, and so are the old
// names quiet, credential_expired, credential_check_unreachable,
// credential_check_invalid, run_ended_at_issuer, issuer_unreachable and
// issuer_answer_invalid, which Forager never writes. The session writes timeout,
// interrupted and run_closed, the close of a failed run with no join and no reason
// writes no_session, the close after a join writes model_key_limit, model_key_switch or
// model_key_unauthorized, and the session in the session's record the code of the
// gateway's 410, batch_refused among them; the resend of a record writes gateway_lost;
// the gateway writes the others.
const (
	ReasonTimeout = "timeout"
	// ReasonInterrupted is a session's run stopped from where it was started, cancelled:
	// the session's context, a Ctrl-C or a signal to the program that runs it, had ended
	// when the runtime's exit was observed.
	ReasonInterrupted = "interrupted"
	ReasonRunClosed   = "run_closed"
	ReasonGatewayLost = "gateway_lost"
	ReasonSessionLost = "session_lost"
	// ReasonStopped is a run its starter ended without giving an outcome, cancelled.
	ReasonStopped = "stopped"
	// ReasonBatchRefused is a run whose session's batch the gateway refused, failed: the
	// gateway's 410 to the session's later requests, the reason of the gateway's own
	// dev.qory.run.exited, and of the session's in its own record after it.
	ReasonBatchRefused = "batch_refused"
	// ReasonNoSession is a run closed failed with no join and no reason, with exit code
	// -1: its host work, such as a fetch or a compose, failed before the first session.
	ReasonNoSession = "no_session"
	// ReasonModelKeyLimit is a session the session stopped after the gateway's answer to
	// a batch had stop with this reason, paused: the gateway's proxy passed a model
	// provider's limit refusal to the session. It is also the reason of the close of a
	// run whose last session ended with it, and that close is paused too.
	ReasonModelKeyLimit = "model_key_limit"
	// ReasonModelKeySwitch is the contract's reason, with paused, of a session stopped
	// after the gateway's answer to a batch had stop with it, and of the close of a run
	// whose last session ended with it: the model provider returned 401 for a key of the
	// key group, and a key of the group is usable or has its renewal pending. The
	// contract's README, §Credentials, Keys out after a 401, lists what the gateway and
	// the session do with it.
	ReasonModelKeySwitch = "model_key_switch"
	// ReasonModelKeyUnauthorized is the contract's reason, with failed, of a session
	// stopped after the gateway's answer to a batch had stop with it, and of the close
	// of a run whose last session ended with it: every key of the key group is out, and
	// a 401 of the model provider took at least one out. The README section of
	// ReasonModelKeySwitch lists what the gateway and the session do with it.
	ReasonModelKeyUnauthorized = "model_key_unauthorized"
)

// ReasonOutOfMemory is why an after step failed: the kernel killed a process of the
// agent's container for lack of memory while the step ran. It is the reason of
// dev.qory.run.step_exited alone; an after step that ran past SessionSpec.AfterTimeout
// has ReasonTimeout there.
const ReasonOutOfMemory = "out_of_memory"

// ReasonOutOfDisk is why a container step was cancelled: the step added more than
// 10 GiB, or a disk it can fill had under 1 GiB free. It is the reason of
// dev.qory.run.step_exited alone, on a container step alone; a container step that ran
// past session.StepSpec.Timeout has ReasonTimeout there.
const ReasonOutOfDisk = "out_of_disk"

// ReasonWorkflowNotInHarness is the reason qory gives the close of a run with no join
// whose workflow is not in the harness, failed with exit code -1. It is a caller's
// code, not one of Forager's reserved codes; the close and the gateway accept it only
// failed with exit code -1, for a run with no join.
const ReasonWorkflowNotInHarness = "workflow_not_in_harness"

// ReasonReadNeedsWall is the reason qory gives the close of a read run (the contract's
// §The events, How a run ends) with no join that has no wall,
// ReasonReadNeedsSetupOutside the close of a read run whose setup is set to run inside
// the agent's container, and ReasonReadNeedsSetupRemoved the close of a read run whose
// setup container could not be removed, each failed with exit code -1. They are
// caller's codes, not Forager's reserved codes; the close and the gateway accept them
// only failed with exit code -1, for a run with no join.
const (
	ReasonReadNeedsWall         = "read_needs_wall"
	ReasonReadNeedsSetupOutside = "read_needs_setup_outside"
	ReasonReadNeedsSetupRemoved = "read_needs_setup_removed"
)

// ReasonReadNeedsNoNestedDocker was the reason qory gave the close of a read run whose
// image runs nested Docker. It is withdrawn: a session that does not set
// session.SessionSpec.Docker gets no Docker daemon, so the close and the gateway take
// this code as any starter's reason. It stays for callers that still name it.
const ReasonReadNeedsNoNestedDocker = "read_needs_no_nested_docker"

// ReasonWriteNeedsWall is the reason qory gives the close of a run with no join: the
// run's access is not read, so the agent may change the checkout, and the machine has
// no wall, so the agent would run as the machine's user; qory closes the run failed,
// with exit code -1, before any session joins. It is a caller's code, not one of
// Forager's reserved codes; the close and the gateway accept it only failed with exit
// code -1, for a run with no join.
const ReasonWriteNeedsWall = "write_needs_wall"

// The states of dev.qory.run.exited and dev.qory.session.exited: the run or the session
// ended well, ended badly, was stopped before it said how it went, or paused at the
// model key limit. A step ends with the first three, and so does a run's starter's
// outcome.
const (
	StateSucceeded = "succeeded"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
	// StatePaused is a session the session stopped after the gateway's answer to a batch
	// had stop with model_key_limit or model_key_switch, and the close of a run whose
	// last session ended that way. It goes with those two reasons alone. Qory Apiary
	// can continue the run.
	StatePaused = "paused"
)

// The states of dev.qory.session.resume: the session restored the paused run's
// conversation, the run configuration has resume and the session could not restore
// it, or the run configuration has no resume.
const (
	ResumeRestored    = "restored"
	ResumeNotRestored = "not_restored"
	ResumeNotAsked    = "not_asked"
)

// IsState reports whether s is a state of dev.qory.run.exited and of
// dev.qory.session.exited: succeeded, failed, cancelled or paused.
func IsState(s string) bool {
	return IsStepState(s) || s == StatePaused
}

// IsStepState reports whether s is a state of dev.qory.run.step_exited: succeeded,
// failed or cancelled.
func IsStepState(s string) bool {
	return s == StateSucceeded || s == StateFailed || s == StateCancelled
}

// reserved are the reasons of dev.qory.run.exited that are Forager's: its own codes,
// and the old names it never writes.
var reserved = map[string]bool{
	ReasonTimeout: true, ReasonInterrupted: true, ReasonStopped: true,
	ReasonSessionLost: true, ReasonGatewayLost: true, ReasonBatchRefused: true, ReasonRunClosed: true,
	ReasonNoSession: true, ReasonModelKeyLimit: true, ReasonModelKeySwitch: true, ReasonModelKeyUnauthorized: true,
	"quiet": true, "credential_expired": true, "credential_check_unreachable": true, "credential_check_invalid": true,
	"run_ended_at_issuer": true, "issuer_unreachable": true, "issuer_answer_invalid": true,
}

// Reserved reports whether a reason is one of Forager's reserved codes: its own, or one
// of the old names quiet, credential_expired, credential_check_unreachable,
// credential_check_invalid, run_ended_at_issuer, issuer_unreachable and
// issuer_answer_invalid.
func Reserved(reason string) bool { return reserved[reason] }

// StarterReason reports whether a reason may be a run's starter's: a code of the
// pattern of dev.qory.run.exited's reason, ^[a-z][a-z0-9_]{0,63}$, and none of
// Forager's reserved codes.
func StarterReason(reason string) bool {
	if len(reason) == 0 || len(reason) > 64 || reason[0] < 'a' || reason[0] > 'z' {
		return false
	}
	for i := 1; i < len(reason); i++ {
		c := reason[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return !Reserved(reason)
}

// Prefix is what every type of the contract starts with; a descriptor's runtime types
// carry it too.
const Prefix = "dev.qory."

// Event is one CloudEvents 1.0 event in the JSON format, with the attributes the
// contract fixes. Data is any value that encodes to a JSON object.
type Event struct {
	SpecVersion string `json:"specversion"`
	ID          string `json:"id"`
	Source      string `json:"source"`
	Type        string `json:"type"`
	Subject     string `json:"subject"`
	Time        string `json:"time"`
	Sequence    string `json:"sequence"`
	DataSchema  string `json:"dataschema"`
	Data        any    `json:"data"`
}

// DataSchema is the dataschema of a type: the type without its prefix, as a schema path
// under events/ in the contract.
func DataSchema(typ string) string {
	return Base + "/events/" + strings.TrimPrefix(typ, Prefix) + ".schema.json"
}

// Source is the source attribute of a run: urn:qory:run: and the run id.
func Source(runID string) string {
	return "urn:qory:run:" + runID
}

// TimeLayout is the layout of an event's time and of started_at on
// dev.qory.run.step_started: RFC 3339 with milliseconds, for a time in UTC.
const TimeLayout = "2006-01-02T15:04:05.000Z07:00"

// Emitter makes the events of one run. It is safe for concurrent use; the sequence is
// handed out under a lock in the order Make is called.
type Emitter struct {
	runID string
	now   func() time.Time
	mu    sync.Mutex
	seq   uint64
}

// NewEmitter returns an emitter for the run. now is the clock; nil means time.Now.
func NewEmitter(runID string, now func() time.Time) *Emitter {
	if now == nil {
		now = time.Now
	}
	return &Emitter{runID: runID, now: now}
}

// NewEmitterAfter returns an emitter that goes on after seq: whoever completes the
// record of a run its session left numbers on from the last event in the file.
func NewEmitterAfter(runID string, seq uint64, now func() time.Time) *Emitter {
	e := NewEmitter(runID, now)
	e.seq = seq
	return e
}

// RunID is the run the emitter numbers.
func (e *Emitter) RunID() string { return e.runID }

// Make returns the next event of the run with the given type and data: a fresh id, the
// clock's time in UTC with millisecond precision, and the next sequence, zero-padded to
// ten digits from 0000000001.
func (e *Emitter) Make(typ string, data any) *Event {
	ev := e.Unnumbered(typ, data)
	e.Number(ev)
	return ev
}

// Unnumbered returns an event of the run with the given type and data, a fresh id and
// the clock's time, as [Emitter.Make] does, but no sequence yet: an event that waits for
// its place in the run, which [Emitter.Number] gives it.
func (e *Emitter) Unnumbered(typ string, data any) *Event {
	return &Event{
		SpecVersion: "1.0",
		ID:          NewID(),
		Source:      Source(e.runID),
		Type:        typ,
		Subject:     e.runID,
		Time:        e.now().UTC().Format(TimeLayout),
		DataSchema:  DataSchema(typ),
		Data:        data,
	}
}

// Number gives the event the run's next sequence, in the order Number and Make are
// called: an event made elsewhere, a session's that a gateway numbers into the run's
// stream, or one made by [Emitter.Unnumbered].
func (e *Emitter) Number(ev *Event) {
	e.mu.Lock()
	e.seq++
	seq := e.seq
	e.mu.Unlock()
	ev.Sequence = fmt.Sprintf("%010d", seq)
}

// Sequence is the number of events made so far.
func (e *Emitter) Sequence() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.seq
}

// JSON encodes the event as one line, without the trailing newline.
func (ev *Event) JSON() ([]byte, error) {
	return json.Marshal(ev)
}

// NewID returns a UUID version 4, in the canonical lower-case form.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return format(b)
}

// NewRunID returns a UUID version 7, RFC 9562: the current time in its first 48 bits,
// so run directories sort by start, then random bits.
func NewRunID() string {
	var b [16]byte
	ms := uint64(time.Now().UnixMilli())
	binary.BigEndian.PutUint64(b[:8], ms<<16)
	if _, err := rand.Read(b[6:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return format(b)
}

func format(b [16]byte) string {
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
