package session

import (
	"fmt"
	"strings"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/session/internal/chunk"
)

// Step is one step of the run: one named unit of host work, such as a fetch, a compose,
// a push or the start of the machine, with a start, an end, an outcome and its lines.
// [Run.StartStep] starts a step of the caller's host work; [Run.FetchImage] writes the
// image step of an image by reference; [Run.Join] writes the join, image, wall, setup
// and after steps of a session. The steps of a run are numbered from 1 in the order
// they start.
type Step struct {
	r      *Run
	n      int
	kind   string
	start  time.Time
	exited bool
}

// StartStep starts a step of the run's host work and writes its
// dev.qory.run.step_started, with the run's next step number as step, name as name and
// kind as kind: event.StepFetch, event.StepCompose, event.StepBuild, event.StepPush,
// event.StepMachine (the start of the machine the run runs on), event.StepCopy (host
// work that copies the session's work out of the wall), event.StepMerge (host work that
// brings the change up to date with its base: for a repository, a merge of the base
// into the change's branch), event.StepCommit (host work that records what a session
// left in the workspace and checks it: for a repository, a commit of the files the
// session left uncommitted; qory checks that commit), or event.StepHost (other host
// work of the caller's, outside every session, that no other kind covers; the step's
// name describes the work). Join numbers its steps from the same counter. The run's
// masker replaces each forwarder's password, each value of OpenSpec.Masker and each
// server's variable value of 8 characters or more, apart from QORY_RUN_SYSTEM's and
// QORY_RUN_REPOSITORIES', in name, and a name that contains qak_, qrk_, qecr_, qecn_,
// qecp_, qecg_, qeci_, qecd_ or qecm_ in any case is a phrase in its place, as
// accesskey.ShownValue gives it. Write the step's lines with [Step.Log], and end it
// with [Step.Exit] or [Step.ExitAt].
//
// An error means nothing is written: the kind is not fetch, compose, build, push,
// machine, copy, merge, commit or host, the name is empty, a session of the run is
// running, another host step is open, or the run is closed. A host step runs before the
// first join, between joins, or after the last join and before the close. Join returns
// an error and writes nothing while a host step is open, apart from one case: a session
// with no runtime (SessionSpec.Runtime nil) joins during a copy step, and the join's
// steps start and end inside the copy step, which stays open until the caller exits it
// after Join returns. [Run.EngineProxy] and [Run.HostProxy] return an error during a
// copy step, since that join closes them.
//
// The name must contain no URL userinfo, token or other credential. The masker replaces
// only the forwarders' passwords, OpenSpec.Masker's values, the server's variable
// values of 8 characters or more, apart from QORY_RUN_SYSTEM's and
// QORY_RUN_REPOSITORIES', and text in the shape of a known key (mask.Shapes), and
// accesskey.ShownValue replaces only a name that contains qak_, qrk_, qecr_, qecn_,
// qecp_, qecg_, qeci_, qecd_ or qecm_; any other secret in name is written as given.
// The run's masker replaces the run's secrets in the errors of StartStep, [Step.Log]
// and [Step.Exit], as in Open's.
func (r *Run) StartStep(kind, name string) (*Step, error) {
	return r.startHostStep(kind, name, time.Time{}, false)
}

// StartStepAt is [Run.StartStep] for a step that started at at, before the call, such
// as the start of the machine that the caller reads from a file the machine wrote. Its
// dev.qory.run.step_started has at as started_at, and its duration_ms counts from at.
//
// An error means nothing is written: any error of StartStep, a zero at, an at after
// this machine's clock, an at before the end of a step that ended, or, for any step but
// the run's first, an at before the time of the run's dev.qory.run.started. The run's
// first step may start before the open.
func (r *Run) StartStepAt(kind, name string, at time.Time) (*Step, error) {
	return r.startHostStep(kind, name, at, true)
}

// startHostStep is StartStep, or with given true StartStepAt with at.
func (r *Run) startHostStep(kind, name string, at time.Time, given bool) (_ *Step, err error) {
	defer func() { err = maskError(r.masker, err) }()
	if kind != event.StepFetch && kind != event.StepCompose && kind != event.StepBuild && kind != event.StepPush && kind != event.StepMachine && kind != event.StepCopy && kind != event.StepMerge && kind != event.StepCommit && kind != event.StepHost {
		return nil, fmt.Errorf("Start a host step of kind fetch, compose, build, push, machine, copy, merge, commit or host.\nThe kind %s is not one of them: Join writes the join, image, wall, setup and after steps.", accesskey.ShownValue(kind, true))
	}
	if name == "" {
		return nil, fmt.Errorf("give the step a name, such as %q: a step's name is never empty", "fetch github.com/example-org/app")
	}
	if !r.joining.TryLock() {
		return nil, fmt.Errorf("start the host step after Join returns: a session of the run is still running")
	}
	defer r.joining.Unlock()
	if r.closed {
		return nil, fmt.Errorf("open a new run for the host step: the run is closed")
	}
	if r.hostStep != nil {
		return nil, fmt.Errorf("exit step %d before the next host step starts: one host step is open at a time", r.hostStep.n)
	}
	if !given {
		r.hostStep = r.startStep(kind, name)
		return r.hostStep, nil
	}
	now := time.Now()
	switch {
	case at.IsZero():
		return nil, fmt.Errorf("give the step a start time: the time is zero")
	case at.After(now):
		return nil, fmt.Errorf("start the step at a time that has passed: %s is after this machine's clock, %s", shownTime(at), shownTime(now))
	case r.steps > 0 && at.Before(r.lastEnd):
		return nil, fmt.Errorf("start the step at the end of step %d or later: %s is before that end, %s", r.lastEndStep, shownTime(at), shownTime(r.lastEnd))
	case r.steps > 0 && at.Before(r.openedAt):
		return nil, fmt.Errorf("start the step at the run's open or later: %s is before the open, %s", shownTime(at), shownTime(r.openedAt))
	}
	r.hostStep = r.startStepFrom(kind, name, at, true)
	return r.hostStep, nil
}

// Log writes b, lines of the step, into the record as dev.qory.run.log with stream
// stderr, the step's number as step and no session member: one chunk per line, and a
// line longer than 4096 bytes in chunks of 4096, as a session's chunks on pipes. The
// run's masker replaces the password of each forwarder of the run, each value of
// OpenSpec.Masker and each server's variable value of 8 characters or more, apart from
// QORY_RUN_SYSTEM's and QORY_RUN_REPOSITORIES', in b first, within this call alone: a
// value split across two calls stays as written, so pass whole lines. The chunks go to
// output.log in the run directory. A last line without a line break is a chunk too, and
// an empty b writes nothing. A run the gateway closed has the chunks in session.jsonl
// alone.
//
// An error means nothing is written: the step exited, a session of the run is running,
// or the run is closed.
func (s *Step) Log(b []byte) (err error) {
	r := s.r
	defer func() { err = maskError(r.masker, err) }()
	if !r.joining.TryLock() {
		return fmt.Errorf("write step %d's lines after Join returns: a session of the run is still running", s.n)
	}
	defer r.joining.Unlock()
	if s.exited {
		return fmt.Errorf("start a new step for these lines: step %d exited", s.n)
	}
	if r.closed {
		return fmt.Errorf("open a new run for the host work's lines: the run is closed")
	}
	r.writeLog("stderr", 0, s.n, b)
	return nil
}

// Exit ends the step and writes its dev.qory.run.step_exited, with state, one of
// event.StateSucceeded, event.StateFailed and event.StateCancelled, exitCode, the exit
// status of the step's process or -1 when it has none, and duration_ms, the time from
// the step's start to Exit: from [Run.StartStep], or from the at of [Run.StartStepAt].
//
// An error means nothing is written: the state is not one of the three, exitCode is
// below -1, the step exited already, a session of the run is running, or the run is
// closed, whose [Run.Close] ended the step as cancelled.
func (s *Step) Exit(state string, exitCode int) error {
	return s.exit(state, exitCode, time.Time{}, false)
}

// ExitAt is [Step.Exit] for a step that ended at at, before the call: duration_ms is
// the time from the step's start to at.
//
// An error means nothing is written and the step stays open: any error of Exit, a zero
// at, an at after this machine's clock, an at before the step's start, or an at before
// the end of a step that ended, such as a join's step inside a copy step.
func (s *Step) ExitAt(state string, exitCode int, at time.Time) error {
	return s.exit(state, exitCode, at, true)
}

// exit is Exit, or with given true ExitAt with at.
func (s *Step) exit(state string, exitCode int, at time.Time, given bool) (err error) {
	r := s.r
	defer func() { err = maskError(r.masker, err) }()
	if !event.IsStepState(state) {
		return fmt.Errorf("exit the step with succeeded, failed or cancelled, not %s", accesskey.ShownValue(state, true))
	}
	if exitCode < -1 {
		return fmt.Errorf("exit the step with -1 when its process has no exit status, not %d", exitCode)
	}
	if !r.joining.TryLock() {
		return fmt.Errorf("exit step %d after Join returns: a session of the run is still running", s.n)
	}
	defer r.joining.Unlock()
	if s.exited {
		return fmt.Errorf("start a new step: step %d exited already", s.n)
	}
	if r.closed {
		return fmt.Errorf("open a new run for the host work: the run is closed")
	}
	end := time.Now()
	if given {
		switch {
		case at.IsZero():
			return fmt.Errorf("give step %d an end time: the time is zero", s.n)
		case at.After(end):
			return fmt.Errorf("exit step %d at a time that has passed: %s is after this machine's clock, %s", s.n, shownTime(at), shownTime(end))
		case at.Before(s.start):
			return fmt.Errorf("exit step %d at its start or later: %s is before its start, %s", s.n, shownTime(at), shownTime(s.start))
		case at.Before(r.lastEnd):
			return fmt.Errorf("exit step %d at the end of step %d or later: %s is before that end, %s", s.n, r.lastEndStep, shownTime(at), shownTime(r.lastEnd))
		}
		end = at
	}
	s.endAt(state, exitCode, "", end)
	return nil
}

// startStep writes the dev.qory.run.step_started of the run's next step, with name
// as [Run.stepName] shows it, and returns the step.
func (r *Run) startStep(kind, name string) *Step {
	return r.startStepFrom(kind, name, time.Now(), false)
}

// startStepFrom is startStep for a step that started at start; with given true the
// step_started has start as started_at.
func (r *Run) startStepFrom(kind, name string, start time.Time, given bool) *Step {
	r.steps++
	s := &Step{r: r, n: r.steps, kind: kind, start: start}
	started := map[string]any{"step": s.n, "name": r.stepName(name), "kind": kind}
	if given {
		started["started_at"] = shownTime(start)
	}
	r.post(event.StepStarted, started)
	return s
}

// end writes the step's dev.qory.run.step_exited, once. A host step that ends is no
// longer the run's open one.
func (s *Step) end(state string, exitCode int) { s.endWith(state, exitCode, "") }

// endWith is end with reason, the step_exited's reason, left out when empty.
func (s *Step) endWith(state string, exitCode int, reason string) {
	s.endAt(state, exitCode, reason, time.Now())
}

// endAt is endWith for a step that ended at end: duration_ms is the time from the
// step's start to end. The run's lastEnd moves to end when end is later.
func (s *Step) endAt(state string, exitCode int, reason string, end time.Time) {
	if s.exited {
		return
	}
	s.exited = true
	if s.r.hostStep == s {
		s.r.hostStep = nil
	}
	if end.After(s.r.lastEnd) {
		s.r.lastEnd, s.r.lastEndStep = end, s.n
	}
	exited := map[string]any{"step": s.n, "state": state, "exit_code": exitCode, "duration_ms": end.Sub(s.start).Milliseconds()}
	if reason != "" {
		exited["reason"] = reason
	}
	s.r.post(event.StepExited, exited)
}

// shownTime is t as an event has a time: RFC 3339 in UTC, with milliseconds.
func shownTime(t time.Time) string { return t.UTC().Format(event.TimeLayout) }

// stepName is name as a step's dev.qory.run.step_started has it: the run's masker replaces
// the run's secrets in it, then a name that contains qak_, qrk_, qecr_, qecn_,
// qecp_, qecg_, qeci_, qecd_ or qecm_ in any case is accesskey.ShownValue's phrase in
// its place.
func (r *Run) stepName(name string) string {
	return accesskey.ShownValue(r.masker.Replace(name), false)
}

// post writes an event to every sink, or, once the gateway closed the run, to the
// session's record alone: the gateway answers every later batch of the run with a 410
// and writes none of its events.
func (r *Run) post(typ string, data any) {
	if r.closing.Err() != nil {
		r.own(typ, data)
		return
	}
	r.write(typ, data)
}

// writeLog writes b as dev.qory.run.log chunks of stream, cut as on pipes, after the
// run's masker: with n as session, or with no session member when n is 0, for the
// run's host work, and with step as step, or with no step member when step is 0. A run
// the gateway closed has the chunks in its record alone. b is text no masker has
// replaced in yet: masking twice replaces a value inside a placeholder, such as a
// server's value password inside qory-proxy-password.
func (r *Run) writeLog(stream string, n, step int, b []byte) {
	masker := r.masker
	if masker.Empty() {
		masker = nil
	}
	chunks := chunk.New(r.logEmit(stream, n, step))
	masked := mask.NewWriter(chunks, masker)
	masked.Write(b)
	masked.Flush()
	chunks.Flush()
}

// writeMasked is writeLog for b the run's masker has replaced in already.
func (r *Run) writeMasked(stream string, n, step int, b []byte) {
	chunks := chunk.New(r.logEmit(stream, n, step))
	chunks.Write(b)
	chunks.Flush()
}

// logEmit is what writes each chunk of stream as a dev.qory.run.log, with n as
// session, or with no session member when n is 0, and with step as step, or with no
// step member when step is 0.
func (r *Run) logEmit(stream string, n, step int) func([]byte) {
	return func(c []byte) {
		data := map[string]any{"stream": stream, "bytes": encode(c)}
		if n > 0 {
			data["session"] = n
		}
		if step > 0 {
			data["step"] = step
		}
		r.post(event.RunLog, data)
	}
}

// failureLine is the text of err as one stderr line of the session's output: what a
// failure with no refusal code after dev.qory.session.started, such as a pull or the
// wall's start, writes, since its dev.qory.session.exited has no reason.
func failureLine(err error) []byte {
	text := accesskey.ShownError(err).Error()
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return []byte(text)
}
