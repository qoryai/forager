package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/session/internal/chunk"
	"github.com/qoryai/forager/wall"
)

// StepSpec is what [Run.RunStep] is given: the step's name, its image, its command,
// its working folder and mounts, its time limit, the paths its places are checked
// against and its limits.
type StepSpec struct {
	// Name is the step's name in its dev.qory.run.step_started and its log lines, such
	// as "step first/ac-1-x". Any text but an empty one: spaces and slashes are kept.
	// It is not the name of a container or a file.
	Name string
	// Image is the image the step container starts from: the run's image, by its name
	// or its reference, the one the node's policy sets for the run. Empty is the run's
	// image. Any other image is refused before the step starts.
	Image string
	// Command is the program the step container runs and its arguments: Command[0] is
	// the container's entrypoint, as the image's file system has it. It must not be
	// empty.
	Command []string
	// Dir is the working folder, bound writable and the working directory inside, as
	// SetupSpec.Dir is, and shown at /workspace in every run. Empty is the working
	// directory of this process.
	Dir string
	// Mounts are further places of this machine the step container binds, each at its
	// path or at its Target, read-only or writable, with the checks of
	// SessionSpec.Mounts but one. A mount with no Target below Dir, such as a file of a
	// check in a clone, is bound over the bind it lies in, at its names below
	// /workspace. A mount with a Target at or below /workspace is mount_target_conflict.
	// Dir must not lie inside another writable mount or be listed as one: a read-only
	// mount below it is then mount_mode_conflict.
	//
	// A read-only mount is mount_mode_conflict unless it lies one name below Dir or each
	// folder between Dir and it is a mount too: the step can rename any other folder
	// there, and the bind moves with it. A read-only file with more than one hard link is
	// mount_mode_conflict too; the files inside a read-only folder are not checked for
	// hard links. A mount inside a read-only mount is reached through it, and a writable
	// one there is mount_mode_conflict. A symbolic link on the way from Dir to a mount,
	// the mount's last name included, is mount_target_conflict. A mount with a Target
	// whose path lies below Dir is mount_mode_conflict or mount_target_conflict, as for a
	// session. While a setup container with Unprivileged runs, a mount below Dir that the
	// setup container can write is an error: call RemoveSetup first.
	//
	// Each writable mount below Dir, a file too, is a mount point in the step container,
	// so the step cannot rename, delete or replace it (EBUSY): a git clean or a checkout
	// that replaces it fails. When Dir is part of no other mount, Dir is the mount point
	// at /workspace, which the step cannot rename (EBUSY), so no bind below it moves.
	// When Dir lies inside a writable mount, that mount is at /workspace and Dir below
	// it, where the step can rename Dir; no bind moves then either, since a read-only
	// mount below Dir is mount_mode_conflict and a writable one is reached through the
	// outer mount.
	Mounts []wall.Mount
	// Timeout is how long the command may run, from the container's start. When it
	// passes, the container gets SIGTERM, then SIGKILL 5 seconds later, and the result
	// has TimedOut. Zero is no limit of the step's: the step then ends with its
	// command, with ctx, or with [Run.Close].
	Timeout time.Duration
	// ForagerFiles are the absolute paths of the caller's files that are Forager's, as
	// in SetupSpec.ForagerFiles.
	ForagerFiles []string
	// Written are the places of this machine that the caller records as writable by a
	// walled run, as in SetupSpec.Written.
	Written []string
	// Limits are the resources the step container may use, as SetupSpec.Limits are the
	// setup container's.
	Limits wall.Limits
	// HarnessHome is the harness's home on this machine that the step can read, an
	// absolute path, as in SessionSpec.HarnessHome; empty means none. In a run with
	// OpenSpec.HarnessHidden, RunStep reads its files before the step, as a join does,
	// and masks their text in the step's lines, Output and error, after the run's
	// secrets. Without HarnessHidden nothing is masked. A path that is not absolute is
	// refused either way. RunStep does not bind it: list it in Mounts for the step.
	HarnessHome string
	// Env is the caller's pick of [Run.SetupEnv]'s values that the step's command gets,
	// NAME=value. Before the step starts, RunStep refuses it as Setup refuses
	// SetupSpec.Env, and also refuses an entry that is not NAME=value, a value with a
	// line break, a value that is not UTF-8 text, and a value it cannot mask: one of more
	// than mask.MaxSecretSize bytes, 16384, or one past mask.MaxSecrets values in the run's masker. RunStep
	// masks every value that is not empty in the step's lines, Output, failure lines and
	// error, together with the run's secrets, so a value that contains one is masked
	// whole, and before a hidden harness's text. It does not mask the files that the step
	// writes into Dir or Mounts.
	Env []string
}

// StepResult is what a step's command did. An exit status other than 0 is a result,
// not an error of [Run.RunStep].
type StepResult struct {
	// Step is the number of the step in the run's steps.
	Step int
	// ExitCode is the exit status of the command, or -1 when the command has none, as
	// when the step was stopped before the container's start.
	ExitCode int
	// Signal is a signal or an exit: the number of the signal that may have ended the
	// command, such as 9 for SIGKILL, and 0 otherwise. Under the container's init, a
	// command that signal N ends exits with 128+N, the same status as a command that
	// exits with 128+N itself, so an ExitCode from 129 to 192 sets Signal from 1 to 64,
	// the Linux signals. Any other ExitCode leaves Signal 0.
	Signal int
	// TimedOut is true when StepSpec.Timeout ended the command.
	TimedOut bool
	// OOMKilled is true when the engine ended the command at the memory limit.
	OOMKilled bool
	// OutOfDisk is true when RunStep stopped the command for disk space: the step added
	// more than 10 GiB, or a disk it can fill had under 1 GiB free.
	OutOfDisk bool
	// Output is the first 1 MiB of the command's standard output and standard error,
	// in the order they arrived, with the run's secrets masked and, in a run with a
	// hidden harness, the text of StepSpec.HarnessHome's files. The step's log lines have
	// all of it.
	Output []byte
	// OutputCut is true when the command wrote more than Output has.
	OutputCut bool
	// Started and Ended are when the step started and ended.
	Started, Ended time.Time
}

// stepOutputLimit is how many bytes of a step's masked output StepResult.Output has.
const stepOutputLimit = 1 << 20

// runningStep is the step that RunStep or RunAfter runs: cancel stops it, and done is
// closed once the call let go of r.joining.
type runningStep struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
}

// RunStep runs spec.Command in a step container: a new container of the run's image on
// the run's inside network, as the wall's user with every capability dropped and no new
// privileges, with the working folder writable at /workspace, spec.Mounts and, for a run
// with an authority, the bundle. The paths of the working folder in spec.Command are written as
// /workspace. Its environment is the relay's proxy variables, the bundle's and then
// spec.Env: no placeholder and no QORY_RUN_API. It has no nested Docker daemon, no hook
// socket and no home. It runs under the engine's default runtime, which the wall checks
// against [wall.StepRuntimes]. A run whose image sets a runtime that
// [wall.StepRunRuntimes] does not list, such as runsc, runs no step. While a step
// container may run, every connection of the wall's relay is unprivileged: the gateway's
// proxy applies the run's allow list to its requests and records them, and sets no
// credential on them but one with steps read on an exact GET or HEAD to its hosts and
// paths. It returns 403 for any other method but TRACE and TRACK, and for a
// method-override header, to that credential's hosts, sends none of the requests to a
// tool and returns 403 for each run API request. A service that an unprivileged setup
// container runs is reached by the name qory-setup, as from a session.
//
// RunStep writes one step, numbered on from the run's last step, of kind
// event.StepContainer, with the run's masker applied to spec.Name, the command's output
// as its lines on stdout and stderr, and its exit status. The values of spec.Env are
// masked in the lines, the result's Output and the error, together with the run's
// secrets: by a copy of the run's masker that has them too, then by the run's masker,
// for a value a reload adds during the step. In a
// run with a hidden harness, the text of spec.HarnessHome's files is masked there too,
// after the values of spec.Env; an error of reading the files is
// returned before the step. It ends succeeded for exit
// status 0; failed for any other, and with reason out_of_memory when the engine ended
// the command at the memory limit; cancelled with reason timeout when spec.Timeout
// ended it; and cancelled when ctx ended or the run was closed, which stop the command
// with SIGTERM and then SIGKILL 5 seconds later. Every 2 seconds while the step runs,
// RunStep reads the free space on the file system of each writable place, and adds the
// disk space of the files in its writable places to the bytes in the step container's
// writable layer, less what the places took before the step started. When free space is
// under 1 GiB, or the step added more than 10 GiB, it stops the step as spec.Timeout
// does, cancelled with reason out_of_disk, writes the cause as the step's last line and
// returns it as the error, with the result. A command that the image does not have
// is the command's failure: the init of the Docker wall's step container exits 127.
// A step container in which the engine started nothing ends the step failed with -1
// and is an error, with the engine's message in the step's lines. A stopped step
// returns its result and the stop's cause as the error. RunStep removes the step
// container before it returns; [Run.Close] during a step stops it, waits for RunStep to
// return, and closes the run. When RunStep returns a result, the gateway has the step's
// events, as when RunAfter does.
//
// A step runs between joins and outside every host step, before the first join or
// after the last one, and beside the setup container only when the setup started with
// SetupSpec.Unprivileged. The first join after one or more steps starts the wall's
// relay again with a new token, so no connection of a step container reaches the proxy
// after it; a join whose restart fails returns an error, and the next join tries again.
//
// An error before the step means nothing is written: the run has no wall, or one that
// does not implement step containers; the run's image sets a runtime that steps do not
// support; another call of the run runs; a host step is open; the run is closed; the
// setup failed; the setup container runs without Unprivileged; the run had its build
// join and its image is not switched yet ([Run.SwitchImage]); a container of the run may
// still run (ContainerKept); the run's image by reference was not fetched; spec is
// refused; a place fails a check; or a place bound over the working folder lies in or
// contains a place that an unprivileged setup container still running can write. A
// failure of the wall after the step's start ends the step failed, or cancelled when ctx
// ended, with -1, after its line, and is the error. A step container that could not be
// removed may still run: ContainerKept is true from then on, and no session joins. The
// run's masker replaces the run's secrets in the error, as in Open's.
func (r *Run) RunStep(ctx context.Context, spec StepSpec) (res *StepResult, err error) {
	// hidden masks the text of a hidden harness, once RunStep read its files; nil until
	// then, and for a harness not hidden. values is a copy of the run's masker with the
	// values of spec.Env added, once they passed their checks; nil until then. It is
	// cleared once the error is masked.
	var hidden *mask.Harness
	var values *mask.Masker
	defer func() {
		err = maskErrorBy(texts{step: values, secrets: r.masker, harness: hidden}.replace, err)
		if values != nil {
			values.Clear()
		}
	}()
	if r.open.Wall == nil {
		return nil, errors.New("Open the run with a wall to run a step: a step runs in a container of the run's image.")
	}
	if err := r.checkStep(spec); err != nil {
		return nil, err
	}
	runCtx, release, err := r.holdStep(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if err := r.checkStepState(); err != nil {
		return nil, err
	}
	if r.setupUp != nil && !r.setupUnprivileged {
		return nil, errors.New("Start the setup with Unprivileged to run steps: the setup container gets credentials.")
	}
	if err := checkStepEnv(spec.Env); err != nil {
		return nil, err
	}
	env, err := r.checkedEnv(spec.Env, "step")
	if err != nil {
		return nil, err
	}
	// One masker holds the run's finds and the step's values, so a value that contains
	// a run secret is masked whole, and a short value does not cut a run secret.
	values = r.masker.Clone()
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		if len(value) > mask.MaxSecretSize {
			return nil, fmt.Errorf("Leave %s out of the step's variables: its value has over %d bytes to mask.", accesskey.ShownName(name, false), mask.MaxSecretSize)
		}
		b := []byte(value)
		err := values.AddSecret(b)
		clear(b)
		if err != nil {
			return nil, fmt.Errorf("Leave %s out of the step's variables: the run masks %d values already.", accesskey.ShownName(name, false), mask.MaxSecrets)
		}
	}
	stepper, ok := r.enclosure.(wall.StepWrapper)
	_, restarts := r.enclosure.(relayRestarter)
	if !ok || !restarts {
		return nil, fmt.Errorf("Run the step behind the Docker wall: the %s wall does not implement step containers.", accesskey.ShownName(r.open.Wall.Name(), false))
	}
	if spec.Dir == "" {
		spec.Dir, _ = os.Getwd()
	}
	ws := runSpec{OpenSpec: r.open, SessionSpec: SessionSpec{Dir: spec.Dir, Mounts: spec.Mounts, ForagerFiles: spec.ForagerFiles, Written: spec.Written},
		stepBinds: true}
	plan, err := checkMounts(ws, r.dir, "")
	if err != nil {
		return nil, err
	}
	if r.setupUp != nil {
		if err := besideSetup(r.setupPlaces, plan.sources); err != nil {
			return nil, err
		}
	}
	// Every step sees the bind its working folder lies in at /workspace, a mount point
	// that the step cannot rename.
	shown, inside, err := plan.atWorkspace()
	if err != nil {
		return nil, err
	}
	// A run whose harness is hidden masks the text of the harness's files, as they are
	// at this point, in what the step reports, as a join does.
	if r.open.HarnessHidden && spec.HarnessHome != "" {
		if hidden, err = readHarness(spec.HarnessHome, "step", r.open.Report); err != nil {
			return nil, err
		}
	}
	if r.listed != nil {
		if err := r.listed.update(append(slices.Clone(r.openBinds), plan.sources...)); err != nil {
			return nil, err
		}
	}
	command := insideAll(spec.Command, inside)
	// The step container may reach the run's forwarder from here on.
	r.shutCheck(errCheckAfterStep, false)
	// No push and no other host work with the run's credentials runs while the step
	// container can write the run's binds.
	r.pushes.closeAll()
	r.hosts.closeAll()

	step := r.startStep(event.StepContainer, spec.Name)
	res = &StepResult{Step: step.n, ExitCode: -1, Started: step.start}
	// This runs after every end of the step below.
	defer r.flushStep(ctx, step.n)
	// A panic that a caller recovers leaves no step open.
	defer step.end(event.StateFailed, -1)
	fail := func(err error) (*StepResult, error) {
		r.stepFailure(step.n, err, values, hidden)
		state := event.StateFailed
		if runCtx.Err() != nil {
			state = event.StateCancelled
		}
		step.end(state, -1)
		res.Ended = time.Now()
		return res, err
	}
	again, err := checkMounts(ws, r.dir, "")
	if err == nil {
		err = r.listStepPlaces(runCtx, plan, again)
	}
	if err != nil {
		return fail(err)
	}
	// Every connection of the relay is unprivileged from here until the next privileged
	// container's start ends the window.
	r.openWindow()
	launch, err := stepper.WrapStep(runCtx, wall.Launch{
		Command: command[0], Args: command[1:], Dir: shown.Dir, CA: r.authority, Mounts: shown.Mounts,
		Env: env, Limits: spec.Limits, Proxy: r.wallFwd.Addr(), ProxyToken: r.relayToken, ProxyPeer: r.relayPeer,
	})
	if err != nil {
		if _, kept := r.unwrapStep(ctx, stepper, res); kept != nil {
			err = errors.Join(err, kept)
		}
		return fail(accesskey.ShownError(err))
	}
	// The disk cap counts what the step adds to its writable places, from what they take
	// before it starts.
	places := writablePlaces(again.sources)
	baseline := stepBaseline(runCtx, places)
	out := &limitedBuffer{limit: stepOutputLimit}
	stdout, stderr := r.stepLines("stdout", step.n, out, values, hidden), r.stepLines("stderr", step.n, out, values, hidden)
	cmd := exec.Command(launch.Command, launch.Args...)
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = launch.Env, launch.Dir, stdout, stderr
	if err := cmd.Start(); err != nil {
		err = fmt.Errorf("Check that %s runs on this machine, then run the step again: the wall's command did not start (%w).", filepath.Base(launch.Command), accesskey.ShownError(err))
		if _, kept := r.unwrapStep(ctx, stepper, res); kept != nil {
			err = errors.Join(err, kept)
		}
		return fail(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var limit <-chan time.Time
	if spec.Timeout > 0 {
		t := time.NewTimer(spec.Timeout)
		defer t.Stop()
		limit = t.C
	}
	// The disk watch stops the step as its time limit does, with reason out_of_disk.
	watchCtx, stopWatch := context.WithCancel(runCtx)
	diskStopped, watched := watchStepDisk(watchCtx, stepper, places, baseline)
	stopped := false
	// waitErr is how the wall's command that started the step container ended, which an
	// error has when the container did not start.
	var waitErr, diskErr error
	select {
	case waitErr = <-done:
		done = nil
	case <-limit:
		res.TimedOut = true
	case low := <-diskStopped:
		res.OutOfDisk = true
		diskErr = stepDiskError(low, time.Since(step.start), spec.Dir)
	case <-runCtx.Done():
		stopped = true
	}
	stopWatch()
	<-watched
	// The container is stopped, read and removed in every case: docker start --attach
	// ends once it stops.
	started, kept := r.unwrapStep(ctx, stepper, res)
	if done != nil {
		select {
		case waitErr = <-done:
		case <-time.After(closeWait):
			cmd.Process.Kill()
			waitErr = <-done
		}
	}
	stdout.flush()
	stderr.flush()
	res.Output, res.OutputCut, res.Ended = []byte(out.String()), out.cutOff(), time.Now()
	if kept != nil {
		return fail(kept)
	}
	switch {
	case stopped:
		step.end(event.StateCancelled, res.ExitCode)
		return res, context.Cause(runCtx)
	case diskErr != nil:
		r.stepFailure(step.n, diskErr, values, hidden)
		step.endWith(event.StateCancelled, res.ExitCode, event.ReasonOutOfDisk)
		return res, diskErr
	case res.TimedOut:
		step.endWith(event.StateCancelled, res.ExitCode, afterReasonTimeout)
	case !started:
		// The engine made the container and ran nothing in it: its message is in the
		// step's lines.
		if waitErr == nil {
			waitErr = errors.New("the engine reports no start")
		}
		return fail(fmt.Errorf("Check the step's command and the run's image: the step container did not start.\n%s: %w", filepath.Base(launch.Command), waitErr))
	case res.OOMKilled:
		step.endWith(event.StateFailed, res.ExitCode, afterReasonOutOfMemo)
	case res.ExitCode == 0:
		step.end(event.StateSucceeded, 0)
	default:
		step.end(event.StateFailed, res.ExitCode)
	}
	return res, nil
}

// holdStep takes r.joining for a call that runs a step's container, [Run.RunStep] or
// [Run.RunAfter], and sets stepping, so [Run.Close] stops the call and waits for release.
// The context it returns ends with ctx, and with errRunClosed when the run closes.
func (r *Run) holdStep(ctx context.Context) (runCtx context.Context, release func(), err error) {
	runCtx, cancel := context.WithCancelCause(ctx)
	running := &runningStep{cancel: cancel, done: make(chan struct{})}
	// The lock is taken under stepMu, so a Close that finds it taken reads stepping set.
	r.stepMu.Lock()
	if !r.joining.TryLock() {
		r.stepMu.Unlock()
		cancel(nil)
		return nil, nil, errors.New("Run the step after the run's other call returns: another call of the run is running.")
	}
	r.stepping = running
	r.stepMu.Unlock()
	stopFollow := context.AfterFunc(r.closing, func() { cancel(errRunClosed) })
	return runCtx, func() {
		stopFollow()
		// stepping is cleared before the lock is let go: while stepMu is held and
		// stepping is set, the call holds the lock.
		r.stepMu.Lock()
		r.stepping = nil
		r.stepMu.Unlock()
		r.joining.Unlock()
		close(running.done)
		cancel(nil)
	}, nil
}

// checkStepState is the error of [Run.RunStep] and [Run.RunAfter] in a run whose state
// allows no step's container.
func (r *Run) checkStepState() error {
	switch {
	case r.closed:
		return errors.New("Open another run to run a step: the run is closed.")
	case r.hostStep != nil:
		return fmt.Errorf("Exit step %d before the step: one host step is open at a time.", r.hostStep.n)
	case r.setupFailed > 0:
		return fmt.Errorf("Open another run: setup step %d of this run failed, so no step runs in it.", r.setupFailed)
	case r.furtherUp() != "":
		return fmt.Errorf("Call RemoveFurtherSetup for the setup %s before the step: the setup container gets credentials.", r.furtherUp())
	case r.imageReady("the step") != nil:
		return r.imageReady("the step")
	case r.ContainerKept():
		return wall.ContainerKeptError(r.keptError())
	case r.byReference && r.imageStep == 0:
		return errors.New("Call FetchImage before the step: the run's image is not on this machine yet.")
	}
	return nil
}

// listStepPlaces lists the places that a step's container binds. It returns an error when
// again, the plan made right before the container starts, differs from plan, the call's
// first.
func (r *Run) listStepPlaces(ctx context.Context, plan, again mountPlan) error {
	if err := samePlan(plan, again); err != nil {
		return err
	}
	binds, err := wallBinds(r.enclosure, "", r.authority, wall.Transcript{})
	if err != nil {
		return err
	}
	if r.listed != nil {
		r.listed.askID(ctx, r.open.Wall)
		all := withNew(r.openBinds, slices.Concat(again.sources, binds))
		if err := r.listed.update(all); err != nil {
			return err
		}
		// What the step's container writes stays after its removal, so each join lists
		// its places with the setup container's, until the run closes. Steps that bind
		// the same places list them once.
		r.openBinds = all
		r.setupBinds = withNew(r.setupBinds, slices.Concat(again.sources, binds))
	}
	r.addWrote(again.sources)
	return nil
}

// withNew is have with each bind of add that have does not list yet, in add's order.
func withNew(have, add []bindSource) []bindSource {
	out := slices.Clone(have)
	for _, b := range add {
		if !slices.ContainsFunc(out, func(o bindSource) bool { return sameBind(o, b) }) {
			out = append(out, b)
		}
	}
	return out
}

// sameBind reports whether a and b list the same place the same way.
func sameBind(a, b bindSource) bool {
	return a.Path == b.Path && a.Resolved == b.Resolved && slices.Equal(a.Lookups, b.Lookups) &&
		a.Writable == b.Writable && a.Kind == b.Kind && a.Pattern == b.Pattern
}

// checkStep refuses a spec RunStep cannot run, before anything is written.
func (r *Run) checkStep(spec StepSpec) error {
	switch {
	case spec.Name == "":
		return fmt.Errorf("Give the step a name, such as %q: a step's name is never empty.", "step first/ac-1-x")
	case len(spec.Command) == 0 || spec.Command[0] == "":
		return errors.New("Give the step a command: Command[0] is the program the step container runs.")
	case spec.Timeout < 0:
		return fmt.Errorf("Give the step a time limit of 0 or more, not %s.", spec.Timeout)
	case spec.Image != "" && spec.Image != r.img.Name && spec.Image != r.img.Ref:
		return fmt.Errorf("Leave Image empty: a step runs in the run's image %s alone.", accesskey.ShownName(r.imageShown(), false))
	}
	if err := checkHarnessHome(spec.HarnessHome); err != nil {
		return fmt.Errorf("Set the step's HarnessHome to an absolute path: %w.", err)
	}
	return r.stepRuntime()
}

// stepRuntime refuses a step in a run whose image sets a container runtime that
// [wall.StepRunRuntimes] does not list, such as runsc: the step would run under the
// engine's default runtime, without the isolation of the image's runtime.
func (r *Run) stepRuntime() error {
	allowed := wall.StepRunRuntimes()
	if r.img.Runtime == "" || slices.Contains(allowed, r.img.Runtime) {
		return nil
	}
	return fmt.Errorf("Run steps in an image with a runtime that steps support.\n"+
		"The run's image %s sets runtime %s. Steps run in an image that sets no runtime or one of %s.",
		accesskey.ShownName(r.imageShown(), false), accesskey.ShownName(r.img.Runtime, false), strings.Join(allowed, ", "))
}

// besideSetup fails a step whose place bound over its working folder's bind is, contains
// or lies inside a writable place of the setup container that runs beside it, setup:
// the setup container's processes can then write a read-only one, or replace a name on
// the way to one with a link.
func besideSetup(setup, step []bindSource) error {
	for _, s := range step {
		if !s.over {
			continue
		}
		for _, b := range setup {
			if !b.Writable || b.readOnly {
				continue
			}
			in, _ := holds(b.at, s.at)
			holding, _ := holds(s.at, b.at)
			if in || holding {
				return fmt.Errorf("Call RemoveSetup before the step: the setup container can write %s, where the step binds %s.",
					pathShown(b.Path), pathShown(s.Path))
			}
		}
	}
	return nil
}

// maxSignal is the highest Linux signal number: an exit status above 128+maxSignal
// is a plain exit, never a signal.
const maxSignal = 64

// exitSignal is the signal that [StepResult.Signal] has for the exit status code.
func exitSignal(code int) int {
	if code > 128 && code <= 128+maxSignal {
		return code - 128
	}
	return 0
}

// unwrapStep stops, reads and removes the step container within the stop's 5 seconds
// and the removal's limit, whatever ctx's state, fills res from its exit, and reports
// whether its command started. A removal that failed lists the run among the walled
// runs kept, sets wallFailed and stepKept, and is the error, with the container's name:
// the container may still run and write the run's binds.
func (r *Run) unwrapStep(ctx context.Context, stepper wall.StepWrapper, res *StepResult) (bool, error) {
	exit, err := stepper.UnwrapStep(context.WithoutCancel(ctx), afterKillWait)
	if exit.Started {
		res.ExitCode, res.OOMKilled = exit.ExitCode, exit.OOMKilled
		res.Signal = exitSignal(exit.ExitCode)
	}
	if err == nil {
		return exit.Started, nil
	}
	if !errors.Is(err, wall.ErrContainerKept) {
		return exit.Started, fmt.Errorf("Run the step again: Forager could not read how the step container ended.\n%w", accesskey.ShownError(err))
	}
	r.wallFailed.Store(true)
	r.stepKept = true
	if r.listed != nil {
		r.listed.keep()
	}
	r.open.Report("removing the wall: " + accesskey.ShownError(err).Error())
	return exit.Started, wall.ContainerKeptError(r.keptError())
}

// keptError is the refusal of a call while a container of the run may still run: with
// the name of the first such container the wall lists and the wall's command that
// removes it, on the second line, else with no name.
func (r *Run) keptError() error {
	if s, ok := r.enclosure.(wall.StepWrapper); ok {
		if kept := s.Kept(); len(kept) > 0 {
			return fmt.Errorf("Remove the kept container, then close the run: Forager could not remove it, and it may still run.\nThe kept container is %s; remove it with \"%s\".", kept[0].Name, kept[0].Remove)
		}
	}
	return errors.New("Close the run: a container of the run could not be removed and may still run.")
}

// stepEnvName is the shape of a variable's name in StepSpec.Env.
var stepEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// checkStepEnv refuses an entry of StepSpec.Env that the step container's environment
// file cannot hold as it is: one with no =, and one whose name is not a variable's name,
// each by its place in env, since it may be a value such as a URL with a query; a value
// with a line break; and a value that is not UTF-8 text. No text has a value.
func checkStepEnv(env []string) error {
	for i, kv := range env {
		name, value, ok := strings.Cut(kv, "=")
		switch {
		case !ok:
			return fmt.Errorf("Write entry %d of the step's variables as NAME=value.", i+1)
		case !stepEnvName.MatchString(name):
			return fmt.Errorf("Write entry %d of the step's variables as NAME=value, with a variable's name.", i+1)
		case strings.ContainsAny(value, "\n\r"):
			return fmt.Errorf("Leave %s out of the step's variables: its value has a line break.", accesskey.ShownName(name, false))
		case !utf8.ValidString(value):
			return fmt.Errorf("Leave %s out of the step's variables: its value is not UTF-8 text.", accesskey.ShownName(name, false))
		}
	}
	return nil
}

// stepFailure writes err's failure line as a line of the step on stderr, with the step's
// masker, the run's masker and then, when hidden is not nil, the harness's text replaced.
func (r *Run) stepFailure(step int, err error, values *mask.Masker, hidden *mask.Harness) {
	if hidden == nil && values.Empty() {
		r.writeLog("stderr", 0, step, failureLine(err))
		return
	}
	r.writeMasked("stderr", 0, step, []byte(texts{step: values, secrets: r.masker, harness: hidden}.replace(string(failureLine(err)))))
}

// stepLines is what writes one stream of the step's output: through values, the step's
// masker, when it is not empty, then through the run's masker, for a value a reload adds
// during the step, then through hidden's writer when hidden is not nil, then into the
// step's log lines and into out, which both streams share.
func (r *Run) stepLines(stream string, step int, out io.Writer, values *mask.Masker, hidden *mask.Harness) *stepStream {
	masker := r.masker
	if masker.Empty() {
		masker = nil
	}
	chunks := chunk.New(r.logEmit(stream, 0, step))
	var next io.Writer = io.MultiWriter(chunks, out)
	s := &stepStream{chunks: chunks}
	if hidden != nil {
		s.harness = hidden.Writer(next)
		next = s.harness
	}
	s.masked = mask.NewWriter(next, masker)
	s.first = s.masked
	if !values.Empty() {
		s.step = mask.NewWriter(s.masked, values)
		s.first = s.step
	}
	return s
}

// stepStream is one stream of a step's output, masked once.
type stepStream struct {
	chunks  *chunk.Writer
	harness *mask.HarnessWriter
	masked  *mask.Writer
	// step is the writer of the step's masker, nil without one; first is the writer the
	// stream's bytes go to first: step, else masked.
	step  *mask.Writer
	first *mask.Writer
}

func (s *stepStream) Write(p []byte) (int, error) { return s.first.Write(p) }

// flush writes what the step's masker, then the run's masker, then the harness writer,
// then the chunks hold back, once the stream ended.
func (s *stepStream) flush() {
	if s.step != nil {
		s.step.Flush()
	}
	s.masked.Flush()
	if s.harness != nil {
		s.harness.Flush()
	}
	s.chunks.Flush()
}

// lockForClose takes r.joining for [Run.Close]: at once, or, while RunStep or RunAfter
// runs, once check passed, the step stopped and the call returned. check runs while the
// call holds the lock, so it reads what only a holder of the lock writes, and its error
// leaves the step running. It fails while any other call of the run runs, a Join among
// them, and when ctx ends before the call returns.
func (r *Run) lockForClose(ctx context.Context, check func() error) error {
	for {
		if r.joining.TryLock() {
			return nil
		}
		r.stepMu.Lock()
		s := r.stepping
		var err error
		if s != nil {
			err = check()
		}
		r.stepMu.Unlock()
		switch {
		case s == nil && r.joining.TryLock():
			return nil
		case s == nil:
			return errors.New("a session of the run is still running: close the run after Join returns")
		case err != nil:
			return err
		}
		s.cancel(errRunClosed)
		select {
		case <-s.done:
		case <-ctx.Done():
			return fmt.Errorf("Call Close again: the step is stopping, and its call did not return before Close's context ended.\n%w", context.Cause(ctx))
		}
	}
}
