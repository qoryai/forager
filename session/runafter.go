package session

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/wall"
)

// AfterSpec is what [Run.RunAfter] is given.
type AfterSpec struct {
	// Command is the program and its arguments, as SessionSpec.After.
	Command []string
	// Dir is the working directory, as SessionSpec.Dir. Empty is the working directory
	// of this process.
	Dir string
	// Mounts are the places of SessionSpec.Mounts, with the same checks. The container
	// binds only the one that holds Dir, or Dir itself when none does.
	Mounts []wall.Mount
	// Timeout is how long Command may run, above zero, as SessionSpec.AfterTimeout.
	Timeout time.Duration
	// ResultExit is an exit status of Command that ends the step succeeded, as
	// SessionSpec.AfterResultExit. Zero means none.
	ResultExit int
	// Exec is the helper's exec, as SessionSpec.Exec. RunAfter needs it.
	Exec []string
	// Limits are the resources the container may use.
	Limits wall.Limits
	// HarnessHome is the harness's home on this machine, an absolute path; empty means
	// none. In a run with OpenSpec.HarnessHidden, the text of its files is masked in the
	// step's lines. RunAfter does not bind it.
	HarnessHome string
	// ForagerFiles are the absolute paths of the caller's files that are Forager's, as
	// in SessionSpec.ForagerFiles.
	ForagerFiles []string
	// Written are the places of this machine that the caller records as writable by a
	// walled run, as in SessionSpec.Written.
	Written []string
	// Stdout and Stderr get the step's lines, masked, as SessionSpec.Stdout and Stderr
	// get those of SessionSpec.After. Nil is this process's.
	Stdout, Stderr io.Writer
}

// RunAfter runs spec.Command as SessionSpec.After runs, outside every session: before the
// first join, between two joins or after the last one, and outside every host step. The
// container, its environment, its credentials, the time limit and the exits are those of
// SessionSpec.After. RunAfter writes one step of kind event.StepAfter, named after, whose
// log lines have step and no session.
//
// The command can write the workspace, its .git too. A caller that pushes records the
// commit before RunAfter and pushes that commit, not what HEAD or a branch names
// afterwards. Before git runs there on this machine, it checks .git/config again and turns
// hooks off with core.hooksPath=/dev/null, since the command can write .git/hooks. It does
// not commit what the command left.
//
// Before the container starts, RunAfter closes the run's host, stack and push proxies,
// starts the wall's relay again after a step container, an app container or an
// unprivileged setup container, so that credentials reach the command, and removes the
// setup container, with its wall step before the after step. The caller opens a proxy
// again after RunAfter.
//
// An error means that no step was written and no container started: the run has no wall,
// or one that is no wall.AfterWrapper; another call of the run runs; the run is closed, at
// the gateway too; a host step is open; the setup failed; an unprivileged setup container,
// a further setup or the app container runs; a container of the run may still run
// (ContainerKept); the run's image is not switched or not fetched yet; spec is refused; a
// place fails a check; the harness's home cannot be read; the relay did not start again;
// or ctx ended.
//
// From the step's start on, every failure ends the step, is in the result, and the error
// is nil: the command's exit, the time limit, a setup container that could not be removed,
// a place that changed since its check, and a container that did not start, with its cause
// as the step's line. The end of ctx, [Run.Close] and the run's end at the gateway remove
// the container as soon as the engine has made it: the step ends cancelled with -1, or as
// the command ended if that came first. Close waits for RunAfter to return. When the
// container cannot be removed, ContainerKept is true from then on, and no session joins.
//
// When RunAfter returns a result, the gateway has the step's events, unless the run ended
// there or OpenSpec.Report got a line that it did not accept them within 15 seconds.
//
// The run's masker replaces the run's secrets in the error, as in Open's.
func (r *Run) RunAfter(ctx context.Context, spec AfterSpec) (res *AfterResult, err error) {
	defer func() { err = maskError(r.masker, err) }()
	if r.open.Wall == nil {
		return nil, errors.New("Open the run with a wall to run the after step: it runs in a container of the run's image.")
	}
	if spec.Dir == "" {
		spec.Dir, _ = os.Getwd()
	}
	ws := runSpec{OpenSpec: r.open, SessionSpec: SessionSpec{
		Dir: spec.Dir, Mounts: spec.Mounts, ForagerFiles: spec.ForagerFiles, Written: spec.Written, HarnessHome: spec.HarnessHome,
		Exec: spec.Exec, After: spec.Command, AfterTimeout: spec.Timeout, AfterResultExit: spec.ResultExit, Limits: spec.Limits,
	}}
	if err := r.checkAfterSpec(ws); err != nil {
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
	// After's container gets credentials, as the agent's does.
	switch {
	case r.setupUp != nil && r.setupUnprivileged:
		return nil, errors.New("Call RemoveSetup before the after step: the setup container runs with Unprivileged.")
	case r.appUp != nil:
		return nil, errors.New("Call RemoveApp before the after step: the app container runs without credentials.")
	}
	if _, ok := r.enclosure.(wall.AfterWrapper); !ok {
		return nil, fmt.Errorf("Use a wall that is a wall.AfterWrapper for RunAfter.\nThe %s wall does not start After's container.", accesskey.ShownName(r.open.Wall.Name(), false))
	}
	check := func() (mountPlan, error) {
		plan, err := checkMounts(ws, r.dir, "")
		return plan.rootAlone(), err
	}
	plan, err := check()
	if err != nil {
		return nil, err
	}
	shown, inside := plan, func(s string) string { return s }
	if r.byReference {
		if shown, inside, err = plan.atWorkspace(); err != nil {
			return nil, err
		}
	}
	neutral := func(s string) string { return s }
	if r.remote != nil {
		neutral = r.neutralPaths(spec.HarnessHome, "", "", inside)
	}
	var hidden *mask.Harness
	if r.open.HarnessHidden && spec.HarnessHome != "" {
		if hidden, err = readHarness(spec.HarnessHome, "step", r.open.Report); err != nil {
			return nil, err
		}
	}
	// The checks come before the relay's restart, which an ended run would fail with
	// another error.
	if r.closing.Err() != nil {
		e := r.closedBy.get()
		return nil, &Refusal{Code: e.Code, Status: http.StatusGone, From: e.From, Text: "the after step did not start: the run has ended already"}
	}
	if runCtx.Err() != nil {
		return nil, context.Cause(runCtx)
	}
	// No connection of an unprivileged container reaches the proxy unmarked once
	// After's container can connect. A failed restart writes nothing.
	if err := r.endWindow(runCtx, "after step"); err != nil {
		return nil, err
	}
	if r.listed != nil {
		if err := r.listed.update(append(slices.Clone(r.openBinds), plan.sources...)); err != nil {
			return nil, err
		}
	}
	// After's container may reach the run's forwarder from here on.
	r.shutCheck(errCheckAfterAfter, false)
	// No push and no other host work with the run's credentials runs while the command
	// can write the workspace.
	r.pushes.closeAll()
	r.hosts.closeAll()

	terminal := setupTerminal(false, cmp.Or[io.Writer](spec.Stdout, os.Stdout), cmp.Or[io.Writer](spec.Stderr, os.Stderr))
	steps := r.newAfterSteps(0, true, spec.ResultExit, terminal, neutral, hidden)
	steps.start(func() bool { return false })
	r.runAfter(afterRun{
		ctx: ctx, runCtx: runCtx, spec: ws, enclosure: r.enclosure, steps: steps,
		places: func(ctx context.Context) error {
			again, err := check()
			if err != nil {
				return err
			}
			return r.listStepPlaces(ctx, plan, again)
		},
		dir: shown.Dir, mounts: shown.Mounts, proxy: r.wallFwd.Addr(),
		words: insideAll(spec.Command, inside), again: "the after step",
	})
	res = steps.result()
	r.flushStep(ctx, res.Step)
	return res, nil
}

// checkAfterSpec refuses a spec RunAfter cannot run, before anything is written.
func (r *Run) checkAfterSpec(ws runSpec) error {
	switch {
	case len(ws.After) == 0:
		return errors.New("Give AfterSpec.Command a program: it is empty.")
	case len(ws.Exec) == 0:
		return errors.New(`Set AfterSpec.Exec to the helper's exec, such as {wall.HelperPath, "exec"}: the after step runs through it.`)
	}
	if err := checkExec(ws); err != nil {
		return err
	}
	if err := checkAfter(ws, runAfterFields); err != nil {
		return err
	}
	if err := checkHarnessHome(ws.HarnessHome); err != nil {
		return fmt.Errorf("Set AfterSpec.HarnessHome to an absolute path: %w.", err)
	}
	if r.remote != nil {
		return checkNeutral(ws.SessionSpec)
	}
	return nil
}
