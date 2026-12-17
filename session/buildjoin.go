package session

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/wall"
)

// A run that builds its image joins one build session first, the build join
// (SessionSpec.Build), and then switches its image once, to the image the build made
// ([Run.SwitchImage]). The build join has no session number: the agent's join after the
// switch is session 1.

// buildJoinName is the name of the build join's step.
const buildJoinName = "build join"

// BuildDir is the directory in SessionsDir that holds the build join's directory, its
// output.log and what it writes for its launch, in place of a session's number.
const BuildDir = "build"

// checkBuild refuses a build join the run does not take, before anything is written: a
// build join in a run with no wall, which cannot switch its image, with a runtime, with
// SessionSpec.Setup or SessionSpec.After, during a host step, while the setup container
// runs, after the run's build join, or after a session joined. A join that is no build join is refused while the
// run waits for its switch ([Run.imageReady]); what is the call, as that error's fix
// names it, such as "the join".
func (r *Run) checkBuild(spec SessionSpec, what string) error {
	if !spec.Build {
		return r.imageReady(what)
	}
	switch {
	case r.buildMaybe:
		return errMaybeBuilt
	case r.open.Wall == nil:
		return errors.New("Open the run with a wall for the build join: a run without a wall cannot switch to the image the build makes.")
	case spec.Runtime != nil:
		return errors.New("Leave SessionSpec.Runtime nil for the build join: the build session starts a command, with no runtime and no model key.")
	case len(spec.Setup) > 0 || len(spec.After) > 0:
		return errors.New("Leave SessionSpec.Setup and SessionSpec.After empty for the build join: the build join writes one step, build_join, around the whole build session.")
	case r.hostStep != nil:
		return fmt.Errorf("Exit step %d before the build join: the build join's step is one of the run's steps.", r.hostStep.n)
	case r.setupUp != nil:
		return errors.New("Call RemoveSetup before the build join: the gateway sets the build-only credential during the build join, and the setup container still runs.")
	case r.buildJoin > 0:
		return fmt.Errorf("Open a new run to build again: the run had its build join, step %d, and takes one.", r.buildJoin)
	case r.numbered > 0 || r.maybeJoined:
		return errors.New("Send the build join before any other join: a session joined the run already.")
	}
	return nil
}

// errMaybeBuilt is the error of every call but Close after a build join that may
// have reached the gateway with no answer: the gateway may hold it open, or taken.
var errMaybeBuilt = errors.New("Open a new run: the gateway may have taken the build join, which got no answer.")

// imageReady is the error of a call that must wait for the run's image: in a run that
// had its build join, any join and any step before [Run.SwitchImage], and after a switch
// whose wall did not start, until a switch again starts it; and every one after a build
// join the gateway may have taken with no answer. what is the call, as the error's fix
// names it, such as "the join".
func (r *Run) imageReady(what string) error {
	switch {
	case r.buildMaybe:
		return errMaybeBuilt
	case r.buildJoin > 0 && r.switched == "":
		return fmt.Errorf("Call SwitchImage before %s: the run had its build join, and runs nothing else until it switches to the image the build made.", what)
	case r.switched != "" && r.enclosure == nil:
		return fmt.Errorf("Call SwitchImage again with %s before %s: the wall did not start in the switched image.", r.imageShown(), what)
	case r.switchUnloaded:
		return fmt.Errorf("Call SwitchImage again with %s before %s: the run's policy after the switch did not load.", r.imageShown(), what)
	}
	return nil
}

// keepBuildPlaces keeps the places the build join could write: its workspace and its
// writable mounts, each as it resolves now. A read-only session's workspace may not
// share them ([Run.sharedWithBuild]).
func (r *Run) keepBuildPlaces(spec SessionSpec) error {
	var places []shown
	add := func(path, what string) error {
		at, err := split(path, 0)
		if err != nil {
			return fmt.Errorf("cannot resolve %s %s: %w", what, pathShown(path), err)
		}
		places = append(places, shown{path: path, what: what, at: at})
		return nil
	}
	if err := add(spec.Dir, "the build join's workspace"); err != nil {
		return err
	}
	for _, m := range spec.Mounts {
		if m.ReadOnly {
			continue
		}
		if err := add(m.Path, "the build join's mount"); err != nil {
			return err
		}
	}
	r.buildPlaces = places
	return nil
}

// sharedWithBuild refuses a join with SessionSpec.WorkspaceReadOnly whose workspace or
// one of whose mounts, of any mode, is, contains or lies inside a place the run's build
// join could write, workspace_shared_with_build: the build session's processes may have
// left something there that changes what the read-only session sees. nil for any other
// join.
func (r *Run) sharedWithBuild(spec SessionSpec) error {
	if !spec.WorkspaceReadOnly || len(r.buildPlaces) == 0 {
		return nil
	}
	places := []shown{{path: spec.Dir, what: "the workspace"}}
	for _, m := range spec.Mounts {
		places = append(places, shown{path: m.Path, what: "the mount"})
	}
	for _, mine := range places {
		at, err := split(mine.path, 0)
		if err != nil {
			return fmt.Errorf("cannot resolve %s %s: %w", mine.what, pathShown(mine.path), err)
		}
		for _, p := range r.buildPlaces {
			inside, same := holds(p.at, at)
			contains, _ := holds(at, p.at)
			if !inside && !contains {
				continue
			}
			how := "lies inside"
			switch {
			case same:
				how = "is"
			case contains:
				how = "contains"
			}
			return &Refusal{
				Code:  refusal.WorkspaceSharedWithBuild,
				Names: pathsShown(mine.path, p.path),
				Detail: fmt.Sprintf("Give the read-only session a workspace and mounts apart from the build join's places: %s %s %s %s %s, which the build session could write",
					mine.what, pathShown(mine.path), how, p.what, pathShown(p.path)),
			}
		}
	}
	return nil
}

// SwitchImage switches the run's image to ref, the image the run's build join made, a
// reference pinned by digest, and returns the run's image from then on: ref, under the
// runtime and nested Docker of the allowed prefix that covers it
// ([OpenSpec.ImagePrefixes]), else under the runtime of the run's default image with no
// nested Docker. The gateway decides it, on the link's switch_image, and refuses a
// reference that is not pinned, image_not_pinned, or under none of the machine's allowed
// prefixes, image_not_allowed.
// The session then removes the run's wall, which runs the opening image, and starts it
// again for the switched image, with a new relay and forwarder. [Run.FetchImage] then
// fetches the switched image, as for any image by reference, and every step and join
// after it runs in it. The switch puts a new policy in force at the gateway, which
// leaves the run's build-only credential out: the session takes the run's credential
// hosts from the switch's answer, and reloads the policy and writes the reload's
// dev.qory.run.policy_applied before SwitchImage returns. A reload that fails is an
// error, and every join and step returns one until SwitchImage with the same ref
// loads it.
//
// A run switches once: after its build join exited, and before any other join or
// step. The same ref again after a switch that succeeded sends the request again and
// returns the same image, and starts the wall again only when its start failed the
// first time, and reloads the policy again. An error before the request means nothing
// changed: the run has no wall, a
// call of the run is running, the run is closed, a host step is open, the run had no
// build join, the run switched to another ref already, the setup
// container runs, or a container of the run could not be removed. The run's masker
// replaces the run's secrets in the error.
func (r *Run) SwitchImage(ctx context.Context, ref string) (img Image, err error) {
	defer func() { err = maskError(r.masker, err) }()
	if r.open.Wall == nil {
		return Image{}, errors.New("Open the run with a wall to switch its image: a run without a wall has no image.")
	}
	if !r.joining.TryLock() {
		return Image{}, errors.New("Switch the image after the run's other call returns: another call of the run is running.")
	}
	defer r.joining.Unlock()
	switch {
	case r.closed:
		return Image{}, errors.New("Open a new run to switch its image: the run is closed.")
	case r.hostStep != nil:
		return Image{}, fmt.Errorf("Exit step %d before the switch: the switch starts the wall again.", r.hostStep.n)
	case r.buildMaybe:
		return Image{}, errMaybeBuilt
	case r.buildJoin == 0:
		return Image{}, errors.New("Join the build session first, with SessionSpec.Build, then switch the image: the run had no build join.")
	case r.switched != "" && ref != r.switched:
		return Image{}, fmt.Errorf("Open a new run to switch to another image: the run switched to %s, and switches once.", r.imageShown())
	case r.setupUp != nil:
		return Image{}, errors.New("Call RemoveSetup before the switch: the setup container runs in the wall of the opening image.")
	case r.appUp != nil:
		return Image{}, errors.New("Call RemoveApp before the switch: the app container runs in the wall of the opening image.")
	case r.wallFailed.Load():
		// A wall with no Unwrap keeps the build session's container until the wall is
		// removed, which the switch does; a removal that failed is another matter.
		return Image{}, wall.ContainerKeptError(r.keptError())
	}
	// The gateway takes the switch once it has the build join's step_exited.
	if r.unflushed {
		flushCtx, cancel := context.WithTimeout(ctx, closeWait)
		err := r.posts.Flush(flushCtx)
		cancel()
		if err != nil {
			return Image{}, fmt.Errorf("Switch the image again once the gateway is back: it did not accept the build join's last events within %s.", closeWait)
		}
		r.unflushed = false
	}
	var sw *server.LinkSwitchImageAnswer
	r.reload.exclusive(func() { sw, err = r.link.SwitchImage(ctx, r.disc.Run.URL, r.id, ref) })
	if err != nil {
		if e, ok := server.Ended(err); ok {
			r.end(e)
			return Image{}, &Refusal{Code: e.Code, Status: http.StatusGone, From: e.From, Text: "the image was not switched: the run has ended already"}
		}
		return Image{}, err
	}
	a := sw.Image
	if !a.Reference {
		return Image{}, errors.New("Use a gateway that switches to the image by its reference: its switch_image answer has another image.")
	}
	// The credentials from now on: the build-only credential's hosts no longer count for
	// the image's fetch, the check of a registry's token realm or a join. An answer
	// with none means the run holds none.
	r.answer.CredentialHosts = sw.CredentialHosts
	if r.switched != "" && r.enclosure != nil {
		return r.img, r.reloadSwitched(ctx)
	}
	r.img = Image{Name: a.Name, Ref: a.Ref, Runtime: a.Runtime, Docker: a.Docker}
	r.byReference, r.switched, r.imageStep = true, ref, 0
	// The wall's networks and relay were made for the opening image, nested Docker among
	// them: the wall starts again for the switched one.
	r.closeWall(context.WithoutCancel(ctx))
	if r.wallFailed.Load() {
		return Image{}, wall.ContainerKeptError(errors.New("Close the run: a container of the opening image's wall could not be removed and may still run."))
	}
	r.windowed = false
	if err := r.openWall(ctx); err != nil {
		r.closeWall(context.WithoutCancel(ctx))
		return Image{}, fmt.Errorf("Call SwitchImage again with the same reference: the wall did not start in the switched image.\n%w", err)
	}
	if err := r.checkSwitched(); err != nil {
		r.closeWall(context.WithoutCancel(ctx))
		return Image{}, fmt.Errorf("Call SwitchImage again with the same reference: the run API check was not set on the new forwarder (%v).", err)
	}
	if err := r.reloadSwitched(ctx); err != nil {
		return Image{}, err
	}
	return r.img, nil
}

// reloadSwitched fetches and records the policy the switch put in force, before the
// switch returns: until it is recorded, the run's members still list the build-only
// credential, which the agent's join, the check of a registry's token realm and the
// image's fetch read. A reload that fails leaves the switch to be called again.
func (r *Run) reloadSwitched(ctx context.Context) error {
	err := r.reload.sync(ctx)
	r.switchUnloaded = err != nil
	if err == nil {
		return nil
	}
	if e, ok := server.Ended(err); ok {
		return &Refusal{Code: e.Code, Status: http.StatusGone, From: e.From, Text: "the run's policy after the switch was not loaded: the run has ended already"}
	}
	return fmt.Errorf("Call SwitchImage again with the same reference: the run's policy after the switch did not load.\n%w", err)
}

// buildStepState is the state the build join's step ends with: cancelled when the run
// was closed, the time limit or the caller's context stopped the launch, and otherwise
// succeeded on exit status 0, failed on any other.
func buildStepState(closed, timedOut, cancelled bool, code int) string {
	switch {
	case closed || timedOut || cancelled:
		return event.StateCancelled
	case code == 0:
		return event.StateSucceeded
	}
	return event.StateFailed
}

// endBuild ends the build join once its launch has exited, or failed to start: its
// step ends with the launch's outcome, its exit status or -1 for none, and the build
// session's Result has no number. A launch that failed to start is the error, and its
// step ends failed. The build join writes no dev.qory.session.exited.
func (r *Run) endBuild(step *Step, err error, closed, timedOut, inactive, cancelled bool, exit exitStatus, start time.Time, sessionDir string) (*Result, error) {
	r.stops.end()
	if err != nil && !closed {
		step.end(event.StateFailed, -1)
		return nil, err
	}
	code := exit.code
	if closed || err != nil {
		code = -1
	}
	state := buildStepState(closed, timedOut, cancelled, code)
	step.end(state, code)
	res := &Result{RunID: r.id, Dir: r.dir, SessionDir: sessionDir, ExitCode: code, Signal: exit.signal, State: state,
		TimedOut: timedOut && !closed, Inactive: inactive && !closed, Cancelled: cancelled, RunClosed: closed, Duration: time.Since(start)}
	if closed {
		res.Signal, res.ClosedReason = "", r.closedBy.get().Code
	}
	return res, nil
}
