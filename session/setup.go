package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/session/internal/variables"
	"github.com/qoryai/forager/wall"
)

// SetupSpec is what [Run.Setup] is given: the working folder, the setup container's
// variables, the setup commands, the paths the working folder is checked against and
// the setup container's limits.
type SetupSpec struct {
	Dir      string         // the working folder
	Env      []string       // NAME=value
	Commands []SetupCommand // one setup step each
	// ForagerFiles are the absolute paths of the caller's files that are Forager's,
	// as in SessionSpec.ForagerFiles. Setup refuses a Dir that is, contains or lies
	// inside one of them, one of the gateway's files, or one of the paths Forager
	// knows, RunsDir among them, mount_contains_forager_files: see [Overlap].
	ForagerFiles []string
	// Written are the places of this machine, directories, that the caller records as
	// writable by a walled run, as in SessionSpec.Written. Setup refuses a Dir whose
	// path goes through a link inside one of them and does not resolve into it,
	// mount_through_link. A relative path is taken from the working directory.
	Written []string
	// Limits are the resources the setup container may use, as SessionSpec.Limits
	// are the runtime's.
	Limits wall.Limits
	// Unprivileged starts the setup container as a step container is started: the
	// run's allow list and the record of its egress apply to its requests, the gateway's
	// proxy sets no credential on them but one with steps read on an exact GET or HEAD,
	// and the run API returns 403 for them. Its environment has no QORY_RUN_API. While
	// it runs, no session joins: call [Run.RemoveSetup] first. [Run.RunStep] runs beside
	// a setup container only when the setup started with Unprivileged.
	Unprivileged bool
	// Name, when not empty, starts a further setup after a join, beside the first setup
	// if that one runs: 1 to 32 of a-z, 0-9 and -, not starting with qory-, once per run,
	// also after its removal. Its container qory-<RunID>-setup-<Name> is on the network
	// qory-<RunID>-in-<Name> with the relay qory-<RunID>-relay-<Name>, which no other
	// setup or join uses. It is reached there by the names qory-setup and Name, and only
	// a join with SessionSpec.SetupName set to Name reaches it. Dir is its folder: it is,
	// contains or lies inside no place that a join, setup or step of the run bound
	// writable, and no other join or setup binds it. Empty is the run's first setup.
	Name string
	// Timeout is the time limit of the Setup call; zero is none. At the limit the step
	// that runs ends cancelled with the reason timeout, the setup container is removed
	// with its wall step, and Setup returns a [*SetupTimeoutError].
	Timeout time.Duration
}

// SetupError is the error of [Run.Setup] when a setup command exits otherwise than 0:
// Name is the command's name as its step shows it, Step the number of its setup step and
// ExitCode its exit status. No session joins the run after it.
type SetupError struct {
	Name     string
	Step     int
	ExitCode int
}

// Error is the fix first: Fix install: setup step 5 exited with 1.
func (e *SetupError) Error() string {
	return fmt.Sprintf("Fix %s: setup step %d exited with %d.", e.Name, e.Step, e.ExitCode)
}

// relayStarter is an enclosure whose relay starts apart from Wrap, once the run's
// forwarder listens, as the run opens: the Docker wall's.
type relayStarter interface {
	StartRelay(ctx context.Context, l wall.Launch) error
}

// unwrapper is an enclosure that removes what the launch of one Wrap started, as its
// session ends: the Docker wall's, which removes the agent's container. After any error
// of Unwrap, the agent's container may still run.
type unwrapper interface {
	Unwrap(ctx context.Context) error
}

// setupContainer is an enclosure that runs the run's setup commands in a container of
// the run's image apart from the agent's, the setup container: the Docker wall's.
// StartSetup starts it with l's Dir, Env, CA, Mounts, Limits, Proxy and ProxyToken, and
// ExecSetup runs one command in it and returns its exit status.
//
// The name of ExecSetup and RemoveSetup is the setup's, [wall.Launch.Setup] of its
// StartSetup: "" for the first setup.
//
// RemoveSetup removes the setup container, and returns nil only once it is gone: every
// process in it has ended, by force when it does not end by itself, and the name
// qory-setup no longer resolves inside the enclosure. What the container wrote to its
// mounts stays. A container that is gone already is not an error, but a failure that
// leaves its state unknown is. RemoveSetup bounds its wait and returns an error when ctx
// ends or the container does not end in time, so the call never blocks the run without
// limit. After an error the container may still run: accept a second call of RemoveSetup,
// which tries again, and Close tries the removal again too. The session calls
// RemoveSetup after StartSetup returned, also with an error, since the engine may have
// started the container then, while no launch of Wrap runs: before the run's first Wrap,
// or after a session's launch ended and, for an enclosure with Unwrap, its Unwrap
// returned nil. A container that never started counts as removed. A later Wrap may
// follow, so RemoveSetup leaves everything else of the enclosure as it is.
type setupContainer interface {
	StartSetup(ctx context.Context, l wall.Launch) error
	ExecSetup(ctx context.Context, name string, args []string, stdout, stderr io.Writer) (int, error)
	RemoveSetup(ctx context.Context, name string) error
}

// openWall builds the run's wall as the run opens: the wall's preparation, the run's
// forwarder at the address the enclosure's ProxyAddr returns, and, for an enclosure that
// starts its relay apart from Wrap, the relay. The relay opens every connection with the
// run's hop token, which the forwarder checks and takes off. On one machine the forwarder
// then opens the gateway's proxy with the run's proxy secret, which the relay never gets.
// In a run with a run API or a route it reads one request per connection; in any other
// it passes on what follows as it arrives until [Run.SetRunAPICheck] sets the check.
// Behind a separate gateway it opens the gateway's proxy with the run key inside TLS.
// What it made is the caller's to remove with closeWall, also when it fails.
func (r *Run) openWall(ctx context.Context) error {
	enclosure, err := r.open.Wall.Prepare(ctx, r.wallRequest())
	if err != nil {
		return err
	}
	r.enclosure = enclosure
	// Behind a wall the route serves a request only from the agent's container, by its
	// address on the enclosure's network, which the relay writes on each connection, and
	// a request to the run API counts as a session's only from there too. A wall that
	// reports no address leaves the run API's requests to the password alone.
	a, addresser := enclosure.(wall.AgentAddresser)
	if r.route != nil && !addresser {
		return fmt.Errorf("Use a wall that reports the agent's address for a run with a route to its caller.\nThe %s wall does not, so the relay writes no address that separates the agent's container from the setup container.", r.open.Wall.Name())
	}
	// stamped is true for a run whose forwarder stamps the sending session on each run
	// API request: every walled run with a run API.
	stamped := r.answer.RunAPI != ""
	var sessions *sessionTable
	if stamped {
		sessions = r.sessions
	}
	if addresser && (r.route != nil || stamped) {
		r.sessions.agent = a.AgentAddrs
		r.relayPeer = true
	}
	bind := enclosure.ProxyAddr()
	// The hop token is renewed at the end of each window of unprivileged containers
	// ([Run.endWindow]), so it is not the proxy secret, which stays the run's.
	if r.relayToken, err = newForwarderSecret(); err != nil {
		return err
	}
	var fwd *forwarder
	if r.remote == nil {
		fwd, err = listenForwarding(bind, forwarding{dial: dialTCP(r.disc.Proxy.Address), hop: r.relayToken, secret: r.answer.ProxySecret, route: r.route, sessions: sessions, peer: r.relayPeer})
	} else {
		fwd, err = listenForwarding(bind, forwarding{dial: r.link.DialProxy, dialUnprivileged: r.link.DialProxyUnprivileged, hold: gatewayHold, hop: r.relayToken, route: r.route, sessions: sessions, peer: r.relayPeer})
	}
	if err != nil {
		return err
	}
	r.setWallFwd(fwd)
	if s, ok := enclosure.(relayStarter); ok {
		return s.StartRelay(ctx, wall.Launch{Proxy: fwd.Addr(), ProxyToken: r.relayToken, ProxyPeer: r.relayPeer})
	}
	return nil
}

// ContainerKept reports whether a container of the run that can write the run's binds
// may still run outside a session: true when removing the agent's container of a
// session, as the session ended, After's container, or the setup container, in
// [Run.RemoveSetup], failed, and stays true then. In a run whose wall has no Unwrap, it is also true from the end of
// the first session until Close, since the agent's container stays until the close.
// During a session it does not count the container of the session that runs. Run work
// on the binds before Close, such as a push, only after Join returned and RemoveSetup
// returned nil, and only while ContainerKept is false; otherwise wait for Close and
// read [Closed.WallKept]. The run's image container, which never starts and has no network,
// and the relay, which binds the helper alone, read-only, stay until the close and do
// not count: neither can write a bind. After Close it equals [Closed.WallKept], which
// also counts a container the close could not remove. It reads no file and takes no
// lock, so a call returns at once, also while a session runs.
func (r *Run) ContainerKept() bool {
	// unwrapless is read first: closeWall stores wallFailed before it clears unwrapless,
	// so a false read after the close's clear comes with the close's wallFailed.
	unwrapless := r.unwrapless.Load()
	return r.wallFailed.Load() || unwrapless
}

// closeWall removes the run's wall, the enclosure and then the run's forwarder. A wall
// that could not be removed is reported and the run's entry among the walled runs still
// going stays. A failure of the close sets wallFailed unless [closeKeptNothing] is true:
// a container that may still run can write the run's binds.
func (r *Run) closeWall(ctx context.Context) {
	if r.enclosure != nil {
		if err := r.enclosure.Close(ctx); err != nil {
			if !closeKeptNothing(err) {
				r.wallFailed.Store(true)
			}
			r.open.Report("removing the wall: " + accesskey.ShownError(err).Error())
			if r.listed != nil {
				r.listed.keep()
			}
		}
		r.unwrapless.Store(false)
		r.enclosure = nil
	}
	if r.wallFwd != nil {
		r.wallFwd.Close()
		r.setWallFwd(nil)
	}
}

// setWallFwd replaces the run's forwarder behind the wall under checkMu, which
// [Run.SetRunAPICheck] reads it under: Open, SwitchImage and Close are the callers, and
// each holds the joining lock, which every other reader of wallFwd holds too.
func (r *Run) setWallFwd(fwd *forwarder) {
	r.checkMu.Lock()
	defer r.checkMu.Unlock()
	r.wallFwd = fwd
}

// closeKeptNothing reports whether err, an error of [wall.Enclosure.Close], leaves no
// container running: none of it matches [wall.ErrContainerKept], and each failure in it
// matches [wall.ErrNoContainerKept]. Any other error counts as a container kept.
func closeKeptNothing(err error) bool {
	return !errors.Is(err, wall.ErrContainerKept) && eachNoContainerKept(err)
}

// eachNoContainerKept reports whether err, or else each error it wraps, matches
// [wall.ErrNoContainerKept]: it walks errors.Join's Unwrap() []error and a single
// Unwrap down to an error that matches by itself, and is false for a leaf that does not.
func eachNoContainerKept(err error) bool {
	if err == wall.ErrNoContainerKept {
		return true
	}
	if m, ok := err.(interface{ Is(error) bool }); ok && m.Is(wall.ErrNoContainerKept) {
		return true
	}
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		errs := u.Unwrap()
		for _, e := range errs {
			if !eachNoContainerKept(e) {
				return false
			}
		}
		return len(errs) > 0
	case interface{ Unwrap() error }:
		if e := u.Unwrap(); e != nil {
			return eachNoContainerKept(e)
		}
	}
	return false
}

// Setup runs the run's setup commands in the setup container: a separate container of
// the run's image on the wall's internal network, which runs until [Run.RemoveSetup]
// removes it, or else until [Run.Close]. It runs once per walled run, before the first
// join and outside every host step; a further setup, with SetupSpec.Name, runs after a
// join, once per name, and its wall steps carry its name. While the setup container runs, the agent reaches it
// by the name qory-setup, so a service that a setup command starts stays reachable by
// that name, such as qory-setup:5432. A service sends its output to a file, so its
// command returns.
//
// Setup writes its steps, numbered on from the run's last step: the image step, when the
// policy's image is a reference that no step fetched yet, as [Run.FetchImage] writes it;
// the wall step, "start the setup container"; and a setup step for each command, with
// the command's Name as its name, its output as its lines, on stdout and stderr, and its
// exit status. The commands run one after another, as the wall's user, with no input,
// in Dir as the setup container sees it: at /workspace for an image by reference. Dir
// gets a join's checks of its workspace, with ForagerFiles and Written in place of the
// join's SessionSpec.ForagerFiles and SessionSpec.Written.
//
// The setup container runs with the flags of the agent's container without nested
// Docker, and with the flags of Limits that the agent's container gets for
// SessionSpec.Limits. It gets Dir, writable, and the helper and, for a run
// with an authority, the bundle, read-only: no harness home, run directory, hook socket
// or engine socket. Its environment is the relay's proxy variables, the bundle's
// variables, QORY_RUN_API for a run with Qory Apiary and a setup without
// Unprivileged, though its requests to the run API get the forwarder's 403
// link.RunAPINoSession since no session sends them, the run's placeholders, and then Env, which a caller fills from
// [Run.SetupEnv]. Env is refused before any step when it has a value for one of the
// run's placeholders, [refusal.PlaceholderConflict]; a QORY_ name other than
// QORY_RUN_SYSTEM and QORY_RUN_REPOSITORIES, or a name the machine's credentials are
// read from, [refusal.VariableReserved]; or a name the built-in deny list matches, such
// as LD_PRELOAD. It gets no host proxy's URL or password. A value of Env is refused when it contains the password
// of one of the run's forwarders or of OpenSpec.EngineProxy: as it is, as in a proxy URL
// such as http://qory:<password>@host, or as the base64 of qory:<password> that
// Proxy-Authorization: Basic has. The setup container has no Docker daemon: a command
// that calls docker fails with Docker's error, in its step's lines.
//
// An error before the steps means nothing is written: the run has no wall, a session of
// the run is running or joined it, the run had its build join and its image is not
// switched yet ([Run.SwitchImage]), the setup ran already, a host step is open, the run
// is closed, a container of the run may still run (ContainerKept), the commands or Env
// are refused, Dir fails a check, the run's wall does not implement the setup
// container's calls, or, after a step, the relay did not start again. A setup command that exits otherwise
// than 0 ends its step failed with its exit status and returns a [*SetupError]. Any
// other failure in a step ends the step failed, or cancelled when ctx ended or the
// gateway closed the run during the image step's requests to the registry, with -1,
// after its line, and is the error. After a step that fails no later step starts, and
// no session joins the run; after a step of a setup with a Name that fails, no join
// that names it.
// The run's masker replaces the run's secrets in the error, as in Open's.
func (r *Run) Setup(ctx context.Context, spec SetupSpec) (err error) {
	defer func() { err = maskError(r.masker, err) }()
	if r.open.Wall == nil {
		return errors.New("Open the run with a wall to run its setup: setup runs in a container of the run's image.")
	}
	name := spec.Name
	if !r.joining.TryLock() {
		if name != "" {
			return fmt.Errorf("Start the setup %s once the session returns: a session of the run is still running.", accesskey.ShownName(name, true))
		}
		return errors.New("Run the setup before the first join: a session of the run is still running.")
	}
	defer r.joining.Unlock()
	if name != "" && !r.closed {
		if err := r.checkFurther(spec); err != nil {
			return err
		}
	}
	switch {
	case r.closed:
		return errors.New("Open another run to run its setup: the run is closed.")
	case name == "" && r.numbered > 0:
		return fmt.Errorf("Run the setup before the first join: session %d joined the run.", r.numbered)
	case r.imageReady("the setup") != nil:
		return r.imageReady("the setup")
	case name == "" && r.setupFirst > 0:
		return fmt.Errorf("Run the setup once per run: it ran in steps %d to %d.", r.setupFirst, r.setupLast)
	case r.ContainerKept():
		return wall.ContainerKeptError(r.keptError())
	case r.hostStep != nil:
		return fmt.Errorf("Exit step %d before the setup: one host step is open at a time.", r.hostStep.n)
	case r.appUp != nil && !spec.Unprivileged:
		return errors.New("Call RemoveApp before a setup without Unprivileged: that setup container gets credentials, and the app container runs without.")
	case len(spec.Commands) == 0:
		return errors.New("Give the setup at least one command.")
	}
	if err := checkSetupCommands(spec.Commands); err != nil {
		return err
	}
	env, err := r.setupEnv(spec.Env, spec.Unprivileged, "setup")
	if err != nil {
		return err
	}
	container, ok := r.enclosure.(setupContainer)
	if !ok {
		return fmt.Errorf("Run the setup behind the Docker wall: the %s wall does not implement StartSetup, ExecSetup and RemoveSetup.", accesskey.ShownName(r.open.Wall.Name(), false))
	}
	// The window of an unprivileged setup container ends with a restart of the relay.
	if _, ok := r.enclosure.(relayRestarter); spec.Unprivileged && !ok {
		return fmt.Errorf("Start the setup without Unprivileged: the %s wall does not restart its relay.", accesskey.ShownName(r.open.Wall.Name(), false))
	}
	puller, pulls := r.open.Wall.(wall.Puller)
	pulls = pulls && r.byReference && r.imageStep == 0
	if pulls {
		if err := checkEngineProxy(r.open.EngineProxy); err != nil {
			return err
		}
	}
	if spec.Dir == "" {
		spec.Dir, _ = os.Getwd()
	}
	ws := runSpec{OpenSpec: r.open, SessionSpec: SessionSpec{Dir: spec.Dir, ForagerFiles: spec.ForagerFiles, Written: spec.Written}}
	plan, err := checkMounts(ws, r.dir, "")
	if err != nil {
		return err
	}
	if err := r.checkFurtherPlaces(plan.sources, name, "", ""); err != nil {
		return err
	}
	shown, inside := plan, func(s string) string { return s }
	if r.byReference {
		if shown, inside, err = plan.atWorkspace(); err != nil {
			return err
		}
	}
	// A setup container without Unprivileged gets credentials: no connection of an
	// earlier step container reaches the proxy unmarked once it can connect. The window
	// ends before the first step, so a failed restart writes nothing and the setup may
	// run again.
	if !spec.Unprivileged {
		if err := r.endWindow(ctx, "setup"); err != nil {
			return err
		}
	}
	// The setup container's places are checked against the walled runs still going
	// before anything starts, and the run's entry lists them until the run closes.
	if r.listed != nil {
		if err := r.listed.update(append(slices.Clone(r.openBinds), plan.sources...)); err != nil {
			return err
		}
	}
	commands := insideSetup(spec.Commands, inside)
	// The setup container may reach the run's forwarder from here on.
	r.shutCheck(errCheckAfterSetup, false)

	// A further setup is the run's from its first step on: its name is used, and no other
	// join or setup binds its folder.
	var further *furtherSetup
	if name != "" {
		further = &furtherSetup{dir: workspaceSource(plan)}
		if r.further == nil {
			r.further = map[string]*furtherSetup{}
		}
		r.further[name] = further
	}
	failed := func(n int) {
		if further != nil {
			further.failed = n
		} else {
			r.setupFailed = n
		}
	}
	// The setup's time limit ends every step of it; the removal after it runs without.
	stepCtx := ctx
	if spec.Timeout > 0 {
		var cancel context.CancelFunc
		stepCtx, cancel = context.WithTimeoutCause(ctx, spec.Timeout, errSetupTimeout)
		defer cancel()
	}
	// open is the setup's step that runs, nil for none. A panic that a caller recovers
	// leaves no step open, and the setup failed.
	var open *Step
	defer func() {
		if open != nil {
			failed(open.n)
			open.end(event.StateFailed, -1)
		}
	}()
	begin := func(kind, stepName string) {
		open = r.startStep(kind, stepName)
		if further == nil {
			if r.setupFirst == 0 {
				r.setupFirst = open.n
			}
			r.setupLast = open.n
		}
	}
	end := func(state string, code int) {
		open.end(state, code)
		open = nil
	}
	fail := func(err error) error {
		step := open.n
		r.writeLog("stderr", 0, step, failureLine(err))
		failed(step)
		if ctx.Err() == nil && errors.Is(context.Cause(stepCtx), errSetupTimeout) {
			open.endWith(event.StateCancelled, -1, afterReasonTimeout)
			open = nil
			timeout := &SetupTimeoutError{Name: name, Step: step, Timeout: spec.Timeout}
			if further == nil && r.setupUp == nil || further != nil && further.up == nil {
				return timeout
			}
			return errors.Join(timeout, r.removeSetupContainer(context.WithoutCancel(ctx), name))
		}
		state := event.StateFailed
		if ctx.Err() != nil || errors.Is(err, errRunClosed) {
			state = event.StateCancelled
		}
		end(state, -1)
		return err
	}
	if pulls {
		begin(event.StepImage, r.imageShown())
		if err := r.pullImage(stepCtx, puller); err != nil {
			return fail(err)
		}
		r.imageStep = open.n
		end(event.StateSucceeded, -1)
	}
	// The wall step checks the places again, just before the setup container binds
	// them, as a join's wall step does, and lists the wall's binds, which exist by now.
	begin(event.StepWall, setupStepName("start the setup container", name))
	again, err := checkMounts(ws, r.dir, "")
	if err == nil {
		err = samePlan(plan, again)
	}
	if err != nil {
		return fail(err)
	}
	binds, err := wallBinds(r.enclosure, "", r.authority, wall.Transcript{})
	if err != nil {
		return fail(err)
	}
	if r.listed != nil {
		r.listed.askID(stepCtx, r.open.Wall)
		all := slices.Concat(r.openBinds, again.sources, binds)
		if err := r.listed.update(all); err != nil {
			return fail(err)
		}
		// What the setup container writes stays after RemoveSetup removes it, so each join
		// lists its binds with the session's, and each session's end rewrites the run's
		// entry with them, until the run closes.
		r.openBinds = all
		if further != nil {
			r.setupBinds = withNew(r.setupBinds, slices.Concat(again.sources, binds))
		} else {
			r.setupBinds = slices.Concat(again.sources, binds)
		}
	}
	r.addWrote(again.sources)
	// The run's push proxy forwarders end before the setup container starts, so no push
	// runs while it can write the run's binds.
	r.pushes.closeAll()
	if spec.Unprivileged {
		// No host work with the run's credentials runs while commands with none can
		// change the run's binds: the open host and stack proxies end too.
		r.hosts.closeAll()
		// Every connection of the relay is unprivileged from here until the next
		// privileged container's start ends the window.
		r.openWindow()
	}
	// The engine may have started the setup container also when StartSetup returns an
	// error, as when ctx ends after docker run reached it, so RemoveSetup removes it.
	if further != nil {
		further.up = container
	} else {
		r.setupUp, r.setupUnprivileged = container, spec.Unprivileged
		r.setupPlaces = again.sources
	}
	err = container.StartSetup(stepCtx, wall.Launch{
		Dir: shown.Dir, Env: env, CA: r.authority, Mounts: shown.Mounts,
		Limits: spec.Limits, Proxy: r.wallFwd.Addr(), ProxyToken: r.relayToken, ProxyPeer: r.relayPeer,
		Setup: name,
	})
	if err != nil {
		return fail(accesskey.ShownError(err))
	}
	end(event.StateSucceeded, -1)
	for _, c := range commands {
		begin(event.StepSetup, c.Name)
		step := open.n
		var mu sync.Mutex
		// Each stream is masked whole before it is cut into lines, so a value with a
		// line break, or longer than a line record, is masked too.
		line := func(stream string, b []byte) { r.writeMasked(stream, 0, step, b) }
		stdout := &setupLines{mu: &mu, stream: "stdout", line: line}
		stderr := &setupLines{mu: &mu, stream: "stderr", line: line}
		masker := r.masker
		if masker.Empty() {
			masker = nil
		}
		maskedOut, maskedErr := mask.NewWriter(stdout, masker), mask.NewWriter(stderr, masker)
		code, err := container.ExecSetup(stepCtx, name, c.Args, maskedOut, maskedErr)
		maskedOut.Flush()
		maskedErr.Flush()
		stdout.flush()
		stderr.flush()
		if err != nil {
			return fail(accesskey.ShownError(err))
		}
		if code != 0 {
			failed(step)
			end(event.StateFailed, code)
			return &SetupError{Name: r.stepName(c.Name), Step: step, ExitCode: code}
		}
		end(event.StateSucceeded, 0)
	}
	return nil
}

// setupStepName is the name of a wall step of the setup named name: what, then the name
// for a further setup.
func setupStepName(what, name string) string {
	if name == "" {
		return what
	}
	return what + " " + name
}

// workspaceSource is the bind of plan that holds its workspace, a setup's folder: a
// setup's plan has that one place.
func workspaceSource(plan mountPlan) bindSource {
	i := slices.IndexFunc(plan.sources, func(s bindSource) bool { return s.Kind == "" && s.Path == plan.workspace })
	return plan.sources[i]
}

// RemoveSetup removes the run's first setup container and returns once it is gone: every
// process in it has ended, and the name qory-setup no longer resolves. Call it when no
// session is running and no host step is open: between [Run.Setup] and the first
// [Run.Join], so a service that a setup command started does not run beside the agent
// and a join with SessionSpec.WorkspaceReadOnly has no process in the run's containers
// that can write the workspace; or after a session ended, before a host step that reads
// the working folder, such as a push, when the agent needed the setup container. A
// request to qory-setup fails from then on, a later join's too. What the setup commands
// wrote in the working folder stays. The run's entry among the walled runs still going
// lists the setup container's places until the run closes, and a settings file in them
// still stops a join, because a setup command may have written it. [Run.Setup] does not
// run again: it runs once per run.
//
// In an open run with no setup container RemoveSetup returns nil and writes nothing, also
// after a join or during a host step, so a caller needs no condition: a run with no
// wall, a run whose setup failed before the start of the setup container, and a run
// whose setup container RemoveSetup removed already. After a join a run gets no first
// setup container: Setup without a Name does not run after a join.
//
// RemoveSetup writes one step, numbered on from the run's last step: the wall step
// "remove the setup container", which ends succeeded with -1. A run whose setup failed
// keeps its failure: RemoveSetup removes the container, and still no session joins. A
// start of the setup container that failed counts: the engine may have started the
// container, so RemoveSetup removes it, and a container that is gone is not an error.
//
// An error before the step means nothing is removed and nothing is written: another call
// of the run is running, a [Run.Join] with its session among them; the run is closed; or
// the setup container runs and a host step is open, or the agent's container of a session,
// or of the build join, could not be removed and may still run. A removal that fails ends the step failed, or
// cancelled when ctx ended, with -1, after its line, and is the error. The setup
// container may then still run and change the working folder, so close the run, and run
// no push or other host step that reads the working folder after this error: no session
// joins the run after it, also when a later RemoveSetup succeeds, and [Run.Close] tries
// the removal again. The run's masker replaces the run's secrets in the error, as in
// Open's.
func (r *Run) RemoveSetup(ctx context.Context) error { return r.removeSetup(ctx, "") }

// RemoveFurtherSetup removes the further setup named name ([SetupSpec.Name]) as
// RemoveSetup removes the first: its container, then its relay and network, with the
// wall step "remove the setup container <name>". A relay or network that stays is
// reported and left to Close. A failed removal of the container stops only the joins
// that name the setup, and ContainerKept is true after it. A name the run never started,
// or a setup removed already, returns nil and writes nothing.
func (r *Run) RemoveFurtherSetup(ctx context.Context, name string) error {
	return r.removeSetup(ctx, name)
}

// removeSetup is RemoveSetup for the setup named name, "" for the first.
func (r *Run) removeSetup(ctx context.Context, name string) (err error) {
	defer func() { err = maskError(r.masker, err) }()
	if !r.joining.TryLock() {
		method := "RemoveSetup"
		if name != "" {
			method = "RemoveFurtherSetup"
		}
		return fmt.Errorf("Call %s after the run's other call returns: another call of the run is running.", method)
	}
	defer r.joining.Unlock()
	up := r.setupUp
	if f := r.further[name]; name != "" {
		up = nil
		if f != nil {
			up = f.up
		}
	}
	switch {
	case r.closed:
		return errors.New("Remove the setup container before the close: the run is closed.")
	case up == nil:
		return nil
	case r.hostStep != nil:
		return fmt.Errorf("Exit step %d before you remove the setup container: one host step is open at a time.", r.hostStep.n)
	// A session runs while Join holds r.joining, and the enclosure's Unwrap returned
	// before Join lets go: only an Unwrap that failed leaves the agent's container behind.
	case r.keptBy > 0:
		return wall.ContainerKeptError(fmt.Errorf("Close the run: the agent's container of session %d could not be removed and may still run, so the setup container stays until the close.", r.keptBy))
	case r.buildKept:
		return wall.ContainerKeptError(errors.New("Close the run: the build session's container could not be removed and may still run, so the setup container stays until the close."))
	}
	return r.removeSetupContainer(ctx, name)
}

// removeSetupContainer removes the run's setup container named name, "" for the first,
// which the caller checked is there, and writes the wall step "remove the setup
// container", with the name of a further setup after it, as [Run.RemoveSetup] and
// [Run.RemoveFurtherSetup] do: a success clears the setup's container, so the run is as
// one that never had it; a failure sets wallFailed and the setup's failed step, and
// keeps the container for the next try. A further setup's relay or network that could
// not be removed is reported and left to Close: neither can write a bind. The caller
// holds r.joining.
func (r *Run) removeSetupContainer(ctx context.Context, name string) error {
	further := r.further[name]
	up := r.setupUp
	if name != "" {
		up = further.up
	}
	failed := func(n int) {
		if name != "" {
			further.failed = n
		} else {
			r.setupFailed = n
		}
	}
	step := r.startStep(event.StepWall, setupStepName("remove the setup container", name))
	// A panic that a caller recovers leaves no step open, and no session joins.
	defer func() {
		if !step.exited {
			failed(step.n)
			step.end(event.StateFailed, -1)
		}
	}()
	if cause := up.RemoveSetup(ctx, name); cause != nil && (name == "" || !closeKeptNothing(cause)) {
		r.wallFailed.Store(true)
		err := fmt.Errorf("Close the run: the setup container may still run, so no session can join: %w", accesskey.ShownError(cause))
		if name != "" {
			err = fmt.Errorf("Close the run: the setup container %s may still run, so no session can join it: %w", name, accesskey.ShownError(cause))
		}
		r.writeLog("stderr", 0, step.n, failureLine(err))
		state := event.StateFailed
		if ctx.Err() != nil {
			state = event.StateCancelled
		}
		failed(step.n)
		step.end(state, -1)
		return err
	} else if cause != nil {
		r.open.Report(fmt.Sprintf("removing the setup %s: %s", name, accesskey.ShownError(cause).Error()))
	}
	if name != "" {
		further.up = nil
	} else {
		r.setupUp, r.setupUnprivileged = nil, false
	}
	step.end(event.StateSucceeded, -1)
	return nil
}

// setupEnv is the part of the setup container's environment that comes after the
// wall's variables, and of the app container's, who: QORY_RUN_API for a run with
// Qory Apiary, unless unprivileged is true, the run's placeholders, then env as
// [Run.checkedEnv] keeps it.
func (r *Run) setupEnv(env []string, unprivileged bool, who string) ([]string, error) {
	kept, err := r.checkedEnv(env, who)
	if err != nil {
		return nil, err
	}
	var runAPI []string
	if r.answer.RunAPI != "" && !unprivileged {
		runAPI = []string{EnvRunAPI + "=" + r.answer.RunAPI}
	}
	return slices.Concat(runAPI, placeholders(r.answer.Placeholders, keyed{}), kept), nil
}

// checkedEnv is env of who, the setup, the app or a step, which [checkSetupEnv] checks
// first, without the access key's variables and QORY_RUN_KEY. A value is refused when
// it contains, in a form the run's masker replaces, the password of one of the run's
// forwarders or of OpenSpec.EngineProxy: the run's masker gets the engine proxy's
// password only in the image step, which comes after this check. A value that contains
// a value of OpenSpec.Masker or a server's variable value is not refused.
func (r *Run) checkedEnv(env []string, who string) ([]string, error) {
	if err := checkSetupEnv(env, r.answer.Placeholders, r.reserved, who); err != nil {
		return nil, err
	}
	kept := accesskey.WithoutVariables(env)
	var engine *mask.Masker
	if p := r.open.EngineProxy; p != nil {
		engine = mask.Proxy(proxyUser, p.Password)
	}
	for _, kv := range kept {
		name, value, _ := strings.Cut(kv, "=")
		if r.passwords.Replace(value) != value || engine.Replace(value) != value {
			return nil, fmt.Errorf("Leave the host proxy's URL out of the %s's variables: %s contains its password, which the %s container never gets.", who, accesskey.ShownName(name, false), who)
		}
	}
	return kept, nil
}

// checkSetupEnv refuses a variable of env of who, the setup, the app or a step, by the rules
// that hold for every session of a walled run, each text starting with the fix. A QORY_ name, in any case,
// is [refusal.VariableReserved], QORY_RUN_ID, QORY_SESSION and QORY_RUN_SOCKET among
// them; only QORY_RUN_SYSTEM and QORY_RUN_REPOSITORIES, the server's names a setup
// command may use, are not refused. A name of reserved, the names the machine's
// credentials are read from, is [refusal.VariableReserved] too, and a value for one of
// placeholders, the run's placeholders, is [refusal.PlaceholderConflict]. A name the
// built-in deny list, denied-variables.json, matches is refused with no code, such as
// LD_PRELOAD or HTTPS_PROXY; a credential's name of that list, such as GH_TOKEN, with
// the fix of removing it, as the agent gets the credential from the gateway. The deny
// entries of a session, Variables.Deny and the runtime's denies, apply in
// [Run.SetupEnv].
func checkSetupEnv(env, placeholders, reserved []string, who string) error {
	checked := names(withoutNames(env, []string{envRunSystem, envRunRepositories}))
	slices.Sort(checked)
	checked = slices.Compact(checked)
	pick := func(keep func(string) bool) []string {
		var out []string
		for _, name := range checked {
			if keep(name) {
				out = append(out, accesskey.ShownName(name, false))
			}
		}
		return out
	}
	// leave is the refusal of names with code, its text the fix and then why: one, with
	// the name in the fix, when names has one name; otherwise many, with the names after
	// it, so the first words of the text are the fix for any number of names.
	leave := func(code string, names []string, one, many string) error {
		r := refusal.New(code, names, "")
		if len(names) == 1 {
			r.Text = "Leave " + names[0] + " out of the " + who + "'s variables: " + one + "."
		} else {
			r.Text = "Leave these out of the " + who + "'s variables, " + many + ": " + orList(names, ", ", " and ") + "."
		}
		return r
	}
	if qory := pick(func(n string) bool { return strings.HasPrefix(strings.ToUpper(n), "QORY_") }); len(qory) > 0 {
		return leave(refusal.VariableReserved, qory, "the QORY_ names are Forager's", "the QORY_ names are Forager's")
	}
	if machine := pick(func(n string) bool { return slices.Contains(reserved, n) }); len(machine) > 0 {
		return leave(refusal.VariableReserved, machine, "the machine's credentials are read from it", "the machine's credentials are read from them")
	}
	if conflict := pick(func(n string) bool { return slices.Contains(placeholders, n) }); len(conflict) > 0 {
		return leave(refusal.PlaceholderConflict, conflict, "the run's placeholder takes its place", "the run's placeholders take their place")
	}
	deny, err := variables.List(nil)
	if err != nil {
		return err
	}
	builtin, err := variables.Builtin()
	if err != nil {
		return err
	}
	for _, name := range checked {
		is := func(c string) bool { return strings.EqualFold(c, name) }
		if slices.ContainsFunc(builtin.ForgeTokens, is) {
			return fmt.Errorf("Remove %s from the %s's variables: the gateway gives the agent its forge token.\nWithout a run key, define the token under gateway.credentials in forager.yaml.", accesskey.ShownName(name, false), who)
		}
		if slices.ContainsFunc(builtin.ModelKeys, is) {
			return fmt.Errorf("Remove %s from the %s's variables: the gateway gives the agent its model key.\nWithout a run key, define the key under gateway.credentials in forager.yaml.", accesskey.ShownName(name, false), who)
		}
		if deny.Matches(name) {
			return fmt.Errorf("Leave %s out of the %s's variables: denied-variables.json lists it.", accesskey.ShownName(name, false), who)
		}
	}
	return nil
}
