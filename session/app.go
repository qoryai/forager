package session

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/wall"
)

// AppSpec is what [Run.StartApp] is given: the app step's name, the folder of the app's
// files, its command and port, the start's time limit, its variables, the images its
// daemon pulls first and the app container's limits.
type AppSpec struct {
	// Name is the app step's name in its dev.qory.run.step_started, such as
	// "app start/first", masked as [StepSpec.Name] is.
	Name string
	// CopyDir is the folder of this machine whose files StartApp copies into the app
	// container at /workspace, links as links: never bound, so the app changes only its
	// copy, which goes with the container. The caller may remove it once StartApp
	// returns.
	CopyDir string
	// Command is the program and its arguments, run as the wall's user in /workspace,
	// such as sh, -c and the start command.
	Command []string
	// Port is the port the app listens on, 1 to 65535, on all addresses of the app
	// container: StartApp waits until a connection to it opens on the container's address
	// on the inside network. An app that listens on loopback alone does not start.
	Port int
	// Timeout is the time limit of the start, from the app step's start, the pulls
	// included, until the port opens; zero is none.
	Timeout time.Duration
	// Env is the app container's variables, NAME=value: the values [Run.SetupEnv]
	// returns. They are values, not credentials. After the pulls, the gateway's proxy sets
	// no credential on a request of the app container, except one with steps: read on a
	// GET or HEAD, as for a step container. StartApp refuses them as Setup refuses
	// SetupSpec.Env.
	Env []string
	// Pull are the images the app container's daemon pulls before the app's files are
	// copied in, each a name as docker pull takes it, on any host the run's allow list
	// allows. An image whose registry is on a host of the run's credentials is pulled
	// first, with the run's credential for that registry; every other one after the
	// window opens, as an image the app pulls later: with no credential but one with
	// steps: read on a GET or HEAD. A Docker Hub name's registry is
	// registry-1.docker.io.
	Pull []string
	// Limits are the resources the app container may use, as SetupSpec.Limits are the
	// setup container's.
	Limits wall.Limits
}

// PulledImage is an image of AppSpec.Pull with the digest the app container's daemon
// pulled.
type PulledImage struct{ Image, Digest string }

// AppResult is the app container of [Run.StartApp], started.
type AppResult struct {
	// Address is where a step container reaches the app: qory-app:<port>.
	Address string
	// Step is the number of the app step in the run's steps.
	Step int
	// Output is the first 1 MiB of what the app container wrote until its port opened,
	// on standard output and standard error, after the run's masker replaced the run's
	// secrets in it. The app step's log lines have all of it; nothing after the port
	// opened is read.
	Output []byte
	// OutputCut is true when the app container wrote more than Output has.
	OutputCut bool
	// Started and Ended are when the app step started and ended.
	Started, Ended time.Time
	// Pulled are the images of AppSpec.Pull, in its order, with their digests.
	Pulled []PulledImage
}

// AppError is the error of [Run.StartApp] when the app did not start: an image of
// AppSpec.Pull did not pull, the app's command exited before its port opened, or the
// start ran past AppSpec.Timeout. StartApp removed the app container, or the error's
// text states that it may still run.
type AppError struct {
	// Name is the app step's name, Step its number.
	Name string
	Step int
	// ExitCode is the exit status of the app's command, -1 when it did not exit.
	ExitCode int
	// Signal is the number of the signal that may have ended the command, read from
	// ExitCode as [StepResult.Signal] is, and 0 otherwise.
	Signal int
	// TimedOut is true when the start ran past AppSpec.Timeout.
	TimedOut bool
	// PullFailed is the image of AppSpec.Pull that did not pull; the error's text has the
	// answer the pull got.
	PullFailed string
	// Pulled are the images pulled before the failure.
	Pulled []PulledImage
	// Output and OutputCut are as AppResult's.
	Output    []byte
	OutputCut bool

	port    int
	timeout time.Duration
	answer  string
	// refused is what the person reads about the app's last refused Docker request,
	// [appRefusal], or "". That request may not be why the start failed.
	refused string
	// pulling is true when the time ran out before the pulls' results came, and images
	// when the pulls of that phase have any image.
	pulling, images bool
}

// Error is the fix first: Fix the app's start command: app step 4 exited with 1 before
// port 8080 opened. When Docker in the app container refused a request of the app, a second
// sentence on the same line says what the app asked for.
func (e *AppError) Error() string {
	if e.refused != "" {
		return e.end() + " " + e.refused
	}
	return e.end()
}

// end is how the start ended.
func (e *AppError) end() string {
	switch {
	case e.PullFailed != "":
		return fmt.Sprintf("Fix the image's name, or allow its host in the run's policy: %s did not pull.\n%s", e.PullFailed, e.answer)
	case e.TimedOut && e.pulling && e.images:
		return fmt.Sprintf("Give the app's start more than %s, or pull fewer images: the images did not pull in time.", e.timeout)
	case e.TimedOut && e.pulling:
		return fmt.Sprintf("Give the app's start more than %s: the app container did not start in time.", e.timeout)
	case e.TimedOut:
		return fmt.Sprintf("Make the app listen on all addresses, not on loopback alone, or give it more than %s: port %d did not open in time.", e.timeout, e.port)
	case e.Signal > 0:
		return fmt.Sprintf("Fix the app's start command: app step %d ended on signal %d before port %d opened.", e.Step, e.Signal, e.port)
	}
	return fmt.Sprintf("Fix the app's start command: app step %d exited with %d before port %d opened.", e.Step, e.ExitCode, e.port)
}

// appRefusal is what the person who reads the run gets for text, the wall's last refusal
// of a Docker request of the app's, such as "qory: --privileged is not allowed in this
// session", or "" for none.
func appRefusal(text string) string {
	text = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) {
			return ' '
		}
		return c
	}, accesskey.ShownValue(text, false))
	text = strings.TrimPrefix(text, "qory: ")
	if text == "" {
		return ""
	}
	// The last one that no quote follows: a value that the app chose is quoted, and may
	// have the same words.
	const refused = " is not allowed in this session"
	i := strings.LastIndex(text, refused)
	if i < 0 || strings.Contains(text[i:], `"`) {
		return fmt.Sprintf("Docker refused a request of the app: %s.", text)
	}
	what, why := text[:i], strings.TrimPrefix(text[i+len(refused):], "; ")
	if why != "" {
		why = " " + strings.ToUpper(why[:1]) + why[1:] + "."
	}
	return fmt.Sprintf("The app asked for %s, and apps can't have that on this machine.%s", what, why)
}

// appRefuser is an [appContainer] whose Docker refuses some requests of the app:
// AppRefused is the last refusal's text, or "", also after the container ended. output is
// the end of the app's output when its command ended, which may hold the refusal of a
// build.
type appRefuser interface {
	AppRefused(ctx context.Context, output string) (string, error)
}

// lastOutput keeps the last lastOutputLimit bytes written to it.
type lastOutput struct {
	mu  sync.Mutex
	buf []byte
}

const lastOutputLimit = 4096

func (l *lastOutput) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	l.buf = l.buf[max(len(l.buf)-lastOutputLimit, 0):]
	return len(p), nil
}

// appContainer is an enclosure that runs the app container: the Docker wall's. CreateApp
// creates it and returns the launch that starts it and attaches to its output; nest in
// it pulls pull, and AppPulled waits for the results; PullApp pulls more through the
// daemon that runs and returns their results. CopyApp copies the app's files in
// and lets nest start the command; AppAddr is the container's address on the inside
// network and DialApp returns once a connection to the port opens from inside it.
// RemoveApp removes it, and a container that is gone is not an error.
type appContainer interface {
	CreateApp(ctx context.Context, l wall.Launch, pull []string) (wall.Launch, error)
	AppPulled(ctx context.Context) ([]wall.AppPull, error)
	PullApp(ctx context.Context, pull []string) ([]wall.AppPull, error)
	CopyApp(ctx context.Context, dir string) error
	AppAddr(ctx context.Context) (string, error)
	DialApp(ctx context.Context, addr string, port int) error
	RemoveApp(ctx context.Context) error
}

// appEnder is an [appContainer] that can report later whether the app ended: AppEnded is
// nil while the app runs.
type appEnder interface {
	AppEnded(ctx context.Context) (*wall.StepExit, error)
}

// errAppTimeout is the cause of the context of an app start that ran past its time
// limit.
var errAppTimeout = errors.New("the app's start ran past its time limit")

// StartApp starts the app container: a container of the run's image, which must have
// Docker, under the run's runtime, on the run's inside network, reached there by the name
// qory-app. It has a Docker daemon, the helper and, for a run with an authority, the
// bundle, and no other place of this machine. Its environment is the relay's proxy
// variables, the bundle's, the run's placeholders and spec.Env, checked as Setup checks
// SetupSpec.Env; no QORY_RUN_API.
//
// StartApp ends the window of unprivileged containers, as a join does, then creates the
// container and starts its daemon, which pulls the images of spec.Pull whose registry
// is on a host of the run's credentials while the relay's connections get them. With
// such images, it stops the daemon and starts it again, so no process keeps a token of
// the pulls. It opens the window and restarts the relay, so no connection of the pulls
// stays. The daemon then pulls the other images of spec.Pull with the mark on, as a step
// container's requests, so a registry the run holds no credential for cannot send the
// daemon to one that it does.
// Only then does StartApp copy spec.CopyDir into /workspace and start spec.Command as
// the wall's user there. It returns once a
// connection to spec.Port opens on the container's address on the inside network.
// From then until [Run.RemoveApp], every connection of the relay is unprivileged, as
// while a step container runs, no session joins and no setup without Unprivileged
// starts; a step container reaches the app at AppResult.Address, with qory-app in its
// NO_PROXY.
//
// StartApp writes one step of kind app, numbered on from the run's last step, with the
// container's output as its lines until the port opens. It ends succeeded when the port
// opens; failed with the exit status when the command exits first; failed with -1 when
// an image does not pull; cancelled with reason timeout at spec.Timeout; and cancelled
// when ctx ends. After a failure StartApp removes the container, within the step, and
// returns an [*AppError] for the first three, and the failure for any other. When the
// command exits first or the time runs out, and the container's Docker refused a request
// of the app, the error says what, and so does a line of the step.
//
// An error before the step means nothing is written: the run has no wall, or one with no
// app container; another call of the run runs; the run is closed; a host step is open;
// the app container runs; a setup container runs, since the pulls would give it
// credentials; the run had its build join and is not switched yet; a container of the
// run may still run (ContainerKept); the run's image by reference was not fetched; the
// run's image has no Docker, image_without_docker; spec or its Env is refused; or the
// relay did not start again at the window's end. A container whose removal fails may
// still run: Join refuses until a RemoveApp succeeds, and Close removes it. The run's
// masker replaces the run's secrets in the error, as in Open's.
func (r *Run) StartApp(ctx context.Context, spec AppSpec) (res *AppResult, err error) {
	defer func() { err = maskError(r.masker, err) }()
	if r.open.Wall == nil {
		return nil, errors.New("Open the run with a wall to start the app: the app runs in a container of the run's image.")
	}
	if err := checkApp(spec); err != nil {
		return nil, err
	}
	if !r.joining.TryLock() {
		return nil, errors.New("Start the app after the run's other call returns: another call of the run is running.")
	}
	defer r.joining.Unlock()
	switch {
	case r.closed:
		return nil, errors.New("Open another run to start the app: the run is closed.")
	case r.hostStep != nil:
		return nil, fmt.Errorf("Exit step %d before you start the app: one host step is open at a time.", r.hostStep.n)
	case r.appUp != nil:
		return nil, errors.New("Call RemoveApp before you start the app again: the app container runs.")
	case r.setupUp != nil:
		return nil, errors.New("Call RemoveSetup before you start the app: the setup container would get credentials while the app's images are pulled.")
	case r.furtherUp() != "":
		return nil, fmt.Errorf("Call RemoveFurtherSetup for the setup %s before you start the app: the setup container gets credentials.", r.furtherUp())
	case r.imageReady("the app") != nil:
		return nil, r.imageReady("the app")
	case r.ContainerKept():
		return nil, wall.ContainerKeptError(r.keptError())
	case r.byReference && r.imageStep == 0:
		return nil, errors.New("Call FetchImage before you start the app: the run's image is not on this machine yet.")
	}
	if !r.img.Docker {
		var names []string
		if image := r.imageShown(); image != "" {
			names = refusal.Shown(image)
		}
		return nil, refusal.New(refusal.ImageWithoutDocker, names, "Open the run in an image with Docker to start the app: the run's image has no Docker")
	}
	env, err := r.setupEnv(spec.Env, true, "app")
	if err != nil {
		return nil, err
	}
	app, ok := r.enclosure.(appContainer)
	restarter, restarts := r.enclosure.(relayRestarter)
	if !ok || !restarts {
		return nil, fmt.Errorf("Start the app behind the Docker wall: the %s wall does not implement the app container.", accesskey.ShownName(r.open.Wall.Name(), false))
	}
	dir, err := filepath.Abs(spec.CopyDir)
	if err == nil {
		var info os.FileInfo
		if info, err = os.Stat(dir); err == nil && !info.IsDir() {
			err = errors.New("not a folder")
		}
	}
	if err != nil {
		return nil, fmt.Errorf("Set CopyDir to a folder of this machine: %s cannot be copied (%v).", pathShown(spec.CopyDir), accesskey.ShownError(err))
	}
	first, after := r.appPulls(spec.Pull)
	// The pulls get the run's credentials: no connection of an earlier step container
	// reaches the proxy unmarked once they start.
	if err := r.endWindow(ctx, "app's start"); err != nil {
		return nil, err
	}
	// The app container may reach the run's forwarder from here on.
	r.shutCheck(errCheckAfterApp, false)

	step := r.startStep(event.StepApp, spec.Name)
	res = &AppResult{Step: step.n, Started: step.start}
	// A panic that a caller recovers leaves no step open.
	defer step.end(event.StateFailed, -1)
	stepCtx := ctx
	if spec.Timeout > 0 {
		var cancel context.CancelFunc
		stepCtx, cancel = context.WithTimeoutCause(ctx, spec.Timeout, errAppTimeout)
		defer cancel()
	}
	out := &limitedBuffer{limit: stepOutputLimit}
	last := &lastOutput{}
	both := io.MultiWriter(out, last)
	stdout, stderr := r.stepLines("stdout", step.n, both, nil, nil), r.stepLines("stderr", step.n, both, nil, nil)
	var cmd *exec.Cmd
	exited := make(chan error, 1)
	// running is true while the docker command attached to the container runs.
	running := false
	detach := func() {
		if running {
			cmd.Process.Kill()
			<-exited
			running = false
		}
		stdout.flush()
		stderr.flush()
		res.Output, res.OutputCut, res.Ended = []byte(out.String()), out.cutOff(), time.Now()
	}
	// end removes the container after a failure, then ends the step with state, code
	// and reason, after the line of err when it is not an *AppError, and returns err.
	end := func(state string, code int, reason string, err error) (*AppResult, error) {
		detach()
		var appErr *AppError
		if !errors.As(err, &appErr) {
			r.writeLog("stderr", 0, step.n, failureLine(err))
		}
		if cause := app.RemoveApp(context.WithoutCancel(ctx)); cause != nil {
			kept := fmt.Errorf("Close the run: the app container may still run, so no session can join: %w", accesskey.ShownError(cause))
			r.writeLog("stderr", 0, step.n, failureLine(kept))
			err = errors.Join(err, kept)
		} else {
			r.appUp = nil
		}
		step.endWith(state, code, reason)
		return nil, err
	}
	appError := func() *AppError {
		detach()
		return &AppError{Name: r.stepName(spec.Name), Step: step.n, ExitCode: -1, Pulled: res.Pulled, Output: res.Output, OutputCut: res.OutputCut, port: spec.Port, timeout: spec.Timeout}
	}
	// pullFailed adds pulls to res.Pulled up to the first that failed, and returns that
	// one's *AppError after its line.
	pullFailed := func(pulls []wall.AppPull) *AppError {
		for _, p := range pulls {
			if p.Error != "" {
				e := appError()
				e.PullFailed, e.answer = p.Image, p.Error
				r.writeLog("stderr", 0, step.n, failureLine(e))
				return e
			}
			res.Pulled = append(res.Pulled, PulledImage{Image: p.Image, Digest: p.Digest})
		}
		return nil
	}
	// refused sets e.refused and writes it as a line of the step, when the app's Docker
	// refused a request; output is as in [appRefuser]. A refusal that cannot be read
	// leaves e as it is: the start failed all the same.
	refused := func(e *AppError, output string) {
		w, ok := app.(appRefuser)
		if !ok {
			return
		}
		text, err := w.AppRefused(context.WithoutCancel(ctx), output)
		if e.refused = appRefusal(text); err == nil && e.refused != "" {
			r.writeLog("stderr", 0, step.n, failureLine(errors.New(e.refused)))
		}
	}
	// pulled is true once the pulls' results came; images is true when the current
	// phase of pulls has any image.
	pulled, images := false, len(first) > 0
	// stopped ends the step after err: cancelled with reason timeout and an *AppError at
	// the time limit, cancelled when ctx ended, else failed.
	stopped := func(err error) (*AppResult, error) {
		switch {
		case ctx.Err() != nil:
			return end(event.StateCancelled, -1, "", err)
		case errors.Is(context.Cause(stepCtx), errAppTimeout):
			e := appError()
			e.TimedOut, e.pulling, e.images = true, !pulled, images
			if pulled {
				refused(e, "")
			}
			return end(event.StateCancelled, -1, afterReasonTimeout, e)
		}
		return end(event.StateFailed, -1, "", err)
	}
	// during runs f until it returns, the attached command ends or stepCtx ends: ended
	// is true when the command ended first. A failure of f that comes with the command's
	// end, as when the container stopped, counts as the end.
	var waitErr error
	during := func(f func(context.Context) error) (ended bool, err error) {
		fCtx, cancel := context.WithCancel(stepCtx)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- f(fCtx) }()
		select {
		case err = <-done:
			if err == nil {
				return false, nil
			}
			if stepCtx.Err() != nil {
				return false, context.Cause(stepCtx)
			}
			select {
			case waitErr = <-exited:
				running = false
				return true, nil
			case <-time.After(time.Second):
				return false, err
			}
		case waitErr = <-exited:
			running = false
			cancel()
			<-done
			return true, nil
		case <-stepCtx.Done():
			cancel()
			<-done
			return false, context.Cause(stepCtx)
		}
	}
	// exitCode is the attached command's exit status: the container's, as docker start
	// --attach exits with it.
	exitCode := func() int {
		var exit *exec.ExitError
		if errors.As(waitErr, &exit) {
			return exit.ExitCode()
		}
		if waitErr == nil {
			return 0
		}
		return -1
	}

	// The engine may create the container also when CreateApp returns an error, so it is
	// the run's from here on.
	r.appUp = app
	launch, err := app.CreateApp(stepCtx, wall.Launch{
		Command: spec.Command[0], Args: spec.Command[1:], Env: env, CA: r.authority, Limits: spec.Limits,
		Proxy: r.wallFwd.Addr(), ProxyToken: r.relayToken, ProxyPeer: r.relayPeer,
	}, first)
	if err != nil {
		return stopped(accesskey.ShownError(err))
	}
	cmd = exec.Command(launch.Command, launch.Args...)
	cmd.Env, cmd.Dir, cmd.Stdout, cmd.Stderr = launch.Env, launch.Dir, stdout, stderr
	if err := cmd.Start(); err != nil {
		return stopped(fmt.Errorf("Check that %s runs on this machine, then start the app again: the wall's command did not start (%w).", filepath.Base(launch.Command), accesskey.ShownError(err)))
	}
	running = true
	go func() { exited <- cmd.Wait() }()

	// pull runs f, a wait for pulls' results; failed is true when the step ended, as f
	// failed, the container stopped or an image did not pull, with StartApp's returns.
	pull := func(f func(context.Context) ([]wall.AppPull, error)) (failed bool, out *AppResult, err error) {
		var pulls []wall.AppPull
		ended, err := during(func(c context.Context) (err error) {
			pulls, err = f(c)
			return err
		})
		switch {
		case err != nil:
			out, err = stopped(accesskey.ShownError(err))
			return true, out, err
		case ended:
			out, err = stopped(fmt.Errorf("Check the run's image: the app container stopped with %d before the app's command started; its lines are in step %d.", exitCode(), step.n))
			return true, out, err
		}
		if e := pullFailed(pulls); e != nil {
			out, err = end(event.StateFailed, -1, "", e)
			return true, out, err
		}
		return false, nil, nil
	}
	if failed, out, err := pull(app.AppPulled); failed {
		return out, err
	}
	pulled = len(after) == 0

	// No connection of the pulls stays: the relay starts again with a new hop token, and
	// every connection from then on is unprivileged.
	hop, err := newForwarderSecret()
	if err != nil {
		return stopped(err)
	}
	r.wallFwd.swap(hop)
	r.relayToken = hop
	r.openWindow()
	if err := restarter.RestartRelay(stepCtx, wall.Launch{Proxy: r.wallFwd.Addr(), ProxyToken: hop, ProxyPeer: r.relayPeer}); err != nil {
		return stopped(fmt.Errorf("Start the app again, or close the run: the relay did not start again after the pulls.\n%w", accesskey.ShownError(err)))
	}
	if len(after) > 0 {
		images = true
		if failed, out, err := pull(func(c context.Context) ([]wall.AppPull, error) { return app.PullApp(c, after) }); failed {
			return out, err
		}
		pulled = true
		// In the order of spec.Pull.
		slices.SortStableFunc(res.Pulled, func(a, b PulledImage) int {
			return cmp.Compare(slices.Index(spec.Pull, a.Image), slices.Index(spec.Pull, b.Image))
		})
	}

	var addr string
	ended, err := during(func(c context.Context) (err error) {
		if err = app.CopyApp(c, dir); err == nil {
			addr, err = app.AppAddr(c)
		}
		return err
	})
	if err == nil && !ended {
		ended, err = during(func(c context.Context) error { return app.DialApp(c, addr, spec.Port) })
	}
	switch {
	case err != nil:
		return stopped(accesskey.ShownError(err))
	case ended:
		e := appError()
		e.ExitCode = exitCode()
		e.Signal = exitSignal(e.ExitCode)
		refused(e, string(last.buf))
		return end(event.StateFailed, e.ExitCode, "", e)
	}
	detach()
	res.Address = wall.AppAlias + ":" + strconv.Itoa(spec.Port)
	step.end(event.StateSucceeded, -1)
	return res, nil
}

// checkApp refuses a spec StartApp cannot start, before anything is written.
func checkApp(spec AppSpec) error {
	switch {
	case spec.Name == "":
		return fmt.Errorf("Give the app step a name, such as %q: a step's name is never empty.", "app start/first")
	case spec.CopyDir == "":
		return errors.New("Set CopyDir to the folder of the app's files.")
	case len(spec.Command) == 0 || spec.Command[0] == "":
		return errors.New("Give the app a command: Command[0] is the program the app container runs.")
	case spec.Port < 1 || spec.Port > 65535:
		return fmt.Errorf("Give the app a port from 1 to 65535, not %d.", spec.Port)
	case spec.Timeout < 0:
		return fmt.Errorf("Give the app's start a time limit of 0 or more, not %s.", spec.Timeout)
	}
	for _, p := range spec.Pull {
		if p == "" {
			return errors.New("Leave out the empty name in Pull: each is an image to pull.")
		}
	}
	return nil
}

// appPulls splits pull: first are the images whose registry is on a host of the run's
// credentials, which the gateway's proxy sets the credential on, and after every other
// one, and each name that cannot be read. The caller holds r.joining.
func (r *Run) appPulls(pull []string) (first, after []string) {
	for _, image := range pull {
		// dockerd reads a first part with upper case and no dot or colon, such as Evil in
		// Evil/x, as a registry's host, and RegistryManifest as Docker Hub: such a name
		// goes after.
		if domain, _, ok := strings.Cut(image, "/"); ok && !strings.ContainsAny(domain, ".:") && strings.ToLower(domain) != domain {
			after = append(after, image)
			continue
		}
		host, _, _ := wall.RegistryManifest(image)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if slices.ContainsFunc(r.answer.CredentialHosts, func(c server.LinkCredentialHosts) bool { return policy.CredentialFor(c.Hosts, host) }) {
			first = append(first, image)
		} else {
			after = append(after, image)
		}
	}
	return first, after
}

// RemoveApp removes the app container and returns once it is gone, so a session can join
// the run again. In an open run with no app container it returns nil and writes nothing.
// It writes one step, numbered on from the run's last step: the wall step "remove the app
// container", which ends succeeded with -1.
//
// An error before the step means nothing is removed and nothing is written: another call
// of the run is running, the run is closed, or a host step is open. A removal that fails
// ends the step failed, or cancelled when ctx ended, with -1, after its line, and is the
// error: the app container may still run, no session joins until a later RemoveApp
// succeeds, and [Run.Close] tries the removal again. The run's masker replaces the run's
// secrets in the error, as in Open's.
func (r *Run) RemoveApp(ctx context.Context) (err error) {
	defer func() { err = maskError(r.masker, err) }()
	if !r.joining.TryLock() {
		return errors.New("Call RemoveApp after the run's other call returns: another call of the run is running.")
	}
	defer r.joining.Unlock()
	switch {
	case r.closed:
		return errors.New("Remove the app container before the close: the run is closed.")
	case r.appUp == nil:
		return nil
	case r.hostStep != nil:
		return fmt.Errorf("Exit step %d before you remove the app container: one host step is open at a time.", r.hostStep.n)
	}
	step := r.startStep(event.StepWall, "remove the app container")
	defer step.end(event.StateFailed, -1)
	if cause := r.appUp.RemoveApp(ctx); cause != nil {
		err := fmt.Errorf("Close the run: the app container may still run, so no session can join: %w", accesskey.ShownError(cause))
		r.writeLog("stderr", 0, step.n, failureLine(err))
		state := event.StateFailed
		if ctx.Err() != nil {
			state = event.StateCancelled
		}
		step.end(state, -1)
		return err
	}
	r.appUp = nil
	step.end(event.StateSucceeded, -1)
	return nil
}

// AppEnd is how the app of [Run.StartApp] ended after its port opened.
type AppEnd struct {
	// ExitCode is the exit status of the app's command.
	ExitCode int
	// Signal is the name of the signal that may have ended the app, such as KILL or
	// SEGV, and "" for none. It is read from ExitCode as [StepResult.Signal] is. A signal
	// above 15 is its number, such as "31".
	Signal string
	// OOMKilled is true when a process of the app was ended at the memory limit, whatever
	// ExitCode is: an app that ran out of memory can exit with 0.
	OOMKilled bool
}

// linuxSignals are the names of the Linux signals from 1, in order. The app runs on
// Linux, and the numbers of this machine's system may differ.
var linuxSignals = [...]string{"HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM", "TERM"}

// linuxSignal is the name of the Linux signal n, its number when linuxSignals has none,
// and "" for 0.
func linuxSignal(n int) string {
	switch {
	case n == 0:
		return ""
	case n <= len(linuxSignals):
		return linuxSignals[n-1]
	}
	return strconv.Itoa(n)
}

// AppEnded returns how the app of [Run.StartApp] ended, and nil with no error while the
// app runs. Call it between steps, after StartApp and before [Run.RemoveApp]. It stops
// nothing and writes nothing, and an app that ended stays until RemoveApp.
//
// An error means the state is not known: no app was started or it was removed, another
// call of the run is running, the run is closed, or the state could not be read. The
// run's masker replaces the run's secrets in the error, as in Open's.
func (r *Run) AppEnded(ctx context.Context) (end *AppEnd, err error) {
	defer func() { err = maskError(r.masker, err) }()
	if !r.joining.TryLock() {
		return nil, errors.New("Call AppEnded after the run's other call returns: another call of the run is running.")
	}
	defer r.joining.Unlock()
	switch {
	case r.closed:
		return nil, errors.New("Call AppEnded before the close: the run is closed.")
	case r.appUp == nil:
		return nil, errors.New("Call StartApp before AppEnded: the run has no app.")
	}
	app, ok := r.appUp.(appEnder)
	if !ok {
		return nil, fmt.Errorf("Start the app behind the Docker wall: the %s wall does not report how an app ended.", accesskey.ShownName(r.open.Wall.Name(), false))
	}
	exit, err := app.AppEnded(ctx)
	if err != nil {
		return nil, fmt.Errorf("Call AppEnded again, or remove the app: Forager could not read whether the app runs.\n%w", accesskey.ShownError(err))
	}
	if exit == nil {
		return nil, nil
	}
	return &AppEnd{ExitCode: exit.ExitCode, Signal: linuxSignal(exitSignal(exit.ExitCode)), OOMKilled: exit.OOMKilled}, nil
}
