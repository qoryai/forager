package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/wall"
)

// FetchImage fetches the run's image by reference, the policy's image pinned by digest,
// as a host step of kind event.StepImage with the reference without its user
// information as its name, before the first join or between joins. The session first
// requests the image's manifest from its registry through the run's proxy, with the
// run's credentials, with or without an engine proxy: the engine may answer a pull
// from an image it holds by that digest without such a request. Then the wall's
// [wall.Puller] pulls the image, also when the engine holds it, and checks its user.
// With OpenSpec.EngineProxy the engine sends the pull through the run's proxy. For the step alone, a forwarder listens at
// its Addr, passes on only a request with its Password, and reaches the gateway's proxy
// as the host proxy does, and, for a run with a certificate authority, the engine
// trusts the run's certificate for the image's registry host and for each host of the
// run's credentials. For a registry that asks for a token, the session gets a fresh one
// through the run's proxy right before each pull, and the engine sends it and asks no
// token realm. Without EngineProxy the engine pulls over the machine's network.
// A join after a fetch that succeeded finds the image by its digest and writes no
// image step; the first join of a run with no such fetch fetches the image in its image
// step, after its dev.qory.session.started.
//
// A run whose image the machine defines, or whose wall is no wall.Puller, has nothing to
// fetch: FetchImage writes no step and returns nil.
//
// An error before the step means nothing is written: the run has no wall, a session of
// the run is running, the run is closed, a host step is open, the run had its build
// join and its image is not switched yet ([Run.SwitchImage]), a step fetched the image
// already, or EngineProxy is not a loopback host:port with a password of the shape a
// forwarder checks. A failure of the fetch writes its line in the step and ends the
// step failed, or cancelled when ctx ended or the gateway closed the run during the
// requests to the image's registry, with -1; an image whose user is root is a
// [*Refusal], image_user_root, and an image its registry does not have is a [*Refusal],
// image_missing. When the pull panics, the step ends failed and the panic continues.
// The run's masker replaces the run's secrets in the error, as in Open's.
func (r *Run) FetchImage(ctx context.Context) (err error) {
	defer func() { err = maskError(r.masker, err) }()
	if r.open.Wall == nil {
		return errors.New("Open the run with a wall to fetch its image: a run without a wall has no image.")
	}
	if !r.joining.TryLock() {
		return errors.New("Start the image's fetch after Join returns: a session of the run is still running.")
	}
	defer r.joining.Unlock()
	if r.closed {
		return fmt.Errorf("open a new run for the host step: the run is closed")
	}
	if r.hostStep != nil {
		return fmt.Errorf("Exit step %d before the image's fetch: one host step is open at a time.", r.hostStep.n)
	}
	if err := r.imageReady("the image's fetch"); err != nil {
		return err
	}
	if r.imageStep > 0 {
		return fmt.Errorf("Fetch the run's image once: step %d fetched it.", r.imageStep)
	}
	puller, ok := r.open.Wall.(wall.Puller)
	if !r.byReference || !ok {
		return nil
	}
	if err := checkEngineProxy(r.open.EngineProxy); err != nil {
		return err
	}
	r.hostStep = r.startStep(event.StepImage, r.imageShown())
	step := r.hostStep
	// A panic that a caller recovers leaves no host step open; end does nothing for a
	// step that ended.
	defer step.end(event.StateFailed, -1)
	if err := r.pullImage(ctx, puller); err != nil {
		r.writeLog("stderr", 0, step.n, failureLine(err))
		state := event.StateFailed
		if ctx.Err() != nil || errors.Is(err, errRunClosed) {
			state = event.StateCancelled
		}
		step.end(state, -1)
		return err
	}
	r.imageStep = step.n
	step.end(event.StateSucceeded, -1)
	return nil
}

// wallRequest is the request that the session passes to the run's wall: the run's
// image, Pull for an image by reference, and NeverPull for a run with an engine proxy,
// whose forwarder listens during the image step alone, so the wall starts no pull
// outside it.
func (r *Run) wallRequest() wall.Request {
	return wall.Request{RunID: r.id, Image: r.img.Ref, Runtime: r.img.Runtime, Docker: r.img.Docker, RelayImage: r.relayImage, Pull: r.byReference, NeverPull: r.open.EngineProxy != nil}
}

// pullImage checks the run's image by reference at its registry with the run's
// credentials, [Run.checkManifest], and then runs the wall's pull of it: with
// OpenSpec.EngineProxy behind the engine proxy's forwarder, which a deferred call
// closes, also on a panic, with the run's certificate for the image's registry host
// and the hosts of the run's credentials, and, for a registry that asked the check for
// a token, with what gets a fresh one through the run's proxy for each pull
// ([Run.pullToken]), so the engine asks no token realm. A check that fails pulls
// nothing. The caller holds r.joining and writes the step. The error is as the check
// or the pull returned it: the caller writes its line through the run's masker, and
// FetchImage returns it masked.
func (r *Run) pullImage(ctx context.Context, puller wall.Puller) (err error) {
	token, err := r.checkManifest(ctx)
	if err != nil {
		return err
	}
	p := r.open.EngineProxy
	if p == nil {
		return puller.Pull(ctx, r.wallRequest(), nil, nil, nil)
	}
	fwd, err := r.listenEngine(p)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, fwd.Close()) }()
	var hosts []string
	for _, c := range r.answer.CredentialHosts {
		hosts = append(hosts, c.Hosts...)
	}
	return puller.Pull(ctx, r.wallRequest(), r.authority, hosts, token)
}

// listenEngine starts the engine proxy's forwarder at p.Addr, after checkEngineProxy
// and after the run's masker gets p.Password, so the masker replaces the password in
// every line of the run's record from then on. The forwarder passes on only a request
// with p.Password, and reaches the gateway's proxy as the host proxy does: with the
// run's proxy secret on one machine, and with the run key behind a separate gateway.
func (r *Run) listenEngine(p *EngineProxy) (*forwarder, error) {
	if err := checkEngineProxy(p); err != nil {
		return nil, err
	}
	r.addPassword(p.Password)
	var fwd *forwarder
	var err error
	if r.remote == nil {
		fwd, err = listenForwarding(p.Addr, forwarding{dial: dialTCP(r.disc.Proxy.Address), secret: r.answer.ProxySecret, password: p.Password, refuse: r.sessions})
	} else {
		fwd, err = listenForwarding(p.Addr, forwarding{dial: r.link.DialProxy, hold: gatewayHold, password: p.Password, refuse: r.sessions})
	}
	if err != nil {
		return nil, unlistened(p.Addr, err)
	}
	return fwd, nil
}

// maskEngine is err with the run's masker applied to its text when the text contains
// p.Password, since an engine's error text may contain its proxy setting, the password
// with it; err as it is otherwise. It is for an error the run returns: a line the run
// writes or reports gets err as it is, since that line passes through the run's masker
// once.
func (r *Run) maskEngine(err error, p *EngineProxy) error {
	if err != nil && p != nil && strings.Contains(err.Error(), p.Password) {
		return errors.New(r.masker.Replace(err.Error()))
	}
	return err
}

// unlistened is the error of a forwarder that cannot listen at the engine proxy's
// address addr: an address in use, such as by a second run's image step or engine
// proxy, has the fix of one at a time, and any other failure, such as a port this user
// may not listen at, a fix about the address.
func unlistened(addr string, err error) error {
	if errors.Is(err, syscall.EADDRINUSE) {
		return fmt.Errorf("Run one image step or engine proxy at a time on this machine: the engine has one proxy setting, and the engine proxy's forwarder cannot listen at %s (%s).", accesskey.ShownValue(addr, false), accesskey.ShownError(err))
	}
	return fmt.Errorf("Set the engine proxy's address to one this user can listen at: the forwarder cannot listen at %s (%s).", accesskey.ShownValue(addr, false), accesskey.ShownError(err))
}

// checkEngineProxy refuses an engine proxy whose address is not a loopback host:port
// with a port from 1 to 65535, or whose password is not 1 to [link.MaxSecret] printable
// ASCII characters other than a space, the shape a forwarder checks. Nil is no engine
// proxy.
func checkEngineProxy(p *EngineProxy) error {
	if p == nil {
		return nil
	}
	if !engineAddr(p.Addr) {
		return fmt.Errorf("Set the engine proxy's address to a loopback host:port, such as 127.0.0.1:3129: %s is not one.", accesskey.ShownValue(p.Addr, true))
	}
	if p.Password == "" {
		return errors.New("Give the engine proxy the password from the daemon's proxy setting: the password is empty.")
	}
	if link.CheckSecret(p.Password) != nil {
		return fmt.Errorf("Set the daemon's proxy password to 1 to %d printable ASCII characters other than a space: the forwarder checks only that shape.", link.MaxSecret)
	}
	return nil
}

// engineAddr reports whether addr is a loopback IP address and a port from 1 to 65535.
func engineAddr(addr string) bool {
	_, port, err := net.SplitHostPort(addr)
	if err != nil || !loopback(addr) {
		return false
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}
