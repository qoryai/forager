package session

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/link"
)

// HostProxy is a forwarder on loopback for the programs of the run's host work, such
// as a fetch of the run's repositories or a compose of the harness: every request
// through it reaches the run's proxy, under the run's policy, and gets the run's
// credentials there. [Run.HostProxy] starts it, for every run, walled or not. It ends
// at [HostProxy.Close], at the next [Run.Join], at a [Run.Setup] with
// SetupSpec.Unprivileged, a [Run.RunStep] or a [Run.RunAfter], before its container starts, or at
// [Run.Close]; from then on its port takes no connection. [Run.StackProxy] starts one that reaches the run's stack proxy
// instead, with no policy of the run's and the run configuration's harness credentials
// alone.
//
// Its proxy URL has a password, 32 random bytes in base64url made for this forwarder
// alone, which every request must carry in its Proxy-Authorization, as the password of
// an unwalled session's proxy URL. Forager writes the password into no event, no run
// file and no report line, and the run's masker replaces it in the runtime's output.
type HostProxy struct {
	// Env is the variables that point a program at the forwarder: HTTP_PROXY,
	// HTTPS_PROXY, their lower-case forms and NO_PROXY, as [link.ProxyEnv] sets them to
	// ProxyURL, and NODE_USE_ENV_PROXY=1, then, when CABundle is set, each variable of
	// OpenSpec.CAEnv set to its path.
	Env []string
	// ProxyURL is the forwarder's URL with its password,
	// http://qory:<password>@127.0.0.1:<port>.
	ProxyURL string
	// CABundle is the path of ca-bundle.pem in the run directory, the machine's
	// authorities and then the run's certificate; empty for a run with no certificate
	// authority.
	CABundle string

	close func() error
}

// Close ends the host proxy: its port takes no connection, and every connection
// through it closes. A host proxy that has ended already is left as it is.
func (h HostProxy) Close() error {
	if h.close == nil {
		return nil
	}
	return h.close()
}

// hostProxies are the run's open host proxies.
type hostProxies struct {
	mu   sync.Mutex
	open []*forwarder
}

// add lists f as open.
func (h *hostProxies) add(f *forwarder) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.open = append(h.open, f)
}

// close ends f, when it is open still.
func (h *hostProxies) close(f *forwarder) error {
	h.mu.Lock()
	i := slices.Index(h.open, f)
	if i >= 0 {
		h.open = slices.Delete(h.open, i, i+1)
	}
	h.mu.Unlock()
	if i < 0 {
		return nil
	}
	return f.Close()
}

// closeAll ends every open host proxy.
func (h *hostProxies) closeAll() {
	h.mu.Lock()
	all := h.open
	h.open = nil
	h.mu.Unlock()
	for _, f := range all {
		f.Close()
	}
}

// HostProxy starts a forwarder on loopback with a fresh password for the run's host
// work, walled or not: on one machine it opens each connection to the gateway's proxy
// with the run's proxy secret, and behind a separate gateway it dials the gateway's
// proxy with the run key, as an unwalled session's forwarder does. The run's masker
// gets the password before the forwarder starts. An error means no host proxy started:
// a session of the run is running, the run is closed, a copy step is open, during which
// a join closes the host proxy, the wall of a session or a step container could not be
// removed and may still run, so a push must not run beside it, a setup container that
// started with SetupSpec.Unprivileged runs and can write the run's binds, so call
// [Run.RemoveSetup] first, a walled run with an authority has no bundle because the
// machine has no CA bundle, or the forwarder's port could not be opened.
func (r *Run) HostProxy() (HostProxy, error) {
	if !r.joining.TryLock() {
		return HostProxy{}, errors.New("start the host proxy after Join returns: a session of the run is still running")
	}
	defer r.joining.Unlock()
	if r.closed {
		return HostProxy{}, errors.New("the run is closed")
	}
	if r.hostStep != nil && r.hostStep.kind == event.StepCopy {
		return HostProxy{}, fmt.Errorf("exit step %d before you start the host proxy: a join during a copy step closes the host proxy", r.hostStep.n)
	}
	if err := r.wallKept(); err != nil {
		return HostProxy{}, err
	}
	// Commands that run with no credential, in an unprivileged setup container, can still
	// change the run's binds: host work with the run's credentials waits for its removal.
	if r.setupUp != nil && r.setupUnprivileged {
		return HostProxy{}, errHostSetupUnprivileged
	}
	if r.bundleErr != nil {
		return HostProxy{}, r.bundleErr
	}
	var dial func(context.Context) (net.Conn, error)
	if r.remote != nil {
		dial = r.link.DialProxy
	}
	return r.startForwarder(r.answer.ProxySecret, dial, true, &r.hosts)
}

// errHostSetupUnprivileged refuses a host proxy while a setup container that started
// with SetupSpec.Unprivileged runs.
var errHostSetupUnprivileged = errors.New("Call RemoveSetup before HostProxy: the setup container with Unprivileged can write the run's binds.")

// startForwarder starts a forwarder on loopback with a fresh password, which the run's
// masker gets before the forwarder starts, and lists it in list, the run's host proxies
// or its push proxies, which the next Join and Close end. On one machine it opens each
// connection to the gateway's proxy with the relay's preamble and secret; behind a
// separate gateway it opens each one with dial. With bundle, Env sets the bundle's
// variables after the proxy variables; without it, only when the run has a bundle.
// CABundle is the bundle's path, empty for none.
func (r *Run) startForwarder(secret string, dial func(context.Context) (net.Conn, error), bundle bool, list *hostProxies) (HostProxy, error) {
	password, err := newForwarderSecret()
	if err != nil {
		return HostProxy{}, err
	}
	r.addPassword(password)
	var fwd *forwarder
	if r.remote == nil {
		fwd, err = listenForwarding(link.Loopback, forwarding{dial: dialTCP(r.disc.Proxy.Address), secret: secret, password: password, refuse: r.sessions})
	} else {
		fwd, err = listenForwarding(link.Loopback, forwarding{dial: dial, hold: gatewayHold, password: password, refuse: r.sessions})
	}
	if err != nil {
		return HostProxy{}, err
	}
	list.add(fwd)
	env := fwd.Env()
	if bundle || r.bundle != "" {
		env = append(env, r.bundleVars...)
	}
	return HostProxy{
		Env:      env,
		ProxyURL: fwd.URL(),
		CABundle: r.bundle,
		close:    func() error { return list.close(fwd) },
	}, nil
}

// StackProxy starts a forwarder on loopback with a fresh password for the fetch of the
// run's harness definition. Every request through it reaches the run's stack proxy,
// which passes the hosts of gateway.stack_hosts and of the run configuration's
// stack_hosts alone: the run's policy does not apply, the run configuration's harness
// credentials are the only ones set, and each decision is a dev.qory.run.egress with
// channel stack. When the run has a certificate authority and the session wrote its
// bundle, CABundle is the bundle's path and Env sets the bundle's variables, as
// [Run.HostProxy] does, so a program trusts the stack proxy on a harness credential's
// host. Otherwise CABundle is empty and Env sets no CA variable: for a run with no
// authority, and for a walled run whose bundle could not be written, such as on a
// machine with no CA bundle file, where [Run.HostProxy] returns the error.
// It ends at HostProxy.Close, at the run's first Join, at a Setup with
// SetupSpec.Unprivileged, a RunStep or a RunAfter, before its container starts, and at Run.Close.
// An error means no stack proxy started: among others, while a setup container that
// started with SetupSpec.Unprivileged runs, call [Run.RemoveSetup] first.
//
// On one machine it opens each connection to the gateway's proxy with the relay's
// preamble and the run answer's stack_proxy_secret, and behind a separate gateway it
// dials the gateway's one address with [link.StackPreamble] and the run key
// ([server.Link.DialStack]). The password is checked as the host proxy's is, and the
// run's masker gets it before the forwarder starts.
func (r *Run) StackProxy() (HostProxy, error) {
	if !r.joining.TryLock() {
		if r.joinAsked.Load() {
			return HostProxy{}, errStackAfterJoin
		}
		return HostProxy{}, errors.New("Call StackProxy after the run's other call returns: another call of the run is running.")
	}
	defer r.joining.Unlock()
	if r.closed {
		return HostProxy{}, errors.New("Open another run: this run is closed.")
	}
	if r.joinAsked.Load() {
		return HostProxy{}, errStackAfterJoin
	}
	// As for the host proxy: the harness credentials wait for the removal of an
	// unprivileged setup container.
	if r.setupUp != nil && r.setupUnprivileged {
		return HostProxy{}, errStackSetupUnprivileged
	}
	var dial func(context.Context) (net.Conn, error)
	if r.remote != nil {
		dial = r.link.DialStack
	}
	return r.startForwarder(r.answer.StackProxySecret, dial, false, &r.hosts)
}

// errStackSetupUnprivileged refuses a stack proxy while a setup container that started
// with SetupSpec.Unprivileged runs.
var errStackSetupUnprivileged = errors.New("Call RemoveSetup before StackProxy: the setup container with Unprivileged can write the run's binds.")

// errStackAfterJoin refuses a stack proxy once a Join of the run has reached its join
// request.
var errStackAfterJoin = errors.New("Call StackProxy before the run's first Join: the gateway closes the stack proxy at the first join request.")
