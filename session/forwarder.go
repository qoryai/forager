package session

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qoryai/forager/link"
)

// dialWait is how long one try to reach the gateway's proxy has.
const dialWait = 10 * time.Second

// gatewayHold is how long a forwarder that reaches a separate gateway through the link
// tries again to reach it for one connection, while the agent's connection stays open
// with nothing written to it, so a gateway that restarts within it serves the
// connection. Claude Code 2.1.316 waits up to 360 s for a CONNECT held with no answer,
// and Codex rust-v0.166.0 at least 1,800 s (test of 2026-11-12), so both still wait
// when the 120 s hold ends. A gateway back within the hold serves the connection and
// the turn goes on; after the hold, the forwarder closes the connection and the agent
// tries the request again. A request of [Run.RunAPI]'s client waits as long.
const gatewayHold = 120 * time.Second

// agentWait is how long the forwarder reads the agent's connection, after a dial that
// took more than one try, for its end ([agentGone]).
const agentWait = 10 * time.Millisecond

// holdFirstWait is the wait after the first failed try of a hold; each failed try
// doubles it, up to holdMaxWait.
const (
	holdFirstWait = 250 * time.Millisecond
	holdMaxWait   = 2 * time.Second
)

// forwarder is the run's listener on this machine: every connection it accepts it
// copies, byte for byte, to the gateway's proxy. Without a wall it opens each with the
// relay's preamble and the run's proxy secret first; behind a wall on one machine every
// connection must first open with the relay's preamble and the hop secret the session
// gave the wall's relay, which the forwarder takes off before it writes the relay's
// preamble with the run's proxy secret, and passes on what follows as it arrives.
// Without a wall, on one machine as behind a separate gateway, the first request of
// every connection must carry the password of the agent's proxy URL, a secret the
// session made for this run's forwarder alone, which the forwarder takes off; the
// connection carries that one request, so the password of every request is checked
// before the request is passed on.
//
// Behind a separate gateway it reaches the gateway's one address over TLS, each
// connection bound to a key the run key names and opened with the relay's preamble and
// the run key, which the link's proxy dial writes: behind a wall, every connection must
// first open with the relay's preamble and the hop secret the session gave the wall's
// relay, which the forwarder takes off. A connection checked and admitted is then held
// for up to [gatewayHold] while the gateway cannot be reached: the forwarder tries again
// after every failed dial, a refused or reset connection, a TLS handshake cut short or a
// failed binding, and writes nothing to the agent meanwhile; at the hold's end it closes
// the connection. On one machine it dials the gateway's proxy once, for [dialWait].
//
// Behind a wall, a connection that shows the relay's preamble after [forwarder.setCheck]
// set the run's check of its run API is read one request at a time, as without a wall,
// and a POST to the run API goes on only once the check returns nil, nil. With the run's
// route to OpenSpec.QoryRoute, every connection is read one request at a time too,
// walled or not, and a plain request to link.QoryHost from a session goes to the route's
// handler, never to the proxy: behind a wall, one whose Proxy-Authorization carries the
// password of a session's proxy URL and that comes from the agent's container, by the
// address in the relay's peer line. In a walled run with a run API every connection is
// read one request at a time too. A connection that shows the preamble with none of the
// three passes on as it is, after the same preamble.
//
// On every head it reads, the forwarder takes off each link.QorySessionHeader the
// program sent, and sets the header on a plain request to link.RunAPIHost: the number of
// the session that sent it, read when the head is read. Behind a wall it answers a
// request that no running session sent a 403 link.RunAPINoSession, and sends nothing of
// it on. Without a wall the number is the session's that the forwarder serves; a
// forwarder of no session, such as a host proxy's, answers the 403 as well. Any reading
// of the host
// counts, the Host header among them, as for the check: a request to another host
// with Host: run-api.qory.invalid gets the header too.
//
// Behind a wall, a connection accepted while [forwarder.mark] is in force, or that shows
// the hop then, is unprivileged: the forwarder opens its connection to the proxy with
// link.UnprivilegedPreamble, on one machine, or through way.dialUnprivileged, behind a
// separate gateway, and passes it on as it arrives, past the check and the route. The
// gateway's proxy then sets no credential on its requests and returns 403 for its run
// API requests. [forwarder.swap] ends the marking and replaces the hop, so a
// connection the relay of the window opens later fails the hop's check.
//
// The secrets are held in memory alone: never in a file or a report, and in an
// environment only as that password, in the unwalled agent's proxy URL.
type forwarder struct {
	ln  net.Listener
	way forwarding
	// ctx ends when the forwarder is closed, so a dial to the proxy in flight ends
	// with it.
	ctx  context.Context
	stop context.CancelFunc

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	// waiting are the accepted connections yet to show the hop or the password, the
	// one that has waited longest first; at most [maxWaiting].
	waiting []net.Conn
	closed  bool
	// check is the run's check of its run API, nil until [forwarder.setCheck] sets it,
	// and shown is true once a connection showed the relay's hop or preamble, or, on a
	// forwarder that reads neither, once one arrived. Each connection is served with the
	// check set when it showed them.
	check *runAPICheck
	shown bool
	// marking is true from [forwarder.mark] to [forwarder.swap]: every connection
	// accepted, or that shows the hop, meanwhile is unprivileged.
	marking bool
	wg      sync.WaitGroup
}

// maxWaiting is the most connections a forwarder holds at once that are yet to show
// the hop or the password; one more closes the one that has waited longest.
const maxWaiting = 128

// forwarding is where a forwarder sends what it accepts, and with which secrets.
type forwarding struct {
	// dial opens one connection to the gateway's proxy: behind a separate gateway, bound
	// and opened with the run key.
	dial func(context.Context) (net.Conn, error)
	// dialUnprivileged, behind a separate gateway, opens one connection to the gateway's
	// proxy for an unprivileged connection, opened with link.UnprivilegedPreamble and the
	// run key. Unset, an unprivileged connection is dialled with dial and secret is
	// written with link.UnprivilegedPreamble.
	dialUnprivileged func(context.Context) (net.Conn, error)
	// hold, when set, is how long the forwarder tries dial again for one connection
	// after a failed try, each try for [dialWait] at most: [gatewayHold] for every
	// dial through the link to a separate gateway. Zero tries dial once.
	hold time.Duration
	// secret, when set, is written in the relay's preamble at the start of every
	// connection to the proxy.
	secret string
	// hop, when set, is the secret every accepted connection must open with, in the
	// relay's preamble, before anything reaches the proxy; the preamble is not passed
	// on. [forwarder.swap] replaces it.
	hop string
	// password, when set, is the password of the proxy URL [forwarder.Env] gives, which
	// the first request of every accepted connection must carry in its one
	// Proxy-Authorization, Basic, before anything reaches the proxy; the header is not
	// passed on. A connection then carries that one request: a CONNECT and its tunnel,
	// or one plain request and its reply, so every plain request is checked; a plain
	// request that asks for an upgrade the proxy answers with 101 makes it a tunnel.
	password string
	// headWait is how long a connection has to send its first request's head when the
	// password or check is set; zero is [link.PreambleWait], as long as a preamble has.
	headWait time.Duration
	// check, when set without a password, is a walled run's check of its run API's POSTs.
	// The forwarder then passes one request per connection, as with the password: a
	// CONNECT and its tunnel, a POST to the run API, which goes on as sent only once the
	// check returns nil, nil, or any other plain request and its reply. Nil passes on
	// what arrives as it is. [listenForwarding] sets it as [forwarder.setCheck] does.
	check *runAPICheck
	// unprivileged is true for one connection that [forwarder.show] returns this way
	// for: it goes to the proxy opened with link.UnprivilegedPreamble, or through
	// dialUnprivileged, and passes on as it arrives, with no check and no route.
	unprivileged bool
	// route, when set, is the run's route to OpenSpec.QoryRoute: the forwarder serves
	// a plain request to link.QoryHost with it, and nothing of such a request reaches
	// the proxy. session is the session this forwarder serves alone, without a wall,
	// and 0 for the run's wall forwarder. Without a password, behind a wall, it reads one
	// request per connection, as with the check, takes every Proxy-Authorization off
	// the head, and serves a request to link.QoryHost only when its one
	// Proxy-Authorization carries the proxy password of one of the run's walled
	// sessions and, for the session that runs, the relay's peer line, which it reads
	// after the preamble, has an address of that session's agent container: any other,
	// the setup container's among them, goes to the proxy, which denies the host.
	route   *qoryRoute
	session int
	// sessions, when set, is the session table of a walled run with a run API. The
	// forwarder then reads one request per connection, as with the check, takes every
	// Proxy-Authorization off the head, and stamps each plain request to
	// link.RunAPIHost with link.QorySessionHeader: the session whose proxy password is in
	// the one Proxy-Authorization while that session runs, from an address of its
	// agent's container by the relay's peer line. It answers any other a 403
	// link.RunAPINoSession, which it records, and nothing of it reaches the proxy.
	sessions *sessionTable
	// refuse, when set with a password and no session, is the run's session table, whose
	// refuseRunAPI answers a plain request to link.RunAPIHost with a 403
	// link.RunAPINoSession and records it: a forwarder of the host, such as
	// [Run.HostProxy]'s, serves no session, and nothing of such a request reaches the
	// proxy. Unset, the request gets the 403 and no record.
	refuse *sessionTable
	// peer is true when the wall's relay writes its peer line after the preamble, which
	// the forwarder reads before the request.
	peer bool
}

// listenForwarder listens on addr, host:port, and forwards to target, the gateway's
// proxy address on this machine. A non-empty secret is written in the relay's preamble
// at the start of every connection, and a non-empty password is what the first request
// of every accepted connection must carry.
func listenForwarder(addr, target, secret, password string) (*forwarder, error) {
	return listenForwarding(addr, forwarding{dial: dialTCP(target), secret: secret, password: password})
}

// dialTCP opens a connection to target, host:port, over TCP.
func dialTCP(target string) func(context.Context) (net.Conn, error) {
	var d net.Dialer
	return func(ctx context.Context) (net.Conn, error) { return d.DialContext(ctx, "tcp", target) }
}

// listenForwarding listens on addr, host:port, and forwards each connection the way
// says.
func listenForwarding(addr string, way forwarding) (*forwarder, error) {
	for _, s := range []string{way.secret, way.hop, way.password} {
		if s == "" {
			continue
		}
		if err := link.CheckSecret(s); err != nil {
			return nil, fmt.Errorf("the gateway's proxy secret: %w", err)
		}
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	f := &forwarder{ln: ln, way: way, check: way.check, conns: map[net.Conn]struct{}{}}
	f.way.check = nil
	f.ctx, f.stop = context.WithCancel(context.Background())
	f.wg.Add(1)
	go f.accept()
	return f, nil
}

// Addr is the address the forwarder listens on, host:port with the port it got.
func (f *forwarder) Addr() string { return f.ln.Addr().String() }

// Env is the variables that point a program at the forwarder, each set to [forwarder.URL].
func (f *forwarder) Env() []string { return link.ProxyEnv(f.URL()) }

// URL is the forwarder's proxy URL: its address, and the password when it has one.
func (f *forwarder) URL() string {
	u := url.URL{Scheme: "http", Host: f.Addr()}
	if f.way.password != "" {
		// The forwarder ignores the user name and checks the password.
		u.User = url.UserPassword(proxyUser, f.way.password)
	}
	return u.String()
}

// proxyUser is the user name of an agent's proxy URL with a password, which the
// forwarder ignores.
const proxyUser = link.ProxyUser

// newForwarderSecret makes a secret of this run's forwarder alone: 32 bytes from
// crypto/rand, base64url without padding. Behind a wall and a separate gateway it is the
// hop secret the wall's relay opens every connection with, so the run key is in no file
// of the wall's; without a wall it is the password of the agent's proxy URL, so no other
// process of the machine reaches the gateway through the forwarder.
func newForwarderSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}

func (f *forwarder) accept() {
	defer f.wg.Done()
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		hop, marked, ok := f.stamp(c)
		if !ok {
			c.Close()
			return
		}
		if hop != "" || f.way.password != "" {
			f.await(c)
		}
		f.wg.Add(1)
		go func() {
			defer f.wg.Done()
			defer f.untrack(c)
			f.serve(c, hop, marked)
		}()
	}
}

// stamp lists c, as track does, and returns, read together, the hop c must show and
// whether c is unprivileged, accepted while the marking is in force. ok is false once
// the forwarder is closed.
func (f *forwarder) stamp(c net.Conn) (hop string, marked, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return "", false, false
	}
	f.conns[c] = struct{}{}
	return f.way.hop, f.marking, true
}

// mark makes every connection accepted, or that shows the hop, from this call on
// unprivileged, until [forwarder.swap]. The session calls it before a step container
// or an unprivileged setup container starts.
func (f *forwarder) mark() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.marking = true
}

// swap ends the marking and replaces the hop with hop, in one step: a connection
// accepted before it keeps the hop and the mark it was accepted with, and one accepted
// after it must show hop. The session calls it at the end of a window of unprivileged
// containers, before it starts the relay again with hop.
func (f *forwarder) swap(hop string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.marking = false
	f.way.hop = hop
}

// show marks that a connection showed the relay's hop or preamble, or needs neither, and
// returns the way to serve it: with the check set at this moment, which a later
// [forwarder.setCheck] does not change. A connection accepted unprivileged, marked, or
// that shows the hop while the marking is in force is unprivileged: it gets no check and
// no route. It is false once the forwarder is closed.
func (f *forwarder) show(marked bool) (forwarding, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return forwarding{}, false
	}
	f.shown = true
	way := f.way
	way.check = f.check
	if marked || f.marking {
		way.unprivileged, way.check, way.route, way.sessions = true, nil, nil, nil
		if way.dialUnprivileged != nil {
			way.dial = way.dialUnprivileged
		}
	}
	return way, true
}

// The errors of [forwarder.setCheck].
var (
	errCheckSet   = errors.New("Call SetRunAPICheck once per run: the run API check is set already.")
	errCheckShown = errors.New("Call SetRunAPICheck before the wall's relay connects to the run's proxy: " +
		"the run's forwarder sent a request of the relay on unchecked, so the check cannot cover it.")
	errCheckClosed = errors.New("Open another run to check its run API: the run's forwarder is closed.")
)

// setCheck sets k as the check of every connection that shows the relay's hop or
// preamble from now on. It fails, and sets nothing, once a check is set, once the
// forwarder is closed, or once a connection showed them, whose requests pass on
// unchecked.
// A connection that shows them during the call does so either before it, so the call
// fails, or after it, with k. A connection that shows neither changes nothing.
func (f *forwarder) setCheck(k *runAPICheck) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.closed:
		return errCheckClosed
	case f.check != nil:
		return errCheckSet
	case f.shown:
		return errCheckShown
	}
	f.check = k
	return nil
}

// track lists a connection, so Close ends it; false once the forwarder is closed.
func (f *forwarder) track(c net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false
	}
	f.conns[c] = struct{}{}
	return true
}

// untrack takes a connection off the list, and off the waiting list, and closes it.
func (f *forwarder) untrack(c net.Conn) {
	f.mu.Lock()
	delete(f.conns, c)
	f.admitLocked(c)
	f.mu.Unlock()
	c.Close()
}

// await lists c as yet to show the hop or the password, closing the connection that has
// waited longest when [maxWaiting] already wait.
func (f *forwarder) await(c net.Conn) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.waiting) == maxWaiting {
		f.waiting[0].Close()
		f.waiting = slices.Delete(f.waiting, 0, 1)
	}
	f.waiting = append(f.waiting, c)
}

// admit takes c off the waiting list, once it has shown the hop or the password, and
// reports whether it was on it: false once a newer connection has closed it.
func (f *forwarder) admit(c net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.admitLocked(c)
}

func (f *forwarder) admitLocked(c net.Conn) bool {
	i := slices.Index(f.waiting, c)
	if i >= 0 {
		f.waiting = slices.Delete(f.waiting, i, i+1)
	}
	return i >= 0
}

// serve copies one connection to the proxy and back, each direction until its end,
// which it passes on as a half close, the way that [forwarder.show] returns for it says.
// hop is the secret of the relay's preamble that c must open with, empty for none, and
// marked is true for a connection accepted unprivileged, both as [forwarder.stamp]
// returned them.
func (f *forwarder) serve(c net.Conn, hop string, marked bool) {
	// peer is the address the relay wrote for the connection, with the peer line.
	var peer netip.Addr
	if hop != "" {
		// Nothing reaches the proxy from a connection that is not the run's relay.
		c.SetReadDeadline(time.Now().Add(f.headWait()))
		if ok, err := link.ReadRelayPreamble(c, hop); !ok || err != nil {
			return
		}
		// With the peer line, the relay writes the address the connection came from right
		// after the preamble, which picks the agent's container from the others.
		if f.way.peer {
			p, err := link.ReadRelayPeer(c)
			if err != nil {
				return
			}
			peer = p
		}
		c.SetReadDeadline(time.Time{})
		if f.way.password == "" && !f.admit(c) {
			return
		}
	}
	way, ok := f.show(marked)
	if !ok {
		return
	}
	var src io.Reader = c
	// agent is the reader over c that the request's head was read through, nil for a
	// connection passed on as it arrives.
	var agent *bufio.Reader
	// plain is the one plain request of a connection the password let in, or of a
	// connection with the check.
	var plain *proxied
	// checked is what goes on of a POST to the run API the check let pass, and from what
	// the agent sends after it.
	var checked []byte
	var from *bufio.Reader
	if way.password == "" && (way.check != nil || way.route != nil || way.sessions != nil) {
		c.SetReadDeadline(time.Now().Add(f.headWait()))
		// With the route or the session table, the head's Proxy-Authorization is the
		// walled session's password, which picks the session a request comes from; it is
		// taken off, so nothing of it reaches the proxy.
		logins := []string{}
		readLogins := way.route != nil || way.sessions != nil
		head, rest, err := readHead(c, func(l []byte) (keep, ok bool) {
			if sessionLine(l) {
				return false, true
			}
			name, value, found := bytes.Cut(l, []byte(":"))
			if !readLogins || !found || !strings.EqualFold(string(name), "Proxy-Authorization") {
				return true, true
			}
			logins = append(logins, string(bytes.TrimSpace(value)))
			return false, true
		})
		if errors.Is(err, errHeadLimits) {
			plainError(c, http.StatusRequestHeaderFieldsTooLarge, err)
			return
		}
		if err != nil {
			// The connection ended, or sent no whole head in time: there is no request.
			return
		}
		c.SetReadDeadline(time.Time{})
		agent = rest
		if err := checkRequestLine(head); err != nil {
			badRequest(c, err)
			return
		}
		// A request to the route's host without a session's password, or from another
		// address than the agent container's, such as one from the setup container, goes
		// to the proxy, which denies the host.
		routed := 0
		if way.route != nil && !connectHead(head) && forQoryHost(head) {
			routed = way.route.sessions.routedOf(f.ctx, logins, peer)
		}
		// The session of a request to the run API is read now, before any wait, so a
		// request held while its session ends and the next one starts keeps its session.
		stamp := -1
		if way.sessions != nil && !connectHead(head) && forRunAPIHost(head) {
			stamp = way.sessions.stampOf(f.ctx, logins, peer)
		}
		switch {
		case stamp == 0:
			// No running session sent it: the build session, the setup container, a
			// container the agent started, or a session that ended.
			way.sessions.refuseRunAPI(c, head, rest)
			return
		case connectHead(head):
			src = io.MultiReader(bytes.NewReader(closingHead(head)), rest)
		case routed != 0:
			way.route.serve(c, head, rest, routed)
			return
		case way.check != nil && forRunAPIPost(head):
			if stamp > 0 {
				head = withHeader(head, sessionHeader(stamp))
			}
			if checked, from = way.check.pass(f.ctx, c, head, rest), rest; checked == nil {
				return
			}
		default:
			if plain = plainRequest(head, rest); plain == nil {
				badRequest(c, errUnreadableHead)
				return
			}
			if stamp > 0 {
				plain.req.Header.Set(link.QorySessionHeader, strconv.Itoa(stamp))
			}
		}
	}
	if way.password != "" {
		// Nothing reaches the proxy from a connection that is not the run's agent.
		c.SetReadDeadline(time.Now().Add(f.headWait()))
		head, rest, ok := readProxyLogin(c, way.password)
		if !ok {
			return
		}
		c.SetReadDeadline(time.Time{})
		agent = rest
		if !f.admit(c) {
			return
		}
		if err := checkRequestLine(head); err != nil {
			// A request line the check refuses gets a 400 here, and nothing of it
			// reaches the proxy.
			badRequest(c, err)
			return
		}
		if connectHead(head) {
			// The tunnel goes on as it is; a proxy that refuses it closes the connection
			// rather than reading a second request.
			src = io.MultiReader(bytes.NewReader(closingHead(head)), rest)
		} else if way.route != nil && forQoryHost(head) {
			way.route.serve(c, head, rest, way.session)
			return
		} else if way.session == 0 && forRunAPIHost(head) {
			// No session sent it: a program on the host, through a host proxy.
			way.refuse.refuseRunAPI(c, head, rest)
			return
		} else if plain = plainRequest(head, rest); plain == nil {
			return
		} else if forRunAPIHost(head) {
			plain.req.Header.Set(link.QorySessionHeader, strconv.Itoa(way.session))
		}
	}
	up, held, err := f.dialUp(way)
	if err != nil {
		return
	}
	if held && agentGone(c, agent) {
		// The agent closed its connection during the hold: a plain request or a POST to
		// the run API sent now would run with no reader for its reply.
		up.Close()
		return
	}
	if !f.track(up) {
		up.Close()
		return
	}
	defer f.untrack(up)
	if way.secret != "" {
		line := link.RelayLine(way.secret)
		if way.unprivileged {
			line = link.UnprivilegedLine(way.secret)
		}
		up.SetWriteDeadline(time.Now().Add(link.PreambleWait))
		if _, err := io.WriteString(up, line); err != nil {
			return
		}
		up.SetWriteDeadline(time.Time{})
	}
	if plain != nil {
		passPlain(c, up, plain)
		return
	}
	if checked != nil {
		passOne(c, up, from, func(w io.Writer) error {
			_, err := w.Write(checked)
			return err
		})
		return
	}
	pipe(c, up, src, up, way.password != "" || way.check != nil || way.route != nil || way.sessions != nil)
}

// dialUp opens the connection to the proxy with way's dial and hold, [dialHeld]. It
// stops at once when the forwarder is closed.
func (f *forwarder) dialUp(way forwarding) (up net.Conn, held bool, err error) {
	return dialHeld(f.ctx, way.hold, way.dial)
}

// dialHeld opens a connection with dial, each try for [dialWait] at most. With a hold,
// it tries again after every failed try until the hold ends, waiting [holdFirstWait]
// first, then twice as long each time up to [holdMaxWait]; the error is the last try's,
// and held is true when the connection opened at a try after the first. A hold of 0
// tries once. It stops at once when ctx ends.
func dialHeld(ctx context.Context, hold time.Duration, dial func(context.Context) (net.Conn, error)) (up net.Conn, held bool, err error) {
	if hold > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, hold)
		defer cancel()
	}
	wait := holdFirstWait
	for i := 0; ; i++ {
		try, cancel := context.WithTimeout(ctx, dialWait)
		up, err = dial(try)
		cancel()
		if err == nil || hold == 0 {
			return up, i > 0, err
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, false, err
		case <-t.C:
		}
		wait = min(2*wait, holdMaxWait)
	}
}

// agentGone reports whether the agent's connection c, read through r, ended or failed:
// the agent closed it, or it reset. It reads one byte past what r has buffered, for
// [agentWait] at most, and keeps that byte in r. A connection that sends nothing in
// that time, or that r has no room left for, is still there. A nil r is a connection
// with no reader, reported as still there.
func agentGone(c net.Conn, r *bufio.Reader) bool {
	if r == nil {
		return false
	}
	c.SetReadDeadline(time.Now().Add(agentWait))
	defer c.SetReadDeadline(time.Time{})
	_, err := r.Peek(r.Buffered() + 1)
	return err != nil && !errors.Is(err, bufio.ErrBufferFull) && !errors.Is(err, os.ErrDeadlineExceeded)
}

// headWait is how long a connection has to send its first request's head.
func (f *forwarder) headWait() time.Duration {
	if f.way.headWait == 0 {
		return link.PreambleWait
	}
	return f.way.headWait
}

// pipe copies fromAgent to up and fromProxy, what up sends, to c, each direction until
// its end, which it passes on as a half close. With closeUp, the end of what up sends
// closes up before it is passed on, so nothing the agent sends after it reaches the
// proxy: after a refused CONNECT, say, a request with the password in it.
func pipe(c, up net.Conn, fromAgent, fromProxy io.Reader, closeUp bool) {
	done := make(chan struct{}, 2)
	half := func(dst net.Conn) {
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go func() {
		io.Copy(up, fromAgent)
		half(up)
		done <- struct{}{}
	}()
	go func() {
		io.Copy(c, fromProxy)
		if closeUp {
			up.Close()
		}
		half(c)
		done <- struct{}{}
	}()
	<-done
	<-done
}

// passPlain writes p, the one plain request of the agent's connection c, to up, the
// proxy, and passes on its reply until the proxy ends it; nothing more of the agent's
// goes on, so a request after it on the connection, with the password in its
// Proxy-Authorization, never reaches the proxy. The proxy's side is not half closed,
// which would end the request at a proxy that reads on; an agent that goes away, or
// ends its side, while the reply is awaited closes it instead. A request that asks for
// an upgrade the proxy answers with 101 makes the connection a tunnel; an agent that
// sends anything after it, or ends its side, before the proxy's reply is read gets no
// reply: the connection closes, as it does when the reply's head runs past
// [maxReplyHead] bytes.
func passPlain(c, up net.Conn, p *proxied) {
	if p.upgrade {
		if err := p.req.WriteProxy(up); err != nil {
			return
		}
		// WriteProxy has read the request's body: whatever the agent sends now is early.
		stop := watchAgent(c, p.from, up, false)
		head := &io.LimitedReader{R: up, N: maxReplyHead}
		r := bufio.NewReader(head)
		resp, err := http.ReadResponse(r, p.req)
		if early := stop(); early || err != nil {
			return
		}
		// The bound is the head's alone: the tunnel, or the reply's body, has none.
		head.N = math.MaxInt64
		if resp.StatusCode == http.StatusSwitchingProtocols {
			if err := writeResponseHead(c, resp); err != nil {
				return
			}
			pipe(c, up, p.from, r, true)
			return
		}
		// Any other answer is the request's alone, and the connection ends with it.
		resp.Close = true
		resp.Header.Del("Connection")
		resp.Header.Del("Keep-Alive")
		stop = watchAgent(c, p.from, up, true)
		resp.Write(c)
		stop()
		return
	}
	passOne(c, up, p.from, p.req.WriteProxy)
}

// passOne writes one request to up, the proxy, with write, and passes on its reply until
// the proxy ends it; what the agent sends meanwhile, read through from, is dropped, and
// an agent that goes away, or ends its side, closes up.
func passOne(c, up net.Conn, from *bufio.Reader, write func(io.Writer) error) {
	replied := make(chan struct{})
	go func() {
		io.Copy(c, up)
		close(replied)
	}()
	if err := write(up); err != nil {
		up.Close()
		<-replied
		return
	}
	stop := watchAgent(c, from, up, true)
	<-replied
	stop()
}

// watchAgent closes up when the agent's connection c, read through from, ends or fails,
// until stop is called. With discard, what the agent sends meanwhile is read and
// dropped; without it, the first byte the agent sends closes up as the end does. stop
// reports whether the watch closed up, or, without discard, whether from holds a byte
// of the agent's.
func watchAgent(c net.Conn, from *bufio.Reader, up net.Conn, discard bool) (stop func() bool) {
	var stopped, closed atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, err := from.Peek(1); err != nil || !discard {
				if !stopped.Load() {
					up.Close()
					closed.Store(true)
				}
				return
			}
			from.Discard(from.Buffered())
		}
	}()
	return func() bool {
		stopped.Store(true)
		c.SetReadDeadline(time.Now())
		<-done
		c.SetReadDeadline(time.Time{})
		return closed.Load() || !discard && from.Buffered() > 0
	}
}

// writeResponseHead writes the status line and the header of resp to w.
func writeResponseHead(w io.Writer, resp *http.Response) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/%d.%d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, resp.Status)
	resp.Header.Write(&b)
	b.WriteString("\r\n")
	_, err := w.Write(b.Bytes())
	return err
}

// maxReplyHead is the most bytes of the proxy's reply to an upgrade the forwarder reads
// for the reply's head.
const maxReplyHead = 64 << 10

// maxProxyLine is the longest line of the first request's head the forwarder reads,
// maxProxyLines the most lines, and maxProxyHead the most bytes of the whole head.
const (
	maxProxyLine  = 8 << 10
	maxProxyLines = 100
	maxProxyHead  = 16 << 10
)

// readProxyLogin reads the head of the first request of a connection, up to its empty
// line, and reports whether it carries exactly one Proxy-Authorization, Basic, whose
// password is password, compared in constant time; the user name is ignored. It
// returns the head without that header and without any [link.QorySessionHeader], and
// the reader of what follows it. A head with a line longer than [maxProxyLine] bytes,
// more than [maxProxyLines] lines or more than [maxProxyHead] bytes in all is refused.
func readProxyLogin(c io.Reader, password string) (head []byte, rest *bufio.Reader, ok bool) {
	logins := 0
	head, rest, err := readHead(c, func(l []byte) (keep, ok bool) {
		if sessionLine(l) {
			return false, true
		}
		name, value, found := bytes.Cut(l, []byte(":"))
		if !found || !strings.EqualFold(string(name), "Proxy-Authorization") {
			return true, true
		}
		logins++
		return false, proxyLogin(string(bytes.TrimSpace(value)), password)
	})
	if err != nil || logins != 1 {
		return nil, nil, false
	}
	return head, rest, true
}

// errHeadLimits is the error of [readHead] for a head over the limits, and the text of
// the forwarder's 431.
var errHeadLimits = fmt.Errorf("Shrink the request head to at most %d bytes, %d lines and %d bytes a line: the proxy reads no larger head.",
	maxProxyHead, maxProxyLines, maxProxyLine)

// errHeadRefused is the error of [readHead] for a head with a line that header failed.
var errHeadRefused = errors.New("the head has a header line that header failed")

// readHead reads the head of the first request of a connection, up to its empty line,
// and returns it with the reader of what follows it. header, when set, gets each header
// line without its line end: false for keep leaves the line out of the head, and false
// for ok fails the read with [errHeadRefused]. A head with a line longer than
// [maxProxyLine] bytes, more than [maxProxyLines] lines or more than [maxProxyHead]
// bytes in all fails it with [errHeadLimits]; a read that fails, its error.
func readHead(c io.Reader, header func(line []byte) (keep, ok bool)) (head []byte, rest *bufio.Reader, err error) {
	r := bufio.NewReaderSize(c, maxProxyLine)
	var out bytes.Buffer
	size := 0
	for i := 0; ; i++ {
		line, err := r.ReadSlice('\n')
		size += len(line)
		switch {
		case errors.Is(err, bufio.ErrBufferFull) || i == maxProxyLines || size > maxProxyHead:
			return nil, nil, errHeadLimits
		case err != nil:
			return nil, nil, err
		}
		if i > 0 {
			l := bytes.TrimRight(line, "\r\n")
			if len(l) == 0 {
				out.Write(line)
				break
			}
			if header != nil {
				keep, ok := header(l)
				if !ok {
					return nil, nil, errHeadRefused
				}
				if !keep {
					continue
				}
			}
		}
		out.Write(line)
	}
	return out.Bytes(), r, nil
}

// The texts of the forwarder's 400 to a request line it refuses. The origin-form and
// CONNECT texts are the gateway's proxy's own.
var (
	errAbsoluteForm  = errors.New("the proxy takes an absolute-form request target")
	errConnectTarget = errors.New("CONNECT takes host:port")
	errVersion       = errors.New("the proxy takes HTTP/1.0 or HTTP/1.1")
)

// checkRequestLine checks the request line of head, a request's head: a method, a
// target and HTTP/1.0 or HTTP/1.1, each after a single space; for a CONNECT, a target
// of host:port, its port from 1 to 65535, with no path, user or query ('/', '@', '?'
// or '#'); for any other method, a CONNECT in other case among them, an absolute-form
// target, with a scheme and a host. Its error is the text of the forwarder's 400.
func checkRequestLine(head []byte) error {
	line, _, _ := bytes.Cut(head, []byte("\n"))
	method, rest, ok1 := strings.Cut(string(bytes.TrimSuffix(line, []byte("\r"))), " ")
	target, version, ok2 := strings.Cut(rest, " ")
	if !ok1 || !ok2 || version != "HTTP/1.0" && version != "HTTP/1.1" {
		return errVersion
	}
	if method == http.MethodConnect {
		_, portText, err := net.SplitHostPort(target)
		port, perr := strconv.Atoi(portText)
		if err != nil || perr != nil || port < 1 || port > 65535 || strings.ContainsAny(target, "/@?#") {
			return errConnectTarget
		}
		return nil
	}
	if u, err := url.ParseRequestURI(target); err != nil || u.Scheme == "" || u.Host == "" {
		return errAbsoluteForm
	}
	return nil
}

// badRequest answers the agent's connection c with a 400 whose body is err's text and
// a newline, as plain text, and Connection: close.
func badRequest(c net.Conn, err error) { plainError(c, http.StatusBadRequest, err) }

// plainError writes the agent's connection c a reply of status, whose body is err's text and
// a newline, as plain text, and Connection: close.
func plainError(c net.Conn, status int, err error) {
	body := err.Error() + "\n"
	c.SetWriteDeadline(time.Now().Add(link.PreambleWait))
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nConnection: close\r\nContent-Length: %d\r\n"+
		"Content-Type: text/plain; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\n\r\n%s", status, http.StatusText(status), len(body), body)
}

// errUnreadableHead is the text of the forwarder's 400 to a head that net/http does not
// read as a request.
var errUnreadableHead = errors.New("Send a request head that HTTP/1.1 allows: the proxy reads no other head.")

// connectHead reports whether head, a request's head, is a CONNECT's.
func connectHead(head []byte) bool {
	return bytes.HasPrefix(head, []byte(http.MethodConnect+" "))
}

// closingHead is head, a request's head up to its empty line, with Connection: close
// before that line.
func closingHead(head []byte) []byte { return withHeader(head, "Connection: close") }

// withHeader is head, a request's head up to its empty line, with the header line line
// before that line.
func withHeader(head []byte, line string) []byte {
	end := len(head) - 1
	if end > 0 && head[end-1] == '\r' {
		end--
	}
	out := make([]byte, 0, len(head)+len(line)+2)
	out = append(out, head[:end]...)
	out = append(out, line+"\r\n"...)
	return append(out, head[end:]...)
}

// sessionHeader is the header line of [link.QorySessionHeader] with session n.
func sessionHeader(n int) string { return link.QorySessionHeader + ": " + strconv.Itoa(n) }

// sessionLine reports whether l, a header line without its line end, is a
// [link.QorySessionHeader], in any case, which the forwarder takes off every head it
// reads: only the forwarder sets it.
func sessionLine(l []byte) bool {
	name, _, found := bytes.Cut(l, []byte(":"))
	return found && strings.EqualFold(string(bytes.TrimSpace(name)), link.QorySessionHeader)
}

// proxied is the one plain request of a connection the password let in.
type proxied struct {
	req *http.Request
	// from holds what the agent sends after the request's head: its body, then whatever
	// follows.
	from *bufio.Reader
	// upgrade is whether the request asks for an upgrade: its Connection names upgrade
	// and it has an Upgrade.
	upgrade bool
}

// plainRequest reads the plain request whose head, without its Proxy-Authorization, is
// head, and whose body follows in rest, as the one request of its connection: with
// Connection: close, or Connection: Upgrade and its Upgrade when it asks for an
// upgrade, without Keep-Alive, Proxy-Connection and the other headers its Connection
// names, without any [link.QorySessionHeader], and with no User-Agent added where it
// had none. Its body is read from rest as it is written on. It is nil when the head is
// no request.
func plainRequest(head []byte, rest io.Reader) *proxied {
	from := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(head), rest), maxProxyLine)
	req, err := http.ReadRequest(from)
	if err != nil {
		return nil
	}
	var named []string
	for _, v := range req.Header.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				named = append(named, name)
			}
		}
	}
	upgrade := req.Header.Get("Upgrade") != "" && slices.ContainsFunc(named, func(n string) bool { return strings.EqualFold(n, "upgrade") })
	for _, name := range named {
		if !upgrade || !strings.EqualFold(name, "upgrade") {
			req.Header.Del(name)
		}
	}
	for _, name := range []string{"Keep-Alive", "Proxy-Connection", "Proxy-Authorization", link.QorySessionHeader} {
		req.Header.Del(name)
	}
	if _, ok := req.Header["User-Agent"]; !ok {
		// An empty User-Agent is written as none.
		req.Header["User-Agent"] = []string{""}
	}
	if upgrade {
		req.Header.Set("Connection", "Upgrade")
	} else {
		req.Header.Set("Connection", "close")
		req.Close = true
	}
	return &proxied{req: req, from: from, upgrade: upgrade}
}

// proxyLogin reports whether value, a Proxy-Authorization's, is Basic credentials whose
// password is password, compared in constant time.
func proxyLogin(value, password string) bool {
	scheme, cred, found := strings.Cut(value, " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred))
	if err != nil {
		return false
	}
	_, got, found := strings.Cut(string(b), ":")
	return found && subtle.ConstantTimeCompare([]byte(got), []byte(password)) == 1
}

// Close stops listening, ends every dial in flight and every connection; it waits for
// them.
func (f *forwarder) Close() error {
	f.stop()
	f.mu.Lock()
	f.closed = true
	for c := range f.conns {
		c.Close()
	}
	f.mu.Unlock()
	err := f.ln.Close()
	f.wg.Wait()
	return err
}
