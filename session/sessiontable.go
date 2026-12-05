package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/qoryai/forager/link"
)

// sessionTable is a run's table of its sessions, which the run's forwarders share: the
// session that runs, the passwords of the walled sessions' proxy URLs, and the
// addresses of the agent's container of the session that runs. The route to
// OpenSpec.QoryRoute reads it to pick the session a request comes from.
type sessionTable struct {
	// done ends when the run closes.
	done context.Context
	// report gets two lines for a failed call of agent: the fix, then the cause.
	report func(string)
	// now, when set, replaces the clock of the reports' limit. Tests set it.
	now func() time.Time
	// stamped, when set, gets each number that stampOf returns. Tests set it.
	stamped func(n int)

	mu sync.Mutex
	// session is the number of the session whose launch runs, 0 for none, and ctx ends
	// when that session ends. routed is true while the route is open to that session.
	session int
	ctx     context.Context
	routed  bool
	// passwords are the passwords of the proxy URLs of the run's walled sessions, by
	// session number, and whether the route was open to each.
	passwords map[int]sessionPassword
	// agent, behind a wall, returns the addresses of the agent's container of the
	// session that runs, wall.AgentAddresser; addrs are what it returned for that
	// session, by session number, until the session ends. Behind a wall a request of the
	// session that runs counts only from one of them, so a program outside the agent's
	// container that read the password, such as one in the setup container, never
	// counts as the session. lookup lets one call of agent run at a time.
	agent  func(context.Context) ([]netip.Addr, error)
	addrs  map[int][]netip.Addr
	lookup sync.Mutex
	// lookupReported is when a failed call of agent was last reported, by the report's
	// second line, so the route and the stamp each have their limit.
	lookupReported map[string]time.Time
	// record, when set, writes the forwarder's refusal of a request to the run API that
	// no running session sent, a dev.qory.run.egress; refusedAt is when it last wrote
	// one, so it writes at most one a second.
	record    func(map[string]any)
	refusedAt time.Time
}

// sessionPassword is the password of a walled session's proxy URL, and routed is true
// when the route was open to that session.
type sessionPassword struct {
	password string
	routed   bool
}

// newSessionTable is the table of a run that closes with done.
func newSessionTable(done context.Context, report func(string)) *sessionTable {
	return &sessionTable{done: done, report: report}
}

// open marks session n, whose launch starts, as the one that runs, with the route open
// to it when routed, and returns what ends that again, before the session's end is
// written. password, behind a wall, is the password of the session's proxy URL;
// without a wall it is empty, since the session's forwarder serves that session alone.
// It is empty for a build session too, which then gets neither the route nor a stamp.
func (s *sessionTable) open(n int, password string, routed bool) (closeSession func()) {
	ctx, cancel := context.WithCancel(s.done)
	s.mu.Lock()
	s.session, s.ctx, s.routed = n, ctx, routed
	if password != "" {
		if s.passwords == nil {
			s.passwords = map[int]sessionPassword{}
		}
		s.passwords[n] = sessionPassword{password, routed}
	}
	s.mu.Unlock()
	return sync.OnceFunc(func() {
		s.mu.Lock()
		if s.session == n {
			s.session, s.ctx, s.routed = 0, nil, false
		}
		delete(s.addrs, n)
		s.mu.Unlock()
		cancel()
	})
}

// routedSession is the session whose launch runs while the route is open to it, 0 for
// none, with the context that ends with it.
func (s *sessionTable) routedSession() (int, context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.routed {
		return 0, nil
	}
	return s.session, s.ctx
}

// routedOf is the walled session with the route whose proxy URL's password is in logins,
// the values of a request's Proxy-Authorization headers: exactly one, Basic, compared
// in constant time with each session's. For the session that runs, peer, the
// address the relay wrote for the connection, must also be an address of that
// session's agent's container ([sessionTable.fromAgent]). It is 0 for none, so the
// request goes to the gateway's proxy, which denies the route's host, as in a run with
// no route. A password of a session that has ended passes without the address, since
// [qoryRoute.serve] answers 503 to it and calls no handler.
func (s *sessionTable) routedOf(ctx context.Context, logins []string, peer netip.Addr) int {
	if len(logins) != 1 {
		return 0
	}
	s.mu.Lock()
	found := 0
	for n, p := range s.passwords {
		if p.routed && proxyLogin(logins[0], p.password) {
			found = n
		}
	}
	current := s.session
	s.mu.Unlock()
	if found == 0 || found != current {
		return found
	}
	if !s.fromAgent(ctx, found, peer, routeLookupLine) {
		return 0
	}
	return found
}

// fromAgent reports whether peer is an address of the agent's container of session n,
// which [sessionTable.agent] returns: once per session, kept until the session ends. A
// table with no agent, an invalid peer and a failed call are false, and a failed call
// is made again for the next request and reported, [sessionTable.reportLookup], with
// then as the second line.
func (s *sessionTable) fromAgent(ctx context.Context, n int, peer netip.Addr, then string) bool {
	if s.agent == nil || !peer.IsValid() {
		return false
	}
	s.lookup.Lock()
	defer s.lookup.Unlock()
	s.mu.Lock()
	addrs, ok := s.addrs[n]
	s.mu.Unlock()
	if !ok {
		lookupCtx, cancel := context.WithTimeout(ctx, qoryHostAgentWait)
		got, err := s.agent(lookupCtx)
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				s.reportLookup(n, err, then)
			}
			return false
		}
		s.mu.Lock()
		if s.session == n {
			if s.addrs == nil {
				s.addrs = map[int][]netip.Addr{}
			}
			s.addrs[n] = got
		}
		s.mu.Unlock()
		addrs = got
	}
	return slices.Contains(addrs, peer.Unmap())
}

// reportLookup writes two Report lines for a failed call of [sessionTable.agent] for
// session n, the fix and then the cause, then, at most once in [qoryHostRecordEvery] for
// each then, as [qoryRoute.recordRefusal] limits its records. The lines have no text of
// err, which can contain an address of the enclosure.
func (s *sessionTable) reportLookup(n int, err error, then string) {
	if s.report == nil {
		return
	}
	s.mu.Lock()
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	last := s.lookupReported[then]
	if !last.IsZero() && now.Sub(last) < qoryHostRecordEvery && !now.Before(last) {
		s.mu.Unlock()
		return
	}
	if s.lookupReported == nil {
		s.lookupReported = map[string]time.Time{}
	}
	s.lookupReported[then] = now
	s.mu.Unlock()
	within := ""
	if errors.Is(err, context.DeadlineExceeded) {
		within = fmt.Sprintf(" within %s", qoryHostAgentWait)
	}
	s.report(fmt.Sprintf("Check that the agent's container of session %d runs: the wall returned no address%s.", n, within))
	s.report(then)
}

// stampLookupLine is the second Report line of a failed call for the agent's addresses
// of a request to the run API.
var stampLookupLine = fmt.Sprintf("The request to %s got 403 %s: no session it could come from.", link.RunAPIHost, link.RunAPINoSession)

// stampOf is the session that sent a request to the run API, which the forwarder
// stamps on it: the walled session whose proxy URL's password is in logins, exactly
// one, Basic, while that session runs, and from an address of its agent's container,
// peer, when the table has agent. A wall that reports no addresses leaves agent unset,
// and the password alone counts. It is 0 for none, and for a session that ended, whose
// agent's container is gone: the forwarder then refuses the request,
// [sessionTable.refuseRunAPI].
func (s *sessionTable) stampOf(ctx context.Context, logins []string, peer netip.Addr) int {
	n := s.stampOfLogins(ctx, logins, peer)
	if s.stamped != nil {
		s.stamped(n)
	}
	return n
}

// stampOfLogins is [sessionTable.stampOf] without the call of stamped.
func (s *sessionTable) stampOfLogins(ctx context.Context, logins []string, peer netip.Addr) int {
	if len(logins) != 1 {
		return 0
	}
	s.mu.Lock()
	found := 0
	for n, p := range s.passwords {
		if proxyLogin(logins[0], p.password) {
			found = n
		}
	}
	current := s.session
	s.mu.Unlock()
	switch {
	case found == 0 || found != current:
		return 0
	case s.agent == nil:
		return found
	case !s.fromAgent(ctx, found, peer, stampLookupLine):
		return 0
	}
	return found
}

// runAPINoSessionText is the message of the forwarder's 403 to a request to the run API
// that no running session sent.
var runAPINoSessionText = "Send run API requests from the agent's container of the session that runs, through that session's proxy URL with its password: the run API takes no request that no session sent, such as one from the build session, the setup container, a container the agent started or a program on the host."

// refuseRunAPI answers a walled run's request to the run API that no running session
// sent, head with the rest of the connection in from, with a 403 run_api_no_session,
// and writes the refusal to the run's record, at most one a second: a loop of a program
// that is refused fills no record. Nothing of the request reaches the proxy. A nil s
// answers the 403 and writes nothing.
func (s *sessionTable) refuseRunAPI(c net.Conn, head []byte, from io.Reader) {
	if s == nil {
		replyRunAPI(c, from, -1, http.StatusForbidden, &RunAPIRefusal{Code: link.RunAPINoSession, Message: runAPINoSessionText})
		return
	}
	s.mu.Lock()
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	write := s.record != nil && (s.refusedAt.IsZero() || now.Sub(s.refusedAt) >= qoryHostRecordEvery || now.Before(s.refusedAt))
	if write {
		s.refusedAt = now
	}
	s.mu.Unlock()
	if write {
		s.record(runAPIRefusal(head))
	}
	replyRunAPI(c, from, -1, http.StatusForbidden, &RunAPIRefusal{Code: link.RunAPINoSession, Message: runAPINoSessionText})
}

// runAPIRefusal is the record of the forwarder's refusal of head, a request to the run
// API that no running session sent: a dev.qory.run.egress of the run API's channel and
// rule, denied with 403, with the request's method and path as the route's records
// have them, and outside for a path it cannot read.
func runAPIRefusal(head []byte) map[string]any {
	line, _, _ := bytes.Cut(head, []byte("\n"))
	method, rest, _ := strings.Cut(string(bytes.TrimSuffix(line, []byte("\r"))), " ")
	target, _, _ := strings.Cut(rest, " ")
	path := "outside"
	if u, err := url.ParseRequestURI(target); err == nil {
		path = shownQoryPath(u)
	}
	return map[string]any{
		"host": link.RunAPIHost, "port": 80, "method": "HTTP",
		"request_method": shownQoryMethod(method), "path": path, "request_id": newQoryRequestID(),
		"channel": link.RunAPIChannel, "rule": link.RunAPIRule,
		"decision": "denied", "outcome": "refused", "status": http.StatusForbidden,
	}
}
