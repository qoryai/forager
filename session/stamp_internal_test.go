package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/link"
)

// The tests of this file pin the session the forwarder stamps on each request to the
// run API, link.QorySessionHeader: walled, with and without the check, and unwalled.

// stamps is a stand-in for the gateway's proxy that records the Qory-Session values of
// each request it gets, by path, and answers 200.
type stamps struct {
	mu  sync.Mutex
	got map[string][]string
}

func (s *stamps) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body)
	s.mu.Lock()
	if s.got == nil {
		s.got = map[string][]string{}
	}
	s.got[r.URL.Path] = append(s.got[r.URL.Path], strings.Join(r.Header.Values(link.QorySessionHeader), ","))
	s.mu.Unlock()
	io.WriteString(w, "ok")
}

// of is the Qory-Session values of the requests for path, one string a request.
func (s *stamps) of(path string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.got[path])
}

// stampPath is a path of the run API under the run of the tests.
func stampPath(path string) string { return "/v1/runs/" + checkRunID + path }

// stampTable is a session table whose session 1 runs with routePassword, the route
// closed to it, and whose agent's container is at agentAddr; closeOne ends session 1.
func stampTable() (s *sessionTable, closeOne func()) {
	s = newSessionTable(context.Background(), nil)
	s.agent = loopbackAgent
	return s, s.open(1, routePassword, false)
}

// stampedForwarder starts a walled forwarder of a run with a run API, with the table s
// and the check k, nil for none, to a stand-in that records the stamps.
func stampedForwarder(t *testing.T, s *sessionTable, k *runAPICheck) (*forwarder, *stamps, *proxyStandIn) {
	t.Helper()
	st := &stamps{}
	p := startProxyStandIn(t, checkSecret, st)
	f, err := listenForwarding("127.0.0.1:0", forwarding{dial: dialTCP(p.Addr().String()), secret: checkSecret, hop: checkHop, check: k, sessions: s, peer: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f, st, p
}

// toRunAPI is a request to the run API at path with the header lines and body.
func toRunAPI(method, path, body string, header ...string) string {
	h := method + " " + checkTarget(path) + " HTTP/1.1\r\nHost: " + link.RunAPIHost + "\r\n"
	for _, l := range header {
		h += l + "\r\n"
	}
	if method == http.MethodPost {
		h += "Content-Length: " + strconv.Itoa(len(body)) + "\r\n"
	}
	return h + "\r\n" + body
}

// relayFrom writes what to f on a new connection as the wall's relay does for a
// connection from peer, and returns the connection.
func relayFrom(t *testing.T, f *forwarder, peer netip.Addr, what string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", f.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go io.WriteString(c, link.RelayLine(checkHop)+link.RelayPeerLine(peer)+what)
	return c
}

// TestAHeldPostKeepsItsSession pins the stamp of a POST of session 1 that waits in the
// forwarder while session 1 ends and session 2 starts, held by the check or by the
// run's one slot of the check: the check and the proxy get Qory-Session: 1.
func TestAHeldPostKeepsItsSession(t *testing.T) {
	for _, held := range []string{"the check", "the slot"} {
		t.Run(held, func(t *testing.T) {
			s, closeOne := stampTable()
			stamped := make(chan int, 2)
			s.stamped = func(n int) { stamped <- n }
			entered, release := make(chan string, 2), make(chan struct{})
			k := &checkCalls{answer: func(_ context.Context, req RunAPIRequest) (*RunAPIRefusal, error) {
				entered <- req.Path
				<-release
				return nil, nil
			}}
			f, st, _ := stampedForwarder(t, s, &runAPICheck{check: k.check, runID: checkRunID})
			first := relayFrom(t, f, agentAddr, withLogin(toRunAPI("POST", "/artifacts", "{}"), loginOf(routePassword)))
			if got := <-entered; got != "/artifacts" {
				t.Fatalf("the check got %s", got)
			}
			var second net.Conn
			if held == "the slot" {
				second = relayFrom(t, f, agentAddr, withLogin(toRunAPI("POST", "/verdict", "{}"), loginOf(routePassword)))
				// The second POST waits for the slot that the first one has, its head
				// read and stamped.
				<-stamped
				<-stamped
			}
			closeOne()
			s.open(2, routePassword2, false)
			close(release)
			readAllOf(first)
			want := map[string][]string{"/artifacts": {"1"}}
			if second != nil {
				<-entered
				readAllOf(second)
				want["/verdict"] = []string{"1"}
			}
			for path, w := range want {
				if got := st.of(stampPath(path)); !slices.Equal(got, w) {
					t.Errorf("the proxy got %s with Qory-Session %q, want %q", path, got, w)
				}
			}
			for _, c := range k.got() {
				if got := c.Header.Values(link.QorySessionHeader); !slices.Equal(got, []string{"1"}) {
					t.Errorf("the check got %s with Qory-Session %q", c.Path, got)
				}
			}
		})
	}
}

// TestTheAgentsSessionHeaderIsDropped pins that the forwarder takes off each
// Qory-Session the program sends, in any case: a GET and a checked POST to the run API
// reach the proxy with the forwarder's alone, and a request to another host with none.
func TestTheAgentsSessionHeaderIsDropped(t *testing.T) {
	s, _ := stampTable()
	f, st, _ := stampedForwarder(t, s, &runAPICheck{check: (&checkCalls{}).check, runID: checkRunID})
	forged := []string{loginOf(routePassword), "Qory-Session: 7", "qory-session: 8", "QORY-SESSION:9"}
	readAllOf(relayFrom(t, f, agentAddr, toRunAPI("GET", "/work-item", "", forged...)))
	readAllOf(relayFrom(t, f, agentAddr, toRunAPI("POST", "/verdict", "{}", forged...)))
	other := "GET http://other.example/x HTTP/1.1\r\nHost: other.example\r\n" + strings.Join(forged, "\r\n") + "\r\n\r\n"
	readAllOf(relayFrom(t, f, agentAddr, other))
	for path, want := range map[string][]string{stampPath("/work-item"): {"1"}, stampPath("/verdict"): {"1"}, "/x": {""}} {
		if got := st.of(path); !slices.Equal(got, want) {
			t.Errorf("%s: Qory-Session %q, want %q", path, got, want)
		}
	}
}

// TestAConnectionHeaderKeepsTheStamp pins that a program's Connection: Qory-Session
// takes off nothing of the forwarder's: a GET and a checked POST to the run API reach
// the proxy with Qory-Session: 1, and the check gets the POST with it too.
func TestAConnectionHeaderKeepsTheStamp(t *testing.T) {
	s, _ := stampTable()
	calls := &checkCalls{}
	f, st, _ := stampedForwarder(t, s, &runAPICheck{check: calls.check, runID: checkRunID})
	header := []string{loginOf(routePassword), "Connection: Qory-Session", "Qory-Session: 7"}
	readAllOf(relayFrom(t, f, agentAddr, toRunAPI("GET", "/work-item", "", header...)))
	readAllOf(relayFrom(t, f, agentAddr, toRunAPI("POST", "/verdict", "{}", header...)))
	for _, path := range []string{"/work-item", "/verdict"} {
		if got := st.of(stampPath(path)); !slices.Equal(got, []string{"1"}) {
			t.Errorf("%s: Qory-Session %q, want 1", path, got)
		}
	}
	if got := calls.got(); len(got) != 1 || !slices.Equal(got[0].Header.Values(link.QorySessionHeader), []string{"1"}) {
		t.Errorf("the check got %+v, want the POST with Qory-Session: 1", got)
	}
}

// noSession fails the test unless out is the forwarder's 403 run_api_no_session.
func noSession(t *testing.T, what, out string) {
	t.Helper()
	if status, code := errorOf(t, out); status != http.StatusForbidden || code != link.RunAPINoSession {
		t.Errorf("%s: %q, want the 403 %s", what, out, link.RunAPINoSession)
	}
}

// TestRequestsOfNoSessionAreRefused pins the refusal of a request to the run API that
// no running session sent, a GET and a checked POST alike: no password from the agent
// container's address, as a container the agent starts with nested Docker sends it; no
// password from another address, as the setup container sends it; the session's
// password from another address; another password; two passwords; and the password of
// a session that ended. Each gets the 403 run_api_no_session, nothing of it reaches the
// proxy or the check, and the run's record gets one refusal a second. The running
// session's own request goes on with its number, and so does that of session 2, which
// starts after session 1 ended, with its own password from its own container's
// address. A wall that reports no address counts the password alone.
func TestRequestsOfNoSessionAreRefused(t *testing.T) {
	agent2 := netip.MustParseAddr("127.0.0.2")
	setup := netip.MustParseAddr("10.89.0.9")
	running := agentAddr
	s := newSessionTable(context.Background(), nil)
	s.agent = func(context.Context) ([]netip.Addr, error) { return []netip.Addr{running}, nil }
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	recs := &routeRecords{}
	s.record = recs.record
	closeOne := s.open(1, routePassword, false)
	calls := &checkCalls{}
	f, st, _ := stampedForwarder(t, s, &runAPICheck{check: calls.check, runID: checkRunID})
	send := func(peer netip.Addr, method string, header ...string) string {
		path := "/work-item"
		if method == http.MethodPost {
			path = "/verdict"
		}
		return readAllOf(relayFrom(t, f, peer, toRunAPI(method, path, "{}", header...)))
	}
	refused := []struct {
		what   string
		peer   netip.Addr
		header []string
	}{
		{"no password from the agent's address", agentAddr, nil},
		{"no password from the setup container", setup, nil},
		{"the password from another address", setup, []string{loginOf(routePassword)}},
		{"another password", agentAddr, []string{loginOf(routePassword2)}},
		{"two passwords", agentAddr, []string{loginOf(routePassword), loginOf(routePassword)}},
	}
	for _, c := range refused {
		noSession(t, c.what+", a GET", send(c.peer, http.MethodGet, c.header...))
		noSession(t, c.what+", a POST", send(c.peer, http.MethodPost, c.header...))
	}
	if got := recs.got(); len(got) != 1 {
		t.Errorf("the record got %d refusals within a second, want 1", len(got))
	} else if want := map[string]any{"host": link.RunAPIHost, "port": 80, "method": "HTTP", "request_method": "GET", "path": stampPath("/work-item"),
		"channel": link.RunAPIChannel, "rule": link.RunAPIRule, "decision": "denied", "outcome": "refused", "status": http.StatusForbidden}; !recordHas(got[0], want) {
		t.Errorf("the refusal's record %v, want %v", got[0], want)
	}
	now = now.Add(time.Second)
	noSession(t, "a second later", send(agentAddr, http.MethodGet))
	if got := recs.got(); len(got) != 2 {
		t.Errorf("the record got %d refusals in two seconds, want 2", len(got))
	}
	send(agentAddr, http.MethodGet, loginOf(routePassword))
	send(agentAddr, http.MethodPost, loginOf(routePassword))
	closeOne()
	noSession(t, "the password of a session that ended", send(agentAddr, http.MethodGet, loginOf(routePassword)))
	running = agent2
	s.open(2, routePassword2, false)
	noSession(t, "session 1's password while session 2 runs", send(agentAddr, http.MethodGet, loginOf(routePassword)))
	noSession(t, "session 2's password from session 1's address", send(agentAddr, http.MethodGet, loginOf(routePassword2)))
	send(agent2, http.MethodGet, loginOf(routePassword2))
	send(agent2, http.MethodPost, loginOf(routePassword2))
	if got, want := st.of(stampPath("/work-item")), []string{"1", "2"}; !slices.Equal(got, want) {
		t.Errorf("the proxy got the GETs with Qory-Session %q, want %q", got, want)
	}
	if got, want := st.of(stampPath("/verdict")), []string{"1", "2"}; !slices.Equal(got, want) {
		t.Errorf("the proxy got the POSTs with Qory-Session %q, want %q", got, want)
	}
	if got := calls.got(); len(got) != 2 || !slices.Equal(got[0].Header.Values(link.QorySessionHeader), []string{"1"}) || !slices.Equal(got[1].Header.Values(link.QorySessionHeader), []string{"2"}) {
		t.Errorf("the check got %+v, want the POSTs of sessions 1 and 2", got)
	}

	s, _ = stampTable()
	s.agent = nil
	f, st, _ = stampedForwarder(t, s, nil)
	readAllOf(relayFrom(t, f, setup, toRunAPI("GET", "/work-item", "", loginOf(routePassword))))
	noSession(t, "no password, a wall with no addresses", readAllOf(relayFrom(t, f, setup, toRunAPI("GET", "/work-item", ""))))
	if got, want := st.of(stampPath("/work-item")), []string{"1"}; !slices.Equal(got, want) {
		t.Errorf("a wall with no addresses: Qory-Session %q, want %q", got, want)
	}
}

// recordHas reports whether rec has each member of want, numbers compared as ints.
func recordHas(rec, want map[string]any) bool {
	for k, v := range want {
		if fmt.Sprint(rec[k]) != fmt.Sprint(v) {
			return false
		}
	}
	return true
}

// TestTheStampReadsOneRequestPerConnection pins a walled run with a run API and
// neither the check nor the route: the forwarder reads one request per connection and
// stamps it; a second request on the connection never reaches the proxy, and the reply
// has Connection: close.
func TestTheStampReadsOneRequestPerConnection(t *testing.T) {
	s, _ := stampTable()
	f, st, _ := stampedForwarder(t, s, nil)
	req := withLogin(toRunAPI("GET", "/work-item", ""), loginOf(routePassword))
	out := readAllOf(relayFrom(t, f, agentAddr, req+req))
	if resp, _ := replyOf(t, out); !resp.Close {
		t.Errorf("the reply %q has no Connection: close", out)
	}
	if got := st.of(stampPath("/work-item")); !slices.Equal(got, []string{"1"}) {
		t.Errorf("Qory-Session %q, want one request with 1", got)
	}
}

// TestAnUnwalledForwarderStampsItsSession pins the forwarder of an unwalled session 4:
// a request to the run API goes on with Qory-Session: 4 in place of the program's,
// whatever its Connection lists, and one to another host with none.
func TestAnUnwalledForwarderStampsItsSession(t *testing.T) {
	const password = "forwarder-password-0123456789abcdefghijklmn"
	st := &stamps{}
	p := startProxyStandIn(t, checkSecret, st)
	f, err := listenForwarding("127.0.0.1:0", forwarding{dial: dialTCP(p.Addr().String()), secret: checkSecret, password: password, session: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	send := func(what string) {
		c, err := net.Dial("tcp", f.Addr())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		go io.WriteString(c, what)
		readAllOf(c)
	}
	header := []string{loginOf(password), "Connection: Qory-Session", "Qory-Session: 7"}
	send(toRunAPI("GET", "/work-item", "", header...))
	// The request to another host has no Connection, so only the forwarder's drop of
	// the header takes the program's Qory-Session off.
	send("GET http://other.example/x HTTP/1.1\r\nHost: other.example\r\n" + loginOf(password) + "\r\nQory-Session: 7\r\n\r\n")
	if got := st.of(stampPath("/work-item")); !slices.Equal(got, []string{"4"}) {
		t.Errorf("Qory-Session %q, want 4", got)
	}
	if got := st.of("/x"); !slices.Equal(got, []string{""}) {
		t.Errorf("another host: Qory-Session %q, want none", got)
	}
}

// TestASessionTheRouteWasNotOpenToMissesTheRoute pins a walled session with no route,
// such as one with no runtime, in a run with a route: its password reaches the run
// API as its session, and a request to the route's host with it goes to the proxy.
func TestASessionTheRouteWasNotOpenToMissesTheRoute(t *testing.T) {
	h := &routeHandler{}
	s := newSessionTable(context.Background(), nil)
	s.agent = loopbackAgent
	q := newQoryRoute(h, s, (&routeRecords{}).record, nil)
	defer s.open(2, routePassword2, false)()
	p := startRouteProxy(t)
	f := walledRoute(t, p, q)
	req := "GET " + link.QoryHostURL + "/x HTTP/1.1\r\nHost: " + link.QoryHost + "\r\n" + loginOf(routePassword2) + "\r\nContent-Length: 0\r\n\r\n"
	out := readAllOf(relayFrom(t, f, agentAddr, req))
	if status, _ := errorOf(t, out); status != http.StatusForbidden {
		t.Errorf("the route's host: %q", out)
	}
	if got := h.got(); len(got) != 0 {
		t.Errorf("the handler got %v", got)
	}
	if got := s.stampOf(context.Background(), []string{loginOf(routePassword2)[len("Proxy-Authorization: "):]}, agentAddr); got != 2 {
		t.Errorf("the stamp of session 2: %d", got)
	}
}

// TestAFailedLookupRefusesTheRequest pins the stamp after a failed call for the agent's
// addresses: the request gets 0, which the forwarder refuses, and the report has the fix
// and the refusal's line, within the same second as the route's report of a failed
// call, which keeps its line.
func TestAFailedLookupRefusesTheRequest(t *testing.T) {
	var lines []string
	s := newSessionTable(context.Background(), func(l string) { lines = append(lines, l) })
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	s.agent = func(context.Context) ([]netip.Addr, error) { return nil, errors.New("no address") }
	s.open(1, routePassword, true)
	if s.fromAgent(context.Background(), 1, agentAddr, routeLookupLine) {
		t.Fatal("a failed call let the route's request through")
	}
	if n := s.stampOf(context.Background(), []string{loginOf(routePassword)[len("Proxy-Authorization: "):]}, agentAddr); n != 0 {
		t.Errorf("the stamp after a failed call is %d, want 0", n)
	}
	fix := "Check that the agent's container of session 1 runs: the wall returned no address."
	want := []string{fix, routeLookupLine, fix, "The request to " + link.RunAPIHost + " got 403 " + link.RunAPINoSession + ": no session it could come from."}
	if !slices.Equal(lines, want) {
		t.Errorf("the report has %q, want %q", lines, want)
	}
}
