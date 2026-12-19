package gateway

import (
	"bytes"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway/internal/run"
	"github.com/qoryai/forager/server"
)

// AppliedIs matches the session's dev.qory.run.policy_applied whose members the
// gateway decides are a.
func AppliedIs(a map[string]any) func(*event.Event) bool { return appliedIs(a) }

// BoundLine is the line the gateway answers the binding with under key, on a connection
// whose exporter value is ekm.
func BoundLine(key *accesskey.Key, ekm []byte) string { return boundLine(key, ekm) }

// SignedAnswer is what the one address writes, signed under key, on a connection whose
// exporter value is ekm, when handler answers req, whose body is body.
func SignedAnswer(key *accesskey.Key, ekm []byte, req *http.Request, body []byte, handler http.HandlerFunc) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req.Body = io.NopCloser(bytes.NewReader(body))
	cb := newCapturedBody(req, ekm)
	req.Body = cb
	sw := &signedWriter{w: rec, key: key, req: req, body: cb, header: http.Header{}}
	handler(sw, req)
	sw.Flush()
	return rec
}

// RegistrationAt is the bytes g sends for the registration reg at now: those it kept
// for the run id, or new ones.
func RegistrationAt(g *Gateway, reg server.Registration, now time.Time) ([]byte, error) {
	return g.registrationAt(reg, now)
}

// SetQuiet makes a run whose session sends nothing for d end, in place of three
// heartbeat intervals.
func SetQuiet(c *Config, d time.Duration) { c.quiet = d }

// SetLinkUID makes the link serve the user uid in place of this process's.
func SetLinkUID(c *Config, uid int) { c.uid = &uid }

// RefuseOpen answers a run that did not open with err.
func RefuseOpen(w http.ResponseWriter, err error) { refuseOpen(w, err) }

// RefusedData is the data of the dev.qory.run.refused of a run that did not open with
// err.
func RefusedData(err error) map[string]any { return openRefusalOf(err).event }

// MessageOf is err's text as a refusal's message holds it.
func MessageOf(err error) string { return message(err.Error()) }

// SetCloseWait bounds each run's flush when it closes by d.
func SetCloseWait(c *Config, d time.Duration) { c.closeWait = d }

// SetRelayWait makes wait how long the relay waits for the server.
func SetRelayWait(c *Config, wait time.Duration) { c.relayWait = wait }

// SetHostCallTime makes d the most time one host call has at the server, in place of
// server.HostCallTime.
func SetHostCallTime(c *Config, d time.Duration) { c.hostCallTime = d }

// SetEdgeReadWait makes d how long a request on the one address may take to arrive
// whole, in place of EdgeReadWait.
func SetEdgeReadWait(c *Config, d time.Duration) { c.edgeReadWait = d }

// HostCallTimeOf is the most time one host call has at the server under c.
func HostCallTimeOf(c Config) time.Duration { return c.hostCallTimeOf() }

// UsedRunAPI is the bytes of g's memory budget of run API bodies and answers taken now. It
// charges nothing, so it takes no room of a request that charges meanwhile.
func UsedRunAPI(g *Gateway) int64 { return g.runAPILimits.Used() }

// ChargeRunAPI takes n bytes of g's memory budget of run API bodies and answers, and
// reports whether they had room, with the func that ends the charge.
func ChargeRunAPI(g *Gateway, n int) (release func(), ok bool) {
	return g.runAPILimits.ChargeAnswer(n + 1<<20)
}

// SetRelayInFlight makes n the most requests the relay has with the server at once.
func SetRelayInFlight(c *Config, n int) { c.relayInFlight = n }

// SetCertCheck makes d how often at most the one address checks its certificate and
// key files for a change.
func SetCertCheck(c *Config, d time.Duration) { c.certCheck = d }

// SetNow makes now the clock the one address judges a run key's attach window by.
func SetNow(c *Config, now func() time.Time) { c.now = now }

// Bearer is the bearer value of a request's Authorization values.
func Bearer(values []string) (string, bool) { return bearer(values) }

// PrintedCopy is a copy of the Gateway, *g, printed with format: its fields, since its
// print methods are on the pointer.
func PrintedCopy(g *Gateway, format string) string {
	return fmt.Sprintf(format, reflect.ValueOf(g).Elem())
}

// Held counts what g holds of its runs: the runs, and what the ended ones it let go of
// left, each for KeepEnded.
func Held(g *Gateway) (runs, spent int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.runs), len(g.spent)
}

// Tokens are the tokens of the credentials g's run of runID holds now, which its proxy
// sets, by the credential's name.
func Tokens(g *Gateway, runID string) map[string]string {
	g.mu.Lock()
	lr := g.runs[runID]
	g.mu.Unlock()
	out := map[string]string{}
	for _, u := range lr.r.Uses() {
		if u.Value != nil {
			out[u.Name] = string(u.Value())
			continue
		}
		out[u.Name] = u.Token()
	}
	return out
}

// Guarded reports whether the proxy of g's run of runID is guarded.
func Guarded(g *Gateway, runID string) bool {
	g.mu.Lock()
	lr := g.runs[runID]
	g.mu.Unlock()
	return lr.px.Guarded()
}

// SetUpstreamRoots sets the roots every run's proxy verifies a terminated host's
// certificate against.
func SetUpstreamRoots(c *Config, roots *x509.CertPool) { c.upstreamRoots = roots }

// SetRenewClock sets the clock each run's renewals of the server's values are judged by.
func SetRenewClock(c *Config, clock run.Clock) { c.renewClock = clock }

// SetOpened sets what is called once a run on the one address opened.
func SetOpened(c *Config, f func()) { c.opened = f }

// SetAfterOpen sets what is called once a run's open returns, before its run request is
// answered.
func SetAfterOpen(c *Config, f func()) { c.afterOpen = f }

// OpensStopped reports whether Close stopped the tries of the runs that open.
func OpensStopped(g *Gateway) bool { return g.openCtx.Err() != nil }

// Used reports whether the run id is used at the gateway: a run request named it, and
// its run has a record, open or not.
func Used(g *Gateway, runID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.used[runID]
}

// WaitOpens waits for the run requests the gateway is answering to be answered.
func WaitOpens(g *Gateway) { g.opens.Wait() }

// SetMarked sets what is called once the record of a run on the one address is marked
// answered, with the context of its run request.
func SetMarked(c *Config, f func(context.Context)) { c.marked = f }

// SetOpenTries sets the waits between the tries of the run's registration with Qory
// Apiary as a run opens, and how long after the run request a try may start again, in place of openWaits and openWindow.
func SetOpenTries(c *Config, waits []time.Duration, window time.Duration) {
	c.openWaits, c.openWindow = waits, window
}

// OpenTries are the gateway's waits between the tries of Qory Apiary as a run opens,
// and its window.
func OpenTries() ([]time.Duration, time.Duration) { return openWaits, openWindow }

// StoppedByClose reports whether a run's open that failed with err, with the session's
// run request and the context of opens, failed because Close stopped its tries, and
// the error the run request then gets.
func StoppedByClose(request, opens context.Context, err error) (bool, error) {
	if !stoppedByClose(request, opens, err) {
		return false, err
	}
	return true, closing(err)
}

// ErrClosing is the failure of a run whose tries Close stopped.
var ErrClosing = errClosing

// TriesOnAFakeClock runs the tries of a run's open with the gateway's waits and window
// on a fake clock, which each try's ask moves on by took and each wait by its length,
// and returns when each try started, after the run request's arrival, and the result.
func TriesOnAFakeClock(ctx context.Context, took time.Duration, ask func(n int) error) ([]time.Duration, error) {
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	now := t0
	clock := openClock{now: func() time.Time { return now }, wait: func(ctx context.Context, d time.Duration) bool {
		now = now.Add(d)
		return ctx.Err() == nil
	}}
	var starts []time.Duration
	err := tryOpen(ctx, clock, openWaits, t0.Add(openWindow), passing, func() error {
		starts = append(starts, now.Sub(t0))
		now = now.Add(took)
		return ask(len(starts))
	})
	return starts, err
}

// EndWords is how a line says a run ended with the state and the reason.
func EndWords(state, reason string) string {
	return endWords(runEnd{state: state, reason: reason})
}

// KeepEnded is how long a gateway keeps what an ended run on its one address left.
const KeepEnded = keepEnded

// The relay's limits.
const (
	RelayBurst     = relayBurst
	RelayEnrolment = relayEnrolment
	RelayRegister  = relayRegister
	RelayOutcome   = relayOutcome
	RelayMaxAnswer = relayMaxAnswer
)

// ServiceServers are the servers of g's one address: the link's and the relay's.
func ServiceServers(g *Gateway) (edge, relay *http.Server) { return g.svc.edge, g.svc.relay.http }

// HoldEnded marks g's run of runID ended, as its end does before anything of the run is
// let go of, and returns what marks it live again.
func HoldEnded(g *Gateway, runID string) (undo func()) {
	g.mu.Lock()
	lr := g.runs[runID]
	g.mu.Unlock()
	lr.mu.Lock()
	lr.ended = true
	lr.mu.Unlock()
	return func() {
		lr.mu.Lock()
		lr.ended = false
		lr.mu.Unlock()
	}
}

// The one address's bounds.
const (
	MaxSourceConns = maxSourceConns
	MaxBlockConns  = maxBlockConns
	RefusedBody    = refusedBody
	MaxBound       = maxBound
	RefusedWait    = refusedWait
	EdgeReadWait   = edgeReadWait
	EdgeMaxHeader  = edgeMaxHeader
	RelayReadWait  = relayReadWait
	RelayWriteWait = relayWriteWait
	RelayMaxHeader = relayMaxHeader
)

// PendingConns counts the connections g's one address holds whose run key it has not
// admitted.
func PendingConns(g *Gateway) int {
	g.svc.conns.mu.Lock()
	defer g.svc.conns.mu.Unlock()
	return g.svc.conns.total
}

// SourceConns counts the connections g's one address holds whose run key it has not
// admitted, of the source of addr, host:port, against that source's bound: a run
// request's whose open started is not among them.
func SourceConns(g *Gateway, addr string) int {
	a := netip.MustParseAddrPort(addr).Addr()
	s := sourceOf(&net.TCPAddr{IP: net.IP(a.AsSlice()), Zone: a.Zone()})
	g.svc.conns.mu.Lock()
	defer g.svc.conns.mu.Unlock()
	return g.svc.conns.by[s.key]
}

// WaitingConns counts the connections g's one address holds whose run key it has not
// admitted and no run key has vouched for: those it may close for a newer one.
func WaitingConns(g *Gateway) int {
	g.svc.conns.mu.Lock()
	defer g.svc.conns.mu.Unlock()
	return g.svc.conns.waiting.Len()
}

// RunLimitsOf are the limits the proxy of g's run of runID has.
func RunLimitsOf(g *Gateway, runID string) RunLimits {
	g.mu.Lock()
	lr := g.runs[runID]
	g.mu.Unlock()
	l := lr.px.Limits()
	return RunLimits{Connections: l.Connections, RequestsPerSecond: l.RequestsPerSecond, Burst: l.Burst}
}

// StackTokens are the values of the harness credentials that g's stack proxy of the run
// of runID sets now, by the credential's name: empty once the values are cleared.
func StackTokens(g *Gateway, runID string) map[string]string {
	g.mu.Lock()
	lr := g.runs[runID]
	g.mu.Unlock()
	out := map[string]string{}
	for _, u := range lr.r.StackUses() {
		out[u.Name] = string(u.Value())
	}
	return out
}

// SetCASweep makes every how often the CA key sweep runs, and age how long a record it
// sweeps has not changed, in place of caSweepEvery and caSweepAge.
func SetCASweep(c *Config, every, age time.Duration) { c.caSweepEvery, c.caSweepAge = every, age }

// SweepCA runs one pass of g's CA key sweep as of now, with the age g has.
func SweepCA(g *Gateway, now time.Time) {
	_, age := g.sweepTimes()
	g.sweep(now, age)
}

// Sweeping marks the run id as one whose record the CA key sweep removes files from
// now, as [Gateway.sweep] does, and returns what ends the mark.
func Sweeping(g *Gateway, runID string) func() {
	g.mu.Lock()
	g.sweeping[runID] = true
	g.mu.Unlock()
	return func() {
		g.mu.Lock()
		delete(g.sweeping, runID)
		g.mu.Unlock()
	}
}

// MarkOpening marks the run id as opening for the run request r, as a run request
// does, and returns what removes the mark when it is still r's.
func MarkOpening(g *Gateway, runID string, r *http.Request) func() {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.markOpening(runID, r)
}

// SetSweptRemove makes remove remove a record's kept files for the CA key sweep in
// place of stream.RemoveKept.
func SetSweptRemove(c *Config, remove func(dir string) error) { c.sweptRemove = remove }

// Swept reports whether the CA key sweep marks the run id as one whose record it
// removes files from now.
func Swept(g *Gateway, runID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sweeping[runID]
}

// SetSweepTicker makes the CA key sweep's ticker with tick in place of time.NewTicker:
// tick gets the sweep's interval and returns the ticker's channel.
func SetSweepTicker(c *Config, tick func(every time.Duration) <-chan time.Time) {
	c.sweepTicker = func(every time.Duration) (<-chan time.Time, func()) { return tick(every), func() {} }
}

// PushTokens are the values of the push credentials that g's push proxy of the run of
// runID sets now, by the credential's name, and whether the run has a push proxy.
func PushTokens(g *Gateway, runID string) (map[string]string, bool) {
	g.mu.Lock()
	lr := g.runs[runID]
	g.mu.Unlock()
	out := map[string]string{}
	for _, u := range lr.r.PushUses() {
		out[u.Name] = string(u.Value())
	}
	return out, lr.pushProxy() != nil
}
