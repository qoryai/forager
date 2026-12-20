package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/server"
)

// ChannelRunAPI is the channel of a decision of the run API's route, [Decision.Channel].
const ChannelRunAPI = link.RunAPIChannel

// RunAPIRule is the rule of every decision of the run API's route, and of a denial of
// the host link.RunAPIHost that the policy would otherwise allow: not an allow or deny
// entry, the proxy's route, in either mode.
const RunAPIRule = link.RunAPIRule

// The limits of the run API's route. The two sizes are Qory Apiary's: bodies are read
// whole, because Ed25519 signs the whole message.
const (
	maxRunAPIArtifacts = link.MaxRunAPIArtifacts
	maxRunAPIVerdict   = link.MaxRunAPIVerdict
	// RunAPIRate is the most requests one run sends through the route in a second.
	RunAPIRate = 10
	// RunAPIInFlight is the most requests one run has in flight through the route.
	RunAPIInFlight = 4
	// RunAPIPostsPerRun is the most POSTs one run has in flight through the route, among
	// its [RunAPIInFlight].
	RunAPIPostsPerRun = 1
	// RunAPIArtifactSends is the most POST artifacts with a body over [runAPIFreeBytes] one
	// gateway sends to Qory Apiary at once: from the body read whole to the answer read.
	RunAPIArtifactSends = 8
	// RunAPIGatewayRate is the most requests of the route one gateway signs in a second,
	// beyond a burst of as many. Qory Apiary's bucket for one key refills 50 a second, so
	// a run's start on the same key keeps its tokens.
	RunAPIGatewayRate = 20
	// RunAPIMemoryBudget is the most bytes of POST artifacts bodies, of verified answers
	// and of the link's host calls, beyond [runAPIFreeBytes] of each body and answer, that
	// one gateway keeps at once. POST verdict is outside it, and so is a file, which
	// streams.
	RunAPIMemoryBudget int64 = 512 << 20
	// runAPIFreeBytes is the part of each body and answer that no budget counts. The
	// memory budget and the send slots hold back no verdict, and no body or answer of
	// this size. The gateway's bucket applies to every request.
	runAPIFreeBytes int64 = 1 << 20
	// runAPIQueueWait is how long a request waits for a send slot, and for a token of the
	// gateway's bucket.
	runAPIQueueWait = 5 * time.Second
	runAPIPostWait  = 60 * time.Second
	runAPIFileWait  = 10 * time.Minute
	// runAPIRetryGap is the pause before a GET is sent again after an unsigned 502, 503
	// or 504 ([server.ErrRunAPIUnavailable]).
	runAPIRetryGap = time.Second
)

// maxRunAPITarget is the longest request target the route takes, as sent. Escaping can
// lengthen a target: [maxRunAPIPath] bounds what Qory Apiary gets.
const maxRunAPITarget = 4 << 10

// maxRunAPIPath is the longest path the route sends after the run's id, escaped. Raw
// UTF-8 or a semicolon grows three times or more in escaping, and a decision's path is
// under the same bound.
const maxRunAPIPath = 1 << 10

// runAPIOutside is the path of the decision of a request outside the five shapes, and
// the method of a decision of a method that is not a standard one: the caller chose both.
const runAPIOutside = "outside"

// runAPIHeaders are the headers of Qory Apiary's answer the route passes, beside
// Content-Length.
var runAPIHeaders = []string{"Content-Type", "Content-Disposition", "X-Content-Type-Options", "Content-Security-Policy", "Retry-After"}

// The errors of a request that a limit of the gateway keeps from its send.
var (
	// errRunAPIBusy is the error of a request that got no send slot in [runAPIQueueWait],
	// or whose token of the gateway's bucket is further away than that.
	errRunAPIBusy = errors.New("a limit of the gateway's run API route has no room")
	// errRunAPIWaiting is the error of a request whose run has one request waiting for a
	// token of the gateway's bucket.
	errRunAPIWaiting = errors.New("the run has a request waiting for a token of the gateway's bucket")
	// ErrRunAPIBudget is the read error of a body that would pass [RunAPIMemoryBudget].
	ErrRunAPIBudget = errors.New("the body would pass the gateway's memory budget")
)

// RunAPILimits are the limits of the route that one gateway shares across its runs: the
// send slots of POST artifacts, the bucket of signed requests and the memory budget,
// which counts the link's host calls too.
// The zero value is ready to use.
type RunAPILimits struct {
	// now, sleep, queueWait and budget, when set, replace the clock, the timer, the 5
	// seconds a request waits and [RunAPIMemoryBudget]. Tests set them.
	now       func() time.Time
	sleep     func(ctx context.Context, d time.Duration) bool
	queueWait time.Duration
	budget    int64

	once  sync.Once
	slots chan struct{}
	// used is the bytes of the memory budget taken and not yet given back.
	used atomic.Int64

	mu sync.Mutex
	// tokens is below zero while requests wait: each waiting request took one ahead, so
	// requests get their tokens in the order they came.
	tokens float64
	at     time.Time
}

// start sets what the zero value leaves unset.
func (l *RunAPILimits) start() {
	l.once.Do(func() {
		l.slots = make(chan struct{}, RunAPIArtifactSends)
		l.tokens = RunAPIGatewayRate
		if l.now == nil {
			l.now = time.Now
		}
		if l.sleep == nil {
			l.sleep = sleep
		}
		if l.queueWait == 0 {
			l.queueWait = runAPIQueueWait
		}
		if l.budget == 0 {
			l.budget = RunAPIMemoryBudget
		}
		l.at = l.now()
	})
}

// enter takes one send slot, and waits for one up to the queue wait. Requests get slots
// in the order they came. It returns [errRunAPIBusy] after the wait, or ctx's error; a
// nil error is followed by one leave.
func (l *RunAPILimits) enter(ctx context.Context) error {
	l.start()
	select {
	case l.slots <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(l.queueWait)
	defer t.Stop()
	select {
	case l.slots <- struct{}{}:
		return nil
	case <-t.C:
		return errRunAPIBusy
	case <-ctx.Done():
		return ctx.Err()
	}
}

// leave gives one send slot back.
func (l *RunAPILimits) leave() { <-l.slots }

// reserve takes one token of the gateway's bucket, which holds [RunAPIGatewayRate] tokens
// at most and gains that many a second, and returns how long to wait for it. A wait over
// the queue wait is [errRunAPIBusy], and takes nothing. For a wait, place takes the
// run's place in the queue, and false is [errRunAPIWaiting], which takes nothing either.
func (l *RunAPILimits) reserve(place func() bool) (time.Duration, error) {
	l.start()
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if d := now.Sub(l.at); d > 0 {
		l.tokens = min(l.tokens+d.Seconds()*RunAPIGatewayRate, RunAPIGatewayRate)
		l.at = now
	}
	wait := time.Duration((1 - l.tokens) / RunAPIGatewayRate * float64(time.Second))
	if l.tokens >= 1 {
		wait = 0
	}
	if wait > l.queueWait {
		return 0, errRunAPIBusy
	}
	if wait > 0 && !place() {
		return 0, errRunAPIWaiting
	}
	l.tokens--
	return wait, nil
}

// giveBack returns the token of a request that stopped waiting for it.
func (l *RunAPILimits) giveBack() {
	l.mu.Lock()
	l.tokens = min(l.tokens+1, RunAPIGatewayRate)
	l.mu.Unlock()
}

// Used is the bytes of the memory budget taken now.
func (l *RunAPILimits) Used() int64 { return l.used.Load() }

// charge counts n more bytes, and returns false, counting nothing, when they would pass
// the budget.
func (l *RunAPILimits) charge(n int64) bool {
	l.start()
	if l.used.Add(n) > l.budget {
		l.used.Add(-n)
		return false
	}
	return true
}

// ChargeBody is r, the body of a request or of a host call's answer, charged to the
// memory budget as it is read ([chargedBody]), and the func that ends the charge: the
// caller calls release once it keeps the body no more, and a second call does nothing.
func (l *RunAPILimits) ChargeBody(r io.Reader) (body io.Reader, release func()) {
	b := &chargedBody{r: r, limits: l}
	return b, b.release
}

// ChargeAnswer charges the memory budget for each byte past [runAPIFreeBytes] of an
// answer of n bytes, and reports whether they had room, with the func that ends the
// charge: the caller calls release once, after the write of the answer. With no room it
// counts nothing.
func (l *RunAPILimits) ChargeAnswer(n int) (release func(), ok bool) {
	over := int64(n) - runAPIFreeBytes
	if over <= 0 {
		return func() {}, true
	}
	if !l.charge(over) {
		return nil, false
	}
	return func() { l.used.Add(-over) }, true
}

// chargedBody reads a POST artifacts body, a host call's body or a host call's answer,
// and charges [RunAPILimits] for each byte past [runAPIFreeBytes] as it arrives, so a
// head with a Content-Length and no bytes costs nothing. A read that would pass the budget ends in [ErrRunAPIBudget].
// release ends the charge.
type chargedBody struct {
	r       io.Reader
	limits  *RunAPILimits
	read    int64
	charged int64
}

func (b *chargedBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.read += int64(n)
	if over := b.read - runAPIFreeBytes - b.charged; over > 0 {
		if !b.limits.charge(over) {
			return 0, ErrRunAPIBudget
		}
		b.charged += over
	}
	return n, err
}

// release ends the body's charge. A second call does nothing.
func (b *chargedBody) release() {
	b.limits.used.Add(-b.charged)
	b.charged = 0
}

// RunAPI is the route of one run's proxy to Qory Apiary's run API: the run's id, how a
// request is sent, signed, and the gateway's limits. The gateway makes one for a run
// with Qory Apiary ([Proxy.SetRunAPI]); a stack proxy has none.
type RunAPI struct {
	RunID string
	// Send signs one request and sends it, as [server.Client.RunAPI] does. path is
	// escaped and starts after the run's id, and session is the number of the session
	// that sent the request, 0 for none.
	Send func(ctx context.Context, method, path string, session int, body []byte, file bool) (*server.RunAPIAnswer, error)
	// Joined reports whether the gateway answered the join of session n 200.
	Joined func(n int) bool
	// Limits are the limits the run shares with the gateway's other runs.
	Limits *RunAPILimits

	// postWait and fileWait, when set, replace the 60 seconds and the 10 minutes; now,
	// when set, is the clock of the rate limit. Tests set them.
	postWait, fileWait time.Duration
	now                func() time.Time

	mu       sync.Mutex
	inFlight int
	posting  bool
	// waiting is true while a request of the run waits for a token of the gateway's
	// bucket. One place per run keeps a few runs from filling the bucket's queue.
	waiting bool
	tokens  float64
	at      time.Time
}

// SetRunAPI gives p the route a. The gateway calls it once, after [New] and before the
// run's first connection. A proxy without a route treats the host link.RunAPIHost as
// any other host, but for a CONNECT ([Proxy.decide]).
func (p *Proxy) SetRunAPI(a *RunAPI) {
	a.tokens = RunAPIRate
	if a.now == nil {
		a.now = time.Now
	}
	a.at = a.now()
	p.runAPI.Store(a)
}

// forRunAPI reports whether r, a request other than a CONNECT, names the host of the
// run API. A host is read as sent, as a decision reads it: one percent-encoded has no
// form, and is decided as any other.
func forRunAPI(r *http.Request) bool {
	if r.URL.Host == "" || r.URL.Scheme == "" {
		return false
	}
	host, ok := policy.Host(sent(authorityOf(r.RequestURI)))
	return ok && host == link.RunAPIHost
}

// runAPITarget is one request inside the five shapes.
type runAPITarget struct {
	// path is the path after the run's id, each segment decoded and escaped again, and
	// shown the same with a segment that contains a secret in [accesskey.ShownValue]'s
	// form, read from the decoded segment: what a decision contains.
	path, shown string
	// post is true for a POST, and limit is its largest body.
	post  bool
	limit int64
	// artifacts is true for POST artifacts, which is charged to the gateway's memory
	// budget, and takes a send slot for a body over [runAPIFreeBytes].
	artifacts bool
	// file is true for a request for a file of an artifact's version.
	file bool
}

// segmentClean reports whether a decoded segment of a path may reach Qory Apiary: not
// empty, not a dot segment, valid UTF-8 with no slash, no backslash and no control
// character.
func segmentClean(s string) bool {
	if s == "" || s == "." || s == ".." || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(c rune) bool { return c == '/' || c == '\\' || unicode.IsControl(c) })
}

// shownSegment is the decoded segment s as a decision contains it.
func shownSegment(s string) string {
	if accesskey.ContainsSecret(s) {
		return accesskey.ShownValue(s, false)
	}
	return url.PathEscape(s)
}

// target reads r as one of the five shapes of the route, and reports whether it is one:
// GET work-item, GET artifacts, GET artifacts/<version_id>/files/<filename>, POST
// artifacts and POST verdict, under /v1/runs/ and the run's id. A request outside them
// reaches nothing: GET resume/transcript, the run API's sixth request, which the
// session reads over the gateway's link and no program reaches through the route; a
// target over [maxRunAPITarget], a path over [maxRunAPIPath] once
// escaped, a query, a fragment, user information, a scheme other than http, a port other than 80, a segment that fails
// [segmentClean], another run's id, another method, and an HTTP/1.0 request that reaches
// the proxy, which has no way to end a file's stream with a read error. The forwarder
// sends every plain request it reads as HTTP/1.1, and it reads every request to the run
// API's host of a run with a run API but one of a step or an unprivileged setup, which
// gets the 403 first.
func (a *RunAPI) target(r *http.Request) (runAPITarget, bool) {
	port := r.URL.Port()
	if len(r.RequestURI) > maxRunAPITarget || r.URL.Scheme != "http" || r.URL.User != nil || (port != "" && port != "80") ||
		r.URL.RawQuery != "" || r.URL.ForceQuery || !r.ProtoAtLeast(1, 1) {
		return runAPITarget{}, false
	}
	_, rest, _ := strings.Cut(r.RequestURI, "://")
	// The path starts at the authority's end. A query or a fragment there may contain
	// anything, a whole path of the five shapes among it.
	end := strings.IndexAny(rest, "/?#")
	if end < 0 || rest[end] != '/' {
		return runAPITarget{}, false
	}
	raw := rest[end+1:]
	if strings.ContainsAny(raw, "?#") {
		return runAPITarget{}, false
	}
	var parts []string
	for _, escaped := range strings.Split(raw, "/") {
		part, err := url.PathUnescape(escaped)
		if err != nil || !segmentClean(part) {
			return runAPITarget{}, false
		}
		parts = append(parts, part)
	}
	if len(parts) < 4 || parts[0] != "v1" || parts[1] != "runs" || parts[2] != a.RunID {
		return runAPITarget{}, false
	}
	parts = parts[3:]
	get, post := r.Method == http.MethodGet, r.Method == http.MethodPost
	switch {
	case len(parts) == 1 && parts[0] == "work-item" && get:
		return runAPITarget{path: "/work-item", shown: "/work-item"}, true
	case len(parts) == 1 && parts[0] == "artifacts" && get:
		return runAPITarget{path: "/artifacts", shown: "/artifacts"}, true
	case len(parts) == 1 && parts[0] == "artifacts" && post:
		return runAPITarget{path: "/artifacts", shown: "/artifacts", post: true, limit: maxRunAPIArtifacts, artifacts: true}, true
	case len(parts) == 1 && parts[0] == "verdict" && post:
		return runAPITarget{path: "/verdict", shown: "/verdict", post: true, limit: maxRunAPIVerdict}, true
	case len(parts) == 4 && parts[0] == "artifacts" && parts[2] == "files" && get:
		path := "/artifacts/" + url.PathEscape(parts[1]) + "/files/" + url.PathEscape(parts[3])
		if len(path) > maxRunAPIPath {
			return runAPITarget{}, false
		}
		return runAPITarget{path: path, shown: "/artifacts/" + shownSegment(parts[1]) + "/files/" + shownSegment(parts[3]), file: true}, true
	}
	return runAPITarget{}, false
}

// admit takes one token of the route's bucket, which holds [RunAPIRate] tokens at most
// and gains that many a second, and reports whether it held one.
func (a *RunAPI) admit() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if d := now.Sub(a.at); d > 0 {
		a.tokens = min(a.tokens+d.Seconds()*RunAPIRate, RunAPIRate)
		a.at = now
	}
	if a.tokens < 1 {
		return false
	}
	a.tokens--
	return true
}

// enter counts one more request in flight, and returns false, counting nothing, at
// [RunAPIInFlight].
func (a *RunAPI) enter() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.inFlight >= RunAPIInFlight {
		return false
	}
	a.inFlight++
	return true
}

// leave counts one request fewer in flight.
func (a *RunAPI) leave() {
	a.mu.Lock()
	a.inFlight--
	a.mu.Unlock()
}

// enterPost takes the run's one POST slot, and returns false when another POST of the
// run holds it. The slot counts among the run's [RunAPIInFlight], so a stalled body
// holds this run's slot and no slot of the gateway.
func (a *RunAPI) enterPost() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.posting {
		return false
	}
	a.posting = true
	return true
}

// leavePost gives the run's POST slot back.
func (a *RunAPI) leavePost() {
	a.mu.Lock()
	a.posting = false
	a.mu.Unlock()
}

// enterQueue takes the run's one place among the requests that wait for a token of the
// gateway's bucket, and returns false when another request of the run has it.
func (a *RunAPI) enterQueue() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.waiting {
		return false
	}
	a.waiting = true
	return true
}

// leaveQueue gives the run's place in the queue back.
func (a *RunAPI) leaveQueue() {
	a.mu.Lock()
	a.waiting = false
	a.mu.Unlock()
}

// take takes a token of the gateway's bucket, and waits for it up to the queue wait,
// with the run's one place in the queue. It returns the errors of
// [RunAPILimits.reserve], or ctx's error for a wait that ended early.
func (a *RunAPI) take(ctx context.Context) error {
	wait, err := a.Limits.reserve(a.enterQueue)
	if err != nil || wait == 0 {
		return err
	}
	defer a.leaveQueue()
	if !a.Limits.sleep(ctx, wait) {
		a.Limits.giveBack()
		return ctx.Err()
	}
	return nil
}

// send signs and sends one request, once the gateway's limits allow it, and sends a GET
// again while Qory Apiary is unavailable ([RunAPI.again]) until retryUntil: POST artifacts
// with a body over [runAPIFreeBytes] holds a send slot until its answer is read, which
// [RunAPI.Send] does for a POST, and every request takes a token of the gateway's bucket.
// A small push takes no slot, so pushes that wait for a token keep no other run's push
// from its send. sent is false when nothing was signed: err is [errRunAPIBusy] or
// [errRunAPIWaiting] when a limit had no room, or ctx's error, for a wait that ended
// early or a context that ended after it.
func (a *RunAPI) send(ctx context.Context, method string, t runAPITarget, session int, body []byte, retryUntil time.Time) (ans *server.RunAPIAnswer, sent bool, err error) {
	if t.artifacts && int64(len(body)) > runAPIFreeBytes {
		if err := a.Limits.enter(ctx); err != nil {
			return nil, false, err
		}
		defer a.Limits.leave()
	}
	if err := a.take(ctx); err != nil {
		return nil, false, err
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	ans, err = a.Send(ctx, method, t.path, session, body, t.file)
	for method == http.MethodGet && errors.Is(err, server.ErrRunAPIUnavailable) && a.again(ctx, retryUntil) {
		ans, err = a.Send(ctx, method, t.path, session, body, t.file)
	}
	return ans, true, err
}

// again waits [runAPIRetryGap] and takes a token of the gateway's bucket for one more
// send of a GET, and reports whether to send it. When the gateway's limits have no
// room for the token, it waits another gap and tries again. It returns false when a
// send would start less than one more gap before retryUntil, on the run's clock, or
// when ctx ends. A POST is never sent again: Qory Apiary may have taken it before the
// proxy's 502 or 504.
func (a *RunAPI) again(ctx context.Context, retryUntil time.Time) bool {
	for {
		if a.now().Add(2*runAPIRetryGap).After(retryUntil) || !a.Limits.sleep(ctx, runAPIRetryGap) {
			return false
		}
		err := a.take(ctx)
		switch {
		case err == nil:
			return ctx.Err() == nil
		case !errors.Is(err, errRunAPIBusy) && !errors.Is(err, errRunAPIWaiting):
			return false
		}
	}
}

// wait is how long t's request has from the moment the route admits it: the read of a
// POST's body, any wait for a slot or a token, and the send all count.
func (a *RunAPI) wait(t runAPITarget) time.Duration {
	switch {
	case t.file && a.fileWait != 0:
		return a.fileWait
	case t.file:
		return runAPIFileWait
	}
	return a.postWaitOf()
}

// postWaitOf is how long a request other than a file has: [runAPIPostWait], or postWait
// when set. A GET of a file is sent again while Qory Apiary is unavailable within this
// time too.
func (a *RunAPI) postWaitOf() time.Duration {
	if a.postWait != 0 {
		return a.postWait
	}
	return runAPIPostWait
}

// session reads the session that sent a request from h, the request's header: exactly
// one link.QorySessionHeader, whose value is 0 or the decimal number, with no sign or
// leading zero, of a session whose join the gateway answered 200 ([RunAPI.Joined]). The
// run's forwarder sets it on every request it reads, in place of any the caller sent.
func (a *RunAPI) session(h http.Header) (int, bool) {
	v := h.Values(link.QorySessionHeader)
	if len(v) != 1 || v[0] == "" || strings.Trim(v[0], "0123456789") != "" || len(v[0]) > 1 && v[0][0] == '0' {
		return 0, false
	}
	n, err := strconv.Atoi(v[0])
	switch {
	case err != nil:
		return 0, false
	case n == 0:
		return 0, true
	}
	return n, a.Joined != nil && a.Joined(n)
}

// runAPIError writes one of the route's answers: JSON, its message starting with the fix.
func runAPIError(w http.ResponseWriter, status int, code, message string) {
	b, _ := json.Marshal(struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}{code, message})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	w.Write(b)
}

// The route's texts. Each starts with the fix, and none contains what a request sent.
const (
	runAPINotFound    = "Send the request over HTTP/1.1 to one of the five run API paths under QORY_RUN_API, with no query: this request is outside them."
	runAPIBucket      = "Retry in 1 second: the run's requests came faster than gateway.run_limits.requests_per_second allows."
	runAPIConnections = "Retry once one of this run's connections closes: the run has as many open as gateway.run_limits.connections allows."
	runAPIUnverified  = "Check the clock of the gateway's host, its access key in Qory Apiary, and its pin, apiary_public_key. The answer to this request was a 401 or failed verification under the pin, and the gateway dropped it."
	runAPITooLarge    = "Check the size of the work item's data in Qory Apiary: the answer is over the bound the gateway reads, 16 MiB for a 200 and 64 KiB for any other status, and the gateway dropped the answer."
	runAPIUnavailable = "Retry the request: the gateway did not reach Qory Apiary, or the request timed out."
	// runAPIUnprivileged is the text of the 403 to a request from a step container or an
	// unprivileged setup container.
	runAPIUnprivileged = "Run this from the session, not a step: steps and unprivileged setups have no run API access."
	// runAPIBadSession is the text of the 400 to a request with no Qory-Session of 0 or a
	// session of the run, which reaches the proxy only past the session's forwarder.
	runAPIBadSession = "Send run API requests through the run's proxy, from a session of this run.\nThe request reached the gateway with no number of a session that joined the run."
)

// The texts of a 403 to the host: on a proxy with the route, which a CONNECT reaches, and
// on a proxy with none.
const (
	runAPIDenied  = "qory: send run API requests as plain http:// requests to QORY_RUN_API through the run's proxy: a CONNECT to this host opens no tunnel.\n"
	runAPINoRoute = "qory: use QORY_RUN_API in a run with Qory Apiary: this proxy has no route to the run API.\n"
)

// tooLarge is the text of a body over limit.
func tooLarge(limit int64) string { return link.RunAPITooLarge(limit) }

// The texts of the gateway's limits that have no number to fill in.
const (
	runAPIWaiting = "Retry in 1 second: the run has a run API request waiting for the gateway's rate limit, the most it may have."
	// RunAPIBudgetFull and RunAPIAnswerFull are the texts of a 429 of the memory budget, of
	// a body and of an answer, the route's and a host call's.
	RunAPIBudgetFull = "Retry in 1 second: the gateway keeps at most 512 MiB of run API bodies and answers, past the first 1 MiB of each, and this body would pass that."
	RunAPIAnswerFull = "Retry in 1 second: the gateway keeps at most 512 MiB of run API bodies and answers, past the first 1 MiB of each, and this answer would pass that. The gateway dropped the answer."
)

// runAPIBusy is the text of a request that found the gateway's limits full.
func runAPIBusy() string {
	return fmt.Sprintf("Retry in 1 second: the gateway signs at most %d run API requests a second and sends %d artifacts bodies over 1 MiB at once.", RunAPIGatewayRate, RunAPIArtifactSends)
}

// shownMethod is a method as a decision contains it: a standard method, and
// [runAPIOutside] for any other, which the caller wrote.
func shownMethod(s string) string {
	switch s {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return s
	}
	return runAPIOutside
}

// serveRunAPI serves one request of the route: it reads the five shapes
// ([RunAPI.target]), takes a token of the run's bucket, reads the session that sent the
// request ([RunAPI.session]), checks the limits, and sends the request built from the
// parsed parts and that session, so no header of the caller's crosses. A request
// that fails a check gets a JSON error, and nothing is signed or sent. The answer passes
// once it verifies, with its status, its body and the headers [runAPIHeaders] lists.
// Every request writes one decision, with no body and no header value in it: a request
// inside the shapes with its canonical path, and one outside them with
// [runAPIOutside]. A 429 of the run's bucket, which spends no token, is recorded as
// [limiter.recordable] allows.
func (p *Proxy) serveRunAPI(w http.ResponseWriter, r *http.Request, a *RunAPI) {
	start := time.Now()
	t, inside := a.target(r)
	d := Decision{Host: link.RunAPIHost, Port: 80, Method: "HTTP", Mode: p.rules.Load().mode, Rule: RunAPIRule, Outcome: Refused, Channel: ChannelRunAPI,
		RequestMethod: shownMethod(r.Method), Path: runAPIOutside, RequestID: newRequestID()}
	if inside {
		d.Path = "/v1/runs/" + a.RunID + t.shown
	}
	refuse := func(status int, code, message string) {
		d.Status = status
		p.observe(d)
		runAPIError(w, status, code, message)
	}
	if err := p.take(r.Context()); err != nil {
		if p.limits.Load().recordable(RunAPIRule) {
			d.Status = http.StatusTooManyRequests
			p.observe(d)
		}
		runAPIError(w, http.StatusTooManyRequests, "rate_limited", runAPIBucket)
		return
	}
	if isUnprivileged(r.Context()) {
		refuse(http.StatusForbidden, "unprivileged", runAPIUnprivileged)
		return
	}
	session, ok := a.session(r.Header)
	if !ok {
		refuse(http.StatusBadRequest, "bad_request", runAPIBadSession)
		return
	}
	if !inside {
		refuse(http.StatusNotFound, "not_found", runAPINotFound)
		return
	}
	if t.post && r.ContentLength > t.limit {
		refuse(http.StatusRequestEntityTooLarge, "payload_too_large", tooLarge(t.limit))
		return
	}
	if !a.admit() {
		refuse(http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("Retry in 1 second: the run sent more than %d run API requests in a second.", RunAPIRate))
		return
	}
	if !p.hold() {
		refuse(http.StatusTooManyRequests, "rate_limited", runAPIConnections)
		return
	}
	defer p.release()
	if !a.enter() {
		refuse(http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("Retry in 1 second: the run has %d run API requests in flight, the most it may have.", RunAPIInFlight))
		return
	}
	defer a.leave()
	if t.post {
		if !a.enterPost() {
			refuse(http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("Retry in 1 second: the run has %d run API POST request in flight, the most it may have.", RunAPIPostsPerRun))
			return
		}
		defer a.leavePost()
	}
	wait := a.wait(t)
	deadline := time.Now().Add(wait)
	retryUntil := a.now().Add(min(wait, a.postWaitOf()))
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	defer context.AfterFunc(p.stopped, cancel)()
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(deadline)
	defer rc.SetWriteDeadline(time.Time{})
	var body []byte
	if t.post {
		rc.SetReadDeadline(deadline)
		src := io.Reader(http.MaxBytesReader(w, r.Body, t.limit))
		if t.artifacts {
			var release func()
			src, release = a.Limits.ChargeBody(src)
			defer release()
		}
		var err error
		body, err = io.ReadAll(src)
		var over *http.MaxBytesError
		switch {
		case errors.As(err, &over):
			refuse(http.StatusRequestEntityTooLarge, "payload_too_large", tooLarge(t.limit))
			return
		case errors.Is(err, ErrRunAPIBudget):
			// The connection cannot serve another request: part of the body is unread. The
			// server reads the rest when the handler returns, up to this deadline.
			w.Header().Set("Connection", "close")
			rc.SetReadDeadline(time.Now())
			refuse(http.StatusTooManyRequests, "rate_limited", RunAPIBudgetFull)
			return
		case err != nil:
			// The connection cannot serve another request: part of the body is unread.
			w.Header().Set("Connection", "close")
			refuse(http.StatusServiceUnavailable, "unavailable", runAPIUnavailable)
			return
		}
		rc.SetReadDeadline(time.Time{})
	}
	ans, sent, err := a.send(ctx, r.Method, t, session, body, retryUntil)
	if !sent {
		switch {
		case errors.Is(err, errRunAPIBusy):
			refuse(http.StatusTooManyRequests, "rate_limited", runAPIBusy())
		case errors.Is(err, errRunAPIWaiting):
			refuse(http.StatusTooManyRequests, "rate_limited", runAPIWaiting)
		default:
			refuse(http.StatusServiceUnavailable, "unavailable", runAPIUnavailable)
		}
		return
	}
	d.Allowed = true
	// The request was sent: its body counts as sent, and every byte written from here
	// on as received. Cut unless the answer to the caller ends.
	f := newFlow(d.RequestID, start)
	f.sent.Add(int64(len(body)))
	d.Flow = f
	state := FlowCut
	defer func() { p.end(f, state) }()
	w = f.writer(w)
	switch {
	case errors.Is(err, server.ErrRunAPIUnverified):
		d.Outcome, d.Status = Connected, http.StatusBadGateway
		p.observe(d)
		runAPIError(w, http.StatusBadGateway, "answer_unverified", runAPIUnverified)
		state = FlowClosed
		return
	case errors.Is(err, server.ErrRunAPITooLarge):
		d.Outcome, d.Status = Connected, http.StatusBadGateway
		p.observe(d)
		runAPIError(w, http.StatusBadGateway, "answer_too_large", runAPITooLarge)
		state = FlowClosed
		return
	case err != nil:
		d = failed(d, err)
		d.Status = http.StatusServiceUnavailable
		p.observe(d)
		runAPIError(w, http.StatusServiceUnavailable, "unavailable", runAPIUnavailable)
		return
	}
	d.Outcome, d.Status = Connected, ans.Status
	release, ok := a.Limits.ChargeAnswer(len(ans.Body))
	if !ok {
		d.Status = http.StatusTooManyRequests
		p.observe(d)
		runAPIError(w, http.StatusTooManyRequests, "rate_limited", RunAPIAnswerFull)
		state = FlowClosed
		return
	}
	defer release()
	for _, name := range runAPIHeaders {
		for _, v := range ans.Header.Values(name) {
			w.Header().Add(name, v)
		}
	}
	if ans.File != nil {
		defer ans.File.Close()
		p.streamRunAPI(w, rc, d, ans.File)
		state = FlowClosed
		return
	}
	p.observe(d)
	w.Header().Set("Content-Length", strconv.Itoa(len(ans.Body)))
	w.WriteHeader(ans.Status)
	if _, err := w.Write(ans.Body); err == nil {
		state = FlowClosed
	}
}

// streamRunAPI passes a file to the caller as it reads it, chunked: the status and the
// headers go first, with no Content-Length, so the caller's read ends in the chunk after
// the last one, and the digest can stop it. When file ends in anything other than
// [io.EOF], or the caller goes, the handler aborts before that last chunk, and the
// caller gets a read error, never a clean end of body. A file that fails its digest is
// recorded with status 502, and one whose stream failed with 503.
func (p *Proxy) streamRunAPI(w http.ResponseWriter, rc *http.ResponseController, d Decision, file io.Reader) {
	w.WriteHeader(d.Status)
	rc.Flush()
	if _, err := io.Copy(w, file); err != nil {
		switch {
		case errors.Is(err, server.ErrRunAPIUnverified):
			d.Status = http.StatusBadGateway
		default:
			d.Status = http.StatusServiceUnavailable
		}
		p.observe(d)
		panic(http.ErrAbortHandler)
	}
	p.observe(d)
}
