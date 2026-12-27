package gateway_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/server"
)

// apiaryReply is one answer of Qory Apiary's a test scripts: its status and body, with
// its Content-Type, signed under the test's signing key or not, with the digest of a
// run configuration when it carries one, and with retryAfter as its Retry-After when it
// has one; drop closes the connection unanswered.
type apiaryReply struct {
	status      int
	body        string
	contentType string
	signed      bool
	digest      string
	retryAfter  string
	drop        bool
}

// coded is a signed coded refusal.
func coded(status int, code string) apiaryReply {
	return apiaryReply{status: status, body: `{"error":"` + code + `"}`, contentType: "application/json", signed: true}
}

// unsignedReply is an answer without a signature.
func unsignedReply(status int, contentType, body string) apiaryReply {
	return apiaryReply{status: status, body: body, contentType: contentType}
}

// dropped is a connection closed unanswered.
var dropped = apiaryReply{drop: true}

// write answers r with the reply.
func (a apiaryReply) write(w http.ResponseWriter, r *http.Request) {
	if a.drop {
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
		return
	}
	if a.contentType != "" {
		w.Header().Set("Content-Type", a.contentType)
	}
	if a.digest != "" {
		w.Header().Set(server.HeaderRunConfiguration, a.digest)
	}
	if a.retryAfter != "" {
		w.Header().Set("Retry-After", a.retryAfter)
	}
	if a.signed {
		w.Header().Set(server.HeaderSignature, testSigner.SignAnswer(accesskey.Answer{Status: a.status, RequestSignature: r.Header.Get(server.HeaderSignature), Body: []byte(a.body), RunConfiguration: a.digest}))
	}
	w.WriteHeader(a.status)
	io.WriteString(w, a.body)
}

// scripted answers the control's requests of a path with the replies a test gave, in
// order, and once they run out leaves each to the control; it keeps every request it
// saw, by path.
type scripted struct {
	mu      sync.Mutex
	replies map[string][]apiaryReply
	seen    map[string][]seenRequest
}

// seenRequest is a request the control had: when, its delivery id and its body.
type seenRequest struct {
	at       time.Time
	delivery string
	body     []byte
}

func script(c *control) *scripted {
	s := &scripted{replies: map[string][]apiaryReply{}, seen: map[string][]seenRequest{}}
	f := func(w http.ResponseWriter, r *http.Request) bool {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		s.mu.Lock()
		s.seen[r.URL.Path] = append(s.seen[r.URL.Path], seenRequest{time.Now(), r.Header.Get(server.HeaderDelivery), body})
		q := s.replies[r.URL.Path]
		if len(q) == 0 {
			s.mu.Unlock()
			return false
		}
		s.replies[r.URL.Path] = q[1:]
		s.mu.Unlock()
		q[0].write(w, r)
		return true
	}
	c.intercept.Store(&f)
	return s
}

// then answers the next requests of path with the replies.
func (s *scripted) then(path string, replies ...apiaryReply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies[path] = append(s.replies[path], replies...)
}

// requests are the requests of path the control had.
func (s *scripted) requests(path string) []seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.seen[path])
}

// The paths of the control.
const (
	eventsPath = "/v1/events"
	runPath    = runsPath
)

// notFoundPage is Qory Apiary's page for a path it does not know, unsigned.
var notFoundPage = unsignedReply(404, "text/html; charset=utf-8", "<!DOCTYPE html>\n<html><head><title>Not Found</title></head><body><h1>Not Found</h1></body></html>\n")

// gonePage is a page of a 410, unsigned, as a proxy in front of Qory Apiary may answer.
var gonePage = unsignedReply(410, "text/html; charset=utf-8", "<!DOCTYPE html>\n<html><head><title>Gone</title></head><body><h1>Gone</h1></body></html>\n")

// gaps are the times between the requests.
func gaps(seen []seenRequest) []time.Duration {
	var out []time.Duration
	for i := 1; i < len(seen); i++ {
		out = append(out, seen[i].at.Sub(seen[i-1].at))
	}
	return out
}

// TestTheTriesOfQoryApiaryAsARunOpens pins the tries of the run's registration as a
// run opens, with test waits of 100 milliseconds, 200 milliseconds and 10 seconds and a
// window of 5 seconds, which fit 3 tries whatever the time a try takes: a signed 503 or
// 429 rate_limited, an unsigned 5xx and no answer are tried again, every try with the
// same bytes, its time included, and an answer on a later try
// opens the run, whose record has one run.registered, its first line, with no
// qory_version from a gateway with none; a refusal with
// any other code, an unsigned answer other than a 5xx, a signed answer without a code
// and a 410, signed or not, with a code or none, are asked once, the 410 a failure
// without a code; and the last try's refusal is the session's, as before the tries.
func TestTheTriesOfQoryApiaryAsARunOpens(t *testing.T) {
	waits := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 10 * time.Second}
	for _, c := range []struct {
		name    string
		path    string
		replies []apiaryReply
		tries   int
		code    string // the refusal's, empty when the run opens
		status  int
		from    string
		uncoded string // the end of a failure without a code's text
	}{
		{"a registration's 503, then its 200", runPath, []apiaryReply{coded(503, "unavailable")}, 2, "", 0, "", ""},
		{"a registration's unsigned 502, no answer, then its 200", runPath, []apiaryReply{unsignedReply(502, "text/plain", "bad gateway"), dropped}, 3, "", 0, "", ""},
		{"a registration's 429 rate_limited, then its 200", runPath, []apiaryReply{coded(429, "rate_limited")}, 2, "", 0, "", ""},
		{"a registration's 429 rate_limited twice, then its 200", runPath, []apiaryReply{coded(429, "rate_limited"), coded(429, "rate_limited")}, 3, "", 0, "", ""},
		{"a registration's 429 rate_limited three times", runPath, []apiaryReply{coded(429, "rate_limited"), coded(429, "rate_limited"), coded(429, "rate_limited")}, 3, "rate_limited", 429, "apiary", ""},
		{"a registration's 503 three times", runPath, []apiaryReply{coded(503, "unavailable"), coded(503, "unavailable"), coded(503, "unavailable")}, 3, "unavailable", 503, "apiary", ""},
		{"a registration's unsigned 401", runPath, []apiaryReply{unsignedReply(401, "application/json", `{"error":"unauthorized"}`)}, 1, "unauthorized", 401, "apiary", ""},
		{"a registration's 409 instance_limit", runPath, []apiaryReply{coded(409, "instance_limit")}, 1, "instance_limit", 409, "apiary", ""},
		{"a registration's 409 run_id_used", runPath, []apiaryReply{coded(409, "run_id_used")}, 1, "run_id_used", 409, "apiary", ""},
		{"a registration's 409 of the server's own", runPath, []apiaryReply{coded(409, "node_paused")}, 1, "node_paused", 409, "apiary", ""},
		{"a registration's 400 invalid_request", runPath, []apiaryReply{coded(400, "invalid_request")}, 1, "invalid_request", 400, "apiary", ""},
		{"a registration's unsigned 429", runPath, []apiaryReply{unsignedReply(429, "application/json", `{"error":"rate_limited"}`)}, 1, "answer_unsigned", 429, "gateway", ""},
		{"a registration's 404 not_found", runPath, []apiaryReply{coded(404, "not_found")}, 1, "not_found", 404, "apiary", ""},
		{"a registration's signed 404 without a code", runPath, []apiaryReply{{status: 404, signed: true}}, 1, "", 0, "", ": status 404: the server did not accept the run"},
		{"a registration's unsigned 404 page", runPath, []apiaryReply{notFoundPage}, 1, "answer_unsigned", 404, "gateway", ""},
		{"a registration's signed 410 run_closed", runPath, []apiaryReply{coded(410, "run_closed")}, 1, "", 0, "", runPath + ": status 410: the server did not accept the run"},
		{"a registration's signed 410 without a code", runPath, []apiaryReply{{status: 410, signed: true}}, 1, "", 0, "", runPath + ": status 410: the server did not accept the run"},
		{"a registration's unsigned 410 without a body", runPath, []apiaryReply{unsignedReply(410, "", "")}, 1, "", 0, "", runPath + ": status 410"},
		{"a registration's unsigned 410 page", runPath, []apiaryReply{gonePage}, 1, "", 0, "", runPath + ": status 410"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctl := newControl(t)
			ctl.serve(`{"version":1,"egress":{"mode":"enforce","allow":["api.example"]}}`, 'a')
			cfg := gateway.Config{Server: ctl.server()}
			gateway.SetOpenTries(&cfg, waits, 5*time.Second)
			h := start(t, cfg)
			s := script(ctl)
			s.then(c.path, c.replies...)
			req := server.LinkRunRequest{RunID: event.NewRunID()}
			a, err := h.tryOpen(req)
			seen := s.requests(c.path)
			if len(seen) != c.tries {
				t.Errorf("asked %d times; want %d", len(seen), c.tries)
			}
			for i, g := range gaps(seen) {
				if g < waits[i] {
					t.Errorf("try %d came %v after the one before; want at least %v", i+2, g, waits[i])
				}
			}
			for _, r := range seen {
				if !bytes.Equal(r.body, seen[0].body) || len(r.body) == 0 {
					t.Errorf("the tries carry other bytes:\n%s\n%s", seen[0].body, r.body)
				}
			}
			switch {
			case c.code == "" && c.uncoded == "":
				if err != nil {
					t.Fatalf("the run did not open: %v", err)
				}
				h.post(heartbeat(a.RunID))
				h.close()
				registered := 0
				rec := h.record(a.RunID)
				for _, l := range rec {
					if l.Type == event.RunRegistered {
						registered++
					}
				}
				if registered != 1 || rec[0].Type != event.RunRegistered || rec[0].Sequence != "0000000001" {
					t.Errorf("the record %v", types(rec))
				}
				if v, ok := rec[0].Data["qory_version"]; ok {
					t.Errorf("run.registered has qory_version %v from a gateway with none", v)
				}
			case c.uncoded != "":
				var ref *accesskey.Refusal
				var failed *server.StatusError
				if errors.As(err, &ref) || !errors.As(err, &failed) || failed.Status != http.StatusInternalServerError || !strings.HasSuffix(failed.Message, c.uncoded) {
					t.Errorf("a failure without a code: %v", err)
				}
			default:
				var ref *accesskey.Refusal
				if !errors.As(err, &ref) || ref.Code != c.code || ref.Status != c.status || ref.From != c.from {
					t.Fatalf("the refusal %#v; want %s, %d from %s", err, c.code, c.status, c.from)
				}
				if c.code == "rate_limited" && err.Error() != "register "+ctl.srv.URL+runPath+": rate_limited (status 429)" {
					t.Errorf("the session's text %q", err)
				}
			}
		})
	}
}

// TestARunThatDidNotOpenHasItsRetryAfter pins the wait of the registration's last
// answer: a final coded refusal and the last of the tries of a 429 rate_limited or a
// 503 with Retry-After: 7 reach the caller of OpenRun with RetryAfter 7 s, in a link
// refusal with retry_after 7 that is valid against link-refusal.schema.json. A last
// answer without the header, after a try with Retry-After: 3, and an unsigned 429 or 401
// with Retry-After: 7 give no wait. The tries wait 50 ms, not the 7 s of Retry-After.
func TestARunThatDidNotOpenHasItsRetryAfter(t *testing.T) {
	waiting := func(r apiaryReply, wait string) apiaryReply { r.retryAfter = wait; return r }
	for _, c := range []struct {
		name    string
		replies []apiaryReply
		want    time.Duration
	}{
		{"a 409 instance_limit with Retry-After: 7", []apiaryReply{waiting(coded(409, "instance_limit"), "7")}, 7 * time.Second},
		{"a 409 instance_limit without Retry-After", []apiaryReply{coded(409, "instance_limit")}, 0},
		{"a 429 rate_limited with Retry-After: 3, then 7", []apiaryReply{waiting(coded(429, "rate_limited"), "3"), waiting(coded(429, "rate_limited"), "7")}, 7 * time.Second},
		{"a 503 unavailable with Retry-After: 3, then 7", []apiaryReply{waiting(coded(503, "unavailable"), "3"), waiting(coded(503, "unavailable"), "7")}, 7 * time.Second},
		{"a 429 rate_limited with Retry-After: 3, then none", []apiaryReply{waiting(coded(429, "rate_limited"), "3"), coded(429, "rate_limited")}, 0},
		{"an unsigned 429 with Retry-After: 7", []apiaryReply{waiting(unsignedReply(429, "application/json", `{"error":"rate_limited"}`), "7")}, 0},
		{"an unsigned 401 with Retry-After: 7", []apiaryReply{waiting(unsignedReply(401, "application/json", `{"error":"unauthorized"}`), "7")}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctl := newControl(t)
			ctl.serve(`{"version":1,"egress":{"mode":"enforce","allow":["api.example"]}}`, 'a')
			cfg := gateway.Config{Server: ctl.server()}
			// Two tries 50 milliseconds apart, and no third: its wait is an hour.
			gateway.SetOpenTries(&cfg, []time.Duration{50 * time.Millisecond, time.Hour}, 5*time.Second)
			h := start(t, cfg)
			s := script(ctl)
			s.then(runPath, c.replies...)
			begin := time.Now()
			_, err := h.tryOpen(server.LinkRunRequest{RunID: event.NewRunID()})
			if took := time.Since(begin); took > 5*time.Second {
				t.Errorf("the open took %v; the tries wait 50 ms, not the 7 s of Retry-After", took)
			}
			if n := len(s.requests(runPath)); n != len(c.replies) {
				t.Errorf("%d registrations sent; want %d", n, len(c.replies))
			}
			var ref *accesskey.Refusal
			if !errors.As(err, &ref) || ref.RetryAfter != c.want {
				t.Fatalf("the refusal %#v; want RetryAfter %v", err, c.want)
			}

			s.then(runPath, c.replies...)
			runID := event.NewRunID()
			status, body := rawPost(t, raw(t, h.g.LocalLink()), "/v1/run-configuration", server.LinkContentType, `{"version":1,"run_id":"`+runID+`","wall":false}`)
			validDocument(t, "link-refusal.schema.json", []byte(body))
			if want := c.want != 0; status != ref.Status || strings.Contains(body, `"retry_after":7`) != want || (!want && strings.Contains(body, "retry_after")) {
				t.Errorf("the link refusal: %d %s", status, body)
			}
		})
	}
}

// TestTheTriesStopWhenTheSessionGoes pins that a session's run request that ends
// while the gateway waits between its tries of Qory Apiary ends them: the run does not
// open, Qory Apiary is asked nothing more, and the run id is free again at once, so the
// session's next request of it opens.
func TestTheTriesStopWhenTheSessionGoes(t *testing.T) {
	ctl := newControl(t)
	cfg := gateway.Config{Server: ctl.server()}
	gateway.SetOpenTries(&cfg, []time.Duration{2 * time.Second, 2 * time.Second}, 10*time.Second)
	h := start(t, cfg)
	s := script(ctl)
	s.then(runPath, coded(503, "unavailable"))
	req := server.LinkRunRequest{RunID: event.NewRunID()}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := h.link.OpenRun(ctx, server.LocalOrigin+"/v1/run-configuration", req)
		done <- err
	}()
	eventually(t, "the first try", func() bool { return len(s.requests(runPath)) == 1 })
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-done; err == nil {
		t.Fatal("the run opened")
	}
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	a, err := h.tryOpen(req)
	if err != nil {
		t.Fatalf("the next request of the run id: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("the next request took %v: the tries went on", took)
	}
	if n := len(s.requests(runPath)); n != 2 {
		t.Errorf("Qory Apiary was asked %d times; want the first request's try and the next request's", n)
	}
	h.post(heartbeat(a.RunID))
}

// TestTheWindowOfTheTries pins the window of the tries of Qory Apiary as a run opens: a
// try starts again only within the window of the run request's arrival, and the last
// wait repeats until then. Each case has more than a second between the start of its
// last try and the window's end, and between the window's end and the next try's start.
func TestTheWindowOfTheTries(t *testing.T) {
	ms := time.Millisecond
	for _, c := range []struct {
		waits  []time.Duration
		window time.Duration
		tries  int
	}{
		// Tries at 0, 0.1, 3.1 and 6.1 seconds; the next would start at 9.1.
		{[]time.Duration{100 * ms, 3 * time.Second}, 7500 * ms, 4},
		// Tries at 0, 0.1 and 0.3 seconds; the next would start at 10.3.
		{[]time.Duration{100 * ms, 200 * ms, 10 * time.Second}, 5 * time.Second, 3},
		// Tries at 0 and 0.1 seconds; the next would start at 10.1.
		{[]time.Duration{100 * ms, 10 * time.Second}, 5 * time.Second, 2},
	} {
		ctl := newControl(t)
		cfg := gateway.Config{Server: ctl.server()}
		gateway.SetOpenTries(&cfg, c.waits, c.window)
		h := start(t, cfg)
		s := script(ctl)
		s.then(runPath, coded(503, "unavailable"), coded(503, "unavailable"), coded(503, "unavailable"), coded(503, "unavailable"))
		if _, err := h.tryOpen(server.LinkRunRequest{}); err == nil {
			t.Fatal("the run opened")
		}
		if n := len(s.requests(runPath)); n != c.tries {
			t.Errorf("a window of %v: asked %d times; want %d", c.window, n, c.tries)
		}
	}
}

// TestTheGatewayTriesForTwoMinutes pins the gateway's waits between the tries of Qory
// Apiary as a run opens, 1, 2, 4, 8 and 15 seconds and then 15 seconds each, and its
// window of 120 seconds of the run request's arrival, on a fake clock: with instant
// answers that may pass, the last try starts at 120 seconds; with answers that take a
// second each, the last try starts at 115 seconds, since the next would start at 131;
// a final refusal stops the tries at once; and a run request that ends stops them.
func TestTheGatewayTriesForTwoMinutes(t *testing.T) {
	if waits, window := gateway.OpenTries(); !slices.Equal(waits, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second}) || window != 120*time.Second {
		t.Fatalf("the waits %v and the window %v; want [1s 2s 4s 8s 15s] and 2m0s", waits, window)
	}
	seconds := func(s ...int) []time.Duration {
		var out []time.Duration
		for _, n := range s {
			out = append(out, time.Duration(n)*time.Second)
		}
		return out
	}
	unavailable := &accesskey.Refusal{Code: "unavailable", Status: 503, From: accesskey.FromApiary}
	for _, c := range []struct {
		name   string
		took   time.Duration
		answer func(n int) error
		starts []time.Duration
		err    error
	}{
		{"no answer, instant", 0, func(int) error { return unavailable }, seconds(0, 1, 3, 7, 15, 30, 45, 60, 75, 90, 105, 120), unavailable},
		{"no answer, a second a try", time.Second, func(int) error { return unavailable }, seconds(0, 2, 5, 10, 19, 35, 51, 67, 83, 99, 115), unavailable},
		{"503s, then an answer at 105 seconds", 0, func(n int) error {
			if n < 11 {
				return unavailable
			}
			return nil
		}, seconds(0, 1, 3, 7, 15, 30, 45, 60, 75, 90, 105), nil},
		{"a 503, then a final refusal", 0, func(n int) error {
			if n == 1 {
				return unavailable
			}
			return &accesskey.Refusal{Code: "instance_limit", Status: 409, From: accesskey.FromApiary}
		}, seconds(0, 1), &accesskey.Refusal{Code: "instance_limit", Status: 409, From: accesskey.FromApiary}},
		{"a final refusal", 0, func(int) error { return server.ErrNotAccepted }, seconds(0), server.ErrNotAccepted},
	} {
		t.Run(c.name, func(t *testing.T) {
			starts, err := gateway.TriesOnAFakeClock(context.Background(), c.took, c.answer)
			if !slices.Equal(starts, c.starts) {
				t.Errorf("the tries started at %v; want %v", starts, c.starts)
			}
			var ref, want *accesskey.Refusal
			if errors.As(c.err, &want) {
				if !errors.As(err, &ref) || ref.Code != want.Code || ref.Status != want.Status || ref.From != want.From {
					t.Errorf("the result %v; want %v", err, c.err)
				}
			} else if !errors.Is(err, c.err) {
				t.Errorf("the result %v; want %v", err, c.err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	starts, err := gateway.TriesOnAFakeClock(ctx, 0, func(n int) error {
		if n == 3 {
			cancel()
		}
		return unavailable
	})
	if !slices.Equal(starts, seconds(0, 1, 3)) || !errors.Is(err, unavailable) {
		t.Errorf("a run request that ended: the tries started at %v, with %v", starts, err)
	}
}

// TestARefusalBeforeCloseKeepsItsAnswer pins which failed opens Close stopped, so their
// run requests get a 503: a failure the tries would have tried again, after Close
// started, while the session's run request is there. A final refusal keeps its answer
// whenever it came, and a session that went is no stop by Close.
func TestARefusalBeforeCloseKeepsItsAnswer(t *testing.T) {
	live, gone := context.Background(), canceled()
	unavailable := &accesskey.Refusal{Code: "unavailable", Status: 503, From: accesskey.FromApiary}
	final := &accesskey.Refusal{Code: "instance_limit", Status: 409, From: accesskey.FromApiary}
	for _, c := range []struct {
		name           string
		request, opens context.Context
		err            error
		stopped        bool
	}{
		{"a 503 after Close", live, gone, unavailable, true},
		{"a try in flight that Close cut", live, gone, context.Canceled, true},
		{"a final refusal after Close", live, gone, final, false},
		{"a 410 after Close", live, gone, server.ErrNotAccepted, false},
		{"a 503 without Close", live, live, unavailable, false},
		{"a session that went", gone, gone, unavailable, false},
		{"a 503 after Close, with no session's request", nil, gone, unavailable, true},
		{"no failure after Close", live, gone, nil, false},
	} {
		stopped, err := gateway.StoppedByClose(c.request, c.opens, c.err)
		if stopped != c.stopped || errors.Is(err, gateway.ErrClosing) != c.stopped || !errors.Is(err, c.err) {
			t.Errorf("%s: stopped %v with %v; want %v", c.name, stopped, err, c.stopped)
		}
	}
}

// TestCloseStopsTheTriesOfALocalRegistration pins a gateway that closes while a run's
// registration on the local link keeps failing with a 503: Close returns within
// seconds, the run request gets a 503 without a code, no run opens, and the run's
// record is removed.
func TestCloseStopsTheTriesOfALocalRegistration(t *testing.T) {
	ctl := newControl(t)
	cfg := gateway.Config{Server: ctl.server()}
	gateway.SetOpenTries(&cfg, []time.Duration{100 * time.Millisecond}, time.Minute)
	h := start(t, cfg)
	s := script(ctl)
	unavailable := make([]apiaryReply, 1000)
	for i := range unavailable {
		unavailable[i] = coded(503, "unavailable")
	}
	s.then(runPath, unavailable...)
	closed := make(chan time.Duration, 1)
	go func() {
		for len(s.requests(runPath)) < 3 {
			time.Sleep(10 * time.Millisecond)
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		h.g.Close(ctx)
		closed <- time.Since(start)
	}()
	runID := event.NewRunID()
	_, err := h.tryOpen(server.LinkRunRequest{RunID: runID})
	if took := <-closed; took > 3*time.Second {
		t.Errorf("Close took %v; want it within 3s", took)
	}
	var ref *accesskey.Refusal
	var failed *server.StatusError
	if errors.As(err, &ref) || !errors.As(err, &failed) || failed.Status != http.StatusServiceUnavailable {
		t.Errorf("the run request: %v; want a 503 without a code", err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "runs", runID)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the run's record after Close: %v", err)
	}
}

// TestAFinalRefusalAfterCloseStartsKeepsItsAnswer pins a final refusal of the run's
// registration, a 409 run_id_used, whose run request is answered after Close started:
// the session gets the refusal with its code, not a 503, and the run id stays used.
func TestAFinalRefusalAfterCloseStartsKeepsItsAnswer(t *testing.T) {
	ctl := newControl(t)
	cfg := gateway.Config{Server: ctl.server()}
	var h *harness
	gateway.SetAfterOpen(&cfg, func() {
		go h.g.Close(context.Background())
		for !gateway.OpensStopped(h.g) {
			time.Sleep(5 * time.Millisecond)
		}
	})
	h = start(t, cfg)
	s := script(ctl)
	s.then(runPath, coded(409, "run_id_used"))
	runID := event.NewRunID()
	_, err := h.tryOpen(server.LinkRunRequest{RunID: runID})
	var ref *accesskey.Refusal
	if !errors.As(err, &ref) || ref.Code != "run_id_used" || ref.Status != http.StatusConflict || ref.From != accesskey.FromApiary {
		t.Errorf("the run request: %v; want the server's 409 run_id_used", err)
	}
	if !gateway.Used(h.g, runID) {
		t.Error("the run id is free again; want it used")
	}
}

// canceled is a context that ended.
func canceled() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// TestTheSessionWaitsForTheTries pins that a session waits for its run answer longer
// than the tries of the registration or the attach take: the window, the last try's
// time for its answer, and 10 seconds for the rest of the open. The wait does not cover
// a run with credentials whose attach ends late, behind a separate gateway: its reload
// takes up to server.Timeout and its secrets request up to server.SecretsTimeout after
// that, about 170 seconds and the start of its tools. Nor does it cover a run on the
// local link that requests its secrets after a late registration: 160 seconds and the
// start of its tools.
func TestTheSessionWaitsForTheTries(t *testing.T) {
	_, window := gateway.OpenTries()
	if server.OpenWait < window+server.Timeout+10*time.Second {
		t.Errorf("a session waits %v for its run answer; want at least %v", server.OpenWait, window+server.Timeout+10*time.Second)
	}
}

// TestARegistrationIsKeptForARetryOfItsRunID pins the bytes a retry of a run id sends:
// within half the server's window of the time the first registration holds, by the
// wall clock, the same registration but for its time sends the same bytes; other labels
// or another about build new bytes; and past that half window, or before the time it
// holds, a clock set back, the registration is built anew, its own time in it.
func TestARegistrationIsKeptForARetryOfItsRunID(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	reg := func(at time.Time, labels map[string]string, about *server.About) server.Registration {
		return server.Registration{Version: 1, RunID: event.NewRunID(), Labels: labels, About: about, ForagerVersion: "test",
			ContractVersion: server.Revision, IntervalSeconds: 30, Events: []string{"*"}, Time: server.RegistrationTime(at)}
	}
	labels := map[string]string{"repository": "acme/shop"}
	for name, tc := range map[string]struct {
		after  time.Duration
		labels map[string]string
		about  *server.About
		same   bool
	}{
		"the same, at once":             {time.Second, labels, nil, true},
		"the same, within half":         {server.Window/2 - time.Second, labels, nil, true},
		"the same, past half":           {server.Window/2 + time.Second, labels, nil, false},
		"the same, with the clock back": {-time.Second, labels, nil, false},
		"other labels":                  {time.Second, map[string]string{"repository": "acme/other"}, nil, false},
		"another about":                 {time.Second, labels, &server.About{Title: "Fix the build"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			g := &gateway.Gateway{}
			first := reg(t0, labels, nil)
			b1, err := gateway.RegistrationAt(g, first, t0)
			if err != nil {
				t.Fatal(err)
			}
			at := t0.Add(tc.after)
			retry := reg(at, tc.labels, tc.about)
			retry.RunID = first.RunID
			b2, err := gateway.RegistrationAt(g, retry, at)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := retry.Body()
			if tc.same {
				want = b1
			}
			if !bytes.Equal(b2, want) {
				t.Errorf("sent %s, want %s", b2, want)
			}
		})
	}
}
