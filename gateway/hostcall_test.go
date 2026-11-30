package gateway_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/receiver"
	"github.com/qoryai/forager/server"
)

// The tests of this file pin the link's host calls, next-session, pushed-commits, GET
// findings and POST findings: the gateway forwards each body unread to the control plane,
// signed with its access key, and returns the answer unread; and no container reaches
// any. findings_test.go pins what the findings calls alone have.

// hostCalls are the host calls, each its method and its path under a run.
var hostCalls = []string{"POST /next-session", "POST /pushed-commits", "GET /findings", "POST /findings"}

// postLimits are the host calls with a body, and the largest body of each.
var postLimits = map[string]int{"POST /next-session": server.MaxNextSessionRequest, "POST /pushed-commits": server.MaxPushedCommitsRequest, "POST /findings": server.MaxPostFindingsRequest}

// methodPath is the method and the path of a host call of hostCalls.
func methodPath(call string) (method, path string) {
	method, path, _ = strings.Cut(call, " ")
	return method, path
}

// callName is the name of a host call of hostCalls in texts.
func callName(call string) string {
	if strings.HasSuffix(call, " /findings") {
		return strings.ReplaceAll(call, "/", "")
	}
	_, path := methodPath(call)
	return path[1:]
}

// notJSON is a body no schema takes: the gateway reads none, so it arrives as sent.
var notJSON = []byte("not json \x00\xff {\"session\":1}")

// hostCall sends the host call of the run on the local link of the harness, with body
// for a POST, and returns the answer's body and the error.
func hostCall(h *harness, runID, call string, body []byte) ([]byte, error) {
	return hostCallOn(context.Background(), h, runID, call, body)
}

// hostCallOn is hostCall with ctx.
func hostCallOn(ctx context.Context, h *harness, runID, call string, body []byte) ([]byte, error) {
	l := h.linkOf(runID)
	runURL := server.LocalOrigin + "/v1/run-configuration"
	switch call {
	case "POST /next-session":
		return l.NextSession(ctx, runURL, runID, body)
	case "POST /pushed-commits":
		return l.PushedCommits(ctx, runURL, runID, body)
	case "GET /findings":
		return l.Findings(ctx, runURL, runID)
	}
	return l.PostFindings(ctx, runURL, runID, body)
}

// findingsDoc is the fake Qory Apiary's answer to a GET findings request: no JSON, since
// the gateway reads none of it.
var findingsDoc = []byte("{\"findings\":[ not json \x00\xff")

// noContentTo sends a signed 204 with no body for r, as Qory Apiary does for a
// pushed-commits request.
func (f *fakeRunAPI) noContentTo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(server.HeaderSignature, f.c.signer.SignAnswer(accesskey.Answer{Status: http.StatusNoContent, RequestSignature: r.Header.Get(server.HeaderSignature)}))
	w.WriteHeader(http.StatusNoContent)
}

// serveHostCalls makes f return a signed 200 that echoes the body back for a
// next-session and a POST findings request, a signed 204 for a pushed-commits request,
// and a signed 200 of findingsDoc for a GET findings request. An echo longer than 4 KiB
// is left out.
func serveHostCalls(f *fakeRunAPI) {
	f.answers(func(w http.ResponseWriter, r *http.Request, body []byte) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/pushed-commits"):
			f.noContentTo(w, r)
			return
		case r.Method == http.MethodGet:
			f.sign(w, r, http.StatusOK, findingsDoc)
			return
		case len(body) > 4<<10:
			body = nil
		}
		f.sign(w, r, http.StatusOK, append([]byte(`{"next":"end","echo":`), append(slices.Clone(body), '}')...))
	})
}

// refusalWith fails the test unless err is a refusal with the status, the code and
// from.
func refusalWith(t *testing.T, what string, err error, status int, code, from string) *accesskey.Refusal {
	t.Helper()
	var ref *accesskey.Refusal
	if !errors.As(err, &ref) || ref.Status != status || ref.Code != code || ref.From != from {
		t.Errorf("%s: %v (%+v), want %d %s from %s", what, err, ref, status, code, from)
		return nil
	}
	return ref
}

// TestAHostCallForwardsItsBodyUnread pins every host call on the local link: the
// control plane gets a signed request of the call's method to <run.url>/<run_id> and the
// call's path, a POST with the body byte for byte and Content-Type: application/json, a
// GET with neither, and the caller gets the answer byte for byte, a 204's empty body
// among them; a body of exactly the limit passes; and a call while a session is joined
// passes too.
func TestAHostCallForwardsItsBodyUnread(t *testing.T) {
	o := openRunAPIRun(t)
	serveHostCalls(o.f)
	for _, call := range hostCalls {
		method, path := methodPath(call)
		o.f.reset()
		got, err := hostCall(o.h, o.a.RunID, call, notJSON)
		if err != nil {
			t.Fatalf("%s: %v", call, err)
		}
		want := `{"next":"end","echo":` + string(notJSON) + `}`
		sent, contentType := notJSON, "application/json"
		switch call {
		case "POST /pushed-commits":
			want = ""
		case "GET /findings":
			want, sent, contentType = string(findingsDoc), nil, ""
		}
		if string(got) != want {
			t.Errorf("%s: the answer %q, want %q", call, got, want)
		}
		seen := o.f.requests()
		if len(seen) != 1 {
			t.Fatalf("%s: the control plane got %d requests", call, len(seen))
		}
		s := seen[0]
		if s.method != method || s.target != "/v1/runs/"+o.a.RunID+path || !bytes.Equal(s.body, sent) ||
			s.header.Get("Content-Type") != contentType || s.header.Get(server.HeaderSignature) == "" ||
			(s.header.Get(server.HeaderTimestamp) != "") != (method == http.MethodGet) {
			t.Errorf("%s: the control plane got %s %s %q %v", call, s.method, s.target, s.body, s.header)
		}
	}

	o.f.reset()
	for call, limit := range postLimits {
		if _, err := hostCall(o.h, o.a.RunID, call, bytes.Repeat([]byte("a"), limit)); err != nil {
			t.Errorf("%s: a body of the limit: %v", call, err)
		}
	}
	if n := len(o.f.requests()); n != len(postLimits) {
		t.Errorf("the control plane got %d bodies of the limit, want %d", n, len(postLimits))
	}

	o.h.joined(o.a.RunID)
	for _, call := range hostCalls {
		if _, err := hostCall(o.h, o.a.RunID, call, []byte(`{}`)); err != nil {
			t.Errorf("%s during a join: %v", call, err)
		}
	}
}

// TestAHostCallPassesOnTheControlPlanesRefusal pins what the control plane returns
// other than a 2xx: a signed coded refusal passes with its status, code, names, each
// once, and message, from apiary, a 503 among them; an unsigned answer, a signed 410, a
// signed answer with no code, a 200 that is no JSON and a 200 over the answer's limit
// are 502 control_plane_unavailable from the gateway, with one line in its log. The
// text of a signed 410, a 200 that is no JSON and an answer over the limit starts with
// "Check the control plane", and that of the others with "Send the … request again", or
// for POST findings, which a caller does not send again unread, with "Read the findings".
func TestAHostCallPassesOnTheControlPlanesRefusal(t *testing.T) {
	o := openRunAPIRun(t)
	answer := func(a func(w http.ResponseWriter, r *http.Request)) {
		o.f.answers(func(w http.ResponseWriter, r *http.Request, _ []byte) { a(w, r) })
	}
	for _, path := range hostCalls {
		answer(func(w http.ResponseWriter, r *http.Request) {
			o.f.sign(w, r, http.StatusConflict, []byte(`{"error":"run_ended","names":["repositories[0].commit","","repositories[0].commit"],"message":"Start a new run to record pushed commits."}`))
		})
		_, err := hostCall(o.h, o.a.RunID, path, []byte(`{}`))
		if ref := refusalWith(t, path+": a signed 409", err, http.StatusConflict, "run_ended", accesskey.FromApiary); ref != nil {
			if !slices.Equal(ref.Names, []string{"repositories[0].commit"}) || err.Error() != "Start a new run to record pushed commits." {
				t.Errorf("%s: a signed 409: names %q, text %q", path, ref.Names, err)
			}
		}
		answer(func(w http.ResponseWriter, r *http.Request) {
			o.f.sign(w, r, http.StatusServiceUnavailable, []byte(`{"error":"unavailable","message":"Try again."}`))
		})
		_, err = hostCall(o.h, o.a.RunID, path, []byte(`{}`))
		refusalWith(t, path+": a signed 503", err, http.StatusServiceUnavailable, "unavailable", accesskey.FromApiary)
		if _, ok := server.Ended(err); ok {
			t.Errorf("%s: a signed 503 ends the run", path)
		}
		answer(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "7")
			o.f.sign(w, r, http.StatusTooManyRequests, []byte(`{"error":"rate_limited"}`))
		})
		_, err = hostCall(o.h, o.a.RunID, path, []byte(`{}`))
		if ref := refusalWith(t, path+": a signed 429", err, http.StatusTooManyRequests, "rate_limited", accesskey.FromApiary); ref != nil && ref.RetryAfter != 7*time.Second {
			t.Errorf("%s: a signed 429: RetryAfter %v", path, ref.RetryAfter)
		}
	}
	// A refusal whose names and message contain a run key reaches the caller with a
	// phrase in each place, in a body link-refusal.schema.json takes.
	key := runKeyFor(t, o.a.RunID, nil)
	answer(func(w http.ResponseWriter, r *http.Request) {
		o.f.sign(w, r, http.StatusBadRequest, []byte(`{"error":"invalid_request","names":["repositories[0].`+key+`","repositories[1].path"],"message":"Send a commit id: `+key+` is none."}`))
	})
	status, body := rawPost(t, raw(t, o.h.g.LocalLink()), "/v1/run-configuration/"+o.a.RunID+"/pushed-commits", "application/json", "{}")
	validDocument(t, "link-refusal.schema.json", []byte(body))
	if status != http.StatusBadRequest || strings.Contains(body, "qrk_") || !strings.Contains(body, `"names":["(a name that contains a run key)","repositories[1].path"]`) ||
		!strings.Contains(body, `"message":"(a value that contains a run key)"`) || !strings.Contains(body, `"from":"apiary"`) {
		t.Errorf("a refusal with a run key: %d %s", status, body)
	}

	// check is whether the text asks to check the control plane, since the same answer
	// comes back, in place of sending the request again.
	unavailable := map[string]struct {
		send  func(w http.ResponseWriter, r *http.Request)
		check bool
	}{

		"an unsigned 409": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusConflict)
			io.WriteString(w, `{"error":"run_ended"}`)
		}, false},
		"a signed 410": {func(w http.ResponseWriter, r *http.Request) {
			o.f.sign(w, r, http.StatusGone, []byte(`{"error":"run_closed"}`))
		}, true},
		"a signed 500 with no code": {func(w http.ResponseWriter, r *http.Request) {
			o.f.sign(w, r, http.StatusInternalServerError, []byte(`oops`))
		}, false},
		"a 200 that is no JSON": {func(w http.ResponseWriter, r *http.Request) {
			body := []byte("next: end")
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set(server.HeaderSignature, o.f.c.signer.SignAnswer(accesskey.Answer{Status: http.StatusOK, RequestSignature: r.Header.Get(server.HeaderSignature), Body: body}))
			w.Write(body)
		}, true},
		"a 200 over the limit": {func(w http.ResponseWriter, r *http.Request) {
			o.f.sign(w, r, http.StatusOK, bytes.Repeat([]byte(" "), server.MaxNextSessionAnswer+1))
		}, true},
	}
	for _, call := range []string{"POST /next-session", "POST /findings"} {
		name := callName(call)
		for what, u := range unavailable {
			what = call + ": " + what
			answer(u.send)
			_, err := hostCall(o.h, o.a.RunID, call, []byte(`{}`))
			refusalWith(t, what, err, http.StatusBadGateway, "control_plane_unavailable", accesskey.FromGateway)
			if _, ok := server.Ended(err); ok {
				t.Errorf("%s ends the run", what)
			}
			want := "Send the " + name + " request again: "
			switch {
			case u.check:
				want = "Check the control plane: "
			case call == "POST /findings":
				want = "Read the findings before you send the POST findings request again.\n"
			}
			if err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("%s: the text %q, want it to start with %q", what, err, want)
			}
		}
		if n := len(o.h.reportsWith("the " + name + " request got no valid answer")); n != len(unavailable) {
			t.Errorf("%s: %d lines in the gateway's log, want %d", call, n, len(unavailable))
		}
	}
}

// TestAHostCallPassesOnRetryAfter pins the wait of a signed refusal of the control
// plane's, 429 rate_limited and 503 unavailable, from its Retry-After to the caller's
// refusal through the gateway and the link: whole seconds pass, a value over 31 days
// is 31 days, and none, 0, a header sent twice and any other form, an HTTP date
// among them, are no wait. The link refusal with Retry-After: 7 and the one without
// it pass link-refusal.schema.json.
func TestAHostCallPassesOnRetryAfter(t *testing.T) {
	o := openRunAPIRun(t)
	cases := []struct {
		what   string
		values []string
		want   time.Duration
	}{
		{"Retry-After: 7", []string{"7"}, 7 * time.Second},
		{"no Retry-After", nil, 0},
		{"Retry-After: 0", []string{"0"}, 0},
		{"over 31 days", []string{"2678401"}, server.MaxRetryAfter},
		{"past the largest int64", []string{"99999999999999999999"}, server.MaxRetryAfter},
		{"an HTTP date", []string{"Wed, 21 Oct 2026 07:28:00 GMT"}, 0},
		{"a fraction", []string{"7.5"}, 0},
		{"a sign", []string{"+7"}, 0},
		{"a negative", []string{"-7"}, 0},
		{"an empty value", []string{""}, 0},
		{"two headers", []string{"7", "8"}, 0},
	}
	for _, refused := range []struct {
		status int
		code   string
	}{{http.StatusTooManyRequests, "rate_limited"}, {http.StatusServiceUnavailable, "unavailable"}} {
		for _, c := range cases {
			what := fmt.Sprintf("a signed %d with %s", refused.status, c.what)
			o.f.answers(func(w http.ResponseWriter, r *http.Request, _ []byte) {
				for _, v := range c.values {
					w.Header().Add("Retry-After", v)
				}
				o.f.sign(w, r, refused.status, []byte(`{"error":"`+refused.code+`","message":"Send it again."}`))
			})
			_, err := hostCall(o.h, o.a.RunID, "POST /next-session", []byte(`{}`))
			if ref := refusalWith(t, what, err, refused.status, refused.code, accesskey.FromApiary); ref != nil && ref.RetryAfter != c.want {
				t.Errorf("%s: RetryAfter %v, want %v", what, ref.RetryAfter, c.want)
			}
		}
		o.f.answers(func(w http.ResponseWriter, r *http.Request, _ []byte) {
			w.Header().Set("Retry-After", "7")
			o.f.sign(w, r, refused.status, []byte(`{"error":"`+refused.code+`"}`))
		})
		status, body := rawPost(t, raw(t, o.h.g.LocalLink()), "/v1/run-configuration/"+o.a.RunID+"/pushed-commits", "application/json", "{}")
		validDocument(t, "link-refusal.schema.json", []byte(body))
		if status != refused.status || !strings.Contains(body, `"retry_after":7`) {
			t.Errorf("a signed %d with Retry-After: 7 on the link: %d %s", refused.status, status, body)
		}
		o.f.answers(func(w http.ResponseWriter, r *http.Request, _ []byte) {
			o.f.sign(w, r, refused.status, []byte(`{"error":"`+refused.code+`"}`))
		})
		status, body = rawPost(t, raw(t, o.h.g.LocalLink()), "/v1/run-configuration/"+o.a.RunID+"/pushed-commits", "application/json", "{}")
		validDocument(t, "link-refusal.schema.json", []byte(body))
		if status != refused.status || strings.Contains(body, "retry_after") {
			t.Errorf("a signed %d with no Retry-After on the link: %d %s", refused.status, status, body)
		}
	}
}

// TestTheGatewaysRefusalsOfAHostCall pins the refusals the gateway decides, with
// nothing sent to the control plane: a body over the limit is 413 payload_too_large, a
// Content-Type other than application/json 400 invalid_request, a run id of no run
// here 400 invalid_request, a run that ended 410, and a run with no control plane 404
// not_found.
func TestTheGatewaysRefusalsOfAHostCall(t *testing.T) {
	o := openRunAPIRun(t)
	serveHostCalls(o.f)
	for call, limit := range postLimits {
		_, path := methodPath(call)
		// Sent without [server.Link], whose PostFindings sends no body over its limit.
		status, body := rawPost(t, raw(t, o.h.g.LocalLink()), "/v1/run-configuration/"+o.a.RunID+path, server.LinkContentType, strings.Repeat("a", limit+1))
		ref := refusalOf([]byte(body))
		if text, _ := ref["message"].(string); status != http.StatusRequestEntityTooLarge || ref["error"] != "payload_too_large" || ref["from"] != "gateway" || !startsWithAFix.MatchString(text) {
			t.Errorf("%s: over the limit: %d %s", call, status, body)
		}
		status, body = rawPost(t, raw(t, o.h.g.LocalLink()), "/v1/run-configuration/"+o.a.RunID+path, "text/plain", "{}")
		if status != http.StatusBadRequest || !strings.Contains(body, `"error":"invalid_request"`) || !strings.Contains(body, `"from":"gateway"`) ||
			!strings.Contains(body, `"message":"Send the `+callName(call)+` request with Content-Type: application/json: the gateway sent nothing.\nContent-Type: text/plain"`) {
			t.Errorf("%s: text/plain: %d %s", call, status, body)
		}
	}
	for _, call := range hostCalls {
		_, err := hostCall(o.h, event.NewRunID(), call, []byte(`{}`))
		refusalWith(t, call+": a run id of no run", err, http.StatusBadRequest, server.CodeInvalidRequest, accesskey.FromGateway)
	}
	if got := o.f.requests(); len(got) != 0 {
		t.Errorf("the control plane got %+v", got)
	}

	o.h.post(exited(o.a.RunID))
	for _, path := range hostCalls {
		_, err := hostCall(o.h, o.a.RunID, path, []byte(`{}`))
		if _, ok := server.Ended(err); !ok {
			t.Errorf("%s of a run that ended: %v", path, err)
		}
	}
	if got := o.f.requests(); len(got) != 0 {
		t.Errorf("the control plane got %+v", got)
	}

	h := start(t, gateway.Config{})
	a := h.open(server.LinkRunRequest{})
	for _, path := range hostCalls {
		_, err := hostCall(h, a.RunID, path, []byte(`{}`))
		refusalWith(t, path+": no control plane", err, http.StatusNotFound, "not_found", accesskey.FromGateway)
	}
}

// TestAHostCallBehindASeparateGateway pins the host calls on the one address: under
// /qory-link/run-configuration/<run_id>/ with the run key, the bodies forwarded unread,
// the answer signed whole, a 204 with no body among them; a refusal of the control
// plane's passes from apiary, with the retry_after of its Retry-After in the signed
// body; another run's key is 400 run_key_invalid; and a body over the limit 413; the
// control plane gets nothing for either of those refusals of the gateway.
func TestAHostCallBehindASeparateGateway(t *testing.T) {
	c := gatewayControl(t)
	f := runAPIOf(c)
	f.passAttach.Store(true)
	serveHostCalls(f)
	r := startRemote(t, c, gateway.Config{})
	e := r.open(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{})
	f.reset()
	base := "/qory-link/run-configuration/" + e.a.RunID
	if got := r.do(t, e.key, http.MethodPost, base+"/next-session", notJSON); got.status != http.StatusOK || string(got.body) != `{"next":"end","echo":`+string(notJSON)+`}` {
		t.Errorf("next-session: %d %q", got.status, got.body)
	}
	if got := r.do(t, e.key, http.MethodPost, base+"/pushed-commits", notJSON); got.status != http.StatusNoContent || len(got.body) != 0 {
		t.Errorf("pushed-commits: %d %q", got.status, got.body)
	}
	if got := r.do(t, e.key, http.MethodGet, base+"/findings", nil); got.status != http.StatusOK || !bytes.Equal(got.body, findingsDoc) || got.header.Get("Content-Type") != "application/json" {
		t.Errorf("GET findings: %d %q", got.status, got.body)
	}
	if got := r.do(t, e.key, http.MethodPost, base+"/findings", notJSON); got.status != http.StatusOK || string(got.body) != `{"next":"end","echo":`+string(notJSON)+`}` {
		t.Errorf("POST findings: %d %q", got.status, got.body)
	}
	seen := f.requests()
	if len(seen) != 4 || seen[2].method != http.MethodGet || len(seen[2].body) != 0 || seen[3].method != http.MethodPost || !bytes.Equal(seen[3].body, notJSON) ||
		seen[2].target != "/v1/runs/"+e.a.RunID+"/findings" || seen[3].target != seen[2].target || !bytes.Equal(seen[0].body, notJSON) || !bytes.Equal(seen[1].body, notJSON) ||
		seen[0].target != "/v1/runs/"+e.a.RunID+"/next-session" || seen[1].target != "/v1/runs/"+e.a.RunID+"/pushed-commits" {
		t.Errorf("the control plane got %+v", seen)
	}

	f.answers(func(w http.ResponseWriter, r *http.Request, _ []byte) {
		w.Header().Set("Retry-After", "7")
		f.sign(w, r, http.StatusConflict, []byte(`{"error":"not_writable","message":"Record pushed commits only from a run with write access."}`))
	})
	if got := r.do(t, e.key, http.MethodPost, base+"/pushed-commits", []byte(`{}`)); got.status != http.StatusConflict || got.refusal()["error"] != "not_writable" || got.refusal()["from"] != "apiary" || got.refusal()["retry_after"] != 7.0 {
		t.Errorf("a signed 409: %d %s", got.status, got.body)
	}
	// An unsigned answer is a 502 with one line in the gateway's log, which the
	// cleanup of startRemote checks for the run key.
	f.answers(func(w http.ResponseWriter, _ *http.Request, _ []byte) { w.WriteHeader(http.StatusConflict) })
	if got := r.do(t, e.key, http.MethodPost, base+"/next-session", []byte(`{}`)); got.status != http.StatusBadGateway || got.refusal()["error"] != "control_plane_unavailable" {
		t.Errorf("an unsigned 409: %d %s", got.status, got.body)
	}
	if !r.reported("the next-session request got no valid answer") {
		t.Error("no line in the gateway's log for the unsigned 409")
	}

	f.reset()
	other := runKeyFor(t, event.NewRunID(), nil)
	r.mu.Lock()
	r.keys = append(r.keys, other)
	r.mu.Unlock()
	for _, call := range hostCalls {
		method, path := methodPath(call)
		if got := r.do(t, other, method, base+path, []byte(`{}`)); got.status != http.StatusBadRequest || got.refusal()["error"] != "run_key_invalid" {
			t.Errorf("%s with another run's key: %d %s", call, got.status, got.body)
		}
		if method == http.MethodGet {
			continue
		}
		if got := r.do(t, e.key, http.MethodPost, base+path, bytes.Repeat([]byte("a"), postLimits[call]+1)); got.status != http.StatusRequestEntityTooLarge || got.refusal()["error"] != "payload_too_large" {
			t.Errorf("%s over the limit: %d %s", call, got.status, got.body)
		}
	}
	if got := f.requests(); len(got) != 0 {
		t.Errorf("the control plane got %+v", got)
	}
}

// sendTo sends a request of method with a JSON body to u with c.
func sendTo(c *http.Client, method, u string) (*http.Response, error) {
	req, err := http.NewRequest(method, u, strings.NewReader(`{}`))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	// The run's forwarder sets Qory-Session on every request to the run API: 0 is a
	// request of no session.
	req.Header.Set(link.QorySessionHeader, "0")
	return c.Do(req)
}

// enforceNothing is a node policy that allows no host: the proxy refuses every host
// but the run API's.
var enforceNothing = &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{}}}

// TestNoContainerReachesAHostCall pins that a program in a container, whose one way out
// is the run's proxy through the wall's relay, reaches no host call on one
// machine: the run API route returns 404 for every path; the proxy returns 400 for a
// request with no host and 403 for the link's paths at localhost, which the policy does
// not allow; and a connection to the proxy's address with no relay preamble is closed
// with no answer. The control plane gets nothing.
func TestNoContainerReachesAHostCall(t *testing.T) {
	c := newControl(t)
	f := runAPIOf(c)
	o := startRunAPIRun(t, start(t, gateway.Config{Server: c.server(), Policy: enforceNothing}), f)
	serveHostCalls(o.f)
	o.f.reset()
	body := []byte(`{"session":1,"state":"succeeded","reason":null}`)
	head := "Content-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n"
	for _, call := range hostCalls {
		method, path := methodPath(call)
		resp, b, _ := o.send(line(method, o.url(path))+head, body)
		routeError(t, path+" through the run API route", resp, b, http.StatusNotFound, "not_found")

		target := "/v1/run-configuration/" + o.a.RunID + path
		if resp, b, _ = o.send(line(method, target)+head, body); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s with no host through the proxy: %d %s", path, resp.StatusCode, b)
		}
		if resp, b, _ = o.send(line(method, server.LocalOrigin+target)+head, body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s at localhost through the proxy: %d %s", path, resp.StatusCode, b)
		}

		conn, err := net.Dial("tcp", o.h.g.Addr())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, line(method, target)+"Host: localhost\r\n"+head+"\r\n"+string(body))
		if resp, err := http.ReadResponse(bufio.NewReader(conn), nil); err == nil {
			t.Errorf("%s to the proxy's address with no preamble: %d", path, resp.StatusCode)
		}
		conn.Close()
	}
	if got := o.f.requests(); len(got) != 0 {
		t.Errorf("the control plane got %+v", got)
	}
}

// TestNoContainerReachesAHostCallBehindASeparateGateway pins the same behind a
// separate gateway. The run's proxy connections arrive on the one address with the
// relay's preamble and the run key, as the session's forwarder opens them for a
// container, and never reach the link: the run API route returns 404 for every path, a
// request with no host 400, and the link's paths at the one address 403. A link
// request needs the run key as its bearer, which no container has: a bound request
// without it is 400 run_key_invalid (TestEveryRequestCarriesAnAcceptedRunKey), and an
// unbound one an unsigned 404. The control plane gets nothing.
func TestNoContainerReachesAHostCallBehindASeparateGateway(t *testing.T) {
	c := gatewayControl(t)
	f := runAPIOf(c)
	f.passAttach.Store(true)
	serveHostCalls(f)
	r := startRemote(t, c, gateway.Config{Policy: enforceNothing})
	e := r.open(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{})
	f.reset()
	client := r.relay(t, e.key)
	for _, call := range hostCalls {
		method, path := methodPath(call)
		resp, err := sendTo(client, method, link.RunAPIURL(e.a.RunID)+path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		routeError(t, path+" through the run API route", resp, b, http.StatusNotFound, "not_found")

		linkPath := "/qory-link/run-configuration/" + e.a.RunID + path
		for _, u := range []string{"http://gateway.example:8443" + linkPath, "http://" + r.g.Addr() + linkPath} {
			resp, err := sendTo(client, method, u)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s through the proxy: %d %s", u, resp.StatusCode, b)
			}
		}

		bc, err := r.bind(t, gatewayKeys())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(bc, link.RelayLine(e.key)+line(method, linkPath)+"Host: gateway.example:8443\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
		resp, err = http.ReadResponse(bufio.NewReader(bc), nil)
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s with no host through the proxy: %v %v", path, resp, err)
		}
		bc.Close()

		tc := r.dialTLS(t)
		req, _ := http.NewRequest(method, "https://gateway.example:8443"+linkPath, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+e.key)
		req.Header.Set("Content-Type", "application/json")
		req.Write(tc)
		resp, err = http.ReadResponse(bufio.NewReader(tc), req)
		tc.Close()
		if err != nil || resp.StatusCode != http.StatusNotFound || resp.Header.Get(server.HeaderSignature) != "" {
			t.Errorf("%s unbound: %v %v", path, resp, err)
		}
	}
	if got := f.requests(); len(got) != 0 {
		t.Errorf("the control plane got %+v", got)
	}
}

// holdHostCalls makes f hold each request until the request ends, with no answer, and
// returns a channel that gets a value as each request arrives and one that gets a value
// as each ends.
func holdHostCalls(f *fakeRunAPI) (arrived, ended <-chan struct{}) {
	a, e := make(chan struct{}, 8), make(chan struct{}, 8)
	f.answers(func(_ http.ResponseWriter, r *http.Request, _ []byte) {
		a <- struct{}{}
		<-r.Context().Done()
		e <- struct{}{}
	})
	return a, e
}

// within fails the test unless c gets a value within d.
func within(t *testing.T, what string, c <-chan struct{}, d time.Duration) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(d):
		t.Fatalf("%s: not within %s", what, d)
	}
}

// startHostCall sends the host call of the run on the local link of h with ctx, and
// returns a channel that gets its error.
func startHostCall(ctx context.Context, h *harness, runID, call string) <-chan error {
	done := make(chan error, 1)
	go func() {
		_, err := hostCallOn(ctx, h, runID, call, []byte(`{}`))
		done <- err
	}()
	return done
}

// TestAHostCallEndsWithItsCaller pins a caller that hangs up while the control plane
// holds the request: the gateway cancels its request to the control plane at once, and
// writes no line to its log.
func TestAHostCallEndsWithItsCaller(t *testing.T) {
	o := openRunAPIRun(t)
	arrived, ended := holdHostCalls(o.f)
	ctx, cancel := context.WithCancel(context.Background())
	done := startHostCall(ctx, o.h, o.a.RunID, "POST /next-session")
	within(t, "the request at the control plane", arrived, 10*time.Second)
	cancel()
	within(t, "the control plane's request cancelled", ended, 5*time.Second)
	if err := <-done; err == nil {
		t.Error("a call whose caller hung up returned no error")
	}
	// A later call that passes is the barrier: the gateway has written any line of the
	// first one by then.
	serveHostCalls(o.f)
	if _, err := hostCall(o.h, o.a.RunID, "POST /next-session", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if got := o.h.reportsWith("request got no valid answer"); len(got) != 0 {
		t.Errorf("lines in the gateway's log: %q", got)
	}
}

// TestAHostCallOfARunThatEndsMeanwhile pins a run that ends at the gateway while the
// control plane holds its host call: the gateway cancels its request to the control
// plane, the caller gets the run's 410 at once, and the gateway writes no line to its
// log.
func TestAHostCallOfARunThatEndsMeanwhile(t *testing.T) {
	o := openRunAPIRun(t)
	arrived, ended := holdHostCalls(o.f)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := startHostCall(ctx, o.h, o.a.RunID, "POST /pushed-commits")
	within(t, "the request at the control plane", arrived, 10*time.Second)
	o.h.post(exited(o.a.RunID))
	err := <-done
	if end, ok := server.Ended(err); !ok || end.From != accesskey.FromGateway {
		t.Errorf("a call of a run that ended meanwhile: %v (%+v)", err, end)
	}
	within(t, "the control plane's request cancelled", ended, 5*time.Second)
	if got := o.h.reportsWith("request got no valid answer"); len(got) != 0 {
		t.Errorf("lines in the gateway's log: %q", got)
	}
}

// TestAHostCallOfARunClosedPaused pins a run that its session closed paused: the host
// calls get the run's 410 run_closed, and the control plane gets nothing.
func TestAHostCallOfARunClosedPaused(t *testing.T) {
	o := openRunAPIRun(t)
	serveHostCalls(o.f)
	o.f.reset()
	n := o.h.joined(o.a.RunID)
	paused := map[string]any{"state": "paused", "exit_code": 1, "reason": "model_key_limit"}
	if d := o.h.post(sessionStarted(o.a.RunID, n), ev(o.a.RunID, event.SessionExited, map[string]any{"session": n, "state": "paused", "exit_code": 1, "reason": "model_key_limit", "duration_ms": 5})); !d.Accepted() {
		t.Fatalf("the paused session: %+v", d)
	}
	if d := o.h.post(exitedWith(o.a.RunID, paused)); !d.Accepted() {
		t.Fatalf("the paused close: %+v", d)
	}
	for _, path := range hostCalls {
		_, err := hostCall(o.h, o.a.RunID, path, []byte(`{}`))
		if end, ok := server.Ended(err); !ok || end.Code != accesskey.CodeRunClosed || end.From != accesskey.FromGateway {
			t.Errorf("%s of a run closed paused: %v (%+v)", path, err, end)
		}
	}
	if got := o.f.requests(); len(got) != 0 {
		t.Errorf("the control plane got %+v", got)
	}
}

// TestAHostCallHasItsTime pins the time of a host call at the control plane, 60
// seconds: past it, with a shorter time set for the test, the caller gets 502
// control_plane_unavailable with the text to send the request again, the gateway's
// request is cancelled, and the gateway writes one line to its log.
func TestAHostCallHasItsTime(t *testing.T) {
	if server.HostCallTime != time.Minute || gateway.HostCallTimeOf(gateway.Config{}) != time.Minute {
		t.Errorf("the time of a host call is %s, and %s at a gateway; want 1m0s", server.HostCallTime, gateway.HostCallTimeOf(gateway.Config{}))
	}
	c := newControl(t)
	f := runAPIOf(c)
	cfg := gateway.Config{Server: c.server()}
	gateway.SetHostCallTime(&cfg, 300*time.Millisecond)
	o := startRunAPIRun(t, start(t, cfg), f)
	_, ended := holdHostCalls(f)
	begin := time.Now()
	_, err := hostCall(o.h, o.a.RunID, "POST /next-session", []byte(`{}`))
	if took := time.Since(begin); took > 10*time.Second {
		t.Errorf("the call took %s", took)
	}
	refusalWith(t, "a call past its time", err, http.StatusBadGateway, "control_plane_unavailable", accesskey.FromGateway)
	if err == nil || !strings.HasPrefix(err.Error(), "Send the next-session request again: ") {
		t.Errorf("the text %q", err)
	}
	within(t, "the control plane's request cancelled", ended, 5*time.Second)
	if n := len(o.h.reportsWith("the next-session request got no valid answer")); n != 1 {
		t.Errorf("%d lines in the gateway's log, want 1", n)
	}
}

// TestAnAnswerOverTheLimitStopsTheRead pins the read of the control plane's answer to
// a host call: the gateway reads at most one byte over the call's limit, the body of a
// 200 at most the call's answer limit and that of another 2xx at most 64 KiB, and the
// caller gets 502 control_plane_unavailable with the text to check the control plane at
// once, while the control plane holds the rest of the body open. A 201 of more than 64
// KiB to a next-session request is among them.
func TestAnAnswerOverTheLimitStopsTheRead(t *testing.T) {
	o := openRunAPIRun(t)
	for _, c := range []struct {
		path         string
		status, size int
	}{
		{"POST /next-session", http.StatusOK, server.MaxNextSessionAnswer + 1},
		{"POST /next-session", http.StatusCreated, server.MaxRefusal + 1},
		{"POST /pushed-commits", http.StatusOK, server.MaxPushedCommitsAnswer + 1},
		{"GET /findings", http.StatusOK, server.MaxFindingsAnswer + 1},
		{"GET /findings", http.StatusNonAuthoritativeInfo, server.MaxRefusal + 1},
		{"POST /findings", http.StatusOK, server.MaxPostFindingsAnswer + 1},
	} {
		ended := make(chan struct{}, 1)
		o.f.answers(func(w http.ResponseWriter, r *http.Request, _ []byte) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(c.status)
			w.Write(bytes.Repeat([]byte(" "), c.size))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			ended <- struct{}{}
		})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := <-startHostCall(ctx, o.h, o.a.RunID, c.path)
		cancel()
		what := fmt.Sprintf("%s: a %d of %d bytes", c.path, c.status, c.size)
		refusalWith(t, what, err, http.StatusBadGateway, "control_plane_unavailable", accesskey.FromGateway)
		if err == nil || !strings.HasPrefix(err.Error(), "Check the control plane: ") {
			t.Errorf("%s: the text %q", what, err)
		}
		within(t, what+": the control plane's request ended", ended, 5*time.Second)
	}
}

// TestAHostCallWhileTheGatewayStops pins a separate gateway's stop while the control
// plane holds a host call: the run is suspended, and the caller gets a 503 with no body,
// to send the request again to the gateway that starts next.
func TestAHostCallWhileTheGatewayStops(t *testing.T) {
	c := gatewayControl(t)
	f := runAPIOf(c)
	f.passAttach.Store(true)
	r := startRemote(t, c, gateway.Config{})
	e := r.open(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{})
	arrived, _ := holdHostCalls(f)
	got := make(chan answer, 1)
	go func() {
		got <- r.do(t, e.key, http.MethodPost, "/qory-link/run-configuration/"+e.a.RunID+"/next-session", []byte(`{}`))
	}()
	within(t, "the request at the control plane", arrived, 10*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if d, err := r.g.Close(ctx); d.RunClosed {
		t.Fatalf("Close: %+v, %v", d, err)
	}
	if a := <-got; a.status != http.StatusServiceUnavailable || len(a.body) != 0 {
		t.Errorf("the host call while the gateway stopped: %d %s; want a 503 with no body", a.status, a.body)
	}
	if r.reported("request got no valid answer") {
		t.Error("a line in the gateway's log")
	}
}

// TestAHostCallReopensItsRun pins a host call that reaches a separate gateway that
// started again: it reopens the suspended run, with one attach, and reaches the control
// plane.
func TestAHostCallReopensItsRun(t *testing.T) {
	c := gatewayControl(t)
	f := runAPIOf(c)
	f.passAttach.Store(true)
	serveHostCalls(f)
	cfg := gateway.Config{Dir: t.TempDir()}
	before := startRemote(t, c, cfg)
	e := before.open(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{})
	after := before.restart(t, cfg)
	f.reset()
	attaches := len(c.attached())
	if got := after.do(t, e.key, http.MethodPost, "/qory-link/run-configuration/"+e.a.RunID+"/next-session", notJSON); got.status != http.StatusOK || string(got.body) != `{"next":"end","echo":`+string(notJSON)+`}` {
		t.Errorf("the host call that reopens the run: %d %q", got.status, got.body)
	}
	if n := len(c.attached()); n != attaches+1 {
		t.Errorf("%d attaches for the reopen, want 1", n-attaches)
	}
	if seen := f.requests(); len(seen) != 1 || seen[0].target != "/v1/runs/"+e.a.RunID+"/next-session" || !bytes.Equal(seen[0].body, notJSON) {
		t.Errorf("the control plane got %+v", seen)
	}
}

// TestAHostCallBodyCountsNothingWhileItsRunReopens pins that a host call's body that
// reaches a separate gateway that started again counts nothing in the memory budget
// while its run reopens: the gateway reads the body once the reopen ends, and the call
// then reaches the control plane with the whole body.
func TestAHostCallBodyCountsNothingWhileItsRunReopens(t *testing.T) {
	c := gatewayControl(t)
	f := runAPIOf(c)
	f.passAttach.Store(true)
	serveHostCalls(f)
	cfg := gateway.Config{Dir: t.TempDir()}
	gateway.SetOpenTries(&cfg, []time.Duration{50 * time.Millisecond}, time.Minute)
	before := startRemote(t, c, cfg)
	e := before.open(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{})
	c.attachRefusal.Store(&receiver.Refusal{Status: http.StatusServiceUnavailable, Code: "unavailable"})
	after := before.restart(t, cfg)
	f.reset()
	attaches := len(c.attached())
	const size = 3 << 20
	b, err := after.bind(t, gatewayKeys())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	got := make(chan answer, 1)
	go func() {
		got <- b.do(t, e.key, http.MethodPost, "/qory-link/run-configuration/"+e.a.RunID+"/findings", make([]byte, size))
	}()
	eventually(t, "the reopen's tries", func() bool { return len(c.attached()) > attaches+2 })
	for end := time.Now().Add(500 * time.Millisecond); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if used := gateway.UsedRunAPI(after.g); used != 0 {
			t.Fatalf("%d bytes of the body count while the run reopens", used)
		}
	}
	c.attachRefusal.Store(nil)
	select {
	case a := <-got:
		if a.status != http.StatusOK {
			t.Errorf("the POST findings once the run reopened: %d %s", a.status, a.body)
		}
	case <-time.After(time.Minute):
		t.Fatal("no answer once the run reopened")
	}
	if seen := f.requests(); len(seen) != 1 || len(seen[0].body) != size {
		t.Errorf("the control plane got %d requests", len(seen))
	}
	isFree(t, "after the answer", after.g)
}

// TestAHostCallBodyHasItsTimeAfterAReopen pins the time a host call's body has on a
// separate gateway that started again: the time a request has to arrive, here 1 second
// for the test, starts again once the run reopens. A body that waits for a reopen longer
// than that time reaches the control plane whole. A body that comes slower than that
// time closes the connection unanswered, once the gateway waited RefusedWait more for
// the rest of the body that a signed refusal would cover.
func TestAHostCallBodyHasItsTimeAfterAReopen(t *testing.T) {
	const wait = time.Second
	c := gatewayControl(t)
	f := runAPIOf(c)
	f.passAttach.Store(true)
	serveHostCalls(f)
	cfg := gateway.Config{Dir: t.TempDir()}
	gateway.SetOpenTries(&cfg, []time.Duration{50 * time.Millisecond}, time.Minute)
	before := startRemote(t, c, cfg)
	e := before.open(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{})
	gateway.SetEdgeReadWait(&cfg, wait)
	path := "/qory-link/run-configuration/" + e.a.RunID + "/findings"

	c.attachRefusal.Store(&receiver.Refusal{Status: http.StatusServiceUnavailable, Code: "unavailable"})
	after := before.restart(t, cfg)
	f.reset()
	b, err := after.bind(t, gatewayKeys())
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	const size = 3 << 20
	got := make(chan answer, 1)
	go func() { got <- b.do(t, e.key, http.MethodPost, path, make([]byte, size)) }()
	time.Sleep(2 * wait)
	c.attachRefusal.Store(nil)
	select {
	case a := <-got:
		if a.status != http.StatusOK {
			t.Errorf("a body that waited %s for the reopen: %d %s", 2*wait, a.status, a.body)
		}
	case <-time.After(time.Minute):
		t.Fatal("no answer once the run reopened")
	}
	if seen := f.requests(); len(seen) != 1 || len(seen[0].body) != size {
		t.Errorf("the control plane got %d requests", len(seen))
	}

	// A body that comes slower than the time, once the run is open again.
	f.reset()
	conn, err := after.bind(t, gatewayKeys())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: gateway.example:8443\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", path, e.key, size)
	conn.Write(make([]byte, size/2))
	conn.SetReadDeadline(time.Now().Add(wait + gateway.RefusedWait + 10*time.Second))
	if resp, err := http.ReadResponse(bufio.NewReader(conn), nil); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("a body slower than %s: %v, %v; want the connection closed", wait, resp, err)
	}
	if seen := f.requests(); len(seen) != 0 {
		t.Errorf("the control plane got %d requests", len(seen))
	}
	isFree(t, "after the calls", after.g)
}

// TestAHostCallBodyOfARunThatDoesNotReopenCountsNothing pins a host call whose run's
// reopen fails on a separate gateway that started again: the 503 with no body comes
// before the gateway reads the body, which the gateway then reads only to sign the 503
// over it, and which counts nothing.
func TestAHostCallBodyOfARunThatDoesNotReopenCountsNothing(t *testing.T) {
	c := gatewayControl(t)
	f := runAPIOf(c)
	f.passAttach.Store(true)
	serveHostCalls(f)
	cfg := gateway.Config{Dir: t.TempDir()}
	gateway.SetOpenTries(&cfg, []time.Duration{20 * time.Millisecond}, 100*time.Millisecond)
	before := startRemote(t, c, cfg)
	e := before.open(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{})
	c.attachRefusal.Store(&receiver.Refusal{Status: http.StatusServiceUnavailable, Code: "unavailable"})
	after := before.restart(t, cfg)
	f.reset()
	// do checks the answer's signature over the whole body.
	if a := after.do(t, e.key, http.MethodPost, "/qory-link/run-configuration/"+e.a.RunID+"/findings", make([]byte, 3<<20)); a.status != http.StatusServiceUnavailable || len(a.body) != 0 || !a.close {
		t.Errorf("a POST findings whose run does not reopen: %d close=%v %s", a.status, a.close, a.body)
	}
	if seen := f.requests(); len(seen) != 0 {
		t.Errorf("the control plane got %d requests", len(seen))
	}
	isFree(t, "after the 503", after.g)
}

// TestAHostCallAdmitsItsConnection pins admission on the one address: a connection
// whose host call gets a 2xx, a next-session request's 200 or a pushed-commits
// request's 204, is admitted and counts against the bounds no more.
func TestAHostCallAdmitsItsConnection(t *testing.T) {
	c := gatewayControl(t)
	f := runAPIOf(c)
	f.passAttach.Store(true)
	serveHostCalls(f)
	r := startRemote(t, c, gateway.Config{})
	e := r.open(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{})
	pending := func(want int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for gateway.PendingConns(r.g) != want {
			if time.Now().After(deadline) {
				t.Fatalf("%d connections counted; want %d", gateway.PendingConns(r.g), want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	pending(0)
	for call, status := range map[string]int{"POST /next-session": http.StatusOK, "POST /pushed-commits": http.StatusNoContent, "GET /findings": http.StatusOK, "POST /findings": http.StatusOK} {
		method, path := methodPath(call)
		b, err := r.bind(t, gatewayKeys())
		if err != nil {
			t.Fatal(err)
		}
		pending(1)
		var body []byte
		if method == http.MethodPost {
			body = []byte(`{}`)
		}
		if a := b.do(t, e.key, method, "/qory-link/run-configuration/"+e.a.RunID+path, body); a.status != status || a.close {
			t.Errorf("%s: %d close=%v %s", call, a.status, a.close, a.body)
		}
		pending(0)
		b.Close()
	}
}

// ownAddressDoc is a run configuration whose policy allows localhost and 127.0.0.1, the
// host of a test's one address, which no node's policy names: the guard of a walled or
// separate run's proxy refuses both.
const ownAddressDoc = `{"version":1,"security_policy":{"version":1,"egress":{"mode":"enforce","allow":["localhost","127.0.0.1"]}}}`

// allowsOwnAddress fails the test unless the policy the run applied, applied, has an
// enforce mode and allows localhost and 127.0.0.1, so the policy itself refuses neither.
func allowsOwnAddress(t *testing.T, applied json.RawMessage) {
	t.Helper()
	var members struct {
		Mode  string   `json:"mode"`
		Allow []string `json:"allow"`
	}
	if err := json.Unmarshal(applied, &members); err != nil || members.Mode != "enforce" ||
		!slices.Contains(members.Allow, "localhost") || !slices.Contains(members.Allow, "127.0.0.1") {
		t.Fatalf("the applied policy %s does not allow localhost and 127.0.0.1: %v", applied, err)
	}
}

// guardRefused fails the test unless the record of a run has a dev.qory.run.egress of
// host refused by the guard of the machine's addresses, wall:own-address.
func guardRefused(t *testing.T, what string, record func() []recorded, host string) {
	t.Helper()
	eventually(t, what+": the guard's denial in the record", func() bool {
		for _, l := range record() {
			if l.Type == event.RunEgress && l.Data["host"] == host && l.Data["decision"] == "denied" && l.Data["rule"] == "wall:own-address" {
				return true
			}
		}
		return false
	})
}

// TestTheGuardKeepsAHostCallFromAContainer pins that a policy that allows localhost and
// the one address's host opens no host call to a container: the guard of the machine's
// addresses refuses each with 403, walled on one machine and behind a separate gateway,
// and the control plane gets nothing.
func TestTheGuardKeepsAHostCallFromAContainer(t *testing.T) {
	body := []byte(`{"session":1,"state":"succeeded","reason":null}`)
	head := "Content-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n"
	t.Run("one machine", func(t *testing.T) {
		c := newControl(t)
		c.serveDocument(ownAddressDoc, 'a')
		f := runAPIOf(c)
		h := start(t, gateway.Config{Server: c.server()})
		a := h.open(server.LinkRunRequest{Wall: true})
		allowsOwnAddress(t, a.Applied)
		h.post(started(a.RunID, nil), applied(a.RunID, a.Applied))
		o := &runAPIRun{t: t, h: h, f: f, a: a}
		serveHostCalls(f)
		f.reset()
		for _, call := range hostCalls {
			method, path := methodPath(call)
			target := server.LocalOrigin + "/v1/run-configuration/" + a.RunID + path
			if resp, b, _ := o.send(line(method, target)+head, body); resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s at localhost through the proxy: %d %s", path, resp.StatusCode, b)
			}
		}
		guardRefused(t, "localhost", func() []recorded { return h.record(a.RunID) }, "localhost")
		if got := f.requests(); len(got) != 0 {
			t.Errorf("the control plane got %+v", got)
		}
	})
	t.Run("separate gateway", func(t *testing.T) {
		c := gatewayControl(t)
		c.serveDocument(ownAddressDoc, 'a')
		f := runAPIOf(c)
		f.passAttach.Store(true)
		serveHostCalls(f)
		r := startRemote(t, c, gateway.Config{})
		e := r.open(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{})
		allowsOwnAddress(t, e.a.Applied)
		f.reset()
		client := r.relay(t, e.key)
		_, port, _ := net.SplitHostPort(r.g.Addr())
		for _, call := range hostCalls {
			method, path := methodPath(call)
			linkPath := "/qory-link/run-configuration/" + e.a.RunID + path
			for _, u := range []string{"http://127.0.0.1:" + port + linkPath, "http://localhost:" + port + linkPath} {
				resp, err := sendTo(client, method, u)
				if err != nil {
					t.Fatal(err)
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Errorf("%s through the proxy: %d %s", u, resp.StatusCode, b)
				}
			}
		}
		for _, host := range []string{"127.0.0.1", "localhost"} {
			guardRefused(t, host, func() []recorded { return r.record(e.a.RunID) }, host)
		}
		if got := f.requests(); len(got) != 0 {
			t.Errorf("the control plane got %+v", got)
		}
	})
}

// TestNoOtherProxyOfARunReachesAHostCall pins the run's push proxy and stack proxy: a
// host call's path at the run API's host or at localhost through either gets a 403,
// and the control plane gets nothing.
func TestNoOtherProxyOfARunReachesAHostCall(t *testing.T) {
	try := func(t *testing.T, c *http.Client, runID, runAPI string, f *fakeRunAPI) {
		t.Helper()
		for _, call := range hostCalls {
			method, path := methodPath(call)
			for _, u := range []string{runAPI + path, server.LocalOrigin + "/v1/run-configuration/" + runID + path} {
				resp, err := sendTo(c, method, u)
				if err != nil {
					t.Fatal(err)
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Errorf("%s: %d %s", u, resp.StatusCode, b)
				}
			}
		}
		if got := f.requests(); len(got) != 0 {
			t.Errorf("the control plane got %+v", got)
		}
	}
	t.Run("push proxy", func(t *testing.T) {
		o := newPushOrigin(t, pushRunDoc(true))
		a := o.h.open(server.LinkRunRequest{})
		if a.PushProxySecret == "" {
			t.Fatal("the run has no push proxy")
		}
		// The fake run API takes every request of the control from here on, the run's
		// secrets opened.
		f := runAPIOf(o.c)
		serveHostCalls(f)
		try(t, o.client(t, a, a.PushProxySecret), a.RunID, a.RunAPI, f)
	})
	t.Run("stack proxy", func(t *testing.T) {
		c := newControl(t)
		c.serveDocument(harnessGatewayDoc(false), 'a')
		c.mu.Lock()
		c.secrets = map[string]string{"harness-1": "fake-harness-value"}
		c.mu.Unlock()
		h := start(t, gateway.Config{Server: c.server()})
		a := h.open(server.LinkRunRequest{})
		if a.StackProxySecret == "" {
			t.Fatal("the run has no stack proxy")
		}
		f := runAPIOf(c)
		serveHostCalls(f)
		try(t, relay(h.g.Addr(), a.StackProxySecret), a.RunID, a.RunAPI, f)
	})
}
