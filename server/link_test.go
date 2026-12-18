package server_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/internal/linktest"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/server"
)

// A run of the tests and its proxy secret.
const (
	proxySecret   = "proxy-secret-BBBBBBBBBBBBBBBBBBBBBBBB"
	stackSecret   = "stack-secret-CCCCCCCCCCCCCCCCCCCCCCCC"
	pushSecret    = "push-secret-DDDDDDDDDDDDDDDDDDDDDDDDD"
	sessionSecret = "fixture-session-secret-EEEEEEEEEEEEEEE"
	runID         = "0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9d"
	userAgent     = "qory-forager/test"
	runDigest     = "sha256=" + "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	confDigest    = "sha256=" + "c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"
	policyHex     = "0083089af881510432ef44e416ccef8c5e84f33678e1de98411520b97f277c78"
)

// discovery is the local link's discovery the fake gateway answers with.
const discovery = `{"version":1,"events":{"url":"http://localhost/v1/events","types":["*"],"interval_seconds":30},"run":{"url":"http://localhost/v1/run-configuration"},"proxy":{"address":"127.0.0.1:41000"},"later":{"a":1}}`

// runAnswer is a run answer with the members the link adds to the schema's.
var runAnswer = `{"version":1,"run_id":"` + runID + `","policy":{"version":1,"egress":{"mode":"enforce","allow":["api.example"]}},"digest":"` + policyHex + `","variables":{"NODE_ENV":{"value":"test"}},"proxy_secret":"` + proxySecret + `","placeholders":["GIT_TOKEN"],"reserved":["EXAMPLE_SOURCE_KEY","EXAMPLE_OTHER_KEY"],"image":{"name":"base","ref":"registry.example/base@sha256:00","runtime":"sysbox-runc"},"labels":{"forge":"example-forge","repository":"example-namespace/project"},"applied":{"mode":"enforce","allow":["api.example"],"source":"config","digest":"` + policyHex + `"}}`

// reloadAnswer is a reload answer with the members the link adds to the schema's.
const reloadAnswer = `{"version":1,"policy":{"version":1,"egress":{"mode":"observe"}},"digest":"` + policyHex + `","variables":{"NODE_ENV":{"value":"prod"}},"placeholders":[],"reserved":["EXAMPLE_SOURCE_KEY"],"applied":{"mode":"observe","allow":[],"source":"config","digest":"` + policyHex + `"}}`

// newLink is the client of the fake gateway's link, with the digests it hands on.
func newLink(t *testing.T, g *linktest.Gateway) (*server.Link, *[]server.Digests) {
	t.Helper()
	var mu sync.Mutex
	got := &[]server.Digests{}
	k, err := server.NewLocalLink(g.Local(), userAgent, func(d server.Digests) {
		mu.Lock()
		defer mu.Unlock()
		*got = append(*got, d)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Close)
	return k, got
}

// answer writes a status and a body with the digests.
func answer(w http.ResponseWriter, status int, body string) {
	w.Header().Set(server.HeaderConfiguration, confDigest)
	w.Header().Set(server.HeaderRunConfiguration, runDigest)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, body)
}

// TestTheLinkSpeaksTheContractOverTheSocket pins one run's requests on the local
// link: every request carries User-Agent and the contract revision and none of the
// signed requests' headers, the run request carries the run's passes and images, a
// batch its content type, delivery id and the run's id in X-Qory-Run-Id, which neither
// the discovery, the run request nor the reload carries, and every answer's digests
// reach the caller.
func TestTheLinkSpeaksTheContractOverTheSocket(t *testing.T) {
	var mu sync.Mutex
	var problems []string
	var request server.LinkRunRequest
	note := func(f string, a ...any) { mu.Lock(); problems = append(problems, fmt.Sprintf(f, a...)); mu.Unlock() }
	g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "localhost" || r.Header.Get("User-Agent") != userAgent || r.Header.Get(server.HeaderContractVersion) != strconv.Itoa(server.Revision) {
			note("%s %s: host %q, headers %v", r.Method, r.URL, r.Host, r.Header)
		}
		for _, h := range []string{server.HeaderAccessKeyID, server.HeaderInstanceID, server.HeaderInstanceName, server.HeaderSignature, server.HeaderTimestamp, "Authorization"} {
			if r.Header.Get(h) != "" {
				note("%s %s carries %s", r.Method, r.URL, h)
			}
		}
		var wantRun []string
		if r.URL.Path == "/v1/events" {
			wantRun = []string{runID}
		}
		if got := r.Header.Values(server.HeaderRunID); fmt.Sprint(got) != fmt.Sprint(wantRun) {
			note("%s %s: X-Qory-Run-Id %q, want %q", r.Method, r.URL, got, wantRun)
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == server.WellKnown:
			answer(w, 200, discovery)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/run-configuration":
			if r.Header.Get("Content-Type") != server.LinkContentType {
				note("run request content type %q", r.Header.Get("Content-Type"))
			}
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			err := json.Unmarshal(b, &request)
			mu.Unlock()
			if err != nil {
				note("run request %s: %v", b, err)
			}
			answer(w, 200, runAnswer)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/run-configuration/"+runID && r.URL.RawQuery == "":
			answer(w, 200, reloadAnswer)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/run-configuration/"+runID+"/sessions":
			if b, _ := io.ReadAll(r.Body); r.Header.Get("Content-Type") != server.LinkContentType || string(b) != `{"version":1,"passes":["NODE_ENV","HOME"],"model_key":true}` {
				note("join request %q %s", r.Header.Get("Content-Type"), b)
			}
			answer(w, 200, `{"version":1,"session":1}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/events":
			if r.Header.Get("Content-Type") != server.ContentType || r.Header.Get(server.HeaderDelivery) != "d1" || r.Header.Get(server.HeaderRunConfiguration) != runDigest {
				note("batch headers %v", r.Header)
			}
			answer(w, 202, "")
		default:
			note("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(404)
		}
	}))
	k, digests := newLink(t, g)
	ctx := context.Background()
	d, err := k.Discover(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if d.Events.URL != "http://localhost/v1/events" || d.Events.IntervalSeconds != 30 || d.Run.URL != "http://localhost/v1/run-configuration" || d.Proxy == nil || d.Proxy.Address != "127.0.0.1:41000" {
		t.Errorf("discovery %+v", d)
	}
	req := server.LinkRunRequest{RunID: runID, Wall: true, Labels: map[string]string{"forge": "example-forge"}, About: &server.About{Title: "Fix the failing build"},
		Images: &server.LinkImages{Default: "base", Definitions: []server.LinkImage{{Name: "base", Ref: "registry.example/base@sha256:00", Runtime: "sysbox-runc"}}}}
	a, err := k.OpenRun(ctx, d.Run.URL, req)
	if err != nil {
		t.Fatal(err)
	}
	if a.RunID != runID || a.ProxySecret != proxySecret || a.Digest != policyHex || a.Values()["NODE_ENV"] != "test" || len(a.Placeholders) != 1 || len(a.Reserved) != 2 || a.Image == nil || a.Image.Ref != "registry.example/base@sha256:00" || !strings.Contains(string(a.Policy), "api.example") ||
		a.Labels["repository"] != "example-namespace/project" {
		t.Errorf("run answer %+v", a)
	}
	mu.Lock()
	if request.Version != 1 || request.RunID != runID || !request.Wall || request.About == nil || request.Images == nil || request.Images.Default != "base" || len(request.Images.Definitions) != 1 || request.Narrowing != nil {
		t.Errorf("the gateway read the run request %+v", request)
	}
	mu.Unlock()
	re, err := k.Reload(ctx, d.Run.URL, runID)
	if err != nil {
		t.Fatal(err)
	}
	if re.Values()["NODE_ENV"] != "prod" || re.Digest != policyHex || len(re.Reserved) != 1 || re.Placeholders == nil {
		t.Errorf("reload answer %+v", re)
	}
	j, err := k.Join(ctx, d.Run.URL, runID, server.LinkJoinRequest{Passes: []string{"NODE_ENV", "HOME"}, ModelKey: true})
	if err != nil || j.Session != 1 || j.ModelProviderCredentialName != "" {
		t.Errorf("join answer %+v, %v", j, err)
	}
	del, err := k.Deliver(ctx, d.Events.URL, "d1", []byte(`[]`), runDigest)
	if err != nil {
		t.Fatal(err)
	}
	if !del.Accepted() || del.Signed || !del.Link || del.Digests != (server.Digests{Configuration: confDigest, RunConfiguration: runDigest}) {
		t.Errorf("delivery %+v", del)
	}
	if len(*digests) != 4 {
		t.Errorf("%d digests handed on, want 4: %v", len(*digests), *digests)
	}
	for _, dg := range *digests {
		if dg.Configuration != confDigest || dg.RunConfiguration != runDigest {
			t.Errorf("digests %+v", dg)
		}
	}
	if g.Accepted.Load() == 0 {
		t.Error("no connection reached the gateway")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, p := range problems {
		t.Error(p)
	}
}

// TestTheLinkChecksItsPeerBeforeItSendsAnything pins that the session writes nothing to
// a socket whose peer is another user: the error says so, and the peer receives no byte.
func TestTheLinkChecksItsPeerBeforeItSendsAnything(t *testing.T) {
	socket := linktest.SocketPath(t)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	received := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			received <- -1
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		b, _ := io.ReadAll(c)
		received <- len(b)
	}()
	k, err := server.NewLocalLink(link.Local{Socket: socket}, userAgent, nil)
	if err != nil {
		t.Fatal(err)
	}
	server.SetPeerUID(k, os.Getuid()+1)
	_, err = k.Discover(context.Background())
	if !errors.Is(err, server.ErrLinkPeer) || !strings.Contains(err.Error(), "the socket's peer is another user; nothing is sent") {
		t.Fatalf("a peer of another user: %v", err)
	}
	if n := <-received; n != 0 {
		t.Errorf("the peer received %d bytes", n)
	}
}

// TestTheLinkFollowsNoRedirect pins that a 3xx on the link is a status like any other:
// nothing is requested where it points.
func TestTheLinkFollowsNoRedirect(t *testing.T) {
	var elsewhere atomic.Int32
	g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			elsewhere.Add(1)
			answer(w, 200, discovery)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	k, _ := newLink(t, g)
	_, err := k.Discover(context.Background())
	if err == nil || !strings.Contains(err.Error(), "status 307") {
		t.Errorf("a redirect: %v", err)
	}
	if _, err := k.OpenRun(context.Background(), "http://localhost/v1/run-configuration", server.LinkRunRequest{RunID: runID}); err == nil || !strings.Contains(err.Error(), "status 307") {
		t.Errorf("a redirect of the run request: %v", err)
	}
	if elsewhere.Load() != 0 {
		t.Errorf("the redirect was followed %d times", elsewhere.Load())
	}
}

// TestADiscoveryOffTheLinkIsRefused pins that every URL of the local link's discovery
// is http://localhost and a path: another host, scheme, a port, user information, a
// query or no path is refused, as is a proxy address that is not host:port, and a
// discovery the schema refuses.
func TestADiscoveryOffTheLinkIsRefused(t *testing.T) {
	doc := func(events, run, proxy string) string {
		return `{"version":1,"events":{"url":"` + events + `","types":["*"],"interval_seconds":30},"run":{"url":"` + run + `"}` + proxy + `}`
	}
	ok := "http://localhost/v1/x"
	for name, body := range map[string]string{
		"loopback by address":   doc("http://127.0.0.1/v1/events", ok, ""),
		"https":                 doc(ok, "https://localhost/v1/run", ""),
		"a port":                doc("http://localhost:8080/v1/events", ok, ""),
		"user information":      doc(ok, "http://user:pw@localhost/v1/run", ""),
		"a query":               doc("http://localhost/v1/events?x=1", ok, ""),
		"no path":               doc("http://localhost", ok, ""),
		"another host":          doc(ok, "https://gateway.example/v1/run", ""),
		"a proxy with no port":  doc(ok, ok, `,"proxy":{"address":"127.0.0.1"}`),
		"no heartbeat interval": `{"version":1,"events":{"url":"http://localhost/e","types":["*"]},"run":{"url":"http://localhost/r"}}`,
		"a node":                `{"version":1,"node_id":"nd_x","events":{"url":"http://localhost/e","types":["*"],"interval_seconds":30},"run":{"url":"http://localhost/r"}}`,
	} {
		g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, 200, body) }))
		k, _ := newLink(t, g)
		_, err := k.Discover(context.Background())
		var de *server.DocumentError
		if !errors.As(err, &de) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.Contains(err.Error(), "pw@") {
			t.Errorf("%s: the error quotes the URL: %v", name, err)
		}
	}
	k, _ := newLink(t, linktest.Start(t, http.NotFoundHandler()))
	for _, u := range []string{"https://gateway.example/v1/run", "http://127.0.0.1/v1/run"} {
		if _, err := k.OpenRun(context.Background(), u, server.LinkRunRequest{RunID: runID}); err == nil {
			t.Errorf("a run request to %s was sent", u)
		}
		if _, err := k.Reload(context.Background(), u, runID); err == nil {
			t.Errorf("a reload of %s was sent", u)
		}
		if _, err := k.Deliver(context.Background(), u, "d", []byte("[]"), ""); err == nil {
			t.Errorf("a batch to %s was sent", u)
		}
	}
}

// TestTheLinksRefusalsSayWhoRefused pins the coded refusals on the link: the code, the
// status and the names, From apiary when the body says so and the gateway otherwise,
// and a status with no code an error that names it.
func TestTheLinksRefusalsSayWhoRefused(t *testing.T) {
	for _, c := range []struct {
		status           int
		body, code, from string
		names            []string
	}{
		{409, `{"error":"run_id_used"}`, "run_id_used", accesskey.FromGateway, nil},
		{400, `{"error":"invalid_request","names":["narrowing"],"from":"gateway"}`, "invalid_request", accesskey.FromGateway, []string{"narrowing"}},
		{403, `{"error":"policy_refused","names":["egress"],"from":"apiary"}`, "policy_refused", accesskey.FromApiary, []string{"egress"}},
		{401, `{"error":"unauthorized","from":"apiary"}`, "unauthorized", accesskey.FromApiary, nil},
		{409, `{"error":"instance_limit","from":"someone"}`, "instance_limit", accesskey.FromGateway, nil},
	} {
		g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, c.status, c.body) }))
		k, digests := newLink(t, g)
		_, err := k.OpenRun(context.Background(), "http://localhost/v1/run-configuration", server.LinkRunRequest{RunID: runID})
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != c.code || r.Status != c.status || r.From != c.from || fmt.Sprint(r.Names) != fmt.Sprint(c.names) {
			t.Errorf("%d %s: %#v", c.status, c.body, err)
		}
		if _, ended := server.Ended(err); ended {
			t.Errorf("%d %s ends the run", c.status, c.body)
		}
		if len(*digests) != 1 {
			t.Errorf("%d %s: %d digests handed on", c.status, c.body, len(*digests))
		}
	}
	g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	k, _ := newLink(t, g)
	_, err := k.Reload(context.Background(), "http://localhost/v1/run-configuration", runID)
	var r *accesskey.Refusal
	if err == nil || errors.As(err, &r) || !strings.Contains(err.Error(), "status 500") {
		t.Errorf("a 500 with no code: %v", err)
	}
}

// TestA410OnTheLinkEndsTheRun pins the end of a run at the gateway: a 410 on any
// request carries its code, run_closed, stopped, session_lost or batch_refused, and
// run_closed for another code or none, the reserved old codes among them, and who ended it, the gateway; and the state
// and the reason of that end, Forager's own codes among them, when the state is one of
// run.exited's but paused and the reason, if any, a code, else neither, and neither for
// run_closed.
// It hands on no digests; and a batch's 410 ends the run with the same end.
func TestA410OnTheLinkEndsTheRun(t *testing.T) {
	gw := accesskey.FromGateway
	for body, want := range map[string]server.RunEnd{
		`{"error":"run_closed","from":"gateway"}`:                   {Code: "run_closed", From: gw},
		`{"error":"credential_expired","from":"gateway"}`:           {Code: "run_closed", From: gw},
		`{"error":"stopped","from":"gateway"}`:                      {Code: "stopped", From: gw},
		`{"error":"credential_check_unreachable","from":"gateway"}`: {Code: "run_closed", From: gw},
		`{"error":"credential_check_invalid","from":"gateway"}`:     {Code: "run_closed", From: gw},
		`{"error":"session_lost","from":"gateway"}`:                 {Code: "session_lost", From: gw},
		`{"error":"batch_refused","from":"gateway"}`:                {Code: "batch_refused", From: gw},
		`{"error":"something_else"}`:                                {Code: "run_closed", From: gw},
		``:                                                          {Code: "run_closed", From: gw},
		`{"error":"stopped","from":"gateway","state":"failed","reason":"checks_failed"}`:          {Code: "stopped", From: gw, State: "failed", Reason: "checks_failed"},
		`{"error":"stopped","from":"gateway","state":"succeeded"}`:                                {Code: "stopped", From: gw, State: "succeeded"},
		`{"error":"stopped","from":"gateway","state":"cancelled","reason":"stopped"}`:             {Code: "stopped", From: gw, State: "cancelled", Reason: "stopped"},
		`{"error":"session_lost","from":"gateway","state":"failed","reason":"session_lost"}`:      {Code: "session_lost", From: gw, State: "failed", Reason: "session_lost"},
		`{"error":"stopped","from":"gateway","state":"lost","reason":"no_longer_needed"}`:         {Code: "stopped", From: gw},
		`{"error":"stopped","from":"gateway","state":"paused","reason":"model_key_limit"}`:        {Code: "stopped", From: gw},
		`{"error":"stopped","from":"gateway","state":"cancelled","reason":"No longer needed"}`:    {Code: "stopped", From: gw},
		`{"error":"stopped","from":"gateway","state":"cancelled","reason":""}`:                    {Code: "stopped", From: gw},
		`{"error":"stopped","from":"gateway","state":1}`:                                          {Code: "stopped", From: gw},
		`{"error":"stopped","from":"gateway","reason":"no_longer_needed"}`:                        {Code: "stopped", From: gw},
		`{"error":"run_closed","from":"gateway","state":"cancelled","reason":"no_longer_needed"}`: {Code: "run_closed", From: gw},
		`{"error":"something_else","state":"cancelled"}`:                                          {Code: "run_closed", From: gw},
	} {
		g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, http.StatusGone, body) }))
		k, digests := newLink(t, g)
		ctx := context.Background()
		_, err := k.OpenRun(ctx, "http://localhost/v1/run-configuration", server.LinkRunRequest{RunID: runID})
		if e, ok := server.Ended(err); !ok || e != want || from(err) != want.From {
			t.Errorf("run request, %q: %v, %+v, from %q", body, err, e, from(err))
		}
		_, err = k.Reload(ctx, "http://localhost/v1/run-configuration", runID)
		if e, ok := server.Ended(err); !ok || e != want || from(err) != want.From {
			t.Errorf("reload, %q: %v, %+v", body, err, e)
		}
		_, err = k.Discover(ctx)
		if e, ok := server.Ended(err); !ok || e != want {
			t.Errorf("discovery, %q: %v, %+v", body, err, e)
		}
		d, err := k.Deliver(ctx, "http://localhost/v1/events", "d1", []byte("[]"), "")
		if err != nil || !d.Closed() || !d.Stop() || d.Accepted() || d.RunEnd() != want || d.Digests != (server.Digests{}) {
			t.Errorf("batch, %q: %+v %v", body, d, err)
		}
		if body != "" && (d.Refusal == nil || d.Refusal.Status != http.StatusGone || d.Refusal.Code != want.Code) {
			t.Errorf("batch, %q: the refusal %+v", body, d.Refusal)
		}
		if len(*digests) != 0 {
			t.Errorf("%q: %d digests handed on after a 410", body, len(*digests))
		}
	}
}

// TestABatchTheGatewayRefusesEndsTheRun pins a 400 invalid_request to a batch: the
// gateway ended the run, so the batch's answer ends it with batch_refused, from the
// gateway; another refusal of a batch, or a status with no code, is retried.
func TestABatchTheGatewayRefusesEndsTheRun(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		end    string
	}{
		{400, `{"error":"invalid_request","names":["subject"]}`, "batch_refused"},
		{400, `{"error":"something_else"}`, ""},
		{400, ``, ""},
		{503, `{"error":"invalid_request"}`, ""},
		{409, `{"error":"run_id_used"}`, ""},
	} {
		g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, c.status, c.body) }))
		k, _ := newLink(t, g)
		d, err := k.Deliver(context.Background(), "http://localhost/v1/events", "d1", []byte("[]"), "")
		if err != nil || d.End != c.end || d.Closed() != (c.end != "") || d.Stop() != (c.end != "") || d.Accepted() {
			t.Errorf("%d %s: %+v %v", c.status, c.body, d, err)
		}
		if c.end != "" && (d.From != accesskey.FromGateway || d.Digests != (server.Digests{})) {
			t.Errorf("%d %s: %+v", c.status, c.body, d)
		}
		if c.end == "" && d.Digests.RunConfiguration != runDigest {
			t.Errorf("%d %s: the digests of a retried answer are not handed on: %+v", c.status, c.body, d)
		}
	}
}

// TestAnAnswerTheLinkRefusesQuotesNoValue pins that a run answer the schema refuses,
// whose run id is not the request's, or whose added members are malformed, is a
// document error that quotes none of its values, the proxy secret above all.
func TestAnAnswerTheLinkRefusesQuotesNoValue(t *testing.T) {
	bad := "not a secret the schema allows!!" + proxySecret
	for name, body := range map[string]string{
		"a proxy secret the schema refuses": strings.Replace(runAnswer, proxySecret, bad, 1),
		"another run id":                    strings.Replace(runAnswer, runID, "0192f0c1-7d4e-7a2b-8c3d-000000000000", 1),
		"a placeholder that is no name":     strings.Replace(runAnswer, `"placeholders":["GIT_TOKEN"]`, `"placeholders":["GIT TOKEN `+proxySecret+`"]`, 1),
		"an image without a reference":      strings.Replace(runAnswer, `"ref":"registry.example/base@sha256:00"`, `"ref":""`, 1),
		"a member twice":                    strings.Replace(runAnswer, `"version":1,`, `"version":1,"proxy_secret":"`+proxySecret+`",`, 1),
		"a digest without a policy":         strings.Replace(runAnswer, `"policy":{"version":1,"egress":{"mode":"enforce","allow":["api.example"]}},`, "", 1),
		"a label key outside its grammar":   strings.Replace(runAnswer, `"forge":"example-forge"`, `"Forge":"example-forge"`, 1),
	} {
		g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, 200, body) }))
		k, _ := newLink(t, g)
		_, err := k.OpenRun(context.Background(), "http://localhost/v1/run-configuration", server.LinkRunRequest{RunID: runID})
		var de *server.DocumentError
		if !errors.As(err, &de) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if strings.Contains(err.Error(), proxySecret) || strings.Contains(err.Error(), "!!") {
			t.Errorf("%s: the error quotes a value: %v", name, err)
		}
	}
	g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer(w, 200, `{"version":1,"proxy_secret":"`+proxySecret+`"}`)
	}))
	k, _ := newLink(t, g)
	if _, err := k.Reload(context.Background(), "http://localhost/v1/run-configuration", runID); err == nil || strings.Contains(err.Error(), proxySecret) {
		t.Errorf("a reload answer with the proxy secret: %v", err)
	}
	if _, err := k.OpenRun(context.Background(), "http://localhost/v1/run-configuration", server.LinkRunRequest{RunID: runID, Narrowing: &server.LinkNarrowing{}}); err == nil {
		t.Error("a narrowing was sent on the local link")
	}
	if _, err := k.Reload(context.Background(), "http://localhost/v1/run-configuration", "../"+runID); err == nil {
		t.Error("a reload of a run id that is none was sent")
	}
}

// TestARunAnswerHasTheCredentialHostsItCarries pins that the session reads
// credential_hosts into CredentialHosts, each credential's name, hosts and placeholders
// as the gateway sent them, and that an answer without the member, as a gateway that
// does not send it writes, still opens the run with none.
func TestARunAnswerHasTheCredentialHostsItCarries(t *testing.T) {
	with := strings.Replace(runAnswer, `"reserved":`, `"credential_hosts":[{"name":"model","hosts":["api.model.example"],"placeholders":["MODEL_KEY"]},{"name":"git","hosts":["git.example","api.git.example"],"placeholders":[]}],"reserved":`, 1)
	want := []server.LinkCredentialHosts{
		{Name: "model", Hosts: []string{"api.model.example"}, Placeholders: []string{"MODEL_KEY"}},
		{Name: "git", Hosts: []string{"git.example", "api.git.example"}, Placeholders: []string{}},
	}
	for name, c := range map[string]struct {
		body string
		want []server.LinkCredentialHosts
	}{
		"with credential_hosts":    {with, want},
		"without credential_hosts": {runAnswer, nil},
	} {
		g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, 200, c.body) }))
		k, _ := newLink(t, g)
		a, err := k.OpenRun(context.Background(), "http://localhost/v1/run-configuration", server.LinkRunRequest{RunID: runID})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !reflect.DeepEqual(a.CredentialHosts, c.want) {
			t.Errorf("%s: credential hosts %+v, want %+v", name, a.CredentialHosts, c.want)
		}
	}
}

// TestARunAnswerHasTheResumeItCarries pins that the session reads resume into Resume,
// the paused run's id, the runtime's session id and the transcript's path; that an
// answer without it has none; and that a resume that fails the schema, here with no
// session_id, fails the run answer.
func TestARunAnswerHasTheResumeItCarries(t *testing.T) {
	resume := `"resume":{"run_id":"0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9e","session_id":"s-1","path":"~/.claude/projects/-workspace/s-1.jsonl"},"reserved":`
	for name, c := range map[string]struct {
		body string
		want *server.LinkResume
		fail bool
	}{
		"with resume":        {strings.Replace(runAnswer, `"reserved":`, resume, 1), &server.LinkResume{RunID: "0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9e", SessionID: "s-1", Path: "~/.claude/projects/-workspace/s-1.jsonl"}, false},
		"without resume":     {runAnswer, nil, false},
		"with no session_id": {strings.Replace(runAnswer, `"reserved":`, `"resume":{"run_id":"0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9e","path":"~/a"},"reserved":`, 1), nil, true},
	} {
		g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, 200, c.body) }))
		k, _ := newLink(t, g)
		a, err := k.OpenRun(context.Background(), "http://localhost/v1/run-configuration", server.LinkRunRequest{RunID: runID})
		if (err != nil) != c.fail {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err == nil && !reflect.DeepEqual(a.Resume, c.want) {
			t.Errorf("%s: resume %+v, want %+v", name, a.Resume, c.want)
		}
	}
}

// TestARunAnswerHasTheSessionSecretsItCarries pins that the session reads
// session_secrets into SessionSecrets, a value with CR and LF and one of 16384 bytes as
// the gateway sent them; that an answer without it has none; and that a value of 16385
// bytes, a NUL and an empty value fail the run answer, with an error that has the
// name and not the value.
func TestARunAnswerHasTheSessionSecretsItCarries(t *testing.T) {
	member := func(value string) string {
		return `"session_secrets":{"SIGNING_KEY":{"value":"` + value + `"}},"reserved":`
	}
	pem := `-----BEGIN FIXTURE KEY-----\r\nnot-a-real-key\n-----END FIXTURE KEY-----`
	for name, c := range map[string]struct {
		body string
		want string
		fail bool
	}{
		"with line breaks": {strings.Replace(runAnswer, `"reserved":`, member(pem), 1), "-----BEGIN FIXTURE KEY-----\r\nnot-a-real-key\n-----END FIXTURE KEY-----", false},
		"16384 bytes":      {strings.Replace(runAnswer, `"reserved":`, member(strings.Repeat("é", 8192)), 1), strings.Repeat("é", 8192), false},
		"without":          {runAnswer, "", false},
		"16385 bytes":      {strings.Replace(runAnswer, `"reserved":`, member(strings.Repeat("é", 8192)+"x"), 1), "", true},
		"a NUL":            {strings.Replace(runAnswer, `"reserved":`, member(`x\u0000`), 1), "", true},
		"empty":            {strings.Replace(runAnswer, `"reserved":`, member(""), 1), "", true},
	} {
		g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { answer(w, 200, c.body) }))
		k, _ := newLink(t, g)
		a, err := k.OpenRun(context.Background(), "http://localhost/v1/run-configuration", server.LinkRunRequest{RunID: runID})
		if (err != nil) != c.fail {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if err != nil {
			if !strings.Contains(err.Error(), "SIGNING_KEY") || strings.Contains(err.Error(), "éé") {
				t.Errorf("%s: the error %v has no name, or a value", name, err)
			}
			continue
		}
		if got := a.SessionValues()["SIGNING_KEY"]; got != c.want {
			t.Errorf("%s: the value %q, want %q", name, got, c.want)
		}
	}
}

// TestTheLinkReadsATranscript pins the transcript request on the local link: a GET of
// <run.url>/<run_id>/transcript whose 200 is the transcript's bytes; a 404, as the
// gateway returns for a run that continues no paused run, is an error with its status; a
// 410 is the end of the run; and a transcript longer than the most the caller reads is
// an error.
func TestTheLinkReadsATranscript(t *testing.T) {
	var got []string
	mode := "200"
	g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		switch mode {
		case "404":
			answer(w, 404, `{"error":"not_found","from":"gateway","message":"no transcript"}`)
		case "410":
			answer(w, 410, `{"error":"run_closed","from":"gateway"}`)
		default:
			answer(w, 200, "{\"a\":1}\n")
		}
	}))
	k, _ := newLink(t, g)
	ctx := context.Background()
	runURL := "http://localhost/v1/run-configuration"
	b, err := k.Transcript(ctx, runURL, runID, 8)
	if err != nil || string(b) != "{\"a\":1}\n" {
		t.Errorf("the transcript %q, %v", b, err)
	}
	if want := "GET /v1/run-configuration/" + runID + "/transcript"; len(got) != 1 || got[0] != want {
		t.Errorf("requests %v, want %q", got, want)
	}
	if _, err := k.Transcript(ctx, runURL, runID, 7); err == nil || !strings.Contains(err.Error(), "longer than 7 bytes") {
		t.Errorf("a transcript over the most: %v", err)
	}
	for c, check := range map[string]func(error) bool{
		"404": func(err error) bool {
			var se *server.StatusError
			return errors.As(err, &se) && se.Status == 404
		},
		"410": func(err error) bool { _, ok := server.Ended(err); return ok },
	} {
		mode = c
		if _, err := k.Transcript(ctx, runURL, runID, 8); !check(err) {
			t.Errorf("%s: %v", c, err)
		}
	}
	if _, err := k.Transcript(ctx, runURL, "R", 8); err == nil {
		t.Error("a run id of another form")
	}
}

// TestTheLinkSendsABuildJoinAndASwitch pins the build join and the switch_image request
// on the link: a build join carries build and reads an answer with build and no session
// number, an answer whose build is not the request's is refused, and a switch posts the
// reference to <run.url>/<run_id>/image and returns the image and the credential hosts
// of the answer, or the gateway's coded refusal.
func TestTheLinkSendsABuildJoinAndASwitch(t *testing.T) {
	const ref = "registry.example/build/app@sha256:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	var got []string
	joinAnswer := `{"version":1,"build":true}`
	switchAnswer := `{"version":1,"image":{"ref":"` + ref + `","runtime":"sysbox-runc","reference":true},` +
		`"credential_hosts":[{"name":"registry","hosts":["registry.example"],"placeholders":[]}]}`
	switchStatus := 200
	g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+string(b))
		if strings.HasSuffix(r.URL.Path, "/sessions") {
			answer(w, 200, joinAnswer)
			return
		}
		answer(w, switchStatus, switchAnswer)
	}))
	k, _ := newLink(t, g)
	ctx := context.Background()
	runURL := "http://localhost/v1/run-configuration"
	a, err := k.Join(ctx, runURL, runID, server.LinkJoinRequest{Passes: []string{"HOME"}, Build: true})
	if err != nil || !a.Build || a.Session != 0 {
		t.Fatalf("the build join: %+v, %v", a, err)
	}
	if want := `POST /v1/run-configuration/` + runID + `/sessions {"version":1,"passes":["HOME"],"model_key":false,"build":true}`; got[0] != want {
		t.Errorf("the build join request %q, want %q", got[0], want)
	}
	if _, err := k.Join(ctx, runURL, runID, server.LinkJoinRequest{Passes: []string{"HOME"}, ModelKey: true}); err == nil || !strings.Contains(err.Error(), "its build is not the request's") {
		t.Errorf("an answer with build to a join without it: %v", err)
	}
	joinAnswer = `{"version":1,"session":1}`
	if _, err := k.Join(ctx, runURL, runID, server.LinkJoinRequest{Passes: []string{"HOME"}, Build: true}); err == nil {
		t.Error("an answer with a session number to a build join passed")
	}
	sw, err := k.SwitchImage(ctx, runURL, runID, ref)
	if err != nil {
		t.Fatal(err)
	}
	if img := sw.Image; img.Ref != ref || img.Runtime != "sysbox-runc" || !img.Reference || img.Docker {
		t.Errorf("the switch's image %+v", img)
	}
	if want := []server.LinkCredentialHosts{{Name: "registry", Hosts: []string{"registry.example"}, Placeholders: []string{}}}; !reflect.DeepEqual(sw.CredentialHosts, want) {
		t.Errorf("the switch's credential hosts %+v, want %+v", sw.CredentialHosts, want)
	}
	if want := `POST /v1/run-configuration/` + runID + `/image {"version":1,"ref":"` + ref + `"}`; got[len(got)-1] != want {
		t.Errorf("the switch request %q, want %q", got[len(got)-1], want)
	}
	switchStatus, switchAnswer = 409, `{"error":"image_switched","from":"gateway","message":"the run switched its image already"}`
	var ref409 *accesskey.Refusal
	if _, err := k.SwitchImage(ctx, runURL, runID, ref); !errors.As(err, &ref409) || ref409.Code != "image_switched" || ref409.Status != 409 {
		t.Errorf("a refused switch: %v", err)
	}
	if _, err := k.SwitchImage(ctx, runURL, "R", ref); err == nil {
		t.Error("a run id of another form")
	}
}

// TestTheRunAnswerNeverShowsItsProxySecret pins that a run answer prints and logs
// without its proxy secret, its stack proxy secret, its push proxy secret and its
// session secrets' values under every verb, with the session secrets' names, and that a
// link prints by the place it speaks to.
func TestTheRunAnswerNeverShowsItsProxySecret(t *testing.T) {
	if _, err := server.NewLocalLink(link.Local{}, userAgent, nil); err == nil {
		t.Error("a local link with no socket")
	}
	g := linktest.Start(t, http.NotFoundHandler())
	k, _ := server.NewLocalLink(g.Local(), userAgent, nil)
	var out bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&out, nil))
	a := server.LinkRunAnswer{RunID: runID, ProxySecret: proxySecret, StackProxySecret: stackSecret, PushProxySecret: pushSecret,
		SessionSecrets: map[string]server.Variable{"SIGNING_KEY": {Value: sessionSecret}}}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		fmt.Fprintf(&out, verb+"\n", a)
		fmt.Fprintf(&out, verb+"\n", &a)
		fmt.Fprintf(&out, verb+"\n", k)
		fmt.Fprintf(&out, verb+"\n", *k)
	}
	log.Info("answer", "answer", a, "link", k)
	if strings.Contains(out.String(), proxySecret) || strings.Contains(out.String(), stackSecret) || strings.Contains(out.String(), pushSecret) ||
		strings.Contains(out.String(), "fixture-session") {
		t.Errorf("a secret is shown:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "SIGNING_KEY") {
		t.Errorf("the session secret's name is not shown:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "[redacted]") || !strings.Contains(out.String(), "server.LinkRunAnswer{") || !strings.Contains(out.String(), "server.Link{the gateway's local link "+g.Socket+"}") {
		t.Errorf("the run answer is not shown redacted, or the link not by its socket:\n%s", out.String())
	}
}

// TestTheRunAnswerNeverWritesItsProxySecretAsJSON pins that a run answer writes its
// proxy secret, its stack proxy secret, its push proxy secret and its session secrets'
// values redacted under encoding/json, nested in a value log/slog's JSONHandler logs as
// well, and that a run answer read from the wire keeps them.
func TestTheRunAnswerNeverWritesItsProxySecretAsJSON(t *testing.T) {
	a := server.LinkRunAnswer{Version: 1, RunID: runID, ProxySecret: proxySecret, StackProxySecret: stackSecret, PushProxySecret: pushSecret,
		SessionSecrets: map[string]server.Variable{"SIGNING_KEY": {Value: sessionSecret}}}
	var out bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&out, nil))
	log.Info("nested", "both", struct {
		A server.LinkRunAnswer
		B *server.LinkRunAnswer
	}{a, &a})
	if strings.Contains(out.String(), proxySecret) || strings.Contains(out.String(), stackSecret) || strings.Contains(out.String(), pushSecret) ||
		strings.Contains(out.String(), "fixture-session") || !strings.Contains(out.String(), `"session_secrets":{"SIGNING_KEY":{"value":"[redacted]"}}`) ||
		!strings.Contains(out.String(), `"proxy_secret":"[redacted]"`) || !strings.Contains(out.String(), `"stack_proxy_secret":"[redacted]"`) ||
		!strings.Contains(out.String(), `"push_proxy_secret":"[redacted]"`) {
		t.Errorf("the nested log: %s", out.String())
	}
	b, err := json.Marshal(a)
	if err != nil || string(b) != `{"version":1,"run_id":"`+runID+`","session_secrets":{"SIGNING_KEY":{"value":"[redacted]"}},"proxy_secret":"[redacted]","stack_proxy_secret":"[redacted]","push_proxy_secret":"[redacted]"}` {
		t.Errorf("json.Marshal of the run answer: %s, %v", b, err)
	}
	var back server.LinkRunAnswer
	withStack := strings.Replace(runAnswer, `"proxy_secret":`, `"session_secrets":{"SIGNING_KEY":{"value":"`+sessionSecret+`"}},"stack_proxy_secret":"`+stackSecret+`","push_proxy_secret":"`+pushSecret+`","proxy_secret":`, 1)
	if err := json.Unmarshal([]byte(withStack), &back); err != nil || back.ProxySecret != proxySecret || back.StackProxySecret != stackSecret || back.PushProxySecret != pushSecret ||
		back.SessionValues()["SIGNING_KEY"] != sessionSecret {
		t.Errorf("the run answer read back: %v", err)
	}
}

// TestALinkInMemoryNeverDialsItsSocket pins the client of a gateway in this process: each
// connection is the Local's way in memory, it carries HTTP from its first byte, as
// over the socket, and the socket's path is never dialled, whatever listens there. A
// Local that has that way needs no socket.
func TestALinkInMemoryNeverDialsItsSocket(t *testing.T) {
	socket := linktest.SocketPath(t)
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dialled := make(chan struct{}, 1)
	go func() {
		if c, err := ln.Accept(); err == nil {
			dialled <- struct{}{}
			c.Close()
		}
	}()
	firsts := make(chan string, 4)
	dial := func(context.Context) (net.Conn, error) {
		client, gateway := net.Pipe()
		go func() {
			defer gateway.Close()
			gateway.SetReadDeadline(time.Now().Add(5 * time.Second))
			line, _ := bufio.NewReader(gateway).ReadString('\n')
			firsts <- line
		}()
		return client, nil
	}
	for _, l := range []link.Local{
		link.Local{Socket: socket}.InMemory(dial),
		link.Local{}.InMemory(dial),
	} {
		k, err := server.NewLocalLink(l, userAgent, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = k.Discover(context.Background()); err == nil {
			t.Error("a gateway in memory that answers nothing answered")
		}
		if first := <-firsts; first != "GET /.well-known/qory-configuration HTTP/1.1\r\n" {
			t.Errorf("the connection in memory opened with %q", first)
		}
		k.Close()
	}
	select {
	case <-dialled:
		t.Error("the socket's path was dialled")
	case <-time.After(100 * time.Millisecond):
	}
}

// TestABatchNamesItsRunOnceItOpened pins X-Qory-Run-Id on the local link: a batch
// before the run opened names no run, and every one after names the run the run answer
// echoed, once.
func TestABatchNamesItsRunOnceItOpened(t *testing.T) {
	var mu sync.Mutex
	var got []string
	g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/run-configuration":
			answer(w, 200, runAnswer)
		default:
			mu.Lock()
			got = append(got, strings.Join(r.Header.Values(server.HeaderRunID), ","))
			mu.Unlock()
			answer(w, 202, "")
		}
	}))
	k, _ := newLink(t, g)
	ctx := context.Background()
	if _, err := k.Deliver(ctx, "http://localhost/v1/events", "d1", []byte(`[]`), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := k.OpenRun(ctx, "http://localhost/v1/run-configuration", server.LinkRunRequest{RunID: runID}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"d2", "d3"} {
		if _, err := k.Deliver(ctx, "http://localhost/v1/events", id, []byte(`[]`), ""); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"", runID, runID}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the batches named %q, want %q", got, want)
	}
}

// TestTheRunRequestWaitsForTheGatewaysTries pins how long the link waits for an
// answer: OpenWait, 140 seconds, for the run request, while the gateway tries Qory
// Apiary, and Timeout for every other request, on the local link and behind a separate
// gateway. With test waits of 100 milliseconds and 5 seconds, a run answer after 300
// milliseconds arrives, and every other request of the link that reaches the gateway,
// the discovery, the reload, the join request, the transcript request and a batch, gets
// no answer.
func TestTheRunRequestWaitsForTheGatewaysTries(t *testing.T) {
	if server.OpenWait != 140*time.Second {
		t.Errorf("OpenWait %v; want 2m20s", server.OpenWait)
	}
	f := linktest.StartRemoteFake(t)
	remote := remoteLink(t, f, f.RunKey(t, remoteRunID))
	slow := 300 * time.Millisecond
	var mu sync.Mutex
	seen := map[string]bool{}
	g := linktest.Start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Method+" "+r.URL.Path] = true
		mu.Unlock()
		time.Sleep(slow)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/run-configuration":
			answer(w, 200, runAnswer)
		default:
			answer(w, 200, reloadAnswer)
		}
	}))
	local, _ := newLink(t, g)
	for name, k := range map[string]*server.Link{"local": local, "remote": remote} {
		if each, open := server.LinkWaits(k); each != server.Timeout || open != server.OpenWait {
			t.Errorf("%s: the link waits %v for an answer and %v for the run answer; want %v and %v", name, each, open, server.Timeout, server.OpenWait)
		}
	}
	server.SetLinkWaits(local, 100*time.Millisecond, 5*time.Second)
	ctx := context.Background()
	const runURL = "http://localhost/v1/run-configuration"
	if _, err := local.OpenRun(ctx, runURL, server.LinkRunRequest{RunID: runID}); err != nil {
		t.Errorf("a run answer after %v: %v", slow, err)
	}
	for _, c := range []struct {
		name, request string
		send          func() error
	}{
		{"the discovery", "GET " + server.WellKnown, func() error { _, err := local.Discover(ctx); return err }},
		{"the reload", "GET /v1/run-configuration/" + runID, func() error { _, err := local.Reload(ctx, runURL, runID); return err }},
		{"the join request", "POST /v1/run-configuration/" + runID + "/sessions", func() error {
			_, err := local.Join(ctx, runURL, runID, server.LinkJoinRequest{})
			return err
		}},
		{"the transcript request", "GET /v1/run-configuration/" + runID + "/transcript", func() error {
			_, err := local.Transcript(ctx, runURL, runID, 1<<10)
			return err
		}},
		{"a batch", "POST /v1/events", func() error {
			_, err := local.Deliver(ctx, "http://localhost/v1/events", "d1", []byte("[]"), "")
			return err
		}},
	} {
		if err := c.send(); err == nil {
			t.Errorf("%s: an answer after %v arrived; want no answer within 100ms", c.name, slow)
		}
		mu.Lock()
		reached := seen[c.request]
		mu.Unlock()
		if !reached {
			t.Errorf("%s: %s did not reach the gateway", c.name, c.request)
		}
	}
}
