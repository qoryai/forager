package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
)

// TestStartRefusesWhatItDoesNotServe pins the checks before anything starts: a
// certificate with no address, a heartbeat the discovery cannot announce, no place for
// the records, a policy the schema refuses, the path rules a ceiling puts beside it
// included.
func TestStartRefusesWhatItDoesNotServe(t *testing.T) {
	dir := t.TempDir()
	for name, cfg := range map[string]gateway.Config{
		"a certificate":                        {Dir: dir, TLS: &gateway.TLS{}},
		"a heartbeat of a part":                {Dir: dir, Heartbeat: 1500 * time.Millisecond},
		"a heartbeat over the bound":           {Dir: dir, Heartbeat: 301 * time.Second},
		"no directory":                         {},
		"a policy the schema refuses":          {Dir: dir, Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "everything"}}},
		"a policy entry outside the host form": {Dir: dir, Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "observe", Deny: []string{"127.1"}}}},
		"a ceiling's paths the schema refuses": {Dir: dir, Policy: (&gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.example"}}}).Under(
			&gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "observe", Paths: map[string][]string{"api.example.": {"/v1/*"}}}})},
		"a ceiling's paths key outside the host form": {Dir: dir, Policy: (&gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.example"}}}).Under(
			&gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "observe", Paths: map[string][]string{"127.1": {"/v1/*"}}}})},
	} {
		if g, err := gateway.Start(context.Background(), cfg); err == nil {
			g.Close(context.Background())
			t.Errorf("%s: started", name)
		}
	}
}

// TestTheLocalLink pins the link: a private directory and a socket of the user's
// alone, the discovery on it, and a connection of the user's answered as it speaks
// HTTP from its first byte, with no preamble.
func TestTheLocalLink(t *testing.T) {
	h := start(t, gateway.Config{Heartbeat: 5 * time.Second})
	l := h.g.LocalLink()
	dir := filepath.Dir(l.Socket)
	if !strings.HasPrefix(filepath.Base(dir), link.LinkDirPrefix) || filepath.Base(l.Socket) != link.LinkSocketName {
		t.Errorf("socket %s", l.Socket)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != link.LinkDirMode {
		t.Errorf("the link's directory: %v %v", fi.Mode(), err)
	}
	if fi, err := os.Lstat(l.Socket); err != nil || fi.Mode().Perm() != link.LinkSocketMode {
		t.Errorf("the socket: %v %v", fi.Mode(), err)
	}
	if l.Proxy != h.g.Addr() || !slices.Contains(l.Files, link.File{Path: dir, What: "the gateway's link directory", Kept: true}) || !slices.Contains(l.Files, link.File{Path: h.dir, What: "the gateway's directory", Kept: true}) {
		t.Errorf("local %+v", l)
	}
	d, err := h.link.Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d.Events.URL != "http://localhost/v1/events" || !slices.Equal(d.Events.Types, []string{"*"}) || d.Events.IntervalSeconds != 5 ||
		d.Run.URL != "http://localhost/v1/run-configuration" || d.Proxy == nil || d.Proxy.Address != h.g.Addr() {
		t.Errorf("discovery %+v", d)
	}
	resp, err := raw(t, l).Get(server.LocalOrigin + server.WellKnown)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("plain HTTP on the socket: %d", resp.StatusCode)
	}
	h.close()
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the link's directory after Close: %v", err)
	}
}

// TestTheLinkRefusesAnotherUsersPeer pins the link's first check: a peer that is not
// the gateway's user, by the uid the kernel recorded, is closed unanswered before
// anything of it is read.
func TestTheLinkRefusesAnotherUsersPeer(t *testing.T) {
	cfg := gateway.Config{}
	gateway.SetLinkUID(&cfg, os.Getuid()+1)
	h := start(t, cfg)
	l := h.g.LocalLink()
	closedUnanswered(t, l.Socket, "another user's peer", "GET /.well-known/qory-configuration HTTP/1.1\r\nHost: localhost\r\n\r\n")
	bySocket, err := server.NewLocalLink(link.Local{Socket: l.Socket}, accesskey.UserAgent("test"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bySocket.Close()
	if _, err := bySocket.Discover(context.Background()); err == nil {
		t.Error("the session's client of another user was answered")
	}
	// In memory the peer is this process: the uid is not the socket's to tell.
	if _, err := h.link.Discover(context.Background()); err != nil {
		t.Errorf("the session in this process: %v", err)
	}
}

// TestASessionInThisProcessReachesTheGatewayInMemory pins the way to the gateway on one
// machine: the client a session makes of g.LocalLink() reaches the gateway in memory,
// with the same HTTP/1.1, and never by the socket's path. With the socket
// gone, or another listener at its path, the session's runs go on, and that listener
// receives no byte; a client of the socket alone reaches the gateway at its socket.
func TestASessionInThisProcessReachesTheGatewayInMemory(t *testing.T) {
	h := start(t, gateway.Config{})
	l := h.g.LocalLink()
	if !l.IsInMemory() {
		t.Fatal("the gateway's Local has no way in memory")
	}
	bySocket, err := server.NewLocalLink(link.Local{Socket: l.Socket}, accesskey.UserAgent("test"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer bySocket.Close()
	if _, err := bySocket.Discover(context.Background()); err != nil {
		t.Fatalf("a client of the socket: %v", err)
	}
	a := h.open(server.LinkRunRequest{})
	if err := os.Remove(l.Socket); err != nil {
		t.Fatal(err)
	}
	// A fresh client of the same Local, so no connection made before is reused.
	fresh, err := server.NewLocalLink(l, accesskey.UserAgent("test"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if _, err := fresh.Discover(context.Background()); err != nil {
		t.Fatalf("with the socket gone: %v", err)
	}
	stranger, err := net.Listen("unix", l.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	received := make(chan int, 16)
	go func() {
		for {
			c, err := stranger.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(2 * time.Second))
				b, _ := io.ReadAll(c)
				received <- len(b)
			}()
		}
	}()
	again, err := server.NewLocalLink(l, accesskey.UserAgent("test"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if _, err := again.Discover(context.Background()); err != nil {
		t.Fatalf("with another listener at the socket's path: %v", err)
	}
	// Batches of the run on fresh connections in memory, as the run's session posts
	// them, naming the run.
	inMemory := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return l.DialContext(ctx) }}}
	named := http.Header{server.HeaderRunID: {a.RunID}, server.HeaderDelivery: {event.NewID()}}
	b, _ := json.Marshal([]map[string]any{started(a.RunID, nil), applied(a.RunID, a.Applied)})
	if status, got := rawPostWith(t, inMemory, "/v1/events", server.ContentType, string(b), named); status != http.StatusAccepted {
		t.Fatalf("a batch with another listener at the socket's path: %d %s", status, got)
	}
	named.Set(server.HeaderDelivery, event.NewID())
	b, _ = json.Marshal([]map[string]any{exited(a.RunID)})
	if status, got := rawPostWith(t, inMemory, "/v1/events", server.ContentType, string(b), named); status != http.StatusAccepted {
		t.Fatalf("the run's end: %d %s", status, got)
	}
	h.close()
	stranger.Close()
	select {
	case n := <-received:
		t.Errorf("the listener at the socket's path was dialled, and received %d bytes", n)
	case <-time.After(100 * time.Millisecond):
	}
	if got := types(h.record(a.RunID)); !slices.Equal(got, []string{event.RunStarted, event.PolicyApplied, event.RunExited}) {
		t.Errorf("record %v", got)
	}
}

// TestAGatewayNeverPrintsItsSecret pins that a Gateway shows a live run's proxy secret
// under no verb, method or slog handler.
func TestAGatewayNeverPrintsItsSecret(t *testing.T) {
	h := start(t, gateway.Config{})
	a := h.open(server.LinkRunRequest{})
	secret := a.ProxySecret
	var outs []string
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		outs = append(outs, fmt.Sprintf(format, h.g))
	}
	outs = append(outs, fmt.Sprint(h.g), h.g.String(), h.g.GoString())
	for _, newHandler := range []func(io.Writer) slog.Handler{
		func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) },
		func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) },
	} {
		var b bytes.Buffer
		slog.New(newHandler(&b)).Info("gateway", "gateway", h.g)
		outs = append(outs, b.String())
	}
	for _, out := range outs {
		if strings.Contains(out, secret) || !strings.Contains(out, h.g.Addr()) {
			t.Errorf("printed %s", out)
		}
	}
	// A copy of the Gateway, *g, whose print methods are on the pointer, prints its
	// fields: a live run's proxy secret is not among what they show, under a verb that
	// reprints what a field points to either.
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		if out := gateway.PrintedCopy(h.g, format); strings.Contains(out, secret) {
			t.Errorf("a copy printed with %s: %s", format, out)
		}
	}
}

// TestARunWithNoServer pins a run with files only: the answer, the session's events
// numbered once each into the run's record, and its run.exited ending the run's
// gateway side.
func TestARunWithNoServer(t *testing.T) {
	var events strings.Builder
	h := start(t, gateway.Config{
		Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.example"}}},
		Events: &syncWriter{w: &events},
	})
	labels := map[string]string{"repository": "example-namespace/project"}
	a := h.open(server.LinkRunRequest{Labels: labels})
	var pol map[string]any
	if err := json.Unmarshal(a.Policy, &pol); err != nil || a.Digest == "" || pol["egress"].(map[string]any)["mode"] != "enforce" {
		t.Errorf("policy %s, digest %q", a.Policy, a.Digest)
	}
	if a.CertificateAuthority != "" || len(a.ProxySecret) < 22 || a.Labels["repository"] != "example-namespace/project" || a.Applied == nil {
		t.Errorf("answer %+v", a)
	}
	runID := a.RunID
	if lines := h.record(runID); len(lines) != 0 {
		t.Errorf("before the session's first batch: %v", types(lines))
	}
	first := []map[string]any{started(runID, labels), applied(runID, a.Applied), logged(runID)}
	if d := h.post(first...); !d.Accepted() {
		t.Fatalf("the first batch: %+v", d)
	}
	// The same batch again, as a session sends one whose answer it did not read.
	if d := h.post(first...); !d.Accepted() {
		t.Fatalf("the first batch again: %+v", d)
	}
	if d := h.post(heartbeat(runID), exited(runID)); !d.Accepted() {
		t.Fatalf("the last batch: %+v", d)
	}
	if d := h.post(heartbeat(runID)); d.Status != http.StatusGone || d.End != "run_closed" || d.From != "gateway" {
		t.Errorf("after run.exited: %+v", d)
	}
	if d := h.close(); d != (gateway.Delivery{}) {
		t.Errorf("delivery %+v", d)
	}
	lines := h.record(runID)
	want := []string{event.RunStarted, event.PolicyApplied, event.RunLog, event.RunHeartbeat, event.RunExited}
	if !slices.Equal(types(lines), want) {
		t.Fatalf("record %v", types(lines))
	}
	for i, l := range lines {
		if l.Sequence != seq(i+1) || l.Subject != runID {
			t.Errorf("event %d: %+v", i, l)
		}
	}
	if n := strings.Count(events.String(), "\n"); n != len(want) {
		t.Errorf("events printed: %d", n)
	}
}

// TestRunRequestsTheLinkRefuses pins the refusals of a run request: a body the schema
// refuses and a narrowing, invalid_request; a run id already used, run_id_used; and a
// reload or a batch of a run the gateway does not hold.
func TestRunRequestsTheLinkRefuses(t *testing.T) {
	h := start(t, gateway.Config{})
	a := h.open(server.LinkRunRequest{})
	_, err := h.tryOpen(server.LinkRunRequest{RunID: a.RunID})
	var r *accesskey.Refusal
	if !errors.As(err, &r) || r.Code != "run_id_used" || r.Status != http.StatusConflict || r.From != "gateway" {
		t.Errorf("the same run id: %v", err)
	}
	c := raw(t, h.g.LocalLink())
	id := event.NewRunID()
	for name, body := range map[string]string{
		"a narrowing":       `{"version":1,"run_id":"` + id + `","wall":false,"narrowing":{"egress":{"allow":["api.example"]}}}`,
		"an unknown member": `{"version":1,"run_id":"` + id + `","wall":false,"policy":{}}`,
		"an upper-case id":  `{"version":1,"run_id":"` + strings.ToUpper(id) + `","wall":false}`,
		"no wall":           `{"version":1,"run_id":"` + id + `"}`,
		"a member twice":    `{"version":1,"run_id":"` + id + `","wall":false,"wall":true}`,
		"a pass no name":    `{"version":1,"run_id":"` + id + `","wall":false,"passes":["A B"]}`,
		"an image no ref":   `{"version":1,"run_id":"` + id + `","wall":false,"images":{"definitions":[{"name":"a"}]}}`,
		"an image member":   `{"version":1,"run_id":"` + id + `","wall":false,"images":{"default":"a","extra":1}}`,
		"no JSON":           `{`,
	} {
		if status, body := rawPost(t, c, "/v1/run-configuration", "application/json", body); status != http.StatusBadRequest || !strings.Contains(body, `"invalid_request"`) || !strings.Contains(body, `"gateway"`) {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	// The gateway's own codes read as the gateway's refusal, with the code alone.
	if status, got := h.refusalOf("/v1/run-configuration", openBody(a.RunID)); status != http.StatusConflict || got["message"] != "the gateway refused the run: run_id_used" {
		t.Errorf("the same run id: %d %v", status, got)
	}
	if status, got := h.refusalOf("/v1/run-configuration", `{`); status != http.StatusBadRequest || got["message"] != "the gateway refused the run: invalid_request" {
		t.Errorf("no JSON: %d %v", status, got)
	}
	// None of those opened a run, so the id is unused still.
	if _, err := h.tryOpen(server.LinkRunRequest{RunID: id}); err != nil {
		t.Errorf("the id after refusals: %v", err)
	}
	if _, err := h.link.Reload(context.Background(), server.LocalOrigin+"/v1/run-configuration", event.NewRunID()); !errors.As(err, &r) || r.Code != "invalid_request" {
		t.Errorf("a reload of no run: %v", err)
	}
	if d := h.post(heartbeat(event.NewRunID())); d.Status != http.StatusBadRequest || d.Code != "invalid_request" {
		t.Errorf("a batch of no run: %+v", d)
	}
	if status, _ := rawPost(t, c, "/v1/nothing", "application/json", "{}"); status != http.StatusNotFound {
		t.Errorf("another path: %d", status)
	}
}

// TestTheSharedProxyServesARunBySecret pins agent traffic: a connection that opens with
// the run's proxy secret is decided by the run's policy, and each decision is the run's
// dev.qory.run.egress, after its run.started and policy_applied; another secret is
// refused unanswered.
func TestTheSharedProxyServesARunBySecret(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	defer origin.Close()
	h := start(t, gateway.Config{Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"127.0.0.1"}}}})
	a := h.open(server.LinkRunRequest{})
	runID := a.RunID
	c := relay(h.g.Addr(), a.ProxySecret)
	resp, err := c.Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(b) != "ok" {
		t.Errorf("allowed: %d %q", resp.StatusCode, b)
	}
	resp, err = c.Get("http://denied.example/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("denied: %d", resp.StatusCode)
	}
	for range 2 {
		if _, err := relay(h.g.Addr(), strings.Repeat("x", len(a.ProxySecret))).Get(origin.URL); err == nil {
			t.Error("another secret was served")
		}
	}
	// Told once per gateway, in today's session's words.
	eventually(t, "the refusal's report", func() bool { return h.reported("was refused") })
	if got := h.reportsWith("was refused"); len(got) != 1 || got[0] != "a connection to the proxy that was not the run's relay was refused" {
		t.Errorf("reports %q", got)
	}
	h.post(started(runID, nil), applied(runID, a.Applied))
	// The session's own exit at its time limit is the one reason of Forager's its batch
	// carries.
	timedOut := exited(runID)
	timedOut["data"].(map[string]any)["reason"] = "timeout"
	timedOut["data"].(map[string]any)["state"] = "cancelled"
	timedOut["data"].(map[string]any)["exit_code"] = 124
	if d := h.post(timedOut); !d.Accepted() {
		t.Errorf("a run.exited timeout: %+v", d)
	}
	h.close()
	lines := h.record(runID)
	if want := []string{event.RunStarted, event.PolicyApplied, event.RunEgress, event.RunEgressEnded, event.RunEgress, event.RunExited}; !slices.Equal(types(lines), want) {
		t.Fatalf("record %v", types(lines))
	}
	if lines[2].Data["host"] != "127.0.0.1" || lines[2].Data["decision"] != "allowed" || lines[4].Data["host"] != "denied.example" || lines[4].Data["decision"] != "denied" {
		t.Errorf("egress %v %v", lines[2].Data, lines[4].Data)
	}
	// The run ended: its secret is refused now.
	if _, err := c.Get(origin.URL); err == nil {
		t.Error("an ended run's secret was served")
	}
}

// TestBatchesTheLinkRefuses pins each of the README's batch rules: a batch that breaks
// one is a 400 invalid_request, nothing of it is numbered, and the run ends at the
// gateway, failed with batch_refused; every later request of the run's is a 410
// batch_refused from the gateway, with that state and reason.
func TestBatchesTheLinkRefuses(t *testing.T) {
	h := start(t, gateway.Config{})
	labels := map[string]string{"repository": "example-namespace/project"}
	cases := map[string]func(runID string, a *server.LinkRunAnswer) []map[string]any{
		"another run's event": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			return []map[string]any{heartbeat(id), heartbeat(event.NewRunID())}
		},
		"a run.registered": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			return []map[string]any{ev(id, event.RunRegistered, map[string]any{"forager_version": "x", "events": []string{"*"}, "contract_version": 1, "interval_seconds": 30})}
		},
		"an egress": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			return []map[string]any{ev(id, event.RunEgress, map[string]any{"host": "a.example", "port": 443, "method": "CONNECT", "decision": "allowed", "mode": "observe", "rule": "", "outcome": "connected"})}
		},
		"a target write": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			return []map[string]any{ev(id, event.RunTargetWrite, map[string]any{"system": "git.example", "path": "example-org/app", "state": event.WriteChanged})}
		},
		"an egress end": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			return []map[string]any{ev(id, event.RunEgressEnded, map[string]any{"request_id": strings.Repeat("ab", 16), "sent_bytes": 1, "received_bytes": 1, "duration_ms": 1, "state": "closed"})}
		},
		"a run.started the gateway opened": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			s := started(id, labels)
			s["data"].(map[string]any)["opened_by"] = "gateway"
			return []map[string]any{s}
		},
		"a second run.started": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			return []map[string]any{started(id, labels)}
		},
		"an event after run.exited": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			return []map[string]any{exited(id), heartbeat(id)}
		},
		"a run.exited session_lost": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			e := exited(id)
			e["data"].(map[string]any)["reason"] = "session_lost"
			return []map[string]any{e}
		},
		"a run.exited run_closed": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			e := exited(id)
			e["data"].(map[string]any)["reason"] = "run_closed"
			return []map[string]any{e}
		},
		"a policy_applied of another mode": func(id string, a *server.LinkRunAnswer) []map[string]any {
			p := applied(id, a.Applied)
			p["data"].(map[string]any)["mode"] = "enforce"
			return []map[string]any{p}
		},
		"a policy_applied without its source": func(id string, a *server.LinkRunAnswer) []map[string]any {
			p := applied(id, a.Applied)
			p["data"].(map[string]any)["terminated"] = []string{"a.example"}
			return []map[string]any{p}
		},
		"a run.exited quiet": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			e := exited(id)
			e["data"].(map[string]any)["reason"] = "quiet"
			return []map[string]any{e}
		},
		"a run.refused after run.started": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			return []map[string]any{ev(id, event.RunRefused, map[string]any{"code": "image_unknown", "names": []string{"base"}})}
		},
		"a run.refused of a gateway's code": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			return []map[string]any{ev(id, event.RunRefused, map[string]any{"code": "run_id_used"})}
		},
		"a run.refused of the server's code": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			return []map[string]any{ev(id, event.RunRefused, map[string]any{"code": "run_closed"})}
		},
		"a run.refused with a gateway's name": func(id string, _ *server.LinkRunAnswer) []map[string]any {
			return []map[string]any{ev(id, event.RunRefused, map[string]any{"code": "image_unknown", "names": []string{"labels.repository=x"}})}
		},
	}
	runs := map[string]string{}
	for name, batch := range cases {
		a := h.open(server.LinkRunRequest{Labels: labels})
		runs[name] = a.RunID
		if d := h.post(started(a.RunID, labels), applied(a.RunID, a.Applied)); !d.Accepted() {
			t.Fatalf("%s: the first batch: %+v", name, d)
		}
		if d := h.post(batch(a.RunID, a)...); d.Status != http.StatusBadRequest || d.Code != "invalid_request" || d.End != "batch_refused" || d.From != "gateway" {
			t.Errorf("%s: %+v", name, d)
		}
		if d := h.post(heartbeat(a.RunID)); d.Status != http.StatusGone || d.Code != "batch_refused" || d.End != "batch_refused" || d.From != "gateway" {
			t.Errorf("%s: after the refusal: %+v", name, d)
		}
		b, _ := json.Marshal([]map[string]any{heartbeat(a.RunID)})
		if status, got := h.refusalOf("/v1/events", string(b)); status != http.StatusGone || got["error"] != "batch_refused" || got["from"] != "gateway" || got["message"] != "the run has ended: failed, events refused" || got["state"] != "failed" || got["reason"] != "batch_refused" {
			t.Errorf("%s: the 410's message: %d %v", name, status, got)
		}
		var r *accesskey.Refusal
		if _, err := h.linkOf(a.RunID).Reload(context.Background(), server.LocalOrigin+"/v1/run-configuration", a.RunID); !errors.As(err, &r) || r.Status != http.StatusGone || r.Code != "batch_refused" || r.From != "gateway" {
			t.Errorf("%s: a reload after the refusal: %v", name, err)
		}
	}
	// What the lenient decoder reads one way and the record's reader another: a member
	// name twice in one object, where a decoder may keep either copy, and bytes that
	// are not UTF-8. Each is a batch of its own, after the first when it says so.
	twice := func(evs []map[string]any, one, both string) []byte {
		b, err := json.Marshal(evs)
		if err != nil || !bytes.Contains(b, []byte(one)) {
			t.Fatalf("%s is not in %s", one, b)
		}
		return bytes.Replace(b, []byte(one), []byte(both), 1)
	}
	rawCases := map[string]func(runID string, a *server.LinkRunAnswer) (bool, []byte){
		"a run.exited with its reason twice": func(id string, _ *server.LinkRunAnswer) (bool, []byte) {
			e := exited(id)
			e["data"].(map[string]any)["reason"] = "timeout"
			return true, twice([]map[string]any{e}, `"reason":"timeout"`, `"reason":"session_lost","reason":"timeout"`)
		},
		"a run.started with opened_by twice": func(id string, _ *server.LinkRunAnswer) (bool, []byte) {
			return false, twice([]map[string]any{started(id, labels)}, `"opened_by":"run"`, `"opened_by":"gateway","opened_by":"run"`)
		},
		"a policy_applied with its mode twice": func(id string, a *server.LinkRunAnswer) (bool, []byte) {
			p := applied(id, a.Applied)
			mode := p["data"].(map[string]any)["mode"].(string)
			return true, twice([]map[string]any{p}, `"mode":"`+mode+`"`, `"mode":"enforce","mode":"`+mode+`"`)
		},
		"a run.started not in UTF-8": func(id string, _ *server.LinkRunAnswer) (bool, []byte) {
			return false, twice([]map[string]any{started(id, labels)}, `"forager_version":"test"`, "\"forager_version\":\"te\xffst\"")
		},
	}
	rawRuns := map[string]string{}
	for name, batch := range rawCases {
		a := h.open(server.LinkRunRequest{Labels: labels})
		first, body := batch(a.RunID, a)
		if first {
			rawRuns[name] = a.RunID
			if d := h.post(started(a.RunID, labels), applied(a.RunID, a.Applied)); !d.Accepted() {
				t.Fatalf("%s: the first batch: %+v", name, d)
			}
		}
		d, err := h.linkOf(a.RunID).Deliver(context.Background(), server.LocalOrigin+"/v1/events", event.NewID(), body, "")
		if err != nil {
			t.Fatal(err)
		}
		if d.Status != http.StatusBadRequest || d.Code != "invalid_request" || d.End != "batch_refused" || d.From != "gateway" {
			t.Errorf("%s: %+v", name, d)
		}
		if d := h.post(heartbeat(a.RunID)); d.Status != http.StatusGone || d.Code != "batch_refused" || d.End != "batch_refused" || d.From != "gateway" {
			t.Errorf("%s: after the refusal: %+v", name, d)
		}
		if !first {
			if lines := h.record(a.RunID); len(lines) != 0 {
				t.Errorf("%s: record %v", name, types(lines))
			}
		}
	}
	maps.Copy(runs, rawRuns)
	// A run.started whose labels are not the run's, before any.
	a := h.open(server.LinkRunRequest{Labels: labels})
	if d := h.post(started(a.RunID, map[string]string{"repository": "other"})); d.Status != http.StatusBadRequest || d.End != "batch_refused" {
		t.Errorf("other labels: %+v", d)
	}
	// A run.started with the credential member of before, which its schema no longer
	// has.
	b := h.open(server.LinkRunRequest{Labels: labels})
	old := started(b.RunID, labels)
	old["data"].(map[string]any)["credential"] = "none"
	if d := h.post(old); d.Status != http.StatusBadRequest || d.End != "batch_refused" {
		t.Errorf("a run.started with a credential: %+v", d)
	}
	if d := h.close(); !d.RunClosed || d.ClosedReason != "batch_refused" || d.State != "failed" || d.Reason != "batch_refused" {
		t.Errorf("delivery %+v", d)
	}
	for name, runID := range runs {
		lines := h.record(runID)
		if want := []string{event.RunStarted, event.PolicyApplied, event.RunExited}; !slices.Equal(types(lines), want) {
			t.Errorf("%s: record %v", name, types(lines))
			continue
		}
		if x := lines[2].Data; x["reason"] != "batch_refused" || x["state"] != "failed" || x["exit_code"] != -1.0 {
			t.Errorf("%s: run.exited %v", name, x)
		}
	}
	if lines := h.record(a.RunID); len(lines) != 0 {
		t.Errorf("a run that never started: %v", types(lines))
	}
}

// TestASessionThatSendsNothingIsLost pins liveness: a run whose session asks nothing
// for the quiet time ends, session_lost, and its session's next request is a 410; one
// that keeps asking lives.
func TestASessionThatSendsNothingIsLost(t *testing.T) {
	cfg := gateway.Config{}
	gateway.SetQuiet(&cfg, 400*time.Millisecond)
	h := start(t, cfg)
	lost := h.open(server.LinkRunRequest{})
	kept := h.open(server.LinkRunRequest{})
	h.post(started(lost.RunID, nil))
	h.post(started(kept.RunID, nil))
	for range 8 {
		time.Sleep(100 * time.Millisecond)
		if d := h.post(heartbeat(kept.RunID)); !d.Accepted() {
			t.Fatalf("a run that keeps asking: %+v", d)
		}
	}
	if d := h.post(heartbeat(lost.RunID)); d.Status != http.StatusGone || d.Code != "session_lost" || d.End != "session_lost" || d.From != "gateway" {
		t.Errorf("a lost run: %+v", d)
	}
	b, _ := json.Marshal([]map[string]any{heartbeat(lost.RunID)})
	if status, got := h.refusalOf("/v1/events", string(b)); status != http.StatusGone || got["error"] != "session_lost" || got["from"] != "gateway" || got["message"] != "the run has ended: failed, stopped responding" || got["state"] != "failed" || got["reason"] != "session_lost" {
		t.Errorf("a lost run's 410: %d %v", status, got)
	}
	h.post(exited(kept.RunID))
	if d := h.close(); !d.RunClosed || d.ClosedReason != "session_lost" || d.State != "failed" || d.Reason != "session_lost" {
		t.Errorf("delivery %+v", d)
	}
	lines := h.record(lost.RunID)
	if l := lines[len(lines)-1]; l.Type != event.RunExited || l.Data["reason"] != "session_lost" || l.Data["exit_code"] != -1.0 || l.Data["state"] != "failed" {
		t.Errorf("lost: %v", l)
	}
	if lines := h.record(kept.RunID); lines[len(lines)-1].Data["reason"] != nil {
		t.Errorf("kept: %v", lines[len(lines)-1])
	}
	if line := "run " + lost.RunID + ": its session sent nothing for 400ms; the run ends: failed"; !h.reported(line) {
		t.Errorf("the user was not told %q", line)
	}
}

// syncWriter is a writer safe for the gateway's goroutines.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(b)
}

func seq(n int) string { return fmt.Sprintf("%010d", n) }

// TestAWalledRunWithACredential pins what a run behind a wall is given: the run's
// authority, the credential's placeholder, the variable it is read from as reserved,
// the image the policy resolves to, and in applied the credential and the terminated
// host; a placeholder the run passes is placeholder_conflict, a 403 from the gateway.
// The same policy without a wall starts as well, brokered: the run's authority, the
// placeholder and the credential in applied, and no image.
func TestAWalledRunWithACredential(t *testing.T) {
	t.Setenv("GATEWAY_TEST_SECRET", "s3cret-value-of-the-test")
	ref := "registry.example/agents/base@sha256:" + strings.Repeat("0", 64)
	h := start(t, gateway.Config{
		Credentials: []gateway.Credential{{Name: "api", Env: "GATEWAY_TEST_SECRET", Hosts: []string{"api.example"}, Scheme: "bearer", Placeholders: []string{"API_TOKEN"}}},
		Policy:      &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.example"}}, Credentials: []gateway.PolicyCredential{{Name: "api"}}},
	})
	h.secrets = append(h.secrets, "s3cret-value-of-the-test", ref)
	if l := h.g.LocalLink(); !slices.Equal(l.Reserved, []string{"GATEWAY_TEST_SECRET"}) {
		t.Errorf("reserved %v", l.Reserved)
	}
	images := &server.LinkImages{Default: "base", Definitions: []server.LinkImage{{Name: "base", Ref: ref, Runtime: "sysbox-runc"}}}
	a := h.open(server.LinkRunRequest{Wall: true, Images: images})
	if !strings.HasPrefix(a.CertificateAuthority, "-----BEGIN CERTIFICATE-----") || !slices.Equal(a.Placeholders, []string{"API_TOKEN"}) ||
		!slices.Equal(a.Reserved, []string{"GATEWAY_TEST_SECRET"}) || a.Image == nil || a.Image.Name != "base" || a.Image.Ref != ref || a.Image.Runtime != "sysbox-runc" {
		t.Errorf("answer %+v", a)
	}
	var members map[string]any
	json.Unmarshal(a.Applied, &members)
	if creds, _ := members["credentials"].([]any); len(creds) != 1 || !slices.Equal(anyStrings(members["terminated"]), []string{"api.example"}) {
		t.Errorf("applied %s", a.Applied)
	}
	if d := h.post(started(a.RunID, nil), applied(a.RunID, a.Applied)); !d.Accepted() {
		t.Errorf("the session's policy_applied: %+v", d)
	}
	var r *accesskey.Refusal
	if _, err := h.join(a.RunID, "API_TOKEN"); !errors.As(err, &r) || r.Code != "placeholder_conflict" || r.Status != http.StatusForbidden || r.From != "gateway" || !slices.Equal(r.Names, []string{"API_TOKEN"}) {
		t.Errorf("a placeholder the session passes: %v", err)
	}
	u := h.open(server.LinkRunRequest{})
	if !strings.HasPrefix(u.CertificateAuthority, "-----BEGIN CERTIFICATE-----") || !slices.Equal(u.Placeholders, []string{"API_TOKEN"}) ||
		!slices.Equal(u.Reserved, []string{"GATEWAY_TEST_SECRET"}) || u.Image != nil || u.RelayImage != "" {
		t.Errorf("no wall: the answer %+v", u)
	}
	members = nil
	json.Unmarshal(u.Applied, &members)
	if creds, _ := members["credentials"].([]any); len(creds) != 1 || !slices.Equal(anyStrings(members["terminated"]), []string{"api.example"}) {
		t.Errorf("no wall: applied %s", u.Applied)
	}
	h.post(exited(u.RunID))
	// Each message is today's session's error text.
	want := "API_TOKEN is a placeholder of a credential the gateway holds outside the enclosure, and the session passes a value for it inside: placeholder_conflict: API_TOKEN"
	body, _ := json.Marshal(server.LinkJoinRequest{Version: 1, Passes: []string{"API_TOKEN"}, ModelKey: true})
	if status, got := h.refusalOf("/v1/run-configuration/"+a.RunID+"/sessions", string(body)); status != http.StatusForbidden || got["message"] != want {
		t.Errorf("placeholder_conflict's message %d %q", status, got["message"])
	}
	// The run stays open: a join that passes no placeholder is numbered after the two
	// refused.
	if n := h.joined(a.RunID, "HOME"); n != 3 {
		t.Errorf("the join after two refused: session %d", n)
	}
	h.post(exited(a.RunID))
	h.close()
}

// TestWhatNeedsAWallStillDoes pins wall_required, a 403 from the gateway, for a run
// without a wall whose policy selects an image or has path rules beside a credential:
// the names are those that still need a wall, and the message is the session's text.
func TestWhatNeedsAWallStillDoes(t *testing.T) {
	t.Setenv("GATEWAY_TEST_SECRET", "s3cret-value-of-the-test")
	creds := []gateway.Credential{{Name: "api", Env: "GATEWAY_TEST_SECRET", Hosts: []string{"api.example"}, Scheme: "bearer", Placeholders: []string{"API_TOKEN"}}}
	for name, c := range map[string]struct {
		policy  *gateway.Policy
		names   []string
		message string
	}{
		"an image": {&gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "observe"}, Image: "base", Credentials: []gateway.PolicyCredential{{Name: "api"}}},
			[]string{"image=base"}, `the policy selects the image "base", which needs a wall: without one the runtime is this machine's process`},
		"path rules": {&gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.example"}, Paths: map[string][]string{"api.example": {"/v1/*"}}}, Credentials: []gateway.PolicyCredential{{Name: "api"}}},
			[]string{"paths"}, "run it with a wall: the policy selects tools or has path rules, and without a wall a program that ignores the proxy is bound by neither"},
	} {
		t.Run(name, func(t *testing.T) {
			h := start(t, gateway.Config{Credentials: creds, Policy: c.policy})
			h.secrets = append(h.secrets, "s3cret-value-of-the-test")
			var r *accesskey.Refusal
			if _, err := h.tryOpen(server.LinkRunRequest{}); !errors.As(err, &r) || r.Code != "wall_required" || r.Status != http.StatusForbidden || r.From != "gateway" || !slices.Equal(r.Names, c.names) {
				t.Errorf("no wall: %v", err)
			}
			if _, got := h.refusalOf("/v1/run-configuration", openBody(event.NewRunID())); got["message"] != c.message {
				t.Errorf("wall_required's message %q", got["message"])
			}
			h.close()
		})
	}
}

// TestTheRunAnswerHasTheHostsOfEachCredential pins credential_hosts in the run answer,
// read through the session's link client, which holds it to the schema: one entry per
// credential the gateway holds, with exactly its hosts and placeholders, the hosts the
// same as applied.credentials lists for it, and an empty list for a credential that sets
// no placeholder.
func TestTheRunAnswerHasTheHostsOfEachCredential(t *testing.T) {
	t.Setenv("GATEWAY_TEST_SECRET", "s3cret-value-of-the-test")
	ref := "registry.example/agents/base@sha256:" + strings.Repeat("0", 64)
	h := start(t, gateway.Config{
		Credentials: []gateway.Credential{
			{Name: "model", Env: "GATEWAY_TEST_SECRET", Hosts: []string{"api.model.example"}, Scheme: "bearer", Placeholders: []string{"MODEL_KEY", "MODEL_OTHER_KEY"}},
			{Name: "git", Env: "GATEWAY_TEST_SECRET", Hosts: []string{"git.example", "api.git.example"}, Scheme: "basic", Username: "x-access-token"},
		},
		Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.model.example", "git.example", "api.git.example"}},
			Credentials: []gateway.PolicyCredential{{Name: "model"}, {Name: "git"}}},
	})
	h.secrets = append(h.secrets, "s3cret-value-of-the-test", ref)
	images := &server.LinkImages{Default: "base", Definitions: []server.LinkImage{{Name: "base", Ref: ref, Runtime: "sysbox-runc"}}}
	a := h.open(server.LinkRunRequest{Wall: true, Images: images})
	want := []server.LinkCredentialHosts{
		{Name: "model", Hosts: []string{"api.model.example"}, Placeholders: []string{"MODEL_KEY", "MODEL_OTHER_KEY"}},
		{Name: "git", Hosts: []string{"git.example", "api.git.example"}, Placeholders: []string{}},
	}
	if !reflect.DeepEqual(a.CredentialHosts, want) {
		t.Errorf("credential hosts %+v, want %+v", a.CredentialHosts, want)
	}
	var members struct {
		Credentials []struct {
			Name  string   `json:"name"`
			Hosts []string `json:"hosts"`
		} `json:"credentials"`
	}
	if err := json.Unmarshal(a.Applied, &members); err != nil {
		t.Fatal(err)
	}
	if len(members.Credentials) != len(want) {
		t.Fatalf("applied %s", a.Applied)
	}
	for i, c := range members.Credentials {
		if c.Name != want[i].Name || !slices.Equal(c.Hosts, want[i].Hosts) {
			t.Errorf("applied.credentials[%d] %+v, and credential_hosts has %+v", i, c, want[i])
		}
	}
	h.post(exited(a.RunID))
	h.close()
}

// TestALocalModelProviderCredentialReachesTheRunAnswer pins a local model provider
// credential, one with format and endpoint, through the gateway: the run answer, read
// through the session's link client, which holds it to the schema, has its
// credential_hosts entry with the endpoint's host, no placeholder, its format, endpoint
// and auth, and its name as default_model_provider_credential_name; the run has no
// placeholder variable, and the proxy sets the key. applied.credentials lists the key
// on the endpoint's host.
func TestALocalModelProviderCredentialReachesTheRunAnswer(t *testing.T) {
	const key = "sk-ant-fake-value-of-the-test"
	t.Setenv("GATEWAY_TEST_SECRET", key)
	ref := "registry.example/agents/base@sha256:" + strings.Repeat("0", 64)
	h := start(t, gateway.Config{
		Credentials: []gateway.Credential{{Name: "model", Env: "GATEWAY_TEST_SECRET", Format: "anthropic-messages", Endpoint: "https://api.model.example/anthropic",
			Scheme: "header", Header: "x-api-key", KeyPrefixes: []string{"sk-ant-"}}},
		Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.model.example"}}, Credentials: []gateway.PolicyCredential{{Name: "model"}}},
	})
	h.secrets = append(h.secrets, key, ref)
	images := &server.LinkImages{Default: "base", Definitions: []server.LinkImage{{Name: "base", Ref: ref, Runtime: "sysbox-runc"}}}
	a := h.open(server.LinkRunRequest{Wall: true, Images: images})
	want := []server.LinkCredentialHosts{{Name: "model", Hosts: []string{"api.model.example"}, Placeholders: []string{},
		Format: "anthropic-messages", Endpoint: "https://api.model.example/anthropic", Auth: &server.Auth{Scheme: "header", Header: "x-api-key"}}}
	if !reflect.DeepEqual(a.CredentialHosts, want) || a.DefaultModelProviderCredentialName != "model" || len(a.Placeholders) != 0 {
		t.Errorf("credential hosts %+v, default_model_provider_credential_name %q, placeholders %v; want %+v and model", a.CredentialHosts, a.DefaultModelProviderCredentialName, a.Placeholders, want)
	}
	if got, want := gateway.Tokens(h.g, a.RunID), map[string]string{"model": key}; !reflect.DeepEqual(got, want) {
		t.Errorf("the proxy sets %v, want %v", got, want)
	}
	if got := members(a.Applied)["credentials"]; !reflect.DeepEqual(got, []any{map[string]any{"name": "model", "hosts": []any{"api.model.example"}, "scheme": "header"}}) {
		t.Errorf("applied credentials %v", got)
	}
	h.post(exited(a.RunID))
	h.close()
}

// TestAWalledRunInAnImageByReference pins the answer to a run whose policy names its
// image by its reference under one of images.allow: the image marked as a reference,
// under the default's runtime, and the default's reference as the relay's image; and
// a reference no entry covers, image_not_allowed, a 403 from the gateway.
func TestAWalledRunInAnImageByReference(t *testing.T) {
	ref := "registry.example/agents/app@sha256:" + strings.Repeat("b", 64)
	base := "registry.example/agents/base@sha256:" + strings.Repeat("0", 64)
	h := start(t, gateway.Config{Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "observe"}, Image: ref}})
	h.secrets = append(h.secrets, ref, base)
	images := &server.LinkImages{Default: "base", Definitions: []server.LinkImage{{Name: "base", Ref: base, Runtime: "sysbox-runc"}}, Allow: []string{"registry.example/agents/"}}
	a := h.open(server.LinkRunRequest{Wall: true, Images: images})
	if a.Image == nil || *a.Image != (server.LinkImage{Ref: ref, Runtime: "sysbox-runc", Reference: true}) || a.RelayImage != base {
		t.Errorf("the image %+v, the relay's %q", a.Image, a.RelayImage)
	}
	h.post(exited(a.RunID))
	images.Allow = []string{"registry.example/other/"}
	var r *accesskey.Refusal
	if _, err := h.tryOpen(server.LinkRunRequest{Wall: true, Images: images}); !errors.As(err, &r) || r.Code != "image_not_allowed" || r.Status != http.StatusForbidden || r.From != "gateway" || !slices.Equal(r.Names, []string{ref}) {
		t.Errorf("a reference under no prefix: %v", err)
	}
	h.close()
}

// TestAWalledRunUnderADockerPrefix pins images.prefixes on the local link: a reference
// under an entry with a runtime and Docker gets both in the answer, marked as a
// reference, with the default's reference as the relay's image; and the contract's run
// requests whose entry has Docker and no runtime, or whose prefix is in both lists,
// pass the schema and are refused, 500 internal, as every image table that cannot be
// one is; the session refuses both before the request.
func TestAWalledRunUnderADockerPrefix(t *testing.T) {
	ref := "registry.example/org/app@sha256:" + strings.Repeat("b", 64)
	base := "registry.example/agents/base@sha256:" + strings.Repeat("0", 64)
	h := start(t, gateway.Config{Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "observe"}, Image: ref}})
	h.secrets = append(h.secrets, ref, base)
	images := &server.LinkImages{Default: "base", Definitions: []server.LinkImage{{Name: "base", Ref: base, Runtime: "runc"}}, Allow: []string{"registry.example/"},
		Prefixes: []server.LinkImagePrefix{{Prefix: "registry.example/org/", Runtime: "sysbox-runc", Docker: true}}}
	a := h.open(server.LinkRunRequest{Wall: true, Images: images})
	if a.Image == nil || *a.Image != (server.LinkImage{Ref: ref, Runtime: "sysbox-runc", Docker: true, Reference: true}) || a.RelayImage != base {
		t.Errorf("the image %+v, the relay's %q", a.Image, a.RelayImage)
	}
	h.post(exited(a.RunID))
	for name, want := range map[string]string{
		"link-run-request-beyond-schema-image-prefix-docker-no-runtime.json": "nested Docker and no runtime",
		"link-run-request-beyond-schema-image-prefix-twice.json":             "images.allow holds registry.example/org/ twice: list it once",
	} {
		b, err := fs.ReadFile(contracts.FS, "fixtures/invalid/"+name)
		if err != nil {
			t.Fatal(err)
		}
		var req server.LinkRunRequest
		if err := json.Unmarshal(b, &req); err != nil {
			t.Fatal(err)
		}
		req.RunID = ""
		var se *server.StatusError
		if _, err := h.tryOpen(req); !errors.As(err, &se) || se.Status != http.StatusInternalServerError || !strings.Contains(se.Message, want) {
			t.Errorf("%s: %v, want 500 with %q", name, err, want)
		}
	}
	h.close()
}

// TestALocalRunStartsInTheStartImage pins images.start on the local link: with no
// selection the run starts in the start image and its relay from the default; a policy
// that selects an image wins; a start that names no definition is 403 image_unknown.
func TestALocalRunStartsInTheStartImage(t *testing.T) {
	base := server.LinkImage{Name: "base", Ref: "registry.example/agents/base@sha256:" + strings.Repeat("0", 64), Runtime: "runc"}
	build := server.LinkImage{Name: "build", Ref: "registry.example/agents/build@sha256:" + strings.Repeat("1", 64), Runtime: "sysbox-runc", Docker: true}
	images := &server.LinkImages{Default: "base", Start: "build", Definitions: []server.LinkImage{base, build}}
	h := start(t, gateway.Config{})
	a := h.open(server.LinkRunRequest{Wall: true, Images: images})
	if a.Image == nil || *a.Image != build || a.RelayImage != base.Ref {
		t.Errorf("no selection: the image %+v, the relay's %q", a.Image, a.RelayImage)
	}
	h.post(exited(a.RunID))
	h.close()

	h = start(t, gateway.Config{Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "observe"}, Image: "base"}})
	a = h.open(server.LinkRunRequest{Wall: true, Images: images})
	if a.Image == nil || *a.Image != base {
		t.Errorf("a policy that selects base: the image %+v", a.Image)
	}
	h.post(exited(a.RunID))
	images.Start = "nobody-defined"
	var r *accesskey.Refusal
	if _, err := h.tryOpen(server.LinkRunRequest{Wall: true, Images: images}); !errors.As(err, &r) || r.Code != "image_unknown" || r.Status != http.StatusForbidden || r.From != "gateway" || !slices.Equal(r.Names, []string{"nobody-defined"}) {
		t.Errorf("a start that names no definition: %v", err)
	}
	h.close()
}

func anyStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, len(list))
	for i, x := range list {
		out[i], _ = x.(string)
	}
	return out
}

// TestARunThatFailsWithoutACodeIsAnInternal500 pins a failure without a code: the
// gateway tells the user nothing of it, and answers 500 internal from the gateway with
// the error's text, which the session returns as its error.
func TestARunThatFailsWithoutACodeIsAnInternal500(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h := start(t, gateway.Config{RunDir: func(id string) string { return filepath.Join(file, id) }})
	runID := event.NewRunID()
	status, body := rawPost(t, raw(t, h.g.LocalLink()), "/v1/run-configuration", server.LinkContentType, `{"version":1,"run_id":"`+runID+`","wall":false}`)
	var got map[string]any
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("%d %s", status, body)
	}
	want := "mkdir " + file + ": not a directory"
	if status != http.StatusInternalServerError || got["error"] != "internal" || got["from"] != "gateway" || got["message"] != want || len(got) != 3 {
		t.Errorf("%d %s, want the message %q", status, body, want)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.reports) != 0 {
		t.Errorf("reported %q", h.reports)
	}
}

// TestRefuseOpen pins how a refusal passes on: the server's keeps its status and from
// apiary, a code Forager decides among them; the gateway's own of such a code is a
// 403; and an error's text in a 500's message keeps tab and newline, has a space for
// any other control character, and is cut to 8192 characters. The run.refused of each
// has the answer's code and names, the server's status for a code of the server's, and
// no message; a server's 410 is internal.
func TestRefuseOpen(t *testing.T) {
	gone := &accesskey.Refusal{Code: "run_closed", Status: http.StatusGone, From: "apiary", Detail: "secrets"}
	for _, c := range []struct {
		err    error
		status int
		from   string
		data   map[string]any
	}{
		{&accesskey.Refusal{Code: "run_configuration_invalid", Status: http.StatusUnprocessableEntity, From: "apiary", Names: []string{"model"}}, http.StatusUnprocessableEntity, "apiary",
			map[string]any{"code": "run_configuration_invalid", "names": []string{"model"}, "status": http.StatusUnprocessableEntity}},
		{&accesskey.Refusal{Code: "run_configuration_invalid", Status: http.StatusOK}, http.StatusForbidden, "gateway", map[string]any{"code": "run_configuration_invalid"}},
		{&accesskey.Refusal{Code: "instance_limit", Status: http.StatusConflict, From: "apiary"}, http.StatusConflict, "apiary", map[string]any{"code": "instance_limit", "status": http.StatusConflict}},
		{&accesskey.Refusal{Code: refusal.CredentialConflict, Names: []string{"harness", "product"}, Text: "give the credentials product and harness paths that do not overlap"}, http.StatusForbidden, "gateway",
			map[string]any{"code": "credential_conflict", "names": []string{"harness", "product"}}},
		{&accesskey.Refusal{Code: "answer_unsigned", Status: http.StatusOK}, http.StatusBadGateway, "gateway", map[string]any{"code": "answer_unsigned"}},
		{&refusal.NeedsWall{Names: []string{"session_secrets"}}, http.StatusForbidden, "gateway", map[string]any{"code": "wall_required", "names": []string{"session_secrets"}}},
		{fmt.Errorf("run x: %w", &refusal.NeedsWall{Names: []string{"image=qak_0123"}}), http.StatusForbidden, "gateway", map[string]any{"code": "wall_required", "names": []string{"image=(a name that contains an access key secret)"}}},
		{errors.New("a disk failure"), http.StatusInternalServerError, "gateway", map[string]any{"code": "internal"}},
		{gone, http.StatusInternalServerError, "gateway", map[string]any{"code": "internal"}},
	} {
		w := httptest.NewRecorder()
		gateway.RefuseOpen(w, c.err)
		var r server.LinkRefusal
		json.Unmarshal(w.Body.Bytes(), &r)
		if w.Code != c.status || r.From != c.from {
			t.Errorf("%v: %d %s", c.err, w.Code, w.Body)
		}
		data := gateway.RefusedData(c.err)
		if !reflect.DeepEqual(data, c.data) {
			t.Errorf("%v: run.refused %v; want %v", c.err, data, c.data)
		}
		if names, _ := data["names"].([]string); data["code"] != r.Error || !slices.Equal(names, r.Names) {
			t.Errorf("%v: run.refused %v; want the answer's code and names, %s", c.err, data, w.Body)
		}
		if w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
			t.Errorf("%v: Content-Length %q for %d bytes", c.err, w.Header().Get("Content-Length"), w.Body.Len())
		}
	}
	if got := gateway.MessageOf(errors.New("one\ttwo\nthree\rfour\x00five\x1bsix\x7fseven\u009beight\u0080nine\u009fend\u202eten\u200bend")); got != "one\ttwo\nthree four five six seven eight nine end ten end" {
		t.Errorf("%q", got)
	}
	long := gateway.MessageOf(errors.New(strings.Repeat("é", 9000)))
	if n := len([]rune(long)); n != 8192 || long != strings.Repeat("é", 8192) {
		t.Errorf("a long text: %d characters", n)
	}
	w := httptest.NewRecorder()
	gateway.RefuseOpen(w, errors.New("a\rb"))
	if w.Code != http.StatusInternalServerError || w.Body.String() != `{"error":"internal","message":"a b","from":"gateway"}` {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	schema, err := contracts.Compile("link-refusal.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	gateway.RefuseOpen(w, errors.New("a\u009bb\x01c\nd\t"+strings.Repeat("x", 9000)))
	doc, err := contracts.Decode("link-refusal.json", w.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(doc); err != nil {
		t.Errorf("link-refusal.schema.json refuses %s: %v", w.Body, err)
	}
}

// TestALinkWithNoSocket pins Config.NoLinkSocket: the gateway makes no link directory and
// no socket, its Local reaches it in memory alone, and a run goes as on the socket; the
// gateway's files leave out the directory it did not make and keep every other entry,
// with its text and in its order, the pattern of every gateway's link among them; Close
// leaves nothing behind; and a Local with neither a socket nor a way in memory is
// refused.
func TestALinkWithNoSocket(t *testing.T) {
	// A short one, as a socket's path is bounded.
	tmp, err := os.MkdirTemp("/tmp", "qt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	t.Setenv("TMPDIR", tmp)
	links := func() []string {
		m, _ := filepath.Glob(filepath.Join(tmp, link.LinkDirPrefix+"*"))
		return m
	}
	h := start(t, gateway.Config{NoLinkSocket: true})
	l := h.g.LocalLink()
	if l.Socket != "" || !l.IsInMemory() {
		t.Fatalf("local %+v, in memory %v", l, l.IsInMemory())
	}
	if got := links(); len(got) != 0 {
		t.Errorf("link directories %v", got)
	}
	if !strings.Contains(h.g.String(), "in memory") {
		t.Errorf("printed %s", h.g)
	}
	a := h.open(server.LinkRunRequest{})
	if d := h.post(started(a.RunID, nil), applied(a.RunID, a.Applied), logged(a.RunID)); !d.Accepted() {
		t.Fatalf("a batch: %+v", d)
	}
	if d := h.post(exited(a.RunID)); !d.Accepted() {
		t.Fatalf("the run's end: %+v", d)
	}
	if _, err := server.NewLocalLink(link.Local{}, accesskey.UserAgent("test"), nil); err == nil {
		t.Error("a Local with neither a socket nor a way in memory")
	}

	// The files are a gateway's with a socket but its link directory.
	withSocket := start(t, gateway.Config{})
	var want []link.File
	for _, f := range withSocket.g.LocalLink().Files {
		if f.Path != filepath.Dir(withSocket.g.LocalLink().Socket) {
			want = append(want, f)
		}
	}
	files := l.Files
	for i := range files {
		// Each gateway's own directory is its harness's.
		if files[i].What == "the gateway's directory" {
			files[i].Path = withSocket.dir
		}
	}
	if !slices.Equal(files, want) {
		t.Errorf("files\n got %+v\nwant %+v", files, want)
	}
	if !slices.Contains(files, link.File{Path: filepath.Join(tmp, link.LinkDirPrefix+"*"), What: "where the gateways' links are made", Kept: true}) {
		t.Errorf("the pattern of every gateway's link is not among %+v", files)
	}
	withSocket.close()

	h.close()
	if got := types(h.record(a.RunID)); !slices.Equal(got, []string{event.RunStarted, event.PolicyApplied, event.RunLog, event.RunExited}) {
		t.Errorf("record %v", got)
	}
	if got := links(); len(got) != 0 {
		t.Errorf("after Close, link directories %v", got)
	}
	entries, _ := os.ReadDir(h.dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if !slices.Equal(names, []string{"runs"}) {
		t.Errorf("the gateway's directory after Close: %v", names)
	}
}

// TestAFileErrorOfTheGatewayPrintsAPhraseForASecret pins Start and Resend under a path
// that contains qak_ or qrk_ in any case: the link's directory under a temporary
// directory that is not there, and a record directory without events.jsonl, give
// errors that print the value's phrase in place of their text, and errors.Is still
// finds the file system's error.
func TestAFileErrorOfTheGatewayPrintsAPhraseForASecret(t *testing.T) {
	for name, phrase := range map[string]string{"qak_FAKE": accessKeyValuePhrase, "x.QRK_FAKE": runKeyValuePhrase} {
		missing, dir := filepath.Join(t.TempDir(), name), t.TempDir()
		t.Setenv("TMPDIR", missing)
		g, err := gateway.Start(context.Background(), gateway.Config{Dir: dir})
		if g != nil {
			g.Close(context.Background())
		}
		if err == nil || err.Error() != phrase || !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Start, %s: %v; want %q that wraps %v", name, err, phrase, fs.ErrNotExist)
		}
		_, err = gateway.Resend(context.Background(), gateway.ResendConfig{Dir: filepath.Join(missing, event.NewRunID())})
		if err == nil || err.Error() != phrase || !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Resend, %s: %v; want %q that wraps %v", name, err, phrase, fs.ErrNotExist)
		}
	}
}
