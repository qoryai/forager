package gateway_test

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/server"
)

// echoHost is a TCP host on 127.0.0.1 that reads 300 bytes of each connection, writes
// 700 back, and closes once the other side closes.
func echoHost(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.ReadFull(c, make([]byte, 300))
				c.Write(bytes.Repeat([]byte("h"), 700))
				io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// exchange sends 300 bytes through the tunnel c and reads the 700 the echo host sends.
func exchange(t *testing.T, c net.Conn) {
	t.Helper()
	io.WriteString(c, strings.Repeat("s", 300))
	if _, err := io.ReadFull(c, make([]byte, 700)); err != nil {
		t.Fatal(err)
	}
}

// egressEnds checks lines: each connected dev.qory.run.egress has one
// dev.qory.run.egress_ended after it with its request_id, before dev.qory.run.exited,
// and every end has such an egress. It returns, in the egress's order, each one's
// method and channel with its end's sent bytes, received bytes and state.
func egressEnds(t *testing.T, lines []recorded) []string {
	t.Helper()
	exited := slices.IndexFunc(lines, func(l recorded) bool { return l.Type == event.RunExited })
	if exited < 0 {
		t.Fatalf("no run.exited in %v", types(lines))
	}
	var out []string
	ends := 0
	for i, l := range lines {
		switch {
		case l.Type == event.RunEgressEnded:
			ends++
		case l.Type == event.RunEgress && l.Data["outcome"] == "connected":
			id := l.Data["request_id"]
			at := slices.IndexFunc(lines, func(e recorded) bool { return e.Type == event.RunEgressEnded && e.Data["request_id"] == id })
			if id == nil || at < i || at > exited {
				t.Errorf("the egress %v at %d has its end at %d, run.exited at %d", l.Data, i, at, exited)
				continue
			}
			e := lines[at].Data
			out = append(out, fmt.Sprint(l.Data["method"], " ", l.Data["channel"], " ", e["sent_bytes"], " ", e["received_bytes"], " ", e["state"]))
		}
	}
	if ends != len(out) {
		t.Errorf("%d ends for %d connected egress: %v", ends, len(out), types(lines))
	}
	return out
}

// ordered are the egress and their ends of lines, each with its request id, in order.
func ordered(lines []recorded) []string {
	var out []string
	for _, l := range lines {
		if l.Type == event.RunEgress || l.Type == event.RunEgressEnded {
			out = append(out, fmt.Sprint(l.Type, " ", l.Data["request_id"]))
		}
	}
	return out
}

// TestEachConnectionHasItsEnd pins dev.qory.run.egress_ended on one machine: a request
// on a host the run's proxy terminates, a request through the push proxy and a tunnel
// that closes each end closed, with the bytes the session sent and received; a tunnel
// still open when the session closes the run ends cut, with the bytes so far, before
// run.exited. Each end follows its egress, with its request_id, in the record and in
// what the control got, in the same order.
func TestEachConnectionHasItsEnd(t *testing.T) {
	host := echoHost(t)
	o := newPushOrigin(t, strings.Replace(pushRunDoc(true), `"allow":["localhost"]`, `"allow":["localhost","127.0.0.1"]`, 1))
	a := o.h.open(server.LinkRunRequest{})
	if d := o.h.post(started(a.RunID, nil), applied(a.RunID, a.Applied)); !d.Accepted() {
		t.Fatalf("the first batch: %+v", d)
	}
	if got := send(t, o.client(t, a, a.ProxySecret), o.port, http.MethodPost, "/repos/example-org/app", "application/json", strings.Repeat("r", 300)); got.body != "origin" {
		t.Fatalf("the request through the run's proxy: %+v", got)
	}
	if got := send(t, o.client(t, a, a.PushProxySecret), o.port, http.MethodGet, pushRefs, "", ""); got.body != "origin" {
		t.Fatalf("the request through the push proxy: %+v", got)
	}
	closed := tunnel(t, o.h.g.Addr(), a.ProxySecret, host)
	exchange(t, closed)
	closed.(*net.TCPConn).CloseWrite()
	io.Copy(io.Discard, closed)
	eventually(t, "the ends of the closed tunnel and the requests", func() bool {
		return len(slices.DeleteFunc(types(o.h.record(a.RunID)), func(s string) bool { return s != event.RunEgressEnded })) == 3
	})
	exchange(t, tunnel(t, o.h.g.Addr(), a.ProxySecret, host))
	if d := o.h.post(exited(a.RunID)); !d.Accepted() {
		t.Fatalf("the close: %+v", d)
	}
	o.h.close()
	rec := o.h.record(a.RunID)
	want := []string{"HTTPS <nil> 300 6 closed", "HTTPS push 0 6 closed", "CONNECT <nil> 300 700 closed", "CONNECT <nil> 300 700 cut"}
	if got := egressEnds(t, rec); !slices.Equal(got, want) {
		t.Errorf("the ends %q; want %q", got, want)
	}
	if got, sent := ordered(rec), ordered(o.c.lines(t)); !slices.Equal(got, sent) {
		t.Errorf("the record %q; the control got %q", got, sent)
	}
	validEvents(t, rec)
}

// TestAStackProxyRequestHasItsEnd pins the end of a request through the stack proxy,
// closed, with the answer's bytes as received.
func TestAStackProxyRequestHasItsEnd(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "harness") }))
	defer origin.Close()
	h := start(t, gateway.Config{StackHosts: []string{"127.0.0.1"},
		Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.example"}}}})
	a := h.open(server.LinkRunRequest{})
	if d := h.post(started(a.RunID, nil), applied(a.RunID, a.Applied)); !d.Accepted() {
		t.Fatalf("the first batch: %+v", d)
	}
	resp, err := relay(h.g.Addr(), a.StackProxySecret).Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "harness" {
		t.Fatalf("the stack host: %q", b)
	}
	eventually(t, "the request's end", func() bool { return slices.Contains(types(h.record(a.RunID)), event.RunEgressEnded) })
	h.post(exited(a.RunID))
	h.close()
	if got, want := egressEnds(t, h.record(a.RunID)), []string{"HTTP stack 0 7 closed"}; !slices.Equal(got, want) {
		t.Errorf("the ends %q; want %q", got, want)
	}
}
