package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/server"
)

// end is one end a proxy handed over: the flow's request id, its counts and its state.
type end struct {
	id             string
	sent, received int64
	state          string
}

// endsSeen keeps the ends a proxy hands over.
type endsSeen struct {
	mu   sync.Mutex
	seen []end
}

func (e *endsSeen) observe(f *Flow, state string) {
	e.mu.Lock()
	e.seen = append(e.seen, end{f.RequestID, f.Sent(), f.Received(), state})
	e.mu.Unlock()
}

// wait returns the ends once there are n, or fails the test after 5 seconds.
func (e *endsSeen) wait(t *testing.T, n int) []end {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		e.mu.Lock()
		got := slices.Clone(e.seen)
		e.mu.Unlock()
		if len(got) >= n || time.Now().After(deadline) {
			if len(got) != n {
				t.Fatalf("%d ends %+v; want %d", len(got), got, n)
			}
			return got
		}
	}
}

// connected are the decisions with the outcome connected.
func (o *decisions) connected() []Decision {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []Decision
	for _, d := range o.seen {
		if d.Outcome == Connected {
			out = append(out, d)
		}
	}
	return out
}

// sized answers each request, after reading its body, with the number of bytes its
// path names, /bytes/<n>; /drop closes the connection with no answer, and /switch
// switches protocols, then reads 300 bytes and writes 700 back.
func sized() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		switch {
		case r.URL.Path == "/drop":
			conn, _, _ := http.NewResponseController(w).Hijack()
			conn.Close()
		case r.URL.Path == "/switch":
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: test\r\nConnection: Upgrade\r\n\r\n")
			brw.Flush()
			io.ReadFull(brw, make([]byte, 300))
			conn.Write(bytes.Repeat([]byte("s"), 700))
		default:
			n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/bytes/"))
			w.Write(bytes.Repeat([]byte("a"), n))
		}
	})
}

// sizedOrigin is a TLS origin, under a certificate of up, and a plain one, each [sized].
func sizedOrigin(t *testing.T, up *CA) (secure, plain *httptest.Server) {
	t.Helper()
	handler := sized()
	secure = httptest.NewUnstartedServer(handler)
	secure.Config.ErrorLog = log.New(io.Discard, "", 0)
	secure.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return up.leaf(hello.ServerName) }}
	secure.StartTLS()
	t.Cleanup(secure.Close)
	plain = httptest.NewServer(handler)
	plain.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(plain.Close)
	return secure, plain
}

// flowProxy is a proxy in observe mode that terminates bearer.example, which gets a
// credential, and paths.example, which has a path rule, against a sized origin, and
// hands tool.example to a sized tool, with its decisions and its ends.
func flowProxy(t *testing.T) (*http.Client, *Proxy, *decisions, *endsSeen) {
	t.Helper()
	up, err := NewCA("upstream")
	if err != nil {
		t.Fatal(err)
	}
	secure, plain := sizedOrigin(t, up)
	seen, ends := &decisions{}, &endsSeen{}
	p, err := Listen("", policy.Observe, nil, nil, seen.observe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	p.ObserveEnds(ends.observe)
	p.dial = (&dials{plain: plain.Listener.Addr().String(), secure: secure.Listener.Addr().String()}).dial
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(up.PEM())
	p.TrustUpstream(roots)
	ca, err := NewCA("test")
	if err != nil {
		t.Fatal(err)
	}
	// A socket path has a short limit on some systems; the test's directory can pass it.
	dir, err := os.MkdirTemp("", "qf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	tool := &http.Server{Handler: sized(), ErrorLog: log.New(io.Discard, "", 0)}
	go tool.Serve(ln)
	t.Cleanup(func() { tool.Close() })
	p.Terminate(ca, []Credential{
		{Name: "bearer", Hosts: []string{"bearer.example"}, Scheme: "bearer", Value: func() []byte { return []byte(fakeKey) }, Stored: true},
	}, map[string][]string{"paths.example": {"/*"}, "tool.example": {"/*"}}, []Tool{{Name: "sized", Hosts: []string{"tool.example"}, Socket: sock}})
	trusted := x509.NewCertPool()
	trusted.AppendCertsFromPEM(ca.PEM())
	proxyURL, _ := url.Parse(p.URL())
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: trusted}, DisableCompression: true, DisableKeepAlives: true}}
	return client, p, seen, ends
}

// TestEachRequestsEndCountsBothWays pins the end of a plain request, of a request on a
// terminated host whose answer is masked and of one on a terminated host with a path
// rule: one each, after its connected decision, with its request id, the request's body
// as sent and the answer's body as received, closed. A request whose host was not
// reached after the dial ends cut.
func TestEachRequestsEndCountsBothWays(t *testing.T) {
	for _, c := range []struct {
		what, url string
		state     string
		answer    int64
	}{
		{"a plain request", "http://paths.example/bytes/700", FlowClosed, 700},
		{"a masked request", "https://bearer.example/bytes/70000", FlowClosed, 70000},
		{"a request with a path rule", "https://paths.example/bytes/1", FlowClosed, 1},
		{"a plain request to a tool", "http://tool.example/bytes/700", FlowClosed, 700},
		{"a request to a tool", "https://tool.example/bytes/700", FlowClosed, 700},
		{"a plain request the host dropped", "http://paths.example/drop", FlowCut, -1},
		{"a terminated request the host dropped", "https://paths.example/drop", FlowCut, -1},
	} {
		t.Run(c.what, func(t *testing.T) {
			client, _, seen, ends := flowProxy(t)
			resp, err := client.Post(c.url, "text/plain", strings.NewReader(strings.Repeat("b", 300)))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			got := ends.wait(t, 1)[0]
			ds := seen.connected()
			if len(ds) != 1 || ds[0].Flow == nil || got.id != ds[0].RequestID || len(got.id) != 32 {
				t.Fatalf("the end %+v of the decisions %+v", got, ds)
			}
			want := c.answer
			if want < 0 {
				// The proxy's 502.
				want = int64(len(body))
			}
			if got.sent != 300 || got.received != want || got.state != c.state {
				t.Errorf("the end %+v; want sent 300, received %d, %s", got, want, c.state)
			}
		})
	}
}

// TestARefusedRequestHasNoEnd pins that a connection or a request the proxy refuses,
// or whose dial failed, gets no end.
func TestARefusedRequestHasNoEnd(t *testing.T) {
	client, p, seen, ends := flowProxy(t)
	p.StoreRules(policy.Enforce, []string{"paths.example"})
	for _, u := range []string{"http://denied.example/", "https://denied.example/", "https://paths.example/bytes/1"} {
		if u == "https://paths.example/bytes/1" {
			// A dial that fails.
			p.dial = func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.OpError{Op: "dial", Err: errors.New("refused")}
			}
		}
		if resp, err := client.Get(u); err == nil {
			resp.Body.Close()
		}
	}
	if n := seen.count(); n != 3 {
		t.Fatalf("%d decisions %+v", n, seen.seen)
	}
	time.Sleep(50 * time.Millisecond)
	if got := ends.wait(t, 0); len(got) != 0 {
		t.Errorf("ends %+v", got)
	}
}

// openTunnel opens a CONNECT to tunnel.example:9000 through p, with the first 10 of
// the 300 bytes it sends in the CONNECT's write, and returns the session's end after
// it read the 700 bytes the host sends back. host is the host's end.
func openTunnel(t *testing.T, p *Proxy) (session net.Conn, read *bufio.Reader, host chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	host = make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		io.ReadFull(c, make([]byte, 300))
		c.Write(bytes.Repeat([]byte("h"), 700))
		host <- c
	}()
	p.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
	}
	session, err = net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	session.SetDeadline(time.Now().Add(5 * time.Second))
	payload := strings.Repeat("c", 300)
	io.WriteString(session, "CONNECT tunnel.example:9000 HTTP/1.1\r\nHost: tunnel.example:9000\r\n\r\n"+payload[:10])
	read = bufio.NewReader(session)
	resp, err := http.ReadResponse(read, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the CONNECT: %v %v", resp, err)
	}
	io.WriteString(session, payload[10:])
	if _, err := io.ReadFull(read, make([]byte, 700)); err != nil {
		t.Fatal(err)
	}
	return session, read, host
}

// TestATunnelsEndCountsBothWays pins a tunnel the proxy does not terminate: its
// decision has a request id, and its end, once both sides closed, has that id, every
// byte after the CONNECT's head as sent, the bytes sent with the head among them, and
// every byte relayed back as received, closed.
func TestATunnelsEndCountsBothWays(t *testing.T) {
	_, p, seen, ends := flowProxy(t)
	session, read, host := openTunnel(t, p)
	h := <-host
	h.Close()
	session.(*net.TCPConn).CloseWrite()
	io.Copy(io.Discard, read)
	got := ends.wait(t, 1)[0]
	ds := seen.connected()
	if len(ds) != 1 || ds[0].Method != http.MethodConnect || got.id != ds[0].RequestID || len(got.id) != 32 {
		t.Fatalf("the end %+v of the decisions %+v", got, ds)
	}
	if want := (end{got.id, 300, 700, FlowClosed}); got != want {
		t.Errorf("the end %+v; want %+v", got, want)
	}
}

// TestATunnelOpenAtCloseIsCut pins a tunnel still open when the proxy closes: it ends
// cut, with the bytes that passed until then.
func TestATunnelOpenAtCloseIsCut(t *testing.T) {
	_, p, _, ends := flowProxy(t)
	openTunnel(t, p)
	p.Close()
	got := ends.wait(t, 1)[0]
	if got.sent != 300 || got.received != 700 || got.state != FlowCut {
		t.Errorf("the end %+v; want 300 sent, 700 received, cut", got)
	}
}

// TestATunnelAReloadClosesIsCut pins the end of a tunnel a reload closes: cut, with the
// bytes so far, and the reload's refused record has the tunnel's request id.
func TestATunnelAReloadClosesIsCut(t *testing.T) {
	_, p, seen, ends := flowProxy(t)
	openTunnel(t, p)
	opened := seen.connected()
	if len(opened) != 1 || opened[0].Method != http.MethodConnect {
		t.Fatalf("the connected decisions %+v", opened)
	}
	refused := p.SetPolicy(policy.Enforce, nil, []string{"tunnel.example"}, nil, nil)
	if len(refused) != 1 || refused[0].Outcome != Refused || refused[0].RequestID != opened[0].RequestID {
		t.Errorf("the reload refused %+v; want the tunnel %s", refused, opened[0].RequestID)
	}
	got := ends.wait(t, 1)[0]
	if got.id != opened[0].RequestID || got.sent != 300 || got.received != 700 || got.state != FlowCut {
		t.Errorf("the end %+v; want %s, 300 sent, 700 received, cut", got, opened[0].RequestID)
	}
}

// TestASwitchedRequestCountsBothWays pins a plain request to a tool that switches
// protocols: the bytes after the switch count, each way.
func TestASwitchedRequestCountsBothWays(t *testing.T) {
	client, _, _, ends := flowProxy(t)
	req, _ := http.NewRequest(http.MethodGet, "http://tool.example/switch", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "test")
	// With no timeout, so the switched body is one the client writes to.
	resp, err := (&http.Client{Transport: client.Transport}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rwc, ok := resp.Body.(io.ReadWriteCloser)
	if resp.StatusCode != http.StatusSwitchingProtocols || !ok {
		t.Fatalf("%d, a body to write %v", resp.StatusCode, ok)
	}
	io.WriteString(rwc, strings.Repeat("u", 300))
	if _, err := io.ReadFull(rwc, make([]byte, 700)); err != nil {
		t.Fatal(err)
	}
	rwc.Close()
	got := ends.wait(t, 1)[0]
	if got.sent != 300 || got.received != 700 || got.state != FlowClosed {
		t.Errorf("the end %+v; want 300 sent, 700 received, closed", got)
	}
}

// TestARunAPIRequestsEndCountsBothWays pins the route to the run API: a POST's body as
// sent and the answer's body as received, closed, and a file that fails part way, cut
// with the bytes the caller got.
func TestARunAPIRequestsEndCountsBothWays(t *testing.T) {
	for _, c := range []struct {
		what, method, path string
		answer             *server.RunAPIAnswer
		want               end
	}{
		{"an answer", http.MethodPost, "/verdict", &server.RunAPIAnswer{Status: http.StatusOK, Header: http.Header{}, Body: bytes.Repeat([]byte("v"), 700)}, end{sent: 300, received: 700, state: FlowClosed}},
		{"a file", http.MethodGet, "/artifacts/v/files/f", &server.RunAPIAnswer{Status: http.StatusOK, Header: http.Header{}, File: io.NopCloser(strings.NewReader(strings.Repeat("f", 7000)))}, end{received: 7000, state: FlowClosed}},
		{"a file that fails", http.MethodGet, "/artifacts/v/files/f", &server.RunAPIAnswer{Status: http.StatusOK, Header: http.Header{}, File: io.NopCloser(io.MultiReader(strings.NewReader("byte"), failing{errors.New("the stream failed")}))}, end{received: 4, state: FlowCut}},
	} {
		t.Run(c.what, func(t *testing.T) {
			r := startRoute(t, &RunAPI{}, func(context.Context, string, string, []byte, bool) (*server.RunAPIAnswer, error) {
				return c.answer, nil
			})
			ends := &endsSeen{}
			r.p.ObserveEnds(ends.observe)
			var body io.Reader
			if c.method == http.MethodPost {
				body = strings.NewReader(`{"v":"` + strings.Repeat("x", 292) + `"}`)
			}
			req, _ := http.NewRequest(c.method, routeURL(c.path), body)
			if c.method == http.MethodPost {
				req.Header.Set("Content-Type", "application/json")
			}
			if resp, err := r.client().Do(req); err == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			got := ends.wait(t, 1)[0]
			r.mu.Lock()
			d := r.decisions
			r.mu.Unlock()
			if len(d) != 1 || got.id != d[0].RequestID {
				t.Fatalf("the end %+v of the decisions %+v", got, d)
			}
			c.want.id = got.id
			if got != c.want {
				t.Errorf("the end %+v; want %+v", got, c.want)
			}
		})
	}
}
