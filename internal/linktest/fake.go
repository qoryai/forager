package linktest

import (
	"bufio"
	"cmp"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/server"
)

// The paths the fake gateway lists in its discovery.
const (
	EventsPath = "/v1/events"
	RunPath    = "/v1/run-configuration"
)

// ProxySecret is the proxy secret a fake gateway's default run answer gives on the
// local link.
const ProxySecret = "fake-proxy-secret-0123456789abcdef"

// StackProxySecret is the stack proxy secret a fake gateway's default run answer
// contains on the local link.
const StackProxySecret = "fake-stack-proxy-secret-0123456789abcdef"

// PushProxySecret is the push proxy secret of a run answer [WithPush] makes on the
// local link.
const PushProxySecret = "fake-push-proxy-secret-0123456789abcdef"

// WithPush makes a, a run answer of [RunAnswer] or [RemoteRunAnswer], the answer of a
// run with a push credential: its applied lists push-1 on git.example with purpose
// push, and on the local link it has the push proxy secret PushProxySecret.
func WithPush(a map[string]any, local bool) map[string]any {
	applied, _ := a["applied"].(map[string]any)
	creds, _ := applied["credentials"].([]any)
	applied["credentials"] = append(creds, map[string]any{"name": "push-1", "hosts": []string{"git.example"}, "scheme": "basic", "paths": []string{"/example-org/app.git/*"}, "purpose": "push"})
	if local {
		a["push_proxy_secret"] = PushProxySecret
	}
	return a
}

// Reply is one answer of the fake gateway: its status, its body, marshalled as JSON
// unless it is a []byte, none when nil, and headers of its own beside the digest; and,
// on a separate gateway, how it is signed.
type Reply struct {
	Status int
	Body   any
	Header http.Header
	// Signing is how a separate gateway signs this answer, [SignedOwn] by default, which
	// [Fake.AnswerUnderUnnamedKey] changes for every answer.
	Signing Signing
	// Drop closes the request's connection with no answer, as a gateway that stops
	// while the request is on its way. A join with Drop and the status 200 or 403 is
	// numbered all the same.
	Drop bool
}

// Signing is how a fake separate gateway signs one answer.
type Signing int

// The ways a fake separate gateway signs an answer.
const (
	// SignedOwn is the fake's way for every answer: its own key, unless
	// [Fake.AnswerUnderUnnamedKey] says otherwise.
	SignedOwn Signing = iota
	// SignedUnnamed is a signature under a key no run key of the fake's names.
	SignedUnnamed
	// Unsigned is no signature.
	Unsigned
)

// Fake is a scriptable gateway on a local link, or a separate one, [StartRemoteFake]:
// it answers discovery, run requests, reloads and batches as
// contracts/forager/v1/README.md §The gateway's link says, and records what it
// received. The local link's proxy is a listener on loopback that records the preamble
// every connection opens with, and answers every request on it 200 "ok". Every answer
// carries the run-configuration digest set with SetRunDigest, and the On functions
// replace an answer; each may be set before the session runs.
type Fake struct {
	*Gateway

	proxy net.Listener

	mu sync.Mutex
	// interval is the heartbeat interval the discovery announces, in seconds.
	interval  int
	proxyAddr string
	runDigest string
	digests   []string
	// onDiscovery answers a request of the discovery; a Reply with no Status and no Drop
	// leaves the answer to the fake.
	onDiscovery func() Reply
	onRun       func(server.LinkRunRequest) Reply
	onReload    func(runID string) Reply
	onBatch     func([]map[string]any) Reply
	onJoin      func(Join) Reply
	// onSwitch serves POST <run.url>/<run_id>/image; switches are the requests.
	onSwitch func(Switch) Reply
	switches []Switch
	// onTranscript serves GET <run.url>/<run_id>/transcript; transcripts are the run
	// ids of those requests.
	onTranscript func(runID string) Reply
	transcripts  []string
	// origin is a separate gateway's, https and its one address; empty on the local
	// link. prefix begins every path of its link, /qory-link; empty on the local link.
	origin    string
	prefix    string
	remote    *remote
	requests  []server.LinkRunRequest
	raw       [][]byte
	batches   [][]map[string]any
	reloads   []string
	runIDs    []string
	bearers   []string
	preambles []string
	proxied   []string
	sessions  []string
	connects  []string
	onConnect Connect
	joins     []Join
	answered  int
	// numbered counts the joins of each run answered 200 or 403, by run id; model is the
	// default_model_provider_credential_name of each run's run answer.
	numbered map[string]int
	model    map[string]string
}

// Join is one join request the fake received: the run id of its path, its body, and the
// number of batches the fake had answered when it arrived.
type Join struct {
	RunID    string
	Request  server.LinkJoinRequest
	Answered int
}

// Switch is one switch_image request the fake received: the run id of its path and the
// reference of its body.
type Switch struct {
	RunID string
	Ref   string
}

// StartFake starts a fake gateway with a heartbeat interval of one second, until the
// test ends.
func StartFake(t testing.TB) *Fake {
	t.Helper()
	f := &Fake{interval: 1}
	ln, err := net.Listen("tcp", link.Loopback)
	if err != nil {
		t.Fatal(err)
	}
	f.proxy = ln
	t.Cleanup(func() { ln.Close() })
	go f.serveProxy()
	f.Gateway = Start(t, http.HandlerFunc(f.serve))
	return f
}

// Local is the link as a session receives it, with the gateway's proxy.
func (f *Fake) Local() link.Local {
	l := f.Gateway.Local()
	l.Proxy = f.ProxyAddr()
	return l
}

// ProxyAddr is the fake proxy's address, which the discovery names.
func (f *Fake) ProxyAddr() string {
	if f.proxy == nil {
		return ""
	}
	return f.proxy.Addr().String()
}

// SetDiscoveryProxy sets the proxy address the discovery names, in place of the fake
// proxy's own.
func (f *Fake) SetDiscoveryProxy(addr string) {
	f.mu.Lock()
	f.proxyAddr = addr
	f.mu.Unlock()
}

// SetInterval sets the heartbeat interval the discovery announces, in seconds.
func (f *Fake) SetInterval(seconds int) {
	f.mu.Lock()
	f.interval = seconds
	f.mu.Unlock()
}

// BatchDigests are the run-configuration digests the batches received carried, one per
// batch, empty for none.
func (f *Fake) BatchDigests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.digests)
}

// SetRunDigest sets the run-configuration digest every answer carries from now on.
func (f *Fake) SetRunDigest(d string) {
	f.mu.Lock()
	f.runDigest = d
	f.mu.Unlock()
}

// OnDiscovery sets the answer to a request of the discovery; a Reply with no Status and
// no Drop is the fake's default answer.
func (f *Fake) OnDiscovery(h func() Reply) { f.mu.Lock(); f.onDiscovery = h; f.mu.Unlock() }

// OnRun replaces the answer to a run request, [Fake.RunAnswer] by default.
func (f *Fake) OnRun(h func(server.LinkRunRequest) Reply) { f.mu.Lock(); f.onRun = h; f.mu.Unlock() }

// OnReload replaces the answer to a reload, a reload answer of no policy by default.
func (f *Fake) OnReload(h func(runID string) Reply) { f.mu.Lock(); f.onReload = h; f.mu.Unlock() }

// OnJoin replaces the answer to a join request, which by default is 200 with the run's
// next session number and the request's model_provider_credential_name, else the run
// answer's, and none for a request whose model_key is false. A request with model_key
// false and a model_provider_credential_name is 400 invalid_request, as the gateway's
// schema refuses it. A reply of 200 or 403 numbers the join.
func (f *Fake) OnJoin(h func(Join) Reply) { f.mu.Lock(); f.onJoin = h; f.mu.Unlock() }

// OnTranscript replaces the answer to a transcript request, by default a 404
// not_found, the answer to a run that continues no paused run.
func (f *Fake) OnTranscript(h func(runID string) Reply) {
	f.mu.Lock()
	f.onTranscript = h
	f.mu.Unlock()
}

// Transcripts are the run ids of the transcript requests received, in order.
func (f *Fake) Transcripts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.transcripts)
}

// OnSwitch replaces the answer to a switch_image request: by default a 200 with the
// request's reference by reference, under no runtime, with no nested Docker.
func (f *Fake) OnSwitch(h func(Switch) Reply) { f.mu.Lock(); f.onSwitch = h; f.mu.Unlock() }

// Switches are the switch_image requests received, in order.
func (f *Fake) Switches() []Switch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.switches)
}

// Joins are the join requests received, in order.
func (f *Fake) Joins() []Join {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.joins)
}

// OnBatch replaces the answer to a batch, a 200 by default.
func (f *Fake) OnBatch(h func([]map[string]any) Reply) { f.mu.Lock(); f.onBatch = h; f.mu.Unlock() }

// Requests are the run requests received, decoded.
func (f *Fake) Requests() []server.LinkRunRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// RawRequests are the bodies of the run requests received, as they came.
func (f *Fake) RawRequests() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.raw)
}

// Batches are the batches received, each its events decoded.
func (f *Fake) Batches() [][]map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.batches)
}

// Events are the events of every batch received, in order.
func (f *Fake) Events() []map[string]any {
	var out []map[string]any
	for _, b := range f.Batches() {
		out = append(out, b...)
	}
	return out
}

// Reloads are the run ids of the reloads received.
func (f *Fake) Reloads() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reloads)
}

// RunIDs are the X-Qory-Run-Id values the batches received carried, in order, joined
// by a comma when one carried several, empty for none.
func (f *Fake) RunIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.runIDs)
}

// Bearers are the values of Authorization every request of a separate gateway's link
// carried, in order, joined by a comma when one carried several, empty for none.
func (f *Fake) Bearers() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.bearers)
}

// Preambles are the first lines of the connections the fake proxy received, without
// their newline.
func (f *Fake) Preambles() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.preambles)
}

// Proxied are the request lines the fake proxy answered, CONNECT aside.
func (f *Fake) Proxied() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.proxied)
}

// Sessions are the link.QorySessionHeader values of each request the fake proxy read
// after a connection's preamble, in order, joined with commas: empty for none.
func (f *Fake) Sessions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sessions)
}

// Connects are the host:port of each CONNECT the fake proxy received, in order.
func (f *Fake) Connects() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.connects)
}

// Connect decides a CONNECT the fake proxy receives for hostport: the address of the
// listener the tunnel reaches, or empty to answer 403 with the line a gateway's proxy
// writes for a host its policy denies.
type Connect func(hostport string) (addr string)

// defaultConnect decides the CONNECTs of every fake with no OnConnect; nil denies them.
var defaultConnect atomic.Pointer[Connect]

// SetConnect sets how every fake with no OnConnect decides a CONNECT; nil denies every
// one.
func SetConnect(c Connect) { defaultConnect.Store(&c) }

// OnConnect sets how the fake decides a CONNECT, in place of SetConnect's.
func (f *Fake) OnConnect(c Connect) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onConnect = c
}

// tunnel answers a CONNECT for hostport, read from r on w: 403 with a gateway's line
// for a host the fake denies, 502 with the dial's error when the address the decision
// gives does not connect, as the gateway's proxy does, or 200 and then a tunnel to that
// address, until either side ends.
func (f *Fake) tunnel(w io.ReadWriter, r *bufio.Reader, hostport string) {
	f.mu.Lock()
	f.connects = append(f.connects, hostport)
	decide := f.onConnect
	f.mu.Unlock()
	if decide == nil {
		if c := defaultConnect.Load(); c != nil {
			decide = *c
		}
	}
	addr := ""
	if decide != nil {
		addr = decide(hostport)
	}
	var up net.Conn
	if addr != "" {
		var err error
		if up, err = dialAddress(addr); err != nil {
			line := "upstream: " + err.Error() + "\n"
			io.WriteString(w, "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: "+strconv.Itoa(len(line))+"\r\nConnection: close\r\n\r\n"+line)
			return
		}
	}
	if up == nil {
		host, port, _ := net.SplitHostPort(hostport)
		line := "qory: egress to " + host + ":" + port + " denied by policy (mode enforce)\n"
		io.WriteString(w, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: "+strconv.Itoa(len(line))+"\r\nConnection: close\r\n\r\n"+line)
		return
	}
	defer up.Close()
	if _, err := io.WriteString(w, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		io.Copy(w, up)
		close(done)
	}()
	io.Copy(up, r)
	if c, ok := up.(*net.TCPConn); ok {
		c.CloseWrite()
	}
	<-done
}

// dialAddress connects to addr, an IP address and a port. The fake resolves no host
// name: a name fails as a lookup the resolver did not find, and no query reaches DNS.
func dialAddress(addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err == nil && net.ParseIP(host) == nil {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
	}
	return net.Dial("tcp", addr)
}

// RunAnswer is the fake's default answer to a run request on the local link: the
// request's run id and labels, no policy, with the members of policy_applied of none,
// the proxy secret ProxySecret, the stack proxy secret StackProxySecret, and behind a
// wall the image the request's start image names, or else its default, none when it
// names neither.
func RunAnswer(req server.LinkRunRequest) map[string]any {
	labels := req.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	a := RemoteRunAnswer(req)
	a["labels"], a["proxy_secret"], a["stack_proxy_secret"] = labels, ProxySecret, StackProxySecret
	return a
}

// RemoteRunAnswer is the fake's default answer to a run request behind a separate
// gateway: [RunAnswer] without the labels, which are the starter's registration's, and
// without a proxy secret, since the run key opens the proxy's connections.
func RemoteRunAnswer(req server.LinkRunRequest) map[string]any {
	a := map[string]any{
		"version": 1, "run_id": req.RunID,
		"applied": map[string]any{"mode": "observe", "allow": []string{}, "deny": []string{}, "source": "none"},
	}
	if req.Wall && req.Images != nil && (req.Images.Default != "" || req.Images.Start != "") {
		// The run starts in the start image when the request has one, as at a gateway.
		name := cmp.Or(req.Images.Start, req.Images.Default)
		img := map[string]any{"ref": name}
		for _, d := range req.Images.Definitions {
			if d.Name == name {
				img = map[string]any{"name": d.Name, "ref": d.Ref}
				if d.Runtime != "" {
					img["runtime"] = d.Runtime
				}
				if d.Docker {
					img["docker"] = true
				}
			}
		}
		a["image"] = img
	}
	return a
}

// Refusal is the body of a coded refusal on the link.
func Refusal(code, from string, names ...string) map[string]any {
	r := map[string]any{"error": code, "from": from}
	if len(names) > 0 {
		r["names"] = names
	}
	return r
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	discovery, runPath, eventsPath := server.WellKnown, f.prefix+RunPath, f.prefix+EventsPath
	var reply Reply
	if f.remote != nil {
		discovery = link.RemoteDiscoveryPath
		f.bearers = append(f.bearers, strings.Join(r.Header.Values("Authorization"), ","))
	}
	switch {
	case f.remote != nil && !f.remote.bearer(r.Header.Values("Authorization")):
		// As the real gateway refuses a bearer value that is no run key it accepts.
		reply = Reply{Status: 400, Body: map[string]any{"error": "run_key_invalid", "from": "gateway", "message": "the gateway refused the run: run_key_invalid"}}
	case r.Method == http.MethodGet && r.URL.Path == discovery:
		origin, proxy := server.LocalOrigin, f.ProxyAddr()
		if f.origin != "" {
			// A separate gateway lists its own origin, and names its one address as its
			// proxy.
			origin, proxy = f.origin, r.Host
		}
		if f.proxyAddr != "" {
			proxy = f.proxyAddr
		}
		reply = Reply{Status: 200, Body: map[string]any{
			"version": 1,
			"events":  map[string]any{"url": origin + eventsPath, "types": []string{"*"}, "interval_seconds": f.interval},
			"run":     map[string]any{"url": origin + runPath},
			"proxy":   map[string]any{"address": proxy},
		}}
		if h := f.onDiscovery; h != nil {
			f.mu.Unlock()
			if r := h(); r.Status != 0 || r.Drop {
				reply = r
			}
			f.mu.Lock()
		}
	case r.Method == http.MethodPost && r.URL.Path == runPath:
		var req server.LinkRunRequest
		json.Unmarshal(body, &req)
		f.requests = append(f.requests, req)
		f.raw = append(f.raw, body)
		switch h := f.onRun; {
		case h != nil:
			f.mu.Unlock()
			reply = h(req)
			f.mu.Lock()
		case f.remote != nil:
			reply = Reply{Status: 200, Body: RemoteRunAnswer(req)}
		default:
			reply = Reply{Status: 200, Body: RunAnswer(req)}
		}
		if body, ok := reply.Body.(map[string]any); ok && reply.Status == 200 {
			if f.model == nil {
				f.model = map[string]string{}
			}
			f.model[req.RunID], _ = body["default_model_provider_credential_name"].(string)
		}
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, runPath+"/") && strings.HasSuffix(r.URL.Path, "/sessions"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, runPath+"/"), "/sessions")
		var req server.LinkJoinRequest
		json.Unmarshal(body, &req)
		j := Join{RunID: id, Request: req, Answered: f.answered}
		f.joins = append(f.joins, j)
		if f.numbered == nil {
			f.numbered = map[string]int{}
		}
		switch h := f.onJoin; {
		case !req.ModelKey && req.ModelProviderCredentialName != "":
			reply = Reply{Status: 400, Body: map[string]any{"error": "invalid_request", "from": "gateway", "message": "the gateway refused the run: invalid_request"}}
		case h != nil:
			f.mu.Unlock()
			reply = h(j)
			f.mu.Lock()
		case req.Build:
			// The gateway numbers no build join.
			reply = Reply{Status: 200, Body: map[string]any{"version": 1, "build": true}}
		default:
			// A join with no model key gets none, as the gateway answers it.
			model := req.ModelProviderCredentialName
			if model == "" && req.ModelKey {
				model = f.model[id]
			}
			a := map[string]any{"version": 1, "session": f.numbered[id] + 1}
			if model != "" {
				a["model_provider_credential_name"] = model
			}
			reply = Reply{Status: 200, Body: a}
		}
		if (reply.Status == 200 || reply.Status == 403) && !req.Build {
			f.numbered[id]++
		}
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, runPath+"/") && strings.HasSuffix(r.URL.Path, "/image"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, runPath+"/"), "/image")
		var req server.LinkSwitchImageRequest
		json.Unmarshal(body, &req)
		sw := Switch{RunID: id, Ref: req.Ref}
		f.switches = append(f.switches, sw)
		if h := f.onSwitch; h != nil {
			f.mu.Unlock()
			reply = h(sw)
			f.mu.Lock()
		} else {
			// The switched image: the reference, under no runtime of the machine's.
			reply = Reply{Status: 200, Body: map[string]any{"version": 1, "image": map[string]any{"ref": req.Ref, "reference": true}}}
		}
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, runPath+"/") && strings.HasSuffix(r.URL.Path, "/transcript"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, runPath+"/"), "/transcript")
		f.transcripts = append(f.transcripts, id)
		if h := f.onTranscript; h != nil {
			f.mu.Unlock()
			reply = h(id)
			f.mu.Lock()
		} else {
			reply = Reply{Status: 404, Body: map[string]any{"error": "not_found", "from": "gateway", "message": "the gateway has no transcript for this run"}}
		}
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, runPath+"/"):
		id := strings.TrimPrefix(r.URL.Path, runPath+"/")
		f.reloads = append(f.reloads, id)
		if h := f.onReload; h != nil {
			f.mu.Unlock()
			reply = h(id)
			f.mu.Lock()
		} else {
			reply = Reply{Status: 200, Body: map[string]any{"version": 1, "applied": map[string]any{"mode": "observe", "allow": []string{}, "deny": []string{}, "source": "none"}}}
		}
	case r.Method == http.MethodPost && r.URL.Path == eventsPath:
		var evs []map[string]any
		json.Unmarshal(body, &evs)
		f.batches = append(f.batches, evs)
		f.digests = append(f.digests, r.Header.Get(server.HeaderRunConfiguration))
		f.runIDs = append(f.runIDs, strings.Join(r.Header.Values(server.HeaderRunID), ","))
		if h := f.onBatch; h != nil {
			f.mu.Unlock()
			reply = h(evs)
			f.mu.Lock()
		} else {
			reply = Reply{Status: 200}
		}
	default:
		reply = Reply{Status: 404}
	}
	// A handler may have set the digest while it answered.
	digest := f.runDigest
	rm := f.remote
	f.mu.Unlock()
	if reply.Drop {
		if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
			c.Close()
		}
		return
	}
	for k, v := range reply.Header {
		w.Header()[k] = v
	}
	if digest != "" && reply.Status != http.StatusGone {
		w.Header().Set(server.HeaderRunConfiguration, digest)
	}
	var out []byte
	switch b := reply.Body.(type) {
	case nil:
	case []byte:
		out = b
	default:
		out, _ = json.Marshal(b)
	}
	if out != nil {
		w.Header().Set("Content-Type", "application/json")
	}
	if rm != nil {
		rm.sign(w.Header(), r, body, reply.Status, out, reply.Signing)
	}
	w.WriteHeader(reply.Status)
	w.Write(out)
	if r.Method == http.MethodPost && r.URL.Path == eventsPath {
		f.mu.Lock()
		f.answered++
		f.mu.Unlock()
	}
}

// serveProxy answers every connection to the fake proxy: it records the first line,
// then answers each HTTP request it reads with 200 "ok".
func (f *Fake) serveProxy() {
	for {
		c, err := f.proxy.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			r := bufio.NewReader(c)
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			f.mu.Lock()
			f.preambles = append(f.preambles, strings.TrimSuffix(line, "\n"))
			f.mu.Unlock()
			if !strings.HasPrefix(line, link.RelayPreamble+" ") {
				// No preamble: the line is the request's own.
				f.mu.Lock()
				f.proxied = append(f.proxied, strings.TrimSpace(line))
				f.mu.Unlock()
				io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
				return
			}
			f.answerProxied(c, r)
		}()
	}
}

// answerProxied answers each HTTP request it reads from r, after a connection's
// preamble, with 200 "ok" on w, and records its request line; after a request with
// Connection: close it answers no other, as a proxy does. A CONNECT is answered by
// [Fake.tunnel], and is the connection's last request.
func (f *Fake) answerProxied(w io.ReadWriter, r *bufio.Reader) {
	for {
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		if req.Method == http.MethodConnect {
			f.tunnel(w, r, req.Host)
			return
		}
		io.Copy(io.Discard, req.Body)
		f.mu.Lock()
		f.proxied = append(f.proxied, req.Method+" "+req.RequestURI)
		f.sessions = append(f.sessions, strings.Join(req.Header.Values(link.QorySessionHeader), ","))
		f.mu.Unlock()
		if req.Close {
			io.WriteString(w, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			return
		}
		if _, err := io.WriteString(w, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"); err != nil {
			return
		}
	}
}
