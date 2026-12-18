package session_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/receiver"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/session"
)

// The runs of this file are end to end: a real session.Run speaks to a real gateway,
// gateway.Start, on its local link, the gateway alone without a server and then in
// front of a server of the contract, the reference receiver.

// realGateway is a gateway the spec's run speaks to, started with cfg, which keeps each
// run's record, events.jsonl, in the spec's run directory beside the session's own.
type realGateway struct {
	g *gateway.Gateway

	mu      sync.Mutex
	reports []string
}

// startGateway starts a gateway with cfg for the spec's run and points the spec at it,
// until the test ends.
func startGateway(t *testing.T, sp *runSpec, cfg gateway.Config) *realGateway {
	t.Helper()
	rg := &realGateway{}
	runs := sp.RunsDir
	cfg.RunDir = func(id string) string { return filepath.Join(runs, id) }
	cfg.Report = func(l string) {
		t.Log("the gateway reported:", l)
		rg.mu.Lock()
		rg.reports = append(rg.reports, l)
		rg.mu.Unlock()
	}
	g, err := gateway.Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	rg.g = g
	t.Cleanup(func() { rg.close(t) })
	sp.Gateway = session.LocalGateway(g.LocalLink())
	return rg
}

// close ends the gateway, which numbers each run's last events, and says what its runs
// came to.
func (rg *realGateway) close(t *testing.T) gateway.Delivery {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	d, err := rg.g.Close(ctx)
	if err != nil {
		t.Errorf("the gateway's close: %v", err)
	}
	return d
}

// record is the gateway's record of a run: its events.jsonl, decoded.
func record(t *testing.T, res *session.Result) []map[string]any {
	t.Helper()
	f, err := os.Open(filepath.Join(res.Dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

// TestARunThroughARealGateway is a run end to end through the gateway alone: the
// gateway opens it with the machine's policy, the agent's request reaches the gateway's
// proxy through the forwarder and is decided there, the gateway numbers the run's
// stream, the session's events among it, and its record and the session's agree on
// what happened, run.started's machine and setup among it; nothing is undelivered and no secret is in either.
func TestARunThroughARealGateway(t *testing.T) {
	sp := spec(t, "FAKE_DENIED_URL=http://denied.invalid/a", "FAKE_EXIT=0")
	sp.Labels = map[string]string{"repository": "example-namespace/project"}
	sp.Machine, sp.OpenSpec.Setup = "aws-ec2", event.SetupOutside
	rg := startGateway(t, &sp, gateway.Config{Version: "test", Heartbeat: time.Second,
		Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.example"}}}})
	res, closed, err := runWithSettingsEnvClosed(t, sp)
	if err != nil {
		t.Fatal(err)
	}
	if d := rg.close(t); d != (gateway.Delivery{}) {
		t.Errorf("delivery %+v", d)
	}
	if res.ExitCode != 0 || res.State != "succeeded" || res.RunClosed || closed.Undelivered != 0 {
		t.Errorf("result %+v", res)
	}
	own, numbered := events(t, res), record(t, res)
	if got := types(numbered); len(got) < 4 || got[0] != "dev.qory.run.started" || got[1] != "dev.qory.run.policy_applied" || got[len(got)-1] != "dev.qory.run.exited" {
		t.Fatalf("the gateway's record %v", got)
	}
	if !slices.Equal(types(own), ofTypes(numbered, types(own))) {
		t.Errorf("the session recorded %v, the gateway numbered %v", types(own), types(numbered))
	}
	if l := data(numbered[0])["labels"].(map[string]any); l["repository"] != "example-namespace/project" {
		t.Errorf("run.started labels %v", l)
	}
	if d := data(numbered[0]); d["machine"] != "aws-ec2" || d["setup"] != "outside" {
		t.Errorf("run.started machine %v, setup %v", d["machine"], d["setup"])
	}
	if _, ok := data(numbered[0])["credential"]; ok {
		t.Errorf("run.started %v has a credential member", data(numbered[0]))
	}
	applied := data(numbered[1])
	if applied["mode"] != "enforce" || applied["source"] != "config" || fmt.Sprint(applied["allow"]) != "[api.example]" || applied["variables"] == nil {
		t.Errorf("policy_applied %v", applied)
	}
	egress := ofType(numbered, "dev.qory.run.egress")
	if len(egress) != 1 || data(egress[0])["host"] != "denied.invalid" || data(egress[0])["decision"] != "denied" {
		t.Errorf("run.egress %v", egress)
	}
}

// ofTypes are the types of the events of evs whose type is among those given, in order.
func ofTypes(evs []map[string]any, among []string) []string {
	var out []string
	for _, ty := range types(evs) {
		if slices.Contains(among, ty) {
			out = append(out, ty)
		}
	}
	return out
}

// TestOneRuntimeEventDoesNotEndARun pins that a real gateway takes every batch of a run
// whose runtime prints a denial with a message of 3 MiB, over the gateway's 2 MiB
// batch, and a denial of a tool_use with no name: the first denial's message is cut at
// 64 KiB, and the second denial, which has no tool, is not sent. The run succeeds.
func TestOneRuntimeEventDoesNotEndARun(t *testing.T) {
	denial := func(id, content string) string {
		return `{"type":"user","session_id":"fake","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"` + id + `","content":"` + content + `","is_error":true}]},"tool_result_meta":[{"id":"` + id + `","permission_decision":{"decision":"reject","source":"config"}}]}`
	}
	lines := strings.Join([]string{
		`{"type":"assistant","session_id":"fake","message":{"id":"msg_1","role":"assistant","content":[{"type":"tool_use","id":"toolu_L","name":"Bash","input":{"command":"ls"}},{"type":"tool_use","id":"toolu_N","input":{"command":"ls"}}]}}`,
		denial("toolu_L", strings.Repeat("a", 3<<20)),
		denial("toolu_N", "Denied by a rule"),
	}, "\n")
	file := filepath.Join(t.TempDir(), "lines")
	if err := os.WriteFile(file, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	sp := spec(t, "FAKE_LINES_FILE="+file, "FAKE_EXIT=0")
	rg := startGateway(t, &sp, gateway.Config{Version: "test", Heartbeat: time.Second})
	res, closed, err := runWithSettingsEnvClosed(t, sp)
	if err != nil {
		t.Fatal(err)
	}
	if d := rg.close(t); d != (gateway.Delivery{}) {
		t.Errorf("delivery %+v", d)
	}
	if res.State != "succeeded" || res.RunClosed || closed.Undelivered != 0 {
		t.Errorf("result %+v, undelivered %d", res, closed.Undelivered)
	}
	denied := ofType(record(t, res), "dev.qory.runtime.tool_denied")
	if len(denied) != 1 {
		t.Fatalf("the gateway's record has %d tool_denied, want the one with a tool", len(denied))
	}
	d := data(denied[0])
	if msg, _ := d["message"].(string); d["tool"] != "Bash" || d["tool_use_id"] != "toolu_L" || len(msg) != 64<<10 {
		t.Errorf("tool_denied %v, a message of %d bytes", d["tool_use_id"], len(msg))
	}
}

// TestARealGatewayAcceptsLabelsWithAMaskedValue pins run.started's labels in a run
// whose masker has a value, as qory adds an --env value, inside a label's value, and a
// label value with a key in the shape of a GitHub token: the labels stay as the gateway
// registered them, so the gateway takes every batch and nothing is undelivered, while
// about's title, which has the value too, is *** in both records.
func TestARealGatewayAcceptsLabelsWithAMaskedValue(t *testing.T) {
	const envValue = "fake-env-value-0123"
	ghp := "ghp_" + strings.Repeat("x", 36)
	sp := spec(t, "FAKE_EXIT=0")
	sp.Masker = maskerOf(t, envValue)
	sp.Labels = map[string]string{"repository": "example-org/" + envValue, "key": ghp}
	sp.About = &session.About{Kind: "task", Title: "deploy " + envValue}
	rg := startGateway(t, &sp, gateway.Config{Version: "test", Heartbeat: time.Second,
		Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.example"}}}})
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if d := rg.close(t); d != (gateway.Delivery{}) {
		t.Errorf("delivery %+v", d)
	}
	if res.ExitCode != 0 || res.RunClosed {
		t.Errorf("result %+v", res)
	}
	for where, evs := range map[string][]map[string]any{"the session's record": events(t, res), "the gateway's record": record(t, res)} {
		started := ofType(evs, event.RunStarted)
		if len(started) != 1 {
			t.Fatalf("%s: %d run.started", where, len(started))
		}
		d := data(started[0])
		if l, _ := d["labels"].(map[string]any); l["repository"] != "example-org/"+envValue || l["key"] != ghp {
			t.Errorf("%s: run.started labels %v", where, d["labels"])
		}
		if about, _ := d["about"].(map[string]any); about == nil || about["title"] != "deploy ***" {
			t.Errorf("%s: run.started about %v", where, d["about"])
		}
	}
	rg.mu.Lock()
	defer rg.mu.Unlock()
	for _, l := range rg.reports {
		if strings.Contains(l, "labels are not the run's") {
			t.Errorf("the gateway refused a batch: %s", l)
		}
	}
}

// TestARealGatewayRefusesARunThatNeedsAWall pins wall_required end to end: a machine
// policy with path rules and a run without a wall is no run, with the refusal's text
// word for word, and no run at the gateway.
func TestARealGatewayRefusesARunThatNeedsAWall(t *testing.T) {
	sp := spec(t)
	sp.RunID = "0191f2a4-3c5e-7b8d-9e0f-1a2b3c4d5e6f"
	startGateway(t, &sp, gateway.Config{Policy: &gateway.Policy{Version: 1,
		Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.example"}, Paths: map[string][]string{"api.example": {"/v1/*"}}}}})
	_, err := run(context.Background(), sp)
	const want = "run it with a wall: the policy selects tools or has path rules, and without a wall a program that ignores the proxy is bound by neither"
	if err == nil || err.Error() != want {
		t.Fatalf("%v, want %q", err, want)
	}
	if got := types(record(t, &session.Result{Dir: filepath.Join(sp.RunsDir, sp.RunID)})); len(got) != 0 {
		t.Errorf("the gateway recorded %v", got)
	}
	if own := events(t, &session.Result{Dir: filepath.Join(sp.RunsDir, sp.RunID)}); len(own) != 0 {
		t.Errorf("the session recorded %v", types(own))
	}
}

// control is a server of the contract in front of the reference receiver, with a run
// configuration the test may change during a run, and a 410 to every delivery.
type control struct {
	srv   *httptest.Server
	key   *accesskey.Key
	pin   accesskey.Pin
	store *receiver.File
	// closed answers every delivery a signed 410 run_closed, a server's 410 with a
	// code; closeOnFetch sets closed once a run registers; limit admits no instance;
	// stop answers every registration and delivery a signed 410 without a code; idUsed
	// answers every registration a signed 409 run_id_used.
	closed, closeOnFetch, limit, stop, idUsed atomic.Bool
	// gone counts the deliveries closed answered.
	gone atomic.Int32
	// goneOnFetch answers every registration a signed 410 run_closed.
	goneOnFetch atomic.Bool
	// runAPI serves the paths of [runAPIAnswers].
	runAPI atomic.Bool
	// hostCalls are the host calls the control got.
	hostCalls hostCallLog

	mu  sync.Mutex
	run []byte
	// sessionValues, set before the gateway starts, are the values the control seals
	// for the run configuration's session secrets, by name; nil serves no secrets
	// endpoint.
	sessionValues map[string]string
}

func newControl(t *testing.T) *control {
	t.Helper()
	key, signer := mustKey(t), mustKey(t)
	store, err := receiver.OpenFile(filepath.Join(t.TempDir(), "received.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	c := &control{key: key, store: store, pin: accesskey.Pin{{Alg: "ed25519", PublicKey: signer.PublicKey().String()}}}
	h := &receiver.Handler{
		Keys: func(k string) (receiver.AccessKey, bool) {
			c.mu.Lock()
			defer c.mu.Unlock()
			return receiver.AccessKey{PublicKey: key.PublicKey(), StoredSecrets: c.sessionValues != nil}, k == testKeyID
		},
		Signer: signer,
		Store:  store,
		Admit:  func(string, string) bool { return !c.limit.Load() },
		Stop:   func(string) bool { return c.stop.Load() },
		Configuration: func() ([]byte, string) {
			pin, _ := json.Marshal(c.pin)
			secrets := ""
			c.mu.Lock()
			if c.sessionValues != nil {
				secrets = `,"secrets":{"url":"` + c.srv.URL + receiver.DefaultSecretsPath + `"}`
			}
			c.mu.Unlock()
			doc := `{"version":1,"node_id":"nd_f1xt0re000000000","workspaces":["ws_f1xt0re000000000"],"apiary_public_key":` + string(pin) +
				`,"events":{"url":"` + c.srv.URL + `/v1/events","types":["*"]},"run":{"url":"` + c.srv.URL + receiver.DefaultRunPath + `"}` + secrets + `}`
			return []byte(doc), "sha256=" + fmt.Sprint(len(doc))
		},
		SessionSecrets: func(_ receiver.Run, names []string) ([]receiver.Value, *receiver.Refusal) {
			c.mu.Lock()
			defer c.mu.Unlock()
			var values []receiver.Value
			for _, n := range names {
				values = append(values, receiver.NewValue([]byte(c.sessionValues[n])))
			}
			return values, nil
		},
		RunConfiguration: func(receiver.Run) ([]byte, string, *receiver.Refusal) {
			switch {
			case c.goneOnFetch.Load():
				return nil, "", &receiver.Refusal{Status: http.StatusGone, Code: "run_closed"}
			case c.idUsed.Load():
				return nil, "", &receiver.Refusal{Status: http.StatusConflict, Code: "run_id_used"}
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.run == nil {
				return receiver.NoPolicy, "", nil
			}
			// The receiver computes the digest of the bytes.
			return c.run, "", nil
		},
	}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.hostCalls.serve(signer, w, r) || c.runAPI.Load() && runAPIAnswers(signer, w, r) {
			return
		}
		if r.URL.Path == receiver.DefaultRunPath && c.closeOnFetch.Load() {
			c.closed.Store(true)
		}
		if r.URL.Path == "/v1/events" && c.closed.Load() {
			c.gone.Add(1)
			body := []byte(`{"error":"run_closed"}`)
			w.Header().Set(server.HeaderSignature, signer.SignAnswer(accesskey.Answer{Status: http.StatusGone, RequestSignature: r.Header.Get(server.HeaderSignature), Body: body}))
			w.WriteHeader(http.StatusGone)
			w.Write(body)
			return
		}
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(c.srv.Close)
	t.Cleanup(func() { store.Close() })
	return c
}

// testKeyID is the access key's id the control knows.
const testKeyID = "ak_f1xt0re000000000"

func mustKey(t *testing.T) *accesskey.Key {
	k, err := accesskey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// serve makes the control serve a run configuration with the policy.
func (c *control) serve(policy string) {
	c.serveDocument(`{"version":1,"security_policy":` + policy + `}`)
}

// serveDocument makes the control serve the run configuration document doc.
func (c *control) serveDocument(doc string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.run = []byte(doc)
}

// served is the digest the receiver serves the control's run configuration under:
// sha256= and the hex SHA-256 of its bytes.
func (c *control) served() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	sum := sha256.Sum256(c.run)
	return "sha256=" + hex.EncodeToString(sum[:])
}

func (c *control) server() *gateway.Server {
	return &gateway.Server{Version: 1, URL: c.srv.URL, AccessKeyID: testKeyID, ApiaryPublicKey: c.pin, AccessKey: c.key, InstanceID: "i_test"}
}

// TestARealGatewayReloadsARun pins the reload end to end: the server changes the run's
// configuration during the run, the gateway's answers carry its new digest, and the
// session fetches it and records it in a third policy_applied, which the gateway
// numbers and the server receives.
func TestARealGatewayReloadsARun(t *testing.T) {
	c := newControl(t)
	c.serve(`{"version":1,"egress":{"mode":"enforce","allow":["a.example"]}}`)
	sp := spec(t)
	sleeps(&sp, 30*time.Second)
	rg := startGateway(t, &sp, gateway.Config{Server: c.server(), Heartbeat: time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sp.Timeout = 20 * time.Second
	sp.RunID = "0191f2a4-3c5e-7b8d-9e0f-1a2b3c4d5e6f"
	own := filepath.Join(sp.RunsDir, sp.RunID, "session.jsonl")
	applied := func() []map[string]any {
		return ofType(events(t, &session.Result{Dir: filepath.Dir(own)}), "dev.qory.run.policy_applied")
	}
	done := make(chan *session.Result, 1)
	go func() {
		res, err := run(ctx, sp)
		if err != nil {
			t.Error(err)
		}
		done <- res
	}()
	// The open's and the join's policy_applied, then the reload's.
	waitFor(t, func() bool { _, err := os.Stat(own); return err == nil && len(applied()) == 2 })
	c.serve(`{"version":1,"egress":{"mode":"enforce","allow":["b.example"]}}`)
	waitFor(t, func() bool { return len(applied()) == 3 })
	pa := applied()
	if fmt.Sprint(data(pa[1])["allow"]) != "[a.example]" || fmt.Sprint(data(pa[2])["allow"]) != "[b.example]" || data(pa[2])["run_configuration"] != c.served() {
		t.Errorf("policy_applied %v then %v", data(pa[1]), data(pa[2]))
	}
	cancel()
	res := <-done
	rg.close(t)
	if res == nil {
		t.FailNow()
	}
	if got := ofType(record(t, res), "dev.qory.run.policy_applied"); len(got) != 3 {
		t.Errorf("the gateway numbered %d policy_applied", len(got))
	}
}

// TestARealGatewayKeepsARunAfterTheServersStop pins a server's signed 410, run_closed
// among them, end to end. During the run, the runtime runs to its own exit: the
// session's batches all get 202 and are in the gateway's record, the server is sent
// nothing more, and the gateway reports it once. After the registration, the run opens
// and runs the same way. To the registration, with a code or none, the run does not
// open: the session's error is the gateway's message of a failure without a code, no
// refusal, and nothing is recorded of it.
func TestARealGatewayKeepsARunAfterTheServersStop(t *testing.T) {
	for _, when := range []string{"during the run", "after the registration"} {
		t.Run(when, func(t *testing.T) {
			c := newControl(t)
			c.serve(`{"version":1,"egress":{"mode":"observe"}}`)
			sp := spec(t)
			sleeps(&sp, 4*time.Second)
			sp.StopGrace = time.Second
			sp.RunID = "0191f2a4-3c5e-7b8d-9e0f-1a2b3c4d5e6f"
			rg := startGateway(t, &sp, gateway.Config{Server: c.server(), Heartbeat: time.Second})
			if when == "after the registration" {
				c.closeOnFetch.Store(true)
			} else {
				own := filepath.Join(sp.RunsDir, sp.RunID, "session.jsonl")
				// The server answers 410 once the run is going: once its session has sent
				// a heartbeat.
				go func() {
					waitFor(t, func() bool {
						_, err := os.Stat(own)
						return err == nil && len(ofType(events(t, &session.Result{Dir: filepath.Dir(own)}), "dev.qory.run.heartbeat")) > 0
					})
					c.closed.Store(true)
				}()
			}
			res, closed, err := runClosed(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			if res.RunClosed || res.State != "succeeded" || res.Reason != "" || res.ExitCode != 0 || res.TimedOut || closed.Undelivered != 0 {
				t.Errorf("result %+v", res)
			}
			if d := rg.close(t); d != (gateway.Delivery{}) {
				t.Errorf("delivery %+v", d)
			}
			own, gw := events(t, res), record(t, res)
			if l := gw[len(gw)-1]; l["type"] != "dev.qory.run.exited" || data(l)["state"] != "succeeded" || data(l)["reason"] != nil {
				t.Errorf("the gateway's record ends %v", l)
			}
			if a, b := len(ofType(own, "dev.qory.run.heartbeat")), len(ofType(gw, "dev.qory.run.heartbeat")); a == 0 || a != b {
				t.Errorf("the session sent %d heartbeats, the gateway's record holds %d", a, b)
			}
			if n := c.gone.Load(); n != 1 {
				t.Errorf("the server answered %d deliveries 410, want 1 and nothing more sent", n)
			}
			rg.mu.Lock()
			defer rg.mu.Unlock()
			if want := "the server wants no more events of this run; the run goes on"; len(rg.reports) != 1 || rg.reports[0] != want {
				t.Errorf("reports %q, want one: %q", rg.reports, want)
			}
		})
	}
	for name, set := range map[string]*atomic.Bool{"to the registration, run_closed": nil, "to the registration, without a code": nil} {
		t.Run(name, func(t *testing.T) {
			c := newControl(t)
			c.serve(`{"version":1,"egress":{"mode":"observe"}}`)
			set = &c.goneOnFetch
			if strings.HasSuffix(name, "without a code") {
				set = &c.stop
			}
			set.Store(true)
			sp := spec(t)
			sleeps(&sp, 30*time.Second)
			sp.RunID = "0191f2a4-3c5e-7b8d-9e0f-1a2b3c4d5e6f"
			startGateway(t, &sp, gateway.Config{Server: c.server(), Heartbeat: time.Second})
			_, err := run(context.Background(), sp)
			var r *session.Refusal
			if want := "register " + c.srv.URL + receiver.DefaultRunPath + ": status 410: the server did not accept the run"; err == nil || err.Error() != want || errors.As(err, &r) {
				t.Errorf("%v, want %q", err, want)
			}
			if b, err := os.ReadFile(filepath.Join(sp.RunsDir, sp.RunID, "session.jsonl")); err == nil && bytes.Contains(b, []byte("dev.qory.run.refused")) {
				t.Errorf("the session recorded the 410 to the registration: %s", b)
			}
		})
	}
}

// gate holds back what the session writes to its gateway while it is shut.
type gate struct{ mu sync.RWMutex }

// gatedConn is a connection to the gateway whose writes wait while its gate is shut.
type gatedConn struct {
	net.Conn
	g *gate
}

func (c gatedConn) Write(b []byte) (int, error) {
	c.g.mu.RLock()
	defer c.g.mu.RUnlock()
	return c.Conn.Write(b)
}

// TestARealGatewaysCloseCarriesItsCause pins the gateway's own end of a session's run
// end to end: a session it hears nothing from for three heartbeat intervals gets a 410
// session_lost, and one whose batch it refused a 410 batch_refused. The runtime is
// stopped, the result says the gateway closed the run with that code, and both the
// session's record and the gateway's end with run.exited of that reason.
func TestARealGatewaysCloseCarriesItsCause(t *testing.T) {
	for _, cause := range []string{"session_lost", "batch_refused"} {
		t.Run(cause, func(t *testing.T) {
			sp := spec(t)
			sleeps(&sp, 30*time.Second)
			sp.StopGrace = time.Second
			sp.RunID = "0191f2a4-3c5e-7b8d-9e0f-1a2b3c4d5e6f"
			rg := startGateway(t, &sp, gateway.Config{Heartbeat: time.Second})
			local := rg.g.LocalLink()
			var shut gate
			sp.Gateway = session.LocalGateway(local.InMemory(func(ctx context.Context) (net.Conn, error) {
				c, err := local.DialContext(ctx)
				if err != nil {
					return nil, err
				}
				return gatedConn{Conn: c, g: &shut}, nil
			}))
			dir := filepath.Join(sp.RunsDir, sp.RunID)
			going := func() bool {
				_, err := os.Stat(filepath.Join(dir, "session.jsonl"))
				return err == nil && len(ofType(events(t, &session.Result{Dir: dir}), "dev.qory.run.heartbeat")) > 0
			}
			ended := func() bool {
				_, err := os.Stat(filepath.Join(dir, "events.jsonl"))
				return err == nil && len(ofType(record(t, &session.Result{Dir: dir}), "dev.qory.run.exited")) > 0
			}
			go func() {
				waitFor(t, going)
				if cause == "session_lost" {
					// The session's writes wait until the gateway has ended the run.
					shut.mu.Lock()
					defer shut.mu.Unlock()
					waitFor(t, ended)
					return
				}
				// A batch of the run's the gateway refuses: a run.registered, which the
				// gateway alone writes, naming the run in X-Qory-Run-Id as the session does.
				body, _ := json.Marshal([]map[string]any{{
					"specversion": "1.0", "id": event.NewID(), "source": event.Source(sp.RunID), "type": event.RunRegistered, "subject": sp.RunID,
					"time": time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00"), "dataschema": event.DataSchema(event.RunRegistered),
					"data": map[string]any{"forager_version": "x", "events": []string{"*"}, "contract_version": 1, "interval_seconds": 30},
				}})
				client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return local.DialContext(ctx) }}}
				req, _ := http.NewRequest(http.MethodPost, server.LocalOrigin+"/v1/events", bytes.NewReader(body))
				req.Header.Set("Content-Type", server.ContentType)
				req.Header.Set("User-Agent", "qory-forager/test")
				req.Header.Set(server.HeaderContractVersion, strconv.Itoa(server.Revision))
				req.Header.Set(server.HeaderDelivery, event.NewID())
				req.Header.Set(server.HeaderRunID, sp.RunID)
				resp, err := client.Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusBadRequest || !bytes.Contains(b, []byte(`"error":"invalid_request"`)) {
					t.Errorf("the refused batch: %d %s", resp.StatusCode, b)
				}
			}()
			start := time.Now()
			res, err := run(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			if time.Since(start) > 20*time.Second {
				t.Errorf("the run took %s", time.Since(start))
			}
			if !res.RunClosed || res.ClosedReason != cause || res.State != "failed" || res.Reason != cause || res.TimedOut {
				t.Errorf("result %+v", res)
			}
			if d := rg.close(t); !d.RunClosed || d.ClosedReason != cause || d.State != "failed" || d.Reason != cause {
				t.Errorf("delivery %+v", d)
			}
			for name, want := range map[string]struct {
				evs    []map[string]any
				reason string
			}{"the session's": {events(t, res), cause}, "the gateway's": {record(t, res), cause}} {
				if l := want.evs[len(want.evs)-1]; l["type"] != "dev.qory.run.exited" || data(l)["reason"] != want.reason {
					t.Errorf("%s record ends %v", name, l)
				}
			}
		})
	}
}

// TestARealGatewayPassesOnTheServersRefusal pins a refusal of the server's end to end:
// a signed 409 to the run's registration, instance_limit or run_id_used, is a
// *session.Refusal with its code, status 409, from apiary, whose Error is the text the
// run always had, word for word: the request the server refused, its code and its
// status.
func TestARealGatewayPassesOnTheServersRefusal(t *testing.T) {
	for _, code := range []string{"instance_limit", "run_id_used"} {
		t.Run(code, func(t *testing.T) {
			c := newControl(t)
			c.serve(`{"version":1,"egress":{"mode":"observe"}}`)
			if code == "instance_limit" {
				c.limit.Store(true)
			} else {
				c.idUsed.Store(true)
			}
			sp := spec(t)
			sleeps(&sp, 0)
			startGateway(t, &sp, gateway.Config{Server: c.server()})
			_, err := run(context.Background(), sp)
			var r *session.Refusal
			if !errors.As(err, &r) || r.Code != code || r.Status != http.StatusConflict || r.From != accesskey.FromApiary {
				t.Fatalf("%v, want the server's %s", err, code)
			}
			if want := "register " + c.srv.URL + receiver.DefaultRunPath + ": " + code + " (status 409)"; err.Error() != want {
				t.Errorf("%q, want %q", err, want)
			}
		})
	}
}

// TestARunIDWithARecordIsNoRun pins a run id used again on this machine: the run is
// refused with the error it always had, that the run's stream exists.
func TestARunIDWithARecordIsNoRun(t *testing.T) {
	sp := spec(t, "FAKE_EXIT=0")
	sp.RunID = "0191f2a4-3c5e-7b8d-9e0f-1a2b3c4d5e6f"
	startGateway(t, &sp, gateway.Config{})
	if _, err := runWithSettingsEnv(t, sp); err != nil {
		t.Fatal(err)
	}
	_, err := run(context.Background(), sp)
	if want := "open " + filepath.Join(sp.RunsDir, sp.RunID, "events.jsonl") + ": file exists"; err == nil || err.Error() != want {
		t.Errorf("%v, want %q", err, want)
	}
}

// TestARunThroughAGatewayWithNoLinkSocket is a run end to end through a gateway that
// makes no link socket, as qory run starts it: the session reaches it in memory alone,
// the run goes as through one with a socket, and no link directory is ever made.
func TestARunThroughAGatewayWithNoLinkSocket(t *testing.T) {
	// A short one, as the session's own sockets' paths are bounded.
	tmp, err := os.MkdirTemp("/tmp", "qt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(tmp) })
	t.Setenv("TMPDIR", tmp)
	links := func() []string {
		m, _ := filepath.Glob(filepath.Join(tmp, "qory-link-*"))
		return m
	}
	sp := spec(t, "FAKE_DENIED_URL=http://denied.invalid/a", "FAKE_EXIT=0")
	// The spec's own fake gateway has its link; the real one makes none beside it.
	before := links()
	rg := startGateway(t, &sp, gateway.Config{Version: "test", Heartbeat: time.Second, NoLinkSocket: true,
		Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.example"}}}})
	if l := rg.g.LocalLink(); l.Socket != "" || !l.IsInMemory() {
		t.Fatalf("the gateway's link: socket %q, in memory %v", l.Socket, l.IsInMemory())
	}
	res, closed, err := runWithSettingsEnvClosed(t, sp)
	if err != nil {
		t.Fatal(err)
	}
	if got := links(); !slices.Equal(got, before) {
		t.Errorf("link directories during the run %v, the fake's %v", got, before)
	}
	if d := rg.close(t); d != (gateway.Delivery{}) {
		t.Errorf("delivery %+v", d)
	}
	if res.ExitCode != 0 || res.State != "succeeded" || closed.Undelivered != 0 {
		t.Errorf("result %+v", res)
	}
	numbered := record(t, res)
	if got := types(numbered); len(got) < 4 || got[0] != "dev.qory.run.started" || got[len(got)-1] != "dev.qory.run.exited" {
		t.Fatalf("the gateway's record %v", got)
	}
	if egress := ofType(numbered, "dev.qory.run.egress"); len(egress) != 1 || data(egress[0])["decision"] != "denied" {
		t.Errorf("run.egress %v", egress)
	}
	if got := links(); !slices.Equal(got, before) {
		t.Errorf("link directories after Close %v, the fake's %v", got, before)
	}
}
