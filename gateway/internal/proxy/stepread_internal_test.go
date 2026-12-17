package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/policy"
)

// stepReadRun is one run's proxy on a shared listener with a credential with StepRead
// on stepSourceHost's /npm/* paths, and a model key with StepRead on stepModelHost, for
// the tests of a step's downloads from a package source.
type stepReadRun struct {
	*stepRun
	mu   sync.Mutex
	got  []stepHit // the requests the origin got, in order
	keys []Credential
}

// stepHit is one request the origin got: its method, path, Authorization and query.
type stepHit struct{ method, path, auth, query string }

const (
	stepSourceHost = "npm.example.com"
	stepModelHost  = "model.example.com"
	stepSourceKey  = "fake-src-0001"
	stepModelKey   = "fake-model-0001"
	stepModelStand = "qory-model-stand-in"
	stepWorkHost   = "work.example.com"
)

func newStepReadRun(t *testing.T) *stepReadRun {
	t.Helper()
	up, err := NewCA("upstream")
	if err != nil {
		t.Fatal(err)
	}
	s := &stepReadRun{stepRun: &stepRun{obs: &decisions{}}}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.got = append(s.got, stepHit{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.URL.RawQuery})
		s.mu.Unlock()
		// The origin sends back the value it got, which the proxy replaces.
		io.WriteString(w, "got "+r.Header.Get("Authorization"))
	}))
	origin.Config.ErrorLog = log.New(io.Discard, "", 0)
	origin.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return up.leaf(hello.ServerName) }}
	origin.StartTLS()
	t.Cleanup(origin.Close)

	p, err := New(policy.Enforce, []string{stepSourceHost, stepModelHost, stepWorkHost}, nil, s.obs.observe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	p.dial = (&dials{secure: origin.Listener.Addr().String()}).dial
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(up.PEM())
	p.TrustUpstream(roots)
	ca, err := NewCA("test")
	if err != nil {
		t.Fatal(err)
	}
	s.keys = []Credential{
		{Name: "src", Hosts: []string{stepSourceHost}, Scheme: "bearer", Paths: []string{"/npm/*"}, StepRead: true, Token: func() string { return stepSourceKey }},
		{Name: "model", Hosts: []string{stepModelHost}, Scheme: "bearer", Placeholder: stepModelStand, StepRead: true, Token: func() string { return stepModelKey }},
		{Name: "work", Hosts: []string{stepWorkHost}, Scheme: "bearer", Token: func() string { return "fake-work-0001" }},
	}
	// The run's path rules list the source's every path, so a path outside the
	// credential's paths passes with no credential.
	p.Terminate(ca, s.keys, map[string][]string{stepSourceHost: {"/*"}}, nil)
	s.trusted = x509.NewCertPool()
	s.trusted.AppendCertsFromPEM(ca.PEM())

	s.l, err = NewListener("", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.l.Close() })
	if s.secret, err = NewSecret(); err != nil {
		t.Fatal(err)
	}
	if err := s.l.Register(s.secret, p); err != nil {
		t.Fatal(err)
	}
	return s
}

// hits is how many requests the origin got.
func (s *stepReadRun) hits() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

// last is the request the origin got last.
func (s *stepReadRun) last() stepHit {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.got) == 0 {
		return stepHit{}
	}
	return s.got[len(s.got)-1]
}

// stepSend sends method to target through c with Authorization: Bearer stand-in and the
// headers in header, and returns the status and the body.
func stepSend(t *testing.T, c *http.Client, method, target string, header http.Header) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, target, strings.NewReader(""))
	req.Header.Set("Authorization", "Bearer stand-in")
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// TestAStepDownloadsWithAStepReadCredential pins that an exact GET or HEAD of an
// unprivileged connection to a path of a credential with StepRead reaches the origin
// with the credential, in place of the step's Authorization, is recorded with the
// credential's name, and has the value replaced in the answer.
func TestAStepDownloadsWithAStepReadCredential(t *testing.T) {
	s := newStepReadRun(t)
	step := s.client(t, link.UnprivilegedLine(s.secret))
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		code, body := stepSend(t, step, method, "https://"+stepSourceHost+"/npm/left-pad", nil)
		if got := s.last(); code != http.StatusOK || got.method != method || got.auth != "Bearer "+stepSourceKey {
			t.Errorf("%s: %d, the origin got %+v", method, code, got)
		}
		if strings.Contains(body, stepSourceKey) {
			t.Errorf("%s: the answer has the credential's value: %q", method, body)
		}
		if d := s.obs.at(-1); d.Credential != "src" || !d.Allowed || d.RequestMethod != method {
			t.Errorf("%s: the record %+v", method, d)
		}
	}
}

// TestAStepWritesToAStepReadHostGetA403 pins the 403 with the rule wall:steps-read to
// every request of an unprivileged connection to a host of a credential with StepRead
// whose method is not an exact GET or HEAD, on a path of the credential and on one
// outside it: the origin gets none of them, so the step's Authorization never reaches
// the host, and each is recorded with no credential. A step's PUT to a host whose
// credential has no StepRead reaches it with the step's Authorization, as before, and
// a session's POST to the source's path still gets the credential.
func TestAStepWritesToAStepReadHostGetA403(t *testing.T) {
	s := newStepReadRun(t)
	step := s.client(t, link.UnprivilegedLine(s.secret))
	for _, c := range []struct{ method, path string }{
		{http.MethodPut, "/npm/left-pad"},
		{http.MethodPost, "/npm/left-pad"},
		{http.MethodDelete, "/npm/left-pad/-rev/1"},
		{http.MethodPatch, "/npm/left-pad"},
		{"get", "/npm/left-pad"},
		{http.MethodOptions, "/npm/left-pad"},
		{http.MethodPut, "/other/left-pad"},
		{http.MethodPost, "/-/npm/v1/security/audits"},
	} {
		code, body := stepSend(t, step, c.method, "https://"+stepSourceHost+c.path, http.Header{"Authorization": {"Bearer other"}})
		want := stepReadRefused + "\n" +
			"qory: " + c.method + " " + stepSourceHost + c.path + " denied by the gateway\n"
		if code != http.StatusForbidden || body != want {
			t.Errorf("%s %s: %d %q", c.method, c.path, code, body)
		}
		if d := s.obs.at(-1); d.PathRule != StepReadRule || d.Allowed || d.Outcome != Refused || d.Credential != "" {
			t.Errorf("%s %s: the record %+v", c.method, c.path, d)
		}
	}
	if n := s.hits(); n != 0 {
		t.Fatalf("the origin got %d requests of a step that is not GET or HEAD: %+v", n, s.got)
	}
	if first, _, _ := strings.Cut(stepReadRefused, "\n"); len(first) > 100 {
		t.Errorf("the first line has %d characters", len(first))
	}
	code, _ := stepSend(t, step, http.MethodPut, "https://"+stepWorkHost+"/upload", http.Header{"Authorization": {"Bearer other"}})
	if got := s.last(); code != http.StatusOK || got.method != http.MethodPut || got.auth != "Bearer other" {
		t.Errorf("a step's PUT to a host whose credential has no steps: %d, the origin got %+v", code, got)
	}
	if d := s.obs.at(-1); d.Credential != "" || !d.Allowed {
		t.Errorf("a step's PUT to a host whose credential has no steps: the record %+v", d)
	}
	code, _ = stepSend(t, s.client(t, link.RelayLine(s.secret)), http.MethodPost, "https://"+stepSourceHost+"/npm/left-pad", nil)
	if got := s.last(); code != http.StatusOK || got.method != http.MethodPost || got.auth != "Bearer "+stepSourceKey {
		t.Errorf("a session's POST: %d, the origin got %+v", code, got)
	}
}

// TestAStepOverrideToAStepReadHostGetsA403 pins the 403 with the rule wall:steps-read
// to a step's GET or HEAD to a host of a credential with StepRead that has a
// method-override header: X-HTTP-Method-Override, X-HTTP-Method or X-Method-Override,
// in another case, with an underscore or empty, on a path of the credential and outside
// it. The origin gets none of them, so the step's Authorization never reaches the host
// through an override.
func TestAStepOverrideToAStepReadHostGetsA403(t *testing.T) {
	s := newStepReadRun(t)
	step := s.client(t, link.UnprivilegedLine(s.secret))
	headers := []http.Header{
		{"X-Http-Method-Override": {"PUT"}},
		{"X-Http-Method": {"PUT"}},
		{"X-Method-Override": {"DELETE"}},
		{"X_http_method_override": {"PUT"}},
		{"X-Http-Method-Override": {""}},
	}
	for _, h := range headers {
		for _, c := range []struct{ method, path string }{{http.MethodGet, "/npm/left-pad"}, {http.MethodHead, "/npm/left-pad"}, {http.MethodGet, "/other"}} {
			h := h.Clone()
			h.Set("Authorization", "Bearer other")
			code, body := stepSend(t, step, c.method, "https://"+stepSourceHost+c.path, h)
			if code != http.StatusForbidden || (c.method == http.MethodGet && !strings.HasPrefix(body, stepReadRefused+"\n")) {
				t.Errorf("%s %s with %v: %d %q", c.method, c.path, h, code, body)
			}
			if d := s.obs.at(-1); d.PathRule != StepReadRule || d.Allowed || d.Outcome != Refused || d.Credential != "" {
				t.Errorf("%s %s with %v: the record %+v", c.method, c.path, h, d)
			}
		}
	}
	if n := s.hits(); n != 0 {
		t.Fatalf("the origin got %d requests with an override header: %+v", n, s.got)
	}
}

// TestAStepTokenRequestGetsAStepReadCredentialOnlyForPull pins that a step's GET or
// HEAD to a path of a credential with StepRead gets the credential only when each scope
// its query asks for is a pull of one repository: a push, *, any other action, a scope
// that is not a repository's, an empty scope, a scope parameter in another case, encoded
// or as scope[], and an offline_token each reach the origin with the step's
// Authorization. A pair url.ParseQuery cannot read gets the credential but never
// reaches the origin. A pull on a host the credential does not list gets none, and a
// session's request with a push scope gets the credential as before.
func TestAStepTokenRequestGetsAStepReadCredentialOnlyForPull(t *testing.T) {
	s := newStepReadRun(t)
	step := s.client(t, link.UnprivilegedLine(s.secret))
	const token = "/npm/token?service=npm.example.com&"
	for _, c := range []struct {
		method, query string
		credential    bool
	}{
		{http.MethodGet, "scope=repository:app:pull", true},
		{http.MethodHead, "scope=repository:app:pull", true},
		{http.MethodGet, "scope=repository:team/app:pull&scope=repository:base:pull", true},
		{http.MethodGet, "scope=repository:app:pull+repository:base:pull", true},
		{http.MethodGet, "account=reader", true},
		{http.MethodGet, "scope=repository:app:push", false},
		{http.MethodHead, "scope=repository:app:push", false},
		{http.MethodGet, "scope=repository:app:pull,push", false},
		{http.MethodGet, "scope=repository:app:*", false},
		{http.MethodGet, "scope=repository:app:delete", false},
		{http.MethodGet, "scope=repository:app:PULL", false},
		{http.MethodGet, "scope=repository:app:pull&scope=repository:app:push", false},
		{http.MethodGet, "scope=repository:app:pull%20repository:app:push", false},
		{http.MethodGet, "scope=registry:catalog:*", false},
		{http.MethodGet, "scope=repository(plugin):app:pull", false},
		{http.MethodGet, "scope=repository:registry.example:5000/app:pull", false},
		{http.MethodGet, "scope=repository::pull", false},
		{http.MethodGet, "scope=", false},
		{http.MethodGet, "Scope=repository:app:push", false},
		{http.MethodGet, "sc%6Fpe=repository:app:push", false},
		{http.MethodGet, "scope[]=repository:app:push", false},
		{http.MethodGet, "scope=repository:app:pull&offline_token=true", false},
	} {
		target := "https://" + stepSourceHost + token + c.query
		code, _ := stepSend(t, step, c.method, target, nil)
		want, name := "Bearer stand-in", ""
		if c.credential {
			want, name = "Bearer "+stepSourceKey, "src"
		}
		if got := s.last(); code != http.StatusOK || got.method != c.method || got.auth != want {
			t.Errorf("%s %s: %d, the origin got %+v", c.method, c.query, code, got)
		}
		if d := s.obs.at(-1); d.Credential != name || !d.Allowed {
			t.Errorf("%s %s: the record %+v", c.method, c.query, d)
		}
	}
	code, _ := stepSend(t, step, http.MethodGet, "https://"+stepSourceHost+token+"x=1;scope=repository:app:push", nil)
	if got := s.last(); code != http.StatusOK || got.auth != "Bearer "+stepSourceKey || strings.Contains(got.query, "push") {
		t.Errorf("a pair with a semicolon: %d, the origin got %+v", code, got)
	}
	code, _ = stepSend(t, step, http.MethodGet, "https://"+stepWorkHost+token+"scope=repository:app:pull", nil)
	if got := s.last(); code != http.StatusOK || got.auth != "Bearer stand-in" {
		t.Errorf("a pull on another host: %d, the origin got %+v", code, got)
	}
	code, _ = stepSend(t, s.client(t, link.RelayLine(s.secret)), http.MethodGet, "https://"+stepSourceHost+token+"scope=repository:app:push", nil)
	if got := s.last(); code != http.StatusOK || got.auth != "Bearer "+stepSourceKey {
		t.Errorf("a session's push scope: %d, the origin got %+v", code, got)
	}
}

// TestAStepGetsNoStepReadCredentialOutsideItsRule pins that a step's GET to a path
// outside the credential's paths gets no credential with StepRead: it reaches the
// origin with the step's Authorization, recorded with no credential. A model key is
// never set for a step, even marked StepRead and with its placeholder sent.
func TestAStepGetsNoStepReadCredentialOutsideItsRule(t *testing.T) {
	s := newStepReadRun(t)
	step := s.client(t, link.UnprivilegedLine(s.secret))
	code, body := stepSend(t, step, http.MethodGet, "https://"+stepSourceHost+"/other/left-pad", nil)
	if got := s.last(); code != http.StatusOK || got.path != "/other/left-pad" || got.auth != "Bearer stand-in" {
		t.Errorf("a path outside paths: %d %q, the origin got %+v", code, body, got)
	}
	if d := s.obs.at(-1); d.Credential != "" || !d.Allowed {
		t.Errorf("a path outside paths: the record %+v", d)
	}
	code, body = stepSend(t, step, http.MethodGet, "https://"+stepModelHost+"/v1/messages", http.Header{"Authorization": {"Bearer " + stepModelStand}})
	if got := s.last(); code != http.StatusOK || got.auth != "Bearer "+stepModelStand {
		t.Errorf("a model key: %d %q, the origin got %+v", code, body, got)
	}
	if d := s.obs.at(-1); d.Credential != "" {
		t.Errorf("a model key: the record %+v", d)
	}
}

// TestAStepReadValueIsInNoRecord pins that no decision recorded for a step's requests
// to a host of a credential with StepRead, the downloads with the credential among
// them, contains the credential's value.
func TestAStepReadValueIsInNoRecord(t *testing.T) {
	s := newStepReadRun(t)
	step := s.client(t, link.UnprivilegedLine(s.secret))
	stepSend(t, step, http.MethodGet, "https://"+stepSourceHost+"/npm/left-pad", nil)
	stepSend(t, step, http.MethodHead, "https://"+stepSourceHost+"/npm/left-pad", nil)
	stepSend(t, step, http.MethodPut, "https://"+stepSourceHost+"/npm/left-pad", nil)
	stepSend(t, step, http.MethodGet, "https://"+stepSourceHost+"/other", nil)
	s.obs.mu.Lock()
	defer s.obs.mu.Unlock()
	if len(s.obs.seen) != 4 {
		t.Fatalf("%d decisions; want 4", len(s.obs.seen))
	}
	for _, d := range s.obs.seen {
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), stepSourceKey) {
			t.Errorf("the record %s has the credential's value", b)
		}
	}
}
