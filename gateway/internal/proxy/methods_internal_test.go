package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/policy"
)

// TestACredentialIsSetOnlyOnItsMethods pins how the proxy reads a credential's methods.
// A listed method gets the credential. Any other method gets none, exactly as a path
// outside the credential's paths: lower-case get and PROPFIND among them. Such a request
// reaches the host unchanged, method and body included, wherever a request to an
// uncovered path does: under enforce with the policy's paths for the host, and under
// observe. Under enforce without them, both get the same 403. A credential without
// methods is set on every method. A request with a method-override header gets none
// from a credential with methods, a GET included, and still gets one without methods.
// TRACE keeps its 405.
func TestACredentialIsSetOnlyOnItsMethods(t *testing.T) {
	const readToken, allToken = "token-read-0001", "token-all-0001"
	const host = "api.git.example"
	up, err := NewCA("upstream")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	got := map[string]string{}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got[r.Method+" "+r.URL.Path] = r.Header.Get("Authorization") + "|" + string(body)
		mu.Unlock()
	}))
	origin.Config.ErrorLog = log.New(io.Discard, "", 0)
	origin.TLS = &tls.Config{GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return up.leaf(hello.ServerName) }}
	origin.StartTLS()
	defer origin.Close()

	type request struct {
		method, path, credential, auth string
		status                         int
		// override is the name of a method-override header the request has, with POST.
		override string
	}
	const repo, other, every = "/repos/example-org/app/issues", "/other-org/app/issues", "/every/thing"
	read := func(method string) request {
		return request{method, repo, "reads", "Bearer " + readToken, http.StatusOK, ""}
	}
	unset := func(method, path string, status int) request { return request{method, path, "", "", status, ""} }
	all := func(method string) request {
		return request{method, every, "all", "Bearer " + allToken, http.StatusOK, ""}
	}
	overridden := func(r request, header string) request { r.override = header; return r }
	cases := []struct {
		what     string
		mode     policy.Mode
		paths    map[string][]string
		requests []request
	}{
		{"enforce with the policy's paths", policy.Enforce, map[string][]string{host: {"/*"}}, []request{
			read(http.MethodGet), read(http.MethodHead),
			unset(http.MethodPost, repo, http.StatusOK), unset(http.MethodDelete, repo, http.StatusOK),
			unset("get", repo, http.StatusOK), unset("PROPFIND", repo, http.StatusOK),
			unset(http.MethodPost, other, http.StatusOK),
			all(http.MethodGet), all(http.MethodPost), all("PROPFIND"),
			unset(http.MethodTrace, repo, http.StatusMethodNotAllowed),
			overridden(unset(http.MethodGet, repo, http.StatusOK), "X-HTTP-Method-Override"),
			overridden(unset(http.MethodHead, repo, http.StatusOK), "x-http-method"),
			overridden(unset(http.MethodGet, repo, http.StatusOK), "X-Method-Override"),
			overridden(all(http.MethodGet), "X-HTTP-Method-Override"),
		}},
		{"enforce without the policy's paths", policy.Enforce, nil, []request{
			read(http.MethodGet),
			unset(http.MethodPost, repo, http.StatusForbidden), unset("PROPFIND", repo, http.StatusForbidden),
			unset(http.MethodPost, other, http.StatusForbidden),
			all(http.MethodPatch),
			overridden(unset(http.MethodGet, repo, http.StatusForbidden), "X-HTTP-Method-Override"),
		}},
		{"observe without the policy's paths", policy.Observe, nil, []request{
			read(http.MethodGet),
			unset(http.MethodPost, repo, http.StatusOK), unset(http.MethodPost, other, http.StatusOK),
			all(http.MethodPut),
		}},
	}
	for _, c := range cases {
		seen := &decisions{}
		p, err := Listen("", c.mode, []string{host}, nil, seen.observe)
		if err != nil {
			t.Fatal(err)
		}
		p.dial = (&dials{secure: origin.Listener.Addr().String()}).dial
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(up.PEM())
		p.TrustUpstream(roots)
		creds := []Credential{
			{Name: "reads", Hosts: []string{host}, Scheme: "bearer", Paths: []string{"/repos/example-org/app/*"},
				Methods: []string{http.MethodGet, http.MethodHead}, Token: func() string { return readToken }, Rejected: func() {}},
			{Name: "all", Hosts: []string{host}, Scheme: "bearer", Paths: []string{"/every/*"},
				Token: func() string { return allToken }, Rejected: func() {}},
		}
		ca, err := NewCA("test")
		if err != nil {
			t.Fatal(err)
		}
		p.Terminate(ca, creds, c.paths, nil)
		trusted := x509.NewCertPool()
		trusted.AppendCertsFromPEM(ca.PEM())
		proxyURL, _ := url.Parse(p.URL())
		tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: trusted}}
		client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
		for _, r := range c.requests {
			what := c.what + ", " + r.method + " " + r.path
			mu.Lock()
			clear(got)
			mu.Unlock()
			const sent = "the request's body"
			req, err := http.NewRequest(r.method, "https://"+host+r.path, strings.NewReader(sent))
			if err != nil {
				t.Fatal(err)
			}
			if r.override != "" {
				what += " with " + r.override
				req.Header.Set(r.override, http.MethodPost)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != r.status {
				t.Errorf("%s: %d, want %d: %s", what, resp.StatusCode, r.status, body)
				continue
			}
			mu.Lock()
			reached, ok := got[r.method+" "+r.path]
			mu.Unlock()
			if r.status != http.StatusOK {
				if ok {
					t.Errorf("%s: the refused request reached the host", what)
				}
				continue
			}
			if want := r.auth + "|" + sent; reached != want {
				t.Errorf("%s: the host got %q, want %q", what, reached, want)
			}
			if d := seen.at(-1); d.Credential != r.credential || d.RequestMethod != r.method {
				t.Errorf("%s: the record has %s with the credential %q, want %s with %q", what, d.RequestMethod, d.Credential, r.method, r.credential)
			}
		}
		tr.CloseIdleConnections()
		p.Close()
	}
}

// TestAnUnlistedMethodIsDecidedAsAnUncoveredPath pins the decision of a request whose
// method a credential's methods leave out: the same rule, outcome and credential, none,
// as a request to a path outside the credential's paths, in each mode, with and without
// the policy's paths for the host.
func TestAnUnlistedMethodIsDecidedAsAnUncoveredPath(t *testing.T) {
	creds := []Credential{{Name: "reads", Hosts: []string{"api.git.example"}, Paths: []string{"/repos/example-org/app/*"},
		Methods: []string{http.MethodGet, http.MethodHead}}}
	for _, mode := range []policy.Mode{policy.Enforce, policy.Observe} {
		for _, paths := range []map[string][]string{nil, {"api.git.example": {"/*"}}} {
			p, err := New(mode, []string{"api.git.example"}, nil, func(Decision) {})
			if err != nil {
				t.Fatal(err)
			}
			p.Terminate(nil, creds, paths, nil)
			term := p.term.Load()
			_, wantRule, wantAllowed, wantCred := term.path("api.git.example", http.MethodGet, "/other-org/app", mode)
			if wantCred != nil {
				t.Fatalf("%s, %v: the uncovered path got the credential %s", mode, paths, wantCred.Name)
			}
			for _, method := range []string{http.MethodPost, http.MethodDelete, "get", "PROPFIND"} {
				_, rule, allowed, cred := term.path("api.git.example", method, "/repos/example-org/app/issues", mode)
				if cred != nil || rule != wantRule || allowed != wantAllowed {
					t.Errorf("%s, %v, %s: %v with the rule %q and a credential %v, want %v with %q and none, as an uncovered path",
						mode, paths, method, allowed, rule, cred != nil, wantAllowed, wantRule)
				}
			}
			if _, _, _, cred := term.path("api.git.example", http.MethodHead, "/repos/example-org/app/issues", mode); cred == nil {
				t.Errorf("%s, %v: HEAD, a listed method, got no credential", mode, paths)
			}
		}
	}
}

// TestCredentialsThatDifferInMethodsShareAPath pins that the proxy sets, of two
// credentials on one path, the one whose methods list the request's method, and the
// next when the first leaves the method out.
func TestCredentialsThatDifferInMethodsShareAPath(t *testing.T) {
	creds := []Credential{
		{Name: "reads", Hosts: []string{"api.git.example"}, Paths: []string{"/repos/example-org/app/*"}, Methods: []string{http.MethodGet}},
		{Name: "writes", Hosts: []string{"api.git.example"}, Paths: []string{"/repos/example-org/app/*"}, Methods: []string{http.MethodPost}},
		{Name: "rest", Hosts: []string{"api.git.example"}, Paths: []string{"/repos/example-org/app/*"}},
	}
	p, err := New(policy.Enforce, []string{"api.git.example"}, nil, func(Decision) {})
	if err != nil {
		t.Fatal(err)
	}
	p.Terminate(nil, creds, nil, nil)
	for method, want := range map[string]string{http.MethodGet: "reads", http.MethodPost: "writes", http.MethodPut: "rest", "PROPFIND": "rest"} {
		_, rule, allowed, cred := p.term.Load().path("api.git.example", method, "/repos/example-org/app/issues", policy.Enforce)
		if cred == nil || cred.Name != want || !allowed || rule != "/repos/example-org/app/*" {
			t.Errorf("%s: %v with the rule %q and the credential %v, want true with /repos/example-org/app/* and %s", method, allowed, rule, cred, want)
		}
	}
}

// TestAReloadComparesTheCredentialsMethods pins samePaths, which closes a terminated
// connection at a reload when it is false: credentials whose methods differ, nil and
// a list included, are not the same paths, and the same methods are.
func TestAReloadComparesTheCredentialsMethods(t *testing.T) {
	with := func(methods ...string) *terminator {
		return &terminator{creds: []Credential{{Name: "reads", Hosts: []string{"api.git.example"}, Paths: []string{"/repos/*"}, Methods: methods}}}
	}
	for _, c := range []struct {
		before, after *terminator
		same          bool
	}{
		{with("GET"), with("GET"), true},
		{with(), with(), true},
		{with("GET"), with("GET", "POST"), false},
		{with(), with("GET"), false},
	} {
		if got := c.before.samePaths(c.after, "api.git.example"); got != c.same {
			t.Errorf("%q then %q: samePaths %t, want %t", c.before.creds[0].Methods, c.after.creds[0].Methods, got, c.same)
		}
	}
}
