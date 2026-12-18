package server_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/sealed"
	"github.com/qoryai/forager/server"
)

// credentialDoc is a run configuration with two credentials: an API credential and a
// host credential.
const credentialDoc = `{"version":1,"credentials":[{"name":"model","group":"anthropic","format":"anthropic-messages","endpoint":"https://api.model.example/anthropic","auth":{"scheme":"bearer","oauth":true},"key_prefixes":["sk-ant-"]},{"name":"forge","apply":[{"hosts":["git.example"],"scheme":"basic","username":"x-access-token"}],"placeholders":["FORGE_TOKEN"]}],"default_model_provider_credential_name":"model"}`

// TestARunConfigurationsCredentialsAndItsComputedDigest pins the reading of
// credentials: each entry decoded, and Computed the SHA-256 of the bytes as they came,
// whatever the header's digest is.
func TestARunConfigurationsCredentialsAndItsComputedDigest(t *testing.T) {
	v := newVerified(t)
	v.runDoc = credentialDoc
	rc, d, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(credentialDoc))
	want := []server.RunCredential{
		{Name: "model", Group: "anthropic", Format: "anthropic-messages", Endpoint: "https://api.model.example/anthropic", Auth: server.Auth{Scheme: "bearer", OAuth: true}, KeyPrefixes: []string{"sk-ant-"}},
		{Name: "forge", Apply: []server.Apply{{Hosts: []string{"git.example"}, Scheme: "basic", Username: "x-access-token"}}, Placeholders: []string{"FORGE_TOKEN"}},
	}
	if !reflect.DeepEqual(rc.Credentials, want) || rc.DefaultModelProviderCredentialName != "model" {
		t.Errorf("credentials %+v, default_model_provider_credential_name %q", rc.Credentials, rc.DefaultModelProviderCredentialName)
	}
	for i, w := range [][]server.Apply{
		{{Hosts: []string{"api.model.example"}, Scheme: "bearer"}},
		{{Hosts: []string{"git.example"}, Scheme: "basic", Username: "x-access-token"}},
	} {
		if got := rc.Credentials[i].Applies(); !reflect.DeepEqual(got, w) {
			t.Errorf("%s applies to %+v; want %+v", rc.Credentials[i].Name, got, w)
		}
	}
	if rc.Computed != "sha256="+hex.EncodeToString(sum[:]) || rc.Computed == d {
		t.Errorf("computed %s, the header's %s", rc.Computed, d)
	}
	if b, _ := json.Marshal(rc); strings.Contains(string(b), "Computed") || strings.Contains(string(b), rc.Computed) {
		t.Errorf("the digest is written with the document: %s", b)
	}
}

// TestARunConfigurationsCredentialsAreRefused pins what Forager refuses of credentials,
// beside the schema, each run_configuration_invalid with the name: a name twice, a
// header that frames the request or that the proxy sets, in any case and with
// underscores for dashes, an endpoint whose host Forager does not read, and a
// default_model_provider_credential_name that names a host credential. Two API
// credentials without a default_model_provider_credential_name are refused with no
// name.
func TestARunConfigurationsCredentialsAreRefused(t *testing.T) {
	entry := func(name, header string) string {
		return `{"name":"` + name + `","apply":[{"hosts":["api.model.example"],"scheme":"header","header":"` + header + `"}]}`
	}
	cases := map[string]struct{ doc, want string }{
		"a name twice": {`{"version":1,"credentials":[` + entry("model", "x-api-key") + `,` + entry("model", "x-other-key") + `]}`, "List the credential \"model\" once.\nThe document lists it twice"},
		"an endpoint's host": {`{"version":1,"credentials":[{"name":"model","group":"openai-chat","format":"openai-chat","endpoint":"https://bad_host.example/v1","auth":{"scheme":"bearer"}}]}`,
			"Give the credential \"model\" an endpoint whose host is a DNS name or an IP address, port 1 to 65535.\nForager reads no host from its endpoint"},
		"an endpoint's port": {`{"version":1,"credentials":[{"name":"model","group":"openai-chat","format":"openai-chat","endpoint":"https://api.model.example:99999","auth":{"scheme":"bearer"}}]}`,
			"Give the credential \"model\" an endpoint whose host is a DNS name or an IP address, port 1 to 65535.\n"},
		"a host credential as the default model provider credential": {`{"version":1,"credentials":[` + entry("model", "x-api-key") + `],"default_model_provider_credential_name":"model"}`,
			"Set default_model_provider_credential_name to a credential that has a format.\nThe credential \"model\" has no format, so it is not a model key"},
	}
	for _, h := range []string{"Host", "content-length", "Transfer-Encoding", "Connection", "TE", "Trailer", "Upgrade", "Keep-Alive", "Cookie", "Proxy-Authorization", "proxy_authorization", "X-Qory-Credential-Set", "x_qory_credential_set", "Qory-Anything"} {
		cases["the header "+h] = struct{ doc, want string }{`{"version":1,"credentials":[` + entry("model", h) + `]}`, "Set the credential \"model\" in a header other than \"" + h + "\".\nThat header frames the request, or the proxy sets it"}
	}
	v := newVerified(t)
	for name, c := range cases {
		v.runDoc = c.doc
		_, _, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID)
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != "run_configuration_invalid" || len(r.Names) != 1 || r.Names[0] != "model" || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	api := func(name string) string {
		return `{"name":"` + name + `","group":"anthropic","format":"anthropic-messages","endpoint":"https://api.model.example","auth":{"scheme":"header","header":"x-api-key"}}`
	}
	v.runDoc = `{"version":1,"credentials":[` + api("model") + `,` + api("backup") + `]}`
	_, _, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID)
	if want := "Set default_model_provider_credential_name to the model provider credential the first session uses: the document lists model, backup."; code(err) != "run_configuration_invalid" || !strings.Contains(err.Error(), want) {
		t.Errorf("two model keys without default_model_provider_credential_name: %v; want %q", err, want)
	}
	for _, doc := range []string{
		`{"version":1,"credentials":[` + api("model") + `,` + api("backup") + `],"default_model_provider_credential_name":"backup"}`,
		`{"version":1,"credentials":[` + api("model") + `]}`,
		`{"version":1,"credentials":[` + api("model") + `],"default_model_provider_credential_name":"machine-model"}`,
	} {
		v.runDoc = doc
		if _, _, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID); err != nil {
			t.Errorf("%s: %v", doc, err)
		}
	}
	for _, h := range []string{"x-api-key", "Authorization", "X-Model-Key", "api_key"} {
		v.runDoc = `{"version":1,"credentials":[` + entry("model", h) + `]}`
		if _, _, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID); err != nil {
			t.Errorf("the header %s: %v", h, err)
		}
	}
}

// TestTheSecretsRequestIsSignedAndItsAnswerVerified pins Secrets: a signed POST of the
// body as given, the body of a signed 200 returned as it came, a signed refusal its
// code, an answer under another key answer_unsigned, and an answer over
// sealed.MaxAnswer refused.
func TestTheSecretsRequestIsSignedAndItsAnswerVerified(t *testing.T) {
	v := newVerified(t)
	body, err := server.SecretsRequest{Version: 1, RunID: runID, RunConfiguration: "sha256=" + strings.Repeat("a", 64), Credentials: []string{"model"}, Timestamp: 1}.Body()
	if err != nil {
		t.Fatal(err)
	}
	url := v.srv.URL + "/v1/secrets"
	v.secretsBody = `{"version":1}`
	got, err := v.client().Secrets(context.Background(), url, body)
	if err != nil || string(got) != `{"version":1}` || string(v.body) != string(body) {
		t.Errorf("%q %v; the request %s", got, err, v.body)
	}
	v.secretsStatus, v.secretsBody = 409, `{"error":"secrets_not_allowed"}`
	if _, err := v.client().Secrets(context.Background(), url, body); code(err) != "secrets_not_allowed" || !strings.Contains(err.Error(), "secrets "+url) {
		t.Errorf("a refusal: %v", err)
	}
	v.secretsStatus, v.secretsBody, v.sign = 0, `{"version":1}`, "other"
	if _, err := v.client().Secrets(context.Background(), url, body); code(err) != "answer_unsigned" {
		t.Errorf("another key: %v", err)
	}
	v.sign, v.secretsBody = "", strings.Repeat("x", sealed.MaxAnswer+1)
	if _, err := v.client().Secrets(context.Background(), url, body); err == nil {
		t.Error("an answer over the bound was read")
	}
}

// sessionNames returns n session secret names, sorted: S000, S001 and on.
func sessionNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("S%03d", i)
	}
	return out
}

// TestASecretsRequestOutsideItsFormIsNotSent pins Body's checks, and that a request of
// 16 credentials passes them, and so do one of 128 session secrets alone and one of
// session secrets beside a credential, each of which the schema takes.
func TestASecretsRequestOutsideItsFormIsNotSent(t *testing.T) {
	ok := server.SecretsRequest{Version: 1, RunID: runID, RunConfiguration: "sha256=" + strings.Repeat("a", 64), Credentials: []string{"model"}}
	for name, c := range map[string]struct {
		change func(r *server.SecretsRequest)
		want   string
	}{
		"another run id": {func(r *server.SecretsRequest) { r.RunID = "not-a-run" },
			"report this bug in the gateway's secrets request to the Forager maintainers; the run id is not a UUID in the canonical lower-case form"},
		"another digest": {func(r *server.SecretsRequest) { r.RunConfiguration = "" },
			"report this bug in the gateway's secrets request to the Forager maintainers; the digest is not sha256= and 64 hex digits"},
		"no name": {func(r *server.SecretsRequest) { r.Credentials = nil },
			"report this bug in the gateway's secrets request to the Forager maintainers; the request lists 0 credentials and 0 session secrets, and a request lists 0 to 16 credentials and 0 to 128 session secrets, 1 name at least"},
		"17": {func(r *server.SecretsRequest) { r.Credentials = credentialNames(17) },
			"report this bug in the gateway's secrets request to the Forager maintainers; the request lists 17 credentials and 0 session secrets, and a request lists 0 to 16 credentials and 0 to 128 session secrets, 1 name at least"},
		"129 session secrets": {func(r *server.SecretsRequest) { r.SessionSecrets = sessionNames(129) },
			"report this bug in the gateway's secrets request to the Forager maintainers; the request lists 1 credentials and 129 session secrets, and a request lists 0 to 16 credentials and 0 to 128 session secrets, 1 name at least"},
		"a session secret twice": {func(r *server.SecretsRequest) { r.SessionSecrets = []string{"A", "A"} },
			"report this bug in the gateway's secrets request to the Forager maintainers; the request lists a session secret twice"},
		"a name twice": {func(r *server.SecretsRequest) { r.Credentials = []string{"a", "a"} },
			"report this bug in the gateway's secrets request to the Forager maintainers; the request lists a credential twice"},
		"before 1970": {func(r *server.SecretsRequest) { r.Timestamp = -1 },
			"the secrets request: set this machine's clock to the right time; the timestamp is before 1970"},
		"seven unauthorized": {func(r *server.SecretsRequest) {
			r.Credentials = []string{"a", "b", "c", "d", "e", "f", "g"}
			r.Unauthorized = r.Credentials
		}, "tell the Forager maintainers about this bug in the gateway's secrets request; the request lists 7 unauthorized keys, and a request lists at most 6"},
		"an unauthorized key not in credentials": {func(r *server.SecretsRequest) { r.Unauthorized = []string{"other"} }, unauthorizedBug},
		"an unauthorized key twice": {func(r *server.SecretsRequest) {
			r.Credentials = []string{"model", "model-2"}
			r.Unauthorized = []string{"model", "model"}
		}, unauthorizedBug},
		"unauthorized keys out of order": {func(r *server.SecretsRequest) {
			r.Credentials = []string{"model", "model-2"}
			r.Unauthorized = []string{"model-2", "model"}
		}, unauthorizedBug},
	} {
		r := ok
		c.change(&r)
		if _, err := r.Body(); err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	if _, err := ok.Body(); err != nil {
		t.Error(err)
	}
	// The unauthorized keys go in the body, in the order of credentials, and a request
	// after no 401 has none; the schema takes both.
	schema, err := contracts.Compile("secrets-request.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	with := ok
	with.Credentials, with.Unauthorized = []string{"model", "forge", "model-2"}, []string{"model", "model-2"}
	// A request of session secrets alone, and one beside a credential, at their bound.
	session, both := ok, ok
	session.Credentials, session.SessionSecrets = nil, sessionNames(128)
	both.SessionSecrets = []string{"SIGNING_KEY", "DATABASE_PASSWORD"}
	for _, r := range []server.SecretsRequest{ok, with, session, both} {
		b, err := r.Body()
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "unauthorized") != (r.Unauthorized != nil) || strings.Contains(string(b), `"credentials"`) != (r.Credentials != nil) ||
			strings.Contains(string(b), "session_secrets") != (r.SessionSecrets != nil) {
			t.Errorf("the body %s", b)
		}
		doc, _ := contracts.Decode("r.json", b)
		if err := schema.Validate(doc); err != nil {
			t.Errorf("the schema refuses %s: %v", b, err)
		}
	}
	sixteen := ok
	sixteen.Credentials = credentialNames(16)
	if _, err := sixteen.Body(); err != nil {
		t.Errorf("16 credentials: %v", err)
	}
}

// unauthorizedBug is Body's error for an unauthorized list out of its form.
const unauthorizedBug = "tell the Forager maintainers about this bug in the gateway's secrets request; an unauthorized key is not in credentials, is listed twice, or is out of the order of credentials"

// deadlines records the deadline of each request's context, and answers 503.
type deadlines struct {
	mu  sync.Mutex
	got []time.Duration
}

func (d *deadlines) RoundTrip(r *http.Request) (*http.Response, error) {
	at, ok := r.Context().Deadline()
	d.mu.Lock()
	if ok {
		d.got = append(d.got, time.Until(at))
	} else {
		d.got = append(d.got, 0)
	}
	d.mu.Unlock()
	return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody, Header: http.Header{}, Request: r}, nil
}

// TestTheSecretsRequestWaits30Seconds pins the timeouts: a secrets request's answer
// may take SecretsTimeout, 30 seconds, and every other request's Timeout, 10 seconds;
// a client given with a Timeout that is not zero keeps it for both.
func TestTheSecretsRequestWaits30Seconds(t *testing.T) {
	if server.SecretsTimeout != 30*time.Second || server.Timeout != 10*time.Second {
		t.Fatalf("SecretsTimeout %v, Timeout %v", server.SecretsTimeout, server.Timeout)
	}
	v := newVerified(t)
	body, err := server.SecretsRequest{Version: 1, RunID: runID, RunConfiguration: "sha256=" + strings.Repeat("a", 64), Credentials: []string{"model"}, Timestamp: 1}.Body()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		timeout       time.Duration
		secrets, rest time.Duration
	}{{0, server.SecretsTimeout, server.Timeout}, {time.Minute, time.Minute, time.Minute}} {
		d := &deadlines{}
		cl := v.client()
		cl.HTTP = &http.Client{Transport: d, Timeout: c.timeout}
		cl.Secrets(context.Background(), v.srv.URL+"/v1/secrets", body)
		cl.RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID)
		d.mu.Lock()
		got := slices.Clone(d.got)
		d.mu.Unlock()
		near := func(have, want time.Duration) bool { return have <= want && have > want-5*time.Second }
		if len(got) != 2 || !near(got[0], c.secrets) || !near(got[1], c.rest) {
			t.Errorf("a client with Timeout %v: deadlines %v; want %v, then %v", c.timeout, got, c.secrets, c.rest)
		}
	}
}

// credentialNames returns n credential names in the grammar: cred-00, cred-01 and on.
func credentialNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("cred-%02d", i)
	}
	return out
}

// TestARefusedCredentialShowsNoSecretInItsName pins a refusal of a credential whose
// name contains qak_: the phrase in the text, and the phrase as the refusal's one name,
// which run.refused.schema.json's names accept.
func TestARefusedCredentialShowsNoSecretInItsName(t *testing.T) {
	const name = "x-qak_not-a-real-secret"
	entry := `{"name":"` + name + `","apply":[{"hosts":["api.model.example"],"scheme":"header","header":"Host"}]}`
	v := newVerified(t)
	for what, doc := range map[string]string{
		"a name twice":      `{"version":1,"credentials":[` + strings.Replace(entry, "Host", "x-api-key", 1) + `,` + strings.Replace(entry, "Host", "x-other", 1) + `]}`,
		"a reserved header": `{"version":1,"credentials":[` + entry + `]}`,
		"a placeholder":     `{"version":1,"credentials":[` + strings.Replace(entry, `"header":"Host"}]`, `"header":"x-api-key"}],"placeholders":["SSL_CERT_FILE"]`, 1) + `]}`,
	} {
		v.runDoc = doc
		_, _, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID)
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != "run_configuration_invalid" || !slices.Equal(r.Names, []string{"(a name that contains an access key secret)"}) ||
			strings.Contains(strings.ToLower(err.Error()), "qak_") || !strings.Contains(err.Error(), "(a name that contains an access key secret)") {
			t.Errorf("%s: %v, names %v", what, err, r)
			continue
		}
		validNames(t, r.Names)
	}
}

// TestAPlaceholderTheDenyListCoversIsRefused pins the placeholders of a credential from
// the server: one that an entry of denied-variables.json covers, a name or a pattern,
// case ignored, Forager's QORY_ names among them, is run_configuration_invalid with the
// credential's name; another is read. The header Expect is reserved as well.
func TestAPlaceholderTheDenyListCoversIsRefused(t *testing.T) {
	doc := func(placeholder string) string {
		return `{"version":1,"credentials":[{"name":"model","apply":[{"hosts":["api.model.example"],"scheme":"bearer"}],"placeholders":["MODEL_API_KEY","` + placeholder + `"]}]}`
	}
	v := newVerified(t)
	for _, p := range []string{"GIT_SSL_CAINFO", "git_ssl_cainfo", "HTTPS_PROXY", "no_proxy", "NODE_USE_ENV_PROXY", "node_use_env_proxy", "QORY_RUN_ID", "PATH", "NODE_OPTIONS", "ld_preload", "BASH_ENV", "HOME",
		"IS_SANDBOX", "is_sandbox", "CLAUDE_CODE_BUBBLEWRAP", "claude_code_bubblewrap"} {
		v.runDoc = doc(p)
		_, _, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID)
		want := "Give the credential \"model\" a placeholder other than \"" + p + "\".\nThe built-in deny list, denied-variables.json, covers that variable"
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != "run_configuration_invalid" || len(r.Names) != 1 || r.Names[0] != "model" || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", p, err)
		}
	}
	// The deny list's credentials, such as GH_TOKEN, are placeholders a credential may take.
	for _, p := range []string{"ANTHROPIC_API_KEY", "GH_TOKEN", "github_token", "PROXY_KEY", "MY_PATH"} {
		v.runDoc = doc(p)
		if _, _, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if !server.ReservedHeader("Expect") || !server.ReservedHeader("expect") {
		t.Error("Expect is not reserved")
	}
}

// validNames fails the test unless names validate against run.refused.schema.json's
// names, which a link refusal's names refer to.
func validNames(t *testing.T, names []string) {
	t.Helper()
	schema, err := contracts.Compile("events/run.refused.schema.json#/properties/names")
	if err != nil {
		t.Fatal(err)
	}
	doc := make([]any, len(names))
	for i, n := range names {
		doc[i] = n
	}
	if err := schema.Validate(doc); err != nil {
		t.Errorf("the names %q do not validate: %v", names, err)
	}
}

// TestASecretsURLWithASecretIsAPhrase pins Secrets' error for a secrets URL that
// contains qak_, a refusal and a failed transport: the value's phrase after "secrets"
// in place of the URL.
func TestASecretsURLWithASecretIsAPhrase(t *testing.T) {
	v := newVerified(t)
	body, err := server.SecretsRequest{Version: 1, RunID: runID, RunConfiguration: "sha256=" + strings.Repeat("a", 64), Credentials: []string{"model"}, Timestamp: 1}.Body()
	if err != nil {
		t.Fatal(err)
	}
	v.secretsStatus, v.secretsBody = 409, `{"error":"secrets_not_allowed"}`
	for what, url := range map[string]string{
		"a refusal":          v.srv.URL + "/v1/secrets?for=qak_not-a-real-secret",
		"a failed transport": "http://127.0.0.1:1/v1/secrets?for=qak_not-a-real-secret",
	} {
		_, err := v.client().Secrets(context.Background(), url, body)
		if err == nil || strings.Contains(strings.ToLower(err.Error()), "qak_") || !strings.HasPrefix(err.Error(), "secrets (a value that contains an access key secret)") {
			t.Errorf("%s: %v", what, err)
		}
	}
}
