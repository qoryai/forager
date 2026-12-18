package server_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
)

// value is what every refused document below holds as a variable's value, so a test
// sees whether an error quotes it.
const value = "a-value-no-error-quotes"

// TestRunConfigurationReadsTheVariables pins that a run configuration's variables are
// decoded by name, each its value, beside its policy or without one, and that a member
// beside the value is ignored.
func TestRunConfigurationReadsTheVariables(t *testing.T) {
	v := newVerified(t)
	c := v.client()
	runs := v.srv.URL + "/v1/runs"
	v.runDoc = `{"version":1,"variables":{"NODE_ENV":{"value":"test"},"APP_REGION":{"value":"eu-west-1","later":true},"EMPTY":{"value":""}},"later":{"x":1}}`
	rc, _, err := c.RunConfiguration(context.Background(), runs, runID)
	if err != nil {
		t.Fatal(err)
	}
	if rc.SecurityPolicy != nil || len(rc.Variables) != 3 || rc.Values()["NODE_ENV"] != "test" || rc.Values()["APP_REGION"] != "eu-west-1" || rc.Values()["EMPTY"] != "" {
		t.Errorf("read %+v", rc)
	}
	v.runDoc = `{"version":1,"security_policy":{"version":1,"egress":{"mode":"observe"}},"variables":{"A":{"value":"` + strings.Repeat("é", 2048) + `"}}}`
	if rc, _, err = c.RunConfiguration(context.Background(), runs, runID); err != nil || rc.SecurityPolicy == nil || len(rc.Variables["A"].Value) != 4096 {
		t.Errorf("a value of 4096 bytes: %v", err)
	}
}

// TestRunConfigurationRefusalsQuoteNoValue pins what Forager refuses of a run
// configuration, each with run_configuration_invalid, and that no error contains a
// variable's value: a member name twice, invalid UTF-8, a value with a NUL, a carriage
// return or a line feed, a value that is no string, a name outside the grammar, more
// than 128 variables, and a value of more than 4096 bytes, which the schema's count of
// characters lets through. A variable is an object with its value: one without a value,
// or a bare string, is refused as well.
func TestRunConfigurationRefusalsQuoteNoValue(t *testing.T) {
	many := make([]string, 129)
	for i := range many {
		many[i] = fmt.Sprintf(`"V%d":{"value":"%s"}`, i, value)
	}
	nul := string([]byte{92, 'u', '0', '0', '0', '0'})
	for _, tc := range []struct{ name, doc, where string }{
		{"a name twice", `{"version":1,"variables":{"A":{"value":"` + value + `"},"A":{"value":"` + value + `x"}}}`, "/variables/A"},
		{"invalid UTF-8", "{\"version\":1,\"variables\":{\"A\":{\"value\":\"" + value + "\xff\"}}}", ""},
		{"a line feed", `{"version":1,"variables":{"A":{"value":"` + value + `\n"}}}`, "/variables/A/value (pattern)"},
		{"a carriage return", `{"version":1,"variables":{"A":{"value":"` + value + `\r"}}}`, "/variables/A/value (pattern)"},
		{"a NUL", `{"version":1,"variables":{"A":{"value":"` + value + nul + `"}}}`, "/variables/A/value (pattern)"},
		{"a number", `{"version":1,"variables":{"A":{"value":4096},"B":{"value":"` + value + `"}}}`, "/variables/A/value (type)"},
		{"no value", `{"version":1,"variables":{"A":{"later":"` + value + `"}}}`, "/variables/A (required)"},
		{"a string in place of the object", `{"version":1,"variables":{"A":"` + value + `"}}`, "/variables/A (type)"},
		{"a name outside the grammar", `{"version":1,"variables":{"1A":{"value":"` + value + `"}}}`, "the member name 1A (propertyNames)"},
		{"129 variables", `{"version":1,"variables":{` + strings.Join(many, ",") + `}}`, "/variables (maxProperties)"},
		{"4097 bytes", `{"version":1,"variables":{"A":{"value":"` + value + strings.Repeat("é", 2048) + `"}}}`, "the variable A holds more than 4096 bytes"},
		{"a policy the schema refuses", `{"version":1,"security_policy":{"version":1,"egress":{"mode":"log"}},"variables":{"A":{"value":"` + value + `"}}}`, "/security_policy/egress/mode (enum)"},
		{"no version", `{"variables":{"A":{"value":"` + value + `"}}}`, "(required)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newVerified(t)
			v.runDoc = tc.doc
			_, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t))
			var r *accesskey.Refusal
			if !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid {
				t.Fatalf("refused with %v", err)
			}
			if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), "é") {
				t.Errorf("the error quotes the value: %v", err)
			}
			if !strings.Contains(err.Error(), tc.where) {
				t.Errorf("the error %q does not contain %q", err, tc.where)
			}
		})
	}
}

// TestAnAuthIgnoresAMemberItDoesNotDefine pins auth.schema.json's rule in a run
// configuration: an API credential whose auth has a member that the schema does not
// define reads as one without it, and its value is set as before; with that member in
// the auth's must_understand, the run configuration is run_configuration_invalid, and
// the error has the pointer's place, not the pointer. A member that differs from a
// defined one only in case never sets it, and MUST_UNDERSTAND is such a member. An empty
// must_understand is taken, and a null one is refused. An unknown scheme stays refused.
func TestAnAuthIgnoresAMemberItDoesNotDefine(t *testing.T) {
	doc := func(auth string) string {
		return `{"version":1,"credentials":[{"name":"model","group":"anthropic","format":"anthropic-messages","endpoint":"https://api.model.example/anthropic","auth":` + auth + `}]}`
	}
	want := server.Auth{Scheme: "header", Header: "x-api-key"}
	for _, auth := range []string{
		`{"scheme":"header","header":"x-api-key"}`,
		`{"scheme":"header","header":"x-api-key","region":{"name":"eu"}}`,
		`{"scheme":"header","header":"x-api-key","must_understand":["/header","/scheme"]}`,
		`{"scheme":"header","header":"x-api-key","SCHEME":"basic","Username":"bot","Header":"authorization"}`,
		`{"Header":"authorization","SCHEME":"basic","header":"x-api-key","scheme":"header"}`,
		`{"scheme":"header","header":"x-api-key","region":"eu","MUST_UNDERSTAND":["/region"]}`,
		`{"scheme":"header","header":"x-api-key","must_understand":[]}`,
	} {
		v := newVerified(t)
		v.runDoc = doc(auth)
		rc, _, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID)
		if err != nil {
			t.Errorf("%s: %v", auth, err)
			continue
		}
		if got := rc.Credentials[0].Auth; got != want {
			t.Errorf("%s: auth %+v, want %+v", auth, got, want)
		}
		if a := rc.Credentials[0].Applies(); len(a) != 1 || a[0].Scheme != "header" || a[0].Header != "x-api-key" || a[0].Username != "" || !slices.Equal(a[0].Hosts, []string{"api.model.example"}) {
			t.Errorf("%s: applies %+v", auth, a)
		}
	}
	for _, tc := range []struct{ auth, where string }{
		{`{"scheme":"header","header":"x-api-key","region":"eu","must_understand":["/region-` + value + `"]}`, "/credentials/0/auth/must_understand/0 (pattern)"},
		{`{"scheme":"header","header":"x-api-key","must_understand":["/must_understand"]}`, "/credentials/0/auth/must_understand/0 (pattern)"},
		{`{"scheme":"digest"}`, "/credentials/0/auth/scheme (enum)"},
		{`{"scheme":"header","header":"x-api-key","must_understand":null}`, "/credentials/0/auth/must_understand (type)"},
	} {
		v := newVerified(t)
		v.runDoc = doc(tc.auth)
		_, _, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID)
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), tc.where) || strings.Contains(err.Error(), value) {
			t.Errorf("%s: %v, want run_configuration_invalid at %s", tc.auth, err, tc.where)
		}
	}
}

// TestARunConfigurationIsReadOnlyOnceItsAnswerVerifies pins that the run
// configuration's body is read only after its answer's signature verifies under the
// pin: an answer unsigned, signed under another key or bound to another request is
// answer_unsigned and yields no variables, whether its body is a valid document or one
// the reader would refuse, and the error contains no value of it.
func TestARunConfigurationIsReadOnlyOnceItsAnswerVerifies(t *testing.T) {
	for _, doc := range []string{
		`{"version":1,"variables":{"NODE_ENV":{"value":"` + value + `"}}}`,
		`{"version":1,"variables":{"NODE_ENV":{"value":"` + value + `\n"}}}`,
	} {
		for _, sign := range []string{"none", "other", "elsewhere"} {
			v := newVerified(t)
			v.runDoc, v.sign = doc, sign
			for what, read := range map[string]func() (*server.RunConfiguration, string, error){
				"registration": func() (*server.RunConfiguration, string, error) {
					return v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t))
				},
				"reload": func() (*server.RunConfiguration, string, error) {
					return v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID)
				},
			} {
				rc, _, err := read()
				if rc != nil || code(err) != accesskey.CodeAnswerUnsigned {
					t.Errorf("%s, %s, %s: read %+v, %v; want answer_unsigned", what, sign, doc, rc, err)
				}
				if err != nil && strings.Contains(err.Error(), value) {
					t.Errorf("%s, %s: the error quotes the value: %v", what, sign, err)
				}
			}
		}
	}
	v := newVerified(t)
	v.runDoc = `{"version":1,"variables":{"NODE_ENV":{"value":"` + value + `"}}}`
	if rc, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t)); err != nil || rc.Values()["NODE_ENV"] != value {
		t.Errorf("a signed answer: %+v, %v", rc, err)
	}
}

// TestARunConfigurationNamesItsImageByDigest pins a run configuration's image: a
// reference pinned by digest is read; a tag, upper case, no digest, a NAME of more than
// 255 characters and the machine's name for an image are run_configuration_invalid
// before the schema reads them, the image named in the refusal, quoted when it holds
// what is not printable; a value that is no string is the schema's.
func TestARunConfigurationNamesItsImageByDigest(t *testing.T) {
	const pinned = "registry.example/agents/app@sha256:b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	v := newVerified(t)
	runs := v.srv.URL + "/v1/runs"
	v.runDoc = `{"version":1,"image":"` + pinned + `"}`
	if rc, _, err := v.client().RunConfiguration(context.Background(), runs, runID); err != nil || rc.Image != pinned || rc.SecurityPolicy != nil {
		t.Errorf("read %+v, %v", rc, err)
	}
	long := strings.Repeat("a", 256) + "@sha256:" + strings.Repeat("b", 64)
	for _, tc := range []struct{ image, shown string }{
		{"registry.example/agents/app:1", "registry.example/agents/app:1"},
		{"registry.example/agents/app:1@sha256:" + strings.Repeat("b", 64), "registry.example/agents/app:1@sha256:" + strings.Repeat("b", 64)},
		{"Registry.example/agents/app@sha256:" + strings.Repeat("b", 64), "Registry.example/agents/app@sha256:" + strings.Repeat("b", 64)},
		{"registry.example/agents/app", "registry.example/agents/app"},
		{"base", "base"},
		{long, long},
		{"", `""`},
		{`base\nline`, `"base\nline"`},
	} {
		v.runDoc = `{"version":1,"image":"` + tc.image + `"}`
		_, _, err := v.client().RunConfiguration(context.Background(), runs, runID)
		want := "run configuration " + runs + "/" + runID + ": the image " + tc.shown + " is not a reference pinned by digest"
		if code(err) != refusal.RunConfigurationInvalid || err == nil || !strings.HasPrefix(err.Error(), want+":") {
			t.Errorf("%s: %v, want run_configuration_invalid and %q", tc.image, err, want)
		}
	}
	v.runDoc = `{"version":1,"image":1}`
	if _, _, err := v.client().RunConfiguration(context.Background(), runs, runID); code(err) != refusal.RunConfigurationInvalid || err == nil || !strings.Contains(err.Error(), "/image (type)") {
		t.Errorf("a number: %v", err)
	}
}

// TestARunConfigurationsCredentialsAreChecked pins that a run configuration's
// credentials are read against the schema: a document with an API credential and a
// host credential is read, and an entry with a value member, a *. host, a host with a
// port, an apply item with no scheme or with a token, hosts and auth in place of apply,
// an API credential with hosts or placeholders, an http endpoint, an
// endpoint with a user or a query, or key prefixes with a space is
// run_configuration_invalid at the entry, with an error that quotes no value. It pins
// the count too: 16 credentials, 6 of them API credentials, are read, and 17
// credentials, or 7 API credentials, are run_configuration_invalid at the list.
func TestARunConfigurationsCredentialsAreChecked(t *testing.T) {
	entry := func(extra string) string {
		return `{"version":1,"credentials":[{"name":"forge","apply":[{"hosts":["api.model.example"],"scheme":"bearer"}]` + extra + `}]}`
	}
	api := func(extra string) string {
		return `{"version":1,"credentials":[{"name":"model","group":"anthropic","format":"anthropic-messages","endpoint":"https://api.model.example/anthropic","auth":{"scheme":"bearer"}` + extra + `}]}`
	}
	// counted has api API credentials, the first the default model provider credential,
	// and then hosts host credentials, each on the host <name>.git.example.
	counted := func(api, hosts int) string {
		var items []string
		for i := range api + hosts {
			name := fmt.Sprintf("cred-%02d", i)
			if i < api {
				items = append(items, `{"name":"`+name+`","group":"anthropic","format":"anthropic-messages","endpoint":"https://api.model.example/anthropic","auth":{"scheme":"header","header":"x-api-key"}}`)
				continue
			}
			items = append(items, `{"name":"`+name+`","apply":[{"hosts":["`+name+`.git.example"],"scheme":"bearer"}]}`)
		}
		start := ""
		if api > 0 {
			start = `"default_model_provider_credential_name":"cred-00",`
		}
		return `{"version":1,` + start + `"credentials":[` + strings.Join(items, ",") + `]}`
	}
	for name, doc := range map[string]string{
		"16 host credentials":           counted(0, 16),
		"6 API and 10 host credentials": counted(6, 10),
	} {
		v := newVerified(t)
		v.runDoc = doc
		if _, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	v := newVerified(t)
	v.runDoc = `{"version":1,"credentials":[{"name":"model","group":"anthropic","format":"anthropic-messages","endpoint":"https://10.0.0.5:4443/anthropic","auth":{"scheme":"header","header":"x-api-key"},"key_prefixes":["sk-ant-"]},{"name":"forge","apply":[{"hosts":["git.example","fd00::5"],"scheme":"basic","username":"x-access-token","paths":["/v1/*"]}],"placeholders":["FORGE_TOKEN"]}]}`
	if _, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t)); err != nil {
		t.Fatalf("a run configuration with credentials: %v", err)
	}
	for name, doc := range map[string]string{
		"a value":                   entry(`,"value":"` + value + `"`),
		"a *. host":                 strings.Replace(entry(""), `"api.model.example"`, `"*.model.example"`, 1),
		"a host and port":           strings.Replace(entry(""), `"api.model.example"`, `"api.model.example:443"`, 1),
		"no scheme":                 strings.Replace(entry(""), `,"scheme":"bearer"`, ``, 1),
		"hosts and auth":            `{"version":1,"credentials":[{"name":"forge","hosts":["api.model.example"],"auth":{"scheme":"bearer"}}]}`,
		"a token in apply":          strings.Replace(entry(""), `"scheme":"bearer"`, `"scheme":"bearer","token":"`+value+`"`, 1),
		"an API with hosts":         api(`,"hosts":["api.model.example"]`),
		"an API with placeholders":  api(`,"placeholders":["MODEL_API_KEY"]`),
		"an http endpoint":          strings.Replace(api(""), `https://`, `http://`, 1),
		"an endpoint with a user":   strings.Replace(api(""), `https://`, `https://`+value+`@`, 1),
		"an endpoint with a query":  strings.Replace(api(""), `/anthropic`, `/anthropic?key=`+value, 1),
		"a key prefix with a space": api(`,"key_prefixes":["sk ant"]`),
	} {
		v := newVerified(t)
		v.runDoc = doc
		_, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t))
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), "/credentials") {
			t.Errorf("%s: %v; want run_configuration_invalid at /credentials", name, err)
		}
		if err != nil && strings.Contains(err.Error(), value) {
			t.Errorf("%s: the error quotes the value: %v", name, err)
		}
	}
	// The count limits fail on the list itself: 17 credentials on maxItems, 7 model keys
	// on maxContains.
	for name, c := range map[string]struct {
		doc, want string
	}{
		"17 host credentials": {counted(0, 17), "/credentials (maxItems)"},
		"6 API and 11 host":   {counted(6, 11), "/credentials (maxItems)"},
		"7 API and 9 host":    {counted(7, 9), "/credentials (maxContains)"},
	} {
		v := newVerified(t)
		v.runDoc = c.doc
		_, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t))
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want run_configuration_invalid with %s", name, err, c.want)
		}
	}
}

// TestKeyGroupsAreChecked pins the key groups of a run configuration's API credentials:
// the fixture of two groups is read; an API credential without group, and a host
// credential with one, fail the schema; and CheckCredentials refuses, with the fix on
// the first line and the cause on the second, two keys of one group that differ in a
// member KeyGroupDiffers compares, as the fixture
// run-configuration-beyond-schema-model-keys-group-mixed.json has. Two groups, and two
// keys of two groups that differ, are read. A key with chosen fails the schema, as any
// member the schema does not define.
func TestKeyGroupsAreChecked(t *testing.T) {
	read := func(path string) string {
		b, err := fs.ReadFile(contracts.FS, path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	register := func(doc string) error {
		v := newVerified(t)
		v.runDoc = doc
		_, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t))
		return err
	}
	if err := register(read("fixtures/run-configuration/model-keys-groups.json")); err != nil {
		t.Errorf("model-keys-groups.json: %v", err)
	}
	for _, f := range []string{"run-configuration-credentials-api-no-group.json", "run-configuration-credentials-host-group.json"} {
		var r *accesskey.Refusal
		if err := register(read("fixtures/invalid/" + f)); !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), "/credentials") {
			t.Errorf("%s: %v; want run_configuration_invalid at /credentials", f, err)
		}
	}
	withChosen := strings.Replace(read("fixtures/run-configuration/model-keys-groups.json"), `"pause_for_s": 18000}`, `"pause_for_s": 18000, "chosen": true}`, 1)
	if r, err := (*accesskey.Refusal)(nil), register(withChosen); !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), "/credentials") {
		t.Errorf("a key with chosen: %v; want run_configuration_invalid at /credentials", err)
	}
	for f, want := range map[string]string{
		"run-configuration-beyond-schema-model-keys-group-mixed.json": "Give all keys of a key group the same format, endpoint and auth.\nThe credentials \"model\" and \"model-2\" of group \"anthropic\" differ in endpoint",
	} {
		var r *accesskey.Refusal
		if err := register(read("fixtures/invalid/" + f)); !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want run_configuration_invalid with %q", f, err, want)
		}
		if first, _, _ := strings.Cut(want, "\n"); len(first) > 100 {
			t.Errorf("%s: the first line has %d characters", f, len(first))
		}
	}
	key := func(name, group, extra string) server.RunCredential {
		c := server.RunCredential{Name: name, Group: group, Format: "anthropic-messages", Endpoint: "https://api.model.example/anthropic", Auth: server.Auth{Scheme: "header", Header: "x-api-key"}}
		switch extra {
		case "header case":
			c.Auth.Header = "X-Api-Key"
		case "scheme":
			c.Auth = server.Auth{Scheme: "bearer"}
		case "format":
			c.Format = "openai-responses"
		case "oauth":
			c.Auth = server.Auth{Scheme: "header", Header: "x-api-key", OAuth: true}
		}
		return c
	}
	for extra, want := range map[string]string{"header case": "", "scheme": "auth.scheme", "format": "format", "oauth": "auth.oauth"} {
		if got := server.KeyGroupDiffers(key("a", "g", ""), key("b", "g", extra)); got != want {
			t.Errorf("KeyGroupDiffers with another %s: %q; want %q", extra, got, want)
		}
	}
	if err := server.CheckCredentials([]server.RunCredential{key("a", "one", ""), key("b", "two", "scheme")}, "a"); err != nil {
		t.Errorf("two groups that differ: %v", err)
	}
	// One pair of keys of one group per member KeyGroupDiffers compares, each pair valid
	// but for that member; a header's name in another case is the same header.
	auth := func(scheme, header string) server.Auth { return server.Auth{Scheme: scheme, Header: header} }
	account := func(header, claim string) server.Auth {
		return server.Auth{Scheme: "bearer", OAuth: true, AccountHeader: header, AccountClaim: claim}
	}
	basic := func(username string) server.Auth { return server.Auth{Scheme: "basic", Username: username} }
	for _, p := range []struct {
		member string
		a, b   server.RunCredential
	}{
		{"format", server.RunCredential{Format: "anthropic-messages"}, server.RunCredential{Format: "openai-responses"}},
		{"endpoint", server.RunCredential{Endpoint: "https://api.model.example/anthropic"}, server.RunCredential{Endpoint: "https://api.model.example/v2"}},
		{"auth.scheme", server.RunCredential{Auth: auth("header", "x-api-key")}, server.RunCredential{Auth: auth("bearer", "")}},
		{"auth.username", server.RunCredential{Auth: basic("one")}, server.RunCredential{Auth: basic("two")}},
		{"auth.header", server.RunCredential{Auth: auth("header", "x-api-key")}, server.RunCredential{Auth: auth("header", "x-model-key")}},
		{"", server.RunCredential{Auth: auth("header", "x-api-key")}, server.RunCredential{Auth: auth("header", "X-Api-Key")}},
		{"auth.oauth", server.RunCredential{Auth: server.Auth{Scheme: "bearer"}}, server.RunCredential{Auth: server.Auth{Scheme: "bearer", OAuth: true}}},
		{"auth.account_header", server.RunCredential{Auth: account("x-account-one", "account_id")}, server.RunCredential{Auth: account("x-account-two", "account_id")}},
		{"", server.RunCredential{Auth: account("x-account-id", "account_id")}, server.RunCredential{Auth: account("X-Account-Id", "account_id")}},
		{"auth.account_claim", server.RunCredential{Auth: account("x-account-id", "account_id")}, server.RunCredential{Auth: account("x-account-id", "org_id")}},
	} {
		fill := func(c server.RunCredential, name string) server.RunCredential {
			c.Name, c.Group = name, "g"
			if c.Format == "" {
				c.Format = "anthropic-messages"
			}
			if c.Endpoint == "" {
				c.Endpoint = "https://api.model.example/anthropic"
			}
			if c.Auth.Scheme == "" {
				c.Auth = auth("header", "x-api-key")
			}
			return c
		}
		a, b := fill(p.a, "a"), fill(p.b, "b")
		err := server.CheckCredentials([]server.RunCredential{a, b}, "a")
		if p.member == "" {
			if err != nil {
				t.Errorf("two keys whose auth %+v and %+v differ in a header's case alone: %v; want them read", a.Auth, b.Auth, err)
			}
			continue
		}
		want := "Give all keys of a key group the same format, endpoint and auth.\nThe credentials \"a\" and \"b\" of group \"g\" differ in " + p.member
		if err == nil || !strings.HasPrefix(err.Error(), want+": ") {
			t.Errorf("two keys that differ in %s: %v; want %q", p.member, err, want)
		}
	}
	host := server.RunCredential{Name: "forge", Group: "g", Apply: []server.Apply{{Hosts: []string{"git.example"}, Scheme: "bearer"}}}
	if err := server.CheckCredentials([]server.RunCredential{host}, ""); err == nil ||
		!strings.HasPrefix(err.Error(), "Remove group from the credential \"forge\".\nOnly an API credential, one with format, has a group: ") {
		t.Errorf("a host credential with group: %v", err)
	}
	if err := server.CheckCredentials([]server.RunCredential{{Name: "a", Format: "anthropic-messages", Endpoint: "https://api.model.example/anthropic", Auth: server.Auth{Scheme: "bearer"}}}, "a"); err == nil ||
		!strings.HasPrefix(err.Error(), "Give each API credential a group, the public id of its provider.\nThe credential \"a\" has no group: ") {
		t.Errorf("an API credential without group: %v", err)
	}
	// A group of 64 characters, the longest name, stays out of the first line, which
	// keeps to 100 characters.
	long := strings.Repeat("g", 64)
	longKey := func(name, endpoint string) server.RunCredential {
		return server.RunCredential{Name: name, Group: long, Format: "anthropic-messages", Endpoint: endpoint, Auth: server.Auth{Scheme: "bearer"}}
	}
	err := server.CheckCredentials([]server.RunCredential{longKey("a", "https://one.example"), longKey("b", "https://two.example")}, "a")
	if err == nil {
		t.Fatal("two keys of a 64-character group that differ in endpoint: no error")
	}
	if first, _, _ := strings.Cut(err.Error(), "\n"); len(first) > 100 || !strings.Contains(err.Error(), long) {
		t.Errorf("the refusal of a 64-character group: %q; want a first line of 100 characters at most and the group", err)
	}
}

// TestARunHasSixAPICredentialsAtMost pins CheckCredentials on a document not read
// from bytes: 6 API credentials across two key groups are read, and a seventh is
// run_configuration_invalid with the count, as the schema refuses it for a document
// read from bytes. Host credentials do not count.
func TestARunHasSixAPICredentialsAtMost(t *testing.T) {
	var creds []server.RunCredential
	for i := range 7 {
		creds = append(creds, server.RunCredential{Name: fmt.Sprintf("key-%d", i+1), Group: []string{"one", "two"}[i%2], Format: "anthropic-messages",
			Endpoint: "https://api.model.example/anthropic", Auth: server.Auth{Scheme: "header", Header: "x-api-key"}})
	}
	host := server.RunCredential{Name: "forge", Apply: []server.Apply{{Hosts: []string{"git.example"}, Scheme: "bearer"}}}
	if err := server.CheckCredentials(append(slices.Clone(creds[:6]), host), "key-1"); err != nil {
		t.Errorf("6 API credentials and a host credential: %v", err)
	}
	err := server.CheckCredentials(creds, "key-1")
	var r *accesskey.Refusal
	const want = "Remove API credentials until the run has 6 at most.\nThe document lists 7"
	if !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.HasPrefix(err.Error(), want+": ") {
		t.Errorf("7 API credentials: %v; want run_configuration_invalid %q", err, want)
	}
}

// TestARunConfigurationsResumeRunsAreChecked pins resume.runs: a document with a resume
// is read with runs, whose last item is run_id, and without them, as is the fixture
// resume-runs.json; one whose runs end in another run, as the fixture
// run-configuration-beyond-schema-resume-runs-last.json does, list a run twice, list
// 257 runs or list a run id in upper case is run_configuration_invalid at runs.
func TestARunConfigurationsResumeRunsAreChecked(t *testing.T) {
	const (
		paused  = "0192f0c1-7d4e-7a2b-8c3d-4e5f6a7b8c9d"
		earlier = "0192f0a7-1c2d-7e3f-8a4b-5c6d7e8f9a0b"
	)
	fixture := func(name string) string {
		b, err := fs.ReadFile(contracts.FS, name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	doc := func(runs ...string) string {
		d := `{"version":1,"resume":{"run_id":"` + paused + `","session_id":"s-1","path":"~/.claude/projects/-workspace/s-1.jsonl"`
		if runs != nil {
			d += `,"runs":["` + strings.Join(runs, `","`) + `"]`
		}
		return d + `}}`
	}
	for name, c := range map[string]struct {
		doc  string
		want []string
	}{
		"with runs":    {doc(earlier, paused), []string{earlier, paused}},
		"without runs": {doc(), nil},
		"the fixture": {fixture("fixtures/run-configuration/resume-runs.json"),
			[]string{earlier, "0192f0b3-4d5e-7f6a-8b7c-9d0e1f2a3b4c", paused}},
	} {
		v := newVerified(t)
		v.runDoc = c.doc
		rc, _, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID)
		if err != nil || rc.Resume == nil || rc.Resume.RunID != paused || !slices.Equal(rc.Resume.Runs, c.want) {
			t.Errorf("%s: read %+v, %v; want runs %q", name, rc, err, c.want)
		}
	}
	many := make([]string, 256)
	for i := range many {
		many[i] = fmt.Sprintf("0192f0c1-7d4e-7a2b-8c3d-%012x", i)
	}
	for name, c := range map[string]struct{ doc, where string }{
		"another run last": {doc(paused, earlier), "set the last item of /resume/runs to /resume/run_id"},
		"a run twice":      {doc(earlier, earlier, paused), "/resume/runs (uniqueItems)"},
		"257 runs":         {doc(append(many, paused)...), "/resume/runs (maxItems)"},
		"a run upper case": {doc(strings.ToUpper(earlier), paused), "/resume/runs/0 (pattern)"},
		"the fixture":      {fixture("fixtures/invalid/run-configuration-beyond-schema-resume-runs-last.json"), "set the last item of /resume/runs to /resume/run_id"},
	} {
		v := newVerified(t)
		v.runDoc = c.doc
		_, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t))
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), c.where) {
			t.Errorf("%s: %v; want run_configuration_invalid with %q", name, err, c.where)
		}
	}
}

// TestBuildOnlyIsChecked pins a build-only credential: credentials-build-only.json reads
// with build_only on registry_build alone; build_only false and on an API credential fail
// the schema; and CheckCredentials refuses a second build-only credential, one with
// purpose push and one with placeholders, as the beyond-schema fixtures have.
func TestBuildOnlyIsChecked(t *testing.T) {
	read := func(path string) string {
		b, err := fs.ReadFile(contracts.FS, path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	register := func(doc string) (*server.RunConfiguration, error) {
		v := newVerified(t)
		v.runDoc = doc
		rc, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t))
		return rc, err
	}
	rc, err := register(read("fixtures/run-configuration/credentials-build-only.json"))
	if err != nil {
		t.Fatalf("credentials-build-only.json: %v", err)
	}
	if len(rc.Credentials) != 2 || !rc.Credentials[0].BuildOnly || rc.Credentials[1].BuildOnly {
		t.Errorf("credentials-build-only.json: %+v", rc.Credentials)
	}
	for f, want := range map[string]string{
		"run-configuration-credentials-build-only-false.json":                      "/credentials",
		"run-configuration-credentials-api-build-only.json":                        "/credentials",
		"run-configuration-beyond-schema-credentials-build-only-twice.json":        "Mark one credential build_only.\nThe credentials \"registry_build\" and \"other_build\" are both build_only",
		"run-configuration-beyond-schema-credentials-build-only-push.json":         "Remove build_only from the credential \"registry_build\", or its purpose.",
		"run-configuration-beyond-schema-credentials-build-only-placeholders.json": "Remove placeholders and steps from the credential \"registry_build\".",
	} {
		var r *accesskey.Refusal
		if _, err := register(read("fixtures/invalid/" + f)); !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want run_configuration_invalid with %q", f, err, want)
		}
	}
}

// TestStepsAreChecked pins a host credential's steps: the fixture steps-read.json is
// read with steps read on each credential; steps write, steps on an API credential and
// an apply item without paths fail the schema; and CheckCredentials refuses steps on a
// harness or a push credential, as the beyond-schema fixtures have, and each of the
// schema's refusals for a document not read from bytes, each with the fix on the first
// line in at most 100 characters.
func TestStepsAreChecked(t *testing.T) {
	read := func(path string) string {
		b, err := fs.ReadFile(contracts.FS, path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	register := func(doc string) (*server.RunConfiguration, error) {
		v := newVerified(t)
		v.runDoc = doc
		rc, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t))
		return rc, err
	}
	rc, err := register(read("fixtures/run-configuration/steps-read.json"))
	if err != nil {
		t.Fatalf("steps-read.json: %v", err)
	}
	for _, c := range rc.Credentials {
		if c.Steps != server.StepsRead || !c.Work() {
			t.Errorf("steps-read.json: the credential %+v", c)
		}
	}
	for f, want := range map[string]string{
		"run-configuration-credentials-steps-write.json":                 "/credentials",
		"run-configuration-credentials-steps-no-paths.json":              "/credentials",
		"run-configuration-credentials-api-steps.json":                   "/credentials",
		"run-configuration-beyond-schema-credentials-push-steps.json":    "Remove steps from push credentials: only a work credential reaches a step.\nThe push credential \"push-1\" has steps",
		"run-configuration-beyond-schema-credentials-harness-steps.json": "Remove steps from harness credentials: only a work credential reaches a step.\nThe harness credential \"harness-1\" has steps",
	} {
		var r *accesskey.Refusal
		if _, err := register(read("fixtures/invalid/" + f)); !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want run_configuration_invalid with %q", f, err, want)
		}
	}
	paths := []string{"/npm/*"}
	// A name of 64 characters, the most the schema allows, so each first line is
	// checked at its longest.
	long := "src-" + strings.Repeat("a", 60)
	shown := strconv.Quote(long)
	host := func(steps, purpose string, items ...server.Apply) server.RunCredential {
		return server.RunCredential{Name: long, Steps: steps, Purpose: purpose, Apply: items}
	}
	item := func(p []string) server.Apply {
		return server.Apply{Hosts: []string{"npm.example.com"}, Scheme: "bearer", Paths: p}
	}
	for _, c := range []struct {
		what string
		cred server.RunCredential
		want string
	}{
		{"steps read with paths", host("read", "", item(paths)), ""},
		{"steps read, purpose work", host("read", "work", item(paths)), ""},
		{"no steps, no paths", host("", "", item(nil)), ""},
		{"steps write", host("write", "", item(paths)), "Set steps to read, or remove steps: read is the one value.\nThe credential " + shown + " has another value"},
		{"an item without paths", host("read", "", item(paths), item(nil)),
			"Give paths to every apply item of a credential with steps: a step gets it only on those paths.\nThe credential " + shown + " has an item without paths"},
		{"an item with empty paths", host("read", "", item(paths), item([]string{})),
			"Give paths to every apply item of a credential with steps: a step gets it only on those paths.\nThe credential " + shown + " has an item without paths"},
		{"a harness credential", host("read", "harness", item(paths)), "Remove steps from harness credentials: only a work credential reaches a step.\nThe harness credential " + shown + " has steps"},
		{"a push credential", host("read", "push", item(paths)), "Remove steps from push credentials: only a work credential reaches a step.\nThe push credential " + shown + " has steps"},
		{"a model key", server.RunCredential{Name: long, Group: "g", Steps: "read", Format: "anthropic-messages", Endpoint: "https://api.model.example/anthropic",
			Auth: server.Auth{Scheme: "bearer"}, Paths: paths}, "Remove steps from the model key: a model key never reaches a step.\nThe model key " + shown + " has steps"},
	} {
		err := server.CheckCredentials([]server.RunCredential{c.cred}, "")
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %v", c.what, err)
			}
			continue
		}
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s: %v; want run_configuration_invalid starting %q", c.what, err, c.want)
		}
		if err != nil {
			if first, _, _ := strings.Cut(err.Error(), "\n"); len(first) > 100 {
				t.Errorf("%s: the first line has %d characters", c.what, len(first))
			}
		}
	}
}

// TestApplyMethodsAreRead pins an apply item's methods: the fixture
// credentials-methods.json is read with each item's methods as the document lists
// them, and an item without methods has nil, every method; a list that is empty, lists
// a method twice, or lists get or FETCH fails the schema.
func TestApplyMethodsAreRead(t *testing.T) {
	read := func(path string) string {
		b, err := fs.ReadFile(contracts.FS, path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	register := func(doc string) (*server.RunConfiguration, error) {
		v := newVerified(t)
		v.runDoc = doc
		rc, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t))
		return rc, err
	}
	rc, err := register(read("fixtures/run-configuration/credentials-methods.json"))
	if err != nil {
		t.Fatalf("credentials-methods.json: %v", err)
	}
	var got [][]string
	for _, a := range rc.Credentials[0].Apply {
		got = append(got, a.Methods)
	}
	want := [][]string{{"GET", "HEAD"}, {"POST"}, {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}}
	if !slices.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Errorf("credentials-methods.json: the methods %q; want %q", got, want)
	}
	rc, err = register(read("fixtures/run-configuration/credentials-forge.json"))
	if err != nil {
		t.Fatalf("credentials-forge.json: %v", err)
	}
	for _, c := range rc.Credentials {
		for _, a := range c.Apply {
			if a.Methods != nil {
				t.Errorf("credentials-forge.json: the credential %s has the methods %q; want nil", c.Name, a.Methods)
			}
		}
	}
	for _, f := range []string{
		"run-configuration-credentials-apply-methods-empty.json",
		"run-configuration-credentials-apply-methods-duplicate.json",
		"run-configuration-credentials-apply-methods-lower-case.json",
		"run-configuration-credentials-apply-methods-unknown.json",
		"run-configuration-credentials-apply-methods-string.json",
	} {
		var r *accesskey.Refusal
		if _, err := register(read("fixtures/invalid/" + f)); !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), "/credentials") {
			t.Errorf("%s: %v; want run_configuration_invalid at /credentials", f, err)
		}
	}
}

// TestSessionSecretsAreChecked pins a run configuration's session secrets: the fixture
// reads with its names in its order, and 64 variables beside 64 session secrets read;
// each refusal is run_configuration_invalid with its fix first: 129 names across the
// variables and the session secrets, a name of a variable too, a name of a credential's
// placeholder, a name of the built-in deny list, a forge token and a model key among
// them, a name twice and a name outside the grammar, the last two by the schema. A
// document not read from bytes gets the same checks from CheckSessionSecrets.
func TestSessionSecretsAreChecked(t *testing.T) {
	b, err := fs.ReadFile(contracts.FS, "fixtures/run-configuration/session-secrets.json")
	if err != nil {
		t.Fatal(err)
	}
	vars := func(n int) string {
		items := make([]string, n)
		for i := range items {
			items[i] = fmt.Sprintf(`"V%03d":{"value":"x"}`, i)
		}
		return strings.Join(items, ",")
	}
	secrets := func(n int) string {
		items := make([]string, n)
		for i := range items {
			items[i] = fmt.Sprintf(`"S%03d"`, i)
		}
		return strings.Join(items, ",")
	}
	for name, c := range map[string]struct {
		doc  string
		want []string
	}{
		"the fixture":      {string(b), []string{"SIGNING_KEY", "DATABASE_PASSWORD"}},
		"128 names":        {`{"version":1,"variables":{` + vars(64) + `},"session_secrets":[` + secrets(64) + `]}`, nil},
		"a lower-case one": {`{"version":1,"session_secrets":["db_password"]}`, []string{"db_password"}},
	} {
		v := newVerified(t)
		v.runDoc = c.doc
		rc, _, err := v.client().RunConfiguration(context.Background(), v.srv.URL+"/v1/runs", runID)
		if err != nil || (c.want != nil && !slices.Equal(rc.SessionSecrets, c.want)) {
			t.Errorf("%s: read %+v, %v; want %q", name, rc, err, c.want)
		}
	}
	forge := `"credentials":[{"name":"forge","apply":[{"hosts":["git.example"],"scheme":"bearer"}],"placeholders":["FORGE_TOKEN"]}]`
	for name, c := range map[string]struct{ doc, want string }{
		"129 names": {`{"version":1,"variables":{` + vars(65) + `},"session_secrets":[` + secrets(64) + `]}`,
			"Remove variables or session secrets until the run has 128 names at most.\nThe document lists 129"},
		"a variable too": {`{"version":1,"variables":{"SIGNING_KEY":{"value":"` + value + `"}},"session_secrets":["SIGNING_KEY"]}`,
			"List SIGNING_KEY once, as a variable or as a session secret.\nThe document lists it as both"},
		"a placeholder": {`{"version":1,` + forge + `,"session_secrets":["FORGE_TOKEN"]}`,
			"Give the session secret FORGE_TOKEN another name.\nThe credential \"forge\" has a placeholder of that name"},
		"a name of the deny list": {`{"version":1,"session_secrets":["LD_PRELOAD"]}`,
			"Give the session secret LD_PRELOAD another name.\nThe built-in deny list, denied-variables.json, covers that variable"},
		"a pattern of the deny list": {`{"version":1,"session_secrets":["QORY_SIGNING_KEY"]}`,
			"Give the session secret QORY_SIGNING_KEY another name.\nThe built-in deny list, denied-variables.json, covers that variable"},
		"a forge token": {`{"version":1,"session_secrets":["gh_token"]}`,
			"Give the session secret gh_token another name.\nThe built-in deny list, denied-variables.json, covers that variable"},
		"a model key": {`{"version":1,"session_secrets":["ANTHROPIC_API_KEY"]}`,
			"Give the session secret ANTHROPIC_API_KEY another name.\nThe built-in deny list, denied-variables.json, covers that variable"},
		"a name twice":  {`{"version":1,"session_secrets":["A","A"]}`, "/session_secrets (uniqueItems)"},
		"a name with -": {`{"version":1,"session_secrets":["SIGNING-KEY"]}`, "/session_secrets/0 (pattern)"},
		"none":          {`{"version":1,"session_secrets":[]}`, "/session_secrets (minItems)"},
		"the fixture":   {string(mustRead(t, "fixtures/invalid/run-configuration-session-secrets-name.json")), "/session_secrets/0 (pattern)"},
	} {
		v := newVerified(t)
		v.runDoc = c.doc
		_, _, err := v.client().Register(context.Background(), v.srv.URL+"/v1/runs", registration(t))
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want run_configuration_invalid with %q", name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), value) {
			t.Errorf("%s: the error quotes a value: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		rc   server.RunConfiguration
		want string
	}{
		"a name twice":  {server.RunConfiguration{SessionSecrets: []string{"A", "A"}}, "List the session secret A once.\nThe document lists it twice"},
		"a name with -": {server.RunConfiguration{SessionSecrets: []string{"A-B"}}, "Give the session secret \"A-B\" a variable's name"},
	} {
		if err := server.CheckSessionSecrets(&c.rc); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want %q", name, err, c.want)
		}
	}
}

// mustRead is a file of the contract's fixtures.
func mustRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := fs.ReadFile(contracts.FS, name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
