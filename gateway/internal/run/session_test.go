package run_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/gateway/internal/run"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/sealed"
)

// signingKey is a session secret's value with line breaks, as a private key has them.
const signingKey = "-----BEGIN FIXTURE KEY-----\r\nnot-a-real-key\n-----END FIXTURE KEY-----"

// sessionSecrets is a Config.SessionSecrets that seals value for every credential asked
// and signingKey for every session secret, opens them, and records each call's digest,
// credentials and session secrets.
type sessionSecrets struct {
	value string
	calls [][]string
}

func (s *sessionSecrets) fetch(_ context.Context, digest string, names, session []string) (sealed.Values, error) {
	s.calls = append(s.calls, slices.Concat([]string{digest}, names, []string{"|"}, session))
	sl := sealed.Sealing{AccessKeyID: "ak_0123456789abcdef", RunID: runID, RunConfiguration: digest, Credentials: names, Exp: sealed.Expiry(time.Now())}
	for _, n := range names {
		sl.Values = append(sl.Values, sealed.NewValue(n, []byte(s.value)))
	}
	for _, n := range session {
		sl.SessionValues = append(sl.SessionValues, sealed.NewValue(n, []byte(signingKey)))
	}
	pt, err := sl.Plaintext()
	if err != nil {
		return sealed.Values{}, err
	}
	return sealed.PlaintextSession(pt, digest, names, session)
}

// sessionDoc is a run configuration with two session secrets and no credential.
const sessionDoc = `{"version":1,"security_policy":{"version":1,"egress":{"mode":"enforce","allow":["api.model.example"]}},"session_secrets":["SIGNING_KEY","DB_PASSWORD"]}`

// TestAWalledRunOpensItsSessionSecretsOnce pins the start of a walled run with session
// secrets: one request, under the computed digest, with the names in the document's
// order, beside the credentials when it has some and alone when it has none; the
// values, line breaks kept, by name; a reload whose run configuration has other session
// secrets keeps the start's and sends no request; Close clears them.
func TestAWalledRunOpensItsSessionSecretsOnce(t *testing.T) {
	for name, c := range map[string]struct {
		doc  string
		call []string
	}{
		"alone": {sessionDoc, []string{digest('c'), "|", "SIGNING_KEY", "DB_PASSWORD"}},
		"beside a credential": {strings.Replace(storedDoc, `"credentials":`, `"session_secrets":["SIGNING_KEY","DB_PASSWORD"],"credentials":`, 1),
			[]string{digest('c'), "model", "|", "SIGNING_KEY", "DB_PASSWORD"}},
	} {
		s, plain := &sessionSecrets{value: "opened-value"}, &secrets{value: "unused"}
		r, err := run.Open(context.Background(), run.Config{RunID: runID, Wall: true, Server: true, Fetched: computed(t, c.doc, digest('1')),
			Secrets: plain.fetch, SessionSecrets: s.fetch})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(s.calls) != 1 || !slices.Equal(s.calls[0], c.call) || len(plain.calls) != 0 {
			t.Errorf("%s: SessionSecrets calls %q, Secrets calls %q", name, s.calls, plain.calls)
		}
		got := r.SessionSecrets()
		if len(got) != 2 || got["SIGNING_KEY"] != signingKey || got["DB_PASSWORD"] != signingKey {
			t.Errorf("%s: session secrets %q", name, got)
		}
		other := strings.Replace(c.doc, `["SIGNING_KEY","DB_PASSWORD"]`, `["OTHER_KEY"]`, 1)
		other = strings.Replace(other, `"allow":["api.model.example"]`, `"allow":["api.model.example","b.example"]`, 1)
		d, err := reload(t, r, computed(t, other, digest('2')))
		if err != nil {
			t.Fatalf("%s: a reload with other session secrets: %v", name, err)
		}
		r.Commit(d)
		if got := r.SessionSecrets(); len(s.calls) != 1 || len(got) != 2 || got["SIGNING_KEY"] != signingKey || r.RunConfiguration() != digest('2') {
			t.Errorf("%s: after a reload: %d calls, session secrets %q", name, len(s.calls), got)
		}
		r.Close()
		if got := r.SessionSecrets(); got != nil {
			t.Errorf("%s: after Close: %q", name, got)
		}
	}
}

// TestARunWithoutAWallRefusesSessionSecrets pins that a run without a wall whose run
// configuration has session secrets is wall_required's NeedsWall with session_secrets
// among its names, and its fix first, before any secrets request.
func TestARunWithoutAWallRefusesSessionSecrets(t *testing.T) {
	s := &sessionSecrets{value: "opened-value"}
	_, err := run.Open(context.Background(), run.Config{RunID: runID, Server: true, Fetched: computed(t, sessionDoc, digest('1')), SessionSecrets: s.fetch})
	var nw *refusal.NeedsWall
	if !errors.As(err, &nw) || !slices.Equal(nw.Names, []string{"session_secrets"}) ||
		err.Error() != "run it with a wall: the run configuration has session secrets, which reach only the containers of a walled run" {
		t.Errorf("an unwalled run: %v", err)
	}
	if len(s.calls) != 0 {
		t.Errorf("a secrets request was sent: %q", s.calls)
	}
	_, err = run.Open(context.Background(), run.Config{RunID: runID, Wall: true, Server: true, Fetched: computed(t, sessionDoc, digest('1'))})
	if code, _ := refusalOf(err); code != refusal.RunConfigurationInvalid || !strings.Contains(err.Error(), "enrol an access key allowed stored secrets") {
		t.Errorf("a walled run with no secrets endpoint: %v", err)
	}
}

// TestAReopenedRunFetchesNoSessionSecret pins a reopened run: its session secrets are
// not asked for again, and its credentials are.
func TestAReopenedRunFetchesNoSessionSecret(t *testing.T) {
	doc := strings.Replace(storedDoc, `"credentials":`, `"session_secrets":["SIGNING_KEY"],"credentials":`, 1)
	s, plain := &sessionSecrets{value: "opened-value"}, &secrets{value: "opened-value"}
	r := open(t, run.Config{RunID: runID, Wall: true, Server: true, Fetched: computed(t, doc, digest('1')), Secrets: plain.fetch, SessionSecrets: s.fetch, Reopened: true})
	if len(s.calls) != 0 || len(plain.calls) != 1 || !slices.Equal(plain.calls[0], []string{digest('c'), "model"}) || r.SessionSecrets() != nil {
		t.Errorf("SessionSecrets calls %q, Secrets calls %q, session secrets %q", s.calls, plain.calls, r.SessionSecrets())
	}
	s = &sessionSecrets{value: "opened-value"}
	open(t, run.Config{RunID: runID, Wall: true, Server: true, Fetched: computed(t, sessionDoc, digest('1')), SessionSecrets: s.fetch, Reopened: true})
	if len(s.calls) != 0 {
		t.Errorf("session secrets alone: SessionSecrets calls %q", s.calls)
	}
}

// TestASessionSecretClashesWithTheGatewaysNames pins Hold's refusals of a session
// secret's name: a placeholder of a credential the gateway holds outside the enclosure
// is placeholder_conflict, and a name the machine's credentials are read from is
// variable_reserved, each with its fix first; the values opened are cleared.
func TestASessionSecretClashesWithTheGatewaysNames(t *testing.T) {
	t.Setenv("EXAMPLE_SOURCE_TOKEN", "the-token-held-outside")
	local := []run.Credential{{Name: "model", Env: "EXAMPLE_SOURCE_TOKEN", Hosts: []string{"api.model.example"}, Scheme: "bearer", Placeholders: []string{"MODEL_TOKEN"}}}
	doc := func(name string) string {
		return `{"version":1,"security_policy":{"version":1,"egress":{"mode":"enforce","allow":["api.model.example"]},"credentials":[{"name":"model"}]},"session_secrets":["` + name + `"]}`
	}
	for name, c := range map[string]struct{ secret, code, want string }{
		"a placeholder": {"MODEL_TOKEN", refusal.PlaceholderConflict,
			"Give the session secret MODEL_TOKEN another name.\nMODEL_TOKEN is a placeholder of a credential the gateway holds outside the enclosure"},
		"a reserved name": {"EXAMPLE_SOURCE_TOKEN", refusal.VariableReserved,
			"Give the session secret EXAMPLE_SOURCE_TOKEN another name.\nThe machine's credentials are read from EXAMPLE_SOURCE_TOKEN"},
	} {
		s := &sessionSecrets{value: "opened-value"}
		_, err := run.Open(context.Background(), run.Config{RunID: runID, Wall: true, Server: true, Fetched: computed(t, doc(c.secret), digest('1')),
			SessionSecrets: s.fetch, Credentials: local})
		if code, _ := refusalOf(err); code != c.code || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v; want %s with %q", name, err, c.code, c.want)
		}
	}
}
