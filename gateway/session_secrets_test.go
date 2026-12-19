package gateway_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/receiver"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
)

// sessionKey is the value of the session secret SIGNING_KEY that the reference receiver
// of these tests seals: a value with line breaks, as a private key has them.
const sessionKey = "-----BEGIN FIXTURE KEY-----\r\nsealed-session-key-by-the-receiver\n-----END FIXTURE KEY-----"

// withSessionSecrets makes the reference receiver's run configuration list the session
// secret SIGNING_KEY, with no credential, and its SessionSecrets hook seal value for
// every name it is asked, recording each list.
func withSessionSecrets(ref *reference, value string) *[][]string {
	ref.doc = []byte(`{"version":1,"security_policy":{"version":1,"egress":{"mode":"enforce","allow":["localhost"]}},"session_secrets":["SIGNING_KEY"]}`)
	var asked [][]string
	ref.h.SessionSecrets = func(_ receiver.Run, names []string) ([]receiver.Value, *receiver.Refusal) {
		ref.mu.Lock()
		asked = append(asked, names)
		ref.mu.Unlock()
		var values []receiver.Value
		for range names {
			values = append(values, receiver.NewValue([]byte(value)))
		}
		return values, nil
	}
	return &asked
}

// TestASessionSecretReachesTheRunAnswerAlone pins a walled run whose run configuration
// has a session secret, end to end against the reference receiver, without Docker: the
// gateway asks for its value once, with no credential, and the run answer carries it,
// line breaks kept; the reload answer has none; and no file under the gateway's
// directory, report, stored event or log line of the receiver contains the value.
func TestASessionSecretReachesTheRunAnswerAlone(t *testing.T) {
	ref := newReference(t, "localhost")
	asked := withSessionSecrets(ref, sessionKey)
	node := &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"localhost"}}}
	h := start(t, gateway.Config{Server: ref.server(testKey), Policy: node})
	h.secrets = append(h.secrets, "sealed-session-key")
	a := h.open(server.LinkRunRequest{Wall: true})
	if got := a.SessionValues(); len(got) != 1 || got["SIGNING_KEY"] != sessionKey {
		t.Errorf("the run answer's session secrets %q", got)
	}
	reloaded, err := h.linkOf(a.RunID).Reload(context.Background(), server.LocalOrigin+"/v1/run-configuration", a.RunID)
	if err != nil {
		t.Fatal(err)
	}
	ref.mu.Lock()
	got := slices.Clone(*asked)
	ref.mu.Unlock()
	if len(got) != 1 || !slices.Equal(got[0], []string{"SIGNING_KEY"}) || len(ref.asked) != 0 {
		t.Errorf("the receiver was asked for session secrets %q and credentials %q; want SIGNING_KEY once", got, ref.asked)
	}
	if b, _ := json.Marshal(reloaded); bytes.Contains(b, []byte("sealed-session-key")) {
		t.Errorf("the reload answer holds the value: %s", b)
	}
	h.post(started(a.RunID, nil), applied(a.RunID, a.Applied), exited(a.RunID))
	h.close()
	eventually(t, "the run's events at the receiver", func() bool {
		b, _ := os.ReadFile(ref.stored)
		return bytes.Contains(b, []byte(event.RunExited))
	})
	filepath.WalkDir(h.dir, func(p string, e fs.DirEntry, err error) error {
		if err == nil && e.Type().IsRegular() {
			if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte("sealed-session-key")) {
				t.Errorf("%s holds the value", p)
			}
		}
		return nil
	})
	if b, err := os.ReadFile(ref.stored); err != nil || bytes.Contains(b, []byte("sealed-session-key")) {
		t.Errorf("the receiver's store holds the value: %v", err)
	}
	ref.mu.Lock()
	defer ref.mu.Unlock()
	for _, l := range ref.logged {
		if strings.Contains(l, "sealed-session-key") {
			t.Errorf("the receiver logged the value: %s", l)
		}
	}
}

// TestAnUnwalledRunWithSessionSecretsIsRefused pins that a run without a wall whose run
// configuration has session secrets gets wall_required with session_secrets, its fix
// first, that the gateway sends no secrets request, and that the server gets the run's
// run.refused wall_required with session_secrets.
func TestAnUnwalledRunWithSessionSecretsIsRefused(t *testing.T) {
	ref := newReference(t, "localhost")
	asked := withSessionSecrets(ref, sessionKey)
	h := start(t, gateway.Config{Server: ref.server(testKey)})
	_, err := h.tryOpen(server.LinkRunRequest{})
	var r *accesskey.Refusal
	if !errors.As(err, &r) || r.Code != refusal.WallRequired || !slices.Equal(r.Names, []string{"session_secrets"}) ||
		!strings.Contains(err.Error(), "run it with a wall: the run configuration has session secrets") {
		t.Errorf("an unwalled run: %v", err)
	}
	ref.mu.Lock()
	if len(*asked) != 0 || len(ref.asked) != 0 {
		t.Errorf("a secrets request was sent: %q, %q", *asked, ref.asked)
	}
	ref.mu.Unlock()
	// The server registered the run, and gets its run.refused.
	h.close()
	if got := refusedAt(t, ref.stored); !slices.Equal(got, []string{`{"code":"wall_required","names":["session_secrets"]}`}) {
		t.Errorf("the server got %q", got)
	}
}

// TestARunAnswerOverTheLinksBoundIsRefused pins that a run whose run answer would be
// over server.MaxDocument bytes, from its session secrets' values, is refused with
// run_configuration_invalid and the fix first, and the server gets its run.refused.
func TestARunAnswerOverTheLinksBoundIsRefused(t *testing.T) {
	ref := newReference(t, "localhost")
	withSessionSecrets(ref, strings.Repeat("k", 16384))
	names := make([]string, 70)
	for i := range names {
		names[i] = `"KEY_` + strings.Repeat("X", 3) + string(rune('A'+i/26)) + string(rune('A'+i%26)) + `"`
	}
	ref.doc = []byte(`{"version":1,"security_policy":{"version":1,"egress":{"mode":"enforce","allow":["localhost"]}},"session_secrets":[` + strings.Join(names, ",") + `]}`)
	h := start(t, gateway.Config{Server: ref.server(testKey)})
	_, err := h.tryOpen(server.LinkRunRequest{Wall: true})
	var r *accesskey.Refusal
	if !errors.As(err, &r) || r.Code != refusal.RunConfigurationInvalid || !regexp.MustCompile(`Remove session secrets or variables until the run answer has 1048576 bytes at most\.\nIt has \d+ bytes`).MatchString(err.Error()) {
		t.Errorf("a run answer over the bound: %v", err)
	}
	// The run was refused after it opened at the gateway: the server gets its run.refused.
	h.close()
	if got := refusedAt(t, ref.stored); !slices.Equal(got, []string{`{"code":"run_configuration_invalid"}`}) {
		t.Errorf("the server got %q", got)
	}
}
