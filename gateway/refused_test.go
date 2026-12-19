package gateway_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
)

// refusedAt is the data of each dev.qory.run.refused the server stored in file, each
// as JSON with its keys sorted.
func refusedAt(t *testing.T, file string) []string {
	t.Helper()
	var out []string
	for _, l := range readLines(t, file) {
		if l.Type == event.RunRefused {
			b, _ := json.Marshal(l.Data)
			out = append(out, string(b))
		}
	}
	return out
}

// claimingGateway is a gateway at the control whose node policy selects two
// credentials, product and harness, on api.example, with the paths given, under the
// mode and allow list given. Their values are secrets of the harness.
func claimingGateway(t *testing.T, c *control, mode string, allow []string, productPaths, harnessPaths []string) *harness {
	t.Helper()
	t.Setenv("GATEWAY_TEST_PRODUCT", "product-value-0001")
	t.Setenv("GATEWAY_TEST_HARNESS", "harness-value-0001")
	creds := []gateway.Credential{
		{Name: "product", Env: "GATEWAY_TEST_PRODUCT", Hosts: []string{"api.example"}, Scheme: "bearer", Paths: productPaths},
		{Name: "harness", Env: "GATEWAY_TEST_HARNESS", Hosts: []string{"api.example"}, Scheme: "bearer", Paths: harnessPaths},
	}
	pol := &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: mode, Allow: allow}, Credentials: []gateway.PolicyCredential{{Name: "product"}, {Name: "harness"}}}
	h := start(t, gateway.Config{Server: c.server(), Credentials: creds, Policy: pol})
	h.secrets = append(h.secrets, "product-value-0001", "harness-value-0001")
	return h
}

// TestTwoCredentialsOnOneHostAreACredentialConflict pins two credentials that claim one
// host, one of them with no paths: the session gets a 403 credential_conflict from the
// gateway with both names and today's text, and the server gets the run's
// dev.qory.run.refused with the same code and names. No value is in the answer, the
// record or what the server stored.
func TestTwoCredentialsOnOneHostAreACredentialConflict(t *testing.T) {
	c := newControl(t)
	h := claimingGateway(t, c, "observe", nil, []string{"/example-org/*"}, nil)
	runID := event.NewRunID()
	_, err := h.tryOpen(server.LinkRunRequest{RunID: runID})
	var r *accesskey.Refusal
	want := "claim api.example in only one of the credentials product and harness; both claim it, and a credential without paths is alone on its hosts"
	if !errors.As(err, &r) || r.Code != refusal.CredentialConflict || r.Status != http.StatusForbidden || r.From != "gateway" ||
		!slices.Equal(r.Names, []string{"harness", "product"}) || err.Error() != want {
		t.Errorf("the run request: %#v", err)
	}
	h.close()
	if got := refusedAt(t, c.received); !slices.Equal(got, []string{`{"code":"credential_conflict","names":["harness","product"]}`}) {
		t.Errorf("the server got %q", got)
	}
	stored, _ := os.ReadFile(c.received)
	record, _ := os.ReadFile(filepath.Join(h.dir, "runs", runID, "events.jsonl"))
	for _, v := range []string{"product-value-0001", "harness-value-0001"} {
		if strings.Contains(string(stored), v) || strings.Contains(string(record), v) || strings.Contains(err.Error(), v) {
			t.Errorf("a value reached the answer, the record or the server")
		}
	}
}

// TestAFailureWithoutACodeAfterTheRegistrationReachesTheServer pins a run refused after
// its registration for a reason without a code, a credential's host that no allow entry
// covers: the session gets a 500 internal, and the server a dev.qory.run.refused
// internal with no names, after the run's run.registered in the record.
func TestAFailureWithoutACodeAfterTheRegistrationReachesTheServer(t *testing.T) {
	c := newControl(t)
	h := claimingGateway(t, c, "enforce", []string{"other.example"}, []string{"/example-org/*"}, []string{"/operator-org/*"})
	runID := event.NewRunID()
	status, got := h.refusalOf("/v1/run-configuration", openBody(runID))
	if status != http.StatusInternalServerError || got["error"] != "internal" || !strings.HasPrefix(got["message"].(string), "add api.example to the run's egress allow list") {
		t.Errorf("the run request: %d %v", status, got)
	}
	h.close()
	if got := refusedAt(t, c.received); !slices.Equal(got, []string{`{"code":"internal"}`}) {
		t.Errorf("the server got %q", got)
	}
	if got := types(h.record(runID)); !slices.Equal(got, []string{event.RunRegistered, event.RunRefused}) {
		t.Errorf("the record %v", got)
	}
}

// TestAServersEndToTheRunRefusedEndsNothingMore pins a run that fails after it opened
// at a separate gateway, its policy members not written to its record, whose server
// answers the delivery of its run.refused with an end: the end ends nothing more, so
// the record holds run.registered then run.refused, the run request that comes again
// with the same run key is a 409 run_attached, and Close reports no run it closed.
func TestAServersEndToTheRunRefusedEndsNothingMore(t *testing.T) {
	c := gatewayControl(t)
	c.end.Store(&server.ServerEnd{State: "cancelled"})
	r := startRemote(t, c, gateway.Config{})
	runID := event.NewRunID()
	key := runKeyFor(t, runID, nil)
	// A directory where the record's given.jsonl goes: the open fails after the run opened.
	if err := os.MkdirAll(filepath.Join(r.cfg.Dir, "runs", runID, "given.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	if a := r.tryOpen(t, key, server.LinkRunRequest{}); a.status != http.StatusInternalServerError || a.refusal()["error"] != "internal" {
		t.Fatalf("the run request: %d %s", a.status, a.body)
	}
	eventually(t, "the run.refused at the server", func() bool { return len(refusedAt(t, c.received)) == 1 })
	refused(t, "the run request again", r.tryOpen(t, key, server.LinkRunRequest{}), http.StatusConflict, "run_attached", "gateway", r.attachLine(runID, "run_attached"))
	if got := types(r.record(runID)); !slices.Equal(got, []string{event.RunRegistered, event.RunRefused}) {
		t.Errorf("the record %v", got)
	}
	// An end that ended the run as well would be in Close's Delivery by now.
	time.Sleep(200 * time.Millisecond)
	if d, err := r.g.Close(context.Background()); err != nil || d.RunClosed {
		t.Errorf("Close: %+v, %v; want no run closed", d, err)
	}
}

// TestARunRefusedTheServerDoesNotTakeIsUndelivered pins a run.refused whose delivery
// the server answers 503 until the record's flush ends: Close's Delivery counts it.
func TestARunRefusedTheServerDoesNotTakeIsUndelivered(t *testing.T) {
	t.Setenv("GATEWAY_TEST_MODEL_KEY", localValue)
	c := newControl(t)
	c.serveDocument(sealedDoc, 'a')
	c.mu.Lock()
	c.secretsAnswer = func(server.SecretsRequest, string) (int, []byte) {
		return http.StatusConflict, []byte(`{"error":"secrets_not_allowed"}`)
	}
	c.mu.Unlock()
	c.refuse.Store(http.StatusServiceUnavailable)
	cfg := gateway.Config{Server: c.server(), Credentials: []gateway.Credential{localModel}}
	gateway.SetCloseWait(&cfg, 300*time.Millisecond)
	h := start(t, cfg)
	h.secrets = append(h.secrets, sealedValue, localValue)
	if _, err := h.tryOpen(server.LinkRunRequest{Wall: true}); err == nil {
		t.Fatal("the run opened")
	}
	if d := h.close(); d.Undelivered != 1 {
		t.Errorf("Close: %+v; want 1 undelivered", d)
	}
}

// TestASigned410ToTheSecretsRequestSendsNoRunRefused pins a server that ended the run
// as it opens, a signed 410 to its secrets request: the session gets a 500 internal,
// and the server gets no dev.qory.run.refused.
func TestASigned410ToTheSecretsRequestSendsNoRunRefused(t *testing.T) {
	ctl, h := sealedGateway(t, sealedDoc, map[string]string{"model": sealedValue})
	ctl.mu.Lock()
	ctl.secretsAnswer = func(server.SecretsRequest, string) (int, []byte) {
		return http.StatusGone, []byte(`{"error":"run_closed"}`)
	}
	ctl.mu.Unlock()
	if status, got := h.refusalOf("/v1/run-configuration", walledBody()); status != http.StatusInternalServerError || got["error"] != "internal" {
		t.Errorf("the run request: %d %v", status, got)
	}
	h.close()
	if got := refusedAt(t, ctl.received); len(got) != 0 {
		t.Errorf("the server got %q", got)
	}
}

// TestASessionThatGoesAfterTheRegistrationSendsNoRunRefused pins a session that stops
// waiting for its run answer while the gateway waits for the secrets answer: the
// refusal that comes after is discarded with the record, and the server gets no
// dev.qory.run.refused.
func TestASessionThatGoesAfterTheRegistrationSendsNoRunRefused(t *testing.T) {
	ctl, h := sealedGateway(t, sealedDoc, map[string]string{"model": sealedValue})
	asked, answer := make(chan struct{}), make(chan struct{})
	ctl.mu.Lock()
	ctl.secretsAnswer = func(server.SecretsRequest, string) (int, []byte) {
		close(asked)
		<-answer
		return http.StatusConflict, []byte(`{"error":"secrets_not_allowed"}`)
	}
	ctl.mu.Unlock()
	runID := event.NewRunID()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := h.link.OpenRun(ctx, server.LocalOrigin+"/v1/run-configuration", server.LinkRunRequest{RunID: runID, Wall: true})
		done <- err
	}()
	<-asked
	cancel()
	if err := <-done; err == nil {
		t.Fatal("the run opened")
	}
	close(answer)
	eventually(t, "the run id free again", func() bool { return !gateway.Used(h.g, runID) })
	h.close()
	if got := refusedAt(t, ctl.received); len(got) != 0 {
		t.Errorf("the server got %q", got)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "runs", runID, "events.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the run's record: %v", err)
	}
}

// TestTheSessionGetsItsRefusalBeforeTheFlush pins the order of a refused open: the
// session gets its refusal while the delivery of the run.refused to the server still
// waits, and the server gets the run.refused once its endpoint answers.
func TestTheSessionGetsItsRefusalBeforeTheFlush(t *testing.T) {
	ctl, h := sealedGateway(t, sealedDoc, map[string]string{"model": sealedValue})
	ctl.mu.Lock()
	ctl.secretsAnswer = func(server.SecretsRequest, string) (int, []byte) {
		return http.StatusConflict, []byte(`{"error":"secrets_not_allowed"}`)
	}
	ctl.mu.Unlock()
	arrived, release := make(chan struct{}, 16), make(chan struct{})
	// A failure before the release still lets the held deliveries go.
	let := sync.OnceFunc(func() { close(release) })
	t.Cleanup(let)
	hold := func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/v1/events" {
			arrived <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
				return true
			}
		}
		return false
	}
	ctl.intercept.Store(&hold)
	start := time.Now()
	_, err := h.tryOpen(server.LinkRunRequest{Wall: true})
	took := time.Since(start)
	var r *accesskey.Refusal
	if !errors.As(err, &r) || r.Code != "secrets_not_allowed" || r.Status != http.StatusConflict {
		t.Errorf("the run request: %v", err)
	}
	if took > 5*time.Second {
		t.Errorf("the refusal took %v; want it before the flush", took)
	}
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("no delivery of the run.refused")
	}
	let()
	h.close()
	if got := refusedAt(t, ctl.received); !slices.Equal(got, []string{`{"code":"secrets_not_allowed","status":409}`}) {
		t.Errorf("the server got %q", got)
	}
}
