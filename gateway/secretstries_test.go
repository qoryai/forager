package gateway_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/server"
)

// triedSecrets is a gateway on the local link whose control seals sealedDoc's value,
// with the waits and the window of the tries of a run's open, and the script of the
// control's answers.
func triedSecrets(t *testing.T, window time.Duration, waits ...time.Duration) (*scripted, *harness) {
	t.Helper()
	t.Setenv("GATEWAY_TEST_MODEL_KEY", localValue)
	c := newControl(t)
	c.serveDocument(sealedDoc, 'a')
	c.mu.Lock()
	c.secrets = map[string]string{"model": sealedValue}
	c.mu.Unlock()
	cfg := gateway.Config{Server: c.server(), Credentials: []gateway.Credential{localModel}}
	gateway.SetOpenTries(&cfg, waits, window)
	h := start(t, cfg)
	h.secrets = append(h.secrets, sealedValue, localValue)
	return script(c), h
}

// TestARunStartsOnceQoryApiaryAnswersItsSecretsRequest pins Qory Apiary away as a run
// that attached requests its secrets: after no answer, an unsigned 504, a signed 503
// and a signed 429 rate_limited, the gateway sends the request again, a new one with a
// new timestamp, and the run opens with the values.
func TestARunStartsOnceQoryApiaryAnswersItsSecretsRequest(t *testing.T) {
	s, h := triedSecrets(t, 10*time.Second, 1100*time.Millisecond, 10*time.Millisecond)
	s.then(secretsPath, dropped, unsignedReply(504, "text/html", "<h1>504</h1>"), coded(503, "unavailable"), coded(429, "rate_limited"))
	a := h.open(server.LinkRunRequest{Wall: true})
	if got := gateway.Tokens(h.g, a.RunID); got["model"] != sealedValue {
		t.Errorf("the proxy sets %v, want the sealed value", got)
	}
	seen := s.requests(secretsPath)
	if len(seen) != 5 {
		t.Fatalf("%d secrets requests, want 5", len(seen))
	}
	var first, second server.SecretsRequest
	for i, r := range []*server.SecretsRequest{&first, &second} {
		if err := json.Unmarshal(seen[i].body, r); err != nil {
			t.Fatal(err)
		}
	}
	if second.Timestamp <= first.Timestamp {
		t.Errorf("the second request's timestamp %d; want one after the first's, %d", second.Timestamp, first.Timestamp)
	}
	if n := len(s.requests(runPath)); n != 1 {
		t.Errorf("%d registrations, want 1", n)
	}
}

// TestARefusedSecretsRequestIsSentOnce pins the answers to a run's first secrets
// request that end the open at once: a coded refusal, a 401, a 410 and an answer that
// does not verify.
func TestARefusedSecretsRequestIsSentOnce(t *testing.T) {
	for name, c := range map[string]struct {
		reply apiaryReply
		code  string // empty for a failure with no code
	}{
		"409 secrets_not_allowed": {coded(409, "secrets_not_allowed"), "secrets_not_allowed"},
		"404 not_found":           {coded(404, "not_found"), "not_found"},
		"an unsigned 401":         {unsignedReply(401, "application/json", `{"error":"unauthorized"}`), "unauthorized"},
		"an unsigned 403":         {unsignedReply(403, "text/html", "forbidden"), "answer_unsigned"},
		"an unsigned 200":         {unsignedReply(200, "application/json", `{}`), "answer_unsigned"},
		"a signed 410":            {apiaryReply{status: 410, signed: true}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			s, h := triedSecrets(t, 5*time.Second, 10*time.Millisecond)
			s.then(secretsPath, c.reply)
			_, err := h.tryOpen(server.LinkRunRequest{Wall: true})
			var ref *accesskey.Refusal
			if err == nil || errors.As(err, &ref) != (c.code != "") || ref != nil && ref.Code != c.code {
				t.Errorf("the open: %v, want the code %q", err, c.code)
			}
			if n := len(s.requests(secretsPath)); n != 1 {
				t.Errorf("%d secrets requests, want 1", n)
			}
		})
	}
}

// TestSecretsRequestsEndWithTheWindow pins Qory Apiary away for longer than the window
// of a run's open: the run does not open, with the last answer's refusal.
func TestSecretsRequestsEndWithTheWindow(t *testing.T) {
	s, h := triedSecrets(t, 500*time.Millisecond, 50*time.Millisecond)
	for range 50 {
		s.then(secretsPath, coded(503, "unavailable"))
	}
	_, err := h.tryOpen(server.LinkRunRequest{Wall: true})
	var ref *accesskey.Refusal
	if !errors.As(err, &ref) || ref.Code != "unavailable" || ref.Status != http.StatusServiceUnavailable || ref.From != accesskey.FromApiary {
		t.Errorf("the open: %v, want Qory Apiary's 503 unavailable", err)
	}
	if n := len(s.requests(secretsPath)); n < 2 || n > 11 {
		t.Errorf("%d secrets requests, want 2 to 11", n)
	}
}

// TestASessionThatGoesEndsTheSecretsRequests pins a session that stops waiting for its
// run answer while Qory Apiary is away: the gateway sends no further secrets request.
func TestASessionThatGoesEndsTheSecretsRequests(t *testing.T) {
	s, h := triedSecrets(t, time.Minute, 20*time.Millisecond)
	for range 5000 {
		s.then(secretsPath, coded(503, "unavailable"))
	}
	runID := event.NewRunID()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := h.link.OpenRun(ctx, server.LocalOrigin+"/v1/run-configuration", server.LinkRunRequest{RunID: runID, Wall: true})
		done <- err
	}()
	eventually(t, "a second secrets request", func() bool { return len(s.requests(secretsPath)) > 1 })
	cancel()
	if err := <-done; err == nil {
		t.Fatal("the run opened")
	}
	eventually(t, "the run id free again", func() bool { return !gateway.Used(h.g, runID) })
	n := len(s.requests(secretsPath))
	time.Sleep(100 * time.Millisecond)
	if got := len(s.requests(secretsPath)); got != n {
		t.Errorf("%d secrets requests after the run ended", got-n)
	}
}
