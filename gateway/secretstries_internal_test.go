package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/qoryai/forager/server"
)

// TestTheSecretsTriesEndWithinTheSessionsWait pins the time each secrets request of an
// open has: the first has no bound but the client's, and each repeat ends
// server.Timeout after the deadline at the latest. A reopen, which has no deadline,
// sends one.
func TestTheSecretsTriesEndWithinTheSessionsWait(t *testing.T) {
	g := &Gateway{cfg: Config{openWaits: []time.Duration{time.Millisecond}}}
	away := errors.New("no answer")
	deadline := time.Now().Add(time.Minute)
	n := 0
	err := g.trySecrets(context.Background(), deadline, func(ctx context.Context) error {
		n++
		end, bounded := ctx.Deadline()
		if bounded != (n > 1) || bounded && !end.Equal(deadline.Add(server.Timeout)) {
			t.Errorf("request %d ends at %v, bounded %v", n, end, bounded)
		}
		if n < 3 {
			return away
		}
		return nil
	})
	if err != nil || n != 3 {
		t.Errorf("%d requests, %v; want 3 and no error", n, err)
	}
	n = 0
	if err := g.trySecrets(context.Background(), time.Time{}, func(context.Context) error { n++; return away }); !errors.Is(err, away) || n != 1 {
		t.Errorf("a reopen: %d requests, %v; want 1 and its error", n, err)
	}
}

// TestACertificateThatDoesNotVerifyEndsTheSecretsTries pins that a secrets request is
// not sent again after a certificate that does not verify, and is after a connection
// refused.
func TestACertificateThatDoesNotVerifyEndsTheSecretsTries(t *testing.T) {
	s := httptest.NewTLSServer(http.NotFoundHandler())
	_, untrusted := http.Get(s.URL)
	s.Close()
	_, refused := http.Get(s.URL)
	var certificate *tls.CertificateVerificationError
	if !errors.As(untrusted, &certificate) {
		t.Fatalf("the certificate's error: %v", untrusted)
	}
	if secretsAway(fmt.Errorf("secrets: %w", untrusted)) {
		t.Error("sent again after a certificate that does not verify")
	}
	if !secretsAway(fmt.Errorf("secrets: %w", refused)) {
		t.Error("not sent again after a connection refused")
	}
}
