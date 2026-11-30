package gateway_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/server"
)

// TestAnAddedKeyShapeIsMaskedInAnAdaptersLine pins Config.MaskShapes on the way from
// Start to a run's credentials: an adapter that fails writes a key of the added shape
// and one of a default shape, and the message of the gateway's answer to the run
// request has *** in place of each.
func TestAnAddedKeyShapeIsMaskedInAnAdaptersLine(t *testing.T) {
	key := "exk_" + strings.Repeat("Q", 20)
	ghp := "ghp_" + strings.Repeat("x", 36)
	adapter := shell(t, t.TempDir(), "adapter", "echo 'denied for "+key+" and "+ghp+"' >&2; exit 3\n")
	h := start(t, gateway.Config{
		MaskShapes:  []mask.Shape{{Name: "example-token", Prefix: "exk_", Alphabet: "A-Za-z0-9", Min: 20, Max: 64}},
		Credentials: []gateway.Credential{{Name: "repo", Adapter: []string{adapter}, Hosts: []string{"git.example"}}},
		Policy:      &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "observe"}, Credentials: []gateway.PolicyCredential{{Name: "repo"}}},
	})
	_, err := h.tryOpen(server.LinkRunRequest{})
	var se *server.StatusError
	if !errors.As(err, &se) {
		t.Fatalf("a run whose adapter fails: %v, want a status error", err)
	}
	if strings.Contains(se.Message, key) || !strings.HasSuffix(se.Message, ": exit status 3: denied for *** and ***") {
		t.Errorf("the answer's message %q, want the adapter's line with *** for each key", se.Message)
	}
}
