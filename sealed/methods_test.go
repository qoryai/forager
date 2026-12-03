package sealed

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
)

// TestApplyMethodsRoundTrip pins an apply item's methods through Seal and Open: a list
// opens as it was sealed, an item without methods opens with nil, and a sealing whose
// methods are empty, list get or list a method twice is ErrRequest.
func TestApplyMethodsRoundTrip(t *testing.T) {
	key, err := accesskey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := accesskey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	id, runID, digest := "ak_0123456789abcdef", "01928f4e-7c3a-7d2e-9b1a-3f5e6d7c8b9a", "sha256="+strings.Repeat("ab", 32)
	now := time.Unix(1800000000, 0)
	pin := accesskey.Pin{{Alg: "ed25519", PublicKey: signer.PublicKey().String()}}
	sealing := func(methods []string) Sealing {
		v := NewValue("forge", []byte("forge-value"))
		v.Apply = []Apply{
			{Hosts: []string{"api.git.example"}, Scheme: "bearer", Paths: []string{"/repos/example-org/app/*"}, Methods: methods},
			{Hosts: []string{"git.example"}, Scheme: "basic", Username: "x-access-token"},
		}
		return Sealing{AccessKeyID: id, PublicKey: key.PublicKey(), RunID: runID, RunConfiguration: digest,
			Credentials: []string{"forge"}, Exp: Expiry(now), Values: []Value{v}}
	}
	answer, err := Seal(sealing([]string{"GET", "HEAD"}), signer)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Open(answer, AccessKey{ID: id, Key: key}, pin, runID, digest, []string{"forge"}, now)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Clear()
	apply, ok := v.Apply("forge")
	if !ok || len(apply) != 2 || !slices.Equal(apply[0].Methods, []string{"GET", "HEAD"}) || apply[1].Methods != nil {
		t.Errorf("forge applies to %+v, %t; want GET and HEAD on the first item and nil on the second", apply, ok)
	}
	for name, methods := range map[string][]string{"empty": {}, "get": {"get"}, "twice": {"GET", "GET"}} {
		if _, err := Seal(sealing(methods), signer); !errors.Is(err, ErrRequest) {
			t.Errorf("%s: %v; want %v", name, err, ErrRequest)
		}
	}
}
