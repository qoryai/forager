package sealed

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
)

// TestApplyPushRefsRoundTrip pins an apply item's push_refs through Seal and Open: a
// list opens as it was sealed, an item without push_refs opens with nil, and a sealing
// whose push_refs are empty, list a ref twice or list a tag is ErrRequest.
func TestApplyPushRefsRoundTrip(t *testing.T) {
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
	sealing := func(refs []string) Sealing {
		v := NewValue("forge", []byte("forge-value"))
		v.Apply = []Apply{
			{Hosts: []string{"git.example"}, Scheme: "basic", Username: "x-access-token", Paths: []string{"/example-org/app.git/*"}, PushRefs: refs},
			{Hosts: []string{"api.git.example"}, Scheme: "bearer"},
		}
		return Sealing{AccessKeyID: id, PublicKey: key.PublicKey(), RunID: runID, RunConfiguration: digest,
			Credentials: []string{"forge"}, Exp: Expiry(now), Values: []Value{v}}
	}
	refs := []string{"refs/heads/qory/wi_01", "refs/heads/feature/login"}
	answer, err := Seal(sealing(refs), signer)
	if err != nil {
		t.Fatal(err)
	}
	v, err := Open(answer, AccessKey{ID: id, Key: key}, pin, runID, digest, []string{"forge"}, now)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Clear()
	apply, ok := v.Apply("forge")
	if !ok || len(apply) != 2 || !slices.Equal(apply[0].PushRefs, refs) || apply[1].PushRefs != nil {
		t.Errorf("forge applies to %+v, %t; want the two refs on the first item and nil on the second", apply, ok)
	}
	for name, refs := range map[string][]string{"empty": {}, "twice": {"refs/heads/a", "refs/heads/a"}, "a tag": {"refs/tags/v1"}} {
		if _, err := Seal(sealing(refs), signer); !errors.Is(err, ErrRequest) {
			t.Errorf("%s: %v; want %v", name, err, ErrRequest)
		}
	}
}
