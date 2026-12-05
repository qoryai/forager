package credential

import (
	"context"
	"strings"
	"testing"

	"github.com/qoryai/forager/policy"
)

// TestABuildOnlyCredentialMayShareAPathWithOneOther pins the overlap rule of a
// build-only credential: it may claim a host and path with one credential that is not
// build-only, each use keeping its BuildOnly; with two such credentials, or beside
// another build-only credential, the run is refused, and so are two plain credentials
// on one path.
func TestABuildOnlyCredentialMayShareAPathWithOneOther(t *testing.T) {
	item := func(paths ...string) StoredApply {
		return StoredApply{Hosts: []string{"apiary.example"}, Scheme: "basic", Username: "u", Paths: paths}
	}
	stored := func(name string, build bool, items ...StoredApply) Stored {
		return Stored{Name: name, BuildOnly: build, Apply: items, Value: func() []byte { return []byte("server-value") }}
	}
	resolve := func(s ...Stored) (*Held, error) {
		return ResolveWith(context.Background(), nil, nil, s, "", policy.Enforce, []string{"apiary.example"}, func(l string) { t.Log(l) }, nil)
	}
	held, err := resolve(stored("registry_build", true, item("/registry/token")), stored("registry", false, item("/registry/token", "/v2/*")))
	if err != nil {
		t.Fatalf("one build-only and one other: %v", err)
	}
	if len(held.Uses) != 2 || !held.Uses[0].BuildOnly || held.Uses[1].BuildOnly {
		t.Errorf("uses %+v", held.Uses)
	}
	held.Close()
	// The other credential before the build-only one: the same rule.
	held, err = resolve(stored("registry", false, item("/registry/token")), stored("registry_build", true, item("/registry/*")))
	if err != nil {
		t.Fatalf("one other and then one build-only: %v", err)
	}
	held.Close()
	for _, c := range []struct {
		what   string
		stored []Stored
		want   string
	}{
		{"two build-only", []Stored{stored("registry_build", true, item("/registry/token")), stored("other_build", true, item("/registry/token"))},
			"give the credentials registry_build and other_build paths that do not overlap on apiary.example"},
		{"a build-only beside two others", []Stored{stored("registry_build", true, item("/registry/*")), stored("registry", false, item("/registry/token")), stored("mirror", false, item("/registry/v2/*"))},
			"claim apiary.example in the build-only credential registry_build and one other credential; it claims it with registry and mirror"},
		{"two plain", []Stored{stored("registry", false, item("/registry/token")), stored("mirror", false, item("/registry/token"))},
			"give the credentials registry and mirror paths that do not overlap on apiary.example"},
	} {
		held, err := resolve(c.stored...)
		if err == nil {
			held.Close()
			t.Errorf("%s: resolved", c.what)
			continue
		}
		if !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s: %v; want %q", c.what, err, c.want)
		}
	}
}
