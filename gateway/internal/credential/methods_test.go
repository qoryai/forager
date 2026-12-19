package credential

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/refusal"
)

// TestAnAdaptersMethodsAreKept pins an adapter's methods: each use has the methods of
// its item, nil for an item without them. Two items of the answer on one path that
// differ only in methods resolve; with the same methods in another order, or with
// another scheme too, they overlap.
func TestAnAdaptersMethodsAreKept(t *testing.T) {
	answer := func(second string) string {
		return `cat <<JSON
{"version": 1, "token": "token-for-$1",
 "apply": [
  {"hosts": ["api.git.example.com"], "scheme": "bearer", "paths": ["/repos/$1/*"], "methods": ["GET", "HEAD"]},
  ` + second + `]}
JSON
`
	}
	allow := []string{"api.git.example.com"}
	resolve := func(second string) (*Held, error) {
		defs := []Definition{{Name: "product", Adapter: []string{adapter(t, answer(second)), "${argument}"}, Argument: `[a-z0-9-]+/[a-z0-9-]+`}}
		return Resolve(context.Background(), defs, []policy.Selected{{Name: "product", Argument: "acme/shop"}}, policy.Enforce, allow, func(l string) { t.Log(l) })
	}
	held, err := resolve(`{"hosts": ["api.git.example.com"], "scheme": "bearer", "paths": ["/repos/$1/*"]}`)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if len(held.Uses) != 2 || !slices.Equal(held.Uses[0].Methods, []string{"GET", "HEAD"}) || held.Uses[1].Methods != nil {
		t.Errorf("uses %+v", held.Uses)
	}
	for name, second := range map[string]string{
		"the same methods in another order": `{"hosts": ["api.git.example.com"], "scheme": "bearer", "paths": ["/repos/$1/*"], "methods": ["HEAD", "GET"]}`,
		"another scheme too":                `{"hosts": ["api.git.example.com"], "scheme": "header", "header": "x-token", "paths": ["/repos/$1/*"], "methods": ["POST"]}`,
	} {
		held, err := resolve(second)
		if err == nil {
			held.Close()
			t.Errorf("%s: the credentials resolved", name)
			continue
		}
		if !strings.HasPrefix(err.Error(), "give the apply items of the credential product paths that do not overlap on api.git.example.com: their paths") {
			t.Errorf("%s: %v", name, err)
		}
		// Two items of one credential are credential_conflict with its name once.
		var ref *accesskey.Refusal
		if !errors.As(err, &ref) || ref.Code != refusal.CredentialConflict || !slices.Equal(ref.Names, []string{"product"}) {
			t.Errorf("%s: %#v; want credential_conflict with product", name, err)
		}
	}
}

// TestStoredItemsThatDifferOnlyInMethodsShareAPath pins the check of credentials from
// the server: two items of one credential on one path that differ only in methods
// resolve, each use with its item's methods; two credentials on one path refuse, their
// methods apart or not.
func TestStoredItemsThatDifferOnlyInMethodsShareAPath(t *testing.T) {
	item := func(methods ...string) StoredApply {
		return StoredApply{Hosts: []string{"api.git.example"}, Scheme: "bearer", Paths: []string{"/repos/example-org/app/*"}, Methods: methods}
	}
	stored := func(name string, items ...StoredApply) Stored {
		return Stored{Name: name, Apply: items, Value: func() []byte { return []byte("server-value") }}
	}
	allow := []string{"api.git.example"}
	held, err := ResolveWith(context.Background(), nil, nil, []Stored{stored("forge", item("GET", "HEAD"), item("POST"), item())}, "", policy.Enforce, allow, func(l string) { t.Log(l) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got [][]string
	for _, u := range held.Uses {
		got = append(got, u.Methods)
	}
	held.Close()
	if want := [][]string{{"GET", "HEAD"}, {"POST"}, nil}; !slices.EqualFunc(got, want, func(a, b []string) bool { return (a == nil) == (b == nil) && slices.Equal(a, b) }) {
		t.Errorf("the methods %q; want %q", got, want)
	}
	held, err = ResolveWith(context.Background(), nil, nil, []Stored{stored("reads", item("GET")), stored("writes", item("POST"))}, "", policy.Enforce, allow, func(l string) { t.Log(l) }, nil)
	if err == nil {
		held.Close()
		t.Fatal("two credentials on one path resolved")
	}
	if !strings.HasPrefix(err.Error(), "give the credentials reads and writes paths that do not overlap on api.git.example") {
		t.Errorf("%v", err)
	}
}

// TestAnAnswersShapeTakesMethodsInAnyOrder pins the shape a renewal is held to: the
// same methods in another order are the same shape, and no methods are another one.
func TestAnAnswersShapeTakesMethodsInAnyOrder(t *testing.T) {
	of := func(methods ...string) string {
		return (&answer{Apply: []apply{{Hosts: []string{"a.example"}, Scheme: "bearer", Methods: methods}}}).shape()
	}
	if of("GET", "HEAD") != of("HEAD", "GET") {
		t.Errorf("the shapes differ: %q and %q", of("GET", "HEAD"), of("HEAD", "GET"))
	}
	if of("GET", "HEAD") == of() {
		t.Error("the shape without methods is the shape with GET and HEAD")
	}
}

// TestAnAnswersShapeTakesPushRefsInAnyOrder pins push_refs in the shape a renewal is
// held to: the same refs in another order are the same shape, and another set is
// another one.
func TestAnAnswersShapeTakesPushRefsInAnyOrder(t *testing.T) {
	of := func(refs ...string) string {
		return (&answer{Apply: []apply{{Hosts: []string{"a.example"}, Scheme: "bearer", PushRefs: refs}}}).shape()
	}
	if of("refs/heads/a", "refs/heads/b") != of("refs/heads/b", "refs/heads/a") {
		t.Errorf("the shapes differ: %q and %q", of("refs/heads/a", "refs/heads/b"), of("refs/heads/b", "refs/heads/a"))
	}
	if of("refs/heads/a", "refs/heads/b") == of("refs/heads/a") {
		t.Error("the shape with refs/heads/a alone is the shape with refs/heads/a and refs/heads/b")
	}
}

// TestARenewalWithOtherMethodsIsNotTaken pins methods in an answer's shape: a renewal
// whose item has no methods, after a start whose item had GET, is reported and not
// taken, as one with other paths is.
func TestARenewalWithOtherMethodsIsNotTaken(t *testing.T) {
	start := &answer{Version: 1, Token: "t", Apply: []apply{{Hosts: []string{"a.example"}, Scheme: "bearer", Methods: []string{"GET"}}}}
	every := `echo '{"version":1,"token":"t","expires_at":"2099-01-01T00:00:00Z","apply":[{"hosts":["a.example"],"scheme":"bearer"}]}'` + "\n"
	want := "credential product was not renewed: the adapter answered with other hosts, schemes, paths or methods than when the run started"
	if l := renewReport(t, "product", every, start.shape()); l != want {
		t.Errorf("a renewal without the start's methods:\n got %s\nwant %s", l, want)
	}
}
