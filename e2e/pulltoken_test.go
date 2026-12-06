package e2e_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/e2e"
	"github.com/qoryai/forager/wall"
)

// The tokens of [pullWithToken]: the front takes fresh alone.
const (
	staleToken = "walltest-stale-registry-token"
	freshToken = "walltest-fresh-registry-token"
)

// tokenFront is a registry's front on this machine's loopback that takes a request with
// the Bearer of token alone and passes it on to the registry. It answers any other
// request 401, with a Bearer challenge whose realm is on a host that does not resolve
// and the error body of registry:2. It notes the Authorization of each request, with
// the path of a request that has none.
type tokenFront struct {
	token string
	mu    sync.Mutex
	auths []string
	next  http.Handler
}

func (f *tokenFront) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	f.mu.Lock()
	if auth == "" {
		f.auths = append(f.auths, "none "+r.URL.Path)
	} else {
		f.auths = append(f.auths, auth)
	}
	token := f.token
	f.mu.Unlock()
	if auth != "Bearer "+token {
		w.Header().Set("WWW-Authenticate", `Bearer realm="https://auth.registry.invalid/token",service="registry.example",scope="repository:walltest-token/app:pull"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`)
		return
	}
	r.Header.Del("Authorization")
	f.next.ServeHTTP(w, r)
}

// seen are the Authorization headers the front got, and forget clears them.
func (f *tokenFront) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.auths)
}

func (f *tokenFront) forget() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auths = nil
}

// pullWithToken pushes one image, whose user is 1000:1000, to a registry of the
// test's, removes it from the engine, and pulls it through a front that takes only one
// Bearer token, [tokenFront], whose challenge names a realm the engine cannot reach.
// Pull with a token source whose first token is stale gets the 401, a fresh token, and
// pulls once more: the engine sends each token as it is, asks no realm, and then
// holds the image by its digest. A source whose every token is stale fails after two
// pulls, with the token in no error. The engine pulls over the machine's network, on
// whichever image store it has.
func pullWithToken(t *testing.T, command, helper, base string) {
	name := fmt.Sprintf("qory-walltest-token-registry-%d", os.Getpid())
	if out, err := exec.Command(command, "run", "--detach", "--rm", "--name", name, "--publish", "127.0.0.1::5000",
		"--mount", "type=tmpfs,dst=/var/lib/registry", registry).CombinedOutput(); err != nil {
		t.Fatalf("the registry: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "rm", "--force", name).Run() })
	out, err := exec.Command(command, "port", name, "5000/tcp").Output()
	if err != nil {
		t.Fatalf("the registry's port: %v", err)
	}
	_, port, ok := strings.Cut(strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]), "127.0.0.1:")
	if !ok {
		t.Fatalf("the registry's port: %q", out)
	}
	tagged := fmt.Sprintf("localhost:%s/walltest-token/app:%d", port, os.Getpid())
	build := exec.Command(command, "build", "--quiet", "--tag", tagged, "-")
	build.Stdin = strings.NewReader("FROM " + base + "\nUSER 1000:1000\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the image: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "image", "rm", tagged).Run() })
	var pushed []byte
	for range 50 {
		if pushed, err = exec.Command(command, "push", tagged).CombinedOutput(); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	m := pushedDigest.FindSubmatch(pushed)
	if err != nil || m == nil {
		t.Fatalf("the push of %s: %v: %s", tagged, err, pushed)
	}
	exec.Command(command, "image", "rm", tagged).Run()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	front := &tokenFront{token: freshToken, next: httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: "127.0.0.1:" + port})}
	srv := &http.Server{Handler: front, ReadHeaderTimeout: time.Minute}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	_, frontPort, _ := net.SplitHostPort(ln.Addr().String())
	ref := fmt.Sprintf("localhost:%s/walltest-token/app@%s", frontPort, m[1])
	t.Cleanup(func() { exec.Command(command, "image", "rm", ref).Run() })
	exec.Command(command, "image", "rm", ref).Run()

	w := &wall.Docker{Command: command, Helper: helper, RelayArgs: e2e.RelayArgs, NestArgs: e2e.NestArgs}
	pull := func(tokens ...string) (int, error) {
		calls := 0
		source := func(context.Context) (string, error) {
			calls++
			return tokens[min(calls, len(tokens))-1], nil
		}
		req := wall.Request{RunID: fmt.Sprintf("walltest-token-%d-%d", os.Getpid(), time.Now().UnixNano()), Image: ref, RelayImage: base, Pull: true}
		err := w.Pull(context.Background(), req, nil, nil, source)
		return calls, err
	}
	calls, err := pull(staleToken, freshToken)
	if err != nil || calls != 2 {
		t.Fatalf("the pull with a stale, then a fresh token: %d tokens, %v", calls, err)
	}
	// The classic image store asks /v2/ with no Authorization first, for the challenge.
	auths := slices.DeleteFunc(front.seen(), func(a string) bool { return a == "none /v2/" })
	stale := slices.Index(auths, "Bearer "+staleToken)
	fresh := slices.Index(auths, "Bearer "+freshToken)
	if stale != 0 || fresh < 1 || slices.ContainsFunc(auths[fresh:], func(a string) bool { return a != "Bearer "+freshToken }) ||
		slices.ContainsFunc(auths[:fresh], func(a string) bool { return a != "Bearer "+staleToken }) {
		t.Errorf("the front got the Authorizations %q: want the stale token, then the fresh one alone", auths)
	}
	if out, err := exec.Command(command, "image", "inspect", "--format", "{{json .RepoDigests}}", ref).CombinedOutput(); err != nil || !strings.Contains(string(out), ref) {
		t.Errorf("the engine does not hold %s by its digest after the pull: %v: %s", ref, err, out)
	}

	exec.Command(command, "image", "rm", ref).Run()
	front.forget()
	calls, err = pull(staleToken)
	if err == nil || calls != 2 {
		t.Fatalf("the pull with stale tokens alone: %d tokens, %v", calls, err)
	}
	if strings.Contains(err.Error(), staleToken) {
		t.Errorf("the error shows the token: %v", err)
	}
	if auths := slices.DeleteFunc(front.seen(), func(a string) bool { return a == "none /v2/" }); len(auths) == 0 ||
		slices.ContainsFunc(auths, func(a string) bool { return a != "Bearer "+staleToken }) {
		t.Errorf("the front got the Authorizations %q: want the stale token alone", auths)
	}
}
