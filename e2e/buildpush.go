package e2e

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/session"
)

// modeRegistryFront is the program of a registry's front, [serveRegistryFront].
const modeRegistryFront = "registry-front"

// RegistryFrontArgs are the arguments that make the helper the front of a registry,
// [Registry]'s Push: given the registry's http:// URL after them, it answers HTTPS on
// [RegistryFrontPort] with a certificate of the suite's authority for its own
// addresses, as a recorder does, and passes every request with the bearer token
// [registryToken] on to the registry, and answers 401 to any other. It
// starts with [RecorderEnv] and prints [RecorderReady] once it listens, so
// [AwaitRecorder] waits for it.
var RegistryFrontArgs = []string{modeRegistryFront}

// modeRegistryOpen is the program of a registry's front that asks for no token,
// [serveRegistryFront] with open.
const modeRegistryOpen = "registry-open"

// RegistryOpenArgs are as [RegistryFrontArgs], for [Registry]'s Open: a front that
// passes every request on, with no token.
var RegistryOpenArgs = []string{modeRegistryOpen}

// RegistryFrontPort is the port a registry's front listens on.
const RegistryFrontPort = recorderTLS

// Registry is one registry at two names, which takes pushes without a login.
type Registry struct {
	// Push is the host:port of the registry's front, [RegistryFrontArgs], at an IPv4
	// address that is not this machine's: the build join's docker pulls and pushes by
	// it, through the run's proxy.
	Push string
	// Pull is the registry's loopback host:port, over HTTP, from which the machine's
	// engine fetches the image the build join pushed.
	Pull string
	// Base is a repository and tag of the registry's, an image with a shell at sh,
	// which the build join's image starts from.
	Base string
	// Open is the host:port of a second front of the registry, [RegistryOpenArgs], at
	// another IPv4 address: a registry that asks for no token.
	Open string
}

// serveRegistryFront is a registry's front: it passes every request with the bearer
// token [registryToken] on to the registry at its argument, and answers 401 to any
// other, over HTTPS on [RegistryFrontPort] with [ownCertificate]. An open front passes
// every request on.
func serveRegistryFront(args []string, open bool) int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "registry front:", err)
		return 1
	}
	if len(args) != 1 {
		return fail(errors.New("give the registry's http:// URL"))
	}
	target, err := url.Parse(args[0])
	if err != nil || target.Scheme != "http" || target.Host == "" {
		return fail(fmt.Errorf("the registry's URL %q is not http://host:port", args[0]))
	}
	leaf, err := ownCertificate()
	if err != nil {
		return fail(err)
	}
	ln, err := tls.Listen("tcp", ":"+RegistryFrontPort, &tls.Config{Certificates: []tls.Certificate{*leaf}})
	if err != nil {
		return fail(err)
	}
	fmt.Println(RecorderReady)
	pass := httputil.NewSingleHostReverseProxy(target)
	return fail(http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !open && r.Header.Get("Authorization") != "Bearer "+registryToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		pass.ServeHTTP(w, r)
	})))
}

// builtDockerfile is the build join's Dockerfile after its FROM line: a RUN step
// writes the proxy the build passes it into /proxies, and the image runs as a user who
// is not root, as the image of a run must.
const builtDockerfile = `RUN printf 'HTTP_PROXY=%s\nHTTPS_PROXY=%s\n' "$HTTP_PROXY" "$HTTPS_PROXY" > /proxies
USER 1000:1000
`

// The credential the run holds for the registry's front, which makes the run's proxy
// answer that host with the run's authority: a token in the suite's own environment,
// which the front needs on every request.
const (
	registryCred     = "registry"
	registryTokenVar = "QORY_WALLTEST_REGISTRY_TOKEN"
	registryToken    = "walltest-registry-token"
)

// buildPushes checks, with nested Docker, the build join of a run that builds its
// image: its docker pulls the base and pushes the image it builds by the name of a host
// the run's proxy answers with the run's authority, so the push succeeds only when the
// nested daemon trusts that authority; and the registry then holds the image. The run
// then switches to the pushed image by its digest and joins a session in it. That
// session reads the proxy a RUN step of the build wrote, which has no password because
// the build session has none; that Nest leaves a session's password out of what it
// passes on, qoryHostThroughTheWall checks with an agent session that has one.
func buildPushes(t *testing.T, o Options) {
	const name = "a build join's docker pushes to a host the run's proxy answers with the run's authority"
	switch {
	case !o.Docker:
		// A plain skip, also where the wall is required: the run of the suite with nested
		// Docker checks it.
		t.Run(name, func(t *testing.T) {
			t.Skip("the image has no Docker inside; the run of the suite with nested Docker checks this")
		})
	case o.Registry.Push == "" || len(o.Recorders) != 3:
		t.Run(name, func(t *testing.T) {
			Skip(t, "the adapter's test gives no Registry or no Recorders: the run's proxy trusts the registry's front by the recorders' authority")
		})
	default:
		t.Run(name, func(t *testing.T) { buildPush(t, o) })
	}
}

// buildPush is [buildPushes]'s case.
func buildPush(t *testing.T, o Options) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dir, runs := t.TempDir(), filepath.Join(t.TempDir(), "runs")
	build := filepath.Join(dir, "build")
	if err := os.Mkdir(build, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(build, "Dockerfile"), []byte("FROM "+o.Registry.Push+"/"+o.Registry.Base+"\n"+builtDockerfile), 0o644); err != nil {
		t.Fatal(err)
	}
	// The modes the files are made with pass through the umask.
	if err := errors.Join(os.Chmod(build, 0o755), os.Chmod(filepath.Join(build, "Dockerfile"), 0o644)); err != nil {
		t.Fatal(err)
	}
	front, _, _ := strings.Cut(o.Registry.Push, ":")
	pullHost, _, _ := strings.Cut(o.Registry.Pull, ":")
	t.Setenv(registryTokenVar, registryToken)
	runID := event.NewRunID()
	tag := "walltest/built:" + runID
	g, closeGateway := startGateway(t, gateway.Config{Version: "walltest", Server: variablesServer(t, nil),
		Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{front, pullHost}},
			Credentials: []gateway.PolicyCredential{{Name: registryCred}}},
		Credentials: []gateway.Credential{{Name: registryCred, Env: registryTokenVar, Hosts: []string{front}, Scheme: "bearer"}}}, runs)
	image := o.Image
	if o.HomeImage != "" {
		image = o.HomeImage
	}
	// The run opens in the machine's build image, suite, with nested Docker; the pushed
	// image starts under the default's runtime.
	r, err := session.Open(ctx, session.OpenSpec{RunsDir: runs, Gateway: g, Wall: o.Wall, Image: o.Image, StartImage: "suite",
		Images:      []session.Image{{Name: "suite", Ref: image, Runtime: o.Runtime, Docker: true}},
		ImagesAllow: []string{o.Registry.Pull + "/walltest/"}, RunID: runID, ForagerVersion: "walltest"})
	if err != nil {
		t.Fatal(err)
	}
	var built, out strings.Builder
	join := func(spec session.SessionSpec) *session.Result {
		t.Helper()
		res, err := r.Join(ctx, spec)
		if err != nil {
			r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1})
			t.Fatalf("the join: %v\nbuild:\n%s\nsession:\n%s", err, built.String(), out.String())
		}
		return res
	}
	spec := session.SessionSpec{Command: "sh", Dir: dir, Forwarder: o.Forwarder, Exec: o.Exec, Stdin: strings.NewReader("")}
	b := spec
	pushed := o.Registry.Push + "/" + tag
	b.Build, b.Docker, b.Stdout, b.Stderr = true, true, &built, &built
	b.Args = []string{"-c", "set -e; docker pull " + o.Registry.Push + "/" + o.Registry.Base + "; docker build --tag " + pushed + " build; docker push " + pushed}
	if res := join(b); res.ExitCode != 0 {
		r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1})
		t.Fatalf("the build join exited %d; its output:\n%s", res.ExitCode, built.String())
	}
	digest, err := manifestDigest(ctx, o.Registry.Pull, tag)
	if err != nil {
		r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1})
		t.Fatalf("the registry does not hold %s: %v; the build join's output:\n%s", tag, err, built.String())
	}
	ref := o.Registry.Pull + "/walltest/built@" + digest
	// The pushed image starts under the default's runtime, the engine's for a default by
	// reference, with no Docker: not under the build image's.
	if img, err := r.SwitchImage(ctx, ref); err != nil || img.Ref != ref || img.Runtime != "" || img.Docker {
		r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1})
		t.Fatalf("the switch to %s: %+v %v", ref, img, err)
	}
	if err := r.FetchImage(ctx); err != nil {
		r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1})
		t.Fatalf("the fetch of %s: %v", ref, err)
	}
	a := spec
	a.Args, a.Stdout, a.Stderr = []string{"-c", "cat /proxies"}, &out, &out
	res := join(a)
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	closeGateway()
	if res.ExitCode != 0 {
		t.Errorf("the session in the pushed image exited %d: %s", res.ExitCode, out.String())
	}
	if problem := proxiesProblem(out.String()); problem != "" {
		t.Error(problem)
	}
	if o.Leftovers != nil {
		if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
			t.Errorf("the run left %v (%v)", left, err)
		}
	}
	// The manifest went through the run's proxy, which set the credential: it ended TLS
	// for the front's host with the run's authority.
	record, err := os.ReadFile(filepath.Join(res.Dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, line := range strings.Split(strings.TrimSpace(string(record)), "\n") {
		var e struct {
			Type string         `json:"type"`
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e.Type == "dev.qory.run.egress" && e.Data["host"] == front {
			seen = append(seen, fmt.Sprint(e.Data["request_method"], " ", e.Data["path"], " ", e.Data["credential"], " ", e.Data["status"]))
		}
	}
	want := fmt.Sprint("PUT /v2/walltest/built/manifests/", runID, " ", registryCred, " 201")
	found := false
	for _, s := range seen {
		found = found || s == want
	}
	if !found {
		t.Errorf("the record has no %q among the requests to %s: %q", want, front, seen)
	}
}

// proxiesProblem is what is wrong with what the RUN step of [builtDockerfile] wrote,
// out: empty when HTTP_PROXY and HTTPS_PROXY are each a URL with a host and with no
// user name or password.
func proxiesProblem(out string) string {
	got := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			got[k] = v
		}
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY"} {
		u, err := url.Parse(got[k])
		switch {
		case err != nil || u.Host == "":
			return fmt.Sprintf("the build's RUN step found %s %q, not a proxy's URL; it wrote %q", k, got[k], out)
		case u.User != nil:
			return fmt.Sprintf("the build's RUN step found %s with a user name or password; it wrote %d bytes", k, len(out))
		}
	}
	return ""
}

// manifestDigest is the digest the registry at host, over HTTP, gives the manifest of
// tag, a repository and a tag, in any of the formats a push makes.
func manifestDigest(ctx context.Context, host, tag string) (string, error) {
	repository, reference, _ := strings.Cut(tag, ":")
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "http://"+host+"/v2/"+repository+"/manifests/"+reference, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", strings.Join([]string{"application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json", "application/vnd.docker.distribution.manifest.v2+json"}, ", "))
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	digest := resp.Header.Get("Docker-Content-Digest")
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(digest, "sha256:") {
		return "", fmt.Errorf("HEAD of the manifest answered %s with the digest %q", resp.Status, digest)
	}
	return digest, nil
}
