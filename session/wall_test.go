package session_test

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/internal/linktest"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/session/runtimes"
	"github.com/qoryai/forager/wall"
)

// openWall is a wall with nothing in it: it records what the session sends it
// and starts the launch as it is, pointed at the proxy, with the launch's proxy
// password, and at the socket by their addresses, and with the installed runtime's
// folder, which an enclosure sees at /qory/runtime/<runtime>, at its path on this
// machine.
type openWall struct {
	req     wall.Request
	got     wall.Launch
	wrapped bool
	closed  int
}

func (w *openWall) Name() string { return "open" }
func (w *openWall) Prepare(_ context.Context, req wall.Request) (wall.Enclosure, error) {
	w.req = req
	return w, nil
}
func (w *openWall) ProxyAddr() string { return "127.0.0.1:0" }
func (w *openWall) Wrap(_ context.Context, l wall.Launch) (wall.Launch, error) {
	w.got, w.wrapped = l, true
	proxy := url.URL{Scheme: "http", Host: l.Proxy}
	if l.ProxyPassword != "" {
		proxy.User = url.UserPassword(link.ProxyUser, l.ProxyPassword)
	}
	env := append(append([]string(nil), l.Env...), "HTTP_PROXY="+proxy.String(), session.EnvSocket+"="+l.Socket)
	shown := runtimeShown(l.Runtime)
	args := make([]string, len(l.Args))
	for i, a := range l.Args {
		args[i] = shown(a)
	}
	for i, kv := range env {
		env[i] = shown(kv)
	}
	return wall.Launch{Command: shown(l.Command), Args: args, Env: env, Dir: l.Dir}, nil
}

// runtimeShown writes /qory/runtime/<runtime>, where an enclosure sees the installed
// runtime's folder, as the folder's path on this machine, for a wall that starts the
// launch on this machine.
func runtimeShown(r wall.RuntimeFolder) func(string) string {
	if r.Path == "" {
		return func(s string) string { return s }
	}
	inside := wall.RuntimeDir + "/" + r.Name
	return func(s string) string { return strings.ReplaceAll(s, inside, r.Path) }
}
func (w *openWall) Close(context.Context) error { w.closed++; return nil }

// afterWall is an open wall whose enclosure also removes the agent's container and starts
// After's container, as processes on this machine: Unwrap and UnwrapAfter record that
// they ran. WrapAfter returns the launch of After's helper, started through a shell that
// writes the helper's process number to a file, with the environment of the test's
// process, FAKE_AFTER_SOCKET with the socket's path, and the socket's variable.
// UnwrapAfter ends the helper when it still runs, as removing a container ends what runs
// in it.
type afterWall struct {
	openWall
	mu    sync.Mutex
	order []string
	after wall.Launch
	pid   string
	// failUnwrap and failWrapAfter, when set, are what Unwrap and WrapAfter return.
	failUnwrap, failWrapAfter error
	// socket, when set, is the socket WrapAfter points the helper at, in place of the
	// launch's.
	socket string
	// startedAfter is when WrapAfter was called.
	startedAfter time.Time
}

func (w *afterWall) Prepare(ctx context.Context, req wall.Request) (wall.Enclosure, error) {
	w.openWall.Prepare(ctx, req)
	return w, nil
}

func (w *afterWall) note(s string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.order = append(w.order, s)
}

// calls are the calls so far, in order.
func (w *afterWall) calls() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.order)
}

func (w *afterWall) Unwrap(context.Context) error {
	w.note("unwrap")
	return w.failUnwrap
}

func (w *afterWall) WrapAfter(_ context.Context, l wall.Launch) (wall.Launch, error) {
	w.note("wrap after")
	w.mu.Lock()
	w.after = l
	w.startedAfter = time.Now()
	if w.pid == "" {
		w.pid = filepath.Join(os.TempDir(), fmt.Sprintf("after-wall-%d-%d", os.Getpid(), time.Now().UnixNano()))
	}
	pid := w.pid
	w.mu.Unlock()
	if w.failWrapAfter != nil {
		return wall.Launch{}, w.failWrapAfter
	}
	socket := cmp.Or(w.socket, l.Socket)
	env := append(append(os.Environ(), l.Env...), session.EnvSocket+"="+socket, "FAKE_AFTER_SOCKET="+l.Socket)
	args := append([]string{"-c", `echo $$ > "$1"; shift; exec "$@"`, "sh", pid, l.Command}, l.Args...)
	return wall.Launch{Command: "/bin/sh", Args: args, Env: env, Dir: l.Dir}, nil
}

func (w *afterWall) UnwrapAfter(context.Context) error {
	w.note("unwrap after")
	w.mu.Lock()
	pid := w.pid
	w.mu.Unlock()
	if b, err := os.ReadFile(pid); err == nil {
		// A file the shell has not written yet stays for the next call.
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
			if syscall.Kill(n, 0) == nil {
				syscall.Kill(n, syscall.SIGKILL)
			}
			os.Remove(pid)
		}
	}
	return nil
}

// agentAddr is where the open wall's enclosure reports the agent's container, and where
// the tests' connections to a walled forwarder come from: loopback.
var agentAddr = netip.MustParseAddr("127.0.0.1")

func (w *openWall) AgentAddrs(context.Context) ([]netip.Addr, error) {
	return []netip.Addr{agentAddr}, nil
}

// relayWall is an open wall with a relay: the launch reaches the proxy through a
// listener of the test's that opens every connection with the run's proxy secret, as
// the wall's relay does.
type relayWall struct {
	openWall
	ln net.Listener
}

func (w *relayWall) Prepare(ctx context.Context, req wall.Request) (wall.Enclosure, error) {
	w.openWall.Prepare(ctx, req)
	return w, nil
}

func (w *relayWall) Wrap(ctx context.Context, l wall.Launch) (wall.Launch, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return wall.Launch{}, err
	}
	w.ln = ln
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp", l.Proxy)
				if err != nil {
					return
				}
				defer up.Close()
				fmt.Fprintf(up, "%s %s\n", link.RelayPreamble, l.ProxyToken)
				go io.Copy(up, c)
				io.Copy(c, up)
			}()
		}
	}()
	relayed := l
	relayed.Proxy = ln.Addr().String()
	return w.openWall.Wrap(ctx, relayed)
}

func (w *relayWall) Close(ctx context.Context) error {
	if w.ln != nil {
		w.ln.Close()
	}
	return w.openWall.Close(ctx)
}

// TestAWalledRunsSessionEnvironmentFileIsInside pins the session's environment file of a
// walled run: SessionEnvPath is the path inside, and the wall gets as Launch.Unset the
// names the helper's exec unsets, which it leaves out of the file.
func TestAWalledRunsSessionEnvironmentFileIsInside(t *testing.T) {
	t.Setenv("QORY_TEST_HOST_ONLY", "1")
	w := &openWall{}
	sp := spec(t, "FAKE_EXIT=0")
	sp.Wall, sp.Image, sp.Mounts = w, "example.com/agent:1", []wall.Mount{{Path: sp.Dir}}
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.SessionEnvPath(); got != wall.SessionEnvPath {
		t.Errorf("SessionEnvPath is %s; want %s", got, wall.SessionEnvPath)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Close(ctx, session.Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	var unset []string
	for i, a := range w.got.Args {
		if a == "--unset" && i+1 < len(w.got.Args) {
			unset = append(unset, w.got.Args[i+1])
		}
	}
	if len(unset) == 0 || !slices.Equal(w.got.Unset, unset) {
		t.Errorf("Launch.Unset is %q; want the names the exec unsets, %q", w.got.Unset, unset)
	}
}

// TestWallWrapsTheLaunch pins what crosses to a wall and what does not: the enclosure
// is asked where the forwarder listens and told where it does, it gets the socket,
// the settings the session wrote and the run's environment without the proxy
// variables, the wall's relay gets a hop token and never the run's proxy secret, a nil environment
// is nothing and not the process's own, the record names the wall and the image, and
// the enclosure is closed once.
func TestWallWrapsTheLaunch(t *testing.T) {
	t.Setenv("QORY_TEST_HOST_ONLY", "1")
	w := &openWall{}
	sp := spec(t, "FAKE_EXIT=0")
	sp.Wall, sp.Image, sp.Mounts = w, "example.com/agent:1", []wall.Mount{{Path: sp.Dir}}
	res, err := runWithSettingsEnv(t, sp)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 || !w.wrapped || w.closed != 1 {
		t.Errorf("exit %d, wrapped %v, closed %d times", res.ExitCode, w.wrapped, w.closed)
	}
	if w.req.RunID != res.RunID || w.req.Image != "example.com/agent:1" {
		t.Errorf("request %+v", w.req)
	}
	if !strings.HasPrefix(w.got.Proxy, "127.0.0.1:") || strings.HasSuffix(w.got.Proxy, ":0") || w.got.Socket == "" {
		t.Errorf("proxy %q socket %q", w.got.Proxy, w.got.Socket)
	}
	// The relay gets a hop token, which the run's forwarder replaces with the proxy
	// secret: the proxy secret never reaches the wall.
	if w.got.ProxyToken == "" || w.got.ProxyToken == linktest.ProxySecret {
		t.Errorf("the wall's relay got %q as its token", w.got.ProxyToken)
	}
	if want := []wall.Mount{{Path: sp.Dir}, {Path: res.SessionDir, ReadOnly: true}}; !slices.Equal(w.got.Mounts, want) {
		t.Errorf("mounts %v, want %v", w.got.Mounts, want)
	}
	env := strings.Join(w.got.Env, "\n")
	if strings.Contains(env, "PROXY") || strings.Contains(env, session.EnvSocket) || !strings.Contains(env, session.EnvRunID+"="+res.RunID) || strings.Contains(env, linktest.ProxySecret) {
		t.Errorf("the enclosure's environment:\n%s", env)
	}
	evs := events(t, res)
	if d := data(evs[0]); d["wall"] != "open" {
		t.Errorf("run.started %v", d)
	}
	if d := sessionStarted(t, evs); d["image"] != "example.com/agent:1" {
		t.Errorf("session.started %v", d)
	}
	if len(ofType(evs, "dev.qory.runtime.ended")) != 1 {
		t.Errorf("the hook did not cross: %v", types(evs))
	}

	w = &openWall{}
	sp = spec(t)
	sp.Wall, sp.Image, sp.Env = w, "i", nil
	sp.Command, sp.Args = installedShell, []string{"-c", `test -z "$QORY_TEST_HOST_ONLY"`}
	if res, err := run(context.Background(), sp); err != nil || res.ExitCode != 0 {
		t.Errorf("a nil environment under a wall carried the process's own: %v %+v", err, res)
	}
}

// TestTheForwarderCarriesTheProxySecret pins how the agent's traffic reaches the
// gateway's proxy: without a wall the forwarder opens every connection with the relay's
// preamble and the run's proxy secret, behind a wall it passes on what the wall's relay
// sends, which opens with it, so the proxy sees the preamble once either way; the
// agent's environment and the session's record never hold the secret, and without a
// wall the agent's proxy URL is the forwarder on loopback with a password.
func TestTheForwarderCarriesTheProxySecret(t *testing.T) {
	for _, walled := range []bool{false, true} {
		t.Run(fmt.Sprint("walled ", walled), func(t *testing.T) {
			sp, g := specGateway(t, "FAKE_EXIT=0", "FAKE_ALLOWED_URL=http://api.example/a")
			out := filepath.Join(t.TempDir(), "env")
			sp.Forwarder = nil
			sp.Command, sp.Args = installedShell, []string{"-c", `env > "$0"; exec "$1"`, out, os.Args[0]}
			if walled {
				sp.Wall, sp.Image = &relayWall{}, "example.com/agent:1"
			}
			res, err := run(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			if res.ExitCode != 0 {
				t.Fatalf("exit %d", res.ExitCode)
			}
			if got, want := g.Preambles(), []string{link.RelayPreamble + " " + linktest.ProxySecret}; !slices.Equal(got, want) {
				t.Errorf("the gateway's proxy saw %q, want %q", got, want)
			}
			if got := g.Proxied(); !slices.Equal(got, []string{"GET http://api.example/a"}) {
				t.Errorf("the gateway's proxy answered %q", got)
			}
			env, _ := os.ReadFile(out)
			record, _ := os.ReadFile(filepath.Join(res.Dir, "session.jsonl"))
			if bytes.Contains(env, []byte(linktest.ProxySecret)) || bytes.Contains(record, []byte(linktest.ProxySecret)) {
				t.Error("the proxy secret reached the agent's environment or the record")
			}
			if !walled && !regexp.MustCompile(`(?m)^HTTP_PROXY=http://qory:[A-Za-z0-9_-]{43}@127\.0\.0\.1:[0-9]+$`).Match(env) {
				t.Errorf("the agent's environment has no proxy on loopback with a password:\n%s", env)
			}
		})
	}
}

// TestTheUnwalledForwarderTakesOnlyTheAgentsPassword pins the password of an unwalled
// agent's proxy URL on one machine: another process of the machine that reaches the
// forwarder without it, or with another password, is closed unanswered and nothing of
// it reaches the gateway's proxy, while the agent's own request does; the password is
// in no file of the run directory, and the forwarder is gone with the run.
func TestTheUnwalledForwarderTakesOnlyTheAgentsPassword(t *testing.T) {
	strays := filepath.Join(t.TempDir(), "strays")
	sp, g := specGateway(t, "FAKE_EXIT=0", "FAKE_ALLOWED_URL=http://api.example/a", "FAKE_STRAY="+strays)
	out := filepath.Join(t.TempDir(), "env")
	sp.Forwarder = nil
	sp.Command, sp.Args = installedShell, []string{"-c", `env > "$0"; exec "$1"`, out, os.Args[0]}
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exit %d", res.ExitCode)
	}
	if b, _ := os.ReadFile(strays); string(b) != "closed unanswered\nclosed unanswered\n" {
		t.Errorf("the forwarder took a connection without the password:\n%s", b)
	}
	if got, want := g.Preambles(), []string{link.RelayPreamble + " " + linktest.ProxySecret}; !slices.Equal(got, want) {
		t.Errorf("the gateway's proxy saw %q, want the agent's one connection", got)
	}
	if got := g.Proxied(); !slices.Equal(got, []string{"GET http://api.example/a"}) {
		t.Errorf("the gateway's proxy answered %q", got)
	}
	env, _ := os.ReadFile(out)
	m := regexp.MustCompile(`(?m)^HTTP_PROXY=http://qory:([A-Za-z0-9_-]{43})@(127\.0\.0\.1:[0-9]+)$`).FindSubmatch(env)
	if m == nil {
		t.Fatalf("the agent's proxy URL carries no password:\n%s", env)
	}
	filepath.WalkDir(res.Dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if b, _ := os.ReadFile(path); bytes.Contains(b, m[1]) {
				t.Errorf("%s holds the forwarder's password", path)
			}
		}
		return nil
	})
	if c, err := net.Dial("tcp", string(m[2])); err == nil {
		c.Close()
		t.Error("the forwarder still listens after the run")
	}
}

// authority is a certificate in the form the run answer carries one, PEM.
const authority = "-----BEGIN CERTIFICATE-----\nMIIBexampleAAAA\n-----END CERTIFICATE-----\n"

// TestTheAnswerCrossesAsAnAuthorityAndAPlaceholder pins what a wall is given of the
// run answer of a run whose gateway holds a credential: the run authority's
// certificate and a placeholder in place of the credential, and what the record says
// of it, the members of policy_applied the gateway decides, as they are in its answer.
func TestTheAnswerCrossesAsAnAuthorityAndAPlaceholder(t *testing.T) {
	w := &openWall{}
	sp, g := specGateway(t, "FAKE_EXIT=0")
	credentialAnswer(g)
	sp.Wall, sp.Image = w, "example.com/agent:1"
	res, err := runWithSettingsEnv(t, sp)
	if err != nil {
		t.Fatal(err)
	}
	if string(w.got.CA) != authority {
		t.Errorf("the wall got %q as the authority", w.got.CA)
	}
	if !slices.Contains(w.got.Env, "MODEL_TOKEN="+link.Placeholder) {
		t.Errorf("no placeholder in %v", w.got.Env)
	}
	applied := data(ofType(events(t, res), "dev.qory.run.policy_applied")[0])
	creds, _ := applied["credentials"].([]any)
	terminated, _ := applied["terminated"].([]any)
	if len(creds) != 1 || creds[0].(map[string]any)["scheme"] != "bearer" || len(terminated) != 1 || applied["digest"] != strings.Repeat("a", 64) {
		t.Errorf("run.policy_applied %v", applied)
	}
}

// credentialAnswer has g answer a run as a gateway that holds the credential model,
// whose placeholder is MODEL_TOKEN, with the run's authority, with or without a wall.
func credentialAnswer(g *linktest.Fake) {
	members := map[string]any{"mode": "enforce", "allow": []string{"api.model.example"}, "deny": []string{}, "source": "config", "digest": strings.Repeat("a", 64),
		"credentials": []any{map[string]any{"name": "model", "hosts": []string{"api.model.example"}, "scheme": "bearer"}}, "terminated": []string{"api.model.example"}}
	g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
		a := linktest.RunAnswer(req)
		a["policy"] = map[string]any{"version": 1, "egress": map[string]any{"mode": "enforce", "allow": []string{"api.model.example"}}, "credentials": []any{map[string]any{"name": "model"}}}
		a["digest"], a["applied"], a["placeholders"] = strings.Repeat("a", 64), members, []string{"MODEL_TOKEN"}
		a["certificate_authority"] = authority
		return linktest.Reply{Status: 200, Body: a}
	})
}

// machineRoots is a bundle of the machine's authorities, in the form of a PEM file.
const machineRoots = "-----BEGIN CERTIFICATE-----\nMIIBmachineROOT\n-----END CERTIFICATE-----"

// TestAnUnwalledRunIsBrokered pins a run without a wall whose gateway holds a
// credential: the agent's environment has the credential's placeholder, over a value
// the run inherits, and the variables of the run's bundle, each of them the path of
// ca-bundle.pem in the run directory, which contains the machine's authorities and
// then the run's certificate. When Spec.CAEnv is set, it is the list of those variables.
func TestAnUnwalledRunIsBrokered(t *testing.T) {
	for name, names := range map[string][]string{"the default variables": nil, "Spec.CAEnv": {"MY_CA_FILE", "SSL_CERT_FILE"}} {
		t.Run(name, func(t *testing.T) {
			roots := filepath.Join(t.TempDir(), "cert.pem")
			if err := os.WriteFile(roots, []byte(machineRoots), 0o644); err != nil {
				t.Fatal(err)
			}
			defer session.SetMachineBundles([]string{filepath.Join(t.TempDir(), "none.pem"), roots})()
			sp, g := specGateway(t, "FAKE_EXIT=0", "MODEL_TOKEN=inherited-fake-token")
			credentialAnswer(g)
			sp.CAEnv = names
			out := dumpsEnv(t, &sp)
			sp.RunID = "0191f2a4-3c5e-7b8d-9e0f-1a2b3c4d5e6f"
			res, err := run(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			env := envOf(t, out)
			if env["MODEL_TOKEN"] != link.Placeholder {
				t.Errorf("MODEL_TOKEN is %q, want the placeholder", env["MODEL_TOKEN"])
			}
			bundle := filepath.Join(res.Dir, session.BundleFile)
			want := names
			if want == nil {
				want = wall.DefaultCAEnv
			}
			for _, n := range want {
				if env[n] != bundle {
					t.Errorf("%s is %q, want %q", n, env[n], bundle)
				}
			}
			b, err := os.ReadFile(bundle)
			if err != nil || string(b) != machineRoots+"\n"+authority {
				t.Errorf("the bundle %q, %v", b, err)
			}
		})
	}
}

// TestAnUnwalledRunWithoutABundleDoesNotStart pins a run without a wall that has an
// authority, on a machine with none of the files Forager reads authorities from: no
// run, with the text that starts with the file to install.
func TestAnUnwalledRunWithoutABundleDoesNotStart(t *testing.T) {
	defer session.SetMachineBundles([]string{filepath.Join(t.TempDir(), "none.pem"), t.TempDir()})()
	sp, g := specGateway(t, "FAKE_EXIT=0")
	credentialAnswer(g)
	_, err := run(context.Background(), sp)
	const want = "install a CA bundle at /etc/ssl/cert.pem or /etc/ssl/certs/ca-certificates.crt: the run's tools trust the gateway for the credentials' hosts only through a bundle, and this machine has none of the files Forager reads"
	if err == nil || err.Error() != want {
		t.Errorf("%v, want %q", err, want)
	}
}

// TestTheBundleReplacesALinkAtItsPath pins that a link at the bundle's path in the run
// directory is replaced, not followed: the file it points at keeps its content, and the
// run directory has the bundle as a regular file.
func TestTheBundleReplacesALinkAtItsPath(t *testing.T) {
	roots := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(roots, []byte(machineRoots), 0o644); err != nil {
		t.Fatal(err)
	}
	defer session.SetMachineBundles([]string{roots})()
	sp, g := specGateway(t, "FAKE_EXIT=0")
	credentialAnswer(g)
	sp.RunID = event.NewRunID()
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("the target's content"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(sp.RunsDir, sp.RunID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, session.BundleFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := run(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "the target's content" {
		t.Errorf("the link's target is %q, %v; want its content kept", b, err)
	}
	fi, err := os.Lstat(filepath.Join(dir, session.BundleFile))
	if err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the bundle %v, %v; want a regular file", fi, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, session.BundleFile))
	if !strings.HasPrefix(string(b), machineRoots+"\n") {
		t.Errorf("the bundle %q; want the machine's authorities first", b)
	}
}

// attached is a runtime that keeps the Attach its Prepare receives.
type attached struct {
	runtimes.Runtime
	got runtimes.Attach
}

func (a *attached) Prepare(at runtimes.Attach) (runtimes.Launch, error) {
	a.got = at
	return a.Runtime.Prepare(at)
}

// TestPrepareIsGivenTheStandInsOfAWalledRun pins what a runtime learns of the stand-ins,
// with or without a wall: the variables the agent gets a stand-in in, the placeholders
// of the gateway's run answer, a credential's and a tool's, and whether the run is
// walled.
func TestPrepareIsGivenTheStandInsOfAWalledRun(t *testing.T) {
	for _, walled := range []bool{true, false} {
		sp, g := specGateway(t, "FAKE_EXIT=0")
		g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
			a := linktest.RunAnswer(req)
			a["placeholders"] = []string{"MODEL_TOKEN", "FILES_KEY"}
			return linktest.Reply{Status: 200, Body: a}
		})
		if walled {
			sp.Wall, sp.Image = &openWall{}, "example.com/agent:1"
		}
		rt := &attached{Runtime: sp.Runtime}
		sp.Runtime = rt
		if _, err := runWithSettingsEnv(t, sp); err != nil {
			t.Fatal(err)
		}
		want := []string{"MODEL_TOKEN", "FILES_KEY"}
		if !slices.Equal(rt.got.Placeholders, want) || rt.got.SessionDir == "" || rt.got.Walled != walled {
			t.Errorf("walled %v: Prepare received %v, want %v", walled, rt.got.Placeholders, want)
		}
	}
}
