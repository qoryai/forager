package session_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/internal/linktest"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// The tests of this file pin the run API from the session's side: QORY_RUN_API in a
// run's environments, [session.Run.RunAPI], and the end of a file's stream on every path
// from the gateway to a caller.

// workItem is the fake run API's work item.
const workItem = `{"work_item":{"title":"Fix the failing build"}}`

// artifact is the file the fake run API serves.
var artifact = bytes.Repeat([]byte("artifact "), 1<<14)

// pushed is the body of the fake run API's 201 to a POST of artifacts.
const pushed = `{"artifact":{"version_id":"v1"}}`

// runAPISessions are the values of session in the query of each request the fake run
// API got, by run id, in the order they came.
var runAPISessions = struct {
	sync.Mutex
	of map[string][]string
}{of: map[string][]string{}}

// runAPISessionsOf is the values of session in the queries of the fake run API's requests of
// run runID.
func runAPISessionsOf(runID string) []string {
	runAPISessions.Lock()
	defer runAPISessions.Unlock()
	return slices.Clone(runAPISessions.of[runID])
}

// runAPIAnswers serves the paths of a fake run API under a run, signed by signer, and
// reports whether r was one of them: a POST of artifacts, with a 201; the work item; the file of the version good, under
// its digest; and the file of the version bad, under another digest. It keeps the
// session of each request's query in runAPISessions.
func runAPIAnswers(signer *accesskey.Key, w http.ResponseWriter, r *http.Request) bool {
	rest, ok := strings.CutPrefix(r.URL.Path, "/v1/runs/")
	if !ok {
		return false
	}
	runID, path, _ := strings.Cut(rest, "/")
	// Only the run API's paths count: the attach, the outcome and the transcript are the
	// gateway's requests of no session.
	if path == "work-item" || strings.HasPrefix(path, "artifacts") {
		runAPISessions.Lock()
		runAPISessions.of[runID] = append(runAPISessions.of[runID], r.URL.Query().Get("session"))
		runAPISessions.Unlock()
	}
	sig := r.Header.Get(server.HeaderSignature)
	file := func(digest []byte) bool {
		sum := sha256.Sum256(digest)
		w.Header().Set("Content-Length", fmt.Sprint(len(artifact)))
		w.Header().Set(server.HeaderSignature, signer.SignAnswer(accesskey.Answer{Status: http.StatusOK, RequestSignature: sig, Digest: hex.EncodeToString(sum[:])}))
		w.Write(artifact)
		return true
	}
	switch path {
	case "artifacts":
		if r.Method != http.MethodPost {
			return false
		}
		w.Header().Set(server.HeaderSignature, signer.SignAnswer(accesskey.Answer{Status: http.StatusCreated, RequestSignature: sig, Body: []byte(pushed)}))
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, pushed)
		return true
	case "work-item":
		w.Header().Set(server.HeaderSignature, signer.SignAnswer(accesskey.Answer{Status: http.StatusOK, RequestSignature: sig, Body: []byte(workItem)}))
		io.WriteString(w, workItem)
		return true
	case "artifacts/good/files/report.md":
		return file(artifact)
	case "artifacts/bad/files/report.md":
		return file([]byte("other bytes"))
	}
	return false
}

// getWorkItem fails the test unless c gets the work item at base.
func getWorkItem(t *testing.T, c *http.Client, base string) {
	t.Helper()
	resp, err := c.Get(base + "/work-item")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(b) != workItem {
		t.Errorf("the work item: %d %s", resp.StatusCode, b)
	}
}

// getOutside fails the test unless a request outside the five shapes is a 404.
func getOutside(t *testing.T, c *http.Client, base string) {
	t.Helper()
	resp, err := c.Get(base + "/diagnostics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusNotFound || !bytes.Contains(b, []byte(`"not_found"`)) {
		t.Errorf("the diagnostics: %d %s", resp.StatusCode, b)
	}
}

// reachesTheRunAPI pins Run.RunAPI through a run's life, with sp set up for a run with a
// control plane: from the open, during a join, up to the close, and not after it. Each
// request reaches Qory Apiary with the run's last session the gateway accepted: 0
// before the join, 1 during it.
func reachesTheRunAPI(t *testing.T, sp runSpec) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	client, base, err := r.RunAPI()
	if err != nil {
		t.Fatal(err)
	}
	if want := link.RunAPIURL(sp.RunID); base != want {
		t.Errorf("the base URL %q, want %q", base, want)
	}
	getWorkItem(t, client, base)
	getOutside(t, client, base)
	done := make(chan *session.Result, 1)
	go func() {
		res, _ := r.Join(ctx, sp.SessionSpec)
		done <- res
	}()
	waitFor(t, func() bool {
		return len(ofType(events(t, &session.Result{Dir: r.Dir()}), event.SessionStarted)) == 1
	})
	getWorkItem(t, client, base)
	during, _, err := r.RunAPI()
	if err != nil {
		t.Fatalf("during the join: %v", err)
	}
	getWorkItem(t, during, base)
	if got, want := runAPISessionsOf(sp.RunID), []string{"0", "1", "1"}; !slices.Equal(got, want) {
		t.Errorf("the run API got the sessions %q, want %q", got, want)
	}
	cancel()
	<-done
	if _, err := r.Close(context.Background(), session.Outcome{State: event.StateCancelled}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.RunAPI(); err == nil || !strings.HasPrefix(err.Error(), "Open another run to reach the run API") {
		t.Errorf("after the close: %v", err)
	}
	if resp, err := client.Get(base + "/work-item"); err == nil {
		resp.Body.Close()
		t.Errorf("after the close: %d", resp.StatusCode)
	}
}

// TestRunAPIOnOneMachine pins Run.RunAPI at a real gateway on the machine.
func TestRunAPIOnOneMachine(t *testing.T) {
	c := newControl(t)
	c.runAPI.Store(true)
	sp := spec(t)
	sleeps(&sp, 30*time.Second)
	sp.Timeout = 20 * time.Second
	sp.RunID = event.NewRunID()
	startGateway(t, &sp, gateway.Config{Server: c.server(), Heartbeat: time.Second})
	reachesTheRunAPI(t, sp)
}

// separateRun starts a separate gateway in front of a fake Qory Apiary, sets sp to run
// behind it, and returns the fake, whose reports are the gateway's.
func separateRun(t *testing.T, sp *runSpec) *apiary {
	t.Helper()
	a := newApiary(t)
	certFile, keyFile, caFile := separateCertificate(t)
	dir := t.TempDir()
	g, err := gateway.Start(context.Background(), gateway.Config{
		RunDir: func(id string) string { return dir + "/" + id }, Listen: "127.0.0.1:0", Heartbeat: time.Second, Version: "test",
		TLS:    &gateway.TLS{CertFile: certFile, KeyFile: keyFile},
		Server: &gateway.Server{Version: 1, URL: a.srv.URL, AccessKeyID: "ak_f1xt0re00000000g", ApiaryPublicKey: a.pin, AccessKey: a.key, InstanceID: "i_test"},
		Report: func(l string) {
			t.Log("the gateway reported:", l)
			a.mu.Lock()
			a.reports = append(a.reports, l)
			a.mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		g.Close(ctx)
	})
	sp.RunID = event.NewRunID()
	sp.Gateway = session.RemoteGateway{RunKey: a.runKey(t, sp.RunID, "https://"+g.Addr(), a.key), TLS: server.RemoteTLS{CAFile: caFile}}
	a.oneAddress = g.Addr()
	return a
}

// TestRunAPIBehindASeparateGateway pins Run.RunAPI behind a separate gateway.
func TestRunAPIBehindASeparateGateway(t *testing.T) {
	sp := spec(t)
	sleeps(&sp, 30*time.Second)
	sp.Timeout = 20 * time.Second
	separateRun(t, &sp)
	reachesTheRunAPI(t, sp)
}

// TestRunAPIWithNoControlPlane pins a run with no control plane at a real gateway:
// Run.RunAPI returns an error that starts with the fix, and the agent's environment has
// no QORY_RUN_API.
func TestRunAPIWithNoControlPlane(t *testing.T) {
	sp := spec(t)
	startGateway(t, &sp, gateway.Config{})
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateCancelled})
	client, base, err := r.RunAPI()
	if err == nil || client != nil || base != "" || !strings.HasPrefix(err.Error(), "Open the run through a gateway with a control plane") {
		t.Errorf("%v %q %v", client, base, err)
	}
	env, err := r.AgentEnv(sp.SessionSpec)
	if err != nil {
		t.Fatal(err)
	}
	if got := entriesOf(env, session.EnvRunAPI); len(got) != 0 {
		t.Errorf("the agent's environment has %v", got)
	}
}

// hasRunAPI is a fake gateway's run answer with run_api, as a gateway with a control
// plane gives it.
func hasRunAPI(g *linktest.Fake) {
	g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
		a := linktest.RunAnswer(req)
		a["run_api"] = link.RunAPIURL(req.RunID)
		return linktest.Reply{Status: http.StatusOK, Body: a}
	})
}

// TestQoryRunAPIReachesTheAgent pins QORY_RUN_API in a session, with a wall and without,
// and that the value a run without a wall inherits is left out, with a control plane and
// with none.
func TestQoryRunAPIReachesTheAgent(t *testing.T) {
	const forged = session.EnvRunAPI + "=http://forged.example"
	t.Run("without a wall", func(t *testing.T) {
		sp, g := specGateway(t)
		hasRunAPI(g)
		sp.RunID = event.NewRunID()
		sp.Env = append(sp.Env, forged)
		sp.Variables.Run = []string{forged}
		sp.Command, sp.Args = installedShell, []string{"-c", `test "$` + session.EnvRunAPI + `" = "` + link.RunAPIURL(sp.RunID) + `"`}
		if res, err := run(context.Background(), sp); err != nil || res.ExitCode != 0 {
			t.Errorf("%v %+v", err, res)
		}
	})
	t.Run("without a wall or a control plane", func(t *testing.T) {
		sp, _ := specGateway(t)
		sp.Env = append(sp.Env, forged)
		sp.Command, sp.Args = installedShell, []string{"-c", `test -z "${` + session.EnvRunAPI + `+set}"`}
		if res, err := run(context.Background(), sp); err != nil || res.ExitCode != 0 {
			t.Errorf("%v %+v", err, res)
		}
	})
	t.Run("without a wall or a control plane, from the run's variables", func(t *testing.T) {
		sp, _ := specGateway(t)
		sp.Variables.Run = []string{forged}
		sp.Command, sp.Args = installedShell, []string{"-c", `test -z "${` + session.EnvRunAPI + `+set}"`}
		if res, err := run(context.Background(), sp); err != nil || res.ExitCode != 0 {
			t.Errorf("%v %+v", err, res)
		}
	})
	t.Run("behind a wall", func(t *testing.T) {
		sp, g := specGateway(t, "FAKE_EXIT=0")
		hasRunAPI(g)
		w := &openWall{}
		sp.Wall, sp.Image = w, "example.com/agent:1"
		res, err := runWithSettingsEnv(t, sp)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := entriesOf(w.got.Env, session.EnvRunAPI), []string{session.EnvRunAPI + "=" + link.RunAPIURL(res.RunID)}; !slices.Equal(got, want) {
			t.Errorf("the enclosure's environment has %v, want %v", got, want)
		}
	})
	t.Run("behind a wall with no control plane", func(t *testing.T) {
		sp, _ := specGateway(t, "FAKE_EXIT=0")
		w := &openWall{}
		sp.Wall, sp.Image = w, "example.com/agent:1"
		if _, err := runWithSettingsEnv(t, sp); err != nil {
			t.Fatal(err)
		}
		if got := entriesOf(w.got.Env, session.EnvRunAPI); len(got) != 0 {
			t.Errorf("the enclosure's environment has %v", got)
		}
	})
}

// TestQoryRunAPIReachesTheSetup pins QORY_RUN_API in the setup container of a run with a
// control plane. AgentEnv, whose result a caller passes as the setup's variables, has
// none of Forager's names: Setup sets it.
func TestQoryRunAPIReachesTheSetup(t *testing.T) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	hasRunAPI(g)
	w := &setupWall{}
	sp.Wall, sp.Image = w, "example.com/agent:1"
	sp.RunID = event.NewRunID()
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	want := []string{session.EnvRunAPI + "=" + link.RunAPIURL(sp.RunID)}
	env, err := r.AgentEnv(sp.SessionSpec)
	if err != nil {
		t.Fatal(err)
	}
	if got := entriesOf(env, session.EnvRunAPI); len(got) != 0 {
		t.Errorf("AgentEnv has %v", got)
	}
	if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Env: env, Commands: twoCommands}); err != nil {
		t.Fatal(err)
	}
	if got := entriesOf(w.setup.Env, session.EnvRunAPI); !slices.Equal(got, want) {
		t.Errorf("the setup container's environment has %v, want %v", got, want)
	}
}

// TestACallersQoryRunAPIIsReserved pins that a value of QORY_RUN_API a caller passes
// into a wall is variable_reserved: at a join, from --env, wall.env and what the run
// inherits, with a control plane and with none, and from AgentEnv and Setup.
func TestACallersQoryRunAPIIsReserved(t *testing.T) {
	const forged = session.EnvRunAPI + "=http://forged.example"
	ctx := context.Background()
	reserved := func(t *testing.T, what string, err error) {
		t.Helper()
		var ref *session.Refusal
		if !errors.As(err, &ref) || ref.Code != "variable_reserved" || !slices.Contains(ref.Names, session.EnvRunAPI) {
			t.Errorf("%s: %v, want variable_reserved", what, err)
		}
	}
	for what, set := range map[string]func(sp *runSpec){
		"--env":                 func(sp *runSpec) { sp.Variables.Run = []string{forged} },
		"wall.env":              func(sp *runSpec) { sp.Variables.Machine = []string{forged} },
		"what the run inherits": func(sp *runSpec) { sp.Env = append(sp.Env, forged) },
	} {
		for _, controlPlane := range []bool{true, false} {
			t.Run(fmt.Sprint(what, " ", controlPlane), func(t *testing.T) {
				sp, g := specGateway(t, "FAKE_EXIT=0")
				if controlPlane {
					hasRunAPI(g)
				}
				sp.Wall, sp.Image = &openWall{}, "example.com/agent:1"
				set(&sp)
				_, err := run(ctx, sp)
				reserved(t, "the join", err)
			})
		}
	}
	t.Run("AgentEnv", func(t *testing.T) {
		sp, g := specGateway(t)
		hasRunAPI(g)
		sp.Wall, sp.Image = &openWall{}, "example.com/agent:1"
		sp.Variables.Run = []string{forged}
		r, err := session.Open(ctx, opened(sp))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
		_, err = r.AgentEnv(sp.SessionSpec)
		reserved(t, "AgentEnv", err)
	})
	t.Run("AgentEnv with an inherited value", func(t *testing.T) {
		sp, g := specGateway(t)
		hasRunAPI(g)
		sp.Wall, sp.Image = &openWall{}, "example.com/agent:1"
		sp.Env = append(sp.Env, forged)
		r, err := session.Open(ctx, opened(sp))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
		_, err = r.AgentEnv(sp.SessionSpec)
		reserved(t, "AgentEnv", err)
	})
	t.Run("AgentEnv with an inherited value and no wall", func(t *testing.T) {
		sp, _ := specGateway(t)
		sp.Env = append(sp.Env, forged)
		r, err := session.Open(ctx, opened(sp))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
		env, err := r.AgentEnv(sp.SessionSpec)
		if err != nil {
			t.Fatal(err)
		}
		if got := entriesOf(env, session.EnvRunAPI); len(got) != 0 {
			t.Errorf("the agent's environment has %v", got)
		}
	})
	t.Run("Setup", func(t *testing.T) {
		sp, g := specGateway(t)
		hasRunAPI(g)
		w := &setupWall{}
		sp.Wall, sp.Image = w, "example.com/agent:1"
		r, err := session.Open(ctx, opened(sp))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
		reserved(t, "Setup", r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Env: []string{forged}, Commands: twoCommands}))
	})
}

// readFile reads the version's file through c, and returns the status, the bytes and
// the read's error.
func readFile(t *testing.T, c *http.Client, base, version string) (int, []byte, error) {
	t.Helper()
	resp, err := c.Get(base + "/artifacts/" + version + "/files/report.md")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// fileEnds pins a file through c: the good version ends cleanly, and the bad one ends in
// a read error, never a clean end of body.
func fileEnds(t *testing.T, c *http.Client, base string) {
	t.Helper()
	status, b, err := readFile(t, c, base, "good")
	if status != http.StatusOK || err != nil || !bytes.Equal(b, artifact) {
		t.Errorf("the file: %d, %d bytes, %v", status, len(b), err)
	}
	status, b, err = readFile(t, c, base, "bad")
	if status != http.StatusOK || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a file that fails its digest: %d, %d bytes, %v", status, len(b), err)
	}
}

// throughProxy is a client whose requests go through the proxy at u.
func throughProxy(u *url.URL) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}}
}

// throughRelay starts the program that runs in a wall's relay, in front of the run's
// forwarder for a wall, and returns a client through it: the path a walled program's
// connection takes.
func throughRelay(t *testing.T, r *session.Run) *http.Client {
	t.Helper()
	addr, token, stop, err := r.WallForwarder()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	t.Setenv(wall.RelayInsideEnv, "127.0.0.0/8")
	t.Setenv(wall.RelayTokenEnv, token)
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := free.Addr().(*net.TCPAddr).Port
	free.Close()
	ctx, cancel := context.WithCancel(context.Background())
	var ready syncWriter
	done := make(chan error, 1)
	go func() { done <- wall.Relay(ctx, []string{fmt.Sprintf("%d=%s", port, addr)}, &ready) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	waitFor(t, func() bool { return ready.has(wall.RelayReady) })
	return throughProxy(&url.URL{Scheme: "http", Host: fmt.Sprintf("127.0.0.1:%d", port)})
}

// syncWriter is what the relay prints, which the test reads as it runs.
type syncWriter struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncWriter) has(part string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Contains(s.b.String(), part)
}

// TestAFilesEndReachesTheCallerOnEveryPath pins that the abort of a file that fails its
// digest stays a read error at the caller of Run.RunAPI's client, on one machine and
// behind a separate gateway. Through a Run.HostProxy, which serves no session, and
// through the wall's relay with the run's forwarder for a wall, with no session
// running, each file request gets the 403 run_api_no_session, and the host proxy's
// refusal is a refused run.egress of the run API in the run's record.
func TestAFilesEndReachesTheCallerOnEveryPath(t *testing.T) {
	ctx := context.Background()
	check := func(t *testing.T, sp runSpec) {
		t.Helper()
		r, err := session.Open(ctx, opened(sp))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(ctx, session.Outcome{State: event.StateCancelled}) })
		client, base, err := r.RunAPI()
		if err != nil {
			t.Fatal(err)
		}
		t.Run("the client of Run.RunAPI", func(t *testing.T) { fileEnds(t, client, base) })
		t.Run("a host proxy", func(t *testing.T) {
			h, err := r.HostProxy()
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			u, err := url.Parse(h.ProxyURL)
			if err != nil {
				t.Fatal(err)
			}
			if status, b, _ := readFile(t, throughProxy(u), base, "good"); status != http.StatusForbidden || !bytes.Contains(b, []byte(link.RunAPINoSession)) {
				t.Errorf("the file through a host proxy: %d %.200s", status, b)
			}
			refused := false
			for _, ev := range ofType(events(t, &session.Result{Dir: r.Dir()}), event.RunEgress) {
				d, _ := ev["data"].(map[string]any)
				if d["channel"] == link.RunAPIChannel && d["outcome"] == "refused" && d["status"] == float64(http.StatusForbidden) {
					refused = true
				}
			}
			if !refused {
				t.Error("no refused run.egress of the run API in the record")
			}
			fileEnds(t, client, base)
		})
		// With no session running, the wall's forwarder sends nothing of a request to the
		// run API on; e2e reads a file through the wall from a session.
		t.Run("the wall's relay", func(t *testing.T) {
			c := throughRelay(t, r)
			for _, name := range []string{"good", "bad"} {
				if status, b, _ := readFile(t, c, base, name); status != http.StatusForbidden || !bytes.Contains(b, []byte(link.RunAPINoSession)) {
					t.Errorf("the %s file with no session: %d %s", name, status, b)
				}
			}
		})
	}
	t.Run("on one machine", func(t *testing.T) {
		c := newControl(t)
		c.runAPI.Store(true)
		sp := spec(t)
		sp.RunID = event.NewRunID()
		startGateway(t, &sp, gateway.Config{Server: c.server(), Heartbeat: time.Second})
		check(t, sp)
	})
	t.Run("behind a separate gateway", func(t *testing.T) {
		sp := spec(t)
		separateRun(t, &sp)
		check(t, sp)
	})
}

// runningAgent opens sp's run behind a launchWall, runs before on it when set, then
// starts a join of sp's session, which sleeps, and returns the run, the wall and the
// session's proxy password once the wall wrapped its launch. The join ends, and the
// run closes, at the test's end.
func runningAgent(t *testing.T, sp runSpec, before func(*session.Run, *launchWall)) (*session.Run, *launchWall, string) {
	t.Helper()
	sleeps(&sp, 30*time.Second)
	sp.Timeout = 20 * time.Second
	w := &launchWall{launched: make(chan wall.Launch, 1)}
	sp.Wall, sp.Image = w, "example.com/agent:1"
	ctx, cancel := context.WithCancel(context.Background())
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(context.Background(), session.Outcome{State: event.StateCancelled}) })
	if before != nil {
		before(r, w)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Join(ctx, sp.SessionSpec)
	}()
	t.Cleanup(func() { cancel(); <-done })
	select {
	case l := <-w.launched:
		return r, w, l.ProxyPassword
	case <-time.After(10 * time.Second):
		t.Fatal("the session's launch was not wrapped")
		return nil, nil, ""
	}
}

// TestAnAgentsPostToTheRunAPIIsChecked pins Run.SetRunAPICheck, called after Open: a
// POST of the running session's agent under QORY_RUN_API for which the check returns a
// refusal gets the refusal and never reaches the gateway's proxy, and one for which it
// returns nil, nil reaches it. The setup container's POST gets the 403
// run_api_no_session and reaches neither the check nor the proxy.
func TestAnAgentsPostToTheRunAPIIsChecked(t *testing.T) {
	sp, g := specGateway(t)
	hasRunAPI(g)
	var mu sync.Mutex
	var paths []string
	check := func(_ context.Context, req session.RunAPIRequest) (*session.RunAPIRefusal, error) {
		mu.Lock()
		paths = append(paths, req.Path)
		mu.Unlock()
		if strings.Contains(string(req.Body), "failing") {
			return &session.RunAPIRefusal{Status: http.StatusUnprocessableEntity, Code: "push_checks_failed", Message: "Fix the failing test, then push again."}, nil
		}
		return nil, nil
	}
	r, w, password := runningAgent(t, sp, func(r *session.Run, w *launchWall) {
		if err := r.SetRunAPICheck(check); err != nil {
			t.Fatal(err)
		}
		if err := r.Setup(context.Background(), session.SetupSpec{Dir: sp.Dir, Commands: twoCommands[:1]}); err != nil {
			t.Fatal(err)
		}
	})
	target := link.RunAPIURL(r.ID()) + "/artifacts"
	post := func(body string) string {
		return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", target, link.RunAPIHost, len(body), body)
	}
	addr, token := r.WallProxy()
	out := fromAgent(t, addr, token, password, post(`{"artifacts":[{"name":"failing"}]}`))
	if !strings.HasPrefix(out, "HTTP/1.1 422 Unprocessable Entity\r\n") ||
		!strings.HasSuffix(out, `{"error":"push_checks_failed","message":"Fix the failing test, then push again."}`) {
		t.Errorf("the refused POST got %q", out)
	}
	if got := g.Proxied(); slices.Contains(got, "POST "+target) {
		t.Errorf("the refused POST reached the proxy: %q", got)
	}
	if out := relayed(t, w.setup.Proxy, w.setup.ProxyToken, w.setup.ProxyPeer, post(`{"artifacts":[{"name":"report.md"}]}`)); !strings.HasPrefix(out, "HTTP/1.1 403 Forbidden\r\n") || !strings.Contains(out, link.RunAPINoSession) {
		t.Errorf("the setup container's POST got %q", out)
	}
	if got := g.Proxied(); slices.Contains(got, "POST "+target) {
		t.Errorf("the setup container's POST reached the proxy: %q", got)
	}
	if out := fromAgent(t, addr, token, password, post(`{"artifacts":[{"name":"report.md"}]}`)); !strings.HasPrefix(out, "HTTP/1.1 200 OK\r\n") {
		t.Errorf("the POST the check let pass got %q", out)
	}
	if got := g.Proxied(); !slices.Contains(got, "POST "+target) {
		t.Errorf("the proxy got %q, no POST", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(paths, []string{"/artifacts", "/artifacts"}) {
		t.Errorf("the check got %q", paths)
	}
}

// TestACheckedPostThatExpectsAContinueReachesTheRoute pins Expect: 100-continue through
// the forwarder with a check and a real gateway's run API route: the running session's
// agent reads the forwarder's 100 Continue, sends the body, then reads the route's 100
// Continue and the route's reply, the control plane's 201.
func TestACheckedPostThatExpectsAContinueReachesTheRoute(t *testing.T) {
	c := newControl(t)
	c.runAPI.Store(true)
	sp := spec(t)
	sp.RunID = event.NewRunID()
	startGateway(t, &sp, gateway.Config{Server: c.server(), Heartbeat: time.Second})
	r, _, password := runningAgent(t, sp, func(r *session.Run, _ *launchWall) {
		if err := r.SetRunAPICheck(func(context.Context, session.RunAPIRequest) (*session.RunAPIRefusal, error) { return nil, nil }); err != nil {
			t.Fatal(err)
		}
	})
	addr, token := r.WallProxy()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const body = `{"artifacts":[]}`
	login := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(link.ProxyUser+":"+password))
	fmt.Fprintf(conn, "%s%sPOST %s/artifacts HTTP/1.1\r\n%s\r\nHost: %s\r\nContent-Type: application/json\r\nExpect: 100-continue\r\nContent-Length: %d\r\n\r\n",
		link.RelayLine(token), link.RelayPeerLine(agentAddr), link.RunAPIURL(r.ID()), login, link.RunAPIHost, len(body))
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(conn)
	readContinue := func(who string) {
		t.Helper()
		resp, err := http.ReadResponse(br, nil)
		if err != nil || resp.StatusCode != http.StatusContinue {
			t.Fatalf("%s: %v, %v; want a 100 Continue", who, resp, err)
		}
	}
	readContinue("the forwarder")
	io.WriteString(conn, body)
	readContinue("the route")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated || string(got) != pushed {
		t.Errorf("the program got %d %q", resp.StatusCode, got)
	}
}

// setupPeer is the address the tests' relay writes in its peer line: one of the
// enclosure's network that is not the agent's container's, as the setup container's is.
var setupPeer = netip.MustParseAddr("10.89.0.3")

// relayLines is what the wall's relay writes first on each connection: its preamble with
// token and, when peer is true, the peer line of setupPeer.
func relayLines(token string, peer bool) string {
	if !peer {
		return link.RelayLine(token)
	}
	return link.RelayLine(token) + link.RelayPeerLine(setupPeer)
}

// relayed opens a connection to addr as the wall's relay does on one machine, with the
// relay's preamble and token and, when peer is true, the peer line of setupPeer, writes
// what, and returns all that comes back until the connection closes or 10 seconds pass.
// It keeps its side open: the forwarder of a run with a run API closes a connection
// whose program ends its side before the reply.
func relayed(t *testing.T, addr, token string, peer bool, what string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, relayLines(token, peer)+what)
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, _ := io.ReadAll(c)
	return string(b)
}

// TestAWalledRunWithoutTheCheckPassesPostsUnchecked pins a walled run with a control
// plane whose caller never calls Run.SetRunAPICheck: the running session's POST to the
// run API reaches the gateway's proxy unchecked and gets its reply. The forwarder reads
// one request per connection all the same, to set the session on it: a GET kept alive
// after the POST gets nothing, and a GET whose head is over the forwarder's limits gets
// 431.
func TestAWalledRunWithoutTheCheckPassesPostsUnchecked(t *testing.T) {
	sp, g := specGateway(t)
	hasRunAPI(g)
	r, _, password := runningAgent(t, sp, nil)
	addr, token := r.WallProxy()
	target := link.RunAPIURL(r.ID()) + "/artifacts"
	const body = `{"artifacts":[{"name":"failing"}]}`
	out := fromAgent(t, addr, token, password,
		fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", target, link.RunAPIHost, len(body), body)+
			"GET http://api.example/kept HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\n\r\n")
	if n := strings.Count(out, "HTTP/1.1 200 OK\r\n"); n != 1 {
		t.Errorf("the program got %d replies of 200: %q", n, out)
	}
	big := strings.Repeat("a", 10<<10)
	out = fromAgent(t, addr, token, password,
		"GET http://api.example/large HTTP/1.1\r\nHost: api.example\r\nX-Large: "+big+"\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(out, "HTTP/1.1 431 ") {
		t.Errorf("the large head got %q", out)
	}
	if got := g.Proxied(); !slices.Contains(got, "POST "+target) || slices.Contains(got, "GET http://api.example/kept") || slices.Contains(got, "GET http://api.example/large") {
		t.Errorf("the proxy got %q", got)
	}
}

// TestSetRunAPICheckIsRefusedWhenItCannotCheckEveryRequest pins the errors of
// Run.SetRunAPICheck, each of which leaves the run as it was: a nil check, a run with no
// wall or no control plane, a second call, a call after a connection reached the run's
// forwarder, after Setup, after a join, and after the close.
func TestSetRunAPICheckIsRefusedWhenItCannotCheckEveryRequest(t *testing.T) {
	ctx := context.Background()
	pass := func(context.Context, session.RunAPIRequest) (*session.RunAPIRefusal, error) { return nil, nil }
	// open opens a run with a control plane, unless plain, behind w unless it is nil.
	open := func(t *testing.T, w *setupWall, plain bool) (*session.Run, runSpec, *linktest.Fake) {
		t.Helper()
		sp, g := specGateway(t, "FAKE_EXIT=0")
		if !plain {
			hasRunAPI(g)
		}
		if w != nil {
			sp.Wall, sp.Image = w, "example.com/agent:1"
		}
		r, err := session.Open(ctx, opened(sp))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(ctx, session.Outcome{State: event.StateCancelled}) })
		return r, sp, g
	}
	refused := func(t *testing.T, err error, fix string) {
		t.Helper()
		if err == nil || !strings.HasPrefix(err.Error(), fix) {
			t.Errorf("SetRunAPICheck returned %v, want an error that starts %q", err, fix)
		}
	}
	t.Run("a nil check", func(t *testing.T) {
		r, _, _ := open(t, &setupWall{}, false)
		refused(t, r.SetRunAPICheck(nil), "Give SetRunAPICheck a check")
		if err := r.SetRunAPICheck(pass); err != nil {
			t.Errorf("the call after it: %v", err)
		}
	})
	t.Run("a run with no wall", func(t *testing.T) {
		r, _, _ := open(t, nil, false)
		refused(t, r.SetRunAPICheck(pass), "Open the run with a wall to check its run API")
	})
	t.Run("a run with no control plane", func(t *testing.T) {
		r, _, _ := open(t, &setupWall{}, true)
		refused(t, r.SetRunAPICheck(pass), "Open the run at a gateway with a control plane")
	})
	t.Run("a second call", func(t *testing.T) {
		r, _, _ := open(t, &setupWall{}, false)
		if err := r.SetRunAPICheck(pass); err != nil {
			t.Fatal(err)
		}
		refused(t, r.SetRunAPICheck(pass), "Call SetRunAPICheck once per run")
	})
	t.Run("after a connection reached the forwarder", func(t *testing.T) {
		r, _, g := open(t, &setupWall{}, false)
		addr, token := r.WallProxy()
		get := "GET http://api.example/early HTTP/1.1\r\nHost: api.example\r\n\r\n"
		if out := relayed(t, addr, token, r.RelayPeer(), get); !strings.HasPrefix(out, "HTTP/1.1 200 OK\r\n") {
			t.Fatalf("the early request got %q", out)
		}
		refused(t, r.SetRunAPICheck(pass), "Call SetRunAPICheck before the wall's relay connects to the run's proxy")
		// The forwarder is as it was: it has no check, and a POST with no session running
		// gets the 403 run_api_no_session.
		if session.RunAPICheckSet(r) {
			t.Error("the forwarder has a check after the refused call")
		}
		target := link.RunAPIURL(r.ID()) + "/artifacts"
		out := relayed(t, addr, token, r.RelayPeer(), fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 2\r\n\r\n{}", target, link.RunAPIHost))
		if !strings.HasPrefix(out, "HTTP/1.1 403 Forbidden\r\n") || !strings.Contains(out, link.RunAPINoSession) {
			t.Errorf("the POST after the call got %q", out)
		}
		if got := g.Proxied(); slices.Contains(got, "POST "+target) {
			t.Errorf("the proxy got %q", got)
		}
	})
	t.Run("after stray connections, the call succeeds", func(t *testing.T) {
		r, _, g := open(t, &setupWall{}, false)
		addr, token := r.WallProxy()
		silent, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer silent.Close()
		if out := relayed(t, addr, token+"x", r.RelayPeer(), "GET http://api.example/stray HTTP/1.1\r\nHost: api.example\r\n\r\n"); out != "" {
			t.Errorf("the wrong preamble got %q", out)
		}
		refuse := func(context.Context, session.RunAPIRequest) (*session.RunAPIRefusal, error) {
			return &session.RunAPIRefusal{Status: http.StatusUnprocessableEntity, Code: "push_checks_failed", Message: "Fix the checks."}, nil
		}
		if err := r.SetRunAPICheck(refuse); err != nil {
			t.Fatal(err)
		}
		if !session.RunAPICheckSet(r) {
			t.Error("the forwarder has no check after the call")
		}
		// With no session running, the POST gets the 403 run_api_no_session before the
		// check.
		target := link.RunAPIURL(r.ID()) + "/artifacts"
		out := relayed(t, addr, token, r.RelayPeer(), fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 2\r\n\r\n{}", target, link.RunAPIHost))
		if !strings.HasPrefix(out, "HTTP/1.1 403 Forbidden\r\n") || !strings.Contains(out, link.RunAPINoSession) {
			t.Errorf("the POST after the call got %q", out)
		}
		if got := g.Proxied(); slices.Contains(got, "POST "+target) || slices.Contains(got, "GET http://api.example/stray") {
			t.Errorf("the proxy got %q", got)
		}
	})
	t.Run("after Setup", func(t *testing.T) {
		r, sp, _ := open(t, &setupWall{}, false)
		if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands[:1]}); err != nil {
			t.Fatal(err)
		}
		refused(t, r.SetRunAPICheck(pass), "Call SetRunAPICheck before Setup")
	})
	t.Run("after a join", func(t *testing.T) {
		r, sp, _ := open(t, &setupWall{}, false)
		if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
			t.Fatal(err)
		}
		refused(t, r.SetRunAPICheck(pass), "Call SetRunAPICheck before the first numbered Join")
	})
	t.Run("after the close", func(t *testing.T) {
		r, _, _ := open(t, &setupWall{}, false)
		if _, err := r.Close(ctx, session.Outcome{State: event.StateCancelled}); err != nil {
			t.Fatal(err)
		}
		refused(t, r.SetRunAPICheck(pass), "Open another run to check its run API")
	})
}

// TestSetRunAPICheckBesideSetupJoinAndClose pins Run.SetRunAPICheck called while a Setup,
// a Join or a Close of the run begins, from another goroutine: either the call fails and
// the run's forwarder has no check, or it succeeds and the forwarder has it; a POST to
// the run API after the Setup or the Join, with no session running, gets the 403
// run_api_no_session either way; and the Close never fails because of the call. Run it
// with -race.
func TestSetRunAPICheckBesideSetupJoinAndClose(t *testing.T) {
	ctx := context.Background()
	refuse := func(context.Context, session.RunAPIRequest) (*session.RunAPIRefusal, error) {
		return &session.RunAPIRefusal{Status: http.StatusUnprocessableEntity, Code: "push_checks_failed", Message: "Fix the checks."}, nil
	}
	// beside opens a walled run with a control plane, runs the call and other at once,
	// and returns the run, its gateway, the call's error and other's.
	beside := func(t *testing.T, other func(*session.Run, runSpec) error) (*session.Run, *linktest.Fake, error, error) {
		t.Helper()
		sp, g := specGateway(t, "FAKE_EXIT=0")
		hasRunAPI(g)
		sp.Wall, sp.Image = &setupWall{}, "example.com/agent:1"
		r, err := session.Open(ctx, opened(sp))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close(ctx, session.Outcome{State: event.StateCancelled}) })
		start := make(chan struct{})
		var callErr, otherErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); <-start; callErr = r.SetRunAPICheck(refuse) }()
		go func() { defer wg.Done(); <-start; otherErr = other(r, sp) }()
		close(start)
		wg.Wait()
		return r, g, callErr, otherErr
	}
	// checked reports whether the run's forwarder has the check, as the call succeeded,
	// or has none, as it failed; and sends a POST to the run API through the forwarder
	// with no session running, which gets the 403 run_api_no_session before any check
	// and reaches no proxy.
	checked := func(t *testing.T, r *session.Run, g *linktest.Fake, callErr error, fix string) {
		t.Helper()
		set := session.RunAPICheckSet(r)
		addr, token := r.WallProxy()
		target := link.RunAPIURL(r.ID()) + "/artifacts"
		out := relayed(t, addr, token, r.RelayPeer(), fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}", target, link.RunAPIHost))
		if slices.Contains(g.Proxied(), "POST "+target) || !strings.HasPrefix(out, "HTTP/1.1 403 ") || !strings.Contains(out, link.RunAPINoSession) {
			t.Errorf("the POST with no session got %q", out)
		}
		switch {
		case callErr == nil && !set:
			t.Error("the call succeeded, and the forwarder has no check")
		case callErr != nil && !strings.HasPrefix(callErr.Error(), fix):
			t.Errorf("the call returned %v, want an error that starts %q", callErr, fix)
		case callErr != nil && set:
			t.Errorf("the call failed with %v, and the forwarder has a check", callErr)
		}
	}
	t.Run("Setup", func(t *testing.T) {
		for range 6 {
			r, g, callErr, err := beside(t, func(r *session.Run, sp runSpec) error {
				return r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands[:1]})
			})
			if err != nil {
				t.Fatal(err)
			}
			checked(t, r, g, callErr, "Call SetRunAPICheck before Setup")
		}
	})
	t.Run("Join", func(t *testing.T) {
		for range 2 {
			r, g, callErr, err := beside(t, func(r *session.Run, sp runSpec) error {
				_, err := r.Join(ctx, sp.SessionSpec)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			checked(t, r, g, callErr, "Call SetRunAPICheck before the first numbered Join")
		}
	})
	t.Run("Close", func(t *testing.T) {
		for range 10 {
			_, _, callErr, err := beside(t, func(r *session.Run, _ runSpec) error {
				_, err := r.Close(ctx, session.Outcome{State: event.StateCancelled})
				return err
			})
			if err != nil {
				t.Fatalf("the close returned %v", err)
			}
			if callErr != nil && !strings.HasPrefix(callErr.Error(), "Open another run to check its run API") {
				t.Errorf("the call returned %v", callErr)
			}
		}
	})
}

// TestAWalledRunWithARunAPIStampsTheSession pins the wiring of a walled run with a
// control plane and no route: the relay writes the peer line, the session's launch has a
// proxy password, and a request to the run API with that password reaches the proxy with
// Qory-Session: 1 from the agent's address; from the setup container's it gets the 403
// run_api_no_session, reaches no proxy, and the run's record has its refusal.
func TestAWalledRunWithARunAPIStampsTheSession(t *testing.T) {
	sp, g := specGateway(t)
	hasRunAPI(g)
	w := &setupWall{}
	sp.Wall, sp.Image = w, "example.com/agent:1"
	sp.Forwarder = nil
	dir := t.TempDir()
	envFile, done := dir+"/env", dir+"/done"
	sp.Env = append(sp.Env, "FAKE_ROUTE_ENV="+envFile, "FAKE_ROUTE_DONE="+done)
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands[:1]}); err != nil {
		t.Fatal(err)
	}
	if !w.setup.ProxyPeer || !r.RelayPeer() {
		t.Error("the relay does not write the peer line")
	}
	results := make(chan error, 1)
	go func() {
		_, err := r.Join(ctx, sp.SessionSpec)
		results <- err
	}()
	var proxy string
	waitFor(t, func() bool {
		b, err := os.ReadFile(envFile)
		proxy, _, _ = strings.Cut(string(b), "\n")
		return err == nil
	})
	u, err := url.Parse(proxy)
	if err != nil || u.User == nil {
		t.Fatalf("the launch's proxy URL %q has no password", proxy)
	}
	password, _ := u.User.Password()
	login := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+password)) + "\r\n"
	get := "GET " + link.RunAPIURL(r.ID()) + "/work-item HTTP/1.1\r\nHost: " + link.RunAPIHost + "\r\n" + login + "\r\n"
	for peer, want := range map[netip.Addr]string{agentAddr: "HTTP/1.1 200 OK\r\n", setupPeer: "HTTP/1.1 403 Forbidden\r\n"} {
		c, err := net.Dial("tcp", w.setup.Proxy)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, link.RelayLine(w.setup.ProxyToken)+link.RelayPeerLine(peer)+get)
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		b, _ := io.ReadAll(c)
		c.Close()
		if !strings.HasPrefix(string(b), want) || (peer == setupPeer && !strings.Contains(string(b), `"error":"`+link.RunAPINoSession+`"`)) {
			t.Errorf("from %s: %q", peer, b)
		}
	}
	if got := g.Sessions(); !slices.Equal(got, []string{"1"}) {
		t.Errorf("the proxy got Qory-Session %q, want 1 from the agent's address alone", got)
	}
	refusals := 0
	for _, e := range ofType(events(t, &session.Result{Dir: r.Dir()}), event.RunEgress) {
		if d, _ := e["data"].(map[string]any); d["channel"] == link.RunAPIChannel && d["decision"] == "denied" && d["status"] == float64(http.StatusForbidden) {
			refusals++
		}
	}
	if refusals != 1 {
		t.Errorf("the run's record has %d refusals of the run API, want 1", refusals)
	}
	os.WriteFile(done, nil, 0o600)
	if err := <-results; err != nil {
		t.Fatal(err)
	}
	if w.got.ProxyPassword == "" || w.got.ProxyPassword != password {
		t.Errorf("the launch's password %q, the proxy URL's %q", w.got.ProxyPassword, password)
	}
}

// TestABuildSessionHasNoProxyPassword pins a walled build session, SessionSpec.Build,
// in a run with a route and a run API: its launch gets a proxy URL with no user name or
// password; its request to the route goes to the gateway's proxy and reaches no
// handler; its request to the run API gets the 403 run_api_no_session and reaches no
// proxy; and its request to an ordinary host reaches the proxy as any session's does.
func TestABuildSessionHasNoProxyPassword(t *testing.T) {
	sp, g := specGateway(t)
	hasRunAPI(g)
	w := &openWall{}
	sp.Wall, sp.Image = w, "example.com/agent:1"
	sp.Build, sp.Runtime, sp.RuntimeInstall = true, nil, nil
	h := &recorder{}
	s := startRouteSession(t, sp, h)
	defer s.r.Close(context.Background(), session.Outcome{State: event.StateSucceeded})
	if u, err := url.Parse(s.proxy); err != nil || u.User != nil || u.Host == "" {
		t.Errorf("the launch's proxy URL %q has a user or no host", s.proxy)
	}
	addr, token := s.r.WallProxy()
	if status, _, body := relayedRoute(t, addr, token, agentAddr, s.proxy); status != http.StatusOK || body != "ok" {
		t.Errorf("the route: %d %q, want the proxy's 200", status, body)
	}
	// send writes a plain GET of target to the forwarder, from the agent's address as the
	// wall's relay sends it, with no Proxy-Authorization, and returns the reply.
	send := func(target, host string) string {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, link.RelayLine(token)+link.RelayPeerLine(agentAddr)+"GET "+target+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		b, _ := io.ReadAll(c)
		return string(b)
	}
	runAPI := link.RunAPIURL(s.r.ID()) + "/work-item"
	if out := send(runAPI, link.RunAPIHost); !strings.HasPrefix(out, "HTTP/1.1 403 Forbidden\r\n") || !strings.Contains(out, `"error":"`+link.RunAPINoSession+`"`) {
		t.Errorf("the run API: %q", out)
	}
	if out := send("http://example.com/", "example.com"); !strings.HasPrefix(out, "HTTP/1.1 200 OK\r\n") {
		t.Errorf("an ordinary host: %q", out)
	}
	want := []string{"GET " + link.QoryHostURL + "/tests", "GET http://example.com/"}
	if got := g.Proxied(); !slices.Equal(got, want) {
		t.Errorf("the proxy got %q, want %q", got, want)
	}
	if got := g.Sessions(); !slices.Equal(got, []string{"", ""}) {
		t.Errorf("the proxy got Qory-Session %q, want none", got)
	}
	if got := h.got(); len(got) != 0 {
		t.Errorf("the handler got %q from a build session", got)
	}
	if res := s.end(t); res == nil || res.State != event.StateSucceeded {
		t.Errorf("the session's result %+v", res)
	}
	if w.got.ProxyPassword != "" {
		t.Errorf("the launch's password %q, want none", w.got.ProxyPassword)
	}
}

// TestHostWorkSendsTheLastAcceptedSession pins the session of a request of Run.RunAPI's
// client: 0 before the first join, 1 after session 1, and 1 still after a second join
// the gateway refused with 403, whose number the gateway never answered 200.
func TestHostWorkSendsTheLastAcceptedSession(t *testing.T) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	hasRunAPI(g)
	joins := 0
	g.OnJoin(func(linktest.Join) linktest.Reply {
		joins++
		if joins == 2 {
			return linktest.Reply{Status: 403, Body: linktest.Refusal("placeholder_conflict", "gateway", "HOME")}
		}
		return linktest.Reply{Status: 200, Body: map[string]any{"version": 1, "session": joins}}
	})
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	client, base, err := r.RunAPI()
	if err != nil {
		t.Fatal(err)
	}
	get := func() {
		t.Helper()
		resp, err := client.Get(base + "/work-item")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	get()
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	get()
	var ref *session.Refusal
	if _, err := r.Join(ctx, sp.SessionSpec); !errors.As(err, &ref) || ref.Code != "placeholder_conflict" {
		t.Fatalf("the second join: %v, want the 403", err)
	}
	get()
	if got, want := g.Sessions(), []string{"0", "1", "1"}; !slices.Equal(got, want) {
		t.Errorf("the proxy got Qory-Session %q, want %q", got, want)
	}
}
