package session_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/internal/linktest"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/sink"
	"github.com/qoryai/forager/wall"
)

// TestASessionSecretReachesTheAgentAndTheSetupMasked pins the run answer's session
// secrets in a walled run: SessionSecrets lists their names, sorted, before and after a
// join; AgentEnv, SetupEnv and the agent's launch get each value under its name, line
// breaks kept, with no AGENT_ rule; policy_applied records it from secret; and a host
// step's line has *** in its place, in output.log and in what the gateway received.
func TestASessionSecretReachesTheAgentAndTheSetupMasked(t *testing.T) {
	const key, password = "fake-signing\r\nkey-line-two\n", "fake-db-password"
	ctx := context.Background()
	sp, g := specGateway(t)
	g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
		a := linktest.RunAnswer(req)
		a["session_secrets"] = map[string]any{"SIGNING_KEY": map[string]any{"value": key}, "DB_PASSWORD": map[string]any{"value": password}}
		return linktest.Reply{Status: 200, Body: a}
	})
	out := dumpsEnv(t, &sp)
	sp.Wall, sp.Image = &openWall{}, "example.com/agent:1"
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.SessionSecrets(); !slices.Equal(got, []string{"DB_PASSWORD", "SIGNING_KEY"}) {
		t.Errorf("SessionSecrets %q, want the names sorted", got)
	}
	for what, env := range map[string]func(session.SessionSpec) ([]string, error){"AgentEnv": r.AgentEnv, "SetupEnv": r.SetupEnv} {
		got, err := env(sp.SessionSpec)
		if err != nil {
			t.Fatal(err)
		}
		if m := asMap(got); m["SIGNING_KEY"] != key || m["DB_PASSWORD"] != password {
			t.Errorf("%s has SIGNING_KEY %q and DB_PASSWORD %q", what, m["SIGNING_KEY"], m["DB_PASSWORD"])
		}
	}
	hostStep(t, r, event.StepFetch, "fetch", "key "+key+" password "+password+"\n")
	res, err := r.Join(ctx, sp.SessionSpec)
	if _, cerr := r.Close(ctx, outcomeOf(res, err)); cerr != nil {
		t.Fatal(cerr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if got := r.SessionSecrets(); !slices.Equal(got, []string{"DB_PASSWORD", "SIGNING_KEY"}) {
		t.Errorf("SessionSecrets after a join and the close %q", got)
	}
	if b, err := os.ReadFile(out); err != nil || !strings.Contains(string(b), "SIGNING_KEY="+key) || !strings.Contains(string(b), "DB_PASSWORD="+password+"\n") {
		t.Errorf("the agent's environment has no session secret: %v", err)
	}
	applied := strings.Join(variablesApplied(t, res), "\n")
	for _, line := range []string{"DB_PASSWORD<-secret", "SIGNING_KEY<-secret"} {
		if !strings.Contains(applied, line) {
			t.Errorf("policy_applied has no %q:\n%s", line, applied)
		}
	}
	want := "key *** password ***\n"
	if got, _ := os.ReadFile(filepath.Join(r.Dir(), sink.OutputFile)); string(got) != want {
		t.Errorf("output.log %q, want %q", got, want)
	}
	if sent := noneSent(t, g, password, "fake-signing"); sent != want {
		t.Errorf("the gateway's run.log chunks %q, want %q", sent, want)
	}
}

// TestASessionSecretReachesTheAgentThroughARealGateway runs a session secret end to
// end: the reference receiver seals it, a real gateway opens it and passes it in the
// run answer, and the walled agent's launch gets it under its name, line breaks kept;
// the gateway's record of the run has no value.
func TestASessionSecretReachesTheAgentThroughARealGateway(t *testing.T) {
	const key = "fake-signing\r\nkey-from-the-receiver\n"
	c := newControl(t)
	c.sessionValues = map[string]string{"SIGNING_KEY": key}
	c.serveDocument(`{"version":1,"security_policy":{"version":1,"egress":{"mode":"enforce","allow":["a.example"]}},"session_secrets":["SIGNING_KEY"]}`)
	sp := spec(t, "FAKE_EXIT=0")
	w := &openWall{}
	sp.Wall, sp.Image = w, "example.com/agent:1"
	rg := startGateway(t, &sp, gateway.Config{Server: c.server(), Heartbeat: time.Second})
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	rg.close(t)
	if got := entriesOf(w.got.Env, "SIGNING_KEY"); !slices.Equal(got, []string{"SIGNING_KEY=" + key}) {
		t.Errorf("the enclosure's environment has %q", got)
	}
	if b, _ := json.Marshal(record(t, res)); bytes.Contains(b, []byte("key-from-the-receiver")) {
		t.Error("the gateway's record holds the value")
	}
}

// pemLike is a session secret with line breaks, as a private key has them, and
// bigValue one of one line over a line record's 4096 bytes.
var (
	pemLike  = "-----BEGIN FIXTURE KEY-----\nfake-pem-line-one-0123456789\nfake-pem-line-two-0123456789\n-----END FIXTURE KEY-----"
	bigValue = "fake-big-" + strings.Repeat("0123456789", 500)
)

// answerSessionSecrets makes g answer the run with pemLike and bigValue as session
// secrets.
func answerSessionSecrets(g *linktest.Fake) {
	g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
		a := linktest.RunAnswer(req)
		a["session_secrets"] = map[string]any{"SIGNING_KEY": map[string]any{"value": pemLike}, "BIG_VALUE": map[string]any{"value": bigValue}}
		return linktest.Reply{Status: 200, Body: a}
	})
}

// TestASetupInTheWallPrintsSessionSecretsMasked pins a setup command in the agent's
// container that prints a session secret with line breaks and one over 4096 bytes:
// the run.log chunks of the record and of what the gateway received have *** in their
// places, and no line of either.
func TestASetupInTheWallPrintsSessionSecretsMasked(t *testing.T) {
	sp, g := specGateway(t)
	answerSessionSecrets(g)
	sp.Wall, sp.Image, sp.Mounts = &openWall{}, "example.com/agent:1", []wall.Mount{{Path: sp.Dir}}
	sp.Forwarder = nil
	sp.Command, sp.Args = installedShell, []string{"-c", "true"}
	sp.SetupRunner = setupRunner
	sp.SessionSpec.Setup = []session.SetupCommand{{Name: "print", Args: []string{"/bin/sh", "-c", `printf 'key %s\nbig %s\n' "$SIGNING_KEY" "$BIG_VALUE"`}}}
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	finds := []string{"fake-pem-line-one", "fake-pem-line-two", "0123456789012345678901234567890123456789"}
	sent := noneSent(t, g, finds...)
	if !strings.Contains(sent, "key ***\nbig ***\n") {
		t.Errorf("the run.log chunks %q, want key *** and big ***", sent)
	}
	noneIn(t, "the record's run.log chunks", runLogText(t, events(t, res)), finds...)
}

// TestTheFirstLinesOfTheAgentHaveNoLineOfASessionSecret pins an agent whose first output is
// a session secret of several lines, one line at a time: each is ***, in the record and in
// what the gateway received.
func TestTheFirstLinesOfTheAgentHaveNoLineOfASessionSecret(t *testing.T) {
	sp, g := specGateway(t)
	answerSessionSecrets(g)
	sp.Wall, sp.Image, sp.Mounts = &openWall{}, "example.com/agent:1", []wall.Mount{{Path: sp.Dir}}
	sp.Forwarder = nil
	sp.Command, sp.Args = installedShell, []string{"-c", `printf '%s\n' "$SIGNING_KEY" | while read -r line; do printf '> %s\n' "$line"; sleep 0.1; done`}
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	const want = "> -----BEGIN FIXTURE KEY-----\n> ***\n> ***\n> -----END FIXTURE KEY-----\n"
	if sent := noneSent(t, g, "fake-pem-line"); sent != want {
		t.Errorf("the gateway's run.log chunks %q, want %q", sent, want)
	}
	if got := runLogText(t, events(t, res)); got != want {
		t.Errorf("the record's run.log chunks %q, want %q", got, want)
	}
}

// TestASetupContainerPrintsSessionSecretsMasked pins Setup's container printing a
// session secret with line breaks and one over 4096 bytes: its step's lines have ***
// in their places, and no line of either.
func TestASetupContainerPrintsSessionSecretsMasked(t *testing.T) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	answerSessionSecrets(g)
	w := &setupWall{}
	sp.Wall, sp.Image = w, "example.com/agent:1"
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: []session.SetupCommand{{Name: "print", Args: []string{"print", pemLike, bigValue}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	finds := []string{"fake-pem-line-one", "fake-pem-line-two", "0123456789012345678901234567890123456789"}
	sent := noneSent(t, g, finds...)
	if !strings.Contains(sent, "out print *** ***\n") {
		t.Errorf("the run.log chunks %q, want out print *** ***", sent)
	}
	noneIn(t, "the record's run.log chunks", runLogText(t, events(t, &session.Result{Dir: r.Dir()})), finds...)
}

// TestARunWithNoSessionSecretListsNone pins SessionSecrets of a run whose answer has
// none: nil.
func TestARunWithNoSessionSecretListsNone(t *testing.T) {
	sp, _ := specGateway(t)
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	if got := r.SessionSecrets(); got != nil {
		t.Errorf("SessionSecrets %q, want nil", got)
	}
}

// TestTheRunsMaskerTellsVariablesFromSecrets pins the caller's masker after the run answer
// and after a reload: it replaces a site address, the value of a variable whose name tells
// of a key, and a session secret; HasSecret is false for the address alone.
func TestTheRunsMaskerTellsVariablesFromSecrets(t *testing.T) {
	const secret = "fake-session-secret"
	first, second := "sha256="+strings.Repeat("1", 64), "sha256="+strings.Repeat("2", 64)
	variables := func(n string) map[string]any {
		return map[string]any{
			"NEXT_PUBLIC_SITE_URL": map[string]any{"value": "https://shop" + n + ".example.com"},
			"EXAMPLE_API_KEY":      map[string]any{"value": "fake-key-value-" + n},
		}
	}
	sp, g := specGateway(t)
	g.SetRunDigest(first)
	g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
		a := linktest.RunAnswer(req)
		a["variables"] = variables("1")
		a["session_secrets"] = map[string]any{"SIGNING": map[string]any{"value": secret}}
		return linktest.Reply{Status: 200, Body: a}
	})
	g.OnReload(func(string) linktest.Reply {
		return linktest.Reply{Status: 200, Body: map[string]any{"version": 1, "variables": variables("2"),
			"applied": map[string]any{"mode": "observe", "allow": []string{}, "deny": []string{}, "source": "none"}}}
	})
	m := maskerOf(t)
	sp.Masker = m
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	check := func(n string) {
		t.Helper()
		if got := m.Replace("https://shop" + n + ".example.com fake-key-value-" + n + " " + secret); got != "*** *** ***" {
			t.Errorf("Replace: %q", got)
		}
		for text, want := range map[string]bool{"https://shop" + n + ".example.com": false, "fake-key-value-" + n: true, secret: true} {
			if got := m.HasSecret(text); got != want {
				t.Errorf("HasSecret(%q) = %v, want %v", text, got, want)
			}
		}
	}
	check("1")
	g.SetRunDigest(second)
	hostStep(t, r, event.StepFetch, "fetch", "before the reload\n")
	deadline := time.Now().Add(10 * time.Second)
	for len(ofType(g.Events(), event.PolicyApplied)) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("no reload was recorded; reloads %q", g.Reloads())
		}
		time.Sleep(20 * time.Millisecond)
	}
	check("2")
	if _, err := r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1}); err != nil {
		t.Fatal(err)
	}
}

// TestASessionSecretWithALineBreakIsMaskedInALogLine pins a run whose session secrets end in
// \n and \r\n: a host step's line that has each without its break has *** in its place, in
// output.log and in what the gateway received.
func TestASessionSecretWithALineBreakIsMaskedInALogLine(t *testing.T) {
	const key, password = "fake-signing-key", "fake-db-password"
	sp, g := specGateway(t)
	g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
		a := linktest.RunAnswer(req)
		a["session_secrets"] = map[string]any{"SIGNING_KEY": map[string]any{"value": key + "\n"}, "DB_PASSWORD": map[string]any{"value": password + "\r\n"}}
		return linktest.Reply{Status: 200, Body: a}
	})
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	hostStep(t, r, event.StepFetch, "fetch", "key "+key+" password "+password+" end\n")
	if _, err := r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1}); err != nil {
		t.Fatal(err)
	}
	want := "key *** password *** end\n"
	if got, _ := os.ReadFile(filepath.Join(r.Dir(), sink.OutputFile)); string(got) != want {
		t.Errorf("output.log %q, want %q", got, want)
	}
	if sent := noneSent(t, g, key, password); sent != want {
		t.Errorf("the gateway's run.log chunks %q, want %q", sent, want)
	}
}
