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
)

// TestASessionSecretReachesTheAgentAndTheSetupMasked pins the run answer's session
// secrets in a walled run: AgentEnv, SetupEnv and the agent's launch get each value
// under its name, line breaks kept, with no AGENT_ rule; policy_applied records it from
// secret; and a host step's line has *** in its place, in output.log and in what the
// gateway received.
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
