package session_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/internal/linktest"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/session"
)

// sleeps makes the spec's runtime a program that waits the given time, long enough
// for what a test does to a live run.
func sleeps(sp *runSpec, d time.Duration) {
	sp.Forwarder = nil
	sp.Command, sp.Args = installedShell, []string{"-c", fmt.Sprintf("sleep %.3f", d.Seconds())}
}

// posted are the types of the events the gateway received.
func posted(g *linktest.Fake) []string { return types(g.Events()) }

// TestARunWithoutAGatewayIsNone pins that a session speaks to a gateway alone: a spec
// without one is no run, before anything is made, and a link whose socket is gone is
// an error before a run directory is made.
func TestARunWithoutAGatewayIsNone(t *testing.T) {
	sp := spec(t)
	sp.Gateway = nil
	if _, err := run(context.Background(), sp); err == nil || !strings.Contains(err.Error(), "no gateway") {
		t.Errorf("a run without a gateway: %v", err)
	}
	sp = spec(t)
	sp.Gateway = session.LocalGateway(link.Local{Socket: filepath.Join(t.TempDir(), "sock")})
	if _, err := run(context.Background(), sp); err == nil {
		t.Error("a run whose gateway is gone started")
	}
	if entries, _ := os.ReadDir(sp.RunsDir); len(entries) > 0 {
		t.Errorf("a run directory was made: %v", entries)
	}
}

// TestTheGatewayPrintsBySocket pins that a Gateway is printed by its socket.
func TestTheGatewayPrintsBySocket(t *testing.T) {
	g := session.LocalGateway(link.Local{Socket: "/tmp/qory-link-x/sock"})
	for _, s := range []string{g.String(), g.GoString()} {
		if !strings.Contains(s, "/tmp/qory-link-x/sock") {
			t.Errorf("printed as %q", s)
		}
	}
}

// TestTheRunRequestSaysWhatTheGatewayDecidesBy pins the run request: the session's run
// id, no wall, the labels, what the run is about, and the names of the variables the
// run passes a value for, from what the harness sets and its variables, sorted, never
// a value, and none outside a variable name's grammar. Without a wall what the run
// inherits is left out, since a placeholder wins over it; behind a wall it counts.
func TestTheRunRequestSaysWhatTheGatewayDecidesBy(t *testing.T) {
	const value = "a-value-no-request-carries"
	sp, g := specGateway(t, "INHERITED="+value, "not a name="+value, "1BAD="+value)
	sleeps(&sp, 0)
	sp.RunID = "0191f2a4-3c5e-7b8d-9e0f-1a2b3c4d5e6f"
	sp.Labels = map[string]string{"repository": "example-namespace/project"}
	sp.About = &session.About{Title: "Example title"}
	sp.LaunchFixed = []string{"FIXED_ONE=" + value}
	sp.LaunchDefaults = []string{"DEFAULT_ONE=" + value}
	sp.Variables = session.Variables{Run: []string{"RUN_ONE=" + value}, Machine: []string{"MACHINE_ONE=" + value}}
	if _, err := run(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	reqs := g.Requests()
	if len(reqs) != 1 {
		t.Fatalf("%d run requests", len(reqs))
	}
	req := reqs[0]
	if req.RunID != sp.RunID || req.Wall || req.Labels["repository"] != "example-namespace/project" || req.About == nil || req.About.Title != "Example title" || req.Images != nil || req.Narrowing != nil {
		t.Errorf("the run request %+v", req)
	}
	if raw := string(g.RawRequests()[0]); strings.Contains(raw, value) {
		t.Errorf("the run request carries a value: %s", raw)
	}

	sp, g = specGateway(t, "INHERITED="+value)
	sleeps(&sp, 0)
	sp.Wall, sp.Image = &openWall{}, "example.com/agent:1"
	if _, err := run(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	if reqs := g.Requests(); len(reqs) != 1 {
		t.Errorf("a walled run's run requests %+v", reqs)
	}
}

// TestTheGatewaysRefusalsAreTheRuns pins what a refused run request comes to: a coded
// refusal is a session.Refusal with its code, names and who refused, recorded as
// run.refused in the session's record alone, the server's with its status; the
// gateway's wall_required is the error a run without a wall always had, word for
// word, recorded nowhere; a 410 is the run closed before it started, the server's or
// the gateway's with each of its codes, recorded as run.refused with the 410's code and
// status, which the schema validates; and a 500 is the
// failure the gateway's message says, word for word, or one naming its status without
// one, recorded nowhere. Nothing is posted for any of them.
func TestTheGatewaysRefusalsAreTheRuns(t *testing.T) {
	for name, c := range map[string]struct {
		reply   linktest.Reply
		code    string
		from    string
		names   []string
		text    string
		refused map[string]any
	}{
		"placeholder_conflict": {linktest.Reply{Status: 403, Body: linktest.Refusal("placeholder_conflict", "gateway", "MODEL_TOKEN")},
			"placeholder_conflict", accesskey.FromGateway, []string{"MODEL_TOKEN"}, "the gateway: placeholder_conflict (status 403): MODEL_TOKEN",
			map[string]any{"code": "placeholder_conflict", "names": []any{"MODEL_TOKEN"}}},
		"run_id_used": {linktest.Reply{Status: 409, Body: linktest.Refusal("run_id_used", "gateway")},
			"run_id_used", accesskey.FromGateway, nil, "the gateway: run_id_used (status 409)", map[string]any{"code": "run_id_used"}},
		"the server's instance_limit": {linktest.Reply{Status: 409, Body: linktest.Refusal("instance_limit", "apiary")},
			"instance_limit", accesskey.FromApiary, nil, "the gateway: instance_limit (status 409)", map[string]any{"code": "instance_limit", "status": 409.0}},
		"wall_required for path rules": {linktest.Reply{Status: 403, Body: linktest.Refusal("wall_required", "gateway", "tools", "paths")},
			"", "", nil, "run it with a wall: the policy selects tools or has path rules, and without a wall a program that ignores the proxy is bound by neither", nil},
		"wall_required for an image": {linktest.Reply{Status: 403, Body: linktest.Refusal("wall_required", "gateway", "image=with-docker")},
			"", "", nil, `the policy selects the image "with-docker", which needs a wall: without one the runtime is this machine's process`, nil},
		"the gateway's run_closed": {linktest.Reply{Status: 410, Body: linktest.Refusal("run_closed", "gateway")},
			"run_closed", accesskey.FromGateway, nil, "the run did not start: it has ended already",
			map[string]any{"code": "run_closed", "status": 410.0}},
		"the gateway's session_lost": {linktest.Reply{Status: 410, Body: linktest.Refusal("session_lost", "gateway")},
			"session_lost", accesskey.FromGateway, nil, "the run did not start: it has ended already",
			map[string]any{"code": "session_lost", "status": 410.0}},
		"the gateway's batch_refused": {linktest.Reply{Status: 410, Body: linktest.Refusal("batch_refused", "gateway")},
			"batch_refused", accesskey.FromGateway, nil, "the run did not start: it has ended already",
			map[string]any{"code": "batch_refused", "status": 410.0}},
		"a 410 with a reserved old code": {linktest.Reply{Status: 410, Body: linktest.Refusal("credential_expired", "gateway")},
			"run_closed", accesskey.FromGateway, nil, "the run did not start: it has ended already",
			map[string]any{"code": "run_closed", "status": 410.0}},
		"the gateway's stopped": {linktest.Reply{Status: 410, Body: linktest.Refusal("stopped", "gateway")},
			"stopped", accesskey.FromGateway, nil, "the run did not start: it has ended already",
			map[string]any{"code": "stopped", "status": 410.0}},
		"the server's not_found": {linktest.Reply{Status: 404, Body: linktest.Refusal("not_found", "apiary")},
			"not_found", accesskey.FromApiary, nil, "the gateway: not_found (status 404)", map[string]any{"code": "not_found", "status": 404.0}},
		"a code of the server's the contract does not list": {linktest.Reply{Status: 404, Body: linktest.Refusal("example_server_code", "apiary")},
			"example_server_code", accesskey.FromApiary, nil, "the gateway: example_server_code (status 404)", map[string]any{"code": "example_server_code", "status": 404.0}},
		"a 500 with a message": {linktest.Reply{Status: 500, Body: map[string]any{"message": "credential git: the adapter exited with status 1"}},
			"", "", nil, "credential git: the adapter exited with status 1", nil},
		"a refusal with a message": {linktest.Reply{Status: 409, Body: map[string]any{"error": "instance_limit", "from": "apiary", "message": "register https://apiary.example/v1/runs: instance_limit (status 409)"}},
			"instance_limit", accesskey.FromApiary, nil, "register https://apiary.example/v1/runs: instance_limit (status 409)", map[string]any{"code": "instance_limit", "status": 409.0}},
		"a 500 internal": {linktest.Reply{Status: 500, Body: map[string]any{"error": "internal", "from": "gateway", "message": "credential git: the adapter exited with status 1"}},
			"", "", nil, "credential git: the adapter exited with status 1", nil},
		"a bare 500": {linktest.Reply{Status: 500}, "", "", nil, "the gateway answered the run request with status 500", nil},
	} {
		t.Run(name, func(t *testing.T) {
			sp, g := specGateway(t)
			sleeps(&sp, 0)
			sp.RunID = "0191f2a4-3c5e-7b8d-9e0f-1a2b3c4d5e6f"
			sp.OnVariables = func(session.Applied) { t.Error("OnVariables was called for a refused run") }
			g.OnRun(func(server.LinkRunRequest) linktest.Reply { return c.reply })
			_, err := run(context.Background(), sp)
			if err == nil || !strings.Contains(err.Error(), c.text) {
				t.Fatalf("%v, want %q", err, c.text)
			}
			var r *session.Refusal
			if c.code != "" && (!errors.As(err, &r) || r.Code != c.code || r.From != c.from || !slices.Equal(r.Names, c.names)) {
				t.Errorf("%#v, want %s from %s %q", r, c.code, c.from, c.names)
			}
			if c.code == "" && errors.As(err, &r) {
				t.Errorf("a refusal %v, want an error that is none", r)
			}
			if err.Error() != c.text {
				t.Errorf("%q, want exactly %q", err, c.text)
			}
			evs := events(t, &session.Result{Dir: filepath.Join(sp.RunsDir, sp.RunID)})
			got := ofType(evs, "dev.qory.run.refused")
			switch {
			case c.refused == nil && len(got) != 0:
				t.Errorf("run.refused %v, want none", got)
			case c.refused != nil && (len(got) != 1 || !equalJSON(data(got[0]), c.refused)):
				t.Errorf("run.refused %v, want %v", got, c.refused)
			}
			if len(g.Batches()) != 0 {
				t.Errorf("the gateway received batches: %v", posted(g))
			}
		})
	}
}

// equalJSON compares two decoded JSON values by their printing.
func equalJSON(a, b map[string]any) bool {
	return must(jsonString(a)) == must(jsonString(b))
}

// TestRunStartedHasTheGatewaysLabels pins run.started of a run whose labels the gateway
// holds otherwise than the session sent them: the record has exactly the gateway's
// labels, and the run's own about, its details as the session sent them; a details
// member of the run answer, which no gateway sends, sets nothing.
func TestRunStartedHasTheGatewaysLabels(t *testing.T) {
	sp, g := specGateway(t)
	sleeps(&sp, 0)
	sp.Labels = map[string]string{"repository": "example-namespace/project"}
	sp.About = &session.About{Title: "Example", Details: []byte(`{"requester":"someone","note":"kept"}`)}
	g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
		a := linktest.RunAnswer(req)
		a["labels"] = map[string]string{"repository": "example-namespace/project", "queue": "example-queue"}
		a["details"] = map[string]string{"requester": "requester"}
		return linktest.Reply{Status: 200, Body: a}
	})
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	started := data(ofType(events(t, res), "dev.qory.run.started")[0])
	labels, _ := started["labels"].(map[string]any)
	about, _ := started["about"].(map[string]any)
	details, _ := about["details"].(map[string]any)
	if len(labels) != 2 || labels["queue"] != "example-queue" || details["requester"] != "someone" || details["note"] != "kept" || about["title"] != "Example" {
		t.Errorf("run.started %v", started)
	}
}

// TestHeartbeatsRunEveryIntervalTheDiscoveryAnnounces pins the heartbeats: every
// interval of the link's discovery, recorded and posted, with that interval.
func TestHeartbeatsRunEveryIntervalTheDiscoveryAnnounces(t *testing.T) {
	sp, g := specGateway(t)
	g.SetInterval(1)
	sleeps(&sp, 2500*time.Millisecond)
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	beats := ofType(events(t, res), "dev.qory.run.heartbeat")
	if len(beats) < 2 || data(beats[0])["interval_seconds"] != 1.0 {
		t.Errorf("heartbeats %v", beats)
	}
	if n := len(ofType(g.Events(), "dev.qory.run.heartbeat")); n != len(beats) {
		t.Errorf("the gateway received %d heartbeats, the record holds %d", n, len(beats))
	}
}

// TestADigestThatChangesIsReloaded pins the reload: the run answer's digest is the one
// the run holds and its first batch carries; a batch answer with another makes the
// session fetch the run's configuration again, once, record it in a policy_applied of
// the members the reload answer gives beside its own, and carry the new digest from
// then on.
func TestADigestThatChangesIsReloaded(t *testing.T) {
	first, second := "sha256="+strings.Repeat("1", 64), "sha256="+strings.Repeat("2", 64)
	sp, g := specGateway(t)
	sleeps(&sp, 2*time.Second)
	sp.Declared = []string{"registry.example"}
	g.SetRunDigest(first)
	g.OnBatch(func([]map[string]any) linktest.Reply {
		g.SetRunDigest(second)
		return linktest.Reply{Status: 200}
	})
	reloaded := map[string]any{"mode": "enforce", "allow": []any{"api.example"}, "deny": []any{}, "source": "fetched", "digest": strings.Repeat("e", 64),
		"url": "https://apiary.example/v1/runs", "run_configuration": second}
	g.OnReload(func(string) linktest.Reply {
		return linktest.Reply{Status: 200, Body: map[string]any{"version": 1,
			"policy": map[string]any{"version": 1, "egress": map[string]any{"mode": "enforce", "allow": []string{"api.example"}}},
			"digest": strings.Repeat("e", 64), "applied": reloaded}}
	})
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if got := g.Reloads(); !slices.Equal(got, []string{res.RunID}) {
		t.Errorf("reloads %q, want the run's once", got)
	}
	// The open's, the join's and the reload's, which may come before the join: then it
	// has no session's variables and no harness's hosts.
	evs := events(t, res)
	pa := ofType(evs, "dev.qory.run.policy_applied")
	if len(pa) != 3 {
		t.Fatalf("policy_applied %v", pa)
	}
	var then map[string]any
	for _, e := range pa {
		if data(e)["source"] == "fetched" {
			then = data(e)
		}
	}
	for k, v := range reloaded {
		if !equalJSON(map[string]any{k: then[k]}, map[string]any{k: v}) {
			t.Errorf("the reload's policy_applied %s = %v, want %v", k, then[k], v)
		}
	}
	if afterJoin := slices.ContainsFunc(joinApplied(evs), func(e map[string]any) bool { return data(e)["source"] == "fetched" }); afterJoin {
		if then["harness_hosts"] == nil || then["variables"] == nil || len(then) != len(reloaded)+2 {
			t.Errorf("the reload's policy_applied %v", then)
		}
	} else if then["harness_hosts"] != nil || fmt.Sprint(then["variables"]) != "[]" || len(then) != len(reloaded)+1 {
		t.Errorf("the reload's policy_applied before the join %v", then)
	}
	digests := g.BatchDigests()
	if len(digests) < 2 || digests[0] != first || digests[len(digests)-1] != second {
		t.Errorf("the batches carried %q", digests)
	}
}

// gone is the body of the gateway's 410 that ends a run, with the state and the reason
// of its end when state is not empty.
func gone(code, state, reason string) *linktest.Reply {
	body := linktest.Refusal(code, "gateway")
	if state != "" {
		body["state"] = state
	}
	if reason != "" {
		body["reason"] = reason
	}
	return &linktest.Reply{Status: 410, Body: body}
}

// TestTheRunEndsWhenItIsClosed pins the end of a run at the gateway: the gateway's 410
// to a batch, a 410 to a reload, and the gateway's 400 to a batch, which ends the run
// there. The runtime is stopped as at its time limit; the session's run.exited, in its
// record alone, and the result carry the state and the reason the 410 says, Forager's
// own codes and the starter's alike, the reason absent when it has none; batch_refused
// after a refused batch, whatever the 410 says its reason is; and failed with the code
// when the 410 carries no state, or one the schema refuses. The exit code is the
// runtime's own, the result says what the run was closed with, and nothing more is
// posted.
func TestTheRunEndsWhenItIsClosed(t *testing.T) {
	for name, c := range map[string]struct {
		batch, reload *linktest.Reply
		code          string
		state, reason string
	}{
		"the gateway's run_closed":        {batch: gone("run_closed", "", ""), code: "run_closed", state: "failed", reason: "run_closed"},
		"a 410 with no state":             {batch: gone("session_lost", "", ""), code: "session_lost", state: "failed", reason: "session_lost"},
		"a reserved old code":             {batch: gone("credential_expired", "cancelled", "credential_expired"), code: "run_closed", state: "failed", reason: "run_closed"},
		"a 410 to a reload with no state": {reload: gone("stopped", "", ""), code: "stopped", state: "failed", reason: "stopped"},
		"the starter's outcome on a 410 to a reload": {reload: gone("stopped", "failed", "checks_failed"),
			code: "stopped", state: "failed", reason: "checks_failed"},
		"the starter's outcome with no reason": {batch: gone("stopped", "succeeded", ""), code: "stopped", state: "succeeded"},
		"the starter's cancelled":              {batch: gone("stopped", "cancelled", "no_longer_needed"), code: "stopped", state: "cancelled", reason: "no_longer_needed"},
		"no outcome from the starter":          {batch: gone("stopped", "cancelled", "stopped"), code: "stopped", state: "cancelled", reason: "stopped"},
		"the gateway's 410 to a lost session":  {batch: gone("session_lost", "failed", "session_lost"), code: "session_lost", state: "failed", reason: "session_lost"},
		"the gateway's 410 after a refused batch": {batch: gone("batch_refused", "failed", "session_lost"),
			code: "batch_refused", state: "failed", reason: "batch_refused"},
		"a 410 whose state the schema refuses": {batch: gone("stopped", "lost", "no_longer_needed"), code: "stopped", state: "failed", reason: "stopped"},
		"the gateway's 400": {batch: &linktest.Reply{Status: 400, Body: linktest.Refusal("invalid_request", "gateway")},
			code: "batch_refused", state: "failed", reason: "batch_refused"},
	} {
		t.Run(name, func(t *testing.T) {
			sp, g := specGateway(t)
			sleeps(&sp, 30*time.Second)
			sp.Args = []string{"-c", "echo working; exec sleep 30"}
			sp.StopGrace = time.Second
			// The gateway answers from the batch with the runtime's first line on, so
			// the run ends while the session runs, however long its start takes.
			var running atomic.Bool
			isRunning := func(evs []map[string]any) bool {
				if hasLog(evs, "working") {
					running.Store(true)
				}
				return running.Load()
			}
			if c.batch != nil {
				g.OnBatch(func(evs []map[string]any) linktest.Reply {
					if isRunning(evs) {
						return *c.batch
					}
					return linktest.Reply{Status: 200}
				})
			}
			if c.reload != nil {
				g.SetRunDigest("sha256=" + strings.Repeat("1", 64))
				g.OnBatch(func(evs []map[string]any) linktest.Reply {
					if isRunning(evs) {
						g.SetRunDigest("sha256=" + strings.Repeat("2", 64))
					}
					return linktest.Reply{Status: 200}
				})
				g.OnReload(func(string) linktest.Reply { return *c.reload })
			}
			start := time.Now()
			res, err := run(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			if time.Since(start) > 15*time.Second {
				t.Errorf("the run took %s", time.Since(start))
			}
			if !res.RunClosed || res.ClosedReason != c.code || res.State != c.state || res.Reason != c.reason || res.TimedOut {
				t.Errorf("result %+v, want closed with %s, %s %q", res, c.code, c.state, c.reason)
			}
			evs := events(t, res)
			exited := ofType(evs, "dev.qory.run.exited")
			if len(exited) != 1 || evs[len(evs)-1]["type"] != "dev.qory.run.exited" {
				t.Fatalf("run.exited %v", exited)
			}
			want := map[string]any{"state": c.state, "exit_code": float64(res.ExitCode)}
			if c.reason != "" {
				want["reason"] = c.reason
			}
			got := data(exited[0])
			if got["state"] != want["state"] || got["reason"] != want["reason"] || got["exit_code"] != want["exit_code"] {
				t.Errorf("run.exited %v, want %v", got, want)
			}
			if _, ok := got["reason"]; ok && c.reason == "" {
				t.Errorf("run.exited has a reason: %v", got)
			}
			if slices.Contains(posted(g), "dev.qory.run.exited") {
				t.Errorf("run.exited was posted: %v", posted(g))
			}
		})
	}
}

// TestAFailureAfterTheAnswerIsPosted pins a join the session refuses after the
// gateway's join answer, with a code the session decides: its join step ends failed,
// then its session.exited, with the code, is in the record and posted on the link, no
// session started, and the close
// posts the run's run.exited, failed with no reason: the join was numbered, so the
// run is no no_session.
func TestAFailureAfterTheAnswerIsPosted(t *testing.T) {
	sp, g := specGateway(t)
	sleeps(&sp, 0)
	sp.Wall, sp.Image = &openWall{}, "example.com/agent:1"
	sp.Variables.Run = []string{"QORY_X=a-value"}
	_, err := run(context.Background(), sp)
	var r *session.Refusal
	if !errors.As(err, &r) || r.Code != "variable_reserved" || r.From != "" {
		t.Fatalf("%v, want variable_reserved of the session's own", err)
	}
	want := []string{"dev.qory.run.started", "dev.qory.run.policy_applied", "dev.qory.run.step_started", "dev.qory.run.step_exited", "dev.qory.session.exited", "dev.qory.run.exited"}
	if got := posted(g); !slices.Equal(got, want) {
		t.Fatalf("posted %v, want %v", got, want)
	}
	ev := g.Events()
	if got := data(ofType(ev, "dev.qory.run.step_exited")[0]); got["state"] != "failed" || got["exit_code"] != float64(-1) {
		t.Errorf("the join step's step_exited %v", got)
	}
	if got := data(ofType(ev, "dev.qory.session.exited")[0]); got["reason"] != "variable_reserved" || got["state"] != "failed" || got["exit_code"] != float64(-1) || got["duration_ms"] != float64(0) {
		t.Errorf("session.exited %v", got)
	}
	if got := data(ofType(ev, "dev.qory.run.exited")[0]); got["reason"] != nil || got["state"] != "failed" || got["exit_code"] != float64(-1) {
		t.Errorf("run.exited %v", got)
	}
}

// jsonString is v as JSON.
func jsonString(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

// TestTheGatewaysProxyIsOnLoopback pins that a discovery naming a proxy off loopback is
// no run, before a run directory is made: the local link's proxy is on this machine.
func TestTheGatewaysProxyIsOnLoopback(t *testing.T) {
	for _, addr := range []string{"192.0.2.10:3128", "proxy.example:3128"} {
		sp, g := specGateway(t)
		g.SetDiscoveryProxy(addr)
		_, err := run(context.Background(), sp)
		if err == nil || !strings.Contains(err.Error(), "no address on loopback") {
			t.Errorf("%s: %v", addr, err)
		}
		if len(g.Requests()) != 0 {
			t.Errorf("%s: a run request was sent", addr)
		}
	}
}

// TestNoTextNamesTheLinksURL pins that what a user is told of the gateway's link names
// the gateway, never the link's URLs, which name no place the user knows: a refusal
// without a message, an answer the session refuses, and a reload that fails.
func TestNoTextNamesTheLinksURL(t *testing.T) {
	sp, g := specGateway(t)
	g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
		a := linktest.RunAnswer(req)
		a["run_id"] = "0191f2a4-3c5e-7b8d-9e0f-000000000000"
		return linktest.Reply{Status: 200, Body: a}
	})
	_, err := run(context.Background(), sp)
	if err == nil || strings.Contains(err.Error(), "localhost") || !strings.Contains(err.Error(), "the run answer at the gateway") {
		t.Errorf("an answer for another run: %v", err)
	}

	var mu sync.Mutex
	var reports []string
	sp, g = specGateway(t)
	sleeps(&sp, 2*time.Second)
	sp.Report = func(l string) { mu.Lock(); reports = append(reports, l); mu.Unlock() }
	g.SetRunDigest("sha256=" + strings.Repeat("1", 64))
	g.OnBatch(func([]map[string]any) linktest.Reply {
		g.SetRunDigest("sha256=" + strings.Repeat("2", 64))
		return linktest.Reply{Status: 200}
	})
	g.OnReload(func(string) linktest.Reply { return linktest.Reply{Status: 200, Body: []byte("not json")} })
	if _, err := run(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	found := false
	for _, l := range reports {
		if strings.Contains(l, "localhost") {
			t.Errorf("reported %q", l)
		}
		found = found || strings.HasPrefix(l, "the reload failed: the reload at the gateway: ")
	}
	if !found {
		t.Errorf("no failed reload in %q", reports)
	}
}
