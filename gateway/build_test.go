package gateway_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/gateway/internal/credential"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/sealed"
	"github.com/qoryai/forager/server"
)

// buildRunDoc is the run configuration of a run that builds its image, when build is
// true: registry_build, the build-only credential, and registry, which may pull, on
// one host and path of localhost. Without build, registry alone.
func buildRunDoc(build bool) string {
	d := `{"version":1,"security_policy":{"version":1,"egress":{"mode":"enforce","allow":["localhost"]}},"credentials":[`
	if build {
		d += `{"name":"registry_build","build_only":true,"apply":[{"hosts":["localhost"],"scheme":"basic","username":"build","paths":["/registry/token"]}]},`
	}
	return d + `{"name":"registry","apply":[{"hosts":["localhost"],"scheme":"basic","username":"pull","paths":["/registry/token","/v2/*"]}]}]}`
}

// credentialNames are the names of credential hosts, in order.
func credentialNames(hosts []server.LinkCredentialHosts) []string {
	var out []string
	for _, c := range hosts {
		out = append(out, c.Name)
	}
	return out
}

// switchedNames are the names of the credential hosts of a switch's answer, body.
func switchedNames(body []byte) []string {
	var a server.LinkSwitchImageAnswer
	json.Unmarshal(body, &a)
	return credentialNames(a.CredentialHosts)
}

// The values of the build run's credentials, and the Authorization each sets.
const (
	buildSecret = "fake-build-value"
	pullSecret  = "fake-pull-value"
)

var (
	buildAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte("build:"+buildSecret))
	pullAuth  = "Basic " + base64.StdEncoding.EncodeToString([]byte("pull:"+pullSecret))
)

// builtRef is the image the build made, under the machine's allowed prefix.
const builtRef = "registry.example/build/app@sha256:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"

// buildImages are the run request's images: the default with nested Docker, and the
// prefix the built image is under.
var buildImages = &server.LinkImages{Default: "base", Allow: []string{"registry.example/build/"},
	Definitions: []server.LinkImage{{Name: "base", Ref: "registry.example/base@sha256:b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0", Runtime: "sysbox-runc", Docker: true}}}

// buildRun is one walled run of buildRunDoc(build) behind a separate gateway.
type buildRun struct {
	p   *remotePush
	e   *edgeRun
	key string
	id  string
}

func newBuildRun(t *testing.T, build bool) *buildRun {
	t.Helper()
	return newBuildRunWith(t, build, nil)
}

// newBuildRunWith is newBuildRun with prepare, when set, called on the control and the
// gateway's Config before the gateway starts.
func newBuildRunWith(t *testing.T, build bool, prepare func(*control, *gateway.Config)) *buildRun {
	t.Helper()
	return newBuildRunIn(t, build, prepare, buildImages)
}

// newBuildRunIn is newBuildRunWith with images as the run request's images.
func newBuildRunIn(t *testing.T, build bool, prepare func(*control, *gateway.Config), images *server.LinkImages) *buildRun {
	t.Helper()
	p := newRemotePushWith(t, buildRunDoc(build), prepare)
	p.r.c.mu.Lock()
	p.r.c.secrets = map[string]string{"registry_build": buildSecret, "registry": pullSecret}
	p.r.c.mu.Unlock()
	runID := event.NewRunID()
	key := runKeyFor(t, runID, nil)
	e := p.r.open(t, key, server.LinkRunRequest{Wall: true, Images: images})
	return &buildRun{p: p, e: e, key: key, id: runID}
}

// join sends a join request with body.
func (b *buildRun) join(t *testing.T, body string) answer {
	t.Helper()
	return b.p.r.do(t, b.key, http.MethodPost, "/qory-link/run-configuration/"+b.id+"/sessions", []byte(body))
}

// buildJoin and agentJoin are the bodies of a build join and of an agent's join.
const (
	buildJoin      = `{"version":1,"passes":[],"model_key":false,"build":true}`
	otherBuildJoin = `{"version":1,"passes":["HOME"],"model_key":false,"build":true}`
	agentJoin      = `{"version":1,"passes":[],"model_key":true}`
)

// switchTo sends a switch_image request to ref.
func (b *buildRun) switchTo(t *testing.T, ref string) answer {
	t.Helper()
	return b.p.r.do(t, b.key, http.MethodPost, "/qory-link/run-configuration/"+b.id+"/image", []byte(`{"version":1,"ref":"`+ref+`"}`))
}

// buildSteps are the build join's step events: its step_started of kind build_join,
// step n, and its step_exited.
func buildSteps(runID string, n int) []map[string]any {
	return []map[string]any{
		ev(runID, event.StepStarted, map[string]any{"step": n, "name": "build the image", "kind": event.StepBuildJoin}),
		ev(runID, event.StepExited, map[string]any{"step": n, "state": "succeeded", "exit_code": 0, "duration_ms": 5}),
	}
}

// built joins the build session and posts its step: the build join is over.
func (b *buildRun) built(t *testing.T) {
	t.Helper()
	if a := b.join(t, buildJoin); a.status != http.StatusOK || string(a.body) != `{"version":1,"build":true}` {
		t.Fatalf("the build join: %d %s", a.status, a.body)
	}
	if a := b.e.post(t, buildSteps(b.id, 1)...); a.status != http.StatusAccepted {
		t.Fatalf("the build join's step: %d %s", a.status, a.body)
	}
}

// switched switches the run to builtRef, and posts the session's policy_applied of the
// members the switch put in force.
func (b *buildRun) switched(t *testing.T) {
	t.Helper()
	if a := b.switchTo(t, builtRef); a.status != http.StatusOK {
		t.Fatalf("the switch: %d %s", a.status, a.body)
	}
	if a := b.e.post(t, applied(b.id, appliedOf(t, b.e.reload(t).body))); a.status != http.StatusAccepted {
		t.Fatalf("the policy_applied after the switch: %d %s", a.status, a.body)
	}
}

// token gets /registry/token through the run's proxy with c, and returns whether the
// connection was one used before.
func (b *buildRun) token(t *testing.T, c *http.Client) bool {
	t.Helper()
	reused := false
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}
	req, _ := http.NewRequest(http.MethodGet, "https://localhost:"+b.p.port+"/registry/token", nil)
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("the token request: %v", err)
	}
	// Read to its end, so the connection is idle at once for the next request.
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return reused
}

// TestABuildJoinThenASwitch pins one run that builds its image behind a separate
// gateway. In the build phase, an agent's join is 409 join_in_build_phase and the build
// join is 200 with build and no session number; the same build join again gets the
// same 200, and another build join is 409 build_join_used, and a switch before the
// build join's step exited is 409 switch_not_ready. The proxy sets registry_build on
// /registry/token only while the build join is open: a request before it gets
// registry, the build join's start and end each close the connection opened before,
// and a request after its end gets registry. After the step exited, a tag is 403
// image_not_pinned and a reference under no allowed prefix 403 image_not_allowed; the
// switch to the built reference is 200 with that reference under the default's
// runtime and no Docker and credential hosts without registry_build, and the next
// request gets registry. The record keeps
// image-switch.json. The same switch again is the same 200; another reference is 409
// image_switched; a build join is 409 build_join_after_switch; the agent's join is
// session 1. A reload answer has the switched image.
func TestABuildJoinThenASwitch(t *testing.T) {
	b := newBuildRun(t, true)
	if got := gateway.Tokens(b.p.r.g, b.id); !reflect.DeepEqual(got, map[string]string{"registry": pullSecret}) {
		t.Fatalf("before the build join the proxy sets %v", got)
	}
	// A request before the build join, as from a setup container, gets registry.
	relayed := b.p.client(t, b.e, link.RelayLine(b.key))
	relayed.Transport.(*http.Transport).DisableKeepAlives = false
	b.token(t, relayed)
	if got := b.p.requests(); len(got) != 1 || got[0] != "GET /registry/token "+pullAuth {
		t.Errorf("before the build join the origin got %q; want registry's value", got)
	}
	refused(t, "an agent's join in the build phase", b.join(t, agentJoin), http.StatusConflict, "join_in_build_phase", "gateway",
		"Join the build session first, then switch the image: the run builds its image, and the gateway takes no other join until the switch.")
	a := b.join(t, buildJoin)
	if a.status != http.StatusOK {
		t.Fatalf("the build join: %d %s", a.status, a.body)
	}
	validDocument(t, "link-join-answer.schema.json", a.body)
	if string(a.body) != `{"version":1,"build":true}` {
		t.Errorf("the build join's answer %s", a.body)
	}
	if got := b.join(t, buildJoin); got.status != http.StatusOK || string(got.body) != `{"version":1,"build":true}` {
		t.Errorf("the build join sent again: %d %s", got.status, got.body)
	}
	if got := b.join(t, otherBuildJoin); got.status != http.StatusConflict || got.refusal()["error"] != "build_join_used" {
		t.Errorf("a second build join: %d %s", got.status, got.body)
	}
	if got := b.switchTo(t, builtRef); got.status != http.StatusConflict || got.refusal()["error"] != "switch_not_ready" {
		t.Errorf("a switch while the build join is open: %d %s", got.status, got.body)
	}
	if got := gateway.Tokens(b.p.r.g, b.id); !reflect.DeepEqual(got, map[string]string{"registry_build": buildSecret, "registry": pullSecret}) {
		t.Fatalf("during the build join the proxy sets %v", got)
	}
	// The build join's start closed the connection that carried registry.
	if b.token(t, relayed) {
		t.Error("the token request in the build join went on the connection opened before it")
	}
	if !b.token(t, relayed) {
		t.Fatal("the second token request opened a new connection; the test needs one kept")
	}
	if got := b.p.requests(); len(got) != 2 || got[0] != "GET /registry/token "+buildAuth || got[1] != got[0] {
		t.Errorf("during the build join the origin got %q; want registry_build's value", got)
	}
	steps := buildSteps(b.id, 1)
	if got := b.e.post(t, steps[0]); got.status != http.StatusAccepted {
		t.Fatalf("the build join's step_started: %d %s", got.status, got.body)
	}
	if got := b.switchTo(t, builtRef); got.status != http.StatusConflict || got.refusal()["error"] != "switch_not_ready" {
		t.Errorf("a switch before the build join's step exited: %d %s", got.status, got.body)
	}
	if got := b.e.post(t, steps[1]); got.status != http.StatusAccepted {
		t.Fatalf("the build join's step_exited: %d %s", got.status, got.body)
	}
	// The build join's end takes registry_build out, before the switch, and closes the
	// connection that carried it.
	if got := gateway.Tokens(b.p.r.g, b.id); !reflect.DeepEqual(got, map[string]string{"registry": pullSecret}) {
		t.Errorf("after the build join the proxy sets %v", got)
	}
	if b.token(t, relayed) {
		t.Error("the token request after the build join went on the connection that carried registry_build")
	}
	if got := b.p.requests(); len(got) != 1 || got[0] != "GET /registry/token "+pullAuth {
		t.Errorf("after the build join the origin got %q; want registry's value", got)
	}
	for ref, code := range map[string]string{"registry.example/build/app:latest": "image_not_pinned", strings.Replace(builtRef, "registry.example/build/", "elsewhere.example/", 1): "image_not_allowed"} {
		if got := b.switchTo(t, ref); got.status != http.StatusForbidden || got.refusal()["error"] != code {
			t.Errorf("a switch to %s: %d %s; want 403 %s", ref, got.status, got.body, code)
		}
	}
	sw := b.switchTo(t, builtRef)
	if sw.status != http.StatusOK {
		t.Fatalf("the switch: %d %s", sw.status, sw.body)
	}
	// The digest changes, so the session reloads and writes the policy_applied that
	// the egress after the switch waits for.
	if before, after := a.header.Get(server.HeaderRunConfiguration), sw.header.Get(server.HeaderRunConfiguration); before == "" || after == "" || before == after {
		t.Errorf("the run configuration digest: %q before the switch, %q after it", before, after)
	}
	validDocument(t, "link-switch-image-answer.schema.json", sw.body)
	// The run answer's credential_hosts list registry_build; the switch's lists
	// registry alone, the session's from then on.
	if names := credentialNames(b.e.a.CredentialHosts); !slices.Equal(names, []string{"registry_build", "registry"}) {
		t.Errorf("the run answer's credential hosts %q", names)
	}
	want := `{"version":1,"image":{"ref":"` + builtRef + `","runtime":"sysbox-runc","reference":true},` +
		`"credential_hosts":[{"name":"registry","hosts":["localhost"],"placeholders":[],"auth":{"scheme":"basic","username":"pull"}}]}`
	if string(sw.body) != want {
		t.Errorf("the switch's answer %s, want %s", sw.body, want)
	}
	if got := gateway.Tokens(b.p.r.g, b.id); !reflect.DeepEqual(got, map[string]string{"registry": pullSecret}) {
		t.Errorf("after the switch the proxy sets %v", got)
	}
	b.token(t, relayed)
	if got := b.p.requests(); len(got) != 1 || got[0] != "GET /registry/token "+pullAuth {
		t.Errorf("after the switch the origin got %q; want registry's value", got)
	}
	kept, err := os.ReadFile(filepath.Join(b.p.cfg.Dir, "runs", b.id, "image-switch.json"))
	if err != nil || string(kept) != `{"version":1,"ref":"`+builtRef+`","build_over":true}`+"\n" {
		t.Errorf("image-switch.json: %s, %v", kept, err)
	}
	reload := b.e.reload(t)
	var doc server.LinkReloadAnswer
	if err := json.Unmarshal(reload.body, &doc); err != nil || doc.Image == nil || doc.Image.Ref != builtRef || strings.Contains(string(doc.Applied), "registry_build") {
		t.Errorf("the reload answer after the switch: %s", reload.body)
	}
	if got := b.e.post(t, applied(b.id, doc.Applied)); got.status != http.StatusAccepted {
		t.Fatalf("the policy_applied after the switch: %d %s", got.status, got.body)
	}
	if got := b.switchTo(t, builtRef); got.status != http.StatusOK || string(got.body) != want {
		t.Errorf("the same switch again: %d %s", got.status, got.body)
	}
	if got := b.switchTo(t, strings.Replace(builtRef, "a1a1", "c3c3", 1)); got.status != http.StatusConflict || got.refusal()["error"] != "image_switched" {
		t.Errorf("a switch to another reference: %d %s", got.status, got.body)
	}
	if got := b.join(t, buildJoin); got.status != http.StatusConflict || got.refusal()["error"] != "build_join_after_switch" {
		t.Errorf("a build join after the switch: %d %s", got.status, got.body)
	}
	if got := b.join(t, agentJoin); got.status != http.StatusOK || !strings.Contains(string(got.body), `"session":1`) {
		t.Fatalf("the agent's join: %d %s", got.status, got.body)
	}
	if got := b.switchTo(t, strings.Replace(builtRef, "a1a1", "c3c3", 1)); got.status != http.StatusConflict || got.refusal()["error"] != "image_switched" {
		t.Errorf("a switch to another reference after the agent joined: %d %s", got.status, got.body)
	}
	if got := b.e.post(t, sessionStarted(b.id, 1), sessionExited(b.id, 1), exited(b.id)); got.status != http.StatusAccepted {
		t.Fatalf("the agent's session: %d %s", got.status, got.body)
	}
}

// TestAReopenAfterTheSwitch pins a restart of the separate gateway after the switch: the
// reopened run's secrets request is for registry alone, the proxy sets registry alone,
// the reload answer has the switched image, the same switch again is the same 200, with
// registry alone in its credential hosts, and another reference is 409 image_switched, a build join is 409
// build_join_after_switch, and the agent's join is session 1.
func TestAReopenAfterTheSwitch(t *testing.T) {
	b := newBuildRun(t, true)
	b.built(t)
	b.switched(t)
	asked := len(b.p.r.c.requests(t))
	after := b.p.r.restart(t, b.p.cfg)
	b.p.r, b.e.r = after, after
	if got := b.e.post(t, heartbeat(b.id)); got.status != http.StatusAccepted {
		t.Fatalf("the first batch after the restart: %d %s", got.status, got.body)
	}
	reqs := b.p.r.c.requests(t)
	if len(reqs) == asked {
		t.Error("the reopen sent no secrets request")
	}
	for _, r := range reqs[asked:] {
		if len(r.Credentials) != 1 || r.Credentials[0] != "registry" {
			t.Errorf("the reopen's secrets request for %q, want registry alone", r.Credentials)
		}
	}
	if got := gateway.Tokens(b.p.r.g, b.id); !reflect.DeepEqual(got, map[string]string{"registry": pullSecret}) {
		t.Errorf("after the reopen the proxy sets %v", got)
	}
	if _, err := b.p.client(t, b.e, link.StackLine(b.key)).Get("http://other.example.net/"); err == nil {
		t.Error("the stack proxy answered after the reopen of a run with a build join")
	}
	var doc server.LinkReloadAnswer
	if err := json.Unmarshal(b.e.reload(t).body, &doc); err != nil || doc.Image == nil || doc.Image.Ref != builtRef || doc.Image.Docker || !doc.Image.Reference {
		t.Errorf("the reload answer after the reopen: %+v, %v", doc.Image, err)
	}
	if got := b.switchTo(t, builtRef); got.status != http.StatusOK || !strings.Contains(string(got.body), builtRef) || !slices.Equal(switchedNames(got.body), []string{"registry"}) {
		t.Errorf("the same switch after the reopen: %d %s", got.status, got.body)
	}
	if got := b.switchTo(t, strings.Replace(builtRef, "a1a1", "c3c3", 1)); got.status != http.StatusConflict || got.refusal()["error"] != "image_switched" {
		t.Errorf("another switch after the reopen: %d %s", got.status, got.body)
	}
	if got := b.join(t, buildJoin); got.status != http.StatusConflict || got.refusal()["error"] != "build_join_after_switch" {
		t.Errorf("a build join after the reopen: %d %s", got.status, got.body)
	}
	if got := b.join(t, agentJoin); got.status != http.StatusOK || !strings.Contains(string(got.body), `"session":1`) {
		t.Fatalf("the agent's join after the reopen: %d %s", got.status, got.body)
	}
	if got := b.e.post(t, sessionStarted(b.id, 1), sessionExited(b.id, 1), exited(b.id)); got.status != http.StatusAccepted {
		t.Fatalf("the agent's session: %d %s", got.status, got.body)
	}
}

// startBuildImages are the run request's images of a building run that opens in the
// machine's build image: the default, base, under runc with no Docker, and the start
// image, build, under sysbox-runc with nested Docker.
var startBuildImages = &server.LinkImages{Default: "base", Start: "build", Allow: []string{"registry.example/build/"},
	Definitions: []server.LinkImage{
		{Name: "base", Ref: "registry.example/base@sha256:b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0", Runtime: "runc"},
		{Name: "build", Ref: "registry.example/build@sha256:c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1", Runtime: "sysbox-runc", Docker: true},
	}}

// TestABuildingRunOpensInTheStartImage pins images.start behind a separate gateway: the
// run answer has the start image, build, and the relay the default's reference;
// request.json keeps start, so after a restart the reload answer still has build; the
// switch then gives the built reference under the default's runtime, runc, with no
// Docker. A start that names no definition is 403 image_unknown from the gateway; one
// written as a reference, or without definitions, is 400 invalid_request.
func TestABuildingRunOpensInTheStartImage(t *testing.T) {
	b := newBuildRunIn(t, true, nil, startBuildImages)
	start, base := startBuildImages.Definitions[1], startBuildImages.Definitions[0]
	if b.e.a.Image == nil || *b.e.a.Image != start || b.e.a.RelayImage != base.Ref {
		t.Fatalf("the run answer's image %+v, relay %q; want build, relay from base", b.e.a.Image, b.e.a.RelayImage)
	}
	after := b.p.r.restart(t, b.p.cfg)
	b.p.r, b.e.r = after, after
	if got := b.e.post(t, heartbeat(b.id)); got.status != http.StatusAccepted {
		t.Fatalf("the first batch after the restart: %d %s", got.status, got.body)
	}
	var doc server.LinkReloadAnswer
	if err := json.Unmarshal(b.e.reload(t).body, &doc); err != nil || doc.Image == nil || *doc.Image != start {
		t.Fatalf("the reload answer after the reopen: %+v, %v; want build", doc.Image, err)
	}
	b.built(t)
	sw := b.switchTo(t, builtRef)
	var ans server.LinkSwitchImageAnswer
	if err := json.Unmarshal(sw.body, &ans); sw.status != http.StatusOK || err != nil ||
		ans.Image != (server.LinkImage{Ref: builtRef, Runtime: "runc", Reference: true}) {
		t.Errorf("the switch: %d %s; want the built reference under runc with no Docker", sw.status, sw.body)
	}

	images := *startBuildImages
	images.Start = "nobody-defined"
	a := b.p.r.tryOpen(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{Wall: true, Images: &images})
	if a.status != http.StatusForbidden || a.refusal()["error"] != "image_unknown" || a.refusal()["from"] != "gateway" ||
		!slices.Equal(anyStrings(a.refusal()["names"]), []string{"nobody-defined"}) {
		t.Errorf("a start that names no definition: %d %s", a.status, a.body)
	}
	// The schema refuses a start written as a reference, and one without definitions.
	images.Start = builtRef
	if a := b.p.r.tryOpen(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{Wall: true, Images: &images}); a.status != http.StatusBadRequest || a.refusal()["error"] != "invalid_request" {
		t.Errorf("a start written as a reference: %d %s", a.status, a.body)
	}
	images.Start, images.Definitions = "build", nil
	if a := b.p.r.tryOpen(t, runKeyFor(t, event.NewRunID(), nil), server.LinkRunRequest{Wall: true, Images: &images}); a.status != http.StatusBadRequest || a.refusal()["error"] != "invalid_request" {
		t.Errorf("a start without definitions: %d %s", a.status, a.body)
	}
}

// TestAReopenWithTheBuildJoinOpen pins a restart while the build join runs: the
// reopened run keeps it, so a second build join is 409 build_join_used, the switch
// waits for its step, and once the step exited the switch is 200.
func TestAReopenWithTheBuildJoinOpen(t *testing.T) {
	b := newBuildRun(t, true)
	if a := b.join(t, buildJoin); a.status != http.StatusOK {
		t.Fatalf("the build join: %d %s", a.status, a.body)
	}
	steps := buildSteps(b.id, 1)
	if a := b.e.post(t, steps[0]); a.status != http.StatusAccepted {
		t.Fatalf("the step_started: %d %s", a.status, a.body)
	}
	after := b.p.r.restart(t, b.p.cfg)
	b.p.r, b.e.r = after, after
	if got := b.join(t, buildJoin); got.status != http.StatusOK || string(got.body) != `{"version":1,"build":true}` {
		t.Errorf("the build join sent again after the reopen: %d %s", got.status, got.body)
	}
	if got := b.join(t, otherBuildJoin); got.status != http.StatusConflict || got.refusal()["error"] != "build_join_used" {
		t.Errorf("another build join after the reopen: %d %s", got.status, got.body)
	}
	if got := b.switchTo(t, builtRef); got.status != http.StatusConflict || got.refusal()["error"] != "switch_not_ready" {
		t.Errorf("a switch with the build join open after the reopen: %d %s", got.status, got.body)
	}
	if a := b.e.post(t, steps[1]); a.status != http.StatusAccepted {
		t.Fatalf("the step_exited: %d %s", a.status, a.body)
	}
	b.switched(t)
	if got := b.join(t, agentJoin); got.status != http.StatusOK || !strings.Contains(string(got.body), `"session":1`) {
		t.Errorf("the agent's join: %d %s", got.status, got.body)
	}
}

// TestARunThatBuildsClosesWithNoSession pins the close rules after a build join and a
// switch with no agent join: the build join is no numbered join, so a run.exited with
// image_missing, failed, exit code -1, and one with no_session are accepted, also after
// a restart. A run.exited while the build join is open is refused, and the run ends
// batch_refused.
func TestARunThatBuildsClosesWithNoSession(t *testing.T) {
	for reason, data := range map[string]map[string]any{
		"image_missing": {"state": "failed", "exit_code": -1, "duration_ms": 5, "reason": "image_missing"},
		"no_session":    {"state": "failed", "exit_code": -1, "duration_ms": 5, "reason": "no_session"},
	} {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s restart %v", reason, restart), func(t *testing.T) {
				b := newBuildRun(t, true)
				b.built(t)
				b.switched(t)
				if restart {
					after := b.p.r.restart(t, b.p.cfg)
					b.p.r, b.e.r = after, after
				}
				if got := b.e.post(t, ev(b.id, event.RunExited, data)); got.status != http.StatusAccepted {
					t.Errorf("a run.exited with %s after the build join: %d %s", reason, got.status, got.body)
				}
			})
		}
	}
	b := newBuildRun(t, true)
	if a := b.join(t, buildJoin); a.status != http.StatusOK {
		t.Fatalf("the build join: %d %s", a.status, a.body)
	}
	if got := b.e.post(t, exited(b.id)); got.status != http.StatusBadRequest {
		t.Errorf("a run.exited while the build join is open: %d %s", got.status, got.body)
	}
	if got := b.e.post(t, heartbeat(b.id)); got.status != http.StatusGone || got.refusal()["error"] != "batch_refused" || got.refusal()["reason"] != "batch_refused" {
		t.Errorf("a heartbeat after the refused run.exited: %d %s; want 410 batch_refused", got.status, got.body)
	}
}

// TestABuildJoinWithNoBuildOnlyCredential pins a run that is not in a build phase: an
// agent's join needs no build join, and a build join, as today's prebuild run sends,
// is 200 with no number; after its step, the gateway takes the agent's join as session
// 1 with no switch. The session is stricter: after a build join it sends no other join
// before the switch.
func TestABuildJoinWithNoBuildOnlyCredential(t *testing.T) {
	b := newBuildRun(t, false)
	b.built(t)
	if got := gateway.Tokens(b.p.r.g, b.id); !reflect.DeepEqual(got, map[string]string{"registry": pullSecret}) {
		t.Errorf("the proxy sets %v", got)
	}
	if got := b.join(t, agentJoin); got.status != http.StatusOK || !strings.Contains(string(got.body), `"session":1`) {
		t.Fatalf("the agent's join: %d %s", got.status, got.body)
	}
	if got := b.join(t, otherBuildJoin); got.status != http.StatusConflict || got.refusal()["error"] != "build_join_used" {
		t.Errorf("a second build join: %d %s", got.status, got.body)
	}
	if got := b.e.post(t, sessionStarted(b.id, 1), sessionExited(b.id, 1), exited(b.id)); got.status != http.StatusAccepted {
		t.Fatalf("the agent's session: %d %s", got.status, got.body)
	}
}

// TestASwitchWithNoControlPlane pins the switch of a run on the local link with no
// control plane, which posts nothing to a server: after its build join's step exited,
// the switch is 200 with the decided image, the built reference under the default's
// runtime, and the agent's join is session 1.
func TestASwitchWithNoControlPlane(t *testing.T) {
	h := start(t, gateway.Config{})
	a := h.open(server.LinkRunRequest{Wall: true, Images: buildImages})
	runURL := server.LocalOrigin + "/v1/run-configuration"
	l := h.linkOf(a.RunID)
	ctx := context.Background()
	if j, err := l.Join(ctx, runURL, a.RunID, server.LinkJoinRequest{Passes: []string{}, Build: true}); err != nil || !j.Build {
		t.Fatalf("the build join: %+v %v", j, err)
	}
	if d := h.post(slices.Concat([]map[string]any{started(a.RunID, nil), applied(a.RunID, a.Applied)}, buildSteps(a.RunID, 1))...); !d.Accepted() {
		t.Fatalf("the build join's step: %+v", d)
	}
	sw, err := l.SwitchImage(ctx, runURL, a.RunID, builtRef)
	if err != nil {
		t.Fatal(err)
	}
	if want := (server.LinkImage{Ref: builtRef, Runtime: "sysbox-runc", Reference: true}); sw.Image != want || sw.CredentialHosts != nil {
		t.Errorf("the switch's answer %+v, want the image %+v and no credential hosts", sw, want)
	}
	reload, err := l.Reload(ctx, runURL, a.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if d := h.post(applied(a.RunID, reload.Applied)); !d.Accepted() {
		t.Fatalf("the policy_applied after the switch: %+v", d)
	}
	if n := h.joined(a.RunID); n != 1 {
		t.Errorf("the agent's join is session %d, want 1", n)
	}
	h.post(sessionStarted(a.RunID, 1), sessionExited(a.RunID, 1), exited(a.RunID))
}

// TestAJoinBeforeTheBuildJoin pins a run whose agent joined first: a build join is 400
// invalid_request, and a switch 409 switch_after_join.
func TestAJoinBeforeTheBuildJoin(t *testing.T) {
	b := newBuildRun(t, false)
	if got := b.join(t, agentJoin); got.status != http.StatusOK || !strings.Contains(string(got.body), `"session":1`) {
		t.Fatalf("the agent's join: %d %s", got.status, got.body)
	}
	refused(t, "a build join after the agent's join", b.join(t, buildJoin), http.StatusBadRequest, "invalid_request", "gateway",
		"Send the build join before any other join: a session joined the run already.")
	if got := b.switchTo(t, builtRef); got.status != http.StatusConflict || got.refusal()["error"] != "switch_after_join" {
		t.Errorf("a switch after the agent's join: %d %s", got.status, got.body)
	}
}

// TestASwitchWrittenBeforeAStop pins a gateway that stopped after it wrote
// image-switch.json and before it put the switch in force: the reopened run is in the
// switched image without registry_build, the same switch gets 200 with registry alone
// in its credential hosts, and the session's policy_applied of the reload's members is
// accepted.
func TestASwitchWrittenBeforeAStop(t *testing.T) {
	b := newBuildRun(t, true)
	b.built(t)
	kept := `{"version":1,"ref":"` + builtRef + `","build_over":true}` + "\n"
	if err := os.WriteFile(filepath.Join(b.p.cfg.Dir, "runs", b.id, "image-switch.json"), []byte(kept), 0o600); err != nil {
		t.Fatal(err)
	}
	after := b.p.r.restart(t, b.p.cfg)
	b.p.r, b.e.r = after, after
	if got := b.e.post(t, heartbeat(b.id)); got.status != http.StatusAccepted {
		t.Fatalf("the first batch after the restart: %d %s", got.status, got.body)
	}
	if got := gateway.Tokens(b.p.r.g, b.id); !reflect.DeepEqual(got, map[string]string{"registry": pullSecret}) {
		t.Errorf("after the reopen the proxy sets %v", got)
	}
	if got := b.switchTo(t, builtRef); got.status != http.StatusOK || !strings.Contains(string(got.body), builtRef) || !slices.Equal(switchedNames(got.body), []string{"registry"}) {
		t.Errorf("the same switch after the reopen: %d %s", got.status, got.body)
	}
	reload := b.e.reload(t)
	if strings.Contains(string(appliedOf(t, reload.body)), "registry_build") {
		t.Errorf("the reload after the reopen lists registry_build: %s", reload.body)
	}
	if got := b.e.post(t, applied(b.id, appliedOf(t, reload.body))); got.status != http.StatusAccepted {
		t.Fatalf("the policy_applied after the reopen: %d %s", got.status, got.body)
	}
	if got := b.join(t, agentJoin); got.status != http.StatusOK || !strings.Contains(string(got.body), `"session":1`) {
		t.Errorf("the agent's join: %d %s", got.status, got.body)
	}
}

// TestTheBuildJoinGetsNoModelKey pins the model key around a build join in a run whose
// default model provider credential is model: from the build join's 200 a request with
// model's placeholder reaches the provider with no key, also after a restart, and once
// the build join's step exited it gets model again.
func TestTheBuildJoinGetsNoModelKey(t *testing.T) {
	o := startOpenAIRemote(t)
	if a := o.r.do(t, o.key, http.MethodPost, "/qory-link/run-configuration/"+o.runID()+"/sessions", []byte(buildJoin)); a.status != http.StatusOK {
		t.Fatalf("the build join: %d %s", a.status, a.body)
	}
	steps := buildSteps(o.runID(), 1)
	o.posted(t, steps[0])
	if _, calls := o.send(t); strings.Join(calls, ",") != "" {
		t.Errorf("during the build join the provider got %q; want no key", calls)
	}
	o.r = o.r.restart(t, o.cfg)
	o.e.r = o.r
	o.posted(t, heartbeat(o.runID()))
	if _, calls := o.send(t); strings.Join(calls, ",") != "" {
		t.Errorf("during the build join after the restart the provider got %q; want no key", calls)
	}
	o.posted(t, steps[1])
	if _, calls := o.send(t); strings.Join(calls, ",") != "model" {
		t.Errorf("after the build join the provider got %q; want model", calls)
	}
}

// widerBuildDoc is buildRunDoc(true) with api.example also allowed: a change of the run
// configuration that changes no credential, which a run takes. The node's policy
// allows localhost alone, so the policy in force stays the same.
func widerBuildDoc() string {
	return strings.Replace(buildRunDoc(true), `"allow":["localhost"]`, `"allow":["localhost","api.example"]`, 1)
}

// TestAReloadAfterARestartKeepsTheBuildOnlyCredentialOut pins a run that switched, then
// restarted, then took a live reload of another run configuration: the session's
// reload has the new run configuration, no registry_build and the switched image; the proxy sets registry alone, a token
// request gets registry's value, and the same switch again lists registry alone in its
// credential hosts.
func TestAReloadAfterARestartKeepsTheBuildOnlyCredentialOut(t *testing.T) {
	b := newBuildRun(t, true)
	b.built(t)
	b.switched(t)
	after := b.p.r.restart(t, b.p.cfg)
	b.p.r, b.e.r = after, after
	first := b.e.post(t, heartbeat(b.id)).header.Get(server.HeaderRunConfiguration)
	b.p.r.c.serveDocument(widerBuildDoc(), 'b')
	b.p.r.c.liveDigest.Store(true)
	eventually(t, "the reload", func() bool {
		a := b.e.post(t, heartbeat(b.id))
		return a.status == http.StatusAccepted && a.header.Get(server.HeaderRunConfiguration) != first
	})
	var doc server.LinkReloadAnswer
	if err := json.Unmarshal(b.e.reload(t).body, &doc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc.Applied), "sha256="+strings.Repeat("b", 64)) || strings.Contains(string(doc.Applied), "registry_build") || doc.Image == nil || doc.Image.Ref != builtRef {
		t.Errorf("the reload answer after the restart: image %+v, applied %s", doc.Image, doc.Applied)
	}
	if got := b.e.post(t, applied(b.id, doc.Applied)); got.status != http.StatusAccepted {
		t.Fatalf("the policy_applied of the reload: %d %s", got.status, got.body)
	}
	if got := gateway.Tokens(b.p.r.g, b.id); !reflect.DeepEqual(got, map[string]string{"registry": pullSecret}) {
		t.Errorf("after the reload the proxy sets %v", got)
	}
	b.token(t, b.p.client(t, b.e, link.RelayLine(b.key)))
	if got := b.p.requests(); len(got) != 1 || got[0] != "GET /registry/token "+pullAuth {
		t.Errorf("after the reload the origin got %q; want registry's value", got)
	}
	if got := b.switchTo(t, builtRef); got.status != http.StatusOK || !slices.Equal(switchedNames(got.body), []string{"registry"}) {
		t.Errorf("the same switch after the reload: %d %s", got.status, got.body)
	}
}

// TestAReopenWithANumberedJoinLeavesTheBuildOnlyCredentialOut pins a reopen of a run
// that had a numbered join and no switch, under a run configuration that now lists a
// build-only credential: the proxy never sets registry_build, and the run is in no
// build phase, so the agent's next join is session 2.
func TestAReopenWithANumberedJoinLeavesTheBuildOnlyCredentialOut(t *testing.T) {
	b := newBuildRun(t, false)
	if got := b.join(t, agentJoin); got.status != http.StatusOK || !strings.Contains(string(got.body), `"session":1`) {
		t.Fatalf("the agent's join: %d %s", got.status, got.body)
	}
	if got := b.e.post(t, sessionStarted(b.id, 1), sessionExited(b.id, 1)); got.status != http.StatusAccepted {
		t.Fatalf("the agent's session: %d %s", got.status, got.body)
	}
	b.p.r.c.serveDocument(buildRunDoc(true), 'b')
	after := b.p.r.restart(t, b.p.cfg)
	b.p.r, b.e.r = after, after
	if got := b.e.post(t, heartbeat(b.id)); got.status != http.StatusAccepted {
		t.Fatalf("the first batch after the restart: %d %s", got.status, got.body)
	}
	if got := gateway.Tokens(b.p.r.g, b.id); !reflect.DeepEqual(got, map[string]string{"registry": pullSecret}) {
		t.Errorf("after the reopen the proxy sets %v", got)
	}
	if got := b.join(t, agentJoin); got.status != http.StatusOK || !strings.Contains(string(got.body), `"session":2`) {
		t.Errorf("the agent's next join: %d %s", got.status, got.body)
	}
}

// TestRenewalsAndReloadsAfterTheSwitchLeaveTheBuildOnlyCredentialOut pins a control
// plane that seals every value with an expires_at an hour on, and seals a fresh value of
// registry_build whenever it is asked for one. After the switch, the renewal asks for
// registry alone; after it, and again after a live reload of another run
// configuration, the proxy sets registry alone and a token request gets registry's
// value.
func TestRenewalsAndReloadsAfterTheSwitchLeaveTheBuildOnlyCredentialOut(t *testing.T) {
	clock := &stepClock{now: time.Now().UTC().Truncate(time.Second)}
	begun := clock.Now()
	b := newBuildRunWith(t, true, func(c *control, cfg *gateway.Config) {
		gateway.SetRenewClock(cfg, clock)
		var calls atomic.Int32
		c.secretsAnswer = func(req server.SecretsRequest, _ string) (int, []byte) {
			n := calls.Add(1)
			s := sealed.Sealing{AccessKeyID: testKey, PublicKey: c.accessKey.PublicKey(), RunID: req.RunID, RunConfiguration: req.RunConfiguration,
				Credentials: req.Credentials, Exp: sealed.Expiry(time.Now())}
			for _, name := range req.Credentials {
				v := sealed.NewValue(name, []byte(map[string]string{"registry_build": buildSecret, "registry": pullSecret}[name]))
				v.ExpiresAt = begun.Add(time.Duration(n) * time.Hour)
				s.Values = append(s.Values, v)
			}
			out, err := sealed.Seal(s, c.signer)
			if err != nil {
				panic(err)
			}
			return http.StatusOK, out
		}
	})
	b.built(t)
	b.switched(t)
	c := b.p.r.c
	asked := len(c.requests(t))
	clock.advance(time.Hour - credential.RenewBefore)
	eventually(t, "the renewal after the switch", func() bool { return len(c.requests(t)) > asked })
	if got := c.requests(t)[asked:]; len(got) != 1 || !slices.Equal(got[0].Credentials, []string{"registry"}) {
		t.Errorf("the secrets requests after the switch %+v; want one for registry alone", got)
	}
	relayed := b.p.client(t, b.e, link.RelayLine(b.key))
	check := func(when string) {
		t.Helper()
		if got := gateway.Tokens(b.p.r.g, b.id); !reflect.DeepEqual(got, map[string]string{"registry": pullSecret}) {
			t.Errorf("%s the proxy sets %v", when, got)
		}
		b.p.requests()
		b.token(t, relayed)
		if got := b.p.requests(); len(got) != 1 || got[0] != "GET /registry/token "+pullAuth {
			t.Errorf("%s the origin got %q; want registry's value", when, got)
		}
	}
	check("after the renewal")
	first := b.e.post(t, heartbeat(b.id)).header.Get(server.HeaderRunConfiguration)
	c.serveDocument(widerBuildDoc(), 'b')
	c.liveDigest.Store(true)
	eventually(t, "the reload", func() bool {
		a := b.e.post(t, heartbeat(b.id))
		return a.status == http.StatusAccepted && a.header.Get(server.HeaderRunConfiguration) != first
	})
	var doc server.LinkReloadAnswer
	if err := json.Unmarshal(b.e.reload(t).body, &doc); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(doc.Applied), "registry_build") {
		t.Errorf("the reload answer lists registry_build: %s", doc.Applied)
	}
	if got := b.e.post(t, applied(b.id, doc.Applied)); got.status != http.StatusAccepted {
		t.Fatalf("the policy_applied of the reload: %d %s", got.status, got.body)
	}
	check("after the reload")
	for _, r := range c.requests(t)[asked:] {
		if slices.Contains(r.Credentials, "registry_build") {
			t.Errorf("a secrets request after the switch asks for %q", r.Credentials)
		}
	}
}

// TestTheRecordFollowsTheHostsTheBuildJoinTerminates pins a build-only credential with a
// host no other credential claims, build.example: the open's members list the hosts the
// proxy terminates then, localhost alone. The build join's start makes the proxy
// terminate build.example too, and the reload answer's members say so, which the
// session's policy_applied of them must match; its end takes build.example out again,
// and the members after it list localhost alone. A token request after it is numbered
// after the session's policy_applied of those members.
func TestTheRecordFollowsTheHostsTheBuildJoinTerminates(t *testing.T) {
	doc := strings.Replace(buildRunDoc(true), `"hosts":["localhost"],"scheme":"basic","username":"build"`, `"hosts":["localhost","build.example"],"scheme":"basic","username":"build"`, 1)
	doc = strings.Replace(doc, `"allow":["localhost"]`, `"allow":["localhost","build.example"]`, 1)
	b := newBuildRunWith(t, true, func(c *control, cfg *gateway.Config) {
		c.serveDocument(doc, 'a')
		cfg.Policy.Egress.Allow = []string{"localhost", "build.example"}
	})
	terminated := func(applied json.RawMessage) []any {
		var a struct {
			Terminated []any `json:"terminated"`
		}
		json.Unmarshal(applied, &a)
		return a.Terminated
	}
	if got := terminated(b.e.a.Applied); !reflect.DeepEqual(got, []any{"localhost"}) {
		t.Fatalf("the open's members terminate %v, want localhost alone", got)
	}
	if a := b.join(t, buildJoin); a.status != http.StatusOK {
		t.Fatalf("the build join: %d %s", a.status, a.body)
	}
	during := appliedOf(t, b.e.reload(t).body)
	if got := terminated(during); !reflect.DeepEqual(got, []any{"localhost", "build.example"}) {
		t.Errorf("during the build join the members terminate %v", got)
	}
	steps := buildSteps(b.id, 1)
	if got := b.e.post(t, applied(b.id, during), steps[0]); got.status != http.StatusAccepted {
		t.Fatalf("the policy_applied during the build join: %d %s", got.status, got.body)
	}
	if got := b.e.post(t, steps[1]); got.status != http.StatusAccepted {
		t.Fatalf("the build join's step_exited: %d %s", got.status, got.body)
	}
	after := appliedOf(t, b.e.reload(t).body)
	if got := terminated(after); !reflect.DeepEqual(got, []any{"localhost"}) {
		t.Errorf("after the build join the members terminate %v, want localhost alone", got)
	}
	if got := b.e.post(t, applied(b.id, after)); got.status != http.StatusAccepted {
		t.Errorf("the policy_applied after the build join: %d %s", got.status, got.body)
	}
	b.token(t, b.p.client(t, b.e, link.RelayLine(b.key)))
	eventually(t, "the token request's run.egress and its end", func() bool {
		rec := b.p.r.record(b.id)
		return len(rec) > 0 && rec[len(rec)-1].Type == event.RunEgressEnded
	})
	rec := b.p.r.record(b.id)
	var kinds []string
	for _, l := range rec {
		if l.Type == event.PolicyApplied || l.Type == event.StepExited {
			kinds = append(kinds, l.Type)
		}
	}
	if want := []string{event.PolicyApplied, event.PolicyApplied, event.StepExited, event.PolicyApplied}; !slices.Equal(kinds, want) {
		t.Errorf("the record has %v, want %v", kinds, want)
	}
}

// TestABuildStepThatEndedBeforeItsJoinOpensNoWindow pins a build join whose step the
// gateway accepted as exited before the build join, as when the session's build join
// times out before its request is answered: the build join's 200 leaves registry_build
// out, so the window never opens, and the switch is taken. After the switch a token
// request that asks for push scope gets registry's value: the proxy picks the
// credential by host, method and path, and the query changes nothing.
func TestABuildStepThatEndedBeforeItsJoinOpensNoWindow(t *testing.T) {
	b := newBuildRun(t, true)
	if got := b.e.post(t, buildSteps(b.id, 1)...); got.status != http.StatusAccepted {
		t.Fatalf("the build join's step: %d %s", got.status, got.body)
	}
	if a := b.join(t, buildJoin); a.status != http.StatusOK {
		t.Fatalf("the build join: %d %s", a.status, a.body)
	}
	if got := gateway.Tokens(b.p.r.g, b.id); !reflect.DeepEqual(got, map[string]string{"registry": pullSecret}) {
		t.Errorf("after a build join whose step ended the proxy sets %v", got)
	}
	b.switched(t)
	c := b.p.client(t, b.e, link.RelayLine(b.key))
	resp, err := c.Get("https://localhost:" + b.p.port + "/registry/token?service=registry.example&scope=repository:build/app:push,pull")
	if err != nil {
		t.Fatalf("the push-scope token request: %v", err)
	}
	resp.Body.Close()
	if got := b.p.requests(); len(got) != 1 || got[0] != "GET /registry/token "+pullAuth {
		t.Errorf("a push-scope token request after the switch reached the origin as %q; want registry's value", got)
	}
}
