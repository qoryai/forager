package session_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/internal/linktest"
	"github.com/qoryai/forager/link"
	refusals "github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// The tests of this file pin the build join (SessionSpec.Build) and
// (*session.Run).SwitchImage: one build session with no number, then one switch of the
// run's image to the image the build made.

// built is the reference of the image a build made, under the machine's allowed
// prefix.
const built = "registry.example/agents/built@sha256:c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"

// buildSpec is a build join of sp: no runtime, and a shell that runs script.
func buildSpec(sp runSpec, script string, args ...string) session.SessionSpec {
	b := sp.SessionSpec
	b.Build, b.Runtime, b.RuntimeInstall = true, nil, nil
	b.Command, b.Args = installedShell, append([]string{"-c", script}, args...)
	return b
}

// openBuild opens a run of sp behind a pulling wall, in the machine's image "base", and
// joins its build session, which prints "built". The run's image is not switched yet.
func openBuild(t *testing.T, sp runSpec) (*session.Run, *pullingWall, *session.Result) {
	t.Helper()
	w := &pullingWall{}
	sp.Wall, sp.Image, sp.Images, sp.ImagesAllow = w, "base", images, []string{"registry.example/agents/"}
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(context.Background(), session.Outcome{State: event.StateSucceeded}) })
	res, err := r.Join(ctx, buildSpec(sp, "echo built"))
	if err != nil {
		t.Fatal(err)
	}
	return r, w, res
}

// TestABuildJoinHasNoNumber pins a build join, the switch and the agent's join after
// it: the build join is one step of kind build_join with the build session's output
// as its log and no session event; the join request has build and no model key; the
// switch starts the wall again in the switched image; FetchImage fetches it; and the
// agent's join is session 1, in that image. On one machine and behind a separate
// gateway.
func TestABuildJoinHasNoNumber(t *testing.T) {
	defer session.SetManifestCheck(func(context.Context, string) error { return nil })()
	for _, separate := range []bool{false, true} {
		name := "one machine"
		if separate {
			name = "separate gateway"
		}
		t.Run(name, func(t *testing.T) { buildJoinHasNoNumber(t, separate) })
	}
}

func buildJoinHasNoNumber(t *testing.T, separate bool) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	if separate {
		g = startRemote(t)
		g.SetInterval(30)
		sp.Gateway = session.RemoteGateway{RunKey: g.RunKey(t, event.NewRunID()), TLS: server.RemoteTLS{CAFile: g.CAFile()}}
	}
	r, w, res := openBuild(t, sp)
	if res.Session != 0 || res.ExitCode != 0 || res.State != event.StateSucceeded || res.SessionDir != filepath.Join(r.Dir(), session.SessionsDir, session.BuildDir) {
		t.Errorf("the build join's result %+v", res)
	}
	if b, err := os.ReadFile(filepath.Join(res.SessionDir, "output.log")); err != nil || string(b) != "built\n" {
		t.Errorf("the build join's output.log: %q %v", b, err)
	}
	ctx := context.Background()
	img, err := r.SwitchImage(ctx, built)
	if err != nil {
		t.Fatal(err)
	}
	if want := (session.Image{Ref: built}); img != want || r.Image() != want {
		t.Errorf("the switch returned %+v, the run's image is %+v, want %+v", img, r.Image(), want)
	}
	want := wall.Request{RunID: r.ID(), Image: built, Pull: true}
	if w.req != want || w.closed != 1 {
		t.Errorf("the wall was prepared for %+v and closed %d times, want %+v once", w.req, w.closed, want)
	}
	if err := r.FetchImage(ctx); err != nil {
		t.Fatal(err)
	}
	if len(w.pulls) != 1 || w.pulls[0] != want {
		t.Errorf("the pulls %+v, want one of %+v", w.pulls, want)
	}
	agent, err := r.Join(ctx, sp.SessionSpec)
	if err != nil {
		t.Fatal(err)
	}
	if agent.Session != 1 {
		t.Errorf("the agent's join is session %d, want 1", agent.Session)
	}
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	steps := []string{"step 1 build_join build join", "log <nil> 1 built", "step 1 succeeded 0",
		"step 2 image " + built, "step 2 succeeded -1", "step 3 join join session 1", "step 3 succeeded -1", "session 1 started",
		"step 4 wall start the wall", "step 4 succeeded -1", "session 1 exited", "run exited"}
	if got := stepOrder(events(t, agent)); !slices.Equal(got, steps) {
		t.Errorf("the steps:\n%q\nwant\n%q", got, steps)
	}
	joins := g.Joins()
	if len(joins) != 2 || !joins[0].Request.Build || joins[0].Request.ModelKey || joins[1].Request.Build || !joins[1].Request.ModelKey {
		t.Errorf("the join requests %+v", joins)
	}
	if s := g.Switches(); len(s) != 1 || s[0].Ref != built {
		t.Errorf("the switches %+v", s)
	}
}

// TestTheBuildSessionGetsNoSessionVariables pins the build session's environment:
// QORY_RUN_ID, and neither QORY_SESSION nor QORY_RUN_API, in a run with a run API.
func TestTheBuildSessionGetsNoSessionVariables(t *testing.T) {
	sp, g := specGateway(t)
	hasRunAPI(g)
	out := filepath.Join(t.TempDir(), "env")
	sp.Wall, sp.Image = &openWall{}, "example.com/agent:1"
	r, err := session.Open(context.Background(), opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(context.Background(), session.Outcome{State: event.StateSucceeded})
	script := `echo "id=${` + session.EnvRunID + `:-} session=${` + session.EnvSession + `:-} api=${` + session.EnvRunAPI + `:-}" > "$0"`
	if _, err := r.Join(context.Background(), buildSpec(sp, script, out)); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(b), "id="+r.ID()+" session= api=\n"; got != want {
		t.Errorf("the build session's variables %q, want %q", got, want)
	}
}

// TestNothingRunsBeforeTheSwitch pins what a run with a build join refuses before its
// switch, writing nothing: an agent's join, a step, the setup, the image's fetch and a
// second build join; and the switch's own refusals: one with no build join, one while
// the build session runs, and one to another reference after the switch.
func TestNothingRunsBeforeTheSwitch(t *testing.T) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	w := &pullingWall{}
	sp.Wall, sp.Image, sp.Images, sp.ImagesAllow = w, "base", images, []string{"registry.example/agents/"}
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	if _, err := r.SwitchImage(ctx, built); err == nil || !strings.HasPrefix(err.Error(), "Join the build session first") {
		t.Errorf("a switch with no build join: %v", err)
	}
	// The build session waits for a file, while the switch is tried.
	marker := filepath.Join(t.TempDir(), "go")
	done := make(chan error, 1)
	go func() {
		_, err := r.Join(ctx, buildSpec(sp, `while [ ! -e "$0" ]; do sleep 0.05; done`, marker))
		done <- err
	}()
	waitFor(t, func() bool { return len(g.Joins()) == 1 })
	if _, err := r.SwitchImage(ctx, built); err == nil || !strings.HasPrefix(err.Error(), "Switch the image after the run's other call returns") {
		t.Errorf("a switch while the build session runs: %v", err)
	}
	os.WriteFile(marker, nil, 0o600)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	const before = "Call SwitchImage before"
	if _, err := r.Join(ctx, sp.SessionSpec); err == nil || !strings.HasPrefix(err.Error(), before) {
		t.Errorf("an agent's join before the switch: %v", err)
	}
	if _, err := r.RunStep(ctx, session.StepSpec{Name: "step", Command: []string{"true"}}); err == nil || !strings.HasPrefix(err.Error(), before) {
		t.Errorf("a step before the switch: %v", err)
	}
	if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands[:1]}); err == nil || !strings.HasPrefix(err.Error(), before) {
		t.Errorf("the setup before the switch: %v", err)
	}
	if err := r.FetchImage(ctx); err == nil || !strings.HasPrefix(err.Error(), before) {
		t.Errorf("the image's fetch before the switch: %v", err)
	}
	if _, err := r.Join(ctx, buildSpec(sp, "true")); err == nil || !strings.HasPrefix(err.Error(), "Open a new run to build again") {
		t.Errorf("a second build join: %v", err)
	}
	if len(g.Joins()) != 1 {
		t.Errorf("the gateway got %d join requests, want the build join's alone", len(g.Joins()))
	}
	first, err := r.SwitchImage(ctx, built)
	if err != nil {
		t.Fatal(err)
	}
	again, err := r.SwitchImage(ctx, built)
	if err != nil || again != first || w.closed != 1 {
		t.Errorf("the same switch again: %+v %v, the wall closed %d times, want %+v and once", again, err, w.closed, first)
	}
	other := strings.Replace(built, "c3c3", "d4d4", 1)
	if _, err := r.SwitchImage(ctx, other); err == nil || !strings.HasPrefix(err.Error(), "Open a new run to switch to another image") {
		t.Errorf("a switch to another reference: %v", err)
	}
	if s := g.Switches(); len(s) != 2 {
		t.Errorf("the gateway got the switches %+v, want the same reference twice", s)
	}
	if steps := stepOrder(events(t, &session.Result{Dir: r.Dir()})); len(steps) != 2 {
		t.Errorf("the steps %q, want the build join's alone", steps)
	}
}

// TestABuildJoinRefusesWhatWritesAnotherStep pins the build join's own refusals, which
// write nothing: a runtime, setup commands, After, and a build join after an agent's
// join.
func TestABuildJoinRefusesWhatWritesAnotherStep(t *testing.T) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	sp.Wall, sp.Image = &afterWall{}, "example.com/agent:1"
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	withRuntime := buildSpec(sp, "true")
	withRuntime.Runtime = sp.Runtime
	withSetup := buildSpec(sp, "true")
	withSetup.Setup = twoCommands[:1]
	withAfter := buildSpec(sp, "true")
	withAfter.After = []string{"true"}
	for _, c := range []struct {
		spec session.SessionSpec
		want string
	}{
		{withRuntime, "Leave SessionSpec.Runtime nil for the build join"},
		{withSetup, "Leave SessionSpec.Setup and SessionSpec.After empty"},
		{withAfter, "Leave SessionSpec.Setup and SessionSpec.After empty"},
	} {
		if _, err := r.Join(ctx, c.spec); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%v, want %q", err, c.want)
		}
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Join(ctx, buildSpec(sp, "true")); err == nil || !strings.HasPrefix(err.Error(), "Send the build join before any other join") {
		t.Errorf("a build join after the agent's: %v", err)
	}
	if len(g.Joins()) != 1 {
		t.Errorf("the gateway got %d join requests, want the agent's alone", len(g.Joins()))
	}
}

// TestAReadRunSharesNoPlaceWithTheBuild pins workspace_shared_with_build: after a build
// join with a workspace, a writable mount and a read-only mount, a join with a
// read-only workspace that is the build's workspace, lies inside its writable mount or
// contains it is refused, with its dev.qory.session.exited, and so is one with a mount,
// read-only or writable, that is or lies inside a place of the build's; one in the
// build's read-only mount joins.
func TestAReadRunSharesNoPlaceWithTheBuild(t *testing.T) {
	defer session.SetManifestCheck(func(context.Context, string) error { return nil })()
	sp, _ := specGateway(t, "FAKE_EXIT=0")
	top := t.TempDir()
	work, out, ro, elsewhere := filepath.Join(top, "work"), filepath.Join(top, "out", "image"), filepath.Join(top, "cache"), filepath.Join(top, "elsewhere")
	for _, d := range []string{work, filepath.Join(out, "sub"), ro, elsewhere} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	w := &pullingWall{}
	sp.Wall, sp.Image, sp.Images, sp.ImagesAllow = w, "base", images, []string{"registry.example/agents/"}
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	b := buildSpec(sp, "true")
	b.Dir, b.Mounts = work, []wall.Mount{{Path: out}, {Path: ro, ReadOnly: true}}
	if _, err := r.Join(ctx, b); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SwitchImage(ctx, built); err != nil {
		t.Fatal(err)
	}
	if err := r.FetchImage(ctx); err != nil {
		t.Fatal(err)
	}
	read := sp.SessionSpec
	read.WorkspaceReadOnly = true
	for _, dir := range []string{work, filepath.Join(out, "sub"), filepath.Dir(out)} {
		read.Dir = dir
		_, err := r.Join(ctx, read)
		ref := refusalOf(t, refusals.WorkspaceSharedWithBuild, err)
		if ref != nil && !strings.HasPrefix(ref.Detail, "Give the read-only session a workspace and mounts apart from the build join's places") {
			t.Errorf("%s: the refusal's text %q", dir, ref.Detail)
		}
	}
	// A mount of the read-only session's, of either mode, gets the same check.
	read.Dir = elsewhere
	for _, m := range []wall.Mount{{Path: work, ReadOnly: true}, {Path: filepath.Join(out, "sub")}} {
		read.Mounts = []wall.Mount{m}
		_, err := r.Join(ctx, read)
		if ref := refusalOf(t, refusals.WorkspaceSharedWithBuild, err); ref != nil && !strings.Contains(ref.Detail, "the mount") {
			t.Errorf("%s: the refusal's text %q", m.Path, ref.Detail)
		}
	}
	read.Dir, read.Mounts = ro, nil
	if res, err := r.Join(ctx, read); err != nil || res.Session != 6 {
		t.Errorf("a read-only workspace in the build's read-only mount: %+v %v, want session 6", res, err)
	}
	var reasons []string
	for _, e := range ofType(events(t, &session.Result{Dir: r.Dir()}), event.SessionExited) {
		reason, _ := data(e)["reason"].(string)
		reasons = append(reasons, reason)
	}
	shared := refusals.WorkspaceSharedWithBuild
	if want := []string{shared, shared, shared, shared, shared, ""}; !slices.Equal(reasons, want) {
		t.Errorf("the sessions exited with %q, want %q", reasons, want)
	}
}

// TestTheSwitchReloadsThePolicy pins the reload after the switch: the switch's answer
// has another run-configuration digest, and SwitchImage fetches the run's configuration
// and writes its dev.qory.run.policy_applied before it returns, even when the reload
// is slow. So the image's fetch and the agent's join right after it see the members
// without the build-only credential. A reload that fails is an error of the switch,
// joins wait for it, and the same switch again loads it.
func TestTheSwitchReloadsThePolicy(t *testing.T) {
	defer session.SetManifestCheck(func(context.Context, string) error { return nil })()
	sp, g := specGateway(t, "FAKE_EXIT=0")
	g.SetRunDigest("sha256:" + strings.Repeat("a", 64))
	applied := func(creds ...string) map[string]any {
		var list []any
		for _, c := range creds {
			host := "registry.example"
			if c == "registry_build" {
				host = "build.registry.example"
			}
			list = append(list, map[string]any{"name": c, "hosts": []string{host}, "scheme": "basic"})
		}
		return map[string]any{"mode": "enforce", "allow": []string{"registry.example", "build.registry.example"}, "source": "config", "digest": strings.Repeat("c", 64), "credentials": list,
			"terminated": []string{"registry.example", "build.registry.example"}}
	}
	g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
		a := linktest.RunAnswer(req)
		a["applied"] = applied("registry_build", "registry")
		return linktest.Reply{Status: http.StatusOK, Body: a}
	})
	g.OnSwitch(func(s linktest.Switch) linktest.Reply {
		g.SetRunDigest("sha256:" + strings.Repeat("b", 64))
		return linktest.Reply{Status: http.StatusOK, Body: map[string]any{"version": 1, "image": map[string]any{"ref": s.Ref, "reference": true}}}
	})
	var mu sync.Mutex
	reloads := 0
	g.OnReload(func(string) linktest.Reply {
		mu.Lock()
		reloads++
		first := reloads == 1
		mu.Unlock()
		if first {
			return linktest.Reply{Status: http.StatusServiceUnavailable}
		}
		time.Sleep(300 * time.Millisecond)
		return linktest.Reply{Status: http.StatusOK, Body: map[string]any{"version": 1, "applied": applied("registry")}}
	})
	r, _, _ := openBuild(t, sp)
	ctx := context.Background()
	policies := func() []map[string]any {
		return ofType(events(t, &session.Result{Dir: r.Dir()}), event.PolicyApplied)
	}
	before := len(policies())
	if _, err := r.SwitchImage(ctx, built); err == nil || !strings.HasPrefix(err.Error(), "Call SwitchImage again with the same reference: the run's policy after the switch did not load") {
		t.Fatalf("a switch whose reload failed: %v", err)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err == nil || !strings.HasPrefix(err.Error(), "Call SwitchImage again with") {
		t.Errorf("a join before the switch's policy loaded: %v", err)
	}
	if _, err := r.SwitchImage(ctx, built); err != nil {
		t.Fatal(err)
	}
	if got := policies(); len(got) != before+1 || strings.Contains(fmt.Sprint(data(got[len(got)-1])), "registry_build") {
		t.Fatalf("after the switch returned, the policies %v", got)
	}
	if err := r.FetchImage(ctx); err != nil {
		t.Fatal(err)
	}
	res, err := r.Join(ctx, sp.SessionSpec)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ofType(events(t, res), event.PolicyApplied)[before:] {
		if strings.Contains(fmt.Sprint(data(e)), "registry_build") {
			t.Errorf("a policy_applied after the switch lists the build-only credential: %v", data(e))
		}
	}
	if creds := session.RealmUseHosts(r); !slices.Equal(creds, []string{"registry.example"}) {
		t.Errorf("the realm check holds %q", creds)
	}
}

// TestTheSwitchReplacesTheCredentialHosts pins the run's credential hosts after the
// switch: the switch's answer replaces the run answer's, so the build-only credential's
// hosts, which differ from registry's here, no longer reach the pull of the switched
// image; an answer with no credential hosts leaves the run none.
func TestTheSwitchReplacesTheCredentialHosts(t *testing.T) {
	for _, after := range [][]string{{"auth.registry.example"}, nil} {
		sp, g := specGateway(t, "FAKE_EXIT=0")
		g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
			a := linktest.RunAnswer(req)
			a["certificate_authority"] = authority
			a["credential_hosts"] = []any{
				map[string]any{"name": "registry_build", "hosts": []string{"build.registry.example"}, "placeholders": []string{}},
				map[string]any{"name": "registry", "hosts": []string{"auth.registry.example"}, "placeholders": []string{}},
			}
			return linktest.Reply{Status: http.StatusOK, Body: a}
		})
		g.OnSwitch(func(s linktest.Switch) linktest.Reply {
			a := map[string]any{"version": 1, "image": map[string]any{"ref": s.Ref, "reference": true}}
			if after != nil {
				a["credential_hosts"] = []any{map[string]any{"name": "registry", "hosts": after, "placeholders": []string{}}}
			}
			return linktest.Reply{Status: http.StatusOK, Body: a}
		})
		// A runtime with no model keys: the run's credentials are the registry's.
		sp.Runtime, sp.RuntimeInstall = nil, nil
		sp.EngineProxy = &session.EngineProxy{Addr: freeLoopback(t), Password: enginePassword}
		r, w, _ := openBuild(t, sp)
		ctx := context.Background()
		if _, err := r.SwitchImage(ctx, built); err != nil {
			t.Fatal(err)
		}
		if err := r.FetchImage(ctx); err != nil {
			t.Fatal(err)
		}
		if len(w.hosts) != 1 || !slices.Equal(w.hosts[0], after) {
			t.Errorf("the switch's answer has the hosts %q: the pull got the hosts %q", after, w.hosts)
		}
	}
}

// TestASwitchThatTheGatewayRefusesChangesNothing pins a switch the gateway refuses,
// image_not_pinned: the refusal with its code, the run's image and wall as they were,
// and an agent's join still refused until a switch succeeds.
func TestASwitchThatTheGatewayRefusesChangesNothing(t *testing.T) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	g.OnSwitch(func(linktest.Switch) linktest.Reply {
		return linktest.Reply{Status: http.StatusForbidden, Body: map[string]any{"error": "image_not_pinned", "from": "gateway", "message": "Pin the image by its digest."}}
	})
	r, w, _ := openBuild(t, sp)
	ctx := context.Background()
	opening := r.Image()
	var ref *session.Refusal
	if _, err := r.SwitchImage(ctx, "registry.example/agents/built:1"); !errors.As(err, &ref) || ref.Code != "image_not_pinned" {
		t.Fatalf("the switch: %v, want image_not_pinned", err)
	}
	if r.Image() != opening || w.closed != 0 {
		t.Errorf("the run's image %+v, the wall closed %d times, want %+v and none", r.Image(), w.closed, opening)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err == nil || !strings.HasPrefix(err.Error(), "Call SwitchImage before") {
		t.Errorf("an agent's join after a refused switch: %v", err)
	}
}

// TestARealGatewayTakesABuildJoinAndASwitch pins the build join and the switch through a
// real gateway on the local link: the run opens in its StartImage, the gateway takes
// the build join, ends it at its step's step_exited, takes the switch to an image
// under the default's runtime, and numbers the agent's join 1; its record has
// the build_join step, no session event of the build join, and the policy_applied of
// the switch's reload.
func TestARealGatewayTakesABuildJoinAndASwitch(t *testing.T) {
	defer session.SetManifestCheck(func(context.Context, string) error { return nil })()
	c := newControl(t)
	c.serve(`{"version":1,"egress":{"mode":"enforce","allow":["a.example"]}}`)
	w := &pullingWall{}
	sp := spec(t, "FAKE_EXIT=0")
	// The run opens in the build image, with-docker, and the default, base, gives the
	// switched image its runtime: none.
	sp.Wall, sp.Image, sp.StartImage, sp.Images, sp.ImagesAllow = w, "base", "with-docker", images, []string{"registry.example/agents/"}
	rg := startGateway(t, &sp, gateway.Config{Server: c.server(), Heartbeat: time.Second})
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	if r.Image() != images[1] {
		t.Errorf("the run opened in %+v, want with-docker", r.Image())
	}
	if _, err := r.Join(ctx, buildSpec(sp, "echo built")); err != nil {
		t.Fatal(err)
	}
	img, err := r.SwitchImage(ctx, built)
	if err != nil {
		t.Fatal(err)
	}
	if want := (session.Image{Ref: built}); img != want {
		t.Errorf("the switched image %+v, want %+v", img, want)
	}
	if again, err := r.SwitchImage(ctx, built); err != nil || again != img {
		t.Errorf("the same switch again: %+v %v", again, err)
	}
	if err := r.FetchImage(ctx); err != nil {
		t.Fatal(err)
	}
	res, err := r.Join(ctx, sp.SessionSpec)
	if err != nil {
		t.Fatal(err)
	}
	if res.Session != 1 {
		t.Errorf("the agent's join is session %d, want 1", res.Session)
	}
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	if d := rg.close(t); d != (gateway.Delivery{}) {
		t.Errorf("delivery %+v", d)
	}
	numbered := record(t, res)
	steps := stepOrder(numbered)
	if len(steps) < 3 || steps[0] != "step 1 build_join build join" || steps[1] != "log <nil> 1 built" || steps[2] != "step 1 succeeded 0" {
		t.Errorf("the gateway's record begins with %q", steps)
	}
	var sessions []any
	for _, e := range slices.Concat(ofType(numbered, event.SessionStarted), ofType(numbered, event.SessionExited)) {
		sessions = append(sessions, data(e)["session"])
	}
	if !slices.Equal(sessions, []any{float64(1), float64(1)}) {
		t.Errorf("the session events of sessions %v, want 1 alone", sessions)
	}
	if got := ofType(numbered, event.PolicyApplied); len(got) != 3 {
		t.Errorf("the gateway numbered %d policy_applied, want the open's, the switch's and the agent's", len(got))
	}
}

// TestARealGatewaySwitchesUnderADockerPrefix pins the switch to an image under an entry
// of OpenSpec.ImagePrefixes with a runtime and Docker, through a real gateway: the run
// request carries the entry, the switched image has its runtime and Docker, and the
// wall fetches and starts the switched image with both.
func TestARealGatewaySwitchesUnderADockerPrefix(t *testing.T) {
	defer session.SetManifestCheck(func(context.Context, string) error { return nil })()
	c := newControl(t)
	c.serve(`{"version":1,"egress":{"mode":"enforce","allow":["a.example"]}}`)
	w := &pullingWall{}
	sp := spec(t, "FAKE_EXIT=0")
	prefixes := []session.ImagePrefix{{Prefix: "registry.example/agents/", Runtime: "sysbox-runc", Docker: true}}
	sp.Wall, sp.Image, sp.StartImage, sp.Images, sp.ImagePrefixes = w, "base", "with-docker", images, prefixes
	rg := startGateway(t, &sp, gateway.Config{Server: c.server(), Heartbeat: time.Second})
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Join(ctx, buildSpec(sp, "echo built")); err != nil {
		t.Fatal(err)
	}
	img, err := r.SwitchImage(ctx, built)
	if want := (session.Image{Ref: built, Runtime: "sysbox-runc", Docker: true}); err != nil || img != want {
		t.Fatalf("the switched image %+v, %v; want %+v", img, err, want)
	}
	if err := r.FetchImage(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	rg.close(t)
	want := wall.Request{Image: built, Runtime: "sysbox-runc", Docker: true, Pull: true}
	if n := len(w.pulls); n == 0 || w.pulls[n-1].Image != want.Image || w.pulls[n-1].Runtime != want.Runtime || !w.pulls[n-1].Docker || !w.pulls[n-1].Pull {
		t.Errorf("the wall fetched %+v, want the switched image with %+v", w.pulls, want)
	}
	if w.req.Image != want.Image || w.req.Runtime != want.Runtime || !w.req.Docker || !w.req.Pull {
		t.Errorf("the wall was asked for %+v, want %+v", w.req, want)
	}
}

// TestTheBuildSessionWritesNoRuntimeEvent pins that what a process of the build session
// sends over the session's socket, a hook's record and a setup step's, writes no event:
// the build join's record has its step, its log and nothing of a session.
func TestTheBuildSessionWritesNoRuntimeEvent(t *testing.T) {
	sp, _ := specGateway(t)
	sp.Wall, sp.Image = &openWall{}, "example.com/agent:1"
	r, err := session.Open(context.Background(), opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	b := buildSpec(sp, "")
	b.Command, b.Args = os.Args[0], nil
	b.Env = append(b.Env, "FAKE_SOCKET_RECORDS="+strings.Join([]string{
		`{"source": "hook", "record": {"hook_event_name": "SessionStart", "session_id": "forged", "source": "startup"}}`,
		`{"source": "setup", "record": {"event": "started", "name": "forged"}}`,
	}, "\n"))
	if _, err := r.Join(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	r.Close(context.Background(), session.Outcome{State: event.StateSucceeded})
	for _, e := range events(t, &session.Result{Dir: r.Dir()}) {
		typ, _ := e["type"].(string)
		if _, ok := data(e)["session"]; ok || strings.HasPrefix(typ, "dev.qory.runtime.") || strings.HasPrefix(typ, "dev.qory.session.") {
			t.Errorf("the build session wrote %s %v", typ, data(e))
		}
	}
}

// TestABuildJoinThatFailsHasNoSessionEvent pins the build join's ends other than
// success: a 403 and a 409 of the gateway's to its join request, each with its line in
// the step's log, a check of its places that fails
// after the 200, a build that exits 3, and a run the gateway closes during the build.
// Each ends the build_join step alone, writes no session event, and leaves the run with
// no numbered join: a close as failed with no reason is no_session.
func TestABuildJoinThatFailsHasNoSessionEvent(t *testing.T) {
	for _, c := range []struct {
		name        string
		prepare     func(t *testing.T, sp *runSpec, g *linktest.Fake, b *session.SessionSpec)
		code        string // the refusal's code, when Join fails
		state, last string // the step's end, and the step's last line, when it has one
		exit        float64
	}{
		{name: "the gateway's 403", code: "placeholder_conflict", state: "failed", exit: -1,
			last: "the gateway: placeholder_conflict (status 403)",
			prepare: func(_ *testing.T, _ *runSpec, g *linktest.Fake, _ *session.SessionSpec) {
				g.OnJoin(func(linktest.Join) linktest.Reply {
					return linktest.Reply{Status: http.StatusForbidden, Body: linktest.Refusal("placeholder_conflict", "gateway")}
				})
			}},
		{name: "the gateway's 409", code: "build_join_used", state: "failed", exit: -1,
			last: "build_join_used",
			prepare: func(_ *testing.T, _ *runSpec, g *linktest.Fake, _ *session.SessionSpec) {
				g.OnJoin(func(linktest.Join) linktest.Reply {
					return linktest.Reply{Status: http.StatusConflict, Body: linktest.Refusal("build_join_used", "gateway")}
				})
			}},
		{name: "a check of its places", code: refusals.MountModeConflict, state: "failed", exit: -1,
			last: "the workspace",
			prepare: func(_ *testing.T, _ *runSpec, _ *linktest.Fake, b *session.SessionSpec) {
				b.Mounts = []wall.Mount{{Path: b.Dir, ReadOnly: true}}
			}},
		{name: "a build that exits 3", state: "failed", exit: 3, last: "building",
			prepare: func(_ *testing.T, _ *runSpec, _ *linktest.Fake, b *session.SessionSpec) {
				b.Args = []string{"-c", "echo building; exit 3"}
			}},
		{name: "a run closed during the build", state: "cancelled", exit: -1,
			prepare: func(t *testing.T, _ *runSpec, g *linktest.Fake, b *session.SessionSpec) {
				marker := filepath.Join(t.TempDir(), "started")
				b.Args = []string{"-c", `touch "$0"; exec sleep 30`, marker}
				g.SetInterval(1)
				g.OnBatch(func([]map[string]any) linktest.Reply {
					if _, err := os.Stat(marker); err != nil {
						return linktest.Reply{Status: http.StatusOK}
					}
					return *gone("stopped", "cancelled", "no_longer_needed")
				})
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			sp, g := specGateway(t)
			sp.Wall, sp.Image = &openWall{}, "example.com/agent:1"
			b := buildSpec(sp, "true")
			c.prepare(t, &sp, g, &b)
			ctx := context.Background()
			r, err := session.Open(ctx, opened(sp))
			if err != nil {
				t.Fatal(err)
			}
			res, err := r.Join(ctx, b)
			switch {
			case c.code != "":
				refusalOf(t, c.code, err)
			case err != nil:
				t.Fatal(err)
			case res.Session != 0 || res.ExitCode != int(c.exit) || res.State != c.state:
				t.Errorf("the result %+v", res)
			}
			steps := stepOrder(events(t, &session.Result{Dir: r.Dir()}))
			if len(steps) < 2 || steps[0] != "step 1 build_join build join" || steps[len(steps)-1] != "step 1 "+c.state+" "+fmtFloat(c.exit) {
				t.Errorf("the steps %q", steps)
			}
			if c.last != "" && (len(steps) < 3 || !strings.Contains(steps[len(steps)-2], c.last)) {
				t.Errorf("the step's last line is not %q: %q", c.last, steps)
			}
			for _, e := range events(t, &session.Result{Dir: r.Dir()}) {
				if typ := e["type"].(string); strings.HasPrefix(typ, "dev.qory.session.") {
					t.Errorf("the build join wrote %s %v", typ, data(e))
				}
			}
			if c.state == "cancelled" {
				return
			}
			closed, err := r.Close(ctx, session.Outcome{State: event.StateFailed})
			if err != nil || closed.Reason != event.ReasonNoSession {
				t.Errorf("the close: %+v %v, want no_session", closed, err)
			}
		})
	}
}

// fmtFloat is an exit code as stepOrder writes it.
func fmtFloat(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// TestARunWithABuildJoinAloneCloses pins the close of a run whose one join is its build
// join, as qory's prebuild run is: through a real gateway on the local link, a close as
// succeeded is the run's dev.qory.run.exited, succeeded, nothing is undelivered and the
// gateway reports nothing; a close as failed with no reason is no_session.
func TestARunWithABuildJoinAloneCloses(t *testing.T) {
	for _, out := range []session.Outcome{{State: event.StateSucceeded}, {State: event.StateFailed}} {
		t.Run(out.State, func(t *testing.T) {
			sp := spec(t)
			sp.Wall, sp.Image, sp.Images = &openWall{}, "with-docker", images
			rg := startGateway(t, &sp, gateway.Config{Version: "test", Heartbeat: time.Second,
				Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{"api.example"}}}})
			ctx := context.Background()
			r, err := session.Open(ctx, opened(sp))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.Join(ctx, buildSpec(sp, "echo built")); err != nil {
				t.Fatal(err)
			}
			closed, err := r.Close(ctx, out)
			if err != nil {
				t.Fatal(err)
			}
			want := out
			if out.State == event.StateFailed {
				want = session.Outcome{State: event.StateFailed, Reason: event.ReasonNoSession, ExitCode: -1}
			}
			if closed.State != want.State || closed.Reason != want.Reason || closed.ExitCode != want.ExitCode || closed.Undelivered != 0 || closed.RunClosed {
				t.Errorf("closed %+v, want %+v", closed, want)
			}
			if d := rg.close(t); d != (gateway.Delivery{}) {
				t.Errorf("delivery %+v", d)
			}
			rg.mu.Lock()
			reports := rg.reports
			rg.mu.Unlock()
			if len(reports) > 0 {
				t.Errorf("the gateway reported %q", reports)
			}
			exited := ofType(record(t, &session.Result{Dir: r.Dir()}), event.RunExited)
			if len(exited) != 1 || data(exited[0])["state"] != want.State || data(exited[0])["reason"] != nilIfEmpty(want.Reason) {
				t.Errorf("the gateway's run.exited %v", exited)
			}
		})
	}
}

// nilIfEmpty is s, or nil for an empty s: a member an event leaves out.
func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// TestABuildJoinWithNoAnswerEndsTheRun pins a build join the gateway may have taken:
// its request got no answer, so the run takes no other join, build join or switch, and
// sends nothing more to the gateway.
func TestABuildJoinWithNoAnswerEndsTheRun(t *testing.T) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	sp.Wall, sp.Image = &openWall{}, "example.com/agent:1"
	g.OnJoin(func(linktest.Join) linktest.Reply { return linktest.Reply{Drop: true} })
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateFailed})
	if _, err := r.Join(ctx, buildSpec(sp, "true")); err == nil {
		t.Fatal("the build join with no answer joined")
	}
	const want = "Open a new run: the gateway may have taken the build join"
	if _, err := r.Join(ctx, buildSpec(sp, "true")); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("a second build join: %v", err)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("an agent's join: %v", err)
	}
	if _, err := r.SwitchImage(ctx, built); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("a switch: %v", err)
	}
	if len(g.Joins()) != 1 || len(g.Switches()) != 0 {
		t.Errorf("the gateway got %d joins and %d switches, want the build join alone", len(g.Joins()), len(g.Switches()))
	}
}

// TestARunWithNoWallTakesNoBuildJoin pins the build join of a run with no wall, which
// cannot switch its image: refused before its join request.
func TestARunWithNoWallTakesNoBuildJoin(t *testing.T) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	if _, err := r.Join(ctx, buildSpec(sp, "true")); err == nil || !strings.HasPrefix(err.Error(), "Open the run with a wall for the build join") {
		t.Errorf("a build join with no wall: %v", err)
	}
	if len(g.Joins()) != 0 {
		t.Errorf("the gateway got %d join requests, want none", len(g.Joins()))
	}
}

// TestTheEnvironmentCallsTakeTheBuildRules pins AgentEnv and SetupEnv in a run that
// builds: before its build join both take a build join's spec; after it, before the
// switch, they refuse any spec as Join does; after the switch, an agent's spec.
func TestTheEnvironmentCallsTakeTheBuildRules(t *testing.T) {
	defer session.SetManifestCheck(func(context.Context, string) error { return nil })()
	sp, _ := specGateway(t, "FAKE_EXIT=0")
	w := &pullingWall{}
	sp.Wall, sp.Image, sp.Images, sp.ImagesAllow = w, "base", images, []string{"registry.example/agents/"}
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	b := buildSpec(sp, "true")
	if _, err := r.AgentEnv(b); err != nil {
		t.Errorf("AgentEnv of the build join before it: %v", err)
	}
	if _, err := r.Join(ctx, b); err != nil {
		t.Fatal(err)
	}
	for name, call := range map[string]func(session.SessionSpec) ([]string, error){"AgentEnv": r.AgentEnv, "SetupEnv": r.SetupEnv} {
		if _, err := call(sp.SessionSpec); err == nil || !strings.HasPrefix(err.Error(), "Call SwitchImage before "+name) {
			t.Errorf("%s of an agent's spec before the switch: %v", name, err)
		}
		if _, err := call(b); err == nil || !strings.HasPrefix(err.Error(), "Open a new run to build again") {
			t.Errorf("%s of a second build join: %v", name, err)
		}
	}
	if _, err := r.SwitchImage(ctx, built); err != nil {
		t.Fatal(err)
	}
	if _, err := r.AgentEnv(sp.SessionSpec); err != nil {
		t.Errorf("AgentEnv after the switch: %v", err)
	}
}

// unwrapWall is an openWall with an Unwrap, which calls seen, and whose Wrap fails with
// wrapErr when it is set.
type unwrapWall struct {
	openWall
	seen    func()
	wrapErr error
}

func (w *unwrapWall) Prepare(ctx context.Context, req wall.Request) (wall.Enclosure, error) {
	w.openWall.Prepare(ctx, req)
	return w, nil
}

func (w *unwrapWall) Wrap(ctx context.Context, l wall.Launch) (wall.Launch, error) {
	if w.wrapErr != nil {
		return wall.Launch{}, w.wrapErr
	}
	return w.openWall.Wrap(ctx, l)
}

func (w *unwrapWall) Unwrap(context.Context) error {
	if w.seen != nil {
		w.seen()
	}
	return nil
}

// TestTheBuildContainerGoesBeforeItsStepEnds pins the order at the build join's end, on
// every path: the build session's container is removed before the build_join step's
// dev.qory.run.step_exited, at which the gateway sets the default model key again. The
// paths are a build that exits, one its Timeout stops, one whose context is cancelled,
// one its Inactivity stops, and one whose wall fails to wrap its launch.
func TestTheBuildContainerGoesBeforeItsStepEnds(t *testing.T) {
	for _, c := range []struct {
		name   string
		script string
		change func(*session.SessionSpec, *unwrapWall)
		cancel bool
	}{
		{"it exits", "true", nil, false},
		{"its Timeout", "sleep 30", func(b *session.SessionSpec, _ *unwrapWall) { b.Timeout = 300 * time.Millisecond }, false},
		{"its context ends", "sleep 30", nil, true},
		{"its Inactivity", "sleep 30", func(b *session.SessionSpec, _ *unwrapWall) { b.Inactivity = 300 * time.Millisecond }, false},
		{"its wall fails", "true", func(_ *session.SessionSpec, w *unwrapWall) { w.wrapErr = errors.New("the wall broke") }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			sp, _ := specGateway(t, "FAKE_EXIT=0")
			w := &unwrapWall{}
			sp.Wall, sp.Image = w, "example.com/agent:1"
			ctx := context.Background()
			r, err := session.Open(ctx, opened(sp))
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
			exitedAt := -1
			w.seen = func() {
				if exitedAt < 0 {
					exitedAt = len(ofType(events(t, &session.Result{Dir: r.Dir()}), event.StepExited))
				}
			}
			b := buildSpec(sp, c.script)
			if c.change != nil {
				c.change(&b, w)
			}
			joinCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			if c.cancel {
				time.AfterFunc(300*time.Millisecond, cancel)
			}
			r.Join(joinCtx, b)
			if got := len(ofType(events(t, &session.Result{Dir: r.Dir()}), event.StepExited)); got != 1 {
				t.Fatalf("%d step_exited after the build join, want its one", got)
			}
			if exitedAt != 0 {
				t.Errorf("the build's container was removed after %d step_exited, want before its step's", exitedAt)
			}
		})
	}
}

// TestNoSetupContainerRunsBesideTheBuildJoin pins that a setup container never runs while
// the gateway sets the build-only credential: a build join while the setup container
// runs is refused, with nothing sent to the gateway, and goes on once RemoveSetup took
// the container away; a setup while the build session runs is refused.
func TestNoSetupContainerRunsBesideTheBuildJoin(t *testing.T) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	w := &setupWall{}
	sp.Wall, sp.Image = w, "example.com/agent:1"
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands[:1]}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Join(ctx, buildSpec(sp, "true")); err == nil || !strings.HasPrefix(err.Error(), "Call RemoveSetup before the build join") {
		t.Errorf("a build join while the setup container runs: %v", err)
	}
	if n := len(g.Joins()); n != 0 {
		t.Errorf("the gateway got %d join requests, want none", n)
	}
	if err := r.RemoveSetup(ctx); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "go")
	done := make(chan error, 1)
	go func() {
		_, err := r.Join(ctx, buildSpec(sp, `while [ ! -e "$0" ]; do sleep 0.05; done`, marker))
		done <- err
	}()
	waitFor(t, func() bool { return len(g.Joins()) == 1 })
	if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands[:1]}); err == nil || !strings.HasPrefix(err.Error(), "Run the setup before the first join: a session of the run is still running") {
		t.Errorf("a setup while the build session runs: %v", err)
	}
	os.WriteFile(marker, nil, 0o600)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if w.starts != 1 {
		t.Errorf("the setup container started %d times, want once", w.starts)
	}
}

// buildVariables is a run configuration with a name the agent does not get, its AGENT_
// name, a forge token without the prefix, and the run's system and repositories.
const buildVariables = `{"variables":{"SERVER_X":{"value":"server-x"},"AGENT_SERVER_X":{"value":"server-agent-x"},` +
	`"GH_TOKEN":{"value":"a-fake-setup-token"},` +
	`"QORY_RUN_SYSTEM":{"value":"tickets"},"QORY_RUN_REPOSITORIES":{"value":"github.com/example-org/app"}}}`

// buildNames are the names the build variables test reads in an environment.
var buildNames = []string{"SERVER_X", "AGENT_SERVER_X", "RUN_X", "AGENT_RUN_X", "MACHINE_X", "AGENT_MACHINE_X", "DEFAULT_X",
	"QORY_RUN_SYSTEM", "QORY_RUN_REPOSITORIES", "FIXED_X", "SHELL_X"}

// TestTheBuildSessionGetsNoRunVariables pins the build session's variables: none of the
// server's, Variables.Run, Variables.Machine or LaunchDefaults reach it, by any name,
// AGENT_ names and the server's QORY_RUN_SYSTEM and QORY_RUN_REPOSITORIES among them,
// and OnVariables records each as lost to build; LaunchFixed, SessionSpec.Env,
// QORY_RUN_ID and the wall's proxy variable, with no password, still reach it, and
// AgentEnv and SetupEnv return the same for the build join's spec, with no report.
// After the switch, SetupEnv of session 1's spec still reports the forge token's fix
// once, and session 1 gets the agent's variables as in any run.
func TestTheBuildSessionGetsNoRunVariables(t *testing.T) {
	defer session.SetManifestCheck(func(context.Context, string) error { return nil })()
	sp, g := specGateway(t, "FAKE_EXIT=0")
	hasRunAPI(g)
	answerVariables(g, buildVariables)
	w := &pullingWall{}
	sp.Wall, sp.Image, sp.Images, sp.ImagesAllow = w, "base", images, []string{"registry.example/agents/"}
	sp.Variables = session.Variables{Run: []string{"RUN_X=run", "AGENT_RUN_X=agent-run"}, Machine: []string{"MACHINE_X=machine", "AGENT_MACHINE_X=agent-machine"}}
	sp.LaunchDefaults = []string{"DEFAULT_X=default"}
	sp.LaunchFixed = []string{"FIXED_X=fixed"}
	sp.Env = append(sp.Env, "SHELL_X=shell")
	var reported []string
	sp.Report = func(l string) {
		if strings.HasPrefix(l, "Define ") {
			reported = append(reported, l)
		}
	}
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	out := filepath.Join(t.TempDir(), "env")
	b := buildSpec(sp, `env > "$0"`, out)
	var record session.Applied
	b.OnVariables = func(a session.Applied) { record = a }
	agentEnv, err := r.AgentEnv(b)
	if err != nil {
		t.Fatal(err)
	}
	if setupEnv, err := r.SetupEnv(b); err != nil || !slices.Equal(setupEnv, agentEnv) {
		t.Errorf("SetupEnv of the build join's spec: %q, %v; want AgentEnv's %q", setupEnv, err, agentEnv)
	}
	if _, err := r.Join(ctx, b); err != nil {
		t.Fatal(err)
	}
	only := map[string]string{"FIXED_X": "fixed", "SHELL_X": "shell"}
	inBuild := envOf(t, out)
	if got := pick(inBuild, buildNames...); !maps.Equal(got, only) {
		t.Errorf("the build session has %v, want %v", got, only)
	}
	if got := pick(asMap(agentEnv), buildNames...); !maps.Equal(got, map[string]string{"SHELL_X": "shell"}) {
		t.Errorf("AgentEnv of the build join's spec has %v, want SHELL_X alone", got)
	}
	if inBuild[session.EnvRunID] != r.ID() || !strings.HasPrefix(inBuild["HTTP_PROXY"], "http://127.0.0.1:") || strings.Contains(inBuild["HTTP_PROXY"], "@") {
		t.Errorf("the build session has %s=%q and HTTP_PROXY=%q", session.EnvRunID, inBuild[session.EnvRunID], inBuild["HTTP_PROXY"])
	}
	lost := map[string]string{}
	for _, e := range record {
		for _, l := range e.Lost {
			if l.Why == session.WhyBuild {
				lost[e.Name] = l.From
			}
		}
		if e.From != "" && e.From != session.FromFixed && e.From != session.FromShell {
			t.Errorf("OnVariables has %s from %s, want no value of the server, the run, the machine or the defaults", e.Name, e.From)
		}
	}
	if len(reported) != 0 {
		t.Errorf("the build join reported %q, want nothing", reported)
	}
	wantLost := map[string]string{"SERVER_X": session.FromApiary, "AGENT_SERVER_X": session.FromApiary, "GH_TOKEN": session.FromApiary, "QORY_RUN_SYSTEM": session.FromApiary,
		"QORY_RUN_REPOSITORIES": session.FromApiary, "RUN_X": session.FromRun, "AGENT_RUN_X": session.FromRun, "MACHINE_X": session.FromMachine,
		"AGENT_MACHINE_X": session.FromMachine, "DEFAULT_X": session.FromHarness}
	if !maps.Equal(lost, wantLost) {
		t.Errorf("OnVariables has the losses to build %v, want %v", lost, wantLost)
	}
	if _, err := r.SwitchImage(ctx, built); err != nil {
		t.Fatal(err)
	}
	if err := r.FetchImage(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.SetupEnv(sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	define := "Define GH_TOKEN as a credential in the run configuration, not as a variable: the run leaves out the value that the server passes, since denied-variables.json lists it as a forge token."
	if !slices.Equal(reported, []string{define}) {
		t.Errorf("SetupEnv of session 1's spec reported %q, want %q", reported, define)
	}
	agentOut := dumpsEnv(t, &sp)
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	agent := map[string]string{"SERVER_X": "server-agent-x", "RUN_X": "agent-run", "MACHINE_X": "agent-machine", "DEFAULT_X": "default",
		"QORY_RUN_SYSTEM": "tickets", "QORY_RUN_REPOSITORIES": "github.com/example-org/app", "FIXED_X": "fixed", "SHELL_X": "shell"}
	if got := pick(envOf(t, agentOut), buildNames...); !maps.Equal(got, agent) {
		t.Errorf("session 1 has %v, want %v", got, agent)
	}
}

// TestTheRunAPICheckFollowsTheSwitch pins Run.SetRunAPICheck in a run that builds its
// image. The build session reaches the opening wall's forwarder, and its POST to the run
// API gets the 403 run_api_no_session and reaches no check. A check set before the build
// join, between the build join and the switch, after the switch, or beside the switch,
// is in force in the switched wall: session 1's POST gets the check's refusal and
// reaches no proxy. After session 1 joined, the call returns "Call SetRunAPICheck
// before the first numbered Join", also in a run that set no check. A check set before
// the build join is in force after a switch that failed once, when the switched wall's
// relay did not start or the gateway refused the switch, and then succeeded. Run it
// with -race.
func TestTheRunAPICheckFollowsTheSwitch(t *testing.T) {
	defer session.SetManifestCheck(func(context.Context, string) error { return nil })()
	for _, when := range []string{"before the build join", "between the build join and the switch", "after the switch", "beside the switch", "after session 1 joined",
		"before a switch whose wall fails once", "before a switch the gateway refuses once"} {
		t.Run(when, func(t *testing.T) { checkFollowsTheSwitch(t, when) })
	}
}

// failingRelayWall is a launchWall whose relay starts apart from Wrap, and whose start number
// fail, counted from 1, returns an error.
type failingRelayWall struct {
	launchWall
	mu     sync.Mutex
	starts int
	fail   int
}

func (w *failingRelayWall) Prepare(ctx context.Context, req wall.Request) (wall.Enclosure, error) {
	w.launchWall.Prepare(ctx, req)
	return w, nil
}

func (w *failingRelayWall) StartRelay(context.Context, wall.Launch) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.starts++
	if w.starts == w.fail {
		return errors.New("the relay did not start")
	}
	return nil
}

func checkFollowsTheSwitch(t *testing.T, when string) {
	sp, g := specGateway(t)
	hasRunAPI(g)
	sleeps(&sp, 30*time.Second)
	sp.Timeout = 20 * time.Second
	w := &failingRelayWall{launchWall: launchWall{launched: make(chan wall.Launch, 1)}}
	switch when {
	case "before a switch whose wall fails once":
		// The first start is the opening wall's, the second the switched wall's.
		w.fail = 2
	case "before a switch the gateway refuses once":
		var once sync.Once
		g.OnSwitch(func(sw linktest.Switch) linktest.Reply {
			refused := false
			once.Do(func() { refused = true })
			if refused {
				return linktest.Reply{Status: http.StatusForbidden, Body: map[string]any{"error": "image_not_allowed", "from": "gateway", "message": "Use an allowed image."}}
			}
			return linktest.Reply{Status: http.StatusOK, Body: map[string]any{"version": 1, "image": map[string]any{"ref": sw.Ref, "reference": true}}}
		})
	}
	sp.Wall, sp.Image, sp.Images, sp.ImagesAllow = w, "base", images, []string{"registry.example/agents/"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(context.Background(), session.Outcome{State: event.StateCancelled}) })
	var mu sync.Mutex
	var paths []string
	check := func(_ context.Context, req session.RunAPIRequest) (*session.RunAPIRefusal, error) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, req.Path)
		return &session.RunAPIRefusal{Status: http.StatusUnprocessableEntity, Code: "push_checks_failed", Message: "Fix the checks."}, nil
	}
	set := func() {
		t.Helper()
		if err := r.SetRunAPICheck(check); err != nil {
			t.Fatal(err)
		}
	}
	launched := func() wall.Launch {
		t.Helper()
		select {
		case l := <-w.launched:
			return l
		case <-time.After(10 * time.Second):
			t.Fatal("the launch was not wrapped")
			return wall.Launch{}
		}
	}
	target := link.RunAPIURL(r.ID()) + "/artifacts"
	post := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}", target, link.RunAPIHost)
	if strings.HasPrefix(when, "before ") {
		set()
	}
	// The build session runs until done exists: meanwhile its container's request
	// passes the opening wall's forwarder, and its POST to the run API gets the 403.
	done := filepath.Join(t.TempDir(), "done")
	buildDone := make(chan error, 1)
	go func() {
		_, err := r.Join(ctx, buildSpec(sp, `while [ ! -e "$0" ]; do sleep 0.05; done`, done))
		buildDone <- err
	}()
	if l := launched(); l.ProxyPassword != "" {
		t.Error("the build session's launch has a proxy password")
	}
	addr, token := r.WallProxy()
	if out := relayed(t, addr, token, r.RelayPeer(), "GET http://api.example/build HTTP/1.1\r\nHost: api.example\r\n\r\n"); !strings.HasPrefix(out, "HTTP/1.1 200 OK\r\n") {
		t.Errorf("the build session's request got %q", out)
	}
	if out := fromAgent(t, addr, token, "", post); !strings.HasPrefix(out, "HTTP/1.1 403 Forbidden\r\n") || !strings.Contains(out, link.RunAPINoSession) {
		t.Errorf("the build session's POST got %q", out)
	}
	os.WriteFile(done, nil, 0o600)
	if err := <-buildDone; err != nil {
		t.Fatal(err)
	}
	switch when {
	case "between the build join and the switch":
		set()
	case "beside the switch":
		setErr := make(chan error, 1)
		go func() { setErr <- r.SetRunAPICheck(check) }()
		if _, err := r.SwitchImage(ctx, built); err != nil {
			t.Fatal(err)
		}
		if err := <-setErr; err != nil {
			t.Fatal(err)
		}
	}
	switch when {
	case "before a switch whose wall fails once":
		if _, err := r.SwitchImage(ctx, built); err == nil || !strings.HasPrefix(err.Error(), "Call SwitchImage again with the same reference: the wall did not start") {
			t.Fatalf("the switch whose wall failed: %v", err)
		}
	case "before a switch the gateway refuses once":
		var ref *session.Refusal
		if _, err := r.SwitchImage(ctx, built); !errors.As(err, &ref) || ref.Code != "image_not_allowed" {
			t.Fatalf("the refused switch: %v", err)
		}
	}
	if when != "beside the switch" {
		if _, err := r.SwitchImage(ctx, built); err != nil {
			t.Fatal(err)
		}
	}
	if when == "after the switch" {
		set()
	}
	if want := when != "after session 1 joined"; session.RunAPICheckSet(r) != want {
		t.Errorf("the switched wall's forwarder has a check: %v, want %v", !want, want)
	}
	if err := r.FetchImage(ctx); err != nil {
		t.Fatal(err)
	}
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		r.Join(ctx, sp.SessionSpec)
	}()
	t.Cleanup(func() { cancel(); <-joined })
	password := launched().ProxyPassword
	if err := r.SetRunAPICheck(check); err == nil || !strings.HasPrefix(err.Error(), "Call SetRunAPICheck before the first numbered Join") {
		t.Errorf("SetRunAPICheck after session 1 joined returned %v", err)
	}
	// The launch is wrapped before the session counts as running: until then a POST
	// gets the 403 run_api_no_session, which reaches no check.
	addr, token = r.WallProxy()
	var out string
	waitFor(t, func() bool {
		out = fromAgent(t, addr, token, password, post)
		return !strings.Contains(out, link.RunAPINoSession)
	})
	if when == "after session 1 joined" {
		if !strings.HasPrefix(out, "HTTP/1.1 200 OK\r\n") {
			t.Errorf("session 1's POST with no check got %q", out)
		}
		return
	}
	if !strings.HasPrefix(out, "HTTP/1.1 422 Unprocessable Entity\r\n") || !strings.Contains(out, "push_checks_failed") {
		t.Errorf("session 1's POST got %q", out)
	}
	if slices.Contains(g.Proxied(), "POST "+target) {
		t.Errorf("a POST reached the proxy: %q", g.Proxied())
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(paths, []string{"/artifacts"}) {
		t.Errorf("the check got %q, want session 1's POST alone", paths)
	}
}
