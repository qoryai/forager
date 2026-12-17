package run_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/gateway/internal/credential"
	"github.com/qoryai/forager/gateway/internal/run"
	"github.com/qoryai/forager/refusal"
)

// buildDoc is the run configuration of a run that builds its image: registry_build, the
// build-only credential, and registry, which may only pull, on one host and path.
const buildDoc = `{"version":1,"security_policy":{"version":1,"egress":{"mode":"enforce","allow":["apiary.example"]}},"credentials":[` +
	`{"name":"registry_build","build_only":true,"apply":[{"hosts":["apiary.example"],"scheme":"basic","username":"build","paths":["/registry/token"]}]},` +
	`{"name":"registry","apply":[{"hosts":["apiary.example"],"scheme":"basic","username":"pull","paths":["/registry/token","/v2/*"]}]}]}`

// built is the reference of the image the build made, under the allowed prefix.
const built = "registry.example/build/app@sha256:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"

// buildImages are a machine's images for a building run: the default with nested
// Docker under sysbox-runc, and the prefix the built image is under.
var buildImages = run.Images{Default: "with-docker", Defined: images, Allow: []string{"registry.example/build/"}}

// buildConfig is a walled run of buildDoc, switched to switched at a reopen ("" for an
// open).
func buildConfig(t *testing.T, s *controlPlane, switched string) run.Config {
	return run.Config{RunID: runID, Wall: true, Server: true, Images: buildImages, Fetched: computed(t, buildDoc, digest('1')), Secrets: s.fetch, Switched: switched}
}

// usedNames are the names of the credentials the run's proxy sets, in its order.
func usedNames(r *run.Run) []string {
	var out []string
	for _, u := range r.Uses() {
		out = append(out, u.Name)
	}
	return out
}

// TestARunSwitchesItsImageOnce pins the switch: before it the run is in its build phase,
// its image the opening one, and the proxy sets registry_build, first, only while the
// build join is open ([run.Run.SetBuildJoin]); the switch to the
// built reference gives that reference under the default's runtime with no Docker; once
// committed, the image is the switched one, the build phase is over and the proxy sets
// registry alone, with registry_build's value gone; the same reference again is an
// unchanged decision, and another is image_switched.
func TestARunSwitchesItsImageOnce(t *testing.T) {
	r := open(t, buildConfig(t, &controlPlane{answer: harnessValue}, ""))
	if !r.BuildPhase() || r.Image() != images[1] || r.Switched() != "" {
		t.Fatalf("before the switch: build phase %v, image %+v", r.BuildPhase(), r.Image())
	}
	if got := usedNames(r); !slices.Equal(got, []string{"registry"}) {
		t.Fatalf("before the build join the proxy sets %v", got)
	}
	if !r.SetBuildJoin(true) {
		t.Error("the build join's start changed nothing")
	}
	if got := usedNames(r); !slices.Equal(got, []string{"registry_build", "registry"}) || value(r, "registry_build") != "value-of-registry_build" {
		t.Fatalf("during the build join the proxy sets %v", got)
	}
	if !r.SetBuildJoin(false) {
		t.Error("the build join's end changed nothing")
	}
	if got := usedNames(r); !slices.Equal(got, []string{"registry"}) {
		t.Fatalf("after the build join the proxy sets %v", got)
	}
	d, err := r.SwitchImage(context.Background(), built)
	if err != nil {
		t.Fatal(err)
	}
	want := run.Image{Ref: built, Runtime: "sysbox-runc", Reference: true}
	if d.Image != want || d.Unchanged || !r.BuildPhase() {
		t.Fatalf("the decision %+v; build phase before the commit %v", d, r.BuildPhase())
	}
	if names := func() (out []string) {
		for _, u := range d.Uses {
			out = append(out, u.Name)
		}
		return out
	}(); !slices.Equal(names, []string{"registry"}) {
		t.Errorf("the decision's uses %v, want registry alone", names)
	}
	r.Commit(d)
	if r.Image() != want || r.Switched() != built || r.BuildPhase() {
		t.Errorf("after the switch: image %+v, build phase %v", r.Image(), r.BuildPhase())
	}
	if got := usedNames(r); !slices.Equal(got, []string{"registry"}) || value(r, "registry") != "value-of-registry" {
		t.Errorf("after the switch the proxy sets %v", got)
	}
	if r.SetBuildJoin(true) || !slices.Equal(usedNames(r), []string{"registry"}) {
		t.Errorf("a build join's start after the switch put registry_build back: %v", usedNames(r))
	}
	again, err := r.SwitchImage(context.Background(), built)
	if err != nil || !again.Unchanged || again.Image != want {
		t.Errorf("the same reference again: %+v, %v", again, err)
	}
	other := strings.Replace(built, "a1a1", "b2b2", 1)
	if _, err := r.SwitchImage(context.Background(), other); err == nil {
		t.Error("another reference after the switch passed")
	} else if code, _ := refusalOf(err); code != run.CodeImageSwitched {
		t.Errorf("another reference after the switch: %v", err)
	}
}

// TestASwitchToAnImageThatIsNotPinnedOrAllowedIsRefused pins the reference's checks: a
// tag, a name the machine defines and an empty value are image_not_pinned; a pinned
// reference under no allowed prefix is image_not_allowed; a run without a wall switches
// nothing. Each leaves the run as it was.
func TestASwitchToAnImageThatIsNotPinnedOrAllowedIsRefused(t *testing.T) {
	r := open(t, buildConfig(t, &controlPlane{answer: harnessValue}, ""))
	for ref, want := range map[string]string{
		"registry.example/build/app:latest": run.CodeImageNotPinned,
		"base":                              run.CodeImageNotPinned,
		"":                                  run.CodeImageNotPinned,
		strings.Replace(built, "registry.example/build/", "elsewhere.example/", 1): refusal.ImageNotAllowed,
	} {
		if _, err := r.SwitchImage(context.Background(), ref); err == nil {
			t.Errorf("%q: switched", ref)
		} else if code, _ := refusalOf(err); code != want {
			t.Errorf("%q: %v, want %s", ref, err, want)
		}
	}
	if r.Image() != images[1] || !r.BuildPhase() {
		t.Errorf("after refused switches: image %+v, build phase %v", r.Image(), r.BuildPhase())
	}
	unwalled := open(t, run.Config{RunID: runID, Server: true, Fetched: computed(t, buildDoc, digest('1')), Secrets: (&controlPlane{answer: harnessValue}).fetch})
	if _, err := unwalled.SwitchImage(context.Background(), built); err == nil {
		t.Error("a run without a wall switched")
	}
}

// TestASwitchUnderADockerPrefixGetsItsDocker pins the switch to a reference under an
// entry of images.prefixes with Docker: the decided image has the entry's runtime and
// Docker, and so does the run reopened after the switch.
func TestASwitchUnderADockerPrefixGetsItsDocker(t *testing.T) {
	want := run.Image{Ref: built, Runtime: "sysbox-runc", Docker: true, Reference: true}
	cfg := buildConfig(t, &controlPlane{answer: harnessValue}, "")
	cfg.Images.Allow, cfg.Images.Prefixes = nil, []run.ImagePrefix{{Prefix: "registry.example/build/", Runtime: "sysbox-runc", Docker: true}}
	r := open(t, cfg)
	d, err := r.SwitchImage(context.Background(), built)
	if err != nil || d.Image != want {
		t.Fatalf("the decision %+v, %v; want %+v", d.Image, err, want)
	}
	cfg = buildConfig(t, &controlPlane{answer: harnessValue}, built)
	cfg.Images.Allow, cfg.Images.Prefixes = nil, []run.ImagePrefix{{Prefix: "registry.example/build/", Runtime: "sysbox-runc", Docker: true}}
	if r := open(t, cfg); r.Image() != want {
		t.Errorf("the reopened run's image %+v, want %+v", r.Image(), want)
	}
}

// TestAReloadAfterTheSwitchKeepsTheSwitchedImage pins a reload after the switch: the run
// configuration still names no image, which the opening image is checked against, so
// the reload takes effect, keeps the switched image and leaves registry_build out.
func TestAReloadAfterTheSwitchKeepsTheSwitchedImage(t *testing.T) {
	r := open(t, buildConfig(t, &controlPlane{answer: harnessValue}, ""))
	d, err := r.SwitchImage(context.Background(), built)
	if err != nil {
		t.Fatal(err)
	}
	r.Commit(d)
	next := strings.Replace(buildDoc, `"allow":["apiary.example"]`, `"allow":["apiary.example","api.example"]`, 1)
	d, err = reload(t, r, computed(t, next, digest('2')))
	if err != nil {
		t.Fatalf("a reload after the switch: %v", err)
	}
	var names []string
	for _, u := range d.Uses {
		names = append(names, u.Name)
	}
	if d.Image != r.Image() || d.Image.Ref != built || !slices.Equal(names, []string{"registry"}) {
		t.Errorf("the reload's decision: image %+v, uses %v", d.Image, names)
	}
	r.Commit(d)
	if got := usedNames(r); !slices.Equal(got, []string{"registry"}) || r.Image().Ref != built {
		t.Errorf("after the reload the proxy sets %v in %+v", got, r.Image())
	}
}

// TestAReopenAfterTheSwitchStartsInTheSwitchedImage pins Config.Switched: the reopened
// run starts in the switched image, out of its build phase; its secrets request leaves
// registry_build out, and the proxy sets registry alone. A switched reference the
// machine no longer allows fails the reopen.
func TestAReopenAfterTheSwitchStartsInTheSwitchedImage(t *testing.T) {
	s := &controlPlane{answer: harnessValue}
	r := open(t, buildConfig(t, s, built))
	if r.Image().Ref != built || r.Image().Runtime != "sysbox-runc" || r.Image().Docker || r.BuildPhase() || r.Switched() != built {
		t.Errorf("the reopened run: image %+v, build phase %v", r.Image(), r.BuildPhase())
	}
	if got := s.called(); len(got) != 1 || !slices.Equal(got[0], []string{digest('c'), "registry"}) {
		t.Errorf("the secrets requests %v, want one for registry alone", got)
	}
	if got := usedNames(r); !slices.Equal(got, []string{"registry"}) {
		t.Errorf("the proxy sets %v, want registry alone", got)
	}
	cfg := buildConfig(t, &controlPlane{answer: harnessValue}, strings.Replace(built, "registry.example/build/", "elsewhere.example/", 1))
	if _, err := run.Decide(cfg); err == nil || !strings.Contains(err.Error(), "the image the run switched to") {
		t.Errorf("a switched image the machine no longer allows: %v", err)
	}
}

// TestAReopenWithANumberedJoinLeavesTheBuildOnlyCredentialOut pins Config.BuildOver: a
// reopened run whose record has a numbered join and no switch, under a run
// configuration that now lists a build-only credential, is in no build phase; its
// secrets request leaves registry_build out, and the proxy never sets it, not even
// during a build join.
func TestAReopenWithANumberedJoinLeavesTheBuildOnlyCredentialOut(t *testing.T) {
	s := &controlPlane{answer: harnessValue}
	cfg := buildConfig(t, s, "")
	cfg.BuildOver = true
	r := open(t, cfg)
	if r.BuildPhase() {
		t.Error("the reopened run is in its build phase")
	}
	if got := s.called(); len(got) != 1 || !slices.Equal(got[0], []string{digest('c'), "registry"}) {
		t.Errorf("the secrets requests %v, want one for registry alone", got)
	}
	if r.SetBuildJoin(true) || !slices.Equal(usedNames(r), []string{"registry"}) {
		t.Errorf("the proxy sets %v, want registry alone", usedNames(r))
	}
}

// TestRenewalsAndReloadsAfterTheSwitchLeaveTheBuildOnlyCredentialOut pins a control
// plane whose values of both credentials expire, and that seals a value of
// registry_build whenever it is asked for one: after the build join and the switch, the
// renewal asks for registry alone, the proxy then sets registry's renewed value alone,
// and a reload of another run configuration after it leaves registry_build out too.
func TestRenewalsAndReloadsAfterTheSwitchLeaveTheBuildOnlyCredentialOut(t *testing.T) {
	c := &fakeClock{now: start}
	s := &controlPlane{answer: func(name string, call int) (answer, error) {
		return answer{value: fmt.Sprintf("%s-%d", name, call), expires: start.Add(time.Hour + time.Duration(call)*time.Hour)}, nil
	}}
	cfg := buildConfig(t, s, "")
	cfg.Clock = c
	n := c.count()
	r := open(t, cfg)
	c.idle(t, n)
	r.SetBuildJoin(true)
	r.SetBuildJoin(false)
	d, err := r.SwitchImage(context.Background(), built)
	if err != nil {
		t.Fatal(err)
	}
	r.Commit(d)
	c.step(t, time.Hour-credential.RenewBefore)
	if got := s.called(); len(got) != 2 || !slices.Equal(got[1], []string{digest('c'), "registry"}) {
		t.Fatalf("the secrets requests %v; want the renewal of registry alone", got)
	}
	if got := usedNames(r); !slices.Equal(got, []string{"registry"}) || value(r, "registry") != "registry-1" || value(r, "registry_build") != "(none)" {
		t.Errorf("after the renewal the proxy sets %v, registry %s", got, value(r, "registry"))
	}
	next := strings.Replace(buildDoc, `"allow":["apiary.example"]`, `"allow":["apiary.example","api.example"]`, 1)
	d, err = reload(t, r, computed(t, next, digest('2')))
	if err != nil {
		t.Fatal(err)
	}
	r.Commit(d)
	if got := usedNames(r); !slices.Equal(got, []string{"registry"}) || value(r, "registry_build") != "(none)" {
		t.Errorf("after the reload the proxy sets %v", got)
	}
}
