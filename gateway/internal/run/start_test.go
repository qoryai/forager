package run_test

import (
	"context"
	"testing"

	"github.com/qoryai/forager/gateway/internal/run"
	"github.com/qoryai/forager/refusal"
)

// startImages are a machine's images for a building run that opens in its build image:
// the default, base, under runc with no Docker, and the start image, with-docker,
// under sysbox-runc with nested Docker.
var startImages = run.Images{Default: "base", Start: "with-docker", Allow: []string{"registry.example/build/"},
	Defined: []run.Image{{Name: "base", Ref: "example.com/agent:1", Runtime: "runc"}, images[1]}}

// TestARunStartsInTheStartImage pins Images.Start: a run whose policy selects no image
// starts in the start image, and its relay starts from the default; a policy that
// selects an image wins over the start image, and one by reference starts under the
// default's runtime.
func TestARunStartsInTheStartImage(t *testing.T) {
	r := open(t, run.Config{RunID: runID, Wall: true, Images: startImages, Node: &run.Policy{Version: 1, Egress: run.PolicyEgress{Mode: "observe"}}})
	if r.Image() != images[1] || r.RelayImage() != "example.com/agent:1" {
		t.Errorf("no selection: image %+v, relay %q; want with-docker, relay from base", r.Image(), r.RelayImage())
	}
	r = open(t, run.Config{RunID: runID, Wall: true, Images: startImages, Node: &run.Policy{Version: 1, Egress: run.PolicyEgress{Mode: "observe"}, Image: "base"}})
	if r.Image() != startImages.Defined[0] {
		t.Errorf("a policy that selects base: image %+v", r.Image())
	}
	r = open(t, run.Config{RunID: runID, Wall: true, Images: startImages, Node: &run.Policy{Version: 1, Egress: run.PolicyEgress{Mode: "observe"}, Image: built}})
	if want := (run.Image{Ref: built, Runtime: "runc", Reference: true}); r.Image() != want {
		t.Errorf("a policy that selects a reference: image %+v, want %+v", r.Image(), want)
	}
}

// TestASwitchFromTheStartImageTakesTheDefaultsRuntime pins a building run that opens
// in the start image: the image it switches to starts under the default's runtime, runc,
// with no Docker, not under the start image's sysbox-runc.
func TestASwitchFromTheStartImageTakesTheDefaultsRuntime(t *testing.T) {
	cfg := buildConfig(t, &controlPlane{answer: harnessValue}, "")
	cfg.Images = startImages
	r := open(t, cfg)
	if r.Image() != images[1] {
		t.Fatalf("the run opened in %+v, want with-docker", r.Image())
	}
	d, err := r.SwitchImage(context.Background(), built)
	if err != nil {
		t.Fatal(err)
	}
	want := run.Image{Ref: built, Runtime: "runc", Reference: true}
	if d.Image != want {
		t.Fatalf("the switch's image %+v, want %+v", d.Image, want)
	}
	r.Commit(d)
	if r.Image() != want {
		t.Errorf("after the switch: %+v", r.Image())
	}
	cfg = buildConfig(t, &controlPlane{answer: harnessValue}, built)
	cfg.Images = startImages
	if got := open(t, cfg).Image(); got != want {
		t.Errorf("the reopen after the switch: %+v, want %+v", got, want)
	}
}

// TestAStartImageThatNamesNoDefinitionIsRefused pins the check of Images.Start: a name
// the machine does not define and a reference are image_unknown, also when the policy
// selects an image.
func TestAStartImageThatNamesNoDefinitionIsRefused(t *testing.T) {
	for _, c := range []struct{ start, selected string }{
		{"nobody-defined", ""},
		{"nobody-defined", "base"},
		{"registry.example/build/app@sha256:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", ""},
	} {
		im := startImages
		im.Start = c.start
		_, err := run.Decide(run.Config{RunID: runID, Wall: true, Images: im, Node: &run.Policy{Version: 1, Egress: run.PolicyEgress{Mode: "observe"}, Image: c.selected}})
		if code, names := refusalOf(err); code != refusal.ImageUnknown || len(names) != 1 || names[0] != c.start {
			t.Errorf("start %q, selected %q: %v", c.start, c.selected, err)
		}
	}
}
