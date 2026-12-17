package session_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/internal/linktest"
	refusals "github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// TestAnImageDefinitionThatCannotBeOneIsRefused pins what a machine's image definition
// must hold: a name in the policy's grammar, a reference, and, for a Docker of the
// agent's own, a runtime that runs one.
func TestAnImageDefinitionThatCannotBeOneIsRefused(t *testing.T) {
	if err := (session.Image{Name: "with-docker", Ref: "example.com/agent:1-docker", Runtime: "sysbox-runc", Docker: true}).Check(); err != nil {
		t.Errorf("a whole definition was refused: %v", err)
	}
	for name, img := range map[string]session.Image{
		"a name in capitals":           {Name: "Base", Ref: "example.com/agent:1"},
		"a reference as the name":      {Name: "example.com/agent:1", Ref: "example.com/agent:1"},
		"no name":                      {Ref: "example.com/agent:1"},
		"no reference":                 {Name: "base"},
		"a Docker without its runtime": {Name: "with-docker", Ref: "example.com/agent:1-docker", Docker: true},
	} {
		if err := img.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// images are the machine's definitions the tests below select among.
var images = []session.Image{
	{Name: "base", Ref: "example.com/agent:1"},
	{Name: "with-docker", Ref: "example.com/agent:1-docker", Runtime: "sysbox-runc", Docker: true},
}

// selecting makes the gateway answer the image the policy selects by name, resolved
// against the run request's images as the gateway resolves it, or the default.
func selecting(g *linktest.Fake, selected string) {
	g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
		a := linktest.RunAnswer(req)
		if selected != "" {
			for _, d := range req.Images.Definitions {
				if d.Name == selected {
					img := map[string]any{"name": d.Name, "ref": d.Ref}
					if d.Runtime != "" {
						img["runtime"] = d.Runtime
					}
					if d.Docker {
						img["docker"] = true
					}
					a["image"] = img
				}
			}
			a["applied"].(map[string]any)["image"] = selected
		}
		return linktest.Reply{Status: 200, Body: a}
	})
}

// TestTheImageIsTheOneTheGatewayAnswers pins which image the wall is asked for: the
// one the gateway's run answer gives, which the policy selects by name or the machine's
// default by name or by reference when it selects none, and what the record says of
// each. The run request carries the machine's image table.
func TestTheImageIsTheOneTheGatewayAnswers(t *testing.T) {
	for name, c := range map[string]struct {
		selected, def string
		want          wall.Request
		wantName      string
	}{
		"selected":               {"with-docker", "base", wall.Request{Image: "example.com/agent:1-docker", Runtime: "sysbox-runc", Docker: true}, "with-docker"},
		"the default by name":    {"", "base", wall.Request{Image: "example.com/agent:1"}, "base"},
		"the default, reference": {"", "example.com/other:2", wall.Request{Image: "example.com/other:2"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := &openWall{}
			sp, g := specGateway(t, "FAKE_EXIT=0")
			selecting(g, c.selected)
			sp.Wall, sp.Image, sp.Images = w, c.def, images
			sp.SessionSpec.Docker = c.want.Docker
			res, err := run(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			if w.got.Nest != c.want.Docker {
				t.Errorf("the launch's Nest is %v, want %v", w.got.Nest, c.want.Docker)
			}
			if w.req.Image != c.want.Image || w.req.Runtime != c.want.Runtime || w.req.Docker != c.want.Docker {
				t.Errorf("the wall was asked for %+v, want %+v", w.req, c.want)
			}
			req := g.Requests()[0]
			if !req.Wall || req.Images == nil || req.Images.Default != c.def || len(req.Images.Definitions) != 2 ||
				req.Images.Definitions[1] != (server.LinkImage{Name: "with-docker", Ref: "example.com/agent:1-docker", Runtime: "sysbox-runc", Docker: true}) {
				t.Errorf("the run request's images %+v", req.Images)
			}
			evs := events(t, res)
			started := data(ofType(evs, "dev.qory.session.started")[0])
			if started["image"] != c.want.Image || fmt.Sprint(started["image_name"]) != fmt.Sprint(orNil(c.wantName)) ||
				fmt.Sprint(started["container_runtime"]) != fmt.Sprint(orNil(c.want.Runtime)) || (started["docker"] == true) != c.want.Docker {
				t.Errorf("session.started %v", started)
			}
			applied := data(ofType(evs, "dev.qory.run.policy_applied")[0])
			if fmt.Sprint(applied["image"]) != fmt.Sprint(orNil(c.selected)) {
				t.Errorf("policy_applied names the image %v, want %q", applied["image"], c.selected)
			}
		})
	}
	// Without a wall the run request carries no images.
	sp, g := specGateway(t, "FAKE_EXIT=0")
	sp.Forwarder = nil
	sp.Image, sp.Images = "base", images
	if _, err := run(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	if req := g.Requests()[0]; req.Wall || req.Images != nil {
		t.Errorf("an unwalled run request %+v", req)
	}
}

// TestTheRunRequestHasTheStartImage pins OpenSpec.StartImage: the run request's images
// have it as start, beside the default; a start image that names no definition is
// image_unknown before the run request.
func TestTheRunRequestHasTheStartImage(t *testing.T) {
	sp, g := specGateway(t, "FAKE_EXIT=0")
	sp.Wall, sp.Image, sp.StartImage, sp.Images = &openWall{}, "base", "with-docker", images
	if _, err := run(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	if req := g.Requests()[0]; req.Images == nil || req.Images.Default != "base" || req.Images.Start != "with-docker" || len(req.Images.Definitions) != 2 {
		t.Errorf("the run request's images %+v", req.Images)
	}
	sp, g = specGateway(t, "FAKE_EXIT=0")
	sp.Wall, sp.Image, sp.StartImage, sp.Images = &openWall{}, "base", "nobody-defined", images
	var ref *session.Refusal
	if _, err := run(context.Background(), sp); !errors.As(err, &ref) || ref.Code != "image_unknown" || !slices.Equal(ref.Names, []string{"nobody-defined"}) || len(g.Requests()) != 0 {
		t.Errorf("a start image nobody defined: %v, %d run requests", err, len(g.Requests()))
	}
}

// TestSessionStartedHasTheImageWithoutUserInformation pins the image of
// dev.qory.session.started for a reference with a registry's credentials in its user
// information: the record has the reference without them, and the wall gets it whole.
func TestSessionStartedHasTheImageWithoutUserInformation(t *testing.T) {
	const digest = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ref := "user:pw@registry.example/agent" + digest
	w := &openWall{}
	sp, g := specGateway(t, "FAKE_EXIT=0")
	selecting(g, "login")
	sp.Wall, sp.Image, sp.Images = w, "login", []session.Image{{Name: "login", Ref: ref}}
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	if w.req.Image != ref {
		t.Errorf("the wall was asked for %q, want %q", w.req.Image, ref)
	}
	started := data(ofType(events(t, res), "dev.qory.session.started")[0])
	if want := "registry.example/agent" + digest; started["image"] != want {
		t.Errorf("session.started has the image %v, want %q", started["image"], want)
	}
}

// TestTheRunGivesTheImageTheGatewayAnswers pins Run.Image: the image of a walled run's
// answer from the open on, the same after the close, and the zero Image without a wall.
func TestTheRunGivesTheImageTheGatewayAnswers(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		selected string
		wall     bool
		want     session.Image
	}{
		"with Docker":    {"with-docker", true, images[1]},
		"without Docker": {"", true, images[0]},
		"no wall":        {"", false, session.Image{}},
	} {
		t.Run(name, func(t *testing.T) {
			sp, g := specGateway(t)
			selecting(g, c.selected)
			sp.Image, sp.Images = "base", images
			if c.wall {
				sp.Wall = &openWall{}
			}
			r, err := session.Open(ctx, opened(sp))
			if err != nil {
				t.Fatal(err)
			}
			if got := r.Image(); got != c.want {
				t.Errorf("after the open the image is %+v, want %+v", got, c.want)
			}
			if got := r.Image(); got != c.want {
				t.Errorf("a second call returns %+v, want %+v", got, c.want)
			}
			if _, err := r.Close(ctx, session.Outcome{State: "succeeded"}); err != nil {
				t.Fatal(err)
			}
			if got := r.Image(); got != c.want {
				t.Errorf("after the close the image is %+v, want %+v", got, c.want)
			}
		})
	}
}

// orNil is what a field absent from an event decodes to when want is empty.
func orNil(want string) any {
	if want == "" {
		return nil
	}
	return want
}

// TestARunWhoseImageCannotHoldDoesNotStart pins what stops a run before its wall is
// built: an image selected without a wall, the gateway's wall_required, which the
// session words as it always has; an image the machine does not define, the
// gateway's image_unknown; a definition that cannot be one, a name defined twice, a
// start image that names no definition and one without a wall, which the session
// refuses before the gateway hears of the run; and a default that is no image, which
// the wall refuses.
func TestARunWhoseImageCannotHoldDoesNotStart(t *testing.T) {
	refuse := func(code string, names ...string) func(*linktest.Fake) {
		return func(g *linktest.Fake) {
			g.OnRun(func(server.LinkRunRequest) linktest.Reply {
				return linktest.Reply{Status: 403, Body: linktest.Refusal(code, "gateway", names...)}
			})
		}
	}
	for name, c := range map[string]struct {
		change  func(*runSpec)
		gateway func(*linktest.Fake)
		want    string
		asked   bool
	}{
		"no wall": {func(s *runSpec) { s.Wall = nil }, refuse("wall_required", "image=with-docker"),
			`the policy selects the image "with-docker", which needs a wall: without one the runtime is this machine's process`, true},
		"an image nobody defined":    {func(*runSpec) {}, refuse("image_unknown", "nobody-defined"), "image_unknown (status 403): nobody-defined", true},
		"a definition that is none":  {func(s *runSpec) { s.Images = []session.Image{{Name: "with-docker", Ref: "i", Docker: true}} }, nil, "needs a runtime", false},
		"a name defined twice":       {func(s *runSpec) { s.Images = append(s.Images, images[0]) }, nil, "defined twice", false},
		"a default that is no image": {func(s *runSpec) { s.Image = "" }, nil, "wall open", true},
		"a start image nobody defined": {func(s *runSpec) { s.StartImage = "nobody-defined" }, nil,
			`Set StartImage to the name of one of Images: "nobody-defined" is not one of their names: image_unknown: nobody-defined`, false},
		// A reference with a registry's credentials: the refusal leaves them out.
		"a start image by reference": {func(s *runSpec) { s.StartImage = "u:secret@example.com/agent@sha256:" + strings.Repeat("a", 64) }, nil,
			`Set StartImage to the name of one of Images: "example.com/agent@sha256:` + strings.Repeat("a", 64) + `" is not one of their names: image_unknown: example.com/agent@sha256:`, false},
		"a start image without a wall": {func(s *runSpec) { s.Wall, s.StartImage = nil, "with-docker" }, nil, "Set Wall or leave StartImage empty: a start image needs a wall", false},
		"a Docker prefix with no runtime": {func(s *runSpec) {
			s.ImagePrefixes = []session.ImagePrefix{{Prefix: "registry.example/agents/", Docker: true}}
		}, nil, "images.allow holds registry.example/agents/ with nested Docker and no runtime", false},
		"a prefix in both lists": {func(s *runSpec) {
			s.ImagesAllow, s.ImagePrefixes = []string{"registry.example/agents/"}, []session.ImagePrefix{{Prefix: "registry.example/agents/", Runtime: "sysbox-runc"}}
		}, nil, "images.allow holds registry.example/agents/ twice: list it once", false},
		"a prefix that is none": {func(s *runSpec) { s.ImagePrefixes = []session.ImagePrefix{{Prefix: "*"}} }, nil, "every image", false},
		"prefixes with no default": {func(s *runSpec) {
			s.Image, s.ImagePrefixes = "", []session.ImagePrefix{{Prefix: "registry.example/agents/"}}
		}, nil, "needs a default image", false},
	} {
		w := &failWall{}
		sp, g := specGateway(t, "FAKE_EXIT=0")
		if c.gateway != nil {
			c.gateway(g)
		}
		sp.Wall, sp.Image, sp.Images = w, "base", append([]session.Image(nil), images...)
		c.change(&sp)
		_, err := run(context.Background(), sp)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		var ref *session.Refusal
		if err != nil && (strings.Contains(err.Error(), "secret") || errors.As(err, &ref) && strings.Contains(strings.Join(ref.Names, " "), "secret")) {
			t.Errorf("%s: the refusal shows a registry's credentials: %v", name, err)
		}
		if asked := len(g.Requests()) > 0; asked != c.asked {
			t.Errorf("%s: the gateway was asked %v, want %v", name, asked, c.asked)
		}
	}
}

// failWall refuses an empty image as the Docker adapter does, and records nothing.
type failWall struct{ openWall }

func (w *failWall) Prepare(ctx context.Context, req wall.Request) (wall.Enclosure, error) {
	if req.Image == "" {
		return nil, fmt.Errorf("wall open: %q is not an image reference", req.Image)
	}
	return w.openWall.Prepare(ctx, req)
}

// TestADockerSessionNeedsAnImageWithDocker pins image_without_docker: a join with
// Docker in a run whose image has no Docker is refused before the join request and
// writes nothing; the next join without Docker starts, with no docker in its
// dev.qory.session.started and no Nest in its launch.
func TestADockerSessionNeedsAnImageWithDocker(t *testing.T) {
	ctx := context.Background()
	w := &openWall{}
	sp, g := specGateway(t, "FAKE_EXIT=0")
	sp.Wall, sp.Image, sp.Images = w, "base", images
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	docker := sp.SessionSpec
	docker.Docker = true
	_, err = r.Join(ctx, docker)
	ref := refusalOf(t, refusals.ImageWithoutDocker, err)
	if !slices.Equal(ref.Names, []string{"example.com/agent:1"}) || !strings.HasPrefix(ref.Error(), "Leave SessionSpec.Docker false") {
		t.Errorf("the refusal %+v: %v", ref, ref)
	}
	if len(g.Joins()) != 0 || w.wrapped || len(ofType(g.Events(), "dev.qory.session.exited")) != 0 {
		t.Errorf("a refused join sent %d join requests, wrapped %v, wrote %v", len(g.Joins()), w.wrapped, g.Events())
	}
	res, err := r.Join(ctx, sp.SessionSpec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Close(ctx, outcomeOf(res, nil)); err != nil {
		t.Fatal(err)
	}
	if started := data(ofType(g.Events(), "dev.qory.session.started")[0]); started["docker"] != nil || w.got.Nest {
		t.Errorf("session.started %v, Nest %v; want neither", started, w.got.Nest)
	}
}
