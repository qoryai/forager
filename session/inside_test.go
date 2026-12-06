package session_test

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/internal/linktest"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// checkInside checks inside against AgentEnv of spec in r, whose LaunchDefaults has
// IN, a path in the workspace dir, OUT, a path outside it, and SIB, dir with a suffix:
// IN is wantIn, OUT and SIB stay as they are, and AgentEnv has each value as inside
// writes it.
func checkInside(t *testing.T, r *session.Run, spec session.SessionSpec, inside func(string) string, wantIn string) {
	t.Helper()
	agentEnv, err := r.AgentEnv(spec)
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range spec.LaunchDefaults {
		name, value, _ := strings.Cut(kv, "=")
		want := map[string]string{"IN": wantIn, "OUT": value, "SIB": value}[name]
		if got := inside(value); got != want {
			t.Errorf("Inside(%s) = %s, want %s", value, got, want)
		}
		if !slices.Contains(agentEnv, name+"="+inside(value)) {
			t.Errorf("AgentEnv has no %s=%s: %v", name, inside(value), agentEnv)
		}
	}
}

// pathDefaults sets LaunchDefaults for checkInside.
func pathDefaults(t *testing.T, sp *runSpec) {
	sp.LaunchDefaults = []string{"IN=" + sp.Dir + "/outbox", "OUT=" + filepath.Join(t.TempDir(), "x"), "SIB=" + sp.Dir + "x"}
}

// TestInsideOfARunByNameIsThePath pins Inside in a run whose image the machine
// defines: every path stays as it is, as AgentEnv's values do.
func TestInsideOfARunByNameIsThePath(t *testing.T) {
	ctx := context.Background()
	sp, g := specGateway(t, "FAKE_EXIT=0")
	selecting(g, "")
	sp.Wall, sp.Image, sp.Images = &targetWall{}, "base", images
	pathDefaults(t, &sp)
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	inside, err := r.Inside(sp.SessionSpec)
	if err != nil {
		t.Fatal(err)
	}
	checkInside(t, r, sp.SessionSpec, inside, sp.Dir+"/outbox")
}

// TestInsideOfARunByReferenceIsAtTheWorkspace pins Inside in a run whose policy names
// its image by reference: a path in the workspace is below /workspace, and a path
// outside it stays as it is, as AgentEnv writes LaunchDefaults.
func TestInsideOfARunByReferenceIsAtTheWorkspace(t *testing.T) {
	ctx := context.Background()
	sp, g := specGateway(t, "FAKE_EXIT=0")
	byReference(g)
	sp.Wall, sp.Image, sp.Images, sp.ImagesAllow = &targetWall{}, "base", images, []string{"registry.example/agents/"}
	pathDefaults(t, &sp)
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	inside, err := r.Inside(sp.SessionSpec)
	if err != nil {
		t.Fatal(err)
	}
	checkInside(t, r, sp.SessionSpec, inside, "/workspace/outbox")
}

// TestInsideFollowsTheSwitch pins Inside in a run that builds: the path as it is
// before the build join, Join's error between the build join and the switch, and
// below /workspace after the switch.
func TestInsideFollowsTheSwitch(t *testing.T) {
	defer session.SetManifestCheck(func(context.Context, string) error { return nil })()
	ctx := context.Background()
	sp, _ := specGateway(t, "FAKE_EXIT=0")
	sp.Wall, sp.Image, sp.Images, sp.ImagesAllow = &pullingWall{}, "base", images, []string{"registry.example/agents/"}
	pathDefaults(t, &sp)
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
	b := buildSpec(sp, "true")
	inside, err := r.Inside(b)
	if err != nil {
		t.Fatal(err)
	}
	if got := inside(sp.Dir + "/outbox"); got != sp.Dir+"/outbox" {
		t.Errorf("Inside of the build join: %s", got)
	}
	if _, err := r.Join(ctx, b); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Inside(sp.SessionSpec); err == nil || !strings.HasPrefix(err.Error(), "Call SwitchImage before Inside") {
		t.Errorf("Inside before the switch: %v", err)
	}
	if _, err := r.SwitchImage(ctx, built); err != nil {
		t.Fatal(err)
	}
	if inside, err = r.Inside(sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	checkInside(t, r, sp.SessionSpec, inside, "/workspace/outbox")
}

// TestInsideRefusesWhatAgentEnvRefuses pins that Inside returns AgentEnv's error for
// a spec AgentEnv refuses before it resolves the variables: a read-only workspace with
// no wall, and a mount at /workspace in a run by reference.
func TestInsideRefusesWhatAgentEnvRefuses(t *testing.T) {
	for name, set := range map[string]func(*runSpec, *linktest.Fake){
		"read-only with no wall": func(sp *runSpec, _ *linktest.Fake) { sp.WorkspaceReadOnly = true },
		"a mount at /workspace": func(sp *runSpec, g *linktest.Fake) {
			byReference(g)
			sp.Wall, sp.Image, sp.Images, sp.ImagesAllow = &targetWall{}, "base", images, []string{"registry.example/agents/"}
			sp.Mounts = []wall.Mount{{Path: "/workspace/tools", ReadOnly: true}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			sp, g := specGateway(t, "FAKE_EXIT=0")
			set(&sp, g)
			r, err := session.Open(ctx, opened(sp))
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close(ctx, session.Outcome{State: event.StateSucceeded})
			_, want := r.AgentEnv(sp.SessionSpec)
			if want == nil {
				t.Fatal("AgentEnv returned no error")
			}
			if _, err := r.Inside(sp.SessionSpec); err == nil || err.Error() != want.Error() {
				t.Errorf("Inside: %v\nwant %v", err, want)
			}
		})
	}
}
