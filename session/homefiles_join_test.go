package session_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/qoryai/forager/session/runtimes"
	"github.com/qoryai/forager/wall"
)

// hookFileAgent is a made-up runtime that reads its hooks from a JSON file in its home,
// described by data alone.
const hookFileAgent = `version: 1
runtime: agent
sources:
  hooks:
    install: settings-file
    events: [Stop]
    file: {home: ~/.agent/hooks.json}
    format: json
    at: hooks.{event}
    entry: {type: command, command: "{command}", timeout: "{timeout}"}
rules:
  - {source: hooks, match: {hook_event_name: Stop}, type: dev.qory.runtime.ended, data: {reason: why}}
`

// hookFileSpec is a session of hookFileAgent that starts the system's shell.
func hookFileSpec(t *testing.T) runSpec {
	t.Helper()
	sp, _ := specGateway(t)
	rt, err := runtimes.Described("agent.yaml", []byte(hookFileAgent), nil)
	if err != nil {
		t.Fatal(err)
	}
	sp.Runtime, sp.RuntimeInstall = rt, nil
	sp.Command, sp.Args = "/bin/sh", []string{"-c", "echo started"}
	return sp
}

// homeWall is an open wall whose image has base at every place a home file is bound,
// and that records the home files it read.
type homeWall struct {
	openWall
	base []byte
	read []wall.HomeFile
}

func (w *homeWall) Prepare(ctx context.Context, req wall.Request) (wall.Enclosure, error) {
	w.openWall.Prepare(ctx, req)
	return w, nil
}

func (w *homeWall) ReadHomeFile(_ context.Context, _ []string, f wall.HomeFile) ([]byte, error) {
	w.read = append(w.read, f)
	return w.base, nil
}

// TestAWalledJoinBindsTheRuntimesHookFile pins the join of a runtime with settings-file
// behind a wall: the wall is asked for the image's file, and Wrap gets the merged file,
// with the forwarder for Stop and the image's members, to bind at .agent/hooks.json.
func TestAWalledJoinBindsTheRuntimesHookFile(t *testing.T) {
	t.Setenv("QORY_TEST_HOST_ONLY", "1")
	sp := hookFileSpec(t)
	w := &homeWall{base: []byte(`{"theme": "dark"}`)}
	sp.Wall, sp.Image, sp.Mounts = w, "example.com/agent:1", []wall.Mount{{Path: sp.Dir}}
	if _, err := run(context.Background(), sp); err != nil {
		t.Fatal(err)
	}
	got := w.got.HomeFiles
	if len(got) != 1 || got[0].Under != ".agent/hooks.json" || len(w.read) != 1 || w.read[0] != got[0] {
		t.Fatalf("Wrap got %+v, ReadHomeFile %+v; want one home file at .agent/hooks.json", got, w.read)
	}
	b, err := os.ReadFile(got[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); !strings.Contains(s, `"theme": "dark"`) || !strings.Contains(s, `"Stop": [`) || !strings.Contains(s, "QORY_TEST_FORWARD=1") {
		t.Errorf("the hook file is %s; want the image's member and the forwarder for Stop", b)
	}
}

// TestAnUnwalledJoinLeavesTheRuntimesHookFile pins the join of a runtime with
// settings-file without a wall: the session's output has the line, and the runtime
// starts.
func TestAnUnwalledJoinLeavesTheRuntimesHookFile(t *testing.T) {
	res, err := run(context.Background(), hookFileSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	out := runLogText(t, events(t, res))
	want := "Run agent behind a wall to record its hook events: without a wall, Forager leaves ~/.agent/hooks.json as it is.\n"
	if !strings.Contains(out, want) || !strings.Contains(out, "started\n") {
		t.Errorf("the session's output %q; want %q and the runtime's line", out, want)
	}
}
