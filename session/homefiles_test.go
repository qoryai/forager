package session

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/qoryai/forager/session/runtimes"
	"github.com/qoryai/forager/session/runtimes/catalog"
	"github.com/qoryai/forager/wall"
)

// agentDescriptor is a made-up runtime that reads its hooks from a JSON file in its
// home, described by data alone: no module of Forager's names it.
const agentDescriptor = `version: 1
runtime: agent
sources:
  hooks:
    install: settings-file
    events: [Start, Stop]
    file: {home: ~/.agent/hooks.json}
    format: json
    at: hooks.{event}
    entry: {type: command, command: "{command}", timeout: "{timeout}"}
rules:
  - {source: hooks, match: {hook_event_name: Stop}, type: dev.qory.runtime.ended, data: {reason: why}}
`

// homeReader is an enclosure that reads base as the image's file at every place, and
// keeps the home files it was asked for.
type homeReader struct {
	wall.Enclosure
	base []byte
	read []wall.HomeFile
}

func (h *homeReader) ReadHomeFile(_ context.Context, _ []string, f wall.HomeFile) ([]byte, error) {
	h.read = append(h.read, f)
	return h.base, nil
}

// agentRuntime is the runtime of agentDescriptor, from a machine's descriptor directory.
func agentRuntime(t *testing.T) runtimes.Runtime {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agent.yaml"), []byte(agentDescriptor), 0o644); err != nil {
		t.Fatal(err)
	}
	rt, err := catalog.Lookup("agent", dir)
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

// TestADescribedRuntimesHookFileIsMergedWithTheImages pins settings-file behind a wall,
// for a runtime with no module: the session's directory gets the image's hook file with
// the forwarder added for each listed event and for no other, every other member kept,
// and the wall is asked to bind it below the home, at hooks.file.home.
func TestADescribedRuntimesHookFileIsMergedWithTheImages(t *testing.T) {
	rt := agentRuntime(t)
	dir := t.TempDir()
	launch, err := rt.Prepare(runtimes.Attach{Launch: runtimes.Launch{Command: "agent", Args: []string{"-p", "hi"}}, SessionDir: dir,
		Forwarder: []string{"/qory/forward", "an argument's quote"}, Walled: true})
	if err != nil {
		t.Fatal(err)
	}
	if launch.Command != "agent" || !reflect.DeepEqual(launch.Args, []string{"-p", "hi"}) || len(launch.Lines) != 0 {
		t.Errorf("the launch is %+v; want the one given, with no line", launch)
	}
	image := `{"theme": "dark", "hooks": {"Stop": [{"type": "command", "command": "own"}], "Other": [{"command": "x"}]}}`
	enc := &homeReader{base: []byte(image)}
	bound, err := writeHomeFiles(context.Background(), enc, []string{"HOME=/home/agent"}, true, launch.HomeFiles)
	if err != nil {
		t.Fatal(err)
	}
	want := []wall.HomeFile{{Path: filepath.Join(dir, "home-hooks.json"), Under: ".agent/hooks.json", Nest: true}}
	if !reflect.DeepEqual(bound, want) || !reflect.DeepEqual(enc.read, want) {
		t.Errorf("bound %+v, read %+v; want %+v", bound, enc.read, want)
	}
	b, err := os.ReadFile(want[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	var got any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	fw := map[string]any{"type": "command", "command": `/qory/forward 'an argument'\''s quote'`, "timeout": float64(5)}
	wantDoc := map[string]any{"theme": "dark", "hooks": map[string]any{
		"Start": []any{fw},
		"Stop":  []any{map[string]any{"type": "command", "command": "own"}, fw},
		"Other": []any{map[string]any{"command": "x"}},
	}}
	if !reflect.DeepEqual(got, wantDoc) {
		t.Errorf("the hook file is %s; want %v", b, wantDoc)
	}

	// An image with no file there gets one with the forwarder's hooks alone, and a second
	// launch writes the file again, with each hook once.
	for range 2 {
		if _, err := writeHomeFiles(context.Background(), &homeReader{}, []string{"HOME=/home/agent"}, false, launch.HomeFiles); err != nil {
			t.Fatal(err)
		}
	}
	b, _ = os.ReadFile(want[0].Path)
	got = nil
	json.Unmarshal(b, &got)
	if wantDoc := map[string]any{"hooks": map[string]any{"Start": []any{fw}, "Stop": []any{fw}}}; !reflect.DeepEqual(got, wantDoc) {
		t.Errorf("the hook file is %s; want %v", b, wantDoc)
	}

	// An image's file that is no JSON object fails the launch.
	_, err = writeHomeFiles(context.Background(), &homeReader{base: []byte("[]")}, nil, false, launch.HomeFiles)
	if err == nil || !strings.HasPrefix(err.Error(), `Make "~/.agent/hooks.json" in the image a JSON object.`) {
		t.Errorf("an image's file that is a list: %v", err)
	}
}

// TestADescribedRuntimesHookFileIsLeftAloneWithoutAWall pins settings-file without a
// wall: no file is written and no file is bound, and the launch has one line for the
// person, since the home is theirs.
func TestADescribedRuntimesHookFileIsLeftAloneWithoutAWall(t *testing.T) {
	dir := t.TempDir()
	launch, err := agentRuntime(t).Prepare(runtimes.Attach{Launch: runtimes.Launch{Command: "agent"}, SessionDir: dir, Forwarder: []string{"/qory/forward"}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Run agent behind a wall to record its hook events: without a wall, Forager leaves ~/.agent/hooks.json as it is."}
	if !reflect.DeepEqual(launch.Lines, want) || len(launch.HomeFiles) != 0 {
		t.Errorf("lines %q, home files %+v; want %q and none", launch.Lines, launch.HomeFiles, want)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("the session's directory has %d files; want none", len(entries))
	}
}

// TestAHomeFileBelowAHomeVariableIsBoundBelowItsValue pins a home file below the value
// of a home variable: the wall binds it at that absolute path, and a variable that is
// not set fails the launch.
func TestAHomeFileBelowAHomeVariableIsBoundBelowItsValue(t *testing.T) {
	dir := t.TempDir()
	files := []runtimes.HomeFile{{Under: "hooks.json", HomeVar: "AGENT_HOME", Path: filepath.Join(dir, "home-hooks.json"),
		Write: func(base []byte) error { return os.WriteFile(filepath.Join(dir, "home-hooks.json"), base, 0o644) }}}
	bound, err := writeHomeFiles(context.Background(), &homeReader{}, []string{"AGENT_HOME=/srv/one", "AGENT_HOME=/srv/agent"}, false, files)
	if want := []wall.HomeFile{{Path: files[0].Path, Under: "/srv/agent/hooks.json"}}; err != nil || !reflect.DeepEqual(bound, want) {
		t.Errorf("bound %+v, %v; want %+v", bound, err, want)
	}
	_, err = writeHomeFiles(context.Background(), &homeReader{}, nil, false, files)
	if want := "Set AGENT_HOME to an absolute path in the launch's environment. The runtime reads its hook file below it, and AGENT_HOME is not set."; err == nil || err.Error() != want {
		t.Errorf("an unset AGENT_HOME: %v; want %s", err, want)
	}
}

// TestCodexGetsNoHomeFile pins Codex as it is: a walled launch with a forwarder gets no
// home file and no line, and keeps its command and arguments.
func TestCodexGetsNoHomeFile(t *testing.T) {
	rt, err := catalog.Lookup("codex", "")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, walled := range []bool{true, false} {
		launch, err := rt.Prepare(runtimes.Attach{Launch: runtimes.Launch{Command: "codex", Args: []string{"exec", "--json", "hi"}}, SessionDir: dir,
			Forwarder: []string{"/qory/forward"}, Walled: walled})
		if err != nil {
			t.Fatal(err)
		}
		if launch.Command != "codex" || !reflect.DeepEqual(launch.Args, []string{"exec", "--json", "hi"}) || len(launch.HomeFiles) != 0 || len(launch.Lines) != 0 {
			t.Errorf("walled %t: the launch is %+v; want the one given, with no home file and no line", walled, launch)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("the session's directory has %d files; want none", len(entries))
	}
}
