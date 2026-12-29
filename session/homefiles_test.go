package session

import (
	"context"
	"encoding/json"
	"errors"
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
	bound, err := writeHomeFiles(context.Background(), enc, []string{"HOME=/home/agent"}, true, nil, launch.HomeFiles)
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
		if _, err := writeHomeFiles(context.Background(), &homeReader{}, []string{"HOME=/home/agent"}, false, nil, launch.HomeFiles); err != nil {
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
	_, err = writeHomeFiles(context.Background(), &homeReader{base: []byte("[]")}, nil, false, nil, launch.HomeFiles)
	if err == nil || !strings.HasPrefix(err.Error(), `Make "~/.agent/hooks.json" a JSON object.`) {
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
	want := []string{"Run agent behind a wall to record its hook events."}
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
	bound, err := writeHomeFiles(context.Background(), &homeReader{}, []string{"AGENT_HOME=/srv/one", "AGENT_HOME=/srv/agent"}, false, nil, files)
	if want := []wall.HomeFile{{Path: files[0].Path, Under: "/srv/agent/hooks.json"}}; err != nil || !reflect.DeepEqual(bound, want) {
		t.Errorf("bound %+v, %v; want %+v", bound, err, want)
	}
	_, err = writeHomeFiles(context.Background(), &homeReader{}, nil, false, nil, files)
	if want := "Set AGENT_HOME to an absolute path in the launch's environment. The runtime reads its hook file below it, and AGENT_HOME is not set."; err == nil || err.Error() != want {
		t.Errorf("an unset AGENT_HOME: %v; want %s", err, want)
	}
}

// systemLaunch is the walled launch, with the session directory dir, of a made-up runtime
// that trusts only the hooks of /etc/agent/hooks.json.
func systemLaunch(t *testing.T, dir string) runtimes.Launch {
	t.Helper()
	doc := strings.Replace(agentDescriptor, "{home: ~/.agent/hooks.json}", "{system: /etc/agent/hooks.json}", 1) + "system_config: [/etc/agent]\n"
	rt, err := runtimes.Described("agent.yaml", []byte(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	launch, err := rt.Prepare(runtimes.Attach{Launch: runtimes.Launch{Command: "agent"}, SessionDir: dir, Forwarder: []string{"/qory/forward"}, Walled: true})
	if err != nil {
		t.Fatal(err)
	}
	return launch
}

// TestASystemHookFileIsMergedWithTheMounts pins hooks.file.system in a read-only mount
// of the session: the merged file has every member of the mount's file and every hook of
// it, in its order, then the forwarder's, the wall is asked to bind it over the mount's
// file, and nothing is read out of the image. With no such mount the image's file is
// merged.
func TestASystemHookFileIsMergedWithTheMounts(t *testing.T) {
	dir, folder := t.TempDir(), t.TempDir()
	launch := systemLaunch(t, dir)
	const harness = `{"description": "d", "later": {"n": 1}, "hooks": {"Stop": [{"command": "one && two"}, {"command": "a"}, {"command": "z"}], "Other": [{"command": "x"}]}}`
	if err := os.WriteFile(filepath.Join(folder, "hooks.json"), []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	mount := wall.Mount{Path: folder, Target: "/etc/agent", ReadOnly: true}
	merged := func(enc *homeReader, mounts ...wall.Mount) (wall.HomeFile, any) {
		t.Helper()
		bound, err := writeHomeFiles(context.Background(), enc, nil, false, mounts, launch.HomeFiles)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(bound[0].Path)
		if err != nil {
			t.Fatal(err)
		}
		var doc any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		return bound[0], doc
	}
	fw := map[string]any{"type": "command", "command": "/qory/forward", "timeout": float64(5)}
	hook := func(c string) any { return map[string]any{"command": c} }
	want := map[string]any{"description": "d", "later": map[string]any{"n": float64(1)}, "hooks": map[string]any{
		"Start": []any{fw}, "Stop": []any{hook("one && two"), hook("a"), hook("z"), fw}, "Other": []any{hook("x")}}}

	enc := &homeReader{base: []byte("not read")}
	bound, doc := merged(enc, wall.Mount{Path: dir}, mount)
	if w := (wall.HomeFile{Path: filepath.Join(dir, "home-hooks.json"), Under: "/etc/agent/hooks.json", In: "/etc/agent"}); bound != w || len(enc.read) != 0 {
		t.Errorf("bound %+v, read %+v of the image; want %+v and nothing", bound, enc.read, w)
	}
	if !reflect.DeepEqual(doc, want) {
		t.Errorf("the hook file is %v; want %v", doc, want)
	}

	// A writable mount is no exception: the image's file is read, and the wall refuses
	// the overlap.
	for _, mounts := range [][]wall.Mount{nil, {{Path: folder, Target: "/etc/agent"}}, {{Path: folder, Target: "/etc/agent-2", ReadOnly: true}}} {
		enc = &homeReader{base: []byte(harness)}
		if bound, doc = merged(enc, mounts...); bound.In != "" || len(enc.read) != 1 || !reflect.DeepEqual(doc, want) {
			t.Errorf("with %+v: bound %+v, read %+v, the hook file %v; want the image's merged", mounts, bound, enc.read, doc)
		}
	}
}

// TestAHookFileTheSessionCannotMergeStopsTheLaunch pins the hook files a launch stops
// on, each with its fix, and with no file written: the hooks in them would be lost.
func TestAHookFileTheSessionCannotMergeStopsTheLaunch(t *testing.T) {
	const path = `"/etc/agent/hooks.json"`
	for name, c := range map[string]struct {
		file func(at string) error
		want string
	}{
		"not JSON":          {content(`{"hooks": {`), "Make " + path + " a JSON object."},
		"a list":            {content(`[]`), "Make " + path + " a JSON object."},
		"hooks no object":   {content(`{"hooks": []}`), `Make "hooks" in ` + path + " an object."},
		"an event no list":  {content(`{"hooks": {"Stop": {"command": "x"}}}`), `Make "hooks.Stop" in ` + path + " a list."},
		"an event null":     {content(`{"hooks": {"Stop": null}}`), `Make "hooks.Stop" in ` + path + " a list."},
		"no file":           {func(string) error { return nil }, `Put a regular file of at most 16 MiB at "hooks.json" in `},
		"a folder":          {func(at string) error { return os.Mkdir(at, 0o755) }, `Put a regular file of at most 16 MiB at "hooks.json" in `},
		"a symbolic link":   {func(at string) error { return os.Symlink("/etc/hosts", at) }, `Put a regular file of at most 16 MiB at "hooks.json" in `},
		"a file over 16 MB": {func(at string) error { return errors.Join(content("")(at), os.Truncate(at, maxHookFile+1)) }, `Put a regular file of at most 16 MiB at "hooks.json" in `},
	} {
		t.Run(name, func(t *testing.T) {
			dir, folder := t.TempDir(), t.TempDir()
			if err := c.file(filepath.Join(folder, "hooks.json")); err != nil {
				t.Fatal(err)
			}
			_, err := writeHomeFiles(context.Background(), &homeReader{}, nil, false, []wall.Mount{{Path: folder, Target: "/etc/agent", ReadOnly: true}}, systemLaunch(t, dir).HomeFiles)
			if err == nil || !strings.HasPrefix(err.Error(), c.want) {
				t.Errorf("%v; want %s", err, c.want)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Errorf("the session's directory has %d files; want none", len(entries))
			}
		})
	}
}

// content writes a file with the text s.
func content(s string) func(string) error {
	return func(at string) error { return os.WriteFile(at, []byte(s), 0o644) }
}

// TestCodexGetsItsHookFileBehindAWall pins the launch of Codex: with a wall, the one
// given with its system hook file, which has a group with the forwarder per event;
// without a wall, the one given with a line for the person.
func TestCodexGetsItsHookFileBehindAWall(t *testing.T) {
	rt, err := catalog.Lookup("codex", "")
	if err != nil {
		t.Fatal(err)
	}
	prepare := func(dir string, walled bool) runtimes.Launch {
		t.Helper()
		launch, err := rt.Prepare(runtimes.Attach{Launch: runtimes.Launch{Command: "codex", Args: []string{"exec", "--json", "hi"}}, SessionDir: dir,
			Forwarder: []string{"/qory/forward"}, Walled: walled})
		if err != nil {
			t.Fatal(err)
		}
		if launch.Command != "codex" || !reflect.DeepEqual(launch.Args, []string{"exec", "--json", "hi"}) {
			t.Errorf("walled %t: the launch is %+v; want the command and arguments given", walled, launch)
		}
		return launch
	}

	dir := t.TempDir()
	launch := prepare(dir, true)
	bound, err := writeHomeFiles(context.Background(), &homeReader{}, nil, false, nil, launch.HomeFiles)
	if err != nil || len(bound) != 1 || bound[0].Under != "/etc/codex/hooks.json" || len(launch.Lines) != 0 {
		t.Fatalf("bound %+v, %v, lines %q; want /etc/codex/hooks.json and no line", bound, err, launch.Lines)
	}
	b, err := os.ReadFile(bound[0].Path)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Hooks map[string]any `json:"hooks"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	group := []any{map[string]any{"hooks": []any{map[string]any{"type": "command", "command": "/qory/forward", "timeout": float64(5)}}}}
	want := map[string]any{"UserPromptSubmit": group, "PreToolUse": group, "PostToolUse": group, "SubagentStart": group, "SubagentStop": group}
	if !reflect.DeepEqual(doc.Hooks, want) {
		t.Errorf("the hook file is %s; want %v", b, want)
	}

	dir = t.TempDir()
	launch = prepare(dir, false)
	if want := []string{"Run codex behind a wall to record its hook events."}; len(launch.HomeFiles) != 0 || !reflect.DeepEqual(launch.Lines, want) {
		t.Errorf("without a wall: home files %+v, lines %q; want none and %q", launch.HomeFiles, launch.Lines, want)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("the session's directory has %d files; want none", len(entries))
	}
}
