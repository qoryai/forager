package descriptor_test

import (
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/session/internal/descriptor"
)

// TestASettingsFileHookSourceIsRead pins the members of a settings-file hook source as
// Parse reads them, and the entry of one launch: each string {command} the forwarder's
// command line, each string {timeout} a number, the rest as written.
func TestASettingsFileHookSourceIsRead(t *testing.T) {
	b, err := fs.ReadFile(contracts.FS, "fixtures/descriptor/settings-file.yaml")
	if err != nil {
		t.Fatal(err)
	}
	d, err := descriptor.Parse("settings-file.yaml", b)
	if err != nil {
		t.Fatal(err)
	}
	h := d.Sources.Hooks
	if h.Install != descriptor.InstallSettingsFile || h.File == nil || h.File.Home != "${AGENT_HOME}/hooks.json" || h.Format != "json" || h.At != "hooks.{event}" ||
		!reflect.DeepEqual(h.Events, []string{"SessionStart", "Stop"}) {
		t.Errorf("the hook source is %+v", h)
	}
	want := map[string]any{"type": "command", "command": "/qory/forward hooks", "timeout": 5}
	if got := h.HookEntry("/qory/forward hooks", 5); !reflect.DeepEqual(got, want) {
		t.Errorf("the entry is %v; want %v", got, want)
	}

	if b, err = fs.ReadFile(contracts.FS, "fixtures/descriptor/settings-file-system.yaml"); err != nil {
		t.Fatal(err)
	}
	if d, err = descriptor.Parse("settings-file-system.yaml", b); err != nil {
		t.Fatal(err)
	}
	if f := d.Sources.Hooks.File; f == nil || *f != (descriptor.HookFile{System: "/etc/agent/hooks.json"}) {
		t.Errorf("the hook file is %+v; want the system path", f)
	}
}

// TestASettingsFileHookSourceIsChecked pins what Parse holds a settings-file hook source
// to beyond the schema, each refusal with its fix: file.home with no .. name, a
// variable at its start that is resume.home_var, file.system in a folder of
// system_config, one of the two alone, and an entry that holds {command}.
func TestASettingsFileHookSourceIsChecked(t *testing.T) {
	for name, want := range map[string]string{
		"descriptor-beyond-schema-hooks-file-dot-dot.yaml":     `hooks: remove the empty, . or .. name from file.home "~/../etc/hooks.json"`,
		"descriptor-beyond-schema-hooks-file-home-var.yaml":    `hooks: start file.home "${AGENT_HOME}/hooks.json" with ~/ or with ${<resume.home_var>}/`,
		"descriptor-beyond-schema-hooks-file-system.yaml":      `hooks: put file.system "/etc/other/hooks.json" in a folder of system_config`,
		"descriptor-hooks-file-two-places.yaml":                "",
		"descriptor-beyond-schema-hooks-entry-no-command.yaml": "hooks: put the string {command} in entry",
		"descriptor-hooks-file-claude-settings.yaml":           "",
		"descriptor-hooks-settings-file-no-entry.yaml":         "",
		"descriptor-hooks-at-no-event.yaml":                    "",
		"descriptor-hooks-file-absolute.yaml":                  "",
	} {
		b, err := fs.ReadFile(contracts.FS, "fixtures/invalid/"+name)
		if err != nil {
			t.Fatal(err)
		}
		_, err = descriptor.Parse(name, b)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %s", name, err, want)
		}
	}
}

// TestCodexReadsItsHooksFromItsSystemFolder pins Codex's descriptor as it is: the output
// source, a hook source whose file is /etc/codex/hooks.json, and its transcript below
// ${CODEX_HOME}/sessions/.
func TestCodexReadsItsHooksFromItsSystemFolder(t *testing.T) {
	b, err := fs.ReadFile(contracts.FS, "runtimes/codex/descriptor.yaml")
	if err != nil {
		t.Fatal(err)
	}
	d, err := descriptor.Parse("descriptor.yaml", b)
	if err != nil {
		t.Fatal(err)
	}
	if d.Sources.Output == nil || d.Sources.Output.Format != "jsonl" {
		t.Errorf("Codex's output source is %+v; want jsonl", d.Sources.Output)
	}
	h := d.Sources.Hooks
	if h == nil || h.Install != descriptor.InstallSettingsFile || h.File == nil || *h.File != (descriptor.HookFile{System: "/etc/codex/hooks.json"}) ||
		!reflect.DeepEqual(h.Events, []string{"UserPromptSubmit", "PreToolUse", "PostToolUse", "SubagentStart", "SubagentStop"}) {
		t.Errorf("Codex's hook source is %+v", h)
	}
	r := d.Resume
	if r == nil || r.HomeVar != "CODEX_HOME" || r.Prefix != "${CODEX_HOME}/sessions/" ||
		r.Path != "${CODEX_HOME}/sessions/*/*/*/rollout-*-{session_id}.jsonl" ||
		r.SubagentPath != "${CODEX_HOME}/sessions/*/*/*/rollout-*.jsonl" {
		t.Errorf("Codex's resume is %+v", r)
	}
}
