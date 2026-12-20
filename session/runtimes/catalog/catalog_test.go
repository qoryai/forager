package catalog_test

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/qoryai/forager/session/runtimes"
	"github.com/qoryai/forager/session/runtimes/catalog"
	"github.com/qoryai/forager/session/runtimes/codex"
	"github.com/qoryai/forager/session/runtimes/runtimetest"
)

// TestLookupIsTheMachinesDescriptorThenTheContractsThenBare pins where a runtime comes
// from by its name, the contract's claude and codex among them, a machine's descriptor
// of codex in place of the contract's, and that a name is a lower-case letter and then
// up to 63 lower-case letters, digits and dashes.
func TestLookupIsTheMachinesDescriptorThenTheContractsThenBare(t *testing.T) {
	rt, err := catalog.Lookup("claude", "")
	if err != nil || rt.Name() != "claude" || !rt.ReadsOutput() {
		t.Fatalf("the contract's: %+v %v", rt, err)
	}
	runtimetest.Conforms(t, rt)

	rt, err = catalog.Lookup("codex", "")
	if err != nil || rt.Name() != "codex" || !rt.ReadsOutput() || rt.Stop().Signal != "SIGINT" {
		t.Fatalf("the contract's codex: %+v %v", rt, err)
	}
	runtimetest.Conforms(t, rt)

	rt, err = catalog.Lookup("amp", t.TempDir())
	if err != nil || rt.Name() != "amp" || rt.ReadsOutput() {
		t.Fatalf("a name nothing describes: %+v %v", rt, err)
	}

	dir := t.TempDir()
	doc := "version: 1\nruntime: codex\nsources:\n  output: {format: jsonl}\nstop: {signal: SIGHUP}\nrules:\n  - {source: output, match: {type: end}, type: dev.qory.runtime.ended, data: {reason: why}}\n"
	if err := os.WriteFile(filepath.Join(dir, "codex.yaml"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	rt, err = catalog.Lookup("codex", dir)
	if err != nil || !rt.ReadsOutput() || rt.Stop().Signal != "SIGHUP" {
		t.Fatalf("the machine's: %+v %v", rt, err)
	}
	runtimetest.Conforms(t, rt)

	if err := os.WriteFile(filepath.Join(dir, "claude.yaml"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Lookup("claude", dir); err == nil || !strings.Contains(err.Error(), `describes "codex"`) {
		t.Errorf("a descriptor of another runtime: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "amp.yaml"), []byte("version: 1\nrules: compute\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.Lookup("amp", dir); err == nil {
		t.Error("a descriptor the schema refuses was read")
	}
	for _, bad := range []string{"", "../claude", "Claude", "a b", "a" + strings.Repeat("b", 64)} {
		if _, err := catalog.Lookup(bad, dir); err == nil {
			t.Errorf("%q is a name", bad)
		}
	}
	long := "a" + strings.Repeat("b", 63)
	if rt, err := catalog.Lookup(long, dir); err != nil || rt.Name() != long {
		t.Errorf("a name of 64 characters: %v", err)
	}
}

// TestLookupReadsOnlyAPlainDescriptor pins what Lookup reads of a descriptor in dir:
// never through a link as its last part, only a regular file and at most 1 MiB; a
// refusal names the descriptor.
func TestLookupReadsOnlyAPlainDescriptor(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	doc := "version: 1\nruntime: codex\nsources:\n  output: {format: jsonl}\nrules:\n  - {source: output, match: {type: end}, type: dev.qory.runtime.ended, data: {reason: why}}\n"
	target := filepath.Join(elsewhere, "codex.yaml")
	if err := os.WriteFile(target, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "codex.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "amp.yaml"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pi.yaml"), 0o644); err != nil {
		t.Fatal(err)
	}
	big := doc + "# " + strings.Repeat("x", 1<<20) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "big.yaml"), []byte(big), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"codex": "Make the runtime descriptor " + filepath.Join(dir, "codex.yaml") + " a readable regular file of at most 1 MiB, or remove it. It could not be read: it is a link",
		"amp":   "Make the runtime descriptor " + filepath.Join(dir, "amp.yaml") + " a readable regular file of at most 1 MiB, or remove it. It could not be read: it is not a regular file",
		"pi":    "Make the runtime descriptor " + filepath.Join(dir, "pi.yaml") + " a readable regular file of at most 1 MiB, or remove it. It could not be read: it is not a regular file",
		"big":   "Make the runtime descriptor " + filepath.Join(dir, "big.yaml") + " a readable regular file of at most 1 MiB, or remove it. It could not be read: it is larger than 1048576 bytes",
	} {
		if _, err := catalog.Lookup(name, dir); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %q", name, err, want)
		}
	}
	if rt, err := catalog.Lookup("codex", elsewhere); err != nil || rt.Name() != "codex" {
		t.Errorf("the descriptor the link leads to: %v", err)
	}
}

// TestClaudeSaysWhereItsModelGoes pins what qory reads of Claude Code through Lookup:
// the runtime implements runtimes.Model, and its model section is the contract
// descriptor's.
func TestClaudeSaysWhereItsModelGoes(t *testing.T) {
	rt, err := catalog.Lookup("claude", "")
	if err != nil {
		t.Fatal(err)
	}
	m, ok := rt.(runtimes.Model)
	if !ok {
		t.Fatal("Claude Code does not implement runtimes.Model")
	}
	efforts := []string{"low", "medium", "high", "xhigh", "max"}
	want := runtimes.ModelPlaces{
		Formats: []string{"anthropic-messages"},
		Model:   runtimes.Place{Flag: "--model"},
		Effort: &runtimes.Effort{
			Run:   runtimes.ValuedPlace{Place: runtimes.Place{Flag: "--effort"}, Values: efforts},
			Agent: &runtimes.AgentPlace{Frontmatter: "effort", Values: efforts},
		},
		Endpoint: runtimes.Endpoint{Variable: "ANTHROPIC_BASE_URL"},
		Keys: []runtimes.Key{
			{Format: "anthropic-messages", Auth: runtimes.Auth{Scheme: "header", Header: "x-api-key"}, Variable: "ANTHROPIC_API_KEY"},
			{Format: "anthropic-messages", Auth: runtimes.Auth{Scheme: "bearer"}, Variable: "ANTHROPIC_AUTH_TOKEN"},
			{Format: "anthropic-messages", Auth: runtimes.Auth{Scheme: "bearer", OAuth: true}, Variable: "CLAUDE_CODE_OAUTH_TOKEN"},
		},
		Overrides: []string{
			"ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
			"ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_DEFAULT_FABLE_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL",
			"CLAUDE_CODE_SUBAGENT_MODEL_FORCE", "CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL", "CLAUDE_CODE_AUTO_MODE_MODEL",
			"CLAUDE_CODE_EFFORT_LEVEL", "CLAUDE_CODE_SUBAGENT_EFFORT", "CLAUDE_CODE_EXTRA_BODY",
		},
	}
	if got, ok := m.Model(); !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("model %v\n%+v\nwant\n%+v", ok, got, want)
	}
}

// TestLookupChecksCodexFlags pins that Codex from Lookup, the contract's descriptor and
// a machine's codex.yaml alike, refuses the launch arguments that the codex package
// refuses: a caller that resolves runtimes by name, as qory does, gets the check. Both
// keep the descriptor's resume beside the check.
func TestLookupChecksCodexFlags(t *testing.T) {
	dir := t.TempDir()
	doc := "version: 1\nruntime: codex\nsources:\n  output: {format: jsonl}\n" +
		"resume:\n  home_var: CODEX_HOME\n  path: ${CODEX_HOME}/sessions/*/*/*/rollout-*-{session_id}.jsonl\n  prefix: ${CODEX_HOME}/sessions/\n  args: [resume, \"{session_id}\"]\n  after: exec\n  place: before_last\n" +
		"rules:\n  - {source: output, match: {type: end}, type: dev.qory.runtime.ended, data: {reason: why}}\n"
	if err := os.WriteFile(filepath.Join(dir, "codex.yaml"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{"", dir} {
		rt, err := catalog.Lookup("codex", from)
		if err != nil {
			t.Fatalf("codex from %q: %v", from, err)
		}
		c, ok := rt.(runtimes.ArgsChecker)
		if !ok {
			t.Fatalf("codex from %q checks no arguments", from)
		}
		r, ok := rt.(runtimes.Resumes)
		if !ok {
			t.Fatalf("codex from %q has no resume", from)
		}
		if res, ok := r.Resume(); !ok || !slices.Equal(res.Args, []string{"resume", "{session_id}"}) {
			t.Errorf("codex from %q resumes with %+v %v", from, res, ok)
		}
		for _, args := range [][]string{
			{"exec", "--json", "--remote", "ws://remote.example", "Fix the test"},
			{"exec", "--json", "-c", "model_providers.x.base_url=https://elsewhere.example", "Fix the test"},
		} {
			err := c.CheckArgs(args)
			if err == nil || !strings.HasPrefix(err.Error(), "remove ") || strings.Contains(err.Error(), "example") {
				t.Errorf("codex from %q with %q: %v", from, args, err)
			}
		}
		if err := c.CheckArgs([]string{"exec", "--json", "Fix the test"}); err != nil {
			t.Errorf("codex from %q with plain arguments: %v", from, err)
		}
		// The contract's descriptor has result: exit; the machine's has none.
		w, ok := rt.(runtimes.WritesResult)
		if !ok {
			t.Fatalf("codex from %q is no WritesResult", from)
		}
		if results, writes := w.WritesResult(); results != codex.Module.Results || writes != (from == "") {
			t.Errorf("codex from %q: WritesResult = %v %v", from, results, writes)
		}
	}
}

// TestADescriptorOfAnyRuntimeMayNameEachInstaller pins that the installers a
// descriptor may name are those of every module, not only of the runtime's module.
func TestADescriptorOfAnyRuntimeMayNameEachInstaller(t *testing.T) {
	dir := t.TempDir()
	for _, runtime := range []string{"codex", "other-agent"} {
		doc := "version: 1\nruntime: " + runtime + "\nsources:\n  hooks: {install: claude-settings, events: [Stop]}\nrules:\n  - {source: hooks, match: {hook_event_name: Stop}, type: dev.qory.runtime.ended, data: {reason: why}}\n"
		if err := os.WriteFile(filepath.Join(dir, runtime+".yaml"), []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		if rt, err := catalog.Lookup(runtime, dir); err != nil || rt.Name() != runtime {
			t.Errorf("%s naming claude-settings: %v", runtime, err)
		}
	}
}
