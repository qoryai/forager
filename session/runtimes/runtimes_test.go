package runtimes_test

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/session/runtimes"
	"github.com/qoryai/forager/session/runtimes/runtimetest"
)

// other is a runtime that is not Claude Code, written as data alone: it prints JSON
// lines, takes no hooks, and leaves on SIGINT.
const other = `version: 1
runtime: other-agent
sources:
  output: {format: jsonl}
stop: {signal: SIGINT, grace: 45s}
rules:
  - source: output
    match: {kind: done}
    type: dev.qory.runtime.result
    data: {result: text}
`

func TestARuntimeWrittenAsDataAlone(t *testing.T) {
	rt, err := runtimes.Described("other-agent.yaml", []byte(other), nil)
	if err != nil {
		t.Fatal(err)
	}
	runtimetest.Conforms(t, rt)
	if rt.Name() != "other-agent" || !rt.ReadsOutput() {
		t.Errorf("%s %v", rt.Name(), rt.ReadsOutput())
	}
	if s := rt.Stop(); s.Signal != "SIGINT" || s.Grace != 45*time.Second {
		t.Errorf("stop %+v", s)
	}
	events := rt.Map(runtimes.Record{Source: runtimes.SourceOutput, Record: map[string]any{"kind": "done", "text": "ok"}})
	if len(events) != 1 || events[0].Type != "dev.qory.runtime.result" || events[0].Data["result"] != "ok" {
		t.Errorf("%+v", events)
	}
	// With a forwarder and no hooks source there is still nothing to install.
	launch := runtimes.Launch{Command: "other", Args: []string{"run"}}
	got, err := rt.Prepare(runtimes.Attach{Launch: launch, SessionDir: t.TempDir(), Forwarder: []string{"q"}})
	if err != nil || got.Command != "other" || len(got.Args) != 1 {
		t.Errorf("%+v %v", got, err)
	}
}

func TestADescriptorNamesAnInstallerAndNeverBringsOne(t *testing.T) {
	doc := strings.Replace(other, "  output: {format: jsonl}\n", "  hooks: {install: claude-settings, events: [Stop]}\n", 1)
	if _, err := runtimes.Described("other-agent.yaml", []byte(doc), nil); err == nil || !strings.Contains(err.Error(), "not one Forager implements") {
		t.Errorf("an installer the caller does not give: %v", err)
	}
	called := false
	rt, err := runtimes.Described("other-agent.yaml", []byte(doc), map[string]runtimes.Installer{
		"claude-settings": func(events []string, a runtimes.Attach) (runtimes.Launch, error) {
			called = len(events) == 1 && events[0] == "Stop"
			return a.Launch, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.Prepare(runtimes.Attach{SessionDir: t.TempDir(), Forwarder: []string{"q"}}); err != nil || !called {
		t.Errorf("the installer was not asked: %v", err)
	}
	for _, bad := range []string{"stop: {signal: SIGKILL}", "stop: {grace: soon}", "stop: {}", "stop: {signal: SIGINT, then: SIGTERM}"} {
		if _, err := runtimes.Described("other-agent.yaml", []byte(strings.Replace(other, "stop: {signal: SIGINT, grace: 45s}", bad, 1)), nil); err == nil {
			t.Errorf("%s was read", bad)
		}
	}
}

func TestABareRuntimeIsRunAndNotRead(t *testing.T) {
	rt := runtimes.Bare("codex")
	runtimetest.Conforms(t, rt)
	if rt.Name() != "codex" || rt.ReadsOutput() || rt.Stop() != (runtimes.Stop{}) {
		t.Errorf("%+v", rt)
	}
	if rt.Headless([]string{"-p", "hi"}) {
		t.Error("a bare runtime knows nothing of its arguments, so none is headless")
	}
	if _, ok := rt.(runtimes.InstallRequired); ok {
		t.Error("a bare runtime requires an installed folder")
	}
}

// TestTheDescriptorSaysWhichArgumentsMeanHeadless pins the matching rule: a short
// argument is the whole token, a long one the token or its --name=value form, tokens
// are compared one by one, and no flag grammar is parsed. A descriptor without the
// section leaves the decision to the caller.
func TestTheDescriptorSaysWhichArgumentsMeanHeadless(t *testing.T) {
	doc := strings.Replace(other, "stop: {signal: SIGINT, grace: 45s}\n", "headless: {args: [\"-p\", \"--print\"]}\n", 1)
	rt, err := runtimes.Described("other-agent.yaml", []byte(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	runtimetest.Conforms(t, rt)
	for _, c := range []struct {
		args []string
		want bool
	}{
		{nil, false},
		{[]string{}, false},
		{[]string{"-p"}, true},
		{[]string{"-p", "Reply pong"}, true},
		{[]string{"--model", "opus", "-p", "hi"}, true},
		{[]string{"--print"}, true},
		{[]string{"--print=x"}, true},
		{[]string{"--print="}, true},
		{[]string{"-print"}, false},
		{[]string{"--printer"}, false},
		{[]string{"-px"}, false},
		{[]string{"-p="}, false},
		{[]string{"Reply pong"}, false},
		{[]string{"--", "-p"}, true},
		// A value that spells a named argument counts: tokens are compared, not parsed.
		{[]string{"--model", "-p"}, true},
	} {
		if got := rt.Headless(c.args); got != c.want {
			t.Errorf("Headless(%q) = %v", c.args, got)
		}
	}
	without, err := runtimes.Described("other-agent.yaml", []byte(other), nil)
	if err != nil {
		t.Fatal(err)
	}
	if without.Headless([]string{"-p"}) {
		t.Error("a descriptor without the section infers nothing")
	}
	for _, bad := range []string{"headless: {}", "headless: {args: []}", "headless: {args: [\"-p\", \"-p\"]}", "headless: {args: [\"\"]}", "headless: {args: [\"-p\"], env: [X]}"} {
		if _, err := runtimes.Described("other-agent.yaml", []byte(strings.Replace(other, "stop: {signal: SIGINT, grace: 45s}", bad, 1)), nil); err == nil {
			t.Errorf("%s was read", bad)
		}
	}
}

// TestADescriptorDeclaresItsSecretsThroughTheOptionalInterface pins the Go API of a
// runtime's secrets: a described runtime implements runtimes.Secrets with its
// descriptor's section, empty when it has none; a bare one does not; and what a caller
// does to the lists it receives changes nothing of the runtime's.
func TestADescriptorDeclaresItsSecretsThroughTheOptionalInterface(t *testing.T) {
	doc := other + `secrets:
  declares:
    - {id: key, title: A key, name: OTHER_KEY, hosts: [api.example.com], paths: [/v2/*], auth: {scheme: header, header: x-key}}
    - {id: login, title: A login, name: OTHER_LOGIN, hosts: [api.example.com], auth: {scheme: bearer}}
  one_of:
    - {id: credential, required: true, of: [key, login]}
  reserves: [OTHER_SESSION]
  denies: [OTHER_BASE_URL]
  credential_files: [~/.other/login.json]
`
	rt, err := runtimes.Described("other-agent.yaml", []byte(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := rt.(runtimes.Secrets)
	if !ok {
		t.Fatal("a described runtime does not implement runtimes.Secrets")
	}
	want := runtimes.Declarations{
		Declares: []runtimes.Declaration{
			{ID: "key", Title: "A key", Name: "OTHER_KEY", Hosts: []string{"api.example.com"}, Paths: []string{"/v2/*"}, Auth: runtimes.Auth{Scheme: "header", Header: "x-key"}},
			{ID: "login", Title: "A login", Name: "OTHER_LOGIN", Hosts: []string{"api.example.com"}, Auth: runtimes.Auth{Scheme: "bearer"}},
		},
		OneOf:           []runtimes.Group{{ID: "credential", Required: true, Of: []string{"key", "login"}}},
		Reserves:        []string{"OTHER_SESSION"},
		Denies:          []string{"OTHER_BASE_URL"},
		CredentialFiles: []string{"~/.other/login.json"},
	}
	got := s.Secrets()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("secrets\n%+v\nwant\n%+v", got, want)
	}
	got.Declares[0].Hosts[0] = "changed.example.com"
	got.OneOf[0].Of[0] = "changed"
	got.Reserves[0] = "CHANGED"
	if again := s.Secrets(); !reflect.DeepEqual(again, want) {
		t.Errorf("a change to the lists returned reached the runtime: %+v", again)
	}

	plain, err := runtimes.Described("other-agent.yaml", []byte(other), nil)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := plain.(runtimes.Secrets); !ok || !reflect.DeepEqual(s.Secrets(), runtimes.Declarations{}) {
		t.Errorf("a descriptor without secrets declares %v", s)
	}
	if _, ok := runtimes.Bare("other-agent").(runtimes.Secrets); ok {
		t.Error("a bare runtime declares secrets")
	}
}

// TestADescriptorSaysWhereItsModelGoesThroughTheOptionalInterface pins the Go API of a
// runtime's model section: a described runtime implements runtimes.Model, which reports
// the section and true, or false when the descriptor has none; a bare runtime does not
// implement it; and what a caller does to the lists it receives changes nothing of the
// runtime's.
func TestADescriptorSaysWhereItsModelGoesThroughTheOptionalInterface(t *testing.T) {
	doc := other + `model:
  formats: [openai-responses, openai-chat]
  model: {setting: agent.model}
  agent: {toml: model}
  effort:
    run: {flag: --effort, values: [low, high]}
    agent: {toml: model_reasoning_effort, values: [low, high, max]}
  endpoint: {variable: OTHER_BASE_URL}
  overrides: [OTHER_MODEL]
`
	rt, err := runtimes.Described("other-agent.yaml", []byte(doc), nil)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := rt.(runtimes.Model)
	if !ok {
		t.Fatal("a described runtime does not implement runtimes.Model")
	}
	want := runtimes.ModelPlaces{
		Formats: []string{"openai-responses", "openai-chat"},
		Model:   runtimes.Place{Setting: "agent.model"},
		Agent:   &runtimes.AgentKey{TOML: "model"},
		Effort: &runtimes.Effort{
			Run:   runtimes.ValuedPlace{Place: runtimes.Place{Flag: "--effort"}, Values: []string{"low", "high"}},
			Agent: &runtimes.AgentPlace{TOML: "model_reasoning_effort", Values: []string{"low", "high", "max"}},
		},
		Endpoint:  runtimes.Endpoint{Variable: "OTHER_BASE_URL"},
		Overrides: []string{"OTHER_MODEL"},
	}
	got, ok := m.Model()
	if !ok || !reflect.DeepEqual(got, want) {
		t.Fatalf("model %v\n%+v\nwant\n%+v", ok, got, want)
	}
	got.Formats[0] = "gemini"
	got.Effort.Run.Values[0] = "changed"
	got.Effort.Agent.Values[0] = "changed"
	got.Effort.Agent.TOML = "changed"
	got.Agent.TOML = "changed"
	got.Overrides[0] = "CHANGED"
	if again, _ := m.Model(); !reflect.DeepEqual(again, want) {
		t.Errorf("a change to what Model returned reached the runtime: %+v", again)
	}

	plain, err := runtimes.Described("other-agent.yaml", []byte(other), nil)
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := plain.(runtimes.Model); !ok {
		t.Error("a described runtime without a model section does not implement runtimes.Model")
	} else if got, ok := m.Model(); ok || !reflect.DeepEqual(got, runtimes.ModelPlaces{}) {
		t.Errorf("a descriptor without a model section reports %v, %+v", ok, got)
	}
	if _, ok := runtimes.Bare("other-agent").(runtimes.Model); ok {
		t.Error("a bare runtime implements runtimes.Model")
	}
}

// TestOnlyADescriptorWithParentIsParents pins that a runtime written as data reports
// links only when its descriptor has a parent member, so the session keeps no start
// back for a runtime that never links one; and that such a runtime still declares its
// secrets and model.
func TestOnlyADescriptorWithParentIsParents(t *testing.T) {
	rt, err := runtimes.Described("other-agent.yaml", []byte(other), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rt.(runtimes.Parents); ok {
		t.Error("a descriptor without parent is Parents")
	}
	withParent := strings.Replace(other, "rules:\n", "parent: {source: output, match: {kind: line}, agent_id: agent, tool_use_id: call}\n"+
		"model: {formats: [anthropic-messages], model: {flag: --model}, endpoint: {variable: OTHER_BASE_URL}}\nrules:\n", 1)
	rt, err = runtimes.Described("other-agent.yaml", []byte(withParent), nil)
	if err != nil {
		t.Fatal(err)
	}
	runtimetest.Conforms(t, rt)
	p, ok := rt.(runtimes.Parents)
	if !ok {
		t.Fatal("a descriptor with parent is not Parents")
	}
	agent, call, ok := p.Link(runtimes.Record{Source: runtimes.SourceOutput, Record: map[string]any{"kind": "line", "agent": "a1", "call": "c1"}})
	if !ok || agent != "a1" || call != "c1" {
		t.Errorf("Link = %q %q %v", agent, call, ok)
	}
	if m, ok := rt.(runtimes.Model); !ok {
		t.Error("a descriptor with parent lost its model")
	} else if places, ok := m.Model(); !ok || places.Endpoint.Variable != "OTHER_BASE_URL" {
		t.Errorf("model %+v %v", places, ok)
	}
	if _, ok := rt.(runtimes.Secrets); !ok {
		t.Error("a descriptor with parent is no Secrets")
	}
}

// TestADescriptorSetsItsFixedVariablesInEveryLaunch pins that Prepare sets a
// descriptor's fixed variables in the launch's Env, sorted by name, with or without a
// forwarder: in place of the installer's value of one, after the installer's other
// variables. The installer gets them in Fixed, NAME=value and sorted, and the caller's
// denied variables as they are.
func TestADescriptorSetsItsFixedVariablesInEveryLaunch(t *testing.T) {
	doc := strings.Replace(other, "  output: {format: jsonl}\n", "  hooks: {install: claude-settings, events: [Stop]}\n", 1) +
		"fixed: {OTHER_QUIET: \"1\", OTHER_ALSO: \"a=b\"}\n"
	var denied, fixed []string
	rt, err := runtimes.Described("other-agent.yaml", []byte(doc), map[string]runtimes.Installer{
		"claude-settings": func(_ []string, a runtimes.Attach) (runtimes.Launch, error) {
			denied, fixed = a.DeniedVariables, a.Fixed
			l := a.Launch
			l.Env = []string{"OTHER_QUIET=0", "OTHER_SET=x"}
			return l, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	callers := []string{"OTHER_DENIED"}
	launch := runtimes.Launch{Command: "other", Args: []string{"run"}}
	got, err := rt.Prepare(runtimes.Attach{Launch: launch, SessionDir: t.TempDir(), Forwarder: []string{"q"}, DeniedVariables: callers})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"OTHER_SET=x", "OTHER_ALSO=a=b", "OTHER_QUIET=1"}; !reflect.DeepEqual(got.Env, want) {
		t.Errorf("with a forwarder, Env %q; want %q", got.Env, want)
	}
	if !reflect.DeepEqual(denied, callers) || !reflect.DeepEqual(callers, []string{"OTHER_DENIED"}) {
		t.Errorf("the installer got DeniedVariables %q; want the caller's %q", denied, callers)
	}
	if want := []string{"OTHER_ALSO=a=b", "OTHER_QUIET=1"}; !reflect.DeepEqual(fixed, want) {
		t.Errorf("the installer got Fixed %q; want %q", fixed, want)
	}
	got, err = rt.Prepare(runtimes.Attach{Launch: launch, SessionDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"OTHER_ALSO=a=b", "OTHER_QUIET=1"}; got.Command != "other" || !reflect.DeepEqual(got.Args, []string{"run"}) || !reflect.DeepEqual(got.Env, want) {
		t.Errorf("without a forwarder, the launch %+v; want Env %q", got, want)
	}
	runtimetest.Conforms(t, rt)
}

// TestADescriptorSaysHowItResumesThroughTheOptionalInterface pins that a descriptor's
// resume reaches the session through [runtimes.Resumes], as a copy, with or without
// parent, and that a descriptor without it reports none.
func TestADescriptorSaysHowItResumesThroughTheOptionalInterface(t *testing.T) {
	rt, err := runtimes.Described("other-agent.yaml", []byte(other), nil)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := rt.(runtimes.Resumes); !ok {
		t.Fatal("a described runtime is no Resumes")
	} else if got, ok := r.Resume(); ok {
		t.Errorf("a descriptor without resume: %+v", got)
	}
	resume := "resume: {path_from: transcript_path, path: '~/.other/s/{session_id}.jsonl', prefix: '~/.other/s/', args: [--resume, '{session_id}']}\n"
	for name, doc := range map[string]string{
		"without parent": strings.Replace(other, "rules:\n", resume+"rules:\n", 1),
		"with parent":    strings.Replace(other, "rules:\n", resume+"parent: {source: output, match: {kind: line}, agent_id: agent, tool_use_id: call}\nrules:\n", 1),
	} {
		rt, err := runtimes.Described("other-agent.yaml", []byte(doc), nil)
		if err != nil {
			t.Fatal(err)
		}
		r, ok := rt.(runtimes.Resumes)
		if !ok {
			t.Fatalf("%s: no Resumes", name)
		}
		got, ok := r.Resume()
		want := runtimes.Resume{PathFrom: "transcript_path", Path: "~/.other/s/{session_id}.jsonl", Prefix: "~/.other/s/", Args: []string{"--resume", "{session_id}"}}
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: Resume = %+v %v; want %+v", name, got, ok, want)
		}
		got.Args[0] = "changed"
		if again, _ := r.Resume(); again.Args[0] != "--resume" {
			t.Errorf("%s: a change to the returned args reached the runtime", name)
		}
	}
}

// TestADescriptorListsItsFoldersAndPrefixesThroughTheOptionalInterfaces pins
// SystemConfigPaths, ProtectedFolders and EnvPrefixes: nil for a descriptor without
// system_config, protected_folders and env_prefixes, the lists in the descriptor's order
// for one with them, with or without parent, and a copy each time.
func TestADescriptorListsItsFoldersAndPrefixesThroughTheOptionalInterfaces(t *testing.T) {
	type lists struct{ system, protected, prefixes []string }
	read := func(t *testing.T, doc string) lists {
		t.Helper()
		rt, err := runtimes.Described("other-agent.yaml", []byte(doc), nil)
		if err != nil {
			t.Fatal(err)
		}
		s, ok1 := rt.(runtimes.SystemConfigPaths)
		p, ok2 := rt.(runtimes.ProtectedFolders)
		e, ok3 := rt.(runtimes.EnvPrefixes)
		if !ok1 || !ok2 || !ok3 {
			t.Fatalf("a described runtime is SystemConfigPaths %v, ProtectedFolders %v, EnvPrefixes %v", ok1, ok2, ok3)
		}
		got := lists{s.SystemConfigPaths(), p.ProtectedFolders(), e.EnvPrefixes()}
		if len(got.system) > 0 {
			got.system[0], got.protected[0], got.prefixes[0] = "changed", "changed", "changed"
			again := lists{s.SystemConfigPaths(), p.ProtectedFolders(), e.EnvPrefixes()}
			if again.system[0] == "changed" || again.protected[0] == "changed" || again.prefixes[0] == "changed" {
				t.Error("a change to a returned list reached the runtime")
			}
			return again
		}
		return got
	}
	if got := read(t, other); got.system != nil || got.protected != nil || got.prefixes != nil {
		t.Errorf("a descriptor without the lists: %+v", got)
	}
	members := "system_config: [/etc/other-agent, /opt/other/etc]\nprotected_folders: [.other]\nenv_prefixes: [OTHER_, OTHER_AGENT_]\n"
	want := lists{[]string{"/etc/other-agent", "/opt/other/etc"}, []string{".other"}, []string{"OTHER_", "OTHER_AGENT_"}}
	for name, doc := range map[string]string{
		"without parent": strings.Replace(other, "rules:\n", members+"rules:\n", 1),
		"with parent":    strings.Replace(other, "rules:\n", members+"parent: {source: output, match: {kind: line}, agent_id: agent, tool_use_id: call}\nrules:\n", 1),
	} {
		if got := read(t, doc); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v; want %+v", name, got, want)
		}
	}
}

// noResults is a [runtimes.Results] that reads nothing.
type noResults struct{}

func (noResults) Baseline(runtimes.Files) (runtimes.Baseline, string) { return nil, "" }

func (noResults) Usage(runtimes.Files, runtimes.Baseline, string) (map[string]any, string) {
	return nil, ""
}

// TestADescriptorWithResultExitWritesResult pins result: exit through the optional
// interface: with it, WritesResult is true with the module's Results, also with none
// and also with a parent; without it, false.
func TestADescriptorWithResultExitWritesResult(t *testing.T) {
	exit := strings.Replace(other, "rules:\n", "result: exit\nrules:\n", 1)
	parented := strings.Replace(exit, "rules:\n", "parent: {source: output, match: {kind: line}, agent_id: agent, tool_use_id: call}\nrules:\n", 1)
	for _, c := range []struct {
		name, doc string
		results   runtimes.Results
		writes    bool
	}{
		{"result: exit", exit, noResults{}, true},
		{"result: exit, no Results", exit, nil, true},
		{"result: exit, a parent", parented, noResults{}, true},
		{"no result", other, noResults{}, false},
	} {
		rt, err := runtimes.DescribedWith("other-agent.yaml", []byte(c.doc), runtimes.Module{Results: c.results})
		if err != nil {
			t.Fatal(err)
		}
		w, ok := rt.(runtimes.WritesResult)
		if !ok {
			t.Fatalf("%s: no WritesResult", c.name)
		}
		if got, writes := w.WritesResult(); writes != c.writes || got != c.results {
			t.Errorf("%s: WritesResult = %v %v; want %v %v", c.name, got, writes, c.results, c.writes)
		}
	}
	if _, err := runtimes.Described("other-agent.yaml", []byte(strings.Replace(other, "rules:\n", "result: line\nrules:\n", 1)), nil); err == nil {
		t.Error("result: line passed the schema")
	}
}
