package variables_test

import (
	"cmp"
	"encoding/json"
	"errors"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/session/internal/variables"
)

// claude is what the Claude Code descriptor declares and denies, as a run passes it.
var claude = variables.Inputs{
	RuntimeDenies: []string{"ANTHROPIC_BASE_URL", "CLAUDE_CONFIG_DIR"},
	Runtime:       []string{"ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN"},
}

// resolve resolves in for the agent's container. Behind a wall, each name of the
// server's, the run's and the machine's values is passed as AGENT_ and the name, as a
// walled run passes a variable for the agent, but the server's QORY_RUN_SYSTEM and
// QORY_RUN_REPOSITORIES, which reach the agent by these names: the agent gets each
// value by the name the test writes. Without a wall the names are passed as they are.
func resolve(t *testing.T, in variables.Inputs) variables.Resolved {
	t.Helper()
	return resolveAsPassed(t, forAgent(in))
}

// forAgent is in with the names a walled run passes for the agent ([resolve]).
func forAgent(in variables.Inputs) variables.Inputs {
	if !in.Walled {
		return in
	}
	if in.Server != nil {
		server := map[string]string{}
		for name, v := range in.Server {
			if name != "QORY_RUN_SYSTEM" && name != "QORY_RUN_REPOSITORIES" {
				name = variables.AgentPrefix + name
			}
			server[name] = v
		}
		in.Server = server
	}
	prefixed := func(env []string) []string {
		var out []string
		for _, kv := range env {
			out = append(out, variables.AgentPrefix+kv)
		}
		return out
	}
	in.Run, in.Machine = prefixed(in.Run), prefixed(in.Machine)
	return in
}

// resolveAsPassed resolves in with each name as the test writes it.
func resolveAsPassed(t *testing.T, in variables.Inputs) variables.Resolved {
	t.Helper()
	got, err := variables.Resolve(in)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func want(t *testing.T, what string, got, want []string) {
	t.Helper()
	if want == nil {
		want = []string{}
	}
	if got == nil || !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

// record is the record of a resolution, one line per name: the name, the source that
// won after <- when one did, and each loss as source:why. A name a value was passed by
// follows its source after ~, unless it is AGENT_ and the entry's name, as [resolve]
// passes it.
func record(applied []variables.Entry) []string {
	out := []string{}
	for _, e := range applied {
		given := func(g string) string {
			if g == "" || g == variables.AgentPrefix+e.Name {
				return ""
			}
			return "~" + g
		}
		line := e.Name
		if e.From != "" {
			line += "<-" + e.From + given(e.Given)
		}
		for _, l := range e.Lost {
			line += " " + l.From + ":" + l.Why + given(l.Given)
		}
		if e.Kept != nil {
			line += " " + e.Kept.Why + ":" + e.Kept.Credential
		}
		out = append(out, line)
	}
	return out
}

// TestTheHighestRungWins pins the order of the sources, name by name, the highest
// first: the fixed names, the server's, the run's, the machine's, the harness's
// defaults, the inherited environment. Each pair that can collide is here, the losing
// value is out of Env and in the record with overridden, a fixed name wins over every
// other source with fixed, and within one source a later value replaces an earlier
// one.
func TestTheHighestRungWins(t *testing.T) {
	for _, tc := range []struct {
		name   string
		in     variables.Inputs
		env    []string
		record []string
	}{
		{"apiary over run", variables.Inputs{Server: map[string]string{"LOG_LEVEL": "info"}, Run: []string{"LOG_LEVEL=debug"}},
			[]string{"LOG_LEVEL=info"}, []string{"LOG_LEVEL<-apiary run:overridden"}},
		{"run over machine", variables.Inputs{Run: []string{"BUILD_NUMBER=7"}, Machine: []string{"BUILD_NUMBER=1"}},
			[]string{"BUILD_NUMBER=7"}, []string{"BUILD_NUMBER<-run machine:overridden"}},
		{"machine over harness", variables.Inputs{Machine: []string{"HARNESS_PROFILE=ci"}, Defaults: []string{"HARNESS_PROFILE=nextjs"}},
			[]string{"HARNESS_PROFILE=ci"}, []string{"HARNESS_PROFILE<-machine harness:overridden"}},
		{"harness over shell", variables.Inputs{Defaults: []string{"HARNESS_PROFILE=nextjs"}, Shell: []string{"HARNESS_PROFILE=python", "HOME=/home/dev"}},
			[]string{"HARNESS_PROFILE=nextjs"}, []string{"HARNESS_PROFILE<-harness shell:overridden"}},
		{"apiary over harness", variables.Inputs{Server: map[string]string{"HARNESS_PROFILE": "python"}, Defaults: []string{"HARNESS_PROFILE=nextjs"}},
			[]string{"HARNESS_PROFILE=python"}, []string{"HARNESS_PROFILE<-apiary harness:overridden"}},
		{"apiary over shell", variables.Inputs{Server: map[string]string{"NODE_ENV": "test"}, Shell: []string{"NODE_ENV=development"}},
			[]string{"NODE_ENV=test"}, []string{"NODE_ENV<-apiary shell:overridden"}},
		{"every source on one name", variables.Inputs{
			Server: map[string]string{"LOG_LEVEL": "info"}, Run: []string{"LOG_LEVEL=debug"}, Machine: []string{"LOG_LEVEL=warn"},
			Defaults: []string{"LOG_LEVEL=error"}, Shell: []string{"LOG_LEVEL=trace"},
		}, []string{"LOG_LEVEL=info"}, []string{"LOG_LEVEL<-apiary run:overridden machine:overridden harness:overridden shell:overridden"}},
		{"fixed over each", variables.Inputs{
			Fixed:  []string{"CODEX_HOME=/run/home"},
			Server: map[string]string{"CODEX_HOME": "a"}, Run: []string{"CODEX_HOME=b"}, Machine: []string{"CODEX_HOME=c"},
			Defaults: []string{"CODEX_HOME=d"}, Shell: []string{"CODEX_HOME=e"},
		}, nil, []string{"CODEX_HOME<-fixed apiary:fixed run:fixed machine:fixed harness:fixed shell:fixed"}},
		{"Forager's names and a placeholder are fixed", variables.Inputs{
			Own: []string{"CLAUDE_SETTINGS_HINT"}, Placeholders: []string{"GITHUB_TOKEN"},
			Server: map[string]string{"CLAUDE_SETTINGS_HINT": "x", "GITHUB_TOKEN": "x"}, Machine: []string{"CLAUDE_SETTINGS_HINT=y"},
		}, nil, []string{"CLAUDE_SETTINGS_HINT<-fixed apiary:fixed machine:fixed", "GITHUB_TOKEN<-fixed apiary:denied"}},
		{"a later value of one source replaces an earlier", variables.Inputs{Run: []string{"A=1", "B=2", "A=3"}, Machine: []string{"C=1", "C=2"}},
			[]string{"A=3", "B=2", "C=2"}, []string{"A<-run", "B<-run", "C<-machine"}},
		{"names compare exactly", variables.Inputs{Server: map[string]string{"Region": "eu"}, Run: []string{"REGION=us"}},
			[]string{"REGION=us", "Region=eu"}, []string{"REGION<-run", "Region<-apiary"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.in.Walled = true
			got := resolve(t, tc.in)
			want(t, "env", got.Env, tc.env)
			want(t, "record", record(got.Applied), tc.record)
		})
	}
}

// TestTheDenyListCoversEverySourceBelowTheFixedNames pins the deny list over the
// server's, the run's, the machine's and the harness's defaults alike: the built-in
// names and patterns in any case, the runtime's denies and the node's own entries. A
// denied value is left out and in the record with denied, and the inherited
// environment's value, which no entry matches against, then applies.
func TestTheDenyListCoversEverySourceBelowTheFixedNames(t *testing.T) {
	in := claude
	in.Walled = true
	in.Deny = []string{"LEGACY_SETTING", "ACME_*_KEY"}
	in.Server = map[string]string{"PATH": "/srv", "no_proxy": "x", "NODE_USE_ENV_PROXY": "0", "QORY_ANYTHING": "x", "ANTHROPIC_BASE_URL": "x", "legacy_setting": "x", "ACME_SIGNING_KEY": "x", "NODE_ENV": "test"}
	in.Run = []string{"PATH=/run", "DOCKER_HOST=x", "CLAUDE_CONFIG_DIR=x", "ACME__KEY=x", "PATHS=kept"}
	in.Machine = []string{"PATH=/machine", "SSL_CERT_DIR=x", "anthropic_base_url=x", "LEGACY_SETTING=x"}
	in.Defaults = []string{"PATH=/harness", "Http_Proxy=x", "CLAUDE_CONFIG_DIR=x", "ACME_SIGNING_KEY=x"}
	in.Shell = []string{"PATH=/usr/bin:/bin"}
	got := resolve(t, in)
	want(t, "env", got.Env, []string{"NODE_ENV=test", "PATHS=kept"})
	want(t, "record", record(got.Applied), []string{
		"ACME_SIGNING_KEY apiary:denied harness:denied",
		"ACME__KEY run:denied",
		"ANTHROPIC_BASE_URL apiary:denied",
		"CLAUDE_CONFIG_DIR run:denied harness:denied",
		"DOCKER_HOST run:denied",
		"Http_Proxy harness:denied",
		"LEGACY_SETTING machine:denied",
		"NODE_ENV<-apiary",
		"NODE_USE_ENV_PROXY apiary:denied",
		"PATH<-shell apiary:denied run:denied machine:denied harness:denied",
		"PATHS<-run",
		"QORY_ANYTHING apiary:denied",
		"SSL_CERT_DIR machine:denied",
		"anthropic_base_url machine:denied",
		"legacy_setting apiary:denied",
		"no_proxy apiary:denied",
	})
}

// TestTheLoadersAndHomeAreDenied pins the built-in entries NODE_OPTIONS, BUN_OPTIONS,
// LD_PRELOAD, BASH_ENV and HOME: a value of each from the server, the run (--env), the machine
// (wall.env), the harness's defaults or the harness's computed values is left out and
// recorded as denied, and the inherited environment's value then applies.
func TestTheLoadersAndHomeAreDenied(t *testing.T) {
	for _, name := range []string{"NODE_OPTIONS", "BUN_OPTIONS", "LD_PRELOAD", "BASH_ENV", "HOME", "home"} {
		for _, tc := range []struct {
			source string
			set    func(in *variables.Inputs)
		}{
			{"apiary", func(in *variables.Inputs) { in.Server = map[string]string{name: "/x"} }},
			{"run", func(in *variables.Inputs) { in.Run = []string{name + "=/x"} }},
			{"machine", func(in *variables.Inputs) { in.Machine = []string{name + "=/x"} }},
			{"harness", func(in *variables.Inputs) { in.Defaults = []string{name + "=/x"} }},
			{"fixed", func(in *variables.Inputs) { in.Fixed = []string{name + "=/x"} }},
		} {
			t.Run(name+" from "+tc.source, func(t *testing.T) {
				in := claude
				in.Walled = true
				tc.set(&in)
				in.Shell = []string{name + "=/inherited"}
				got := resolve(t, in)
				want(t, "env", got.Env, nil)
				want(t, "fixed", got.Fixed, nil)
				want(t, "record", record(got.Applied), []string{name + "<-shell " + tc.source + ":denied"})
			})
		}
	}
}

// TestTheHarnesssComputedValuesTakeTheBuiltinListAlone pins the deny list on the
// values the harness computes: an entry of denied-variables.json leaves one out, and
// the record lists it as a fixed value denied; the runtime's denies and the node's own
// entries leave it in, and it then wins over every other source of its name.
func TestTheHarnesssComputedValuesTakeTheBuiltinListAlone(t *testing.T) {
	in := claude
	in.Walled = true
	in.Deny = []string{"LEGACY_SETTING"}
	in.Fixed = []string{"DOCKER_HOST=unix:///run/home/docker.sock", "NODE_EXTRA_CA_CERTS=/run/home/ca.pem", "CLAUDE_CONFIG_DIR=/run/home/.claude", "LEGACY_SETTING=/run/home/legacy", "CODEX_HOME=/run/home"}
	in.Server = map[string]string{"LEGACY_SETTING": "x"}
	in.Run = []string{"DOCKER_HOST=x"}
	got := resolve(t, in)
	want(t, "fixed", got.Fixed, []string{"CLAUDE_CONFIG_DIR=/run/home/.claude", "LEGACY_SETTING=/run/home/legacy", "CODEX_HOME=/run/home"})
	want(t, "env", got.Env, nil)
	want(t, "record", record(got.Applied), []string{
		"DOCKER_HOST fixed:denied run:denied",
		"LEGACY_SETTING<-fixed apiary:denied",
		"NODE_EXTRA_CA_CERTS fixed:denied",
	})
}

// overrides is what the Claude Code descriptor's model section lists in overrides: the
// variables that would override the model or effort a composer writes.
var overrides = []string{
	"ANTHROPIC_MODEL", "ANTHROPIC_DEFAULT_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_SONNET_MODEL",
	"ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_DEFAULT_FABLE_MODEL", "ANTHROPIC_SMALL_FAST_MODEL",
	"CLAUDE_CODE_SUBAGENT_MODEL", "CLAUDE_CODE_SUBAGENT_MODEL_FORCE", "CLAUDE_CODE_WORKFLOW_SUBAGENT_MODEL",
	"CLAUDE_CODE_AUTO_MODE_MODEL", "CLAUDE_CODE_EFFORT_LEVEL", "CLAUDE_CODE_SUBAGENT_EFFORT", "CLAUDE_CODE_EXTRA_BODY",
}

// TestAWalledRunLeavesTheOverridesOut pins the runtime's overrides behind a wall: each
// name's value from the server, the run, the machine, the harness's defaults and the
// harness's computed values is left out and recorded as denied, and the inherited
// environment's value, which no entry matches against, then applies. Without a wall
// the overrides leave nothing out: the run's value applies, and under accept the
// server's.
func TestAWalledRunLeavesTheOverridesOut(t *testing.T) {
	for _, name := range overrides {
		for _, tc := range []struct {
			source string
			set    func(in *variables.Inputs)
		}{
			{"apiary", func(in *variables.Inputs) { in.Server = map[string]string{name: "x"} }},
			{"run", func(in *variables.Inputs) { in.Run = []string{name + "=x"} }},
			{"machine", func(in *variables.Inputs) { in.Machine = []string{name + "=x"} }},
			{"harness", func(in *variables.Inputs) { in.Defaults = []string{name + "=x"} }},
			{"fixed", func(in *variables.Inputs) { in.Fixed = []string{name + "=x"} }},
		} {
			t.Run(name+" from "+tc.source, func(t *testing.T) {
				in := claude
				in.Overrides = overrides
				in.Walled = true
				tc.set(&in)
				got := resolve(t, in)
				want(t, "env", got.Env, nil)
				want(t, "fixed", got.Fixed, nil)
				want(t, "record", record(got.Applied), []string{name + " " + tc.source + ":denied"})

				in.Shell = []string{name + "=inherited"}
				got = resolve(t, in)
				want(t, "env with the inherited value", got.Env, nil)
				want(t, "record with the inherited value", record(got.Applied), []string{name + "<-shell " + tc.source + ":denied"})
			})
		}
	}
	in := claude
	in.Overrides = overrides
	in.Run = []string{"ANTHROPIC_MODEL=from-the-run", "CLAUDE_CODE_EFFORT_LEVEL=low"}
	in.Fixed = []string{"ANTHROPIC_SMALL_FAST_MODEL=computed"}
	got := resolve(t, in)
	want(t, "unwalled env", got.Env, []string{"ANTHROPIC_MODEL=from-the-run", "CLAUDE_CODE_EFFORT_LEVEL=low"})
	want(t, "unwalled fixed", got.Fixed, []string{"ANTHROPIC_SMALL_FAST_MODEL=computed"})
	want(t, "unwalled record", record(got.Applied), []string{"ANTHROPIC_MODEL<-run", "CLAUDE_CODE_EFFORT_LEVEL<-run"})
	in.Unwalled = variables.Accept
	in.Server = map[string]string{"ANTHROPIC_MODEL": "from-the-server"}
	got = resolve(t, in)
	want(t, "unwalled env under accept", got.Env, []string{"ANTHROPIC_MODEL=from-the-server", "CLAUDE_CODE_EFFORT_LEVEL=low"})
	want(t, "unwalled record under accept", record(got.Applied), []string{"ANTHROPIC_MODEL<-apiary run:overridden", "CLAUDE_CODE_EFFORT_LEVEL<-run"})
}

// TestAnUnwalledRun pins variables.unwalled: under ignore, the default, every server
// variable is left out with unwalled and the run's own value, --env, applies; under
// accept, the server's apply as in a walled run, the deny list first, and win over the
// run's.
func TestAnUnwalledRun(t *testing.T) {
	for _, mode := range []string{"", variables.Ignore} {
		in := claude
		in.Unwalled = mode
		in.Server = map[string]string{"NODE_ENV": "test", "PATH": "/srv/bin", "LOG_LEVEL": "info"}
		in.Run = []string{"LOG_LEVEL=debug"}
		in.Shell = []string{"NODE_ENV=development", "EDITOR=vi"}
		got := resolve(t, in)
		want(t, "env under "+mode, got.Env, []string{"LOG_LEVEL=debug"})
		want(t, "record under "+mode, record(got.Applied), []string{"LOG_LEVEL<-run apiary:unwalled", "NODE_ENV<-shell apiary:unwalled", "PATH apiary:unwalled"})
	}
	in := claude
	in.Unwalled = variables.Accept
	in.Server = map[string]string{"NODE_ENV": "test", "https_proxy": "http://elsewhere:3128", "ANTHROPIC_BASE_URL": "https://elsewhere.example", "LOG_LEVEL": "info"}
	in.Run = []string{"LOG_LEVEL=debug"}
	got := resolve(t, in)
	want(t, "env under accept", got.Env, []string{"LOG_LEVEL=info", "NODE_ENV=test"})
	want(t, "record under accept", record(got.Applied), []string{"ANTHROPIC_BASE_URL apiary:denied", "LOG_LEVEL<-apiary run:overridden", "NODE_ENV<-apiary", "https_proxy apiary:denied"})
}

// TestWhichNamesTheRecordLists pins the names in the record: every name the server,
// the run, the machine or the harness's defaults set; a fixed name only when it won
// over one of those; a name of the inherited environment only when one of those set
// it too; a variable the runtime declares, which behind a wall is unset inside when
// nothing applies, only when a source set it, with no source that won, such as a model
// key's variable, which the deny list's model_keys leave out.
func TestWhichNamesTheRecordLists(t *testing.T) {
	in := claude
	in.Walled = true
	in.Own = []string{"QORY_RUN_ID", "HTTPS_PROXY", "CLAUDE_SETTINGS_HINT"}
	in.Fixed = []string{"CODEX_HOME=/run/home"}
	in.Shell = []string{"HOME=/home/dev", "HTTPS_PROXY=http://elsewhere:3128", "CODEX_HOME=/home/dev/.codex", "EDITOR=vi"}
	in.Server = map[string]string{"ANTHROPIC_API_KEY": "x", "EDITOR": "nano"}
	in.Defaults = []string{"CLAUDE_CODE_OAUTH_TOKEN=a-fake-credential"}
	got := resolve(t, in)
	want(t, "record", record(got.Applied), []string{"ANTHROPIC_API_KEY apiary:denied", "CLAUDE_CODE_OAUTH_TOKEN harness:denied", "EDITOR<-apiary shell:overridden"})
	want(t, "env", got.Env, []string{"EDITOR=nano"})
}

// TestTheServersValueOfWhatStaysOutsideIsLeftOut pins the server's values the run
// leaves out besides the deny list: a variable the runtime declares or reserves and
// one a value of the machine's is read from, denied, while the node's value of a name
// a machine value is read from applies; a model key's variable is among the deny
// list's model_keys, so the run's value of it is left out too.
func TestTheServersValueOfWhatStaysOutsideIsLeftOut(t *testing.T) {
	in := claude
	in.Unwalled = variables.Accept
	in.ReadFrom = []string{"SENTRY_AUTH_SOURCE"}
	in.Server = map[string]string{"ANTHROPIC_AUTH_TOKEN": "x", "SENTRY_AUTH_SOURCE": "x"}
	in.Run = []string{"ANTHROPIC_AUTH_TOKEN=a-fake-credential"}
	in.Shell = []string{"SENTRY_AUTH_SOURCE=the-machine-value"}
	got := resolve(t, in)
	want(t, "env", got.Env, nil)
	want(t, "record", record(got.Applied), []string{"ANTHROPIC_AUTH_TOKEN apiary:denied run:denied", "SENTRY_AUTH_SOURCE<-shell apiary:denied"})
}

// TestRefusalsComeFirst pins that Resolve refuses before it resolves, over every value
// the node passes: behind a wall a QORY_ name from the run, the machine, the harness's
// defaults or its computed values is variable_reserved, not denied, and so is a
// variable a machine value is read from; in any run a placeholder's name from any of
// them is placeholder_conflict, and behind a wall one the run inherits as well. Without
// a wall a QORY_ name of the run's is denied, and a placeholder the run inherits is no
// conflict.
func TestRefusalsComeFirst(t *testing.T) {
	for _, tc := range []struct {
		name   string
		in     variables.Inputs
		code   string
		refuse []string
	}{
		{"--env", variables.Inputs{Walled: true, Run: []string{"QORY_X=1"}}, refusal.VariableReserved, []string{"QORY_X"}},
		{"wall.env", variables.Inputs{Walled: true, Machine: []string{"QORY_X=1"}}, refusal.VariableReserved, []string{"QORY_X"}},
		{"a default", variables.Inputs{Walled: true, Defaults: []string{"QORY_HARNESS_HOME=/h"}}, refusal.VariableReserved, []string{"QORY_HARNESS_HOME"}},
		{"a computed value", variables.Inputs{Walled: true, Fixed: []string{"QORY_HARNESS_HOME=/h"}}, refusal.VariableReserved, []string{"QORY_HARNESS_HOME"}},
		{"what a machine value is read from", variables.Inputs{Walled: true, ReadFrom: []string{"MODEL_SOURCE"}, Machine: []string{"MODEL_SOURCE=x"}}, refusal.VariableReserved, []string{"MODEL_SOURCE"}},
		{"a placeholder from --env", variables.Inputs{Placeholders: []string{"GITHUB_TOKEN"}, Run: []string{"GITHUB_TOKEN=x"}}, refusal.PlaceholderConflict, []string{"GITHUB_TOKEN"}},
		{"a placeholder from wall.env", variables.Inputs{Walled: true, Placeholders: []string{"GITHUB_TOKEN"}, Machine: []string{"GITHUB_TOKEN=x"}}, refusal.PlaceholderConflict, []string{"GITHUB_TOKEN"}},
		{"a placeholder from a default", variables.Inputs{Walled: true, Placeholders: []string{"GITHUB_TOKEN"}, Defaults: []string{"GITHUB_TOKEN=x"}}, refusal.PlaceholderConflict, []string{"GITHUB_TOKEN"}},
		{"a placeholder a walled run inherits", variables.Inputs{Walled: true, Placeholders: []string{"GITHUB_TOKEN"}, Shell: []string{"GITHUB_TOKEN=x"}}, refusal.PlaceholderConflict, []string{"GITHUB_TOKEN"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := variables.Resolve(tc.in)
			var r *accesskey.Refusal
			if !errors.As(err, &r) || r.Code != tc.code || !slices.Equal(r.Names, tc.refuse) {
				t.Errorf("%v, want %s %q", err, tc.code, tc.refuse)
			}
		})
	}
	got := resolve(t, variables.Inputs{Run: []string{"QORY_HARNESS_HOME=/h", "QORY_X=1"}})
	want(t, "unwalled", record(got.Applied), []string{"QORY_HARNESS_HOME run:denied", "QORY_X run:denied"})
	// Without a wall what the run inherits is no conflict: the placeholder wins over it.
	got = resolve(t, variables.Inputs{Placeholders: []string{"GITHUB_TOKEN"}, Shell: []string{"GITHUB_TOKEN=x"}})
	want(t, "an inherited placeholder", got.Env, nil)
}

// TestTheServerSetsTheRunsSystemAndRepositories pins the two QORY_ names the server's
// variables may set, QORY_RUN_SYSTEM and QORY_RUN_REPOSITORIES: the server's values of
// them apply, in a walled run and in an unwalled one under accept, by these names
// exactly, and the runtime's denies and the node's entries still leave them out. Every
// other QORY_ name of the server's, QORY_RUN_KEY and a near miss among them, is denied
// as before; under ignore an unwalled run leaves them out as any server variable; and
// any other source that sets one is held to the rules of any QORY_ name.
func TestTheServerSetsTheRunsSystemAndRepositories(t *testing.T) {
	server := map[string]string{
		"QORY_RUN_SYSTEM": "a system", "QORY_RUN_REPOSITORIES": "a b",
		"QORY_RUN_KEY": "x", "QORY_RUN_SYSTEMX": "x", "QORY_RUN_SYSTEM_X": "x", "qory_run_system": "x", "QORY_ACCESS_KEY_SECRET": "x",
	}
	for _, walled := range []bool{true, false} {
		in := claude
		in.Walled, in.Unwalled, in.Server = walled, variables.Accept, server
		got := resolve(t, in)
		want(t, "env", got.Env, []string{"QORY_RUN_REPOSITORIES=a b", "QORY_RUN_SYSTEM=a system"})
		want(t, "record", record(got.Applied), []string{
			"QORY_ACCESS_KEY_SECRET apiary:denied", "QORY_RUN_KEY apiary:denied", "QORY_RUN_REPOSITORIES<-apiary",
			"QORY_RUN_SYSTEM<-apiary", "QORY_RUN_SYSTEMX apiary:denied", "QORY_RUN_SYSTEM_X apiary:denied", "qory_run_system apiary:denied",
		})
	}
	// The node's entries and the runtime's denies still apply to them.
	in := claude
	in.Walled, in.Server = true, server
	in.Deny = []string{"QORY_RUN_SYS*"}
	in.RuntimeDenies = []string{"QORY_RUN_REPOSITORIES"}
	got := resolve(t, in)
	want(t, "env with the run's entries", got.Env, nil)
	// Under ignore an unwalled run takes neither.
	in = claude
	in.Server = server
	got = resolve(t, in)
	want(t, "env under ignore", got.Env, nil)
	// Any other source is held to the rules of a QORY_ name: refused behind a wall,
	// denied without one, and a run's value is refused even when the server sets the name.
	for _, in := range []variables.Inputs{
		{Walled: true, Run: []string{"QORY_RUN_SYSTEM=x"}},
		{Walled: true, Machine: []string{"QORY_RUN_REPOSITORIES=x"}},
		{Walled: true, Defaults: []string{"QORY_RUN_SYSTEM=x"}},
		{Walled: true, Fixed: []string{"QORY_RUN_REPOSITORIES=x"}},
		{Walled: true, Shell: []string{"QORY_RUN_SYSTEM=x"}},
		{Walled: true, Server: server, Run: []string{"QORY_RUN_SYSTEM=x"}},
	} {
		var r *accesskey.Refusal
		if _, err := variables.Resolve(in); !errors.As(err, &r) || r.Code != refusal.VariableReserved {
			t.Errorf("%+v: %v, want variable_reserved", in, err)
		}
	}
	got = resolve(t, variables.Inputs{Run: []string{"QORY_RUN_SYSTEM=x"}, Machine: []string{"QORY_RUN_REPOSITORIES=x"}})
	want(t, "unwalled", record(got.Applied), []string{"QORY_RUN_REPOSITORIES machine:denied", "QORY_RUN_SYSTEM run:denied"})
}

// TestDenyEntries pins the grammar of the node's deny entries and the matching rule: a
// whole name, regardless of case, * matching any run of characters, the empty one
// included, anywhere in the entry.
func TestDenyEntries(t *testing.T) {
	for _, bad := range []string{"", "*", "**", "A-B", "A B", "A=B", strings.Repeat("A", 129)} {
		if err := variables.CheckDeny([]string{bad}); err == nil {
			t.Errorf("the entry %q was accepted", bad)
		}
		if _, err := variables.Resolve(variables.Inputs{Deny: []string{bad}}); err == nil {
			t.Errorf("a run with the entry %q resolved", bad)
		}
	}
	if err := variables.CheckDeny([]string{"A", "*_KEY", "A*B*C", strings.Repeat("A", 128), "_*"}); err != nil {
		t.Error(err)
	}
	d, err := variables.List([]string{"*_KEY", "A*B*C", "EXACT", "PRE*"})
	if err != nil {
		t.Fatal(err)
	}
	for name, denied := range map[string]bool{
		"API_KEY": true, "_KEY": true, "api_key": true, "KEY": false, "API_KEYS": false,
		"ABC": true, "AxxBxxC": true, "aBc": true, "AC": false, "ABCD": false, "XABC": false,
		"EXACT": true, "exact": true, "EXACTLY": false, "PRE": true, "PREFIX": true, "XPRE": false,
		"HTTP_PROXY": true, "no_proxy": true, "QORY_X": true, "PATH": true, "Path": true, "NODE_ENV": false,
	} {
		if d.Matches(name) != denied {
			t.Errorf("%s: matched %v, want %v", name, !denied, denied)
		}
	}
	if _, err := variables.Resolve(variables.Inputs{Unwalled: "sometimes"}); err == nil {
		t.Error("variables.unwalled: sometimes was accepted")
	}
}

// TestTheBuiltinListIsTheContracts pins that the list is denied-variables.json.
func TestTheBuiltinListIsTheContracts(t *testing.T) {
	b, err := variables.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if b.Version != 1 || !slices.Contains(b.Names, "PATH") || !slices.Contains(b.Patterns, "QORY_*") || !slices.Contains(b.Patterns, "*_PROXY") {
		t.Errorf("read %+v", b)
	}
}

// TestCheckRefusesWhatStaysOutside pins the refusals of a run's own environment, with
// their codes and names and never a value: behind a wall, a QORY_ variable other than
// the two Forager sets, in any case, and a variable a machine value is read from,
// are variable_reserved; in any run, a value for a placeholder is
// placeholder_conflict. Without a wall the first pass, and a variable the runtime
// reads its credential from passes either way.
func TestCheckRefusesWhatStaysOutside(t *testing.T) {
	placeholders, machine := []string{"GITHUB_TOKEN"}, []string{"SENTRY_AUTH_SOURCE"}
	secret := "a-value-no-error-quotes"
	for _, tc := range []struct {
		env    []string
		walled bool
		code   string
		names  []string
	}{
		{[]string{"QORY_ACCESS_KEY_SECRET=" + secret, "QORY_SERVER_SECRET=" + secret}, true, refusal.VariableReserved, []string{"QORY_ACCESS_KEY_SECRET", "QORY_SERVER_SECRET"}},
		{[]string{"qory_lower=" + secret}, true, refusal.VariableReserved, []string{"qory_lower"}},
		{[]string{"SENTRY_AUTH_SOURCE=" + secret}, true, refusal.VariableReserved, []string{"SENTRY_AUTH_SOURCE"}},
		{[]string{"ANTHROPIC_API_KEY=" + secret, "CLAUDE_CODE_OAUTH_TOKEN=" + secret}, true, "", nil},
		{[]string{"GITHUB_TOKEN=" + secret}, true, refusal.PlaceholderConflict, []string{"GITHUB_TOKEN"}},
		{[]string{"GITHUB_TOKEN=" + secret}, false, refusal.PlaceholderConflict, []string{"GITHUB_TOKEN"}},
		{[]string{"QORY_RUN_ID=x", "QORY_RUN_SOCKET=x", "NODE_ENV=test"}, true, "", nil},
		{[]string{"QORY_SERVER_SECRET=" + secret, "ANTHROPIC_API_KEY=" + secret, "SENTRY_AUTH_SOURCE=" + secret}, false, "", nil},
	} {
		err := variables.Check(tc.env, nil, tc.walled, placeholders, machine)
		if tc.code == "" {
			if err != nil {
				t.Errorf("%q, walled %v: %v", tc.env, tc.walled, err)
			}
			continue
		}
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != tc.code || !slices.Equal(r.Names, tc.names) {
			t.Errorf("%q, walled %v: %#v, want %s %q", tc.env, tc.walled, err, tc.code, tc.names)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("the error quotes a value: %v", err)
		}
	}
}

// endpointCredentials are a run's credentials as the gateway's run answer lists them:
// the model credential, whose placeholder the Claude Code runtime declares, and a
// forge credential, whose placeholder it does not.
var endpointCredentials = []variables.Credential{
	{Name: "model", Hosts: []string{"api.anthropic.com"}, Placeholders: []string{"ANTHROPIC_API_KEY"}},
	{Name: "forge", Hosts: []string{"api.github.com"}, Placeholders: []string{"GITHUB_TOKEN"}},
}

// TestTheEndpointRule pins the endpoint's variable behind a wall, from each source the
// deny list covers and from the harness's computed values: a value whose host is a
// host of a model credential applies, with kept and that credential's name; a value
// whose host is none of them, a forge credential's host among them, is left out as
// endpoint_uncovered; and a value that is not an https URL with a host is left out as
// endpoint_unreadable. The runtime's denies list the name, and leave none of these
// values out. A run whose gateway sends no credential hosts covers no host.
func TestTheEndpointRule(t *testing.T) {
	const name = "ANTHROPIC_BASE_URL"
	sources := []struct {
		source string
		set    func(in *variables.Inputs, value string)
	}{
		{"apiary", func(in *variables.Inputs, v string) { in.Server = map[string]string{name: v} }},
		{"run", func(in *variables.Inputs, v string) { in.Run = []string{name + "=" + v} }},
		{"machine", func(in *variables.Inputs, v string) { in.Machine = []string{name + "=" + v} }},
		{"harness", func(in *variables.Inputs, v string) { in.Defaults = []string{name + "=" + v} }},
		{"fixed", func(in *variables.Inputs, v string) { in.Fixed = []string{name + "=" + v} }},
	}
	for _, tc := range []struct {
		what, value string
		creds       []variables.Credential
		why         string
	}{
		{"covered", "https://api.anthropic.com", endpointCredentials, ""},
		{"covered, with a path and a port", "https://API.anthropic.com:443/v1", endpointCredentials, ""},
		{"uncovered", "https://evil.example", endpointCredentials, variables.WhyEndpointUncovered},
		{"a forge credential's host", "https://api.github.com", endpointCredentials, variables.WhyEndpointUncovered},
		{"no credential hosts", "https://api.anthropic.com", nil, variables.WhyEndpointUncovered},
		{"http", "http://api.anthropic.com", endpointCredentials, variables.WhyEndpointUnreadable},
		{"user information", "https://a@api.anthropic.com", endpointCredentials, variables.WhyEndpointUnreadable},
		{"no URL", "api.anthropic.com", endpointCredentials, variables.WhyEndpointUnreadable},
	} {
		for _, s := range sources {
			t.Run(tc.what+" from "+s.source, func(t *testing.T) {
				in := claude
				in.Walled, in.Endpoint, in.Credentials = true, name, tc.creds
				s.set(&in, tc.value)
				// A computed value is listed beside another source's alone, so the run
				// passes one the computed value wins over or loses to.
				if s.source == "fixed" {
					in.Run = []string{name + "=https://evil.example"}
				}
				got := resolve(t, in)
				var env, fixed, rec []string
				switch {
				case tc.why != "" && s.source == "fixed":
					rec = []string{name + " fixed:" + tc.why + " run:" + variables.WhyEndpointUncovered}
				case tc.why != "":
					rec = []string{name + " " + s.source + ":" + tc.why}
				case s.source == "fixed":
					fixed = []string{name + "=" + tc.value}
					rec = []string{name + "<-fixed run:" + variables.WhyEndpointUncovered + " endpoint_covered:model"}
				default:
					env = []string{name + "=" + tc.value}
					rec = []string{name + "<-" + s.source + " endpoint_covered:model"}
				}
				want(t, "env", got.Env, env)
				want(t, "fixed", got.Fixed, fixed)
				want(t, "record", record(got.Applied), rec)
			})
		}
	}
}

// TestTheEndpointRuleKeepsThePrecedence pins how the rule meets the order of the
// sources: each source's value is checked where the deny list would match it, a value
// left out lets the next source's apply, a value below the one that applies is
// recorded as overridden or fixed when its host is covered, the inherited environment
// is matched against nothing, and the node's deny entry for the name still leaves
// every value out.
func TestTheEndpointRuleKeepsThePrecedence(t *testing.T) {
	const name = "ANTHROPIC_BASE_URL"
	walled := claude
	walled.Walled, walled.Endpoint, walled.Credentials = true, name, endpointCredentials
	for _, tc := range []struct {
		what   string
		set    func(in *variables.Inputs)
		env    []string
		record []string
	}{
		{"an uncovered run's value lets the machine's apply", func(in *variables.Inputs) {
			in.Run = []string{name + "=https://evil.example"}
			in.Machine = []string{name + "=https://api.anthropic.com"}
		}, []string{name + "=https://api.anthropic.com"}, []string{name + "<-machine run:endpoint_uncovered endpoint_covered:model"}},
		{"a covered value below the one that applies is overridden", func(in *variables.Inputs) {
			in.Server = map[string]string{name: "https://api.anthropic.com/v1"}
			in.Defaults = []string{name + "=https://api.anthropic.com"}
		}, []string{name + "=https://api.anthropic.com/v1"}, []string{name + "<-apiary harness:overridden endpoint_covered:model"}},
		{"below a covered computed value, a covered value is fixed", func(in *variables.Inputs) {
			in.Fixed = []string{name + "=https://api.anthropic.com"}
			in.Run = []string{name + "=https://api.anthropic.com/v1"}
		}, nil, []string{name + "<-fixed run:fixed endpoint_covered:model"}},
		{"the inherited environment applies below a value left out", func(in *variables.Inputs) {
			in.Run = []string{name + "=https://evil.example"}
			in.Shell = []string{name + "=https://inherited.example"}
		}, nil, []string{name + "<-shell run:endpoint_uncovered"}},
		{"the node's deny entry", func(in *variables.Inputs) {
			in.Deny = []string{name}
			in.Run = []string{name + "=https://api.anthropic.com"}
			in.Server = map[string]string{name: "https://api.anthropic.com"}
		}, nil, []string{name + " apiary:denied run:denied"}},
		{"a model credential named with qak_", func(in *variables.Inputs) {
			in.Credentials = []variables.Credential{{Name: "qak_model", Hosts: []string{"*.anthropic.com"}, Placeholders: []string{"CLAUDE_CODE_OAUTH_TOKEN"}}}
			in.Run = []string{name + "=https://api.anthropic.com"}
		}, []string{name + "=https://api.anthropic.com"}, []string{name + "<-run endpoint_covered:(a name that contains an access key secret)"}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			in := walled
			tc.set(&in)
			got := resolve(t, in)
			want(t, "env", got.Env, tc.env)
			want(t, "record", record(got.Applied), tc.record)
		})
	}
}

// TestEveryComputedEndpointIsChecked pins the harness's computed values of the
// endpoint's variable behind a wall: each one is checked; when one is left out, all of
// them are, with the reason of the first one left out, and the next source's value
// applies; when every one is kept, the last one alone applies.
func TestEveryComputedEndpointIsChecked(t *testing.T) {
	const name = "ANTHROPIC_BASE_URL"
	for _, tc := range []struct {
		what          string
		fixed         []string
		fixedOut, rec []string
	}{
		{"an uncovered one first", []string{name + "=https://evil.example", name + "=https://api.anthropic.com"},
			nil, []string{name + "<-run fixed:endpoint_uncovered endpoint_covered:model"}},
		{"an uncovered one last", []string{name + "=https://api.anthropic.com", name + "=https://evil.example"},
			nil, []string{name + "<-run fixed:endpoint_uncovered endpoint_covered:model"}},
		{"the reason of the first one left out", []string{name + "=https://api.anthropic.com", name + "=http://api.anthropic.com", name + "=https://evil.example"},
			nil, []string{name + "<-run fixed:endpoint_unreadable endpoint_covered:model"}},
		{"every one covered", []string{name + "=https://api.anthropic.com/v1", "OTHER=x", name + "=https://api.anthropic.com"},
			[]string{"OTHER=x", name + "=https://api.anthropic.com"}, []string{name + "<-fixed run:fixed endpoint_covered:model"}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			in := claude
			in.Walled, in.Endpoint, in.Credentials = true, name, endpointCredentials
			in.Fixed = tc.fixed
			in.Run = []string{name + "=https://api.anthropic.com/run"}
			got := resolve(t, in)
			want(t, "fixed", got.Fixed, tc.fixedOut)
			want(t, "record", record(got.Applied), tc.rec)
		})
	}
}

// TestWithoutAWallTheEndpointRuleNeedsCredentials pins a run without a wall: with
// credentials it takes part in the endpoint rule, as a walled run does, so a covered
// value applies and an uncovered computed one is left out; without credentials the
// runtime's denies leave a value out as denied, and the harness's computed value
// applies, since the runtime's denies leave it in.
func TestWithoutAWallTheEndpointRuleNeedsCredentials(t *testing.T) {
	const name = "ANTHROPIC_BASE_URL"
	in := claude
	in.Endpoint, in.Credentials, in.Unwalled = name, endpointCredentials, variables.Accept
	in.Server = map[string]string{name: "https://api.anthropic.com"}
	in.Run = []string{name + "=https://api.anthropic.com"}
	in.Machine = []string{name + "=https://api.anthropic.com"}
	in.Defaults = []string{name + "=https://api.anthropic.com"}
	got := resolve(t, in)
	want(t, "env", got.Env, []string{name + "=https://api.anthropic.com"})
	want(t, "record", record(got.Applied), []string{name + "<-apiary run:overridden machine:overridden harness:overridden endpoint_covered:model"})
	in.Credentials = nil
	got = resolve(t, in)
	want(t, "env", got.Env, nil)
	want(t, "record", record(got.Applied), []string{name + " apiary:denied run:denied machine:denied harness:denied"})
	in = claude
	in.Endpoint, in.Credentials = name, endpointCredentials
	in.Fixed = []string{name + "=https://evil.example"}
	got = resolve(t, in)
	want(t, "fixed", got.Fixed, nil)
	want(t, "record", record(got.Applied), []string{name + " fixed:endpoint_uncovered"})
	in.Credentials = nil
	got = resolve(t, in)
	want(t, "fixed", got.Fixed, []string{name + "=https://evil.example"})
	want(t, "record", record(got.Applied), nil)
}

// fullRecord is the record of a resolution as [record] writes it, with every name a
// value was passed by after ~.
func fullRecord(applied []variables.Entry) []string {
	out := []string{}
	for _, e := range applied {
		line := e.Name
		if e.From != "" {
			line += "<-" + e.From
			if e.Given != "" {
				line += "~" + e.Given
			}
		}
		for _, l := range e.Lost {
			line += " " + l.From + ":" + l.Why
			if l.Given != "" {
				line += "~" + l.Given
			}
		}
		out = append(out, line)
	}
	return out
}

// TestAWalledAgentGetsOnlyItsPrefixedNames pins the split of a walled run's server, run
// and machine values for the agent's container: AGENT_X from each source arrives as X,
// with the name as passed in the record; every other name of those sources is left out
// as not_agent; agent_x, in another case, is an ordinary name; AGENT_AGENT_X arrives as
// AGENT_X, the prefix removed once; and the server's AGENT_X wins over --env AGENT_X, as
// the server's value of a name wins today. The harness's defaults and the inherited
// environment are not split.
func TestAWalledAgentGetsOnlyItsPrefixedNames(t *testing.T) {
	in := variables.Inputs{
		Walled:   true,
		Server:   map[string]string{"AGENT_FROM_SERVER": "s", "PLAIN": "s", "AGENT_BOTH": "server"},
		Run:      []string{"AGENT_FROM_RUN=r", "AGENT_BOTH=run", "agent_lower=r", "AGENT_AGENT_TWICE=r"},
		Machine:  []string{"AGENT_FROM_MACHINE=m", "PLAIN=m"},
		Defaults: []string{"HARNESS_PROFILE=nextjs", "AGENT_FROM_HARNESS=h"},
		Shell:    []string{"AGENT_FROM_SHELL=x"},
	}
	got := resolveAsPassed(t, in)
	want(t, "env", got.Env, []string{"AGENT_FROM_HARNESS=h", "AGENT_TWICE=r", "BOTH=server", "FROM_MACHINE=m", "FROM_RUN=r", "FROM_SERVER=s", "HARNESS_PROFILE=nextjs"})
	want(t, "record", fullRecord(got.Applied), []string{
		"AGENT_FROM_HARNESS<-harness",
		"AGENT_TWICE<-run~AGENT_AGENT_TWICE",
		"BOTH<-apiary~AGENT_BOTH run:overridden~AGENT_BOTH",
		"FROM_MACHINE<-machine~AGENT_FROM_MACHINE",
		"FROM_RUN<-run~AGENT_FROM_RUN",
		"FROM_SERVER<-apiary~AGENT_FROM_SERVER",
		"HARNESS_PROFILE<-harness",
		"PLAIN apiary:not_agent machine:not_agent",
		"agent_lower run:not_agent",
	})
}

// TestTheSetupGetsEveryNameAndTheAgentsByTheRest pins the split for the setup
// container: each value of the server, the run and the machine under its name, then
// each AGENT_X as X a rung below, so an unprefixed X wins over any AGENT_X, and AGENT_X
// alone arrives as X. For the same values the agent's container gets AGENT_X's value
// and no unprefixed one.
func TestTheSetupGetsEveryNameAndTheAgentsByTheRest(t *testing.T) {
	in := variables.Inputs{
		Walled: true,
		Server: map[string]string{"AGENT_TARGET": "agent", "DEPLOY": "setup", "AGENT_ONLY": "a"},
		Run:    []string{"TARGET=setup", "SETUP_ONLY=s"},
	}
	in.Kind = variables.Setup
	got := resolveAsPassed(t, in)
	want(t, "setup env", got.Env, []string{"DEPLOY=setup", "ONLY=a", "SETUP_ONLY=s", "TARGET=setup"})
	want(t, "setup record", fullRecord(got.Applied), []string{
		"DEPLOY<-apiary",
		"ONLY<-apiary~AGENT_ONLY",
		"SETUP_ONLY<-run",
		"TARGET<-run apiary:overridden~AGENT_TARGET",
	})
	in.Kind = variables.Agent
	got = resolveAsPassed(t, in)
	want(t, "agent env", got.Env, []string{"ONLY=a", "TARGET=agent"})
	want(t, "agent record", fullRecord(got.Applied), []string{
		"DEPLOY apiary:not_agent",
		"ONLY<-apiary~AGENT_ONLY",
		"SETUP_ONLY run:not_agent",
		"TARGET<-apiary~AGENT_TARGET run:not_agent",
	})
}

// TestTheRunsSystemAndRepositoriesReachTheAgent pins the server's QORY_RUN_SYSTEM by
// that name, with no prefix, in the agent's and the setup container's environment,
// and AGENT_QORY_RUN_SYSTEM held to the rules of any QORY_ name.
func TestTheRunsSystemAndRepositoriesReachTheAgent(t *testing.T) {
	for _, kind := range []variables.Kind{variables.Agent, variables.Setup} {
		got := resolveAsPassed(t, variables.Inputs{Walled: true, Kind: kind, Server: map[string]string{"QORY_RUN_SYSTEM": "web", "AGENT_QORY_RUN_SYSTEM": "x"}})
		want(t, "env", got.Env, []string{"QORY_RUN_SYSTEM=web"})
		want(t, "record", fullRecord(got.Applied), []string{"QORY_RUN_SYSTEM<-apiary apiary:denied~AGENT_QORY_RUN_SYSTEM"})
	}
}

// TestTheRunsRepositoriesReachTheAgent pins the server's QORY_RUN_REPOSITORIES by that
// name, with no prefix, in the agent's and the setup container's environment: qory run
// prepare in the setup reads it.
func TestTheRunsRepositoriesReachTheAgent(t *testing.T) {
	for _, kind := range []variables.Kind{variables.Agent, variables.Setup} {
		got := resolveAsPassed(t, variables.Inputs{Walled: true, Kind: kind, Server: map[string]string{"QORY_RUN_REPOSITORIES": "github.com/example-org/app"}})
		want(t, "env", got.Env, []string{"QORY_RUN_REPOSITORIES=github.com/example-org/app"})
	}
}

// TestTheRestOfAnAgentNameIsCheckedAsAnyName pins the checks on the name a container
// gets, each refusal citing the name as passed: --env AGENT_QORY_RUN_ID is
// variable_reserved, since QORY_RUN_ID is exempt only by that name; a value for a
// placeholder or a name a machine value is read from by AGENT_ is refused too; the
// server's AGENT_QORY_RUN_ID and AGENT_GH_TOKEN are left out as denied, the record
// citing them.
func TestTheRestOfAnAgentNameIsCheckedAsAnyName(t *testing.T) {
	for _, tc := range []struct {
		in    variables.Inputs
		code  string
		names []string
	}{
		{variables.Inputs{Run: []string{"AGENT_QORY_RUN_ID=x"}}, refusal.VariableReserved, []string{"AGENT_QORY_RUN_ID"}},
		{variables.Inputs{Machine: []string{"AGENT_QORY_RUN_SOCKET=x", "QORY_RUN_SOCKET=x"}}, refusal.VariableReserved, []string{"AGENT_QORY_RUN_SOCKET"}},
		{variables.Inputs{Run: []string{"AGENT_SENTRY_AUTH_SOURCE=x"}, ReadFrom: []string{"SENTRY_AUTH_SOURCE"}}, refusal.VariableReserved, []string{"AGENT_SENTRY_AUTH_SOURCE"}},
		{variables.Inputs{Run: []string{"AGENT_GITHUB_TOKEN=x"}, Placeholders: []string{"GITHUB_TOKEN"}}, refusal.PlaceholderConflict, []string{"AGENT_GITHUB_TOKEN"}},
		{variables.Inputs{Run: []string{"AGENT_GITHUB_TOKEN=x", "GITHUB_TOKEN=x"}, Placeholders: []string{"GITHUB_TOKEN"}}, refusal.PlaceholderConflict, []string{"AGENT_GITHUB_TOKEN", "GITHUB_TOKEN"}},
	} {
		for _, kind := range []variables.Kind{variables.Agent, variables.Setup} {
			tc.in.Walled, tc.in.Kind = true, kind
			_, err := variables.Resolve(tc.in)
			var r *accesskey.Refusal
			if !errors.As(err, &r) || r.Code != tc.code || !slices.Equal(r.Names, tc.names) {
				t.Errorf("%+v: %#v, want %s %q", tc.in, err, tc.code, tc.names)
				continue
			}
			for _, name := range tc.names {
				if !strings.Contains(err.Error(), name) {
					t.Errorf("%+v: the text %q does not cite %s", tc.in, err, name)
				}
			}
		}
	}
	got := resolveAsPassed(t, variables.Inputs{Walled: true, Server: map[string]string{"AGENT_QORY_RUN_ID": "x", "AGENT_GH_TOKEN": "x"}})
	want(t, "env", got.Env, nil)
	want(t, "record", fullRecord(got.Applied), []string{"GH_TOKEN apiary:denied~AGENT_GH_TOKEN", "QORY_RUN_ID apiary:denied~AGENT_QORY_RUN_ID"})
}

// TestAnAgentNameWithNoVariableAfterThePrefix pins a name that starts with AGENT_ and
// has no variable's name after it: from --env or wall.env it is an error that starts
// with the fix, and the server's is left out of every container as not_agent, the
// record citing it as passed.
func TestAnAgentNameWithNoVariableAfterThePrefix(t *testing.T) {
	for _, tc := range []struct {
		in   variables.Inputs
		text string
	}{
		{variables.Inputs{Run: []string{"AGENT_=x"}}, "Rename AGENT_: the agent's container would get no name after the prefix."},
		{variables.Inputs{Machine: []string{"AGENT_9X=x"}}, "Rename AGENT_9X: the agent's container would get 9X, which is not a variable's name."},
	} {
		for _, kind := range []variables.Kind{variables.Agent, variables.Setup} {
			tc.in.Walled, tc.in.Kind = true, kind
			if _, err := variables.Resolve(tc.in); err == nil || err.Error() != tc.text {
				t.Errorf("%+v: %v, want %q", tc.in, err, tc.text)
			}
		}
	}
	for _, kind := range []variables.Kind{variables.Agent, variables.Setup} {
		got := resolveAsPassed(t, variables.Inputs{Walled: true, Kind: kind, Server: map[string]string{"AGENT_": "x", "AGENT_9X": "x"}})
		want(t, "env", got.Env, nil)
		want(t, "record", fullRecord(got.Applied), []string{"AGENT_ apiary:not_agent", "AGENT_9X apiary:not_agent"})
	}
}

// TestAnUnwalledRunPassesEveryNameAsItIs pins an unwalled run to the names as passed,
// whatever the kind: AGENT_X stays AGENT_X, X stays X, and AGENT_9X is no error.
func TestAnUnwalledRunPassesEveryNameAsItIs(t *testing.T) {
	for _, kind := range []variables.Kind{variables.Agent, variables.Setup} {
		got := resolveAsPassed(t, variables.Inputs{Kind: kind, Unwalled: variables.Accept,
			Server: map[string]string{"AGENT_X": "a", "X": "x"}, Run: []string{"AGENT_9X=r", "AGENT_QORY_RUN_ID=r"}})
		want(t, "env", got.Env, []string{"AGENT_9X=r", "AGENT_QORY_RUN_ID=r", "AGENT_X=a", "X=x"})
		want(t, "record", fullRecord(got.Applied), []string{"AGENT_9X<-run", "AGENT_QORY_RUN_ID<-run", "AGENT_X<-apiary", "X<-apiary"})
	}
}

// TestAgentName pins the rule for a name: the prefix in exact case, removed once, and a
// rest that must be a variable's name.
func TestAgentName(t *testing.T) {
	for _, tc := range []struct {
		given, name  string
		prefixed, ok bool
	}{
		{"AGENT_X", "X", true, true},
		{"AGENT_AGENT_X", "AGENT_X", true, true},
		{"AGENT__X", "_X", true, true},
		{"AGENT_", "", true, false},
		{"AGENT_9X", "9X", true, false},
		{"agent_x", "agent_x", false, true},
		{"Agent_X", "Agent_X", false, true},
		{"X", "X", false, true},
	} {
		if name, prefixed, ok := variables.AgentName(tc.given); name != tc.name || prefixed != tc.prefixed || ok != tc.ok {
			t.Errorf("%s: %q %v %v, want %q %v %v", tc.given, name, prefixed, ok, tc.name, tc.prefixed, tc.ok)
		}
	}
}

// TestToPrefixListsOnlyNamesAPrefixBringsIn pins Resolved.ToPrefix of a walled agent:
// DEPLOY and SETUP_ONLY, which apply under AGENT_ followed by the name. Not TARGET,
// whose AGENT_ value applies; not the fixed CODEX_HOME, the model key name of KeysFixed,
// the runtime's RUNTIME_SET or the read-from MACHINE_SECRET of the server, all left out
// under AGENT_ too; not the denied GH_TOKEN nor the server's malformed AGENT_9X; and not
// the server's MY-VAR and 1ABC or --env RUN-DASH, as AGENT_ followed by such a name is not
// a variable's name either. A setup resolution lists none.
func TestToPrefixListsOnlyNamesAPrefixBringsIn(t *testing.T) {
	in := variables.Inputs{
		Walled: true, Kind: variables.Agent,
		Fixed:     []string{"CODEX_HOME=/harness"},
		KeysFixed: []string{"OTHER_KEY"},
		Runtime:   []string{"RUNTIME_SET"},
		ReadFrom:  []string{"MACHINE_SECRET"},
		Server: map[string]string{"AGENT_TARGET": "agent", "DEPLOY": "d", "CODEX_HOME": "/server", "OTHER_KEY": "k",
			"RUNTIME_SET": "r", "MACHINE_SECRET": "m", "GH_TOKEN": "a-fake-token", "AGENT_9X": "x", "MY-VAR": "v", "1ABC": "n"},
		Run: []string{"TARGET=setup", "SETUP_ONLY=s", "RUN-DASH=r"},
	}
	got := resolveAsPassed(t, in)
	want(t, "agent", got.ToPrefix, []string{"DEPLOY", "SETUP_ONLY"})
	in.Kind = variables.Setup
	if got := resolveAsPassed(t, in); len(got.ToPrefix) != 0 {
		t.Errorf("the setup's ToPrefix %q, want none", got.ToPrefix)
	}
}

// withPrefix is each not_agent loss of applied, one line per loss: the name, then the
// source and with_prefix, or - when the loss has none.
func withPrefix(applied []variables.Entry) []string {
	var out []string
	for _, e := range applied {
		for _, l := range e.Lost {
			if l.Why == variables.WhyNotAgent {
				out = append(out, e.Name+" "+l.From+":"+cmp.Or(l.WithPrefix, "-"))
			}
		}
	}
	return out
}

// TestWithPrefixSaysWhatAnAgentNameWouldDo pins with_prefix on each not_agent loss of a
// walled agent, from the server, --env and wall.env: applies, for DEPLOY, RUN_PLAIN and
// MACHINE_PLAIN; denied, for the server's value of a variable the runtime declares, the
// built-in deny list's GITLAB_TOKEN and the node's entry APP_*; fixed, for the fixed
// CODEX_HOME and the model key name of KeysFixed; overridden for --env TARGET, since the
// server's AGENT_TARGET would still apply; and not_agent for the server's MY-VAR and 1ABC
// and --env RUN-DASH, as AGENT_ followed by such a name is not a variable's name either.
// agent_lower is a name without the prefix too. It is left out for a source that passed
// AGENT_ followed by the name as well, the server's BOTH, and for the server's AGENT_9X,
// whose rest is not a variable's name.
func TestWithPrefixSaysWhatAnAgentNameWouldDo(t *testing.T) {
	in := variables.Inputs{
		Walled: true, Kind: variables.Agent,
		Fixed:     []string{"CODEX_HOME=/harness"},
		KeysFixed: []string{"OTHER_KEY"},
		Runtime:   []string{"RUNTIME_SET"},
		Deny:      []string{"APP_*"},
		Server: map[string]string{"DEPLOY": "d", "RUNTIME_SET": "r", "CODEX_HOME": "/server", "AGENT_TARGET": "agent",
			"BOTH": "b", "AGENT_BOTH": "a", "AGENT_9X": "x", "MY-VAR": "v", "1ABC": "n"},
		Run: []string{"RUN_PLAIN=r", "GITLAB_TOKEN=a-fake-token", "TARGET=setup", "OTHER_KEY=k", "agent_lower=l", "BOTH=r",
			"RUN-DASH=r"},
		Machine: []string{"MACHINE_PLAIN=m", "APP_NAME=app"},
	}
	got := resolveAsPassed(t, in)
	want(t, "with_prefix", withPrefix(got.Applied), []string{
		"1ABC apiary:not_agent",
		"AGENT_9X apiary:-",
		"APP_NAME machine:denied",
		"BOTH apiary:-",
		"BOTH run:overridden",
		"CODEX_HOME apiary:fixed",
		"DEPLOY apiary:applies",
		"GITLAB_TOKEN run:denied",
		"MACHINE_PLAIN machine:applies",
		"MY-VAR apiary:not_agent",
		"OTHER_KEY run:fixed",
		"RUN-DASH run:not_agent",
		"RUNTIME_SET apiary:denied",
		"RUN_PLAIN run:applies",
		"TARGET run:overridden",
		"agent_lower run:applies",
	})
	b, err := json.Marshal(got.Applied)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `{"from":"apiary","why":"not_agent","with_prefix":"applies"}`) ||
		!strings.Contains(string(b), `{"from":"apiary","why":"not_agent"}`) {
		t.Errorf("the record %s, want with_prefix on DEPLOY's loss and none on BOTH's", b)
	}
	in.Kind = variables.Setup
	if got := withPrefix(resolveAsPassed(t, in).Applied); slices.ContainsFunc(got, func(l string) bool { return !strings.HasSuffix(l, ":-") }) {
		t.Errorf("the setup's not_agent losses %q, want none with with_prefix", got)
	}
}

// TestWithPrefixFixturesComeFromResolve pins each with_prefix fixture under
// fixtures/batch to what Resolve records for a walled agent: applies for the server's
// DEPLOY_TARGET beside the run's AGENT_LOG_LEVEL, denied for wall.env's GH_TOKEN, fixed
// for --env CODEX_HOME, overridden for --env TARGET under the server's AGENT_TARGET, and
// endpoint_uncovered for wall.env's model endpoint on a host of no model credential.
func TestWithPrefixFixturesComeFromResolve(t *testing.T) {
	endpoint := claude
	endpoint.Walled, endpoint.Endpoint, endpoint.Credentials = true, "ANTHROPIC_BASE_URL", endpointCredentials
	endpoint.Machine = []string{"ANTHROPIC_BASE_URL=https://evil.example"}
	for _, tc := range []struct {
		fixture string
		in      variables.Inputs
	}{
		{"applies", variables.Inputs{Walled: true, Server: map[string]string{"DEPLOY_TARGET": "d"}, Run: []string{"AGENT_LOG_LEVEL=debug"}}},
		{"denied", variables.Inputs{Walled: true, Machine: []string{"GH_TOKEN=a-fake-token"}}},
		{"fixed", variables.Inputs{Walled: true, Fixed: []string{"CODEX_HOME=/harness"}, Run: []string{"CODEX_HOME=/run"}}},
		{"overridden", variables.Inputs{Walled: true, Server: map[string]string{"AGENT_TARGET": "agent"}, Run: []string{"TARGET=setup"}}},
		{"endpoint", endpoint},
	} {
		t.Run(tc.fixture, func(t *testing.T) {
			b, err := fs.ReadFile(contracts.FS, "fixtures/batch/policy-applied-with-prefix-"+tc.fixture+".json")
			if err != nil {
				t.Fatal(err)
			}
			var batch []struct {
				Data struct {
					Variables json.RawMessage `json:"variables"`
				} `json:"data"`
			}
			if err := json.Unmarshal(b, &batch); err != nil || len(batch) != 1 {
				t.Fatalf("the fixture: %v, %d events", err, len(batch))
			}
			var want []variables.Entry
			if err := json.Unmarshal(batch[0].Data.Variables, &want); err != nil {
				t.Fatal(err)
			}
			got := resolveAsPassed(t, tc.in)
			if !reflect.DeepEqual(got.Applied, want) {
				t.Errorf("Resolve recorded %+v, want the fixture's %+v", got.Applied, want)
			}
		})
	}
}

// TestCheckAgentPlaceholdersCitesEveryName pins the check before the join request: no
// refusal without an AGENT_ name for a placeholder, and with one, a refusal that cites
// every name for a placeholder as passed, AGENT_PH and PH, as Check does.
func TestCheckAgentPlaceholdersCitesEveryName(t *testing.T) {
	ph := []string{"PH"}
	for _, tc := range []struct {
		split []string
		names []string
	}{
		{[]string{"PH=y", "AGENT_OTHER=z"}, nil},
		{[]string{"AGENT_PH=x"}, []string{"AGENT_PH"}},
		{[]string{"PH=y", "AGENT_PH=x", "AGENT_9X=w"}, []string{"AGENT_PH", "PH"}},
	} {
		err := variables.CheckAgentPlaceholders(tc.split, ph)
		var r *accesskey.Refusal
		if tc.names == nil {
			if err != nil {
				t.Errorf("%q: %v, want none", tc.split, err)
			}
			continue
		}
		if !errors.As(err, &r) || r.Code != refusal.PlaceholderConflict || !slices.Equal(r.Names, tc.names) {
			t.Errorf("%q: %#v, want placeholder_conflict for %q", tc.split, err, tc.names)
		}
		if want := variables.Check(nil, tc.split, true, ph, nil); err.Error() != want.Error() {
			t.Errorf("%q: %v, want Check's %v", tc.split, err, want)
		}
	}
}

// TestTheBuildGetsNoValueOfTheRunsSources pins the kind Build: every value of the
// server, the run, the machine and the harness's defaults is lost as build under the
// name it was passed by, an AGENT_ name whose rest is not a variable's name and a name
// the deny list matches among them. A fixed value and the inherited environment's value
// still apply, and no name is listed to prefix.
func TestTheBuildGetsNoValueOfTheRunsSources(t *testing.T) {
	got := resolveAsPassed(t, variables.Inputs{
		Walled: true, Kind: variables.Build, Deny: []string{"PLAIN"},
		Server:   map[string]string{"PLAIN": "s", "AGENT_X": "a", "AGENT_9X": "x", "GH_TOKEN": "t", "FIXED_NAME": "s"},
		Run:      []string{"AGENT_RUN=r", "SHELL_NAME=r"},
		Machine:  []string{"MACHINE=m"},
		Defaults: []string{"DEFAULT=d"},
		Fixed:    []string{"FIXED_NAME=f"},
		Shell:    []string{"SHELL_NAME=sh"},
	})
	want(t, "env", got.Env, nil)
	want(t, "fixed", got.Fixed, []string{"FIXED_NAME=f"})
	if len(got.ToPrefix) != 0 {
		t.Errorf("to prefix: %q, want none", got.ToPrefix)
	}
	want(t, "record", fullRecord(got.Applied), []string{
		"AGENT_9X apiary:build",
		"AGENT_RUN run:build",
		"AGENT_X apiary:build",
		"DEFAULT harness:build",
		"FIXED_NAME<-fixed apiary:build",
		"GH_TOKEN apiary:build",
		"MACHINE machine:build",
		"PLAIN apiary:build",
		"SHELL_NAME<-shell run:build",
	})
}

// TestASessionSecretWinsBelowTheFixedNames pins the server's session secrets in a walled
// run: each reaches the agent's and the setup container under its name, line breaks
// kept, with no AGENT_ rule and nothing to prefix; it wins over a value of the same name
// from every source below it, which is out of Env as overridden; a name of the deny
// list, the runtime's names or the fixed names is left out; the build session's
// container gets none, as build.
func TestASessionSecretWinsBelowTheFixedNames(t *testing.T) {
	const key = "line one\r\nline two\n"
	in := variables.Inputs{
		Walled:  true,
		Deny:    []string{"DENIED_*"},
		Runtime: []string{"RUNTIME_KEY"},
		Secrets: map[string]string{"SIGNING_KEY": key, "PLAIN": "secret", "DENIED_ONE": "x", "FIXED_NAME": "x", "RUNTIME_KEY": "x"},
		Server:  map[string]string{"PLAIN": "server", "AGENT_PLAIN": "agent"},
		Run:     []string{"SIGNING_KEY=run"},
		Fixed:   []string{"FIXED_NAME=f"},
	}
	for kind, record := range map[variables.Kind][]string{
		variables.Agent: {"DENIED_ONE secret:denied", "FIXED_NAME<-fixed secret:fixed",
			"PLAIN<-secret apiary:not_agent apiary:overridden~AGENT_PLAIN", "RUNTIME_KEY secret:denied", "SIGNING_KEY<-secret run:not_agent"},
		variables.Setup: {"DENIED_ONE secret:denied", "FIXED_NAME<-fixed secret:fixed",
			"PLAIN<-secret apiary:overridden apiary:overridden~AGENT_PLAIN", "RUNTIME_KEY secret:denied", "SIGNING_KEY<-secret run:overridden"},
	} {
		in.Kind = kind
		got := resolveAsPassed(t, in)
		want(t, "env", got.Env, []string{"PLAIN=secret", "SIGNING_KEY=" + key})
		want(t, "record", fullRecord(got.Applied), record)
		if len(got.ToPrefix) != 0 {
			t.Errorf("to prefix: %q, want none", got.ToPrefix)
		}
		for _, e := range got.Applied {
			for _, l := range e.Lost {
				if e.Name == "SIGNING_KEY" && l.WithPrefix != "" && l.WithPrefix != variables.WhyOverridden {
					t.Errorf("kind %v: the run's SIGNING_KEY has with_prefix %q, want %q or none", kind, l.WithPrefix, variables.WhyOverridden)
				}
			}
		}
	}
	in.Kind = variables.Build
	got := resolveAsPassed(t, in)
	want(t, "build env", got.Env, nil)
	if lines := fullRecord(got.Applied); !slices.Contains(lines, "SIGNING_KEY run:build secret:build") && !slices.Contains(lines, "SIGNING_KEY secret:build run:build") {
		t.Errorf("build record %q", lines)
	}
}
