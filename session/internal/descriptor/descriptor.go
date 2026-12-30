// Package descriptor reads a runtime descriptor and maps the runtime's records to
// runtime events.
//
// A [Descriptor] is the document of contracts/forager/v1/descriptor.schema.json: how
// the session attaches to one runtime and the rules that turn its records into runtime
// events. [Load] takes the embedded default for a runtime and an optional override
// directory; [Parse] validates a document against the schema before decoding it, so the
// schema is the reader. A [Record] is one unit of runtime output with the source it
// came from, the shape a hook forwarder writes to the local socket and a fixture's
// records.jsonl holds.
//
// [Descriptor.Map] is the whole of the mapping engine: the first rule of the record's
// source whose match holds produces one event, type and data, by copying values out of
// the record. A rule with each produces one event per element of an array in the record
// that a rule with that each matches, each by the first such rule it matches. It matches
// and copies, and computes one thing alone: a rule's sum adds named numbers over the
// members of an object, such as the token counts per model of a result line.
// [Descriptor.Link] reads the descriptor's parent member: which tool call started a
// subagent, for the session to set the subagent's parent.
//
// A descriptor's [Secrets] defines the secrets the runtime reads and the variables it
// keeps for itself, and its [Model] the API formats the runtime sends, where a composer
// writes a run's model id, effort value and model endpoint, and the variables it reads
// a model key from. Its Fixed is the variables the session sets for the runtime in
// every launch, over every other source, its [Config] how the session passes
// settings to a runtime that reads them as TOML, its EgressHosts the hosts the runtime
// needs to reach, its AgentVariables the variables the runtime sets to mark the
// processes it starts as run by an agent, and its InstallRequired whether a session of
// it needs the caller's installed folder. Its [Install], SystemConfig,
// ProtectedFolders, EnvPrefixes and [Limits] are facts other programs read: where the
// program is published, the runtime's system settings folders, its project folders,
// its variable prefixes and its limits on shell calls. [Runtimes] renders the secrets,
// the model section, the fixed variables, the egress hosts, the agent variables,
// install_required, the sources, those facts and the resume's prefix and path, for
// every descriptor the contract ships, as runtimes.json, the file a server vendors.
package descriptor

import (
	"cmp"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/session/internal/variables"
)

// Descriptor is one runtime's descriptor.
type Descriptor struct {
	Version  int       `yaml:"version" json:"version"`
	Runtime  string    `yaml:"runtime" json:"runtime"`
	Title    string    `yaml:"title" json:"title,omitempty"`
	Sources  Sources   `yaml:"sources" json:"sources"`
	Stop     *Stop     `yaml:"stop" json:"stop,omitempty"`
	Headless *Headless `yaml:"headless" json:"headless,omitempty"`
	Secrets  *Secrets  `yaml:"secrets" json:"secrets,omitempty"`
	Model    *Model    `yaml:"model" json:"model,omitempty"`
	Tools    *Tools    `yaml:"tools" json:"tools,omitempty"`
	// Fixed is the variables the session sets for the runtime in every launch, by name,
	// walled or not: no other source's value of one applies. Nil when the descriptor
	// sets none.
	Fixed map[string]string `yaml:"fixed" json:"fixed,omitempty"`
	// Config is how the session passes settings to a runtime that reads them as TOML,
	// and the settings it passes in every launch. Nil when the descriptor has none, and
	// a setting goes in the JSON settings file the launch passes.
	Config *Config `yaml:"config" json:"config,omitempty"`
	// EgressHosts is the hosts the runtime needs to reach, which [Runtimes] lists for a
	// server to allow for a run. No code of this module applies them to a run's policy.
	// Nil when the descriptor has none.
	EgressHosts []string `yaml:"egress_hosts" json:"egress_hosts,omitempty"`
	// AgentVariables is the variables the runtime sets in the processes it starts, such
	// as the agent's shell commands, to mark them as run by an agent, which [Runtimes]
	// lists so that a composer can remove them from commands that must run as they would
	// outside an agent. No code of this module sets or removes them. Empty when the
	// descriptor has none.
	AgentVariables []string `yaml:"agent_variables" json:"agent_variables,omitempty"`
	// InstallRequired is true when the session starts the runtime only from a folder
	// the caller installed it in: Join returns an error for a session of it without
	// SessionSpec.RuntimeInstall. False starts it also as the caller names it, such as
	// from the run's image.
	InstallRequired bool `yaml:"install_required" json:"install_required,omitempty"`
	// Install is where an installer gets the runtime's program, which [Runtimes] lists
	// for a composer and a registry. No code of this module installs a runtime. Nil when
	// the descriptor has none.
	Install *Install `yaml:"install" json:"install,omitempty"`
	// SystemConfig is the folders the runtime reads system-wide settings from, which
	// [Runtimes] lists. Nil when the descriptor has none.
	SystemConfig []string `yaml:"system_config" json:"system_config,omitempty"`
	// ProtectedFolders is the names of the folders in a project that hold the
	// runtime's settings for that project, which [Runtimes] lists. Nil when the
	// descriptor has none.
	ProtectedFolders []string `yaml:"protected_folders" json:"protected_folders,omitempty"`
	// EnvPrefixes is the first characters of the variables the runtime reads its
	// settings from, which [Runtimes] lists. Nil when the descriptor has none.
	EnvPrefixes []string `yaml:"env_prefixes" json:"env_prefixes,omitempty"`
	// Limits is the runtime's limits on the agent's shell calls, which [Runtimes]
	// lists for a harness. No code of this module applies them. Nil when the
	// descriptor has none.
	Limits *Limits `yaml:"limits" json:"limits,omitempty"`
	// Result is [ResultExit] for a runtime that prints no result line: the session
	// writes the dev.qory.runtime.result of each launch at its end. Empty otherwise.
	Result string `yaml:"result" json:"result,omitempty"`
	// Resume is where the runtime writes the transcript of its session, and how the
	// session starts the runtime again from it. Nil when the runtime has no resume.
	Resume *Resume `yaml:"resume" json:"resume,omitempty"`
	Parent *Parent `yaml:"parent" json:"parent,omitempty"`
	// Calls is where the runtime reports fields of a tool call that a rule's FromCall
	// copies, in order: the first entry opens a call and the last ends it. Nil when the
	// descriptor has none.
	Calls []Call `yaml:"calls" json:"calls,omitempty"`
	Rules []Rule `yaml:"rules" json:"rules"`
}

// Install is where an installer gets a runtime's program: Source, its package; Platforms,
// the package of each platform's build, in the descriptor's order; and Layout, where
// the program is in that package.
type Install struct {
	Source    InstallSource `yaml:"source" json:"source"`
	Platforms []Platform    `yaml:"platforms" json:"platforms"`
	Layout    Layout        `yaml:"layout" json:"layout"`
}

// InstallSource is the publisher of a runtime, npm today, its package and the dist-tag
// that points to its newest version.
type InstallSource struct {
	Kind    string `yaml:"kind" json:"kind"`
	Package string `yaml:"package" json:"package"`
	DistTag string `yaml:"dist_tag" json:"dist_tag"`
}

// Platform is one build of a runtime: its OS and architecture as an OCI platform names
// them, the package that has the build, and Suffix, what follows the runtime's version
// in the version of Package that has the build, empty when that version is the
// runtime's.
type Platform struct {
	OS      string `yaml:"os" json:"os"`
	Arch    string `yaml:"arch" json:"arch"`
	Package string `yaml:"package" json:"package"`
	Suffix  string `yaml:"suffix" json:"suffix"`
}

// Layout is where the program is in a platform's package: Program, its path in the
// tarball, or in the folder when Folder is set; Folder, by platform as <os>/<arch>,
// the folder of the tarball an installer extracts whole; Files, the other files that
// folder must contain; and PlatformFiles, by platform, that list for a platform whose
// folder has other files, in place of Files.
type Layout struct {
	Program       string              `yaml:"program" json:"program"`
	Folder        map[string]string   `yaml:"folder" json:"folder,omitempty"`
	Files         []string            `yaml:"files" json:"files,omitempty"`
	PlatformFiles map[string][]string `yaml:"platform_files" json:"platform_files,omitempty"`
}

// Limits is a runtime's limits on the agent's shell calls: ShellCallMaxMS, the most
// milliseconds one shell call runs, nil when the runtime has no such cap;
// ShellCallSetting, the setting that raises the cap, empty when it has none; and
// BackgroundCalls, whether the runtime can run a shell call in the background, which a
// harness may still turn off, nil when the descriptor does not say.
type Limits struct {
	ShellCallMaxMS   *int64 `yaml:"shell_call_max_ms" json:"shell_call_max_ms,omitempty"`
	ShellCallSetting string `yaml:"shell_call_setting" json:"shell_call_setting,omitempty"`
	BackgroundCalls  *bool  `yaml:"background_calls" json:"background_calls,omitempty"`
}

// check returns an error for an install with a platform listed twice, with a folder
// whose platforms are not those of the list, or with platform files of a platform not in
// the list. The schema checks the rest.
func (in *Install) check() error {
	if in == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, p := range in.Platforms {
		key := p.OS + "/" + p.Arch
		if seen[key] {
			return fmt.Errorf("install.platforms lists %s twice; list each platform once", key)
		}
		seen[key] = true
	}
	if in.Layout.Folder == nil {
		return nil
	}
	for key := range seen {
		if _, ok := in.Layout.Folder[key]; !ok {
			return fmt.Errorf("install.layout.folder has no folder for %s; give one for each platform of install.platforms", key)
		}
	}
	for key := range in.Layout.Folder {
		if !seen[key] {
			return fmt.Errorf("install.layout.folder has %s, which install.platforms does not list", key)
		}
	}
	for key := range in.Layout.PlatformFiles {
		if !seen[key] {
			return fmt.Errorf("install.layout.platform_files has %s, which install.platforms does not list", key)
		}
	}
	return nil
}

// Config is how the session passes settings to a runtime that reads them as TOML: Flag,
// the argument that takes one key=value pair, such as --config, and Fixed, the
// settings it passes in every launch.
type Config struct {
	Flag string `yaml:"flag" json:"flag"`
	// Fixed maps a dotted key to a TOML value: a string, a bool or an int64. Nil when
	// the descriptor sets none.
	Fixed map[string]any `yaml:"fixed" json:"fixed,omitempty"`
	// Keys is the keys of Fixed in the descriptor's order, which [Parse] reads from the
	// document; runtimes.json lists them in that order.
	Keys []string `yaml:"-" json:"-"`
}

// Resume is where the runtime writes the transcript of its session, and the arguments
// that start the runtime again from it. Each path starts with ~/, the runtime's home,
// with /, an absolute path, or with ${HomeVar}/, the value of HomeVar in the launch's
// environment.
type Resume struct {
	// HomeVar is the variable of the launch's environment that contains the runtime's
	// home, such as CODEX_HOME; empty when Prefix and Path start with ~/ or /.
	HomeVar string `yaml:"home_var" json:"home_var,omitempty"`
	// PathFrom is the dotted path of the member of a hook's input that contains the
	// transcript's path, such as transcript_path; empty when the session takes the path
	// from Path alone.
	PathFrom string `yaml:"path_from" json:"path_from,omitempty"`
	// SessionIDFrom is the dotted path of the member of a hook's input that contains
	// the runtime's session id, such as sessionId; empty for session_id.
	SessionIDFrom string `yaml:"session_id_from" json:"session_id_from,omitempty"`
	// Path is the transcript's path while no hook input contains PathFrom: a template
	// with {session_id} and {cwd_slug}, in which a * matches any characters other than
	// / inside one path name. It starts with Prefix.
	Path string `yaml:"path" json:"path"`
	// Prefix is the directory the transcript must lie under, ending in /, with no *.
	Prefix string `yaml:"prefix" json:"prefix"`
	// SubagentPath is the path of each subagent's transcript, a template as Path is,
	// such as ~/.claude/projects/{cwd_slug}/{session_id}/subagents/agent-*.jsonl. It
	// starts with Prefix. With {session_id}, {cwd_slug} matches any slug, as after a
	// resume. Without {session_id}, it may match other sessions' files: a file created
	// before the launch's start does not count, and one that another session creates
	// after the start counts too. Empty when the runtime writes no transcript of a
	// subagent apart from the main one.
	SubagentPath string `yaml:"subagent_path" json:"subagent_path,omitempty"`
	// Args are the arguments the session adds when it resumes, with {session_id} in
	// place of the runtime's session id.
	Args []string `yaml:"args" json:"args"`
	// After is the argument Args follow, such as exec; empty when Args go at the end.
	After string `yaml:"after" json:"after,omitempty"`
	// Place is PlaceBeforeLast for Args that go before the launch's last argument after
	// After, or before the first -- after After; empty for right after After.
	Place string `yaml:"place" json:"place,omitempty"`
}

// PlaceBeforeLast is the resume.place whose arguments go before the launch's last
// argument after resume.after, the prompt, or before the first -- after resume.after.
const PlaceBeforeLast = "before_last"

// ResultExit is the descriptor's result for a runtime whose result the session writes
// at the end of each launch.
const ResultExit = "exit"

// Tools is what the session copies from a tool's input onto the runtime's tool events,
// and what it drops from the tool's name. Nil when the descriptor has no tools member.
type Tools struct {
	// DropPrefixes is the prefixes that the runtime puts before the names of its tools
	// with nothing between, and that no event's tool has.
	DropPrefixes []string `yaml:"drop_prefixes" json:"drop_prefixes,omitempty"`
	// Summary maps a tool's name, as the runtime reports it in tool, to the dotted path
	// of the input member the session copies as the event's summary.
	Summary map[string]string `yaml:"summary" json:"summary"`
}

// Summary is the member of input at the path tools.summary gives for tool, when it is
// a string, and true; "" and false when the descriptor lists no such tool or input has
// no string there. An event's tool has no prefix of tools.drop_prefixes, so a name that
// the table lists with one counts first. The value is copied, not cut: the session cuts
// it.
func (d *Descriptor) Summary(tool string, input map[string]any) (string, bool) {
	if d.Tools == nil {
		return "", false
	}
	for _, prefix := range append(slices.Clone(d.Tools.DropPrefixes), "") {
		if path, ok := d.Tools.Summary[prefix+tool]; ok {
			v, _ := lookup(input, path)
			if s, ok := v.(string); ok {
				return s, true
			}
		}
	}
	return "", false
}

// dropPrefix drops from data's tool, when it is a string, the longest prefix of
// tools.drop_prefixes that it starts with. A name that is only a prefix stays.
func (d *Descriptor) dropPrefix(data map[string]any) {
	name, _ := data["tool"].(string)
	if d.Tools == nil || slices.Contains(d.Tools.DropPrefixes, name) {
		return
	}
	longest := ""
	for _, p := range d.Tools.DropPrefixes {
		if len(p) > len(longest) && strings.HasPrefix(name, p) {
			longest = p
		}
	}
	if longest != "" {
		data["tool"] = name[len(longest):]
	}
}

// Parent is where the runtime reports which tool call started a subagent: a record of
// Source that matches Match contains the subagent's id at the path AgentID and the id
// of the tool call that started it at the path ToolUseID. Nil when the descriptor has
// no parent member.
type Parent struct {
	Source    string         `yaml:"source" json:"source"`
	Match     map[string]any `yaml:"match" json:"match"`
	AgentID   string         `yaml:"agent_id" json:"agent_id"`
	ToolUseID string         `yaml:"tool_use_id" json:"tool_use_id"`
}

// Call is one entry of a descriptor's calls: a record of Source that matches Match,
// or with Each each element of the array that matches it, contains a tool call's id at
// the path ToolUseID and fields of the call at the paths of Data.
type Call struct {
	Source    string            `yaml:"source" json:"source"`
	Match     map[string]any    `yaml:"match" json:"match"`
	Each      string            `yaml:"each" json:"each,omitempty"`
	ToolUseID string            `yaml:"tool_use_id" json:"tool_use_id"`
	Data      map[string]string `yaml:"data" json:"data"`
}

// Model is the API formats the runtime sends its requests in, and where a composer
// writes a run's model id, effort value and model endpoint for it. Nil when the
// descriptor has no model section.
type Model struct {
	// Formats is the API formats, each one of api-format.schema.json.
	Formats []string `yaml:"formats" json:"formats"`
	// Model is where the run's model id goes.
	Model Place `yaml:"model" json:"model"`
	// Agent is where an agent's model id goes, in the agent's file; nil when the
	// runtime has no place for one.
	Agent *AgentKey `yaml:"agent" json:"agent,omitempty"`
	// Effort is where an effort value goes; nil when the runtime has no place for one.
	Effort *Effort `yaml:"effort" json:"effort,omitempty"`
	// Endpoint is where the base URL of the run's model API goes.
	Endpoint Endpoint `yaml:"endpoint" json:"endpoint"`
	// Keys is the variables the runtime reads a model key from, one per API format and
	// auth; nil when the section lists none.
	Keys []Key `yaml:"keys" json:"keys,omitempty"`
	// Overrides is the variables that would override the model id or effort value a
	// composer writes, which a walled run leaves out and unsets inside; nil when the
	// section lists none.
	Overrides []string `yaml:"overrides" json:"overrides,omitempty"`
}

// Key is one variable the runtime reads a model key from: the API format the key is
// for, how the runtime sends it, and the variable.
type Key struct {
	Format   string `yaml:"format" json:"format"`
	Auth     Auth   `yaml:"auth" json:"auth"`
	Variable string `yaml:"variable" json:"variable"`
}

// Place is where a value goes, exactly one of its fields set: Flag, an argument the
// runtime is started with, which takes the value; Setting, a dotted key in the JSON
// settings file the launch passes, or with [Config] a key=value pair of its Flag;
// Variable, an environment variable.
type Place struct {
	Flag     string `yaml:"flag" json:"flag,omitempty"`
	Setting  string `yaml:"setting" json:"setting,omitempty"`
	Variable string `yaml:"variable" json:"variable,omitempty"`
}

// ValuedPlace is a place and the values the runtime accepts there.
type ValuedPlace struct {
	Place  `yaml:",inline"`
	Values []string `yaml:"values" json:"values"`
}

// AgentKey is where a value goes in an agent's file, exactly one of its fields set:
// Frontmatter, a key of the file's frontmatter, for an agent file of Markdown; TOML, a
// key at the top of the file, for an agent file of TOML.
type AgentKey struct {
	Frontmatter string `yaml:"frontmatter" json:"frontmatter,omitempty"`
	TOML        string `yaml:"toml" json:"toml,omitempty"`
}

// AgentPlace is where a value goes in an agent's file, exactly one of Frontmatter and
// TOML set as in [AgentKey], and the values the runtime accepts there.
type AgentPlace struct {
	Frontmatter string   `yaml:"frontmatter" json:"frontmatter,omitempty"`
	TOML        string   `yaml:"toml" json:"toml,omitempty"`
	Values      []string `yaml:"values" json:"values"`
}

// Effort is where an effort value goes: Run, the run's; Agent, an agent's, nil when the
// runtime has no place for an agent's effort.
type Effort struct {
	Run   ValuedPlace `yaml:"run" json:"run"`
	Agent *AgentPlace `yaml:"agent" json:"agent,omitempty"`
}

// Endpoint is where the base URL of the runtime's model API goes, exactly one of its
// fields set: Variable, the variable the runtime reads it from, or Setting, a dotted
// key of the runtime's settings, written as a [Place]'s setting.
type Endpoint struct {
	Variable string `yaml:"variable" json:"variable,omitempty"`
	Setting  string `yaml:"setting" json:"setting,omitempty"`
}

// Secrets is what the runtime needs of a run's secrets and the variables it keeps for
// itself. Nil when the descriptor declares none.
type Secrets struct {
	// Declares is the secrets the runtime reads, each from one variable.
	Declares []Declaration `yaml:"declares" json:"declares,omitempty"`
	// OneOf is the groups of declarations of which the runtime needs at most one each.
	OneOf []Group `yaml:"one_of" json:"one_of,omitempty"`
	// Reserves is the variables the runtime reads a credential from beside the declared
	// ones.
	Reserves []string `yaml:"reserves" json:"reserves,omitempty"`
	// Denies is the variables the session leaves out of the server's set for the runtime.
	Denies []string `yaml:"denies" json:"denies,omitempty"`
	// CredentialFiles is the files in which the runtime keeps a credential of its own,
	// ~ being the home of the user Forager runs as.
	CredentialFiles []string `yaml:"credential_files" json:"credential_files,omitempty"`
}

// Declaration is one secret the runtime reads: the variable it reads it from, and the
// hosts, paths and scheme the proxy sets its value by.
type Declaration struct {
	ID    string   `yaml:"id" json:"id"`
	Title string   `yaml:"title" json:"title"`
	Name  string   `yaml:"name" json:"name"`
	Hosts []string `yaml:"hosts" json:"hosts"`
	// Paths bound the requests the value is set on; empty means every path.
	Paths []string `yaml:"paths" json:"paths,omitempty"`
	Auth  Auth     `yaml:"auth" json:"auth"`
}

// Auth is how a value is set on a request: Scheme is bearer, header or basic, Header
// the header of header, Username the fixed user of basic, and OAuth marks a bearer as
// an OAuth token. A descriptor's auth has no account_header or account_claim: only an
// API credential of a run configuration has them.
type Auth struct {
	Scheme   string `yaml:"scheme" json:"scheme"`
	Header   string `yaml:"header" json:"header,omitempty"`
	Username string `yaml:"username" json:"username,omitempty"`
	OAuth    bool   `yaml:"oauth" json:"oauth,omitempty"`
}

// Group is a set of declarations of which the runtime needs at most one, and exactly
// one when Required.
type Group struct {
	ID       string   `yaml:"id" json:"id"`
	Required bool     `yaml:"required" json:"required,omitempty"`
	Of       []string `yaml:"of" json:"of"`
}

// Headless is the arguments that mean the runtime runs without an interface: started
// with one of them, the session runs on pipes whatever the caller asked. Nil when the
// runtime names none, and the caller alone decides.
type Headless struct {
	Args []string `yaml:"args" json:"args"`
}

// Stop is how the runtime is asked to leave: a signal of Forager's list and the time
// until SIGKILL, as a duration. Either may be empty, Forager's default.
type Stop struct {
	Signal string `yaml:"signal" json:"signal,omitempty"`
	Grace  string `yaml:"grace" json:"grace,omitempty"`
}

// Sources is how the session attaches to the runtime.
type Sources struct {
	// Output is the runtime's standard output as JSON lines, when the session runs on
	// pipes; nil when the runtime has none.
	Output *Output `yaml:"output" json:"output,omitempty"`
	// Hooks is the runtime's hook interface; nil when the runtime has none.
	Hooks *Hooks `yaml:"hooks" json:"hooks,omitempty"`
	// SessionFile is the file each of the runtime's agents writes its session in, which
	// reports the calls that failed and the subagents' texts; nil when the descriptor has
	// none.
	SessionFile *SessionFile `yaml:"session_file" json:"session_file,omitempty"`
}

// SessionFile describes the session file source: the file's lines, where a hook's input
// contains its path, and the lines that end and start a turn.
type SessionFile struct {
	Format   string `yaml:"format" json:"format"`
	PathFrom string `yaml:"path_from" json:"path_from"`
	// TurnEnds and TurnStarts are matches, as a rule's: no rule maps a line after one
	// that TurnEnds matches, up to the next that TurnStarts matches.
	TurnEnds   []map[string]any `yaml:"turn_ends" json:"turn_ends"`
	TurnStarts []map[string]any `yaml:"turn_starts" json:"turn_starts"`
}

// SessionFile is the descriptor's session file source and true; the zero SessionFile and
// false when it has none.
func (d *Descriptor) SessionFile() (SessionFile, bool) {
	if d.Sources.SessionFile == nil {
		return SessionFile{}, false
	}
	return *d.Sources.SessionFile, true
}

// PathIn is the path of the agent's session file in a hook's input, empty for none.
func (s SessionFile) PathIn(input map[string]any) string {
	v, _ := lookup(input, s.PathFrom)
	p, _ := v.(string)
	return p
}

// Turn reports whether a line of the file ends a turn or starts one.
func (s SessionFile) Turn(line map[string]any) (ends, starts bool) {
	in := func(list []map[string]any) bool {
		return slices.ContainsFunc(list, func(m map[string]any) bool { return matches(m, line, nil) })
	}
	return in(s.TurnEnds), in(s.TurnStarts)
}

// Output describes the standard output source.
type Output struct {
	Format string `yaml:"format" json:"format"`
}

// Hooks describes the hook source: how the forwarder is installed and for which of the
// runtime's events. File, Format, At and Entry are set for [InstallSettingsFile] alone.
type Hooks struct {
	Install string   `yaml:"install" json:"install"`
	Events  []string `yaml:"events" json:"events"`
	// File is the runtime's hook file; nil for another installer.
	File *HookFile `yaml:"file" json:"file,omitempty"`
	// Format is how the hook file is written: json.
	Format string `yaml:"format" json:"format,omitempty"`
	// At is the dotted path of the list of hooks of one event in the file, with {event}
	// as one name, such as hooks.{event}.
	At string `yaml:"at" json:"at,omitempty"`
	// Entry is the hook added to the list of each event: a JSON object whose strings
	// {command} and {timeout} are replaced.
	Entry map[string]any `yaml:"entry" json:"entry,omitempty"`
}

// HookFile is where the runtime reads its hook file, one of the two: Home, a path that
// starts with ~/, the runtime's home, or with ${<resume.home_var>}/; or System, an
// absolute path in a folder of system_config.
type HookFile struct {
	Home   string `yaml:"home" json:"home,omitempty"`
	System string `yaml:"system" json:"system,omitempty"`
}

// InstallSettingsFile is the hooks.install of the installer that adds the forwarder to
// the runtime's hook file, as hooks.file, format, at and entry say.
const InstallSettingsFile = "settings-file"

// Rule maps records of one source to one event type.
type Rule struct {
	Source string `yaml:"source" json:"source"`
	// Each is a dotted path to an array in the record, or empty. With it, the rule
	// applies to the elements of the array, and a path of Match or Data that starts
	// with "each." reads the element.
	Each string `yaml:"each" json:"each,omitempty"`
	// Match holds paths into the record and the values they must equal, or
	// map[string]any{"present": true} for a path that must exist.
	Match map[string]any `yaml:"match" json:"match"`
	// Except is a match too: the rule does not match a record or an element that it
	// matches. Nil for none.
	Except map[string]any `yaml:"except" json:"except,omitempty"`
	Type   string         `yaml:"type" json:"type"`
	// Data holds the event's fields and the record paths their values are copied from.
	// A field with dots, such as usage.input, is a member of a nested object.
	Data map[string]string `yaml:"data" json:"data"`
	// Text maps event fields to texts in which each {path} stands for the string, number
	// or bool at that path. A field with a path to anything else is left out.
	Text map[string]string `yaml:"text" json:"text,omitempty"`
	// Set maps event fields to values of the descriptor's, a string, a number or a
	// bool, for a field the record has no member for, such as source: startup.
	Set map[string]any `yaml:"set" json:"set,omitempty"`
	// FromStarted lists the event's fields the session copies from the session's last
	// dev.qory.runtime.started of the main agent, for a record that does not contain
	// them, such as session_id. Only a rule of the output source, and a text rule of the
	// session_file source, have it.
	FromStarted []string `yaml:"from_started" json:"from_started,omitempty"`
	// FromCall lists the event's fields the session copies from the open call whose id
	// is the event's tool_use_id, as the descriptor's calls set them, for a record that
	// does not contain them, such as the tool's name.
	FromCall []string `yaml:"from_call" json:"from_call,omitempty"`
	// Sum, when set, adds more fields, each a sum over the members of an object.
	Sum *Sum `yaml:"sum" json:"sum,omitempty"`
}

// Sum is a rule's fields that add numbers over the members of the object at the path
// Over: each field of Fields is the sum of the number at its path in every member that
// is an object and has a whole number of at least 0 there, in the order of the members'
// names, leaving out a member that would take the total past 2^53. A field no member
// adds to is left out, and so is every field when Over is no object.
type Sum struct {
	Over   string            `yaml:"over" json:"over"`
	Fields map[string]string `yaml:"fields" json:"fields"`
}

// Event is one event a rule produces: its type, its data, FromStarted, the rule's
// fields the session copies from its dev.qory.runtime.started, and FromCall, those it
// copies from the event's tool call.
type Event struct {
	Type        string
	Data        map[string]any
	FromStarted []string
	FromCall    []string
}

// CallFields is what one record sets of one tool call by one entry of calls: the
// call's id; the fields of the entry's data, each a string, a number or a bool; and whether
// the entry is the first of calls, which opens the call, or the last, which ends it.
type CallFields struct {
	ToolUseID string
	Fields    map[string]any
	Opens     bool
	Ends      bool
}

// Record is one unit of runtime output as a descriptor reads it.
type Record struct {
	// Source is "output", "hooks" or "session_file"; "setup" for a setup command's record, "measure"
	// for the enclosure's peak memory and CPU time, or "after" for SessionSpec.After's
	// record, which the session reads and no descriptor's rule maps.
	Source string `json:"source"`
	// Record is the JSON object the runtime produced, decoded with encoding/json.
	Record map[string]any `json:"record"`
	// Line is the number of the line of the runtime's standard output a record of the
	// output source was read from, from 1, counting every line; 0 for a record of
	// another source, and for one a fixture or a caller made. No rule reads it: the
	// session writes it as the events' line.
	Line int `json:"-"`
}

// The sources of a record. A descriptor's rules map records of SourceOutput,
// SourceHooks and SourceSessionFile; the session reads the records of SourceSetup,
// SourceMeasure and SourceAfter.
const (
	SourceOutput      = "output"
	SourceHooks       = "hooks"
	SourceSessionFile = "session_file"
	SourceSetup       = "setup"
	SourceMeasure     = "measure"
	SourceAfter       = "after"
)

// Parse validates a descriptor document against the schema and decodes it. name is
// used in messages and chooses YAML or JSON by its extension.
func Parse(name string, b []byte) (*Descriptor, error) {
	// shown is name as a message prints it.
	shown := accesskey.ShownValue(name, false)
	doc, err := contracts.Decode(name, b)
	if err != nil {
		return nil, accesskey.ShownError(err)
	}
	schema, err := contracts.Compile("descriptor.schema.json")
	if err != nil {
		return nil, err
	}
	if err := schema.Validate(doc); err != nil {
		return nil, fmt.Errorf("%s: %w", shown, accesskey.ShownError(err))
	}
	var d Descriptor
	switch filepath.Ext(name) {
	case ".yaml", ".yml":
		err = yaml.Unmarshal(b, &d)
	default:
		// encoding/json/v2 matches member names by exact case, as YAML does: a member
		// such as SCHEME in an auth is one the schema does not define, and sets no field.
		err = jsonv2.Unmarshal(b, &d)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", shown, accesskey.ShownError(err))
	}
	if err := d.Secrets.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", shown, err)
	}
	if err := d.Model.check(d.Secrets); err != nil {
		return nil, fmt.Errorf("%s: %w", shown, err)
	}
	if err := d.checkFixed(); err != nil {
		return nil, fmt.Errorf("%s: %w", shown, err)
	}
	if err := d.Resume.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", shown, err)
	}
	if err := d.checkHookFile(); err != nil {
		return nil, fmt.Errorf("%s: %w", shown, err)
	}
	if err := d.checkSessionFile(); err != nil {
		return nil, fmt.Errorf("%s: %w", shown, err)
	}
	if err := d.checkConfig(); err != nil {
		return nil, fmt.Errorf("%s: %w", shown, err)
	}
	if err := d.Install.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", shown, err)
	}
	if d.Config != nil {
		if d.Config.Keys, err = fixedKeys(b); err != nil {
			return nil, fmt.Errorf("%s: %w", shown, accesskey.ShownError(err))
		}
	}
	if err := d.checkRules(); err != nil {
		return nil, fmt.Errorf("%s: %w", shown, err)
	}
	return &d, nil
}

// fixedKeys is the keys of config.fixed in the document's order. A JSON document is
// YAML too, so one reader serves both.
func fixedKeys(b []byte) ([]string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	node := &doc
	if node.Kind == yaml.DocumentNode && len(node.Content) == 1 {
		node = node.Content[0]
	}
	for _, key := range []string{"config", "fixed"} {
		node = member(node, key)
		if node == nil {
			return nil, nil
		}
	}
	var keys []string
	for i := 0; i+1 < len(node.Content); i += 2 {
		keys = append(keys, node.Content[i].Value)
	}
	return keys, nil
}

// member is the value of key in the mapping node, nil when node is no mapping or has
// no such key.
func member(node *yaml.Node, key string) *yaml.Node {
	if node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

// checkRules checks what the schema cannot express of each rule's fields. Those of data
// and of sum together are set once each, and none is the object of another, as usage
// is of usage.input. A field also comes from one of data, sum, text, set, from_started
// and from_call, and no field of one of them is the object of a field of another. A rule
// with from_call has tool_use_id in data, and each of its fields is one that an entry
// of calls sets.
func (d *Descriptor) checkRules() error {
	for i, r := range d.Rules {
		if err := d.checkFromCall(r); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
		fields := slices.Collect(maps.Keys(r.Data))
		var sum []string
		if r.Sum != nil {
			sum = slices.Sorted(maps.Keys(r.Sum.Fields))
			fields = append(fields, sum...)
		}
		slices.Sort(fields)
		for j := 1; j < len(fields); j++ {
			if a, b := fields[j-1], fields[j]; a == b || strings.HasPrefix(b, a+".") {
				return fmt.Errorf("rules[%d]: set %s once, and set no member of it: a rule's data and sum write each field once", i, a)
			}
		}
		seen := map[string]string{}
		for _, m := range []struct {
			member string
			fields []string
		}{
			{"data", slices.Sorted(maps.Keys(r.Data))},
			{"sum", sum},
			{"text", slices.Sorted(maps.Keys(r.Text))},
			{"set", slices.Sorted(maps.Keys(r.Set))},
			{"from_started", r.FromStarted},
			{"from_call", r.FromCall},
		} {
			for _, f := range m.fields {
				if other, ok := seen[f]; ok {
					return fmt.Errorf("rules[%d]: set the field %s in one of data, sum, text, set, from_started or from_call, not in %s and %s",
						i, accesskey.ShownName(f, false), other, m.member)
				}
				// In the order of the names, so that the error is the same on every parse.
				for _, g := range slices.Sorted(maps.Keys(seen)) {
					other := seen[g]
					if strings.HasPrefix(f, g+".") || strings.HasPrefix(g, f+".") {
						return fmt.Errorf("rules[%d]: set %s in %s or %s in %s, not both: one is a member of the other",
							i, accesskey.ShownName(g, false), other, accesskey.ShownName(f, false), m.member)
					}
				}
				seen[f] = m.member
			}
		}
	}
	return nil
}

// checkFromCall checks a rule's from_call: the rule copies tool_use_id from the record,
// the key of its call, and each field it lists is one that an entry of calls sets.
func (d *Descriptor) checkFromCall(r Rule) error {
	if len(r.FromCall) == 0 {
		return nil
	}
	if _, ok := r.Data["tool_use_id"]; !ok {
		return errors.New("add tool_use_id to data: from_call copies the fields of the call with the event's tool_use_id")
	}
	for _, f := range r.FromCall {
		if !slices.ContainsFunc(d.Calls, func(c Call) bool { _, ok := c.Data[f]; return ok }) {
			return fmt.Errorf("add %s to the data of an entry of calls, or remove it from from_call: no entry sets that field of a call", accesskey.ShownName(f, false))
		}
	}
	return nil
}

// checkConfig checks what the schema cannot express of the settings, and makes each
// fixed value of config a string, a bool or an int64, whether the document was YAML or
// JSON. The settings of the model section, the model id's, the run's effort's and the
// endpoint's, are distinct, and none is a dotted prefix of another; with config, no
// fixed key is a setting of the model section, and no fixed key and no other fixed key
// or model setting is a dotted prefix of the other. A TOML key, or a key of the JSON
// settings file, has a value or a table of keys, not both.
func (d *Descriptor) checkConfig() error {
	var settings []string
	if m := d.Model; m != nil {
		settings = append(settings, m.Model.Setting, m.Endpoint.Setting)
		if m.Effort != nil {
			settings = append(settings, m.Effort.Run.Setting)
		}
		settings = slices.DeleteFunc(settings, func(s string) bool { return s == "" })
	}
	for i, a := range settings {
		for _, b := range settings[i+1:] {
			if a == b || strings.HasPrefix(a, b+".") || strings.HasPrefix(b, a+".") {
				return fmt.Errorf("model: place the values of %s and %s in two settings, neither inside the other: a TOML key has a value or a table of keys, not both",
					accesskey.ShownName(a, false), accesskey.ShownName(b, false))
			}
		}
	}
	if d.Config == nil {
		return nil
	}
	keys := slices.Sorted(maps.Keys(d.Config.Fixed))
	for _, k := range keys {
		switch v := d.Config.Fixed[k].(type) {
		case int:
			d.Config.Fixed[k] = int64(v)
		case float64:
			d.Config.Fixed[k] = int64(v)
		}
		shown := accesskey.ShownName(k, false)
		if slices.Contains(settings, k) {
			return fmt.Errorf("config.fixed: remove %s: it is a setting of the model section", shown)
		}
		for _, o := range settings {
			if strings.HasPrefix(o, k+".") || strings.HasPrefix(k, o+".") {
				return fmt.Errorf("config.fixed: remove %s: a TOML key has a value or a table of keys, not both, and %s is a setting of the model section",
					shown, accesskey.ShownName(o, false))
			}
		}
		for _, o := range keys {
			if strings.HasPrefix(o, k+".") {
				return fmt.Errorf("config.fixed: remove %s or %s: a TOML key has a value or a table of keys, not both, and %s lies inside %s",
					shown, accesskey.ShownName(o, false), accesskey.ShownName(o, false), shown)
			}
		}
	}
	return nil
}

// PathIn is the transcript's path in a hook's input, the string at PathFrom, and
// true; false when PathFrom is empty or the input has no string there.
func (r Resume) PathIn(input map[string]any) (string, bool) {
	if r.PathFrom == "" {
		return "", false
	}
	v, _ := lookup(input, r.PathFrom)
	s, ok := v.(string)
	return s, ok
}

// SessionIDIn is the runtime's session id in a hook's input, the string at
// SessionIDFrom, or at session_id when SessionIDFrom is empty, and true; false when
// the input has no string there.
func (r Resume) SessionIDIn(input map[string]any) (string, bool) {
	v, _ := lookup(input, cmp.Or(r.SessionIDFrom, "session_id"))
	s, ok := v.(string)
	return s, ok
}

// check checks what the schema cannot express of resume: path and subagent_path start
// with prefix, none has a .. segment, and the only variable each has is home_var's, as
// ${<home_var>}/ at its start, which each has when home_var is set. It also checks
// place, which the schema checks too: before_last or empty, and with after. A nil
// Resume passes.
func (r *Resume) check() error {
	if r == nil {
		return nil
	}
	for _, p := range []string{r.Prefix, r.Path, r.SubagentPath} {
		if p == "" {
			continue
		}
		if slices.Contains(strings.Split(p, "/"), "..") {
			return fmt.Errorf("resume: remove the .. segment from %s: the transcript lies under resume.prefix", accesskey.ShownValue(p, true))
		}
		rest := p
		if r.HomeVar != "" {
			lead := "${" + r.HomeVar + "}/"
			var ok bool
			if rest, ok = strings.CutPrefix(p, lead); !ok {
				return fmt.Errorf("resume: start %s with %s: home_var is %s, and the transcript lies below its value",
					accesskey.ShownValue(p, true), accesskey.ShownValue(lead, true), accesskey.ShownName(r.HomeVar, false))
			}
		}
		if strings.Contains(rest, "$") {
			return fmt.Errorf("resume: remove the $ from %s: resume.prefix, resume.path and resume.subagent_path take no variable other than home_var, as ${<home_var>}/ at their start",
				accesskey.ShownValue(p, true))
		}
	}
	if !strings.HasPrefix(r.Path, r.Prefix) {
		return fmt.Errorf("resume: start path %s with prefix %s: the transcript lies under prefix", accesskey.ShownValue(r.Path, true), accesskey.ShownValue(r.Prefix, true))
	}
	if r.SubagentPath != "" && !strings.HasPrefix(r.SubagentPath, r.Prefix) {
		return fmt.Errorf("resume: start subagent_path %s with prefix %s: each transcript lies under prefix", accesskey.ShownValue(r.SubagentPath, true), accesskey.ShownValue(r.Prefix, true))
	}
	switch {
	case r.Place != "" && r.Place != PlaceBeforeLast:
		return fmt.Errorf("resume: set place to %s or leave it out: %s is not a value of place", PlaceBeforeLast, accesskey.ShownValue(r.Place, true))
	case r.Place != "" && r.After == "":
		return fmt.Errorf("resume: set resume.after when resume.place is %s: the resume arguments go before the first -- after the value of resume.after, or else before the last argument after it", r.Place)
	}
	return nil
}

// checkHookFile checks what the schema cannot express of a settings-file hook source:
// hooks.file.home starts with ${<resume.home_var>}/ when it names a variable, has no
// empty, . or .. name, and does not end in /; hooks.file.system lies in a folder of
// system_config; and hooks.entry holds the string {command} at some depth. Another hook
// source passes.
func (d *Descriptor) checkHookFile() error {
	h := d.Sources.Hooks
	if h == nil || h.File == nil {
		return nil
	}
	if !holds(h.Entry, hookCommand) {
		return fmt.Errorf("hooks: put the string %s in entry: it is where the forwarder's command goes", hookCommand)
	}
	if p := h.File.System; p != "" {
		if !slices.ContainsFunc(d.SystemConfig, func(dir string) bool { return strings.HasPrefix(p, dir+"/") }) {
			return fmt.Errorf("hooks: put file.system %s in a folder of system_config", accesskey.ShownValue(p, true))
		}
		return nil
	}
	p := h.File.Home
	rest, ok := strings.CutPrefix(p, "~/")
	if !ok {
		homeVar := ""
		if d.Resume != nil {
			homeVar = d.Resume.HomeVar
		}
		lead := "${" + homeVar + "}/"
		if rest, ok = strings.CutPrefix(p, lead); !ok || homeVar == "" {
			return fmt.Errorf("hooks: start file.home %s with ~/ or with ${<resume.home_var>}/: the hook file lies below the runtime's home",
				accesskey.ShownValue(p, true))
		}
	}
	for _, name := range strings.Split(rest, "/") {
		if name == "" || name == "." || name == ".." {
			return fmt.Errorf("hooks: remove the empty, . or .. name from file.home %s: the hook file lies below the runtime's home",
				accesskey.ShownValue(p, true))
		}
	}
	return nil
}

// checkSessionFile checks what the schema cannot express of a session file source: a
// hook's input names the file, and resume.subagent_path says which files it may name,
// below a prefix that is a full path once home_var has its value.
func (d *Descriptor) checkSessionFile() error {
	switch {
	case d.Sources.SessionFile == nil:
	case d.Sources.Hooks == nil:
		return errors.New("sources.session_file: add sources.hooks: a hook's input contains the file's path")
	case d.Resume == nil || d.Resume.SubagentPath == "" || strings.HasPrefix(d.Resume.Prefix, "~/"):
		return errors.New("sources.session_file: add resume.subagent_path, below a resume.prefix that starts with ${<home_var>}/ or /: the session reads only files that it matches")
	}
	return nil
}

// The strings of a settings-file's hooks.entry that the installer replaces.
const (
	hookCommand = "{command}"
	hookTimeout = "{timeout}"
)

// holds reports whether v holds the string s, as a value at any depth.
func holds(v any, s string) bool {
	switch v := v.(type) {
	case string:
		return v == s
	case []any:
		return slices.ContainsFunc(v, func(e any) bool { return holds(e, s) })
	case map[string]any:
		for _, e := range v {
			if holds(e, s) {
				return true
			}
		}
	}
	return false
}

// HookEntry is a settings-file's hooks.entry for one launch: a copy in which each
// string {command} is command and each string {timeout} is the number timeout.
func (h *Hooks) HookEntry(command string, timeout int) any {
	return entryWith(h.Entry, command, timeout)
}

func entryWith(v any, command string, timeout int) any {
	switch v := v.(type) {
	case string:
		switch v {
		case hookCommand:
			return command
		case hookTimeout:
			return timeout
		}
		return v
	case []any:
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = entryWith(e, command, timeout)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, e := range v {
			out[k] = entryWith(e, command, timeout)
		}
		return out
	}
	return v
}

// checkFixed checks what the schema cannot express of the fixed variables: no name of
// fixed matches the built-in deny list, denied-variables.json, whose names Forager, the
// wall and the gateway set or leave out; and none is a variable that secrets declares,
// reserves or denies, or that model reads a key or its endpoint from or lists in
// overrides. Names are compared regardless of case.
func (d *Descriptor) checkFixed() error {
	if len(d.Fixed) == 0 {
		return nil
	}
	deny, err := variables.List(nil)
	if err != nil {
		return err
	}
	var listed []struct{ name, where string }
	add := func(where string, names ...string) {
		for _, n := range names {
			listed = append(listed, struct{ name, where string }{n, where})
		}
	}
	if s := d.Secrets; s != nil {
		for _, dc := range s.Declares {
			add("secrets.declares", dc.Name)
		}
		add("secrets.reserves", s.Reserves...)
		add("secrets.denies", s.Denies...)
	}
	if m := d.Model; m != nil {
		for _, k := range m.Keys {
			add("model.keys", k.Variable)
		}
		if m.Endpoint.Variable != "" {
			add("model.endpoint", m.Endpoint.Variable)
		}
		add("model.overrides", m.Overrides...)
	}
	for _, name := range slices.Sorted(maps.Keys(d.Fixed)) {
		shown := accesskey.ShownName(name, false)
		if deny.Matches(name) {
			return fmt.Errorf("fixed: remove %s: denied-variables.json lists it, and a descriptor sets no such variable", shown)
		}
		if i := slices.IndexFunc(listed, func(l struct{ name, where string }) bool { return strings.EqualFold(l.name, name) }); i >= 0 {
			return fmt.Errorf("fixed: remove %s from fixed or from %s: a variable that fixed sets is in no other list of the descriptor", shown, listed[i].where)
		}
	}
	return nil
}

// keyless are the variables a key may not be read from, compared without case: each
// changes what runs.
var keyless = []string{"HOME", "LD_PRELOAD", "NODE_OPTIONS", "BASH_ENV"}

// check holds the model keys to what the schema cannot express: a key's variable, and
// a declaration's, is none of keyless in any case; a key's format is one of Formats;
// each pair of format and auth appears once; a key's variable is not in the secrets'
// denies, Overrides or the endpoint's variable; and a key's variable that a
// declaration also has has the declaration's auth.
func (m *Model) check(s *Secrets) error {
	var secrets Secrets
	if s != nil {
		secrets = *s
	}
	for _, d := range secrets.Declares {
		if i := slices.IndexFunc(keyless, func(k string) bool { return strings.EqualFold(k, d.Name) }); i >= 0 {
			return fmt.Errorf("secrets.declares: read the secret %s from another variable than %s: a secret may not be read from HOME, LD_PRELOAD, NODE_OPTIONS or BASH_ENV",
				accesskey.ShownName(d.ID, false), accesskey.ShownName(d.Name, false))
		}
	}
	if m == nil {
		return nil
	}
	for i, k := range m.Keys {
		v := accesskey.ShownName(k.Variable, false)
		switch {
		case slices.ContainsFunc(keyless, func(n string) bool { return strings.EqualFold(n, k.Variable) }):
			return fmt.Errorf("model.keys: read the key from another variable than %s: a key may not be read from HOME, LD_PRELOAD, NODE_OPTIONS or BASH_ENV", v)
		case !slices.Contains(m.Formats, k.Format):
			return fmt.Errorf("model.keys: add %s to model.formats, or remove its keys: model.formats lists only %s",
				accesskey.ShownName(k.Format, false), strings.Join(m.Formats, ", "))
		case slices.ContainsFunc(m.Keys[:i], func(o Key) bool { return o.Format == k.Format && sameAuth(o.Auth, k.Auth) }):
			return fmt.Errorf("model.keys: list %s with %s once: two keys have it", accesskey.ShownName(k.Format, false), authWords(k.Auth))
		case slices.Contains(secrets.Denies, k.Variable) || slices.Contains(m.Overrides, k.Variable) || (m.Endpoint.Variable != "" && k.Variable == m.Endpoint.Variable):
			return fmt.Errorf("model.keys: read the key from a variable outside denies, overrides and the endpoint: %s is %s", v, place(m, k.Variable))
		}
		if j := slices.IndexFunc(secrets.Declares, func(d Declaration) bool { return d.Name == k.Variable }); j >= 0 && !sameAuth(secrets.Declares[j].Auth, k.Auth) {
			return fmt.Errorf("model.keys: give %s the auth of its secrets.declares entry: the two differ", v)
		}
	}
	return nil
}

// place is where the descriptor lists name among denies, overrides and the endpoint's
// variable, as check's message writes it.
func place(m *Model, name string) string {
	switch {
	case name == m.Endpoint.Variable:
		return "the endpoint"
	case slices.Contains(m.Overrides, name):
		return "in overrides"
	}
	return "in denies"
}

// sameAuth reports whether two auths are the same: the same scheme, the same header
// name with case ignored, the same username, and the same oauth.
func sameAuth(a, b Auth) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(a.Header, b.Header) && a.Username == b.Username && a.OAuth == b.OAuth
}

// authWords is how check's message writes an auth: the header with its name, the
// bearer scheme, with oauth when it is set, or the basic scheme.
func authWords(a Auth) string {
	switch {
	case a.Scheme == "header":
		return "the header " + accesskey.ShownValue(a.Header, false)
	case a.OAuth:
		return "the bearer scheme and oauth"
	}
	return "the " + a.Scheme + " scheme"
}

// check holds the secrets to what the schema cannot express: declaration ids and group
// ids are each distinct, every id a group lists is a declared one, in one group at
// most.
func (s *Secrets) check() error {
	if s == nil {
		return nil
	}
	declared := map[string]bool{}
	for _, d := range s.Declares {
		if declared[d.ID] {
			return fmt.Errorf("secrets: %s is declared twice", accesskey.ShownName(d.ID, false))
		}
		declared[d.ID] = true
	}
	groups := map[string]bool{}
	grouped := map[string]string{}
	for _, g := range s.OneOf {
		if groups[g.ID] {
			return fmt.Errorf("secrets: one_of %s is defined twice", accesskey.ShownName(g.ID, false))
		}
		groups[g.ID] = true
		for _, id := range g.Of {
			if !declared[id] {
				return fmt.Errorf("secrets: one_of %s lists %s, which no declaration has as its id",
					accesskey.ShownName(g.ID, false), accesskey.ShownName(id, false))
			}
			if other, ok := grouped[id]; ok {
				return fmt.Errorf("secrets: %s is in one_of %s and in %s", accesskey.ShownName(id, false),
					accesskey.ShownName(other, false), accesskey.ShownName(g.ID, false))
			}
			grouped[id] = g.ID
		}
	}
	return nil
}

// Map applies the rules to one record: the first rule of the record's source that
// matches produces the events, and a record no rule matches produces nothing. A rule
// without each matches when the record matches every entry of its match, and produces
// one event. A rule with each matches when one element of its array matches it; then
// each element, in the array's order, produces the event of the first rule from this
// one on with the same source and each that the element matches, so one record's
// elements may produce events of different rules, and an element no such rule matches
// produces none. After the events of a rule with each, the first later rule with
// another each path that matches the record produces events in the same way, once for
// each path, in the order of the rules; a rule without each produces no more. A rule
// whose path is no array matches no record.
func (d *Descriptor) Map(r Record) []Event {
	var events []Event
	// done is the each paths whose rules have produced the record's events.
	var done []string
	for i := range d.Rules {
		rule := &d.Rules[i]
		if rule.Source != r.Source || slices.Contains(done, rule.Each) {
			continue
		}
		if rule.Each == "" {
			if len(done) == 0 && rule.matches(r.Record, nil) {
				return []Event{d.event(rule, r.Record, nil)}
			}
			continue
		}
		list, _ := lookup(r.Record, rule.Each)
		elements, _ := list.([]any)
		if !slices.ContainsFunc(elements, func(e any) bool { return rule.matches(r.Record, &e) }) {
			continue
		}
		for k := range elements {
			element := &elements[k]
			for j := i; j < len(d.Rules); j++ {
				other := &d.Rules[j]
				if other.Source == r.Source && other.Each == rule.Each && other.matches(r.Record, element) {
					events = append(events, d.event(other, r.Record, element))
					break
				}
			}
		}
		done = append(done, rule.Each)
	}
	return events
}

// CallFields applies the calls member to one record: for each entry of the record's
// source, in order, the record when it matches an entry without each, or each element
// of the entry's array that matches the entry, sets the fields of the entry's data
// whose value is a string, a number or a bool, for the call whose id is at the
// entry's tool_use_id, a string that is not empty. A value of another kind, such as an
// array of blocks, is left out.
func (d *Descriptor) CallFields(r Record) []CallFields {
	var out []CallFields
	for k := range d.Calls {
		c := &d.Calls[k]
		if c.Source != r.Source {
			continue
		}
		one := func(element *any) {
			if !matches(c.Match, r.Record, element) {
				return
			}
			v, _ := read(r.Record, element, c.ToolUseID)
			id, _ := v.(string)
			if id == "" {
				return
			}
			fields := map[string]any{}
			for field, path := range c.Data {
				if v, ok := read(r.Record, element, path); ok && scalar(v) {
					fields[field] = v
				}
			}
			d.dropPrefix(fields)
			out = append(out, CallFields{ToolUseID: id, Fields: fields, Opens: k == 0, Ends: k == len(d.Calls)-1})
		}
		if c.Each == "" {
			one(nil)
			continue
		}
		list, _ := lookup(r.Record, c.Each)
		elements, _ := list.([]any)
		for i := range elements {
			one(&elements[i])
		}
	}
	return out
}

// scalar reports whether v is a string, a number or a bool.
func scalar(v any) bool {
	switch v.(type) {
	case string, bool:
		return true
	}
	_, ok := number(v)
	return ok
}

// Link applies the parent member to one record: when the record is of the member's
// source and matches, it returns the subagent's id and the id of the tool call that
// started it, both strings that are not empty, and true.
func (d *Descriptor) Link(r Record) (agentID, toolUseID string, ok bool) {
	p := d.Parent
	if p == nil || p.Source != r.Source || !matches(p.Match, r.Record, nil) {
		return "", "", false
	}
	a, _ := lookup(r.Record, p.AgentID)
	c, _ := lookup(r.Record, p.ToolUseID)
	agentID, _ = a.(string)
	toolUseID, _ = c.(string)
	if agentID == "" || toolUseID == "" {
		return "", "", false
	}
	return agentID, toolUseID, true
}

// eachPrefix is how a path of a rule with each starts when it reads the element.
const eachPrefix = "each."

// event is the rule's event for the record, or for the element when it is not nil:
// the fields of Data whose path exists, with their values, each field of Sum that has a
// sum, and the fields of Text and Set.
func (d *Descriptor) event(rule *Rule, record map[string]any, element *any) Event {
	data := rule.data(record, element)
	for field, text := range rule.Text {
		if v, ok := filled(text, record, element); ok {
			data[field] = v
		}
	}
	for field, v := range rule.Set {
		data[field] = v
	}
	d.dropPrefix(data)
	return Event{Type: rule.Type, Data: data, FromStarted: slices.Clone(rule.FromStarted), FromCall: slices.Clone(rule.FromCall)}
}

// matches reports whether the rule's match holds of the record, or of the element when
// it is not nil, and its except, when it has one, does not.
func (rule *Rule) matches(record map[string]any, element *any) bool {
	return matches(rule.Match, record, element) && (len(rule.Except) == 0 || !matches(rule.Except, record, element))
}

// textPath is a {path} of a rule's text.
var textPath = regexp.MustCompile(`\{[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*\}`)

// filled is text with the value at each {path}, without the newlines at its end; false
// when a path has no string, number or bool.
func filled(text string, record map[string]any, element *any) (string, bool) {
	ok := true
	out := textPath.ReplaceAllStringFunc(text, func(p string) string {
		v, _ := read(record, element, p[1:len(p)-1])
		if !scalar(v) {
			ok = false
			return ""
		}
		if n, isNumber := number(v); isNumber {
			return strconv.FormatFloat(n, 'f', -1, 64)
		}
		return fmt.Sprint(v)
	})
	return strings.TrimRight(out, "\n"), ok
}

// data is the data of a rule's event: each field of Data whose path exists, with its
// value, and each field of Sum that has a sum.
func (rule *Rule) data(record map[string]any, element *any) map[string]any {
	out := map[string]any{}
	for field, path := range rule.Data {
		if v, ok := read(record, element, path); ok {
			set(out, field, v)
		}
	}
	if rule.Sum == nil {
		return out
	}
	over, _ := read(record, element, rule.Sum.Over)
	members, _ := over.(map[string]any)
	names := slices.Sorted(maps.Keys(members))
	for field, path := range rule.Sum.Fields {
		total, found := 0.0, false
		for _, name := range names {
			obj, ok := members[name].(map[string]any)
			if !ok {
				continue
			}
			v, _ := lookup(obj, path)
			if n, ok := number(v); ok && n >= 0 && n == math.Trunc(n) && n <= maxSum-total {
				total, found = total+n, true
			}
		}
		if found {
			set(out, field, total)
		}
	}
	return out
}

// maxSum is the largest total of a sum, 2^53: every whole number up to it is exact in a
// float64.
const maxSum = 1 << 53

// set writes v at the dotted field in out, making each object on the way.
func set(out map[string]any, field string, v any) {
	keys := strings.Split(field, ".")
	for _, k := range keys[:len(keys)-1] {
		next, ok := out[k].(map[string]any)
		if !ok {
			next = map[string]any{}
			out[k] = next
		}
		out = next
	}
	out[keys[len(keys)-1]] = v
}

// matches reports whether the record matches every entry of match, or the element for a
// path that starts with each. when element is not nil.
func matches(match map[string]any, record map[string]any, element *any) bool {
	for path, want := range match {
		got, ok := read(record, element, path)
		if !ok {
			return false
		}
		if m, isMap := want.(map[string]any); isMap {
			if present, _ := m["present"].(bool); present {
				continue
			}
			return false
		}
		if !equal(want, got) {
			return false
		}
	}
	return true
}

// read follows path through the element when element is not nil and path starts with
// each., and through the record otherwise.
func read(record map[string]any, element *any, path string) (any, bool) {
	if rest, ok := strings.CutPrefix(path, eachPrefix); ok && element != nil {
		m, ok := (*element).(map[string]any)
		if !ok {
			return nil, false
		}
		return lookup(m, rest)
	}
	return lookup(record, path)
}

// lookup follows a dotted path through nested objects.
func lookup(record map[string]any, path string) (any, bool) {
	var cur any = record
	for _, key := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[key]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// equal compares a match value, as YAML or JSON decoded it, with a record value, as
// encoding/json decoded it: strings and booleans directly, numbers by value.
func equal(want, got any) bool {
	if wn, ok := number(want); ok {
		gn, ok := number(got)
		return ok && wn == gn
	}
	switch w := want.(type) {
	case string:
		g, ok := got.(string)
		return ok && g == w
	case bool:
		g, ok := got.(bool)
		return ok && g == w
	}
	return false
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}
