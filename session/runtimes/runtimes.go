// Package runtimes is the boundary between the session and the program it runs: an agent
// runtime such as Claude Code, Codex or one of a caller's own. The session starts a
// process, records it and stops it; what is particular to a program, how it is made to
// report, what its records mean and how it is asked to leave, is behind [Runtime].
//
// There are three ways to a Runtime. [Bare] is a program Forager knows nothing
// about: the run is recorded, the session inside it is not. [Described] is a runtime
// written as data, a descriptor of the contract that matches records and copies fields
// and names an [Installer] among the ones it is given; nothing of a descriptor runs.
// And a caller that embeds Forager implements the interface itself. The catalog
// package resolves a name to the first two.
package runtimes

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/session/internal/descriptor"
)

// Runtime is one program Forager can run a session of.
type Runtime interface {
	// Name is the runtime's name as events report it: claude, codex.
	Name() string
	// Prepare makes a launch one the session can follow: it installs the forwarder as
	// the program's hook, writes what that takes into the session's directory, and returns
	// the launch to start in place of the one given, command and arguments. A program
	// that waits for a person to approve a stand-in of [Attach.Placeholders] may be
	// started through a script Prepare writes there, which records the approval where
	// the program reads it and then starts the program. A runtime with nothing to
	// prepare returns the launch as it is.
	Prepare(Attach) (Launch, error)
	// ReadsOutput reports whether the program's standard output, when the session runs
	// on pipes, is JSON lines the session passes to Map as records of [SourceOutput].
	ReadsOutput() bool
	// Map turns one record of the program into the events of the contract it is, each
	// with its type and data, in order; nil when the record is none.
	Map(Record) []Event
	// Stop is how the program is asked to leave. A run that names its own signal or
	// grace overrides it.
	Stop() Stop
	// Headless reports whether the arguments the program is started with mean it runs
	// without an interface, so the session runs on pipes even at a terminal, exactly
	// as if the caller had asked for that. A runtime that names no such argument
	// reports false, and the caller alone decides.
	Headless(args []string) bool
}

// Launch is what is started: the program, its arguments, and variables for its
// environment beside the run's own, each NAME=value.
type Launch struct {
	Command string
	Args    []string
	Env     []string
	// LeftOut is the names of the variables a runtime left out of a file it copied
	// whose values reach the program's environment, such as the env object of Claude
	// Code's --settings, sorted; the session reports a forge token's or a model key's.
	LeftOut []string
	// HomeFiles are the files below the runtime's home or in a system folder that a
	// walled launch gets in place of the file there, the image's or a read-only mount's:
	// the session has each written from that file and bound read-only inside. Empty
	// without a wall.
	HomeFiles []HomeFile
}

// Attach is what Prepare is given.
type Attach struct {
	// Launch is what the caller asked to start. Its Env is empty: a runtime adds
	// variables, it does not see the run's.
	Launch Launch
	// SessionDir is the session's directory, sessions/<n>/ in the run directory, which
	// no other session of the run writes to. What Prepare writes goes here; under a wall
	// the enclosure sees it read-only at the same path, and nothing else of the run
	// directory.
	SessionDir string
	// Forwarder is the command to install as the program's hook: it reads a hook's
	// input and forwards it to the session as a record of [SourceHooks]. Empty means the
	// run has none, and no hooks are installed.
	Forwarder []string
	// Interactive says the session runs on a pseudo-terminal, not on pipes.
	Interactive bool
	// Walled is true when the program runs behind a wall.
	Walled bool
	// Placeholders are the variables the session sets to [Placeholder] in the
	// program's environment: a credential's, whose value the proxy sets outside the
	// enclosure, and a tool's, whose host the tool serves outside it. The session sets
	// them with or without a wall.
	Placeholders []string
	// ModelVariables, in a run with a default model provider credential, are the
	// variables of the runtime's model keys, the default model provider credential's
	// among them, and its model endpoint variable, from its descriptor's model section.
	// The session sets the default model provider credential's variable and the
	// endpoint's and leaves out the others; a runtime that copies a file whose values
	// reach the program's environment leaves these names out of the copy. Empty when
	// the run has no default model provider credential.
	ModelVariables []string
	// DeniedVariables are the runtime's denies, the names of forge_tokens and
	// model_keys of denied-variables.json and, behind a wall, the runtime's model
	// overrides: names the session leaves out of the values of the server, the run, the
	// machine and the harness's defaults, with or without a default model provider
	// credential. A runtime that copies a file whose values reach the program's
	// environment leaves these names out of the copy, regardless of case.
	DeniedVariables []string
	// Fixed is the variables of the runtime's descriptor's fixed, NAME=value, sorted by
	// name, which the launch's Env sets too. A runtime that copies a file whose values
	// reach the program's environment sets each in the copy, in place of the file's
	// value of the name in any letter case. A described runtime sets it before it calls
	// its installer; empty for a runtime without fixed variables.
	Fixed []string
	// Inside, when not nil, writes a path of this machine's as the enclosure sees it,
	// in a string that may hold one: a runtime applies it to what it copies into
	// SessionDir from the caller's files, so a path it names still leads where it led. The
	// session sets it for a run whose workspace is at /workspace inside. Nil leaves
	// every path as it is.
	Inside func(string) string
	// Readable is asked of a file of this machine before Prepare reads it, such as the
	// settings Claude Code is passed, by its absolute path, which Prepare then opens as
	// it is: where the path resolves through every link, which is the file Prepare may
	// read, or why it may not read it. The session refuses a file a walled run could
	// have written or replaced: one whose path is or lies inside, as given or through
	// links, or is reached through, a place the caller lists as written by a walled run,
	// a writable bind of another walled run still listed, or a writable bind of this
	// run's; and a path with a ".." name, whose clean form names another file than the
	// system opens. Nil refuses none. A refusal for a place a walled run can write is a
	// [*WrittenError].
	Readable func(path string) (string, error)
	// ReadableDir is asked of a directory of this machine before Prepare passes it to
	// the program, such as a plugin directory Claude Code is passed, by its absolute
	// path: where the path resolves through every link, or why the program may not read
	// it. It refuses what Readable refuses and also a directory that is or contains,
	// as given or resolved, by whole names and regardless of case, a place a walled run
	// could have written. Nil refuses none.
	ReadableDir func(path string) (string, error)
}

// WrittenError is how [Attach.Readable] and [Attach.ReadableDir] refuse a path for a
// place a walled run can write: How is "lies in", "is reached through" or "contains",
// and Place is the place as a message prints it.
type WrittenError struct {
	How, Place string
}

// Error is "it lies in /work, which a walled run can write", with the error's How and
// Place.
func (e *WrittenError) Error() string {
	return "it " + e.How + " " + e.Place + ", which a walled run can write"
}

// Placeholder is the value of every variable of [Attach.Placeholders]: a stand-in that
// is no credential and says what it is to whoever reads it.
const Placeholder = link.Placeholder

// Secrets is implemented by a runtime that declares the secrets it needs. It is
// optional and checked by type assertion, so [Runtime] keeps its methods: a runtime
// without it declares nothing.
type Secrets interface {
	// Secrets is what the runtime declares. The lists are the caller's to keep: a
	// runtime returns a copy of its own.
	Secrets() Declarations
}

// Declarations is what a runtime declares of a run's secrets, the secrets section of a
// descriptor: Declares, the secrets it reads, each from one variable; OneOf, the
// groups of them of which the runtime needs one at most; Reserves, the
// variables it reads a credential from beside the declared ones; Denies, the
// variables the session leaves out of a server's set for it; and CredentialFiles, the
// files in which it keeps a credential of its own, ~ being the home of the user
// Forager runs as.
type Declarations = descriptor.Secrets

// Declaration is one secret a runtime reads: its id, a title for a person, the
// variable it is read from, the exact hosts and the optional paths its value is set
// on, and how it is set.
type Declaration = descriptor.Declaration

// Auth is how a value is set on a request: Scheme is bearer, header or basic, Header
// the header of header, Username the fixed user of basic, and OAuth marks a bearer as
// an OAuth token.
type Auth = descriptor.Auth

// Group is a set of declarations of which the runtime needs one at most, and exactly
// one when Required.
type Group = descriptor.Group

// Model is implemented by a runtime that can report a descriptor's model section. It
// is optional and checked by type assertion, so [Runtime] keeps its methods: a runtime
// without it has no model section.
type Model interface {
	// Model is the runtime's model section and true, or the zero ModelPlaces and false
	// when the runtime has none. The lists are the caller's to keep: a runtime returns
	// a copy.
	Model() (ModelPlaces, bool)
}

// ModelPlaces is a descriptor's model section: Formats, the model API formats the
// runtime sends its requests in, from the contract's api-format.schema.json; Model,
// where a run's model id goes; Agent, where an agent's model id goes, nil when the
// runtime has no place for one; Effort, where an effort value goes, nil when the runtime
// has no place for one; Endpoint, where the base URL of its model API goes; Keys, the variables it reads a model key from, one per API format
// and auth; and Overrides, the variables that would override the model id or effort
// value a composer writes, which a walled run leaves out and unsets inside.
type ModelPlaces = descriptor.Model

// Key is one variable a runtime reads a model key from: Format, the API format the key
// is for; Auth, how the runtime sends it; and Variable.
type Key = descriptor.Key

// Place is where a value goes, exactly one of its fields set: Flag, an argument the
// runtime is started with, which takes the value; Setting, a dotted key in the JSON
// settings file the launch passes, or a key=value pair of the descriptor's config flag;
// Variable, an environment variable.
type Place = descriptor.Place

// ValuedPlace is a [Place] and the values the runtime accepts there.
type ValuedPlace = descriptor.ValuedPlace

// AgentKey is where a value goes in an agent's file, exactly one of its fields set:
// Frontmatter, a key of the file's frontmatter, for an agent file of Markdown; TOML, a
// key at the top of the file, for an agent file of TOML.
type AgentKey = descriptor.AgentKey

// AgentPlace is where a value goes in an agent's file, exactly one of Frontmatter and
// TOML set as in [AgentKey], and the values the runtime accepts there.
type AgentPlace = descriptor.AgentPlace

// Effort is where an effort value goes: Run, the run's; Agent, an agent's, nil when the
// runtime has no place for an agent's effort.
type Effort = descriptor.Effort

// Endpoint is where the base URL of a runtime's model API goes: Variable, the variable
// the runtime reads it from, or Setting, a dotted key of its settings.
type Endpoint = descriptor.Endpoint

// Configs is implemented by a runtime that reads its settings as TOML, a descriptor's
// config. It is optional and checked by type assertion, so [Runtime] keeps its methods:
// the session passes no setting to a runtime without it.
type Configs interface {
	// Config is the runtime's config, a copy, and true; the zero Config and false when
	// the runtime has none.
	Config() (Config, bool)
}

// Config is a descriptor's config: Flag, the argument that takes one key=value pair,
// such as --config, and Fixed, the settings the session passes in every launch, each
// dotted key with a string, a bool or an int64.
type Config = descriptor.Config

// Record is one unit of what a program reports.
type Record = descriptor.Record

// Event is one event of the contract that [Runtime.Map] produces: its type, a runtime
// event's, and its data.
type Event = descriptor.Event

// Resumes is implemented by a runtime whose descriptor has resume: where the runtime
// writes the transcript of its session, and how the session starts it again from the
// transcript. It is optional and checked by type assertion, so [Runtime] keeps its
// methods: the session sends no transcript of a runtime without it, and starts it
// without a resume.
type Resumes interface {
	// Resume is the runtime's resume, a copy, and true; the zero Resume and false when
	// the runtime has none.
	Resume() (Resume, bool)
}

// Resume is a descriptor's resume: PathFrom, optional, the member of a hook's input
// that contains the transcript's path; Path, the path while no hook input contains it,
// a template with {session_id} and {cwd_slug}, in which a * matches any characters
// other than / inside one path name; Prefix, the directory the transcript must lie
// under; Args, the arguments the session adds when it resumes, with {session_id};
// After, optional, the argument Args follow, at the end when it is empty; and Place,
// optional, PlaceBeforeLast for Args before the last argument after After. Each path
// starts with ~/, the runtime's home, with /, an absolute path, or with
// ${<HomeVar>}/.
type Resume = descriptor.Resume

// PlaceBeforeLast is the resume.place whose arguments go before the launch's last
// argument after resume.after, or before the first -- after it.
const PlaceBeforeLast = descriptor.PlaceBeforeLast

// InstallRequired is implemented by a runtime that can say whether the session starts
// it only from a folder the caller installed it in, a descriptor's install_required. It
// is optional and checked by type assertion, so [Runtime] keeps its methods: a session
// of a runtime without it may leave SessionSpec.RuntimeInstall unset.
type InstallRequired interface {
	// InstallRequired reports whether a session of the runtime needs
	// SessionSpec.RuntimeInstall.
	InstallRequired() bool
}

// SystemConfigPaths is implemented by a runtime that can list the folders it reads
// system-wide settings from, a descriptor's system_config. It is optional and checked by
// type assertion, so [Runtime] keeps its methods. No code of Forager reads them.
type SystemConfigPaths interface {
	// SystemConfigPaths is the folders, absolute paths, a copy; nil when the runtime
	// lists none.
	SystemConfigPaths() []string
}

// ProtectedFolders is implemented by a runtime that can list the folders in a project
// that hold its settings for that project, a descriptor's protected_folders. It is
// optional and checked by type assertion, so [Runtime] keeps its methods. No code of
// Forager reads them.
type ProtectedFolders interface {
	// ProtectedFolders is the folders' names, such as .claude, a copy; nil when the
	// runtime lists none.
	ProtectedFolders() []string
}

// EnvPrefixes is implemented by a runtime that can list the first characters of the
// variables it reads its settings from, a descriptor's env_prefixes. It is optional and
// checked by type assertion, so [Runtime] keeps its methods. No code of Forager reads
// them.
type EnvPrefixes interface {
	// EnvPrefixes is the prefixes, such as CLAUDE_, a copy; nil when the runtime lists
	// none.
	EnvPrefixes() []string
}

// Parents is implemented by a runtime that reports which tool call started a subagent.
// It is optional and checked by type assertion, so [Runtime] keeps its methods: the
// session sets no parent_agent_id for a runtime without it.
type Parents interface {
	// Link returns, for a record that reports which tool call started a subagent, the
	// subagent's id, the id of that tool call and true; for any other record, false.
	Link(Record) (agentID, toolUseID string, ok bool)
}

// CallFields is what one record sets of one tool call by a descriptor's calls: the
// call's id, its fields, and whether the record opens or ends the call.
type CallFields = descriptor.CallFields

// Calls is implemented by a runtime that reports fields of a tool call, such as the
// tool's name, in records that the session keeps for a rule's from_call. It is optional
// and checked by type assertion, so [Runtime] keeps its methods: the session writes no
// event of a rule with from_call for a runtime without it.
type Calls interface {
	// CallFields returns what the record sets of each tool call; nil for a record that
	// sets none.
	CallFields(Record) []CallFields
}

// Summaries is implemented by a runtime that has a tool's summary to copy from a tool's
// input, a descriptor's tools.summary. It is optional and checked by type assertion, so
// [Runtime] keeps its methods: the session sets no summary for a runtime without it.
type Summaries interface {
	// Summary returns the member of input that is the summary of a call of tool, when
	// the runtime lists the tool and that member is a string, and true. The session cuts
	// the value at 1 KiB and writes it as the event's summary.
	Summary(tool string, input map[string]any) (string, bool)
}

// SessionFile is a descriptor's sources.session_file: PathFrom, the member of a hook's
// input that contains the path of the agent's session file, and the lines that end and
// start a turn there.
type SessionFile = descriptor.SessionFile

// SessionFiles is implemented by a runtime whose session files report the calls that
// failed and the subagents' texts. It is optional and checked by type assertion, so
// [Runtime] keeps its methods: the session maps no session file of a runtime without it.
type SessionFiles interface {
	// SessionFile is the runtime's session file source and true; the zero SessionFile
	// and false when it has none.
	SessionFile() (SessionFile, bool)
}

// The sources of a record. A runtime maps records of SourceOutput, SourceHooks and
// SourceSessionFile; the session reads the records of SourceSetup, a setup command's,
// and of SourceMeasure, the helper's measure of the enclosure, and of SourceAfter,
// SessionSpec.After's, and passes none of them to a runtime.
const (
	SourceOutput      = descriptor.SourceOutput
	SourceHooks       = descriptor.SourceHooks
	SourceSessionFile = descriptor.SourceSessionFile
	SourceSetup       = descriptor.SourceSetup
	SourceMeasure     = descriptor.SourceMeasure
	SourceAfter       = descriptor.SourceAfter
)

// Stop is how a program is asked to leave: Signal, one [CheckStopSignal] passes, and
// Grace, the time until SIGKILL. Empty and zero are Forager's defaults.
type Stop struct {
	Signal string
	Grace  time.Duration
}

// Installer installs the forwarder as a program's hook for each of the events named,
// the way one program takes hooks, and returns the launch that reads them. A descriptor
// names an installer; it never brings one.
type Installer func(events []string, a Attach) (Launch, error)

// Bare is a program Forager knows nothing about: nothing is prepared, no record is
// read, and it is asked to leave the default way. The run itself, its process, its
// output and its egress, is recorded all the same.
func Bare(name string) Runtime { return bare(name) }

type bare string

// Name is the name it was given.
func (b bare) Name() string { return string(b) }

// Prepare returns the launch as it is.
func (bare) Prepare(a Attach) (Launch, error) { return a.Launch, nil }

// ReadsOutput is false: the output is logged and not read.
func (bare) ReadsOutput() bool { return false }

// Map finds no event in any record.
func (bare) Map(Record) []Event { return nil }

// Stop is Forager's defaults.
func (bare) Stop() Stop { return Stop{} }

// Headless is false: nothing is known of the arguments.
func (bare) Headless([]string) bool { return false }

// Module is what a runtime package gives Forager beside its descriptor: the code a
// descriptor cannot contain. Name is the runtime it is for; the catalog picks a
// module by it. Installers are the hook installers a descriptor may name, Args is the
// check of launch arguments that [ArgsChecker] runs after the check of config.flag,
// and Results reads the usage of a launch of a runtime with result: exit. Each part
// may be empty.
type Module struct {
	Name       string
	Installers map[string]Installer
	Args       ArgsCheck
	Results    Results
}

// Described is the runtime a descriptor describes. name names the document in messages
// and says by its extension whether it is YAML or JSON; the document is checked against
// the contract's schema. installers are the ones the descriptor may name beside
// [SettingsFileInstaller], which every descriptor may name; one it names that is
// neither is an error.
func Described(name string, document []byte, installers map[string]Installer) (Runtime, error) {
	return DescribedWith(name, document, Module{Installers: installers})
}

// DescribedWith is [Described] with the parts of m: the descriptor may name one of
// m.Installers, m.Args refuses launch arguments that override a setting the session
// passes through flags only this runtime has, and m.Results reads the usage of a launch
// when the descriptor has result: exit. m.Name is not checked against the descriptor's
// runtime.
func DescribedWith(name string, document []byte, m Module) (Runtime, error) {
	d, err := descriptor.Parse(name, document)
	if err != nil {
		return nil, err
	}
	r := &described{d: d, check: m.Args, results: m.Results}
	if h := d.Sources.Hooks; h != nil {
		r.install = m.Installers[h.Install]
		if h.Install == SettingsFileInstaller {
			homeVar := ""
			if d.Resume != nil {
				homeVar = d.Resume.HomeVar
			}
			r.install = settingsFile(h, homeVar)
		}
		if r.install == nil {
			return nil, fmt.Errorf("%s: hook installer %q is not one Forager implements", accesskey.ShownValue(name, false), h.Install)
		}
	}
	if s := d.Stop; s != nil {
		r.stop.Signal = s.Signal
		if s.Grace != "" {
			if r.stop.Grace, err = time.ParseDuration(s.Grace); err != nil || r.stop.Grace <= 0 {
				return nil, fmt.Errorf("%s: stop.grace %q is not a duration above zero", accesskey.ShownValue(name, false), s.Grace)
			}
		}
	}
	if h := d.Headless; h != nil {
		r.headless = h.Args
	}
	if d.Parent != nil {
		return parented{r}, nil
	}
	return r, nil
}

type described struct {
	d        *descriptor.Descriptor
	install  Installer
	stop     Stop
	headless []string
	check    ArgsCheck
	results  Results
}

// Name is the descriptor's runtime.
func (r *described) Name() string { return r.d.Runtime }

// ReadsOutput reports whether the descriptor has an output source.
func (r *described) ReadsOutput() bool { return r.d.Sources.Output != nil }

// Stop is the descriptor's stop section.
func (r *described) Stop() Stop { return r.stop }

// Headless reports whether one of the arguments the descriptor's headless section names
// is among args.
func (r *described) Headless(args []string) bool { return namesHeadless(r.headless, args) }

// namesHeadless is the matching rule: a short argument, one dash, matches a token
// that is exactly it; a long one, two dashes, matches the token or the token up to an
// equals sign, its --name=value form. Tokens are compared one by one and no flag
// grammar is parsed: which tokens are values of the flags before them is the program's
// to know, and Forager does not guess at it, so a value that happens to spell a
// named argument counts as one.
func namesHeadless(named, args []string) bool {
	for _, arg := range args {
		for _, n := range named {
			if arg == n {
				return true
			}
			if strings.HasPrefix(n, "--") && strings.HasPrefix(arg, n+"=") {
				return true
			}
		}
	}
	return false
}

// Prepare has the installer the descriptor names install the forwarder for the events
// it lists, when it has a hooks source and the run a forwarder, and then sets the
// descriptor's fixed variables in the launch's Env, sorted by name, in place of a value
// the installer set for one. The installer gets them in [Attach.Fixed], so a file it
// copies whose values reach the program's environment sets them too. The session counts
// every name of the launch's Env among the run's fixed names, so no other source's
// value of one applies.
func (r *described) Prepare(a Attach) (Launch, error) {
	fixed := slices.Sorted(maps.Keys(r.d.Fixed))
	launch := a.Launch
	if r.install != nil && len(a.Forwarder) > 0 {
		a.Fixed = nil
		for _, name := range fixed {
			a.Fixed = append(a.Fixed, name+"="+r.d.Fixed[name])
		}
		var err error
		if launch, err = r.install(r.d.Sources.Hooks.Events, a); err != nil {
			return Launch{}, err
		}
	}
	if len(fixed) == 0 {
		return launch, nil
	}
	env := make([]string, 0, len(launch.Env)+len(fixed))
	for _, kv := range launch.Env {
		if name, _, _ := strings.Cut(kv, "="); !slices.Contains(fixed, name) {
			env = append(env, kv)
		}
	}
	for _, name := range fixed {
		env = append(env, name+"="+r.d.Fixed[name])
	}
	launch.Env = env
	return launch, nil
}

// Map applies the descriptor's rules.
func (r *described) Map(rec Record) []Event { return r.d.Map(rec) }

// CallFields applies the descriptor's calls.
func (r *described) CallFields(rec Record) []CallFields { return r.d.CallFields(rec) }

// Summary applies the descriptor's tools.summary.
func (r *described) Summary(tool string, input map[string]any) (string, bool) {
	return r.d.Summary(tool, input)
}

// parented is the runtime of a descriptor with a parent member, the one kind of
// described runtime that is [Parents].
type parented struct{ *described }

// Link applies the descriptor's parent member.
func (r parented) Link(rec Record) (string, string, bool) { return r.d.Link(rec) }

// Secrets is the descriptor's secrets section, a copy; empty when it has none.
func (r *described) Secrets() Declarations {
	s := r.d.Secrets
	if s == nil {
		return Declarations{}
	}
	out := Declarations{
		Reserves:        slices.Clone(s.Reserves),
		Denies:          slices.Clone(s.Denies),
		CredentialFiles: slices.Clone(s.CredentialFiles),
	}
	for _, d := range s.Declares {
		d.Hosts, d.Paths = slices.Clone(d.Hosts), slices.Clone(d.Paths)
		out.Declares = append(out.Declares, d)
	}
	for _, g := range s.OneOf {
		g.Of = slices.Clone(g.Of)
		out.OneOf = append(out.OneOf, g)
	}
	return out
}

// WritesResult reports whether the descriptor has result: exit, with the module's
// Results.
func (r *described) WritesResult() (Results, bool) {
	return r.results, r.d.Result == descriptor.ResultExit
}

// InstallRequired is the descriptor's install_required.
func (r *described) InstallRequired() bool { return r.d.InstallRequired }

// SystemConfigPaths is the descriptor's system_config, a copy.
func (r *described) SystemConfigPaths() []string { return slices.Clone(r.d.SystemConfig) }

// ProtectedFolders is the descriptor's protected_folders, a copy.
func (r *described) ProtectedFolders() []string { return slices.Clone(r.d.ProtectedFolders) }

// EnvPrefixes is the descriptor's env_prefixes, a copy.
func (r *described) EnvPrefixes() []string { return slices.Clone(r.d.EnvPrefixes) }

// Resume is the descriptor's resume, a copy, and true; the zero Resume and false when
// it has none.
func (r *described) Resume() (Resume, bool) {
	if r.d.Resume == nil {
		return Resume{}, false
	}
	out := *r.d.Resume
	out.Args = slices.Clone(out.Args)
	return out, true
}

// SessionFile is the descriptor's session file source and true; the zero SessionFile and
// false when it has none.
func (r *described) SessionFile() (SessionFile, bool) { return r.d.SessionFile() }

// Config is the descriptor's config, a copy, and true; the zero Config and false when
// it has none.
func (r *described) Config() (Config, bool) {
	if r.d.Config == nil {
		return Config{}, false
	}
	return Config{Flag: r.d.Config.Flag, Fixed: maps.Clone(r.d.Config.Fixed)}, true
}

// Model is the descriptor's model section, a copy, and true; the zero ModelPlaces and
// false when it has none.
func (r *described) Model() (ModelPlaces, bool) {
	m := r.d.Model
	if m == nil {
		return ModelPlaces{}, false
	}
	out := ModelPlaces{Formats: slices.Clone(m.Formats), Model: m.Model, Endpoint: m.Endpoint, Keys: slices.Clone(m.Keys), Overrides: slices.Clone(m.Overrides)}
	if a := m.Agent; a != nil {
		agent := *a
		out.Agent = &agent
	}
	if e := m.Effort; e != nil {
		effort := Effort{Run: e.Run}
		effort.Run.Values = slices.Clone(e.Run.Values)
		if a := e.Agent; a != nil {
			effort.Agent = &AgentPlace{Frontmatter: a.Frontmatter, TOML: a.TOML, Values: slices.Clone(a.Values)}
		}
		out.Effort = &effort
	}
	return out, true
}

// stopSignals are the signals a spec may name: the ones a program is written to leave
// on. SIGKILL is not one, it is what follows the grace.
var stopSignals = map[string]syscall.Signal{
	"SIGTERM": syscall.SIGTERM,
	"SIGINT":  syscall.SIGINT,
	"SIGHUP":  syscall.SIGHUP,
	"SIGQUIT": syscall.SIGQUIT,
	"SIGUSR1": syscall.SIGUSR1,
	"SIGUSR2": syscall.SIGUSR2,
}

// CheckStopSignal reports whether a spec may name the signal: SIGTERM, SIGINT, SIGHUP,
// SIGQUIT, SIGUSR1 or SIGUSR2, written that way. Empty is the default and passes.
func CheckStopSignal(name string) error {
	if name == "" {
		return nil
	}
	if _, ok := stopSignals[name]; !ok {
		return fmt.Errorf("the stop signal %s is not one of SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2", accesskey.ShownName(name, true))
	}
	return nil
}

// StopSignal is the signal [CheckStopSignal] passes by that name; zero for a name it
// does not pass.
func StopSignal(name string) syscall.Signal { return stopSignals[name] }
