package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/session/runtimes"
	"github.com/qoryai/forager/wall"
)

// OpenSpec is what the open of a run is given: the gateway, the wall and the images of
// the run, where its directory goes, and how it is named and shown. Every session of
// the run joins with a [SessionSpec].
type OpenSpec struct {
	// Gateway is the gateway the run speaks to, [LocalGateway] on this machine or a
	// [RemoteGateway] on a machine of its own: it holds the run's proxy, its policy, its
	// credentials and its tools, decides the run's policy and image, numbers the run's
	// events and is the node toward the server. The run speaks to it alone, over its
	// link. A run needs one. A RemoteGateway's run key that the session cannot read is
	// no run: "QORY_RUN_KEY is not a run key: " and the part that is wrong.
	Gateway Gateway
	// Wall, when not nil, encloses each session's runtime: the command is started
	// inside an enclosure whose only route out leads to the gateway's proxy, in the image
	// the gateway's run answer gives, with the session's Dir as its workspace and
	// working directory. The session's Command, Args, Forwarder and Exec are then paths
	// inside the enclosure. Nil means no wall: the runtime is this machine's process, and
	// enforcement is cooperative. The gateway sets the values of the run's credentials
	// either way: the runtime sees only their placeholders. The wall is the run's: every
	// session of the run has it.
	Wall wall.Wall
	// CAEnv are the variables that point a program at the run's bundle when the gateway
	// gives the run an authority: in [HostProxy.Env], walled or not, and in the
	// session's environment when the run has no Wall; qory is to set it from
	// wall.ca_env. Nil means [wall.DefaultCAEnv]. Behind a Wall the wall sets its names
	// for the bundle inside instead.
	CAEnv []string
	// Image is the agent's image under a Wall when the policy selects none and
	// StartImage is empty: the name of one of Images, or a reference. It is the
	// machine's default: an image by reference, the image of a switch included
	// ([Run.SwitchImage]), starts under its runtime unless an entry of ImagePrefixes
	// gives it one, and the relay starts from it.
	Image string
	// StartImage, when set, is the image the run starts in when its policy selects none,
	// in place of Image: the name of one of Images, never a reference. qory sets it for
	// a building run to its machine's build image, so the run opens with nested Docker
	// while the image it switches to still starts as any image by reference does. It
	// needs a Wall; a name Images does not define is image_unknown, both refused at Open
	// before the run request. A policy that selects an image wins over it.
	StartImage string
	// Images are the images this machine defines; the run's policy selects among them
	// by name, as it selects credentials and tools, and a selection needs a Wall. The
	// image the run's sessions start in is fixed at the open. The run request carries
	// them, so the gateway resolves the policy's selection against them.
	Images []Image
	// EngineProxy, when set, is where the machine's container engine sends its
	// requests: in a walled run, [Run.FetchImage] starts a forwarder there for its step
	// alone, so the pull of the run's image goes through the run's proxy; in a run with
	// no wall, [Run.EngineProxy] starts one for host work, such as a build's pulls and
	// push. Nil means the engine pulls over the machine's network.
	EngineProxy *EngineProxy
	// ImagesAllow are the prefixes of the references pinned by digest a run's policy may
	// name its image by, for qory images.allow: an entry covers a reference that starts
	// with it when the entry ends in / or @, or the reference's next character is / or
	// @. Nil allows no reference. A list needs an Image, the default: an image by
	// reference starts under the default's runtime, with no nested Docker,
	// as the wall's user, its workspace at /workspace inside, and the wall fetches it,
	// also when the engine holds it by that digest, and refuses one whose user is root,
	// image_user_root. A reference no entry of ImagesAllow or ImagePrefixes covers is no
	// run, image_not_allowed.
	ImagesAllow []string
	// ImagePrefixes are more such prefixes, each with the runtime and nested Docker an
	// image under it starts with, in place of the default's runtime and no Docker. The
	// longest entry of either list that covers a reference decides. An entry with no
	// Runtime starts its images as an entry of ImagesAllow does; Docker needs a
	// Runtime. A prefix that is in ImagesAllow or twice in ImagePrefixes is refused
	// before the run request, and so is a list without an Image.
	ImagePrefixes []ImagePrefix
	// RunsDir holds the run directories; empty means .qory/runs in the working
	// directory. It is one of Forager's files, so a walled run needs one outside the
	// mounts and the Dir of each of its sessions.
	RunsDir string
	// ForagerVersion is reported in the events.
	ForagerVersion string
	// QoryVersion is qory's version, dev.qory.run.started's qory_version; empty leaves
	// qory_version out.
	QoryVersion string
	// RunID is the run's id when a parent already made one; empty means a new one, or
	// behind a RemoteGateway the one its run key names. It is a UUID in the canonical
	// lower-case form, because it is the events' subject and names the run directory;
	// anything else is refused, and so is one that is not the run key's behind a
	// RemoteGateway.
	RunID string
	// Labels are the caller's names for the run, its key in a queue, a repository, an
	// issue: sent on the run request, so the gateway asks the server for the run's policy
	// by them, and reported in run.started, as the gateway's run answer has them, and
	// no other event. Forager reads nothing into them. At most MaxLabels; a key is 1 to
	// 64 of a-z, 0-9, underscore, dot and dash, a value at most 256 bytes. Behind a
	// RemoteGateway the run's labels are its starter's registration's: Labels are
	// neither sent nor reported.
	Labels map[string]string
	// About is what the run is about, as the caller passed it: the kind of run, a title,
	// the subjects it works on and details. It is sent on the run request and reported in
	// run.started and no other event, so a receiver shows the run by it; it never selects
	// a policy. Forager reads nothing into it. CheckAbout checks it against its bounds
	// before the gateway is contacted. Nil, or an About whose every member is empty, is
	// left out. An empty Kind, Title or Subjects counts as absent and is left out of the
	// event. Details is shown to every reader of the run, so it never contains a secret.
	// Behind a RemoteGateway what the run is about is its starter's registration's:
	// About is neither sent nor reported.
	About *About
	// Machine is the adapter that made the machine the run runs on, such as aws-ec2, or
	// [event.MachineNone] when no adapter made it. run.started reports it as machine. It
	// is 1 to 64 of a-z, 0-9 and -, and starts with a letter; [Open] refuses anything
	// else. Empty leaves machine out of run.started.
	Machine string
	// Setup is where the run's setup commands run, or would run if it had any:
	// [event.SetupOutside], in a container apart from the agent's, or
	// [event.SetupInside], in the agent's container. run.started reports it as setup.
	// [Open] refuses any other value. Empty leaves setup out of run.started, for a run
	// that has nowhere to run setup commands.
	Setup string
	// Report receives one line per thing the run reports to its user; nil means
	// os.Stderr, each line after "qory run: ".
	Report func(string)
	// HarnessHidden, when true, means the session masks the text of the files in each
	// session's SessionSpec.HarnessHome: qory sets it from harness_hidden in the run's
	// documents, true in a run whose harness belongs to an organisation other than the
	// run's. Each session reads the files as it starts, before its join step ends, and
	// masks what it reports with them until it ends: every dev.qory.run.log chunk of the
	// session, its setup steps' lines among them, and every event the descriptor maps
	// from an output or hook record, after the run's masker. Text that matches at least
	// mask.HarnessLines consecutive lines or mask.HarnessChars characters of a file is
	// replaced with [harness text: <path>], <path> the file's path relative to the home,
	// such as skills/implement/SKILL.md; see [mask.Harness]. The session reads regular
	// files alone. A run with a hidden harness fails at the join when its harness home
	// contains a link, and the error is a Report line as well. A file that contains a
	// zero byte is skipped, its text is not masked, and it is a Report line. The join
	// fails when the home, one of its directories or one of its files cannot be read,
	// when a file changes between the walk of the home and its read, when the home has
	// more than HarnessMaxFiles files, when a file has more than HarnessMaxFileSize
	// bytes, or when the files have more than HarnessMaxSize bytes in all; the error
	// starts with the fix and contains the file's path relative to the home. These are
	// not masked: the session.started command and args; the failure line of a join that
	// fails before the home is read; the lines of the run's setup outside a session; the
	// lines of the host's steps, which Step.Log writes with no session number; the copy
	// of the runtime's output to Stdout and Stderr; and the error of Join. A step
	// container's lines, Output and error are masked when its StepSpec.HarnessHome is
	// set. False, the default, masks no harness text, and a session with no HarnessHome
	// masks none either.
	HarnessHidden bool
	// Masker is the run's masker: it replaces the run's secrets with *** (mask.Secret),
	// as they are, percent-encoded and JSON-escaped, from the open to the close, before
	// the first event is written, in the host steps and in every session. Make it with
	// mask.New, add the secret values you know and the run does not with
	// mask.Masker.AddSecret, such as a run code, a run key and the query values of a
	// harness URL, and the variables you know, such as those of qory's --env and
	// wall.env, with mask.Masker.AddVariable, and wrap your writers with mask.NewWriter
	// on the same masker, so your output and the run's are masked with one set of values.
	// The run adds to it with AddVariable the server's variable values of 8
	// characters or more, apart from QORY_RUN_SYSTEM's and QORY_RUN_REPOSITORIES', which
	// are not secrets, the run answer's at the open and each reload's from that reload
	// on, the run answer's session secrets of 8 characters or more, whatever their
	// names, each also without the line breaks at its end when that leaves 8 characters or
	// more, and each forwarder's password, replaced with mask.ProxyPassword, before the
	// forwarder starts. Another variable with the same value still adds it. AddSecret
	// refuses a value of more than mask.MaxSecretSize bytes, and a new value once the
	// masker has mask.MaxSecrets different values: a server's value it refuses is a Report
	// line with its variable's name, and is not masked. AddSecret does not filter by
	// length: leave out a value that would replace ordinary text. The run's masker covers
	// the dev.qory.run.log chunks of the runtime's output, of the host steps and of the
	// setup steps, and so output.log; every event the descriptor maps from an output or
	// hook record; every string of dev.qory.session.started; each step's name; the
	// environment_ref of dev.qory.run.built; every string of dev.qory.run.started but
	// its labels, its host, wall and about's members among them; each Report line, once;
	// the copy of the runtime's output to SessionSpec.Stdout and SessionSpec.Stderr,
	// flushed when the runtime's process ends; and the text of the errors that [Open],
	// [Run.Join], [Run.Close], [Run.Setup], [Run.FetchImage], [Run.StartStep],
	// [Step.Log] and [Step.Exit] return, where errors.As gives a refusal's masked copy
	// with its code. run.started's labels stay as the gateway registered them: the
	// gateway refuses a run.started with other labels. The gateway receives the events as the record has them. A value
	// split across two writes of the runtime is replaced whole, and values that overlap
	// are replaced as one ***, however long the chain of them and however the writes
	// split it. These are not masked, and a value in them is sent or written as the
	// caller or the gateway passed it: the labels and about of the run request; the
	// members of policy_applied, such as the harness's hosts; run.built's image,
	// environment_image, base and commit; run.exited's reason; run.refused's names; the
	// errors the run's other methods return, apart from the engine proxy's password; a
	// value split across two calls of [Step.Log]; and the files the run writes for the
	// runtime to read, such as the setup script in the session's directory, which has
	// the setup commands as given. [Run.Close] leaves a masker you pass as it is: clear
	// it with mask.Masker.Clear once your writers are flushed. Nil makes the run make
	// one with mask.New, which masks the server's values, apart from QORY_RUN_SYSTEM's and
	// QORY_RUN_REPOSITORIES', and the forwarders' passwords, and which [Run.Close]
	// overwrites.
	Masker *mask.Masker
	// MaskShapes are the key shapes the deployment adds to the default ones,
	// mask.Shapes, for a run that makes its masker: with a nil Masker, the run makes
	// one with mask.NewWith and the list mask.Merge returns, so it replaces a match of
	// either with ***. [Open] refuses a shape that Merge refuses, such as one with a name
	// of a default shape, and MaskShapes beside a Masker: make that masker with
	// mask.NewWith. Empty adds none.
	MaskShapes []mask.Shape
	// QoryRoute, when not nil, serves the plain HTTP requests that a session's programs
	// send to http://host.qory.invalid/ (link.QoryHostURL), any method and any path,
	// while the launch of a session with a runtime runs: the runtime, and the setup
	// commands of SessionSpec.Setup, which run in the launch. Each such launch gets
	// QORY_HOST_URL (link.EnvQoryHost); a session with no runtime, such as a host
	// step's, and [Run.Setup] do not, and the route is closed to them, before the first
	// session, between sessions and after the last. The session's forwarder serves the
	// route in this process, walled or not, with a gateway on this machine or a separate
	// one: nothing of a request reaches the gateway, and the route sets no credential
	// and reaches nothing of the machine but the handler.
	//
	// Behind a wall, each session's launch gets a proxy URL with a password of that
	// session alone, which the wall writes into the proxy variables inside
	// (wall.Launch.ProxyPassword), and the wall's relay writes the address each
	// connection comes from (wall.Launch.ProxyPeer). The forwarder serves a request to
	// the route only with the password and from the address of the session's agent
	// container, which the enclosure reports (wall.AgentAddresser); Open fails for a
	// wall whose enclosure does not. Any other request, such as one from the setup
	// container, which shares the wall's relay, goes to the gateway, which denies it
	// with 403, also when it carries the session's password. A container of an earlier
	// session that a wall without Unwrap leaves running has that session's password,
	// and gets 503 session_not_running while a later session runs: it never reaches the
	// handler as the later session.
	//
	// The handler gets the method, the path, the query, Content-Type, the body, read
	// whole first, and Qory-Session (link.QorySessionHeader), the number of the session
	// that sent the request. The forwarder takes every other header off,
	// Proxy-Authorization among them. The request's context ends after 30 seconds, at
	// the session's end or at the run's close; a program that goes away does not end
	// it. The program gets the answer's status, 200 to 599 but 407, its Content-Type and
	// its body after the handler returns, with Connection: close; a HEAD's answer, a 204
	// and a 304 have no body, and a 1xx other than 101 that the handler writes first is
	// dropped.
	//
	// The forwarder answers itself, with a JSON body {"error":<code>,"message":<text>},
	// and does not call the handler, for a request not sent over HTTP/1.1 to
	// http://host.qory.invalid/ with one Host header of that host and its body with at
	// most one Content-Length and no Transfer-Encoding, or whose body does not arrive
	// whole within 30 seconds (400 bad_request); while the request's session does not
	// run, also when it ends while the body arrives (503 session_not_running); for a
	// request over 10 of the run in a second, or while 4 calls of the handler have not
	// returned, those that outlast their context among them (429 rate_limited); and for
	// a body over 1 MiB (413 payload_too_large). It answers 504 timeout when the handler
	// does not return within 30 seconds, 503 session_not_running when the session or
	// the run ends first, and 502 bad_answer for an answer over 1 MiB, a status outside
	// the range, or a handler that panics, which is a Report line too. Each request is
	// one dev.qory.run.egress with channel qory_host and rule wall:qory-host, but of the
	// refusals with 400, 429 and 503 at most one each a second is recorded. If this
	// process ends during a request, the program's connection closes with no answer.
	//
	// Behind a wall, with QoryRoute set, the run's forwarder reads one request per
	// connection, as it does once [Run.SetRunAPICheck] sets a check: plain-HTTP
	// keep-alive ends after each request, and the program opens a new connection for
	// the next one. A CONNECT tunnel does not change. Every request to the host that no
	// session's forwarder serves, a CONNECT to it, one through a [HostProxy], the stack
	// proxy or the engine proxy, and any request in a run with no QoryRoute, gets the
	// gateway's 403 with rule wall:qory-host.
	QoryRoute http.Handler
}

// EngineProxy is the proxy setting the machine's container engine reads when it
// starts, such as http-proxy and https-proxy in Docker's daemon.json set to
// http://qory:<password>@127.0.0.1:3129: the machine's start unit writes it, and
// writes the same values for qory to read. Forager writes Password into no event, no
// record and no error line. Its methods show the address alone, for an EngineProxy and
// a pointer to one alike, where fmt calls Format, log/slog LogValue and encoding/json
// MarshalJSON. fmt calls no method, and prints both fields, in three cases: %p of a
// value, %w, since an EngineProxy is not an error, and a value in a struct field that
// is not exported, which log/slog's text handler prints through fmt as well.
type EngineProxy struct {
	// Addr is the setting's address, a loopback host:port, such as 127.0.0.1:3129.
	Addr string
	// Password is the setting's password, which the engine sends in the
	// Proxy-Authorization of each request.
	Password string
}

// shownEngineProxy is what the methods of EngineProxy show: the address alone.
type shownEngineProxy struct {
	Addr string
}

// Format prints p as fmt prints a struct of its address alone, under every verb and
// flag that fmt passes to it, the password left out.
func (p EngineProxy) Format(f fmt.State, verb rune) {
	out := fmt.Sprintf(fmt.FormatString(f, verb), shownEngineProxy{Addr: p.Addr})
	if verb == 'v' && f.Flag('#') {
		out = strings.Replace(out, "session.shownEngineProxy", "session.EngineProxy", 1)
	}
	io.WriteString(f, out)
}

// String is p as %v prints it: its address alone.
func (p EngineProxy) String() string { return fmt.Sprintf("%v", p) }

// GoString is p as %#v prints it: its address alone.
func (p EngineProxy) GoString() string { return fmt.Sprintf("%#v", p) }

// LogValue is p as log/slog logs it: its address alone.
func (p EngineProxy) LogValue() slog.Value { return slog.GroupValue(slog.String("addr", p.Addr)) }

// MarshalJSON writes p's address alone, as {"Addr":"127.0.0.1:3129"}.
func (p EngineProxy) MarshalJSON() ([]byte, error) {
	return json.Marshal(shownEngineProxy{Addr: p.Addr})
}

// SetupCommand is one setup command: one setup step of the run, whose name is Name and
// whose lines are the command's output.
type SetupCommand struct {
	Name string   // the step's name: "install"
	Args []string // the program inside, then its arguments
}

// SessionSpec is what one session of an open run is given: the program to start and
// how, its variables, its places and its limits.
type SessionSpec struct {
	// Runtime is the program that is run: what is prepared before it starts, what its
	// records mean and how it is asked to leave. The catalog package resolves a name to
	// one. Nil means a bare runtime named after the Command: the session is recorded,
	// the runtime's session inside it is not. A session with no runtime has no default
	// model provider credential: the program gets no model key's variable, placeholder
	// or endpoint. Only a nil Runtime sets bare in dev.qory.session.started.
	Runtime runtimes.Runtime
	// RuntimeInstall is the folder the caller installed the runtime's program in, and
	// the version it installed. A session of a Runtime that is
	// [runtimes.InstallRequired] and reports true, such as Claude Code, requires it, and
	// a session with no Runtime leaves it nil: [Run.Join] returns an error for either
	// mistake. A session of
	// another Runtime, such as Codex, may leave it nil: the session starts Command as
	// the caller names it, from the Image behind a Wall, binds no folder and reports no
	// runtime_version. A RuntimeInstall that is set has every check of
	// [RuntimeInstall], for any Runtime. The program is a file inside
	// Dir: Command, or, behind a Wall, the argument after the first -- in Args when
	// Command is [wall.HelperPath], Forager's helper, which the caller starts the
	// program through; the words before that -- are the caller's and are not checked.
	// Behind a Wall the enclosure sees Dir read-only at
	// /qory/runtime/<runtime>, the Runtime's name, and the session writes Dir as that
	// path in Command, in each argument and in each variable value it prepares.
	// dev.qory.session.started reports Version as runtime_version.
	RuntimeInstall *RuntimeInstall
	// Command, Args and Dir are what to start; an empty Dir is the working directory.
	Command string
	Args    []string
	// Env is the environment the session inherits, NAME=value: a nil Env is the
	// process's, or nothing under a Wall, where only what the session lists goes in. It
	// is the lowest of the session's sources of variables: LaunchDefaults, Variables and
	// the server's variables win over it, apart from it, so the session distinguishes
	// them from what is merely inherited (contracts/forager/v1/README.md §Variables). The
	// access key's variables, QORY_ACCESS_KEY_SECRET, QORY_ACCESS_KEY_ID and
	// QORY_APIARY_PUBLIC_KEY, are left out of what the session gets from any of them.
	// Without a Wall the variables the machine's credentials are read from are left out
	// of it too, and a placeholder wins over a value of it. Under a Wall, Env reaches the
	// agent's container without the AGENT_ rule of Variables and the server's variables:
	// put no variable of the machine's environment in it for a walled run, as each one
	// reaches the agent.
	Env []string
	Dir string
	// LaunchFixed is the values the harness computes, NAME=value. They are fixed names
	// of the session: they win over every other source of a variable, the built-in deny
	// list, denied-variables.json, leaves one out, and the runtime's denies and
	// Variables.Deny do not. Forager's, the wall's and the runtime preparation's names
	// win over them.
	LaunchFixed []string
	// LaunchDefaults is the values the harness's author wrote as defaults, NAME=value.
	// They win over Env and lose to every other source.
	LaunchDefaults []string
	// Variables are the run's and the machine's variables, and how the session takes
	// the variables of the server's run configuration, which the gateway's run answer
	// contains.
	Variables Variables
	// HarnessHome is the harness's home on this machine, an absolute path; empty means
	// none. When set, the session sets QORY_HARNESS_HOME to its path as the agent's
	// process sees it, as one of Forager's variables, like QORY_RUN_ID: /workspace and
	// the rest of the path when the harness home lies in the workspace of a run whose
	// policy has its image by reference, and HarnessHome itself otherwise.
	HarnessHome string
	// InputsDir is the run's inputs directory on this machine, an absolute path; empty
	// means none. [Run.Join] refuses a relative path, and / in a run with a run key. The
	// session passes it to no process: in a run with a run key,
	// dev.qory.session.started has <inputs> in place of each occurrence of it in the
	// command and the arguments.
	InputsDir string
	// Harness are the harness sources the session's compose used, each with the commit
	// compose used, reported in dev.qory.session.started as harness; nil reports none.
	Harness []HarnessSource
	// ModelProviderCredentialName is the name of the model key the session starts with,
	// one of the model keys the gateway holds for the run; empty means the run's
	// default model provider credential. The join request contains it. A session with
	// no Runtime starts with no model key: Join, AgentEnv, SetupEnv and Inside refuse
	// ModelProviderCredentialName beside a nil Runtime before any request.
	ModelProviderCredentialName string
	// OnVariables, when not nil, is called once the session's variables are resolved,
	// before the wall and the agent start, with each name, its source and the values
	// that lost, as dev.qory.run.policy_applied records them: qory prints a line for an
	// --env value that lost. A session refused before then does not call it.
	OnVariables func(Applied)
	// Interactive says the caller has a terminal: the session runs on a pseudo-terminal
	// attached to Stdin and Stdout, unless Args contains an argument the Runtime lists as
	// headless, -p for Claude Code, in which case it runs on pipes as if the caller had
	// said so. Otherwise it runs on pipes with Stdin as its input and its output copied
	// to Stdout and Stderr. A nil stream is the process's. The run's masker
	// (OpenSpec.Masker) replaces the run's secrets in the copy of the runtime's output to
	// Stdout and Stderr, and the session writes its setup lines masked: pass writers
	// that do not mask again, since a second pass may replace text inside a
	// placeholder, such as a server's value password inside qory-proxy-password.
	Interactive bool
	Stdin       io.Reader
	Stdout      io.Writer
	Stderr      io.Writer
	// Setup is the session's setup commands, which the session runs inside the wall
	// before the runtime, one after another, each as one setup step of the run: after the
	// runtime's preparation, as the runtime's user, in Dir, with the runtime's
	// environment, through the run's proxy and with its placeholders, so a command
	// reaches what the policy allows with the credentials the policy selects. The session
	// starts the runtime through a script it writes into the session's directory,
	// PreparationScript, with /bin/sh, so an image for such a run contains /bin/sh. The
	// script runs each command through SetupRunner with no input, and starts the runtime
	// once every command exits 0. A command that exits otherwise ends the session with
	// its exit status, and neither a later command nor the runtime starts. A stop during
	// a command asks it to leave with SIGTERM, whatever the stop signal, and the runtime
	// never starts. Each step has the command's Name as its name and its output as its
	// lines, which the runner sends on QORY_RUN_SOCKET as records of the setup source;
	// the session writes each line, masked, to Stdout or Stderr too, as it writes the
	// runtime's output.
	// dev.qory.session.started contains the names as setup_commands, and the script as
	// its command and args. Empty means none. Setup needs the run's Wall and SetupRunner,
	// and each command a name and a program.
	Setup []SetupCommand
	// SetupRunner is the command, a path inside the enclosure and its arguments, that
	// runs one setup command and reports it on QORY_RUN_SOCKET: a binary that calls
	// [RunSetupCommand], such as {wall.HelperPath, "run", "setup-command"}. The script
	// starts it as SetupRunner, then the command's number from 1, then --, then the
	// command's Args. Setup needs it; without Setup it is not used.
	SetupRunner []string
	// Mounts are what the enclosure shows of this machine, each at its path, or at its
	// Target: the checkout around Dir, a composed home outside it. A mount, or Dir,
	// inside another one of the same mode, by their paths on this machine, is reached
	// through the outer one, which alone is bound; one of the other mode is a refused
	// join, mount_mode_conflict. A mount with a Target, absolute, clean, apart from
	// /qory and with no comma, double quote or newline, is bound by itself, and its path
	// on this machine overlaps no other place's: mount_mode_conflict for the other mode,
	// else mount_target_conflict. Inside, a read-only place may lie inside a writable
	// one, such as a read-only file at /var/lib/agent-home/hooks.json in a writable
	// directory at /var/lib/agent-home; a writable one inside a read-only one is
	// mount_mode_conflict, and two at one place, or a Target that overlaps Dir or the
	// session's directory, mount_target_conflict. One whose path goes through a
	// link inside a writable one, and that does not resolve into it, is a refused join,
	// whatever its mode, mount_through_link. Dir is writable, or read-only with
	// WorkspaceReadOnly, and is bound at its path when no mount contains it. The session adds the session's directory in the run
	// directory, sessions/<n>/, read-only. A walled
	// session refuses a bind that lies inside, or is reached through, a writable bind of
	// another walled run of this user's still going, apart from the same root, a writable
	// one that contains one of that run's binds or the way to one, and one that is,
	// contains or lies inside that run's run directory: mount_shared_with_run. Without a
	// Wall they mean nothing.
	Mounts []wall.Mount
	// WorkspaceReadOnly says the enclosure binds Dir read-only for this session, so a
	// write into the workspace inside fails with "Read-only file system". With Docker
	// this is unverified: the enclosure's root, which the agent reaches through
	// the inner Docker daemon, may remount the workspace writable (contract §The wall,
	// Nested Docker). Dir keeps the checks of a writable place, and stays among the
	// places a file the Runtime reads is checked against (Written), since the host steps
	// still write it, and a setup command may have written it: [Run.Setup] binds it
	// writable until [Run.RemoveSetup] removes the setup container. A writable mount
	// that contains Dir is a refused join, mount_mode_conflict; a read-only one is the
	// one bind. Join, AgentEnv, SetupEnv and Inside return an error before the join request, and
	// write nothing, for WorkspaceReadOnly in a run with no Wall and beside Setup, which
	// runs in the agent's container. In a run that had a build join (Build), a Dir or
	// one of Mounts, of either mode, that is, contains or lies inside the build join's
	// Dir or one of its writable Mounts is a refused join, workspace_shared_with_build:
	// the build session could write there.
	WorkspaceReadOnly bool
	// SetupName names a further setup ([SetupSpec.Name]) that runs, all of whose commands
	// exited 0: the agent's container is on that setup's network alone and reaches it by
	// the names qory-setup and SetupName, and not the first setup. Dir is that setup's
	// folder, and no other place the join binds, of either mode, is, contains or lies
	// inside a place that a join, setup or step of the run bound writable, or another
	// further setup's folder. Empty is the run's network and its first setup; such a join
	// binds no further setup's folder.
	SetupName string
	// Build makes the join the run's build join: the session that builds the run's
	// image, such as qory's prebuild, before [Run.SwitchImage] switches the run to that
	// image. A run with a Wall takes one, before any other join, in the image it opened
	// with, and then no other join, step, setup or fetch until the switch; a run with no
	// Wall takes none, since it cannot switch. Its
	// join request has build and no model key, and the gateway gives it no session
	// number: the next join is session 1. It writes one step, of kind build_join, from
	// before its join request until its launch exits, with the launch's output as the
	// step's log and the launch's exit status as the step's exit_code, and no join, image
	// or wall step and no session event. Its directory is sessions/build/. Leave Runtime,
	// Setup and After empty: Join refuses each, since the build session has no runtime
	// and its one step holds no other step. It gets QORY_RUN_ID, and no QORY_SESSION,
	// QORY_RUN_API or QORY_HOST_URL.
	//
	// It gets none of the run's variables: none of the server's, Variables.Run,
	// Variables.Machine or LaunchDefaults, by any name, an AGENT_ name and the server's
	// QORY_RUN_SYSTEM and QORY_RUN_REPOSITORIES among them. OnVariables records each as
	// lost, [WhyBuild]. LaunchFixed and Env reach it as they reach any session, so pass
	// there only what the build needs; the names Forager, the wall and nested Docker set,
	// such as the proxy variables, NO_PROXY, the CA variables and DOCKER_CONFIG, reach it
	// too. The refusals of the variables, such as variable_reserved, apply as for any
	// join.
	//
	// It gets no proxy password: its proxy variables inside are http://qory-proxy:3128
	// with no user name or password, so no process of its container can read a password
	// and write it into the image. It reaches the hosts the policy allows as any session
	// does. Its requests to host.qory.invalid go to the gateway's proxy, which denies
	// them, and its requests to the run API get the forwarder's 403
	// link.RunAPINoSession: no session sent them.
	Build bool
	// Docker starts a Docker daemon in the agent's container for this session alone,
	// which the agent reaches as its user: dev.qory.session.started then has docker
	// true. It needs a run whose image has Docker ([Image.Docker], or an
	// [ImagePrefix] with Docker); otherwise Join refuses it, image_without_docker, before
	// the join request, and writes nothing. Without it the agent runs as the wall's
	// user, with no capability, no daemon and no socket. A
	// build join that runs Docker sets it too.
	Docker bool
	// ForagerFiles are the absolute paths of the caller's files that are Forager's,
	// such as the directory of qory's forager.yaml with the access key secret. A walled
	// session refuses a mount, or a workspace, that is, contains or lies inside one of
	// them, one of the gateway's files, or one of the paths Forager knows, RunsDir among
	// them, mount_contains_forager_files: see [Overlap].
	ForagerFiles []string
	// Written are the places of this machine, directories, that the caller records as
	// writable by a walled run: the workspaces and the writable mounts of the walled runs
	// it starts. A file the Runtime reads from this machine as the session starts, the
	// settings Claude Code is passed say, is refused when its path is or lies inside one
	// of them, as given or through links, or is reached through one; so is one in a
	// writable bind of another walled run in the registry and, behind a Wall, one in Dir,
	// read-only or not, in a writable bind of this session's or in the folder of the
	// run's setup container. Behind a Wall, a mount or Dir whose
	// path goes through a link inside one of them and does not resolve into it is a
	// refused join, mount_through_link. A relative path is taken from the working
	// directory.
	Written []string
	// Declared is the egress the harness declared, nil when nothing was. It is reported in the
	// session's dev.qory.run.policy_applied as harness_hosts, a host that contains qak_, qrk_,
	// qecr_, qecn_, qecp_, qecg_, qeci_, qecd_ or qecm_ in any case as
	// accesskey.ShownValue's phrase, and decides nothing: the policy alone decides.
	Declared []string
	// Forwarder is the command the Runtime installs as the program's hook: it reads the
	// hook's input and forwards it to the socket. Empty means no hooks are installed.
	Forwarder []string
	// Exec is the command, a path inside the enclosure, that makes the caller's binary
	// run [Exec] there: {wall.HelperPath, "exec"} for a binary that runs it in its exec
	// mode. Behind a wall the session starts every launch through it, in front of
	// everything else the launch starts, after the wall's programs, with the names the
	// session has that nothing sets and wins with, the runtime's declared, reserved and
	// denied names, its model overrides and the node's denied ones, so the runtime sees
	// them unset, never as the image's values or empty. It waits for the launch and
	// sends the enclosure's peak memory and CPU time to the session, which puts them on
	// dev.qory.session.exited. dev.qory.session.started reports the launch without it.
	// The run's Wall needs one.
	Exec []string
	// After is a command, its program and arguments, that runs in a new container of the
	// wall once the runtime exits, such as a commit of what the agent left in the
	// workspace. The session removes the agent's container first, which ends every
	// process in it, with nested Docker the inner containers too, and then starts After's
	// container: the run's image under the run's container runtime, where After runs as
	// the wall's user with no capability, and no nested Docker, on the wall's network with the run's proxy,
	// with the mount that holds Dir and a socket in a directory that no other container
	// binds, and none of the run's variables, and no installed runtime folder, so a path into
	// it in After stays as written. Its proxy URL has no password, so it has
	// no route to the caller: a request to the route gets 403 from the gateway's proxy,
	// and one with the agent's password 503, since that session ended. The session does
	// not narrow the run's proxy for After: it applies the credentials the run's
	// configuration holds, and the push guard as it is. Exec starts After there, with the option
	// --after-only. After runs in Dir, with no input, in a new process group, with the
	// container's environment but GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE, GIT_EXEC_PATH,
	// GIT_CONFIG*, GIT_SSH*, GIT_ASKPASS, BASH_ENV, ENV, LD_PRELOAD, LD_LIBRARY_PATH,
	// XDG_* and QORY_RUN_SOCKET, with HOME a new, empty directory that nothing writes
	// to, and with variables that keep git from reading the system's and the user's
	// configuration, from running a hook, an fsmonitor, a credential helper or a signing
	// program, and from reaching a remote other than over HTTPS. Programs that git starts
	// from the workspace's .git/config still run as After's user: a filter, textconv or
	// merge driver, and on git 2.54.0, which has no setting that turns off every
	// hook.<name>.command, such a hook. The caller's check of .git/config must fail on such keys. PATH
	// keeps the image's absolute directories that, with every link followed, lie outside
	// the mount that holds Dir, the one place of the new container the agent could have
	// changed. So a write into that mount, also while After runs, cannot change which
	// program After's command finds in PATH. After does not run a program in that mount,
	// and exits with status 126. It is the session's after step, of kind
	// event.StepAfter and name after: its lines are the command's output, and its exit
	// status the command's. Its records reach the session over the one connection that
	// Exec opens before After starts, and the session reads that connection alone: a
	// process After starts cannot write the step. At AfterTimeout Exec sends SIGTERM to
	// the command's process group and SIGKILL 5 s later: the step ends cancelled with
	// reason timeout. When the kernel kills a process of the container for lack of
	// memory while After runs, the step ends failed with reason out_of_memory. When the
	// agent's container cannot be removed, or After's cannot start, the step ends failed
	// with -1 and the reason as its line. A removal that the context's end cuts is tried
	// again as the session ends. The step ends before the session's
	// dev.qory.session.exited, whose state and exit status stay the runtime's;
	// Result.After is the step's outcome. A runtime stopped at the Timeout or the
	// Inactivity, a pause and a runtime stopped by the context's end all get After. The
	// step, the agent's container's removal and After's start included, is cut off at
	// AfterTimeout, 5 s from SIGTERM to SIGKILL, 1 s for After's last output and 1
	// minute for the removal and the start; after the context's end it gets StopGrace
	// from that moment, and its step then ends cancelled with -1. A run closed from
	// outside before After starts gets none, and one closed while After runs ends the
	// step cancelled with -1. After runs
	// after every other exit, 125 included: when the launch failed before any container
	// existed, such as a docker run that exited 125 with no container, After still starts
	// on the unchanged workspace, and when its container cannot start for the same cause,
	// the after step ends failed with -1 after the launch's error line. The
	// session first removes the setup container, when the run has one, as Run.RemoveSetup
	// does, with its wall step before the after step, since it shares the workspace and
	// the network with After's container; when that fails, After does not run and its step
	// ends failed with -1. Empty
	// means none. After needs the run's Wall, an enclosure that is a wall.AfterWrapper
	// with an Unwrap, Exec and an AfterTimeout above zero, and its words no NUL.
	After []string
	// AfterTimeout is how long After may run: above zero with After, unused without.
	AfterTimeout time.Duration
	// AfterResultExit is an exit status of After that ends its step succeeded, with that
	// status as its exit code: 1 to 255 but 125, 126 and 127, and only with After. Zero
	// means none.
	AfterResultExit int
	// Timeout is how long the runtime may run, the session's setup commands included; zero
	// means no limit. At the limit the runtime is stopped the way the context ending
	// stops it, and dev.qory.session.exited contains the reason. qory passes the time
	// left of the run's limit.
	Timeout time.Duration
	// Inactivity is how long the runtime may run with no progress, from its start; zero
	// means no limit. Progress is any of these: a transcript of the session grows, the
	// main one or a subagent's, measured every second; the runtime writes output, any
	// bytes of it, or a setup command a line; a record other than the measure reaches
	// the run socket, such as a hook's. At the limit the runtime is stopped as at the Timeout,
	// and Result.Inactive is true. dev.qory.session.exited has no reason for it: the
	// runtime's exit decides, failed for a runtime the stop killed. A Timeout that falls
	// first wins.
	Inactivity time.Duration
	// StopSignal is the signal that asks the runtime to leave when the session stops it,
	// at the Timeout, the Inactivity or the context's end: one CheckStopSignal passes. A
	// runtime may close a session on one signal and drop it on another, and which is the
	// runtime's to say, not the session's. Empty means the Runtime's, and DefaultStopSignal when it
	// names none.
	StopSignal string
	// StopGrace is how long the runtime gets between the stop signal and SIGKILL: the
	// time a session needs to close what it has open. Zero means the Runtime's, and
	// DefaultStopGrace when it names none.
	StopGrace time.Duration
	// Limits are the resources the enclosure gives the runtime. Without a Wall they mean
	// nothing.
	Limits wall.Limits
	// SocketGrace is how long the run socket keeps accepting after the runtime exits,
	// so a hook on its last event is still read; zero or less means 200 ms. For tests:
	// production leaves it zero.
	SocketGrace time.Duration
	// transcriptPoll is how often the session reads the runtime's transcript; zero
	// means [transcriptPoll]. A test sets it.
	transcriptPoll time.Duration
	// idleClock is the clock of the Inactivity limit; nil means time.Now. A test sets
	// it.
	idleClock func() time.Time
}

// RuntimeInstall is a runtime's program as the caller installed it on this machine.
// [Run.Join] returns an error, before the join request, for a Dir that is not
// absolute and clean, missing, not a folder, or a folder others cannot read and
// enter, and behind a Wall for one that is, contains or lies inside /qory; for a
// program, as [SessionSpec.RuntimeInstall] says which, whose path is not clean, that
// is not inside Dir, that is reached through a symbolic link below Dir, that is not a
// regular file others can read and execute, or that has a second hard link; for Dir,
// a folder on the way to the program or the program when its group or others may
// write it, or its owner is neither root nor the user of this process; and for an
// empty Version, one over 64 bytes, or one that does not start with a letter or a
// digit or has a character outside [0-9A-Za-z.+-]. Dir may itself be a symbolic link:
// the session uses the folder it leads to. The folders above Dir are not checked:
// the caller installs Dir under folders only root or this process's user can write,
// and keeps the folder unchanged until the run ends.
type RuntimeInstall struct {
	// Dir is the folder, an absolute path of this machine: /opt/runtimes/claude/2.1.320.
	Dir string
	// Version is the runtime's version as its publisher numbers it: 2.1.320.
	Version string
}

// HarnessSource is one harness source a session's compose used: Source as it is
// configured, such as https://git.example/example-org/harness#main, and Commit, the
// full commit id compose used, 40 or 64 hexadecimal characters in lower case.
type HarnessSource struct {
	Source string
	Commit string
}

// commitShape is a full commit id: SHA-1's 40 or SHA-256's 64 hexadecimal characters,
// in lower case.
var commitShape = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// checkHarness refuses a harness source the event's schema would: an empty source, or
// a commit that is not a full commit id.
func checkHarness(sources []HarnessSource) error {
	for i, h := range sources {
		switch {
		case h.Source == "":
			return fmt.Errorf("the harness source %d is empty", i+1)
		case !commitShape.MatchString(h.Commit):
			return fmt.Errorf("set the commit of the harness source %d to a full commit id, 40 or 64 hexadecimal characters in lower case", i+1)
		}
	}
	return nil
}

// machineShape is the form of run.started's machine.
var machineShape = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)

// checkMachine refuses a Machine and a Setup that run.started's schema refuses. An
// empty one is absent and passes.
func checkMachine(spec OpenSpec) error {
	if spec.Machine != "" && !machineShape.MatchString(spec.Machine) {
		return fmt.Errorf("set OpenSpec.Machine to none or to 1 to 64 of a-z, 0-9 and -, the first a letter: %s", accesskey.ShownValue(spec.Machine, true))
	}
	switch spec.Setup {
	case "", event.SetupOutside, event.SetupInside:
		return nil
	}
	return fmt.Errorf("set OpenSpec.Setup to outside or inside, or leave it empty: %s", accesskey.ShownValue(spec.Setup, true))
}

// Outcome is how the caller says the run ended, which [Run.Close] writes in
// dev.qory.run.exited: State, succeeded, failed, cancelled or paused; Reason, empty
// for none, timeout or interrupted with cancelled, timeout with ExitCode 124,
// model_key_limit or model_key_switch with paused, the two reasons paused takes, after
// a join whose last session ended paused with that reason, image_missing,
// image_user_root, image_access_denied, image_rate_limited or
// image_registry_unreachable, failed with -1 for a run no session joined, after
// [Run.FetchImage] returned that refusal, workflow_not_in_harness, failed with -1 for a run no session
// joined whose workflow is not in the harness, read_needs_wall,
// read_needs_setup_outside and read_needs_setup_removed, failed with -1 for a read run
// (the contract's §The events, How a run ends) no session joined that has no wall,
// whose setup is set to run inside the agent's container, or whose setup container
// could not be removed, write_needs_wall, failed with
// -1 for a run no session joined whose access is not read and that has no wall, or a
// code of the caller's, which is none of Forager's reserved codes; and
// ExitCode, the run's exit code: the last session's, 124 at the run's time limit, -1
// when no session ran. A failed run with no reason that no session joined is closed as
// failed with no_session and -1. The gateway accepts a code of the caller's only with
// State failed, before or after a join, and ends any other close with such a code as
// failed with batch_refused.
type Outcome struct {
	State    string
	Reason   string
	ExitCode int
}

// Fault is the harness module that wrote the fault on which qory closes a run, which
// [Run.CloseWithFault] writes as dev.qory.run.exited's fault: Module, the module's
// name, 1 to 64 characters, such as core; and From, where the module comes from, qory
// for the Qory harness or workspace for a module the checkout or the workspace adds.
type Fault struct {
	Module string
	From   string
}

// checkFault refuses a fault the close cannot write: a Module of no character or of
// more than 64, or a From other than qory and workspace.
func checkFault(f Fault) error {
	switch n := utf8.RuneCountInString(f.Module); {
	case n == 0 || n > 64:
		return fmt.Errorf("the fault's module %q is not 1 to 64 characters", f.Module)
	case f.From != "qory" && f.From != "workspace":
		return fmt.Errorf("the fault's from %q is neither qory nor workspace", f.From)
	}
	return nil
}

// checkOutcome refuses an outcome the close cannot write: a state outside the four, an
// exit code under -1, a reason outside the pattern or one of Forager's reserved codes
// other than timeout, interrupted, no_session, model_key_limit, model_key_switch and
// model_key_unauthorized, those six with another state or exit code than they take,
// paused with any reason other than model_key_limit and model_key_switch; one of the
// three model key reasons in a run with no join or after a last session that ended
// with another reason, lastReason; and image_missing, image_user_root, image_access_denied,
// image_rate_limited, image_registry_unreachable, workflow_not_in_harness, read_needs_wall, read_needs_setup_outside,
// read_needs_setup_removed and write_needs_wall other than
// failed with -1 for a run no session joined, the one outcome with each of them that the
// gateway accepts.
// joined is true when a join of the run was numbered, or may have been.
func checkOutcome(o Outcome, joined bool, lastReason string) error {
	switch {
	case !event.IsState(o.State):
		return fmt.Errorf("the outcome's state %q is none of succeeded, failed, cancelled and paused", o.State)
	case o.ExitCode < -1:
		return fmt.Errorf("the outcome's exit code %d is under -1", o.ExitCode)
	case o.State == event.StatePaused && o.Reason != event.ReasonModelKeyLimit && o.Reason != event.ReasonModelKeySwitch:
		return errors.New("close a paused run with the reason model_key_limit or model_key_switch: the close writes paused with no other reason")
	case o.Reason == refusal.ImageMissing, o.Reason == refusal.ImageUserRoot, o.Reason == refusal.ImageAccessDenied,
		o.Reason == refusal.ImageRateLimited, o.Reason == refusal.ImageRegistryUnreachable, o.Reason == event.ReasonWorkflowNotInHarness,
		o.Reason == event.ReasonReadNeedsWall, o.Reason == event.ReasonReadNeedsSetupOutside,
		o.Reason == event.ReasonReadNeedsSetupRemoved, o.Reason == event.ReasonWriteNeedsWall:
		if o.State != event.StateFailed || o.ExitCode != -1 || joined {
			return fmt.Errorf("an outcome with the reason %s is failed with the exit code -1, of a run no session joined", o.Reason)
		}
	case o.Reason == "", event.StarterReason(o.Reason):
		return nil
	case o.Reason == event.ReasonTimeout:
		if o.State != event.StateCancelled || o.ExitCode != 124 {
			return errors.New("an outcome with the reason timeout is cancelled with the exit code 124")
		}
	case o.Reason == event.ReasonInterrupted:
		if o.State != event.StateCancelled {
			return errors.New("an outcome with the reason interrupted is cancelled")
		}
	case stopReasons[o.Reason] != "":
		if o.State != stopReasons[o.Reason] || !joined || lastReason != o.Reason {
			return fmt.Errorf("close with %s only as %s, after a last session that ended with %s", o.Reason, stopReasons[o.Reason], o.Reason)
		}
	case o.Reason == event.ReasonNoSession:
		if o.State != event.StateFailed || o.ExitCode != -1 || joined {
			return errors.New("an outcome with the reason no_session is failed with the exit code -1, of a run no session joined")
		}
	default:
		return fmt.Errorf("the outcome's reason %s is not a code of the caller's: a lower-case letter, then up to 63 lower-case letters, digits and _, and none of Forager's reserved codes", accesskey.ShownValue(o.Reason, true))
	}
	return nil
}

// Result is what a session came to: what the session knows of it. What reached the
// server is the gateway's to say.
type Result struct {
	RunID string
	// Dir is the run directory, with the session's record, session.jsonl and
	// output.log; on one machine the gateway writes the run's stream, events.jsonl,
	// beside them.
	Dir string
	// SessionDir is the session's directory in Dir, sessions/<n>/ with n the session's
	// number, or sessions/build/ for the build join: its output.log, its preparation.sh
	// and the files its runtime writes.
	SessionDir string
	// Session is the session's number in the run, from 1, as the gateway's join answer
	// gave it; 0 for the build join, which has no number.
	Session int
	// ExitCode is the runtime's, or -1 when a signal killed it, whatever State says.
	ExitCode int
	// Signal names the signal that killed the runtime, if one did.
	Signal string
	// State and Reason are the state and the reason of the session's
	// dev.qory.session.exited: succeeded, failed, cancelled or paused, and the reason, empty
	// when there is none. When the runtime exits by itself, its exit decides, succeeded
	// on 0 and failed otherwise, with no reason. At the spec's Timeout, TimedOut, they
	// are cancelled and timeout. At the spec's Inactivity, Inactive, the runtime's exit
	// decides, with no reason. When the session was stopped from where it was started,
	// Cancelled, they are cancelled and interrupted. After the gateway's answer to a
	// batch had stop, up to the answer to the batch the session posts once the runtime
	// exited, they are paused and the stop's reason, model_key_limit or
	// model_key_switch, or failed and model_key_unauthorized: the caller closes the run
	// with that state and reason after its host work. In these three,
	// ExitCode and Signal are the runtime's, whatever they are. When the gateway closed the run, RunClosed, they are
	// the state and the reason its 410 says, but batch_refused after a refused batch,
	// and failed with ClosedReason for an end that has no state, run_closed among them.
	State  string
	Reason string
	// TimedOut says the runtime was stopped at the spec's Timeout: the session's stop
	// signal reached it at the limit before its exit was observed. A runtime that exited
	// by itself before that signal is decided by its exit, and TimedOut is false.
	TimedOut bool
	// Inactive is true when the session stopped the runtime at the spec's Inactivity:
	// its stop signal reached the runtime after no progress for that long, before the
	// runtime's exit was observed. A runtime that exited by itself before that signal is
	// decided by its exit, and Inactive is false. TimedOut and Cancelled are false with
	// Inactive.
	Inactive bool
	// Cancelled says the join's context had ended when the session observed the
	// runtime's exit, whatever the exit status or the signal, and whoever stopped the
	// runtime: the session at the context's end, or the runtime itself, at a Ctrl-C
	// that reached both. In a race it is whichever the session saw first: a context
	// that had ended when the exit was observed makes it true. A context that ends
	// later leaves it false, as do the time limit, which is TimedOut, the inactivity
	// limit, which is Inactive, a run the gateway closed before the context ended, which
	// is RunClosed, and a signal from elsewhere while the context lasts: Cancelled is
	// never true with TimedOut, Inactive or RunClosed.
	// When it is true, dev.qory.session.exited is cancelled with interrupted.
	Cancelled bool
	// RunClosed says the gateway closed the run, a 410 on the gateway's link, or the
	// gateway's 400 to a batch, which ends the run there: the runtime was stopped as at
	// its time limit, and the session's record has the session's
	// dev.qory.session.exited with State and Reason. A server's 410 never closes a run:
	// the gateway only stops sending it events.
	RunClosed bool
	// ClosedReason is the code the run was closed with when RunClosed, the 410's code
	// as the gateway answered it: run_closed, stopped when the run's starter ended it,
	// session_lost when it heard nothing from the session for three heartbeat
	// intervals, and batch_refused when it refused a batch from the run's session.
	ClosedReason string
	// Duration is how long the session ran: duration_ms of its dev.qory.session.exited,
	// to the nanosecond. It counts from dev.qory.session.started, so the wall's start
	// and the setup commands are in it, and ends once the runtime exited and After, when
	// the spec has one, ended.
	Duration time.Duration
	// After is the outcome of the session's after step, SessionSpec.After's: nil when
	// the spec has no After, and when the run was closed from outside before After
	// started; a run closed while After runs has it cancelled with ExitCode -1. Join
	// returns an error and no Result, and runs no After, when the wall's Wrap fails (with
	// the Docker wall, a missing image fails there), when the launch does not start
	// (ErrNotStarted), and when the wait for the launch returns an error that is no exit
	// status: the runtime exited 0 and a write of its output failed (Stdout, Stderr or the
	// run's log), or Wait failed; the runtime may have changed the workspace then. A
	// launch that failed before any container existed, such as a docker run that exited
	// 125, still gets After, on the unchanged workspace; if After's container cannot start
	// for the same cause, After is failed with ExitCode -1.
	// A caller that sets After treats nil as an After that did not run.
	After *AfterResult
}

// AfterResult is the outcome of an after step: a session's or [Run.RunAfter]'s.
type AfterResult struct {
	// Step is the step's number in the run.
	Step int
	// State is the state of the step's dev.qory.run.step_exited: succeeded when the
	// command exited 0 or SessionSpec.AfterResultExit, or AfterSpec.ResultExit, cancelled
	// at AfterTimeout, or AfterSpec.Timeout, or at a stop from outside, and failed otherwise.
	State string
	// ExitCode is the command's exit status, 128 and the signal's number for a command a
	// signal ended, 127 for a program Exec did not find, 126 for one it could not start
	// or that does not run, 125 when Exec could not make After's HOME, and -1 when the step ended
	// with no status: the agent's container could not be removed, After's container did
	// not start, no record of After's exit arrived, or the step was cut off.
	ExitCode int
	// Reason is event.ReasonTimeout at AfterTimeout, event.ReasonOutOfMemory for a
	// container short of memory, and empty otherwise.
	Reason string
}

// Closed is what the close of a run came to.
type Closed struct {
	RunID string
	// Dir is the run directory.
	Dir string
	// State, Reason and ExitCode are those of the run's dev.qory.run.exited: the caller's
	// outcome, failed with no_session and -1 for a failed run with no reason that no
	// session joined, or, when RunClosed, the state and the reason the gateway's 410 says,
	// with the exit code of the last session, -1 when a session was open at the 410.
	State    string
	Reason   string
	ExitCode int
	// Undelivered is how many of the run's events the gateway did not accept.
	Undelivered int
	// RunClosed says the gateway closed the run before the close: the session's record
	// has the run's dev.qory.run.exited, which no batch carries.
	RunClosed bool
	// ClosedReason is the 410's code when RunClosed, as [Result.ClosedReason] is.
	ClosedReason string
	// WallKept is true when removing a container of the run's wall failed at some point
	// of the run: a session's Unwrap or UnwrapAfter, RemoveSetup, or the close. A process may have kept
	// writing the run's binds after its session ended, so do not trust what is in them.
	// WallKept stays true when a later removal succeeded. A close whose every failure
	// matches [wall.ErrNoContainerKept], such as the Docker wall's on a network or the
	// wall's private directory, leaves it false: nothing that runs stays. The close
	// still reports that failure. Any other error of the close sets it.
	WallKept bool
}

// runSpec is a session's spec with the open's spec of its run, as the checks and the
// resolution of a session read them.
type runSpec struct {
	OpenSpec
	SessionSpec
	// install is SessionSpec.RuntimeInstall as Join checked it; nil for a session
	// with no runtime.
	install *installed
	// stepBinds is true for the places of a step container, [Run.RunStep]: a place below
	// the workspace is bound over the workspace's bind ([checkMounts]).
	stepBinds bool
}

// openDefaults fills what the open's spec left empty.
func openDefaults(o OpenSpec) OpenSpec {
	if o.RunsDir == "" {
		wd, _ := os.Getwd()
		o.RunsDir = filepath.Join(wd, ".qory", "runs")
	}
	if o.Report == nil {
		o.Report = func(line string) { fmt.Fprintln(os.Stderr, "qory run:", line) }
	}
	if o.ForagerVersion == "" {
		o.ForagerVersion = "dev"
	}
	return o
}

// sessionDefaults fills what a session's spec left empty, for a run with a wall or
// without one.
func sessionDefaults(s SessionSpec, walled bool) SessionSpec {
	if s.Dir == "" {
		s.Dir, _ = os.Getwd()
	}
	if s.Env == nil && !walled {
		s.Env = os.Environ()
	}
	if s.Stdin == nil {
		s.Stdin = os.Stdin
	}
	if s.Stdout == nil {
		s.Stdout = os.Stdout
	}
	if s.Stderr == nil {
		s.Stderr = os.Stderr
	}
	return s
}
