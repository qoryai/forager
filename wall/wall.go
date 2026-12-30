// Package wall builds the enclosure an agent runs in: a place with no route out except
// to the gateway.
//
// The session and the gateway stay outside, with the proxy, the policy decision and the
// record; a [Wall] owns only what makes a connection around the proxy fail rather
// than succeed unseen. An adapter wraps the launch and nothing else: the session
// prepares the [Enclosure] as the run opens and reads from it where the gateway must
// listen, starts each session's wrapped command on the pseudo-terminal or the pipes it
// already has, and closes the enclosure as the run closes.
//
// What every wall guarantees is one list, contracts/forager/v1/README.md §The wall, the
// same for every adapter, and the conformance suite in package e2e checks it from
// inside the enclosure. An adapter ships when the suite passes for it. [Docker] is the
// first.
package wall

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
)

// Wall is one way of building an enclosure: one implementation per container
// interface.
type Wall interface {
	// Name names the adapter in the run's record: docker.
	Name() string
	// Prepare builds what must exist before the proxy listens. The caller closes the
	// enclosure it returns, whatever happens after.
	Prepare(ctx context.Context, req Request) (Enclosure, error)
}

// Setter is a wall that sets variables in the enclosure's environment itself, beside
// the launch's: a server's variable of such a name is left out of the run.
type Setter interface {
	// Sets lists the names of the variables the wall sets.
	Sets() []string
}

// AuthoritySetter is a [Setter] some of whose names it sets only for a run with an
// authority, [Launch.CA]: a run without one gets none of them from the wall.
type AuthoritySetter interface {
	// SetsWithAuthority lists the names of [Setter.Sets] that the wall sets only for a
	// run with an authority.
	SetsWithAuthority() []string
}

// Filer is a wall with files of its own on this machine: the programs it starts outside
// the enclosure and what configures them. A walled run refuses a mount that is, contains
// or lies inside one of them, since an agent that changes one of them changes what runs
// outside the wall.
type Filer interface {
	// Files lists the absolute paths of the wall's files, directories included.
	Files() []string
}

// Binder is a wall, or an enclosure, that binds files and directories of this machine
// of its own, beside the launch's mounts: for [Docker], its helper, the hook socket's
// directory and the private directory that holds the run's environment files, the
// copies of the image's /etc/passwd and /etc/group and, with a CA, the bundle the
// enclosure binds. A walled run checks them, as it checks its
// mounts, against the other walled runs still going: the wall's when the run starts,
// with a pattern for what the enclosure makes later, and the enclosure's just before
// it binds them.
type Binder interface {
	// Binds lists them. A wall lists what it knows before it prepares an enclosure; an
	// enclosure lists them for the launch about to be wrapped, with its Socket and CA
	// set.
	Binds(l Launch) ([]Bind, error)
}

// Bind is one file or directory of this machine an enclosure binds of its own.
type Bind struct {
	// Path is the path as the caller defined it, or as the enclosure made it.
	Path string
	// ReadOnly says the enclosure cannot change it.
	ReadOnly bool
	// Helper says it is Forager's helper program, rather than a directory of
	// Forager's.
	Helper bool
	// Pattern says Path is a pattern of [path/filepath.Match]: where the enclosure
	// makes the directory, before it makes it.
	Pattern bool
}

// Reaper is a wall that can remove what it left of a run whose session died before it
// closed the enclosure. It is asked only for a run known to be over.
type Reaper interface {
	// Reap removes everything the wall created for the run and reports how many
	// things that was. Nothing left is not an error.
	Reap(ctx context.Context, runID string) (int, error)
}

// Request is what a wall is told about the run it encloses.
type Request struct {
	// RunID names what the wall creates, so two runs never share anything.
	RunID string
	// Image is the agent's image: the runtime and the project's toolchain, built and
	// pinned by the caller. The wall builds nothing.
	Image string
	// Runtime is the container runtime the image is started under, one the engine
	// has; empty is the engine's default.
	Runtime string
	// Docker says the image holds dockerd, so a launch with [Launch.Nest] gets a Docker
	// daemon inside the agent's container: the wall starts it as the enclosure's root,
	// on a Unix socket alone, and the agent as its user in the socket's group. It needs
	// a Runtime that runs a daemon in a container without privileges, whose root is a
	// user of the machine's that is not root. Experimental: see
	// contracts/forager/v1/README.md §The wall.
	Docker bool
	// RelayImage is the image the relay starts from, the machine's default; empty is
	// Image.
	RelayImage string
	// Pull is set when Image is the run's image by reference, pinned by digest: a
	// [Puller] fetches it before the enclosure starts the first container of it, which
	// finds it by that digest and pulls nothing.
	Pull bool
	// NeverPull is set when the run has an engine proxy: the machine's engine sends
	// every pull to a run's forwarder, which listens only during that run's image step,
	// or during a host step of a run with no wall (Run.EngineProxy). Every container the
	// enclosure creates or runs then starts with --pull=never, also one of an image the
	// machine defines, so no pull the enclosure starts goes through another run's
	// forwarder. An image the engine does not have fails the run.
	NeverPull bool
}

// Puller is a wall that fetches a run's image by reference, for a [Request] with Pull,
// before the enclosure starts the first container of it: the engine pulls it, also when
// it holds it by that digest, and an image whose user is root is refused, image_user_root.
// An image its registry does not have is refused too, image_missing; a pull its
// registry denies is image_access_denied, a rate limit image_rate_limited, and a
// registry the engine does not reach image_registry_unreachable. The session runs Pull
// as the run's image step.
type Puller interface {
	// Pull fetches req.Image; a request without Pull fetches nothing. With ca, the run's
	// certificate as PEM, the engine trusts ca for the registry host of req.Image and for
	// each of hosts during the pull alone: Pull removes the files that make the engine
	// trust it before it returns, also when the pull fails or ctx ends. With token, Pull
	// calls it right before each pull and gives the engine what it returns as the bearer
	// token of the image's registry, so the engine asks no token realm; a pull whose
	// output says unauthorized, not authorized or authentication required gets a fresh
	// token and runs once more. An empty token, or a nil token, is a pull with none. The
	// token is a secret: it is in no command line, no error and no file that Pull leaves.
	Pull(ctx context.Context, req Request, ca []byte, hosts []string, token func(context.Context) (string, error)) error
}

// Enclosure is one run's wall, built. The session prepares it as the run opens and
// closes it as the run closes.
type Enclosure interface {
	// ProxyAddr is where the gateway must listen, host:port, for the
	// enclosure to reach it; port 0 leaves the port to the system.
	ProxyAddr() string
	// Wrap returns the launch that starts l inside the enclosure, on the terminal or
	// the pipes of whoever starts it. It is called once for each session, after the
	// proxy listens.
	Wrap(ctx context.Context, l Launch) (Launch, error)
	// Close removes everything the wall created, within the context's deadline. It is
	// safe to call after a failed Wrap and more than once. Wrap each failure that leaves
	// no container running, such as a network or a directory that stays, so that
	// errors.Is matches it to [ErrNoContainerKept], and match none of them to
	// [ErrContainerKept]. The session counts an error as no container kept only when
	// every error it wraps matches [ErrNoContainerKept], and any other error as a
	// container that may still run and write the run's binds.
	Close(ctx context.Context) error
}

// AfterWrapper is an enclosure that starts a session's After in a new container, once
// the agent's container of the session is removed: the run's image, the one mount that
// holds the launch's Dir, a socket directory that no other container binds, the run's proxy
// and nothing else of the launch. The session removes the agent's container first (Unwrap),
// so no process of the agent is left when After starts.
type AfterWrapper interface {
	// WrapAfter returns the launch that starts l inside the enclosure, as [Enclosure.Wrap]
	// does, on the pipes of whoever starts it and with no input. Only l.Command, l.Args,
	// l.Env, l.Dir, l.Proxy, l.CA, l.Socket, l.Mounts and l.Limits are read, and l.Runtime is not:
	// After runs the caller's command, not the runtime, so the container binds no runtime
	// folder. The container has
	// no route to the caller (its proxy URL has no password: a request to the route gets
	// 403 from the gateway's proxy, and one with the agent's password 503), no hook socket,
	// no home, no transcript and no nested Docker daemon. With nested Docker it sets no
	// IPv6 sysctl, as Wrap does not.
	WrapAfter(ctx context.Context, l Launch) (Launch, error)
	// UnwrapAfter removes the After container within the adapter's removal limit, as
	// [Enclosure.Close] would, and returns once the engine removed it. A container that is
	// gone is not an error; any other failure matches [ErrContainerKept].
	UnwrapAfter(ctx context.Context) error
}

// Launch is a command to start. Given to [Enclosure.Wrap] it is the agent's, with what
// must cross the wall beside it; returned from Wrap it is the adapter's own command,
// and only Command, Args, Env and Dir are set.
type Launch struct {
	Command string
	Args    []string
	// Env is the whole environment, NAME=value. Given to Wrap, it is everything the
	// enclosure gets besides the proxy and socket variables, which the enclosure sets
	// itself because it knows the addresses inside. Returned from Wrap, nil means the
	// starting process's own.
	Env []string
	// Dir is the working directory, the run's workspace, as the enclosure sees it: at the
	// same path inside, or under the Target of the mount that holds it. A mount whose
	// path inside holds it, by whole components, shows it; a launch whose Dir no mount
	// holds is not wrapped. Returned from Wrap, it is a directory of this machine's.
	Dir string
	// Interactive says the command runs on a pseudo-terminal.
	Interactive bool
	// Proxy is the address the proxy listens on, host:port with the port it got.
	Proxy string
	// ProxyToken is what the run's forwarder requires every connection to open with,
	// when it is not empty: the run's hop token, which the forwarder checks and replaces
	// with the run's proxy secret on one machine, or with the run key inside TLS behind
	// a separate gateway. An adapter gives it to its relay and to nothing inside the
	// enclosure, so the forwarder serves this run's relay alone, whoever else reaches
	// its address.
	ProxyToken string
	// ProxyPassword, when not empty, is the password of the agent's proxy URL: given to
	// Wrap, the proxy variables inside are http://qory:<password>@ and the relay's
	// address, so every request of the agent carries it in its Proxy-Authorization.
	// The session sets it for a run with a route to its caller or a run API, apart from
	// a build session (session.SessionSpec.Build), and the run's forwarder serves a request to host.qory.invalid, and stamps a request to the
	// run API with the session, only with the password of a session's launch, from the
	// address of the agent's container ([Launch.ProxyPeer]).
	// StartSetup does not read it, so no environment of the setup container has it.
	ProxyPassword string
	// ProxyPeer, given to the call that starts the relay, has the relay write the
	// address each connection came from inside the enclosure right after the preamble,
	// link.RelayPeerLine. The session sets it for a run with a route to its caller or a
	// run API, with an enclosure that is an [AgentAddresser]: the run's forwarder then
	// serves a request to host.qory.invalid, and stamps a request to the run API with
	// the session, only from an address of the agent's container.
	ProxyPeer bool
	// CA, when not empty, is the certificate of the run's authority, PEM: the proxy
	// answers as some hosts itself, to set a credential the enclosure never holds, and
	// what runs inside must trust it for those. An adapter shows the enclosure one
	// bundle, the image's own authorities and this one, and points the variables
	// programs read a bundle's path from at it. The key never crosses.
	CA []byte
	// Socket is the path of the hook socket on the host, empty when there is none.
	Socket string
	// Mounts are the files and directories of the host the run lists: the checkout
	// around Dir, a composed home, the run directory read-only. The enclosure shows each
	// at the same path, or at its Target, and nothing of the host besides them and Dir.
	// From the session, no two are at one place inside, their paths on the host overlap
	// only where neither has a Target, and one of them holds Dir. A read-only one may lie
	// inside a writable one by their places inside, and comes after it in the list: the
	// list is in the order of the places inside, fewer names first.
	Mounts []Mount
	// Limits are the resources the agent gets; the zero value leaves each to the
	// adapter's engine.
	Limits Limits
	// Transcript is the session's transcript directory, which the enclosure binds
	// writable; the zero value binds none.
	Transcript Transcript
	// HomeFiles are files a runtime reads below its home or in a system folder, which the
	// enclosure binds read-only, each in place of the file at its place inside, the
	// image's or a read-only mount's.
	HomeFiles []HomeFile
	// Runtime is the folder a runtime was installed in, which the enclosure binds
	// read-only; the zero value binds none.
	Runtime RuntimeFolder
	// Unset are the names the launch's Command removes from its environment before it
	// starts the runtime: the session's Exec. Wrap leaves them out of the session's
	// environment file.
	Unset []string
	// Setup is the name of a further setup container (session.SetupSpec.Name). Given to
	// StartSetup, it starts that setup on the network qory-<RunID>-in-<name>; given to Wrap, the
	// agent's container is on that setup's network alone. Empty is the run's inside
	// network and its first setup.
	Setup string
	// Nest, given to Wrap, starts a Docker daemon in the agent's container for this
	// launch alone: the session's SessionSpec.Docker. It needs a run whose image has
	// Docker (Request.Docker). Without it the agent has no capability and no daemon.
	Nest bool
}

// SessionEnv is the session's environment file: one JSON object of env's NAME=value
// entries, each value a string, where the last entry of a name wins.
func SessionEnv(env []string) []byte {
	m := make(map[string]string, len(env))
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		m[name] = value
	}
	b, _ := json.Marshal(m)
	return b
}

// RuntimeFolder is a folder of this machine that holds a runtime's installed program.
// An enclosure binds it read-only at /qory/runtime/<Name> for [Docker], and Command
// names the program at that path. The session checks that no mount is, contains or
// lies inside it, and that no walled run can write it.
type RuntimeFolder struct {
	// Path is the folder on this machine, absolute and clean; empty binds none.
	Path string
	// Name is the runtime's name, such as claude: a lowercase letter, then up to 63
	// lowercase letters, digits or -.
	Name string
}

// AgentAddresser is an enclosure that reports where the agent's container of the
// session that runs is on the enclosure's network, and whose relay writes the peer line
// for a launch with [Launch.ProxyPeer]. A run with a route to its caller needs such an
// enclosure behind a wall: the route serves a request only from one of these addresses
// and with the session's proxy password, so another container of the enclosure, the
// setup container among them, never reaches it.
type AgentAddresser interface {
	// AgentAddrs returns the addresses of the agent's container on the enclosure's
	// network, as the relay sees a connection from it: an IPv4 address unmapped. It
	// returns an error when that container does not run, or has no such address.
	AgentAddrs(ctx context.Context) ([]netip.Addr, error)
}

// Transcript is a directory of this machine that the session makes for one session,
// in the run directory and outside every mount, where the runtime writes the transcript
// of its session. The enclosure binds it writable at Under below the home of the
// agent's user inside, or at Under when it is absolute, so the session reads the
// transcript, and writes a restored one, on this machine. The session checks that no mount contains it or lies inside it; an
// adapter returns an error for a launch where one does, by path, or where its place inside is,
// contains or lies inside another mount's place inside or a path the adapter binds for
// itself, such as /qory for [Docker].
type Transcript struct {
	// Path is the directory on this machine, absolute and clean; empty binds none.
	Path string
	// Under is its place inside, clean, with no .. name: relative to the home of the
	// agent's user, the runtime descriptor's resume.prefix without its ~/, such as
	// .claude/projects for Claude Code; or absolute, an absolute resume.prefix, such
	// as /var/lib/agent/sessions. Each without its last /.
	Under string
	// Nest is the launch's Nest, which decides the agent's home inside: with it, the
	// home of the enclosure's root. CheckTranscript reads it; Wrap reads Launch.Nest.
	Nest bool
}

// HomeFile is a file of this machine that a runtime reads below its home or in a system
// folder. The enclosure binds it read-only at Under below the home of the agent's user
// inside, the home a [Transcript] is bound below, or at Under when it is absolute, in
// place of the file there: the image's, or with In a mount's.
type HomeFile struct {
	// Path is the file on this machine, absolute and clean.
	Path string
	// Under is its place inside, clean, with no .. name: relative to the home of the
	// agent's user, such as .agent/hooks.json, or absolute.
	Under string
	// Nest is the launch's Nest, which decides the agent's home inside, as for a
	// Transcript. ReadHomeFile reads it; Wrap reads Launch.Nest.
	Nest bool
	// In is the Target of the launch's read-only mount that has a regular file at Under,
	// an absolute path in that mount: the enclosure binds Path over the mount's file and
	// reads nothing out of the image. Empty for the image's file.
	In string
}

// HomeFileReader is an enclosure that reads, before [Enclosure.Wrap], the image's file
// at the place inside where it binds a [HomeFile], so the session can write the file
// from it. A launch with HomeFiles needs such an enclosure.
type HomeFileReader interface {
	// ReadHomeFile returns the content of the image's file at the place of f for a launch
	// with the environment env, nil when the image has nothing there. An error is a place
	// the enclosure does not bind f at, or a read that failed.
	ReadHomeFile(ctx context.Context, env []string, f HomeFile) ([]byte, error)
}

// TranscriptChecker is an enclosure that works out, before [Enclosure.Wrap], whether
// it binds a session's transcript directory where the agent's user can write it. The
// session calls it before Wrap: a launch whose directory the enclosure does not bind
// starts without the runtime's resume arguments and sends no transcript, and Wrap then
// gets no Transcript.
type TranscriptChecker interface {
	// CheckTranscript returns why the enclosure binds no transcript directory t for a
	// launch with the environment env, nil when it binds it. An error is a check that
	// failed, such as a read out of the image.
	CheckTranscript(ctx context.Context, env []string, t Transcript) (*Unbound, error)
}

// Unbound is why an enclosure binds no transcript directory: Fix is the change that
// lets it bind one, and Cause what is so.
type Unbound struct {
	Fix, Cause string
}

// Limits are the resources an enclosure gives the agent. A zero field is no limit of
// the run's: the engine's own default stands.
type Limits struct {
	// CPUs is how many processors' worth of time, a decimal number: 2, 1.5. The files
	// programs count CPUs from show that many, rounded up.
	CPUs string
	// Memory is the most memory, a number of bytes with an optional unit of b, k, m or
	// g: 8g.
	Memory string
	// PIDs is the most processes and threads.
	PIDs int
	// ShmSize is the size of /dev/shm, written as Memory is. A browser needs more than
	// an engine's default.
	ShmSize string
}

// Mount is one file or directory of the host an enclosure shows, at the same path or
// at Target.
type Mount struct {
	Path string
	// ReadOnly says the enclosure cannot change it.
	ReadOnly bool
	// Target is the path inside the enclosure it is shown at: absolute, clean, apart
	// from the wall's paths, such as /qory, and with no comma, double quote or newline;
	// empty is Path. A caller sets it in SessionSpec.Mounts, such as a writable
	// directory at /var/lib/agent-home and a read-only file at
	// /var/lib/agent-home/hooks.json, and the session sets it for the workspace of a
	// run whose image is named by its reference, /workspace.
	Target string
}
