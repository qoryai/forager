// Package link holds the names the session, the gateway and the wall agree on, so
// each part reads them from here and none imports another for them: the variables that
// point a program at the proxy, the preamble of the wall's relay, the proxy's loopback
// address, the variables that name the run's socket and a tool's socket, the headers
// the proxy sets on a request it hands to a tool, the value of a placeholder variable,
// the names of the gateway's link: its socket's directory and modes; what a session
// needs of a gateway on the same machine, [Local]; the reading of the relay's preamble;
// and the wire of the link to a separate gateway, its channel binding and its paths.
package link

import (
	"fmt"
	"io/fs"
)

// Loopback is the address the proxy binds when it is given none: a port of the
// system's choosing on loopback.
const Loopback = "127.0.0.1:0"

// NoProxy is the value of NO_PROXY the session gets: loopback by every name, so a
// local server, a local model endpoint or any other program that listens on loopback
// is reached directly.
const NoProxy = "localhost,127.0.0.1,::1"

// ProxyUser is the user name of a proxy URL with a password: the session's forwarder
// checks the password alone.
const ProxyUser = "qory"

// ProxyEnv returns the variables that point a program at the proxy at u, in both cases,
// because curl reads http_proxy in lower case only and other programs document the
// upper case, and NODE_USE_ENV_PROXY=1, without which Node's fetch and https connect
// directly and ignore the others. Behind a wall, u is the address the enclosure
// reaches the proxy on.
func ProxyEnv(u string) []string {
	return []string{
		"HTTP_PROXY=" + u, "http_proxy=" + u,
		"HTTPS_PROXY=" + u, "https_proxy=" + u,
		"NO_PROXY=" + NoProxy, "no_proxy=" + NoProxy,
		"NODE_USE_ENV_PROXY=1",
	}
}

// RelayPreamble is what opens a connection to a proxy that requires the run's secret:
// this word, a space, the secret and a newline, before the first byte of HTTP. The
// wall's relay writes it on every connection it forwards, so the proxy serves the run's
// relay and nobody else who can reach its address: another container of the same
// engine, a process of the machine.
const RelayPreamble = "QORY-RELAY"

// UnprivilegedPreamble is what opens a connection to a run's proxy in place of
// [RelayPreamble] when the connection comes from a step container or a setup container
// started with Unprivileged: this word, a space, the secret and a newline. The proxy
// applies the run's allow list and records the egress of such a connection, sets no
// credential on its requests, sends none of them to a tool, and returns 403 for its run
// API requests. A proxy without this word closes the connection.
const UnprivilegedPreamble = "QORY-UNPRIVILEGED"

// StackPreamble is what opens a connection to a run's stack proxy on a separate
// gateway's one address: this word, a space, the run key and a newline, on a bound
// connection. From the run's first join request on, the gateway closes such a
// connection unanswered.
const StackPreamble = "QORY-STACK"

// PushPreamble is what opens a connection to a run's push proxy on a separate gateway's
// one address: this word, a space, the run key and a newline, on a bound connection.
// Only qory's process on the host holds the run key: no wall, relay or container gets
// it.
const PushPreamble = "QORY-PUSH"

// EnvRunSocket is the variable that names the run's record socket in the session's
// environment.
const EnvRunSocket = "QORY_RUN_SOCKET"

// RunAPIHost is the host of the run API's route on a run's proxy. The name never
// resolves: a caller reaches it through the run's proxy alone, and [NoProxy] does not
// list it.
const RunAPIHost = "run-api.qory.invalid"

// EnvRunAPI is the variable that contains the base URL of the run API for the agent and
// the setup: [RunAPIURL] of the run.
const EnvRunAPI = "QORY_RUN_API"

// RunAPIURL is the base URL of the run API of the run runID, the same in the wall, in
// host steps and in an unwalled run.
func RunAPIURL(runID string) string { return "http://" + RunAPIHost + "/v1/runs/" + runID }

// QoryHost is the host of the route to the handler that the process that opened the
// run gives it, OpenSpec.QoryRoute. A session's forwarder serves each plain http://
// request to it; the gateway's proxy denies the host to every request that reaches it,
// with [QoryHostRule], in either mode. The name never resolves, and [NoProxy] does not
// list it.
const QoryHost = "host.qory.invalid"

// EnvQoryHost is the variable that contains [QoryHostURL] in a session's launch, in a
// run with a route, walled or not. The run's setup does not get it.
const EnvQoryHost = "QORY_HOST_URL"

// QoryHostURL is the base URL of the route, the same with and without a wall.
const QoryHostURL = "http://" + QoryHost

// QorySessionHeader is the header the route sets on each request it hands to the
// handler: the number of the session that runs, whose programs sent the request. The
// run's forwarder sets it on each request to [RunAPIHost] too, in place of any the
// program sent: behind a wall the number of the session that runs, for a request with
// that session's proxy password from its agent's container, and without a wall the
// number of the session it serves; a host program's request through Run.RunAPI has the
// run's last session or 0. A request that no running session sent, behind a wall or
// through a host proxy, gets [RunAPINoSession] and goes no further. The gateway takes the
// number to Qory Apiary as ?session=<n>.
const QorySessionHeader = "Qory-Session"

// RunAPIChannel and RunAPIRule are the channel and the rule of every
// dev.qory.run.egress of the run API: the gateway writes one per request that reaches
// its proxy, and a walled session writes its forwarder's refusals, [RunAPINoSession].
const (
	RunAPIChannel = "run_api"
	RunAPIRule    = "wall:run-api"
)

// RunAPINoSession is the code of a walled run's forwarder's 403 to a request to
// [RunAPIHost] that no running session sent: one with no proxy password or another, or
// from another address than the agent's container of the session whose password it
// has, such as one from the build session, the setup container or a container the
// agent started.
const RunAPINoSession = "run_api_no_session"

// MaxQoryHostBody is the largest body, in bytes, of a request to the route and of the
// handler's answer.
const MaxQoryHostBody int64 = 1 << 20

// QoryHostChannel and QoryHostRule are the channel and the rule of every
// dev.qory.run.egress of the route: the session writes one per request its forwarder
// read, and the gateway's proxy writes its denial of the host with the rule.
const (
	QoryHostChannel = "qory_host"
	QoryHostRule    = "wall:qory-host"
)

// MaxRunAPIArtifacts and MaxRunAPIVerdict are the largest bodies, in bytes, of the run
// API's POST artifacts and POST verdict: Qory Apiary's sizes, which the gateway's route
// and a walled run's forwarder read whole.
const (
	MaxRunAPIArtifacts int64 = 32 << 20
	MaxRunAPIVerdict   int64 = 64 << 10
)

// RunAPITooLarge is the message of the run API's 413 for a body over limit, in bytes.
func RunAPITooLarge(limit int64) string {
	return fmt.Sprintf("Shrink the body to at most %d bytes: the run API takes no more on this path.", limit)
}

// EnvToolListen names, in a tool's environment, the path of the Unix socket it listens
// on.
const EnvToolListen = "QORY_TOOL_LISTEN"

// The headers the proxy sets on a request it hands to a tool. A request the session
// sends with a header of the prefix Qory- has it taken off first, so a tool reads these
// as the proxy's word.
const (
	// RequestIDHeader carries the proxy's id of the request, the request_id of its
	// egress event.
	RequestIDHeader = "Qory-Request-Id"
	// PathRuleHeader carries the path rule that let the request through, [NoPathRule]
	// when the host has path rules and under observe none covers the path; it is absent
	// when the host has none.
	PathRuleHeader = "Qory-Path-Rule"
	// NoPathRule is the path rule a tool is handed for a request observed and let
	// through that no rule covers: never a path, which starts with a slash.
	NoPathRule = "none"
)

// Placeholder is the value a placeholder variable gets: it says what it is to whoever
// reads it, and is no credential anywhere.
const Placeholder = "qory-sets-the-credential-outside-the-enclosure"

// KeyPlaceholder is the value of the placeholder variable of the model key name: qory-,
// the name, and the rest of [Placeholder], such as
// qory-model-sets-the-credential-outside-the-enclosure. The proxy sets a model key only
// on a request that carries its placeholder, so two model keys of a run have two
// values. It ends as Placeholder does, so a runtime that approves a key by its end, as
// Claude Code does by its last 20 characters, approves each the same way.
func KeyPlaceholder(name string) string {
	return "qory-" + name + Placeholder[len("qory"):]
}

// GroupKey is a model key as [GroupPlaceholder] reads it: its name, and its key group,
// empty for a key of no group, such as a local model provider credential.
type GroupKey struct {
	Name, Group string
}

// GroupPlaceholder is the value of the placeholder variable of the model key name among
// keys, a run's model keys in the order of its run answer's credential_hosts: the
// [KeyPlaceholder] of the first key of keys in the key group of name, so the keys of one
// group have one value; the KeyPlaceholder of name itself for a key of no group or one
// not in keys. The gateway's proxy and the session compute it from the same list. A run's
// credential names are unique and a key is in one group, so two groups never have one
// value, and neither has the value of a key of no group.
func GroupPlaceholder(keys []GroupKey, name string) string {
	group := ""
	for _, k := range keys {
		if k.Name == name {
			group = k.Group
			break
		}
	}
	if group != "" {
		for _, k := range keys {
			if k.Group == group {
				return KeyPlaceholder(k.Name)
			}
		}
	}
	return KeyPlaceholder(name)
}

// LinkDirPrefix begins the name of the private directory the gateway makes, in the
// system's temporary directory, for the local link's socket. Every such directory on
// the machine is one of Forager's files, which no walled run binds.
const LinkDirPrefix = "qory-link-"

// LinkSocketName is the name of the local link's socket in its directory.
const LinkSocketName = "sock"

// LinkDirMode and LinkSocketMode are the modes of the local link's directory and
// socket: the user's alone. The session also checks that the socket's peer is its own
// user before it sends anything, and the gateway serves only a peer of its own user.
const (
	LinkDirMode    fs.FileMode = 0o700
	LinkSocketMode fs.FileMode = 0o600
)
