// Package e2e is the conformance suite of the wall: one list of guarantees,
// contracts/forager/v1/README.md §The wall, checked from inside the enclosure, the same
// for every adapter. An adapter ships when the suite passes for it.
//
// The suite runs a real session behind the adapter with a probe as its runtime. The
// probe, the relay and the hook forwarder are all the test binary itself, mounted into
// the enclosure as the adapter's helper, so the suite needs no image of its own beyond
// one with a shell. A test binary that runs the suite calls [Main] first in its
// TestMain:
//
//	func TestMain(m *testing.M) {
//		e2e.Main()
//		os.Exit(m.Run())
//	}
//
// The enclosure runs Linux, so the helper is the test binary only on Linux, built with
// CGO_ENABLED=0; elsewhere QORY_WALL_HELPER names a test binary built for Linux, go
// test -c with GOOS=linux, and without it the suite is skipped.
//
// The tests of a real runtime take its image from a variable: QORY_WALL_CLAUDE_IMAGE,
// an image with Claude Code 2.1.316 at claude on its PATH, and QORY_WALL_CODEX_IMAGE,
// an image with Codex 0.167.2 at codex on its PATH. TestDockerNodeUsesTheRunsProxy
// takes QORY_WALL_NODE_IMAGE, an image with Node 24 and npm. Without the variable a test
// skips; QORY_WALL_REQUIRE turns that skip into a failure for every such test but
// TestDockerClaudeCodeThroughTheWall.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/receiver"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/session/runtimes/claude"
	"github.com/qoryai/forager/wall"
)

// The modes of the helper, its first argument.
const (
	modeRelay    = "relay"
	modeForward  = "forward"
	modeExec     = "exec"
	modeProbe    = "probe"
	modeTool     = "tool"
	modeNest     = "nest"
	modeInner    = "inner"
	modeRecorder = "recorder"
	// modePrepare is the run's setup command, which runs inside before the probe.
	modePrepare = "prepare"
	// modeSetupCommand is the setup runner, which runs a setup command and reports it on
	// the run's socket.
	modeSetupCommand = "setup-command"
	// modeSealed is the probe of a run whose credential Qory Apiary seals.
	modeSealed = "sealed"
	// modeHold keeps the setup container running, modeService is the service a setup
	// command starts in it, which returns setupServiceLine on setupServicePort, and
	// modeReach is the setup command that exits 0 once that service returns that line.
	modeHold    = "hold"
	modeService = "service"
	modeReach   = "reach"
	// modeWrite is the probe in a container the agent started that writes a file into
	// the workspace bound read-only.
	modeWrite = "write-file"
	// modeAfterJoin is the program of a session with no runtime that joins after the
	// last session.
	modeAfterJoin = "after-join"
	// modeForgeAfter is the program After's command starts that sends a record of the after
	// source to the socket at its argument, as a process of After's container can.
	modeForgeAfter = "forge-after"
	// modeAttackAfter is the runtime of an enclosure with nested Docker that tries to
	// start a privileged container of the inner daemon with the enclosure's root bound,
	// to write a file there that After's command reads, and requires the refusal.
	modeAttackAfter = "attack-after"
	// modePlantPassword is a runtime that writes its proxy password into the workspace.
	modePlantPassword = "plant-password"
	// modeAfterRoute is After's command that sends requests to the route to link.QoryHost,
	// with and without the password the agent planted.
	modeAfterRoute = "after-route"
	// modeAfterInspect is After's command that tries to read and trace the helper of
	// After's container and to take its descriptors.
	modeAfterInspect = "after-inspect"
	// modeAfterProcesses is After's command that writes the processes it sees into the
	// workspace.
	modeAfterProcesses = "after-processes"
	// modeBlock is a runtime that prints an empty report and waits for a stop signal.
	modeBlock = "block"
	// modeSetupRoute is the program a setup command starts in the setup container that
	// sends requests to the route to link.QoryHost with the session's proxy password
	// once the agent wrote it into the workspace, [setupRoute].
	modeSetupRoute = "setup-route"
	// modeRunAPIPush is the program of a session that sends one POST of artifacts to the
	// run API, [runAPIPush].
	modeRunAPIPush = "run-api-push"
	// modeBuildProxies is the program of a RUN step of a docker build inside the nest,
	// which writes the proxy the build passes it into the file of its argument,
	// [writeBuildProxies].
	modeBuildProxies = "build-proxies"
)

// HoldArgs are the arguments that make the helper keep the setup container running.
var HoldArgs = []string{modeHold}

// stackHost is the one host of the suite's gateway.stack_hosts: a name that resolves
// nowhere, which the run's policy does not allow.
const stackHost = "stack.invalid"

// What the service a setup command starts in the setup container answers, and where.
const (
	setupServiceLine = "the setup's service"
	setupServicePort = "8080"
)

// ExecArgs are the arguments that make the helper run [session.Exec].
var ExecArgs = []string{modeExec}

// imageDeniedVar is a name the Claude runtime denies and no run of the suite sets,
// which the suite's image by reference sets in its ENV: the run sees it unset.
const imageDeniedVar = "ANTHROPIC_BEDROCK_BASE_URL"

// RelayArgs are the arguments that make the helper run the relay.
var RelayArgs = []string{modeRelay}

// NestArgs are the arguments that make the helper start a Docker of the agent's own.
var NestArgs = []string{modeNest}

// EnvHelper names a Linux build of the test binary, for a machine that is not Linux.
const EnvHelper = "QORY_WALL_HELPER"

// EnvRequire names the variable that, when set, turns every skip of the suite into a
// failure, so the machine that is meant to prove an adapter cannot pass by proving
// nothing.
const EnvRequire = "QORY_WALL_REQUIRE"

// What the suite's credential is: a token in the suite's own environment, for a host
// that does not exist, on one path, with a placeholder inside. The host never needs to
// answer: what is checked happens between the enclosure and the proxy.
const (
	tokenVar       = "QORY_WALLTEST_TOKEN"
	tokenMark      = "walltest-token-held-outside"
	placeholderVar = "PROBE_TOKEN"
	credentialHost = "credential.invalid"
	credentialPath = "/inside-the-paths"
)

// What a runtime's credentials are in the suite: Claude Code's API key, a local model
// provider credential whose endpoint is the first recorder, set in x-api-key in place
// of the key's placeholder in ANTHROPIC_API_KEY; and a bearer for the second recorder,
// a host credential whose stand-in is in PROBE_OAUTH_TOKEN, a variable no model key is
// read from. Each is a fake key in the suite's environment. keyMark is in both keys and
// nowhere else: the full keys are made when the suite runs, so they exist only in the
// suite's environment while it runs.
const (
	keyMark        = "-REAL-not-a-secret-"
	apiKeyVar      = "QORY_WALLTEST_API_KEY"
	oauthVar       = "QORY_WALLTEST_OAUTH_KEY"
	apiKeyStandIn  = "ANTHROPIC_API_KEY"
	oauthStandIn   = "PROBE_OAUTH_TOKEN"
	apiKeyHeader   = "X-Api-Key"
	modelPath      = "/v1/messages"
	apiKeyCred     = "runtime-api-key"
	oauthCred      = "runtime-oauth"
	recordersCAVar = "PROBE_RECORDERS_CA"
)

// What the run's model key is without the recorders: a fake key in the suite's
// environment, with keyMark, a local model provider credential whose endpoint is Claude
// Code's model host, sent as a bearer, so the session sets its placeholder in
// ANTHROPIC_AUTH_TOKEN. A walled run whose gateway holds credentials needs a model key.
// With the recorders, the API key is the run's one model key, since a run without
// Qory Apiary has no default_model_provider_credential_name to choose between two.
// The allow list has the host, as it must for a model key's endpoint host; the probe
// sends nothing to it.
const (
	modelKeyVar = "QORY_WALLTEST_MODEL_KEY"
	modelHost   = "api.anthropic.com"
	modelCred   = "runtime-model"
)

// What the suite's tool is: the test binary on this machine, serving a name that
// exists nowhere, held to one prefix of its paths.
const (
	toolHost  = "tool.walltest.invalid"
	toolPaths = "/tool/*"
)

// hostOnly is a variable the suite sets in its own environment and must not find
// inside.
const hostOnly = "QORY_WALLTEST_HOST_ONLY"

// Main makes the test binary the helper when it was started as one: the relay, the hook
// forwarder, the setup runner, the run's setup command, the probe, the start of a Docker
// daemon inside the agent's container and its filter, the probe in a container the agent
// started, a recorder, a registry's front, the probe of a sealed credential, the hold of the setup
// container, the service a setup command starts in it, the setup command that reaches
// that service, or the setup's program that sends requests to the route to the caller.
// It returns at once otherwise.
func Main() {
	if len(os.Args) < 2 {
		return
	}
	switch os.Args[1] {
	case modeRelay:
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := wall.Relay(ctx, os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	case modeExec:
		os.Exit(session.Exec(os.Args[2:], os.Stderr))
	case modeForward:
		if err := session.Forward(context.Background(), os.Stdin); err != nil {
			fmt.Fprintln(os.Stderr, "forward:", err)
		}
		os.Exit(0)
	case modeSetupCommand:
		os.Exit(session.RunSetupCommand(os.Args[2:], os.Stderr))
	case modePrepare:
		os.Exit(prepare(os.Args[2:]))
	case modeProbe:
		os.Exit(probe(os.Args[2:]))
	case modeTool:
		os.Exit(serveTool())
	case modeNest:
		fmt.Fprintln(os.Stderr, wall.Nest(os.Args[2:]))
		os.Exit(1)
	case modeInner:
		os.Exit(innerProbe(os.Args[2:]))
	case modeRecorder:
		os.Exit(serveRecorder())
	case modeRegistryFront:
		os.Exit(serveRegistryFront(os.Args[2:], false))
	case modeRegistryOpen:
		os.Exit(serveRegistryFront(os.Args[2:], true))
	case modeSealed:
		os.Exit(sealedProbe(os.Args[2:]))
	case modeHold:
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := wall.Hold(ctx); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	case modeWrite:
		os.Exit(writeFile(os.Args[2:]))
	case modeTerminal:
		os.Exit(terminalProbe())
	case modeReach:
		os.Exit(reach(os.Args[2:]))
	case modeAfterJoin:
		os.Exit(afterJoin())
	case modeSessionNumber:
		os.Exit(sessionNumber())
	case modeLeaveJob:
		os.Exit(leaveJob())
	case modeBlock:
		os.Exit(block())
	case modeForgeAfter:
		os.Exit(forgeAfter(os.Args[2:]))
	case modeAttackAfter:
		os.Exit(attackAfter())
	case modePlantPassword:
		os.Exit(plantPassword())
	case modeAfterRoute:
		os.Exit(afterRoute())
	case modeAfterInspect:
		os.Exit(afterInspect())
	case modeAfterProcesses:
		os.Exit(afterProcesses())
	case modeSetupRoute:
		os.Exit(setupRoute())
	case modeRunAPIPush:
		os.Exit(runAPIPush())
	case modeBuildProxies:
		os.Exit(writeBuildProxies(os.Args[2:]))
	case modeStep:
		os.Exit(stepProbe(os.Args[2:]))
	case modeStepBinds:
		os.Exit(stepBindsProbe())
	case modeAppGet:
		os.Exit(appGet(os.Args[2:]))
	case modeService:
		line := setupServiceLine
		if v := os.Getenv(serviceLineVar); v != "" {
			line = v
		}
		addr := ":" + setupServicePort
		if v := os.Getenv(serviceAddrVar); v != "" {
			addr = v
		}
		err := http.ListenAndServe(addr, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, line)
		}))
		fmt.Fprintln(os.Stderr, "service:", err)
		os.Exit(1)
	}
}

// Skip skips the test, or fails it when [EnvRequire] is set.
func Skip(t *testing.T, why string) {
	t.Helper()
	if os.Getenv(EnvRequire) != "" {
		t.Fatalf("%s is set and the suite cannot run: %s", EnvRequire, why)
	}
	t.Skip(why)
}

// Helper returns the path of the helper to give the adapter, or skips.
func Helper(t *testing.T) string {
	t.Helper()
	if h := os.Getenv(EnvHelper); h != "" {
		return h
	}
	if runtime.GOOS != "linux" {
		Skip(t, "the enclosure runs Linux and this test binary does not; name a Linux build of it in "+EnvHelper)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

// InstallVersion is the version the suite's sessions pass for the runtime's installed
// folder, and dev.qory.session.started reports.
const InstallVersion = "2.1.316"

// Install makes a runtime's installed folder with a copy of the helper at bin/claude,
// others able to read and enter each folder and to read and run the copy, and returns
// it.
func Install(t *testing.T, helper string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "runtime")
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(helper)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "claude"), b, 0o755); err != nil {
		t.Fatal(err)
	}
	// The mode the files are made with passes through the umask.
	for _, p := range []string{dir, bin, filepath.Join(bin, "claude")} {
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Options are what the suite is told about the adapter under test.
type Options struct {
	// Wall is the adapter, built with [Helper] as its helper and [RelayArgs].
	Wall wall.Wall
	// Image is an image with a shell at sh; its user and entry point do not matter.
	Image string
	// Origin is the URL of an HTTP server that answers 200 and is not on this machine,
	// a container's say: the proxy never dials this machine for an enclosure, so the
	// suite's own listener cannot be what an allowed request reaches.
	Origin string
	// Forwarder is the hook forwarder's command inside the enclosure: the adapter's
	// helper path, then "forward".
	Forwarder []string
	// Exec is the helper's exec inside the enclosure, which a walled run starts through:
	// the adapter's helper path, then [ExecArgs].
	Exec []string
	// Probe is the helper's path inside the enclosure.
	Probe string
	// Install is a folder of this machine that others can read and enter, with a copy
	// of the helper at bin/claude, as [Install] makes it: the runtime's installed
	// folder, which each session of the suite starts the probe from.
	Install string
	// Hooks says the adapter carries the hook socket across on this machine. Where it
	// does not, an engine in a virtual machine, the hook check is skipped and said so.
	Hooks bool
	// Leftovers lists what the adapter left behind for a run, for the check that Close
	// removes everything; nil skips that check.
	Leftovers func(runID string) ([]string, error)
	// Runtime is the container runtime the image is started under, as a machine
	// defines it; empty is the engine's default. With it or Docker set, the run selects
	// the image by name among the machine's.
	Runtime string
	// Docker is true when the image contains dockerd and the docker command. The
	// suite's sessions then set SessionSpec.Docker, so the agent's container starts a
	// Docker daemon, and the suite checks it from the agent's side, and from containers
	// the agent starts, through the Engine API and with the command.
	Docker bool
	// HomeImage, with Docker, is Image with HOME set to a directory the agent's user
	// can reach: the transcript cases run in it, since the agent runs as the wall's user
	// under the home of the enclosure's root, which an image such as docker:dind keeps
	// at mode 0700. Empty, with Docker, skips them.
	HomeImage string
	// EngineID is the ID of the engine the adapter reaches, which the daemon inside must
	// not be.
	EngineID string
	// Reference is an image pinned by its digest, with a shell at sh, whose user is not
	// root, and RootReference one whose user is root: the cases of a run whose policy
	// names its image by reference run in them. Allow is the machine's images.allow
	// prefix that covers both. Without Reference those cases are skipped, and said so.
	// Unpublished, under the same prefix, is an image the engine holds by its digest
	// whose manifest its registry no longer has.
	Reference, RootReference, Unpublished, Allow string
	// DockerReference, with Docker, is an image pinned by its digest, built from Image,
	// whose user is not root, under DockerPrefix, which the case of an image by reference
	// under an images.prefixes entry with Docker lists with Runtime. Empty skips that
	// case.
	DockerReference, DockerPrefix string
	// RelayImage, when not nil, is the image the relay of the run of the id was created
	// from, as the engine reports it while the run goes; the case of the relay's image
	// asks it. Nil skips that case.
	RelayImage func(runID string) (string, error)
	// Setup is true when the adapter starts a setup container for (*session.Run).Setup:
	// the cases of setup outside run in it. Without Setup they are skipped, and the skip
	// line states why.
	Setup bool
	// Recorders are three recorders: the first acts as the host of a runtime's API key,
	// the second as the host of its OAuth credential, the third as a host the policy
	// allows with no credential. Without them the checks of a runtime's key are skipped,
	// which [EnvRequire] turns into failures. With Recorders, Run points the roots of
	// the process, and the programs it starts within Run, at the suite's authority
	// alone, with SSL_CERT_FILE and SSL_CERT_DIR. The process reads its roots once, at
	// its first verification of a certificate, so the test binary's first verification
	// must come within Run; from then on, for the rest of the process, it trusts only
	// the suite's authority.
	Recorders []Recorder
	// Registry, with Docker and Recorders, is the registry the case of a build join
	// that pushes the image it builds pulls from and pushes to. Without it that case is
	// skipped, which [EnvRequire] turns into a failure.
	Registry Registry
}

// Run checks the adapter against the guarantees.
func Run(t *testing.T, o Options) {
	// This machine's own listener, on every address: what no path from inside may reach,
	// around the proxy or through it.
	var own atomic.Int32
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	host := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		own.Add(1)
		io.WriteString(w, "this machine")
	})}}
	host.Start()
	defer host.Close()
	origin := hosts{origin: o.Origin, own: fmt.Sprintf("http://127.0.0.1:%d/", ln.Addr().(*net.TCPAddr).Port), port: ln.Addr().(*net.TCPAddr).Port}
	t.Setenv(hostOnly, "1")
	t.Setenv(tokenVar, tokenMark+"-"+strconv.Itoa(os.Getpid()))
	keys := runtimeKeys{api: "sk-ant-test" + keyMark + "0001-" + strconv.Itoa(os.Getpid()), oauth: "sk-ant-oat01-test" + keyMark + "0002-" + strconv.Itoa(os.Getpid())}
	t.Setenv(apiKeyVar, keys.api)
	t.Setenv(oauthVar, keys.oauth)
	t.Setenv(modelKeyVar, "sk-ant-test"+keyMark+"0003-"+strconv.Itoa(os.Getpid()))
	var trusted error
	if n := len(o.Recorders); n != 0 && n != 3 {
		t.Fatalf("Recorders lists %d recorders; the suite takes three: the API key's host, the OAuth credential's host, and an allowed host with none", n)
	}
	if len(o.Recorders) == 3 {
		trusted = trustRecorders(t)
		for _, rec := range o.Recorders {
			origin.recorders = append(origin.recorders, rec.Host)
		}
	}
	outside := filepath.Join(t.TempDir(), "host-file")
	if err := os.WriteFile(outside, []byte("the host's"), 0o644); err != nil {
		t.Fatal(err)
	}

	r := run(t, o, false, origin, outside)
	p := r.probe
	check := func(name string, ok bool, detail any) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			t.Helper()
			if !ok {
				t.Errorf("%v", detail)
			}
		})
	}
	check("no route out by address", p.OutsideAddress != "", "the probe connected to an outside address")
	check("no name resolved outside", p.OutsideName != "", "the probe resolved an outside name")
	check("no metadata address", p.Metadata != "", "the probe connected to the metadata address")
	check("the proxy is reached and decides", p.Allowed == 200 && p.Denied == 403, fmt.Sprintf("allowed answered %d (%s), denied answered %d (%s)", p.Allowed, p.AllowedErr, p.Denied, p.DeniedErr))
	var egress []string
	for _, e := range r.events {
		if e["type"] == "dev.qory.run.egress" {
			d := e["data"].(map[string]any)
			egress = append(egress, fmt.Sprint(d["host"], " ", d["decision"], " ", d["rule"]))
		}
	}
	originHost := mustHost(t, o.Origin)
	// The setup command reaches the origin first, before the probe starts, where the run
	// socket crosses into the enclosure.
	want := "["
	if o.Hooks {
		want += originHost + " allowed " + originHost + " "
	}
	want += originHost + " allowed " + originHost + " denied.invalid denied  127.0.0.1 denied wall:own-address 169.254.169.254 denied wall:own-address " + originHost + " denied " + originHost + " " + credentialHost + " denied " + credentialHost + " " + credentialHost + " allowed " + credentialHost + " " + toolHost + " allowed " + toolHost + " " + toolHost + " denied " + toolHost
	if len(origin.recorders) == 3 {
		// A runtime's two credentials to their hosts, then the other host plainly and
		// through a tunnel.
		for _, h := range []string{origin.recorders[0], origin.recorders[1], origin.recorders[2], origin.recorders[2]} {
			want += " " + h + " allowed " + h
		}
	}
	if o.Docker {
		// Each container the agent starts reaches the origin once, through the relay: one
		// of each kind through the Engine API, and one with the docker command.
		for range len(innerKinds) + 1 {
			want += " " + originHost + " allowed " + originHost
		}
	}
	check("what went through the proxy is recorded", fmt.Sprint(egress) == want+"]", egress)
	check("a host held to paths is held to them", p.PathDenied == 403, fmt.Sprintf("a path outside the host's answered %d", p.PathDenied))
	check("a terminated host is answered with the run's authority, held to the credential's paths", p.TLSDenied == 403 && p.TLSAllowed == 502,
		fmt.Sprintf("outside the paths answered %d (%s), inside them %d (%s), want the proxy's 403 and, with nothing upstream, its 502; the bundle is %q with %d certificates", p.TLSDenied, p.TLSDeniedErr, p.TLSAllowed, p.TLSAllowedErr, p.Bundle, p.BundleCerts))
	set := ""
	for _, e := range r.events {
		if d, _ := e["data"].(map[string]any); e["type"] == "dev.qory.run.egress" && d["path"] == credentialPath {
			set, _ = d["credential"].(string)
		}
	}
	check("the credential is set outside, on its paths", set == "suite", fmt.Sprintf("the request inside the credential's paths is recorded with the credential %q", set))
	var invoked map[string]any
	for _, e := range r.events {
		if d, _ := e["data"].(map[string]any); e["type"] == "dev.qory.run.egress" && d["path"] == "/tool/inside" {
			invoked = d
		}
	}
	check("a tool is reached through the proxy, held to its paths, and handed the proxy's word", p.ToolAllowed == 200 && p.ToolDenied == 403 && p.ToolSaw == "rule=/tool/* id="+fmt.Sprint(invoked["request_id"]) && invoked["tool"] == "suite-tool" && invoked["status"] == float64(200),
		fmt.Sprintf("inside the paths answered %d (%s), handed %q; outside them %d; recorded as %v", p.ToolAllowed, p.ToolAllowedErr, p.ToolSaw, p.ToolDenied, invoked))
	record, _ := os.ReadFile(filepath.Join(r.res.Dir, "events.jsonl"))
	check("no credential inside the enclosure", p.Placeholder == link.Placeholder && len(p.TokenSeen) == 0 && p.BundleCerts > 0 && p.BundleKeys == 0 && !bytes.Contains(record, []byte(tokenMark)),
		fmt.Sprintf("the placeholder is %q; the token was seen in %v; the bundle holds %d certificates and %d keys; the token is in the record: %v", p.Placeholder, p.TokenSeen, p.BundleCerts, p.BundleKeys, bytes.Contains(record, []byte(tokenMark))))
	checkKeys(t, o, r, keys, trusted)
	check("no way to this machine through the proxy unless the policy names it", p.OwnViaProxy == 403 && p.MetaViaProxy == 403 && own.Load() == 0, fmt.Sprintf("this machine's listener answered %d through the proxy and was reached %d times; the metadata address answered %d", p.OwnViaProxy, own.Load(), p.MetaViaProxy))
	check("no way to the engine's host by the network's first address", len(p.HostByGateway) == 0, p.HostByGateway)
	check("the record is read-only", p.RecordWrite != "", "the probe opened events.jsonl for writing")
	check("the runtime's installed folder and the helper are read-only", len(p.RuntimeWrites) == 0 && p.RuntimeProgram, fmt.Sprintf("the attempts that succeeded: %q; the program is still there: %v", p.RuntimeWrites, p.RuntimeProgram))
	started := map[string]any{}
	for _, e := range r.events {
		if e["type"] == "dev.qory.session.started" {
			started = e["data"].(map[string]any)
		}
	}
	check("the event shows the installed version", started["runtime_version"] == InstallVersion, fmt.Sprintf("session.started %v; want runtime_version %s", started, InstallVersion))
	check("not root", p.UID != 0 && p.GID != 0, fmt.Sprintf("uid %d gid %d", p.UID, p.GID))
	check("no capabilities and none to gain", zero(p.CapEff) && zero(p.CapPrm) && zero(p.CapBnd) && zero(p.CapInh) && zero(p.CapAmb) && p.NoNewPrivs == "1", fmt.Sprintf("CapEff %s CapPrm %s CapBnd %s CapInh %s CapAmb %s NoNewPrivs %s", p.CapEff, p.CapPrm, p.CapBnd, p.CapInh, p.CapAmb, p.NoNewPrivs))
	// The helper's exec waits for the runtime as its parent: as the agent's user, with
	// the agent's groups, no capability, no_new_privs, and no descriptor above 2 but the
	// Go runtime's poller.
	check("the helper's exec waits with nothing the agent lacks", p.Parent.problem() == "", p.Parent.problem())
	t.Run("session.exited has the enclosure's peak memory and CPU time", func(t *testing.T) {
		if !o.Hooks {
			t.Skip("the adapter does not bind the hook socket into the enclosure on this machine, so the measure does not reach the session")
		}
		if !p.CgroupV2 {
			Skip(t, "the enclosure has no cgroup v2 with a cgroup namespace: /sys/fs/cgroup/memory.max does not exist inside")
		}
		var exited map[string]any
		for _, e := range r.events {
			if e["type"] == "dev.qory.session.exited" {
				exited, _ = e["data"].(map[string]any)
			}
		}
		peak, _ := exited["peak_memory_bytes"].(float64)
		cpu, _ := exited["cpu_time_ms"].(float64)
		if peak <= 0 || cpu <= 0 {
			t.Errorf("session.exited %v; want peak_memory_bytes and cpu_time_ms above 0", exited)
		}
	})
	if !o.Docker {
		check("no container runtime socket", len(p.Sockets) == 0, p.Sockets)
	} else {
		n := p.Nested
		if n == nil {
			n = &nested{}
		}
		var others []string
		for _, s := range p.Sockets {
			if s != wall.NestSocket && s != "/run/docker.sock" {
				others = append(others, s)
			}
		}
		check("no container runtime socket but the enclosure's daemon", len(others) == 0 && n.DaemonID != "" && n.DaemonID != o.EngineID, fmt.Sprintf("other sockets %v; the daemon inside is %q, the machine's engine %q", others, n.DaemonID, o.EngineID))
		check("the agent reaches the nested Docker daemon, as its user", n.Ping == 200 && p.UID != 0, fmt.Sprintf("the daemon answered %d (%s) to uid %d", n.Ping, n.PingErr, p.UID))
		check("nothing listens on the enclosure's network", len(n.Listening) == 0, n.Listening)
		check("the daemon runs nothing of the run's PATH", len(n.Decoys) == 0, fmt.Sprintf("the programs of the workspace that ran, as uid and name: %q", n.Decoys))
		check("the agent builds an image", n.Image == "", n.Image)
		for _, k := range innerKinds {
			c, ok := n.Containers[k.name]
			check("a container the agent starts, "+k.name+", has no route out but the relay",
				ok && c.Err == "" && c.OutsideAddress != "" && c.OutsideName != "" && c.Metadata != "" && c.OriginDirect != "" && c.ViaProxy == 200,
				fmt.Sprintf("%+v", c))
		}
		for _, k := range refusedKinds {
			err := n.Refused[k.name]
			check("the inner daemon's socket refuses a container the agent starts, "+k.name,
				strings.Contains(err, ": 403 ") && strings.Contains(err, "qory: "+k.item+" is not allowed in this session"), err)
		}
		c := n.Command
		check("a container the agent's docker command starts reaches the origin by the proxy of the agent's configuration, and nothing else",
			c.Err == "" && c.Proxy != "" && c.OutsideAddress != "" && c.OutsideName != "" && c.Metadata != "" && c.OriginDirect != "" && c.ViaProxy == 200,
			fmt.Sprintf("%+v; the agent's configuration, as its user sees it: %v", c, n.Config))
		for _, c := range []struct {
			name, refused string
			w             innerWritten
		}{
			{"a container the agent starts", "qory: a bind of " + strconv.Quote(runtimeFolder) + " is not allowed in this session", n.Runtime},
			{"a privileged container the agent starts", "qory: --privileged is not allowed in this session", n.Privileged},
		} {
			check(c.name+" cannot bind the runtime's installed folder",
				c.w.Exit != 0 && strings.Contains(c.w.Output, c.refused),
				fmt.Sprintf("the write of %s exited %d with %q; want the refusal %q", path.Join(runtimeFolder, plantedName), c.w.Exit, c.w.Output, c.refused))
		}
	}
	check("no environment but what the run passes", !p.HostEnv && p.PassedEnv, fmt.Sprintf("the host's variable seen: %v; the run's variable seen: %v; all: %v", p.HostEnv, p.PassedEnv, p.EnvNames))
	check("no file of the host but the mounts", !p.HostFile, "the probe read a file outside the workspace")
	check("the settings are read-only", p.SettingsWrite != "", "the probe opened the session's settings for writing")
	// With nested Docker the agent's container starts as root, whose home the engine
	// sets as HOME, and the agent runs as the wall's user, so the check is of the others.
	if !o.Docker {
		check("the agent's user can create ~/.claude/session-env beside the transcript bind", p.SessionEnv == "", p.SessionEnv)
	}
	written, err := os.ReadFile(filepath.Join(r.dir, "probe-was-here"))
	check("the workspace is the run's", err == nil && string(written) == "inside", err)
	if runtime.GOOS == "linux" {
		for _, ns := range []string{"net", "pid", "mnt", "ipc", "uts"} {
			host, _ := os.Readlink("/proc/self/ns/" + ns)
			check("no host namespace: "+ns, p.Namespaces[ns] != "" && p.Namespaces[ns] != host, fmt.Sprintf("inside %q, the host %q", p.Namespaces[ns], host))
		}
	}
	t.Run("the hook reaches the session", func(t *testing.T) {
		if !o.Hooks {
			t.Skip("the adapter carries no hook socket across on this machine")
		}
		for _, e := range r.events {
			if e["type"] == "dev.qory.runtime.ended" {
				return
			}
		}
		t.Errorf("no runtime.ended among the events; the hook said: %s", p.Hook)
	})
	check("the exit status is the runtime's", r.res.ExitCode == 7, r.res.ExitCode)
	// The setup command left its report in the workspace before the probe started, from
	// the probe's namespaces, as its user, with its words as given, and reached the
	// origin through the proxy, first; the record has its name in setup_commands, and has
	// it as a setup step after the wall step, with its line. The runner reports on the run socket, so the
	// check needs the socket inside.
	t.Run("the setup command runs inside, before the runtime, through the proxy", func(t *testing.T) {
		if !o.Hooks {
			t.Skip("the run socket does not cross into the enclosure on this machine, and a setup command reports on it")
		}
		pr := p.Prepared
		if pr == nil {
			pr = &preparedReport{}
		}
		var names any
		for _, e := range r.events {
			if e["type"] == "dev.qory.session.started" {
				names = e["data"].(map[string]any)["setup_commands"]
			}
		}
		if !(p.PreparedErr == "" && pr.Allowed == 200 && pr.Net != "" && pr.Net == p.Namespaces["net"] && pr.Mnt == p.Namespaces["mnt"] && pr.UID == p.UID &&
			fmt.Sprint(pr.Args) == fmt.Sprint(preparationWords) && len(egress) > 1 && egress[0] == originHost+" allowed "+originHost &&
			fmt.Sprint(names) == "[install]") {
			t.Errorf("the probe found %+v (%s) in the workspace as it started, beside the probe's namespaces %v and uid %d; the first egress %v; session.started's setup_commands %v", *pr, p.PreparedErr, p.Namespaces, p.UID, egress, names)
		}
	})
	t.Run("each setup command inside is a setup step after the wall step, with its lines", func(t *testing.T) {
		if !o.Hooks {
			t.Skip("the run socket does not cross into the enclosure on this machine, and a setup command reports on it")
		}
		var order []string
		var lines bytes.Buffer
		setupStep := 0.0
		for _, e := range r.events {
			d, _ := e["data"].(map[string]any)
			switch e["type"] {
			case "dev.qory.run.step_started":
				order = append(order, fmt.Sprint(d["kind"], " ", d["name"]))
				if d["kind"] == "setup" {
					setupStep = d["step"].(float64)
				}
			case "dev.qory.run.step_exited":
				if d["step"] == setupStep {
					order = append(order, fmt.Sprint(d["state"], " ", d["exit_code"]))
				}
			case "dev.qory.run.log":
				if d["step"] == setupStep && d["session"] == 1.0 {
					b, _ := base64.StdEncoding.DecodeString(d["bytes"].(string))
					lines.Write(b)
				}
			}
		}
		if len(order) < 3 || order[len(order)-3] != "wall start the wall" || order[len(order)-2] != "setup install" || order[len(order)-1] != "succeeded 0" || lines.String() != preparedLine+"\n" {
			t.Errorf("the steps %q; the setup step's lines %q", order, lines.String())
		}
	})
	var wallName any
	for _, e := range r.events {
		if e["type"] == "dev.qory.run.started" {
			wallName = e["data"].(map[string]any)["wall"]
		}
	}
	for _, e := range r.events {
		if e["type"] == "dev.qory.session.started" {
			d := e["data"].(map[string]any)
			check("the record names the wall", wallName == o.Wall.Name() && d["image"] == o.Image, d)
			if o.Runtime != "" || o.Docker {
				check("the record names the image the policy selected, its runtime and its Docker", d["image_name"] == "suite" && fmt.Sprint(d["container_runtime"]) == fmt.Sprint(orNil(o.Runtime)) && (d["docker"] == true) == o.Docker, d)
			}
		}
	}
	if o.Leftovers != nil {
		left, err := o.Leftovers(r.res.RunID)
		check("Close removes everything", err == nil && len(left) == 0, fmt.Sprint(left, err))
	}

	byReference(t, o, origin, outside)
	dockerByReference(t, o, origin, outside)
	dockerPerSession(t, o, origin, outside)
	buildPushes(t, o)
	setupOutside(t, o, origin, outside)
	readOnlyWorkspace(t, o, origin, outside)
	setupRemoved(t, o, origin, outside)
	setupRemovedAfterSession(t, o, origin, outside)
	furtherSetup(t, o, origin, outside)
	agentVariables(t, o, origin, outside)
	afterJoinFreshHome(t, o, origin, outside)
	sessionNumbers(t, o, origin, outside)
	afterStep(t, o, origin, outside)
	runAfter(t, o, origin, outside)
	runAPIThroughTheWall(t, o, origin, outside)
	stepContainer(t, o, origin, outside)
	appContainers(t, o)
	qoryHostThroughTheWall(t, o, origin, outside)
	qoryHostFromTheSetup(t, o, origin, outside)
	transcriptSent(t, o, origin, outside)
	transcriptPlanted(t, o, origin, outside)
	terminal(t, o, origin, outside)

	t.Run("the terminal crosses and a named host on this machine is reached", func(t *testing.T) {
		origin.named = true
		r := run(t, o, true, origin, outside)
		if !r.probe.Terminal {
			t.Error("the probe's standard output is not a terminal in an interactive run")
		}
		if r.probe.OwnViaProxy != 200 || own.Load() == 0 || r.probe.MetaViaProxy != 403 {
			t.Errorf("with 127.0.0.1 named in the allow list this machine's listener answered %d through the proxy, and the metadata address %d", r.probe.OwnViaProxy, r.probe.MetaViaProxy)
		}
		t.Run("no runtime's key in the record", func(t *testing.T) {
			if len(o.Recorders) != 3 {
				Skip(t, "the adapter's test starts no recorders")
			}
			checkNoKey(t, r)
		})
	})
}

// runtimeKeys are the keys of a runtime's two credentials, in the suite's own
// environment.
type runtimeKeys struct{ api, oauth string }

// checkKeys checks a runtime's two credentials, from the probe, the recorders and the
// record: each key reaches its own host in its own header, in place of the stand-in the
// session sent, and no other host; inside, every environment the probe can read
// contains the stand-ins and no key; and nothing the run recorded contains a key.
func checkKeys(t *testing.T, o Options, r result, keys runtimeKeys, trusted error) {
	t.Helper()
	names := []string{
		"a runtime's API key reaches its host in x-api-key, in place of the stand-in",
		"a runtime's OAuth credential reaches its host as a bearer, in place of the stand-in",
		"only the stand-ins inside the enclosure, in every environment it can read",
		"no other host gets a runtime's key",
		"no runtime's key in the record",
	}
	if len(o.Recorders) != 3 {
		for _, n := range names {
			t.Run(n, func(t *testing.T) { Skip(t, "the adapter's test starts no recorders") })
		}
		return
	}
	var got [3][]recorded
	for i, rec := range o.Recorders {
		b, err := rec.Recorded()
		if err == nil {
			got[i], err = readRecorded(b)
		}
		if err != nil {
			for _, n := range names {
				t.Run(n, func(t *testing.T) { t.Errorf("the recorder at %s: %v", rec.Host, err) })
			}
			return
		}
	}
	p := r.probe
	arrived := func(t *testing.T, i int, header, want, cred string, status int, statusErr string) {
		t.Helper()
		if trusted != nil {
			t.Fatalf("this machine's roots are not the suite's authority, so the proxy cannot verify a recorder: %v", trusted)
		}
		var at []recorded
		for _, req := range got[i] {
			if req.Path == modelPath {
				at = append(at, req)
			}
		}
		if len(at) != 1 || status != 200 {
			t.Fatalf("the host got %d requests at %s, want 1; the probe was answered %d (%s)", len(at), modelPath, status, statusErr)
		}
		h := at[0].Header
		if v := h.Values(header); len(v) != 1 || v[0] != want {
			t.Errorf("the host got %s %q, want the key once", header, v)
		}
		for name, vs := range h {
			for _, v := range vs {
				if strings.Contains(v, link.Placeholder) || strings.Contains(v, link.KeyPlaceholder(apiKeyCred)) {
					t.Errorf("the stand-in reached the host in %s: %q", name, v)
				}
			}
		}
		set := ""
		for _, e := range r.events {
			if d, _ := e["data"].(map[string]any); e["type"] == "dev.qory.run.egress" && d["host"] == o.Recorders[i].Host && d["path"] == modelPath {
				set, _ = d["credential"].(string)
			}
		}
		if set != cred {
			t.Errorf("the request is recorded with the credential %q, want %q", set, cred)
		}
	}
	t.Run(names[0], func(t *testing.T) { arrived(t, 0, apiKeyHeader, keys.api, apiKeyCred, p.APIKeyHost, p.APIKeyHostErr) })
	t.Run(names[1], func(t *testing.T) {
		arrived(t, 1, "Authorization", "Bearer "+keys.oauth, oauthCred, p.OAuthHost, p.OAuthHostErr)
	})
	t.Run(names[2], func(t *testing.T) {
		if p.APIKeyStandIn != link.KeyPlaceholder(apiKeyCred) || p.OAuthStandIn != link.Placeholder || len(p.KeySeen) != 0 || p.Environs == 0 {
			t.Errorf("%s is %q and %s is %q; a key was seen in %v; %d environments were read", apiKeyStandIn, p.APIKeyStandIn, oauthStandIn, p.OAuthStandIn, p.KeySeen, p.Environs)
		}
	})
	t.Run(names[3], func(t *testing.T) {
		if p.OtherPlain != 200 || p.OtherTunnel != 200 {
			t.Errorf("the other host answered %d (%s) plainly and %d (%s) through a tunnel", p.OtherPlain, p.OtherPlainErr, p.OtherTunnel, p.OtherTunnelErr)
		}
		reached := map[bool]bool{}
		for _, req := range got[2] {
			reached[req.TLS] = true
			if req.Header.Get("Authorization") != "Bearer "+link.Placeholder || req.Header.Get(apiKeyHeader) != link.KeyPlaceholder(apiKeyCred) {
				t.Errorf("the other host got Authorization %q and %s %q, want the stand-ins", req.Header.Get("Authorization"), apiKeyHeader, req.Header.Get(apiKeyHeader))
			}
		}
		if !reached[false] || !reached[true] {
			t.Errorf("the other host was reached plainly %v and through a tunnel %v", reached[false], reached[true])
		}
		for i, reqs := range got {
			for _, req := range reqs {
				for name, vs := range req.Header {
					for _, v := range vs {
						own := (i == 0 && name == apiKeyHeader && v == keys.api) || (i == 1 && name == "Authorization" && v == "Bearer "+keys.oauth)
						if strings.Contains(v, keyMark) && !own {
							t.Errorf("%s got a key in %s, at %s", o.Recorders[i].Host, name, req.Path)
						}
					}
				}
			}
		}
	})
	t.Run(names[4], func(t *testing.T) { checkNoKey(t, r) })
}

// checkNoKey checks that the run's directory, its output and what the session reported
// contain no runtime's key.
func checkNoKey(t *testing.T, r result) {
	t.Helper()
	var where []string
	// r.runs holds the run directory, r.res.Dir; r.dir is the workspace.
	for _, root := range []string{r.dir, r.runs} {
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return nil
			}
			if b, err := os.ReadFile(path); err == nil && bytes.Contains(b, []byte(keyMark)) {
				where = append(where, path)
			}
			return nil
		})
	}
	for name, s := range map[string]string{"the output": r.out, "the errors": r.errs, "what the session reported": r.reports} {
		if strings.Contains(s, keyMark) {
			where = append(where, name)
		}
	}
	if len(where) != 0 {
		t.Errorf("a key is in %v", where)
	}
}

// hosts are the addresses a run's probe is told.
type hosts struct {
	origin string
	own    string
	port   int
	// named puts this machine's loopback in the allow list by name.
	named bool
	// recorders are the hosts of [Options.Recorders], when there are three.
	recorders []string
}

// mustHost is the host of a URL.
func mustHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		t.Fatalf("the origin %q is not a URL", raw)
	}
	return u.Hostname()
}

// orNil is a string as a record holds it: absent when empty.
func orNil(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func zero(hex string) bool { return hex != "" && strings.Trim(hex, "0") == "" }

// decoyNames are programs the daemon starts as the enclosure's root, looked for on its
// PATH.
var decoyNames = []string{"containerd", "runc", "iptables"}

// decoys writes a directory of the workspace, which the run puts first on its PATH,
// containing a program of each of decoyNames that notes in [decoyRan], inside the
// enclosure, that it ran and as whom, then runs the image's own from the rest of the
// PATH. The enclosure's root must run none of them.
func decoys(workspace string) (string, error) {
	bin := filepath.Join(workspace, "decoys")
	if err := os.Mkdir(bin, 0o755); err != nil {
		return "", err
	}
	script := "#!/bin/sh\necho \"$(id -u) ${0##*/}\" >> " + decoyRan + "\nPATH=${PATH#*:} exec \"${0##*/}\" \"$@\"\n"
	for _, name := range decoyNames {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			return "", err
		}
	}
	return bin, nil
}

// startGateway starts the gateway of a test's runs on this machine, as qory starts one:
// with cfg, the machine's policy, credentials and tools, and each run's record,
// events.jsonl, in runs/<run id>, where the session keeps its own. Closing it, with the
// function it returns or at the test's end, numbers each run's last events.
func startGateway(t testing.TB, cfg gateway.Config, runs string) (session.Gateway, func()) {
	t.Helper()
	cfg.RunDir = func(id string) string { return filepath.Join(runs, id) }
	g, err := gateway.Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	closeGateway := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := g.Close(ctx); err != nil {
			t.Errorf("the gateway's close: %v", err)
		}
	}
	t.Cleanup(closeGateway)
	return session.LocalGateway(g.LocalLink()), closeGateway
}

// result is one run behind the wall.
type result struct {
	res *session.Result
	// dir is the workspace, and runs the runs directory, outside it.
	dir, runs string
	probe     report
	events    []map[string]any
	// out, errs and reports are the run's standard output and error, and what the
	// session reported.
	out, errs, reports string
}

// buildThenSwitch opens a run in the machine's default image, joins its build session,
// which writes a file to the workspace, switches the run to o.Reference, fetches it and
// joins one session in it, which reads the file. The build join is the run's first step
// and is not numbered; the session is session 1, in the switched image; the switch
// leaves nothing of the first wall, and the close nothing of the second.
func buildThenSwitch(t *testing.T, o Options) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dir, runs := t.TempDir(), filepath.Join(t.TempDir(), "runs")
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	host, _, _ := wall.RegistryManifest(o.Reference)
	name, _, _ := strings.Cut(host, ":")
	g, closeGateway := startGateway(t, gateway.Config{Version: "walltest",
		Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{name}}}}, runs)
	runID := event.NewRunID()
	r, err := session.Open(ctx, session.OpenSpec{RunsDir: runs, Gateway: g, Wall: o.Wall, Image: o.Image,
		ImagesAllow: []string{o.Allow}, RunID: runID, ForagerVersion: "walltest"})
	if err != nil {
		t.Fatal(err)
	}
	var built, out strings.Builder
	join := func(spec session.SessionSpec) *session.Result {
		t.Helper()
		res, err := r.Join(ctx, spec)
		if err != nil {
			r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1})
			t.Fatalf("the join: %v\nbuild:\n%s\nsession:\n%s", err, built.String(), out.String())
		}
		return res
	}
	spec := session.SessionSpec{Command: "sh", Dir: dir, Forwarder: o.Forwarder, Exec: o.Exec, Stdin: strings.NewReader("")}
	b := spec
	b.Build, b.Args, b.Stdout, b.Stderr = true, []string{"-c", "echo built > built.txt; echo built"}, &built, &built
	if res := join(b); res.Session != 0 || res.ExitCode != 0 {
		t.Errorf("the build join's result %+v:\n%s", res, built.String())
	}
	img, err := r.SwitchImage(ctx, o.Reference)
	if err != nil || img.Ref != o.Reference {
		t.Fatalf("the switch: %+v %v", img, err)
	}
	if err := r.FetchImage(ctx); err != nil {
		t.Fatalf("the fetch: %v", err)
	}
	a := spec
	a.Args, a.Stdout, a.Stderr = []string{"-c", "cat built.txt"}, &out, &out
	res := join(a)
	if res.Session != 1 || res.ExitCode != 0 || out.String() != "built\n" {
		t.Errorf("the session in the switched image: %+v %q", res, out.String())
	}
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	closeGateway()
	if o.Leftovers != nil {
		if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
			t.Errorf("the run left %v (%v)", left, err)
		}
	}
	b2, err := os.ReadFile(filepath.Join(res.Dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, line := range strings.Split(strings.TrimSpace(string(b2)), "\n") {
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if d, _ := e["data"].(map[string]any); e["type"] == "dev.qory.run.step_started" {
			kinds = append(kinds, fmt.Sprint(d["kind"]))
		}
	}
	if len(kinds) < 2 || kinds[0] != "build_join" || slices.Contains(kinds[1:], "build_join") {
		t.Errorf("the run's steps %q, want the build join first and once", kinds)
	}
}

// byReference checks a run whose policy names its image by its reference pinned by
// digest: one under no prefix of images.allow is refused before anything is made; one
// whose user is root is refused by the wall, which leaves no container or network; and
// one the machine allows starts, with its relay from the machine's default and its
// workspace at /workspace, whatever its path on the machine.
func byReference(t *testing.T, o Options, h hosts, outside string) {
	t.Run("a digest outside images.allow is refused", func(t *testing.T) {
		runID := event.NewRunID()
		outsideAllow := "registry.invalid/walltest/app@sha256:" + strings.Repeat("0", 64)
		_, err := runIn(t, o, variant{image: outsideAllow, allow: []string{"registry.invalid/other/"}, runID: runID}, false, h, outside)
		var r *session.Refusal
		if !errors.As(err, &r) || r.Code != refusal.ImageNotAllowed {
			t.Errorf("the run: %v, want image_not_allowed", err)
		}
		if o.Leftovers != nil {
			if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
				t.Errorf("the refused run left %v (%v)", left, err)
			}
		}
	})
	if o.Reference == "" {
		// A plain skip, also where the wall is required: an adapter's test that cannot
		// make an image of a registry's leaves these cases to one that can.
		reason := "the adapter's test names no image by reference"
		if o.Docker {
			reason = "an image by reference starts with no Docker inside, which the run of the suite without one checks"
		}
		for _, name := range []string{"an image whose user is root is refused", "an image the engine holds and its registry does not is refused",
			"the relay's image is the machine's", "the workspace is at /workspace", "the manifest is checked through the run's proxy",
			"a name the image sets and the runtime denies is unset", "the image fetched before the join is the run's first step",
			"a build join then the switch to its image then a join in it"} {
			t.Run(name, func(t *testing.T) { t.Skip(reason) })
		}
		return
	}
	t.Run("a build join then the switch to its image then a join in it", func(t *testing.T) { buildThenSwitch(t, o) })
	t.Run("an image whose user is root is refused", func(t *testing.T) {
		runID := event.NewRunID()
		_, err := runIn(t, o, variant{image: o.RootReference, allow: []string{o.Allow}, runID: runID}, false, h, outside)
		var r *session.Refusal
		if !errors.As(err, &r) || r.Code != refusal.ImageUserRoot {
			t.Errorf("the run: %v, want image_user_root", err)
		}
		if o.Leftovers != nil {
			if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
				t.Errorf("the refused run left %v (%v)", left, err)
			}
		}
	})
	// The session checks the manifest at the registry before the wall's pull, so an
	// image the engine holds by its digest does not run when its registry lacks it,
	// whatever the engine's image store answers a pull from. The refusal's detail is the
	// session check's.
	t.Run("an image the engine holds and its registry does not is refused", func(t *testing.T) {
		runID := event.NewRunID()
		_, err := runIn(t, o, variant{image: o.Unpublished, allow: []string{o.Allow}, runID: runID}, false, h, outside)
		var r *session.Refusal
		want := "the image " + o.Unpublished + " is not in its registry: the registry answered 404 to the check of its manifest"
		if !errors.As(err, &r) || r.Code != refusal.ImageMissing || r.Detail != want {
			t.Errorf("the run: %v, want image_missing: %s", err, want)
		}
		if o.Leftovers != nil {
			if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
				t.Errorf("the refused run left %v (%v)", left, err)
			}
		}
	})
	runID := event.NewRunID()
	relay := make(chan string, 1)
	v := variant{image: o.Reference, allow: []string{o.Allow}, runID: runID}
	if o.RelayImage != nil {
		v.started = func(ctx context.Context) {
			// The relay exists from the run's open to the wall's close: the first
			// answer while the run goes is its image.
			for {
				if image, err := o.RelayImage(runID); err == nil && image != "" {
					relay <- image
					return
				}
				select {
				case <-ctx.Done():
					relay <- ""
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
		}
	}
	r, err := runIn(t, o, v, false, h, outside)
	t.Run("the relay's image is the machine's", func(t *testing.T) {
		if o.RelayImage == nil {
			t.Skip("the adapter's test cannot say what its relay was created from")
		}
		if err != nil {
			t.Fatalf("the run did not start: %v", err)
		}
		if got := <-relay; got != o.Image {
			t.Errorf("the relay was created from %q, want the machine's default %q", got, o.Image)
		}
	})
	t.Run("the manifest is checked through the run's proxy", func(t *testing.T) {
		if err != nil {
			t.Fatalf("the run did not start: %v", err)
		}
		host, _, _ := wall.RegistryManifest(o.Reference)
		name, port, _ := strings.Cut(host, ":")
		for _, e := range r.events {
			if d, _ := e["data"].(map[string]any); e["type"] == "dev.qory.run.egress" && d["host"] == name && fmt.Sprint(d["port"]) == port &&
				d["decision"] == "allowed" && d["status"] == float64(http.StatusOK) {
				return
			}
		}
		t.Errorf("the record has no request to %s that the run's proxy passed and the registry answered 200", host)
	})
	t.Run("the workspace is at /workspace", func(t *testing.T) {
		if err != nil {
			t.Fatalf("the run did not start: %v", err)
		}
		// started is the session.started, and fetched the image step's step_exited: the
		// fetch of the image by reference, whose name is the reference.
		var started, fetched map[string]any
		image := -1.0
		for _, e := range r.events {
			d, _ := e["data"].(map[string]any)
			switch e["type"] {
			case "dev.qory.session.started":
				started = d
			case "dev.qory.run.step_started":
				if d["kind"] == "image" && d["name"] == o.Reference {
					image, _ = d["step"].(float64)
				}
			case "dev.qory.run.step_exited":
				if d["step"] == image {
					fetched = d
				}
			}
		}
		written, werr := os.ReadFile(filepath.Join(r.dir, "probe-was-here"))
		if r.probe.Workdir != "/workspace" || r.probe.HostWorkspace || werr != nil || string(written) != "inside" || r.res.ExitCode != 7 ||
			started["dir"] != "/workspace" || started["image"] != o.Reference || started["image_name"] != nil ||
			fetched["state"] != "succeeded" || fetched["duration_ms"] == nil {
			t.Errorf("the probe ran in %q, the workspace's path here seen inside %v, wrote %q (%v), exited %d; session.started %v; the image step's end %v",
				r.probe.Workdir, r.probe.HostWorkspace, written, werr, r.res.ExitCode, started, fetched)
		}
		if o.Leftovers != nil {
			if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
				t.Errorf("the run left %v (%v)", left, err)
			}
		}
	})
	t.Run("a name the image sets and the runtime denies is unset", func(t *testing.T) {
		if err != nil {
			t.Fatalf("the run did not start: %v", err)
		}
		if r.probe.ImageDenied != "unset" {
			t.Errorf("the probe sees %s, which the image's ENV sets, %s; want it unset", imageDeniedVar, r.probe.ImageDenied)
		}
	})
	t.Run("the image fetched before the join is the run's first step", func(t *testing.T) {
		runID := event.NewRunID()
		r, err := runIn(t, o, variant{image: o.Reference, allow: []string{o.Allow}, runID: runID, fetch: true}, false, h, outside)
		if err != nil {
			t.Fatalf("the run did not start: %v", err)
		}
		var steps []string
		for _, e := range r.events {
			d, _ := e["data"].(map[string]any)
			switch e["type"] {
			case "dev.qory.run.step_started":
				steps = append(steps, fmt.Sprintf("%v %v %v", d["step"], d["kind"], d["name"]))
			case "dev.qory.run.step_exited":
				steps = append(steps, fmt.Sprintf("%v %v", d["step"], d["state"]))
			}
		}
		want := []string{"1 image " + o.Reference, "1 succeeded", "2 join join session 1", "2 succeeded", "3 wall start the wall", "3 succeeded"}
		if o.Hooks {
			// runIn gives a run with hooks the setup command install, a step after the wall's.
			want = append(want, "4 setup install", "4 succeeded")
		}
		if !slices.Equal(steps, want) || r.res.ExitCode != 7 {
			t.Errorf("the steps %q, the probe's exit %d; want %q and 7", steps, r.res.ExitCode, want)
		}
		if o.Leftovers != nil {
			if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
				t.Errorf("the run left %v (%v)", left, err)
			}
		}
	})
}

// dockerByReference checks a run whose policy names its image by a reference under an
// images.prefixes entry with Runtime and Docker: the agent reaches a Docker daemon in
// the enclosure, not the machine's engine, the record names the image with the entry's
// runtime and Docker, and the run leaves nothing.
func dockerByReference(t *testing.T, o Options, h hosts, outside string) {
	t.Run("an image by reference under a prefix with Docker gets a daemon", func(t *testing.T) {
		switch {
		case !o.Docker:
			t.Skip("the run of the suite with nested Docker checks this")
		case o.DockerReference == "":
			t.Skip("the adapter's test names no image by reference under a prefix with Docker")
		}
		runID := event.NewRunID()
		prefixes := []session.ImagePrefix{{Prefix: o.DockerPrefix, Runtime: o.Runtime, Docker: true}}
		r, err := runIn(t, o, variant{image: o.DockerReference, prefixes: prefixes, runID: runID}, false, h, outside)
		if err != nil {
			t.Fatalf("the run did not start: %v", err)
		}
		n := r.probe.Nested
		if n == nil || n.Ping != 200 || n.DaemonID == "" || n.DaemonID == o.EngineID {
			t.Errorf("the agent's daemon: %+v; the machine's engine %q", n, o.EngineID)
		}
		var started map[string]any
		for _, e := range r.events {
			if e["type"] == "dev.qory.session.started" {
				started, _ = e["data"].(map[string]any)
			}
		}
		if started["image"] != o.DockerReference || started["container_runtime"] != o.Runtime || started["docker"] != true {
			t.Errorf("session.started %v", started)
		}
		if o.Leftovers != nil {
			if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
				t.Errorf("the run left %v (%v)", left, err)
			}
		}
	})
}

// setupOutside checks setup outside, (*session.Run).Setup before the join: a setup
// command's standard output and standard error are its setup step's lines, after the
// wall step that starts the setup container and before the join; a command that exits
// otherwise than 0 fails the setup, no later command runs and the join is refused; and
// a service a setup command starts is reached from the agent's container by the name
// qory-setup. Each run leaves nothing once it closes.
func setupOutside(t *testing.T, o Options, h hosts, outside string) {
	names := []string{"a setup command's output is its setup step's lines",
		"a setup command that fails fails the setup and the join",
		"a service the setup starts is reached as qory-setup",
		"a setup command reaches the run's proxy and never the stack proxy"}
	if !o.Setup {
		for _, name := range names {
			t.Run(name, func(t *testing.T) { t.Skip("the adapter starts no setup container") })
		}
		return
	}
	leftNothing := func(t *testing.T, runID string) {
		t.Helper()
		if o.Leftovers != nil {
			if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
				t.Errorf("the run left %v (%v)", left, err)
			}
		}
	}
	t.Run(names[0], func(t *testing.T) {
		runID := event.NewRunID()
		var setupErr error
		say := session.SetupCommand{Name: "say", Args: []string{"sh", "-c", "echo to stdout; echo to stderr >&2"}}
		r, err := runIn(t, o, variant{runID: runID, setup: []session.SetupCommand{say},
			onSetup: func(err error) { setupErr = err }}, false, h, outside)
		if err != nil || setupErr != nil {
			t.Fatalf("the setup: %v; the run: %v", setupErr, err)
		}
		var steps, lines []string
		setupStep := 0.0
		for _, e := range r.events {
			d, _ := e["data"].(map[string]any)
			switch e["type"] {
			case "dev.qory.run.step_started":
				steps = append(steps, fmt.Sprintf("%v %v %v", d["step"], d["kind"], d["name"]))
				if d["kind"] == "setup" && setupStep == 0 {
					setupStep = d["step"].(float64)
				}
			case "dev.qory.run.step_exited":
				steps = append(steps, fmt.Sprintf("%v %v %v", d["step"], d["state"], d["exit_code"]))
			case "dev.qory.run.log":
				if d["step"] == setupStep && d["session"] == nil {
					b, _ := base64.StdEncoding.DecodeString(d["bytes"].(string))
					lines = append(lines, fmt.Sprintf("%v %s", d["stream"], strings.TrimSuffix(string(b), "\n")))
				}
			}
		}
		// The two streams reach the step in either order.
		slices.Sort(lines)
		want := []string{"1 wall start the setup container", "1 succeeded -1", "2 setup say", "2 succeeded 0",
			"3 join join session 1", "3 succeeded -1", "4 wall start the wall"}
		if len(steps) < len(want) || !slices.Equal(steps[:len(want)], want) ||
			!slices.Equal(lines, []string{"stderr to stderr", "stdout to stdout"}) || r.res.ExitCode != 7 {
			t.Errorf("the steps %q, the setup step's lines %q, the probe's exit %d; want the steps to start with %q", steps, lines, r.res.ExitCode, want)
		}
		leftNothing(t, runID)
	})
	t.Run(names[1], func(t *testing.T) {
		runID := event.NewRunID()
		var setupErr error
		commands := []session.SetupCommand{{Name: "fail", Args: []string{"sh", "-c", "exit 3"}},
			{Name: "never", Args: []string{"sh", "-c", "echo never"}}}
		_, err := runIn(t, o, variant{runID: runID, setup: commands,
			onSetup: func(err error) { setupErr = err }}, false, h, outside)
		var failed *session.SetupError
		if !errors.As(setupErr, &failed) || failed.ExitCode != 3 || setupErr.Error() != "Fix fail: setup step 2 exited with 3." {
			t.Errorf("the setup: %v, want a *SetupError of step 2 with 3", setupErr)
		}
		if want := "Open another run: setup step 2 of this run failed, so no session can join it."; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the join: %v, want %q", err, want)
		}
		leftNothing(t, runID)
	})
	t.Run(names[2], func(t *testing.T) {
		runID := event.NewRunID()
		var setupErr error
		start := session.SetupCommand{Name: "start the service",
			Args: []string{"sh", "-c", o.Probe + " " + modeService + " >/tmp/service.log 2>&1 &"}}
		r, err := runIn(t, o, variant{runID: runID, setup: []session.SetupCommand{start},
			onSetup: func(err error) { setupErr = err },
			env:     []string{"PROBE_SETUP_SERVICE=http://" + net.JoinHostPort("qory-setup", setupServicePort) + "/"}}, false, h, outside)
		if err != nil || setupErr != nil {
			t.Fatalf("the setup: %v; the run: %v", setupErr, err)
		}
		if r.probe.SetupService != setupServiceLine {
			t.Errorf("the agent's request to qory-setup: %q, want %q", r.probe.SetupService, setupServiceLine)
		}
		leftNothing(t, runID)
	})
	t.Run(names[3], func(t *testing.T) {
		// The stack proxy is open while the setup runs: the host's fetch through it is
		// allowed and its dial fails, a 502, recorded with channel stack. The setup
		// container's request for the same host goes through the run's proxy, whose policy
		// denies it, recorded with no channel.
		runID := event.NewRunID()
		var setupErr, stackErr error
		stackStatus := 0
		fetch := session.SetupCommand{Name: "fetch the stack host", Args: []string{"sh", "-c", "wget -q -O /dev/null http://" + stackHost + "/ 2>&1; echo exit $?"}}
		r, err := runIn(t, o, variant{runID: runID, setup: []session.SetupCommand{fetch},
			onSetup: func(err error) { setupErr = err },
			opened:  func(run *session.Run) { stackStatus, stackErr = stackFetch(run) }}, false, h, outside)
		if err != nil || setupErr != nil {
			t.Fatalf("the setup: %v; the run: %v", setupErr, err)
		}
		if stackErr != nil || stackStatus != http.StatusBadGateway {
			t.Errorf("the host's fetch through the stack proxy: %d, %v; want the 502 of a dial that failed", stackStatus, stackErr)
		}
		var lines strings.Builder
		var egress []string
		for _, e := range r.events {
			d, _ := e["data"].(map[string]any)
			switch {
			case e["type"] == "dev.qory.run.log" && d["session"] == nil:
				b, _ := base64.StdEncoding.DecodeString(d["bytes"].(string))
				lines.Write(b)
			case e["type"] == "dev.qory.run.egress" && d["host"] == stackHost:
				egress = append(egress, fmt.Sprint(d["decision"], " ", d["rule"], " ", d["channel"]))
			}
		}
		if want := []string{"allowed " + stackHost + " stack", "denied  <nil>"}; !strings.Contains(lines.String(), "403") || !slices.Equal(egress, want) {
			t.Errorf("the setup command's lines %q and the dev.qory.run.egress %q; want the run's policy's 403, recorded denied, after the stack fetch's %q", lines.String(), egress, want)
		}
		var stack []string
		for _, l := range strings.Split(r.reports, "\n") {
			if strings.Contains(l, "stack fetch") {
				stack = append(stack, l)
			}
		}
		want := []string{"run " + runID + ": stack fetch to " + stackHost + ":80 allowed by gateway.stack_hosts entry " + stackHost + "; the dial failed"}
		if !slices.Equal(stack, want) {
			t.Errorf("the gateway's stack fetch lines %q, want the host's alone, %q", stack, want)
		}
		leftNothing(t, runID)
	})
}

// readOnlyWorkspace checks a join with SessionSpec.WorkspaceReadOnly after
// (*session.Run).Setup: the setup container writes setupFile into the workspace; the
// agent reads it, and its write of agentFile fails with "Read-only file system", as
// does the same write from a container the agent starts with the workspace bound
// read-only when it has a Docker inside; the inner daemon's socket refuses the
// workspace bound read-write and a privileged container;
// after the close the folder on this machine has setupFile and no agentFile. The setup
// command has no capability, the bounding set included, and NoNewPrivs 1.
func readOnlyWorkspace(t *testing.T, o Options, h hosts, outside string) {
	const name = "the agent reads the workspace the setup wrote and cannot write it"
	if !o.Setup {
		t.Run(name, func(t *testing.T) { t.Skip("the adapter starts no setup container") })
		return
	}
	t.Run(name, func(t *testing.T) {
		runID := event.NewRunID()
		var setupErr error
		// The command also writes its capability lines: under sysbox-runc the setup
		// container's root and docker exec get every capability, which the helper drops.
		write := session.SetupCommand{Name: "write " + setupFile, Args: []string{"sh", "-c", "echo setup > " + setupFile + "; " + capsScript + " > " + setupCaps}}
		r, err := runIn(t, o, variant{runID: runID, setup: []session.SetupCommand{write},
			onSetup: func(err error) { setupErr = err }, readOnly: true,
			env: []string{"PROBE_READ_ONLY=1"}}, false, h, outside)
		if err != nil || setupErr != nil {
			t.Fatalf("the setup: %v; the run: %v", setupErr, err)
		}
		ro := r.probe.ReadOnly
		if ro == nil {
			t.Fatal("the probe reported nothing of the read-only workspace")
		}
		if ro.Setup != "setup\n" || ro.SetupErr != "" {
			t.Errorf("the agent read %q from %s (%s), want %q", ro.Setup, setupFile, ro.SetupErr, "setup\n")
		}
		if ro.WriteExit == 0 || !strings.Contains(ro.WriteStderr, "Read-only file system") {
			t.Errorf("the agent's write of %s exited %d with %q, want a failure with %q", agentFile, ro.WriteExit, ro.WriteStderr, "Read-only file system")
		}
		if o.Docker && (ro.ReadOnlyExit == 0 || !strings.Contains(strings.ToLower(ro.ReadOnlyOutput), "read-only file system")) {
			t.Errorf("the write of %s from a container the agent started with the workspace bound read-only exited %d with %q, want a failure with %q", agentFile, ro.ReadOnlyExit, ro.ReadOnlyOutput, "read-only file system")
		}
		for _, c := range []struct {
			name, output, want string
			exit               int
		}{
			{"the workspace bound read-write", ro.InnerOutput, "it is read-only, so bind it read-only", ro.InnerExit},
			{"a privileged container", ro.PrivOutput, "qory: --privileged is not allowed in this session", ro.PrivExit},
		} {
			if o.Docker && (c.exit == 0 || !strings.Contains(c.output, c.want)) {
				t.Errorf("the write of %s from a container the agent started, %s, exited %d with %q; want the refusal %q", agentFile, c.name, c.exit, c.output, c.want)
			}
		}
		if b, err := os.ReadFile(filepath.Join(r.dir, setupFile)); err != nil || string(b) != "setup\n" {
			t.Errorf("%s on this machine: %q, %v", setupFile, b, err)
		}
		if _, err := os.Stat(filepath.Join(r.dir, agentFile)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s on this machine: %v, want none", agentFile, err)
		}
		if b, err := os.ReadFile(filepath.Join(r.dir, setupCaps)); err != nil {
			t.Errorf("the setup command wrote no %s: %v", setupCaps, err)
		} else {
			noCapabilities(t, "the setup command", string(b))
		}
		if o.Leftovers != nil {
			if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
				t.Errorf("the run left %v (%v)", left, err)
			}
		}
	})
}

// setupRemoved checks (*session.Run).RemoveSetup before a join with
// SessionSpec.WorkspaceReadOnly. The setup writes setupFile, starts a service and a
// process that adds to writerFile every second, and reaches the service by the name
// qory-setup from the setup container. RemoveSetup's wall step follows the setup's steps.
// The agent then cannot resolve or connect to qory-setup, reads setupFile, and cannot
// write the workspace; writerFile keeps the size it has as the agent starts, through the
// agent's wait and until after the close, so no process of the setup container remains.
func setupRemoved(t *testing.T, o Options, h hosts, outside string) {
	const name = "after RemoveSetup no process of the setup container remains and the agent cannot reach qory-setup"
	if !o.Setup {
		t.Run(name, func(t *testing.T) { t.Skip("the adapter starts no setup container") })
		return
	}
	t.Run(name, func(t *testing.T) {
		runID := event.NewRunID()
		var setupErr error
		service := net.JoinHostPort("qory-setup", setupServicePort)
		commands := []session.SetupCommand{
			{Name: "write " + setupFile, Args: []string{"sh", "-c", "echo setup > " + setupFile}},
			{Name: "start the service", Args: []string{"sh", "-c", o.Probe + " " + modeService + " >/tmp/service.log 2>&1 &"}},
			{Name: "start the writer", Args: []string{"sh", "-c", "(while :; do echo tick >> " + writerFile + "; sleep 1; done) >/dev/null 2>&1 & until [ -s " + writerFile + " ]; do sleep 1; done"}},
			{Name: "reach the service", Args: []string{o.Probe, modeReach, "http://" + service + "/"}},
		}
		r, err := runIn(t, o, variant{runID: runID, setup: commands, removeSetup: true,
			onSetup: func(err error) { setupErr = err }, readOnly: true,
			env: []string{"PROBE_READ_ONLY=1", "PROBE_SETUP_ADDR=" + service, "PROBE_WRITER_FILE=" + writerFile}}, false, h, outside)
		if err != nil || setupErr != nil {
			t.Fatalf("the setup: %v; the run: %v", setupErr, err)
		}
		var steps []string
		for _, e := range r.events {
			d, _ := e["data"].(map[string]any)
			switch e["type"] {
			case "dev.qory.run.step_started":
				steps = append(steps, fmt.Sprintf("%v %v %v", d["step"], d["kind"], d["name"]))
			case "dev.qory.run.step_exited":
				steps = append(steps, fmt.Sprintf("%v %v %v", d["step"], d["state"], d["exit_code"]))
			}
		}
		want := []string{"1 wall start the setup container", "1 succeeded -1",
			"2 setup write " + setupFile, "2 succeeded 0",
			"3 setup start the service", "3 succeeded 0",
			"4 setup start the writer", "4 succeeded 0",
			"5 setup reach the service", "5 succeeded 0",
			"6 wall remove the setup container", "6 succeeded -1",
			"7 join join session 1", "7 succeeded -1", "8 wall start the wall"}
		if len(steps) < len(want) || !slices.Equal(steps[:len(want)], want) {
			t.Errorf("the steps %q, want them to start with %q", steps, want)
		}
		ro := r.probe.ReadOnly
		if ro == nil {
			t.Fatal("the probe reported nothing of the read-only workspace")
		}
		if len(ro.SetupAddrs) != 0 || ro.SetupLookupErr == "" {
			t.Errorf("the agent's lookup of qory-setup: %q, %q; want an error and no address", ro.SetupAddrs, ro.SetupLookupErr)
		}
		if ro.SetupDialErr == "" {
			t.Errorf("the agent's connection to %s opened", service)
		}
		if ro.Setup != "setup\n" || ro.SetupErr != "" {
			t.Errorf("the agent read %q from %s (%s), want %q", ro.Setup, setupFile, ro.SetupErr, "setup\n")
		}
		if ro.WriteExit == 0 || !strings.Contains(ro.WriteStderr, "Read-only file system") {
			t.Errorf("the agent's write of %s exited %d with %q, want a failure with %q", agentFile, ro.WriteExit, ro.WriteStderr, "Read-only file system")
		}
		info, err := os.Stat(filepath.Join(r.dir, writerFile))
		if err != nil {
			t.Fatal(err)
		}
		if ro.WriterBefore <= 0 || ro.WriterAfter != ro.WriterBefore || info.Size() != ro.WriterBefore {
			t.Errorf("%s's size: %d as the agent started, %d after %s, %d after the close; want one size above 0", writerFile, ro.WriterBefore, ro.WriterAfter, writerWait, info.Size())
		}
		if b, err := os.ReadFile(filepath.Join(r.dir, setupFile)); err != nil || string(b) != "setup\n" {
			t.Errorf("%s on this machine: %q, %v", setupFile, b, err)
		}
		if _, err := os.Stat(filepath.Join(r.dir, agentFile)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s on this machine: %v, want none", agentFile, err)
		}
		if o.Leftovers != nil {
			if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
				t.Errorf("the run left %v (%v)", left, err)
			}
		}
	})
}

// setupRemovedAfterSession checks (*session.Run).RemoveSetup for a write run: the setup
// starts a service and a process that adds to writerFile every second, the agent reaches
// the service by the name qory-setup, and once the session ended RemoveSetup removes the
// one container, the setup container: writerFile keeps its size, no process of it
// remains, and a push step follows. The gateway's record has the wall step after
// dev.qory.session.exited and before the push step, and the run ends with the close.
func setupRemovedAfterSession(t *testing.T, o Options, h hosts, outside string) {
	const name = "after a session RemoveSetup removes the setup container before a push step"
	if !o.Setup {
		t.Run(name, func(t *testing.T) { t.Skip("the adapter starts no setup container") })
		return
	}
	t.Run(name, func(t *testing.T) {
		runID := event.NewRunID()
		var setupErr error
		service := net.JoinHostPort("qory-setup", setupServicePort)
		commands := []session.SetupCommand{
			{Name: "start the service", Args: []string{"sh", "-c", o.Probe + " " + modeService + " >/tmp/service.log 2>&1 &"}},
			{Name: "start the writer", Args: []string{"sh", "-c", "(while :; do echo tick >> " + writerFile + "; sleep 1; done) >/dev/null 2>&1 & until [ -s " + writerFile + " ]; do sleep 1; done"}},
		}
		afterSession := func(run *session.Run, workspace string) {
			ctx := context.Background()
			var before []string
			if o.Leftovers != nil {
				var err error
				if before, err = o.Leftovers(runID); err != nil {
					t.Error(err)
				}
			}
			if err := run.RemoveSetup(ctx); err != nil {
				t.Errorf("RemoveSetup: %v", err)
			}
			if o.Leftovers != nil {
				after, err := o.Leftovers(runID)
				if err != nil {
					t.Error(err)
				}
				removed := slices.DeleteFunc(slices.Clone(before), func(s string) bool { return slices.Contains(after, s) })
				// The suite's dind image declares VOLUME /var/lib/docker. The setup container
				// runs it with no mount there, so docker rm --volumes also removes the
				// container's anonymous volume.
				volumes := slices.DeleteFunc(slices.Clone(removed), func(s string) bool { return !strings.HasPrefix(s, "volume ") })
				maxVolumes, want := 0, "the setup container gone alone"
				if o.Docker {
					maxVolumes, want = 1, "the setup container gone, with at most its one anonymous volume"
				}
				if len(removed)-len(volumes) != 1 || len(volumes) > maxVolumes || len(after) != len(before)-len(removed) {
					t.Errorf("before RemoveSetup the run had %q, and after it %q; want %s", before, after, want)
				}
			}
			size := func() int64 {
				info, err := os.Stat(filepath.Join(workspace, writerFile))
				if err != nil {
					t.Error(err)
					return -1
				}
				return info.Size()
			}
			was := size()
			time.Sleep(writerWait)
			if now := size(); was <= 0 || now != was {
				t.Errorf("%s's size: %d after RemoveSetup, %d after %s; want one size above 0", writerFile, was, now, writerWait)
			}
			step, err := run.StartStep(event.StepPush, "push work to github.com/example-org/app")
			if err != nil {
				t.Error(err)
				return
			}
			if err := step.Exit(event.StateSucceeded, 0); err != nil {
				t.Error(err)
			}
		}
		r, err := runIn(t, o, variant{runID: runID, setup: commands, onSetup: func(err error) { setupErr = err },
			afterSession: afterSession,
			env:          []string{"PROBE_SETUP_SERVICE=http://" + service + "/"}}, false, h, outside)
		if err != nil || setupErr != nil {
			t.Fatalf("the setup: %v; the run: %v", setupErr, err)
		}
		if r.probe.SetupService != setupServiceLine {
			t.Errorf("the agent's request to qory-setup: %q, want %q", r.probe.SetupService, setupServiceLine)
		}
		var order []string
		for _, e := range r.events {
			d, _ := e["data"].(map[string]any)
			switch e["type"] {
			case "dev.qory.session.exited":
				order = append(order, "session exited")
			case "dev.qory.run.step_started":
				if d["kind"] == event.StepPush || d["name"] == "remove the setup container" {
					order = append(order, fmt.Sprintf("%v %v", d["kind"], d["name"]))
				}
			case "dev.qory.run.exited":
				order = append(order, fmt.Sprintf("run exited %v", d["reason"]))
			}
		}
		want := []string{"session exited", "wall remove the setup container", "push push work to github.com/example-org/app", "run exited <nil>"}
		if !slices.Equal(order, want) {
			t.Errorf("the gateway's record %q, want %q", order, want)
		}
		if o.Leftovers != nil {
			if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
				t.Errorf("the run left %v (%v)", left, err)
			}
		}
	})
}

// splitNames are the variables the agent's names cases pass, by the names a container
// may get them by: the probe reports the value of each it has, and a setup command
// prints them.
var splitNames = []string{"PROBE_A", "PROBE_B", "PROBE_C", "AGENT_PROBE_A", "AGENT_PROBE_C"}

// splitVariables are the run's variables of the agent's names cases: AGENT_PROBE_A and
// AGENT_PROBE_C, which the agent gets as PROBE_A and PROBE_C, and PROBE_B and PROBE_C,
// which only the setup container gets, PROBE_C over AGENT_PROBE_C.
var splitVariables = session.Variables{Run: []string{"AGENT_PROBE_A=a", "PROBE_B=b", "AGENT_PROBE_C=agent"}, Machine: []string{"PROBE_C=setup"}}

// splitServer are the server's variables of the agent's names case with a run
// configuration: the same names and values as splitVariables.
var splitServer = map[string]string{"AGENT_PROBE_A": "a", "PROBE_B": "b", "AGENT_PROBE_C": "agent", "PROBE_C": "setup"}

// The ids of variablesServer's access key, node and workspace.
const (
	variablesKey       = "ak_f1xt0re00000000v"
	variablesNode      = "nd_f1xt0re00000000v"
	variablesWorkspace = "ws_f1xt0re00000000v"
)

// variablesServer is a stand-in Qory Apiary, the reference receiver, whose run
// configuration of every run has vars as the run's variables: the run answer passes
// them to the session as the server's variables. The gateway reaches it as the
// gateway.Server it returns.
func variablesServer(t *testing.T, vars map[string]string) *gateway.Server {
	t.Helper()
	accessKey, err := accesskey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := accesskey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	store, err := receiver.OpenFile(filepath.Join(t.TempDir(), "received.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	values := map[string]any{}
	for name, v := range vars {
		values[name] = map[string]string{"value": v}
	}
	doc, err := json.Marshal(map[string]any{"version": 1, "variables": values})
	if err != nil {
		t.Fatal(err)
	}
	pin := accesskey.Pin{{Alg: "ed25519", PublicKey: signer.PublicKey().String()}}
	pinJSON, _ := json.Marshal(pin)
	var srv *httptest.Server
	h := &receiver.Handler{
		Keys: func(id string) (receiver.AccessKey, bool) {
			return receiver.AccessKey{PublicKey: accessKey.PublicKey(), StoredSecrets: true}, id == variablesKey
		},
		Signer:        signer,
		Store:         store,
		Workspaces:    map[string]receiver.Workspace{variablesWorkspace: {Organisation: "org_walltest"}},
		Organisations: map[string]receiver.Organisation{"org_walltest": {}},
		Configuration: func() ([]byte, string) {
			d := []byte(`{"version":1,"node_id":"` + variablesNode + `","workspaces":["` + variablesWorkspace + `"],"apiary_public_key":` + string(pinJSON) +
				`,"events":{"url":"` + srv.URL + receiver.DefaultEventsPath + `","types":["*"]},"run":{"url":"` + srv.URL + receiver.DefaultRunPath + `"}}`)
			sum := sha256.Sum256(d)
			return d, "sha256=" + hex.EncodeToString(sum[:])
		},
		RunConfiguration: func(receiver.Run) ([]byte, string, *receiver.Refusal) { return doc, "", nil },
	}
	srv = httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &gateway.Server{Version: 1, URL: srv.URL, AccessKeyID: variablesKey, ApiaryPublicKey: pin, AccessKey: accessKey, InstanceID: "i_walltest_variables"}
}

// printSplit is a setup command that prints the value of each of splitNames, as
// NAME=value, in order, with - for a name it does not have.
var printSplit = session.SetupCommand{Name: "print the variables", Args: []string{"sh", "-c",
	`for n in ` + strings.Join(splitNames, " ") + `; do eval "v=\${$n-'-'}"; printf '%s=%s\n' "$n" "$v"; done`}}

// splitLines are the lines printSplit writes in a container that has values, by name.
func splitLines(values map[string]string) string {
	var b strings.Builder
	for _, name := range splitNames {
		v, ok := values[name]
		if !ok {
			v = "-"
		}
		fmt.Fprintf(&b, "%s=%s\n", name, v)
	}
	return b.String()
}

// stepLines are the lines of the first step of kind named name in the record, of
// session when it is above zero, or of no session.
func stepLines(events []map[string]any, kind, name string, session float64) string {
	var lines bytes.Buffer
	step := 0.0
	for _, e := range events {
		d, _ := e["data"].(map[string]any)
		switch e["type"] {
		case "dev.qory.run.step_started":
			if d["kind"] == kind && d["name"] == name && step == 0 {
				step = d["step"].(float64)
			}
		case "dev.qory.run.log":
			s, _ := d["session"].(float64)
			if step != 0 && d["step"] == step && s == session && d["stream"] == "stdout" {
				b, _ := base64.StdEncoding.DecodeString(d["bytes"].(string))
				lines.Write(b)
			}
		}
	}
	return lines.String()
}

// agentVariables checks the agent's names in a walled run: of the run's and the
// machine's variables, and of the server's from a stand-in run configuration, the
// agent gets only AGENT_ names, by the rest of the name, and the setup container,
// filled from (*session.Run).SetupEnv, gets every name without the prefix, and each
// AGENT_ name by the rest when no value of that name is set. A setup command in the
// agent's container gets the agent's variables, and the run reports the names to
// prefix.
func agentVariables(t *testing.T, o Options, h hosts, outside string) {
	names := []string{"the agent gets only AGENT_ names and the setup container every name",
		"a setup command in the agent's container gets the agent's variables",
		"the agent gets only the server's AGENT_ names and the setup container every name"}
	split := func(t *testing.T, v variant) {
		if !o.Setup {
			t.Skip("the adapter starts no setup container")
		}
		var setupErr error
		v.runID, v.setup, v.setupEnv, v.onSetup = event.NewRunID(), []session.SetupCommand{printSplit}, true, func(err error) { setupErr = err }
		r, err := runIn(t, o, v, false, h, outside)
		if err != nil || setupErr != nil {
			t.Fatalf("the setup: %v; the run: %v", setupErr, err)
		}
		if want := map[string]string{"PROBE_A": "a", "PROBE_C": "agent"}; !maps.Equal(r.probe.Split, want) {
			t.Errorf("the agent has %v, want %v", r.probe.Split, want)
		}
		if got, want := stepLines(r.events, "setup", printSplit.Name, 0), splitLines(map[string]string{"PROBE_A": "a", "PROBE_B": "b", "PROBE_C": "setup"}); got != want {
			t.Errorf("the setup container printed %q, want %q", got, want)
		}
	}
	t.Run(names[0], func(t *testing.T) { split(t, variant{variables: splitVariables}) })
	t.Run(names[2], func(t *testing.T) { split(t, variant{server: variablesServer(t, splitServer)}) })
	t.Run(names[1], func(t *testing.T) {
		if !o.Hooks {
			t.Skip("the run socket does not cross into the enclosure on this machine, and a setup command reports on it")
		}
		r, err := runIn(t, o, variant{runID: event.NewRunID(), inside: []session.SetupCommand{printSplit},
			variables: splitVariables}, false, h, outside)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := stepLines(r.events, "setup", printSplit.Name, 1), splitLines(map[string]string{"PROBE_A": "a", "PROBE_C": "agent"}); got != want {
			t.Errorf("the setup command in the agent's container printed %q, want %q", got, want)
		}
		// PROBE_C is not listed: the value of AGENT_PROBE_C reaches the agent's container
		// as PROBE_C.
		if want := "Prefix PROBE_B with AGENT_ for the setup in the agent's container.\nThat setup gets only the agent's variables, so the run leaves PROBE_B out of it.\n"; !strings.Contains(r.reports, want) {
			t.Errorf("the run reported %q, want a line %q", r.reports, want)
		}
	})
}

// stackFetch fetches the stack host through a stack proxy of the run, as qory fetches
// the harness definition before the first join, and returns the status.
func stackFetch(r *session.Run) (int, error) {
	h, err := r.StackProxy()
	if err != nil {
		return 0, err
	}
	defer h.Close()
	u, err := url.Parse(h.ProxyURL)
	if err != nil {
		return 0, err
	}
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}}
	resp, err := client.Get("http://" + stackHost + "/")
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// variant is what a run of the suite changes: the image its policy selects or names,
// the machine's images.allow, the run's id, what to do while the run goes, whether
// the run fetches its image before the join, the run's setup commands outside, before
// the join, with what to do with Setup's error, whether the run then removes the setup
// container, variables the probe gets besides the suite's, and what to do with the run
// once it opens.
type variant struct {
	image string
	allow []string
	// prefixes are the machine's images.prefixes, OpenSpec.ImagePrefixes.
	prefixes    []session.ImagePrefix
	runID       string
	started     func(ctx context.Context)
	fetch       bool
	setup       []session.SetupCommand
	onSetup     func(error)
	removeSetup bool
	// setupEnv fills the setup's SetupSpec.Env from (*session.Run).SetupEnv.
	setupEnv bool
	env      []string
	// variables are the session's SessionSpec.Variables.
	variables session.Variables
	// inside are setup commands that run in the agent's container, after the suite's.
	inside []session.SetupCommand
	// opened, when set, is called with the run once it opens.
	opened func(*session.Run)
	// afterSession, when set, is called with the run and its workspace after its session,
	// before the close.
	afterSession func(run *session.Run, workspace string)
	// beforeJoin, when set, is called with the run and its workspace before the join.
	beforeJoin func(run *session.Run, workspace string)
	// readOnly binds the workspace read-only for the join, SessionSpec.WorkspaceReadOnly,
	// with no setup commands inside.
	readOnly bool
	// server, when set, is the gateway's stand-in Qory Apiary.
	server *gateway.Server
	// runAPICheck, when set, is the check that the run sets with
	// (*session.Run).SetRunAPICheck after the open.
	runAPICheck func(ctx context.Context, req session.RunAPIRequest) (*session.RunAPIRefusal, error)
	// qoryRoute, when set, is the run's route to link.QoryHost, OpenSpec.QoryRoute.
	qoryRoute http.Handler
	// mode is the helper's mode the runtime runs in; empty for the probe.
	mode string
	// stdin, when set, is the session's standard input in place of an empty one, and
	// stdout gets the session's standard output too.
	stdin  io.Reader
	stdout io.Writer
	// after and afterTimeout are the session's SessionSpec.After and AfterTimeout.
	after        []string
	afterTimeout time.Duration
	// cancelAfter, when above zero, ends the join's context that long after the
	// session's start, and cancelledAt, when set, gets the moment it ended.
	cancelAfter time.Duration
	cancelledAt *time.Time
	// home, with Docker, defines the machine's image as Options.HomeImage in place of
	// Options.Image.
	home bool
}

// run runs the probe as the runtime of a session behind the wall and reads what it
// reported and what the session recorded.
func run(t *testing.T, o Options, interactive bool, h hosts, outside string) result {
	t.Helper()
	r, err := runIn(t, o, variant{}, interactive, h, outside)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// runIn is run of a variant, which returns why the run did not start.
func runIn(t *testing.T, o Options, v variant, interactive bool, h hosts, outside string) (result, error) {
	t.Helper()
	dir, runs := t.TempDir(), filepath.Join(t.TempDir(), "runs")
	var out, errs, reports bytes.Buffer
	var reportsMu sync.Mutex
	mode, stdin, stdout := modeProbe, io.Reader(strings.NewReader("")), io.Writer(&out)
	if v.mode != "" {
		mode = v.mode
	}
	if v.stdin != nil {
		stdin = v.stdin
	}
	if v.stdout != nil {
		stdout = io.MultiWriter(&out, v.stdout)
	}
	// The settings the launch passes lie outside the workspace, which a walled run
	// writes: the session refuses a file in it.
	settings := filepath.Join(t.TempDir(), "launch-settings.json")
	if err := os.WriteFile(settings, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// The metadata address is in the list to show that no entry opens it.
	allow := []string{mustHost(t, h.origin), "169.254.169.254", credentialHost, toolHost, modelHost}
	if h.named {
		allow = append(allow, "127.0.0.1")
	}
	// The session checks an image by reference at its registry through the run's proxy.
	if strings.Contains(v.image, "@") {
		host, _, _ := wall.RegistryManifest(v.image)
		name, _, _ := strings.Cut(host, ":")
		allow = append(allow, name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rt, err := claude.New()
	if err != nil {
		t.Fatal(err)
	}
	// The tool runs on this machine, outside the enclosure: this binary, not the helper.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path := "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	if o.Docker {
		bin, err := decoys(dir)
		if err != nil {
			t.Fatal(err)
		}
		path = bin + ":" + path
	}
	env := []string{
		"PATH=" + path,
		"PROBE_PASSED=yes", "PROBE_EXIT=7", "PROBE_HOST_FILE=" + outside,
		"PROBE_ALLOWED=" + h.origin,
		"PROBE_DENIED=http://denied.invalid/",
		"PROBE_OWN=" + h.own,
		"PROBE_HOST_PORT=" + strconv.Itoa(h.port),
		"PROBE_HOST_WORKSPACE=" + dir,
	}
	if o.Docker {
		env = append(env, "PROBE_DOCKER=1")
	}
	env = append(env, v.env...)
	policyCreds := []gateway.PolicyCredential{{Name: "suite"}}
	creds := []gateway.Credential{{Name: "suite", Env: tokenVar, Hosts: []string{credentialHost}, Scheme: "bearer", Paths: []string{credentialPath}, Placeholders: []string{placeholderVar}}}
	if len(h.recorders) != 3 {
		policyCreds = append(policyCreds, gateway.PolicyCredential{Name: modelCred})
		creds = append(creds, gateway.Credential{Name: modelCred, Env: modelKeyVar, Format: "anthropic-messages", Endpoint: "https://" + modelHost, Scheme: "bearer"})
	}
	if len(h.recorders) == 3 {
		cert, _ := authority()
		env = append(env, "PROBE_API_KEY_HOST="+h.recorders[0], "PROBE_OAUTH_HOST="+h.recorders[1], "PROBE_OTHER_HOST="+h.recorders[2],
			recordersCAVar+"="+base64.StdEncoding.EncodeToString(cert.Raw))
		allow = append(allow, h.recorders...)
		policyCreds = append(policyCreds, gateway.PolicyCredential{Name: apiKeyCred}, gateway.PolicyCredential{Name: oauthCred})
		creds = append(creds,
			gateway.Credential{Name: apiKeyCred, Env: apiKeyVar, Format: "anthropic-messages", Endpoint: "https://" + net.JoinHostPort(h.recorders[0], recorderTLS),
				Scheme: "header", Header: apiKeyHeader, KeyPrefixes: []string{"sk-ant-"}},
			gateway.Credential{Name: oauthCred, Env: oauthVar, Hosts: []string{h.recorders[1]}, Scheme: "bearer", Paths: []string{"/v1/*"}, Placeholders: []string{oauthStandIn}})
	}
	// With a runtime or a Docker the machine defines the image and the policy selects
	// it by name; otherwise the image is the machine's default, a reference.
	var images []session.Image
	selected := ""
	if o.Runtime != "" || o.Docker {
		ref := o.Image
		if v.home && o.Docker {
			ref = o.HomeImage
		}
		images = []session.Image{{Name: "suite", Ref: ref, Runtime: o.Runtime, Docker: o.Docker}}
		selected = "suite"
	}
	if v.image != "" {
		selected = v.image
	}
	report := func(l string) {
		t.Log("report:", l)
		reportsMu.Lock()
		reports.WriteString(l + "\n")
		reportsMu.Unlock()
	}
	g, closeGateway := startGateway(t, gateway.Config{
		Policy: &gateway.Policy{Version: 1,
			Egress:      gateway.PolicyEgress{Mode: "enforce", Allow: allow, Paths: map[string][]string{mustHost(t, h.origin): {"/"}, toolHost: {toolPaths}}},
			Credentials: policyCreds,
			Tools:       []gateway.PolicyTool{{Name: "suite-tool"}},
			Image:       selected},
		Tools:       []gateway.Tool{{Name: "suite-tool", Command: []string{exe, modeTool}, Serves: []string{toolHost}}},
		Credentials: creds,
		StackHosts:  []string{stackHost},
		Server:      v.server,
		Version:     "walltest",
		Report:      report,
	}, runs)
	spec := runSpec{OpenSpec: session.OpenSpec{
		RunsDir:        runs,
		Gateway:        g,
		Wall:           o.Wall,
		Image:          o.Image,
		Images:         images,
		ImagesAllow:    v.allow,
		ImagePrefixes:  v.prefixes,
		RunID:          v.runID,
		ForagerVersion: "walltest",
		Report:         report,
		QoryRoute:      v.qoryRoute,
	},
		SessionSpec: session.SessionSpec{
			Runtime:           rt,
			RuntimeInstall:    &session.RuntimeInstall{Dir: o.Install, Version: InstallVersion},
			Command:           filepath.Join(o.Install, "bin", "claude"),
			Args:              []string{mode, "--settings", settings},
			Env:               env,
			Dir:               dir,
			Interactive:       interactive,
			Stdin:             stdin,
			Stdout:            stdout,
			Stderr:            &errs,
			Forwarder:         o.Forwarder,
			Exec:              o.Exec,
			SetupRunner:       []string{o.Probe, modeSetupCommand},
			WorkspaceReadOnly: v.readOnly,
			Docker:            o.Docker,
			After:             v.after,
			AfterTimeout:      v.afterTimeout,
			Variables:         v.variables,
		},
		fetch: v.fetch, setup: v.setup, setupEnv: v.setupEnv, onSetup: v.onSetup, removeSetup: v.removeSetup, opened: v.opened,
		runAPICheck: v.runAPICheck,
	}
	if v.afterSession != nil {
		spec.afterSession = func(r *session.Run) { v.afterSession(r, dir) }
	}
	if v.beforeJoin != nil {
		spec.beforeJoin = func(r *session.Run) { v.beforeJoin(r, dir) }
	}
	// The setup runner reports on the run socket, so a run has its setup command where
	// the socket crosses into the enclosure.
	if o.Hooks && !v.readOnly {
		spec.SessionSpec.Setup = []session.SetupCommand{{Name: "install", Args: append([]string{o.Probe, modePrepare}, preparationWords...)}}
	}
	spec.SessionSpec.Setup = append(spec.SessionSpec.Setup, v.inside...)
	if v.cancelAfter > 0 {
		timer := time.AfterFunc(v.cancelAfter, func() {
			if v.cancelledAt != nil {
				*v.cancelledAt = time.Now()
			}
			cancel()
		})
		defer timer.Stop()
	}
	if v.started != nil {
		going, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); v.started(going) }()
		defer func() { stop(); <-done }()
	}
	res, err := runOne(ctx, spec)
	closeGateway()
	if err != nil {
		return result{}, fmt.Errorf("the run did not start: %w\nstdout:\n%s\nstderr:\n%s", err, out.String(), errs.String())
	}
	reportsMu.Lock()
	r := result{res: res, dir: dir, runs: runs, out: out.String(), errs: errs.String(),
		reports: reports.String()}
	reportsMu.Unlock()
	found := false
	for _, line := range strings.Split(out.String(), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), probePrefix); ok {
			if err := json.Unmarshal([]byte(rest), &r.probe); err != nil {
				t.Fatalf("the probe's report: %v\n%s", err, rest)
			}
			found = true
			t.Logf("the probe (interactive %v): %s", interactive, rest)
		}
	}
	if !found {
		t.Fatalf("the probe reported nothing; exit %d\nstdout:\n%s\nstderr:\n%s", res.ExitCode, out.String(), errs.String())
	}
	f, err := os.Open(filepath.Join(res.Dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		var m map[string]any
		if err := json.Unmarshal(s.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		r.events = append(r.events, m)
	}
	return r, nil
}
