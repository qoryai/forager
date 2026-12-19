package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/gateway/internal/proxy"
	"github.com/qoryai/forager/gateway/internal/routine"
	"github.com/qoryai/forager/gateway/internal/run"
	"github.com/qoryai/forager/gateway/internal/stream"
	"github.com/qoryai/forager/gateway/internal/tool"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/program"
	"github.com/qoryai/forager/server"
)

// Paths of the local link, each on [server.LocalOrigin].
const (
	eventsPath = "/v1/events"
	runPath    = "/v1/run-configuration"
)

// defaultHeartbeat is the interval when the config names none.
const defaultHeartbeat = 30 * time.Second

// checkRunLimits sets each field of l that is zero to its default, and refuses one
// outside its range.
func checkRunLimits(l *RunLimits) error {
	for _, f := range []struct {
		name         string
		v            *int
		most, normal int
	}{
		{"Connections", &l.Connections, 65536, 256},
		{"RequestsPerSecond", &l.RequestsPerSecond, 10000, 50},
		{"Burst", &l.Burst, 100000, 200},
	} {
		if *f.v == 0 {
			*f.v = f.normal
		}
		if *f.v < 1 || *f.v > f.most {
			return fmt.Errorf("Set RunLimits.%s to a number from 1 to %d, or 0 for the default of %d. It is %d.", f.name, f.most, f.normal, *f.v)
		}
	}
	return nil
}

// stackHost is the shape of an entry of [Config.StackHosts], a policy's allow entry's:
// a lower-case host name, an IPv4 address or a *. suffix.
var stackHost = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// checkStackHosts refuses an entry of [Config.StackHosts] that is not in the form of a
// policy's allow entry: the shape of policy.schema.json's, and, for one that is no *.
// suffix, the form [policy.Host] gives it.
func checkStackHosts(hosts []string) error {
	for i, h := range hosts {
		form, ok := policy.Host(h)
		if !stackHost.MatchString(h) || (!strings.HasPrefix(h, "*.") && (!ok || form != h)) {
			return fmt.Errorf("Set StackHosts[%d] to a lower-case host name, an IPv4 address or a *. suffix, such as git.example.com. It is %s.", i, accesskey.ShownValue(h, true))
		}
	}
	return nil
}

// Gateway is a gateway serving sessions on its local link, or those of other machines
// on its one address with [Config.Listen]: it opens each run, decides its connections by
// its policy through its proxy, numbers its events and sends them to the server.
type Gateway struct {
	// cfg is the Config Start was given, with the copies of the Server, the credentials,
	// the tools and the gateway's selection Start took and checked.
	cfg      Config
	report   func(string)
	interval int
	quiet    time.Duration
	// shapes are the key shapes of each run: the default shapes and cfg.MaskShapes, as
	// mask.Merge returns them.
	shapes []mask.Shape

	// client is the server's, nil without one; conf and confDigest are its
	// configuration document and its digest, under confMu: read again when an answer
	// carries another digest.
	client     *server.Client
	confMu     sync.Mutex
	conf       *server.Configuration
	confDigest string
	// registrations are the registrations built for run ids, each kept for
	// [keepRegistration], so the retry of a run id whose session gave up as it opened
	// sends the same bytes, which the server answers alike, where other bytes would be
	// refused run_id_used.
	regMu         sync.Mutex
	registrations map[string]keptRegistration
	// expired are the server's run_key_expired refusals of an attach on the one address,
	// so a run request again with that run key is refused alike and attaches nothing.
	expired expired
	// runAPILimits are the limits of the run API's route across every run.
	runAPILimits proxy.RunAPILimits
	// inFlight has a [runCall] for each [hostCall.single] call in flight.
	inFlight sync.Map

	// base is the context of everything a run starts, cancelled when Close is done.
	base   context.Context
	cancel context.CancelFunc
	// openCtx is the context of the tries of Qory Apiary as runs open or reopen,
	// cancelled by stopOpens as Close starts, so a run that is opening or reopening
	// stops its tries at once, and Close waits for none of them.
	openCtx   context.Context
	stopOpens context.CancelFunc

	dir     string
	ln      net.Listener
	link    *linkListener
	http    *http.Server
	proxies *proxy.Listener
	stream  *stream.Stream
	// svc is the gateway's one address, nil without [Config.Listen]; with it there is
	// no local link, ln, link, http and proxies all nil.
	svc *service
	// discovery is the link's discovery answer, and discoveryDigest its digest, the
	// X-Qory-Configuration of every answer.
	discovery       []byte
	discoveryDigest string

	mu      sync.Mutex
	closing bool
	// used are the run ids a run request named whose run has a record, open or not:
	// each is run_id_used from then on. runs are the runs that opened, live or ended.
	used  map[string]bool
	runs  map[string]*linkRun
	opens sync.WaitGroup
	// opening are the run requests whose open is in flight, by run id, from before the
	// open makes the run's record until the request is answered. Each request removes
	// its entry alone: a later request of the same run id, once the first gave the run
	// id up, has a separate entry. reopening are the reopens of suspended runs in
	// flight, by run id. A reopen is added here before it reads the run's CA files. The
	// CA key sweep removes no file of a run in opening, reopening or runs
	// ([Gateway.sweep]).
	opening   map[string]*http.Request
	reopening map[string]*reopenCall
	// sweeping are the runs whose records the CA key sweep removes files from now, by
	// run id: no reopen of them starts meanwhile ([Gateway.sweep]).
	sweeping map[string]bool
	// reopens counts the reopens in flight, which Close waits for.
	reopens sync.WaitGroup
	// spent are the runs on the one address that ended and were let go of, by their run
	// id, each kept for [keepEnded]; each and the delivery hold what they came to, for
	// Close. lapsedErrs are the errors of the first [keepLapsedErrs] spent runs past
	// their time that came to one, and lapsedMore counts the others.
	spent      map[string]spentRun
	lapsedErrs []error
	lapsedMore int

	// sweepStop stops the CA key sweep, and sweepDone is closed once it stopped; both
	// nil without a sweep ([Gateway.sweepCA]).
	sweepStop, sweepDone chan struct{}

	closed   chan struct{}
	delivery Delivery
	closeErr error
}

// Start starts a gateway: with a server, it fetches the server's configuration
// document first and calls [Config.Discovered], and a refusal is an
// [*accesskey.Refusal]; then, without [Config.Listen], it makes the local link, served
// in memory to a session in this process and, unless [Config.NoLinkSocket], on a socket
// in a private directory of its own, and the shared proxy listener on loopback; with
// Listen, its one address alone. It serves sessions until Close, and sends nothing more
// before a session opens a run. It holds a copy of the Server and its pin, and a copy of
// the credentials and the tools, every list of each definition included, and of
// [Config.Selects], which it checks and every run reads: what the caller changes in
// them later changes nothing.
//
// Start refuses, before anything starts, a field of [Config.RunLimits] outside its
// range, an entry of [Config.StackHosts] that is not a host name or a *. suffix, a
// Listen that is not host:port, a Listen without TLS or without a Server, TLS files it cannot read or whose certificate and key
// do not match, and TLS without a Listen; Selects without a Listen, and an entry of
// Selects for no credential of Credentials, one that another entry is for, or one
// for a credential that takes an argument; and once discovery is read, a Listen whose
// access key is not a gateway's, whose node id is not ng_, and a gateway's access key,
// ng_, without a Listen.
//
// Before it starts anything, Start limits core dumps of this process and debugger
// access to it: on Linux it makes the process non-dumpable,
// PR_SET_DUMPABLE 0, and on macOS it calls ptrace(PT_DENY_ATTACH); on both it sets
// RLIMIT_CORE to 0, soft and hard. A test binary gets none of these. With
// [Config.LockMemory], on Linux, it locks the process's memory out of swap. What it sets
// stays for the life of the process, after Close too. When a call fails, Start makes
// the other calls, and its error contains every failure, in the order of the calls,
// each starting on a new line with its fix.
func Start(ctx context.Context, cfg Config) (*Gateway, error) {
	if cfg.Server != nil {
		s := *cfg.Server
		s.ApiaryPublicKey = slices.Clone(s.ApiaryPublicKey)
		cfg.Server = &s
	}
	cfg.Credentials, cfg.Tools = copyCredentials(cfg.Credentials), copyTools(cfg.Tools)
	// A Selection holds strings alone: the list's copy shares nothing with it.
	cfg.Selects = slices.Clone(cfg.Selects)
	certs, err := checkService(&cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Dir == "" && cfg.RunDir == nil {
		return nil, errors.New("the gateway needs a directory, or a record directory for each run")
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	if cfg.Heartbeat == 0 {
		cfg.Heartbeat = defaultHeartbeat
	}
	if cfg.Heartbeat < time.Second || cfg.Heartbeat > server.MaxInterval*time.Second || cfg.Heartbeat%time.Second != 0 {
		return nil, fmt.Errorf("the heartbeat interval %s is not a whole number of seconds from 1 to the %d the link's discovery announces at most", cfg.Heartbeat, server.MaxInterval)
	}
	if err := checkRunLimits(&cfg.RunLimits); err != nil {
		return nil, err
	}
	cfg.StackHosts = slices.Clone(cfg.StackHosts)
	if err := checkStackHosts(cfg.StackHosts); err != nil {
		return nil, err
	}
	cfg.MaskShapes = slices.Clone(cfg.MaskShapes)
	shapes, err := mask.Merge(cfg.MaskShapes)
	if err != nil {
		return nil, err
	}
	if cfg.Policy != nil {
		b, _ := json.Marshal(cfg.Policy)
		if _, err := policy.Read("policy", b); err != nil {
			return nil, err
		}
		if err := run.CheckBeside(cfg.Policy); err != nil {
			return nil, err
		}
	}
	for _, c := range cfg.Credentials {
		if err := c.Check(); err != nil {
			return nil, err
		}
	}
	if err := checkSelects(&cfg); err != nil {
		return nil, err
	}
	for _, t := range cfg.Tools {
		if err := t.Check(); err != nil {
			return nil, err
		}
	}
	if err := hardenProcess(cfg.LockMemory); err != nil {
		return nil, err
	}
	report := cfg.Report
	if report == nil {
		report = func(line string) { fmt.Fprintln(os.Stderr, "qory run:", line) }
	}
	g := &Gateway{cfg: cfg, report: report, shapes: shapes, interval: int(cfg.Heartbeat / time.Second), used: map[string]bool{}, runs: map[string]*linkRun{}, opening: map[string]*http.Request{}, reopening: map[string]*reopenCall{}, sweeping: map[string]bool{}, closed: make(chan struct{}),
		spent: map[string]spentRun{}}
	g.quiet = 3 * cfg.Heartbeat
	if cfg.quiet != 0 {
		g.quiet = cfg.quiet
	}
	if cfg.Server != nil {
		client, err := newClient(cfg.Server, cfg.Version)
		if err != nil {
			return nil, err
		}
		conf, digest, err := client.Discover(ctx)
		if err != nil {
			return nil, err
		}
		if cfg.Discovered != nil {
			if err := cfg.Discovered(Discovery{NodeID: conf.NodeID, Secrets: conf.Secrets != nil}); err != nil {
				return nil, err
			}
		}
		if cfg.Listen != "" && !strings.HasPrefix(conf.NodeID, "ng_") {
			return nil, fmt.Errorf("the access key's node %s is not a gateway, ng_: the gateway's address %s needs a gateway's access key", conf.NodeID, accesskey.ShownValue(cfg.Listen, false))
		}
		if cfg.Listen == "" && strings.HasPrefix(conf.NodeID, "ng_") {
			return nil, fmt.Errorf("the access key's node %s is a gateway, ng_: a gateway without an address needs a node's access key, nd_ or np_", conf.NodeID)
		}
		g.client, g.conf, g.confDigest = client, conf, digest
	}
	g.base, g.cancel = context.WithCancel(context.WithoutCancel(ctx))
	g.openCtx, g.stopOpens = context.WithCancel(g.base)
	ok := false
	defer func() {
		if !ok {
			g.cancel()
		}
	}()
	if cfg.Listen != "" {
		// A gateway with an address serves other machines alone: no local link, and no
		// proxy on loopback.
		g.stream = stream.New(stream.Config{Dir: cfg.Dir, RunDir: cfg.RunDir, Events: cfg.Events, Report: report, CloseWait: cfg.closeWait})
		if g.svc, err = g.startService(certs); err != nil {
			return nil, err
		}
		g.sweepCA()
		ok = true
		return g, nil
	}
	if !cfg.NoLinkSocket {
		if err := g.listenLink(); err != nil {
			return nil, err
		}
		defer func() {
			if !ok {
				g.ln.Close()
				os.RemoveAll(g.dir)
			}
		}()
	}
	var refused sync.Once
	g.proxies, err = proxy.NewListener("", func(why string) {
		// Told once, as today's session tells it for its one run: a peer that keeps
		// trying says nothing new.
		refused.Do(func() { report(why) })
	})
	if err != nil {
		return nil, err
	}
	g.proxies.ReportPanics(report)
	g.stream = stream.New(stream.Config{Dir: cfg.Dir, RunDir: cfg.RunDir, Events: cfg.Events, Report: report, CloseWait: cfg.closeWait})
	g.discovery, _ = json.Marshal(server.LinkDiscovery{
		Version: 1,
		Events:  server.LinkEvents{URL: server.LocalOrigin + eventsPath, Types: []string{"*"}, IntervalSeconds: g.interval},
		Run:     server.Endpoint{URL: server.LocalOrigin + runPath},
		Proxy:   &server.LinkProxy{Address: g.proxies.Addr()},
	})
	sum := sha256.Sum256(g.discovery)
	g.discoveryDigest = "sha256=" + hex.EncodeToString(sum[:])
	uid := os.Getuid()
	if cfg.uid != nil {
		uid = *cfg.uid
	}
	g.link = newLinkListener(g.ln, uid, report)
	g.http = &http.Server{Handler: routine.Handler(report, g.handler(localSide)), ReadHeaderTimeout: link.PreambleWait, ErrorLog: quietLog()}
	routine.Go(report, func() { g.http.Serve(g.link) })
	ok = true
	return g, nil
}

// checkSelects refuses a [Config.Selects] the gateway cannot hold: a selection without
// a Listen, whose runs alone it is for; and an entry for no credential of
// Credentials, one that another entry is for, or one for a credential that takes an
// argument, which a run gets from the run's policy.
func checkSelects(cfg *Config) error {
	if len(cfg.Selects) > 0 && cfg.Listen == "" {
		return errors.New("gateway: Selects is for the runs on the gateway's address, and it has no Listen")
	}
	for i, s := range cfg.Selects {
		j := slices.IndexFunc(cfg.Credentials, func(c Credential) bool { return c.Name == s.Name })
		if j < 0 {
			return fmt.Errorf("gateway: Selects names %s, which is no credential of Credentials", accesskey.ShownName(s.Name, false))
		}
		if slices.ContainsFunc(cfg.Selects[:i], func(o Selection) bool { return o.Name == s.Name }) {
			return fmt.Errorf("gateway: Selects names %s twice", accesskey.ShownName(s.Name, false))
		}
		if cfg.Credentials[j].Argument != "" {
			return fmt.Errorf("gateway: remove %s from Selects: its argument comes from the run's policy", accesskey.ShownName(s.Name, false))
		}
	}
	return nil
}

// copyCredentials is a copy of credentials that shares nothing with them: the list and
// each definition's Adapter, Hosts, Paths, Placeholders and KeyPrefixes are new, so a
// change to the credentials the copy was taken from leaves the copy as it was. Nil
// when credentials is, and each list nil where the definition's is.
func copyCredentials(credentials []Credential) []Credential {
	if credentials == nil {
		return nil
	}
	out := make([]Credential, len(credentials))
	for i, c := range credentials {
		c.Adapter, c.Hosts, c.Paths = slices.Clone(c.Adapter), slices.Clone(c.Hosts), slices.Clone(c.Paths)
		c.Placeholders, c.KeyPrefixes = slices.Clone(c.Placeholders), slices.Clone(c.KeyPrefixes)
		out[i] = c
	}
	return out
}

// copyTools is a copy of tools that shares nothing with them: the list and each
// definition's Command, Serves and Placeholders are new, so a change to the tools the
// copy was taken from leaves the copy as it was. Nil when tools is, and each list nil
// where the definition's is.
func copyTools(tools []Tool) []Tool {
	if tools == nil {
		return nil
	}
	out := make([]Tool, len(tools))
	for i, t := range tools {
		t.Command, t.Serves, t.Placeholders = slices.Clone(t.Command), slices.Clone(t.Serves), slices.Clone(t.Placeholders)
		out[i] = t
	}
	return out
}

// listenLink makes the link's socket in a private directory of the gateway's. The
// listener removes the socket when it closes; the directory goes with Close.
func (g *Gateway) listenLink() error {
	dir, err := os.MkdirTemp("", link.LinkDirPrefix)
	if err != nil {
		return accesskey.ShownError(err)
	}
	socket := filepath.Join(dir, link.LinkSocketName)
	if err := os.Chmod(dir, link.LinkDirMode); err != nil {
		os.RemoveAll(dir)
		return accesskey.ShownError(err)
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		os.RemoveAll(dir)
		return accesskey.ShownError(err)
	}
	if err := os.Chmod(socket, link.LinkSocketMode); err != nil {
		ln.Close()
		os.RemoveAll(dir)
		return accesskey.ShownError(err)
	}
	g.dir, g.ln = dir, ln
	return nil
}

// socket is the link's socket, empty when the gateway made none.
func (g *Gateway) socket() string {
	if g.dir == "" {
		return ""
	}
	return filepath.Join(g.dir, link.LinkSocketName)
}

// newClient is the signed client of the server document s.
func newClient(s *Server, version string) (*server.Client, error) {
	b, _ := json.Marshal(s)
	cfg, err := server.Read("server", b)
	if err != nil {
		return nil, err
	}
	return &server.Client{Config: cfg, Key: s.AccessKey, InstanceID: s.InstanceID, InstanceName: s.InstanceName, UserAgent: accesskey.UserAgent(version)}, nil
}

// Addr is the address of the gateway's proxy, host:port: with [Config.Listen] its one
// address, as it listens, where a bound connection opens a run's proxy with the relay's
// preamble and the run key; else on loopback, where every connection opens with the
// relay's preamble and a live run's proxy secret.
func (g *Gateway) Addr() string {
	if g.svc != nil {
		return g.svc.addr()
	}
	return g.proxies.Addr()
}

// LocalLink is what a session in this process needs of the gateway: the way to its link
// in memory, which a session's client takes in place of the socket, so no other process
// can stand in for the gateway at the socket's path; the link's socket, for a session
// in another process, empty with [Config.NoLinkSocket]; the proxy's address, the
// gateway's own files, which a walled run must not mount, and the names a walled run
// must not pass. A
// gateway with [Config.Listen] runs no sessions of its machine: its Local has no socket
// and no proxy, and every connection to it fails.
func (g *Gateway) LocalLink() link.Local {
	if g.svc != nil {
		return link.Local{Files: g.files(), Reserved: g.reserved()}.InMemory(func(context.Context) (net.Conn, error) {
			return nil, errNoSessions
		})
	}
	return link.Local{
		Socket:   g.socket(),
		Proxy:    g.proxies.Addr(),
		Files:    g.files(),
		Reserved: g.reserved(),
	}.InMemory(g.link.dial)
}

// errNoSessions is a connection to the local link of a gateway with an address.
var errNoSessions = errors.New("the gateway serves other machines on its address, and runs no sessions")

// String names the gateway by its proxy's address and its link's socket, or by its one
// address when it has one, never a secret.
func (g *Gateway) String() string {
	if g == nil {
		return "gateway.Gateway(nil)"
	}
	if g.svc != nil {
		return "gateway.Gateway{address " + g.svc.addr() + "}"
	}
	where := g.socket()
	if where == "" {
		where = "in memory"
	}
	return "gateway.Gateway{proxy " + g.proxies.Addr() + ", link " + accesskey.ShownValue(where, false) + "}"
}

// Format prints g as String does, under every verb and flag: never its secret.
func (g *Gateway) Format(f fmt.State, _ rune) { io.WriteString(f, g.String()) }

// GoString is g as %#v prints it, never its secret.
func (g *Gateway) GoString() string { return g.String() }

// LogValue is g as log/slog logs it, never its secret.
func (g *Gateway) LogValue() slog.Value { return slog.StringValue(g.String()) }

// files are the gateway's own files, each with the phrase a refused mount names it by:
// the directories of the machine's credentials' and tools' programs and the
// credentials' files, and the pattern of the tools' socket directories, in the order a
// session checked them in before the gateway was apart from it; then, Kept, the
// directories the gateway keeps: the link's directory and the pattern of every
// gateway's, the gateway's directory, and where the runs' records are, which a session
// checks last, after every file of Forager's it checked before the gateway was apart
// from it.
func (g *Gateway) files() []link.File {
	var out []link.File
	for _, c := range g.cfg.Credentials {
		if len(c.Adapter) > 0 {
			for _, d := range program.Dirs(c.Adapter[0]) {
				out = append(out, link.File{Path: d, What: "the directory of the credential " + accesskey.ShownName(c.Name, false) + "'s program"})
			}
		}
		if c.File != "" {
			out = append(out, link.File{Path: c.File, What: "the file the credential " + accesskey.ShownName(c.Name, false) + " is read from"})
		}
	}
	for _, t := range g.cfg.Tools {
		if len(t.Command) > 0 {
			for _, d := range program.Dirs(t.Command[0]) {
				out = append(out, link.File{Path: d, What: "the directory of the tool " + accesskey.ShownName(t.Name, false) + "'s program"})
			}
		}
	}
	out = append(out,
		link.File{Path: tool.SocketDirs(), What: "where the tools' sockets are made"},
		link.File{Path: g.dir, What: "the gateway's link directory", Kept: true},
		link.File{Path: filepath.Join(os.TempDir(), link.LinkDirPrefix+"*"), What: "where the gateways' links are made", Kept: true})
	if g.cfg.Dir != "" {
		out = append(out, link.File{Path: g.cfg.Dir, What: "the gateway's directory", Kept: true})
	}
	if g.cfg.RunDir != nil {
		// The directory the record directories are made in, named by the record
		// directory of a run id no run has.
		const none = "00000000-0000-0000-0000-000000000000"
		if dir := g.cfg.RunDir(none); filepath.Base(dir) == none {
			out = append(out, link.File{Path: filepath.Dir(dir), What: "where the run directories are kept", Kept: true})
		} else if dir != "" {
			out = append(out, link.File{Path: dir, What: "where the run directories are kept", Kept: true})
		}
	}
	var unique []link.File
	for _, f := range out {
		if f.Path != "" && !slices.ContainsFunc(unique, func(u link.File) bool { return u.Path == f.Path }) {
			unique = append(unique, f)
		}
	}
	return unique
}

// reserved are the variables the machine's credentials are read from, of Forager's own
// environment.
func (g *Gateway) reserved() []string {
	var out []string
	for _, c := range g.cfg.Credentials {
		if c.Env != "" && !slices.Contains(out, c.Env) {
			out = append(out, c.Env)
		}
	}
	return out
}

// Close stops taking runs and ends the gateway. Every run that is opening stops: its
// tries of Qory Apiary, the fetch of its values and the wait for its tools to listen
// end, and the run does not open, its run request a 503 and its record removed, so the
// run request that comes again opens it. A run whose open was past those steps opens,
// and then ends or is suspended as a live one.
//
// On the local link Close is called once the session is over, so it waits for no
// session: a run still live ends at once, without an exit, which a resend of its
// record completes as gateway_lost, and lets go of its secret, proxy, tools and
// credentials. Each run's events are flushed toward the server within
// [stream.CloseWait] (or the bound in the Config), whatever ctx allows, whose values alone
// pass on; then the link's directory is removed and the proxy stops.
//
// A gateway with Listen keeps its runs instead, for a gateway that starts again on the
// same directory. From the start of Close every request of a run, and every request
// that waits for a reopen, gets a 503 with no body, the session's sign to send it again
// later; the reopens in flight stop as the opens do, their records kept. At the same
// time every live run is suspended ([linkRun.suspend]): it lets go of what it holds,
// and its stream is flushed as above and kept ([stream.Run.Suspend]), with no
// session.exited or run.exited, and with its CA files and every file a reopen reads
// ([Gateway.reopen]). A run whose open or reopen ends while Close goes on, past the
// steps Close stops, is suspended as soon as it is armed ([Gateway.settle]). Once the
// opens and the reopens ended, so each run request has its answer, the one address
// closes, and Close waits for every run's suspend.
//
// What bounds Close with Listen, with values in code, the four running side by side:
// a live run closes its two proxies within 1 second each, stops its tools within one
// grace pair of the tool package's stopGrace, 10 seconds, and flushes within
// stream.CloseWait, 15 seconds, 27 seconds in all; a reopen that Close stops stops its
// tools within 10 seconds and flushes its record within stream.CloseWait, 25 seconds,
// and the one address then closes within 1 second, 26; an open that Close stops stops
// its tools within 10 seconds; and an open refused after the server registered it, its
// refusal answered, flushes its record within stream.CloseWait, 15 seconds, before
// Close goes on past the opens. A credential adapter whose child holds its output open,
// and a server that returns nothing to a flush's last try, are not bounded here.
//
// The Delivery is what the runs came to: their undelivered events, those of an open
// refused after the server registered it among them, and who closed a
// run that ended at the gateway, and how it ended. Close again waits for the first.
func (g *Gateway) Close(ctx context.Context) (Delivery, error) {
	g.mu.Lock()
	if g.closing {
		g.mu.Unlock()
		<-g.closed
		return g.delivery, g.closeErr
	}
	g.closing = true
	g.mu.Unlock()
	g.stopSweep()
	// Every run that is opening or reopening stops: its tries of Qory Apiary, the fetch
	// of its values and the wait for its tools; its request gets a 503, as one that comes
	// while the gateway closes.
	g.stopOpens()
	keep := g.svc != nil
	if keep {
		// Every live run is suspended now, side by side with the opens and the reopens
		// that wind down; a run that Close finds not yet armed is suspended by
		// [Gateway.settle].
		for _, lr := range g.liveRuns() {
			lr.suspend()
		}
	}
	g.opens.Wait()
	g.reopens.Wait()
	var errs []error
	if keep {
		// Each run request has its answer: the one address closes.
		shut, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		errs = append(errs, g.svc.close(shut))
		cancel()
	}
	// The runs now: the live ones and those an open or a reopen added since.
	runs := g.liveRuns()
	if !keep {
		for _, lr := range runs {
			lr.end(gatewayClosed)
		}
	}
	for _, lr := range runs {
		<-lr.done
		if lr.err != nil {
			errs = append(errs, lr.err)
		}
		g.delivery.Undelivered += lr.result.Undelivered
		g.closedRun(lr)
	}
	g.mu.Lock()
	errs = append(errs, g.spentErrs()...)
	g.mu.Unlock()
	if !keep {
		shut, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		if err := g.http.Shutdown(shut); err != nil {
			g.http.Close()
		}
		g.link.Close()
		errs = append(errs, g.proxies.Close())
		cancel()
	}
	if g.dir != "" {
		errs = append(errs, accesskey.ShownError(os.RemoveAll(g.dir)))
	}
	g.cancel()
	g.closeErr = errors.Join(errs...)
	close(g.closed)
	return g.delivery, g.closeErr
}

// liveRuns is the gateway's runs as they stand.
func (g *Gateway) liveRuns() []*linkRun {
	g.mu.Lock()
	defer g.mu.Unlock()
	runs := make([]*linkRun, 0, len(g.runs))
	for _, lr := range g.runs {
		runs = append(runs, lr)
	}
	return runs
}

// Wait returns once Close is done.
func (g *Gateway) Wait() { <-g.closed }
