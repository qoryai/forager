// Package run holds, for one run, the gateway's side of what a run is given before its
// process starts and while it goes: the policy in force, the credentials the gateway
// holds for it, the tools it starts for it, and what a reload of the server's run
// configuration changes of them.
//
// It decides and holds; it listens on nothing and starts no process but the tools. The
// caller drives it: [Decide] the policy in force, its image and the refusals of a run
// without a wall, [Run.Hold] the credentials and the tools, then the proxy by what the run says
// ([Run.NeedsCA], [Run.Uses], [Run.NodePaths]); on each run configuration the server
// answers, [Run.Read] and [Run.Reload], whose [Decision] the caller puts on the proxy
// and then [Run.Commit]s.
package run

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/gateway/internal/credential"
	"github.com/qoryai/forager/gateway/internal/proxy"
	"github.com/qoryai/forager/gateway/internal/routine"
	"github.com/qoryai/forager/gateway/internal/tool"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/sealed"
	"github.com/qoryai/forager/server"
)

// Config is what one run is given on the gateway's side.
type Config struct {
	// RunID is the run's id: the tools are started for it.
	RunID string
	// Node is the node's policy; nil means none. Without a server's policy it is the
	// run's, and none is mode observe. Beside a server's policy it narrows that one: the
	// node only takes away.
	Node *Policy
	// Server says the run has a server, whose run configuration a reload may bring
	// later. Fetched implies it.
	Server bool
	// Fetched is the run configuration the server answered for the run's labels; nil
	// when the run has no server, or the server names no run configuration.
	Fetched *Fetched
	// Labels are the run's labels: on the local link, those the run configuration is
	// asked for by; behind a separate gateway, those the attach's answer gives back of
	// the starter's registration.
	Labels map[string]string
	// Wall says the run's agent runs behind a wall.
	Wall bool
	// Credentials and Tools are the machine's definitions; the run's policy selects
	// among them by name.
	Credentials []Credential
	Tools       []Tool
	// Selects are the gateway's selection among Credentials, for a run that attached
	// with a run key behind a separate gateway; nil on the local link. The run gets it,
	// with or without a wall, when the run configuration's policy selects no credential,
	// at the start and at every reload.
	Selects []Selection
	// Images are the images the run's policy selects among, and the one it starts in
	// when the policy selects none, Start or else Default; they mean something only
	// behind a wall.
	Images Images
	// Narrowing is the session's narrowing of the policy, behind a separate gateway
	// alone; nil means none. It narrows the start's policy and every policy a reload
	// puts in force.
	Narrowing *Narrowing
	// Passes, when not nil, reports whether a session of the run passes a value for the
	// variable: a placeholder it passes a value for is then placeholder_conflict, at
	// the start and at every reload. The gateway gives the names the open joins pass,
	// none at the start; [Passing] makes one of a list of names. Nil passes none, and
	// the placeholders are the caller's to check, with [Run.Conflict], as a join's are.
	Passes func(name string) bool
	// Report receives one line per thing the run reports to its user: a credential's
	// renewal that failed, a tool's standard error, and an entry of the gateway's
	// selection whose credential the run does not get.
	// Nil reports nothing.
	Report func(string)
	// Log writes one line to the run's record, a dev.qory.run.log of stream stderr: a
	// value of the run configuration's credentials that expired with no renewal. Nil
	// writes none.
	Log func(string)
	// Secrets fetches the values of credentials of the run configuration in force, by
	// their names in the document's order, under digest, the digest Forager computed of
	// that document's bytes, and opens them: the secrets request. The run sends it when
	// it starts, for every credential, and again for each credential whose value has
	// expires_at ([renewer]). unauthorized are the model keys among credentials whose
	// renewal follows a 401 of the model provider, in the same order; nil for none. Nil
	// when the server's discovery lists no secrets endpoint; a run configuration with
	// credentials is then refused.
	Secrets func(ctx context.Context, digest string, credentials, unauthorized []string) (sealed.Values, error)
	// SessionSecrets is [Config.Secrets] for the start's request of a run configuration
	// with session secrets: it fetches and opens the values of credentials and of
	// session, the run configuration's session secrets, in the document's order, with one
	// secrets request. The run sends it only when it starts; a reopened run sends none
	// for its session secrets, whose values its sessions hold already. Nil when the
	// server's discovery lists no secrets endpoint; a run configuration with session
	// secrets is then refused.
	SessionSecrets func(ctx context.Context, digest string, credentials, session []string) (sealed.Values, error)
	// Tries calls fetch, the start's call of Secrets or SessionSecrets, again while the
	// server is away. Nil calls it once. A renewal does not use it: the renewer requests
	// the value again [credential.RetryWait] later.
	Tries func(ctx context.Context, fetch func(context.Context) error) error
	// Reopened says the run is reopened by a gateway that started again: its session
	// secrets are not fetched again.
	Reopened bool
	// Clock is the time renewals are judged by; nil is this machine's clock.
	Clock Clock
	// Revoked are the model keys a reopened run's record has out of the key group after
	// a 401 ([modelkey.Group.Revoked]), and Pending those whose renewal after a 401 is
	// pending ([modelkey.Group.Pending]). The secrets request leaves both out, since the
	// server returns 409 with no value to a whole request that has a name it cannot
	// seal. A revoked key gets no value and no renewal; a pending key gets its value
	// from its renewal, once its key group has it pending ([renewer]). Nil for
	// an open.
	Revoked, Pending []string
	// StackHosts are the gateway's gateway.stack_hosts, which the run's stack proxy
	// allows beside the run configuration's stack_hosts: each host of a harness
	// credential must be one of the two lists allows ([Run.StackAllows]).
	StackHosts []string
	// MaskShapes are the key shapes replaced with *** in the lines of an adapter and of
	// a tool that the run reports: the default shapes and the gateway's
	// Config.MaskShapes, as mask.Merge returns them. Nil is mask.Shapes.
	MaskShapes []mask.Shape
	// Switched is the reference a reopened run switched its image to, as its record has
	// it ([Run.SwitchImage]); empty for an open, and for a run that did not switch. The
	// run starts in that image, and its build-only credential is out: no secrets
	// request asks for its value, and the proxy never sets it.
	Switched string
	// BuildOver says a reopened run's record has a numbered join and no switch: its
	// build-only credential, which today's run configuration may list, is out as after a
	// switch, and the run is in no build phase.
	BuildOver bool
}

// Fetched is one run configuration as the server answered it.
type Fetched struct {
	// URL is where it was fetched from, the configuration document's run section.
	URL string
	// Digest is the server's digest of it, from the answer's header.
	Digest string
	// Document is the document; nil is one with no member.
	Document *server.RunConfiguration
}

// Run is one run on the gateway's side. Its methods may be called from several
// goroutines.
type Run struct {
	cfg    Config
	labels map[string]string
	defs   []credential.Definition
	tools  []tool.Definition
	// node is the node's policy, nil when the run has none, and beside the sides of
	// path rules [Policy.Under] put beside it, which no document holds: the run's copy
	// of them, taken when it starts and checked as taken, so the proxy and the record
	// hold them fixed for the run whatever the caller's [Policy] holds afterwards.
	node   *policy.Loaded
	beside []map[string][]string
	// start is the policy pinned at the start: the run's tools are fixed by it, and
	// img is the image it resolved to, fixed too, and named the image its run
	// configuration named, empty when it named none. A reload is checked against img
	// and named, also after the run switched its image.
	start *policy.Loaded
	img   Image
	named string
	// relay is the reference of the machine's default image, which the wall starts the
	// run's relay from whatever image the run gets.
	relay  string
	served map[string]string
	server bool
	chosen []tool.Chosen
	// terminates says the proxy holds the run's authority, from the start on.
	terminates bool

	mu sync.Mutex
	// pol is the policy in force, held its credentials, and runDigest the server's
	// digest of the run configuration in force, empty when none was fetched.
	pol *policy.Loaded
	// guard are the names the guard opens under pol ([Run.GuardNames]), and read those
	// of each policy Read made that a reload has not decided yet, and images the image
	// its run configuration named, when it named one.
	guard     []string
	read      map[*policy.Loaded][]string
	images    map[*policy.Loaded]string
	held      *credential.Held
	runDigest string
	// computed is the digest Forager computed of the bytes of the run configuration in
	// force, the one a renewal's secrets request is sent under, and computedRead those of
	// each run configuration Read read that a reload has not decided yet.
	computed     string
	computedRead map[*policy.Loaded]string
	// creds are the credentials and the default_model_provider_credential_name of each
	// run configuration Read read that a reload has not decided yet.
	creds map[*policy.Loaded]storedSet

	// stored are the credentials of the run configuration the run started with, and
	// values their values, as they opened or as a renewal replaced them, cleared by
	// Close. storedDefault is its default_model_provider_credential_name, empty when it
	// names none.
	stored        []server.RunCredential
	storedDefault string
	// session are the session secrets of the run configuration the run started with,
	// in the document's order, fixed for the run: a reload's run configuration that has
	// others changes nothing. Their values are in values, from the open on, and never
	// renewed.
	session []string
	values  sealed.Values
	// unopened is true while values is the zero Values of a reopened run that sent no
	// secrets request, every credential being left out ([Run.leftOut]): the first
	// value a renewal brings becomes values ([Run.replaceValue]).
	unopened bool
	// stack are the stack_hosts of the run configuration the run started with, nil
	// when it has none, fixed for the run; stacks are those of each run configuration
	// Read read that a reload has not decided yet.
	stack  []string
	stacks map[*policy.Loaded][]string
	// hidden is harness_hidden of the run configuration the run started with, fixed
	// for the run. harnessClosed is true once [Run.CloseHarness] cleared the values of
	// the harness credentials: from then on no renewal puts one back.
	hidden        bool
	harnessClosed bool
	// applies are where each of stored is set, fixed when the run opens: the answer's
	// apply, or the entry's items.
	applies map[string][]credential.StoredApply
	// renew fetches again the values with expires_at; nil when none has it.
	renew *renewer
	// keysOut are the model keys of stored with account_claim whose value opened with
	// no string at it ([credential.AccountClaim]), fixed when the run opens: the proxy
	// never sets them ([Run.KeysOut]).
	keysOut []string
	// switched is the image the run switched to ([Run.SwitchImage]), nil before the
	// switch: from then on it is the run's image, and the build-only credential is out.
	switched *Image
	// buildOver is [Config.BuildOver]: the build-only credential is out, as after a
	// switch.
	buildOver bool
	// buildIn says the run's build join is open ([Run.SetBuildJoin]): only then is the
	// build-only credential among the proxy's uses ([Run.InForce]).
	buildIn bool
}

// storedSet is what a run configuration says of the run's credentials: its credentials
// and its default_model_provider_credential_name.
type storedSet struct {
	creds       []server.RunCredential
	defaultName string
}

// Decide is the policy a run starts under, and refuses a run that cannot have it: the
// node's policy, the server's run configuration narrowed by it, or none, mode observe.
// A run without a wall refuses a policy that selects tools or has path rules, the
// node's beside a server's and a ceiling's the node's policy was put under included,
// and one that selects an image, a [*refusal.NeedsWall]: its credentials are the
// gateway's to set with or without a wall. Behind a wall the
// policy's image, or the one the run configuration names, or else the machine's start
// image or default, is resolved among [Config.Images]: a definition that cannot be
// one, a name defined twice, an allow list that cannot be one, a name the machine does
// not define, image_unknown, a start image that names no definition, image_unknown,
// a reference not pinned by digest, run_configuration_invalid,
// and one under none of the allowed prefixes, image_not_allowed, are no run.
func Decide(cfg Config) (*Run, error) {
	if cfg.Report == nil {
		cfg.Report = func(string) {}
	}
	r := &Run{cfg: cfg, labels: maps.Clone(cfg.Labels), server: cfg.Server || cfg.Fetched != nil}
	r.defs = make([]credential.Definition, len(cfg.Credentials))
	for i, c := range cfg.Credentials {
		r.defs[i] = credential.Definition(c)
	}
	r.tools = make([]tool.Definition, len(cfg.Tools))
	for i, t := range cfg.Tools {
		r.tools[i] = tool.Definition(t)
	}
	pol := policy.None()
	if cfg.Node != nil {
		b, _ := json.Marshal(cfg.Node)
		node, err := policy.Read("policy", b)
		if err != nil {
			return nil, err
		}
		r.beside = copySides(cfg.Node.Egress.beside)
		if err := checkSides(r.beside); err != nil {
			return nil, err
		}
		r.node, pol = node, node
	}
	if cfg.Fetched == nil {
		r.guard = GuardNames(r.node, pol, cfg.Narrowing)
		pol = Narrow(pol, cfg.Narrowing)
	} else {
		fetched, err := r.Read(*cfg.Fetched)
		if err != nil {
			return nil, err
		}
		pol = fetched
		set := r.takeCreds(fetched)
		r.guard, r.named, r.stored, r.storedDefault = r.takeGuard(fetched), r.takeNamed(fetched), set.creds, set.defaultName
		r.stack = r.takeStack(fetched)
		if cfg.Fetched.Document != nil {
			r.served = cfg.Fetched.Document.Values()
			r.session = slices.Clone(cfg.Fetched.Document.SessionSecrets)
			r.computed = cfg.Fetched.Document.Computed
			r.hidden = cfg.Fetched.Document.HarnessHidden
		}
		if err := r.checkHarness(); err != nil {
			return nil, err
		}
		if err := r.checkPush(); err != nil {
			return nil, err
		}
		if err := r.checkPushHosts(fetched); err != nil {
			return nil, err
		}
		if err := r.checkKeyGroup(r.clock().Now()); err != nil {
			return nil, err
		}
		r.takeComputed(fetched)
		r.runDigest = pol.RunConfiguration
	}
	if !cfg.Wall {
		// Before any secrets request: no value of the run's leaves the server for a run
		// that is refused.
		if err := needsWall(pol, len(r.beside) > 0, len(r.session) > 0); err != nil {
			return nil, err
		}
	}
	if len(r.stored) > 0 && cfg.Secrets == nil {
		return nil, refusal.New(refusal.RunConfigurationInvalid, nil,
			"run configuration %s: enrol an access key allowed stored secrets: the document has credentials, and Qory Apiary's configuration document lists no secrets endpoint for this access key", accesskey.ShownValue(cfg.Fetched.URL, false))
	}
	if r.fetchesSession() && cfg.SessionSecrets == nil {
		return nil, refusal.New(refusal.RunConfigurationInvalid, nil,
			"run configuration %s: enrol an access key allowed stored secrets: the document has session secrets, and Qory Apiary's configuration document lists no secrets endpoint for this access key", accesskey.ShownValue(cfg.Fetched.URL, false))
	}
	if cfg.Wall {
		img, err := cfg.Images.resolve(pol.Policy.Image)
		if err != nil {
			return nil, err
		}
		r.img, r.relay = img, cfg.Images.defaultImage().Ref
		r.buildOver = cfg.BuildOver
		if cfg.Switched != "" {
			to, err := cfg.Images.switchTo(cfg.Switched)
			if err != nil {
				return nil, fmt.Errorf("the image the run switched to: %w", err)
			}
			r.switched = &to
		}
	}
	r.start, r.pol = pol, pol
	return r, nil
}

// needsWall refuses what a policy selects that needs a wall, a [*refusal.NeedsWall]
// naming it: tools and path rules, the node's beside a server's and the sides beside
// the node's policy, beside, included, an image, and, when session is true, the run
// configuration's session secrets, which reach only the containers of a walled run.
// Credentials need none: a program that ignores the proxy sends only their
// placeholders.
func needsWall(pol *policy.Loaded, beside, session bool) error {
	var names []string
	if len(pol.Policy.Tools) > 0 {
		names = append(names, "tools")
	}
	if len(pol.Policy.Egress.Paths) > 0 || nodePaths(pol) > 0 || beside {
		names = append(names, "paths")
	}
	if pol.Policy.Image != "" {
		names = append(names, "image="+pol.Policy.Image)
	}
	if session {
		names = append(names, "session_secrets")
	}
	if names == nil {
		return nil
	}
	return &refusal.NeedsWall{Names: names}
}

// Hold resolves the credentials the policy in force selects and chooses its tools,
// beside them: a credential that does not resolve, a tool that cannot be chosen or
// that cannot be beside the credentials, and a placeholder [Config.Passes] says the run
// passes a value for, are no run. When the run configuration the run starts with has
// credentials or session secrets, it first fetches and opens their values with
// [Config.Secrets], or [Config.SessionSecrets], and refuses a credential's value that a
// header cannot hold. A session secret's name the machine's credentials are read from
// is variable_reserved, before any fetch, and one that is a placeholder of a credential
// or a tool the gateway holds is placeholder_conflict. It is called once, after
// [Decide].
func (r *Run) Hold(ctx context.Context) error {
	if err := r.checkReserved(); err != nil {
		return err
	}
	if len(r.stored) > 0 || r.fetchesSession() {
		if err := r.open(ctx); err != nil {
			return err
		}
	}
	held, err := r.hold(ctx, r.start, r.buildDone())
	if err != nil {
		r.clearValues()
		return err
	}
	chosen, err := r.choose(held)
	if err != nil {
		held.Close()
		r.clearValues()
		return err
	}
	if err := r.checkPlaceholders(slices.Concat(held.Placeholders, tool.Placeholders(chosen))); err != nil {
		held.Close()
		r.clearValues()
		return err
	}
	r.mu.Lock()
	r.held = held
	r.mu.Unlock()
	r.renew.start(routine.ForRun(r.cfg.Report, r.cfg.RunID))
	r.chosen = chosen
	pol := r.start
	r.terminates = len(held.Uses) > 0 || len(chosen) > 0 || len(pol.Policy.Egress.Paths) > 0 || nodePaths(pol) > 0 || len(r.beside) > 0 || r.server || r.hasHarness()
	return nil
}

// fetchesSession says the run fetches the values of its session secrets when it opens:
// it has some, and it is not a reopened run.
func (r *Run) fetchesSession() bool { return len(r.session) > 0 && !r.cfg.Reopened }

// checkReserved refuses a session secret's name the machine's credentials are read
// from, variable_reserved.
func (r *Run) checkReserved() error {
	reserved := r.Reserved()
	for _, name := range r.session {
		if slices.Contains(reserved, name) {
			shown := accesskey.ShownName(name, false)
			return refusal.New(refusal.VariableReserved, refusal.Shown(name),
				"Give the session secret %s another name.\nThe machine's credentials are read from %s", shown, shown)
		}
	}
	return nil
}

// checkPlaceholders refuses a session secret's name that is one of placeholders, the
// placeholders of the credentials and the tools the gateway holds, placeholder_conflict.
func (r *Run) checkPlaceholders(placeholders []string) error {
	for _, name := range r.session {
		if slices.Contains(placeholders, name) {
			shown := accesskey.ShownName(name, false)
			return refusal.New(refusal.PlaceholderConflict, refusal.Shown(name),
				"Give the session secret %s another name.\n%s is a placeholder of a credential the gateway holds outside the enclosure", shown, shown)
		}
	}
	return nil
}

// Open is [Decide] and then [Run.Hold].
func Open(ctx context.Context, cfg Config) (*Run, error) {
	r, err := Decide(cfg)
	if err != nil {
		return nil, err
	}
	if err := r.Hold(ctx); err != nil {
		return nil, err
	}
	return r, nil
}

// Close stops the renewals of the credentials the run holds, those of the run
// configuration's values among them, and overwrites the values of the run
// configuration's credentials. The tools are the caller's to stop, with the set
// [Run.StartTools] returned.
func (r *Run) Close() {
	r.mu.Lock()
	held := r.held
	r.held = nil
	r.mu.Unlock()
	if held != nil {
		held.Close()
	}
	r.renew.close()
	r.clearValues()
}

// computedDigest is the digest Forager computed of the run configuration in force.
func (r *Run) computedDigest() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.computed
}

// takeComputed is the digest Forager computed of the run configuration of a policy
// [Run.Read] made, empty when none was read from bytes, and forgets it.
func (r *Run) takeComputed(p *policy.Loaded) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	d := r.computedRead[p]
	delete(r.computedRead, p)
	return d
}

// open fetches and opens the values of the start's run configuration's credentials,
// under the digest Forager computed of the document's bytes, and refuses a value a
// header cannot hold, a model key's value that starts with none of its key_prefixes,
// a value that expired before the run started, and one whose apply is outside its
// entry ([checkOpened]). A model key with account_claim whose value has no string at it
// leaves the key group ([Run.KeysOut]), with a line in the run's record; when no key of
// the group is left, the run is refused. The keys of [Config.Revoked] and
// [Config.Pending] are left out of the request and of these checks. The same request
// asks for the values of the session secrets, unless the run is reopened; a session
// value may hold any character but NUL, and none of these checks applies to it.
func (r *Run) open(ctx context.Context) error {
	var names []string
	var entries []server.RunCredential
	for _, c := range r.stored {
		if r.leftOut(c.Name) || r.buildGone(c.Name) {
			continue
		}
		names = append(names, c.Name)
		entries = append(entries, c)
	}
	digest := ""
	if d := r.cfg.Fetched.Document; d != nil {
		digest = d.Computed
	}
	var session []string
	if r.fetchesSession() {
		session = r.session
	}
	// The contract's request names at least one credential or session secret: a
	// reopened run whose every credential is left out sends none, and gets its values
	// from their renewals.
	var values sealed.Values
	fetch := func(ctx context.Context) (err error) {
		switch {
		case len(session) > 0:
			values, err = r.cfg.SessionSecrets(ctx, digest, names, session)
		case len(names) > 0:
			values, err = r.cfg.Secrets(ctx, digest, names, nil)
		}
		return err
	}
	var err error
	if r.cfg.Tries != nil {
		err = r.cfg.Tries(ctx, fetch)
	} else {
		err = fetch(ctx)
	}
	if err != nil {
		return err
	}
	now := r.clock().Now()
	for i, name := range names {
		v, _ := values.Value(name)
		if !HeaderValue(v) {
			values.Clear()
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(name),
				"run configuration %s: store another value of the credential %s in Qory Apiary: its value has a control character, or a space or tab at its start or end, which a header value cannot have", accesskey.ShownValue(r.cfg.Fetched.URL, false), accesskey.ShownName(name, true))
		}
		if prefixes := entries[i].KeyPrefixes; !credential.KeyMatches(prefixes, v) {
			values.Clear()
			shown := make([]string, len(prefixes))
			for j, p := range prefixes {
				shown[j] = accesskey.ShownValue(p, true)
			}
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(name),
				"run configuration %s: store in Qory Apiary a value of the credential %s that starts with %s: the stored value starts with none of its key_prefixes", accesskey.ShownValue(r.cfg.Fetched.URL, false), accesskey.ShownName(name, true), strings.Join(shown, " or "))
		}
		if err := checkOpened(entries[i], values, now); err != nil {
			values.Clear()
			return err
		}
	}
	if err := r.checkClaims(values); err != nil {
		values.Clear()
		return err
	}
	r.applies = make(map[string][]credential.StoredApply, len(r.stored))
	for _, c := range r.stored {
		r.applies[c.Name] = effectiveApply(c, values)
	}
	r.renew = newRenewer(r, values, r.cfg.Pending, now)
	r.mu.Lock()
	r.values, r.unopened = values, len(names) == 0 && len(session) == 0
	r.mu.Unlock()
	return nil
}

// checkClaims sets keysOut: each model key with account_claim whose opened value in
// values has no string at it ([credential.AccountClaim]), with a line in the run's
// record that contains why, never the value or the claim. It refuses the run,
// run_configuration_invalid, when no key of a key group of the run is left and none of
// that group's keys is out or pending after a 401 ([Config.Revoked], [Config.Pending]):
// a reopened run whose keys a 401 took out stops with model_key_unauthorized. The
// refusal contains the group's `group` value; its shown names are the default model
// provider credential for the default model provider credential's group, and the
// group's first key for another group.
func (r *Run) checkClaims(values sealed.Values) error {
	var out []string
	for _, c := range r.stored {
		if c.Auth.AccountClaim == "" || r.leftOut(c.Name) {
			continue
		}
		v, _ := values.Value(c.Name)
		_, err := credential.AccountClaim(v, c.Auth.AccountClaim)
		if err == nil {
			continue
		}
		out = append(out, c.Name)
		if r.cfg.Log != nil {
			r.cfg.Log(fmt.Sprintf("Store in Qory Apiary a value of the model key %s with a string at its account_claim; the run does not set the key: %v",
				accesskey.ShownName(c.Name, true), err))
		}
	}
	left := func(c server.RunCredential) bool {
		return !slices.Contains(out, c.Name) && !r.leftOut(c.Name)
	}
	refuse := func(group []server.RunCredential, name string) error {
		after401 := slices.ContainsFunc(group, func(c server.RunCredential) bool { return r.leftOut(c.Name) })
		if len(group) == 0 || after401 || slices.ContainsFunc(group, left) {
			return nil
		}
		return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(name),
			"Store in Qory Apiary a value of a key of group %s with a string at its account_claim.\nNo key of the group has one in the run configuration %s", accesskey.ShownName(group[0].Group, true), accesskey.ShownValue(r.cfg.Fetched.URL, false))
	}
	// The default model provider credential's group first, by its default model
	// provider credential, so its refusal is the one a run gets when another group has
	// no key left too.
	defaultKeys := defaultGroup(r.stored, r.storedDefault)
	if err := refuse(defaultKeys, defaultName(defaultKeys, r.storedDefault)); err != nil {
		return err
	}
	for _, group := range storedGroups(r.stored) {
		if len(defaultKeys) > 0 && group[0].Name == defaultKeys[0].Name {
			continue
		}
		if err := refuse(group, group[0].Name); err != nil {
			return err
		}
	}
	r.keysOut = out
	return nil
}

// leftOut reports whether the credential name is left out of the start's secrets
// request: a model key out or pending after a 401 ([Config.Revoked], [Config.Pending]).
func (r *Run) leftOut(name string) bool {
	return slices.Contains(r.cfg.Revoked, name) || slices.Contains(r.cfg.Pending, name)
}

// KeysOut are the model keys whose value opened with no string at their account_claim,
// which leave the key group for the run ([modelkey.Group.Out]); none when every key
// has one. Call it after [Run.Hold].
func (r *Run) KeysOut() []string { return slices.Clone(r.keysOut) }

// clearValues overwrites the opened values of the run configuration's credentials,
// under r.mu, so it never overlaps the copy a request takes ([Run.storedUses]).
func (r *Run) clearValues() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.values.Clear()
	r.values, r.unopened = sealed.Values{}, false
}

// HeaderValue reports whether v, UTF-8, holds the contract's rule for a value set in a
// header: no control character but tab, of C0, DEL and C1, and no space or tab at its
// start or end. Every value from the server is held to it, whatever its scheme.
func HeaderValue(v []byte) bool {
	if len(v) == 0 || v[0] == ' ' || v[0] == '\t' || v[len(v)-1] == ' ' || v[len(v)-1] == '\t' {
		return false
	}
	for i := 0; i < len(v); {
		c, size := utf8.DecodeRune(v[i:])
		if c == utf8.RuneError && size <= 1 {
			return false
		}
		if c != '\t' && (c < 0x20 || (c >= 0x7f && c <= 0x9f)) {
			return false
		}
		i += size
	}
	return true
}

// RunID is the run's id.
func (r *Run) RunID() string { return r.cfg.RunID }

// Labels are the run's labels.
func (r *Run) Labels() map[string]string { return maps.Clone(r.labels) }

// Policy is the policy in force: the one the run started under until a reload is
// committed.
func (r *Run) Policy() *policy.Loaded {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pol
}

// Digest is the digest of the policy in force, the hex sha256 of its canonical JSON,
// which dev.qory.run.policy_applied reports; empty when no policy is, source none.
func (r *Run) Digest() string {
	pol := r.Policy()
	if pol.Source == "none" {
		return ""
	}
	return pol.Digest
}

// RunConfiguration is the server's digest of the run configuration in force, empty
// when none was fetched.
func (r *Run) RunConfiguration() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.runDigest
}

// Variables are the server's variables of the run configuration the run started
// with, nil when it has none. A reload leaves them: they are the run's from its start
// to its end.
func (r *Run) Variables() map[string]string { return maps.Clone(r.served) }

// SessionSecrets are the values of the session secrets of the run configuration the
// run started with, by name, nil when it has none or before [Run.Hold] opened them, and
// for a reopened run. A reload leaves them: they are the run's from its start to its
// end. Each call returns new strings, which the caller keeps no longer than it needs.
func (r *Run) SessionSecrets() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	names := r.values.SessionSecrets()
	if len(names) == 0 {
		return nil
	}
	out := make(map[string]string, len(names))
	for _, name := range names {
		b, _ := r.values.Session(name)
		out[name] = string(b)
	}
	return out
}

// NodePaths are the sides of path rules the proxy holds beside the policy's, fixed for
// the run so a reload that brings a server's policy is narrowed by them as the start
// is: the node's policy's beside a server's, then the sides [Policy.Under] put beside
// the node's policy, with a server or without. Nil when there are none.
func (r *Run) NodePaths() []map[string][]string {
	var out []map[string][]string
	if r.node != nil && r.server && len(r.node.Policy.Egress.Paths) > 0 {
		out = append(out, r.node.Policy.Egress.Paths)
	}
	return append(out, r.beside...)
}

// Beside are the sides of path rules [Policy.Under] put beside the node's policy, one
// per ceiling that has any, in order, fixed for the run: dev.qory.run.policy_applied
// lists them as ceiling_paths. Nil when there are none.
func (r *Run) Beside() []map[string][]string { return slices.Clone(r.beside) }

// Held are the credentials the run holds now.
func (r *Run) Held() *credential.Held {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.held
}

// Uses are the held credentials as the proxy sets them.
func (r *Run) Uses() []proxy.Credential { return r.InForce(ProxyUses(r.Held())) }

// StackHosts are the stack_hosts of the run configuration the run started with, in
// its order, nil when it has none: fixed when the run starts, so a reload with other
// stack_hosts is refused.
func (r *Run) StackHosts() []string { return slices.Clone(r.stack) }

// StackCheck is the node's decision on a host for the run configuration's
// stack_hosts.
type StackCheck int

const (
	// StackAllowed is a host an entry of StackHosts matches and the node's policy
	// allows.
	StackAllowed StackCheck = iota
	// StackUnlisted is a host no entry of StackHosts matches.
	StackUnlisted
	// StackNodeRefuses is a host the node's policy does not allow
	// ([policy.Egress.Allows], under its mode).
	StackNodeRefuses
	// StackNodePaths is a host the node's policy, or a side beside it, has path rules
	// for: the stack proxy does not check the node's path rules. It tunnels a host with
	// no harness credential, and on a harness credential's host it checks the
	// credential's paths alone.
	StackNodePaths
)

// StackChecked decides host, a host in the form [policy.Host] returns, for the run
// configuration's stack_hosts: the node only takes away. A host an entry of
// [Run.StackHosts] matches is allowed when the node's policy, if the run has one,
// allows it and no path rule of the node's covers it.
func (r *Run) StackChecked(host string) StackCheck {
	if _, ok := policy.Match(r.stack, host); !ok {
		return StackUnlisted
	}
	if r.node == nil {
		return StackAllowed
	}
	if !r.node.Policy.Egress.Allows(host) {
		return StackNodeRefuses
	}
	for _, side := range append([]map[string][]string{r.node.Policy.Egress.Paths}, r.beside...) {
		if _, _, ok := policy.HostPaths(side, host); ok {
			return StackNodePaths
		}
	}
	return StackAllowed
}

// Image is the run's image, resolved among [Config.Images]: the one it starts in, or,
// once it switched, the one it switched to ([Run.SwitchImage]); zero without a wall,
// and a Ref alone when the default is a reference.
func (r *Run) Image() Image {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.switched != nil {
		return *r.switched
	}
	return r.img
}

// Switched is the reference the run switched its image to, empty before the switch.
func (r *Run) Switched() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.switched == nil {
		return ""
	}
	return r.switched.Ref
}

// buildDone reports whether the run's build-only credential is out for good: the run
// switched its image, or its record had a numbered join and no switch
// ([Config.BuildOver]).
func (r *Run) buildDone() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.switched != nil || r.buildOver
}

// hasBuildOnly reports whether the run configuration has a build-only credential.
func (r *Run) hasBuildOnly() bool {
	return slices.ContainsFunc(r.stored, func(c server.RunCredential) bool { return c.BuildOnly && c.Work() })
}

// BuildPhase reports whether the run is in its build phase: its run configuration has
// a build-only credential, and the run has not switched its image, nor had a numbered
// join before a reopen. The gateway then takes the build join alone.
func (r *Run) BuildPhase() bool { return !r.buildDone() && r.hasBuildOnly() }

// SetBuildJoin records whether the run's build join is open, from the gateway's 200 to
// it until its step's dev.qory.run.step_exited, and reports whether that changes the
// proxy's uses ([Run.InForce]): only for a run with a build-only credential that is
// not out for good.
func (r *Run) SetBuildJoin(open bool) bool {
	r.mu.Lock()
	changed := r.buildIn != open && r.switched == nil && !r.buildOver
	r.buildIn = open
	r.mu.Unlock()
	return changed && r.hasBuildOnly()
}

// InForce are uses, the proxy's credentials of a decision or of the credentials held,
// as the proxy sets them now: without the build-only credential, apart from while the
// run's build join is open before the switch. Every privileged request in that window
// gets it, so the session refuses a build join while the run's setup container runs,
// and a setup during the build join: no setup container, and no container after the
// build join, gets the build-only credential.
func (r *Run) InForce(uses []proxy.Credential) []proxy.Credential {
	r.mu.Lock()
	in := r.buildIn && r.switched == nil && !r.buildOver
	r.mu.Unlock()
	if in {
		return uses
	}
	return slices.DeleteFunc(slices.Clone(uses), func(u proxy.Credential) bool {
		return slices.ContainsFunc(r.stored, func(c server.RunCredential) bool { return c.Name == u.Name && c.BuildOnly })
	})
}

// buildGone reports whether name is the build-only credential of a run that switched
// its image: no secrets request asks for its value, no renewal puts one back, and the
// proxy never sets it.
func (r *Run) buildGone(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buildGoneLocked(name)
}

// buildGoneLocked is [Run.buildGone], called with r.mu held.
func (r *Run) buildGoneLocked(name string) bool {
	return (r.switched != nil || r.buildOver) && slices.ContainsFunc(r.stored, func(c server.RunCredential) bool { return c.Name == name && c.BuildOnly })
}

// SwitchImage decides the switch of the run's image to ref, the image its build join
// made, once: ref must be a reference pinned by digest, image_not_pinned, under one of
// the machine's allowed prefixes, image_not_allowed; it starts under the runtime and
// Docker that [Images.resolve] gives it. The decision holds the
// run's credentials again without the build-only one, for the caller to set on the
// proxy in one step and [Run.Commit]: from then on [Run.Image] is the switched image,
// every reload keeps it, and the build-only credential's value is gone. The same ref
// again after the switch is an unchanged decision with the switched image; another
// ref is image_switched. A run without a wall has no image to switch.
func (r *Run) SwitchImage(ctx context.Context, ref string) (*Decision, error) {
	if !r.cfg.Wall {
		return nil, errors.New("a run without a wall has no image to switch")
	}
	r.mu.Lock()
	switched := r.switched
	r.mu.Unlock()
	if switched != nil {
		if switched.Ref == ref {
			return &Decision{Unchanged: true, Policy: r.Policy(), Image: *switched}, nil
		}
		shown := accesskey.ShownName(ref, false)
		return nil, refusal.New(CodeImageSwitched, []string{shown}, "the run switched its image to %s already, and takes one switch", accesskey.ShownName(switched.Ref, false))
	}
	img, err := r.cfg.Images.switchTo(ref)
	if err != nil {
		return nil, err
	}
	pol := r.Policy()
	fresh, err := r.hold(ctx, pol, true)
	if err != nil {
		return nil, err
	}
	return &Decision{Policy: pol, Uses: ProxyUses(fresh), Guard: r.GuardNames(), Image: img, held: fresh, switched: &img}, nil
}

// RelayImage is the reference of the machine's default image, which the wall starts
// the run's relay from: empty without a wall, or when the machine has no default.
func (r *Run) RelayImage() string { return r.relay }

// Chosen are the run's tools, fixed when it starts.
func (r *Run) Chosen() []tool.Chosen { return r.chosen }

// CredentialPlaceholders are the variables the enclosure gets with a placeholder for
// the credentials the run holds now.
func (r *Run) CredentialPlaceholders() []string {
	held := r.Held()
	if held == nil {
		return nil
	}
	return slices.Clone(held.Placeholders)
}

// ToolPlaceholders are the variables the enclosure gets with a placeholder for the
// run's tools, each once.
func (r *Run) ToolPlaceholders() []string { return tool.Placeholders(r.chosen) }

// Placeholders are the credentials' placeholders and then the tools'.
func (r *Run) Placeholders() []string {
	return slices.Concat(r.CredentialPlaceholders(), r.ToolPlaceholders())
}

// Reserved are the names of the variables the machine's credentials are read from, of
// Forager's own environment: a walled run that passes one into the enclosure is
// variable_reserved, and an unwalled one has its values left out.
func (r *Run) Reserved() []string {
	var out []string
	for _, c := range r.cfg.Credentials {
		if c.Env != "" {
			out = append(out, c.Env)
		}
	}
	return out
}

// Conflict refuses a placeholder the run passes a value for, as passes reports it:
// the credentials' first, then the tools', placeholder_conflict.
func (r *Run) Conflict(passes func(name string) bool) error {
	for _, name := range r.CredentialPlaceholders() {
		if passes(name) {
			return credentialConflict(name)
		}
	}
	for _, name := range r.ToolPlaceholders() {
		if passes(name) {
			return toolConflict(name)
		}
	}
	return nil
}

// NeedsCA says the run has an authority of its own: for the hosts a credential is for,
// the hosts of its harness credentials on the stack proxy, the hosts its tools serve
// and the hosts with path rules, and with a server always,
// with or without a wall, since a reload may bring a run configuration with
// credentials or path rules, and the agent's tools trust only what they were given at
// the start.
func (r *Run) NeedsCA() bool { return r.terminates }

// ToolEnv is the environment a tool gets: Forager's own, without the variables the
// machine's credentials and the access key are read from, which are Forager's to
// hold and no tool's.
func (r *Run) ToolEnv() []string {
	var out []string
	for _, kv := range accesskey.WithoutVariables(os.Environ()) {
		name, _, _ := strings.Cut(kv, "=")
		if !slices.ContainsFunc(r.cfg.Credentials, func(c Credential) bool { return c.Env == name }) {
			out = append(out, kv)
		}
	}
	return out
}

// StartTools starts the run's tools with [Run.ToolEnv], and waits until each listens.
func (r *Run) StartTools(ctx context.Context) (*tool.Set, error) {
	return tool.Start(ctx, r.chosen, r.cfg.RunID, r.ToolEnv(), r.cfg.Report, r.cfg.MaskShapes)
}

// Read reads a run configuration the server answered: the policy it puts in force,
// beside its URL and digest. Without a security_policy it is the node's, or none. With
// one, it is the server's, narrowed by the node's when the run has one. An image the
// run configuration names is the policy's image selection, which the server's policy
// and the node's must name as well when they name one, else image_unknown. When the
// server's side selects no credential, the run's credentials are the gateway's
// selection, [Config.Selects], capped by the node's credentials member.
// A security_policy the schema refuses, and an image that is not a reference pinned by
// digest, are run_configuration_invalid.
func (r *Run) Read(f Fetched) (*policy.Loaded, error) {
	var fetched *policy.Loaded
	if f.Document != nil && f.Document.SecurityPolicy != nil {
		var err error
		if fetched, err = policy.Read("run-configuration", f.Document.SecurityPolicy); err != nil {
			return nil, refusal.New(refusal.RunConfigurationInvalid, nil, "run configuration %s: %s", accesskey.ShownValue(f.URL, false), accesskey.ShownValue(err.Error(), false))
		}
		fetched.Source = "fetched"
	}
	if f.Document != nil {
		if err := server.CheckCredentials(f.Document.Credentials, f.Document.DefaultModelProviderCredentialName); err != nil {
			return nil, fmt.Errorf("run configuration %s: %w", accesskey.ShownValue(f.URL, false), err)
		}
		if err := server.CheckSessionSecrets(f.Document); err != nil {
			return nil, fmt.Errorf("run configuration %s: %w", accesskey.ShownValue(f.URL, false), err)
		}
	}
	pol, err := inForce(fetched, r.node, f.URL, f.Digest)
	named := ""
	if err == nil && f.Document != nil && f.Document.Image != "" {
		named = f.Document.Image
		err = nameImage(pol, fetched, r.node, named)
	}
	if err == nil && len(r.cfg.Selects) > 0 && (fetched == nil || len(fetched.Policy.Credentials) == 0) {
		err = r.selects(pol)
	}
	if err != nil {
		return nil, fmt.Errorf("run configuration %s: %w", accesskey.ShownValue(f.URL, false), err)
	}
	out := Narrow(pol, r.cfg.Narrowing)
	r.mu.Lock()
	if r.read == nil {
		r.read = map[*policy.Loaded][]string{}
	}
	r.read[out] = GuardNames(r.node, pol, r.cfg.Narrowing)
	if f.Document != nil && (len(f.Document.Credentials) > 0 || f.Document.DefaultModelProviderCredentialName != "") {
		if r.creds == nil {
			r.creds = map[*policy.Loaded]storedSet{}
		}
		r.creds[out] = storedSet{f.Document.Credentials, f.Document.DefaultModelProviderCredentialName}
	}
	if f.Document != nil && f.Document.Computed != "" {
		if r.computedRead == nil {
			r.computedRead = map[*policy.Loaded]string{}
		}
		r.computedRead[out] = f.Document.Computed
	}
	if named != "" {
		if r.images == nil {
			r.images = map[*policy.Loaded]string{}
		}
		r.images[out] = named
	}
	if f.Document != nil && len(f.Document.StackHosts) > 0 {
		if r.stacks == nil {
			r.stacks = map[*policy.Loaded][]string{}
		}
		r.stacks[out] = slices.Clone(f.Document.StackHosts)
	}
	r.mu.Unlock()
	return out, nil
}

// nameImage puts the image a run configuration names in pol, the policy it puts in
// force, as the policy's image selection. It refuses an image that is not a reference
// pinned by digest, run_configuration_invalid, and one that the server's policy,
// fetched, or the node's selects another image than, image_unknown: a name and a
// reference of one image are two.
func nameImage(pol, fetched, node *policy.Loaded, image string) error {
	if err := server.CheckConfigurationImage(image); err != nil {
		return err
	}
	for _, side := range []struct {
		what string
		pol  *policy.Loaded
	}{{"server's", fetched}, {"node's", node}} {
		if side.pol != nil && side.pol.Policy.Image != "" && side.pol.Policy.Image != image {
			return refusal.New(refusal.ImageUnknown, []string{accesskey.ShownName(image, false)}, "the run configuration names the image %s, and the %s policy the image %s", accesskey.ShownName(image, false), side.what, accesskey.ShownName(side.pol.Policy.Image, false))
		}
	}
	pol.Policy.Image = image
	return nil
}

// selects puts the gateway's selection, [Config.Selects], in the credentials of pol, a
// policy [Run.Read] made whose server's side selects none, narrowed by the node's
// credentials member whenever the node's policy has one, beside a server's policy or
// alone in force, as the server's selection is: a selected credential the member does
// not list is no run. Nothing is resolved here: the policy's credentials are resolved
// as any are.
func (r *Run) selects(pol *policy.Loaded) error {
	var selected []policy.Selected
	for _, s := range r.cfg.Selects {
		selected = append(selected, policy.Selected{Name: s.Name})
	}
	if r.node != nil && r.node.Policy.Credentials != nil {
		var out []string
		for _, sel := range selected {
			if !slices.ContainsFunc(r.node.Policy.Credentials, func(b policy.Selected) bool {
				return b.Name == sel.Name && (b.Argument == "" || b.Argument == sel.Argument)
			}) {
				out = append(out, accesskey.ShownName(sel.Name, false))
			}
		}
		if len(out) > 0 {
			return fmt.Errorf("the gateway selects the credentials %s, which the node's policy does not list", strings.Join(out, ", "))
		}
	}
	if len(selected) > 0 || len(pol.Policy.Credentials) > 0 {
		// The selection is the run's credentials. With the node's policy alone in force,
		// its credentials member is the selection's cap, as beside a server's policy, and
		// not the run's; a member that lists none is kept as written when nothing is
		// selected.
		pol.Policy.Credentials = selected
	}
	return nil
}

// takeGuard is the guard's names of a policy [Run.Read] made, forgotten once taken;
// [GuardNames] of the node's policy and p for one it did not make.
func (r *Run) takeGuard(p *policy.Loaded) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	names, ok := r.read[p]
	if !ok {
		return GuardNames(r.node, p, r.cfg.Narrowing)
	}
	delete(r.read, p)
	return names
}

// takeCreds is the credentials and the default_model_provider_credential_name of the
// run configuration of a policy [Run.Read] made, empty when it has neither, and forgets
// them.
func (r *Run) takeCreds(p *policy.Loaded) storedSet {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.creds[p]
	delete(r.creds, p)
	return c
}

// takeNamed is the image the run configuration of a policy [Run.Read] made named,
// empty when it named none, and forgets it.
func (r *Run) takeNamed(p *policy.Loaded) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	named := r.images[p]
	delete(r.images, p)
	return named
}

// takeStack is the stack_hosts of the run configuration of a policy [Run.Read] made,
// nil when it has none, and forgets them.
func (r *Run) takeStack(p *policy.Loaded) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	hosts := r.stacks[p]
	delete(r.stacks, p)
	return hosts
}

// GuardNames are the names a guarded proxy opens, this machine's own addresses and the
// private network addresses reached for them, under pol, the policy in force before n
// narrows it: the entries of the node's policy's allow list that name a host itself,
// not a "*." pattern, and that pol's allow list matches by [policy.Match] or its
// allow_first list by [policy.Exact]. A server's policy, which pol may be or contain,
// opens nothing: with no node's policy, nil, there is no name. A session's narrowing
// only narrows, so it opens nothing either: under a pol that observes, no name at all,
// since every name its allow list holds is the narrowing's to choose. A nil n is no
// narrowing.
func GuardNames(node, pol *policy.Loaded, n *Narrowing) []string {
	if node == nil || (n != nil && pol.Policy.Egress.Mode != policy.Enforce) {
		return nil
	}
	var out []string
	for _, entry := range node.Policy.Egress.Allow {
		if strings.HasPrefix(entry, "*.") {
			continue
		}
		_, allowed := policy.Match(pol.Policy.Egress.Allow, entry)
		if _, first := policy.Exact(pol.Policy.Egress.AllowFirst, entry); allowed || first {
			out = append(out, entry)
		}
	}
	return out
}

// GuardNames are the names a guarded proxy opens under the policy in force:
// [GuardNames] of the node's policy and the policy before the session's narrowing.
func (r *Run) GuardNames() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.guard
}

// Narrowing is a session's narrowing of the policy the gateway holds for its run,
// behind a separate gateway alone: the narrowing of link-run-request.schema.json.
type Narrowing struct {
	// Allow, when not nil, puts the narrowing's side under enforce: a host it does not
	// cover is removed. Nil leaves its side under observe.
	Allow []string
	// Deny adds to the hosts denied.
	Deny []string
}

// Narrow is the policy pol narrowed by n, which only narrows: it combines with pol as
// a node's policy narrows a server's ([policy.Narrowed]), n's side under enforce when
// it lists allow and under observe otherwise, its deny added to pol's. The path rules,
// the credentials, the tools, the image, the source's URL and digest of the run
// configuration, and the node's side are pol's. The digest is the narrowed policy's
// own, the hex SHA-256 of its canonical JSON; a policy of source none that a
// narrowing narrows is of source config, the narrowing being the document the session
// passes. A nil n is pol.
func Narrow(pol *policy.Loaded, n *Narrowing) *policy.Loaded {
	if n == nil {
		return pol
	}
	mode := policy.Observe
	if n.Allow != nil {
		mode = policy.Enforce
	}
	side := &policy.Loaded{Policy: policy.Policy{Version: 1, Egress: policy.Egress{Mode: mode, Allow: slices.Clone(n.Allow), Deny: slices.Clone(n.Deny)}}}
	out, err := policy.Narrowed(pol, side)
	if err != nil {
		// The narrowing selects no tool, credential or image, which alone refuse.
		return pol
	}
	out.Node = pol.Node
	if out.Source == "none" {
		out.Source = "config"
	}
	b, _ := json.Marshal(out.Policy)
	sum := sha256.Sum256(b)
	out.Digest = hex.EncodeToString(sum[:])
	return out
}

// FixFirstError is a refusal whose report starts with its fix: Fix is the first line,
// and Cause, after the context the caller puts before it, the second. [Run.Reload]
// returns one whose Cause starts with "run configuration" and the URL, and ends with
// "the policy in force stays". The error is returned unwrapped, because a wrapper's
// text is not reported.
type FixFirstError struct {
	// Fix is a sentence the reader acts on, such as "Start a new run to use other
	// credentials.".
	Fix string
	// Cause is why the reload is refused.
	Cause string
}

// Error is Fix and Cause on two lines.
func (e *FixFirstError) Error() string { return e.Fix + "\n" + e.Cause }

// Settled reports whether a failed fetch of the run configuration is one the server
// answered and Forager refused, which is not asked for again until the answered digest
// changes: a document the client could not read, a policy the schema refuses, or a
// refusal Forager decides. Any other is asked for again on the next answer.
func Settled(err error) bool {
	var document *server.DocumentError
	var refused *policy.Error
	var code *accesskey.Refusal
	return errors.As(err, &document) || errors.As(err, &refused) || (errors.As(err, &code) && refusal.Decides(code.Code))
}

// Decision is what a reload puts in force, for the caller to set on the run's proxy
// in one step and then [Run.Commit], or to [Decision.Discard].
type Decision struct {
	// Unchanged says the run configuration is the one in force: nothing is set.
	Unchanged bool
	// Policy is the policy put in force, as dev.qory.run.policy_applied records it.
	Policy *policy.Loaded
	// Uses are its credentials as the proxy sets them.
	Uses []proxy.Credential
	// Guard are the names a guarded proxy opens under it ([GuardNames]): entries of the
	// node's policy that the policy before the session's narrowing allows.
	Guard []string
	// Image is the run's image: the one the run started in, which a reload's policy
	// must resolve to, or the one it switched to ([Run.SwitchImage]). Zero without a
	// wall.
	Image Image
	// CredentialsChanged says the policy selects other credentials than the one in
	// force.
	CredentialsChanged bool
	held               *credential.Held
	// computed is the digest Forager computed of the run configuration's bytes, empty
	// when it was not read from bytes.
	computed string
	// switched is the image of a decision of [Run.SwitchImage], nil for a reload's.
	switched *Image
}

// Discard stops the renewals of the decision's credentials, for a decision the
// caller does not put in force.
func (d *Decision) Discard() {
	if d.held != nil {
		d.held.Close()
	}
}

// Reload decides what a run configuration read with [Run.Read] puts in force. One
// that is the one in force is [Decision.Unchanged]. A reload is as strict as a start:
// what a start refuses, path rules or an image without a wall, a credential that does
// not resolve, fails the reload, and the policy in force stays; and the run's tools,
// image and stack_hosts are fixed when it starts. Whether a name needs a wall is
// decided by the run's wall, as [Decide] decides it, never by the run's authority,
// which every run with a server has. The image compared is the one the selection resolves to, so
// naming the machine's default, or no longer naming it, is no change; an image the run
// configuration names is fixed by the string, so one that differs from the start's,
// appears or disappears is refused.
func (r *Run) Reload(ctx context.Context, next *policy.Loaded) (*Decision, error) {
	guard, named, creds := r.takeGuard(next), r.takeNamed(next), r.takeCreds(next)
	stack, computed := r.takeStack(next), r.takeComputed(next)
	if next.RunConfiguration == r.RunConfiguration() {
		return &Decision{Unchanged: true, Policy: next}, nil
	}
	if !sameCredentials(creds.creds, r.stored) {
		return nil, &FixFirstError{
			Fix:   "Start a new run to use other credentials.",
			Cause: fmt.Sprintf("run configuration %s: a run's credentials from Qory Apiary are fixed when it starts, and this run configuration has other credentials than the run started with; the policy in force stays", accesskey.ShownValue(next.URL, false)),
		}
	}
	if creds.defaultName != r.storedDefault {
		return nil, &FixFirstError{
			Fix:   "Start a new run to change default_model_provider_credential_name.",
			Cause: fmt.Sprintf("run configuration %s: the run started with default_model_provider_credential_name %s, and this run configuration %s; the policy in force stays", accesskey.ShownValue(next.URL, false), shownField(r.storedDefault), setsTo(creds.defaultName)),
		}
	}
	if !sameHosts(stack, r.stack) {
		return nil, errors.New("start another run to use other stack hosts: a run's stack_hosts are fixed when it starts")
	}
	d, err := r.decide(ctx, next, named)
	if d != nil {
		d.Guard, d.computed = guard, computed
	}
	var fix *FixFirstError
	if errors.As(err, &fix) {
		return nil, &FixFirstError{Fix: fix.Fix, Cause: fmt.Sprintf("run configuration %s: %s; the policy in force stays", accesskey.ShownValue(next.URL, false), fix.Cause)}
	}
	if err != nil {
		return nil, fmt.Errorf("run configuration %s: %w; the policy in force stays", accesskey.ShownValue(next.URL, false), err)
	}
	return d, nil
}

// decide is the reload's check of one policy, whose run configuration named the image
// named, empty when it named none.
func (r *Run) decide(ctx context.Context, next *policy.Loaded, named string) (*Decision, error) {
	in := *next
	if !sameSelection(in.Policy.Tools, r.start.Policy.Tools) {
		return nil, errors.New("the run configuration selects other tools than the run started with; a run's tools are fixed when it starts")
	}
	if !r.cfg.Wall {
		if in.Policy.Image != "" {
			return nil, fmt.Errorf("the run configuration selects the image %s, which needs a wall", accesskey.ShownName(in.Policy.Image, true))
		}
		// What a start without a wall refuses, a reload refuses too: the run's authority
		// does not decide it, since every run with a server has one.
		// A reload's session secrets change nothing: the start's are the run's.
		if err := needsWall(&in, len(r.beside) > 0, false); err != nil {
			return nil, err
		}
	} else if named != r.named {
		return nil, r.imageMoved(named)
	} else if next, err := r.cfg.Images.resolve(in.Policy.Image); err != nil {
		return nil, err
	} else if next != r.img {
		return nil, errors.New("the run configuration selects another image than the run started in; a run's image is fixed when it starts")
	}
	fresh, err := r.hold(ctx, &in, r.buildDone())
	if err != nil {
		return nil, err
	}
	// Without default_model_provider_credential_name the default model provider
	// credential is the run configuration's one model key, or unset when it has none,
	// and a reload may select another: the runtime started with the first one's
	// variable and endpoint, so the default model provider credential is fixed as well.
	// Only a run configuration without default_model_provider_credential_name reaches
	// this check: Reload refuses a changed field, and with the field set on both sides
	// hold gives the field's key.
	if started := defaultOf(r.Held()); fresh.DefaultCredential != started {
		fresh.Close()
		was := "the run started with no model key"
		if started != "" {
			was = "the run started with the model key " + accesskey.ShownName(started, true)
		}
		is := "this run configuration has no model key"
		if fresh.DefaultCredential != "" {
			is = "this run configuration has one model key, " + accesskey.ShownName(fresh.DefaultCredential, true) + ", and no default_model_provider_credential_name"
		}
		return nil, &FixFirstError{
			Fix:   "Start a new run to change the default model provider credential.",
			Cause: was + "; " + is,
		}
	}
	if err := tool.Check(r.chosen, in.Policy.Egress.Mode, in.Policy.Egress.Listed(), claimedBy(fresh)); err != nil {
		fresh.Close()
		return nil, err
	}
	return &Decision{
		Policy: &in, Uses: ProxyUses(fresh), held: fresh,
		Image:              r.Image(),
		CredentialsChanged: !sameSelection(in.Policy.Credentials, r.Policy().Policy.Credentials),
	}, nil
}

// imageMoved refuses a reload whose run configuration names the image named, or none,
// when the start's named another, or none: the image a run starts in is fixed.
func (r *Run) imageMoved(named string) error {
	started := policy.ImageWithoutUserInfo(r.img.Ref)
	if r.img.Name != "" {
		started = r.img.Name
	}
	started = accesskey.ShownName(started, false)
	if named == "" {
		return fmt.Errorf("the run configuration names no image, and the run started in %s, which its run configuration named", started)
	}
	return fmt.Errorf("the run configuration names the image %s, and the run started in %s", accesskey.ShownName(named, false), started)
}

// Commit puts a decision the caller set on the proxy in force: its policy and its
// credentials are the run's from now on, and the credentials it replaces are closed.
// An unchanged decision changes nothing.
func (r *Run) Commit(d *Decision) {
	if d.Unchanged {
		return
	}
	var build []string
	if d.switched != nil {
		for _, c := range r.stored {
			if c.BuildOnly {
				build = append(build, c.Name)
			}
		}
		// No renewal of the build-only credential is planned from here on, and one in
		// flight keeps no value of it ([Run.replaceValue]).
		r.renew.drop(build)
	}
	r.mu.Lock()
	old := r.held
	r.pol, r.held, r.runDigest, r.guard = d.Policy, d.held, d.Policy.RunConfiguration, d.Guard
	if d.computed != "" {
		r.computed = d.computed
	}
	if d.switched != nil {
		r.switched = d.switched
		for _, name := range build {
			r.values.Drop(name)
		}
	}
	r.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

// hold resolves the credentials a policy selects, as the machine defines them, beside
// the run configuration's credentials the run started with, which replace a machine's
// credential that claims one of their hosts, and refuses a placeholder the run passes
// a value for: at the start and at every reload alike. With switched, the build-only
// credential is left out.
func (r *Run) hold(ctx context.Context, pol *policy.Loaded, switched bool) (*credential.Held, error) {
	if err := r.checkPushHosts(pol); err != nil {
		return nil, err
	}
	held, err := credential.ResolveWith(ctx, r.defs, pol.Policy.Credentials, r.storedUses(switched), r.storedDefault, pol.Policy.Egress.Mode, pol.Policy.Egress.Listed(), r.cfg.Report, r.cfg.MaskShapes)
	if err != nil {
		return nil, err
	}
	held.ReportPanics(routine.ForRun(r.cfg.Report, r.cfg.RunID))
	if r.cfg.Passes != nil {
		for _, name := range held.Placeholders {
			if r.cfg.Passes(name) {
				held.Close()
				return nil, credentialConflict(name)
			}
		}
	}
	return held, nil
}

// choose resolves the tools the start's policy selects, as the machine defines them,
// beside the credentials the run holds, and refuses a placeholder the run passes a
// value for.
func (r *Run) choose(held *credential.Held) ([]tool.Chosen, error) {
	pol := r.start
	chosen, err := tool.Choose(r.tools, pol.Policy.Tools)
	if err != nil {
		return nil, err
	}
	if err := tool.Check(chosen, pol.Policy.Egress.Mode, pol.Policy.Egress.Listed(), claimedBy(held)); err != nil {
		return nil, err
	}
	if r.cfg.Passes != nil {
		for _, name := range tool.Placeholders(chosen) {
			if r.cfg.Passes(name) {
				return nil, toolConflict(name)
			}
		}
	}
	return chosen, nil
}

func credentialConflict(name string) error {
	shown := accesskey.ShownName(name, false)
	return refusal.New(refusal.PlaceholderConflict, []string{shown}, "%s is a placeholder of a credential the gateway holds outside the enclosure, and the session passes a value for it inside", shown)
}

func toolConflict(name string) error {
	shown := accesskey.ShownName(name, false)
	return refusal.New(refusal.PlaceholderConflict, []string{shown}, "%s is a placeholder of a tool the gateway starts outside the enclosure, and the session passes a value for it inside", shown)
}

// inForce is the policy a run configuration puts in force. Without a security_policy it
// is the node's, or none, beside the run configuration's URL and digest. With one, it
// is the server's, narrowed by the node's when the run has one.
func inForce(fetched, node *policy.Loaded, url, digest string) (*policy.Loaded, error) {
	var out policy.Loaded
	switch {
	case fetched == nil && node == nil:
		out = *policy.None()
	case fetched == nil:
		out = *node
	case node == nil:
		out = *fetched
	default:
		narrowed, err := policy.Narrowed(fetched, node)
		if err != nil {
			return nil, err
		}
		out = *narrowed
	}
	out.URL, out.RunConfiguration = url, digest
	return &out, nil
}

// copySides is a copy of sides of path rules that shares nothing with them: the list,
// each side and each host's paths are new, so a change to the sides the copy was taken
// from leaves the copy as it was. Nil when sides is.
func copySides(sides []map[string][]string) []map[string][]string {
	if sides == nil {
		return nil
	}
	out := make([]map[string][]string, len(sides))
	for i, side := range sides {
		out[i] = make(map[string][]string, len(side))
		for host, paths := range side {
			out[i][host] = slices.Clone(paths)
		}
	}
	return out
}

// nodePaths is how many hosts the node's path rules list beside a server's policy.
func nodePaths(pol *policy.Loaded) int {
	if pol.Node == nil {
		return 0
	}
	return len(pol.Node.Paths)
}

// claimedBy names the held credential that is for a host, or above or below it; empty
// when none is.
func claimedBy(held *credential.Held) func(string) string {
	return func(host string) string {
		for _, u := range held.Uses {
			for _, h := range u.Hosts {
				if policy.Covers(h, host) || policy.Covers(host, h) {
					return u.Name
				}
			}
		}
		return ""
	}
}

// storedUses are the run configuration's work credentials the run started with, as the
// credential package holds them, each set where the start's answer says ([Run.open]).
// The harness and push credentials are left out: the run's proxy never sets them
// ([Run.StackUses], [Run.PushUses]).
// Each one's Value copies the value under r.mu, as [Run.clearValues] clears it and a
// renewal replaces it, so a request that is still being served when the run ends copies
// the value whole or gets none, and never reads bytes while they are overwritten. A
// value with expires_at has the renewer's Rejected, which every reload's uses share.
func (r *Run) storedUses(switched bool) []credential.Stored {
	var out []credential.Stored
	for _, c := range r.stored {
		if !c.Work() || (switched && c.BuildOnly) {
			continue
		}
		name := c.Name
		out = append(out, credential.Stored{Name: name, Apply: r.applyOf(name), Placeholders: c.Placeholders, Steps: c.Steps, BuildOnly: c.BuildOnly, Format: c.Format, Endpoint: c.Endpoint, OAuth: c.Auth.OAuth,
			AccountHeader: c.Auth.AccountHeader, AccountClaim: c.Auth.AccountClaim, Entry: keyEntry(c), Rejected: r.renew.rejected(name), Value: func() []byte {
				r.mu.Lock()
				defer r.mu.Unlock()
				b, _ := r.values.Value(name)
				return slices.Clone(b)
			}})
	}
	return out
}

// sameCredentials reports whether two run configurations' credentials are the same
// entries, in any order.
func sameCredentials(a, b []server.RunCredential) bool {
	order := func(s []server.RunCredential) []server.RunCredential {
		s = slices.Clone(s)
		slices.SortFunc(s, func(x, y server.RunCredential) int { return strings.Compare(x.Name, y.Name) })
		return s
	}
	return reflect.DeepEqual(order(a), order(b))
}

// sameHosts reports whether two run configurations' stack_hosts are the same entries,
// in any order.
func sameHosts(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// sameSelection reports whether two selections, of tools or of credentials, are the
// same, in any order.
func sameSelection(a, b []policy.Selected) bool {
	order := func(s []policy.Selected) []policy.Selected {
		s = slices.Clone(s)
		slices.SortFunc(s, func(x, y policy.Selected) int {
			return strings.Compare(x.Name+"\x00"+x.Argument, y.Name+"\x00"+y.Argument)
		})
		return s
	}
	return slices.Equal(order(a), order(b))
}

// ProxyUses are held credentials as the proxy sets them, every model key among them
// with its placeholder's value, [link.GroupPlaceholder]: the keys of one key group,
// [credential.Held.Groups], share the placeholder of the group's first key, and a local
// model provider credential has the placeholder of its name. The proxy sets one model
// key at a time, the one the gateway sets with [proxy.Proxy.SetModelKey]: the default
// model provider credential, [credential.Held.DefaultCredential], or the key a session
// joined with; for a key of a group, the group's active key.
func ProxyUses(held *credential.Held) []proxy.Credential {
	if held == nil {
		return nil
	}
	keys := GroupKeys(held)
	uses := make([]proxy.Credential, 0, len(held.Uses))
	// The build-only credential first, so the proxy sets it on a host and path it claims
	// with another credential ([credential.Use.BuildOnly]); the rest in the held order.
	ordered := slices.Clone(held.Uses)
	slices.SortStableFunc(ordered, func(a, b *credential.Use) int {
		switch {
		case a.BuildOnly == b.BuildOnly:
			return 0
		case a.BuildOnly:
			return -1
		}
		return 1
	})
	for _, u := range ordered {
		c := proxy.Credential{Name: u.Name, Hosts: u.Hosts, Scheme: u.Scheme, Username: u.Username, Header: u.Header, Paths: u.Paths, Methods: u.Methods, PushRefs: u.PushRefs,
			StepRead: u.Steps == server.StepsRead}
		if u.Format != "" {
			c.Placeholder = link.GroupPlaceholder(keys, u.Name)
		}
		if u.AccountHeader != "" {
			claim := u.AccountClaim
			c.AccountHeader = u.AccountHeader
			c.Account = func(v []byte) (string, error) { return credential.AccountClaim(v, claim) }
		}
		if u.Stored {
			// The server's value has no Token, so it stays bytes. A host's 401 requests it
			// again only when the run renews it.
			c.Value, c.Stored = u.Value, true
			if u.Renewed {
				c.Rejected = u.Rejected
			}
		} else {
			c.Token, c.Rejected = u.Token, u.Rejected
		}
		uses = append(uses, c)
	}
	return uses
}

// GroupKeys are the model keys of held as [link.GroupPlaceholder] reads them, in the
// order of [credential.Held.Credentials], the order of the run answer's
// credential_hosts, each with its key group; none when held is nil.
func GroupKeys(held *credential.Held) []link.GroupKey {
	if held == nil {
		return nil
	}
	var out []link.GroupKey
	for _, c := range held.Credentials() {
		if c.Format != "" {
			out = append(out, link.GroupKey{Name: c.Name, Group: c.Group})
		}
	}
	return out
}

// ProxyTools are running tools as the proxy reaches them.
func ProxyTools(set *tool.Set) []proxy.Tool {
	out := make([]proxy.Tool, len(set.Tools))
	for i, t := range set.Tools {
		out[i] = proxy.Tool{Name: t.Name, Hosts: t.Serves, Socket: t.Socket}
	}
	return out
}

// Egress is the data of the dev.qory.run.egress event of one decision.
func Egress(d proxy.Decision) map[string]any {
	decision := "denied"
	if d.Allowed {
		decision = "allowed"
	}
	// The host, the path, its rule and the request's method are as the run sent them or the
	// policy gives them: a value that contains qak_, qrk_, qecr_, qecn_, qecp_, qecg_,
	// qeci_, qecd_ or qecm_ in any case is accesskey.ShownValue's phrase in its place.
	data := map[string]any{"host": accesskey.ShownValue(d.Host, false), "port": d.Port, "method": d.Method, "decision": decision, "mode": string(d.Mode), "rule": d.Rule, "outcome": d.Outcome}
	if d.Path != "" {
		data["request_method"], data["path"], data["path_rule"] = accesskey.ShownValue(d.RequestMethod, false), accesskey.ShownValue(d.Path, false), accesskey.ShownValue(d.PathRule, false)
	}
	// A credential's or a tool's name that contains qak_, qrk_, qecr_, qecn_, qecp_,
	// qecg_, qeci_, qecd_ or qecm_ in any case is sent as accesskey.ShownName's phrase in
	// its place.
	if d.Credential != "" {
		data["credential"] = accesskey.ShownName(d.Credential, false)
	}
	if d.Tool != "" {
		data["tool"] = accesskey.ShownName(d.Tool, false)
	}
	if d.RequestID != "" {
		data["request_id"] = d.RequestID
	}
	if d.Status != 0 {
		data["status"] = d.Status
	}
	// The run API's route has no path rules, so its record has no path_rule.
	if d.Channel != "" {
		data["channel"] = d.Channel
		delete(data, "path_rule")
	}
	return data
}

// TargetWrite is the data of the dev.qory.run.target_write of one state of a write.
// The system and the path are sent as [Egress] sends the host and the path: a value
// that contains qak_, qrk_, qecr_, qecn_, qecp_, qecg_, qeci_, qecd_ or qecm_ in any
// case is accesskey.ShownValue's phrase in its place.
func TargetWrite(w proxy.Write) map[string]any {
	data := map[string]any{"system": accesskey.ShownValue(w.System, false), "path": accesskey.ShownValue(w.Path, false), "state": w.State}
	if w.RequestID != "" {
		data["request_id"] = w.RequestID
	}
	return data
}

// EgressEnded is the data of the dev.qory.run.egress_ended of the flow f, ended in
// state now: its bytes so far and its time since the proxy read it.
func EgressEnded(f *proxy.Flow, state string) map[string]any {
	return map[string]any{"request_id": f.RequestID, "sent_bytes": f.Sent(), "received_bytes": f.Received(), "duration_ms": f.Elapsed().Milliseconds(), "state": state}
}

// defaultOf is the default model provider credential of held, empty when held is nil or
// has none.
func defaultOf(held *credential.Held) string {
	if held == nil {
		return ""
	}
	return held.DefaultCredential
}

// shownField is a value of default_model_provider_credential_name as a message shows
// it: the quoted name, or "unset" when there is none.
func shownField(name string) string {
	if name == "" {
		return "unset"
	}
	return accesskey.ShownName(name, true)
}

// setsTo is what a reload's run configuration does to a value a message compares:
// "sets it to" and the quoted name, or "leaves it unset" when there is none.
func setsTo(name string) string {
	if name == "" {
		return "leaves it unset"
	}
	return "sets it to " + shownField(name)
}
