package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/sealed"
)

// LocalOrigin is the origin of every URL of the local link: the session sends every
// request over the link's socket, and the host names nothing else.
const LocalOrigin = "http://localhost"

// LinkContentType is the content type of a run request on the link.
const LinkContentType = "application/json"

// EndCodes are the codes of a 410 on the link, the end of a run at the gateway: the
// gateway closed the run, the run's starter ended it, the gateway heard nothing from the
// session for too long, or it refused a batch from the run's session. A 410 with another
// code, or none, is run_closed.
var EndCodes = []string{event.ReasonRunClosed, event.ReasonStopped, event.ReasonSessionLost, event.ReasonBatchRefused}

// RunEnd is how a run ended at the gateway, as the link says it: Code, one of
// [EndCodes], a 410's code or batch_refused for the gateway's 400 to a batch; From, who
// ended it; and, from a 410 that ends a run, State and Reason, the state and the reason
// of the gateway's dev.qory.run.exited of it, as link-refusal.schema.json has them. State
// is empty when the 410 carries none, as run_closed's does not, or carries a state or a
// reason the schema refuses, and Reason is then empty too. Reason is empty when the end
// has none, as when the run's starter gave an outcome and no reason.
type RunEnd struct {
	Code, From    string
	State, Reason string
}

// CodeInvalidRequest is the gateway's 400 to a request of the link its rules refuse; to
// a batch it ends the run.
const CodeInvalidRequest = "invalid_request"

// ErrLinkPeer is the error of a local link whose socket's peer is another user than
// this process's: nothing is sent.
var ErrLinkPeer = errors.New("the socket's peer is another user; nothing is sent")

// LinkDiscovery is what the gateway answers discovery with on its link,
// contracts/forager/v1/link-discovery.schema.json: where the session posts its events,
// which, and every how many seconds it sends a heartbeat; where it opens a run; and
// the gateway's proxy address. A member Forager does not know is ignored.
type LinkDiscovery struct {
	Version int        `json:"version"`
	Events  LinkEvents `json:"events"`
	Run     Endpoint   `json:"run"`
	// Proxy is the gateway's proxy address, which the schema requires: a discovery
	// without it is refused.
	Proxy *LinkProxy `json:"proxy,omitempty"`
}

// LinkEvents is the events section of the link's discovery.
type LinkEvents struct {
	URL string `json:"url"`
	// Types are full type names, or "*" for every type.
	Types []string `json:"types"`
	// IntervalSeconds is the gateway's heartbeat interval: the session sends its
	// heartbeats this often, and the gateway ends a run whose session sends nothing for
	// three intervals.
	IntervalSeconds int `json:"interval_seconds"`
}

// LinkProxy is the gateway's proxy: its one address, host:port, which every
// connection opens with the relay's preamble, the run's proxy secret on the local link
// and the run key behind a separate gateway.
type LinkProxy struct {
	Address string `json:"address"`
}

// LinkRunRequest is the body of the session's POST to the run URL of the link,
// contracts/forager/v1/link-run-request.schema.json, which opens a run.
type LinkRunRequest struct {
	Version int `json:"version"`
	// RunID is the run's id, which the session chooses: a UUID in the canonical
	// lower-case form.
	RunID string `json:"run_id"`
	// Wall says whether the session runs the agent behind a wall.
	Wall bool `json:"wall"`
	// Labels are the run's labels, as run.started reports them, on the local link
	// alone: behind a separate gateway they are the starter's registration's, and
	// [Link.OpenRun] refuses a request that carries them there.
	Labels map[string]string `json:"labels,omitempty"`
	// About is what the run is about, as run.started reports it, [ReportedAbout], on
	// the local link alone, as Labels.
	About *About `json:"about,omitempty"`
	// Narrowing is the session's narrowing of the policy, behind a separate gateway
	// alone: the local link refuses one, and [Link.OpenRun] sends none on it.
	Narrowing *LinkNarrowing `json:"narrowing,omitempty"`
	// Images are the images the session resolves a policy's selection against, so the
	// gateway decides the run's image as the session does.
	Images *LinkImages `json:"images,omitempty"`
}

// LinkJoinRequest is the body of the session's POST to <run URL>/<run_id>/sessions on
// the link, contracts/forager/v1/link-join-request.schema.json, which joins a session
// to the open run.
type LinkJoinRequest struct {
	Version int `json:"version"`
	// Passes are the names of the variables the session passes a value for, in what it
	// inherits, what the harness sets and its variables: names alone, never a value.
	// Behind a wall, a run's or a machine's variable whose name starts with AGENT_ is
	// listed by that name and by the rest of it. The gateway answers 403
	// placeholder_conflict to a join whose Passes contain a placeholder of a credential
	// or a tool it holds for the run.
	Passes []string `json:"passes"`
	// ModelKey is whether the gateway sets a model key for this session's requests.
	// When it is false, the gateway's proxy sets none from the join's 200 until the
	// session's dev.qory.session.exited, and ModelProviderCredentialName must be empty.
	ModelKey bool `json:"model_key"`
	// ModelProviderCredentialName is the name of the model key the session starts with,
	// one the gateway holds for the run; empty for the run's default model provider
	// credential.
	ModelProviderCredentialName string `json:"model_provider_credential_name,omitempty"`
	// Build marks the build join: the session that builds the run's image, before the
	// run switches to it ([Link.SwitchImage]). It gets no session number, and its
	// ModelKey must be false. A run has at most one.
	Build bool `json:"build,omitempty"`
}

// LinkJoinAnswer is what the gateway answers a join request it accepts,
// contracts/forager/v1/link-join-answer.schema.json: the session's number in the run,
// from 1, or Build for the build join, which has no number; and the model key the
// session starts with, empty when the gateway holds no model key for the run. A member
// Forager does not know is ignored.
type LinkJoinAnswer struct {
	Version                     int    `json:"version"`
	Session                     int    `json:"session,omitempty"`
	ModelProviderCredentialName string `json:"model_provider_credential_name,omitempty"`
	Build                       bool   `json:"build,omitempty"`
}

// LinkSwitchImageRequest is the body of the session's POST to <run URL>/<run_id>/image
// on the link, contracts/forager/v1/link-switch-image-request.schema.json, which
// switches the run's image once, after its build join: Ref is the image the build
// made, a reference pinned by digest.
type LinkSwitchImageRequest struct {
	Version int    `json:"version"`
	Ref     string `json:"ref"`
}

// LinkSwitchImageAnswer is what the gateway answers a switch_image request it accepts,
// contracts/forager/v1/link-switch-image-answer.schema.json: the image the run gets from
// now on, in the shape of the run answer's image, and CredentialHosts, the run answer's
// credential_hosts from now on, without the build-only credential. Empty when the run
// holds no credential after the switch. A member Forager does not know is ignored.
type LinkSwitchImageAnswer struct {
	Version         int                   `json:"version"`
	Image           LinkImage             `json:"image"`
	CredentialHosts []LinkCredentialHosts `json:"credential_hosts,omitempty"`
}

// LinkNarrowing is a session's narrowing of the policy the gateway holds for its run.
type LinkNarrowing struct {
	Egress LinkNarrowingEgress `json:"egress"`
}

// LinkNarrowingEgress is a narrowing's egress: hosts it allows, and hosts it denies,
// each in the grammar of the policy's egress.allow.
type LinkNarrowingEgress struct {
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
}

// LinkImages are the session's images: its default, the name of one of Definitions or
// a reference, the images the machine defines, which a policy selects by name, and the
// prefixes of the references pinned by digest a policy may name, Allow, and Prefixes,
// each of those with its runtime and Docker. A reference may carry a registry's
// credentials in its user information: neither the session's client nor the gateway
// logs or reports one.
type LinkImages struct {
	Default string `json:"default,omitempty"`
	// Start, when set, is the image a run starts in when its policy selects none, in
	// place of Default: the name of one of Definitions. A name no definition has is
	// image_unknown; a reference, or a Start without Definitions, fails the run
	// request's schema, invalid_request. A reference, the image of a switch
	// included, still starts as any reference does. qory sets it for a building run
	// to its machine's build image.
	Start       string      `json:"start,omitempty"`
	Definitions []LinkImage `json:"definitions,omitempty"`
	Allow       []string    `json:"allow,omitempty"`
	// Prefixes are more prefixes like Allow's, each with the runtime and Docker an
	// image under it starts with. The longest entry of either list that covers a
	// reference decides; one with no runtime starts the image under Default's, with no
	// Docker.
	Prefixes []LinkImagePrefix `json:"prefixes,omitempty"`
}

// LinkImagePrefix is an entry of [LinkImages.Prefixes]: the prefix, in the grammar of
// an entry of Allow, the container runtime an image under it starts under, empty for
// the default's, and whether it gives the agent a nested Docker daemon, which needs a
// runtime.
type LinkImagePrefix struct {
	Prefix  string `json:"prefix"`
	Runtime string `json:"runtime,omitempty"`
	Docker  bool   `json:"docker,omitempty"`
}

// LinkImage is one image: its name, empty for the default given as a reference, its
// reference, the container runtime the wall starts it under, empty for the engine's
// default, and whether it gives the agent a nested Docker daemon. In an answer,
// Reference says the policy named the image by its reference pinned by digest.
type LinkImage struct {
	Name      string `json:"name,omitempty"`
	Ref       string `json:"ref"`
	Runtime   string `json:"runtime,omitempty"`
	Docker    bool   `json:"docker,omitempty"`
	Reference bool   `json:"reference,omitempty"`
}

// LinkCredentialHosts is one credential the gateway holds for a run, as the run
// answer's credential_hosts has it: its name, its hosts as the proxy matches them,
// which are the hosts applied.credentials lists for it, and the variables the session
// sets to a placeholder for it. Auth is how the proxy sets its value, for a credential
// from the server and for a local model provider credential; nil for every other.
// Format and Endpoint are an API credential's, a model key's, whose Hosts are the
// endpoint's host alone: the session gives the key to the variable the session's
// runtime lists for Format and Auth, and sets the runtime's endpoint variable to
// Endpoint. Names and hosts alone, never a secret.
type LinkCredentialHosts struct {
	Name         string   `json:"name"`
	Hosts        []string `json:"hosts"`
	Placeholders []string `json:"placeholders"`
	Auth         *Auth    `json:"auth,omitempty"`
	Format       string   `json:"format,omitempty"`
	Endpoint     string   `json:"endpoint,omitempty"`
	// Group is the key group of an API credential from the server, empty for any other
	// credential: the session sets the placeholder of the group of its key,
	// [link.GroupPlaceholder].
	Group string `json:"group,omitempty"`
}

// LinkRunAnswer is what the gateway answers a run request it accepts,
// contracts/forager/v1/link-run-answer.schema.json. A member Forager does not know is
// ignored. Its ProxySecret, StackProxySecret, PushProxySecret and the values of its
// SessionSecrets are never printed: fmt, log/slog and encoding/json show each as
// [redacted].
type LinkRunAnswer struct {
	Version int    `json:"version"`
	RunID   string `json:"run_id"`
	// Policy is the policy in force for the run, as policy.schema.json defines it, and
	// Digest the hex SHA-256 of its canonical JSON; each is present with the other, and
	// with neither the gateway observes everything.
	Policy json.RawMessage `json:"policy,omitzero"`
	Digest string          `json:"digest,omitempty"`
	// Variables are the run's variables by name; nil when the answer has none.
	Variables map[string]Variable `json:"variables,omitzero"`
	// SessionSecrets are the run's session secrets by name, each with its value, which
	// may hold line breaks; nil when the answer has none, and for a run without a wall.
	SessionSecrets map[string]Variable `json:"session_secrets,omitzero"`
	// ProxySecret is the run's proxy secret on the local link, which opens every
	// connection to the gateway's proxy after the relay's preamble. A separate gateway
	// gives none: the run key opens its proxy connections.
	ProxySecret string `json:"proxy_secret,omitempty"`
	// StackProxySecret is the run's stack proxy secret on the local link, which opens a
	// connection to the run's stack proxy after the relay's preamble, until the run's
	// first join request. A separate gateway gives none: [link.StackPreamble] and the
	// run key open those connections.
	StackProxySecret string `json:"stack_proxy_secret,omitempty"`
	// PushProxySecret is the run's push proxy secret on the local link, which opens a
	// connection to the run's push proxy after the relay's preamble, from the run's open
	// until its close. Empty for a run with no push credential. A separate gateway gives
	// none: [link.PushPreamble] and the run key open those connections.
	PushProxySecret string `json:"push_proxy_secret,omitempty"`
	// CertificateAuthority is the run's certificate authority, PEM, when the gateway
	// reads inside HTTPS for the run, with or without a wall.
	CertificateAuthority string `json:"certificate_authority,omitempty"`
	// Placeholders are the variables the agent sees in place of a credential or a
	// tool's secret.
	Placeholders []string `json:"placeholders,omitempty"`
	// Reserved are the names of the variables the machine's credentials are read from:
	// a walled run that passes one is refused with variable_reserved, and an unwalled
	// run has its value left out.
	Reserved []string `json:"reserved,omitempty"`
	// CredentialHosts are the hosts and placeholders of each credential the gateway
	// holds for the run, so the session can tell which hosts the run's credentials
	// cover. Empty when the gateway holds none, or sends no credential_hosts.
	CredentialHosts []LinkCredentialHosts `json:"credential_hosts,omitempty"`
	// DefaultModelProviderCredentialName is the name of the model key the runtime
	// starts with, an entry of CredentialHosts with Format; empty when the gateway
	// holds no model key for the run.
	DefaultModelProviderCredentialName string `json:"default_model_provider_credential_name,omitempty"`
	// Image is the image the run gets, when it has a wall.
	Image *LinkImage `json:"image,omitempty"`
	// RelayImage is the reference of the machine's default image, which the wall starts
	// the run's relay from whatever image the run gets, when the run has a wall and the
	// machine a default.
	RelayImage string `json:"relay_image,omitempty"`
	// Labels are the run's labels as the gateway holds them, which run.started reports.
	Labels map[string]string `json:"labels,omitempty"`
	// RunAPI is the base URL of the run API, [link.RunAPIURL] of the run, which the
	// session sets in QORY_RUN_API; empty for a run with no control plane.
	RunAPI string `json:"run_api,omitempty"`
	// Resume is the run configuration's resume: the paused run whose runtime session
	// this run continues. Nil when the run continues none.
	Resume *LinkResume `json:"resume,omitempty"`
	// Applied are the members of dev.qory.run.policy_applied the gateway decides for
	// the policy in force, a JSON object: every member but harness_hosts, variables and
	// credential_variables, which the session adds. The gateway refuses a policy_applied whose other members
	// are not these. Nil when the answer has none.
	Applied json.RawMessage `json:"applied,omitzero"`
}

// LinkResume is the paused run a run continues, run-configuration.schema.json's resume:
// RunID, the paused run's id; SessionID, the runtime's session id in that run; Path,
// the path of the runtime's transcript under its home, such as
// ~/.claude/projects/-workspace/<session id>.jsonl; and Runs, the paused runs the run
// continues, oldest first, at most the newest 256, whose last is RunID, nil when the
// document has no runs.
type LinkResume struct {
	RunID     string   `json:"run_id"`
	SessionID string   `json:"session_id"`
	Path      string   `json:"path"`
	Runs      []string `json:"runs,omitempty"`
}

// Values are the answer's variables as values by name; nil when it has none.
func (a *LinkRunAnswer) Values() map[string]string { return values(a.Variables) }

// SessionValues are the answer's session secrets as values by name; nil when it has
// none.
func (a *LinkRunAnswer) SessionValues() map[string]string { return values(a.SessionSecrets) }

// redactedSecret is what a secret is printed as.
const redactedSecret = "[redacted]"

// shownRunAnswer is a LinkRunAnswer without its methods, which fmt prints the way it
// prints any struct.
type shownRunAnswer LinkRunAnswer

func (a LinkRunAnswer) shown() shownRunAnswer {
	s := shownRunAnswer(a)
	if s.ProxySecret != "" {
		s.ProxySecret = redactedSecret
	}
	if s.StackProxySecret != "" {
		s.StackProxySecret = redactedSecret
	}
	if s.PushProxySecret != "" {
		s.PushProxySecret = redactedSecret
	}
	if a.SessionSecrets != nil {
		s.SessionSecrets = make(map[string]Variable, len(a.SessionSecrets))
		for name := range a.SessionSecrets {
			s.SessionSecrets[accesskey.ShownName(name, false)] = Variable{Value: redactedSecret}
		}
	}
	// A name or a value that contains qak_, qrk_, qecr_, qecn_, qecp_, qecg_, qeci_, qecd_
	// or qecm_ in any case prints its phrase.
	s.Labels = ShownLabels(a.Labels)
	if a.Variables != nil {
		s.Variables = make(map[string]Variable, len(a.Variables))
		for _, name := range slices.Sorted(maps.Keys(a.Variables)) {
			shown := accesskey.ShownName(name, false)
			if _, ok := s.Variables[shown]; !ok {
				s.Variables[shown] = Variable{Value: accesskey.ShownValue(a.Variables[name].Value, false)}
			}
		}
	}
	s.Policy, s.Applied = shownDocument(a.Policy), shownDocument(a.Applied)
	s.Placeholders, s.Reserved = accesskey.ShownNames(a.Placeholders), accesskey.ShownNames(a.Reserved)
	s.DefaultModelProviderCredentialName = accesskey.ShownName(a.DefaultModelProviderCredentialName, false)
	if a.CredentialHosts != nil {
		s.CredentialHosts = make([]LinkCredentialHosts, len(a.CredentialHosts))
		for i, c := range a.CredentialHosts {
			hosts := make([]string, len(c.Hosts))
			for j, h := range c.Hosts {
				hosts[j] = accesskey.ShownValue(h, false)
			}
			placeholders := accesskey.ShownNames(c.Placeholders)
			if placeholders == nil && c.Placeholders != nil {
				placeholders = []string{}
			}
			s.CredentialHosts[i] = LinkCredentialHosts{Name: accesskey.ShownName(c.Name, false), Hosts: hosts, Placeholders: placeholders,
				Format: accesskey.ShownValue(c.Format, false), Endpoint: accesskey.ShownValue(c.Endpoint, false), Group: accesskey.ShownName(c.Group, false)}
			if c.Auth != nil {
				s.CredentialHosts[i].Auth = &Auth{Scheme: c.Auth.Scheme, Header: accesskey.ShownValue(c.Auth.Header, false), Username: accesskey.ShownValue(c.Auth.Username, false), OAuth: c.Auth.OAuth}
			}
		}
	}
	if a.Image != nil {
		img := *a.Image
		img.Name, img.Ref, img.Runtime = accesskey.ShownName(img.Name, false), accesskey.ShownName(policy.ImageWithoutUserInfo(img.Ref), false), accesskey.ShownName(img.Runtime, false)
		s.Image = &img
	}
	s.RelayImage = accesskey.ShownName(policy.ImageWithoutUserInfo(a.RelayImage), false)
	return s
}

// shownDocument is a document as it prints: the value's phrase, as a JSON string, in place
// of all of it when a string or member name in it, as it decodes, contains qak_, qrk_,
// qecr_, qecn_, qecp_, qecg_, qeci_, qecd_ or qecm_ in any case.
func shownDocument(d json.RawMessage) json.RawMessage {
	secrets := jsonSecrets(d)
	if secrets == "" {
		return d
	}
	b, _ := json.Marshal(accesskey.ShownValue(secrets, false))
	return b
}

// Format prints a as fmt prints a struct, under every verb and flag, with its
// ProxySecret, StackProxySecret, PushProxySecret and session secrets' values redacted.
func (a LinkRunAnswer) Format(f fmt.State, verb rune) {
	out := fmt.Sprintf(fmt.FormatString(f, verb), a.shown())
	if verb == 'v' && f.Flag('#') {
		out = strings.Replace(out, "server.shownRunAnswer", "server.LinkRunAnswer", 1)
	}
	io.WriteString(f, out)
}

// String is a as %v prints it, its ProxySecret, StackProxySecret, PushProxySecret and
// session secrets' values redacted.
func (a LinkRunAnswer) String() string { return fmt.Sprintf("%v", a) }

// GoString is a as %#v prints it, its ProxySecret, StackProxySecret, PushProxySecret
// and session secrets' values redacted.
func (a LinkRunAnswer) GoString() string { return fmt.Sprintf("%#v", a) }

// LogValue is a as log/slog logs it: its run id, digest and the names it carries,
// never a variable's or a session secret's value, the proxy secret, the stack proxy
// secret, the push proxy secret or the certificate.
func (a LinkRunAnswer) LogValue() slog.Value {
	names := slices.Sorted(maps.Keys(a.Variables))
	return slog.GroupValue(
		slog.String("run_id", a.RunID),
		slog.String("digest", a.Digest),
		slog.Any("variables", accesskey.ShownNames(names)),
		slog.Any("session_secrets", accesskey.ShownNames(slices.Sorted(maps.Keys(a.SessionSecrets)))),
		slog.String("proxy_secret", a.shown().ProxySecret),
		slog.String("stack_proxy_secret", a.shown().StackProxySecret),
		slog.String("push_proxy_secret", a.shown().PushProxySecret),
		slog.Any("placeholders", accesskey.ShownNames(a.Placeholders)),
		slog.Any("reserved", accesskey.ShownNames(a.Reserved)),
	)
}

// MarshalJSON is a as encoding/json writes a struct, with its ProxySecret,
// StackProxySecret, PushProxySecret and session secrets' values redacted, for a log or a dump that writes it so. The gateway writes
// the run answer from a struct in package gateway, not through this method; reading
// one back is as encoding/json reads a struct.
func (a LinkRunAnswer) MarshalJSON() ([]byte, error) { return json.Marshal(a.shown()) }

// LinkReloadAnswer is what the gateway answers a reload with,
// contracts/forager/v1/link-reload-answer.schema.json: the policy in force for the run
// now, its digest and the run's variables, placeholders, reserved names, image and the
// members of policy_applied the gateway decides. It never has the proxy secret, the
// stack proxy secret, the push proxy secret or the certificate authority.
type LinkReloadAnswer struct {
	Version      int                 `json:"version"`
	Policy       json.RawMessage     `json:"policy,omitzero"`
	Digest       string              `json:"digest,omitempty"`
	Variables    map[string]Variable `json:"variables,omitzero"`
	Placeholders []string            `json:"placeholders,omitempty"`
	Reserved     []string            `json:"reserved,omitempty"`
	Image        *LinkImage          `json:"image,omitempty"`
	// Applied are the members of dev.qory.run.policy_applied the gateway decides, as
	// [LinkRunAnswer.Applied].
	Applied json.RawMessage `json:"applied,omitzero"`
}

// Values are the answer's variables as values by name; nil when it has none.
func (a *LinkReloadAnswer) Values() map[string]string { return values(a.Variables) }

// LinkRefusal is the body of a coded refusal on the link,
// contracts/forager/v1/link-refusal.schema.json: the code, the names it concerns, and
// who refused, "gateway" or "apiary", the server's refusal passed on with its code and
// status. A refusal without From is malformed; the client reads it as the gateway's.
type LinkRefusal struct {
	Error string   `json:"error"`
	Names []string `json:"names,omitempty"`
	From  string   `json:"from,omitempty"`
	// Message is the refusal's text as its user is told it: on a run request the
	// gateway did not open, the error the run would have returned had the session
	// opened it itself.
	Message string `json:"message,omitempty"`
}

// values are variables as values by name; nil for none.
func values(vars map[string]Variable) map[string]string {
	if vars == nil {
		return nil
	}
	out := make(map[string]string, len(vars))
	for name, v := range vars {
		out[name] = v.Value
	}
	return out
}

// Link is the session's client of its gateway's link: discovery, the run request, the
// reload and the delivery of the session's batches, the protocol Forager speaks toward
// the server, its requests unsigned. The link authenticates both ends: on the
// local link, [NewLocalLink], the socket's peer is this process's user, checked before
// anything is sent on each connection, and the gateway serves only a peer of its own
// user; behind a separate gateway, [NewRemoteLink], each connection is bound to a key
// the run key names before the run key is sent, and every answer is signed under one.
// Once [Link.OpenRun] opened a run on the local link, every batch names it,
// X-Qory-Run-Id; behind a separate gateway every request carries the run key. Every URL
// it requests must have its origin, so nothing it sends leaves the link, and it follows
// no redirect.
//
// A Link never prints the run key: fmt and log/slog show it by its socket or its URL,
// and no error it returns contains it.
type Link struct {
	// userAgent is sent as User-Agent.
	userAgent string
	// origin is the scheme and host every URL of the link has.
	origin string
	// name is how errors name the link.
	name string
	// digests gets the digests of every answer of Discover, OpenRun and Reload other
	// than a 410; nil means nobody.
	digests func(Digests)
	// uid is the user the local link's socket's peer must be.
	uid  int
	http *http.Client
	// opening is http with [OpenWait] for one request in place of [Timeout]: the run
	// request's client.
	opening *http.Client
	// runID holds the run's id once the run is open on the local link, which every
	// batch names; it holds nil before.
	runID *atomic.Pointer[string]
	// remote is a separate gateway's, [NewRemoteLink]; nil on the local link.
	remote *remoteGateway
}

// NewLocalLink returns the client of a gateway's local link. Each connection is the
// Local's [link.Local.DialContext]: to a gateway in this process in memory, never by the
// socket's path; else to the Unix socket at l.Socket, whose peer must be this process's
// user before anything is sent. It speaks HTTP/1.1 on it, the same bytes either way.
// userAgent is sent as User-Agent, [accesskey.UserAgent]; digests, when not nil, gets the
// digests of every answer of Discover, OpenRun and Reload other than a 410,
// synchronously before the call returns, and Deliver's are in the [Delivery] it returns.
// A Local with neither a way in memory nor a socket is refused; nothing is dialled.
func NewLocalLink(l link.Local, userAgent string, digests func(Digests)) (*Link, error) {
	if l.Socket == "" && !l.IsInMemory() {
		return nil, errors.New("the gateway's local link has no socket")
	}
	name := "the gateway's local link " + accesskey.ShownValue(l.Socket, false)
	if l.IsInMemory() {
		name = "the gateway's local link in this process"
	}
	k := &Link{userAgent: userAgent, origin: LocalOrigin, name: name, digests: digests, uid: os.Getuid(), runID: new(atomic.Pointer[string])}
	k.http = &http.Client{
		Timeout: Timeout,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return k.dialLocal(ctx, l)
			},
			DisableCompression: true,
			MaxIdleConns:       4,
			IdleConnTimeout:    90 * time.Second,
		},
		// A 3xx is a status like any other: nothing the session sends leaves the link.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	k.opening = waiting(k.http, OpenWait)
	return k, nil
}

// waiting is c with wait for one request, on the same transport.
func waiting(c *http.Client, wait time.Duration) *http.Client {
	w := *c
	w.Timeout = wait
	return &w
}

// dialLocal opens one connection of the local link: in memory to a gateway in this
// process, else to the socket, whose peer's uid it checks before anything is sent.
func (k *Link) dialLocal(ctx context.Context, l link.Local) (net.Conn, error) {
	c, err := l.DialContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", k.name, accesskey.ShownError(err))
	}
	if l.IsInMemory() {
		return c, nil
	}
	uc, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, fmt.Errorf("%s: not a Unix socket", k.name)
	}
	uid, err := peerUID(uc)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("%s: the socket's peer: %w", k.name, err)
	}
	if uid != k.uid {
		c.Close()
		return nil, fmt.Errorf("%s: the peer is uid %d, this process is uid %d: %w", k.name, uid, k.uid, ErrLinkPeer)
	}
	return c, nil
}

// Format prints k by the link it speaks to, under every verb: never the run key.
func (k *Link) Format(f fmt.State, _ rune) { io.WriteString(f, k.String()) }

// String names the link, never the run key.
func (k *Link) String() string {
	if k == nil {
		return "server.Link(nil)"
	}
	return "server.Link{" + k.name + "}"
}

// GoString is k as %#v prints it, never the run key.
func (k *Link) GoString() string { return k.String() }

// LogValue is k as log/slog logs it: the link it speaks to, never the run key.
func (k *Link) LogValue() slog.Value { return slog.StringValue(k.String()) }

// Close closes the link's idle connections.
func (k *Link) Close() { k.http.CloseIdleConnections() }

// onLink refuses a URL that is not the link's origin and a path: on the local link,
// http://localhost and a path, with no port, user information, query or fragment;
// behind a separate gateway, its origin and a path under [link.RemotePathPrefix]. The
// error names what the URL is, never the URL, which could carry user information.
func (k *Link) onLink(what, raw string) error {
	prefix := "/"
	if k.remote != nil {
		prefix = link.RemotePathPrefix
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Scheme+"://"+u.Host != k.origin ||
		!strings.HasPrefix(u.Path, prefix) || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("%s is not a path on the gateway's link, which every URL of the link is", what)
	}
	return nil
}

// linkAnswer is what the gateway answered one request on the link.
type linkAnswer struct {
	status  int
	body    []byte
	digests Digests
}

// send sends one request on the link with hc and reads its answer, at most most bytes
// of body: a longer one is read as no body on the local link, and behind a separate
// gateway, past the largest document, is no answer. The request has a User-Agent
// header, the contract revision and set's headers; no access key, instance, timestamp
// or signature, and behind a separate gateway the run key. An error is a transport
// failure: no answer. Behind a separate gateway an answer not signed under a key
// listed in the run key, for the connection it came on and the request it was sent
// for, is no answer either: a [*GatewayKeyError].
func (k *Link) send(ctx context.Context, hc *http.Client, method, u string, body []byte, most int, set func(http.Header)) (*linkAnswer, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	var used connOf
	if k.remote != nil {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { used.set(i.Conn) }})
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return nil, accesskey.ShownError(err)
	}
	if set != nil {
		set(req.Header)
	}
	k.authorize(req.Header)
	req.Header.Set("User-Agent", k.userAgent)
	req.Header.Set(HeaderContractVersion, strconv.Itoa(Revision))
	resp, err := hc.Do(req)
	if err != nil {
		var ke *GatewayKeyError
		if errors.As(err, &ke) {
			return nil, ke
		}
		// The transport's error names the request by its URL, which on the local link is
		// no place a user knows: the error alone, the caller names the request.
		var ue *url.Error
		if errors.As(err, &ue) {
			return nil, accesskey.ShownError(ue.Err)
		}
		return nil, accesskey.ShownError(err)
	}
	defer resp.Body.Close()
	// Behind a separate gateway the whole answer is read, up to the largest document,
	// so its signature is checked over the body as the gateway produced it.
	limit := most
	if k.remote != nil {
		limit = max(most, MaxDocument)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return nil, accesskey.ShownError(err)
	}
	one := func(name string) string {
		if v := resp.Header.Values(name); len(v) == 1 {
			return v[0]
		}
		return ""
	}
	a := &linkAnswer{status: resp.StatusCode, body: b, digests: Digests{Configuration: one(HeaderConfiguration), RunConfiguration: one(HeaderRunConfiguration)}}
	if k.remote != nil {
		if len(b) > limit {
			// Too long to read whole, so its signature is never checked: no answer.
			return nil, fmt.Errorf("the gateway at %s answered with a body longer than %d bytes", accesskey.ShownValue(k.remote.url, false), limit)
		}
		if !k.remote.signed(used.get(), req, body, a, resp.Header.Values(HeaderSignature)) {
			return nil, &GatewayKeyError{URL: k.remote.url}
		}
	}
	if len(a.body) > most {
		a.body = nil
	}
	return a, nil
}

// connOf is the connection a request of the link went on, as the transport says it.
type connOf struct {
	mu sync.Mutex
	c  net.Conn
}

func (u *connOf) set(c net.Conn) { u.mu.Lock(); u.c = c; u.mu.Unlock() }

func (u *connOf) get() net.Conn { u.mu.Lock(); defer u.mu.Unlock(); return u.c }

// end is the end of the run a 410's body says, one of [EndCodes], else run_closed.
func (a *linkAnswer) end() string {
	if r := accesskey.ReadRefusal(a.status, a.body); r != nil && slices.Contains(EndCodes, r.Code) {
		return r.Code
	}
	return accesskey.CodeRunClosed
}

// endStateSchemas are the schemas a 410's state and reason are held to:
// link-refusal.schema.json's state, a run.exited's state but paused, and a run.exited's
// reason.
var endStateSchemas = sync.OnceValues(func() ([2]*jsonschema.Schema, error) {
	var out [2]*jsonschema.Schema
	for i, name := range []string{"link-refusal.schema.json#/properties/state", "events/run.exited.schema.json#/properties/reason"} {
		s, err := contracts.Compile(name)
		if err != nil {
			return out, err
		}
		out[i] = s
	}
	return out, nil
})

// runEnd is the end of the run a 410's body says: its code, [linkAnswer.end], who ended
// it, and, but for run_closed, the body's state and reason when link-refusal.schema.json
// allows each, a reason with a state alone. Any other state or
// reason leaves both empty: the end is one without a state.
func (a *linkAnswer) runEnd() RunEnd {
	e := RunEnd{Code: a.end(), From: a.from()}
	if e.Code == event.ReasonRunClosed {
		return e
	}
	var doc struct {
		State  *string `json:"state"`
		Reason *string `json:"reason"`
	}
	if jsonv2.Unmarshal(a.body, &doc) != nil || doc.State == nil {
		return e
	}
	schemas, err := endStateSchemas()
	if err != nil || schemas[0].Validate(*doc.State) != nil {
		return e
	}
	if doc.Reason != nil && schemas[1].Validate(*doc.Reason) != nil {
		return e
	}
	e.State = *doc.State
	if doc.Reason != nil {
		e.Reason = *doc.Reason
	}
	return e
}

// from is who refused, by the body's from: apiary when it says so, else the gateway.
func (a *linkAnswer) from() string {
	var doc struct {
		From string `json:"from"`
	}
	if jsonv2.Unmarshal(a.body, &doc) == nil && doc.From == accesskey.FromApiary {
		return accesskey.FromApiary
	}
	return accesskey.FromGateway
}

// MaxRetryAfter is the longest retry_after a link refusal has, 31 days, as maxReset in
// gateway/internal/modelkey bounds a model provider's retry-after: the gateway passes
// a longer Retry-After as this, and a wait in seconds this long fits a [time.Duration].
const MaxRetryAfter = 31 * 24 * time.Hour

// ReadRetryAfter is the wait in h's Retry-After, in whole seconds, at most
// [MaxRetryAfter]: zero for none, for 0, for a header sent twice, for an HTTP date
// and for any other form.
func ReadRetryAfter(h http.Header) time.Duration {
	v := h.Values("Retry-After")
	if len(v) != 1 || v[0] == "" || strings.Trim(v[0], "0123456789") != "" {
		return 0
	}
	// Digits alone fail only past the largest int64, which ParseInt then returns.
	n, _ := strconv.ParseInt(v[0], 10, 64)
	if n > int64(MaxRetryAfter/time.Second) {
		return MaxRetryAfter
	}
	return time.Duration(n) * time.Second
}

// retryAfter is the body's retry_after, a wait of 1 to [MaxRetryAfter] whole seconds;
// zero for none and for any other value.
func (a *linkAnswer) retryAfter() time.Duration {
	var doc struct {
		RetryAfter int64 `json:"retry_after"`
	}
	if jsonv2.Unmarshal(a.body, &doc) != nil || doc.RetryAfter < 1 || doc.RetryAfter > int64(MaxRetryAfter/time.Second) {
		return 0
	}
	return time.Duration(doc.RetryAfter) * time.Second
}

// refusal is the error of an answer that is not the one wanted: a 410 is the end of
// the run, its code one of [EndCodes]; a coded body is its code with its names, who
// refused and its retry_after; anything else is an error with its status.
//
// A refusal's message, the text its user is told, is its Text, so its Error says it
// word for word. A 5xx whose code is internal, or that has none, is a failure without
// a code: a StatusError with the message.
func (a *linkAnswer) refusal(what string) error {
	var doc LinkRefusal
	jsonv2.Unmarshal(a.body, &doc)
	doc.Message = cleanMessage(doc.Message)
	if a.status == http.StatusGone {
		e := a.runEnd()
		return &endError{Refusal: &accesskey.Refusal{Code: e.Code, Status: a.status, Detail: what, From: e.From, Text: accesskey.ShownValue(doc.Message, false)}, end: e}
	}
	if a.status >= http.StatusInternalServerError && (doc.Error == "" || doc.Error == CodeInternal) {
		return &StatusError{What: what, Status: a.status, Message: accesskey.ShownValue(doc.Message, false), Code: doc.Error}
	}
	if r := accesskey.ReadRefusal(a.status, a.body); r != nil {
		r.Detail, r.From, r.Text = what, a.from(), accesskey.ShownValue(doc.Message, false)
		r.RetryAfter = a.retryAfter()
		return r
	}
	return &StatusError{What: what, Status: a.status, Message: accesskey.ShownValue(doc.Message, false)}
}

// MaxMessage is the most characters of a refusal's message the client keeps.
const MaxMessage = 8192

// cleanMessage is a refusal's message as the client hands it on: every control
// character, C0, DEL and C1, but a tab and a newline, a space, and at most
// [MaxMessage] characters, so a message prints as the line its user is told and
// nothing more.
func cleanMessage(text string) string {
	out := []rune(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\t' && r != '\n' {
			return ' '
		}
		return r
	}, text))
	if len(out) > MaxMessage {
		out = out[:MaxMessage]
	}
	return string(out)
}

// CodeInternal is the code of a gateway's 500 to a run it could not open for a reason
// without a code of its own.
const CodeInternal = "internal"

// StatusError is an answer of the link with neither the one wanted nor a code: a
// gateway's 5xx, say, to a run it could not open, whose body may carry the error's text
// as its user is told it, Message.
type StatusError struct {
	// What is the request, and Status the answer's.
	What   string
	Status int
	// Message is the text of the failure the answer's body carries, empty for none.
	Message string
	// Code is the code of a 5xx answer's body: empty for none, or internal.
	Code string
}

func (e *StatusError) Error() string { return fmt.Sprintf("%s: status %d", e.What, e.Status) }

// endError is a 410 of the link: the refusal it is, which errors.As finds through it,
// and the end of the run it says.
type endError struct {
	*accesskey.Refusal
	end RunEnd
}

func (e *endError) Unwrap() error { return e.Refusal }

// Ended reports the end of the run an error of the link carries, a 410: its code, one
// of [EndCodes], who ended the run, and the state and the reason of that end, which
// the session records in its dev.qory.run.exited. A refusal with the status 410 that
// the link did not read carries its code and From alone.
func Ended(err error) (RunEnd, bool) {
	var e *endError
	if errors.As(err, &e) {
		return e.end, true
	}
	var r *accesskey.Refusal
	if errors.As(err, &r) && r.Status == http.StatusGone {
		return RunEnd{Code: r.Code, From: r.From}, true
	}
	return RunEnd{}, false
}

// hand gives the answer's digests to the caller, unless it is a 410: a run that ended
// has nothing to reload.
func (k *Link) hand(a *linkAnswer) {
	if k.digests != nil && a.status != http.StatusGone {
		k.digests(a.digests)
	}
}

// fetch makes one request of a document on the link with hc, which must answer 200; it
// validates the body against the schema and decodes it into out.
func (k *Link) fetch(ctx context.Context, hc *http.Client, what, method, u string, body []byte, set func(http.Header), schemaName string, out any) error {
	a, err := k.send(ctx, hc, method, u, body, MaxDocument, set)
	var ke *GatewayKeyError
	if errors.As(err, &ke) {
		// A gateway that failed the run key's pin is told in its own words.
		return ke
	} else if err != nil {
		return fmt.Errorf("%s %s: %w", what, accesskey.ShownValue(k.at(u), false), accesskey.ShownError(err))
	}
	k.hand(a)
	if a.status != http.StatusOK {
		return a.refusal(what + " " + accesskey.ShownValue(k.at(u), false))
	}
	if err := readLinkDocument(schemaName, a.body, out); err != nil {
		return &DocumentError{what, k.at(u), err}
	}
	return nil
}

// at is where a request of the link goes, as a user is told it: on the local link "at
// the gateway", never its URL, which names no place the user knows; else the URL.
func (k *Link) at(u string) string {
	if k.origin == LocalOrigin {
		return "at the gateway"
	}
	return u
}

// variableName is a name placeholders and reserved list.
var variableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// readLinkDocument reads a document of the link: through encoding/json/v2 first, which
// refuses a member name that appears twice and invalid UTF-8, then against the schema,
// then against the rules the schema does not state. Its errors say where in the
// document and which rule, never a value: an answer holds the run's proxy secret and
// variables.
func readLinkDocument(schemaName string, body []byte, out any) error {
	var v any
	if err := jsonv2.Unmarshal(body, &v); err != nil {
		var syn *jsontext.SyntacticError
		if errors.As(err, &syn) && syn.JSONPointer != "" {
			return fmt.Errorf("it is not one JSON value in UTF-8 with each member name once, at %s", accesskey.ShownValue(string(syn.JSONPointer), false))
		}
		return errors.New("it is not one JSON value in UTF-8 with each member name once")
	}
	doc, err := contracts.Decode("link.json", body)
	if err != nil {
		return errors.New("it is not JSON")
	}
	schema, err := contracts.Compile(schemaName)
	if err != nil {
		return err
	}
	if err := schema.Validate(doc); err != nil {
		var ve *jsonschema.ValidationError
		if !errors.As(err, &ve) {
			return fmt.Errorf("%s refuses it", schemaName)
		}
		return fmt.Errorf("%s refuses %s", schemaName, strings.Join(leaves(ve), ", "))
	}
	if err := jsonv2.Unmarshal(body, out); err != nil {
		return fmt.Errorf("it does not decode as %s defines it and the link's members", schemaName)
	}
	return nil
}

// checkRunMembers refuses what the schemas do not hold: a variable's value over
// [MaxVariableValue] bytes, a placeholder or reserved name that is no variable's, and
// an image without a reference.
func checkRunMembers(vars map[string]Variable, placeholders, reserved []string, image *LinkImage) error {
	for name, v := range vars {
		if len(v.Value) > MaxVariableValue {
			return fmt.Errorf("the variable %s holds more than %d bytes", accesskey.ShownName(name, false), MaxVariableValue)
		}
	}
	for i, name := range placeholders {
		if !variableName.MatchString(name) {
			return fmt.Errorf("/placeholders/%d is no variable's name", i)
		}
	}
	for i, name := range reserved {
		if !variableName.MatchString(name) {
			return fmt.Errorf("/reserved/%d is no variable's name", i)
		}
	}
	if image != nil && image.Ref == "" {
		return errors.New("/image has no reference")
	}
	return nil
}

// checkSessionSecrets refuses what the schema does not hold of a run answer's session
// secrets: a value over [sealed.MaxValueBytes] bytes, which the schema's count of
// characters lets through. The error has the name and never the value.
func checkSessionSecrets(secrets map[string]Variable) error {
	for name, v := range secrets {
		if len(v.Value) > sealed.MaxValueBytes {
			return fmt.Errorf("the session secret %s holds more than %d bytes", accesskey.ShownName(name, false), sealed.MaxValueBytes)
		}
	}
	return nil
}

// Discover fetches the link's discovery: from the well-known path on the local link,
// and from [link.RemoteDiscoveryPath] behind a separate gateway. It refuses a discovery
// whose events or run URL is not on the link, http://localhost and a path on the local
// link and the gateway's origin and a path under [link.RemotePathPrefix] behind a
// separate gateway, and a proxy address that is not host:port, or, behind a separate
// gateway, not its one address.
func (k *Link) Discover(ctx context.Context) (*LinkDiscovery, error) {
	u := k.origin + WellKnown
	if k.remote != nil {
		u = k.origin + link.RemoteDiscoveryPath
	}
	var d LinkDiscovery
	if err := k.fetch(ctx, k.http, "the link's discovery", http.MethodGet, u, nil, nil, "link-discovery.schema.json", &d); err != nil {
		return nil, err
	}
	if err := k.onLink("events.url", d.Events.URL); err != nil {
		return nil, &DocumentError{"the link's discovery", k.at(u), err}
	}
	if err := k.onLink("run.url", d.Run.URL); err != nil {
		return nil, &DocumentError{"the link's discovery", k.at(u), err}
	}
	if d.Proxy != nil {
		if _, port, err := net.SplitHostPort(d.Proxy.Address); err != nil || port == "" {
			return nil, &DocumentError{"the link's discovery", k.at(u), errors.New("proxy.address is not host:port")}
		}
		if err := k.oneAddress(d.Proxy.Address); err != nil {
			return nil, &DocumentError{"the link's discovery", k.at(u), err}
		}
	}
	return &d, nil
}

// runIDShape is a run id's form on the link: a UUID in the canonical lower-case form.
var runIDShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// OpenRun posts the run request to runURL, the discovery's run.url, and returns the
// run answer: a 200 the schema accepts, whose run_id is the request's. A 410 is the end
// of the run, [Ended]; a coded refusal is an [*accesskey.Refusal] with its status, who
// refused, From, and in RetryAfter the wait of the Retry-After of Qory Apiary's last
// answer as the run opens: to the registration or attach, the reload after the attach,
// or the secrets request. It waits [OpenWait] for the answer, where every other request
// of the link waits [Timeout]. Once the run is open on the local link, every later
// batch has it in X-Qory-Run-Id. The local link takes no narrowing, and a separate
// gateway no labels or about, which are the starter's registration's.
func (k *Link) OpenRun(ctx context.Context, runURL string, req LinkRunRequest) (*LinkRunAnswer, error) {
	if err := k.onLink("the run URL", runURL); err != nil {
		return nil, fmt.Errorf("%s: %w", k.name, accesskey.ShownError(err))
	}
	if !runIDShape.MatchString(req.RunID) {
		return nil, fmt.Errorf("the run request: the run id is not a UUID in the canonical lower-case form")
	}
	if req.Narrowing != nil && k.remote == nil {
		return nil, errors.New("the run request: the local link takes no narrowing")
	}
	if (req.Labels != nil || req.About != nil) && k.remote != nil {
		return nil, errors.New("the run request: a separate gateway takes no labels or about")
	}
	if req.Version == 0 {
		req.Version = 1
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("the run request: %w", err)
	}
	var a LinkRunAnswer
	if err := k.fetch(ctx, k.opening, "the run request", http.MethodPost, runURL, body, func(h http.Header) { h.Set("Content-Type", LinkContentType) }, "link-run-answer.schema.json", &a); err != nil {
		return nil, err
	}
	if a.RunID != req.RunID {
		return nil, &DocumentError{"the run answer", k.at(runURL), errors.New("its run_id is not the request's")}
	}
	if err := checkRunMembers(a.Variables, a.Placeholders, a.Reserved, a.Image); err != nil {
		return nil, &DocumentError{"the run answer", k.at(runURL), err}
	}
	if err := checkSessionSecrets(a.SessionSecrets); err != nil {
		return nil, &DocumentError{"the run answer", k.at(runURL), err}
	}
	if err := CheckLabels(a.Labels); err != nil {
		return nil, &DocumentError{"the run answer", k.at(runURL), fmt.Errorf("/labels: %w", err)}
	}
	if k.remote == nil {
		k.runID.Store(&a.RunID)
	}
	return &a, nil
}

// Reload fetches the run's configuration again by its run id, a GET of
// <runURL>/<runID> with no query, and returns the reload answer. A 410 is the end of
// the run, [Ended]; a coded refusal is an [*accesskey.Refusal].
func (k *Link) Reload(ctx context.Context, runURL, runID string) (*LinkReloadAnswer, error) {
	if err := k.onLink("the run URL", runURL); err != nil {
		return nil, fmt.Errorf("%s: %w", k.name, accesskey.ShownError(err))
	}
	if !runIDShape.MatchString(runID) {
		return nil, errors.New("the reload: the run id is not a UUID in the canonical lower-case form")
	}
	u := strings.TrimSuffix(runURL, "/") + "/" + runID
	var a LinkReloadAnswer
	if err := k.fetch(ctx, k.http, "the reload", http.MethodGet, u, nil, nil, "link-reload-answer.schema.json", &a); err != nil {
		return nil, err
	}
	if err := checkRunMembers(a.Variables, a.Placeholders, a.Reserved, a.Image); err != nil {
		return nil, &DocumentError{"the reload answer", k.at(u), err}
	}
	return &a, nil
}

// Join joins a session to the open run, a POST of req to <runURL>/<runID>/sessions,
// and returns the join answer: the session's number and the model key it starts with.
// A 410 is the end of the run, [Ended]; a coded refusal, placeholder_conflict among
// them, is an [*accesskey.Refusal].
func (k *Link) Join(ctx context.Context, runURL, runID string, req LinkJoinRequest) (*LinkJoinAnswer, error) {
	if err := k.onLink("the run URL", runURL); err != nil {
		return nil, fmt.Errorf("%s: %w", k.name, accesskey.ShownError(err))
	}
	if !runIDShape.MatchString(runID) {
		return nil, errors.New("the join request: the run id is not a UUID in the canonical lower-case form")
	}
	if req.Version == 0 {
		req.Version = 1
	}
	if req.Passes == nil {
		req.Passes = []string{}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("the join request: %w", err)
	}
	u := strings.TrimSuffix(runURL, "/") + "/" + runID + "/sessions"
	var a LinkJoinAnswer
	if err := k.fetch(ctx, k.http, "the join request", http.MethodPost, u, body, func(h http.Header) { h.Set("Content-Type", LinkContentType) }, "link-join-answer.schema.json", &a); err != nil {
		return nil, err
	}
	if a.Build != req.Build {
		return nil, &DocumentError{"the join answer", k.at(u), errors.New("its build is not the request's")}
	}
	return &a, nil
}

// SwitchImage switches the run's image to ref, a reference pinned by digest, a POST of
// a [LinkSwitchImageRequest] to <runURL>/<runID>/image, and returns the gateway's
// answer: the image it decided, ref under the runtime and Docker of the allowed prefix
// that covers it, and the run's credential hosts from now on.
// The gateway takes one switch per run, after the build join exited and before any
// other join. A 410 is the end of the run, [Ended]; a coded refusal, such as
// image_not_pinned or image_not_allowed, is an [*accesskey.Refusal].
func (k *Link) SwitchImage(ctx context.Context, runURL, runID, ref string) (*LinkSwitchImageAnswer, error) {
	if err := k.onLink("the run URL", runURL); err != nil {
		return nil, fmt.Errorf("%s: %w", k.name, accesskey.ShownError(err))
	}
	if !runIDShape.MatchString(runID) {
		return nil, errors.New("the switch_image request: the run id is not a UUID in the canonical lower-case form")
	}
	body, err := json.Marshal(LinkSwitchImageRequest{Version: 1, Ref: ref})
	if err != nil {
		return nil, fmt.Errorf("the switch_image request: %w", err)
	}
	u := strings.TrimSuffix(runURL, "/") + "/" + runID + "/image"
	var a LinkSwitchImageAnswer
	if err := k.fetch(ctx, k.http, "the switch_image request", http.MethodPost, u, body, func(h http.Header) { h.Set("Content-Type", LinkContentType) }, "link-switch-image-answer.schema.json", &a); err != nil {
		return nil, err
	}
	if err := checkRunMembers(nil, nil, nil, &a.Image); err != nil {
		return nil, &DocumentError{"the switch_image answer", k.at(u), err}
	}
	return &a, nil
}

// MaxTranscript is the largest transcript of a paused run [Link.Transcript] reads, 64 MiB.
const MaxTranscript = 64 << 20

// Transcript reads the transcript of the paused run that runID continues, a GET of
// <runURL>/<runID>/transcript, and returns its bytes, the file as Qory Apiary stored
// it: the gateway reads it from Qory Apiary's run API with its signed client. It reads
// at most most bytes: a longer transcript is an error. A 410 is the end of the run,
// [Ended]; another answer than 200 is an [*accesskey.Refusal] for a code in the link's
// list, else a [*StatusError], a 404 for a run that continues no paused run among
// them.
func (k *Link) Transcript(ctx context.Context, runURL, runID string, most int) ([]byte, error) {
	if err := k.onLink("the run URL", runURL); err != nil {
		return nil, fmt.Errorf("%s: %w", k.name, accesskey.ShownError(err))
	}
	if !runIDShape.MatchString(runID) {
		return nil, errors.New("the transcript request: the run id is not a UUID in the canonical lower-case form")
	}
	u := strings.TrimSuffix(runURL, "/") + "/" + runID + "/transcript"
	what := "the transcript request " + accesskey.ShownValue(k.at(u), false)
	a, err := k.send(ctx, k.http, http.MethodGet, u, nil, most, nil)
	var ke *GatewayKeyError
	if errors.As(err, &ke) {
		return nil, ke
	} else if err != nil {
		return nil, fmt.Errorf("%s: %w", what, accesskey.ShownError(err))
	}
	k.hand(a)
	if a.status != http.StatusOK {
		return nil, a.refusal(what)
	}
	if a.body == nil {
		return nil, fmt.Errorf("%s: the transcript is longer than %d bytes", what, most)
	}
	return a.body, nil
}

// Deliver posts one link batch to eventsURL, the discovery's events.url, as the
// delivery with the given id, with the run configuration digest when it holds one, and
// on the local link the run's id once [Link.OpenRun] opened it, and returns what the gateway answered, its Link set: a 2xx is accepted; a 410 ends the
// run with its End, one of [EndCodes], its From, and the State and the Reason it
// carries, [RunEnd]; a 400 invalid_request ends it
// too, the gateway having ended the run, with batch_refused; anything else is retried. A
// coded answer other than a 2xx is also its Refusal. The digests of every answer but one that ends the run are in the Delivery. A transport failure or no answer within
// Timeout is an error. A 2xx whose body has stop has its reason as the Delivery's
// StopReason. The body is the session's events of the run, with their ids and without
// sequence.
func (k *Link) Deliver(ctx context.Context, eventsURL, deliveryID string, body []byte, runDigest string) (Delivery, error) {
	if err := k.onLink("the events URL", eventsURL); err != nil {
		return Delivery{}, fmt.Errorf("%s: %w", k.name, err)
	}
	a, err := k.send(ctx, k.http, http.MethodPost, eventsURL, body, MaxRefusal, func(h http.Header) {
		h.Set("Content-Type", ContentType)
		h.Set(HeaderDelivery, deliveryID)
		if runDigest != "" {
			h.Set(HeaderRunConfiguration, runDigest)
		}
		if id := k.runID.Load(); id != nil && k.remote == nil {
			h.Set(HeaderRunID, *id)
		}
	})
	if err != nil {
		return Delivery{}, err
	}
	d := Delivery{Status: a.status, Link: true}
	if r := accesskey.ReadRefusal(a.status, a.body); r != nil {
		d.Code = r.Code
		if a.status < 200 || a.status > 299 {
			// The answer as the refusal it is: its code, names, who refused and its
			// message as the user is told it.
			var ref *accesskey.Refusal
			if errors.As(a.refusal("the events "+k.at(eventsURL)), &ref) {
				d.Refusal = ref
			}
		}
	}
	switch {
	case a.status == http.StatusGone:
		e := a.runEnd()
		d.End, d.From, d.State, d.Reason = e.Code, e.From, e.State, e.Reason
	case a.status == http.StatusBadRequest && d.Code == CodeInvalidRequest:
		// The gateway ends a run whose batch it refuses: its later requests are a 410
		// batch_refused, and the session records batch_refused as after one.
		d.End, d.From = event.ReasonBatchRefused, a.from()
	default:
		d.Digests = a.digests
		if a.status >= 200 && a.status <= 299 {
			d.StopReason = stopReason(a.body)
		}
	}
	return d, nil
}

// stopReason is the reason of stop in a batch's answer, link-batch-answer.schema.json:
// model_key_limit, model_key_switch or model_key_unauthorized, or empty for a body that
// is empty, is no JSON object, has no stop or has a reason outside Forager's list,
// after which the session goes on.
func stopReason(body []byte) string {
	var doc struct {
		Stop *struct {
			Reason string `json:"reason"`
		} `json:"stop"`
	}
	if len(body) == 0 || jsonv2.Unmarshal(body, &doc) != nil || doc.Stop == nil {
		return ""
	}
	switch doc.Stop.Reason {
	case event.ReasonModelKeyLimit, event.ReasonModelKeySwitch, event.ReasonModelKeyUnauthorized:
	default:
		return ""
	}
	return doc.Stop.Reason
}
