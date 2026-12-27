// Package server is Forager's client of the server contract.
//
// The server is the document of contracts/forager/v1/server.schema.json: a URL, an
// access key id and the pin, apiary_public_key, the server's keys every answer is
// verified under. [Read] validates one; the schema is the reader. The access key's
// secret lives outside the document, and a [Client] holds it as an [accesskey.Key]
// with the instance id. A [Client] speaks to the server the way the contract says:
// [Client.Discover] fetches the configuration document with a signed GET and learns
// where events go and where runs register; [Client.Register] posts the registration a
// run starts with and reads the run configuration its answer carries;
// [Client.RunConfiguration] fetches that again by the run's id; [Client.Deliver] posts
// one signed batch and reads the digests the answer contains, and the end member a
// signed 2xx may carry ([ReadEnd]). A run through a gateway uses three calls more:
// [Client.RegisterThroughGateway] posts a [GatewayRegistration] and reads the run key
// its answer carries, [Client.Attach] is the gateway's attach of the run with that run
// key, and [Client.PostOutcome] posts the run's starter's [Outcome]. With the server
// document's [Via] set, every request goes to the gateway's origin with its target
// unchanged, and the gateway relays it to the server. Every request
// contains the access key id, the instance id and name, the contract revision and the
// user agent, and is signed with Ed25519 under the access key. Every answer but a 401
// is verified under the pin before its body or headers are read, and the client logs
// nothing.
//
// A refusal that means no run is an [*accesskey.Refusal] with its code: unauthorized
// for a 401, answer_unsigned for an answer that does not verify, and the server's own
// code from a signed answer's body, instance_limit or rate_limited say.
//
// A [Link] is the session's client of its gateway's link, the same protocol, its
// requests unsigned: on the local link the socket's peer authenticates both ends, and a
// separate gateway proves its key on each connection and signs each answer. It is the
// one place an unsigned answer is read, and only one that came over the local link: a
// [Client] never reads one.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/policy"
)

// The headers of the contract and the content type of a delivery. HeaderRunID names
// the run of a batch on the gateway's local link.
const (
	HeaderAccessKeyID      = accesskey.HeaderAccessKeyID
	HeaderInstanceID       = accesskey.HeaderInstanceID
	HeaderInstanceName     = accesskey.HeaderInstanceName
	HeaderSignature        = accesskey.HeaderSignature
	HeaderTimestamp        = accesskey.HeaderTimestamp
	HeaderConfiguration    = accesskey.HeaderConfiguration
	HeaderRunConfiguration = accesskey.HeaderRunConfiguration
	HeaderContractVersion  = "X-Qory-Contract-Version"
	HeaderDelivery         = "X-Qory-Delivery"
	HeaderRunID            = "X-Qory-Run-Id"
	ContentType            = "application/cloudevents-batch+json"
)

// Revision is the contract revision the client announces, in the header and in a
// run's registration: the contract's own.
const Revision = contracts.Revision

// WellKnown is the path of the configuration document under the server's URL.
const WellKnown = "/.well-known/qory-configuration"

// Timeout is how long a server has to answer one request, a secrets request aside
// ([SecretsTimeout]).
const Timeout = 10 * time.Second

// OpenWait is how long a session waits for the answer to its run request, on the local
// link and behind a separate gateway: the gateway tries the run's registration, or its
// attach, for up to 120 seconds of the request's arrival; the last try, which may start
// just before 120 seconds, has [Timeout] for its answer; and 10 seconds are left for
// the rest of the open. The gateway sends the run's secrets request again within the
// same 120 seconds, and ends the last repeat at 130 seconds. The 10 seconds do not
// cover the slowest opens: behind a separate gateway, a run with credentials whose
// attach ends late, then reloads, with [Timeout], and requests its secrets, with
// [SecretsTimeout], 30 seconds, may take about 170 seconds and the start of its tools;
// on the local link, a run that requests its secrets after a late registration may take
// 160 seconds and the start of its tools.
const OpenWait = 140 * time.Second

// Window is how far a signed GET's timestamp may be from the receiver's clock,
// either way.
const Window = 300 * time.Second

// MaxDocument is the largest configuration or run configuration document read.
const MaxDocument = 1 << 20

// MaxRefusal is the largest body of an answer other than a document: a larger one
// counts as unsigned.
const MaxRefusal = accesskey.MaxAnswer

// MaxInterval is the longest heartbeat interval a registration may announce, in
// seconds.
const MaxInterval = 300

// Config is the server document: where Forager reports, as which access key, and
// the server keys it pins. The access key's secret is outside it.
type Config struct {
	Version     int    `json:"version"`
	URL         string `json:"url"`
	AccessKeyID string `json:"access_key_id"`
	// ApiaryPublicKey is the pin: every answer is verified under one of its keys.
	ApiaryPublicKey accesskey.Pin `json:"apiary_public_key"`
	// Via, when set, is the gateway every request to the server goes through: each is
	// sent to Via's origin with its target unchanged ([Via]). URL stays the server's
	// own.
	Via *Via `json:"via,omitempty"`
}

// Error is a document that is not a server document. A run does not start on it.
type Error struct {
	// Name is what the caller called the document: a file name, or "server".
	Name string
	Err  error
}

// Error prints the name and the error's text as accesskey.ShownValue and
// accesskey.ShownError print them.
func (e *Error) Error() string {
	return "server " + accesskey.ShownValue(e.Name, false) + ": " + accesskey.ShownError(e.Err).Error()
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error { return e.Err }

// DocumentError is a document the server answered with a signed 200 and Forager
// refuses: the schema does, or its digest header is missing or misshapen. It means
// that fetching again gets the same, which a transport failure or another status does
// not.
type DocumentError struct {
	// What is the document's kind and URL the URL it was fetched from; on the gateway's
	// local link, whose URLs name no place a user knows, "at the gateway".
	What, URL string
	Err       error
}

// Error prints the URL as accesskey.ShownValue prints it. An error that can quote the
// document is phrased where it is made, so a fixed reason that names a prefix, such as
// a run key's, prints as it is.
func (e *DocumentError) Error() string {
	return e.What + " " + accesskey.ShownValue(e.URL, false) + ": " + e.Err.Error()
}

// Unwrap returns the underlying error.
func (e *DocumentError) Unwrap() error { return e.Err }

// Read reads a server document from bytes, YAML or JSON by name's extension, JSON
// when it has none. A document without a pin is an [*accesskey.Refusal] with the code
// apiary_public_key_missing, decided before any request; any other refused document
// is a [*Error] naming name.
func Read(name string, b []byte) (*Config, error) {
	c, err := Parse(name, b)
	if err != nil {
		var missing *accesskey.Refusal
		if errors.As(err, &missing) {
			return nil, err
		}
		return nil, &Error{Name: name, Err: err}
	}
	return c, nil
}

// Parse validates the bytes of a server document against the schema and decodes it,
// and checks the pin's keys as [accesskey.Pin.Check] does. A document that contains an
// access key secret anywhere, in its bytes or, escaped, in a decoded string or member
// name, is [accesskey.ErrSecretInDocument] before a schema reads it, one that contains
// a run key [accesskey.ErrRunKeyInDocument], one that contains a run code
// [accesskey.ErrRunCodeInDocument], and one that contains an enrolment code
// [accesskey.ErrEnrolmentCodeInDocument], so no schema error quotes the secret. A key
// the pin lists is left out of that check as [accesskey.SecretInPinDocument] leaves it
// out.
func Parse(name string, b []byte) (*Config, error) {
	if err := accesskey.SecretInPinDocument(string(b), "apiary_public_key"); err != nil {
		return nil, err
	}
	file := name
	if !strings.Contains(file, ".") {
		file += ".json"
	}
	doc, err := contracts.Decode(file, b)
	if err != nil {
		return nil, err
	}
	if err := accesskey.SecretInPinDocument(doc, "apiary_public_key"); err != nil {
		return nil, err
	}
	if m, ok := doc.(map[string]any); ok {
		if pin, _ := m["apiary_public_key"].([]any); len(pin) == 0 {
			return nil, &accesskey.Refusal{Code: accesskey.CodeApiaryPublicKeyMissing, Detail: "server " + accesskey.ShownValue(name, false) + ": no pinned apiary_public_key"}
		}
	}
	var c Config
	if err := decode(name, "server.schema.json", b, &c); err != nil {
		return nil, err
	}
	if err := c.ApiaryPublicKey.Check(); err != nil {
		return nil, err
	}
	return &c, nil
}

// decode validates the bytes of a document against one schema of the contract and
// decodes them into out. name chooses YAML or JSON by its extension, JSON when it has
// none.
func decode(name, schemaName string, b []byte, out any) error {
	if !strings.Contains(name, ".") {
		name += ".json"
	}
	// The decoder's and the schema's errors can quote the document, so a value in them that
	// contains qak_, qrk_, qecr_, qecn_, qecp_, qecg_, qeci_, qecd_ or qecm_ in any case
	// is accesskey.ShownError's phrase.
	doc, err := contracts.Decode(name, b)
	if err != nil {
		return accesskey.ShownError(err)
	}
	schema, err := contracts.Compile(schemaName)
	if err != nil {
		return err
	}
	if err := schema.Validate(doc); err != nil {
		return accesskey.ShownError(err)
	}
	j, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	// encoding/json/v2 matches member names by exact case: a member name that differs
	// only in case sets no field. Past the schema, which takes 1.0 and 1e0 as an
	// integer, only such a number fails to decode. The structs that decode documents
	// have no map, so the error's pointer contains only member names that they define.
	if err := jsonv2.Unmarshal(j, out); err != nil {
		var se *jsonv2.SemanticError
		if errors.As(err, &se) && se.JSONPointer != "" {
			return fmt.Errorf("Write %s as a whole number, such as 1, with no fraction or exponent\n"+
				"it does not decode as %s defines it", accesskey.ShownValue(string(se.JSONPointer), false), schemaName)
		}
		return fmt.Errorf("it does not decode as %s defines it", schemaName)
	}
	return nil
}

// Configuration is the configuration document the server answers discovery with:
// the access key's node, and a node's or node pool's workspace, where events go and
// which, where runs register, a secrets section for an access key allowed stored
// secrets, and the server's keys. A section Forager does not know is ignored.
type Configuration struct {
	Version int `json:"version"`
	// NodeID is the id of the access key's node, nd_, node pool, np_, or gateway, ng_,
	// for display; the ng_ prefix alone says the key is a gateway's.
	NodeID string `json:"node_id"`
	// Workspaces holds the workspace ids, ws_: for a node's or a node pool's key exactly
	// one, the workspace the node or node pool belongs to; a gateway's key has none,
	// since a gateway takes each run's workspace from the run's run key.
	Workspaces []string `json:"workspaces,omitempty"`
	Events     Events   `json:"events"`
	// Run is the run endpoint, which every discovered configuration has: a run
	// registers with a POST to its URL, and its run configuration is fetched again at
	// the URL and the run's id.
	Run *Endpoint `json:"run,omitempty"`
	// Secrets is nil unless the access key is allowed stored secrets.
	Secrets *Endpoint `json:"secrets,omitempty"`
	// ApiaryPublicKey lists the server's keys, for information: Forager verifies under
	// its pin alone.
	ApiaryPublicKey accesskey.Pin `json:"apiary_public_key"`
}

// Events is the events section: the URL to post to and the types wanted.
type Events struct {
	URL string `json:"url"`
	// Types are full type names, or "*" for every type.
	Types []string `json:"types"`
}

// Endpoint is a section that defines one URL: run, where runs register and their run
// configuration is fetched from, or secrets, listed for an access key allowed stored
// secrets.
type Endpoint struct {
	URL string `json:"url"`
}

// Wants reports whether the events section asks for events of the type: every type
// when it holds "*", else the listed ones. dev.qory.run.registered is never wanted: it
// is the record's alone, and never posted.
func (c *Configuration) Wants(typ string) bool {
	if typ == event.RunRegistered {
		return false
	}
	for _, e := range c.Events.Types {
		if e == "*" || e == typ {
			return true
		}
	}
	return false
}

// RunConfiguration is the run configuration document: the server's policy for the run,
// as the server's raw section, which the policy package reads, the server's variables
// and the image the run starts in.
type RunConfiguration struct {
	Version int `json:"version"`
	// SecurityPolicy is nil when the document has none: the node's policy is then the
	// run's.
	SecurityPolicy json.RawMessage `json:"security_policy,omitzero"`
	// Variables are the server's variables, by name; nil when the document has none.
	Variables map[string]Variable `json:"variables,omitzero"`
	// Image is the image the run starts in, a reference pinned by digest; empty when
	// the document names none, and the run's policy selects the image.
	Image string `json:"image,omitzero"`
	// Credentials are the credentials whose values the server stores for the run, in
	// the document's order, each name once; nil when the document has none. The
	// gateway fetches their values with the secrets request.
	Credentials []RunCredential `json:"credentials,omitzero"`
	// DefaultModelProviderCredentialName is the name of the model key the runtime
	// starts with, an API credential of Credentials or a local model provider credential;
	// empty when the document names none, which a run with one model key may.
	DefaultModelProviderCredentialName string `json:"default_model_provider_credential_name,omitzero"`
	// SessionSecrets are the names of the run's session secrets, in the document's
	// order, each a variable name and each once; nil when the document has none. The
	// gateway fetches their values with the secrets request, when the run starts.
	SessionSecrets []string `json:"session_secrets,omitzero"`
	// StackHosts are the hosts the run's stack proxy allows beside the gateway's
	// gateway.stack_hosts, each a lower-case host name, an IPv4 address or a *. suffix,
	// in the document's order; nil when the document has none.
	StackHosts []string `json:"stack_hosts,omitzero"`
	// HarnessHidden is true for a harness the run's workspace may not see, such as one of
	// another organisation: the stack channel's dev.qory.run.egress has no path and no
	// path_rule, and dev.qory.run.policy_applied lists each harness credential by its name
	// and purpose alone. False when the document has no harness_hidden.
	HarnessHidden bool `json:"harness_hidden,omitzero"`
	// Resume is the paused run whose runtime session the run continues; nil when the
	// document has no resume.
	Resume *LinkResume `json:"resume,omitzero"`
	// Computed is sha256= and the lower-case hex SHA-256 of the bytes the document was
	// read from, which Forager computes itself: the digest a secrets request and the
	// open of its answer use, never the answer's header. Empty for a document not read
	// from bytes.
	Computed string `json:"-"`
}

// RunCredential is one entry of a run configuration's credentials, with no value. An
// API credential, a model key, has Format, Endpoint, Auth, Paths and KeyPrefixes; a
// host credential has Apply, Placeholders, Purpose and Steps.
type RunCredential struct {
	Name string `json:"name"`
	// Group is an API credential's key group, the public id of the provider of the
	// run's model choice (its con_ id): the API credentials with one group are one key
	// group. Empty for a host credential.
	Group string `json:"group,omitzero"`
	// Format is the API format of an API credential, one of api-format.schema.json;
	// empty for a host credential.
	Format string `json:"format,omitzero"`
	// Endpoint is the base URL of an API credential's model API.
	Endpoint string `json:"endpoint,omitzero"`
	// Paths are the paths of an API credential's endpoint host the gateway sets its
	// value on; nil for every path.
	Paths []string `json:"paths,omitzero"`
	// KeyPrefixes are the prefixes an API credential's value must start with; nil for
	// any value.
	KeyPrefixes []string `json:"key_prefixes,omitzero"`
	// Auth is how an API credential's value is set; zero for a host credential.
	Auth Auth `json:"auth,omitzero"`
	// ResetsAt is an API credential's earliest reset in a provider's answer as the
	// server had it at the claim, RFC 3339; ScheduleResetsAt the next reset of its weekly
	// schedule; each empty when the document has none. PauseForS is its cooldown in
	// seconds after a limit refusal with no reset, nil when the document has none.
	ResetsAt         string `json:"resets_at,omitzero"`
	ScheduleResetsAt string `json:"schedule_resets_at,omitzero"`
	PauseForS        *int   `json:"pause_for_s,omitzero"`
	// CooldownUntil is the end of an API credential's cooldown at the claim, RFC 3339,
	// empty for a key out of cooldown.
	CooldownUntil string `json:"cooldown_until,omitzero"`
	// UseUpToPercent is an API credential's Use up to percentage, 1 to 99, nil when the
	// document has none; UseUpToWindows are the limit windows it applies to, such as
	// five_hour and seven_day, nil when the document has none.
	UseUpToPercent *int     `json:"use_up_to_percent,omitzero"`
	UseUpToWindows []string `json:"use_up_to_windows,omitzero"`
	// Apply are where and how a host credential's value is set, one item per way; nil
	// for an API credential.
	Apply        []Apply  `json:"apply,omitzero"`
	Placeholders []string `json:"placeholders,omitzero"`
	// Purpose is a host credential's purpose: [PurposeHarness] for one the stack proxy
	// sets for the fetch of the harness definition, [PurposePush] for one the push proxy
	// sets for qory's push, and [PurposeWork] or empty for one the run's proxy sets for
	// the run's sessions, host work and setup. Empty for an API credential.
	Purpose string `json:"purpose,omitzero"`
	// Steps is a host credential's steps: [StepsRead] for one the run's proxy also sets
	// on a step's GET and HEAD to its hosts and paths; empty for one no step gets.
	Steps string `json:"steps,omitzero"`
	// BuildOnly marks a host credential the run's proxy sets only until the run switches
	// its image after its build join, such as a registry credential that may push: from
	// the switch on the gateway leaves it out. A run has at most one.
	BuildOnly bool `json:"build_only,omitzero"`
}

// StepsRead is run-configuration.schema.json's one value of a host credential's steps.
const StepsRead = "read"

// The purposes of a host credential, run-configuration.schema.json's purpose.
const (
	PurposeHarness = "harness"
	PurposeWork    = "work"
	PurposePush    = "push"
)

// Harness reports whether the credential is for the fetch of the harness definition
// alone, purpose harness: the stack proxy sets it, and the run's proxy never does.
func (c RunCredential) Harness() bool { return c.Purpose == PurposeHarness }

// Push reports whether the credential is for qory's push alone, purpose push: the push
// proxy sets it, and the run's proxy never does.
func (c RunCredential) Push() bool { return c.Purpose == PurposePush }

// Work reports whether the run's proxy sets the credential: purpose work or none.
func (c RunCredential) Work() bool { return !c.Harness() && !c.Push() }

// Apply is one item of a host credential's apply, run-configuration.schema.json: the
// hosts its value is set on, the scheme with its username or header, the paths, nil
// for every path, the HTTP methods, nil for every method, and PushRefs, the refs a git
// push through it may create, update or delete, nil when it may push none.
type Apply struct {
	Hosts    []string `json:"hosts"`
	Scheme   string   `json:"scheme"`
	Username string   `json:"username,omitzero"`
	Header   string   `json:"header,omitzero"`
	Paths    []string `json:"paths,omitzero"`
	Methods  []string `json:"methods,omitzero"`
	PushRefs []string `json:"push_refs,omitzero"`
}

// Applies are where and how the credential's value is set: for an API credential one
// item, the host [policy.EndpointHost] reads from its endpoint with its auth and its
// Paths, every path without them; for a host credential its Apply. An API credential
// whose endpoint has no host applies to none.
func (c RunCredential) Applies() []Apply {
	if c.Format == "" {
		return c.Apply
	}
	host, ok := policy.EndpointHost(c.Endpoint)
	if !ok {
		return nil
	}
	return []Apply{{Hosts: []string{host}, Scheme: c.Auth.Scheme, Username: c.Auth.Username, Header: c.Auth.Header, Paths: slices.Clone(c.Paths)}}
}

// Auth is how a value is set on a request, auth.schema.json: Scheme is bearer, basic
// with Username, or header with Header. OAuth marks a bearer as an OAuth token.
// AccountHeader and AccountClaim, both or neither and only with OAuth, are the header
// the proxy sets beside the token and the JSON pointer, RFC 6901, of its value in the
// token's JWT payload; empty for none.
type Auth struct {
	Scheme        string `json:"scheme"`
	Header        string `json:"header,omitzero"`
	Username      string `json:"username,omitzero"`
	OAuth         bool   `json:"oauth,omitzero"`
	AccountHeader string `json:"account_header,omitzero"`
	AccountClaim  string `json:"account_claim,omitzero"`
}

// Variable is one of a run configuration's variables: its value. A member beside it is
// an attribute Forager may ignore, and does.
type Variable struct {
	Value string `json:"value"`
}

// Values are the run configuration's variables as values by name; nil when the
// document has none.
func (rc *RunConfiguration) Values() map[string]string {
	if rc.Variables == nil {
		return nil
	}
	out := make(map[string]string, len(rc.Variables))
	for name, v := range rc.Variables {
		out[name] = v.Value
	}
	return out
}

// Digests are what an answer says is in force: the server's digest of the
// configuration document and of the run's run configuration, each empty when the answer
// did not say. Forager compares them byte for byte and does not recompute them.
type Digests struct {
	Configuration    string
	RunConfiguration string
}

// Client speaks to one server as one instance of one access key.
type Client struct {
	Config *Config
	// Key is the access key, held from its secret; it signs every request.
	Key *accesskey.Key
	// InstanceID is X-Qory-Instance-Id, signed into every request; InstanceName is
	// X-Qory-Instance-Name, for display, sent when not empty.
	InstanceID, InstanceName string
	// UserAgent is sent as User-Agent: qory-forager/<version>.
	UserAgent string
	// HTTP is the client used; nil means one with Timeout, or SecretsTimeout for a
	// secrets request. A client whose Timeout is zero gets the same. Its redirect
	// policy is not used: the client follows no redirect.
	HTTP *http.Client
}

// Check refuses a client that cannot make a request the contract allows: no server
// document, no pin, which is apiary_public_key_missing, a pin [accesskey.Pin.Check]
// refuses, an access key id outside its form, no access key, or an instance id or name
// outside their pattern. It sends nothing.
func (c *Client) Check() error {
	if c.Config == nil {
		return errors.New("no server document")
	}
	if len(c.Config.ApiaryPublicKey) == 0 {
		return &accesskey.Refusal{Code: accesskey.CodeApiaryPublicKeyMissing, Detail: "the server document pins no apiary_public_key"}
	}
	if err := c.Config.ApiaryPublicKey.Check(); err != nil {
		return err
	}
	if err := accesskey.CheckID(c.Config.AccessKeyID); err != nil {
		return err
	}
	if c.Key == nil {
		return errors.New("a server needs the access key's secret, and the run has none")
	}
	if err := accesskey.CheckInstanceID(c.InstanceID); err != nil {
		return err
	}
	if c.InstanceName != "" {
		if err := accesskey.CheckName(c.InstanceName); err != nil {
			return fmt.Errorf("the instance's name: %w", err)
		}
	}
	if c.Config.Via != nil {
		if err := c.Config.Via.Check(); err != nil {
			return err
		}
	}
	return nil
}

// http is the client every request goes through: the caller's, copied, or one with
// timeout, which also replaces a copied client's Timeout of zero; and in either case
// one that follows no redirect and keeps no cookie. Go copies a request's headers to
// wherever a redirect points, so a followed 3xx would hand the access key id, the
// signature and the timestamp to another host and take the answer from it. A 3xx is a
// status like any other. With Via set, its transport is the caller's, or Go's default,
// with Via's trust in place of its TLS ([Via.Transport]).
func (c *Client) http(timeout time.Duration) (*http.Client, error) {
	hc := &http.Client{Timeout: timeout}
	if c.HTTP != nil {
		cp := *c.HTTP
		if cp.Timeout == 0 {
			cp.Timeout = timeout
		}
		hc = &cp
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	hc.Jar = nil
	if v := c.Config.Via; v != nil {
		t, err := v.transport(hc.Transport)
		if err != nil {
			return nil, err
		}
		hc.Transport = t
	}
	return hc, nil
}

// answer is what the server answered one request: its status and body, and whether
// its signature verified under the pin. The headers of an answer that did not verify
// are not kept.
type answer struct {
	status int
	body   []byte
	signed bool
	header http.Header
	// over is true for a body over the bound, which is left unverified: signed is false.
	over bool
}

// send signs one request and sends it, then reads the answer and verifies its
// signature under the pin, bound to this request's signature. A GET carries the
// timestamp; a POST's signature covers its body. A 401 is never signed, and a body
// over max, or a body over MaxRefusal with a status other than 200, counts as
// unsigned. An error is a transport failure: no answer. With Via set, the request goes
// to Via's origin with its target, and so its signature, unchanged.
func (c *Client) send(ctx context.Context, method, u string, body []byte, max int, set func(http.Header)) (*answer, error) {
	return c.sendWithin(ctx, Timeout, method, u, body, max, set)
}

// sendWithin is [Client.send] with timeout for the server's answer.
func (c *Client) sendWithin(ctx context.Context, timeout time.Duration, method, u string, body []byte, max int, set func(http.Header)) (*answer, error) {
	hc, req, sig, err := c.signedWithin(ctx, timeout, method, u, body, set)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, accesskey.ShownError(err)
	}
	defer resp.Body.Close()
	return c.read(resp, sig, max)
}

// read reads the answer resp to a request whose signature is sig, the body up to max,
// and verifies it, as [Client.send] documents.
func (c *Client) read(resp *http.Response, sig string, max int) (*answer, error) {
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(max)+1))
	if err != nil {
		return nil, accesskey.ShownError(err)
	}
	a := &answer{status: resp.StatusCode, body: b}
	if resp.StatusCode == http.StatusUnauthorized {
		return a, nil
	}
	if len(b) > max || (resp.StatusCode != http.StatusOK && len(b) > MaxRefusal) {
		a.over = true
		return a, nil
	}
	if c.verifies(resp, sig, accesskey.Answer{Body: b}) {
		a.signed, a.header = true, resp.Header
	}
	return a, nil
}

// signed is one request signed under the access key, the client it goes through, and
// its signature. With Via set, the request goes to Via's origin with its target
// unchanged.
func (c *Client) signed(ctx context.Context, method, u string, body []byte, set func(http.Header)) (*http.Client, *http.Request, string, error) {
	return c.signedWithin(ctx, Timeout, method, u, body, set)
}

// signedWithin is [Client.signed] with a client whose timeout is timeout.
func (c *Client) signedWithin(ctx context.Context, timeout time.Duration, method, u string, body []byte, set func(http.Header)) (*http.Client, *http.Request, string, error) {
	if v := c.Config.Via; v != nil {
		var err error
		if u, err = v.rebase(u); err != nil {
			return nil, nil, "", accesskey.ShownError(err)
		}
	}
	hc, err := c.http(timeout)
	if err != nil {
		return nil, nil, "", accesskey.ShownError(err)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, nil, "", accesskey.ShownError(err)
	}
	if body == nil {
		req.Body, req.ContentLength = nil, 0
	}
	if set != nil {
		set(req.Header)
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set(HeaderAccessKeyID, c.Config.AccessKeyID)
	req.Header.Set(HeaderInstanceID, c.InstanceID)
	if c.InstanceName != "" {
		req.Header.Set(HeaderInstanceName, c.InstanceName)
	}
	req.Header.Set(HeaderContractVersion, strconv.Itoa(Revision))
	signed := accesskey.Request{AccessKeyID: c.Config.AccessKeyID, InstanceID: c.InstanceID, Method: method, Target: req.URL.RequestURI()}
	if method == http.MethodPost {
		signed.Body = body
	} else {
		signed.Timestamp = accesskey.Timestamp(time.Now())
		req.Header.Set(HeaderTimestamp, signed.Timestamp)
	}
	sig, err := c.Key.SignRequest(signed)
	if err != nil {
		return nil, nil, "", err
	}
	req.Header.Set(HeaderSignature, sig)
	return hc, req, sig, nil
}

// verifies reports whether resp, an answer to a request whose signature is sig, verifies
// under the pin, with a's Body or Digest as its body. A header the signature covers sent
// twice does not verify.
func (c *Client) verifies(resp *http.Response, sig string, a accesskey.Answer) bool {
	one := func(name string) (string, bool) {
		v := resp.Header.Values(name)
		return strings.Join(v, ""), len(v) <= 1
	}
	signature, ok1 := one(HeaderSignature)
	conf, ok2 := one(HeaderConfiguration)
	run, ok3 := one(HeaderRunConfiguration)
	a.Status, a.RequestSignature, a.Configuration, a.RunConfiguration = resp.StatusCode, sig, conf, run
	return ok1 && ok2 && ok3 && c.Config.ApiaryPublicKey.VerifyAnswer(a, signature)
}

// refusal is the error of an answer at run start that is not the one wanted: a 401 is
// unauthorized, the server's refusal though unsigned; an answer that did not verify is
// answer_unsigned, which Forager decides; a signed answer is the code its body
// contains, with the wait of its Retry-After, or, without one, an error with its
// status.
func (a *answer) refusal(what string) error {
	switch {
	case a.status == http.StatusUnauthorized:
		return &accesskey.Refusal{Code: accesskey.CodeUnauthorized, Status: a.status, Detail: what, From: accesskey.FromApiary}
	case !a.signed:
		return &accesskey.Refusal{Code: accesskey.CodeAnswerUnsigned, Status: a.status, Detail: what}
	}
	if r := accesskey.ReadRefusal(a.status, a.body); r != nil {
		r.Detail, r.RetryAfter = what, ReadRetryAfter(a.header)
		return r
	}
	return &AnswerError{What: what, Status: a.status}
}

// AnswerError is a signed answer at run start other than the one wanted whose body
// contains no code: its status, a 404 with an empty body say.
type AnswerError struct {
	// What is the request, and Status the answer's.
	What   string
	Status int
}

func (e *AnswerError) Error() string { return fmt.Sprintf("%s: status %d", e.What, e.Status) }

// fetch makes one signed GET of a document, which must answer a signed 200 with the
// digest header named, validates the body against the schema and decodes it into out.
// The error names the URL and the status.
func (c *Client) fetch(ctx context.Context, what, u, digestHeader, schemaName string, out any) (string, error) {
	body, digest, err := c.fetchBody(ctx, what, u, digestHeader)
	if err != nil {
		return "", err
	}
	if err := decode(what+".json", schemaName, body, out); err != nil {
		return "", &DocumentError{what, u, err}
	}
	return digest, nil
}

// fetchBody makes one signed GET of a document, which must answer a signed 200 with
// the digest header named, and returns its bytes and the digest. The bytes are
// returned only once the answer's signature verifies under the pin, so nothing reads
// a body the server did not sign. The error names the URL and the status.
func (c *Client) fetchBody(ctx context.Context, what, u, digestHeader string) ([]byte, string, error) {
	a, err := c.send(ctx, http.MethodGet, u, nil, MaxDocument, nil)
	if err != nil {
		return nil, "", fmt.Errorf("%s %s: %w", what, accesskey.ShownValue(u, false), accesskey.ShownError(err))
	}
	if a.status != http.StatusOK || !a.signed {
		return nil, "", a.refusal(what + " " + accesskey.ShownValue(u, false))
	}
	digest := a.header.Get(digestHeader)
	if digest == "" {
		return nil, "", &DocumentError{what, u, fmt.Errorf("the answer contains no %s header", digestHeader)}
	}
	return a.body, digest, nil
}

// errRunURLSecret refuses a run.url that contains qak_, qrk_, qecr_, qecn_, qecp_, qecg_,
// qeci_, qecd_ or qecm_: the run's run.policy_applied sends run.url as a URI, which no
// phrase is. Its text contains none of the prefixes, so accesskey.ShownError keeps it.
var errRunURLSecret = errors.New("remove the secret from run.url: run.policy_applied would send run.url as it is")

// Discover fetches the configuration document from the server's well-known path and
// returns it with the server's digest of it. An error, transport, status or a document the
// schema refuses, means no run; its text contains the URL. A document without the run
// endpoint, or whose run.url contains qak_, qrk_, qecr_, qecn_, qecp_, qecg_, qeci_,
// qecd_ or qecm_ in any case, is refused as one the schema refuses. A 401 is
// unauthorized, a signed refusal is the code its body contains, rate_limited say, and
// an answer that does not verify is answer_unsigned, each an [*accesskey.Refusal].
func (c *Client) Discover(ctx context.Context) (*Configuration, string, error) {
	if err := c.Check(); err != nil {
		return nil, "", err
	}
	var conf Configuration
	u := strings.TrimSuffix(c.Config.URL, "/") + WellKnown
	digest, err := c.fetch(ctx, "configuration", u, HeaderConfiguration, "configuration.schema.json", &conf)
	if err != nil {
		return nil, "", err
	}
	if conf.Run == nil || conf.Run.URL == "" {
		return nil, "", &DocumentError{"configuration", u, errors.New("the document has no run endpoint, run.url")}
	}
	if accesskey.ContainsSecret(conf.Run.URL) {
		return nil, "", &DocumentError{"configuration", u, errRunURLSecret}
	}
	return &conf, digest, nil
}

// RegistrationContentType is the content type of a run's registration.
const RegistrationContentType = "application/json"

// Registration is the body of a run's registration, run-registration.schema.json:
// the run's id, its labels and what it is about, and what the run tells the server of
// itself, Forager's version, the event types the server receives, the contract
// revision and the heartbeat interval. About never selects or changes a security
// policy. Time is when the body was built, RFC 3339 in UTC with seconds, signed with the
// body: a run builds its body once and sends the same bytes on every try.
type Registration struct {
	Version int `json:"version"`
	// RunID is the run's id: a UUID in the canonical lower-case form.
	RunID string `json:"run_id"`
	// Labels are the run's labels; none is left out.
	Labels map[string]string `json:"labels,omitempty"`
	// About is what the run is about, as run.started reports it; nil is left out.
	About           *About   `json:"about,omitempty"`
	ForagerVersion  string   `json:"forager_version"`
	ContractVersion int      `json:"contract_version"`
	IntervalSeconds int      `json:"interval_seconds"`
	Events          []string `json:"events"`
	Time            string   `json:"time"`
}

// RegistrationTime is a registration's time: t in UTC, RFC 3339 with whole seconds.
func RegistrationTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// Body is the registration's bytes, built once: every try sends them as they are.
// Labels [CheckLabels] refuses are its error, and no body is built.
func (r Registration) Body() ([]byte, error) {
	if err := CheckLabels(r.Labels); err != nil {
		return nil, err
	}
	if r.Events == nil {
		r.Events = []string{}
	}
	if len(r.Labels) == 0 {
		r.Labels = nil
	}
	// The body goes to Qory Apiary: labels and about as run.started sends them.
	r.Labels, r.About = ShownLabels(r.Labels), ShownAbout(r.About)
	if r.About.Empty() {
		r.About = nil
	}
	return json.Marshal(r)
}

// ErrNotAccepted is the error of a registration the server answered, signed, with
// neither a 200 nor a code, or with a 410, whatever its code.
var ErrNotAccepted = errors.New("the server did not accept the run")

// Register posts a run's registration, body, to the run endpoint runURL and returns the
// run configuration the server answered with its digest. It is what makes a configured
// server fail closed: the run does not start otherwise. The answer is a signed 200
// with a run configuration document, read up to MaxDocument, and the
// X-Qory-Run-Configuration header; a document Forager refuses, or a digest header
// missing or misshapen, is a [*DocumentError]. A 401 is unauthorized, an answer that
// does not verify answer_unsigned, and a signed refusal its code, instance_limit,
// rate_limited or a 409 code of the server's own say, each an [*accesskey.Refusal]; a
// signed 410, with any code or none, is [ErrNotAccepted]: the server takes no run here.
// The error names the URL and the status. A caller that tries again sends the same
// body.
func (c *Client) Register(ctx context.Context, runURL string, body []byte) (*RunConfiguration, string, error) {
	what := "register " + accesskey.ShownValue(runURL, false)
	a, err := c.send(ctx, http.MethodPost, runURL, body, MaxDocument, func(h http.Header) {
		h.Set("Content-Type", RegistrationContentType)
	})
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", what, accesskey.ShownError(err))
	}
	if a.signed && a.status == http.StatusGone {
		return nil, "", fmt.Errorf("%s: status %d: %w", what, a.status, ErrNotAccepted)
	}
	if a.status != http.StatusOK || !a.signed {
		err = a.refusal(what)
		var r *accesskey.Refusal
		if !errors.As(err, &r) {
			return nil, "", fmt.Errorf("%w: %w", err, ErrNotAccepted)
		}
		return nil, "", err
	}
	return runConfigurationOf(a, runURL)
}

// RunConfiguration fetches the run configuration of the run runID again, by a signed
// GET of the run endpoint runURL followed by a slash and the run's id, and returns it
// with the server's digest of it: what a reload asks when an answer's
// X-Qory-Run-Configuration differs from the one in force. The configuration's schema
// refuses a run.url with a query, a fragment or a trailing slash, so the URL has
// exactly one slash before the id. A signed 410 is [ErrNotAccepted]: the server wants
// nothing more of the run.
func (c *Client) RunConfiguration(ctx context.Context, runURL, runID string) (*RunConfiguration, string, error) {
	u := runURL + "/" + runID
	shown := accesskey.ShownValue(u, false)
	a, err := c.send(ctx, http.MethodGet, u, nil, MaxDocument, nil)
	if err != nil {
		return nil, "", fmt.Errorf("run configuration %s: %w", shown, accesskey.ShownError(err))
	}
	if a.signed && a.status == http.StatusGone {
		return nil, "", fmt.Errorf("run configuration %s: status %d: %w", shown, a.status, ErrNotAccepted)
	}
	if a.status != http.StatusOK || !a.signed {
		return nil, "", a.refusal("run configuration " + shown)
	}
	return runConfigurationOf(a, u)
}

// runConfigurationOf reads a signed 200 that carries a run configuration, fetched from
// u: the document and its digest header, both checked.
func runConfigurationOf(a *answer, u string) (*RunConfiguration, string, error) {
	digest := a.header.Get(HeaderRunConfiguration)
	if digest == "" {
		return nil, "", &DocumentError{"run configuration", u, fmt.Errorf("the answer contains no %s header", HeaderRunConfiguration)}
	}
	rc, err := readRunConfiguration(a.body)
	if err != nil {
		return nil, "", &DocumentError{"run configuration", u, err}
	}
	// The digest is recorded in the run's events, whose schema holds it to this shape;
	// it is not recomputed.
	if !digestShape.MatchString(digest) {
		return nil, "", &DocumentError{"run configuration", u, fmt.Errorf("the %s header is not sha256= and 64 hex digits", HeaderRunConfiguration)}
	}
	return rc, digest, nil
}

// MaxLabels is how many labels a run may carry.
const MaxLabels = 16

// labelKeyShape is a label key's form.
var labelKeyShape = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)

// CheckLabels refuses labels the contract's schema would: too many, a key outside its
// grammar, a value longer than 256 bytes or not UTF-8. Forager checks a run's labels
// with it before they are sent, and the receiver the labels a registration carries.
func CheckLabels(labels map[string]string) error {
	if len(labels) > MaxLabels {
		return fmt.Errorf("%d labels; a run carries at most %d", len(labels), MaxLabels)
	}
	for k, v := range labels {
		if !labelKeyShape.MatchString(k) && !shownLabelKey(k) {
			return fmt.Errorf("the label key %s is not 1 to 64 of a-z, 0-9, underscore, dot and dash", accesskey.ShownName(k, true))
		}
		if len(v) > 256 || !utf8.ValidString(v) {
			return fmt.Errorf("the value of the label %s is longer than 256 bytes or not UTF-8", accesskey.ShownName(k, false))
		}
	}
	return nil
}

// shownLabelKey reports whether k is one of the four phrases [ShownLabels] puts in place
// of a label's key that contains qak_, qrk_, qecr_, qecn_, qecp_, qecg_, qeci_, qecd_
// or qecm_, which a label's key may be.
func shownLabelKey(k string) bool { return accesskey.IsNamePhrase(k) }

// ShownLabels are a run's labels as Forager sends them to Qory Apiary, in run.started and
// in a registration: each key and each value that contains qak_, qrk_, qecr_, qecn_,
// qecp_, qecg_, qeci_, qecd_ or qecm_ in any case is accesskey.ShownName's phrase in
// its place. Of two labels whose keys become the same phrase, the one whose key sorts
// first is kept. Nil is nil.
func ShownLabels(labels map[string]string) map[string]string {
	if labels == nil {
		return nil
	}
	out := make(map[string]string, len(labels))
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		shown := accesskey.ShownName(k, false)
		if _, ok := out[shown]; ok {
			continue
		}
		out[shown] = accesskey.ShownName(labels[k], false)
	}
	return out
}

// digestShape is the shape of a server's digest as the events record it.
var digestShape = regexp.MustCompile(`^sha256=[0-9a-f]{64}$`)

// Delivery is what the server answered one batch.
type Delivery struct {
	Status int
	// Signed says the answer verified under the pin. An answer that did not is no
	// answer: it is retried, and nothing else of it is read.
	Signed bool
	// Link says the answer came over the gateway's link, whose answers the link
	// authenticates, the local link by the socket's peer and a separate gateway's by its
	// signature under a key the run key names: a [Link] sets it, and it is never set
	// toward the server, where Signed alone decides.
	Link bool
	// Code is the refusal code a signed answer's body contains, or an answer's on the
	// link, empty when none.
	Code string
	// End is, on the link, the end of the run at the gateway this answer says, one of
	// [EndCodes]: a 410's code, and batch_refused for a batch the gateway refused
	// invalid_request. Empty for any other answer, and always toward the server.
	End string
	// From is, on the link, who ended or refused: [accesskey.FromApiary] when the
	// body says so, else [accesskey.FromGateway]. Empty toward the server.
	From string
	// State and Reason are, on the link, the state and the reason of the end of the
	// run a 410 carries, as [RunEnd] has them: empty for a 410 without a state, for
	// batch_refused after a 400, for any other answer, and always toward the server.
	State, Reason string
	// Digests are the digests a signed answer, or an answer on the link, contains.
	Digests Digests
	// Refusal is, on the link, a coded answer other than a 2xx as the refusal it is:
	// its code, status, names, who refused and its message. Nil for any other answer,
	// and always toward the server.
	Refusal *accesskey.Refusal
	// StopReason is, on the link, the reason of stop in the body of a 2xx,
	// link-batch-answer.schema.json: model_key_limit, model_key_switch or
	// model_key_unauthorized, after which the session stops its runtime and the run
	// stays open. Empty for a body without stop, for any other answer, and always
	// toward the server.
	StopReason string
	// ServerEnd is, toward the server, the end member of a signed 2xx: the outcome the
	// run's starter gave, which the server sends on every 2xx for the run once it has
	// recorded one, until the run's dev.qory.run.exited arrives ([ReadEnd]). Nil for any
	// other answer, and always on the link.
	ServerEnd *ServerEnd
}

// Authentic reports whether the answer is one to read: signed under the pin toward the
// server, or an answer on the gateway's link.
func (d Delivery) Authentic() bool { return d.Signed || d.Link }

// Accepted reports whether the server accepted the batch: a signed 2xx, or a 2xx on
// the link.
func (d Delivery) Accepted() bool { return d.Authentic() && d.Status >= 200 && d.Status < 300 }

// Closed reports whether the gateway ended the run: on the link, an answer with an End.
// The run ends, as at its time limit, and nothing further is sent. Toward the server it
// is always false: a server's 410 is a [Delivery.Stop] alone, and never ends a run.
func (d Delivery) Closed() bool { return d.Link && d.End != "" }

// RunEnd is the end of the run the answer says, its End, From, State and Reason; the
// zero RunEnd for an answer that ends no run.
func (d Delivery) RunEnd() RunEnd {
	return RunEnd{Code: d.End, From: d.From, State: d.State, Reason: d.Reason}
}

// Stop reports whether the server wants nothing more for the run: a signed 410, or on
// the link an answer with an End. Its events go on to the file sink alone.
func (d Delivery) Stop() bool {
	if d.Link {
		return d.End != ""
	}
	return d.Signed && d.Status == http.StatusGone
}

// Deliver posts one body to the events URL as the delivery with the given id, with the
// run's run configuration digest when it holds one, and returns what the server
// answered. A transport failure or no answer within Timeout is an error.
func (c *Client) Deliver(ctx context.Context, eventsURL, deliveryID string, body []byte, runDigest string) (Delivery, error) {
	a, err := c.send(ctx, http.MethodPost, eventsURL, body, MaxRefusal, func(h http.Header) {
		h.Set("Content-Type", ContentType)
		h.Set(HeaderDelivery, deliveryID)
		if runDigest != "" {
			h.Set(HeaderRunConfiguration, runDigest)
		}
	})
	if err != nil {
		return Delivery{}, err
	}
	d := Delivery{Status: a.status, Signed: a.signed}
	if a.signed {
		d.Digests = Digests{Configuration: a.header.Get(HeaderConfiguration), RunConfiguration: a.header.Get(HeaderRunConfiguration)}
		if r := accesskey.ReadRefusal(a.status, a.body); r != nil {
			d.Code = r.Code
		}
		if d.Status >= 200 && d.Status < 300 {
			d.ServerEnd = ReadEnd(a.body)
		}
	}
	return d, nil
}
