package proxy

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/gateway/internal/routine"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/policy"
)

// AmbiguousPath is the rule a denial names when a request's path could be read two
// ways: not a path entry, the proxy's own refusal, in either mode.
const AmbiguousPath = "wall:ambiguous-path"

// sentPath is the path of u as the proxy forwards it: the opaque text of a target such
// as https:..;/secret, which the transport sends as the request's path, or the escaped
// path. An opaque text never starts with a slash, so [policy.CleanPath] refuses it.
func sentPath(u *url.URL) string {
	if u.Opaque != "" {
		return u.Opaque
	}
	return u.EscapedPath()
}

// EchoMethod is the rule a denial names of a TRACE or a TRACK, which echo the
// request's headers back, to a host a credential is for: a refusal of the proxy's, in
// either mode, with a 405.
const EchoMethod = "wall:echo-method"

// Credential is one use of a credential the gateway holds for the session: the hosts it
// goes to, how it is set, and the paths of those hosts the run may request.
type Credential struct {
	// Name is the credential's name in the machine's configuration, for the record.
	Name  string
	Hosts []string
	// Scheme is bearer, basic or header; Username goes with basic, Header with header.
	Scheme, Username, Header string
	// Paths are the paths of the hosts the run may ask for; nil means every path.
	Paths []string
	// Methods are the HTTP methods the proxy sets the credential on, matched exactly;
	// nil means every method. A request with another method gets the credential no
	// more than a request to a path outside Paths does, and so does a request with a
	// method-override header ([credentialMethod]).
	Methods []string
	// Token returns the token as it is now; it changes when it is renewed. Rejected is
	// told when the host answered 401, which is a reason to ask for another.
	Token    func() string
	Rejected func()
	// Value, for a credential from the server, returns a copy of its opened value's
	// bytes, which the proxy clears once the header is set, in place of Token; Stored
	// says the credential is the server's.
	Value  func() []byte
	Stored bool
	// Placeholder, for a model key, is its placeholder's value: the proxy sets the key
	// only on a request that carries it where the key goes, the header and the scheme
	// the key is set with. Empty for every other credential, which the proxy sets on
	// every request to its hosts.
	Placeholder string
	// AccountHeader, for a model key whose auth has account_header, is the header the
	// proxy sets beside the key, to what Account reads from the key's value: the claim
	// at account_claim in its JWT payload. The proxy takes the header off every request
	// to the key's hosts, so the session's value of it never passes. Empty for none.
	AccountHeader string
	Account       func(value []byte) (string, error)
	// PushRefs are the refs a git push through the credential may create, update or
	// delete, such as refs/heads/qory/wi_01: a push to its hosts with a ref command for
	// any other ref gets a 403 from the branch guard, and so does every push when it is
	// empty.
	PushRefs []string
	// StepRead makes the proxy set the credential on a request of an unprivileged
	// connection too, but only on an exact GET or HEAD with no method-override header
	// ([stepRead]), and with no scope in its query but a repository's pull and no
	// offline_token ([pullOnly]); such a GET or HEAD with another query passes with no
	// credential. Every other request of such a connection to its hosts gets a 403
	// with [StepReadRule], but TRACE and TRACK, which get the 405 of [EchoMethod].
	// False: no request of an unprivileged connection gets the credential.
	StepRead bool
}

// Tool is a program of the machine's that serves hosts: the proxy hands every request
// to those hosts it lets through to the tool, on the Unix socket the tool listens on,
// and never dials the hosts themselves.
type Tool struct {
	// Name is the tool's name in the machine's configuration, for the record.
	Name  string
	Hosts []string
	// Socket is the path of the Unix socket the tool listens on.
	Socket string
	// transport reaches the socket.
	transport http.RoundTripper
}

// headerPrefix is the prefix of every header that is the proxy's to set, those of
// [link.RequestIDHeader] and [link.PathRuleHeader] among them. A request the session
// sends with a header of the prefix has it taken off first, so a tool reads these as
// the proxy's word.
const headerPrefix = "Qory-"

// Terminate makes the proxy end the session's TLS itself for the hosts the credentials
// are for, the hosts with path rules and the hosts the tools serve, answering as each
// with a certificate of the run's authority, so it can read a request's path, set a
// credential on it or hand it to a tool. Every other host stays a tunnel it does not
// read. The session calls it once, before anything connects. The tools are the
// run's for as long as it lasts: a policy set later changes the paths and the
// credentials, never the tools, nor the node's paths set with [Proxy.NodePaths].
func (p *Proxy) Terminate(ca *CA, creds []Credential, paths map[string][]string, tools []Tool) {
	for i := range tools {
		sock := tools[i].Socket
		tools[i].transport = &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
			DisableCompression: true,
			IdleConnTimeout:    idleTimeout,
		}
	}
	p.term.Store(&terminator{p: p, ca: ca, creds: creds, paths: paths, node: p.node, tools: tools})
}

// modelKey is the model key the proxy sets: the one named name, or none when none is
// true. none is apart from name, so no credential's name matches it.
type modelKey struct {
	name string
	none bool
}

// SetModelKey sets the model key, by its name, that the proxy sets from now on: of the
// credentials with a Placeholder, the model keys, it sets this one alone and none of
// the others, whose values it still replaces in every answer. The gateway sets the key
// of the session that runs, and the run's default model provider credential between
// sessions.
func (p *Proxy) SetModelKey(name string) { p.model.Store(&modelKey{name: name}) }

// SetNoModelKey makes the proxy set no model key from now on, until [Proxy.SetModelKey]:
// it still replaces every model key's value in every answer. The gateway calls it for
// a session that joined with no model key.
func (p *Proxy) SetNoModelKey() { p.model.Store(&modelKey{none: true}) }

// keyChoice is the model key the proxy sets on one request, read once per request so a
// switch of a group's active key while the request is decided changes nothing of it:
// the key [Proxy.SetModelKey] set, the run's key groups, and of the groups it reads,
// each one's active key and whether that key is usable.
type keyChoice struct {
	m     *modelKey
	k     *keySet
	picks map[*keyGroup]keyPick
}

// keyPick is a group's active key as [modelkey.Group.Pick] returned it.
type keyPick struct {
	active string
	ready  bool
}

// choice reads the model key the proxy sets on a request: the active key of the group
// of the key [Proxy.SetModelKey] set, or of every group before either it or
// [Proxy.SetNoModelKey] is called. A group no session runs on is not read, so its
// active key moves only when a request of a session on it reads it.
func (p *Proxy) choice() keyChoice {
	c := keyChoice{m: p.model.Load(), k: p.keys.Load(), picks: map[*keyGroup]keyPick{}}
	if c.k == nil {
		return c
	}
	for _, g := range *c.k {
		if c.m == nil || (!c.m.none && g.g.Has(c.m.name)) {
			var pk keyPick
			pk.active, pk.ready = g.g.Pick()
			c.picks[g] = pk
		}
	}
	return c
}

// ready reports whether the group g's active key is usable, as the choice read it: true
// for a group the choice did not read.
func (c keyChoice) ready(g *keyGroup) bool {
	pk, ok := c.picks[g]
	return !ok || pk.ready
}

// sets reports whether the proxy sets the model key of that name: the one
// [Proxy.SetModelKey] set, none after [Proxy.SetNoModelKey], or any before either is
// called. Of a key group, it sets the group's active key alone, when the key set is one
// of that group or none was set.
func (c keyChoice) sets(name string) bool {
	if g := c.k.of(name); g != nil {
		pk, ok := c.picks[g]
		return ok && pk.active == name
	}
	return c.m == nil || (!c.m.none && c.m.name == name)
}

// NodePaths sets the sides of path rules beside the policy's, each held apart: the
// node's policy's when it narrows a server's, and those of a ceiling the node's policy
// was put under. A request to a host a side lists must match an entry of it as well as
// of every other side that lists the host, the policy's included. They are fixed for
// the run; the caller sets them once, before [Proxy.Terminate].
func (p *Proxy) NodePaths(sides ...map[string][]string) { p.node = sides }

// Terminated reports the hosts, as configured, the proxy terminates TLS for: under the
// policy set last, when one was. A credential's "*." pattern that is for no host by
// [policy.CredentialFor], such as "*.local", is left out.
func (p *Proxy) Terminated() []string {
	t := p.term.Load()
	if t == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, c := range t.creds {
		for _, h := range c.Hosts {
			if !seen[h] && !privatePattern(h) {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	for _, tl := range t.tools {
		for _, h := range tl.Hosts {
			if !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	for _, side := range t.sides() {
		for h := range side {
			if !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	return out
}

// privatePattern reports whether entry is a "*." pattern that is for no host by
// [policy.CredentialFor]: the name one label below it, such as a.local for "*.local",
// has a form under [policy.Host] and is not for entry. The label a has no dot, so when
// that name is private, every name under the pattern ends as it does and is private.
func privatePattern(entry string) bool {
	suffix, ok := strings.CutPrefix(entry, "*.")
	if !ok {
		return false
	}
	name, ok := policy.Host("a." + suffix)
	return ok && !policy.CredentialFor([]string{entry}, name)
}

type terminator struct {
	p     *Proxy
	ca    *CA
	creds []Credential
	paths map[string][]string
	// node are the sides of path rules beside paths, which narrow them.
	node  []map[string][]string
	tools []Tool
}

// sides are the policy's path rules, then each side beside them.
func (t *terminator) sides() []map[string][]string {
	return append([]map[string][]string{t.paths}, t.node...)
}

// tool is the tool that serves the host, if one does.
func (t *terminator) tool(host string) *Tool {
	if t == nil {
		return nil
	}
	for i := range t.tools {
		if _, ok := policy.Match(t.tools[i].Hosts, host); ok {
			return &t.tools[i]
		}
	}
	return nil
}

// credentials are the credentials that are for the host, by [policy.CredentialFor], in
// their order; none when t is nil. Several are for one host when each has paths, when
// each is a model key, or when one is a build-only credential beside one other, which
// comes first ([credential.Held]'s check).
func (t *terminator) credentials(host string) []*Credential {
	if t == nil {
		return nil
	}
	var out []*Credential
	for i := range t.creds {
		if policy.CredentialFor(t.creds[i].Hosts, host) {
			out = append(out, &t.creds[i])
		}
	}
	return out
}

// credentialFor is the credential of the host the proxy sets on a request with the
// method, as [credentialMethod] reads it, for the clean path: of those whose methods
// list the method, or that have none, the first without paths, which covers every
// path, or whose paths match the path, of the model keys only the one keys sets. rule is the credential's path that
// matched, empty for one without paths. It is nil when no credential of the host
// matches.
func (t *terminator) credentialFor(host, method, clean string, keys keyChoice) (c *Credential, rule string) {
	for _, c := range t.credentials(host) {
		if c.Placeholder != "" && !keys.sets(c.Name) {
			// A model key of the run's that is not the one the running session starts
			// with.
			continue
		}
		if c.Methods != nil && !slices.Contains(c.Methods, method) {
			continue
		}
		if c.Paths == nil {
			return c, ""
		}
		if r, ok := policy.MatchPath(c.Paths, clean); ok {
			return c, r
		}
	}
	return nil, ""
}

// unusedModelKeys reports whether every credential for the host is a model key the
// proxy does not set, one that is not the running session's: the proxy sets none of
// them, and replaces each one's value in every answer from the host.
func (t *terminator) unusedModelKeys(host string, keys keyChoice) bool {
	creds := t.credentials(host)
	for _, c := range creds {
		if c.Placeholder == "" || keys.sets(c.Name) {
			return false
		}
	}
	return len(creds) > 0
}

// credentialNames are the names of the credentials that are for the host, in their
// order; none when none is.
func (t *terminator) credentialNames(host string) []string {
	var out []string
	for _, c := range t.credentials(host) {
		out = append(out, c.Name)
	}
	return out
}

// rules are the path rules for the host of each side that lists it: the policy's, then
// each beside it. Of each side, the entry [policy.HostPaths] picks holds the host. A
// request must match an entry of each.
func (t *terminator) rules(host string) [][]string {
	var out [][]string
	for _, side := range t.sides() {
		if _, rules, ok := policy.HostPaths(side, host); ok {
			out = append(out, rules)
		}
	}
	return out
}

// samePaths reports whether the host's path rules under t and under o are equal: the
// rules of each side that lists the host, and the paths and the methods of each
// credential for it, in their order.
func (t *terminator) samePaths(o *terminator, host string) bool {
	same := func(a, b []string) bool { return (a == nil) == (b == nil) && slices.Equal(a, b) }
	return slices.EqualFunc(t.pathRules(host), o.pathRules(host), slices.Equal[[]string]) &&
		slices.EqualFunc(t.credentials(host), o.credentials(host), func(a, b *Credential) bool {
			return same(a.Paths, b.Paths) && same(a.Methods, b.Methods)
		})
}

// pathRules are [terminator.rules], none when t is nil.
func (t *terminator) pathRules(host string) [][]string {
	if t == nil {
		return nil
	}
	return t.rules(host)
}

// ruled reports whether either side has path rules for the host.
func (t *terminator) ruled(host string) bool { return len(t.rules(host)) > 0 }

// covers reports whether the host is one the proxy terminates.
func (t *terminator) covers(host string) bool {
	if t == nil {
		return false
	}
	return t.ruled(host) || len(t.credentials(host)) > 0 || t.tool(host) != nil
}

// path decides the path of one request with the method under mode, and returns the
// credential the proxy sets on it, nil for none. A path that could be read two ways is
// denied in either mode; a path that misses the rules of a side that lists its host is
// denied under enforce, with no rule. A path every such side matches has the narrowest
// entry that matched as its rule. On a host with credentials, the credential whose
// methods and paths match is set ([terminator.credentialFor]); a request no
// credential's methods and paths match gets none, and passes under enforce only when
// the run policy's path rules list the host and every side that lists it matches the
// path, or when only unused model keys cover the host ([terminator.unusedModelKeys])
// and every side that lists it matches the path. A method outside a credential's
// methods is decided as a path outside its paths, and no refusal is added for the
// method. The credential is set only on a path its paths match, whatever the mode:
// observing is no reason to send a credential to a path nobody configured. The model
// key is the one the proxy sets now ([Proxy.choice]).
func (t *terminator) path(host, method, escaped string, mode policy.Mode) (clean, rule string, allowed bool, c *Credential) {
	return t.decide(host, method, escaped, mode, t.p.choice())
}

// decide is [terminator.path] with the model key of keys.
func (t *terminator) decide(host, method, escaped string, mode policy.Mode, keys keyChoice) (clean, rule string, allowed bool, c *Credential) {
	clean, ok := policy.CleanPath(escaped)
	if !ok {
		return escaped, AmbiguousPath, false, nil
	}
	allowed = true
	rules := t.rules(host)
	for _, side := range rules {
		r, ok := policy.MatchPath(side, clean)
		switch {
		case !ok:
			allowed = false
		case rule == "" || policy.CoversPath(rule, r):
			rule = r
		}
	}
	if !allowed {
		rule = ""
	}
	if len(t.credentials(host)) > 0 {
		var r string
		c, r = t.credentialFor(host, method, clean, keys)
		switch {
		case c == nil:
			// Only the run policy's path rules let a request pass with no credential;
			// each other side that lists the host has matched it above. A host only
			// unused model keys cover is a model provider's, an integration's, which a
			// policy cannot deny: it needs no path rule.
			if _, _, listed := policy.HostPaths(t.paths, host); !listed && !t.unusedModelKeys(host, keys) {
				allowed, rule = false, ""
			}
		case rule == "":
			rule = r
		}
	}
	if !allowed && mode == policy.Observe {
		allowed = true
	}
	return clean, rule, allowed, c
}

// serve ends the session's TLS on client as host and serves the requests inside it.
func (t *terminator) serve(ctx context.Context, client net.Conn, d Decision, authority string) {
	leaf, err := t.ca.leaf(d.Host)
	if err != nil {
		client.Close()
		return
	}
	// HTTP/1.1 only on this side: one request at a time is one decision at a time, and
	// every client that speaks to a proxy speaks it.
	conn := tls.Server(client, &tls.Config{Certificates: []tls.Certificate{*leaf}, NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
	creds := t.credentials(d.Host)
	// marked is a tunnel of an unprivileged connection: its requests reach no tool, and
	// get no credential but one with StepRead on an exact GET or HEAD that asks for no
	// scope but a pull.
	marked := isUnprivileged(ctx)
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			// The host asked of upstream is the one the connection was opened to and
			// decided on, whatever Host the request names: a credential is for that host,
			// and another name behind the same address is another site.
			r.Out.URL.Scheme = "https"
			r.Out.URL.Host = strings.TrimSuffix(authority, ":443")
			r.Out.Host = ""
			r.Out.Body = endAtEOF(r.Out.Body)
			// The request's trailer, which the server fills once the body is read: a
			// copy made before that would carry none. To a host that gets a credential
			// it sends none: the server merges every trailer it reads, declared or
			// not, and a trailer could carry a header the proxy sets, such as a model
			// key's account header, beside the proxy's value.
			r.Out.Trailer = r.In.Trailer
			if masked(r.In) != nil {
				r.Out.Trailer = nil
				// The value is replaced in the answer only where it can be read: in
				// an uncompressed body, whole, and on a connection that stays HTTP. A
				// range of the body could hold part of the value.
				r.Out.Header.Set("Accept-Encoding", "identity")
				for _, h := range []string{"Range", "If-Range", "Upgrade", "Connection"} {
					r.Out.Header.Del(h)
				}
			}
		},
		Transport:     t.p.upstream(),
		FlushInterval: -1,
		ErrorHandler:  t.failed,
		ModifyResponse: func(resp *http.Response) error {
			if d, ok := settle(resp.Request, resp, nil); ok {
				t.p.observe(d)
			}
			countSwitch(resp)
			// After the request's record, before the answer is changed or withheld.
			writeOf(resp.Request).answer(resp)
			name, ok := resp.Request.Context().Value(keyedKey{}).(string)
			rs := resendOf(resp.Request)
			if rs != nil {
				// A resend may have sent the request with another key: name is the key
				// of the response.
				name = rs.name
			}
			// For a 401 on the model API's path, [resend.reject] has requested the
			// key's value again; for a 401 on another path, this code requests it.
			if ok && (rs == nil || !rs.model) && resp.StatusCode == http.StatusUnauthorized {
				// The credential the proxy set on the request, of those of the host.
				if i := slices.IndexFunc(creds, func(c *Credential) bool { return c.Name == name }); i >= 0 && creds[i].Rejected != nil {
					creds[i].Rejected()
				}
			}
			if masked(resp.Request) == nil {
				return nil
			}
			// The request went upstream without its Upgrade: a connection that
			// switched could carry the value unread.
			if resp.StatusCode == http.StatusSwitchingProtocols {
				return errUnaskedSwitch
			}
			if coding := encoded(resp); coding != "" {
				clean, _ := policy.CleanPath(sentPath(resp.Request.URL))
				withheld(resp, coding, resp.Request.Method, d.Host, clean)
			}
			return nil
		},
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The token first, then the host's decision and the path's, under the policy in
		// force now: a reload since the connection opened changes the mode and the rule
		// of the requests in it, and a host the reload denies is refused here before the
		// reload closes the connection. The host's decision takes no token and no
		// connection, and is recorded only with the request.
		start := time.Now()
		rated := t.p.take(r.Context())
		now := t.p.decide(d.Method, d.Host, d.Port)
		req := d
		req.Method, req.RequestMethod, req.Mode, req.Rule, req.RequestID = "HTTPS", r.Method, now.Mode, now.Rule, newRequestID()
		if !now.Allowed {
			// A host the policy refuses reaches no tool and has no path decision.
			clean, ok := policy.CleanPath(sentPath(r.URL))
			if !ok {
				clean = sentPath(r.URL)
			}
			req.Path, req.Allowed, req.Outcome = clean, false, Refused
			if rated != nil {
				t.p.limited(w, req, RateLimit, rated)
				return
			}
			t.p.observe(req)
			deny(w, req)
			return
		}
		keys := t.p.choice()
		clean, rule, allowed, c := t.decide(d.Host, credentialMethod(r), sentPath(r.URL), now.Mode, keys)
		if marked && (c == nil || !c.StepRead || c.Placeholder != "" || !stepRead(r) || !pullOnly(r.URL.RawQuery)) {
			// No credential, so no header, no key group and no resend: the answer is
			// still masked below.
			c = nil
		}
		req.Path, req.PathRule, req.Allowed = clean, rule, allowed
		tl := t.tool(d.Host)
		if tl != nil {
			req.Tool = tl.Name
		}
		if rated != nil {
			t.p.limited(w, req, RateLimit, rated)
			return
		}
		if marked && tl != nil {
			t.p.refuseTool(w, req)
			return
		}
		if len(creds) > 0 && (strings.EqualFold(r.Method, "TRACE") || strings.EqualFold(r.Method, "TRACK")) {
			req.Allowed, req.PathRule, req.Outcome = false, EchoMethod, Refused
			t.p.observe(req)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusMethodNotAllowed)
			fmt.Fprintf(w, "qory: use a method other than TRACE or TRACK on this host.\n"+
				"qory: %s %s%s denied by the gateway: this host gets a credential from the gateway, and the answer to TRACE or TRACK contains the request's headers\n", r.Method, d.Host, accesskey.ShownValue(clean, false))
			return
		}
		if marked && stepWrite(creds, r) {
			t.p.refuseStepWrite(w, req)
			return
		}
		r.Header.Del(setBy)
		for _, h := range creds {
			if h.AccountHeader != "" {
				dropHeader(r.Header, h.AccountHeader)
			}
		}
		group := (*keyGroup)(nil)
		if c != nil && allowed && tl == nil && c.carries(r.Header) {
			group = t.p.group(c.Name)
		}
		if group != nil && (group.g.Passed() || !keys.ready(group)) {
			// The proxy passed a limit refusal or a 401 to the session, or no key of the
			// group is usable, which stops the session as a passed refusal does: until its
			// join ends, no request with the placeholder reaches the provider.
			group.g.Pass()
			t.p.limitPassed(w, req)
			return
		}
		// Every answer from a host that gets a credential has the value of each of the
		// host's credentials replaced with its placeholder, on a path that gets none as
		// well: the host may send back a value it received before. Each value is read
		// once, so the one set is the one replaced.
		keyed := false
		var mask *masker
		if allowed && len(creds) > 0 && tl == nil {
			for _, h := range creds {
				v := h.secret()
				if h == c && c.carries(r.Header) {
					name, value, ok := c.header(v)
					account, accountOK := c.account(v)
					if ok && accountOK {
						r.Header.Set(name, value)
						if c.AccountHeader != "" {
							// A Connection header from the session can list this header: the
							// hop-by-hop removal then drops the value set here, and the request
							// goes upstream without it. No value from the session goes in its
							// place: the dropHeader call before this one removed that value.
							r.Header.Set(c.AccountHeader, account)
						}
						r.Header.Set(setBy, c.Name)
						req.Credential, keyed = c.Name, true
					}
				}
				mask = h.maskInto(mask, v)
				clear(v)
			}
		}
		if !allowed {
			req.Outcome = Refused
			t.p.observe(req)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			if rule == AmbiguousPath {
				fmt.Fprintf(w, "qory: %s %s%s denied by the gateway: the path could be read two ways\n", accesskey.ShownValue(r.Method, false), d.Host, accesskey.ShownValue(clean, false))
				return
			}
			if body := t.p.pathless.Load(); body != nil {
				io.WriteString(w, (*body)(accesskey.ShownValue(r.Method, false), d.Host, accesskey.ShownValue(clean, false)))
				return
			}
			fmt.Fprintf(w, "qory: %s %s%s denied by policy (mode %s): no path rule of the run's covers it\n", accesskey.ShownValue(r.Method, false), d.Host, accesskey.ShownValue(clean, false), req.Mode)
			return
		}
		// The branch guard reads a push's ref commands before anything is sent, on every
		// host a credential is for, whether or not the credential is set on the request.
		if len(creds) > 0 {
			if err := guardPush(w, r, d.Host, clean, c); err != nil {
				t.p.refusePush(w, req, err)
				return
			}
		}
		req.Flow = newFlow(req.RequestID, start)
		if tl != nil {
			t.toTool(w, r, req, tl)
			return
		}
		// The request is recorded once its outcome is known: when the response's
		// headers arrive, or when the transport fails.
		ctx := context.WithValue(t.p.dialContext(r.Context(), req), pendingKey{}, &pending{d: req, mask: mask})
		// A git push is recorded as it starts, and as cut unless its answer ends it: a
		// transport failure has no answer.
		push := t.p.beginWrite(r, d.Host, req.RequestID)
		defer push.cut()
		ctx = withWrite(ctx, push)
		if keyed {
			// In the context, since the session's Connection header can take any header
			// off the request before it reaches the transport, the mark among them.
			ctx = context.WithValue(ctx, keyedKey{}, req.Credential)
			if group != nil {
				scan := r.Method == http.MethodPost && group.messages != "" && clean == group.messages
				ctx = t.p.withResend(ctx, r, group, c, creds, clean, scan)
			}
		}
		// What the session got is counted, outside the masking.
		t.p.serveFlow(req.Flow, w, r.WithContext(ctx), func(w http.ResponseWriter, r *http.Request) {
			if mask == nil {
				rp.ServeHTTP(w, r)
				return
			}
			serveMasked(rp, w, r, mask)
		})
	})
	ln := &once{conn: conn, done: make(chan struct{})}
	srv := &http.Server{Handler: routine.Handler(t.p.reportPanic, handler), ReadHeaderTimeout: t.p.srv.ReadHeaderTimeout, ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed || s == http.StateHijacked {
			ln.Close()
		}
	}}
	stop := context.AfterFunc(ctx, func() { srv.Close() })
	defer stop()
	srv.Serve(ln)
}

// pendingKey carries a request's decision, waiting for its outcome, in its context.
type pendingKey struct{}

// pending is a decision recorded once, whichever of the response and the error comes.
type pending struct {
	d    Decision
	once sync.Once
	// mask replaces the credential's value in the answer, when the host gets one.
	mask *masker
}

// masked is the masker of the request's answer, nil when its host gets no credential.
func masked(r *http.Request) *masker {
	if p, ok := r.Context().Value(pendingKey{}).(*pending); ok {
		return p.mask
	}
	return nil
}

// settle returns the request's decision with its outcome, and the status of resp when
// the host or the tool answered, once: the first call for a request gets it, later
// ones get false.
func settle(r *http.Request, resp *http.Response, err error) (Decision, bool) {
	p, ok := r.Context().Value(pendingKey{}).(*pending)
	if !ok {
		return Decision{}, false
	}
	var d Decision
	done := false
	p.once.Do(func() {
		d, done = p.d, true
		if err != nil {
			d = failed(d, err)
		} else {
			d.Outcome = Connected
		}
		if resp != nil {
			d.Status = resp.StatusCode
		}
	})
	return d, done
}

// setBy marks, on the way upstream only, a request the proxy set a credential on; the
// transport takes it off again.
const setBy = "X-Qory-Credential-Set"

// carries reports whether a request's headers carry the credential's placeholder as
// the credential sets its token, or the credential has none.
func (c *Credential) carries(h http.Header) bool {
	if c.Placeholder == "" {
		return true
	}
	name, value, ok := c.header([]byte(c.Placeholder))
	return ok && h.Get(name) == value
}

// secret is a copy of the credential's value as it is now, which the caller clears:
// a credential from the server's opened value, or the token. It is empty when there is
// none.
func (c *Credential) secret() []byte {
	if c.Value != nil {
		return c.Value()
	}
	return []byte(c.Token())
}

// header is the header that carries the value v, which stays the caller's to clear.
// Every buffer this builds is cleared before it returns.
// The header's value is a Go string, since http.Header holds strings: one copy per
// request that cannot be cleared, and the copies the transport makes as it writes the
// request, in its buffers. The request goes over HTTP/1.1 ([Proxy.upstream]), so no
// header compression's table keeps one.
func (c *Credential) header(v []byte) (string, string, bool) {
	if len(v) == 0 {
		return "", "", false
	}
	join := func(prefix string, b []byte) string {
		out := make([]byte, 0, len(prefix)+len(b))
		out = append(append(out, prefix...), b...)
		defer clear(out)
		return string(out)
	}
	switch c.Scheme {
	case "bearer":
		return "Authorization", join("Bearer ", v), true
	case "basic":
		pair := make([]byte, 0, len(c.Username)+1+len(v))
		pair = append(append(append(pair, c.Username...), ':'), v...)
		defer clear(pair)
		enc := make([]byte, base64.StdEncoding.EncodedLen(len(pair)))
		base64.StdEncoding.Encode(enc, pair)
		defer clear(enc)
		return "Authorization", join("Basic ", enc), true
	case "header":
		return c.Header, join("", v), true
	}
	return "", "", false
}

// account is the value of the credential's account header for its value v, which
// stays the caller's to clear, and whether the proxy may set v: true with "" for a
// credential with no account header, false when v has no account claim. A value the
// run loaded has one ([credential.AccountClaim]), so a false is a value that changed
// since, and the proxy sets neither.
func (c *Credential) account(v []byte) (string, bool) {
	if c.AccountHeader == "" {
		return "", true
	}
	if c.Account == nil || len(v) == 0 {
		return "", false
	}
	account, err := c.Account(v)
	return account, err == nil
}

// dropHeader takes every header named name off h, case ignored and an underscore read
// as a dash, which some servers read as the same name.
func dropHeader(h http.Header, name string) {
	want := strings.ReplaceAll(strings.ToLower(name), "_", "-")
	for k := range h {
		if strings.ReplaceAll(strings.ToLower(k), "_", "-") == want {
			delete(h, k)
		}
	}
}

// upstream is the transport to the real hosts of terminated connections: verified
// against this machine's roots, dialled through the proxy's guarded dialler. A request
// the proxy set a credential on goes over HTTP/1.1 alone: over HTTP/2 the connection's
// header table (HPACK) would keep a copy of the credential for as long as it is open.
func (p *Proxy) upstream() http.RoundTripper {
	p.upOnce.Do(func() {
		h1 := new(http.Protocols)
		h1.SetHTTP1(true)
		p.up = &unmark{
			rt:    &http.Transport{Proxy: nil, DialContext: p.dialHost, ForceAttemptHTTP2: true, DisableCompression: true, TLSClientConfig: p.upstreamTLS.Clone(), IdleConnTimeout: idleTimeout},
			keyed: &http.Transport{Proxy: nil, DialContext: p.dialHost, Protocols: h1, DisableCompression: true, TLSClientConfig: p.upstreamTLS.Clone(), IdleConnTimeout: idleTimeout},
		}
	})
	return p.up
}

// keyedKey marks the context of a request the proxy set a credential on, with the
// credential's name.
type keyedKey struct{}

// unmark takes the proxy's own mark off a request before it leaves, and sends a
// request whose context has [keyedKey] by keyed.
type unmark struct{ rt, keyed http.RoundTripper }

// CloseIdleConnections closes the idle connections of both transports.
func (u *unmark) CloseIdleConnections() {
	closeIdle(u.rt)
	closeIdle(u.keyed)
}

// RoundTrip sends the request on without the mark. A request with a key of the run's
// key group goes by its [resend], which sends it again with the next key after a
// limit refusal.
func (u *unmark) RoundTrip(r *http.Request) (*http.Response, error) {
	rt := u.rt
	if r.Context().Value(keyedKey{}) != nil {
		rt = u.keyed
	}
	out := r
	if r.Header.Get(setBy) != "" {
		out = r.Clone(r.Context())
		out.Header.Del(setBy)
		// The trailer is filled once the body is read; a clone's copy would stay empty.
		out.Trailer = r.Trailer
	}
	var resp *http.Response
	var err error
	if rs := resendOf(r); rs != nil {
		resp, err = rs.roundTrip(rt, out)
	} else {
		resp, err = rt.RoundTrip(out)
	}
	if resp != nil {
		resp.Request = r
	}
	return resp, err
}

// once is a listener of the one connection it was made with.
type once struct {
	conn net.Conn
	mu   sync.Mutex
	used bool
	done chan struct{}
	shut sync.Once
}

// Accept hands the connection on, then waits for Close.
func (l *once) Accept() (net.Conn, error) {
	l.mu.Lock()
	if !l.used {
		l.used = true
		l.mu.Unlock()
		return l.conn, nil
	}
	l.mu.Unlock()
	<-l.done
	return nil, net.ErrClosed
}

// Close ends Accept.
func (l *once) Close() error {
	l.shut.Do(func() { close(l.done) })
	return nil
}

// Addr is the connection's.
func (l *once) Addr() net.Addr { return l.conn.LocalAddr() }

// plainPath decides the path of a plain request with the method by the policy's rules,
// under mode, as [terminator.path] does. No credential is ever set on a connection
// that is not encrypted.
func (t *terminator) plainPath(host, method, escaped string, mode policy.Mode) (string, string, bool) {
	if t == nil {
		return "", "", true
	}
	if !t.covers(host) {
		return "", "", true
	}
	clean, rule, allowed, _ := t.path(host, method, escaped, mode)
	return clean, rule, allowed
}

// TrustUpstream sets the roots the proxy verifies a terminated host's own certificate
// against; nil means this machine's.
func (p *Proxy) TrustUpstream(roots *x509.CertPool) {
	p.upstreamTLS = &tls.Config{RootCAs: roots}
}

// failed records a request whose host or tool was not reached, and answers it. A
// request that failed after the dial ends cut.
func (t *terminator) failed(w http.ResponseWriter, r *http.Request, err error) {
	if d, ok := settle(r, nil, err); ok {
		if d.Outcome == Connected && d.Flow != nil {
			d.Flow.failed.Store(true)
		}
		t.p.observe(d)
		if !d.Allowed {
			deny(w, d)
			return
		}
	}
	http.Error(w, "upstream: "+accesskey.ShownError(err).Error(), http.StatusBadGateway)
}

// toTool hands a request the proxy let through to the tool that serves its host, with
// the proxy's own headers, and records it once the tool answered or could not be
// reached. The request goes as the session sent it otherwise, placeholders included:
// what it names beyond its path is the tool's to check.
func (t *terminator) toTool(w http.ResponseWriter, r *http.Request, d Decision, tl *Tool) {
	rule := d.PathRule
	if t.ruled(d.Host) && rule == "" {
		// Observed and let through: the host has rules and none covers the path.
		rule = link.NoPathRule
	}
	host := strings.TrimSuffix(d.Host, ".")
	rp := &httputil.ReverseProxy{
		// Rewrite runs after the hop-by-hop headers are gone, those the session names
		// in Connection among them, so what is set here reaches the tool.
		Rewrite: func(pr *httputil.ProxyRequest) {
			// The host is the one the connection was decided on, whatever Host the
			// request names; the tool reads it to know which of its hosts was asked.
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = host
			pr.Out.Host = host
			scrub(pr.Out.Header)
			pr.Out.Header.Set(link.RequestIDHeader, d.RequestID)
			if rule != "" {
				pr.Out.Header.Set(link.PathRuleHeader, rule)
			}
			// The trailer is announced before the body and filled after it: the tool
			// gets one of its own, without the proxy's prefix, filled once the body is
			// read.
			pr.Out.Trailer = nil
			if in := pr.In.Trailer; in != nil && pr.Out.Body != nil {
				out := http.Header{}
				for name := range in {
					if !proxys(name) {
						out[name] = nil
					}
				}
				pr.Out.Trailer = out
				pr.Out.Body = &trailing{ReadCloser: pr.Out.Body, in: in, out: out}
			}
			pr.Out.Body = endAtEOF(pr.Out.Body)
		},
		Transport:     tl.transport,
		FlushInterval: -1,
		ErrorHandler:  t.failed,
		ModifyResponse: func(resp *http.Response) error {
			if d, ok := settle(resp.Request, resp, nil); ok {
				t.p.observe(d)
			}
			countSwitch(resp)
			return nil
		},
	}
	ctx := context.WithValue(r.Context(), pendingKey{}, &pending{d: d})
	t.p.serveFlow(d.Flow, w, r.WithContext(ctx), rp.ServeHTTP)
}

// proxys reports whether a header's name is one of the proxy's to set: its prefix in
// any case, with an underscore for a dash, which some servers read as the same name.
func proxys(name string) bool {
	return strings.HasPrefix(strings.ReplaceAll(strings.ToLower(name), "_", "-"), strings.ToLower(headerPrefix))
}

// scrub takes every header of the proxy's prefix off.
func scrub(h http.Header) {
	for name := range h {
		if proxys(name) {
			delete(h, name)
		}
	}
}

// trailing is a request body that copies the session's trailer to the tool's at its
// end, without the proxy's prefix: the server fills the one before the body ends, and
// the transport writes the other after.
type trailing struct {
	io.ReadCloser
	in, out http.Header
}

// Read reads the body, and copies the trailer at its end.
func (t *trailing) Read(b []byte) (int, error) {
	n, err := t.ReadCloser.Read(b)
	if err == io.EOF {
		for name, values := range t.in {
			if !proxys(name) {
				t.out[name] = values
			}
		}
	}
	return n, err
}

// endedBody is a request body that returns io.EOF again once it has returned it, and
// never reads the session's body after that. The transport reads a body with a length
// once more past its end, and a server closes the session's body as the answer's
// header goes out, so that read could fail with [http.ErrBodyReadAfterClose]: the
// transport counts it as a failed write, closes the connection to the host and cuts
// the answer.
type endedBody struct {
	io.ReadCloser
	ended bool
}

// Read reads the body until its end, and returns io.EOF after it.
func (b *endedBody) Read(p []byte) (int, error) {
	if b.ended {
		return 0, io.EOF
	}
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.ended = true
	}
	return n, err
}

// endAtEOF is body as an [endedBody]: nil and [http.NoBody] stay as they are, since the
// transport sends a request with either as one with no body.
func endAtEOF(body io.ReadCloser) io.ReadCloser {
	if body == nil || body == http.NoBody {
		return body
	}
	return &endedBody{ReadCloser: body}
}

// newRequestID is a request's id: 16 random bytes, hex.
func newRequestID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
