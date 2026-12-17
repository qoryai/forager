package proxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/qoryai/forager/accesskey"
)

// UnprivilegedRule is the rule of a request that came on an unprivileged connection,
// one opened with link.UnprivilegedPreamble, and went to a tool's host: the proxy sends
// no such request to the tool, in either mode.
const UnprivilegedRule = "wall:unprivileged"

// StepReadRule is the rule of a request that came on an unprivileged connection to a
// host of a credential with [Credential.StepRead], with a method other than an exact
// GET or HEAD, or with a method-override header: the proxy sends no such request to the
// host, in either mode, so a header the step set itself, such as Authorization, never
// reaches the host on a write.
const StepReadRule = "wall:steps-read"

// stepReadMethods are the methods, written exactly so, on which the proxy sets a
// credential with [Credential.StepRead] for an unprivileged connection.
var stepReadMethods = []string{http.MethodGet, http.MethodHead}

// methodOverrides are the headers that some servers read in place of the request's
// method: an unprivileged connection's request to a host of a credential with
// [Credential.StepRead] that has any of them gets a 403.
var methodOverrides = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

// credentialMethod is the method the proxy picks a credential by for r: r's method, or
// "" when r has any of [methodOverrides], so that only a credential without methods
// matches it. A host can read such a header in place of the method.
func credentialMethod(r *http.Request) string {
	for _, name := range methodOverrides {
		if hasHeader(r.Header, name) {
			return ""
		}
	}
	return r.Method
}

// stepRead reports whether r of an unprivileged connection may get a credential with
// [Credential.StepRead]: its method is one of [stepReadMethods], and it has none of
// [methodOverrides], empty or not, case ignored and an underscore read as a dash.
func stepRead(r *http.Request) bool {
	if !slices.Contains(stepReadMethods, r.Method) {
		return false
	}
	for _, name := range methodOverrides {
		if hasHeader(r.Header, name) {
			return false
		}
	}
	return true
}

// pullOnly reports whether a request of an unprivileged connection with rawQuery may get
// a credential with [Credential.StepRead]. A registry's token request is a GET whose
// query asks for scopes, such as scope=repository:app:pull; a token that can push, or
// a refresh token (offline_token), must never reach a step. So a query with a scope
// parameter (a name that starts with "scope", case ignored, such as scope[]) passes
// only when each of its values is one or more scopes separated by spaces, each a pull
// of one repository; a query with offline_token never passes. Any other query passes.
func pullOnly(rawQuery string) bool {
	// httputil.ReverseProxy sends upstream only the pairs that url.ParseQuery reads,
	// so the pairs it cannot read never reach the host.
	q, _ := url.ParseQuery(rawQuery)
	for name, values := range q {
		name = strings.ToLower(name)
		if strings.HasPrefix(name, "offline_token") {
			return false
		}
		if !strings.HasPrefix(name, "scope") {
			continue
		}
		for _, v := range values {
			scopes := strings.Fields(v)
			if len(scopes) == 0 {
				return false
			}
			for _, s := range scopes {
				parts := strings.Split(s, ":")
				if len(parts) != 3 || parts[0] != "repository" || parts[1] == "" || parts[2] != "pull" {
					return false
				}
			}
		}
	}
	return true
}

// stepWrite reports whether r of an unprivileged connection is one the proxy refuses
// with [StepReadRule]: a credential of its host, of any path, has [Credential.StepRead],
// and [stepRead] reports false for r, for its method or a method-override header.
func stepWrite(creds []*Credential, r *http.Request) bool {
	return !stepRead(r) && slices.ContainsFunc(creds, func(c *Credential) bool { return c.StepRead })
}

// hasHeader reports whether h has a header named name, case ignored and an underscore
// read as a dash, as [dropHeader] matches one.
func hasHeader(h http.Header, name string) bool {
	want := strings.ReplaceAll(strings.ToLower(name), "_", "-")
	for k := range h {
		if strings.ReplaceAll(strings.ToLower(k), "_", "-") == want {
			return true
		}
	}
	return false
}

// unprivileged is a connection that opened with link.UnprivilegedPreamble: from a step
// container or a setup container started with Unprivileged. The proxy's server finds it
// by its type, [unprivilegedContext]. Its requests get only credentials with
// [Credential.StepRead], and those only on an exact GET or HEAD whose query [pullOnly]
// lets through.
type unprivileged struct{ net.Conn }

// unprivilegedKey marks the context of a request that came on an [unprivileged]
// connection.
type unprivilegedKey struct{}

// unprivilegedContext is the server's ConnContext: ctx marked for a connection that is
// [unprivileged], and ctx as it is for any other.
func unprivilegedContext(ctx context.Context, c net.Conn) context.Context {
	if _, ok := c.(*unprivileged); ok {
		return context.WithValue(ctx, unprivilegedKey{}, true)
	}
	return ctx
}

// isUnprivileged reports whether ctx is of a request that came on an unprivileged
// connection.
func isUnprivileged(ctx context.Context) bool {
	marked, _ := ctx.Value(unprivilegedKey{}).(bool)
	return marked
}

// ServeUnprivileged hands c to a proxy [New] made as [Proxy.ServeConn] does, as a
// connection that opened with link.UnprivilegedPreamble: the run's allow list and the
// record apply to its requests, the proxy sets no credential on them but one with
// [Credential.StepRead] on an exact GET or HEAD ([stepRead]) whose query asks for no
// scope but a repository's pull ([pullOnly]), returns 403 for any other
// method, and for a method-override header, to such a credential's hosts, sends none of
// them to a tool and returns 403 for each run API request.
func (p *Proxy) ServeUnprivileged(c net.Conn) { p.ServeConn(&unprivileged{Conn: c}) }

// refuseTool records d, a request on an unprivileged connection to a tool's host, as
// refused with [UnprivilegedRule], and writes the 403.
func (p *Proxy) refuseTool(w http.ResponseWriter, d Decision) {
	d.Allowed, d.PathRule, d.Outcome = false, UnprivilegedRule, Refused
	p.observe(d)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, "qory: run this from the session: steps and unprivileged setup containers reach no tool.\n"+
		"qory: %s %s%s denied by the gateway\n", accesskey.ShownValue(d.RequestMethod, false), d.Host, accesskey.ShownValue(d.Path, false))
}

// stepReadRefused is the first line of the 403 of [Proxy.refuseStepWrite].
const stepReadRefused = "qory: run this from the session: steps send only GET or HEAD here, with no method-override header."

// refuseStepWrite records d, a request on an unprivileged connection that [stepWrite]
// reports, as refused with [StepReadRule], and writes the 403.
func (p *Proxy) refuseStepWrite(w http.ResponseWriter, d Decision) {
	d.Allowed, d.PathRule, d.Outcome = false, StepReadRule, Refused
	p.observe(d)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, stepReadRefused+"\n"+
		"qory: %s %s%s denied by the gateway\n", accesskey.ShownValue(d.RequestMethod, false), d.Host, accesskey.ShownValue(d.Path, false))
}
