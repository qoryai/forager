package gateway

import (
	"bufio"
	"context"
	"errors"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/runkey"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/sink"
)

// Paths of the link on the one address, each under [link.RemotePathPrefix], as the
// discovery there lists them.
const (
	remoteRunPath    = "/qory-link/run-configuration"
	remoteEventsPath = "/qory-link/events"
)

// The codes of the attach's refusals the gateway decides itself, before it asks: a run
// key that does not verify, or names another run than the request; one of another
// gateway; one past its attach window and the skew of server.Window that never
// attached here; and a run the gateway already holds.
const (
	codeRunKeyInvalid = "run_key_invalid"
	codeWrongGateway  = "wrong_gateway"
	codeRunKeyExpired = "run_key_expired"
	codeRunAttached   = "run_attached"
)

// runKeyKey is the key of a request's [presented] run key in its context.
type runKeyKey struct{}

// presented is the run key a request on the one address carried: as it came, and what
// it verified to.
type presented struct {
	raw string
	key runkey.Key
}

// runKeyOf is the run key a request on the one address carried, verified.
func runKeyOf(ctx context.Context) (presented, bool) {
	p, ok := ctx.Value(runKeyKey{}).(presented)
	return p, ok
}

// config is the server's configuration document as the gateway holds it now, and its
// digest: discovery's, replaced when an answer says another is in force.
func (g *Gateway) config() (*server.Configuration, string) {
	g.confMu.Lock()
	defer g.confMu.Unlock()
	return g.conf, g.confDigest
}

// setConfig replaces the configuration document the gateway holds by one read again
// since an answer carried another digest.
func (g *Gateway) setConfig(conf *server.Configuration, digest string) {
	g.confMu.Lock()
	defer g.confMu.Unlock()
	g.conf, g.confDigest = conf, digest
}

// now is the clock the one address judges an attach window by.
func (g *Gateway) now() time.Time {
	if g.cfg.now != nil {
		return g.cfg.now()
	}
	return time.Now()
}

// runKeyInvalid is the gateway's refusal of a request whose bearer value is no run key
// that verifies under the server's pin, or that names another run than the request.
func runKeyInvalid() *accesskey.Refusal {
	return &accesskey.Refusal{Code: codeRunKeyInvalid, Status: http.StatusBadRequest, Text: gatewayText(codeRunKeyInvalid), From: accesskey.FromGateway}
}

// attachRefused is the gateway's own refusal of the attach of runID with the code and
// status, decided before it asks the server: its text is the line the server's
// refusal of the attach would give, attach <run.url>/<run_id>: <code> (status <status>).
func (g *Gateway) attachRefused(code string, status int, runID string) *accesskey.Refusal {
	conf, _ := g.config()
	return &accesskey.Refusal{Code: code, Status: status, Detail: "attach " + accesskey.ShownValue(conf.Run.URL+"/"+runID, false), From: accesskey.FromGateway}
}

// admitRunKey decides the bearer value of a request on the one address, in order: no
// value, or one that is no run key that verifies under the server's pin, or whose
// instance id [accesskey.CheckInstanceID] refuses, is run_key_invalid, 400; then, in
// the server's order of the attach, a run key past its attach_by plus the skew of
// [server.Window], 300 s, by the gateway's clock, of a run the gateway holds nothing
// of, never attached here, is run_key_expired, 409; one that
// names another gateway than the one discovery lists of the access key is
// wrong_gateway, 409. A run key past its attach_by within the skew goes on as one
// before it, and the server decides its attach. The run's workspace is the run key's:
// the gateway checks it against no list, and the server decides at the attach whether
// the gateway may serve it. ok says the request carried one bearer value in its
// syntax.
func (g *Gateway) admitRunKey(value string, ok bool) (runkey.Key, *accesskey.Refusal) {
	if !ok {
		return runkey.Key{}, runKeyInvalid()
	}
	k, err := runkey.Verify(value, g.cfg.Server.ApiaryPublicKey)
	if err != nil {
		return runkey.Key{}, runKeyInvalid()
	}
	// The instance id goes into run.registered as it is, so one that contains qak_, qrk_,
	// qecr_, qecn_, qecp_, qecg_, qeci_, qecd_ or qecm_ in any case is refused, as a
	// registration's is ([accesskey.CheckInstanceID]).
	if accesskey.CheckInstanceID(k.InstanceID) != nil {
		return runkey.Key{}, runKeyInvalid()
	}
	conf, _ := g.config()
	switch {
	case g.now().After(k.AttachBy.Add(server.Window)) && !g.knows(k.RunID):
		return k, g.attachRefused(codeRunKeyExpired, http.StatusConflict, k.RunID)
	case k.Gateway != conf.NodeID:
		return k, g.attachRefused(codeWrongGateway, http.StatusConflict, k.RunID)
	}
	return k, nil
}

// knows reports whether the gateway holds anything of the run: a run open or opening,
// one it let go of and still keeps, or its record.
func (g *Gateway) knows(runID string) bool {
	g.mu.Lock()
	held := g.runs[runID] != nil || g.used[runID]
	g.mu.Unlock()
	if held {
		return true
	}
	if _, ok := g.spentOf(runID); ok {
		return true
	}
	return g.recorded(runID)
}

// recorded reports whether the run has a record here: its events.jsonl.
func (g *Gateway) recorded(runID string) bool {
	_, err := os.Stat(filepath.Join(g.stream.Dir(runID), sink.EventsFile))
	return !errors.Is(err, os.ErrNotExist)
}

// heldRun is the run of a request r on the one address whose run key names runID, the
// run the gateway holds, or the run a gateway with Listen suspended at its stop, which
// the request reopens ([Gateway.reopenRun]) and waits for within its context; nil when
// there is none to go on with, its answer written: a 503 with no body from the start
// of Close, for a live run too, whose suspend starts then; the 410 of a run the
// gateway ended and let go of; a 503 with no body while the reopen goes on and when it
// failed in a way that may pass; and otherwise a 410 run_closed, a run that ended here
// before, whose reopen failed for good, or that never opened here.
func (g *Gateway) heldRun(w http.ResponseWriter, r *http.Request, runID string) *linkRun {
	held, refusal := g.heldNow(runID)
	switch {
	case refusal != nil:
		refusal(w)
		return nil
	case held != nil:
		return held
	default:
		// The run key verified: while the connection waits on the reopen, up to 120
		// seconds, it counts against the one address's bounds in all alone, not of its
		// source or its /48, and is closed for no newer one.
		releaseSource(r.Context())
		p, _ := runKeyOf(r.Context())
		lr, final := g.reopenRun(r.Context(), runID, p)
		switch {
		case g.openCtx.Err() != nil:
			// Close started while the request waited: the reopened run, if any, is
			// suspended now.
			w.WriteHeader(http.StatusServiceUnavailable)
			return nil
		case lr != nil && lr.remote:
			if admit, _ := r.Context().Value(admitKey{}).(func()); admit != nil {
				admit()
			}
			return lr
		case !final:
			w.WriteHeader(http.StatusServiceUnavailable)
			return nil
		}
	}
	gone(w, runEnd{code: accesskey.CodeRunClosed, from: accesskey.FromGateway})
	return nil
}

// heldNow is the run runID that the one address holds, or the refusal of a request of it
// that needs no reopen: a 503 with no body from the start of Close, the 410 of a run the
// gateway ended and let go of, and a 410 run_closed of a run that is neither held nor
// suspended here. Both are nil for a run that a request reopens ([Gateway.heldRun]).
func (g *Gateway) heldNow(runID string) (*linkRun, func(http.ResponseWriter)) {
	g.mu.Lock()
	lr, closing := g.runs[runID], g.closing
	g.mu.Unlock()
	switch {
	case closing:
		return nil, func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }
	case lr != nil && lr.remote:
		return lr, nil
	}
	if sp, ok := g.spentOf(runID); ok {
		return nil, func(w http.ResponseWriter) { gone(w, sp.end) }
	}
	if lr == nil && g.reopenable(runID) {
		return nil, nil
	}
	return nil, func(w http.ResponseWriter) {
		gone(w, runEnd{code: accesskey.CodeRunClosed, from: accesskey.FromGateway})
	}
}

// relayTo is the proxy of a run a bound connection's first line opens ([relayWords]).
type relayTo int

const (
	toRunProxy relayTo = iota
	// toUnprivileged is the run's proxy, for a connection from a step container or an
	// unprivileged setup container.
	toUnprivileged
	toStackProxy
	toPushProxy
)

// relayRun hands a bound connection that opened with the relay's preamble and a run
// key to the proxy of that run, live at the gateway, as the shared proxy does a local
// connection with a run's proxy secret, admit called once the run key verifies; with
// toUnprivileged, one that opened with [link.UnprivilegedPreamble] to the same proxy,
// with no credential and no run API ([proxy.Proxy.ServeUnprivileged]); with
// toStackProxy, one that opened with [link.StackPreamble] to that run's stack proxy,
// until the run's first join request; with toPushProxy, one that opened with
// [link.PushPreamble] to that run's push proxy. The run a gateway with Listen suspended at its stop is
// reopened first ([Gateway.reopenRun]), with c's deadline cleared, until the reopen
// ends or the gateway closes; meanwhile release keeps c counted in all alone, and
// admit is called once the run is live. A run key [Gateway.admitRunKey] refuses, one
// of no live run here, with toStackProxy one of a run whose stack proxy is closed, or
// with toPushProxy one of a run with no push proxy, closes the connection unanswered.
// It reports whether c was handed on.
func (g *Gateway) relayRun(c net.Conn, r *bufio.Reader, value string, admit, release func(), to relayTo) bool {
	k, ref := g.admitRunKey(value, b64token.MatchString(value))
	if ref != nil {
		return false
	}
	g.mu.Lock()
	lr, closing := g.runs[k.RunID], g.closing
	g.mu.Unlock()
	if closing {
		// The gateway closes: its runs are being suspended.
		return false
	}
	if _, spent := g.spentOf(k.RunID); lr == nil && !spent && g.reopenable(k.RunID) {
		// The run key verified: while the connection waits on the reopen, up to 120
		// seconds, it counts against the one address's bounds in all alone, not of its
		// source or its /48, and is closed for no newer one.
		release()
		c.SetDeadline(time.Time{})
		lr, _ = g.reopenRun(g.openCtx, k.RunID, presented{raw: value, key: k})
		if g.openCtx.Err() != nil {
			return false
		}
	}
	if lr == nil || !lr.remote || lr.px == nil {
		return false
	}
	// The run key verified, of a live run: the connection counts against the one
	// address's bounds no longer.
	admit()
	if _, ended := lr.gone(); ended {
		return false
	}
	px := lr.px
	switch to {
	case toStackProxy:
		px = lr.stackProxy()
	case toPushProxy:
		px = lr.pushProxy()
	}
	if px == nil {
		return false
	}
	c.SetDeadline(time.Time{})
	if to == toUnprivileged {
		px.ServeUnprivileged(&linkConn{Conn: c, r: r})
		return true
	}
	px.ServeConn(&linkConn{Conn: c, r: r})
	return true
}

// attach attaches a run of the one address at the server under the gateway's access
// key, its body built once, so every try sends the same bytes ([Gateway.tries]), and
// returns the run's run configuration with its digest, the record's first line,
// dev.qory.run.registered: the run key's workspace, node and instance, what the attach
// announced, and the labels and about the attach's answer gives back of the starter's
// registration; and those labels, nil when it gives none. When the answer's run
// configuration has credentials, the run configuration and its digest are a reload's
// instead, fetched with the same tries, so the credentials and the digest Forager
// computes come from the bytes of the document a reload answers. A run configuration Forager
// refuses is a [*server.DocumentError] with the first line, an attach the server
// accepted; any other failure has none.
func (g *Gateway) attach(ctx context.Context, conf *server.Configuration, runID string, how opening) (*server.RunConfiguration, string, map[string]any, map[string]string, error) {
	body, err := server.Attach{RunKey: how.runKey, IntervalSeconds: g.interval, Events: conf.Events.Types, ForagerVersion: g.cfg.Version}.Body()
	if err != nil {
		return nil, "", nil, nil, err
	}
	var ans *server.AttachAnswer
	var digest string
	err = g.tries(ctx, how.deadline, how.retry, func() (err error) {
		ans, digest, err = g.client.Attach(ctx, conf.Run.URL, runID, body)
		return err
	})
	var refused *server.DocumentError
	if err != nil && !errors.As(err, &refused) {
		return nil, "", nil, nil, err
	}
	if err == nil && ans != nil && len(ans.RunConfiguration.Credentials) > 0 {
		// The attach answer's body is the run configuration with labels and about, so
		// its bytes are not the document whose digest the values are sealed under: the
		// run takes its run configuration from a reload, whose bytes are, and reads the
		// credentials and computes the digest from them.
		var rc *server.RunConfiguration
		var reloaded string
		err = g.tries(ctx, how.deadline, how.retry, func() (err error) {
			rc, reloaded, err = g.client.RunConfiguration(ctx, conf.Run.URL, runID)
			return err
		})
		if err != nil && !errors.As(err, &refused) {
			return nil, "", nil, nil, err
		}
		ans.RunConfiguration, digest = rc, reloaded
	}
	k := how.key
	registered := map[string]any{"workspace": k.Workspace, "node_id": k.NodeID, "instance_id": k.InstanceID, "forager_version": g.cfg.Version,
		"events": slices.Clone(conf.Events.Types), "contract_version": server.Revision, "interval_seconds": g.interval}
	if g.cfg.QoryVersion != "" {
		registered["qory_version"] = g.cfg.QoryVersion
	}
	var rc *server.RunConfiguration
	var labels map[string]string
	if ans != nil {
		rc = ans.RunConfiguration
		// The record's run.registered goes to Qory Apiary: labels and about as
		// run.started sends them. The run is decided by the labels as the answer gives
		// them.
		if len(ans.Labels) > 0 {
			registered["labels"] = server.ShownLabels(ans.Labels)
			labels = maps.Clone(ans.Labels)
		}
		if about := server.ShownAbout(ans.About); !about.Empty() {
			registered["about"] = about
		}
	}
	return rc, digest, registered, labels, err
}
