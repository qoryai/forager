package gateway

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/gateway/internal/modelkey"
	"github.com/qoryai/forager/gateway/internal/run"
	"github.com/qoryai/forager/server"
)

// joinRequestSchema is link-join-request.schema.json, compiled once.
var joinRequestSchema = sync.OnceValues(func() (*jsonschema.Schema, error) { return contracts.Compile("link-join-request.schema.json") })

// joinsPath is the last part of a join's path: <runs path>/<run_id>/sessions.
const joinsPath = "/sessions"

// join is one join request of a run that the gateway answered 200 or 403, numbered in
// the order the requests arrived.
type join struct {
	// session is the join's number in the run, from 1; 0 for a build join.
	session int
	// build says the join is the run's build join ([server.LinkJoinRequest.Build]):
	// it has no session number, and is never among the run's joins.
	build bool
	// accepted says the gateway answered the join 200; a join answered 403 has no
	// dev.qory.session.started, only its dev.qory.session.exited.
	accepted bool
	// passes are the names of the variables the session passes a value for.
	passes []string
	// model is the model key the session starts with, the join answer's; empty when
	// the run holds none or the join asked for none. noKey says the join request's
	// model_key is false: the proxy sets no model key while the join is open.
	model string
	noKey bool
	// credential is the join request's model_provider_credential_name, empty for none.
	credential string
	// reason is the reason of the session's dev.qory.session.exited, empty for none.
	reason string
	// started and exited say the run's stream numbered the session's
	// dev.qory.session.started and dev.qory.session.exited; startedAt is the time of
	// the former.
	started, exited bool
	startedAt       time.Time
}

// open reports whether the join is open: answered 200, and its
// dev.qory.session.exited not numbered.
func (j *join) open() bool { return j.accepted && !j.exited }

// answered reports whether the gateway answered the join of session n 200.
func (lr *linkRun) answered(n int) bool {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	return n >= 1 && n <= len(lr.joins) && lr.joins[n-1].accepted
}

// replays reports whether req is the join request of j sent again, whose 200 or 403 its
// session may not have had: neither j's session.started nor its session.exited is
// numbered, and req has its passes, model_key and model_provider_credential_name. The
// session writes the session.exited of a join answered 403 once it has the 403.
func (j *join) replays(req *server.LinkJoinRequest) bool {
	return !j.started && !j.exited && j.build == req.Build && slices.Equal(j.passes, req.Passes) && j.noKey == !req.ModelKey && j.credential == req.ModelProviderCredentialName
}

// passing reports whether an open join of the run passes a value for the variable:
// the run's [run.Config.Passes], which a reload checks against the placeholders of the
// policy it puts in force.
func (lr *linkRun) passing(name string) bool {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	for _, j := range lr.joins {
		if j.open() && slices.Contains(j.passes, name) {
			return true
		}
	}
	return lr.buildOpen() && slices.Contains(lr.build.passes, name)
}

// buildOpen reports whether the run's build join is open: answered 200, and the
// dev.qory.run.step_exited of its step not accepted. Called with lr.mu held.
func (lr *linkRun) buildOpen() bool { return lr.build != nil && lr.build.open() }

// buildUsed reports whether the gateway answered a build join of the run 200. Called
// with lr.mu held.
func (lr *linkRun) buildUsed() bool { return lr.build != nil && lr.build.accepted }

// openJoin is the run's open join, nil for none; a build join is never one. Called
// with lr.mu held.
func (lr *linkRun) openJoin() *join {
	for _, j := range lr.joins {
		if j.open() {
			return j
		}
	}
	return nil
}

// joinRun is the run id of a join's path under runs, and whether the path is a join's:
// <runs>/<run_id>/sessions.
func joinRun(path, runs string) (string, bool) {
	rest, ok := strings.CutPrefix(path, runs+"/")
	if !ok {
		return "", false
	}
	id, ok := strings.CutSuffix(rest, joinsPath)
	return id, ok && id != "" && !strings.Contains(id, "/")
}

// isJoin reports whether path is a join's under runs.
func isJoin(path, runs string) bool {
	_, ok := joinRun(path, runs)
	return ok
}

// readJoinRequest reads a join request: one JSON object in UTF-8 with each member name
// once, which link-join-request.schema.json accepts.
func readJoinRequest(body []byte) (*server.LinkJoinRequest, bool) {
	var req server.LinkJoinRequest
	if !validate(joinRequestSchema, body) || jsonv2.Unmarshal(body, &req) != nil {
		return nil, false
	}
	return &req, true
}

// joinSession answers a join request of the run runID: 200 with the session's number,
// in the order the run's joins arrive; on the one address, for the run's last join sent
// again ([join.replays]), the same answer, which numbers nothing: 200 with the same
// number and model key, or the 403 of the passes' conflict; 403 placeholder_conflict,
// numbered too, for passes that contain a placeholder of a credential or a tool the
// gateway holds for the run, which leaves the run open; 410 for a run that ended at the
// gateway; and 400 invalid_request for a body the schema refuses,
// model_provider_credential_name beside a model_key of false among them, for a
// model_provider_credential_name of no model key of the run, for a join while another
// join of the run is open, and on the local link for a run id of no run here. On the
// one address the run id is the run key's, any other 400 run_key_invalid, and a run the
// gateway does not hold is reopened, or answered a 503 or a 410 ([Gateway.heldRun]).
func (g *Gateway) joinSession(s *side, w http.ResponseWriter, r *http.Request, runID string) {
	var lr *linkRun
	if s.remote {
		if p, _ := runKeyOf(r.Context()); runID != p.key.RunID {
			ref := runKeyInvalid()
			refuse(w, ref.Status, ref.Code, nil, ref.From, ref.Error())
			return
		}
		if lr = g.heldRun(w, r, runID); lr == nil {
			return
		}
	} else if lr = g.localRun(runID); lr == nil {
		invalid(w)
		return
	}
	// The run's first join request closes its stack proxy, whatever the answer: from
	// here on no session reaches it.
	lr.closeStack()
	if !mediaType(r, server.LinkContentType) {
		invalid(w)
		return
	}
	body, ok := readBody(r, server.MaxDocument)
	if !ok {
		invalid(w)
		return
	}
	req, ok := readJoinRequest(body)
	if !ok {
		invalid(w)
		return
	}
	// A reload waits for the join, and so does a batch: no batch is checked against the
	// joins while one is added, so a run.exited the link accepted finds no join it did
	// not check.
	lr.joining.Lock()
	defer lr.joining.Unlock()
	lr.batch.Lock()
	defer lr.batch.Unlock()
	if end, ended := lr.gone(); ended {
		gone(w, end)
		return
	}
	if lr.isSuspended() {
		// The gateway closes, and the run's stream is suspended: the session sends the
		// join again to the gateway that starts again.
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	lr.touch()
	// A join with no model key gets none; the schema has refused one that names one.
	var model string
	// grouped is true when model is a key of one of the run's key groups: that group's
	// key for the join is taken once the join is accepted.
	var grouped bool
	if req.ModelKey {
		if model, grouped, ok = lr.modelKey(req.ModelProviderCredentialName); !ok {
			invalid(w)
			return
		}
	}
	conflict := lr.r.Conflict(run.Passing(req.Passes))
	lr.mu.Lock()
	if lr.ended {
		// The run ended since the check above: [linkRun.end] sets ended under lr.mu.
		end := lr.how
		lr.mu.Unlock()
		gone(w, end)
		return
	}
	// The session sends a join again when it had no answer, for example from a gateway
	// that stopped while it wrote the answer: the same answer, and nothing more
	// numbered. A refused join whose passes no longer conflict, after a reload, is
	// numbered anew. A build join is sent again before any other join.
	if b := lr.build; req.Build && lr.remote && b != nil && len(lr.joins) == 0 && b.replays(req) && (b.accepted || conflict != nil) {
		lr.mu.Unlock()
		if !b.accepted {
			refuseOpen(w, conflict)
			return
		}
		lr.buildAnswer(s, w, r)
		return
	}
	if n := len(lr.joins); lr.remote && n > 0 && lr.joins[n-1].replays(req) && (lr.joins[n-1].accepted || conflict != nil) {
		last := *lr.joins[n-1]
		digest := lr.reloadDigest
		lr.mu.Unlock()
		if !last.accepted {
			refuseOpen(w, conflict)
			return
		}
		lr.joinAnswer(s, w, r, digest, last.session, last.model)
		return
	}
	if code, text := lr.buildRule(req); code != "" {
		lr.mu.Unlock()
		status := http.StatusConflict
		if code == server.CodeInvalidRequest {
			status = http.StatusBadRequest
		}
		refuse(w, status, code, nil, accesskey.FromGateway, text)
		return
	}
	if lr.openJoin() != nil || lr.buildOpen() {
		lr.mu.Unlock()
		refuse(w, http.StatusBadRequest, server.CodeInvalidRequest, nil, accesskey.FromGateway, joinWhileOpen)
		return
	}
	if req.Build {
		lr.joinBuild(s, w, r, req, conflict)
		return
	}
	if grouped {
		// After the replay and the join while another is open: neither moves the
		// group's active key. The key the join gets becomes active only once its record
		// is written and the run is still live. A refused join records the key a
		// request would get, [modelkey.Group.Active], which keeps in cooldown the key of
		// a format whose session keeps one key. A group no session used yet starts at the
		// key the join names, or at the key [modelkey.Group.JoinChoiceAt] picks when that
		// key is in cooldown or out.
		group := lr.keyGroupOf(model)
		used := lr.usedKeys(group)
		switch {
		case conflict == nil && used:
			model = group.JoinChoice()
		case conflict == nil:
			model = group.JoinChoiceAt(model)
		case used:
			model = group.Active()
		}
	}
	j := &join{session: len(lr.joins) + 1, accepted: conflict == nil, passes: slices.Clone(req.Passes), model: model, noKey: !req.ModelKey, credential: req.ModelProviderCredentialName}
	lr.mu.Unlock()
	if lr.remote {
		// The decision is in the record before its answer goes, for a gateway that
		// starts again. lr.joining keeps the joins in order meanwhile.
		if err := appendKept(lr.st.Dir(), joinsFile, j.kept()); err != nil {
			refuseOpen(w, fmt.Errorf("run %s: writing its join to its record: %w", lr.id, err))
			return
		}
	}
	lr.mu.Lock()
	if lr.ended {
		end := lr.how
		lr.mu.Unlock()
		gone(w, end)
		return
	}
	lr.joins = append(lr.joins, j)
	if grouped && conflict == nil {
		lr.keyGroupOf(model).SetActive(model)
	}
	digest := lr.reloadDigest
	reporter := lr.reporter
	lr.mu.Unlock()
	if conflict != nil {
		refuseOpen(w, conflict)
		return
	}
	switch held := lr.r.Held(); {
	case j.noKey && held != nil && held.DefaultCredential != "":
		// From the join's 200 until its session.exited the proxy sets no model key, the
		// default model provider credential neither. A run with no model key has none
		// to leave out.
		lr.px.SetNoModelKey()
	case model != "":
		// From the join's 200 until its session.exited the proxy sets the session's
		// model key in place of the default model provider credential.
		lr.px.SetModelKey(model)
	}
	// A new join starts with no stop, in every group: the proxy sets the active key
	// again. Resume clears every group: a stream of any earlier session can pass its
	// group after that session ends, and sessionKeys returns the default model provider
	// credential's group when no session is open.
	lr.keys.Resume()
	if reporter != nil {
		reporter.opened(j.session)
	}
	lr.joinAnswer(s, w, r, digest, j.session, model)
}

// usedKeys reports whether a session used the key group g: g is the default model
// provider credential's group, whose active key the proxy sets before the first session
// and between sessions, or a join the gateway accepted has a key of g. Called with
// lr.mu held.
func (lr *linkRun) usedKeys(g *modelkey.Group) bool {
	return g == lr.defaultKeys || slices.ContainsFunc(lr.joins, func(j *join) bool { return j.accepted && g.Has(j.model) })
}

// sessionKeys is the key group of the open session, the group of the key it joined
// with: nil when that key is in no group, the local model provider credential or no
// key, and the default model provider credential's group when no session is open. Nil
// when the run has no key group.
func (lr *linkRun) sessionKeys() *modelkey.Group {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	if j := lr.openJoin(); j != nil {
		return lr.keyGroupOf(j.model)
	}
	return lr.defaultKeys
}

// joinAnswer answers a join 200 with the session's number and its model key.
func (lr *linkRun) joinAnswer(s *side, w http.ResponseWriter, r *http.Request, digest string, session int, model string) {
	lr.g.answerHeaders(s, w, r, digest)
	w.Header().Set("Content-Type", server.LinkContentType)
	w.WriteHeader(http.StatusOK)
	b, _ := json.Marshal(server.LinkJoinAnswer{Version: 1, Session: session, ModelProviderCredentialName: model})
	w.Write(b)
}

// joinWhileOpen is the text of the 400 invalid_request of a join while another join of
// the run is open, from its 200 until the gateway numbers its dev.qory.session.exited.
const joinWhileOpen = "a join while another join of the run is open"

// modelKey is the model key a join's session starts with: name, when it is one of the
// model keys the gateway holds for the run, else the run's default model provider
// credential when name is empty; empty when the run has no model key. When that key is
// in one of the run's key groups, grouped is true: the caller takes that group's key
// for the join, [modelkey.Group.JoinChoice], once it accepts the join. ok is false for
// a name of no model key of the run's.
func (lr *linkRun) modelKey(name string) (key string, grouped, ok bool) {
	held := lr.r.Held()
	if held == nil {
		return "", false, name == ""
	}
	if name == "" {
		name = held.DefaultCredential
		if name == "" {
			return "", false, true
		}
	}
	if lr.keys.Has(name) {
		return name, true, true
	}
	for _, c := range held.Credentials() {
		if c.Format != "" && c.Name == name {
			return name, false, true
		}
	}
	return "", false, false
}
