package gateway

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway/internal/run"
	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
)

// A run that builds its image joins one build session first, the build join, and then
// switches its image once, to the image the build made ([Gateway.switchImage]). The
// build join has no session number. While the run holds a build-only credential and
// has not switched, it is in its build phase ([run.Run.BuildPhase]): the gateway takes
// the build join alone.

// The refusals of the build join and of the switch, the gateway's.
const (
	// codeJoinInBuildPhase is a join without build while the run is in its build phase.
	codeJoinInBuildPhase = "join_in_build_phase"
	// codeBuildJoinUsed is a build join of a run whose build join the gateway answered
	// 200 already.
	codeBuildJoinUsed = "build_join_used"
	// codeBuildJoinAfterSwitch is a build join of a run that switched its image.
	codeBuildJoinAfterSwitch = "build_join_after_switch"
	// codeSwitchNotReady is a switch of a run with no build join that exited.
	codeSwitchNotReady = "switch_not_ready"
	// codeSwitchAfterJoin is a switch of a run a session joined.
	codeSwitchAfterJoin = "switch_after_join"
)

// switchPath is the last part of a switch's path: <runs path>/<run_id>/image.
const switchPath = "/image"

// switchRequestSchema is link-switch-image-request.schema.json, compiled once.
var switchRequestSchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	return contracts.Compile("link-switch-image-request.schema.json")
})

// switchRun is the run id of a switch's path under runs, and whether the path is a
// switch's: <runs>/<run_id>/image.
func switchRun(path, runs string) (string, bool) {
	rest, ok := strings.CutPrefix(path, runs+"/")
	if !ok {
		return "", false
	}
	id, ok := strings.CutSuffix(rest, switchPath)
	return id, ok && id != "" && !strings.Contains(id, "/")
}

// isSwitch reports whether path is a switch's under runs.
func isSwitch(path, runs string) bool {
	_, ok := switchRun(path, runs)
	return ok
}

// buildRule is the code and the text of the refusal of the join request req by the
// rules of the build join, empty when they allow it: a build join after the switch, a
// second build join, a build join after a session joined, and a join without build in
// the build phase. Called with lr.mu held.
func (lr *linkRun) buildRule(req *server.LinkJoinRequest) (code, text string) {
	if !req.Build {
		if lr.r.BuildPhase() {
			return codeJoinInBuildPhase, "Join the build session first, then switch the image: the run builds its image, and the gateway takes no other join until the switch."
		}
		return "", ""
	}
	switch {
	case lr.r.Switched() != "":
		return codeBuildJoinAfterSwitch, "Start a new run to build again: the run switched its image, and takes no build join after the switch."
	case lr.buildUsed():
		return codeBuildJoinUsed, "Start a new run to build again: the run had its build join, and takes one."
	case len(lr.joins) > 0:
		return server.CodeInvalidRequest, "Send the build join before any other join: a session joined the run already."
	}
	return "", ""
}

// joinBuild accepts the build join req, or refuses it with conflict, a placeholder of
// the run's among its passes: the decision goes to the record's joins.jsonl on the one
// address before the answer, with no session number. From its 200 the build join is
// open, and the proxy sets no model key, since its model_key is false. The window is
// decided under lr.mu with the build join set, so a dev.qory.run.step_exited of its
// step the gateway accepted before, or accepts meanwhile, leaves it shut. Called with
// lr.mu held, which it lets go of.
func (lr *linkRun) joinBuild(s *side, w http.ResponseWriter, r *http.Request, req *server.LinkJoinRequest, conflict error) {
	j := &join{build: true, accepted: conflict == nil, passes: slices.Clone(req.Passes), noKey: true}
	lr.mu.Unlock()
	if lr.remote {
		if err := appendKept(lr.st.Dir(), joinsFile, j.kept()); err != nil {
			refuseOpen(w, fmt.Errorf("run %s: writing its build join to its record: %w", lr.id, err))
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
	lr.build = j
	if conflict != nil {
		lr.mu.Unlock()
		refuseOpen(w, conflict)
		return
	}
	// The session may have ended the build join's step before the gateway set it,
	// such as at its timeout: the build join is over from the start.
	if lr.buildStep > 0 && lr.buildDone == lr.buildStep {
		j.exited = true
	}
	if lr.buildOpen() {
		lr.setBuildJoin(true)
		if held := lr.r.Held(); held != nil && held.DefaultCredential != "" {
			lr.px.SetNoModelKey()
		}
	}
	lr.mu.Unlock()
	lr.keys.Resume()
	lr.buildAnswer(s, w, r)
}

// buildAnswer answers a build join 200: build, and no session number.
func (lr *linkRun) buildAnswer(s *side, w http.ResponseWriter, r *http.Request) {
	lr.mu.Lock()
	digest := lr.reloadDigest
	lr.mu.Unlock()
	lr.g.answerHeaders(s, w, r, digest)
	w.Header().Set("Content-Type", server.LinkContentType)
	w.WriteHeader(http.StatusOK)
	b, _ := json.Marshal(server.LinkJoinAnswer{Version: 1, Build: true})
	w.Write(b)
}

// buildStepOf reads a step event of the build join: for a dev.qory.run.step_started of
// kind build_join, its step number and started true; for a dev.qory.run.step_exited,
// its step number. 0 for any other event.
func buildStepOf(typ string, data map[string]any) (n int, started bool) {
	step, _ := data["step"].(float64)
	if step < 1 || step != float64(int(step)) {
		return 0, false
	}
	switch typ {
	case event.StepStarted:
		if data["kind"] == event.StepBuildJoin {
			return int(step), true
		}
	case event.StepExited:
		return int(step), false
	}
	return 0, false
}

// stepped records a step event of the run's stream on its build join: the step of a
// dev.qory.run.step_started of kind build_join, and the end of the open build join at
// the dev.qory.run.step_exited of that step, which buildDone keeps for a build join the
// gateway has not set yet. It reports whether the build join ended. Called with lr.mu
// held.
func (lr *linkRun) stepped(typ string, data map[string]any) bool {
	n, started := buildStepOf(typ, data)
	switch {
	case n == 0:
	case started:
		lr.buildStep = n
	case n == lr.buildStep:
		lr.buildDone = n
		if lr.buildOpen() {
			lr.build.exited = true
			return true
		}
	}
	return false
}

// buildEnded puts back what the build join's 200 took away: the proxy sets the default
// model provider credential again, of a key group the group's active key, and no
// longer sets the build-only credential. Called with lr.mu held.
func (lr *linkRun) buildEnded() {
	lr.setBuildJoin(false)
	lr.keys.Resume()
	if held := lr.r.Held(); held != nil && held.DefaultCredential != "" {
		lr.px.SetModelKey(held.DefaultCredential)
	}
}

// setBuildJoin puts the build-only credential among the proxy's uses as the build join
// starts, open, and takes it out as the build join ends, with the rest of the policy in
// force as it is ([run.Run.InForce]). Taking it out closes every terminated tunnel to
// its hosts, as a reload's change of a host's credentials does; putting it in closes
// them too, so a connection opened before the build join never carries it. The
// members of policy_applied list the credentials the run holds, which stay. When the
// hosts the proxy terminates change, as for a host the build-only credential alone
// claims, the gateway gives new members with the hosts it terminates now, as a
// reload's change does: the session's policy_applied of them comes before the
// run.egress the proxy decides from here on, and the tunnels it closed go first. A run
// with no build-only credential, or one that switched, changes nothing. Called with
// lr.mu held.
func (lr *linkRun) setBuildJoin(open bool) {
	lr.usesMu.Lock()
	if !lr.r.SetBuildJoin(open) {
		lr.usesMu.Unlock()
		return
	}
	before := lr.px.Terminated()
	hold := lr.st.Hold()
	in := lr.r.Policy().Policy.Egress
	refused := lr.px.SetPolicyOpening(in.Mode, in.AllowFirst, in.Allow, in.Deny, lr.r.GuardNames(), in.Paths, lr.r.Uses())
	changed := !slices.Equal(before, lr.px.Terminated())
	lr.usesMu.Unlock()
	data := make([]any, len(refused))
	for i, dec := range refused {
		data[i] = run.Egress(dec)
	}
	if !changed {
		// The record's members stand: the tunnels closed are numbered first, then
		// what the hold has, and nothing waits for a policy_applied.
		lr.st.Await(hold, nil, event.RunEgress, data...)
		lr.st.Release(hold)
		return
	}
	f := lr.compute()
	if err := lr.keep(f.given); err != nil {
		lr.g.report(fmt.Sprintf("run %s: writing its policy members to its record: %v", lr.id, err))
	}
	lr.publish(f)
	lr.st.Await(hold, appliedIs(lr.given[len(lr.given)-1]), event.RunEgress, data...)
}

// switchImage answers a switch_image request of the run runID: 200 with the run's image
// from now on, the request's reference under the runtime of the run's default image
// ([run.Run.SwitchImage]), and the run answer's credential_hosts from now on, without
// the build-only credential. The switch is taken once, after the run's build join exited
// and before any other join: 409 switch_not_ready with no build join that exited, 409
// switch_after_join after a join, 409 image_switched for another reference after the
// switch; the same reference again gets the same 200 and changes nothing. A reference
// not pinned by digest is 403 image_not_pinned, and one under none of the machine's
// allowed prefixes 403 image_not_allowed. On the one address the switch goes to the
// record's image-switch.json before anything changes; a write that fails is 500
// internal, and nothing changes. Then, as a reload puts a policy in force, the proxy
// leaves the build-only credential out, which closes every terminated tunnel to its
// hosts, and the members of policy_applied without it are given. A body the schema refuses,
// and a run without a wall, are 400 invalid_request; a run that ended is 410.
func (g *Gateway) switchImage(s *side, w http.ResponseWriter, r *http.Request, runID string) {
	lr := g.linkRunOf(s, w, r, runID)
	if lr == nil {
		return
	}
	if !mediaType(r, server.LinkContentType) {
		invalid(w)
		return
	}
	body, ok := readBody(r, server.MaxDocument)
	if !ok {
		invalid(w)
		return
	}
	var req server.LinkSwitchImageRequest
	if !validate(switchRequestSchema, body) || jsonv2.Unmarshal(body, &req) != nil || !lr.wall {
		invalid(w)
		return
	}
	// A join and a reload wait for the switch, and so does a batch, so the build join's
	// end and the joins stay as they were checked.
	lr.joining.Lock()
	defer lr.joining.Unlock()
	lr.batch.Lock()
	defer lr.batch.Unlock()
	if end, ended := lr.gone(); ended {
		gone(w, end)
		return
	}
	if lr.isSuspended() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	lr.touch()
	if lr.r.Switched() == "" {
		lr.mu.Lock()
		joined, built := len(lr.joins) > 0, lr.buildUsed() && lr.build.exited
		lr.mu.Unlock()
		switch {
		case joined:
			refuse(w, http.StatusConflict, codeSwitchAfterJoin, nil, accesskey.FromGateway,
				"Start a new run to switch the image: a session joined the run, and its image is fixed from then on.")
			return
		case !built:
			refuse(w, http.StatusConflict, codeSwitchNotReady, nil, accesskey.FromGateway,
				"Switch the image once the build join has exited: the run has no build join that exited.")
			return
		}
	}
	d, err := lr.r.SwitchImage(lr.ctx, req.Ref)
	if err != nil {
		refuseSwitch(w, err)
		return
	}
	if !d.Unchanged {
		if lr.remote {
			if err := writeSwitch(lr.st.Dir(), req.Ref); err != nil {
				d.Discard()
				refuseOpen(w, fmt.Errorf("run %s: writing its image switch to its record: %w", lr.id, err))
				return
			}
		}
		lr.putInForce(d)
	}
	lr.mu.Lock()
	digest := lr.reloadDigest
	lr.mu.Unlock()
	g.answerHeaders(s, w, r, digest)
	w.Header().Set("Content-Type", server.LinkContentType)
	w.WriteHeader(http.StatusOK)
	b, _ := json.Marshal(server.LinkSwitchImageAnswer{Version: 1, Image: *lr.image(), CredentialHosts: credentialHosts(lr.r.Held())})
	w.Write(b)
}

// refuseSwitch answers a switch that [run.Run.SwitchImage] refused: 409 for
// image_switched, 403 for image_not_pinned and image_not_allowed, and 500 internal for
// a failure without a code, such as a credential of the run's that no longer resolves.
func refuseSwitch(w http.ResponseWriter, err error) {
	var ref *accesskey.Refusal
	if !errors.As(err, &ref) {
		refuseOpen(w, err)
		return
	}
	status := http.StatusForbidden
	if ref.Code == run.CodeImageSwitched {
		status = http.StatusConflict
	}
	if ref.Code != run.CodeImageSwitched && ref.Code != run.CodeImageNotPinned && ref.Code != refusal.ImageNotAllowed {
		refuseOpen(w, err)
		return
	}
	answerRefusal(w, status, linkRefusal{Error: ref.Code, Names: accesskey.ShownNames(ref.Names), Message: message(err.Error()), From: accesskey.FromGateway})
}

// keptSwitch is image-switch.json: the reference the run switched its image to, and
// BuildOver, true: the run's build phase is over, so a reopen starts the run in that
// image, without its build-only credential, and refuses a build join.
type keptSwitch struct {
	Version   int    `json:"version"`
	Ref       string `json:"ref"`
	BuildOver bool   `json:"build_over"`
}

// The kept file of a switch, and where [writeSwitch] writes it before it renames it.
const (
	switchFile = "image-switch.json"
	switchTemp = switchFile + ".tmp"
)

// writeSwitch puts the switch to ref in dir's [switchFile] whole ([replaceKept]).
func writeSwitch(dir, ref string) error {
	b, err := json.Marshal(keptSwitch{Version: 1, Ref: ref, BuildOver: true})
	if err != nil {
		return err
	}
	return replaceKept(dir, switchFile, switchTemp, append(b, '\n'))
}

// readSwitch reads dir's [switchFile]: the reference the run switched its image to,
// empty with no file. A file that is no switch the gateway wrote is an error, which
// fails the reopen for good: a run that may have switched never reopens with its
// build-only credential.
func readSwitch(dir string) (string, error) {
	path := filepath.Join(dir, switchFile)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", accesskey.ShownError(err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 8<<10))
	if err != nil {
		return "", accesskey.ShownError(err)
	}
	var k keptSwitch
	if json.Unmarshal(b, &k) != nil || k.Version != 1 || !k.BuildOver || !policy.ImageReference(k.Ref) {
		return "", fmt.Errorf("start another run: %s is not an image switch that the gateway wrote", accesskey.ShownValue(path, false))
	}
	return k.Ref, nil
}
