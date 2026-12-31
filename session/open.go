package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/session/internal/variables"
	"github.com/qoryai/forager/session/runtimes"
	"github.com/qoryai/forager/sink"
	"github.com/qoryai/forager/wall"
)

// Run is a run open at its gateway: [Open] opens it, [Run.Join] runs each of its
// sessions, one after another, and [Run.Close] closes it. Between the open and the
// close the run's heartbeats go on, its reloads are recorded, and its record and its
// batches to the gateway are written. A Run is for one goroutine: its methods are not
// called at the same time.
type Run struct {
	open    OpenSpec
	local   *localGateway
	remote  *RemoteGateway
	id, dir string
	link    *server.Link
	disc    *server.LinkDiscovery
	answer  *server.LinkRunAnswer
	// members are the members of policy_applied the gateway decides, the run answer's
	// and then each reload's; under emitMu once the reloads start.
	members     map[string]any
	img         Image
	byReference bool
	relayImage  string
	authority   []byte
	// bundle is the path of the run's ca-bundle.pem, empty for a run with none, and
	// bundleVars the variables of OpenSpec.CAEnv set to it; caVars are
	// bundleVars without a wall, for the session's runtime, and nil behind one.
	bundle     string
	bundleVars []string
	caVars     []string
	// bundleErr is why a walled run with an authority has no bundle, which
	// [Run.HostProxy] returns; nil otherwise.
	bundleErr error
	hosts     hostProxies
	// pushes are the run's open push proxy forwarders ([Run.PushProxy]), apart from
	// hosts, since Setup closes them alone before the setup container starts.
	pushes     hostProxies
	engine     engineProxies
	reserved   []string
	listed     *registration
	wallOwn    []bindSource
	openBinds  []bindSource
	setupBinds []bindSource
	files      *sink.File
	posts      *sink.Server
	reload     *reloader
	stopBeat   func()
	// beat writes one dev.qory.run.heartbeat at once, until stopBeat runs.
	beat       func()
	unlock     func()
	startedAt  time.Time
	closedBy   ended
	closing    context.Context
	markClosed context.CancelCauseFunc
	emitMu     sync.Mutex
	emit       *event.Emitter
	sinks      sink.Multi
	// masker is the run's masker, OpenSpec.Masker or one the run made, madeMasker
	// true then; passwords is the masker of the forwarders' passwords alone.
	masker      *mask.Masker
	madeMasker  bool
	passwords   *mask.Masker
	joining     sync.Mutex
	numbered    int
	maybeJoined bool
	// accepted is the number of the run's last session whose join the gateway answered
	// 200, 0 before the first: the session [Run.RunAPI]'s client stamps on its requests.
	// It is read without the joining lock.
	accepted atomic.Int64
	// unflushed is true when the flush at the end of the last join, RunAfter or RunStep
	// returned before the gateway accepted the last events: behind a separate gateway the next
	// join is sent only once they are accepted, [Run.tryJoin].
	unflushed bool
	lastExit  int
	// lastReason is the reason of the dev.qory.session.exited of the run's last
	// session, empty for none: the close's model_key_limit, model_key_switch or
	// model_key_unauthorized follows only a last session with the same reason.
	lastReason string
	// stops is the stop in the gateway's answer to a batch, for the session whose
	// runtime runs.
	stops batchStop
	// walledIDs is each session id that a walled session of the run put in a
	// transcript's path, by the id in lower case, under idsMu: a transcript takes ids
	// on the goroutine that reads the run socket, while the join holds the joining lock.
	idsMu     sync.Mutex
	walledIDs map[string]claimedID
	// resumeTried is true once a session whose runtime has resume tried to resume the
	// runtime session of the run answer's resume: no later session tries again.
	resumeTried bool
	// joinAsked says a Join reached its join request: the gateway closed the run's
	// stack proxy then, and [Run.StackProxy] starts none from then on. It is read
	// without the joining lock too, by a StackProxy that finds the lock taken.
	joinAsked atomic.Bool
	// ending ends once Close began or closing ended: [Run.RunAPI] and its client's
	// dials read it without the joining lock, which a Join holds.
	ending     context.Context
	markEnding context.CancelFunc
	// checkMu orders [Run.SetRunAPICheck] against Setup, Join, SwitchImage and Close
	// without the joining lock, which a Join holds while its session runs. Each of
	// Setup, Join and Close but the build join sets checkShut under it as it begins;
	// SetRunAPICheck returns checkShut once it is set. check is the check
	// SetRunAPICheck set, nil before. forSwitch is true from the build join's 200 until
	// [Run.SwitchImage] started the wall in the switched image: a check set meanwhile
	// goes to the switched wall's forwarder alone. wallFwd changes under checkMu
	// ([Run.setWallFwd]).
	checkMu   sync.Mutex
	checkShut error
	check     *runAPICheck
	forSwitch bool
	// keptBy is the number of the session whose wall's removal failed, 0 for none:
	// its entry among the walled runs still going stays, and no session joins after it.
	// buildKept is the same for the build join, which has no number.
	keptBy    int
	buildKept bool
	// buildJoin is the step of the run's build join that the gateway answered 200, 0
	// before one; buildPlaces are the places that build join could write, its workspace
	// and its writable mounts, as they resolved. switched is the reference
	// [Run.SwitchImage] switched the run's image to, empty before the switch. buildMaybe
	// is true once a build join failed in a way that leaves unknown whether the gateway
	// took it: the run then takes no other call but Close. switchUnloaded is true
	// after a switch whose reload of the policy failed, until one loads it.
	buildJoin      int
	buildPlaces    []shown
	switched       string
	buildMaybe     bool
	switchUnloaded bool
	// wallFailed is true once removing a container of the run's wall failed, and stays
	// true: the close copies it to [Closed.WallKept]. Join, RemoveSetup and Close set it
	// under the joining lock; [Run.ContainerKept] reads it without that lock, which a
	// Join holds while its session runs.
	wallFailed atomic.Bool
	// unwrapless is true from the end of a walled session whose enclosure has no Unwrap
	// until closeWall closed the enclosure: the agent's container stays until then.
	// [Run.ContainerKept] reads it without the joining lock, as it reads wallFailed.
	unwrapless     atomic.Bool
	closed         bool
	sessionApplied map[string]any
	// steps is the number of the run's last step, host steps and Join's alike, and
	// hostStep the host step open, nil for none. lastEnd is the latest end of a step,
	// zero before one, and lastEndStep that step's number: [Run.StartStepAt] starts no
	// step and [Step.ExitAt] ends none before it. openedAt is the time of the run's
	// dev.qory.run.started: no step but the first starts before it.
	steps       int
	hostStep    *Step
	lastEnd     time.Time
	lastEndStep int
	openedAt    time.Time
	// imageStep is the number of the step that fetched the run's image by reference, 0
	// until one did.
	imageStep int
	// built is true once [Run.Built] wrote the run's dev.qory.run.built.
	built bool
	// enclosure is the run's wall, built as the run opens, nil for a run without one;
	// wallFwd is the run's forwarder behind it, where the wall's relay sends every
	// connection, and relayToken what the relay opens each of them with.
	enclosure  wall.Enclosure
	wallFwd    *forwarder
	relayToken string
	// relayPeer is true when the wall's relay writes the peer line, the address each
	// connection comes from: for a run with a route or a run API behind a wall that
	// reports the agent's address.
	relayPeer bool
	// windowed is true from [Run.openWindow] to the [Run.endWindow] that restarted the
	// relay: a step container or an unprivileged setup container ran since the last end.
	windowed bool
	// setupFirst and setupLast are the numbers of the first and the last step of
	// [Run.Setup], 0 until it wrote one, and setupFailed the number of the step of
	// [Run.Setup] or [Run.RemoveSetup] that failed, 0 for none: no session joins after it.
	setupFirst, setupLast, setupFailed int
	// setupUp is the run's setup container from the call of StartSetup until
	// [Run.RemoveSetup] removes it, nil otherwise; setupUnprivileged is true when the
	// setup started with SetupSpec.Unprivileged.
	setupUp           setupContainer
	setupUnprivileged bool
	// setupPlaces are the places that the setup container in setupUp binds, as its
	// plan lists them.
	setupPlaces []bindSource
	// appUp is the run's app container from the call of CreateApp until [Run.RemoveApp]
	// or [Run.StartApp] removes it, nil otherwise.
	appUp appContainer
	// further are the run's setups with a name, [SetupSpec.Name], kept after their
	// removal, and wrote the places that its joins, setups and steps bound writable,
	// apart from those setups' folders.
	further map[string]*furtherSetup
	wrote   []bindSource
	// stepping is the step that [Run.RunStep] or [Run.RunAfter] runs, nil for none, which
	// stepMu guards: Close reads it while the call holds the joining lock. stepKept is
	// true once the removal of a step container, or of RunAfter's, failed: it may still
	// run, and no session joins.
	stepMu   sync.Mutex
	stepping *runningStep
	stepKept bool
	// sessions is the run's session table, which its forwarders read.
	sessions *sessionTable
	// route is the run's route to OpenSpec.QoryRoute, nil for a run with none.
	route *qoryRoute
	// setupEnvReported is true once a [Run.SetupEnv] of a walled run reported its lines:
	// a later call reports none, as each would repeat them.
	setupEnvReported bool
}

// Open opens a run at its gateway and returns it once dev.qory.run.started and the
// open's dev.qory.run.policy_applied, with an empty variables, are written. It checks
// the spec, discovers the gateway's link, takes the run directory's lock, lists a walled
// run among the walled runs still going, sends the run request, writes the run's
// bundle for a run whose answer has an authority, when the machine has a CA bundle,
// prepares a walled run's wall and starts the run's forwarder for it, for the Docker
// wall its networks and its relay too, and starts the heartbeats and the reloads, which
// last until [Run.Close]. An error means the run did not open: the spec is refused, the
// gateway's link could not be reached, the gateway refused the run request, or the wall
// did not start. A refusal with a code is a [*Refusal]; a failure without one at the
// gateway is its text as the user is told it. The run's masker replaces the run's
// secrets in the error's text and in a refusal's, and errors.As gives a refusal's
// masked copy with its code.
func Open(ctx context.Context, spec OpenSpec) (*Run, error) {
	// The run's masker has the caller's values before the first line is written, and
	// every Report line and the error pass through it. A run with no masker from the
	// caller makes one with the default key shapes and MaskShapes, and overwrites its
	// copies at the close.
	shapes, err := mask.Merge(spec.MaskShapes)
	if err != nil {
		return nil, err
	}
	masker, made := spec.Masker, false
	switch {
	case masker != nil && len(spec.MaskShapes) > 0:
		return nil, errors.New("Leave OpenSpec.MaskShapes empty beside a Masker, or make the Masker with mask.NewWith.")
	case masker == nil:
		masker, made = mask.NewWith(shapes), true
	}
	spec.Masker = nil
	r, err := open(ctx, spec, masker, made)
	if err != nil {
		err = maskError(masker, err)
		if r != nil {
			r.clearMaskers()
		} else if made {
			masker.Clear()
		}
		return nil, err
	}
	return r, nil
}

// open is Open with the run's masker, made true when Open made it. On an error after
// the run is made it returns the run as well, closed, for Open to clear its maskers
// once the error is masked.
func open(ctx context.Context, spec OpenSpec, masker *mask.Masker, made bool) (*Run, error) {
	spec = openDefaults(spec)
	local, remote, err := gatewayOf(spec.Gateway)
	if err != nil {
		return nil, err
	}
	// Behind a separate gateway the run is the run key's, read before anything else, and
	// its TLS is checked before the run directory exists.
	var keyRunID string
	if remote != nil {
		key, err := remote.key()
		if err != nil {
			return nil, err
		}
		keyRunID = key.RunID
		if err := remote.checkTLS(); err != nil {
			return nil, err
		}
	}
	runID := spec.RunID
	switch {
	case runID == "" && keyRunID != "":
		runID = keyRunID
	case runID == "":
		runID = event.NewRunID()
	default:
		if err := CheckRunID(runID); err != nil {
			return nil, err
		}
		if keyRunID != "" && runID != keyRunID {
			return nil, fmt.Errorf("the run id %s is not the one QORY_RUN_KEY names, %s", runID, keyRunID)
		}
	}
	if err := CheckAbout(spec.About); err != nil {
		return nil, err
	}
	if err := CheckLabels(spec.Labels); err != nil {
		return nil, err
	}
	if err := checkMachine(spec); err != nil {
		return nil, err
	}
	// The checks of the machine's image table have no code, but for a start image that
	// names no definition: the open makes them before the run request, as before the
	// gateway resolves a selection.
	if spec.StartImage != "" && spec.Wall == nil {
		return nil, errors.New("Set Wall or leave StartImage empty: a start image needs a wall")
	}
	if spec.Wall != nil {
		if err := checkImages(spec); err != nil {
			return nil, err
		}
	}
	report := spec.Report
	spec.Report = func(line string) { report(masker.Replace(line)) }
	r := &Run{open: spec, local: local, remote: remote, id: runID, dir: filepath.Join(spec.RunsDir, runID), lastExit: -1, masker: masker, madeMasker: made, passwords: &mask.Masker{}}
	r.closing, r.markClosed = context.WithCancelCause(context.Background())
	r.ending, r.markEnding = context.WithCancel(r.closing)
	r.sessions = newSessionTable(r.closing, spec.Report)
	r.sessions.record = r.writeRouteEgress
	if spec.QoryRoute != nil {
		r.route = newQoryRoute(spec.QoryRoute, r.sessions, r.writeRouteEgress, spec.Report)
	}
	if err := r.start(ctx); err != nil {
		r.markClosed(nil)
		return r, err
	}
	return r, nil
}

// clearMaskers overwrites the copies of the run's secrets in the maskers the run made:
// a masker the caller passed stays the caller's to clear, once its writers are flushed.
func (r *Run) clearMaskers() {
	if r.madeMasker {
		r.masker.Clear()
	}
	r.passwords.Clear()
}

// minServerMask is the length under which the run's masker leaves a server's variable
// value out: a shorter value, such as a flag or a short name, would replace ordinary
// text.
const minServerMask = 8

// addServerValues adds to the run's masker each of values, the server's variables by
// name, of minServerMask characters or more, as variables: mask.Masker.HasSecret looks
// for a value only when its name has a word such as KEY, TOKEN, SECRET or PASSWORD (the
// list is in docs/go.md). It leaves out QORY_RUN_SYSTEM and QORY_RUN_REPOSITORIES by
// name: they are not secrets, and a step's name contains them, such as fetch
// github.com/example-org/app. Another variable with the same value still adds it. A value
// the masker refuses, past its mask.MaxSecrets different values, is not masked, and is
// a Report line with its variable's name: the run goes on, since the server's values
// are not the caller's to change. The names are taken in order, so the
// values over the count are the same on every run. Each value has at most
// mask.MaxSecretSize bytes already: the link refuses a run or reload answer with a
// variable's value of more than server.MaxVariableValue bytes, 4096.
func (r *Run) addServerValues(values map[string]string) {
	for _, name := range slices.Sorted(maps.Keys(values)) {
		v := values[name]
		if name == envRunSystem || name == envRunRepositories || utf8.RuneCountInString(v) < minServerMask {
			continue
		}
		b := []byte(v)
		if err := r.masker.AddVariable(name, b); err != nil {
			r.open.Report(fmt.Sprintf("the server's variable %s is not masked: the run's masker has %d values already", accesskey.ShownName(name, false), mask.MaxSecrets))
		}
		clear(b)
	}
}

// addSessionSecrets adds to the run's masker each of values, the server's session secrets
// by name, of minServerMask characters or more, every name included. A value that ends in
// line breaks is added without them too, when that leaves minServerMask characters or
// more: a program often prints a secret without the break it was saved with. Of a value of
// several lines, the lines that are secret without the others are masked too, see
// [mask.Masker.AddSecret]. A value the masker refuses, past its mask.MaxSecrets different
// values, is not masked, and is one Report line with its name, as in addServerValues. Each
// value has at most mask.MaxSecretSize bytes already: the link refuses a run answer with a
// session secret's value of more than sealed.MaxValueBytes bytes, the same 16384.
func (r *Run) addSessionSecrets(values map[string]string) {
	for _, name := range slices.Sorted(maps.Keys(values)) {
		v := values[name]
		if utf8.RuneCountInString(v) < minServerMask {
			continue
		}
		b := []byte(v)
		err := r.masker.AddSecret(b)
		if cut := bytes.TrimRight(b, "\r\n"); err == nil && len(cut) < len(b) && utf8.RuneCount(cut) >= minServerMask {
			err = r.masker.AddSecret(cut)
		}
		if err != nil {
			r.open.Report(fmt.Sprintf("the session secret %s is not masked: the run's masker has %d values already", accesskey.ShownName(name, false), mask.MaxSecrets))
		}
		clear(b)
	}
}

// addPassword adds a forwarder's password to the run's masker, replaced with
// mask.ProxyPassword, and to r.passwords, the masker of the forwarders' passwords
// alone, which [Run.Setup] refuses in its variables. The run's masker replaces the
// run's secrets in what the run writes and reports: the forwarders' passwords, the
// caller's values, the server's variable values that addServerValues adds and the
// session secrets that addSessionSecrets adds.
func (r *Run) addPassword(password string) {
	r.masker.AddProxy(proxyUser, password)
	r.passwords.AddProxy(proxyUser, password)
}

// start is the open of r once its spec is checked. On an error everything it made is
// undone: the heartbeats, the sinks, the lock, the registry entry and the link.
func (r *Run) start(ctx context.Context) (err error) {
	spec := r.open
	var undo []func()
	defer func() {
		if err != nil {
			for i := len(undo) - 1; i >= 0; i-- {
				undo[i]()
			}
		}
	}()
	// A walled run is listed among the walled runs still going from the open until its
	// close, with the wall's binds as far as it knows them and its run directory, so a
	// run that starts and ends before this one binds them is checked against them. Each
	// join adds its places.
	if spec.Wall != nil {
		if r.wallOwn, err = firstWallBinds(spec.Wall); err != nil {
			return err
		}
		runDir, err := runDirSource(spec, r.dir)
		if err != nil {
			return err
		}
		r.openBinds = append(slices.Clone(r.wallOwn), runDir)
		var engine *wall.Engine
		if e, ok := spec.Wall.(wall.Engined); ok {
			v := e.Engine(ctx)
			engine = &v
		}
		docker, _ := spec.Wall.(*wall.Docker)
		if r.listed, err = register(r.id, r.openBinds, engine, docker, false); err != nil {
			return err
		}
		undo = append(undo, r.listed.release)
	}
	// answered is the run-configuration digest of the link's last answer to a
	// discovery, a run request, a reload or a switch of the run's image.
	var answeredMu sync.Mutex
	var answered server.Digests
	digests := func(d server.Digests) {
		answeredMu.Lock()
		answered = d
		answeredMu.Unlock()
	}
	if r.remote != nil {
		// A separate gateway: TLS 1.3 to its one address.
		r.link, err = r.remote.link(spec.ForagerVersion, digests)
	} else {
		r.link, err = server.NewLocalLink(r.local.local, accesskey.UserAgent(spec.ForagerVersion), digests)
	}
	if err != nil {
		return err
	}
	undo = append(undo, func() { r.link.Close() })
	lastAnswered := func() string {
		answeredMu.Lock()
		defer answeredMu.Unlock()
		return answered.RunConfiguration
	}
	disc, err := r.discover(ctx)
	if err == nil && disc.Proxy == nil {
		err = errors.New("the link's discovery names no proxy")
	}
	// The local link's proxy is on loopback; a separate gateway's is its one address,
	// which the link's discovery checked.
	if err == nil && r.local != nil && !loopback(disc.Proxy.Address) {
		err = fmt.Errorf("the gateway's discovery names the proxy %s, which is no address on loopback: the local link's proxy is on this machine", accesskey.ShownValue(disc.Proxy.Address, true))
	}
	if err == nil && disc.Events.IntervalSeconds < 1 {
		err = errors.New("the link's discovery names no heartbeat interval")
	}
	if err != nil {
		return err
	}
	r.disc = disc
	// A run id that has a record is no run, as it always was: the run's stream, which
	// the gateway writes beside the session's record, is checked first.
	if _, err := os.Lstat(filepath.Join(r.dir, sink.EventsFile)); err == nil {
		return accesskey.ShownError(&fs.PathError{Op: "open", Path: filepath.Join(r.dir, sink.EventsFile), Err: syscall.EEXIST})
	}
	discovered := time.Now()
	interval := time.Duration(disc.Events.IntervalSeconds) * time.Second
	r.emit = event.NewEmitter(r.id, nil)
	if r.files, err = sink.NewFileAs(r.dir, sink.SessionFile); err != nil {
		return err
	}
	closeFiles := func() { r.files.Close(context.WithoutCancel(ctx)) }
	if r.remote != nil {
		// The mark of a session's record behind a separate gateway, which BehindGateway
		// reads.
		if err := markBehindGateway(r.dir); err != nil {
			closeFiles()
			return err
		}
	}
	if r.unlock, err = lock(r.dir); err != nil {
		closeFiles()
		return err
	}
	undo = append(undo, r.unlock)
	r.sinks = sink.Multi{r.files}
	// The heartbeats run from the link's discovery, every interval it announces, until
	// the run's final event, and end with the run being closed from outside.
	r.stopBeat, r.beat = heartbeat(r.closing, interval, discovered, r.write)
	// quit ends a run that does not open: the heartbeats stop, and the sinks are closed,
	// within closeWait.
	quit := func(err error) error {
		r.stopBeat()
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeWait)
		defer cancel()
		r.closeSinks(closeCtx)
		return err
	}
	// fail is quit with the record of why. A run the gateway closed before it opened
	// records dev.qory.run.refused with its code in the session's record alone. A
	// refusal of the session's, with a code it decides, is posted on the link too once
	// the run is open at the gateway, which ends it there.
	fail := func(err error) error {
		var ref *Refusal
		switch {
		case r.closing.Err() != nil:
			e := r.closedBy.get()
			r.own(event.RunRefused, map[string]any{"code": e.Code, "status": http.StatusGone})
			err = &Refusal{Code: e.Code, Status: http.StatusGone, From: e.From, Text: endedBeforeStart}
		case errors.As(err, &ref) && refusal.Decides(ref.Code):
			data := map[string]any{"code": ref.Code}
			if len(ref.Names) > 0 {
				data["names"] = eventNames(ref.Names)
			}
			r.write(event.RunRefused, data)
		}
		return quit(err)
	}
	req := server.LinkRunRequest{RunID: r.id, Wall: spec.Wall != nil}
	if r.remote == nil {
		// Behind a separate gateway the labels and what the run is about are the
		// starter's registration's.
		req.Labels, req.About = spec.Labels, server.ReportedAbout(spec.About)
	}
	if spec.Wall != nil {
		req.Images = linkImages(spec)
	}
	answer, err := r.link.OpenRun(ctx, disc.Run.URL, req)
	if err != nil {
		return refused(err, fail, quit, r.own, r.end)
	}
	r.answer = answer
	r.addServerValues(answer.Values())
	r.addSessionSecrets(answer.SessionValues())
	r.reload = newReloader(r.closing, r.link, disc.Run.URL, r.id, lastAnswered(), lastAnswered, spec.Report)
	// Behind a separate gateway the run directory keeps what the gateway accepted and
	// what it did not, delivered.log and undelivered/, so a resend knows what it still
	// owes; on one machine the gateway keeps the run's delivery state.
	spool := ""
	if r.remote != nil {
		spool = r.dir
	}
	r.posts = sink.New(sink.Config{
		To: r.link, Target: sink.Target{URL: disc.Events.URL, Types: disc.Events.Types}, Spool: spool,
		Report: spec.Report, OnDigests: r.reload.digests, OnEnded: r.end, OnStop: r.stops.see,
		Wait: sink.LinkBatchWait, Link: true,
	})
	r.posts.SetRunDigest(lastAnswered())
	r.emitMu.Lock()
	r.sinks = append(r.sinks, r.posts)
	r.emitMu.Unlock()
	fail2 := func(err error) error {
		r.reload.stop()
		return fail(err)
	}
	// What the gateway decided the run with, which the run applies and decides none of
	// again: the image, the authority and the members of policy_applied it decides; each
	// session applies the placeholders, the names it sets and the variables.
	// An answer without an image is a machine whose default names none: the wall is
	// asked for none, and refuses it as it always has.
	// An image the policy names by its reference starts with the answer's runtime and
	// Docker, which the longest entry of ImagesAllow or ImagePrefixes covering it
	// decides, and the relay starts from the machine's default whatever the run's
	// image is.
	if spec.Wall != nil && answer.Image != nil {
		r.img = Image{Name: answer.Image.Name, Ref: answer.Image.Ref, Runtime: answer.Image.Runtime, Docker: answer.Image.Docker}
		r.byReference, r.relayImage = answer.Image.Reference, answer.RelayImage
	}
	if r.members, err = appliedMembers(answer.Applied); err != nil {
		return fail2(err)
	}
	r.reserved = slices.Concat(answer.Reserved, reservedOf(spec.Gateway))
	if answer.CertificateAuthority != "" {
		r.authority = []byte(answer.CertificateAuthority)
	}
	// The run's host work, walled or not, and without a wall the run's tools, trust the
	// authority through a bundle in the run directory, the machine's authorities and the
	// run's certificate, which the variables of caEnv point at, as the wall's do inside.
	// A run without a wall does not open without the bundle; a walled run opens, and
	// its host proxy does not start.
	if r.authority != nil {
		r.bundleVars, err = writeBundle(r.dir, caEnv(spec), r.authority)
		switch {
		case err == nil:
			r.bundle = filepath.Join(r.dir, BundleFile)
			if spec.Wall == nil {
				r.caVars = r.bundleVars
			}
		case spec.Wall == nil:
			return fail2(err)
		case errors.Is(err, errNoMachineBundle):
			r.bundleErr = errNoHostBundle
		default:
			r.bundleErr = err
		}
	}
	// On one machine the proxy secret opens every connection to the gateway's proxy,
	// written by a forwarder, the stack proxy secret every
	// connection of the stack proxy's forwarder: one no preamble contains is no run. The
	// push proxy secret, present for a run with a push credential, passes the schema's
	// pattern, which is stricter than a preamble's. Behind a separate gateway the run key
	// opens them, and the answer has none.
	if r.remote == nil {
		if err := link.CheckSecret(answer.ProxySecret); err != nil {
			return fail2(fmt.Errorf("the gateway's proxy secret: %w", err))
		}
		if err := link.CheckSecret(answer.StackProxySecret); err != nil {
			return fail2(fmt.Errorf("Use a gateway that sends stack_proxy_secret on its local link: the run answer's stack_proxy_secret is missing or malformed: %w", err))
		}
	}
	// Behind a wall, the run's wall is built as the run opens: its networks, the run's
	// forwarder at the enclosure's ProxyAddr, and the relay towards that forwarder. Each
	// session then starts the agent's container alone, and the close removes the rest.
	if spec.Wall != nil {
		undo = append(undo, func() { r.closeWall(context.WithoutCancel(ctx)) })
		if err := r.openWall(ctx); err != nil {
			return fail2(err)
		}
	}
	// A run closed during its open does not open.
	if r.closing.Err() != nil {
		return fail2(errRunClosed)
	}
	r.startedAt = time.Now()
	// A value of the run's that contains qak_, qrk_, qecr_, qecn_, qecp_, qecg_, qeci_,
	// qecd_ or qecm_ in any case is sent as a phrase in its place: accesskey.ShownName's
	// for the host and the wall, and server.ShownLabels' and server.ShownAbout's for the
	// labels and about. A run with a run key has no host: each session's line of Report
	// has it.
	started := map[string]any{"opened_by": event.OpenedByRun, "forager_version": spec.ForagerVersion}
	if spec.QoryVersion != "" {
		started["qory_version"] = spec.QoryVersion
	}
	if r.remote == nil {
		started["host"] = accesskey.ShownName(hostname(), false)
	}
	if spec.Wall != nil {
		started["wall"] = accesskey.ShownName(spec.Wall.Name(), false)
	}
	// Open checked both: neither contains qak_, qrk_, qecr_, qecn_, qecp_, qecg_, qeci_,
	// qecd_ or qecm_, since neither contains _.
	if spec.Machine != "" {
		started["machine"] = spec.Machine
	}
	if spec.Setup != "" {
		started["setup"] = spec.Setup
	}
	// The labels are the run's as the gateway has them. Behind a separate gateway
	// neither they nor what the run is about are the session's: the starter's
	// registration has them.
	if len(answer.Labels) > 0 && r.remote == nil {
		started["labels"] = server.ShownLabels(answer.Labels)
	}
	if about := server.ReportedAbout(spec.About); about != nil && r.remote == nil {
		started["about"] = server.ShownAbout(about)
	}
	r.emitMu.Lock()
	opened := r.record(event.RunStarted, r.maskedStarted(started))
	r.emitMu.Unlock()
	r.openedAt, _ = time.Parse(time.RFC3339Nano, opened.Time)
	r.write(event.PolicyApplied, r.policyApplied(r.members))
	// A reload fetches what the gateway put in force and records it, at the sequence
	// where it takes effect; batches from then on contain its digest.
	r.reload.start(func(a *server.LinkReloadAnswer, held string) {
		// The reload's variable values that addServerValues adds are masked from here on,
		// whether or not its members are recorded.
		r.addServerValues(a.Values())
		members, err := appliedMembers(a.Applied)
		if err != nil {
			spec.Report("the reload failed: " + err.Error())
			return
		}
		r.emitMu.Lock()
		defer r.emitMu.Unlock()
		r.posts.SetRunDigest(held)
		// A join from here on records the reload's members, not the open's.
		r.members = members
		r.record(event.PolicyApplied, r.policyApplied(members))
	}, r.end)
	return nil
}

// maskedStarted is the data of dev.qory.run.started with the run's masker applied to
// every string in it but labels, about's members' keys and values included. labels stay
// as the gateway registered them, server.ShownLabels of the run answer's: the gateway
// refuses a batch whose run.started has other labels, and behind a separate gateway it
// has no run masker to compare a masked copy with. Data the masker changes nothing in
// is returned as it is; otherwise its copy is decoded from JSON, so about's details keep
// their members and their keys' order may change.
func (r *Run) maskedStarted(started map[string]any) map[string]any {
	rest := make(map[string]any, len(started))
	for k, v := range started {
		if k != "labels" {
			rest[k] = v
		}
	}
	b, err := json.Marshal(rest)
	if err != nil || r.masker.Replace(string(b)) == string(b) {
		return started
	}
	var decoded map[string]any
	if err := json.Unmarshal(b, &decoded); err != nil {
		return started
	}
	masked := maskedValue(texts{secrets: r.masker}, decoded).(map[string]any)
	if labels, ok := started["labels"]; ok {
		masked["labels"] = labels
	}
	return masked
}

// ID is the run's id.
func (r *Run) ID() string { return r.id }

// Dir is the run directory.
func (r *Run) Dir() string { return r.dir }

// System is the server's value of QORY_RUN_SYSTEM in the run answer's variables, the
// system the run's work is for; empty when the server sets none.
func (r *Run) System() string { return r.answer.Values()[envRunSystem] }

// Repositories is the server's value of QORY_RUN_REPOSITORIES in the run answer's
// variables, the repositories the run may fetch; empty when the server sets none.
func (r *Run) Repositories() string { return r.answer.Values()[envRunRepositories] }

// SessionSecrets are the names of the run answer's session secrets, sorted, never their
// values; nil when the run has none. They stay the same for the run's life: the run
// keeps the answer it opened with.
func (r *Run) SessionSecrets() []string {
	if r.answer == nil || len(r.answer.SessionSecrets) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(r.answer.SessionSecrets))
}

// Image is the image of the run answer, the one the agent's enclosure starts from, and
// after [Run.SwitchImage] the switched image; the zero Image in a run with no wall or
// when the run answer has no image.
func (r *Run) Image() Image { return r.img }

// AgentEnv is the environment a session of spec gets from the server's variables,
// Variables.Run, Variables.Machine, LaunchDefaults and SessionSpec.Env, as [Run.Join]
// resolves it for spec: NAME=value, sorted by name, in a new slice on every call. In a
// walled run, of the server's variables, Variables.Run and Variables.Machine, only a
// variable whose name starts with AGENT_, in exact case, reaches the agent, by the rest
// of its name, with the server's QORY_RUN_SYSTEM and QORY_RUN_REPOSITORIES. A build
// join's spec (SessionSpec.Build) gets none of the server's variables, Variables.Run,
// Variables.Machine or LaunchDefaults, as in Join, from AgentEnv and from SetupEnv.
// The deny lists, the endpoint rule and the run's placeholders apply as in Join. It
// leaves out the names Forager, the proxy, the wall and the bundle set, LaunchFixed, the
// placeholders and the access key's variables. The result matches what the agent gets
// from those sources, apart from a name the runtime preparation sets, which overrides
// the value in the agent: AgentEnv runs no runtime preparation, writes nothing and
// sends no request. It also leaves out a value of SessionSpec.Env whose name the
// built-in deny list, denied-variables.json, matches, such as PATH, which Join passes
// to the agent and [Run.Setup] refuses. For a run whose image is a reference, a path in
// the workspace in LaunchDefaults is written at /workspace, as Join writes it.
// AgentEnv masks no value: apart from that rewrite, it returns each value as the
// server, the caller or the machine passed it, and no value the gateway holds for a
// placeholder. The result has QORY_RUN_SYSTEM and QORY_RUN_REPOSITORIES when the
// server sets them, but for a build join's spec. The error is the one Join returns for
// spec before its join request, as it checks the places of a run whose image is a
// reference, or as it resolves the variables, the same [refusal.VariableReserved] or
// [refusal.PlaceholderConflict] among them, or that the run is closed or another call
// of the run is running. A build join's spec (SessionSpec.Build) gets the checks of a
// build join, and the places of sessions/build/. In a run that had its build join,
// every spec is an error until [Run.SwitchImage], as Join's is.
func (r *Run) AgentEnv(spec SessionSpec) ([]string, error) {
	return r.containerEnv(spec, variables.Agent, "AgentEnv", "the agent's environment")
}

// SetupEnv is the environment the setup container gets from the server's variables,
// Variables.Run, Variables.Machine, LaunchDefaults and SessionSpec.Env, for a session of
// spec: NAME=value, sorted by name, in a new slice on every call. A caller that runs the
// setup passes the result as [SetupSpec.Env]. It differs from [Run.AgentEnv] in a walled
// run: each value of the server's variables, Variables.Run and Variables.Machine whose
// name does not start with AGENT_ reaches the setup under its name, and a value of a
// name that starts with AGENT_, in exact case, by the rest of the name alone, when no
// value under that name is set. The server's QORY_RUN_SYSTEM and QORY_RUN_REPOSITORIES
// are in it when the server sets them, and Setup accepts both. For a variable of those
// three sources passed by a name without AGENT_ that denied-variables.json lists as a
// forge token or a model key, the first SetupEnv of the run that returns no error
// reports the fix through OpenSpec.Report, as Join does for the agent's values. The
// errors are AgentEnv's.
func (r *Run) SetupEnv(spec SessionSpec) ([]string, error) {
	return r.containerEnv(spec, variables.Setup, "SetupEnv", "the setup's environment")
}

// Inside returns how a path on this machine is written for the containers of a
// session of spec. In a run whose image is a reference, by its policy or after
// [Run.SwitchImage], the function writes each path in the bind that holds the
// workspace below /workspace, at whole components, as Join writes it. It leaves every
// other path as it is, also a path in the installed runtime's folder, which Join
// writes at /qory/runtime/<runtime>. In any other run it returns its argument. Spell
// each path as SessionSpec.Dir spells the workspace: the function matches text, so a
// path through a link, such as /private/var for /var, stays a path on this machine,
// as in Join. The function holds for the next Join with the same spec.
// qory passes inputs.json's qory.outbox and each qory.start_commits[].path through
// it when it writes a session's inputs, after the switch. The errors are the ones
// AgentEnv returns for spec before it resolves the variables: the run is closed,
// another call of the run is running, the build join's and the session's checks, and
// the checks of the places of a run whose image is a reference. Inside writes nothing
// and sends no request.
func (r *Run) Inside(spec SessionSpec) (func(string) string, error) {
	if !r.joining.TryLock() {
		return nil, errors.New("call Inside after the run's other call returns: another call of the run is running")
	}
	defer r.joining.Unlock()
	_, _, inside, err := r.checkPlaces(spec, "Inside", "the session's paths")
	if err != nil {
		return nil, err
	}
	return inside, nil
}

// checkPlaces makes the checks Join makes of spec before it resolves the variables,
// for [Run.Inside] and [Run.containerEnv], and returns the session's spec, its
// runtime, and how a path on this machine is written inside. call and what are as
// containerEnv's. The caller holds r.joining.
func (r *Run) checkPlaces(spec SessionSpec, call, what string) (runSpec, runtimes.Runtime, func(string) string, error) {
	if r.closed {
		return runSpec{}, nil, nil, fmt.Errorf("open a new run for %s: the run is closed", what)
	}
	if err := r.checkBuild(spec, call); err != nil {
		return runSpec{}, nil, nil, err
	}
	s, rt, err := r.checkSession(spec)
	if err != nil {
		return runSpec{}, nil, nil, err
	}
	if !r.byReference {
		return s, rt, func(p string) string { return p }, nil
	}
	// As in Join: a run whose policy names its image by its reference sees its
	// workspace at /workspace, and the harness's values are written as the enclosure
	// sees them. The places get the join's checks, for the session the next join
	// numbers, or for the build join's directory.
	sessionDir := filepath.Join(r.dir, SessionsDir, strconv.Itoa(r.numbered+1))
	if spec.Build {
		sessionDir = filepath.Join(r.dir, SessionsDir, BuildDir)
	}
	plan, err := checkMounts(s, r.dir, sessionDir)
	if err != nil {
		return runSpec{}, nil, nil, err
	}
	_, inside, err := plan.atWorkspace()
	if err != nil {
		return runSpec{}, nil, nil, err
	}
	return s, rt, inside, nil
}

// containerEnv is [Run.AgentEnv] for kind [variables.Agent] and [Run.SetupEnv] for
// [variables.Setup]; call and what are the call's name and what it returns, as its
// errors show them.
func (r *Run) containerEnv(spec SessionSpec, kind variables.Kind, call, what string) ([]string, error) {
	if !r.joining.TryLock() {
		return nil, fmt.Errorf("call %s after the run's other call returns: another call of the run is running", call)
	}
	defer r.joining.Unlock()
	s, rt, inside, err := r.checkPlaces(spec, call, what)
	if err != nil {
		return nil, err
	}
	// As in Join: without a wall the variables the machine's credentials are read from
	// are left out of what the session inherits. The session starts with
	// spec.ModelProviderCredentialName, or with the run's default model provider
	// credential when spec has none: the join answer's model_provider_credential_name
	// is one of the two, by link-join-answer.schema.json. A spec with no runtime starts
	// with no key.
	if s.Wall == nil {
		s.Env = withoutNames(s.Env, r.reserved)
	}
	s.LaunchFixed, s.LaunchDefaults = insideValues(s.LaunchFixed, inside), insideValues(s.LaunchDefaults, inside)
	model := s.ModelProviderCredentialName
	if model == "" {
		model = r.answer.DefaultModelProviderCredentialName
	}
	credentialHosts, placeholderNames, key, err := chosen(rt, s.Runtime == nil, r.answer.CredentialHosts, r.answer.Placeholders, model)
	if err != nil {
		return nil, err
	}
	prepared := runtimes.Launch{Command: s.Command, Args: s.Args}
	bundle := names(r.caVars)
	vars, _, err := resolve(s, kind, rt, r.answer.Values(), r.answer.SessionValues(), credentialHosts, prepared, placeholderNames, r.reserved, s.Docker, r.authority != nil, bundle, key)
	if err != nil {
		return nil, err
	}
	fixed := slices.Concat(foragerNames(s, prepared, bundle, key), names(vars.Fixed), placeholderNames)
	if w, ok := s.Wall.(wall.Setter); ok {
		fixed = append(fixed, w.Sets()...)
	}
	if s.Docker {
		fixed = append(fixed, wall.NestSets()...)
	}
	// What the session inherits goes under the resolved values, without the runtime's
	// other model-key variables, as environment writes the agent's. A name of the
	// built-in deny list is left out of it too, which Join leaves in: Setup refuses
	// such a name.
	deny, err := variables.List(nil)
	if err != nil {
		return nil, err
	}
	var inherited []string
	for _, kv := range withoutNames(s.Env, key.Others) {
		if name, _, _ := strings.Cut(kv, "="); !deny.Matches(name) {
			inherited = append(inherited, kv)
		}
	}
	env := withoutNames(environment(inherited, vars.Env), fixed)
	last := map[string]string{}
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		last[name] = value
	}
	out := make([]string, 0, len(last))
	for _, name := range slices.Sorted(maps.Keys(last)) {
		out = append(out, name+"="+last[name])
	}
	// The agent's container gets no value of these sources passed by a name without
	// AGENT_, so Join reports none of them: the setup's resolution reports the
	// credentials the deny list leaves out of them.
	if kind == variables.Setup && s.Wall != nil && !s.Build && !r.setupEnvReported {
		r.setupEnvReported = true
		var unprefixed []variables.Entry
		for _, e := range vars.Applied {
			e.Lost = slices.DeleteFunc(slices.Clone(e.Lost), func(l variables.Loss) bool {
				return l.Given != "" || (l.From != variables.FromApiary && l.From != variables.FromRun && l.From != variables.FromMachine)
			})
			unprefixed = append(unprefixed, e)
		}
		for _, line := range leftOutCredentials(unprefixed, nil, placeholderNames, key.modelVariables()) {
			r.open.Report(line)
		}
	}
	return out, nil
}

// The server's variables a [Run] gives its caller.
const (
	envRunSystem       = "QORY_RUN_SYSTEM"
	envRunRepositories = "QORY_RUN_REPOSITORIES"
)

// end is how the run is closed from outside, a 410 on the link or the gateway's 400 to
// a batch: the first end is kept, and r.closing ends.
func (r *Run) end(e server.RunEnd) {
	r.closedBy.set(e)
	r.markClosed(errRunClosed)
}

// record numbers and writes an event to every sink, and returns it; the caller holds
// r.emitMu, so the order in the sinks is the order of the sequence whichever goroutine
// emits: the socket, the heartbeat, a reload.
func (r *Run) record(typ string, data any) *event.Event {
	ev := r.emit.Make(typ, data)
	r.sinks.Write(ev)
	return ev
}

// write is record under r.emitMu.
func (r *Run) write(typ string, data any) {
	r.emitMu.Lock()
	defer r.emitMu.Unlock()
	r.record(typ, data)
}

// writeRouteEgress writes data, a decision of the route to link.QoryHost or the
// forwarder's refusal of a request to link.RunAPIHost, as a dev.qory.run.egress, with the mode of the policy in force. The run's masker replaces
// a secret of the run in the path, as in the runtime's events.
func (r *Run) writeRouteEgress(data map[string]any) {
	if p, ok := data["path"].(string); ok {
		data["path"] = r.masker.Replace(p)
	}
	r.emitMu.Lock()
	defer r.emitMu.Unlock()
	mode, _ := r.members["mode"].(string)
	if mode == "" {
		mode = "enforce"
	}
	data["mode"] = mode
	r.record(event.RunEgress, data)
}

// own writes an event to the session's record alone.
func (r *Run) own(typ string, data any) {
	r.emitMu.Lock()
	defer r.emitMu.Unlock()
	r.files.Write(r.emit.Make(typ, data))
}

// closeSinks closes every sink of the run within ctx.
func (r *Run) closeSinks(ctx context.Context) error {
	r.emitMu.Lock()
	all := r.sinks
	r.emitMu.Unlock()
	return all.Close(ctx)
}

// policyApplied is the policy_applied event of the members the gateway decides, for the
// policy in force at the open and for each one a reload puts in its place: those
// members as the gateway gives them, and the members of the session that runs, its
// variables, the variables its credentials' placeholders are in and the harness's
// hosts; with no session running, an empty variables. Called with r.emitMu held, or
// before the reloads start.
func (r *Run) policyApplied(members map[string]any) map[string]any {
	a := maps.Clone(members)
	if a == nil {
		a = map[string]any{}
	}
	delete(a, "credential_variables")
	delete(a, "harness_hosts")
	a["variables"] = shownVariables(nil)
	maps.Copy(a, r.sessionApplied)
	return a
}

// withoutHarness are members of policy_applied without the run configuration's
// harness credentials, the credentials entries with purpose harness: the stack proxy
// sets them until the first join request, so the open's record lists them and a join's
// none. Without credentials left, the members have none.
func withoutHarness(members map[string]any) map[string]any {
	listed, ok := members["credentials"].([]any)
	if !ok {
		return members
	}
	kept := slices.DeleteFunc(slices.Clone(listed), func(c any) bool {
		e, _ := c.(map[string]any)
		return e["purpose"] == server.PurposeHarness
	})
	if len(kept) == len(listed) {
		return members
	}
	out := maps.Clone(members)
	if len(kept) == 0 {
		delete(out, "credentials")
	} else {
		out["credentials"] = kept
	}
	return out
}

// setApplied sets the members of policy_applied of the session that runs, nil when
// none runs.
func (r *Run) setApplied(m map[string]any) {
	r.emitMu.Lock()
	defer r.emitMu.Unlock()
	r.sessionApplied = m
}

// Close writes the run's dev.qory.run.exited with the caller's outcome, once, and
// closes the run: a step of [Run.RunStep] or [Run.RunAfter] that runs is stopped once the
// outcome is checked, and Close waits for the call to return until ctx ends; a host step still open
// ends cancelled with -1 first, then the run's wall is removed, the heartbeats and the
// reloads stop, the sinks are flushed within 15 seconds, 180 behind a separate gateway,
// which may be restarting, and the lock, the registry entry and the link are let go. A
// wall that could not be removed is reported, and its entry among the walled runs still
// going stays. A failed outcome with no reason of a run no session joined is written as
// failed with no_session and -1. A run the gateway closed before the close has its
// dev.qory.run.exited in the session's record alone, with the state and the reason of
// the gateway's 410 and the last session's exit code. An error means the outcome is
// refused, and nothing is written: the run stays open, and Close may be called again;
// the run is closed already; or ctx ended while a step stopped, before its call
// returned, and Close may be called again. The run's masker replaces the run's secrets
// in the error's text.
func (r *Run) Close(ctx context.Context, out Outcome) (*Closed, error) {
	return r.CloseWithOutputs(ctx, out, nil)
}

// CloseWithOutputs is [Run.Close] that also writes outputs, the names of the outputs
// that failed qory's check, as dev.qory.run.exited's outputs, only with the Reason
// outputs_invalid; nil writes none.
func (r *Run) CloseWithOutputs(ctx context.Context, out Outcome, outputs []string) (*Closed, error) {
	res, err := r.close(ctx, out, outputs, nil)
	return res, maskError(r.masker, err)
}

// CloseWithFault is [Run.Close] that also writes fault, the harness module that wrote
// the fault on which the caller closes the run, as dev.qory.run.exited's fault. It
// refuses a fault that [Fault] does not allow, as it refuses an outcome: it writes
// nothing, and the run stays open.
func (r *Run) CloseWithFault(ctx context.Context, out Outcome, fault Fault) (*Closed, error) {
	res, err := r.close(ctx, out, nil, &fault)
	return res, maskError(r.masker, err)
}

// close is CloseWithOutputs and CloseWithFault with its error unmasked; a nil fault
// writes none.
func (r *Run) close(ctx context.Context, out Outcome, outputs []string, fault *Fault) (*Closed, error) {
	check := func() error {
		if r.closed {
			return errors.New("the run is closed already")
		}
		if fault != nil {
			if err := checkFault(*fault); err != nil {
				return err
			}
		}
		return checkOutcome(out, r.numbered > 0 || r.maybeJoined, r.lastReason)
	}
	if err := r.lockForClose(ctx, check); err != nil {
		return nil, err
	}
	defer r.joining.Unlock()
	if err := check(); err != nil {
		return nil, err
	}
	joined := r.numbered > 0 || r.maybeJoined
	if !joined && out.State == event.StateFailed && out.Reason == "" {
		out.Reason, out.ExitCode = event.ReasonNoSession, -1
	}
	r.closed = true
	if r.open.Wall == nil {
		os.Remove(filepath.Join(r.dir, SessionEnvFile))
	}
	r.shutCheck(errCheckClosedRun, true)
	r.markEnding()
	r.hosts.closeAll()
	r.pushes.closeAll()
	r.closeEngine()
	// A host step still open ends before run.exited, as one the caller stopped.
	if r.hostStep != nil {
		r.hostStep.end(event.StateCancelled, -1)
	}
	// The run's wall goes before run.exited: its containers, the setup container's
	// among them unless RemoveSetup removed it, its networks and its private directory,
	// then the run's forwarder.
	r.closeWall(context.WithoutCancel(ctx))
	// Nothing of a reload goes after run.exited, and the heartbeats stop before it.
	r.reload.stop()
	r.stopBeat()
	closed := r.closing.Err() != nil
	res := &Closed{RunID: r.id, Dir: r.dir, State: out.State, Reason: out.Reason, ExitCode: out.ExitCode, WallKept: r.wallFailed.Load()}
	if closed {
		e := r.closedBy.get()
		res.State, res.Reason = recorded(e)
		res.ExitCode, res.RunClosed, res.ClosedReason = r.lastExit, true, e.Code
	}
	exited := map[string]any{"state": res.State, "exit_code": res.ExitCode, "duration_ms": time.Since(r.startedAt).Milliseconds()}
	if res.Reason != "" {
		exited["reason"] = res.Reason
	}
	if !closed && len(outputs) > 0 {
		exited["outputs"] = outputs
	}
	if !closed && fault != nil {
		exited["fault"] = map[string]any{"module": fault.Module, "from": fault.From}
	}
	if closed {
		// The end of the run at the gateway is in its stream already: the session
		// records its run.exited, with the state and the reason the run was closed with,
		// in its record alone, once delivered.log says the gateway ended the run, which
		// a reload's 410 leaves to the session to say: a resend never sends it.
		r.posts.RunEnded()
		r.own(event.RunExited, exited)
	} else {
		r.write(event.RunExited, exited)
	}
	// A separate gateway may be restarting while the last batch is tried.
	wait := closeWait
	if r.remote != nil {
		wait = finalWait
	}
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), wait)
	defer cancel()
	if err := r.closeSinks(closeCtx); err != nil {
		r.open.Report("closing the sinks: " + accesskey.ShownError(err).Error())
	}
	res.Undelivered = r.posts.Undelivered()
	r.unlock()
	if r.listed != nil {
		r.listed.release()
	}
	r.link.Close()
	r.markClosed(nil)
	r.clearMaskers()
	return res, nil
}
