package run

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/gateway/internal/credential"
	"github.com/qoryai/forager/gateway/internal/modelkey"
	"github.com/qoryai/forager/gateway/internal/routine"
	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/sealed"
	"github.com/qoryai/forager/server"
)

// Clock is the time a run's renewals of the server's values are judged by. Nil in
// [Config] is this machine's clock.
type Clock interface {
	Now() time.Time
	// After returns a channel that receives once d has passed.
	After(d time.Duration) <-chan time.Time
}

// machineClock is this machine's clock.
type machineClock struct{}

// Now returns this machine's time.
func (machineClock) Now() time.Time { return time.Now() }

// After returns [time.After] of d.
func (machineClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// renewer fetches again the values of the run configuration's credentials that have
// expires_at: [credential.RenewBefore] before each expires, and after a host answered
// 401 to a request one was set on, at most every [credential.RetryWait] per credential.
// Each model key goes in a secrets request alone, and the other credentials due within
// RetryWait of each other go in one ([renewer.split]). A
// renewal that fails keeps the value and is reported; at expires_at with no renewal the
// run's record gets one line, and the value is set no more. It lives on the [Run], so a
// reload, which resolves the credentials again, starts no second one.
//
// A model key of a key group of the run that the model provider returned 401 for
// ([modelkey.Group.Reject]) is renewed with its name in the request's unauthorized,
// and again every RetryWait until a renewal ends: a value puts the key back in the
// group ([modelkey.Group.Renewed]); the server's signed 409, or the value's expires_at
// with no renewal, takes it out for the run ([modelkey.Group.Revoked]); any other
// failure, such as a 503 or no answer, keeps it out of use until the next try.
type renewer struct {
	r       *Run
	clock   Clock
	wake    chan struct{}
	done    chan struct{}
	stopped chan struct{}
	stop    sync.Once
	started bool
	// report is the gateway's report with the run's prefix, set by start.
	report func(string)

	mu sync.Mutex
	// entries are the credentials the run renews, in the document's order: those with
	// expires_at, and the model keys of [Config.Pending].
	entries []*renewal
	// groups are the run's key groups, [Run.SetKeyGroups]; nil for none.
	groups *modelkey.Set
}

// renewal is one credential's state: when its value expires, when it was last asked
// for, whether a host refused it since, and whether it expired with no renewal.
type renewal struct {
	name    string
	expires time.Time
	asked   time.Time
	stale   bool
	expired bool
	// valueless is true for a model key of [Config.Pending] until its first renewal
	// brings a value: it has no expires_at, and is due only while its key group has its
	// renewal pending.
	valueless bool
}

// newRenewer is the renewer of the opened values, asked for at now, and of the model
// keys pending, which have no value yet; nil when none has expires_at and none is
// pending.
func newRenewer(r *Run, values sealed.Values, pending []string, now time.Time) *renewer {
	w := &renewer{r: r, clock: r.clock(), wake: make(chan struct{}, 1), done: make(chan struct{}), stopped: make(chan struct{})}
	for _, c := range r.stored {
		if at, ok := values.ExpiresAt(c.Name); ok {
			w.entries = append(w.entries, &renewal{name: c.Name, expires: at, asked: now})
		} else if slices.Contains(pending, c.Name) {
			w.entries = append(w.entries, &renewal{name: c.Name, valueless: true})
		}
	}
	if len(w.entries) == 0 {
		return nil
	}
	return w
}

// clock is the run's [Config.Clock], or this machine's.
func (r *Run) clock() Clock {
	if r.cfg.Clock != nil {
		return r.cfg.Clock
	}
	return machineClock{}
}

// rejected is what a host's 401 to a request the value of name was set on calls: the
// value is requested again once RetryWait has passed since the last request. Nil for
// a credential the run does not renew, whose 401 requests nothing.
func (w *renewer) rejected(name string) func() {
	if w == nil || !w.has(name) {
		return nil
	}
	return func() {
		w.refused(name)
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

// pending reports whether name is a model key, of any key group, whose renewal is pending
// after a 401 ([modelkey.Group.Pending]). Called with w.mu held.
func (w *renewer) pending(name string) bool {
	return w.groups != nil && w.groups.Pending(name)
}

// refused marks name, unless it expired, as refused by a host.
func (w *renewer) refused(name string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, e := range w.entries {
		if e.name == name && !e.expired {
			e.stale = true
		}
	}
}

// start starts the renewals; a renewal that panics is reported as [routine.Do] reports
// one, and the next waits as one after a failed renewal does.
func (w *renewer) start(report func(string)) {
	if w == nil {
		return
	}
	w.started, w.report = true, report
	routine.Go(report, func() {
		defer close(w.stopped)
		for routine.Do(report, w.loop) {
			now := w.clock.Now()
			w.asking(nil, now)
		}
	})
}

// close stops the renewals and waits until no renewal runs, so no value is put in
// place after it returns.
func (w *renewer) close() {
	if w == nil {
		return
	}
	w.stop.Do(func() { close(w.done) })
	if w.started {
		<-w.stopped
	}
}

// loop renews the values until the run ends.
func (w *renewer) loop() {
	for {
		now := w.clock.Now()
		due, next, gone := w.plan(now)
		for _, e := range gone {
			w.expire(e)
		}
		if len(due) > 0 {
			for _, b := range w.split(due) {
				w.renew(b, now)
			}
			continue
		}
		var timer <-chan time.Time
		if !next.IsZero() {
			timer = w.clock.After(next.Sub(now))
		}
		select {
		case <-w.done:
			return
		case <-w.wake:
		case <-timer:
		}
	}
}

// plan returns the credentials to ask for at now, the next time to look again, zero
// when there is none, and the credentials whose expires_at has passed, marked expired,
// for [renewer.expire]. A credential
// is due at its expires_at less RenewBefore, or at once after a host refused it, but
// never sooner than RetryWait after it was last asked for. The first due credential
// takes along every other whose time comes within RetryWait and that may be asked for
// now.
func (w *renewer) plan(now time.Time) (due []string, next time.Time, gone []*renewal) {
	w.mu.Lock()
	defer w.mu.Unlock()
	at := func(e *renewal) time.Time {
		least := e.asked.Add(credential.RetryWait)
		if e.stale || w.pending(e.name) {
			return least
		}
		if t := e.expires.Add(-credential.RenewBefore); t.After(least) {
			return t
		}
		return least
	}
	earliest := func(t time.Time) {
		if next.IsZero() || t.Before(next) {
			next = t
		}
	}
	first := false
	for _, e := range w.entries {
		if e.expired || e.valueless && !w.pending(e.name) {
			continue
		}
		if !e.valueless && !now.Before(e.expires) {
			e.expired = true
			gone = append(gone, e)
			continue
		}
		if !at(e).After(now) {
			first = true
		}
	}
	for _, e := range w.entries {
		if e.expired || e.valueless && !w.pending(e.name) {
			continue
		}
		t := at(e)
		if first && !t.After(now.Add(credential.RetryWait)) && !e.asked.Add(credential.RetryWait).After(now) {
			due = append(due, e.name)
			continue
		}
		earliest(t)
		if !e.valueless {
			earliest(e.expires)
		}
	}
	return due, next, gone
}

// expire stops setting the value of e, which expired with no renewal, and writes one
// line to the run's record.
func (w *renewer) expire(e *renewal) {
	r := w.r
	r.dropValue(e.name)
	if g := w.keyGroups(); g != nil {
		// A key whose renewal after a 401 is pending gets no more renewals.
		g.Revoked(e.name)
	}
	if r.cfg.Log != nil {
		r.cfg.Log(fmt.Sprintf("Start another run once the control plane answers: credential %s expired at %s",
			accesskey.ShownName(e.name, true), e.expires.UTC().Format(time.RFC3339)))
	}
}

// dropValue overwrites the run's value of name with zeros and drops it.
func (r *Run) dropValue(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.values.Drop(name)
}

// split are the secrets requests of due: each model key, a credential with a format,
// in a request with it alone, then the others in one. The server returns 409 with no
// value to a whole request that has a name it cannot seal, so a model key the server
// cannot seal fails no other renewal.
func (w *renewer) split(due []string) [][]string {
	var out [][]string
	var rest []string
	for _, name := range due {
		if w.r.modelKey(name) {
			out = append(out, []string{name})
			continue
		}
		rest = append(rest, name)
	}
	if len(rest) > 0 {
		out = append(out, rest)
	}
	return out
}

// modelKey reports whether the credential name of the run configuration is a model
// key: one with a format.
func (r *Run) modelKey(name string) bool {
	return slices.ContainsFunc(r.stored, func(c server.RunCredential) bool { return c.Name == name && c.Format != "" })
}

// keyGroups are the run's key groups, nil for none.
func (w *renewer) keyGroups() *modelkey.Set {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.groups
}

// renew requests from the server the values of names under the digest of the run
// configuration in force, with the model keys among them whose renewal after a 401 is
// pending as unauthorized ([renewer.split] puts each model key alone), and puts each one
// that meets the start's rules in place of the one the run has. Each one refused, and
// every one of a request that failed, keeps its value and is reported. A model key that
// was unauthorized goes back in its key group with its value, out of it at the server's
// signed 409, and stays out of use after any other failure, until the next try
// RetryWait later ([renewer]). A model key with no value yet that the start's rules
// refuse leaves its key group as at a 409.
func (w *renewer) renew(names []string, now time.Time) {
	g := w.keyGroups()
	var unauthorized []string
	for _, name := range names {
		if g != nil && g.Pending(name) {
			unauthorized = append(unauthorized, name)
		}
	}
	w.asking(names, now)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-w.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	r := w.r
	values, err := r.cfg.Secrets(ctx, r.computedDigest(), names, unauthorized)
	taken := false
	defer func() {
		if !taken {
			values.Clear()
		}
	}()
	revoked := err != nil && secretsConflict(err)
	for _, name := range names {
		if !w.has(name) {
			// A harness credential whose renewals stopped at the run's first join request.
			continue
		}
		if revoked && slices.Contains(unauthorized, name) {
			w.revoke(name, err)
			continue
		}
		if err != nil {
			w.notRenewed(name, err)
			continue
		}
		if err := r.renewed(name, values, w.clock.Now()); err != nil {
			switch {
			case w.valueless(name) && errors.Is(err, errApplyMoved):
				// The proxy sets the key on its entry's items, built at the start.
				w.takeOut(name, fmt.Sprintf("Store a value of the model key %s whose apply matches the key's entry in the run configuration: the key's first value after a reopen applies the key to other paths, so the run stops setting the key",
					accesskey.ShownName(name, true)))
				continue
			case w.valueless(name):
				// No value to keep until the next try: the key cannot be set.
				w.revoke(name, err)
				continue
			}
			w.notRenewed(name, err)
			continue
		}
		at, _ := values.ExpiresAt(name)
		taken = r.replaceValue(name, values) || taken
		w.renewedAt(name, at)
		if slices.Contains(unauthorized, name) {
			g.Renewed(name)
		}
	}
}

// secretsConflict reports whether err is the server's signed 409 to a secrets request,
// with a code or with none.
func secretsConflict(err error) bool {
	var rf *accesskey.Refusal
	if errors.As(err, &rf) {
		return rf.Status == http.StatusConflict && rf.Code != accesskey.CodeAnswerUnsigned
	}
	var ae *server.AnswerError
	return errors.As(err, &ae) && ae.Status == http.StatusConflict
}

// revoke takes the model key name out of its key group after the server's signed
// 409, err, to its renewal after a 401: its renewals stop, and the run's record gets
// one line.
func (w *renewer) revoke(name string, err error) {
	select {
	case <-w.done:
		return
	default:
	}
	w.takeOut(name, fmt.Sprintf("Store in the control plane a value of the model key %s that its provider accepts; the run stops setting the key: the provider returned 401 (unauthorized) for the key, and the renewal returned no value the run can set: %v",
		accesskey.ShownName(name, true), accesskey.ShownError(err)))
}

// takeOut takes the model key name out of its key group: its renewals stop, and
// the run's record gets line.
func (w *renewer) takeOut(name, line string) {
	w.keyGroups().Revoked(name)
	w.drop([]string{name})
	if w.r.cfg.Log != nil {
		w.r.cfg.Log(line)
	}
}

// asking marks names, every credential when names is nil, as asked for at now, which
// clears a host's refusal.
func (w *renewer) asking(names []string, now time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, e := range w.entries {
		if names == nil || slices.Contains(names, e.name) {
			e.asked, e.stale = now, false
		}
	}
}

// renewedAt sets the expires_at of name to at.
func (w *renewer) renewedAt(name string, at time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, e := range w.entries {
		if e.name == name {
			e.expires, e.valueless = at, false
		}
	}
}

// replaceValue puts the value of name that values has in place of the run's, unless
// name is a harness credential whose value [Run.CloseHarness] cleared. For a run with
// no values yet ([Run.unopened]), values becomes the run's, and replaceValue reports
// true: the caller then keeps values uncleared. Each such renewal names one key alone
// ([renewer.split]), so values has that key's value and no other.
func (r *Run) replaceValue(name string, values sealed.Values) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.harnessGone(name) || r.buildGoneLocked(name) {
		return false
	}
	if r.unopened {
		r.values, r.unopened = values, false
		return true
	}
	r.values.Replace(name, values)
	return false
}

// drop stops the renewals of names: they are planned no more, and a renewal in flight
// keeps no value of them.
func (w *renewer) drop(names []string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.entries = slices.DeleteFunc(w.entries, func(e *renewal) bool { return slices.Contains(names, e.name) })
}

// valueless reports whether name is a model key with no value yet ([renewal]).
func (w *renewer) valueless(name string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.entries, func(e *renewal) bool { return e.name == name && e.valueless })
}

// has reports whether name is renewed still.
func (w *renewer) has(name string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.entries, func(e *renewal) bool { return e.name == name })
}

// notRenewed reports a renewal of the credential name that failed.
func (w *renewer) notRenewed(name string, err error) {
	select {
	case <-w.done:
		// The run ended during the request: nothing failed that the user needs to hear of.
		return
	default:
	}
	w.report(fmt.Sprintf("If this repeats, check the control plane: credential %s was not renewed: %v", accesskey.ShownName(name, true), accesskey.ShownError(err)))
}

// errNoExpiry, errExpiresPassed and errApplyMoved are the causes of a renewal refused
// for its form.
var (
	errNoExpiry      = errors.New("the answer has no expires_at")
	errExpiresPassed = errors.New("its expires_at has passed")
	errApplyMoved    = errors.New("its apply differs from the start")
)

// renewed checks the renewed value of name against the rules of the start: a value that
// is a valid header value, one that starts with a model key's key_prefixes, one with a
// string at a model key's account_claim, an expires_at after now, and the start's
// apply.
func (r *Run) renewed(name string, values sealed.Values, now time.Time) error {
	i := slices.IndexFunc(r.stored, func(c server.RunCredential) bool { return c.Name == name })
	v, ok := values.Value(name)
	switch {
	case i < 0 || !ok:
		return fmt.Errorf("the answer has no value of %s", accesskey.ShownName(name, true))
	case !HeaderValue(v):
		return errors.New("its value has a control character, or a space or tab at its start or end, which a header value cannot have")
	case !credential.KeyMatches(r.stored[i].KeyPrefixes, v):
		return errors.New("its value starts with none of its key_prefixes")
	}
	if claim := r.stored[i].Auth.AccountClaim; claim != "" {
		if _, err := credential.AccountClaim(v, claim); err != nil {
			return err
		}
	}
	at, ok := values.ExpiresAt(name)
	switch {
	case !ok:
		return errNoExpiry
	case !at.After(now):
		return errExpiresPassed
	}
	// A model key with no value yet has the apply of its entry's items, so its first
	// value is held to them as well.
	if r.renew.valueless(name) {
		if why, ok := outside(r.stored[i], values); ok {
			return errors.New(why)
		}
	}
	if !reflect.DeepEqual(listsSorted(effectiveApply(r.stored[i], values)), listsSorted(r.applyOf(name))) {
		return errApplyMoved
	}
	return nil
}

// applyOf is where the value of the credential name is set ([Run.open]).
func (r *Run) applyOf(name string) []credential.StoredApply {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.applies[name]
}

// listsSorted is a copy of applies whose methods and push refs are sorted, so that a
// renewal may list an item's methods and push refs in another order.
func listsSorted(applies []credential.StoredApply) []credential.StoredApply {
	out := slices.Clone(applies)
	for i := range out {
		out[i].Methods = slices.Clone(out[i].Methods)
		slices.Sort(out[i].Methods)
		out[i].PushRefs = slices.Clone(out[i].PushRefs)
		slices.Sort(out[i].PushRefs)
	}
	return out
}

// effectiveApply is where the value of c is set: the answer's apply, or c's items when
// the answer has none.
func effectiveApply(c server.RunCredential, values sealed.Values) []credential.StoredApply {
	var out []credential.StoredApply
	if apply, ok := values.Apply(c.Name); ok {
		for _, a := range apply {
			out = append(out, credential.StoredApply{Hosts: a.Hosts, Scheme: a.Scheme, Username: a.Username, Header: a.Header, Paths: a.Paths, Methods: a.Methods, PushRefs: a.PushRefs})
		}
		return out
	}
	for _, a := range c.Applies() {
		out = append(out, credential.StoredApply{Hosts: slices.Clone(a.Hosts), Scheme: a.Scheme, Username: a.Username, Header: a.Header, Paths: slices.Clone(a.Paths),
			Methods: slices.Clone(a.Methods), PushRefs: slices.Clone(a.PushRefs)})
	}
	return out
}

// outside is what makes the answer's apply of c not within c's entry, as [within]
// decides, and whether something does: of its first item outside, a host that no
// entry item has, else of its first host that no entry item takes alone, the first of
// scheme, username, header, push_refs, methods and paths that no entry item with the
// host has; and when
// each host is within an entry item but no one item takes them all, the item's span.
func outside(c server.RunCredential, values sealed.Values) (string, bool) {
	apply, ok := values.Apply(c.Name)
	if !ok {
		return "", false
	}
	entry := c.Applies()
	for _, a := range apply {
		if slices.ContainsFunc(entry, func(e server.Apply) bool { return within(a, e) }) {
			continue
		}
		for _, h := range a.Hosts {
			if why, ok := differs(a, h, entry); ok {
				return why, true
			}
		}
		return "merges two apply items of its entry", true
	}
	return "", false
}

// differs is what no item of entry with the host h has of the answer's item a, and
// whether there is something: the host, the scheme, the username, the header, the
// push_refs, the methods or the paths, checked in that order.
func differs(a sealed.Apply, h string, entry []server.Apply) (string, bool) {
	shown := accesskey.ShownValue(h, false)
	one := sealed.Apply{Hosts: []string{h}, Scheme: a.Scheme, Username: a.Username, Header: a.Header, Paths: a.Paths, Methods: a.Methods, PushRefs: a.PushRefs}
	var with []server.Apply
	for _, e := range entry {
		if slices.Contains(e.Hosts, h) {
			with = append(with, e)
		}
	}
	same := func(keep func(e server.Apply) bool) bool {
		with = slices.DeleteFunc(with, func(e server.Apply) bool { return !keep(e) })
		return len(with) > 0
	}
	switch {
	case len(with) == 0:
		return "applies to " + shown + ", outside its entry", true
	case !same(func(e server.Apply) bool { return e.Scheme == a.Scheme }):
		return "sets " + shown + " with another scheme", true
	case !same(func(e server.Apply) bool { return e.Username == a.Username }):
		return "sets " + shown + " with another username", true
	case !same(func(e server.Apply) bool { return strings.EqualFold(e.Header, a.Header) }):
		return "sets " + shown + " with another header", true
	case !same(func(e server.Apply) bool { return credential.SameRefs(e.PushRefs, a.PushRefs) }):
		return "sets " + shown + " with other push_refs", true
	case !same(func(e server.Apply) bool { return methodsWithin(a.Methods, e.Methods) }):
		return "sets " + shown + " on other methods", true
	case !same(func(e server.Apply) bool { return within(one, e) }):
		return "sets " + shown + " on other paths", true
	}
	return "", false
}

// within reports whether the answer's item a narrows the entry's item e, or is it: its
// hosts among e's hosts, the same scheme, username and header, the header's case
// ignored, the same push_refs, absent in both or the same set, methods among e's
// methods ([methodsWithin]), and paths that e's paths cover, every path when e has
// none.
func within(a sealed.Apply, e server.Apply) bool {
	if a.Scheme != e.Scheme || a.Username != e.Username || !strings.EqualFold(a.Header, e.Header) || !credential.SameRefs(a.PushRefs, e.PushRefs) ||
		!methodsWithin(a.Methods, e.Methods) {
		return false
	}
	for _, h := range a.Hosts {
		if !slices.Contains(e.Hosts, h) {
			return false
		}
	}
	if e.Paths == nil {
		return true
	}
	if a.Paths == nil {
		return false
	}
	for _, p := range a.Paths {
		if !slices.ContainsFunc(e.Paths, func(entry string) bool { return policy.CoversPath(entry, p) }) {
			return false
		}
	}
	return true
}

// methodsWithin reports whether an answer's item with the methods a lies within an
// entry's item with the methods e: every method when e is nil, else a's methods among
// e's, and never when a is nil, which is every method.
func methodsWithin(a, e []string) bool {
	if e == nil {
		return true
	}
	return a != nil && !slices.ContainsFunc(a, func(m string) bool { return !slices.Contains(e, m) })
}

// checkOpened refuses an opened value of c that expired before the run started, or
// whose apply is outside c's entry, run_configuration_invalid with c's name.
func checkOpened(c server.RunCredential, values sealed.Values, now time.Time) error {
	if at, ok := values.ExpiresAt(c.Name); ok && !at.After(now) {
		return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
			"Tell whoever runs the control plane: credential %s expired before the run started", accesskey.ShownName(c.Name, true))
	}
	if why, ok := outside(c, values); ok {
		return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
			"Tell whoever runs the control plane: credential %s %s", accesskey.ShownName(c.Name, true), why)
	}
	return nil
}

// SetKeyGroups gives the run's renewals its key groups, g: a model key of a group of g
// that the model provider returned 401 for is renewed as unauthorized ([renewer]). The
// gateway calls it once, after the groups are made and before the run's first request.
func (r *Run) SetKeyGroups(g *modelkey.Set) {
	if r.renew == nil {
		return
	}
	r.renew.mu.Lock()
	defer r.renew.mu.Unlock()
	r.renew.groups = g
}

// Renew requests the value of the model key name again as after the model provider's
// 401, for a gateway that reopens a run whose record has the key waiting for its
// renewal. It reports false for a key whose value does not expire, which has no
// renewal.
func (r *Run) Renew(name string) bool {
	f := r.renew.rejected(name)
	if f == nil {
		return false
	}
	f()
	return true
}
