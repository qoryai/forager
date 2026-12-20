// Package credential holds the credentials a run uses without its session ever
// holding them, and gets them from where the machine says: a variable of Forager's
// environment, a file, or an adapter.
//
// An adapter is a program of the machine's that knows one kind of host, a source code
// host say. The gateway starts it outside the enclosure, with one argument the run's
// policy chose, and reads one JSON document from its standard output,
// contracts/forager/v1/credential.schema.json: the credential, when it expires, and how
// it is used, the hosts, the scheme and the paths, because hosts differ in all three and
// the gateway knows none of them. The gateway runs the adapter again before the
// credential expires and when a host refuses it; the answer then changes the credential
// and nothing else.
//
// A [Definition] is the machine's. A run's policy selects definitions by name and
// defines none, so whoever writes a policy chooses among the programs the machine's
// owner installed and never names one.
package credential

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/gateway/internal/routine"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/refusal"
)

// Definition is one credential as the machine defines it. Exactly one of Env, File and
// Adapter says where the token comes from. A model key has Format, Endpoint and the
// scheme in place of Hosts and Placeholders.
type Definition struct {
	Name string
	// Env is the name of a variable of Forager's own environment that holds the
	// credential.
	Env string
	// File is a path that holds the token, read again when it changes.
	File string
	// Adapter is the program and its arguments; ${argument} in an argument is replaced
	// by the run's argument.
	Adapter []string
	// Argument is a regular expression the run's argument must match whole. Empty
	// means the run passes none.
	Argument string
	// Hosts, Scheme, Username, Header and Paths say how a token from Env or File is
	// used. For an Adapter, which says that itself, Hosts and Paths are the most it may
	// claim, when they are set.
	Hosts                    []string
	Scheme, Username, Header string
	Paths                    []string
	// Placeholders are variables the enclosure gets with a value that is no credential.
	Placeholders []string
	// Format is a model key's API format, one of api-format.schema.json; empty for any
	// other credential.
	Format string
	// Endpoint is the base URL of a model key's API: the key is set on every path of its
	// host alone.
	Endpoint string
	// OAuth marks a model key set as a bearer as an OAuth token.
	OAuth bool
	// KeyPrefixes are the prefixes a model key's token must start with; nil for any
	// token.
	KeyPrefixes []string
	// Steps is read for a credential the proxy also sets on a step's GET and HEAD to
	// its hosts and paths; empty for one no step gets. A model key has none.
	Steps string
}

// Use is one way a held token is used: what the proxy needs to know, and what the
// record lists of it.
type Use struct {
	Name string
	// Argument is the argument the run's policy passed to the credential, the same for
	// every use of one credential; empty when it passed none.
	Argument                 string
	Hosts                    []string
	Scheme, Username, Header string
	Paths                    []string
	// Methods are the HTTP methods the use is set on; nil means every method.
	Methods []string
	// PushRefs are the refs a git push through the use may create, update or delete;
	// nil means every push gets a 403 (the proxy's branch guard).
	PushRefs []string
	// Steps is the credential's steps, the same for every use of one credential: read
	// when the proxy also sets it on a step's GET and HEAD, empty when no step gets it.
	Steps string
	// Stored says the credential is the server's, a run configuration's credentials
	// entry, whose value Qory Apiary sealed to the access key.
	Stored bool
	// Renewed is true when the server's value is fetched again before it expires and
	// after a host refuses it: a value the run renews, whose rejected requests it again.
	Renewed bool
	// BuildOnly says the credential is the server's build-only credential, which the
	// proxy sets only until the run switches its image: it may claim a host and paths
	// together with one other credential ([Held.check]).
	BuildOnly bool
	// Format, Endpoint and OAuth are a model key's, whether stored in Qory Apiary or
	// a local model provider credential; empty for every other credential. AccountHeader
	// and AccountClaim, of a model key stored in Qory Apiary alone, are the header
	// the proxy sets beside the value and the JSON pointer of its value in the value's JWT
	// payload ([AccountClaim]); empty for none.
	Format, Endpoint            string
	OAuth                       bool
	AccountHeader, AccountClaim string
	held                        *held
	index                       int
}

// Stored is a credential whose value Qory Apiary stores for the run: an entry of the
// run configuration's credentials, where and how its value is set, and the value as it
// opened.
type Stored struct {
	Name string
	// Apply are where and how the value is set, one [Use] each: an API credential's one
	// item on its endpoint's host, or a host credential's items.
	Apply        []StoredApply
	Placeholders []string
	// Steps is the entry's steps: read, or empty when no step gets the value.
	Steps string
	// BuildOnly is the entry's build_only: the proxy sets the value only until the run
	// switches its image.
	BuildOnly bool
	// Format, Endpoint and OAuth are an API credential's; empty for a host credential.
	// AccountHeader and AccountClaim are an API credential's auth's account_header and
	// account_claim; empty for none.
	Format, Endpoint            string
	OAuth                       bool
	AccountHeader, AccountClaim string
	// Entry is the part of the credential's entry that [KeyGroups] reads; its Format
	// and Group are empty for a host credential.
	Entry KeyEntry
	// Value returns a copy of the opened value's bytes, which the caller clears once it
	// has set them; empty once the run has ended, and once the value expired.
	Value func() []byte
	// Rejected, for a value that is fetched again, such as one with expires_at, is
	// called when a host returns 401 for a request the value was set on: the caller
	// fetches the value again. Nil for a value that is never fetched again.
	Rejected func()
}

// StoredApply is one way a [Stored] value is set: the hosts, the scheme with its
// username or header, the paths, nil for every path, the HTTP methods, nil for every
// method, and the refs a push through it may change, nil for none.
type StoredApply struct {
	Hosts                    []string
	Scheme, Username, Header string
	Paths                    []string
	Methods                  []string
	PushRefs                 []string
}

// Token is the token as it is now, of a credential of the machine's; empty for a
// credential from the server, whose value [Use.Value] returns.
func (u *Use) Token() string {
	if u.Stored {
		return ""
	}
	return u.held.token(u.index)
}

// Value is a copy of the opened value of a credential from the server, which the
// caller clears once it has set it; empty once the run has ended. Nil for a credential
// of the machine's.
func (u *Use) Value() []byte {
	if !u.Stored || u.held.value == nil {
		return nil
	}
	return u.held.value()
}

// Rejected is called when a host refused the token: the holder asks the adapter
// again, or the server for a value with expires_at, not more often than every
// [RetryWait].
func (u *Use) Rejected() { u.held.rejected() }

// Timing of a renewal, of an adapter's token and of a value from the server alike.
const (
	// adapterWait is how long an adapter has to answer.
	adapterWait = time.Minute
	// RenewBefore is how long before a credential expires the gateway asks for it
	// again.
	RenewBefore = 5 * time.Minute
	// RetryWait is the least time between two askings for one credential.
	RetryWait = 30 * time.Second
)

// Held are a run's credentials, resolved. DefaultCredential is the name of the model
// key the runtime starts with, which the proxy sets before the first session and
// between sessions; empty when the run has none.
type Held struct {
	Uses              []*Use
	Placeholders      []string
	DefaultCredential string
	// Groups are the key groups of the run configuration's API credentials, one per
	// group value, in the order of each group's first key, [KeyGroups]. Empty when the
	// run has no API credential from the server. A local model provider credential is in
	// none.
	Groups []KeyGroup
	all    []*held
	// panics, when set, gets a panic of the renewals' goroutines ([Held.ReportPanics]).
	panics atomic.Pointer[func(string)]
}

// ReportPanics sets where a panic of the renewals' goroutines is reported: the run
// passes its report under the run's id. Unset, the report goes to standard error.
func (h *Held) ReportPanics(report func(string)) { h.panics.Store(&report) }

// reportPanic reports a panic of the renewals' goroutines where [Held.ReportPanics] set
// when the panic came.
func (h *Held) reportPanic(line string) {
	if r := h.panics.Load(); r != nil {
		(*r)(line)
		return
	}
	routine.Stderr(line)
}

// Credential is one credential a run holds: its name, the hosts of its uses in their
// order, as the proxy matches them, and the variables the enclosure gets a placeholder
// in for it, each once. Of a credential from the server, Stored is true. Of a model
// key, whether stored in Qory Apiary or a local model provider credential,
// Format, Endpoint and OAuth are set; of a model key stored in Qory Apiary,
// Group, its key group. Of both, Scheme, Username and Header are how its value is set
// on its first use's hosts. Items, of a credential from the server, are its uses in
// order: each one's hosts with how the value is set there.
type Credential struct {
	Name                     string
	Hosts                    []string
	Placeholders             []string
	Stored                   bool
	Scheme, Username, Header string
	Format, Endpoint         string
	OAuth                    bool
	Group                    string
	Items                    []Item
}

// Item is one use of a [Credential] from the server: its hosts, and the scheme with its
// username or header that the value is set with there.
type Item struct {
	Hosts                    []string
	Scheme, Username, Header string
}

// Credentials are the run's credentials, one each, in the order the policy selects
// them. Hosts are taken from [Held.Uses], so they are the hosts the record's
// applied.credentials lists for the credential. Placeholders is empty, never nil, for a
// credential that sets none.
func (h *Held) Credentials() []Credential {
	out := make([]Credential, 0, len(h.all))
	for _, c := range h.all {
		cred := Credential{Name: c.def.Name, Placeholders: append([]string{}, c.placeholders...), Group: c.group}
		for _, u := range h.Uses {
			if u.held == c {
				cred.Hosts = append(cred.Hosts, u.Hosts...)
				// Of several uses, the first one's scheme is the credential's.
				if (u.Stored || u.Format != "") && cred.Scheme == "" {
					cred.Scheme, cred.Username, cred.Header = u.Scheme, u.Username, u.Header
					cred.Format, cred.Endpoint, cred.OAuth = u.Format, u.Endpoint, u.OAuth
				}
				if u.Stored {
					cred.Stored = true
					cred.Items = append(cred.Items, Item{Hosts: slices.Clone(u.Hosts), Scheme: u.Scheme, Username: u.Username, Header: u.Header})
				}
			}
		}
		out = append(out, cred)
	}
	return out
}

// Close stops the renewals.
func (h *Held) Close() {
	for _, c := range h.all {
		c.stop()
	}
}

// Resolve reads the credentials a policy selects, asking every adapter once, and
// refuses what cannot hold: a name the machine does not define, an argument it does not
// provide for, a host two credentials claim, unless both are model keys or both have
// paths that do not overlap, a host the run's allow list does not cover under enforce,
// a claim above the definition's own. report hears of a renewal that failed.
func Resolve(ctx context.Context, defs []Definition, selected []policy.Selected, mode policy.Mode, allow []string, report func(string)) (*Held, error) {
	return ResolveWith(ctx, defs, selected, nil, "", mode, allow, report, nil)
}

// ResolveWith is [Resolve] beside the credentials from the server, stored, which come
// after the machine's. A credential from the server replaces each credential of the
// machine's that claims a host it claims, or a host above or below one: a definition
// whose env or file use claims one is not read, and an adapter's answer that claims one
// is dropped, with no renewal; the adapter has run all the same. A credential of the
// machine's that it replaces may have its name. A credential from the server with the
// name of a credential of the machine's that stays is refused, so the record lists each
// once. The checks of Resolve then cover all of them. defaultName is the run
// configuration's default_model_provider_credential_name, the name of the model key the
// runtime starts with, empty when it names none ([Held.setDefaultCredential]). shapes
// are the key shapes replaced with *** in an adapter's line that the gateway reports,
// the list mask.Merge returns; nil is mask.Shapes.
func ResolveWith(ctx context.Context, defs []Definition, selected []policy.Selected, stored []Stored, defaultName string, mode policy.Mode, allow []string, report func(string), shapes []mask.Shape) (*Held, error) {
	out := &Held{}
	replaced := func(hosts []string) bool {
		for _, s := range stored {
			for _, a := range s.Apply {
				for _, theirs := range a.Hosts {
					for _, host := range hosts {
						if policy.Covers(theirs, host) || policy.Covers(host, theirs) {
							return true
						}
					}
				}
			}
		}
		return false
	}
	for _, sel := range selected {
		i := slices.IndexFunc(defs, func(d Definition) bool { return d.Name == sel.Name })
		if i < 0 {
			return nil, fmt.Errorf("the policy selects the credential %s, which this machine does not define", accesskey.ShownName(sel.Name, true))
		}
		def := defs[i]
		if slices.ContainsFunc(out.all, func(h *held) bool { return h.def.Name == def.Name }) {
			return nil, fmt.Errorf("the policy selects the credential %s twice", accesskey.ShownName(def.Name, true))
		}
		if err := def.check(sel.Argument); err != nil {
			out.Close()
			return nil, err
		}
		if len(def.Adapter) == 0 && replaced(def.hosts()) {
			continue
		}
		h := &held{def: def, argument: sel.Argument, report: report, shapes: shapes, done: make(chan struct{})}
		answer, err := h.ask(ctx)
		if err != nil {
			out.Close()
			return nil, fmt.Errorf("credential %s: %w", accesskey.ShownName(def.Name, false), err)
		}
		var claimed []string
		for _, a := range answer.Apply {
			claimed = append(claimed, a.Hosts...)
		}
		if replaced(claimed) {
			continue
		}
		h.set(answer)
		h.shape = answer.shape()
		for i, a := range answer.Apply {
			out.Uses = append(out.Uses, &Use{Name: def.Name, Argument: sel.Argument, Hosts: a.Hosts, Scheme: a.Scheme, Username: a.Username, Header: a.Header, Paths: a.Paths, Methods: a.Methods, PushRefs: a.PushRefs, Steps: def.Steps,
				Format: def.Format, Endpoint: def.Endpoint, OAuth: def.OAuth, held: h, index: i})
		}
		for _, p := range slices.Concat(def.Placeholders, answer.Placeholders) {
			if !slices.Contains(h.placeholders, p) {
				h.placeholders = append(h.placeholders, p)
			}
			if !slices.Contains(out.Placeholders, p) {
				out.Placeholders = append(out.Placeholders, p)
			}
		}
		out.all = append(out.all, h)
	}
	// The name check runs against the machine's credentials that stay, so one the
	// server's replaces may have its name, such as model in both.
	for _, s := range stored {
		if slices.ContainsFunc(out.all, func(h *held) bool { return h.def.Name == s.Name }) {
			out.Close()
			return nil, fmt.Errorf("rename the run configuration's credential %s or this machine's credential of that name; the machine's is for other hosts, so it stays, and the record lists each credential once", accesskey.ShownName(s.Name, true))
		}
	}
	for _, s := range stored {
		h := &held{def: Definition{Name: s.Name}, value: s.Value, group: s.Entry.Group, shapes: shapes, done: make(chan struct{})}
		renewed := s.Rejected != nil
		if renewed {
			h.onRejected = s.Rejected
		}
		for _, a := range s.Apply {
			out.Uses = append(out.Uses, &Use{Name: s.Name, Hosts: a.Hosts, Scheme: a.Scheme, Username: a.Username, Header: a.Header, Paths: a.Paths, Methods: a.Methods, PushRefs: a.PushRefs, Steps: s.Steps, Stored: true,
				Renewed: renewed, BuildOnly: s.BuildOnly, Format: s.Format, Endpoint: s.Endpoint, OAuth: s.OAuth, AccountHeader: s.AccountHeader, AccountClaim: s.AccountClaim, held: h})
		}
		for _, p := range s.Placeholders {
			if !slices.Contains(h.placeholders, p) {
				h.placeholders = append(h.placeholders, p)
			}
			if !slices.Contains(out.Placeholders, p) {
				out.Placeholders = append(out.Placeholders, p)
			}
		}
		out.all = append(out.all, h)
	}
	if err := out.check(mode, allow); err != nil {
		out.Close()
		return nil, err
	}
	if err := out.setDefaultCredential(defaultName); err != nil {
		out.Close()
		return nil, err
	}
	out.Groups = keyGroups(stored)
	for _, h := range out.all {
		h.panics = out.reportPanic
		routine.Go(h.panics, h.renew)
	}
	return out, nil
}

// setDefaultCredential sets DefaultCredential: defaultName when it names a model key of
// the run, or the run's one model key when defaultName is empty. It refuses a
// defaultName that names no model key of the run, and an empty one beside two or more
// model keys, each run_configuration_invalid.
func (h *Held) setDefaultCredential(defaultName string) error {
	var keys []string
	for _, c := range h.Credentials() {
		if c.Format != "" {
			keys = append(keys, c.Name)
		}
	}
	shown := make([]string, len(keys))
	for i, k := range keys {
		shown[i] = accesskey.ShownName(k, false)
	}
	switch {
	case defaultName == "" && len(keys) == 0:
	case defaultName == "" && len(keys) == 1:
		h.DefaultCredential = keys[0]
	case defaultName == "" && len(keys) > 1:
		return refusal.New(refusal.RunConfigurationInvalid, nil,
			"Set default_model_provider_credential_name, or give the run one model key.\nThe run has the model keys %s", strings.Join(shown, ", "))
	case slices.Contains(keys, defaultName):
		h.DefaultCredential = defaultName
	case len(keys) == 0:
		return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(defaultName),
			"Remove default_model_provider_credential_name, or give the run a model key %s.\nThe run has no model key", accesskey.ShownName(defaultName, true))
	default:
		return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(defaultName),
			"Set default_model_provider_credential_name to one of the run's model keys.\nThe run has the model keys %s, and no model key %s", strings.Join(shown, ", "), accesskey.ShownName(defaultName, true))
	}
	return nil
}

// KeyEntry is the part of an entry of the run configuration's credentials that
// [KeyGroups] reads: its name, and an API credential's format and group. Format and
// Group are empty for a host credential.
type KeyEntry struct {
	Name, Format, Group string
}

// KeyGroup is one key group of a run: its group value, Name, and the names of its keys,
// the API credentials with that group, in the order of the run configuration's
// credentials.
type KeyGroup struct {
	Name string
	Keys []string
}

// KeyGroups are the key groups of entries, one per group value of the API credentials,
// those with a format, in the order of each group's first key. The server's check of
// the run configuration and the gateway's refuse a group whose keys differ in format,
// endpoint or auth ([server.KeyGroupDiffers]) before the groups are read.
func KeyGroups(entries []KeyEntry) []KeyGroup {
	var out []KeyGroup
	for _, e := range entries {
		if e.Format == "" {
			continue
		}
		i := slices.IndexFunc(out, func(g KeyGroup) bool { return g.Name == e.Group })
		if i < 0 {
			out = append(out, KeyGroup{Name: e.Group})
			i = len(out) - 1
		}
		out[i].Keys = append(out[i].Keys, e.Name)
	}
	return out
}

// keyGroups is [KeyGroups] of stored.
func keyGroups(stored []Stored) []KeyGroup {
	entries := make([]KeyEntry, len(stored))
	for i, s := range stored {
		entries[i] = s.Entry
		entries[i].Name = s.Name
	}
	return KeyGroups(entries)
}

// check refuses two uses that claim a host together, unless both are model keys, which
// the proxy tells apart by their placeholders, or both have paths and no path of one
// overlaps a path of the other, so the proxy sets the use whose paths match a request:
// a model key stored in Qory Apiary with paths, such as /backend-api/codex/*,
// beside a host credential with other paths of its host. Two uses of one credential
// with the same scheme, username, header and push refs ([SameRefs]) that differ only
// in methods ([policy.SameMethods]) are not checked against each other: the proxy sets
// the first whose methods and paths match a request. For a credential with one value,
// such as the server's, that is the same value set the same way; of an adapter's items
// with a token each, the first item's token.
// A build-only credential ([Use.BuildOnly]) may claim each of its hosts and its paths
// together with one other credential that is not build-only, which the proxy sets once
// the run switches its image; one other per host, so a registry on one host and a
// mirror on another may each share it. A build-only credential that claims a host with
// two others, or with another build-only credential, is refused.
// Under enforce it refuses a host the run's allow list does not cover, a model key's
// host being its endpoint's: a credential for a host the run never reaches is a
// mistake to hear of before the run, not during it.
func (h *Held) check(mode policy.Mode, allow []string) error {
	// beside is the one credential a build-only credential claims a host of its own
	// with, by the build-only credential's name and that host.
	type claim struct{ build, host string }
	beside := map[claim]string{}
	for i, u := range h.Uses {
		for _, host := range u.Hosts {
			for _, other := range h.Uses[:i] {
				if (u.Format != "" && other.Format != "") || onlyMethodsDiffer(u, other) {
					continue
				}
				for _, theirs := range other.Hosts {
					if !policy.Covers(theirs, host) && !policy.Covers(host, theirs) {
						continue
					}
					err := claimedTogether(u, other, host)
					if err == nil || u.BuildOnly == other.BuildOnly {
						if err != nil {
							return err
						}
						continue
					}
					build, plain, at := u, other, host
					if other.BuildOnly {
						build, plain, at = other, u, theirs
					}
					key := claim{build.Name, at}
					if was, ok := beside[key]; ok && was != plain.Name {
						return fmt.Errorf("claim %s in the build-only credential %s and one other credential; it claims it with %s and %s",
							accesskey.ShownValue(at, false), accesskey.ShownName(build.Name, false), accesskey.ShownName(was, false), accesskey.ShownName(plain.Name, false))
					}
					beside[key] = plain.Name
				}
			}
			if mode != policy.Enforce {
				continue
			}
			if !slices.ContainsFunc(allow, func(entry string) bool { return policy.Covers(entry, host) }) {
				name, shown := accesskey.ShownName(u.Name, false), accesskey.ShownValue(host, false)
				return fmt.Errorf("add %s to the run's egress allow list, or remove the credential %s: the credential %s is for %s, which no allow entry covers", shown, name, name, shown)
			}
		}
	}
	return nil
}

// claimedTogether is why two uses that claim host together cannot both be held, u after
// other: one has no paths, or their paths overlap; nil when their paths do not overlap.
// It is a [refusal.CredentialConflict] with the credentials' names, its text the error's.
func claimedTogether(u, other *Use, host string) error {
	first, second, shown := accesskey.ShownName(other.Name, false), accesskey.ShownName(u.Name, false), accesskey.ShownValue(host, false)
	conflict := func(format string, a ...any) error {
		r := refusal.New(refusal.CredentialConflict, refusal.Shown(other.Name, u.Name), format, a...)
		r.Text = r.Detail
		return r
	}
	if len(u.Paths) == 0 || len(other.Paths) == 0 {
		return conflict("claim %s in only one of the credentials %s and %s; both claim it, and a credential without paths is alone on its hosts", shown, first, second)
	}
	if a, b, ok := overlap(other.Paths, u.Paths); ok {
		if other.Name == u.Name {
			return conflict("give the apply items of the credential %s paths that do not overlap on %s: their paths %s and %s overlap",
				first, shown, accesskey.ShownValue(a, false), accesskey.ShownValue(b, false))
		}
		return conflict("give the credentials %s and %s paths that do not overlap on %s, or claim it in only one of them: their paths %s and %s overlap",
			first, second, shown, accesskey.ShownValue(a, false), accesskey.ShownValue(b, false))
	}
	return nil
}

// onlyMethodsDiffer reports whether a and b are uses of one credential with the same
// scheme, username, header and push refs ([SameRefs]), and methods that are not the
// same set.
func onlyMethodsDiffer(a, b *Use) bool {
	return a.Name == b.Name && a.Scheme == b.Scheme && a.Username == b.Username && strings.EqualFold(a.Header, b.Header) &&
		SameRefs(a.PushRefs, b.PushRefs) && !policy.SameMethods(a.Methods, b.Methods)
}

// SameRefs reports whether a and b list the same push refs, in any order: an apply
// item's push_refs. Nil lists none.
func SameRefs(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// checkPaths returns an error for a path of a credential's that is not in the policy's path grammar,
// a { or a } outside a segment {} among them, and for one [policy.UnclearPath] reports,
// which matches no request, as the server refuses it in a run configuration.
func checkPaths(name string, paths []string) error {
	for _, p := range paths {
		if !policy.ValidPath(p) {
			return fmt.Errorf("Write each credential path from /, with { and } only as the segment {} and * only at the end.\nThe path %s of credential %s is not in that form.", accesskey.ShownValue(p, true), accesskey.ShownName(name, false))
		}
		if policy.UnclearPath(p) {
			return fmt.Errorf("Remove the unclear parts from path %s of credential %s.\n"+
				"A path may have no empty, . or .. segment, backslash, %%2F, %%5C, %%2E or %%25; the proxy reads each segment up to its first ; or %%3B, takes each %%-code in either case, such as %%2f, and denies a control character too. "+
				"It denies every request whose path has one of these parts, so the path matches no request.", accesskey.ShownValue(p, true), accesskey.ShownName(name, false))
		}
	}
	return nil
}

// overlap returns a path of a and a path of b that one request path can match both of,
// such as /example-org/* and /example-org/harness.git/*, and whether there are any, as
// [policy.OverlapPaths] decides it in the policy's path grammar.
func overlap(a, b []string) (string, string, bool) {
	for _, x := range a {
		for _, y := range b {
			if policy.OverlapPaths(x, y) {
				return x, y, true
			}
		}
	}
	return "", "", false
}

var (
	nameShape   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)
	headerShape = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	envShape    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	// prefixShape is a key prefix's form: 1 to 32 characters of printable ASCII
	// without a space.
	prefixShape = regexp.MustCompile(`^[!-~]{1,32}$`)
)

// hosts are the hosts a token from Env or File is set on, and the most an adapter may
// claim: a model key's endpoint host, or the definition's Hosts.
func (d Definition) hosts() []string {
	if d.Format == "" {
		return d.Hosts
	}
	if host, ok := policy.EndpointHost(d.Endpoint); ok {
		return []string{host}
	}
	return nil
}

// KeyMatches reports whether a model key's value starts with one of prefixes, or
// prefixes is empty.
func KeyMatches(prefixes []string, value []byte) bool {
	return len(prefixes) == 0 || slices.ContainsFunc(prefixes, func(p string) bool { return bytes.HasPrefix(value, []byte(p)) })
}

// MaxClaimPayload is the most bytes of a JWT payload [AccountClaim] decodes, once
// decoded: it bounds what the gateway decodes of a model key's value each time it
// loads one. The claims of a subscription's token under the member account_claim points
// into were 8 members in a measured token.
const MaxClaimPayload = 8 << 10

// AccountClaim is the string at pointer, a JSON pointer (RFC 6901), in the JWT payload
// of value: the value of a model key's account header. The payload is the second of
// the value's three parts separated by dots, base64url with or without padding.
// AccountClaim checks no signature: the value comes from Qory Apiary, and the
// model provider checks the token. It reads the syntax of the whole payload, and
// decodes the member names of each object and the elements of each list on the
// pointer's way alone, each object with each member name once: a number out of range,
// invalid UTF-8 or a member name twice elsewhere in the payload does not count. Its
// error contains neither the value nor the claim: a value that is not three parts, a
// payload over [MaxClaimPayload] bytes once decoded, one that is no base64url or no JSON
// object, an object on the way with a member name twice, a pointer that reaches no
// string, and a string that is empty, is not UTF-8, starts or ends with a space or a
// tab, or has a control character, which a header value cannot have.
func AccountClaim(value []byte, pointer string) (string, error) {
	parts := bytes.SplitN(value, []byte("."), 4)
	if len(parts) != 3 {
		return "", errors.New("the value is not a JWT: it is not three parts separated by dots")
	}
	enc := bytes.TrimRight(parts[1], "=")
	if base64.RawURLEncoding.DecodedLen(len(enc)) > MaxClaimPayload {
		return "", fmt.Errorf("the value's JWT payload is over %d bytes", MaxClaimPayload)
	}
	payload := make([]byte, base64.RawURLEncoding.DecodedLen(len(enc)))
	defer clear(payload)
	n, err := base64.RawURLEncoding.Decode(payload, enc)
	if err != nil {
		return "", errors.New("the value's JWT payload is not base64url")
	}
	shown := accesskey.ShownValue(pointer, true)
	if !strings.HasPrefix(pointer, "/") {
		return "", fmt.Errorf("account_claim %s is not a JSON pointer", shown)
	}
	at := jsontext.Value(payload[:n])
	if _, ok := members(at, "", true); !ok {
		return "", errors.New("the value's JWT payload is not one JSON object with each member name once")
	}
	missing := fmt.Errorf("the value's JWT payload has no string at account_claim %s", shown)
	for _, token := range strings.Split(pointer[1:], "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch at.Kind() {
		case '{':
			next, ok := members(at, token, false)
			if !ok {
				return "", fmt.Errorf("the value's JWT payload has an object with a member name twice on the way to account_claim %s", shown)
			}
			if next == nil {
				return "", missing
			}
			at = next
		case '[':
			j, ok := arrayIndex(token)
			if !ok {
				return "", missing
			}
			if at = element(at, j); at == nil {
				return "", missing
			}
		default:
			return "", missing
		}
	}
	if at.Kind() != '"' {
		return "", missing
	}
	var claim string
	if err := jsonv2.Unmarshal(at, &claim); err != nil || claim == "" ||
		strings.HasPrefix(claim, " ") || strings.HasPrefix(claim, "\t") || strings.HasSuffix(claim, " ") || strings.HasSuffix(claim, "\t") ||
		strings.ContainsFunc(claim, func(r rune) bool { return r != '\t' && (r < 0x20 || (r >= 0x7f && r <= 0x9f)) }) {
		return "", fmt.Errorf("the string at account_claim %s in the value's JWT payload is empty, is not UTF-8, starts or ends with a space or a tab, or has a control character, which a header value cannot have", shown)
	}
	return claim, nil
}

// members reads the JSON object v, whose syntax is checked, its member names each once,
// and returns the value of its member name, nil when it has none, a slice of v. The
// values of the other members are read for their syntax alone, with invalid UTF-8 and
// a member name twice inside them taken. ok is false for v that is no object, has a
// member name twice, or, with whole, has anything after the object.
func members(v jsontext.Value, name string, whole bool) (jsontext.Value, bool) {
	d := jsontext.NewDecoder(bytes.NewReader(v), jsontext.AllowInvalidUTF8(true), jsontext.AllowDuplicateNames(true))
	if t, err := d.ReadToken(); err != nil || t.Kind() != '{' {
		return nil, false
	}
	seen := map[string]bool{}
	var found jsontext.Value
	for d.PeekKind() == '"' {
		t, err := d.ReadToken()
		if err != nil {
			return nil, false
		}
		// The token is valid until the next read.
		member := t.String()
		if seen[member] {
			return nil, false
		}
		seen[member] = true
		value, err := d.ReadValue()
		if err != nil {
			return nil, false
		}
		if member == name {
			end := int(d.InputOffset())
			found = v[end-len(value) : end]
		}
	}
	if t, err := d.ReadToken(); err != nil || t.Kind() != '}' {
		return nil, false
	}
	if whole {
		if _, err := d.ReadToken(); err != io.EOF {
			return nil, false
		}
		return v, true
	}
	return found, true
}

// element is the element i of the JSON list v, a slice of v; nil when v has fewer
// elements or does not read as a list.
func element(v jsontext.Value, i int) jsontext.Value {
	d := jsontext.NewDecoder(bytes.NewReader(v), jsontext.AllowInvalidUTF8(true), jsontext.AllowDuplicateNames(true))
	if t, err := d.ReadToken(); err != nil || t.Kind() != '[' {
		return nil
	}
	for j := 0; d.PeekKind() != ']' && d.PeekKind() != 0; j++ {
		value, err := d.ReadValue()
		if err != nil {
			return nil
		}
		if j == i {
			end := int(d.InputOffset())
			return v[end-len(value) : end]
		}
	}
	return nil
}

// arrayIndex is a JSON pointer's token read as an index of an array, RFC 6901: 0, or
// decimal digits that do not start with 0. ok is false for any other token.
func arrayIndex(token string) (int, bool) {
	if token == "" || len(token) > 9 || (len(token) > 1 && token[0] == '0') || strings.Trim(token, "0123456789") != "" {
		return 0, false
	}
	i, err := strconv.Atoi(token)
	return i, err == nil
}

// checkModelKey refuses a model key's definition that cannot be one: a format outside
// api-format.schema.json, an endpoint from which [policy.EndpointHost] reads no host,
// hosts, paths or placeholders beside the endpoint, a scheme the proxy does not
// implement, oauth beside another scheme than bearer, and key prefixes other than 1 to
// 4 of 1 to 32 characters of printable ASCII without a space, each once.
func (d Definition) checkModelKey() error {
	name := accesskey.ShownName(d.Name, false)
	schema, err := contracts.Compile("api-format.schema.json")
	if err != nil {
		return err
	}
	if err := schema.Validate(d.Format); err != nil {
		formats, err := apiFormats()
		if err != nil {
			return err
		}
		return fmt.Errorf("credential %s: set format to %s: %s is no API format Forager knows", name, formats, accesskey.ShownValue(d.Format, true))
	}
	if _, ok := policy.EndpointHost(d.Endpoint); !ok {
		return fmt.Errorf("credential %s: set endpoint to an https URL with a host and no user, query or fragment: Forager reads no host from it", name)
	}
	if strings.ContainsAny(d.Endpoint, "?#") {
		return fmt.Errorf("credential %s: set endpoint to an https URL with a host and no user, query or fragment: the endpoint has a query or a fragment", name)
	}
	if len(d.Hosts) > 0 || len(d.Paths) > 0 || len(d.Placeholders) > 0 {
		return fmt.Errorf("credential %s: remove hosts, paths and placeholders from the model key: the key is set on its endpoint's host, and the session gives the runtime the key's variable", name)
	}
	if err := (apply{Scheme: d.Scheme, Username: d.Username, Header: d.Header}).check(); err != nil {
		return fmt.Errorf("credential %s: %w", name, err)
	}
	if d.OAuth && d.Scheme != "bearer" {
		return fmt.Errorf("credential %s: remove oauth, or set the scheme to bearer: oauth marks a bearer alone", name)
	}
	if d.KeyPrefixes != nil && (len(d.KeyPrefixes) < 1 || len(d.KeyPrefixes) > 4) {
		return fmt.Errorf("credential %s: list 1 to 4 key prefixes, or none: the model key lists %d", name, len(d.KeyPrefixes))
	}
	for i, p := range d.KeyPrefixes {
		switch {
		case !prefixShape.MatchString(p):
			return fmt.Errorf("credential %s: write each key prefix as 1 to 32 characters of printable ASCII without a space: %s is not", name, accesskey.ShownValue(p, true))
		case slices.Contains(d.KeyPrefixes[:i], p):
			return fmt.Errorf("credential %s: list the key prefix %s once: the model key lists it twice", name, accesskey.ShownValue(p, true))
		}
	}
	return nil
}

// apiFormats is the enum of api-format.schema.json as a list, such as "anthropic-messages,
// openai-responses, openai-chat or gemini".
func apiFormats() (string, error) {
	doc, err := contracts.Document("api-format.schema.json")
	if err != nil {
		return "", err
	}
	m, _ := doc.(map[string]any)
	enum, _ := m["enum"].([]any)
	var ids []string
	for _, v := range enum {
		if id, ok := v.(string); ok {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return "", errors.New("api-format.schema.json has no enum of API formats")
	}
	last := len(ids) - 1
	return strings.Join(ids[:last], ", ") + " or " + ids[last], nil
}

// Check refuses a definition that cannot be one, before any run selects it.
func (d Definition) Check() error {
	if !nameShape.MatchString(d.Name) {
		return fmt.Errorf("the credential name %s is not 1 to 64 of a-z, 0-9, underscore, dot and dash", accesskey.ShownName(d.Name, true))
	}
	sources := 0
	for _, set := range []bool{d.Env != "", d.File != "", len(d.Adapter) > 0} {
		if set {
			sources++
		}
	}
	if sources != 1 {
		return fmt.Errorf("credential %s: exactly one of env, file and adapter says where the token comes from", accesskey.ShownName(d.Name, false))
	}
	if err := d.checkSteps(); err != nil {
		return err
	}
	if d.Format != "" {
		if d.Argument != "" && len(d.Adapter) == 0 {
			return fmt.Errorf("credential %s: an argument is an adapter's; env and file take none", accesskey.ShownName(d.Name, false))
		}
		if d.Argument != "" {
			if _, err := wholeMatch(d.Argument); err != nil {
				return fmt.Errorf("credential %s: argument: %w", accesskey.ShownName(d.Name, false), accesskey.ShownError(err))
			}
		}
		return d.checkModelKey()
	}
	if d.Endpoint != "" || d.OAuth || d.KeyPrefixes != nil {
		return fmt.Errorf("credential %s: add format to the credential, or remove endpoint, oauth and key_prefixes: only a model key has them", accesskey.ShownName(d.Name, false))
	}
	if d.Argument != "" {
		if _, err := wholeMatch(d.Argument); err != nil {
			return fmt.Errorf("credential %s: argument: %w", accesskey.ShownName(d.Name, false), accesskey.ShownError(err))
		}
	}
	for _, p := range d.Placeholders {
		if !envShape.MatchString(p) {
			return fmt.Errorf("credential %s: the placeholder %s is not a variable's name", accesskey.ShownName(d.Name, false), accesskey.ShownName(p, true))
		}
	}
	if len(d.Adapter) > 0 {
		if err := checkPaths(d.Name, d.Paths); err != nil {
			return err
		}
		if d.Scheme != "" || d.Username != "" || d.Header != "" {
			return fmt.Errorf("credential %s: an adapter says how its token is used; the scheme is not the definition's to give", accesskey.ShownName(d.Name, false))
		}
		return nil
	}
	if d.Argument != "" {
		return fmt.Errorf("credential %s: an argument is an adapter's; env and file take none", accesskey.ShownName(d.Name, false))
	}
	if len(d.Hosts) == 0 {
		return fmt.Errorf("credential %s: a token from env or file needs the hosts it is for", accesskey.ShownName(d.Name, false))
	}
	if err := checkPaths(d.Name, d.Paths); err != nil {
		return err
	}
	return apply{Hosts: d.Hosts, Scheme: d.Scheme, Username: d.Username, Header: d.Header}.check()
}

// checkSteps refuses steps on a model key, a value other than read, and steps on a
// definition without paths: an adapter's answer then claims paths within them, so the
// proxy sets the token on a step's request only on the paths of the machine's
// definition. Each refusal has the fix alone on its first line, which stays within 100
// characters with a name of 64 characters, and the reason on a second line.
func (d Definition) checkSteps() error {
	name := accesskey.ShownName(d.Name, false)
	switch {
	case d.Steps == "":
		return nil
	case d.Format != "":
		return fmt.Errorf("credential %s: remove steps\na model key never reaches a step", name)
	case d.Steps != "read":
		return fmt.Errorf("credential %s: set steps to read\nread is the one value of steps; or remove steps", name)
	case len(d.Paths) == 0:
		return fmt.Errorf("credential %s: add paths\na step gets the credential only on its paths; or remove steps", name)
	}
	return nil
}

// check refuses a run's argument the definition does not provide for.
func (d Definition) check(argument string) error {
	if err := d.Check(); err != nil {
		return err
	}
	switch {
	case d.Argument == "" && argument != "":
		return fmt.Errorf("credential %s takes no argument and the policy gives %s", accesskey.ShownName(d.Name, false), accesskey.ShownName(argument, true))
	case d.Argument != "":
		re, err := wholeMatch(d.Argument)
		if err != nil {
			return fmt.Errorf("credential %s: argument: %w", accesskey.ShownName(d.Name, false), accesskey.ShownError(err))
		}
		if !re.MatchString(argument) {
			return fmt.Errorf("credential %s: the argument %s is not one the machine provides for", accesskey.ShownName(d.Name, false), accesskey.ShownName(argument, true))
		}
	}
	return nil
}

// wholeMatch compiles pattern as a run's argument is matched: anchored, so an argument
// matches only when the pattern matches all of it. The error of a pattern that does not
// compile alone is that one's; one that compiles alone and not anchored, such as a\Q,
// whose quote takes the anchor's closing in, has the anchored form's.
func wholeMatch(pattern string) (*regexp.Regexp, error) {
	if _, err := regexp.Compile(pattern); err != nil {
		return nil, err
	}
	return regexp.Compile(`^(?:` + pattern + `)$`)
}

// answer is an adapter's answer, or what Env and File amount to.
type answer struct {
	Version      int       `json:"version"`
	Token        string    `json:"token"`
	ExpiresAt    time.Time `json:"expires_at"`
	Apply        []apply   `json:"apply"`
	Placeholders []string  `json:"placeholders"`
}

type apply struct {
	Hosts    []string `json:"hosts"`
	Scheme   string   `json:"scheme"`
	Username string   `json:"username"`
	Header   string   `json:"header"`
	Token    string   `json:"token"`
	Paths    []string `json:"paths"`
	Methods  []string `json:"methods"`
	PushRefs []string `json:"push_refs"`
}

func (a apply) check() error {
	switch a.Scheme {
	case "bearer":
	case "basic":
		if a.Username == "" || strings.ContainsAny(a.Username, ": \t\r\n") {
			return errors.New("the scheme basic needs a username without a colon or a space")
		}
	case "header":
		if !headerShape.MatchString(a.Header) {
			return errors.New("the scheme header needs a header's name")
		}
	default:
		return fmt.Errorf("the scheme %s is not bearer, basic or header", accesskey.ShownValue(a.Scheme, true))
	}
	return nil
}

// shape is everything of an answer but its tokens, which is what a renewal must leave
// as it was. The methods and the push refs of an item count in any order.
func (a *answer) shape() string {
	var b strings.Builder
	for _, u := range a.Apply {
		methods := slices.Clone(u.Methods)
		slices.Sort(methods)
		refs := slices.Clone(u.PushRefs)
		slices.Sort(refs)
		fmt.Fprintf(&b, "%q %s %s %s %q %q %q\n", u.Hosts, u.Scheme, u.Username, u.Header, u.Paths, methods, refs)
	}
	return b.String()
}

// held is one credential, held for a run.
type held struct {
	def      Definition
	argument string
	report   func(string)
	// panics gets a panic of the renewal's goroutines.
	panics func(string)
	shape  string
	// shapes are the key shapes masked replaces; nil is mask.Shapes.
	shapes []mask.Shape
	// placeholders are the definition's placeholders and then the adapter's, each once.
	placeholders []string
	// group is the key group of an API credential from the server; empty for every
	// other credential.
	group string
	// value, for a credential from the server, returns its opened value; nil for the
	// machine's. onRejected, for a value from the server with expires_at, is called on a
	// host's 401; nil for every other.
	value      func() []byte
	onRejected func()

	mu      sync.Mutex
	tokens  []string
	expires time.Time
	asked   time.Time
	stale   bool
	wake    chan struct{}
	done    chan struct{}
	once    sync.Once
}

func (h *held) token(i int) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.def.File != "" {
		// A file is read when it is used: whatever rotates it needs to tell no one.
		// A model key's token that starts with none of its prefixes is not taken: the
		// token read before stays.
		if b, err := os.ReadFile(h.def.File); err == nil {
			if t := strings.TrimSpace(string(b)); t != "" && KeyMatches(h.def.KeyPrefixes, []byte(t)) {
				return t
			}
		}
	}
	return h.tokens[i]
}

func (h *held) set(a *answer) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.tokens = h.tokens[:0]
	for _, u := range a.Apply {
		t := u.Token
		if t == "" {
			t = a.Token
		}
		h.tokens = append(h.tokens, t)
	}
	h.expires, h.asked, h.stale = a.ExpiresAt, time.Now(), false
}

func (h *held) rejected() {
	if h.onRejected != nil {
		h.onRejected()
		return
	}
	h.mu.Lock()
	h.stale = true
	wake := h.wake
	h.mu.Unlock()
	if wake != nil {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

func (h *held) stop() { h.once.Do(func() { close(h.done) }) }

// renew asks an adapter again before its token expires and after a host refused it. A
// renewal that fails, or that answers with other hosts, schemes, paths or methods, leaves the
// token as it was and is reported: what a run reaches is fixed when it starts. A
// renewal that panics is reported as [routine.Do] reports one, and the next waits as
// one after a failed renewal does.
func (h *held) renew() {
	if len(h.def.Adapter) == 0 {
		return
	}
	h.mu.Lock()
	h.wake = make(chan struct{}, 1)
	h.mu.Unlock()
	for routine.Do(h.panics, h.renewals) {
		h.mu.Lock()
		h.asked, h.stale = time.Now(), false
		h.mu.Unlock()
	}
}

// renewals renews the token until the credential is let go of.
func (h *held) renewals() {
	for {
		h.mu.Lock()
		wait := time.Until(h.expires.Add(-RenewBefore))
		if h.expires.IsZero() {
			wait = 24 * time.Hour
		}
		if least := time.Until(h.asked.Add(RetryWait)); h.stale || wait < least {
			wait = max(least, 0)
		}
		h.mu.Unlock()
		select {
		case <-h.done:
			return
		case <-h.wake:
			continue
		case <-time.After(wait):
		}
		ctx, cancel := context.WithCancel(context.Background())
		routine.Go(h.panics, func() {
			select {
			case <-h.done:
				cancel()
			case <-ctx.Done():
			}
		})
		a, err := h.ask(ctx)
		cancel()
		switch {
		case err != nil:
			h.report(h.masked(fmt.Sprintf("credential %s was not renewed: %v", accesskey.ShownName(h.def.Name, false), err)))
		case a.shape() != h.shape:
			h.report(fmt.Sprintf("credential %s was not renewed: the adapter answered with other hosts, schemes, paths or methods than when the run started", accesskey.ShownName(h.def.Name, false)))
		default:
			h.set(a)
			continue
		}
		h.mu.Lock()
		h.asked, h.stale = time.Now(), false
		h.mu.Unlock()
	}
}

// prefixError is the error of a model key's token that starts with none of its
// prefixes. It never contains the token.
func (d Definition) prefixError() error {
	shown := make([]string, len(d.KeyPrefixes))
	for i, p := range d.KeyPrefixes {
		shown[i] = accesskey.ShownValue(p, true)
	}
	return fmt.Errorf("give the model key %s a token that starts with %s, its key_prefixes: the token starts with none of them", accesskey.ShownName(d.Name, false), strings.Join(shown, " or "))
}

// masked is s with *** in place of a match of the run's key shapes and of each token the
// gateway holds for the credential, such as the one a renewal would replace: an
// adapter's line may contain a key. The masker's copies are overwritten before it
// returns.
func (h *held) masked(s string) string {
	m := mask.New()
	if h.shapes != nil {
		m = mask.NewWith(h.shapes)
	}
	defer m.Clear()
	h.mu.Lock()
	for _, t := range h.tokens {
		m.AddSecret([]byte(t))
	}
	h.mu.Unlock()
	return m.Replace(s)
}

// schemaFailures is where an answer fails credential.schema.json and how, from the
// validation error's tree: each failing location, a JSON pointer, and the keyword that
// failed, such as "/apply/0/header fails pattern", sorted, each once, the first
// maxFailures and then how many more. The schema's text quotes the value it refused,
// which can be the token, so none of it is printed. The keyword is the first of the
// error kind's KeywordPath, a keyword of the schema such as pattern, never a value.
// A location has only array indexes and the member names the schema defines: it stops
// before any other name, which the answer chose and which can be a token. A pointer
// of must_understand that fails is at its index, such as /must_understand/0, so the
// pointer is never in the location.
func schemaFailures(err error, schema any) string {
	known := map[string]bool{}
	var names func(any)
	names = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if props, ok := v["properties"].(map[string]any); ok {
				for name := range props {
					known[name] = true
				}
			}
			for _, item := range v {
				names(item)
			}
		case []any:
			for _, item := range v {
				names(item)
			}
		}
	}
	names(schema)
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return "the answer fails it"
	}
	var out []failure
	seen := map[string]bool{}
	var leaves func(*jsonschema.ValidationError)
	leaves = func(e *jsonschema.ValidationError) {
		if len(e.Causes) > 0 {
			for _, c := range e.Causes {
				leaves(c)
			}
			return
		}
		f := failure{keyword: "the schema"}
		for _, part := range e.InstanceLocation {
			if !known[part] && !isIndex(part) {
				break
			}
			f.at = append(f.at, part)
		}
		if k := e.ErrorKind.KeywordPath(); len(k) > 0 {
			f.keyword = k[0]
		}
		if line := f.line(); !seen[line] {
			seen[line] = true
			out = append(out, f)
		}
	}
	leaves(ve)
	// Array indexes compare as numbers, so hosts/2 comes before hosts/10.
	slices.SortFunc(out, func(a, b failure) int {
		for i := 0; i < len(a.at) && i < len(b.at); i++ {
			x, y := a.at[i], b.at[i]
			if isIndex(x) && isIndex(y) && len(x) != len(y) {
				return len(x) - len(y)
			}
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
		if len(a.at) != len(b.at) {
			return len(a.at) - len(b.at)
		}
		return strings.Compare(a.keyword, b.keyword)
	})
	lines := make([]string, 0, maxFailures)
	for _, f := range out[:min(len(out), maxFailures)] {
		lines = append(lines, f.line())
	}
	if len(out) > maxFailures {
		return fmt.Sprintf("%s and %d more", strings.Join(lines, "; "), len(out)-maxFailures)
	}
	return strings.Join(lines, "; ")
}

// failure is one place an answer fails the schema: its location and the keyword.
type failure struct {
	at      []string
	keyword string
}

// line is how the error lists f: "/apply/0/header fails pattern".
func (f failure) line() string { return "/" + strings.Join(f.at, "/") + " fails " + f.keyword }

// isIndex reports whether a location's part is an array index: digits only.
func isIndex(part string) bool { return part != "" && strings.Trim(part, "0123456789") == "" }

// maxFailures is how many places an error of the answer lists: the answer can have
// any number, and the error's size stays the same.
const maxFailures = 5

// ask gets the token from where the definition says.
func (h *held) ask(ctx context.Context) (*answer, error) {
	d := h.def
	static := func(token string) (*answer, error) {
		if token == "" {
			return nil, errors.New("the token is empty")
		}
		if !KeyMatches(d.KeyPrefixes, []byte(token)) {
			return nil, d.prefixError()
		}
		return &answer{Version: 1, Token: token, Apply: []apply{{Hosts: d.hosts(), Scheme: d.Scheme, Username: d.Username, Header: d.Header, Paths: d.Paths}}}, nil
	}
	switch {
	case d.Env != "":
		return static(os.Getenv(d.Env))
	case d.File != "":
		b, err := os.ReadFile(d.File)
		if err != nil {
			return nil, accesskey.ShownError(err)
		}
		return static(strings.TrimSpace(string(b)))
	}
	ctx, cancel := context.WithTimeout(ctx, adapterWait)
	defer cancel()
	args := make([]string, len(d.Adapter)-1)
	for i, a := range d.Adapter[1:] {
		args[i] = strings.ReplaceAll(a, "${argument}", h.argument)
	}
	// The adapter's path as a message prints it.
	path := accesskey.ShownValue(d.Adapter[0], false)
	cmd := exec.CommandContext(ctx, d.Adapter[0], args...)
	// The access key's variables are Forager's, and no credential program's.
	cmd.Env = accesskey.WithoutVariables(os.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		// What an adapter prints is its own to word, and a line of it is worth the
		// reader's time; its output is never the token, which goes to stdout.
		line, _, _ := strings.Cut(strings.TrimSpace(stderr.String()), "\n")
		return nil, fmt.Errorf("the adapter %s: %w: %s", path, accesskey.ShownError(err), accesskey.ShownValue(h.masked(line), false))
	}
	doc, err := contracts.Decode("answer.json", stdout.Bytes())
	if err != nil {
		return nil, fmt.Errorf("the adapter %s did not print a JSON document: %w", path, accesskey.ShownError(err))
	}
	schema, err := contracts.Compile("credential.schema.json")
	if err != nil {
		return nil, err
	}
	if err := schema.Validate(doc); err != nil {
		// The schema's error quotes the value it refused, which can be the token.
		document, _ := contracts.Document("credential.schema.json")
		return nil, fmt.Errorf("Fix the output of the adapter %s to match credential.schema.json: %s", path, schemaFailures(err, document))
	}
	// encoding/json/v2 matches member names by exact case: a member such as TOKEN is
	// one the schema does not define, and sets no field. Its error can quote a member
	// name in the adapter's output, which can be the token, so none of it is printed.
	// Past the schema, only expires_at can fail to decode: a time the schema's
	// date-time takes and time.Time does not, such as a lower-case t or a second of 60.
	var a answer
	if err := jsonv2.Unmarshal(stdout.Bytes(), &a); err != nil {
		var syn *jsontext.SyntacticError
		if errors.As(err, &syn) {
			return nil, fmt.Errorf("Fix the adapter's output: one JSON object in UTF-8, each member name once\n"+
				"the output of the adapter %s does not decode", path)
		}
		return nil, fmt.Errorf("Write expires_at as RFC 3339 with an upper-case T and Z, seconds 00 to 59\n"+
			"the output of the adapter %s has an expires_at that is no time", path)
	}
	if d.Format != "" && len(a.Placeholders) > 0 {
		return nil, fmt.Errorf("remove placeholders from the output of the adapter %s: the model key %s takes none, since the session gives the runtime the key's variable", path, accesskey.ShownName(d.Name, false))
	}
	for _, u := range a.Apply {
		if err := u.check(); err != nil {
			return nil, fmt.Errorf("the adapter %s: %w", path, err)
		}
		if u.Token == "" && a.Token == "" {
			return nil, fmt.Errorf("the adapter %s gave no token for %v", path, u.Hosts)
		}
		if d.Format != "" {
			// A model key is set as its definition says, which the session chooses the
			// runtime's variable by.
			if u.Scheme != d.Scheme || u.Username != d.Username || !strings.EqualFold(u.Header, d.Header) {
				return nil, fmt.Errorf("set the model key %s in the output of the adapter %s with the scheme, header and username of its definition: the output has others", accesskey.ShownName(d.Name, false), path)
			}
			token := u.Token
			if token == "" {
				token = a.Token
			}
			if !KeyMatches(d.KeyPrefixes, []byte(token)) {
				return nil, d.prefixError()
			}
		}
		// What the machine's definition says is the most an adapter may claim.
		for _, host := range u.Hosts {
			if hosts := d.hosts(); len(hosts) > 0 && !slices.ContainsFunc(hosts, func(entry string) bool { return policy.Covers(entry, host) }) {
				return nil, fmt.Errorf("the adapter %s claims %s, above the hosts the machine gives it", path, host)
			}
		}
		if len(d.Paths) > 0 {
			if u.Paths == nil {
				return nil, fmt.Errorf("the adapter %s claims every path of %v, above the paths the machine gives it", path, u.Hosts)
			}
			for _, p := range u.Paths {
				if !slices.ContainsFunc(d.Paths, func(entry string) bool { return policy.CoversPath(entry, p) }) {
					return nil, fmt.Errorf("the adapter %s claims the path %s, above the paths the machine gives it", path, accesskey.ShownValue(p, false))
				}
			}
		}
	}
	return &a, nil
}
