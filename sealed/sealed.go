// Package sealed opens the answer to the contract's secrets request: the values of a
// run configuration's credentials, sealed with HPKE base mode to an access key and
// signed under the server's key (contracts/forager/v1, §The server, Secrets).
//
// [Open] checks and opens an answer in the contract's order: a suite other than
// [Suite] first, then the answer against secrets-answer.schema.json, decoded strictly;
// the signature under the pinned apiary_public_key; the access key id, the run id and
// the run configuration's digest against the caller's; exp against the caller's clock;
// the open, crypto/hpke with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM,
// with info and aad built from the caller's values alone; and the plaintext against
// sealed-plaintext.schema.json and against the request. Each refusal wraps one of the
// Err values of this package, so a caller distinguishes them with errors.Is. No error
// contains a value, and a credential's name in an error goes through
// [accesskey.ShownName].
//
// What opens is [Values]: each value by its credential's name, stored as bytes and
// never as a Go string, since a Go string cannot be overwritten. A Values formats as
// its count whatever the verb, and marshals as text to the same. Its map is reached
// only through a func-typed field, which fmt prints as an address, so a Values printed
// by reflection, as an unexported field of a struct say, contains no value either.
// [Value] and [Sealing] are built the same way. [Values.Clear] overwrites every byte.
//
// This package clears every buffer it allocates for a value: the plaintext the open
// returns and the raw JSON of each value when [Open] returns, each value's bytes when
// [Values.Clear] runs, and the plaintext [Seal] builds, which [Sealing.Plaintext] sizes
// up front so that append never copies it. Copies outside this package remain
// uncleared: the bytes the caller passes in (the answer to Open, which contains only
// ciphertext, and each value to [NewValue]) and any copy the caller makes; the access
// key's X25519 scalar inside crypto/ecdh's private key and the key schedule of the
// crypto/hpke context, including the AEAD key; and any buffer encoding/json/v2
// allocates while it decodes the plaintext.
//
// [Seal] is the server's side, for a receiver and the tests: it seals the values to an
// access key's public key with a fresh ephemeral key and signs the envelope.
package sealed

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"time"
)

// Suite is the envelope's suite on the wire: RFC 9180 base mode with DHKEM(X25519,
// HKDF-SHA256), HKDF-SHA256 and AES-256-GCM.
const Suite = "x25519-sha256-aes256gcm"

// The identifiers of the suite's three parts, as RFC 9180 numbers them and as info
// contains them.
const (
	KEMID  = 0x0020
	KDFID  = 0x0001
	AEADID = 0x0002
)

// The domain strings of info and of the envelope's signed message.
const (
	InfoDomain     = "qory secrets v1"
	EnvelopeDomain = "qory envelope v1"
)

// The bounds of the contract.
const (
	// MaxAnswer is the largest secrets answer, 5 MiB.
	MaxAnswer = 5 << 20
	// MaxCredentials is how many credentials a request lists at most, and so how many
	// values a plaintext has.
	MaxCredentials = 16
	// MaxSessionSecrets is how many session secrets a request lists at most, and so how
	// many session values a plaintext has: a run's 128 names, its variables and its
	// session secrets together.
	MaxSessionSecrets = 128
	// MaxValueBytes is the largest value, in bytes of UTF-8.
	MaxValueBytes = 16384
	// Lifetime is how far after its clock the server sets exp, in seconds.
	Lifetime = 600
	// ExpiredAfter is how long after exp an envelope still opens, in seconds, and
	// AheadBy how far ahead of the clock exp may lie.
	ExpiredAfter = 300
	AheadBy      = 900
)

// The refusals of [Open]. Each error Open returns wraps exactly one of them.
var (
	// ErrRequest is a call whose access key, run id, digest, credentials or session
	// secrets are outside the contract's forms, or a sealing outside them: no answer is
	// read.
	ErrRequest = errors.New("the secrets request is not one the contract allows")
	// ErrAnswer is an answer that is not one secrets-answer.schema.json accepts,
	// decoded strictly: a member twice or unknown, an exp with a sign, fraction or
	// exponent, a binary value not in strict base64url, or the wrong length.
	ErrAnswer = errors.New("the secrets answer is not one secrets-answer.schema.json accepts")
	// ErrSuite is an envelope of a suite other than [Suite].
	ErrSuite = errors.New("the envelope's suite is not " + Suite)
	// ErrSignature is an envelope whose sig does not verify under the pin.
	ErrSignature = errors.New("the envelope's sig does not verify under the pinned apiary_public_key")
	// ErrAccessKey is an envelope sealed to another access key id.
	ErrAccessKey = errors.New("the envelope is sealed to another access key")
	// ErrRun is an envelope for another run id.
	ErrRun = errors.New("the envelope is for another run")
	// ErrDigest is an envelope, or a plaintext, for another run configuration digest.
	ErrDigest = errors.New("the envelope is for another run configuration")
	// ErrExpired is an exp more than [ExpiredAfter] seconds past.
	ErrExpired = errors.New("the envelope's exp is more than 300 seconds past")
	// ErrAhead is an exp more than [AheadBy] seconds ahead.
	ErrAhead = errors.New("the envelope's exp is more than 900 seconds ahead")
	// ErrOpen is an envelope that does not open with the access key, info and aad
	// built from the caller's values: a wrong aad, a wrong info, another recipient or
	// an altered ct.
	ErrOpen = errors.New("the envelope does not open with the access key")
	// ErrPlaintext is a plaintext that is not one sealed-plaintext.schema.json
	// accepts, or whose credentials or values are out of order.
	ErrPlaintext = errors.New("the plaintext is not one sealed-plaintext.schema.json accepts")
	// ErrCredentials is a plaintext whose credentials, or session secrets, are not the
	// set requested.
	ErrCredentials = errors.New("the plaintext lists other credentials than the request")
	// ErrNotRequested is a value for a credential, or a session secret, the request did
	// not ask for.
	ErrNotRequested = errors.New("the plaintext has a value for a credential the request did not ask for")
	// ErrMissing is a requested credential, or session secret, without a value.
	ErrMissing = errors.New("the plaintext has no value for a credential the request asked for")
	// ErrTwice is a credential, or a session secret, with two values.
	ErrTwice = errors.New("the plaintext has two values for one credential")
	// ErrValue is a value that is not 1 to [MaxValueBytes] bytes of UTF-8 without a NUL.
	ErrValue = errors.New("a value is not 1 to 16384 bytes of UTF-8 without a NUL")
)

// refuse wraps one of the Err values with a detail. The detail contains identifiers alone
// and never a value.
func refuse(err error, format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{err}, a...)...)
}

// Values are the values an envelope opened to, by credential name, stored as bytes,
// with when each expires and where it is set, and the values of its session secrets,
// by name, which never expire. A Values formats as its count whatever
// the verb, and marshals as text to the same. The store is returned by a func, so fmt
// printing a Values by reflection, as an unexported field of a struct, prints the
// func's address alone. The zero Values has none.
type Values struct {
	m func() *store
}

// store is what a Values keeps: each value's bytes and meta, by credential name, and
// each session value's bytes, by session secret.
type store struct {
	values  map[string][]byte
	metas   map[string]meta
	session map[string][]byte
}

// Apply is one item of a value's apply, sealed-plaintext.schema.json: the hosts the
// value is set on, how, on which paths, nil for every path, with which HTTP methods,
// nil for every method, and the refs a push through it may change, nil for none.
type Apply struct {
	Hosts                    []string
	Scheme, Username, Header string
	Paths                    []string
	Methods                  []string
	PushRefs                 []string
}

// Value returns the value of a credential and whether the envelope had one. The bytes
// are the stored ones, not a copy: the caller keeps no copy past its use, and
// [Values.Clear] overwrites them.
func (v Values) Value(credential string) ([]byte, bool) {
	if v.m == nil {
		return nil, false
	}
	b, ok := v.m().values[credential]
	return b, ok
}

// Session returns the value of a session secret and whether the envelope had one. The
// bytes are the stored ones, not a copy: the caller keeps no copy past its use, and
// [Values.Clear] overwrites them.
func (v Values) Session(name string) ([]byte, bool) {
	if v.m == nil {
		return nil, false
	}
	b, ok := v.m().session[name]
	return b, ok
}

// SessionSecrets returns the names of the session secrets stored, sorted.
func (v Values) SessionSecrets() []string {
	if v.m == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(v.m().session))
}

// ExpiresAt returns when the value of a credential stops working, and whether the
// plaintext gave it expires_at.
func (v Values) ExpiresAt(credential string) (time.Time, bool) {
	if v.m == nil {
		return time.Time{}, false
	}
	m := v.m().metas[credential]
	return m.expires, m.hasExpires
}

// Apply returns a copy of where the value of a credential is set, and whether the
// plaintext gave it apply.
func (v Values) Apply(credential string) ([]Apply, bool) {
	if v.m == nil {
		return nil, false
	}
	m := v.m().metas[credential]
	if m.apply == nil {
		return nil, false
	}
	out := make([]Apply, len(m.apply))
	for i, a := range m.apply {
		out[i] = Apply{Hosts: slices.Clone(a.Hosts), Scheme: a.Scheme, Username: a.Username, Header: a.Header, Paths: slices.Clone(a.Paths), Methods: slices.Clone(a.Methods), PushRefs: slices.Clone(a.PushRefs)}
	}
	return out, true
}

// Replace puts the value of a credential that from has, with its expires_at and apply,
// in place of the one v has: the old bytes are overwritten with zeros, and from no
// longer has the value, so clearing from leaves v's. It reports whether from had a value
// for the credential; without one, v is as it was. When from is v, the value is in
// place already, and Replace changes nothing.
func (v Values) Replace(credential string, from Values) bool {
	b, ok := from.Value(credential)
	if !ok || v.m == nil {
		return false
	}
	src, dst := from.m(), v.m()
	if src == dst {
		return true
	}
	if old, ok := dst.values[credential]; ok {
		clear(old)
	}
	dst.values[credential], dst.metas[credential] = b, src.metas[credential]
	delete(src.values, credential)
	delete(src.metas, credential)
	return true
}

// Drop overwrites the value of a credential with zeros and drops it, with its
// expires_at and apply.
func (v Values) Drop(credential string) {
	if v.m == nil {
		return
	}
	s := v.m()
	clear(s.values[credential])
	delete(s.values, credential)
	delete(s.metas, credential)
}

// Credentials returns the names of the credentials stored, sorted.
func (v Values) Credentials() []string {
	if v.m == nil {
		return nil
	}
	out := make([]string, 0, len(v.m().values))
	for name := range v.m().values {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// Len returns how many values of credentials are stored; [Values.SessionSecrets] are
// the session values.
func (v Values) Len() int {
	if v.m == nil {
		return 0
	}
	return len(v.m().values)
}

// Clear overwrites every value's bytes with zeros and drops them, the session values'
// among them.
func (v Values) Clear() {
	if v.m == nil {
		return
	}
	s := v.m()
	for name, b := range s.values {
		clear(b)
		delete(s.values, name)
		delete(s.metas, name)
	}
	for name, b := range s.session {
		clear(b)
		delete(s.session, name)
	}
}

// String returns how many values are stored, the session values among them, and
// nothing of them.
func (v Values) String() string {
	n := v.Len()
	if v.m != nil {
		n += len(v.m().session)
	}
	if n != 1 {
		return strconv.Itoa(n) + " sealed values"
	}
	return "1 sealed value"
}

// GoString returns what String returns.
func (v Values) GoString() string { return v.String() }

// Format writes what String returns, whatever the verb.
func (v Values) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, v.String()) }

// MarshalText returns what String returns, so a structured log or a JSON document of a
// Values shows its count.
func (v Values) MarshalText() ([]byte, error) { return []byte(v.String()), nil }
