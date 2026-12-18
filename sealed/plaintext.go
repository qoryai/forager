package sealed

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
)

// plainDocument is the plaintext as it is decoded. Each value stays the raw JSON string
// until it is unquoted into bytes of this package, so no value becomes a Go string.
type plainDocument struct {
	Version          jsontext.Value  `json:"version"`
	RunConfiguration *string         `json:"run_configuration"`
	Credentials      *[]string       `json:"credentials"`
	Values           *[]plainValue   `json:"values"`
	SessionSecrets   *[]string       `json:"session_secrets"`
	SessionValues    *[]plainSession `json:"session_values"`
}

// plainSession is one item of session_values: a session secret's name and its value.
type plainSession struct {
	SessionSecret *string        `json:"session_secret"`
	Value         jsontext.Value `json:"value"`
}

type plainValue struct {
	Credential *string        `json:"credential"`
	Value      jsontext.Value `json:"value"`
	ExpiresAt  jsontext.Value `json:"expires_at"`
	Apply      jsontext.Value `json:"apply"`
}

// plainApply is one item of a value's apply as it is decoded: a member the schema does
// not define, token among them, is refused.
type plainApply struct {
	Hosts    []string `json:"hosts"`
	Scheme   string   `json:"scheme"`
	Username string   `json:"username"`
	Header   string   `json:"header"`
	Paths    []string `json:"paths"`
	Methods  []string `json:"methods"`
	PushRefs []string `json:"push_refs"`
}

// meta is what a value has beside its bytes: when it expires, with hasExpires false
// when the plaintext has no expires_at, so that 0001-01-01T00:00:00Z is a time and not
// an absence; and where it is set, nil when the plaintext has no apply.
type meta struct {
	expires    time.Time
	hasExpires bool
	apply      []Apply
}

// plaintextSchema is sealed-plaintext.schema.json, compiled once.
var plaintextSchema = sync.OnceValues(func() (*jsonschema.Schema, error) { return contracts.Compile("sealed-plaintext.schema.json") })

// readMeta reads a value's expires_at and apply, raw as the plaintext has them. They
// contain no secret, so the schema checks them: a plaintext of one credential, this
// value's members beside a stand-in value, keeps the validator from every value's
// bytes. An apply that does not decode into its items, a member twice or unknown, is
// refused before the schema.
func readMeta(credential string, expiresAt, apply jsontext.Value) (meta, bool) {
	var m meta
	if expiresAt == nil && apply == nil {
		return m, true
	}
	var items []plainApply
	if apply != nil && jsonv2.Unmarshal(apply, &items, jsonv2.RejectUnknownMembers(true)) != nil {
		return m, false
	}
	doc := []byte(`{"version":1,"run_configuration":"sha256=0000000000000000000000000000000000000000000000000000000000000000","credentials":[`)
	doc, _ = jsontext.AppendQuote(doc, credential)
	doc = append(doc, `],"values":[{"credential":`...)
	doc, _ = jsontext.AppendQuote(doc, credential)
	doc = append(doc, `,"value":"stand-in"`...)
	if expiresAt != nil {
		doc = append(append(doc, `,"expires_at":`...), expiresAt...)
	}
	if apply != nil {
		doc = append(append(doc, `,"apply":`...), apply...)
	}
	doc = append(doc, "}]}"...)
	schema, err := plaintextSchema()
	if err != nil {
		return m, false
	}
	decoded, err := contracts.Decode("plaintext.json", doc)
	if err != nil || schema.Validate(decoded) != nil {
		return m, false
	}
	if expiresAt != nil {
		var text string
		if jsonv2.Unmarshal(expiresAt, &text) != nil {
			return m, false
		}
		t, ok := parseTime(text)
		if !ok {
			return m, false
		}
		m.expires, m.hasExpires = t, true
	}
	if apply != nil {
		m.apply = make([]Apply, len(items))
		for i, a := range items {
			m.apply[i] = Apply(a)
		}
	}
	return m, true
}

// parseTime reads an RFC 3339 date-time the schema's format accepts: t and z in either
// case, a fraction of any length, and a leap second, read as the second before it.
func parseTime(text string) (time.Time, bool) {
	b := []byte(text)
	if len(b) > 10 {
		b[10] = 'T'
	}
	if n := len(b); n > 0 && b[n-1] == 'z' {
		b[n-1] = 'Z'
	}
	if len(b) > 19 && string(b[17:19]) == "60" {
		b[17], b[18] = '5', '9'
	}
	t, err := time.Parse(time.RFC3339Nano, string(b))
	return t, err == nil
}

// plain is a plaintext as [readPlaintext] reads it: the digest, the credentials, each
// value's credential, bytes and meta, the session secrets, and each session value's
// name and bytes, in the plaintext's order.
type plain struct {
	digest                    string
	credentials, names        []string
	values                    [][]byte
	metas                     []meta
	sessionSecrets, sessNames []string
	sessValues                [][]byte
}

// clear overwrites every value p holds.
func (p plain) clear() {
	clearAll(p.values)
	clearAll(p.sessValues)
}

// readPlaintext reads a plaintext and checks it against sealed-plaintext.schema.json:
// one JSON object with each member name once and no member the schema does not define,
// version 1, the digest, and credentials with values, session_secrets with
// session_values, or both pairs. credentials lists 1 to [MaxCredentials] names, each
// once and in the grammar, and values 1 to [MaxCredentials] values, each a credential
// in the grammar and a string, with an optional expires_at and apply as [readMeta]
// reads them. session_secrets lists 1 to [MaxSessionSecrets] variable names, each once,
// and session_values 1 to [MaxSessionSecrets] values, each a variable name and a
// string. Anything else is [ErrPlaintext]. A value that is not 1 to [MaxValueBytes]
// bytes or contains a NUL is [ErrValue]; a session value may contain CR and LF. The
// schema's rules for the values are checked here and not by the validator, which would
// decode every value into a Go string. On an error it has cleared every value it read.
func readPlaintext(pt []byte) (plain, error) {
	var d plainDocument
	if jsonv2.Unmarshal(pt, &d, jsonv2.RejectUnknownMembers(true)) != nil {
		clearDocument(&d)
		return plain{}, ErrPlaintext
	}
	defer clearDocument(&d)
	creds, sess := d.Credentials != nil, d.SessionSecrets != nil
	if string(d.Version) != "1" || d.RunConfiguration == nil || creds != (d.Values != nil) || sess != (d.SessionValues != nil) || !creds && !sess {
		return plain{}, ErrPlaintext
	}
	if !digestShape.MatchString(*d.RunConfiguration) {
		return plain{}, ErrPlaintext
	}
	var p plain
	if creds {
		credentials, raw := *d.Credentials, *d.Values
		if len(credentials) < 1 || len(credentials) > MaxCredentials || len(raw) < 1 || len(raw) > MaxCredentials {
			return plain{}, ErrPlaintext
		}
		for i, c := range credentials {
			if !nameShape.MatchString(c) || slices.Contains(credentials[:i], c) {
				return plain{}, ErrPlaintext
			}
		}
		for _, v := range raw {
			if v.Credential == nil || !nameShape.MatchString(*v.Credential) || v.Value.Kind() != '"' {
				return plain{}, ErrPlaintext
			}
			m, ok := readMeta(*v.Credential, v.ExpiresAt, v.Apply)
			if !ok {
				return plain{}, ErrPlaintext
			}
			p.metas = append(p.metas, m)
		}
		p.credentials = credentials
	}
	if sess {
		secrets, raw := *d.SessionSecrets, *d.SessionValues
		if len(secrets) < 1 || len(secrets) > MaxSessionSecrets || len(raw) < 1 || len(raw) > MaxSessionSecrets {
			return plain{}, ErrPlaintext
		}
		for i, n := range secrets {
			if !sessionShape.MatchString(n) || slices.Contains(secrets[:i], n) {
				return plain{}, ErrPlaintext
			}
		}
		for _, v := range raw {
			if v.SessionSecret == nil || !sessionShape.MatchString(*v.SessionSecret) || v.Value.Kind() != '"' {
				return plain{}, ErrPlaintext
			}
		}
		p.sessionSecrets = secrets
	}
	if creds {
		for _, v := range *d.Values {
			b, err := unquote(v.Value)
			if err != nil {
				p.clear()
				if errors.Is(err, ErrValue) {
					return plain{}, refuse(ErrValue, "the value of the credential %s", accesskey.ShownName(*v.Credential, true))
				}
				return plain{}, err
			}
			p.values = append(p.values, b)
			p.names = append(p.names, *v.Credential)
		}
	}
	if sess {
		for _, v := range *d.SessionValues {
			b, err := unquote(v.Value)
			if err != nil {
				p.clear()
				if errors.Is(err, ErrValue) {
					return plain{}, refuse(ErrValue, "the value of the session secret %s", accesskey.ShownName(*v.SessionSecret, false))
				}
				return plain{}, err
			}
			p.sessValues = append(p.sessValues, b)
			p.sessNames = append(p.sessNames, *v.SessionSecret)
		}
	}
	p.digest = *d.RunConfiguration
	return p, nil
}

// unquote is a value's bytes from its raw JSON string: [ErrPlaintext] for a string
// that does not unquote, [ErrValue] for one that is not 1 to [MaxValueBytes] bytes or
// contains a NUL. On an error nothing of the value is left.
func unquote(raw jsontext.Value) ([]byte, error) {
	// The unquoted value is shorter than its raw JSON, so AppendUnquote writes into
	// this buffer and allocates no other copy of the value.
	b, err := jsontext.AppendUnquote(make([]byte, 0, len(raw)), raw)
	if err != nil || len(b) == 0 || len(b) > MaxValueBytes || bytes.IndexByte(b, 0) >= 0 {
		clear(b)
		if err != nil {
			return nil, ErrPlaintext
		}
		return nil, ErrValue
	}
	return b, nil
}

// clearDocument overwrites the raw JSON of every value the decoder read.
func clearDocument(d *plainDocument) {
	if d.Values != nil {
		for _, v := range *d.Values {
			clear(v.Value)
		}
	}
	if d.SessionValues != nil {
		for _, v := range *d.SessionValues {
			clear(v.Value)
		}
	}
}

// clearAll overwrites each of values.
func clearAll(values [][]byte) {
	for _, b := range values {
		clear(b)
	}
}

// Plaintext reads what an envelope opened to, checked against
// sealed-plaintext.schema.json as [readPlaintext] checks it, and checks it against the
// request: a credential with two values is [ErrTwice]; a digest other than digest
// [ErrDigest]; credentials other than the set requested [ErrCredentials]; credentials,
// or values, not sorted by name [ErrPlaintext]; a value for a credential the request
// did not ask for [ErrNotRequested]; and a requested credential without a value
// [ErrMissing]. A plaintext with session values is [ErrNotRequested]: this request asks
// for none. A digest outside its form or a request outside its forms is [ErrRequest],
// before pt is read. It does not check the rule for a value set in a header, no control
// character other than tab and no leading or trailing space or tab: Plaintext is not
// given which values are set in a header, so that check is the caller's. It returns the
// values by credential; on an error it has cleared every value it read. The caller
// clears pt.
func Plaintext(pt []byte, digest string, requested []string) (Values, error) {
	if len(requested) < 1 {
		return Values{}, refuse(ErrRequest, "the request lists 0 credentials and not 1 to %d", MaxCredentials)
	}
	return PlaintextSession(pt, digest, requested, nil)
}

// PlaintextSession is [Plaintext] for a request of credentials and session secrets:
// requested are 0 to [MaxCredentials] credentials and session 0 to [MaxSessionSecrets]
// session secrets, each a variable name, 1 name at least between the two lists. The
// plaintext's session secrets and session values are checked against session as its
// credentials and values are against requested, with the same errors. It returns the
// values by credential and the session values by name ([Values.Session]).
func PlaintextSession(pt []byte, digest string, requested, session []string) (Values, error) {
	if err := checkNames(requested, session); err != nil {
		return Values{}, err
	}
	if !digestShape.MatchString(digest) {
		return Values{}, refuse(ErrRequest, "the digest is outside its form")
	}
	p, err := readPlaintext(pt)
	if err != nil {
		return Values{}, err
	}
	fail := func(err error) (Values, error) {
		p.clear()
		return Values{}, err
	}
	if p.digest != digest {
		return fail(refuse(ErrDigest, "the plaintext is for %s, and the run configuration is %s", p.digest, digest))
	}
	if err := against(p.credentials, p.names, requested, "credential", true); err != nil {
		return fail(err)
	}
	if err := against(p.sessionSecrets, p.sessNames, session, "session secret", false); err != nil {
		return fail(err)
	}
	s := &store{values: make(map[string][]byte, len(p.names)), metas: make(map[string]meta, len(p.names)), session: make(map[string][]byte, len(p.sessNames))}
	for i, name := range p.names {
		s.values[name], s.metas[name] = p.values[i], p.metas[i]
	}
	for i, name := range p.sessNames {
		s.session[name] = p.sessValues[i]
	}
	return Values{m: func() *store { return s }}, nil
}

// against checks a plaintext's list of names, listed, and the names of its values,
// valued, against the names the request asked for, requested, for the kind of name
// what: a name with two values is [ErrTwice]; any name when the request asks for none
// [ErrNotRequested]; a list other than the set requested [ErrCredentials]; a list or values not sorted by name [ErrPlaintext]; a value for a
// name not requested [ErrNotRequested]; and a requested name without a value
// [ErrMissing]. An error shows each name quoted when quote is true.
func against(listed, valued, requested []string, what string, quote bool) error {
	shown := func(name string) string { return accesskey.ShownName(name, quote) }
	for i, name := range valued {
		if slices.Contains(valued[:i], name) {
			return refuse(ErrTwice, "the %s %s", what, shown(name))
		}
	}
	want := slices.Sorted(slices.Values(requested))
	if len(want) == 0 {
		// A request of none of this kind: any name of the kind is one not requested.
		if extra := slices.Concat(valued, listed); len(extra) > 0 {
			return refuse(ErrNotRequested, "the %s %s", what, shown(extra[0]))
		}
		return nil
	}
	if !slices.Equal(slices.Sorted(slices.Values(listed)), want) {
		return refuse(ErrCredentials, "the plaintext lists %s, and the request %s", shownNames(listed, quote), shownNames(want, quote))
	}
	if !slices.IsSorted(listed) || !slices.IsSorted(valued) {
		return refuse(ErrPlaintext, "the %ss or their values are not sorted by name", what)
	}
	for _, name := range valued {
		if !slices.Contains(want, name) {
			return refuse(ErrNotRequested, "the %s %s", what, shown(name))
		}
	}
	for _, name := range want {
		if !slices.Contains(valued, name) {
			return refuse(ErrMissing, "the %s %s", what, shown(name))
		}
	}
	return nil
}

// checkNames refuses, with [ErrRequest], a request whose credentials are not 0 to
// [MaxCredentials] names in the grammar, each once, whose session secrets are not 0 to
// [MaxSessionSecrets] variable names, each once, or that lists no name.
func checkNames(requested, session []string) error {
	if len(requested) > MaxCredentials || len(session) > MaxSessionSecrets || len(requested)+len(session) == 0 {
		return refuse(ErrRequest, "it lists %d credentials and %d session secrets, and a request lists 0 to %d credentials and 0 to %d session secrets, 1 name at least", len(requested), len(session), MaxCredentials, MaxSessionSecrets)
	}
	for i, name := range requested {
		if !nameShape.MatchString(name) || slices.Contains(requested[:i], name) {
			return refuse(ErrRequest, "the credential %s is outside the grammar or listed twice", accesskey.ShownName(name, true))
		}
	}
	for i, name := range session {
		if !sessionShape.MatchString(name) || slices.Contains(session[:i], name) {
			return refuse(ErrRequest, "the session secret %s is outside the grammar or listed twice", accesskey.ShownName(name, false))
		}
	}
	return nil
}

// shownNames is a list of names as an error prints it, each quoted when quote is true.
func shownNames(names []string, quote bool) string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = accesskey.ShownName(n, quote)
	}
	return strings.Join(out, ", ")
}
