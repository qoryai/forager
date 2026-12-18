package accesskey_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/edwards25519"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
)

// read reads one file of the contract, by its path under forager/v1.
func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := fs.ReadFile(contracts.FS, name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// load reads one JSON file of the contract into v.
func load(t *testing.T, name string, v any) {
	t.Helper()
	if err := json.Unmarshal(read(t, name), v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

type fixtureKeys struct {
	AccessKey struct {
		Secret           string `json:"secret"`
		AccessKeyID      string `json:"access_key_id"`
		InstanceID       string `json:"instance_id"`
		PublicKey        string `json:"public_key"`
		Fingerprint      string `json:"fingerprint"`
		X25519PrivateKey string `json:"x25519_private_key"`
		X25519PublicKey  string `json:"x25519_public_key"`
	} `json:"access_key"`
	SigningKey     signingKey `json:"signing_key"`
	NextSigningKey signingKey `json:"next_signing_key"`
	GatewayKey     struct {
		Secret      string `json:"secret"`
		AccessKeyID string `json:"access_key_id"`
		PublicKey   string `json:"public_key"`
	} `json:"gateway_key"`
}

type signingKey struct {
	Seed        string `json:"seed"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

func keys(t *testing.T) fixtureKeys {
	t.Helper()
	var k fixtureKeys
	load(t, "fixtures/known-answers/keys.json", &k)
	return k
}

// accessKey is the fixture access key, read from its secret.
func (k fixtureKeys) accessKey(t *testing.T) *accesskey.Key {
	t.Helper()
	key, err := accesskey.ParseSecret(k.AccessKey.Secret)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signing is a fixture signing key of the server, from its seed.
func (s signingKey) key(t *testing.T) *accesskey.Key {
	t.Helper()
	seed, err := base64.RawURLEncoding.DecodeString(s.Seed)
	if err != nil {
		t.Fatal(err)
	}
	key, err := accesskey.NewKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (s signingKey) pin() accesskey.Pin {
	return accesskey.Pin{{Alg: "ed25519", PublicKey: s.PublicKey}}
}

// TestFixtureAccessKey reproduces the fixture access key from its secret: the secret
// read and written again, the public key, its fingerprint, the X25519 private key and
// the X25519 public key both from the private key and as the u-coordinate of the
// Ed25519 public key; and the fixture signing keys from their seeds.
func TestFixtureAccessKey(t *testing.T) {
	k := keys(t)
	key := k.accessKey(t)
	a := k.AccessKey
	if key.Secret() != a.Secret {
		t.Errorf("Secret = %s, want the one it was read from", key.Secret())
	}
	if got := key.PublicKey().String(); got != a.PublicKey {
		t.Errorf("public key %s, want %s", got, a.PublicKey)
	}
	if got := key.Fingerprint(); got != a.Fingerprint {
		t.Errorf("fingerprint %s, want %s", got, a.Fingerprint)
	}
	if got := base64.RawURLEncoding.EncodeToString(key.X25519PrivateKey()); got != a.X25519PrivateKey {
		t.Errorf("X25519 private key %s, want %s", got, a.X25519PrivateKey)
	}
	if got := base64.RawURLEncoding.EncodeToString(key.X25519().Bytes()); got != a.X25519PrivateKey {
		t.Errorf("X25519().Bytes() %s, want %s", got, a.X25519PrivateKey)
	}
	if got := base64.RawURLEncoding.EncodeToString(key.X25519().PublicKey().Bytes()); got != a.X25519PublicKey {
		t.Errorf("X25519 public key from the private key %s, want %s", got, a.X25519PublicKey)
	}
	u, err := key.PublicKey().X25519()
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.RawURLEncoding.EncodeToString(u); got != a.X25519PublicKey {
		t.Errorf("X25519 public key as the u-coordinate %s, want %s", got, a.X25519PublicKey)
	}
	if err := accesskey.CheckID(a.AccessKeyID); err != nil {
		t.Error(err)
	}
	if err := accesskey.CheckInstanceID(a.InstanceID); err != nil {
		t.Error(err)
	}
	if !key.PublicKey().Fixture() {
		t.Error("the fixture access key is not reported as a fixture")
	}
	// A second fixture access key, the seed being bytes 193 to 224, has its secret
	// published too and is refused alike.
	second, err := accesskey.ParseSecret("qak_wcLDxMXGx8jJysvMzc7P0NHS09TV1tfY2drb3N3e3-A")
	if err != nil {
		t.Fatal(err)
	}
	if !second.PublicKey().Fixture() {
		t.Errorf("the second fixture access key %s is not reported as a fixture", second.PublicKey())
	}
	for _, s := range []signingKey{k.SigningKey, k.NextSigningKey} {
		sk := s.key(t)
		if got := sk.PublicKey().String(); got != s.PublicKey || sk.Fingerprint() != s.Fingerprint {
			t.Errorf("signing key %s, fingerprint %s; want %s, %s", got, sk.Fingerprint(), s.PublicKey, s.Fingerprint)
		}
		if !sk.PublicKey().Fixture() || !s.pin().Fixture() {
			t.Errorf("the fixture signing key %s is not reported as a fixture", s.PublicKey)
		}
	}
	other, err := accesskey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if other.PublicKey().Fixture() {
		t.Error("a generated key is reported as a fixture")
	}
}

// TestKeyFormatsAsItsFingerprint pins that a key printed with any verb shows its
// fingerprint and never its secret: by pointer and by value, inside slices, maps and
// structs, in unexported fields, under a bad verb, and through slog's text and JSON
// handlers.
func TestKeyFormatsAsItsFingerprint(t *testing.T) {
	key := keys(t).accessKey(t)
	secret := strings.TrimPrefix(key.Secret(), accesskey.SecretPrefix)
	seed, _ := base64.RawURLEncoding.DecodeString(secret)
	seedHex := hex.EncodeToString(seed)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		type hidden struct {
			k  accesskey.Key
			kp *accesskey.Key
		}
		for _, v := range []any{key, *key, []*accesskey.Key{key}, struct{ K *accesskey.Key }{key}, struct{ K accesskey.Key }{*key}, hidden{*key, key}, []hidden{{*key, key}}, map[string]any{"k": hidden{*key, key}}} {
			got := fmt.Sprintf(verb, v)
			if strings.Contains(got, secret) || strings.Contains(got, seedHex) || strings.Contains(got, "[1 2 3 4 5") {
				t.Errorf("%s of %T: %q", verb, v, got)
			}
		}
		if got := fmt.Sprintf(verb, key); !strings.Contains(got, key.Fingerprint()) {
			t.Errorf("%s: %q", verb, got)
		}
	}
	for _, verb := range []string{"%z", "%!", "%[2]v", "%d %d"} {
		if got := fmt.Sprintf(verb, key); strings.Contains(got, secret) || strings.Contains(got, seedHex) {
			t.Errorf("a bad verb %s: %q", verb, got)
		}
	}
	var text, js bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&text, nil), slog.NewJSONHandler(&js, nil)} {
		slog.New(h).Info("run", "key", key, "value", *key, "hidden", struct{ k accesskey.Key }{*key})
	}
	for name, out := range map[string]string{"text": text.String(), "JSON": js.String()} {
		if strings.Contains(out, secret) || strings.Contains(out, seedHex) || !strings.Contains(out, key.Fingerprint()) {
			t.Errorf("slog's %s handler: %s", name, out)
		}
	}
}

// TestParseSecretIsStrict pins that a secret is qak_ and the seed in base64url without
// padding, decoded strictly, and that an error never contains the secret.
func TestParseSecretIsStrict(t *testing.T) {
	good := keys(t).AccessKey.Secret
	encoded := strings.TrimPrefix(good, accesskey.SecretPrefix)
	for name, s := range map[string]string{
		"no prefix":         encoded,
		"another prefix":    "qok_" + encoded,
		"padding":           good + "=",
		"standard alphabet": accesskey.SecretPrefix + strings.ReplaceAll(strings.ReplaceAll(encoded, "-", "+"), "_", "/") + "+",
		"spare bits":        good[:len(good)-1] + "B",
		"short":             good[:len(good)-2],
		"line feed":         good[:20] + "\n" + good[20:],
		"long":              good + "AAAA",
	} {
		_, err := accesskey.ParseSecret(s)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), encoded[:10]) {
			t.Errorf("%s: the error contains the secret: %v", name, err)
		}
	}
	for name, s := range map[string]string{
		"padding":    keys(t).AccessKey.PublicKey + "=",
		"plus":       "+" + keys(t).AccessKey.PublicKey[1:],
		"spare bits": keys(t).AccessKey.PublicKey[:42] + "B",
	} {
		if _, err := accesskey.ParsePublicKey(s); err == nil {
			t.Errorf("public key with %s: accepted", name)
		}
	}
}

// TestGenerateMakesDistinctKeysThatRoundTrip pins that two generated keys differ and
// that each reads back from its secret.
func TestGenerateMakesDistinctKeysThatRoundTrip(t *testing.T) {
	a, err := accesskey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	b, err := accesskey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if a.Secret() == b.Secret() {
		t.Fatal("two generated keys are the same")
	}
	if len(a.Secret()) != 47 {
		t.Errorf("a secret is %d characters; want 47", len(a.Secret()))
	}
	again, err := accesskey.ParseSecret(a.Secret())
	if err != nil || again.PublicKey() != a.PublicKey() {
		t.Errorf("a secret does not read back to its key: %v", err)
	}
	if err := a.PublicKey().Check(); err != nil {
		t.Errorf("a generated key fails the key checks: %v", err)
	}
}

type signedVector struct {
	Note       string   `json:"note"`
	Body       string   `json:"body"`
	BodyLength int      `json:"body_length"`
	Lines      []string `json:"lines"`
	Length     int      `json:"length"`
	Signature  string   `json:"signature"`
}

type signatureVectors struct {
	Requests  []signedVector `json:"requests"`
	Enrolment []signedVector `json:"enrolment"`
	Answers   []signedVector `json:"answers"`
}

func vectors(t *testing.T) signatureVectors {
	t.Helper()
	var v signatureVectors
	load(t, "fixtures/known-answers/signatures.json", &v)
	return v
}

// body returns the bytes of the file a vector lists, with a JSON file's surrounding
// white space removed, or none for an empty name.
func (v signedVector) body(t *testing.T) []byte {
	t.Helper()
	if v.Body == "" {
		return nil
	}
	return bytes.TrimSpace(read(t, v.Body))
}

// TestRequestKnownAnswers signs the published request strings under the fixture access
// key and instance id, a GET, a GET with a query, a registration and a run API POST
// whose target has the session in its query, and checks each string, its length and its
// signature against the known answer. A signature does not verify for another target, nor for a request
// whose access key id or instance id line differs.
func TestRequestKnownAnswers(t *testing.T) {
	k := keys(t)
	key := k.accessKey(t)
	for _, v := range vectors(t).Requests {
		r := accesskey.Request{AccessKeyID: k.AccessKey.AccessKeyID, InstanceID: k.AccessKey.InstanceID, Method: v.Lines[3], Target: v.Lines[4]}
		if r.Method == http.MethodPost {
			r.Body = []byte(v.Lines[5])
			if file := v.body(t); v.Body != "" && !bytes.Equal(file, r.Body) {
				t.Errorf("%s: the body's last line is not the file %s", v.Note, v.Body)
			}
		} else {
			r.Timestamp = v.Lines[5]
		}
		m, err := r.Message()
		if err != nil {
			t.Fatal(err)
		}
		if string(m) != strings.Join(v.Lines, "\n") || len(m) != v.Length {
			t.Errorf("%s: message of %d bytes:\n%s", v.Note, len(m), m)
		}
		if got, _ := key.SignRequest(r); got != v.Signature {
			t.Errorf("%s: signature %s, want %s", v.Note, got, v.Signature)
		}
		pub := key.PublicKey()
		if !pub.VerifyRequest(r, v.Signature) {
			t.Errorf("%s: the known answer does not verify", v.Note)
		}
		for name, changed := range map[string]func(accesskey.Request) accesskey.Request{
			"another target":      func(r accesskey.Request) accesskey.Request { r.Target = "/v1/events"; return r },
			"another access key":  func(r accesskey.Request) accesskey.Request { r.AccessKeyID = "ak_0000000000000000"; return r },
			"another instance id": func(r accesskey.Request) accesskey.Request { r.InstanceID = "i_other"; return r },
			"no instance id":      func(r accesskey.Request) accesskey.Request { r.InstanceID = ""; return r },
		} {
			if pub.VerifyRequest(changed(r), v.Signature) {
				t.Errorf("%s: verifies with %s", v.Note, name)
			}
		}
	}
}

// TestAnswerKnownAnswers verifies the published answers under the fixture signing key,
// as Forager pinning it does: 200 with the discovery body and its digest, 404 with an
// empty body, and the enrolment answers, under their own domain line, whose third line
// is the proof. Each is also signed again to the same bytes, and an answer with another
// status, another body, another digest, another request's signature or the other
// domain line does not verify: an enrolment answer's signature is never one of an
// answer to a signed request, nor the reverse.
func TestAnswerKnownAnswers(t *testing.T) {
	k := keys(t)
	signer := k.SigningKey.key(t)
	pin := k.SigningKey.pin()
	for _, v := range vectors(t).Answers {
		body := v.body(t)
		if len(body) != v.BodyLength {
			t.Errorf("%s: body of %d bytes, want %d", v.Note, len(body), v.BodyLength)
		}
		var status int
		fmt.Sscanf(v.Lines[1], "%d", &status)
		enrolment := v.Lines[1] == "201" || v.Lines[1] == "409" || v.Lines[1] == "429"
		if want := map[bool]string{false: accesskey.AnswerDomain, true: accesskey.EnrolAnswerDomain}[enrolment]; v.Lines[0] != want {
			t.Errorf("%s: domain line %s, want %s", v.Note, v.Lines[0], want)
		}
		a := accesskey.Answer{Enrolment: enrolment, Status: status, RequestSignature: v.Lines[2], Body: body, Configuration: v.Lines[4], RunConfiguration: v.Lines[5]}
		m := a.Message()
		if string(m) != strings.Join(v.Lines, "\n") || len(m) != v.Length {
			t.Errorf("%s: message of %d bytes:\n%s", v.Note, len(m), m)
		}
		if !pin.VerifyAnswer(a, v.Signature) {
			t.Errorf("%s: does not verify under the pin", v.Note)
		}
		if got := signer.SignAnswer(a); got != v.Signature {
			t.Errorf("%s: signed again %s, want %s", v.Note, got, v.Signature)
		}
		if k.NextSigningKey.pin().VerifyAnswer(a, v.Signature) {
			t.Errorf("%s: verifies under another pin", v.Note)
		}
		for name, changed := range map[string]func(accesskey.Answer) accesskey.Answer{
			"another status":    func(a accesskey.Answer) accesskey.Answer { a.Status = 500; return a },
			"another body":      func(a accesskey.Answer) accesskey.Answer { a.Body = append(bytes.Clone(a.Body), ' '); return a },
			"another digest":    func(a accesskey.Answer) accesskey.Answer { a.Configuration = "sha256=00"; return a },
			"a run digest":      func(a accesskey.Answer) accesskey.Answer { a.RunConfiguration = "sha256=00"; return a },
			"another request":   func(a accesskey.Answer) accesskey.Answer { a.RequestSignature = v.Signature; return a },
			"no request at all": func(a accesskey.Answer) accesskey.Answer { a.RequestSignature = ""; return a },
			"the other domain":  func(a accesskey.Answer) accesskey.Answer { a.Enrolment = !a.Enrolment; return a },
		} {
			if pin.VerifyAnswer(changed(a), v.Signature) {
				t.Errorf("%s: verifies with %s", v.Note, name)
			}
		}
	}
	// A pin lists both keys during a rotation; either verifies.
	both := append(k.NextSigningKey.pin(), pin...)
	a := vectors(t).Answers[0]
	if !both.VerifyAnswer(accesskey.Answer{Status: 200, RequestSignature: a.Lines[2], Body: a.body(t), Configuration: a.Lines[4]}, a.Signature) {
		t.Error("a pin of two keys does not verify an answer under the second")
	}
}

// TestAnAnswerWithADigest pins Digest: the fourth line of the message holds it in place
// of the hash of Body, so a signature over a file verifies under the digest of its bytes
// with no body to hash, and only under that digest.
func TestAnAnswerWithADigest(t *testing.T) {
	signer := keys(t).SigningKey.key(t)
	pin := keys(t).SigningKey.pin()
	body := []byte("the bytes of a file")
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	whole := accesskey.Answer{Status: 200, RequestSignature: "request", Body: body}
	file := accesskey.Answer{Status: 200, RequestSignature: "request", Digest: digest}
	if !bytes.Equal(whole.Message(), file.Message()) {
		t.Errorf("the messages differ:\n%s\n%s", whole.Message(), file.Message())
	}
	sig := signer.SignAnswer(file)
	if !pin.VerifyAnswer(whole, sig) {
		t.Error("a signature over the digest does not verify over the body")
	}
	file.Digest = strings.Repeat("0", 64)
	if pin.VerifyAnswer(file, sig) {
		t.Error("the signature verifies under another digest")
	}
}

// TestEnrolmentKnownAnswers builds the published enrolment requests from the fixture
// access key, or for the gateway's request the fixture gateway key, the code, the name
// and the timestamp, and checks each body and proof; then verifies the published
// answers as qory does, under the key the code's first fingerprint selects, and pins
// only the keys the code carries: the node's, and the gateway's, of a gateway's node.
func TestEnrolmentKnownAnswers(t *testing.T) {
	k := keys(t)
	key := k.accessKey(t)
	gatewayKey, err := accesskey.ParseSecret(k.GatewayKey.Secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors(t).Enrolment {
		key := key
		if v.Lines[2] == k.GatewayKey.PublicKey {
			key = gatewayKey
		}
		var want accesskey.EnrolmentRequest
		if err := json.Unmarshal(v.body(t), &want); err != nil {
			t.Fatal(err)
		}
		r, err := accesskey.NewEnrolmentRequest(key, v.Lines[1], v.Lines[3], time.Unix(1700000000, 0))
		if err != nil {
			t.Fatal(err)
		}
		m := r.ProofMessage()
		if string(m) != strings.Join(v.Lines, "\n") || len(m) != v.Length {
			t.Errorf("%s: proof message of %d bytes:\n%s", v.Note, len(m), m)
		}
		if *r != want {
			t.Errorf("%s: request\n%+v\nwant\n%+v", v.Note, *r, want)
		}
		if !r.VerifyProof() {
			t.Errorf("%s: the proof does not verify", v.Note)
		}
		changed := *r
		changed.Name = "build-02"
		if changed.VerifyProof() {
			t.Errorf("%s: the proof verifies for another name", v.Note)
		}
	}
	// The answer to the first request.
	r, err := accesskey.NewEnrolmentRequest(key, vectors(t).Enrolment[0].Lines[1], "build-01", time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	ans := vectors(t).Answers[2]
	answer := accesskey.Answer{Status: http.StatusCreated, Body: ans.body(t)}
	got, err := r.VerifyAnswer(answer, ans.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if got.AccessKeyID != "ak_f1xt0re000000000" || got.NodeID != "nd_f1xt0re000000000" || got.NodeKind != "node" || got.StoredSecrets {
		t.Errorf("answer %+v", got)
	}
	if len(got.Pin) != 1 || got.Pin[0].PublicKey != k.SigningKey.PublicKey {
		t.Errorf("pin %+v; want the fixture signing key alone", got.Pin)
	}
	// The answer to the gateway's request.
	gr, err := accesskey.NewEnrolmentRequest(gatewayKey, vectors(t).Enrolment[2].Lines[1], "gateway-01", time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	gans := vectors(t).Answers[9]
	gw, err := gr.VerifyAnswer(accesskey.Answer{Status: http.StatusCreated, Body: gans.body(t)}, gans.Signature)
	if err != nil {
		t.Fatal(err)
	}
	if gw.AccessKeyID != k.GatewayKey.AccessKeyID || gw.NodeID != "ng_f1xt0re000000000" || gw.NodeKind != "gateway" || gw.StoredSecrets {
		t.Errorf("the gateway's answer %+v", gw)
	}
	if _, err := r.VerifyAnswer(accesskey.Answer{Status: http.StatusCreated, Body: gans.body(t)}, gans.Signature); err == nil {
		t.Error("the gateway's answer verifies for the node's request")
	}
	// Signed by another key than the one the code names: refused.
	other := k.NextSigningKey.key(t)
	if _, err := r.VerifyAnswer(answer, other.SignAnswer(accesskey.Answer{Enrolment: true, Status: 201, RequestSignature: r.Proof, Body: answer.Body})); code(err) != accesskey.CodeAnswerUnsigned {
		t.Errorf("an answer signed by a key the code does not name: %v", err)
	}
}

// code returns the code of a refusal, or the error's text.
func code(err error) string {
	var r *accesskey.Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	if err == nil {
		return "nil"
	}
	return err.Error()
}

// TestEnrolmentAnswerPinsOnlyTheCodesKeys pins that, during a rotation, an answer that
// lists two keys is pinned as far as the code carries them: a code with one
// fingerprint pins one key, a code with both pins both.
func TestEnrolmentAnswerPinsOnlyTheCodesKeys(t *testing.T) {
	k := keys(t)
	key := k.accessKey(t)
	signer := k.SigningKey.key(t)
	body := []byte(`{"version":1,"access_key_id":"ak_f1xt0re000000000","node_id":"np_f1xt0re000000000","node_kind":"pool","stored_secrets":true,"apiary_public_key":[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `"},{"alg":"ed25519","public_key":"` + k.NextSigningKey.PublicKey + `"}]}`)
	for _, c := range []struct {
		code string
		pins int
	}{
		{"qecp_F1XT0RE0000000000000000000." + k.SigningKey.Fingerprint, 1},
		{"qecp_F1XT0RE0000000000000000000." + k.SigningKey.Fingerprint + "." + k.NextSigningKey.Fingerprint, 2},
	} {
		r, err := accesskey.NewEnrolmentRequest(key, c.code, "build-01", time.Unix(1700000000, 0))
		if err != nil {
			t.Fatal(err)
		}
		a := accesskey.Answer{Enrolment: true, Status: 201, RequestSignature: r.Proof, Body: body}
		got, err := r.VerifyAnswer(a, signer.SignAnswer(a))
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Pin) != c.pins || got.NodeKind != "pool" || !got.StoredSecrets {
			t.Errorf("%s: pinned %d keys, %+v", c.code, len(got.Pin), got)
		}
	}
}

// TestEnrolmentAnswerNodeKinds pins node_kind against node_id in a signed answer to a
// code of that kind: node with nd_, pool with np_, gateway with ng_, adapter with na_,
// diagnostics with dg_ and member with mb_ are accepted, and every other pair is
// refused.
func TestEnrolmentAnswerNodeKinds(t *testing.T) {
	k := keys(t)
	signer := k.SigningKey.key(t)
	codes := map[string]string{"node": accesskey.CodePrefixNode, "pool": accesskey.CodePrefixPool, "gateway": accesskey.CodePrefixGateway, "adapter": accesskey.CodePrefixAdapter, "diagnostics": accesskey.CodePrefixDiagnostics, "member": accesskey.CodePrefixMember}
	kinds := map[string]string{"node": "nd_", "pool": "np_", "gateway": "ng_", "adapter": "na_", "diagnostics": "dg_", "member": "mb_"}
	for kind := range kinds {
		r, err := accesskey.NewEnrolmentRequest(k.accessKey(t), codes[kind]+"F1XT0RE0000000000000000000."+k.SigningKey.Fingerprint, "build-01", time.Unix(1700000000, 0))
		if err != nil {
			t.Fatal(err)
		}
		for _, prefix := range kinds {
			id := prefix + "f1xt0re000000000"
			body := []byte(`{"version":1,"access_key_id":"ak_f1xt0re000000000","node_id":"` + id + `","node_kind":"` + kind + `","stored_secrets":false,"apiary_public_key":[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `"}]}`)
			a := accesskey.Answer{Enrolment: true, Status: 201, RequestSignature: r.Proof, Body: body}
			got, err := r.VerifyAnswer(a, signer.SignAnswer(a))
			switch {
			case kinds[kind] == prefix && (err != nil || got.NodeID != id || got.NodeKind != kind):
				t.Errorf("node_kind %s with %s: %+v, %v; want it accepted", kind, id, got, err)
			case kinds[kind] != prefix && err == nil:
				t.Errorf("node_kind %s with %s: accepted as %+v", kind, id, got)
			}
		}
	}
}

// TestEnrolmentAnswerKindOfTheCode pins the 201's node_kind against the code's prefix:
// an answer of the kind the prefix names is accepted, and one of another kind, its
// node id of that kind, is a *KindError with the answer's node_kind, access key id and
// node id, which names both kinds.
func TestEnrolmentAnswerKindOfTheCode(t *testing.T) {
	k := keys(t)
	signer := k.SigningKey.key(t)
	codes := map[string]string{"node": accesskey.CodePrefixNode, "pool": accesskey.CodePrefixPool, "gateway": accesskey.CodePrefixGateway, "adapter": accesskey.CodePrefixAdapter, "diagnostics": accesskey.CodePrefixDiagnostics, "member": accesskey.CodePrefixMember}
	ids := map[string]string{"node": "nd_", "pool": "np_", "gateway": "ng_", "adapter": "na_", "diagnostics": "dg_", "member": "mb_"}
	for codeKind, prefix := range codes {
		r, err := accesskey.NewEnrolmentRequest(k.accessKey(t), prefix+"F1XT0RE0000000000000000000."+k.SigningKey.Fingerprint, "build-01", time.Unix(1700000000, 0))
		if err != nil {
			t.Fatal(err)
		}
		for kind, idPrefix := range ids {
			id := idPrefix + "f1xt0re000000000"
			body := []byte(`{"version":1,"access_key_id":"ak_f1xt0re000000000","node_id":"` + id + `","node_kind":"` + kind + `","stored_secrets":false,"apiary_public_key":[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `"}]}`)
			a := accesskey.Answer{Enrolment: true, Status: 201, RequestSignature: r.Proof, Body: body}
			got, err := r.VerifyAnswer(a, signer.SignAnswer(a))
			if kind == codeKind {
				if err != nil || got.NodeKind != kind {
					t.Errorf("a %s code, node_kind %s: %+v, %v; want it accepted", codeKind, kind, got, err)
				}
				continue
			}
			var ke *accesskey.KindError
			if !errors.As(err, &ke) {
				t.Errorf("a %s code, node_kind %s: %+v, %v; want a *KindError", codeKind, kind, got, err)
				continue
			}
			if ke.Kind != kind || ke.AccessKeyID != "ak_f1xt0re000000000" || ke.NodeID != id {
				t.Errorf("a %s code, node_kind %s: %+v", codeKind, kind, ke)
			}
			if want := fmt.Sprintf("the enrolment answer: node_kind %q does not match the code's kind %q", kind, codeKind); err.Error() != want {
				t.Errorf("a %s code, node_kind %s: %q; want %q", codeKind, kind, err, want)
			}
		}
	}
}

// TestCheckNodeID pins the node id's form: nd_, np_, ng_, na_, dg_ or mb_ and 16
// lower-case Crockford base32 characters.
func TestCheckNodeID(t *testing.T) {
	for _, id := range []string{"nd_f1xt0re000000000", "np_f1xt0re000000000", "ng_f1xt0re000000000", "na_f1xt0re000000000", "dg_f1xt0re000000000", "mb_f1xt0re000000000"} {
		if err := accesskey.CheckNodeID(id); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
	for _, id := range []string{"nx_f1xt0re000000000", "nb_f1xt0re000000000", "ak_f1xt0re000000000", "ws_f1xt0re000000000", "na_f1xt0re00000000", "na_F1XT0RE000000000", "na_f1xt0re00000000u", "dg_f1xt0re00000000", "DG_f1xt0re000000000", "dd_f1xt0re000000000", "nd_dg_f1xt0re000000", "mb_f1xt0re00000000", "MB_f1xt0re000000000", "mm_f1xt0re000000000", ""} {
		if err := accesskey.CheckNodeID(id); err == nil || !strings.Contains(err.Error(), "is not nd_, np_, ng_, na_, dg_ or mb_ and 16 lower-case Crockford base32 characters") {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// TestADegenerateProofUnderASmallOrderKeyFails pins that a proof verifies only under a
// key the checks pass. Under the identity point as the public key, R = [S]B makes a
// "proof" that plain Ed25519 verification accepts for any message, though no key made
// it; VerifyProof refuses it, as a server checks the key before it verifies the proof.
func TestADegenerateProofUnderASmallOrderKeyFails(t *testing.T) {
	identity := edwards25519.NewIdentityPoint().Bytes()
	var one [32]byte
	one[0] = 1
	s, err := edwards25519.NewScalar().SetCanonicalBytes(one[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(new(edwards25519.Point).ScalarBaseMult(s).Bytes(), s.Bytes()...)
	r := accesskey.EnrolmentRequest{
		Version:   1,
		Code:      vectors(t).Enrolment[0].Lines[1],
		Name:      "build-01",
		PublicKey: base64.RawURLEncoding.EncodeToString(identity),
		Timestamp: 1700000000,
		Proof:     base64.RawURLEncoding.EncodeToString(sig),
	}
	if !ed25519.Verify(identity, r.ProofMessage(), sig) {
		t.Fatal("plain Ed25519 verification refuses the degenerate proof, " +
			"so the test proves nothing")
	}
	if r.VerifyProof() {
		t.Error("a degenerate proof under the identity point verifies")
	}
}

// TestEnrolmentAnswersHaveTheirOwnDomain pins the domain line that keeps an enrolment
// answer apart from every other answer. Anyone holding a live code chooses the proof
// that is an enrolment answer's third line, so a server's signed 409 key_invalid to a
// proof equal to a node's request signature must not verify as the answer to that
// node's request; and an answer signed under the other answers' domain line with the
// proof as its third line must not verify as an enrolment answer.
func TestEnrolmentAnswersHaveTheirOwnDomain(t *testing.T) {
	k := keys(t)
	signer := k.SigningKey.key(t)
	pin := k.SigningKey.pin()
	r, err := accesskey.NewEnrolmentRequest(k.accessKey(t), vectors(t).Enrolment[0].Lines[1], "build-01", time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"error":"key_invalid","apiary_public_key":[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `"}]}`)
	// Suppose a server signed a refusal to an enrolment whose proof is a node's request
	// signature. The published signature of the GET of discovery serves as that proof.
	nodeRequest := vectors(t).Requests[0].Signature
	enrolment := accesskey.Answer{Enrolment: true, Status: http.StatusConflict, RequestSignature: nodeRequest, Body: body}
	if pin.VerifyAnswer(accesskey.Answer{Status: http.StatusConflict, RequestSignature: nodeRequest, Body: body}, signer.SignAnswer(enrolment)) {
		t.Error("an enrolment answer verifies as the answer to a signed request")
	}
	if !pin.VerifyAnswer(enrolment, signer.SignAnswer(enrolment)) {
		t.Error("an enrolment answer does not verify as one")
	}
	// An answer under the other answers' domain line, its third line the proof.
	plain := accesskey.Answer{Status: http.StatusConflict, RequestSignature: r.Proof, Body: body}
	if _, err := r.VerifyAnswer(plain, signer.SignAnswer(plain)); code(err) != accesskey.CodeAnswerUnsigned {
		t.Errorf("a 409 signed under %s: %v", accesskey.AnswerDomain, err)
	}
	if _, err := r.VerifyAnswer(plain, signer.SignAnswer(accesskey.Answer{Enrolment: true, Status: http.StatusConflict, RequestSignature: r.Proof, Body: body})); code(err) != accesskey.CodeKeyInvalid {
		t.Errorf("a 409 signed under %s: %v", accesskey.EnrolAnswerDomain, err)
	}
	created := accesskey.Answer{Status: http.StatusCreated, RequestSignature: r.Proof, Body: bytes.TrimSpace(read(t, "fixtures/enrolment/answer.json"))}
	if _, err := r.VerifyAnswer(created, signer.SignAnswer(created)); code(err) != accesskey.CodeAnswerUnsigned {
		t.Errorf("a 201 signed under %s: %v", accesskey.AnswerDomain, err)
	}
}

// codePrefixes are the seven prefixes of an enrolment code and the kind each names.
var codePrefixes = []struct{ prefix, kind string }{
	{accesskey.CodePrefixNode, "node"},
	{accesskey.CodePrefixPool, "pool"},
	{accesskey.CodePrefixGateway, "gateway"},
	{accesskey.CodePrefixAdapter, "adapter"},
	{accesskey.CodePrefixDiagnostics, "diagnostics"},
	{accesskey.CodePrefixMember, "member"},
	{accesskey.CodePrefixRun, "run"},
}

// mixedCase returns s with every other letter in upper case, from the first.
func mixedCase(s string) string {
	b := []byte(s)
	for i := range b {
		if i%2 == 0 {
			b[i] = strings.ToUpper(string(b[i]))[0]
		}
	}
	return string(b)
}

// TestCodePrefixes pins the seven prefixes of an enrolment code, and that the code's
// pattern in enrolment.schema.json allows exactly those seven: qec, one of their
// letters, and _.
func TestCodePrefixes(t *testing.T) {
	got := []string{accesskey.CodePrefixNode, accesskey.CodePrefixPool, accesskey.CodePrefixGateway, accesskey.CodePrefixAdapter, accesskey.CodePrefixDiagnostics, accesskey.CodePrefixMember, accesskey.CodePrefixRun}
	if want := []string{"qecn_", "qecp_", "qecg_", "qeci_", "qecd_", "qecm_", "qecr_"}; !slices.Equal(got, want) {
		t.Errorf("prefixes %q; want %q", got, want)
	}
	letters := ""
	for _, p := range got {
		rest, ok := strings.CutPrefix(p, "qec")
		if !ok || len(rest) != 2 || rest[1] != '_' {
			t.Fatalf("prefix %q is not qec, a letter and _", p)
		}
		letters += rest[:1]
	}
	var schema struct {
		Defs struct {
			Request struct {
				Properties struct {
					Code struct {
						Pattern string `json:"pattern"`
					} `json:"code"`
				} `json:"properties"`
			} `json:"request"`
		} `json:"$defs"`
	}
	load(t, "enrolment.schema.json", &schema)
	if got, want := schema.Defs.Request.Properties.Code.Pattern, `^qec[`+letters+`]_[0-9A-HJKMNP-TV-Z]{26}(\.[A-Za-z0-9_-]{22}){1,2}$`; got != want {
		t.Errorf("the schema's code pattern %s; want %s", got, want)
	}
}

// TestNormaliseCode pins the normalised form of an enrolment code: a code of each
// prefix, typed with the prefix in upper, lower or mixed case, the rest in lower case
// or in groups, normalises to the prefix in lower case and the published characters, I
// and L read as 1 and O as 0, the fingerprints as issued; qec_ alone, an unknown
// prefix, U, another character, a wrong length and a third fingerprint are refused,
// with the error listing the seven prefixes when the prefix is wrong.
func TestNormaliseCode(t *testing.T) {
	for _, p := range codePrefixes {
		want := p.prefix + "F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg"
		for _, in := range []string{
			want,
			p.prefix + "f1xt0re0000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
			strings.ToUpper(p.prefix) + "F1XT-0RE0-0000-0000-0000-0000-00.uoES-kuj1vk0sq0qoGlmAg",
			mixedCase(p.prefix) + "fixtore0000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
			strings.ToUpper(p.prefix) + "FLXT0RE000000000000000000o.uoES-kuj1vk0sq0qoGlmAg",
			mixedCase(p.prefix) + "f1xt-0re0-0000-0000-0000-0000-00.uoES-kuj1vk0sq0qoGlmAg",
		} {
			got, err := accesskey.NormaliseCode(in)
			if err != nil || got != want {
				t.Errorf("%s: %s, %v; want %s", in, got, err, want)
			}
		}
	}
	for _, in := range []string{
		"qec_F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
		"QEC_F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
		"qecx_F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
		"qeca_F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
		"qecn-F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
		"F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
		"qecn_F1XT0RE0000000000000000000",
	} {
		_, err := accesskey.NormaliseCode(in)
		if want := "use an enrolment code of the form qec[npgidmr]_ and 26 characters, then a dot and a fingerprint"; err == nil || err.Error() != want {
			t.Errorf("%s: %v; want %q", in, err, want)
		}
	}
	for _, in := range []string{
		"qecn_F1XT0RE000000000000000000U.uoES-kuj1vk0sq0qoGlmAg",
		"qecn_F1XT0RE00000000000000000*0.uoES-kuj1vk0sq0qoGlmAg",
		"qecn_F1XT0RE000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
		"qecn_F1XT0RE0000000000000000000",
		"qecn_F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg.52vzzF--Ic7qH_eZWi5K2A.52vzzF--Ic7qH_eZWi5K2A",
		"qecn_F1XT0RE0000000000000000000.uoES+kuj1vk0sq0qoGlmAg",
		"qak_F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
	} {
		if got, err := accesskey.NormaliseCode(in); err == nil {
			t.Errorf("%s: accepted as %s", in, got)
		}
	}
	for _, p := range codePrefixes {
		two := mixedCase(p.prefix) + "F1XT-0RE0-0000-0000-0000-0000-00.uoES-kuj1vk0sq0qoGlmAg.52vzzF--Ic7qH_eZWi5K2A"
		if got := accesskey.CodeFingerprints(two); !slices.Equal(got, []string{"uoES-kuj1vk0sq0qoGlmAg", "52vzzF--Ic7qH_eZWi5K2A"}) {
			t.Errorf("%s: fingerprints %v", two, got)
		}
	}
	if got := accesskey.CodeFingerprints("qec_F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg"); got != nil {
		t.Errorf("qec_: fingerprints %v; want none", got)
	}
}

// TestCodeKind pins the kind each prefix names, in any case, and that a code
// NormaliseCode refuses, qec_ alone or an unknown prefix among them, is an error with
// NormaliseCode's text.
func TestCodeKind(t *testing.T) {
	for _, p := range codePrefixes {
		for _, prefix := range []string{p.prefix, strings.ToUpper(p.prefix), mixedCase(p.prefix)} {
			code := prefix + "f1xt-0re0-0000-0000-0000-0000-00.uoES-kuj1vk0sq0qoGlmAg"
			if got, err := accesskey.CodeKind(code); err != nil || got != p.kind {
				t.Errorf("%s: %q, %v; want %s", code, got, err, p.kind)
			}
		}
	}
	for _, code := range []string{
		"qec_F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
		"qecx_F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg",
		"qecn_F1XT0RE000000000000000000U.uoES-kuj1vk0sq0qoGlmAg",
		"qecn_F1XT0RE0000000000000000000",
		"",
	} {
		got, err := accesskey.CodeKind(code)
		_, normalise := accesskey.NormaliseCode(code)
		if err == nil || got != "" || normalise == nil || err.Error() != normalise.Error() {
			t.Errorf("%q: %q, %v; want NormaliseCode's error %v", code, got, err, normalise)
		}
	}
}

// TestPinCheckCode pins that a machine with a pin refuses a code whose fingerprints
// name none of its keys, and that a machine without one accepts every code, for a code
// of each prefix in any case.
func TestPinCheckCode(t *testing.T) {
	k := keys(t)
	for _, p := range codePrefixes {
		for _, prefix := range []string{p.prefix, strings.ToUpper(p.prefix), mixedCase(p.prefix)} {
			code := prefix + "F1XT0RE0000000000000000000." + k.SigningKey.Fingerprint
			if err := k.SigningKey.pin().CheckCode(code); err != nil {
				t.Errorf("%s: %v", code, err)
			}
			if err := (accesskey.Pin{}).CheckCode(code); err != nil {
				t.Errorf("%s: %v", code, err)
			}
			if err := k.NextSigningKey.pin().CheckCode(code); err == nil {
				t.Errorf("%s: a code for another server's key is accepted", code)
			}
		}
	}
	if err := k.SigningKey.pin().CheckCode("qec_F1XT0RE0000000000000000000." + k.SigningKey.Fingerprint); err == nil {
		t.Error("a qec_ code is accepted under the pin")
	}
}

// TestKeyChecks pins the five checks of a public key against the published list: the
// eight points of small order and the six non-canonical encodings are refused, the
// torsion key is refused as not of prime order, and the fixture access key passes, as
// do generated keys. A pin with any refused key is refused.
func TestKeyChecks(t *testing.T) {
	var list struct {
		SmallOrder   []struct{ Encoding string } `json:"small_order"`
		NonCanonical []struct{ Encoding string } `json:"non_canonical"`
		Torsion      struct{ Encoding string }   `json:"torsion"`
	}
	load(t, "fixtures/known-answers/small-order.json", &list)
	check := func(enc string) error {
		p, err := accesskey.ParsePublicKey(enc)
		if err != nil {
			t.Fatalf("%s: %v", enc, err)
		}
		return p.Check()
	}
	refused := func(enc, why string) {
		err := check(enc)
		if !errors.Is(err, accesskey.ErrKeyInvalid) || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v; want refused as %s", enc, err, why)
		}
		if _, err := accesskey.ParsePin([]byte(`[{"alg":"ed25519","public_key":"` + enc + `"}]`)); err == nil {
			t.Errorf("%s: accepted in a pin", enc)
		}
	}
	for _, p := range list.SmallOrder {
		refused(p.Encoding, "small order")
	}
	for _, p := range list.NonCanonical {
		refused(p.Encoding, "not canonical")
	}
	refused(list.Torsion.Encoding, "prime order")
	if err := check(keys(t).AccessKey.PublicKey); err != nil {
		t.Errorf("the fixture access key: %v", err)
	}
	if len(list.SmallOrder) != 8 || len(list.NonCanonical) != 6 {
		t.Errorf("%d small-order and %d non-canonical encodings; want 8 and 6", len(list.SmallOrder), len(list.NonCanonical))
	}
	if _, err := (accesskey.PublicKey{1}).X25519(); err == nil {
		t.Error("the identity converts to an X25519 key")
	}
}

// TestParsePin pins the pin's JSON form, the one QORY_APIARY_PUBLIC_KEY contains.
func TestParsePin(t *testing.T) {
	k := keys(t)
	good := `[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `"}]`
	if p, err := accesskey.ParsePin([]byte(good)); err != nil || len(p) != 1 {
		t.Errorf("%s: %v", good, err)
	}
	for _, bad := range []string{
		`[]`,
		`{}`,
		`[{"alg":"rsa","public_key":"` + k.SigningKey.PublicKey + `"}]`,
		`[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `","extra":1}]`,
		`[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `","public_key":"` + k.NextSigningKey.PublicKey + `"}]`,
		`[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `"},{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `"}]`,
		`[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `="}]`,
	} {
		if _, err := accesskey.ParsePin([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

// TestInstanceID pins the instance id and its file: a new id is i_ and 26 characters
// and passes the pattern; the file is the id and the keyed hash of the machine's
// identity; a file read on the same machine yields its id, and one copied to another
// machine, or holding an id outside the pattern, yields none.
func TestInstanceID(t *testing.T) {
	id, err := accesskey.NewInstanceID()
	if err != nil {
		t.Fatal(err)
	}
	if len(id) != 28 || !strings.HasPrefix(id, "i_") || accesskey.CheckInstanceID(id) != nil {
		t.Errorf("instance id %q", id)
	}
	if again, _ := accesskey.NewInstanceID(); again == id {
		t.Error("two instance ids are the same")
	}
	machine := []byte("0123456789abcdef0123456789abcdef\n")
	file := accesskey.InstanceFile(id, machine)
	if got, ok := accesskey.ReadInstanceFile(file, machine); !ok || got != id {
		t.Errorf("read back %q, %v", got, ok)
	}
	if _, ok := accesskey.ReadInstanceFile(file, []byte("fedcba9876543210fedcba9876543210")); ok {
		t.Error("a file copied to another machine yields its id")
	}
	if _, ok := accesskey.ReadInstanceFile(accesskey.InstanceFile("-bad", machine), machine); ok {
		t.Error("an id outside the pattern is read")
	}
	if _, ok := accesskey.ReadInstanceFile([]byte(id+"\n"), machine); ok {
		t.Error("a file without the hash is read")
	}
	mac := accesskey.MachineHash(machine)
	if len(mac) != 64 || mac != accesskey.MachineHash([]byte("0123456789abcdef0123456789abcdef")) {
		t.Errorf("the machine's hash %q depends on the trailing line feed", mac)
	}
	sum := sha256.Sum256(machine)
	if mac == hex.EncodeToString(sum[:]) {
		t.Error("the machine's hash is not keyed")
	}
	for _, bad := range []string{"", "-x", ".x", "x y", strings.Repeat("a", 65), "é"} {
		if accesskey.CheckInstanceID(bad) == nil {
			t.Errorf("instance id %q accepted", bad)
		}
	}
	if got := accesskey.DefaultName("build-01.ci.example"); got != "build-01.ci.example" {
		t.Errorf("DefaultName = %q", got)
	}
	if got := accesskey.DefaultName("build_01!.ci.example"); got != "" {
		t.Errorf("DefaultName of a name that fits nowhere = %q", got)
	}
	if got := accesskey.DefaultName(strings.Repeat("a", 60) + ".example.internal"); got != strings.Repeat("a", 60) {
		t.Errorf("DefaultName of a long host = %q", got)
	}
}

// TestInstanceIDAlphabet pins the instance id's form: 10,000 new ids are each i_ and 26
// lower-case Crockford base32 characters, pass the pattern and hold no underscore after
// i_, so none holds an access key secret's or a run key's prefix.
func TestInstanceIDAlphabet(t *testing.T) {
	shape := regexp.MustCompile(`^i_[0-9a-hjkmnp-tv-z]{26}$`)
	for range 10000 {
		id, err := accesskey.NewInstanceID()
		if err != nil {
			t.Fatal(err)
		}
		if !shape.MatchString(id) || strings.Contains(id[len(accesskey.InstancePrefix):], "_") || accesskey.CheckInstanceID(id) != nil {
			t.Fatalf("instance id %q", id)
		}
	}
}

// TestInstanceIDKnownAnswers pins the encoding of 16 bytes in an instance id: the 128
// bits big-endian in groups of 5, the last group filled with zero bits, no padding. The
// fixture's bytes, which its instance id holds in base64url, are among them.
func TestInstanceIDKnownAnswers(t *testing.T) {
	fixture, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(keys(t).AccessKey.InstanceID, "i_"))
	if err != nil {
		t.Fatal(err)
	}
	seq := func(from byte) []byte {
		b := make([]byte, 16)
		for i := range b {
			b[i] = from + byte(i)
		}
		return b
	}
	for _, c := range []struct {
		b    []byte
		want string
	}{
		{seq(0x80), "i_g20r50w4gp38f249ha5rs3cehw"},
		{fixture, "i_g6187145gt3rh2cahe68v3mfj0"},
		{seq(0x00), "i_000g40r40m30e209185gr38e1w"},
		{bytes.Repeat([]byte{0xff}, 16), "i_zzzzzzzzzzzzzzzzzzzzzzzzzw"},
	} {
		if got := accesskey.InstanceIDOf(c.b); got != c.want || accesskey.CheckInstanceID(got) != nil {
			t.Errorf("%x: %q, want %q", c.b, got, c.want)
		}
	}
	if !bytes.Equal(fixture, seq(0x81)) {
		t.Errorf("the fixture instance id holds %x", fixture)
	}
}

// TestPostEnrols posts an enrolment to a fake server signing under the fixture
// signing key: a 201 verifies and pins; a 401 is unauthorized; a signed 409, key_limit
// or key_invalid, and a signed 429, rate_limited, is its code, verified under the key
// its body lists, and one that lists no key is answer_unsigned; a signed 409 or 429
// with another status's code is an error; a signed 201 the schema refuses is an error;
// an unsigned answer, a 429 included, is answer_unsigned with its status.
func TestPostEnrols(t *testing.T) {
	k := keys(t)
	signer := k.SigningKey.key(t)
	status, body := http.StatusCreated, bytes.TrimSpace(read(t, "fixtures/enrolment/answer.json"))
	sign := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != accesskey.EnrolmentPath || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-Qory-Contract-Version") != "1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b, _ := io.ReadAll(r.Body)
		var req accesskey.EnrolmentRequest
		if json.Unmarshal(b, &req) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// A key the checks refuse or a proof that does not verify under it: unsigned.
		if !req.VerifyProof() {
			w.WriteHeader(http.StatusConflict)
			io.WriteString(w, `{"error":"key_invalid"}`)
			return
		}
		if sign && status != http.StatusUnauthorized {
			w.Header().Set(accesskey.HeaderSignature, signer.SignAnswer(accesskey.Answer{Enrolment: true, Status: status, RequestSignature: req.Proof, Body: body}))
		}
		w.WriteHeader(status)
		w.Write(body)
	}))
	defer srv.Close()
	key, err := accesskey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	r, err := accesskey.NewEnrolmentRequest(key, "qecn_F1XT0RE0000000000000000000."+k.SigningKey.Fingerprint, "build-01", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	got, err := r.Post(ctx, nil, srv.URL, "qory/test")
	if err != nil || got.AccessKeyID != "ak_f1xt0re000000000" || len(got.Pin) != 1 {
		t.Fatalf("201: %+v, %v", got, err)
	}
	status, body = http.StatusUnauthorized, []byte(`{"error":"unauthorized"}`)
	if _, err := r.Post(ctx, nil, srv.URL, "qory/test"); code(err) != accesskey.CodeUnauthorized {
		t.Errorf("401: %v", err)
	}
	keys := `"apiary_public_key":[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `"}]`
	status, body = http.StatusConflict, []byte(`{"error":"key_limit",`+keys+`}`)
	if _, err := r.Post(ctx, nil, srv.URL, "qory/test"); code(err) != accesskey.CodeKeyLimit {
		t.Errorf("signed 409 key_limit: %v", err)
	}
	body = []byte(`{"error":"key_invalid",` + keys + `}`)
	if _, err := r.Post(ctx, nil, srv.URL, "qory/test"); code(err) != accesskey.CodeKeyInvalid {
		t.Errorf("signed 409 key_invalid: %v", err)
	}
	body = []byte(`{"error":"key_limit"}`)
	if _, err := r.Post(ctx, nil, srv.URL, "qory/test"); code(err) != accesskey.CodeAnswerUnsigned {
		t.Errorf("a signed 409 that lists no key: %v", err)
	}
	status, body = http.StatusTooManyRequests, []byte(`{"error":"rate_limited",`+keys+`}`)
	var limited *accesskey.Refusal
	_, err = r.Post(ctx, nil, srv.URL, "qory/test")
	if !errors.As(err, &limited) || limited.Code != accesskey.CodeRateLimited ||
		limited.Status != http.StatusTooManyRequests || limited.From != accesskey.FromApiary {
		t.Errorf("signed 429 rate_limited: %v", err)
	}
	body = []byte(`{"error":"rate_limited"}`)
	_, err = r.Post(ctx, nil, srv.URL, "qory/test")
	if code(err) != accesskey.CodeAnswerUnsigned {
		t.Errorf("a signed 429 that lists no key: %v", err)
	}
	// A signed refusal whose code its status does not carry is an error, no refusal.
	for s, b := range map[int]string{
		http.StatusTooManyRequests: `{"error":"key_limit",` + keys + `}`,
		http.StatusConflict:        `{"error":"rate_limited",` + keys + `}`,
	} {
		status, body = s, []byte(b)
		var ref *accesskey.Refusal
		_, err := r.Post(ctx, nil, srv.URL, "qory/test")
		if err == nil || errors.As(err, &ref) {
			t.Errorf("a signed %d %s: %v", s, b, err)
		}
	}
	status = http.StatusConflict
	// The server refuses a key the checks refuse or a proof that does not verify under
	// it with an unsigned 409 key_invalid, before it signs anything: answer_unsigned,
	// with its status.
	sign = false
	for _, b := range []string{`{"error":"key_invalid"}`, `{"error":"key_invalid",` + keys + `}`} {
		body = []byte(b)
		var ref *accesskey.Refusal
		if _, err := r.Post(ctx, nil, srv.URL, "qory/test"); !errors.As(err, &ref) || ref.Code != accesskey.CodeAnswerUnsigned || ref.Status != http.StatusConflict || ref.From != "" {
			t.Errorf("an unsigned 409 %s: %v", b, err)
		}
	}
	// A 429 per source address goes out unsigned: answer_unsigned, with its status.
	status = http.StatusTooManyRequests
	limit := `{"error":"rate_limited"`
	for _, b := range []string{limit + `}`, limit + `,` + keys + `}`} {
		body = []byte(b)
		var ref *accesskey.Refusal
		_, err := r.Post(ctx, nil, srv.URL, "qory/test")
		if !errors.As(err, &ref) || ref.Code != accesskey.CodeAnswerUnsigned ||
			ref.Status != http.StatusTooManyRequests {
			t.Errorf("an unsigned 429 %s: %v", b, err)
		}
	}
	sign = true
	status = http.StatusCreated
	for name, b := range map[string]string{
		"a node_kind against its id": `{"version":1,"access_key_id":"ak_f1xt0re000000000","node_id":"nd_f1xt0re000000000","node_kind":"pool","stored_secrets":false,"apiary_public_key":[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `"}]}`,
		"three keys":                 `{"version":1,"access_key_id":"ak_f1xt0re000000000","node_id":"nd_f1xt0re000000000","node_kind":"node","stored_secrets":false,"apiary_public_key":[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `"},{"alg":"ed25519","public_key":"` + k.NextSigningKey.PublicKey + `"},{"alg":"ed25519","public_key":"` + k.AccessKey.PublicKey + `"}]}`,
		"an unknown member":          `{"version":1,"access_key_id":"ak_f1xt0re000000000","node_id":"nd_f1xt0re000000000","node_kind":"node","stored_secrets":false,"extra":1,"apiary_public_key":[{"alg":"ed25519","public_key":"` + k.SigningKey.PublicKey + `"}]}`,
	} {
		body = []byte(b)
		if got, err := r.Post(ctx, nil, srv.URL, "qory/test"); err == nil {
			t.Errorf("a 201 with %s: accepted as %+v", name, got)
		}
	}
	sign = false
	status, body = http.StatusCreated, bytes.TrimSpace(read(t, "fixtures/enrolment/answer.json"))
	if _, err := r.Post(ctx, nil, srv.URL, "qory/test"); code(err) != accesskey.CodeAnswerUnsigned {
		t.Errorf("unsigned 201: %v", err)
	}
	if _, err := r.Post(ctx, nil, "http://qory.example", "qory/test"); err == nil {
		t.Error("plain http to another host than loopback is accepted")
	}
}

// TestErrorsNeverQuoteASecret pins that a secret pasted where another value belongs,
// a public key, an access key id, an instance id, a name, a pin or a server URL, is
// named in the error and never quoted.
func TestErrorsNeverQuoteASecret(t *testing.T) {
	secret := keys(t).AccessKey.Secret
	_, e1 := accesskey.ParsePublicKey(secret)
	_, e2 := accesskey.ParsePin([]byte(`[{"alg":"ed25519","public_key":"` + secret + `"}]`))
	_, e3 := accesskey.NormaliseCode("qecn_F1XT0RE0000000000000000000." + secret)
	r, _ := accesskey.NewEnrolmentRequest(keys(t).accessKey(t), "qecn_F1XT0RE0000000000000000000."+keys(t).SigningKey.Fingerprint, "build-01", time.Now())
	_, e4 := r.Post(context.Background(), nil, "https://"+secret, "test")
	for i, err := range []error{e1, e2, e3, e4, accesskey.CheckID(secret), accesskey.CheckInstanceID(secret), accesskey.CheckName(secret), accesskey.CheckNodeID(strings.ToUpper(secret))} {
		if err == nil || strings.Contains(err.Error(), secret[4:]) || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(secret[4:])) {
			t.Errorf("%d: %v", i, err)
		}
	}
}

// TestErrorsNeverQuoteARunKey pins that a run key pasted where another value belongs, a
// public key, an access key id, an instance id, a name, a pin or a server URL, is
// named in the error and never quoted, as an access key secret is: a pin or a document
// that contains one is ErrRunKeyInDocument, which errors.Is reports as
// ErrSecretInDocument too, and a document with an access key secret is still
// ErrSecretInDocument alone.
func TestErrorsNeverQuoteARunKey(t *testing.T) {
	var v struct {
		RunKey struct {
			RunKey string `json:"run_key"`
		} `json:"run_key"`
	}
	if err := json.Unmarshal(read(t, "fixtures/known-answers/through-gateway.json"), &v); err != nil {
		t.Fatal(err)
	}
	rk := v.RunKey.RunKey
	payload := rk[4:24]
	_, e1 := accesskey.ParsePublicKey(rk)
	_, e2 := accesskey.ParsePin([]byte(`[{"alg":"ed25519","public_key":"` + rk + `"}]`))
	_, e3 := accesskey.ParsePin([]byte(`[{"alg":"ed25519","` + rk + `":"x"}]`))
	r, _ := accesskey.NewEnrolmentRequest(keys(t).accessKey(t), "qecn_F1XT0RE0000000000000000000."+keys(t).SigningKey.Fingerprint, "build-01", time.Now())
	_, e4 := r.Post(context.Background(), nil, "https://qory.example/?k="+rk, "test")
	for i, err := range []error{e1, e2, e3, e4, accesskey.CheckID(rk), accesskey.CheckInstanceID(rk), accesskey.CheckName(rk), accesskey.CheckName(strings.ToUpper(rk[:12])), accesskey.CheckNodeID(rk)} {
		if err == nil || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(payload)) || strings.Contains(strings.ToLower(err.Error()), "qrk_") {
			t.Errorf("%d: %v", i, err)
		}
	}
	for i, err := range []error{e2, e3} {
		if !errors.Is(err, accesskey.ErrRunKeyInDocument) || !errors.Is(err, accesskey.ErrSecretInDocument) || err.Error() != "the document contains a run key, which belongs in QORY_RUN_KEY and nowhere else" {
			t.Errorf("pin %d: %v; want ErrRunKeyInDocument", i, err)
		}
	}
	if err := accesskey.CheckName("x" + rk[:8]); err == nil || !strings.Contains(err.Error(), "(a value that contains a run key)") {
		t.Errorf("a name with a run key: %v; want it named", err)
	}
	if !accesskey.ContainsSecret("QRK_x") || !accesskey.DocumentContainsSecret(map[string]any{"a": []any{"qrk_x"}}) || accesskey.ContainsSecret("qr_k") {
		t.Error("ContainsSecret or DocumentContainsSecret does not report qrk_ in any case")
	}
	secret := keys(t).AccessKey.Secret
	if err := accesskey.SecretInDocument([]any{rk, secret}); err != accesskey.ErrSecretInDocument {
		t.Errorf("a document with both: %v; want ErrSecretInDocument", err)
	}
	if err := accesskey.SecretInDocument(map[string]any{"run": "qory.example"}); err != nil {
		t.Errorf("a document with neither: %v", err)
	}
}

// TestRefusedKeysVerifyNothing pins that a key the key checks refuse verifies no
// signature, as a key and in a pin: the forged signature R = identity, S = 0, which
// crypto/ed25519 accepts under the identity key for any message, and the same
// signature under every other refused key, fail. A pin of such keys verifies nothing.
func TestRefusedKeysVerifyNothing(t *testing.T) {
	var list struct {
		SmallOrder   []struct{ Encoding string } `json:"small_order"`
		NonCanonical []struct{ Encoding string } `json:"non_canonical"`
		Torsion      struct{ Encoding string }   `json:"torsion"`
	}
	load(t, "fixtures/known-answers/small-order.json", &list)
	forged := make([]byte, 64)
	forged[0] = 1
	identity, _ := accesskey.ParsePublicKey(list.SmallOrder[0].Encoding)
	if !ed25519.Verify(identity[:], []byte("any message"), forged) {
		t.Fatal("crypto/ed25519 refuses the forged signature under the identity key; the test proves nothing")
	}
	encodings := []string{list.Torsion.Encoding}
	for _, p := range list.SmallOrder {
		encodings = append(encodings, p.Encoding)
	}
	for _, p := range list.NonCanonical {
		encodings = append(encodings, p.Encoding)
	}
	for _, enc := range encodings {
		pub, err := accesskey.ParsePublicKey(enc)
		if err != nil {
			t.Fatal(err)
		}
		pin := accesskey.Pin{{Alg: "ed25519", PublicKey: enc}}
		for _, m := range []string{"any message", "another", ""} {
			if pub.Verify([]byte(m), forged) || pin.Verify([]byte(m), base64.RawURLEncoding.EncodeToString(forged)) {
				t.Errorf("%s verifies a forged signature over %q", enc, m)
			}
		}
		if pub.VerifyRequest(accesskey.Request{AccessKeyID: "ak_f1xt0re000000000", Method: "GET", Target: "/", Timestamp: "1"}, base64.RawURLEncoding.EncodeToString(forged)) {
			t.Errorf("%s verifies a forged request", enc)
		}
		if len(pin.Keys()) != 0 {
			t.Errorf("%s is among a pin's keys", enc)
		}
	}
}

// TestEnrolmentRefusalKnownAnswers verifies the published signed refusals as a machine
// without a pin does: each 409, key_limit and key_invalid, with one key and during a
// rotation with two, and the 429 rate_limited, is its code with its status, verified
// under the key its code's first fingerprint names; the same refusal tampered, signed by
// the next key, bound to another proof, or listing only a key the code does not name,
// is answer_unsigned.
func TestEnrolmentRefusalKnownAnswers(t *testing.T) {
	k := keys(t)
	key := k.accessKey(t)
	one, err := accesskey.NewEnrolmentRequest(key, vectors(t).Enrolment[0].Lines[1], "build-01", time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	two, err := accesskey.NewEnrolmentRequest(key, vectors(t).Enrolment[1].Lines[1], "build-01", time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, v := range vectors(t).Answers {
		if v.Lines[1] != "409" && v.Lines[1] != "429" {
			continue
		}
		n++
		r := one
		if strings.HasSuffix(v.Body, "-rotation.json") {
			r = two
		}
		body := v.body(t)
		var status int
		fmt.Sscanf(v.Lines[1], "%d", &status)
		a := accesskey.Answer{Status: status, Body: body}
		var want struct {
			Error string `json:"error"`
		}
		json.Unmarshal(body, &want)
		var ref *accesskey.Refusal
		_, err := r.VerifyAnswer(a, v.Signature)
		if !errors.As(err, &ref) || ref.Code != want.Error || ref.Status != status {
			t.Errorf("%s: %v", v.Note, err)
		}
		tampered := a
		tampered.Body = bytes.Replace(body, []byte(want.Error), []byte("key_limit"), 1)
		if want.Error == "key_limit" {
			tampered.Body = bytes.Replace(body, []byte("key_limit"), []byte("key_invalid"), 1)
		}
		other := two
		if r == two {
			other = one
		}
		next := k.NextSigningKey.key(t)
		for name, check := range map[string]func() error{
			"tampered":      func() error { _, err := r.VerifyAnswer(tampered, v.Signature); return err },
			"another proof": func() error { _, err := other.VerifyAnswer(a, v.Signature); return err },
			"signed by the next": func() error {
				signed := accesskey.Answer{Enrolment: true, Status: status,
					RequestSignature: r.Proof, Body: body}
				_, err := r.VerifyAnswer(a, next.SignAnswer(signed))
				return err
			},
			"another key listed": func() error {
				b := []byte(`{"error":"key_limit","apiary_public_key":[{"alg":"ed25519","public_key":"` + k.NextSigningKey.PublicKey + `"}]}`)
				_, err := one.VerifyAnswer(accesskey.Answer{Status: 409, Body: b}, next.SignAnswer(accesskey.Answer{Enrolment: true, Status: 409, RequestSignature: one.Proof, Body: b}))
				return err
			},
		} {
			if code(check()) != accesskey.CodeAnswerUnsigned {
				t.Errorf("%s, %s: %v", v.Note, name, check())
			}
		}
	}
	if n != 5 {
		t.Errorf("%d signed refusals; want 5", n)
	}
}

// TestOnlyAGETOrAPOSTIsSigned pins that a request of another method has no request
// string: it is not signed, and no signature verifies for it.
func TestOnlyAGETOrAPOSTIsSigned(t *testing.T) {
	key := keys(t).accessKey(t)
	for _, method := range []string{"PUT", "DELETE", "HEAD", "", "get"} {
		r := accesskey.Request{AccessKeyID: "ak_f1xt0re000000000", InstanceID: "i_x", Method: method, Target: "/"}
		sig, err := key.SignRequest(r)
		if method == "get" {
			if err != nil {
				t.Errorf("a GET in lower case: %v", err)
			}
			continue
		}
		if !errors.Is(err, accesskey.ErrMethod) || sig != "" {
			t.Errorf("%q: %q, %v", method, sig, err)
		}
		get, _ := key.SignRequest(accesskey.Request{AccessKeyID: "ak_f1xt0re000000000", InstanceID: "i_x", Method: "GET", Target: "/"})
		if key.PublicKey().VerifyRequest(r, get) {
			t.Errorf("%q verifies", method)
		}
	}
	for _, origin := range []string{"http://localhost:8787", "http://127.0.0.1:8787", "http://[::1]:8787"} {
		r, _ := accesskey.NewEnrolmentRequest(key, "qecn_F1XT0RE0000000000000000000."+keys(t).SigningKey.Fingerprint, "build-01", time.Now())
		if _, err := r.Post(context.Background(), nil, origin, "test"); err != nil && strings.Contains(err.Error(), "neither https") {
			t.Errorf("%s is refused as an origin", origin)
		}
	}
	r, _ := accesskey.NewEnrolmentRequest(key, "qecn_F1XT0RE0000000000000000000."+keys(t).SigningKey.Fingerprint, "build-01", time.Now())
	if _, err := r.Post(context.Background(), nil, "http://127.0.0.2:8787", "test"); err == nil || !strings.Contains(err.Error(), "neither https") {
		t.Errorf("http to 127.0.0.2, which server.schema.json refuses: %v", err)
	}
}

// TestReadRefusalIsApiarys pins that a code read from the server's signed answer is
// Qory Apiary's refusal, From apiary, and that From does not show in its text.
func TestReadRefusalIsApiarys(t *testing.T) {
	r := accesskey.ReadRefusal(http.StatusConflict, []byte(`{"error":"instance_limit","names":["n1"]}`))
	if r == nil || r.Code != accesskey.CodeInstanceLimit || r.Status != http.StatusConflict || r.From != accesskey.FromApiary {
		t.Fatalf("read %+v", r)
	}
	if got, want := r.Error(), "instance_limit (status 409): n1"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if r := accesskey.ReadRefusal(http.StatusConflict, []byte(`{}`)); r != nil {
		t.Errorf("a body without a code: %+v", r)
	}
	// A Text, the link's message, is the whole of Error, whatever the members say.
	r.Detail, r.Text = "register https://apiary.example/v1/runs", "the text the user reads"
	if got := r.Error(); got != "the text the user reads" {
		t.Errorf("Error() with a Text = %q", got)
	}
}

// TestWithoutVariablesTakesOutForagersOwn pins the environment a program Forager starts
// receives: the access key's variables and the run key's are taken out, and every
// other variable is kept as it was, in its order.
func TestWithoutVariablesTakesOutForagersOwn(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		accesskey.EnvSecret + "=qak_not-a-real-one",
		accesskey.EnvID + "=ak_f1xt0re000000000",
		accesskey.EnvPin + "=[]",
		accesskey.EnvRunKey + "=qrk_not-a-real-one.sig",
		"QORY_RUN_KEY_OTHER=kept",
		"HOME=/home/user",
	}
	got := accesskey.WithoutVariables(env)
	if want := []string{"PATH=/usr/bin", "QORY_RUN_KEY_OTHER=kept", "HOME=/home/user"}; strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %q, want %q", got, want)
	}
	if accesskey.EnvRunKey != "QORY_RUN_KEY" {
		t.Errorf("EnvRunKey is %q", accesskey.EnvRunKey)
	}
}

// TestContainsSecretCatchesEachKind pins the check for each kind of secret, an access
// key secret, qak_, a run key, qrk_, a run code, qecr_, and an enrolment code, qecn_,
// qecp_, qecg_, qeci_, qecd_ and qecm_, in lower, upper and mixed case: ContainsSecret
// and DocumentContainsSecret report each, SecretInDocument returns the kind's error,
// and ErrRunCodeInDocument and ErrEnrolmentCodeInDocument start with the fix, quote
// nothing and are an ErrSecretInDocument. A value with more than one kind gets the
// first kind's error in the order qak_, qrk_, qecr_, then the enrolment code's, and a
// near miss is no secret.
func TestContainsSecretCatchesEachKind(t *testing.T) {
	for _, c := range []struct {
		value string
		want  error
	}{
		{"x qak_y", accesskey.ErrSecretInDocument}, {"x QAK_Y", accesskey.ErrSecretInDocument},
		{"x qrk_y", accesskey.ErrRunKeyInDocument}, {"x QRK_Y", accesskey.ErrRunKeyInDocument},
		{"x qecr_y", accesskey.ErrRunCodeInDocument}, {"x QECR_Y", accesskey.ErrRunCodeInDocument},
		{"x qEcR_y", accesskey.ErrRunCodeInDocument},
		{"qecr_x qrk_y", accesskey.ErrRunKeyInDocument}, {"QECR_x QAK_y", accesskey.ErrSecretInDocument},
		{"x qecn_y", accesskey.ErrEnrolmentCodeInDocument}, {"x QeCn_Y", accesskey.ErrEnrolmentCodeInDocument},
		{"x qecp_y", accesskey.ErrEnrolmentCodeInDocument}, {"x qECP_Y", accesskey.ErrEnrolmentCodeInDocument},
		{"x qecg_y", accesskey.ErrEnrolmentCodeInDocument}, {"x QecG_Y", accesskey.ErrEnrolmentCodeInDocument},
		{"x qeci_y", accesskey.ErrEnrolmentCodeInDocument}, {"x QEcI_Y", accesskey.ErrEnrolmentCodeInDocument},
		{"x qecd_y", accesskey.ErrEnrolmentCodeInDocument}, {"x QeCd_Y", accesskey.ErrEnrolmentCodeInDocument},
		{"qecd_x qecr_y", accesskey.ErrRunCodeInDocument},
		{"x qecm_y", accesskey.ErrEnrolmentCodeInDocument}, {"x QeCm_Y", accesskey.ErrEnrolmentCodeInDocument},
		{"qecm_x qrk_y", accesskey.ErrRunKeyInDocument},
		{"qecn_x qecr_y", accesskey.ErrRunCodeInDocument}, {"QECP_x QRK_y", accesskey.ErrRunKeyInDocument},
		{"qeci_x qak_y", accesskey.ErrSecretInDocument},
		{"qec_r", nil}, {"qecr-x", nil}, {"qecrx", nil}, {"run code", nil},
		{"qecx_y", nil}, {"qecn-y", nil}, {"qecny", nil}, {"enrolment code", nil},
	} {
		secret := c.want != nil
		if got := accesskey.ContainsSecret(c.value); got != secret {
			t.Errorf("ContainsSecret(%q) = %t, want %t", c.value, got, secret)
		}
		for _, doc := range []any{c.value, []any{"a", c.value}, map[string]any{"a": c.value}, map[string]any{c.value: 1}, map[any]any{c.value: 1}} {
			if got := accesskey.DocumentContainsSecret(doc); got != secret {
				t.Errorf("DocumentContainsSecret(%#v) = %t, want %t", doc, got, secret)
			}
			if got := accesskey.SecretInDocument(doc); got != c.want {
				t.Errorf("SecretInDocument(%#v) = %v, want %v", doc, got, c.want)
			}
		}
	}
	err := accesskey.ErrRunCodeInDocument
	if want := "remove the run code from the document: a run code belongs in a machine's start data only"; err.Error() != want {
		t.Errorf("ErrRunCodeInDocument = %q, want %q", err, want)
	}
	if !errors.Is(err, accesskey.ErrSecretInDocument) || errors.Is(err, accesskey.ErrRunKeyInDocument) || errors.Is(accesskey.ErrRunKeyInDocument, err) {
		t.Error("ErrRunCodeInDocument is not an ErrSecretInDocument alone")
	}
	if len(err.Error()) > 100 || strings.Contains(strings.ToLower(err.Error()), "qecr_") {
		t.Errorf("ErrRunCodeInDocument is over 100 characters or contains the prefix: %q", err)
	}
	err = accesskey.ErrEnrolmentCodeInDocument
	if want := "remove the enrolment code from the document: an enrolment code belongs in an enrolment request only"; err.Error() != want {
		t.Errorf("ErrEnrolmentCodeInDocument = %q, want %q", err, want)
	}
	if !errors.Is(err, accesskey.ErrSecretInDocument) || errors.Is(err, accesskey.ErrRunKeyInDocument) || errors.Is(err, accesskey.ErrRunCodeInDocument) ||
		errors.Is(accesskey.ErrRunCodeInDocument, err) {
		t.Error("ErrEnrolmentCodeInDocument is not an ErrSecretInDocument alone")
	}
	if len(err.Error()) > 100 || accesskey.ContainsSecret(err.Error()) {
		t.Errorf("ErrEnrolmentCodeInDocument is over 100 characters or contains a prefix: %q", err)
	}
}

// TestAnEnrolmentCodeIsRefusedAndPhrased pins an enrolment code, qecn_, qecp_, qecg_,
// qeci_, qecd_ or qecm_ in any case, where a secret does not belong: a pin, a name, an
// instance id and a server URL that contain one are refused, and no error quotes the
// code; a name's and a value's phrase is the enrolment code's, and IsNamePhrase reports
// it. The code still makes an enrolment request, whose body contains it as it is.
func TestAnEnrolmentCodeIsRefusedAndPhrased(t *testing.T) {
	for _, prefix := range []string{"qecn_", "QECP_", "qEcG_", "qeci_", "QeCd_", "qEcM_"} {
		code := prefix + "F1XT0RE0000000000000000000." + keys(t).SigningKey.Fingerprint
		if _, err := accesskey.ParsePin([]byte(`[{"alg":"` + code + `","public_key":"` + keys(t).SigningKey.PublicKey + `"}]`)); err != accesskey.ErrEnrolmentCodeInDocument {
			t.Errorf("a pin with %s: %v; want ErrEnrolmentCodeInDocument", prefix, err)
		}
		r, err := accesskey.NewEnrolmentRequest(keys(t).accessKey(t), code, "build-01", time.Now())
		if err != nil {
			t.Fatalf("%s: %v", prefix, err)
		}
		if body, _ := json.Marshal(r); !strings.Contains(string(body), strings.ToLower(prefix)+"F1XT0RE0000000000000000000.") {
			t.Errorf("%s: the request's body %s does not contain the code", prefix, body)
		}
		_, post := r.Post(context.Background(), nil, "https://qory.example/?c="+code, "test")
		for i, err := range []error{post, accesskey.CheckName("x" + code[:12]), accesskey.CheckName(strings.ToUpper(code[:12])), accesskey.CheckInstanceID(code[:20])} {
			if err == nil || accesskey.ContainsSecret(err.Error()) || strings.Contains(err.Error(), "F1XT0RE") {
				t.Errorf("%s, %d: %v", prefix, i, err)
			}
		}
		if post == nil || post.Error() != "remove the enrolment code from the server URL: the URL is a scheme, a host and an optional port" {
			t.Errorf("a server URL with %s: %v", prefix, post)
		}
		if got := accesskey.ShownName(prefix+"x", true); got != "(a name that contains an enrolment code)" || !accesskey.IsNamePhrase(got) {
			t.Errorf("ShownName(%s) = %s, IsNamePhrase %t", prefix, got, accesskey.IsNamePhrase(got))
		}
		if got := accesskey.ShownValue("x: "+prefix+"y", true); got != "(a value that contains an enrolment code)" {
			t.Errorf("ShownValue(%s) = %s", prefix, got)
		}
	}
}

// TestARunCodeIsRefusedAndPhrased pins a run code, qecr_ in any case, where a secret
// does not belong: a pin, a name, an instance id and a server URL that contain one are
// refused, and no error quotes the code; a name's and a value's phrase is the run
// code's, and IsNamePhrase reports it.
func TestARunCodeIsRefusedAndPhrased(t *testing.T) {
	code := "qecr_F1XT0RE0000000000000000000." + keys(t).SigningKey.Fingerprint
	if _, err := accesskey.ParsePin([]byte(`[{"alg":"` + code + `","public_key":"` + keys(t).SigningKey.PublicKey + `"}]`)); err != accesskey.ErrRunCodeInDocument {
		t.Errorf("a pin with a run code: %v; want ErrRunCodeInDocument", err)
	}
	r, _ := accesskey.NewEnrolmentRequest(keys(t).accessKey(t), "qecn_F1XT0RE0000000000000000000."+keys(t).SigningKey.Fingerprint, "build-01", time.Now())
	_, post := r.Post(context.Background(), nil, "https://qory.example/?c="+code, "test")
	for i, err := range []error{post, accesskey.CheckName("x" + code[:12]), accesskey.CheckName(strings.ToUpper(code[:12])), accesskey.CheckInstanceID(code[:20])} {
		if err == nil || strings.Contains(strings.ToLower(err.Error()), "qecr_") || strings.Contains(err.Error(), "F1XT0RE") {
			t.Errorf("%d: %v", i, err)
		}
	}
	if post == nil || post.Error() != "remove the run code from the server URL: the URL is a scheme, a host and an optional port" {
		t.Errorf("a server URL with a run code: %v", post)
	}
	if got := accesskey.ShownName("QECR_x", true); got != "(a name that contains a run code)" || !accesskey.IsNamePhrase(got) {
		t.Errorf("ShownName = %s, IsNamePhrase %t", got, accesskey.IsNamePhrase(got))
	}
	if got := accesskey.ShownValue("x: qecr_y", true); got != "(a value that contains a run code)" {
		t.Errorf("ShownValue = %s", got)
	}
}

// TestFixedSecretErrorsPassShownError pins the fixed texts that speak of a secret: the
// error of a code of no known shape, an access key's enrolment method given a run code,
// and a server URL that contains an access key secret, a run key, a run code or an
// enrolment code. None contains qak_, qrk_, qecr_, qecn_, qecp_, qecg_, qeci_, qecd_ or
// qecm_, so ShownError returns each error itself and its text reaches the reader.
func TestFixedSecretErrorsPassShownError(t *testing.T) {
	_, shape := accesskey.NormaliseCode("qecx_F1XT0RE0000000000000000000.x")
	run, err := accesskey.NewEnrolmentRequest(keys(t).accessKey(t), "qecr_F1XT0RE0000000000000000000."+keys(t).SigningKey.Fingerprint, "run-01", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, forKey := run.Post(context.Background(), nil, "https://qory.example", "test")
	viaURL := func(serverURL string) error {
		_, err := run.PostRunVia(context.Background(), http.DefaultClient, serverURL, "https://gateway.example", "test")
		return err
	}
	for want, err := range map[string]error{
		"use an enrolment code of the form qec[npgidmr]_ and 26 characters, then a dot and a fingerprint":                                                shape,
		"redeem a run code with PostRunVia or VerifyRunAnswer: the request's code is a run code, and PostVia, Post and VerifyAnswer enrol an access key": forKey,
		"remove the access key secret from the server URL: the URL is a scheme, a host and an optional port":                                             viaURL("https://qory.example/QAK_x"),
		"remove the run key from the server URL: the URL is a scheme, a host and an optional port":                                                       viaURL("https://qory.example/qrk_x"),
		"remove the run code from the server URL: the URL is a scheme, a host and an optional port":                                                      viaURL("https://qory.example/qecr_x"),
		"remove the enrolment code from the server URL: the URL is a scheme, a host and an optional port":                                                viaURL("https://qory.example/QeCg_x"),
	} {
		if err == nil || err.Error() != want {
			t.Errorf("got %v, want %s", err, want)
			continue
		}
		if (strings.Contains(want, "server URL") || strings.HasPrefix(want, "use an enrolment code")) && len(want) > 100 {
			t.Errorf("%q is over 100 characters", want)
		}
		if got := accesskey.ShownError(err); got != err {
			t.Errorf("ShownError(%q) = %q, want the error itself", err, got)
		}
	}
}

// TestShownName pins the phrase a name that contains qak_, qrk_, qecr_, qecn_, qecp_,
// qecg_, qeci_, qecd_ or qecm_ in any case is shown as, the first kind's in that order
// when it contains more than one, and a clean name quoted or bare.
func TestShownName(t *testing.T) {
	const ak, rk, rc = "(a name that contains an access key secret)", "(a name that contains a run key)", "(a name that contains a run code)"
	const ec = "(a name that contains an enrolment code)"
	for _, c := range []struct {
		name  string
		quote bool
		want  string
	}{
		{"qak_x", true, ak}, {"QAK_x", false, ak}, {"x.QaK_y", true, ak},
		{"qrk_x", false, rk}, {"QRK_x", true, rk}, {"x.qRk_y", false, rk},
		{"qrk_x.qak_y", true, ak}, {"QRK_x.QAK_y", false, ak},
		{"qecr_x", false, rc}, {"QECR_x", true, rc}, {"x.qEcR_y", false, rc},
		{"qecr_x.qrk_y", true, rk}, {"QECR_x.QAK_y", false, ak},
		{"qecn_x", false, ec}, {"QeCn_x", true, ec}, {"qecp_x", true, ec}, {"x.qECP_y", false, ec},
		{"qecg_x", false, ec}, {"QECG_x", true, ec}, {"qeci_x", true, ec}, {"x.QecI_y", false, ec},
		{"qecd_x", true, ec}, {"x.QECD_y", false, ec}, {"qecd_x.qrk_y", true, rk},
		{"qecm_x", true, ec}, {"x.QECM_y", false, ec}, {"qecm_x.qecr_y", true, rc},
		{"qecn_x.qecr_y", true, rc}, {"QECP_x.QRK_y", false, rk}, {"qecg_x.qak_y", true, ak},
		{"model", true, `"model"`}, {"model", false, "model"}, {"qak-x", false, "qak-x"}, {"qecx_y", false, "qecx_y"},
	} {
		if got := accesskey.ShownName(c.name, c.quote); got != c.want {
			t.Errorf("ShownName(%q, %t) = %s, want %s", c.name, c.quote, got, c.want)
		}
	}
}

// TestShownValue pins the phrase a value that contains qak_, qrk_, qecr_, qecn_, qecp_,
// qecg_, qeci_, qecd_ or qecm_ in any case is shown as, the first kind's in that order
// when it contains more than one, and a clean value quoted or bare.
func TestShownValue(t *testing.T) {
	const ak, rk, rc = "(a value that contains an access key secret)", "(a value that contains a run key)", "(a value that contains a run code)"
	const ec = "(a value that contains an enrolment code)"
	for _, c := range []struct {
		value string
		quote bool
		want  string
	}{
		{"qak_x", true, ak}, {"QAK_x", false, ak}, {"x: QaK_y", true, ak},
		{"qrk_x", false, rk}, {"QRK_x", true, rk}, {"x: qRk_y", false, rk},
		{"qrk_x qak_y", true, ak}, {"QRK_x QAK_y", false, ak},
		{"qecr_x", false, rc}, {"QECR_x", true, rc}, {"x: qEcR_y", false, rc},
		{"qecr_x qrk_y", true, rk}, {"QECR_x QAK_y", false, ak},
		{"qecn_x", false, ec}, {"QeCn_x", true, ec}, {"qecp_x", true, ec}, {"x: qECP_y", false, ec},
		{"qecg_x", false, ec}, {"QECG_x", true, ec}, {"qeci_x", true, ec}, {"x: QecI_y", false, ec},
		{"qecd_x", true, ec}, {"x: QECD_y", false, ec}, {"qecd_x qrk_y", true, rk},
		{"qecm_x", true, ec}, {"x: QECM_y", false, ec}, {"qecm_x qecr_y", true, rc},
		{"qecn_x qecr_y", true, rc}, {"QECP_x QRK_y", false, rk}, {"qecg_x qak_y", true, ak},
		{"qecx_y", false, "qecx_y"},
		{"exit status 3", true, `"exit status 3"`}, {"exit status 3", false, "exit status 3"}, {"qak-x", false, "qak-x"},
	} {
		if got := accesskey.ShownValue(c.value, c.quote); got != c.want {
			t.Errorf("ShownValue(%q, %t) = %s, want %s", c.value, c.quote, got, c.want)
		}
	}
}

// TestShownNames pins a list of names as a message or an event lists them: each shown
// as ShownName shows it bare, in order, each phrase once, and a clean name as often as
// it is given.
func TestShownNames(t *testing.T) {
	const ak, rk = "(a name that contains an access key secret)", "(a name that contains a run key)"
	for _, c := range []struct{ in, want []string }{
		{nil, nil},
		{[]string{"files", "QAK_a", "qrk_b", "x.qak_c", "QRK_d"}, []string{"files", ak, rk}},
		{[]string{"qrk_a.qak_b", "qrk_c"}, []string{ak, rk}},
		{[]string{"files", "files", "model"}, []string{"files", "files", "model"}},
	} {
		if got := accesskey.ShownNames(c.in); !slices.Equal(got, c.want) {
			t.Errorf("ShownNames(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestShownError pins an error as a message wraps it: the same error when its text
// contains neither prefix, and otherwise one whose text is the value's phrase and which
// still wraps it.
func TestShownError(t *testing.T) {
	clean := errors.New("exit status 3")
	if got := accesskey.ShownError(clean); got != clean {
		t.Errorf("ShownError(%v) = %v, want the error itself", clean, got)
	}
	for text, want := range map[string]string{
		"open /x/qak_y: no such file":  "(a value that contains an access key secret)",
		"QRK_x":                        "(a value that contains a run key)",
		"qrk_x QaK_y":                  "(a value that contains an access key secret)",
		"open /x/qecr_y: no such file": "(a value that contains a run code)",
		"QECR_x":                       "(a value that contains a run code)",
		"open /x/qecn_y: no such file": "(a value that contains an enrolment code)",
		"QECP_x":                       "(a value that contains an enrolment code)",
		"x qEcG_y":                     "(a value that contains an enrolment code)",
		"qeci_x":                       "(a value that contains an enrolment code)",
		"qeci_x qecr_y":                "(a value that contains a run code)",
		"open /x/QeCd_y: no such file": "(a value that contains an enrolment code)",
	} {
		err := fmt.Errorf("wrapped: %w", errors.New(text))
		got := accesskey.ShownError(err)
		if got.Error() != want || !errors.Is(got, err) {
			t.Errorf("ShownError(%q) = %q, wraps %v; want %q wrapping it", text, got, errors.Is(got, err), want)
		}
	}
}

// TestARefusalPrintsAPhraseForASecretInAName pins a refusal's text: a name the answer
// gave that contains qak_ or qrk_ in any case prints the name's phrase, each phrase
// once, and a clean name prints as it is.
func TestARefusalPrintsAPhraseForASecretInAName(t *testing.T) {
	r := accesskey.ReadRefusal(409, []byte(`{"error":"tool_unknown","names":["files","qak_x","QAK_y","qrk_z"]}`))
	if want := "tool_unknown (status 409): files, (a name that contains an access key secret), (a name that contains a run key)"; r == nil || r.Error() != want {
		t.Errorf("Error = %v, want %s", r, want)
	}
	if r.Names[1] != "qak_x" {
		t.Errorf("the names changed: %q", r.Names)
	}
}

// TestAnEnrolmentsDialErrorPrintsAPhraseForASecret pins the error of an enrolment that
// fails before an answer: when its text contains qak_ or qrk_ in any case, a proxy's
// address of the caller's client say, the error prints the value's phrase in its place,
// and still wraps the client's error.
func TestAnEnrolmentsDialErrorPrintsAPhraseForASecret(t *testing.T) {
	key, err := accesskey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	r, err := accesskey.NewEnrolmentRequest(key, "qecn_F1XT0RE0000000000000000000."+keys(t).SigningKey.Fingerprint, "build-01", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for proxy, phrase := range map[string]string{
		"http://qak_fake.example:1":  "(a value that contains an access key secret)",
		"http://QRK_FAKE.example:1":  "(a value that contains a run key)",
		"http://qecr_fake.example:1": "(a value that contains a run code)",
		"http://QECR_FAKE.example:1": "(a value that contains a run code)",
		"http://qecn_fake.example:1": "(a value that contains an enrolment code)",
		"http://QeCi_FAKE.example:1": "(a value that contains an enrolment code)",
		"http://qecd_fake.example:1": "(a value that contains an enrolment code)",
		"http://QeCm_FAKE.example:1": "(a value that contains an enrolment code)",
	} {
		p, _ := url.Parse(proxy)
		hc := &http.Client{Transport: &http.Transport{
			Proxy: http.ProxyURL(p),
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				return nil, fmt.Errorf("dial %s: connection refused", addr)
			},
		}}
		for what, post := range map[string]func() error{
			"Post": func() error {
				_, err := r.Post(context.Background(), hc, "https://apiary.example", "qory/test")
				return err
			},
			"PostVia": func() error {
				_, err := r.PostVia(context.Background(), hc, "https://apiary.example", "https://gateway.example", "qory/test")
				return err
			},
		} {
			err := post()
			want := "enrolment https://apiary.example" + accesskey.EnrolmentPath + ": " + phrase
			var ue *url.Error
			if err == nil || err.Error() != want || !errors.As(err, &ue) {
				t.Errorf("%s through %s: %v, want %q wrapping a *url.Error", what, proxy, err, want)
			}
		}
	}
}
