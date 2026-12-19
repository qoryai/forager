package contracts_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/qoryai/forager/contracts"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The fixtures of the access key: enrolment's schema, and the known answers this
// contract publishes, recomputed here with Go's standard library alone.

// b64 decodes a binary value of the contract: base64url without padding, decoded
// strictly, so padding, a character of the standard alphabet or non-zero bits after the
// last full byte fail the test.
func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	return b
}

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

func hexSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func fingerprint(pub []byte) string {
	h := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(h[:16])
}

// counting returns n bytes counting up from first, so counting(1, 32) is bytes 1 to 32.
func counting(first, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(first + i)
	}
	return b
}

type keyPair struct {
	Note        string `json:"note"`
	Seed        string `json:"seed"`
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

type fixtureKeys struct {
	AccessKey struct {
		Note             string `json:"note"`
		Secret           string `json:"secret"`
		AccessKeyID      string `json:"access_key_id"`
		InstanceID       string `json:"instance_id"`
		PublicKey        string `json:"public_key"`
		Fingerprint      string `json:"fingerprint"`
		X25519PrivateKey string `json:"x25519_private_key"`
		X25519PublicKey  string `json:"x25519_public_key"`
	} `json:"access_key"`
	SigningKey     keyPair `json:"signing_key"`
	NextSigningKey keyPair `json:"next_signing_key"`
	GatewayKey     struct {
		Secret      string `json:"secret"`
		AccessKeyID string `json:"access_key_id"`
		PublicKey   string `json:"public_key"`
	} `json:"gateway_key"`
}

func loadKeys(t *testing.T) fixtureKeys {
	t.Helper()
	var k fixtureKeys
	load(t, "fixtures/known-answers/keys.json", &k)
	return k
}

// accessKey returns the fixture access key's Ed25519 private key from its secret.
func (k fixtureKeys) accessKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	secret, ok := strings.CutPrefix(k.AccessKey.Secret, "qak_")
	if !ok || len(k.AccessKey.Secret) != 47 {
		t.Fatalf("access key secret %q: want qak_ and 43 characters", k.AccessKey.Secret)
	}
	return ed25519.NewKeyFromSeed(b64(t, secret))
}

// TestSecretsFixturesValidate pins that every fixture of enrolment and of the known
// answers passes its schema: discovery, the registration and its answer, the run key's
// payload, the registration through a gateway, the run code's redemption, the attach
// and the outcome, each with its answer, and the enrolment request, answer and signed
// refusals each against the part of enrolment.schema.json it is.
func TestSecretsFixturesValidate(t *testing.T) {
	c, err := contracts.Compiler()
	if err != nil {
		t.Fatal(err)
	}
	schema := func(ref string) func(any) error {
		s, err := c.Compile(contracts.Base + "/" + ref)
		if err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		return s.Validate
	}
	want := map[string][]string{
		"fixtures/known-answers/discovery.json":                   {"configuration.schema.json"},
		"fixtures/known-answers/registration.json":                {"run-registration.schema.json"},
		"fixtures/known-answers/registration-answer.json":         {"run-configuration.schema.json"},
		"fixtures/known-answers/run-key-payload.json":             {"run-key.schema.json"},
		"fixtures/known-answers/registration-gateway.json":        {"run-registration.schema.json"},
		"fixtures/known-answers/registration-gateway-answer.json": {"run-registration-answer.schema.json"},
		"fixtures/known-answers/attach.json":                      {"run-attach.schema.json"},
		"fixtures/known-answers/attach-answer.json":               {"run-attach-answer.schema.json", "run-configuration.schema.json"},
		"fixtures/known-answers/attach-run-configuration.json":    {"run-configuration.schema.json"},
		"fixtures/known-answers/discovery-gateway.json":           {"configuration.schema.json"},
		"fixtures/known-answers/outcome.json":                     {"run-outcome.schema.json"},
		"fixtures/known-answers/outcome-answer.json":              {"run-outcome-answer.schema.json"},
		"fixtures/known-answers/enrolment-run-request.json":       {"enrolment.schema.json", "enrolment.schema.json#/$defs/request"},
		"fixtures/known-answers/enrolment-run-answer.json":        {"enrolment.schema.json", "enrolment.schema.json#/$defs/run_answer"},
		"fixtures/enrolment/request.json":                         {"enrolment.schema.json", "enrolment.schema.json#/$defs/request"},
		"fixtures/enrolment/request-two-fingerprints.json":        {"enrolment.schema.json", "enrolment.schema.json#/$defs/request"},
		"fixtures/enrolment/request-gateway.json":                 {"enrolment.schema.json", "enrolment.schema.json#/$defs/request"},
		"fixtures/enrolment/answer.json":                          {"enrolment.schema.json", "enrolment.schema.json#/$defs/answer"},
		"fixtures/enrolment/answer-gateway.json":                  {"enrolment.schema.json", "enrolment.schema.json#/$defs/answer"},
		"fixtures/enrolment/answer-adapter.json":                  {"enrolment.schema.json", "enrolment.schema.json#/$defs/answer"},
		"fixtures/enrolment/answer-diagnostics.json":              {"enrolment.schema.json", "enrolment.schema.json#/$defs/answer"},
		"fixtures/enrolment/answer-member.json":                   {"enrolment.schema.json", "enrolment.schema.json#/$defs/answer"},
		"fixtures/enrolment/refusal-key-limit.json":               {"enrolment.schema.json", "enrolment.schema.json#/$defs/refusal"},
		"fixtures/enrolment/refusal-key-invalid.json":             {"enrolment.schema.json", "enrolment.schema.json#/$defs/refusal"},
		"fixtures/enrolment/refusal-key-limit-rotation.json":      {"enrolment.schema.json", "enrolment.schema.json#/$defs/refusal"},
		"fixtures/enrolment/refusal-key-invalid-rotation.json":    {"enrolment.schema.json", "enrolment.schema.json#/$defs/refusal"},
		"fixtures/enrolment/refusal-rate-limited.json":            {"enrolment.schema.json", "enrolment.schema.json#/$defs/refusal"},
	}
	data := map[string]bool{
		"fixtures/known-answers/keys.json":            true,
		"fixtures/known-answers/signatures.json":      true,
		"fixtures/known-answers/through-gateway.json": true,
		"fixtures/known-answers/small-order.json":     true,
	}
	for _, dir := range []string{"fixtures/enrolment", "fixtures/known-answers"} {
		for _, f := range files(t, dir) {
			if _, ok := want[f]; !ok && !data[f] {
				t.Errorf("%s: a fixture no test validates", f)
			}
		}
	}
	for f, refs := range want {
		doc, err := contracts.Document(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, ref := range refs {
			if err := schema(ref)(doc); err != nil {
				t.Errorf("%s against %s: %v", f, ref, err)
			}
		}
	}
	// The parts of enrolment.schema.json are distinct: a request is no answer, and an
	// access key's answer is no run's.
	request, _ := contracts.Document("fixtures/enrolment/request.json")
	if schema("enrolment.schema.json#/$defs/answer")(request) == nil {
		t.Error("the enrolment request passes as an answer")
	}
	answer, _ := contracts.Document("fixtures/enrolment/answer.json")
	run, _ := contracts.Document("fixtures/known-answers/enrolment-run-answer.json")
	if schema("enrolment.schema.json#/$defs/run_answer")(answer) == nil {
		t.Error("an access key's enrolment answer passes as a run's")
	}
	if schema("enrolment.schema.json#/$defs/answer")(run) == nil {
		t.Error("a run's enrolment answer passes as an access key's")
	}
}

// TestEnrolmentAnswerNodeKinds pins node_kind against node_id in the enrolment answer:
// node with nd_, pool with np_, gateway with ng_, adapter with na_, diagnostics with
// dg_ and member with mb_ pass, and every other pair is refused.
func TestEnrolmentAnswerNodeKinds(t *testing.T) {
	s := compile(t, "enrolment.schema.json")["enrolment.schema.json"]
	kinds := map[string]string{"node": "nd_", "pool": "np_", "gateway": "ng_", "adapter": "na_", "diagnostics": "dg_", "member": "mb_"}
	for kind := range kinds {
		for _, prefix := range kinds {
			var doc map[string]any
			if err := json.Unmarshal(read(t, "fixtures/enrolment/answer.json"), &doc); err != nil {
				t.Fatal(err)
			}
			doc["node_kind"], doc["node_id"] = kind, prefix+"f1xt0re000000000"
			err := s.Validate(doc)
			if want := kinds[kind] == prefix; want != (err == nil) {
				t.Errorf("node_kind %s with an %s id: %v; want accepted %t", kind, prefix, err, want)
			}
		}
	}
}

// TestRunAnswerFixturesBreakOneRule pins each invalid fixture of a run code's answer to
// the one rule of $defs/run_answer it breaks: the place in the answer and the keyword
// that fails there, and no other. An unknown member, access_key_id, fails
// additionalProperties at the top, and documents of another type than object fails
// type at /documents.
func TestRunAnswerFixturesBreakOneRule(t *testing.T) {
	c, err := contracts.Compiler()
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(contracts.Base + "/enrolment.schema.json#/$defs/run_answer")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"access-key-id":     "/ additionalProperties",
		"no-run-key":        "/ required",
		"run-id-upper-case": "/run_id pattern",
		"no-documents":      "/ required",
		"documents-array":   "/documents type",
		"documents-null":    "/documents type",
	}
	const prefix = "fixtures/invalid/enrolment-run-answer-"
	seen := map[string]bool{}
	for _, f := range files(t, "fixtures/invalid") {
		name, ok := strings.CutPrefix(f, prefix)
		if !ok {
			continue
		}
		name = strings.TrimSuffix(name, ".json")
		seen[name] = true
		rule, ok := want[name]
		if !ok {
			t.Errorf("%s: no rule pinned for the fixture", f)
			continue
		}
		doc, err := contracts.Document(f)
		if err != nil {
			t.Fatal(err)
		}
		var ve *jsonschema.ValidationError
		if err := s.Validate(doc); !errors.As(err, &ve) {
			t.Errorf("%s passes $defs/run_answer: %v", f, err)
			continue
		}
		if got := failures(ve); len(got) != 1 || got[0] != rule {
			t.Errorf("%s fails %q; want %q alone", f, got, rule)
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("%s%s.json is missing", prefix, name)
		}
	}
}

// failures returns the leaves of ve, each its place in the document and the last
// keyword of its keyword path, sorted and each once.
func failures(ve *jsonschema.ValidationError) []string {
	if len(ve.Causes) == 0 {
		kw := ve.ErrorKind.KeywordPath()
		return []string{"/" + strings.Join(ve.InstanceLocation, "/") + " " + kw[len(kw)-1]}
	}
	var out []string
	for _, c := range ve.Causes {
		out = append(out, failures(c)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// TestEnrolmentCodePrefixes pins the prefixes of the enrolment request's code: qecn_,
// qecp_, qecg_, qeci_, qecd_, qecm_ and qecr_ in lower case pass, and qec_ alone, an
// unknown letter, qecx_, and a prefix in upper case are refused, as a server refuses a
// malformed code, an invalid request, 400. The refused codes are tested inline, as documents here.
func TestEnrolmentCodePrefixes(t *testing.T) {
	c, err := contracts.Compiler()
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(contracts.Base + "/enrolment.schema.json#/$defs/request")
	if err != nil {
		t.Fatal(err)
	}
	request := func(code string) any {
		var doc any
		if err := json.Unmarshal([]byte(`{"version":1,"code":"`+code+`","name":"build-01","public_key":"ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ","timestamp":1700000000,"proof":"FpoHd4N0bTpTLiGcpfTyn3ax8g-BoPaa-V9Lm5y8P2yi_IKuftZb_AYwlpykH6PfqBASCuS9ZOfbZU-eIB83CQ"}`), &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	for prefix, want := range map[string]bool{
		"qecn_": true, "qecp_": true, "qecg_": true, "qeci_": true, "qecd_": true, "qecm_": true, "qecr_": true,
		"qec_": false, "qecx_": false, "QECN_": false, "QECR_": false, "QECD_": false, "QECM_": false,
	} {
		err := s.Validate(request(prefix + "F1XT0RE0000000000000000000.uoES-kuj1vk0sq0qoGlmAg"))
		if (err == nil) != want {
			t.Errorf("a code with %s: %v; want accepted %t", prefix, err, want)
		}
	}
}

// TestFixtureAccessKey pins the fixture access key and the fixture signing keys: each
// public key and fingerprint from its seed, the X25519 private key as the clamped first
// 32 bytes of SHA-512(seed), and the X25519 public key two ways, from the private key
// with crypto/ecdh, and as the Montgomery u-coordinate of the Ed25519 public key.
func TestFixtureAccessKey(t *testing.T) {
	k := loadKeys(t)
	a := k.AccessKey
	priv := k.accessKey(t)
	if seed := priv.Seed(); !bytes.Equal(seed, counting(1, 32)) {
		t.Errorf("access key seed %x; want bytes 1 to 32", seed)
	}
	pub := []byte(priv.Public().(ed25519.PublicKey))
	if !bytes.Equal(pub, b64(t, a.PublicKey)) {
		t.Errorf("Ed25519 public key %s; want %s", base64.RawURLEncoding.EncodeToString(pub), a.PublicKey)
	}
	if fp := fingerprint(pub); fp != a.Fingerprint {
		t.Errorf("access key fingerprint %s; want %s", fp, a.Fingerprint)
	}
	if !regexp.MustCompile(`^ak_[0-9a-hjkmnp-tv-z]{16}$`).MatchString(a.AccessKeyID) {
		t.Errorf("access key id %q outside its pattern", a.AccessKeyID)
	}
	if want := "i_" + base64.RawURLEncoding.EncodeToString(counting(129, 16)); a.InstanceID != want ||
		!regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`).MatchString(a.InstanceID) {
		t.Errorf("instance id %q; want %q, i_ and bytes 129 to 144", a.InstanceID, want)
	}

	h := sha512.Sum512(priv.Seed())
	clamped := slices.Clone(h[:32])
	clamped[0] &= 248
	clamped[31] &= 127
	clamped[31] |= 64
	if !bytes.Equal(clamped, b64(t, a.X25519PrivateKey)) {
		t.Errorf("X25519 private key %s; want %s", base64.RawURLEncoding.EncodeToString(clamped), a.X25519PrivateKey)
	}
	want := b64(t, a.X25519PublicKey)
	for name, scalar := range map[string][]byte{"clamped": clamped, "unclamped": h[:32]} {
		x, err := ecdh.X25519().NewPrivateKey(scalar)
		if err != nil {
			t.Fatal(err)
		}
		if got := x.PublicKey().Bytes(); !bytes.Equal(got, want) {
			t.Errorf("X25519 public key of the %s scalar %x; want %x", name, got, want)
		}
	}
	if got := montgomery(t, pub); !bytes.Equal(got, want) {
		t.Errorf("u-coordinate of the Ed25519 public key %x; want %x", got, want)
	}

	for name, s := range map[string]struct {
		key   keyPair
		first int
	}{"signing key": {k.SigningKey, 65}, "next signing key": {k.NextSigningKey, 161}} {
		seed := b64(t, s.key.Seed)
		if !bytes.Equal(seed, counting(s.first, 32)) {
			t.Errorf("%s seed %x; want bytes %d to %d", name, seed, s.first, s.first+31)
		}
		pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
		if !bytes.Equal(pub, b64(t, s.key.PublicKey)) {
			t.Errorf("%s public key %s; want %s", name, base64.RawURLEncoding.EncodeToString(pub), s.key.PublicKey)
		}
		if fp := fingerprint(pub); fp != s.key.Fingerprint {
			t.Errorf("%s fingerprint %s; want %s", name, fp, s.key.Fingerprint)
		}
	}
}

type signedVector struct {
	Note       string   `json:"note"`
	Body       *string  `json:"body"`
	BodyLength *int     `json:"body_length"`
	Lines      []string `json:"lines"`
	Length     int      `json:"length"`
	Signature  string   `json:"signature"`
}

type signatureVectors struct {
	Requests  []signedVector `json:"requests"`
	Enrolment []signedVector `json:"enrolment"`
	Answers   []signedVector `json:"answers"`
}

// message joins a vector's lines by a line feed, with none after the last, and checks
// its length.
func (v signedVector) message(t *testing.T) []byte {
	t.Helper()
	m := []byte(strings.Join(v.Lines, "\n"))
	if len(m) != v.Length {
		t.Errorf("%s: the message is %d bytes; want %d", v.Note, len(m), v.Length)
	}
	return m
}

// body returns the bytes of the file a vector lists, or none for an empty name.
func (v signedVector) body(t *testing.T) []byte {
	t.Helper()
	if v.Body == nil {
		t.Fatalf("%s: no body", v.Note)
	}
	if *v.Body == "" {
		return nil
	}
	name, ok := strings.CutPrefix(*v.Body, "fixtures/")
	if !ok {
		t.Fatalf("%s: body %q outside fixtures/", v.Note, *v.Body)
	}
	return read(t, "fixtures/"+name)
}

// signs checks that sig is the signature under priv of m: it verifies under the public
// key, and Ed25519 being deterministic, signing again returns the same bytes.
func signs(t *testing.T, what string, priv ed25519.PrivateKey, m []byte, sig string) {
	t.Helper()
	s := b64(t, sig)
	if !ed25519.Verify(priv.Public().(ed25519.PublicKey), m, s) {
		t.Errorf("%s: the signature does not verify", what)
	}
	if again := ed25519.Sign(priv, m); !bytes.Equal(again, s) {
		t.Errorf("%s: signature %s; want %s", what, sig, base64.RawURLEncoding.EncodeToString(again))
	}
}

// TestRequestSignatures pins the request strings and their known answers under the
// fixture access key: a GET's six lines with the timestamp, the same with a query, a
// registration's POST, whose sixth line is its raw body, the file in the vector's
// body field, and which is the request of fixtures/signed/register-valid.json, and a
// run API POST whose target has ?session=<n>, with its body on the sixth line.
func TestRequestSignatures(t *testing.T) {
	k := loadKeys(t)
	priv := k.accessKey(t)
	var v signatureVectors
	load(t, "fixtures/known-answers/signatures.json", &v)
	if len(v.Requests) != 4 {
		t.Fatalf("%d request vectors; want 4", len(v.Requests))
	}
	for i, r := range v.Requests {
		if len(r.Lines) != 6 || r.Lines[0] != "qory-request-ed25519-v1" ||
			r.Lines[1] != k.AccessKey.AccessKeyID || r.Lines[2] != k.AccessKey.InstanceID {
			t.Errorf("%s: lines %q; want the domain line, the access key id and the instance id, then three", r.Note, r.Lines)
			continue
		}
		switch want := map[bool]string{true: "GET", false: "POST"}[i < 2]; {
		case r.Lines[3] != want:
			t.Errorf("%s: method %q; want %s", r.Note, r.Lines[3], want)
		case want == "GET":
			if _, err := strconv.ParseUint(r.Lines[5], 10, 64); err != nil {
				t.Errorf("%s: timestamp line %q", r.Note, r.Lines[5])
			}
		case i == 3:
			if path, query, _ := strings.Cut(r.Lines[4], "?"); !strings.HasPrefix(path, "/v1/runs/") || !strings.HasPrefix(query, "session=") || r.Body != nil {
				t.Errorf("%s: target %q; want a run API path with ?session= and no body file", r.Note, r.Lines[4])
			}
		default:
			if body := r.body(t); string(body) != r.Lines[5] {
				t.Errorf("%s: the body line is not the file %s", r.Note, *r.Body)
			}
			var signed struct {
				Target  string            `json:"target"`
				Headers map[string]string `json:"headers"`
				Body    string            `json:"body"`
			}
			load(t, "fixtures/signed/register-valid.json", &signed)
			if signed.Target != r.Lines[4] || signed.Body != r.Lines[5] || signed.Headers["X-Qory-Signature-Ed25519"] != r.Signature {
				t.Errorf("%s: fixtures/signed/register-valid.json is not this request", r.Note)
			}
		}
		signs(t, r.Note, priv, r.message(t), r.Signature)
	}
}

// TestEnrolmentProofs pins the enrolment proof's five lines, built from the request's
// body, and the proof the body carries, under the fixture access key, for a code with
// the signing key's fingerprint and for one made during a rotation with both, and under
// the fixture gateway key for a gateway's request, with the signing key's fingerprint.
func TestEnrolmentProofs(t *testing.T) {
	k := loadKeys(t)
	priv := k.accessKey(t)
	var v signatureVectors
	load(t, "fixtures/known-answers/signatures.json", &v)
	if len(v.Enrolment) != 3 {
		t.Fatalf("%d enrolment vectors; want 3", len(v.Enrolment))
	}
	gatewaySecret, _ := strings.CutPrefix(k.GatewayKey.Secret, "qak_")
	gatewayPriv := ed25519.NewKeyFromSeed(b64(t, gatewaySecret))
	fingerprints := []string{k.SigningKey.Fingerprint, k.NextSigningKey.Fingerprint}
	for i, e := range v.Enrolment {
		priv, publicKey, codeKeys := priv, k.AccessKey.PublicKey, fingerprints[:1]
		switch i {
		case 1:
			codeKeys = fingerprints
		case 2:
			priv, publicKey = gatewayPriv, k.GatewayKey.PublicKey
		}
		var body struct {
			Code      string `json:"code"`
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
			Timestamp int64  `json:"timestamp"`
			Proof     string `json:"proof"`
		}
		if err := json.Unmarshal(e.body(t), &body); err != nil {
			t.Fatal(err)
		}
		want := []string{"qory-enrol-ed25519-v1", body.Code, body.PublicKey, body.Name, strconv.FormatInt(body.Timestamp, 10)}
		if !slices.Equal(e.Lines, want) {
			t.Errorf("%s: lines %q; want %q from the body", e.Note, e.Lines, want)
		}
		if body.PublicKey != publicKey {
			t.Errorf("%s: public key %s; want %s", e.Note, body.PublicKey, publicKey)
		}
		parts := strings.Split(body.Code, ".")
		if !slices.Equal(parts[1:], codeKeys) {
			t.Errorf("%s: the code's fingerprints %q; want %q", e.Note, parts[1:], codeKeys)
		}
		signs(t, e.Note, priv, e.message(t), body.Proof)
	}
}

// TestAnswerSignatures pins the six lines of a signed answer and their known answers
// under the fixture signing key: 200 with the discovery body and 404 with an empty
// body, to the GET of discovery, and 200 to the registration with its run
// configuration and that digest alone, under qory-answer-ed25519-v1; 201 to the enrolment request, whose line 3 is the
// request's proof, and 201 to the gateway's request, naming the fixture gateway key, the signed 409s key_limit and key_invalid at enrolment, with one key
// and, during a rotation, to the request with two fingerprints, with two keys, current
// first, and the signed 429 rate_limited per code with one key, under
// qory-enrol-answer-ed25519-v1. A signature under one domain line does not verify under
// the other.
func TestAnswerSignatures(t *testing.T) {
	k := loadKeys(t)
	signing := ed25519.NewKeyFromSeed(b64(t, k.SigningKey.Seed))
	var v signatureVectors
	load(t, "fixtures/known-answers/signatures.json", &v)
	if len(v.Answers) != 10 {
		t.Fatalf("%d answer vectors; want 10", len(v.Answers))
	}
	var proof, rotation, gatewayProof struct {
		Proof string `json:"proof"`
	}
	load(t, "fixtures/enrolment/request.json", &proof)
	load(t, "fixtures/enrolment/request-two-fingerprints.json", &rotation)
	load(t, "fixtures/enrolment/request-gateway.json", &gatewayProof)
	for _, a := range v.Answers {
		domain := "qory-answer-ed25519-v1"
		if a.Lines[1] == "201" || a.Lines[1] == "409" || a.Lines[1] == "429" {
			domain = "qory-enrol-answer-ed25519-v1"
		}
		if len(a.Lines) != 6 || a.Lines[0] != domain {
			t.Errorf("%s: lines %q; want six, the first the domain line %s", a.Note, a.Lines, domain)
			continue
		}
		body := a.body(t)
		if a.BodyLength == nil || len(body) != *a.BodyLength {
			t.Errorf("%s: body of %d bytes; want %v", a.Note, len(body), a.BodyLength)
		}
		if a.Lines[3] != hexSHA256(body) {
			t.Errorf("%s: line 4 %s; want the body's SHA-256 %s", a.Note, a.Lines[3], hexSHA256(body))
		}
		switch {
		case a.Lines[1] == "200" && a.Lines[5] != "":
			if a.Lines[2] != v.Requests[2].Signature || a.Lines[4] != "" || a.Lines[5] != "sha256="+hexSHA256(body) {
				t.Errorf("%s: lines %q; want the registration's signature, no configuration digest and the run configuration's", a.Note, a.Lines)
			}
		case a.Lines[1] == "200":
			if a.Lines[2] != v.Requests[0].Signature || a.Lines[4] != "sha256="+hexSHA256(body) || a.Lines[5] != "" {
				t.Errorf("%s: lines %q; want the GET's signature, the discovery digest and no run-configuration digest", a.Note, a.Lines)
			}
			var d struct {
				APIaryPublicKey []struct {
					PublicKey string `json:"public_key"`
				} `json:"apiary_public_key"`
			}
			if err := json.Unmarshal(body, &d); err != nil || len(d.APIaryPublicKey) != 1 || d.APIaryPublicKey[0].PublicKey != k.SigningKey.PublicKey {
				t.Errorf("%s: discovery lists %v; want the fixture signing key", a.Note, d.APIaryPublicKey)
			}
		case a.Lines[1] == "404":
			if a.Lines[2] != v.Requests[0].Signature || a.Lines[4] != "" || a.Lines[5] != "" {
				t.Errorf("%s: lines %q; want the GET's signature and no digest", a.Note, a.Lines)
			}
		case a.Lines[1] == "201":
			gateway := a.Body != nil && *a.Body == "fixtures/enrolment/answer-gateway.json"
			wantProof, wantID, wantKind := proof.Proof, k.AccessKey.AccessKeyID, "node"
			if gateway {
				wantProof, wantID, wantKind = gatewayProof.Proof, k.GatewayKey.AccessKeyID, "gateway"
			}
			if a.Lines[2] != wantProof || a.Lines[4] != "" || a.Lines[5] != "" {
				t.Errorf("%s: lines %q; want the enrolment proof and no digest", a.Note, a.Lines)
			}
			var e struct {
				NodeKind        string `json:"node_kind"`
				AccessKeyID     string `json:"access_key_id"`
				APIaryPublicKey []struct {
					PublicKey string `json:"public_key"`
				} `json:"apiary_public_key"`
			}
			if err := json.Unmarshal(body, &e); err != nil || e.AccessKeyID != wantID || e.NodeKind != wantKind ||
				len(e.APIaryPublicKey) != 1 || e.APIaryPublicKey[0].PublicKey != k.SigningKey.PublicKey {
				t.Errorf("%s: the answer contains %s and %v; want the fixture access key and signing key", a.Note, e.AccessKeyID, e.APIaryPublicKey)
			}
		case a.Lines[1] == "409" || a.Lines[1] == "429":
			two := a.Body != nil && strings.HasSuffix(*a.Body, "-rotation.json")
			want := proof.Proof
			if two {
				want = rotation.Proof
			}
			if a.Lines[2] != want || a.Lines[4] != "" || a.Lines[5] != "" {
				t.Errorf("%s: lines %q; want the enrolment proof and no digest", a.Note, a.Lines)
			}
			var r struct {
				Error           string `json:"error"`
				APIaryPublicKey []struct {
					PublicKey string `json:"public_key"`
				} `json:"apiary_public_key"`
			}
			keys := []string{k.SigningKey.PublicKey}
			if two {
				keys = append(keys, k.NextSigningKey.PublicKey)
			}
			codes := map[string][]string{
				"409": {"key_limit", "key_invalid"},
				"429": {"rate_limited"},
			}[a.Lines[1]]
			err := json.Unmarshal(body, &r)
			if err != nil || !slices.Contains(codes, r.Error) ||
				len(r.APIaryPublicKey) != len(keys) {
				t.Errorf("%s: the refusal contains %s and %v", a.Note, r.Error, r.APIaryPublicKey)
				continue
			}
			for i, key := range keys {
				if r.APIaryPublicKey[i].PublicKey != key {
					t.Errorf("%s: key %d is %s; want %s", a.Note, i, r.APIaryPublicKey[i].PublicKey, key)
				}
			}
		default:
			t.Errorf("%s: status %q", a.Note, a.Lines[1])
		}
		signs(t, a.Note, signing, a.message(t), a.Signature)
		other := slices.Clone(a.Lines)
		other[0] = map[string]string{"qory-answer-ed25519-v1": "qory-enrol-answer-ed25519-v1", "qory-enrol-answer-ed25519-v1": "qory-answer-ed25519-v1"}[domain]
		if ed25519.Verify(signing.Public().(ed25519.PublicKey), []byte(strings.Join(other, "\n")), b64(t, a.Signature)) {
			t.Errorf("%s: the signature verifies under %s", a.Note, other[0])
		}
	}
}

// Edwards25519 in math/big, for the checks crypto/ed25519 keeps to itself: decoding a
// public key strictly or leniently, the order of a point, and the u-coordinate.

var (
	fieldP = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	curveD = func() *big.Int {
		d := new(big.Int).ModInverse(big.NewInt(121666), fieldP)
		d.Mul(d, big.NewInt(-121665))
		return d.Mod(d, fieldP)
	}()
	groupL = func() *big.Int {
		l, _ := new(big.Int).SetString("27742317777372353535851937790883648493", 10)
		return l.Add(l, new(big.Int).Lsh(big.NewInt(1), 252))
	}()
)

type point struct{ x, y *big.Int }

func identity() point { return point{big.NewInt(0), big.NewInt(1)} }

func (a point) equal(b point) bool { return a.x.Cmp(b.x) == 0 && a.y.Cmp(b.y) == 0 }

func mod(x *big.Int) *big.Int { return x.Mod(x, fieldP) }

// add is the complete addition law of the twisted Edwards curve -x² + y² = 1 + d·x²·y².
func (a point) add(b point) point {
	t := mod(new(big.Int).Mul(curveD, mod(new(big.Int).Mul(mod(new(big.Int).Mul(a.x, b.x)), mod(new(big.Int).Mul(a.y, b.y))))))
	x := mod(new(big.Int).Add(new(big.Int).Mul(a.x, b.y), new(big.Int).Mul(a.y, b.x)))
	y := mod(new(big.Int).Add(new(big.Int).Mul(a.y, b.y), new(big.Int).Mul(a.x, b.x)))
	x.Mul(x, new(big.Int).ModInverse(mod(new(big.Int).Add(big.NewInt(1), t)), fieldP))
	y.Mul(y, new(big.Int).ModInverse(mod(new(big.Int).Sub(big.NewInt(1), t)), fieldP))
	return point{mod(x), mod(y)}
}

func (a point) mul(k *big.Int) point {
	r := identity()
	for i := k.BitLen() - 1; i >= 0; i-- {
		r = r.add(r)
		if k.Bit(i) == 1 {
			r = r.add(a)
		}
	}
	return r
}

func littleEndian(b []byte) *big.Int {
	r := slices.Clone(b)
	slices.Reverse(r)
	return new(big.Int).SetBytes(r)
}

func (a point) encode() []byte {
	b := make([]byte, 32)
	a.y.FillBytes(b)
	slices.Reverse(b)
	b[31] |= byte(a.x.Bit(0)) << 7
	return b
}

// decode reads a 32-byte encoding. Strictly, as RFC 8032 decodes, y must be below p and
// x = 0 must come with the sign bit clear; leniently, y is taken mod p and the sign bit
// of x = 0 is ignored, as some decoders do. ok is false for an encoding off the curve,
// or one the strict reading refuses.
func decode(b []byte, strict bool) (point, bool) {
	if len(b) != 32 {
		return point{}, false
	}
	sign := uint(b[31] >> 7)
	yb := slices.Clone(b)
	yb[31] &= 0x7f
	y := littleEndian(yb)
	if y.Cmp(fieldP) >= 0 {
		if strict {
			return point{}, false
		}
		y = mod(y)
	}
	y2 := mod(new(big.Int).Mul(y, y))
	u := mod(new(big.Int).Sub(y2, big.NewInt(1)))
	v := mod(new(big.Int).Add(new(big.Int).Mul(curveD, y2), big.NewInt(1)))
	x2 := mod(new(big.Int).Mul(u, new(big.Int).ModInverse(v, fieldP)))
	x := new(big.Int).ModSqrt(x2, fieldP)
	if x == nil {
		return point{}, false
	}
	if x.Sign() == 0 && sign == 1 {
		if strict {
			return point{}, false
		}
		return point{x, y}, true
	}
	if x.Bit(0) != sign {
		x.Sub(fieldP, x)
	}
	return point{x, y}, true
}

// order is the order of a point of small order, 1, 2, 4 or 8, or 0 for any other point.
func (a point) order() int {
	for _, n := range []int{1, 2, 4, 8} {
		if a.mul(big.NewInt(int64(n))).equal(identity()) {
			return n
		}
	}
	return 0
}

// montgomery returns the u-coordinate of an Ed25519 public key, u = (1 + y) / (1 − y)
// mod p, little-endian.
func montgomery(t *testing.T, pub []byte) []byte {
	t.Helper()
	a, ok := decode(pub, true)
	if !ok {
		t.Fatalf("%x is no canonical point", pub)
	}
	u := mod(new(big.Int).Add(big.NewInt(1), a.y))
	u.Mul(u, new(big.Int).ModInverse(mod(new(big.Int).Sub(big.NewInt(1), a.y)), fieldP))
	b := make([]byte, 32)
	mod(u).FillBytes(b)
	slices.Reverse(b)
	return b
}

// TestSmallOrderList pins the public keys enrolment refuses. The eight canonical
// encodings of the points of small order decode strictly to points of the order they
// are listed with; the six non-canonical encodings fail the strict decoding and decode
// leniently to one of those points. The fixture access key passes all five checks:
// canonical, on the curve, not of small order, of prime order, and y ≠ 1. The torsion
// key is the fixture access key plus the first order-8 point and fails only prime
// order. The arithmetic is checked first against crypto/ed25519: the base point times
// the access key's scalar is its public key.
func TestSmallOrderList(t *testing.T) {
	k := loadKeys(t)
	priv := k.accessKey(t)
	h := sha512.Sum512(priv.Seed())
	scalar := slices.Clone(h[:32])
	scalar[0] &= 248
	scalar[31] &= 127
	scalar[31] |= 64
	base, ok := decode(b64(t, "WGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY"), true)
	if !ok {
		t.Fatal("the base point does not decode")
	}
	pub := b64(t, k.AccessKey.PublicKey)
	if got := base.mul(littleEndian(scalar)).encode(); !bytes.Equal(got, pub) {
		t.Fatalf("[s]B is %x; want the access key's public key %x", got, pub)
	}

	var list struct {
		SmallOrder []struct {
			Point    string `json:"point"`
			Order    int    `json:"order"`
			Encoding string `json:"encoding"`
		} `json:"small_order"`
		NonCanonical []struct {
			Point    string `json:"point"`
			Encoding string `json:"encoding"`
		} `json:"non_canonical"`
		Torsion struct {
			Encoding string `json:"encoding"`
		} `json:"torsion"`
	}
	load(t, "fixtures/known-answers/small-order.json", &list)
	if len(list.SmallOrder) != 8 || len(list.NonCanonical) != 6 {
		t.Fatalf("%d small-order and %d non-canonical encodings; want 8 and 6", len(list.SmallOrder), len(list.NonCanonical))
	}
	small := map[string]bool{}
	for _, e := range list.SmallOrder {
		b := b64(t, e.Encoding)
		p, ok := decode(b, true)
		if !ok {
			t.Errorf("%s %s: does not decode strictly", e.Point, e.Encoding)
			continue
		}
		if !bytes.Equal(p.encode(), b) {
			t.Errorf("%s %s: re-encodes to %x", e.Point, e.Encoding, p.encode())
		}
		if n := p.order(); n != e.Order {
			t.Errorf("%s %s: order %d; want %d", e.Point, e.Encoding, n, e.Order)
		}
		small[string(b)] = true
	}
	if len(small) != 8 {
		t.Errorf("%d distinct small-order encodings; want 8", len(small))
	}
	nonCanonical := map[string]bool{}
	for _, e := range list.NonCanonical {
		b := b64(t, e.Encoding)
		if nonCanonical[string(b)] || small[string(b)] {
			t.Errorf("%s %s: listed twice", e.Point, e.Encoding)
		}
		nonCanonical[string(b)] = true
		if _, ok := decode(b, true); ok {
			t.Errorf("%s %s: decodes strictly; want a refusal", e.Point, e.Encoding)
		}
		p, ok := decode(b, false)
		if !ok || !small[string(p.encode())] {
			t.Errorf("%s %s: does not decode leniently to a point of small order", e.Point, e.Encoding)
		}
	}

	a, ok := decode(pub, true)
	if !ok || a.order() != 0 || !a.mul(groupL).equal(identity()) || a.y.Cmp(big.NewInt(1)) == 0 {
		t.Error("the fixture access key fails one of the five checks")
	}
	torsion := b64(t, list.Torsion.Encoding)
	tp, ok := decode(torsion, true)
	if !ok || !bytes.Equal(tp.encode(), torsion) {
		t.Fatalf("the torsion key %s is no canonical point", list.Torsion.Encoding)
	}
	if tp.order() != 0 {
		t.Error("the torsion key is of small order; want only prime order to fail")
	}
	if tp.mul(groupL).equal(identity()) {
		t.Error("the torsion key is of prime order; want [l]T not the identity")
	}
	eight, _ := decode(b64(t, list.SmallOrder[4].Encoding), true)
	if got := a.add(eight).encode(); !bytes.Equal(got, torsion) {
		t.Errorf("the fixture access key plus the first order-8 point is %x; want the torsion key %x", got, torsion)
	}
}

// globMatch matches a deny list entry against a whole name, ignoring case: * matches any
// run of characters, the empty run included.
func globMatch(entry, name string) bool {
	parts := strings.Split(strings.ToUpper(entry), "*")
	name = strings.ToUpper(name)
	if len(parts) == 1 {
		return parts[0] == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	name = name[len(parts[0]):]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(name, p)
		if i < 0 {
			return false
		}
		name = name[i+len(p):]
	}
	return strings.HasSuffix(name, parts[len(parts)-1])
}

// TestDeniedVariables pins denied-variables.json: version 1, names and patterns in the
// entry grammar, and the built-in list's rows, each left out in upper and lower case,
// while names beside them stay.
func TestDeniedVariables(t *testing.T) {
	var d struct {
		Version  int      `json:"version"`
		Names    []string `json:"names"`
		Patterns []string `json:"patterns"`
	}
	load(t, "denied-variables.json", &d)
	if d.Version != 1 {
		t.Errorf("version %d; want 1", d.Version)
	}
	entry := regexp.MustCompile(`^[A-Za-z0-9_*]{1,128}$`)
	for _, list := range []struct {
		name    string
		entries []string
		star    bool
	}{{"names", d.Names, false}, {"patterns", d.Patterns, true}} {
		if len(list.entries) == 0 || !slices.IsSorted(list.entries) || len(slices.Compact(slices.Clone(list.entries))) != len(list.entries) {
			t.Errorf("%s %q; want a sorted list without repeats", list.name, list.entries)
		}
		for _, e := range list.entries {
			if !entry.MatchString(e) || strings.Trim(e, "*") == "" || strings.Contains(e, "*") != list.star {
				t.Errorf("%s: %q outside the entry grammar", list.name, e)
			}
		}
	}
	denied := func(name string) bool {
		for _, e := range append(slices.Clone(d.Names), d.Patterns...) {
			if globMatch(e, name) {
				return true
			}
		}
		return false
	}
	for _, name := range []string{
		"QORY_ACCESS_KEY_SECRET", "QORY_ACCESS_KEY_ID", "QORY_RUN_ID", "QORY_SESSION", "QORY_",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY", "NODE_USE_ENV_PROXY",
		"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO",
		"SSL_CERT_DIR", "GIT_SSL_CAPATH",
		"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "DOCKER_CONFIG",
		"PATH",
		"NODE_OPTIONS", "LD_PRELOAD", "BASH_ENV", "HOME",
		"IS_SANDBOX", "CLAUDE_CODE_BUBBLEWRAP",
	} {
		for _, n := range []string{name, strings.ToLower(name)} {
			if !denied(n) {
				t.Errorf("%s is not on the deny list", n)
			}
		}
	}
	for _, name := range []string{"NODE_ENV", "APP_REGION", "PATHEXT", "MY_PATH", "PROXY", "HTTP_PROXY_URL", "QORY", "DOCKER_BUILDKIT", "ANTHROPIC_BASE_URL"} {
		if denied(name) {
			t.Errorf("%s is on the deny list; want it left to the server", name)
		}
	}
}

// TestDeniedVariablesListsCredentials pins forge_tokens and model_keys of
// denied-variables.json, as ForgeTokenNames and ModelKeyNames return them: each a
// sorted list of names without repeats, apart from names, patterns and each other;
// forge_tokens has the forge tokens' names, and model_keys every variable a runtime
// descriptor of runtimes.json reads a model key from. Each call returns a new slice.
func TestDeniedVariablesListsCredentials(t *testing.T) {
	d, err := contracts.DeniedVariables()
	if err != nil {
		t.Fatal(err)
	}
	forge, model := contracts.ForgeTokenNames(), contracts.ModelKeyNames()
	if !slices.Equal(forge, d.ForgeTokens) || !slices.Equal(model, d.ModelKeys) {
		t.Errorf("ForgeTokenNames %q and ModelKeyNames %q differ from the file", forge, model)
	}
	entry := regexp.MustCompile(`^[A-Za-z0-9_]{1,128}$`)
	var patterns []*regexp.Regexp
	for _, p := range d.Patterns {
		patterns = append(patterns, regexp.MustCompile("(?i)^"+strings.ReplaceAll(regexp.QuoteMeta(p), `\*`, ".*")+"$"))
	}
	matched := func(n string) bool {
		return slices.ContainsFunc(patterns, func(p *regexp.Regexp) bool { return p.MatchString(n) })
	}
	for list, names := range map[string][]string{"forge_tokens": forge, "model_keys": model} {
		if len(names) == 0 || !slices.IsSorted(names) || len(slices.Compact(slices.Clone(names))) != len(names) {
			t.Errorf("%s %q; want a sorted list without repeats", list, names)
		}
		for _, n := range names {
			if !entry.MatchString(n) || slices.Contains(d.Names, n) || matched(n) || slices.Contains(forge, n) && slices.Contains(model, n) {
				t.Errorf("%s: %q is no name, or is in another list or matches a pattern", list, n)
			}
		}
	}
	for _, name := range []string{"GH_TOKEN", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GITLAB_TOKEN", "GL_TOKEN", "BITBUCKET_TOKEN"} {
		if !slices.Contains(forge, name) {
			t.Errorf("%s is not among forge_tokens", name)
		}
	}
	keys := []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"}
	var described struct {
		Runtimes []struct {
			Model *struct {
				Keys []struct {
					Variable string `json:"variable"`
				} `json:"keys"`
			} `json:"model"`
		} `json:"runtimes"`
	}
	load(t, "runtimes.json", &described)
	for _, rt := range described.Runtimes {
		if rt.Model != nil {
			for _, k := range rt.Model.Keys {
				keys = append(keys, k.Variable)
			}
		}
	}
	for _, name := range keys {
		if !slices.Contains(model, name) {
			t.Errorf("%s is not among model_keys", name)
		}
	}
	forge[0], model[0] = "CHANGED", "CHANGED"
	if contracts.ForgeTokenNames()[0] == "CHANGED" || contracts.ModelKeyNames()[0] == "CHANGED" {
		t.Error("a change to a returned slice reached the next call")
	}
}

// TestRunRefusedCodes pins the codes of dev.qory.run.refused: the server's,
// Forager's, qory's and a gateway's, the list a code without a status is held to.
func TestRunRefusedCodes(t *testing.T) {
	var s struct {
		Then struct {
			Properties struct {
				Code struct {
					Enum []string `json:"enum"`
				} `json:"code"`
			} `json:"properties"`
		} `json:"then"`
	}
	load(t, "events/run.refused.schema.json", &s)
	want := []string{
		"answer_unsigned", "apiary_public_key_missing", "bad_request", "batch_refused",
		"credential_check_invalid", "credential_check_unreachable", "credential_conflict", "credential_expired",
		"differs_from_credential", "engine_unreachable", "image_access_denied", "image_missing", "image_not_allowed",
		"image_rate_limited", "image_registry_unreachable", "image_unknown", "image_user_root", "instance_limit",
		"internal", "invalid_request", "key_invalid", "key_limit", "labels_changed", "model_key_missing",
		"mount_contains_forager_files", "mount_mode_conflict", "mount_shared_with_run", "mount_target_conflict",
		"mount_through_link", "not_found", "placeholder_conflict", "rate_limited", "run_attached",
		"run_closed", "run_configuration_invalid", "run_configuration_superseded",
		"run_credential_refused", "run_id_used", "run_key_expired", "run_key_invalid",
		"secrets_not_allowed",
		"server_needs_wall", "session_lost", "stopped", "target_differs_from_credential",
		"tool_unknown", "unauthorized", "unavailable", "unsupported_contract_version",
		"variable_reserved", "wall_required", "workspace_not_served", "workspace_shared_with_build", "wrong_gateway",
	}
	if len(want) != 54 {
		t.Fatalf("%d codes in the test's list; want 54", len(want))
	}
	if got := slices.Sorted(slices.Values(s.Then.Properties.Code.Enum)); !slices.Equal(got, want) {
		t.Errorf("run.refused codes %q; want %q", got, want)
	}
}
