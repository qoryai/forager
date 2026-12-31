package mask_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/mask"
)

// Invented secrets of several lines, as a person saves them.
const (
	keyLine1 = "MIIEvQexampleONEexampleONEexampleONEexampleONEexampleONEexample1"
	keyLine2 = "exampleTWO/exampleTWO+exampleTWO/exampleTWO+exampleTWO/example22"
	keyLine3 = "exampleTHREEexampleTHREEexa="
	keyFile  = "-----BEGIN PRIVATE KEY-----\n" + keyLine1 + "\n" + keyLine2 + "\n" + keyLine3 + "\n-----END PRIVATE KEY-----\n"

	listedKey1 = "exampleKeyONEexampleKeyONEexampleKeyONEexam="
	listedKey2 = "exampleKeyTWO/exampleKeyTWO+exampleKeyTWO/e="
	listedKey3 = "exampleKeySIX_exampleKeySIX-exampleKeySIX_e="

	objectFile = "A=b\nAPP_SECRET={\"db\":\"postgres://shop:Passw0rd11@db\",\"api\":\"example-Key-22\"}\n"
	envInJSON  = "{\n  \"env_secret\": \"DATABASE_URL=postgres://shop:Passw0rd44@db/shop\\nAPI_KEY=example-Key-33\\n\"\n}\n"

	certLine = "MIIDexampleCERTexampleCERTexampleCERTexampleCERTexampleCERTexamp"
	chain    = "-----BEGIN CERTIFICATE-----\n" + certLine + "\n-----END CERTIFICATE-----\n" + keyFile

	envFile = `# The settings of the shop
NODE_ENV=production
export SHOP_API_KEY="example-shop-key-1" # the key of the shop
SITE_URL=https://shop.example.com
DATABASE_URL=postgres://shop:example-db-pass@db.example.com/shop?sslmode=require
TEST_DATABASE_URL=postgres://postgres:postgres@localhost/shop
DB_PASSWORD='example pass 2'
TLS_KEY="-----BEGIN PRIVATE KEY-----
` + keyLine1 + `
-----END PRIVATE KEY-----"
QUEUE_TOKEN=
`

	kubeconfig = `apiVersion: v1
kind: Config
clusters:
- name: example
  cluster:
    certificate-authority-data: ZXhhbXBsZSBwdWJsaWMgY2VydGlmaWNhdGU=
    server: https://cluster.example.com
users:
- name: example-admin
  user:
    client-key-data: ZXhhbXBsZSBwcml2YXRlIGtleSBkYXRh
    token: example-cluster-token-1
    exec:
      args:
      - --cluster-name
      - example-cluster
`
)

// serviceAccount is an invented JSON file of a service account, its key on one line.
var serviceAccount = func() string {
	key, _ := json.Marshal(keyFile)
	return `{
  "type": "service_account",
  "project_id": "example-project-1",
  "private_key_id": "0123456789abcdef0123",
  "private_key": ` + string(key) + `,
  "client_email": "shop@example-project-1.example.com",
  "token_uri": "https://oauth2.example.com/token"
}
`
}()

// maskerWith is a masker with the secret value.
func maskerWith(t *testing.T, value string) *mask.Masker {
	t.Helper()
	m := mask.New()
	if err := m.AddSecret([]byte(value)); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestALineOfASecretIsMasked pins a line of a secret of several lines in a text: HasSecret
// finds it, and Replace and a writer replace the part of it that is secret.
func TestALineOfASecretIsMasked(t *testing.T) {
	for name, c := range map[string]struct{ secret, line, want string }{
		"a key's line":            {keyFile, keyLine1, "***"},
		"indented":                {keyFile, "    " + keyLine2, "    ***"},
		"with CRLF":               {keyFile, keyLine1 + "\r\n", "***\r\n"},
		"JSON-escaped":            {keyFile, `"` + strings.ReplaceAll(keyLine2, "/", `\/`) + `"`, `"***"`},
		"percent-encoded":         {keyFile, strings.NewReplacer("/", "%2F", "+", "%2B").Replace(keyLine2), "***"},
		"a last line with its =":  {keyFile, keyLine3, "***"},
		"a secret saved in CRLF":  {strings.ReplaceAll(keyFile, "\n", "\r\n"), keyLine2, "***"},
		"the key of a chain":      {chain, keyLine1, "***"},
		"the key in an .env":      {envFile, keyLine1, "***"},
		"a variable":              {envFile, `const key = "example-shop-key-1"`, `const key = "***"`},
		"a value in quotes":       {envFile, "example pass 2", "***"},
		"the password of a URL":   {envFile, "pass: example-db-pass", "pass: ***"},
		"a field of a JSON file":  {serviceAccount, `"private_key_id": "0123456789abcdef0123",`, `"private_key_id": "***",`},
		"the key in a JSON file":  {serviceAccount, keyLine1, "***"},
		"a token of a kubeconfig": {kubeconfig, "token: example-cluster-token-1", "token: ***"},
		"a key of a kubeconfig":   {kubeconfig, "ZXhhbXBsZSBwcml2YXRlIGtleSBkYXRh", "***"},
		"a name in mixed case":    {"[Interface]\nPrivateKey = example/key+4=\n", "example/key+4=", "***"},
		"an .npmrc":               {"always-auth=true\n//registry.example.com/:_authToken=example-npm-1\n", "example-npm-1", "***"},
		"a list of values":        {"example value 1\nexample value 2\n", "- example value 2", "- ***"},
		"a list of keys":          {listedKey1 + "\n" + listedKey2 + "\n", listedKey2, "***"},
		"a list of URL-safe keys": {listedKey1 + "\n" + listedKey3 + "\n", listedKey3, "***"},
		"a certificate's key":     {"A=b\nSSL_CERTIFICATE_KEY=\"" + keyFile + "\"\n", keyLine1, "***"},
		"a ^ in a password":       {"A=b\nDATABASE_URL=postgres://shop:pa^ssword1@db.example.com/shop\n", "pa^ssword1", "***"},
		"a # in a password":       {"A=b\nDATABASE_URL=postgres://shop:pass#word22@db/shop\n", "pass#word22", "***"},
		"an @ in a password":      {"A=b\nDATABASE_URL=postgres://shop:pass@word^2@db/shop?mail=a@b.c\n", "pass@word^2", "***"},
		"a % in a password":       {"A=b\nDATABASE_URL=postgres://shop:Pa%zzword99@db/shop\n", "Pa%zzword99", "***"},
		"a password as written":   {"A=b\nDATABASE_URL=postgres://shop:pa!ss%40word@db/shop\n", "pa!ss%40word", "***"},
		"a password decoded":      {"A=b\nDATABASE_URL=postgres://shop:pa!ss%40word@db/shop\n", "pa!ss@word", "***"},
		"a JDBC address":          {"A=b\nspring.datasource.url=jdbc:postgresql://shop:Password99@db/shop\n", "Password99", "***"},
		"an address with a query": {"A=b\npostgres://shop:Password99@db/shop?sslmode=require\n", "Password99", "***"},
		"several URLs":            {"A=b\nREDIS_URLS=redis://:Password98@db1,redis://:Password99@db2\n", "Password99", "***"},
		"a URL in braces":         {"A=b\ndb: {url: postgres://shop:Password99@db}\n", "Password99", "***"},
		"several hosts":           {"A=b\nMONGO_URL=mongodb://shop:Password99@db1:27017,db2:27017/shop\n", "Password99", "***"},
		"a password in an object": {objectFile, "Passw0rd11", "***"},
		"an object with a URL":    {objectFile, `{"db":"postgres://shop:Passw0rd11@db","api":"example-Key-22"}`, "***"},
		"an .env in a JSON file":  {envInJSON, "example-Key-33", "***"},
		"its database password":   {envInJSON, "Passw0rd44", "***"},
		"a # in quotes":           {"A=b\nDB_PASSWORD='abc #defghijkl' # the shop\n", "abc #defghijkl", "***"},
		"a # in double quotes":    {"A=b\nDB_PASSWORD=\"abc #defghijkl\" # the shop\n", "abc #defghijkl", "***"},
		"a list of addresses":     {"https://hooks.example.com/a1\nhttps://hooks.example.com/b2\n", "to https://hooks.example.com/b2", "to ***"},
	} {
		m := maskerWith(t, c.secret)
		if !m.HasSecret(c.line) {
			t.Errorf("%s: HasSecret(%q) = false", name, c.line)
		}
		if got := m.Replace(c.line); got != c.want {
			t.Errorf("%s: Replace(%q) = %q, want %q", name, c.line, got, c.want)
		}
		var out bytes.Buffer
		w := mask.NewWriter(&out, m)
		for i := range len(c.line) {
			w.Write([]byte{c.line[i]})
		}
		w.Flush()
		if out.String() != c.want {
			t.Errorf("%s: the writer wrote %q, want %q", name, out.String(), c.want)
		}
	}
}

// TestAWholeSecretOfSeveralLinesIsOneMask pins that the lines leave the whole value one ***,
// also in one-byte writes, and that a part of it is a *** for each line.
func TestAWholeSecretOfSeveralLinesIsOneMask(t *testing.T) {
	escaped, _ := json.Marshal(keyFile)
	for in, want := range map[string]string{
		"a " + keyFile + "b": "a ***b",
		"a " + strings.ReplaceAll(keyFile, "\n", "\r\n") + "b": "a ***b",
		"a " + string(escaped) + " b":                          `a "***" b`,
		"a " + keyLine1 + "\n" + keyLine2 + "\nb":              "a ***\n***\nb",
	} {
		m := maskerWith(t, keyFile)
		if got := m.Replace(in); got != want {
			t.Errorf("Replace(%q) = %q, want %q", in, got, want)
		}
		var out bytes.Buffer
		w := mask.NewWriter(&out, m)
		for i := range len(in) {
			w.Write([]byte{in[i]})
		}
		w.Flush()
		if out.String() != want {
			t.Errorf("writes of 1 byte of %q: %q, want %q", in, out.String(), want)
		}
	}
}

// TestAnOrdinaryLineOfASecretStays pins the lines that other files have too, of secrets that
// are whole files: HasSecret is false, and Replace leaves them.
func TestAnOrdinaryLineOfASecretStays(t *testing.T) {
	for name, c := range map[string]struct {
		secret string
		lines  []string
	}{
		"a JSON file": {serviceAccount, []string{"{", "}", `"type": "service_account",`, `"project_id": "example-project-1",`,
			`"client_email": "shop@example-project-1.example.com",`, `"token_uri": "https://oauth2.example.com/token"`}},
		"an .env file": {envFile, []string{"# The settings of the shop", "NODE_ENV=production", "SHOP_API_KEY=", "SITE_URL=https://shop.example.com",
			"DATABASE_URL=", "TEST_DATABASE_URL=postgres://postgres:postgres@localhost/shop", "QUEUE_TOKEN="}},
		"a kubeconfig": {kubeconfig, []string{"apiVersion: v1", "kind: Config", "clusters:", "- name: example", "server: https://cluster.example.com",
			"certificate-authority-data: ZXhhbXBsZSBwdWJsaWMgY2VydGlmaWNhdGU=", "- --cluster-name", "- example-cluster"}},
		"a certificate chain": {chain, []string{"-----BEGIN CERTIFICATE-----", certLine, "-----END CERTIFICATE-----"}},
		"a PEM block's headers": {"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF\n\n" + keyLine1 + "\n-----END RSA PRIVATE KEY-----\n",
			[]string{"Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-256-CBC,0123456789ABCDEF"}},
		"names with no value":  {"A=b\nSPRING_DATASOURCE_PASSWORD=\nSPRING_DATASOURCES_PASSWORD=\nqueue-token-of-the-example-shop=\n", []string{"SPRING_DATASOURCE_PASSWORD=", "SPRING_DATASOURCES_PASSWORD=", "queue-token-of-the-example-shop="}},
		"an address with an @": {"A=b\nREGISTRY=https://registry.example.com:8080/packages/@shop/a\n", []string{"https://registry.example.com:8080/packages/@shop/a"}},
		"a URL with a user":    {"A=b\nREPO=https://example-org@dev.example.com/x\n", []string{"REPO=https://example-org@dev.example.com/x"}},
		"placeholders": {"A=b\nDATABASE_URL=postgres://shop:${DB_PASSWORD}@db/shop\nCACHE_URL=redis://shop:$CACHE_PASSWORD@cache/0\nAPI_KEY=${SHOP_API_KEY}\n",
			[]string{"DATABASE_URL=postgres://shop:${DB_PASSWORD}@db/shop", "CACHE_URL=redis://shop:$CACHE_PASSWORD@cache/0", "API_KEY=${SHOP_API_KEY}"}},
		"a text with a port": {"A=b\nNOTE=see https://r.example.com:8080/packages/@shop/a for it\n", []string{"NOTE=see https://r.example.com:8080/packages/@shop/a for it"}},
		"an INI file":        {"[default]\nregion = eu-west-1\naws_secret_access_key = example-aws-key-1\n", []string{"[default]", "region = eu-west-1"}},
		"an XML file":        {"<settings>\n  <password>example-password-1</password>\n</settings>\n", []string{"<settings>", "</settings>"}},
	} {
		m := maskerWith(t, c.secret)
		for _, line := range c.lines {
			if !strings.Contains(c.secret, line) {
				t.Fatalf("%s: the secret has no line %q", name, line)
			}
			if got := m.Replace(line); got != line || m.HasSecret(line) {
				t.Errorf("%s: Replace(%q) = %q, HasSecret %v", name, line, got, m.HasSecret(line))
			}
		}
	}
}

// TestTheLinesOfAVariableFollowItsName pins AddVariable: the lines of a value are masked only
// when the name tells of a key, or once the value is added as a secret too.
func TestTheLinesOfAVariableFollowItsName(t *testing.T) {
	const value, line = "npm ci --example\nnpm run example-build", "npm run example-build"
	m := mask.New()
	m.AddVariable("SETUP", []byte(value))
	if got := m.Replace(line); got != line || m.HasSecret(line) {
		t.Errorf("an ordinary name: Replace = %q, HasSecret %v", got, m.HasSecret(line))
	}
	m.AddVariable("SETUP_TOKEN", []byte(value))
	if got := m.Replace(line); got != "***" || !m.HasSecret(line) {
		t.Errorf("a telling name: Replace = %q, HasSecret %v", got, m.HasSecret(line))
	}
}

// TestALargestSecretOfShortLines pins a value of about mask.MaxSecretSize bytes with 1800
// lines: each is masked, they leave the masker room for its other values, and 10,000 lines of
// other text pass in the bound of the other timing tests.
func TestALargestSecretOfShortLines(t *testing.T) {
	var lines []string
	for i := range 1800 {
		lines = append(lines, fmt.Sprintf("Exam%04d", i))
	}
	m := maskerWith(t, strings.Join(lines, "\n"))
	if got := m.Replace("a " + strings.Join(lines, " b ")); strings.Contains(got, "Exam") {
		t.Error("Replace left a line")
	}
	for i := range mask.MaxSecrets - 1 {
		if err := m.AddSecret(fmt.Appendf(nil, "fake-value-%04d", i)); err != nil {
			t.Fatal(err)
		}
	}
	w := mask.NewWriter(io.Discard, m)
	start := time.Now()
	for i := range 10000 {
		fmt.Fprintf(w, "line %d of the output of a long command that prints no secret\n", i)
	}
	took := time.Since(start)
	t.Logf("10,000 lines took %v", took)
	if limit := slower * 10 * time.Second; took > limit {
		t.Errorf("10,000 lines took %v, more than %v", took, limit)
	}
}
