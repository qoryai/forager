package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/refusal"
)

// MaxVariableValue is the most bytes of UTF-8 a run configuration's variable value
// holds. The schema's maxLength counts characters, so it is not the check.
const MaxVariableValue = 4096

// MaxRunNames is the most names a run configuration has in its variables and its
// session secrets together.
const MaxRunNames = 128

// readRunConfiguration reads a run configuration document: through encoding/json/v2
// first, which refuses a member name that appears twice and invalid UTF-8, then its
// image ([CheckConfigurationImage]), then against the schema, then against the limits
// the schema cannot state: a variable's size, a credential's name twice or its header
// one [ReservedHeader] reports, the session secrets as [CheckSessionSecrets] checks
// them, and a resume whose runs end in another run than its run_id. It sets [RunConfiguration.Computed] to the digest of body. Every refusal is a
// refusal with [refusal.RunConfigurationInvalid] whose message contains where in the
// document it is and which rule refused it, and never a value but the image's: a
// variable's value may be anything the server holds, and no decoder's message is
// wrapped, since those quote what they refuse.
func readRunConfiguration(body []byte) (*RunConfiguration, error) {
	invalid := func(format string, a ...any) error {
		return refusal.New(refusal.RunConfigurationInvalid, nil, "the document is refused: "+format, a...)
	}
	var v any
	if err := jsonv2.Unmarshal(body, &v); err != nil {
		var syn *jsontext.SyntacticError
		if errors.As(err, &syn) && syn.JSONPointer != "" {
			return nil, invalid("it is not one JSON value in UTF-8 with each member name once, at %s", accesskey.ShownValue(string(syn.JSONPointer), false))
		}
		return nil, invalid("it is not one JSON value in UTF-8 with each member name once")
	}
	doc, err := contracts.Decode("run-configuration.json", body)
	if err != nil {
		return nil, invalid("it is not JSON")
	}
	if m, _ := doc.(map[string]any); m != nil {
		if image, ok := m["image"].(string); ok {
			if err := CheckConfigurationImage(image); err != nil {
				return nil, err
			}
		}
	}
	schema, err := contracts.Compile("run-configuration.schema.json")
	if err != nil {
		return nil, err
	}
	if err := schema.Validate(doc); err != nil {
		var ve *jsonschema.ValidationError
		if !errors.As(err, &ve) {
			return nil, invalid("run-configuration.schema.json refuses it")
		}
		return nil, invalid("run-configuration.schema.json refuses %s", strings.Join(leaves(ve), ", "))
	}
	var rc RunConfiguration
	if err := jsonv2.Unmarshal(body, &rc); err != nil {
		return nil, invalid("it does not decode as a run configuration")
	}
	for name, v := range rc.Variables {
		if len(v.Value) > MaxVariableValue {
			return nil, refusal.New(refusal.RunConfigurationInvalid, []string{accesskey.ShownName(name, false)}, "the document is refused: the variable %s holds more than %d bytes", accesskey.ShownName(name, false), MaxVariableValue)
		}
	}
	if err := CheckCredentials(rc.Credentials, rc.DefaultModelProviderCredentialName); err != nil {
		return nil, err
	}
	if err := CheckSessionSecrets(&rc); err != nil {
		return nil, err
	}
	if r := rc.Resume; r != nil && len(r.Runs) > 0 && r.Runs[len(r.Runs)-1] != r.RunID {
		return nil, refusal.New(refusal.RunConfigurationInvalid, nil,
			"set the last item of /resume/runs to /resume/run_id, the paused run this run continues: the last item of /resume/runs is another run")
	}
	sum := sha256.Sum256(body)
	rc.Computed = "sha256=" + hex.EncodeToString(sum[:])
	return &rc, nil
}

// maxAPICredentials is the most API credentials a run configuration has, across every
// key group: the schema's limit, which a document not read from bytes is held to too.
const maxAPICredentials = 6

// CheckCredentials refuses what the schema cannot state of a run configuration's
// credentials, each [refusal.RunConfigurationInvalid] with the credential's name, a
// name that contains a secret as its phrase ([refusal.Shown]): a name twice, a header
// [ReservedHeader] reports, a placeholder [DeniedPlaceholder] reports, an API
// credential's endpoint from which [policy.EndpointHost] reads no host, an API
// credential's path or a host credential's apply path whose fixed part
// [policy.CleanPath] refuses ([policy.UnclearPath]), and, as the schema does for a
// document read from bytes, an API credential's account_header without account_claim,
// the reverse, either without oauth, and an account_header that [ReservedHeader]
// reports or that is Authorization. Of model, the document's
// default_model_provider_credential_name, it refuses a name of a host credential, and
// an empty one beside two or more API credentials; a name of none of creds may be a
// local model provider credential, which the gateway checks. Of the key groups it
// refuses what [checkKeyGroups] refuses, and more than [maxAPICredentials] API
// credentials across every group, as the schema does for a document read from bytes.
// The reader of a document calls it, and so does whoever holds a document not read from
// bytes.
func CheckCredentials(creds []RunCredential, model string) error {
	api := 0
	for _, c := range creds {
		if c.Format != "" {
			api++
		}
	}
	if api > maxAPICredentials {
		return refusal.New(refusal.RunConfigurationInvalid, nil,
			"Remove API credentials until the run has %d at most.\nThe document lists %d", maxAPICredentials, api)
	}
	for i, c := range creds {
		name := accesskey.ShownName(c.Name, true)
		if slices.ContainsFunc(creds[:i], func(o RunCredential) bool { return o.Name == c.Name }) {
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name), "List the credential %s once.\nThe document lists it twice", name)
		}
		if _, ok := policy.EndpointHost(c.Endpoint); c.Format != "" && !ok {
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
				"Give the credential %s an endpoint whose host is a DNS name or an IP address, port 1 to 65535.\nForager reads no host from its endpoint", name)
		}
		if a := c.Auth; (a.AccountHeader != "") != (a.AccountClaim != "") || (a.AccountHeader != "" && !a.OAuth) {
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
				"Give the credential %s both account_header and account_claim, with oauth, or neither.\nThe credential has one of them, or both without oauth", name)
		}
		if h := c.Auth.AccountHeader; h != "" && (ReservedHeader(h) || strings.EqualFold(h, "authorization")) {
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
				"Set account_header of the credential %s to a header other than %s.\nThat header frames the request, contains the token, or the proxy sets it", name, accesskey.ShownName(h, true))
		}
		for _, a := range c.Applies() {
			for _, p := range a.Paths {
				if policy.UnclearPath(p) {
					return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
						"Remove the unclear parts from path %s of the credential %s.\n"+
							"A path may have no empty, . or .. segment, backslash, %%2F, %%5C, %%2E or %%25; the proxy reads each segment up to its first ; or %%3B, takes each %%-code in either case, such as %%2f, and denies a control character too. "+
							"It denies every request whose path has one of these parts, so the path matches no request", accesskey.ShownValue(p, true), name)
				}
			}
		}
		if err := checkSteps(c); err != nil {
			return err
		}
		for _, a := range c.Applies() {
			if a.Scheme == "header" && ReservedHeader(a.Header) {
				return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
					"Set the credential %s in a header other than %s.\nThat header frames the request, or the proxy sets it", name, accesskey.ShownName(a.Header, true))
			}
		}
		for _, p := range c.Placeholders {
			if DeniedPlaceholder(p) {
				return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
					"Give the credential %s a placeholder other than %s.\nThe built-in deny list, denied-variables.json, covers that variable", name, accesskey.ShownName(p, true))
			}
		}
	}
	if err := checkBuildOnly(creds); err != nil {
		return err
	}
	if err := checkKeyGroups(creds); err != nil {
		return err
	}
	var keys []string
	for _, c := range creds {
		if c.Format != "" {
			keys = append(keys, accesskey.ShownName(c.Name, false))
		}
	}
	switch i := slices.IndexFunc(creds, func(c RunCredential) bool { return c.Name == model }); {
	case model == "" && len(keys) > 1:
		return refusal.New(refusal.RunConfigurationInvalid, nil,
			"Set default_model_provider_credential_name to the model provider credential the first session uses: the document lists %s.", strings.Join(keys, ", "))
	case i >= 0 && creds[i].Format == "":
		return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(model),
			"Set default_model_provider_credential_name to a credential that has a format.\nThe credential %s has no format, so it is not a model key", accesskey.ShownName(model, true))
	}
	return nil
}

// sessionSecretShape is a session secret's name, as the schema's variable_name states
// it.
var sessionSecretShape = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)

// CheckSessionSecrets refuses what the schema cannot state of a run configuration's
// session secrets, each [refusal.RunConfigurationInvalid] with the name: more than
// [MaxRunNames] names in the variables and the session secrets together; a name of a
// variable too; a name of a placeholder of one of the credentials; and a name the
// built-in deny list, denied-variables.json, covers, case ignored, its forge tokens and
// model keys included, since the session leaves such a value out. For a document not
// read from bytes it refuses too, as the schema does, a name that is not a variable's
// and a name twice. The reader of a document calls it, and so does whoever holds a
// document not read from bytes.
func CheckSessionSecrets(rc *RunConfiguration) error {
	if n := len(rc.Variables) + len(rc.SessionSecrets); n > MaxRunNames {
		return refusal.New(refusal.RunConfigurationInvalid, nil,
			"Remove variables or session secrets until the run has %d names at most.\nThe document lists %d", MaxRunNames, n)
	}
	for i, name := range rc.SessionSecrets {
		shown := accesskey.ShownName(name, false)
		switch {
		case !sessionSecretShape.MatchString(name):
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(name),
				"Give the session secret %s a variable's name: a letter or _, then letters, digits or _, 128 at most", accesskey.ShownName(name, true))
		case slices.Contains(rc.SessionSecrets[:i], name):
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(name), "List the session secret %s once.\nThe document lists it twice", shown)
		}
		if _, ok := rc.Variables[name]; ok {
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(name),
				"List %s once, as a variable or as a session secret.\nThe document lists it as both", shown)
		}
		for _, c := range rc.Credentials {
			if slices.Contains(c.Placeholders, name) {
				return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(name),
					"Give the session secret %s another name.\nThe credential %s has a placeholder of that name", shown, accesskey.ShownName(c.Name, true))
			}
		}
		if deniedSessionSecret(name) {
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(name),
				"Give the session secret %s another name.\nThe built-in deny list, denied-variables.json, covers that variable", shown)
		}
	}
	return nil
}

// deniedSessionSecret reports whether an entry of the built-in deny list,
// denied-variables.json, covers the name, case ignored: its names, its patterns, its
// forge tokens and its model keys.
func deniedSessionSecret(name string) bool {
	n := strings.ToUpper(name)
	list := denied()
	return DeniedPlaceholder(name) || slices.Contains(list.ForgeTokens, n) || slices.Contains(list.ModelKeys, n)
}

// checkBuildOnly refuses what a build-only credential cannot be, each
// [refusal.RunConfigurationInvalid] with the credential's name: a second one, one with a
// purpose other than work, and one with placeholders or steps, which only sessions and
// steps after the switch would use, when the gateway sets it no longer.
func checkBuildOnly(creds []RunCredential) error {
	seen := ""
	for _, c := range creds {
		if !c.BuildOnly {
			continue
		}
		name := accesskey.ShownName(c.Name, true)
		switch {
		case seen != "":
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
				"Mark one credential build_only.\nThe credentials %s and %s are both build_only", accesskey.ShownName(seen, true), name)
		case !c.Work():
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
				"Remove build_only from the credential %s, or its purpose.\nA build_only credential is for the run's proxy, purpose work", name)
		case len(c.Placeholders) > 0 || c.Steps != "":
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
				"Remove placeholders and steps from the credential %s.\nA build_only credential is set only for the build join", name)
		}
		seen = c.Name
	}
	return nil
}

// checkSteps refuses a credential's steps that the run's proxy cannot honour, each
// [refusal.RunConfigurationInvalid] with the credential's name: a value other than
// [StepsRead], steps on an API credential, on a harness credential or on a push
// credential, and an apply item with no paths or empty paths, as the schema does for a
// document read from bytes for all but the purposes. The first line of each is the fix
// and leaves out the name, so it stays within 100 characters.
func checkSteps(c RunCredential) error {
	if c.Steps == "" {
		return nil
	}
	name := accesskey.ShownName(c.Name, true)
	switch {
	case c.Steps != StepsRead:
		return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
			"Set steps to read, or remove steps: read is the one value.\nThe credential %s has another value", name)
	case c.Format != "":
		return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
			"Remove steps from the model key: a model key never reaches a step.\nThe model key %s has steps", name)
	case c.Harness():
		return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
			"Remove steps from harness credentials: only a work credential reaches a step.\nThe harness credential %s has steps", name)
	case c.Push():
		return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
			"Remove steps from push credentials: only a work credential reaches a step.\nThe push credential %s has steps", name)
	}
	for _, a := range c.Apply {
		if len(a.Paths) == 0 {
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
				"Give paths to every apply item of a credential with steps: a step gets it only on those paths.\nThe credential %s has an item without paths", name)
		}
	}
	return nil
}

// checkKeyGroups refuses what the schema cannot state of the key groups of creds, each
// [refusal.RunConfigurationInvalid] with the credential's name: an API credential with
// no group and a host credential with one, as the schema does for a document read from
// bytes; a key whose format, endpoint or auth differ from those of the first key of its
// group ([KeyGroupDiffers]).
func checkKeyGroups(creds []RunCredential) error {
	for i, c := range creds {
		name := accesskey.ShownName(c.Name, true)
		switch {
		case c.Format != "" && c.Group == "":
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
				"Give each API credential a group, the public id of its provider.\nThe credential %s has no group", name)
		case c.Format == "" && c.Group != "":
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
				"Remove group from the credential %s.\nOnly an API credential, one with format, has a group", name)
		case c.Format == "":
			continue
		}
		group := accesskey.ShownName(c.Group, true)
		same := func(o RunCredential) bool { return o.Format != "" && o.Group == c.Group }
		first := slices.IndexFunc(creds[:i], same)
		if first < 0 {
			continue
		}
		if member := KeyGroupDiffers(creds[first], c); member != "" {
			return refusal.New(refusal.RunConfigurationInvalid, refusal.Shown(c.Name),
				"Give all keys of a key group the same format, endpoint and auth.\nThe credentials %s and %s of group %s differ in %s", accesskey.ShownName(creds[first].Name, true), name, group, member)
		}
	}
	return nil
}

// KeyGroupDiffers is the first member, of format, endpoint, auth.scheme, auth.username,
// auth.header, auth.oauth, auth.account_header and auth.account_claim, in which the API
// credentials a and b differ, the case of a header's name ignored; empty when they
// differ in none, as two keys of one key group must. The server's check of a run
// configuration and the gateway's call it alike.
func KeyGroupDiffers(a, b RunCredential) string {
	switch {
	case a.Format != b.Format:
		return "format"
	case a.Endpoint != b.Endpoint:
		return "endpoint"
	case a.Auth.Scheme != b.Auth.Scheme:
		return "auth.scheme"
	case a.Auth.Username != b.Auth.Username:
		return "auth.username"
	case !strings.EqualFold(a.Auth.Header, b.Auth.Header):
		return "auth.header"
	case a.Auth.OAuth != b.Auth.OAuth:
		return "auth.oauth"
	case !strings.EqualFold(a.Auth.AccountHeader, b.Auth.AccountHeader):
		return "auth.account_header"
	case a.Auth.AccountClaim != b.Auth.AccountClaim:
		return "auth.account_claim"
	}
	return ""
}

// denied is the contract's built-in deny list, denied-variables.json: its names,
// its patterns, its forge tokens and its model keys, upper case.
var denied = sync.OnceValue(func() (list struct {
	Names       []string `json:"names"`
	Patterns    []string `json:"patterns"`
	ForgeTokens []string `json:"forge_tokens"`
	ModelKeys   []string `json:"model_keys"`
}) {
	b, err := fs.ReadFile(contracts.FS, "denied-variables.json")
	if err != nil {
		panic("denied-variables.json: " + err.Error())
	}
	if err := jsonv2.Unmarshal(b, &list, jsonv2.RejectUnknownMembers(false)); err != nil {
		panic("denied-variables.json: " + err.Error())
	}
	return list
})

// DeniedPlaceholder reports whether a credential from the server may not have the
// variable name as a placeholder: an entry of the built-in deny list's names or
// patterns, denied-variables.json, covers it, case ignored, as the session's deny list
// does. Forager's names, QORY_, are among its patterns. The list's forge_tokens and
// model_keys, such as GH_TOKEN, are placeholders a credential may take: the placeholder
// keeps the value outside.
func DeniedPlaceholder(name string) bool {
	n := strings.ToUpper(name)
	list := denied()
	return slices.Contains(list.Names, n) || slices.ContainsFunc(list.Patterns, func(p string) bool { return glob(p, n) })
}

// glob reports whether pattern, in which * matches any run of characters, the empty
// run included, matches the whole of name.
func glob(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == name
	}
	if !strings.HasPrefix(name, parts[0]) {
		return false
	}
	name = name[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(name, part)
		if i < 0 {
			return false
		}
		name = name[i+len(part):]
	}
	return len(name) >= len(last) && strings.HasSuffix(name, last)
}

// ReservedHeader reports whether a credential from the server may not be set in the
// header name: a header that frames the request or is hop-by-hop, Host,
// Content-Length, Transfer-Encoding, Connection, TE, Trailer, Upgrade, Keep-Alive and
// Expect; any Proxy- header; Cookie; and the headers the proxy sets, X-Qory- and
// Qory-. Case is ignored, and an underscore counts as a dash, which some servers read
// as the same name.
func ReservedHeader(name string) bool {
	n := strings.ReplaceAll(strings.ToLower(name), "_", "-")
	switch n {
	case "host", "content-length", "transfer-encoding", "connection", "te", "trailer", "upgrade", "keep-alive", "expect", "cookie":
		return true
	}
	return strings.HasPrefix(n, "proxy-") || strings.HasPrefix(n, "x-qory-") || strings.HasPrefix(n, "qory-")
}

// CheckConfigurationImage refuses a run configuration's image that is not a reference
// pinned by digest, NAME@sha256: and 64 lower-case hexadecimal digits, with
// run_configuration_invalid: a reference with a tag or without a digest, one in upper
// case, and the machine's name for an image, which a run configuration never names.
// The refusal shows the image without its user information
// ([policy.ImageWithoutUserInfo]), as printable ASCII when it is, quoted otherwise: the
// gateway's log and the session's report may print the refusal, and a registry's
// credentials may be in that user information.
func CheckConfigurationImage(image string) error {
	if policy.ImageReference(image) {
		return nil
	}
	shown := policy.ImageWithoutUserInfo(image)
	switch {
	case accesskey.ContainsSecret(shown):
		shown = accesskey.ShownName(shown, false)
	case strings.ContainsFunc(shown, func(r rune) bool { return r <= ' ' || r > '~' }) || shown == "":
		shown = strconv.Quote(shown)
	}
	return refusal.New(refusal.RunConfigurationInvalid, nil, "the image %s is not a reference pinned by digest", shown)
}

// leaves are the places the schema refused, each as the JSON pointer of the value and
// the keyword that refused it, sorted, each once. A member name propertyNames refuses
// is reported by the name, which is no value: the validator's location of it is not
// one to rely on, as it shares its storage with the locations validated after it.
func leaves(ve *jsonschema.ValidationError) []string {
	if pn, ok := ve.ErrorKind.(*kind.PropertyNames); ok {
		return []string{"the member name " + accesskey.ShownName(pn.Property, false) + " (propertyNames)"}
	}
	if len(ve.Causes) == 0 {
		// A member name in the pointer is the document's, as a value is.
		where := accesskey.ShownValue("/"+strings.Join(escaped(ve.InstanceLocation), "/"), false)
		keyword := ""
		if ve.ErrorKind != nil {
			keyword = strings.Join(ve.ErrorKind.KeywordPath(), "/")
		}
		if keyword == "" {
			return []string{where}
		}
		return []string{where + " (" + keyword + ")"}
	}
	var out []string
	for _, c := range ve.Causes {
		out = append(out, leaves(c)...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// escaped are the parts of a JSON pointer as RFC 6901 writes them.
func escaped(parts []string) []string {
	out := make([]string, len(parts))
	for i, t := range parts {
		out[i] = strings.ReplaceAll(strings.ReplaceAll(t, "~", "~0"), "/", "~1")
	}
	return out
}
