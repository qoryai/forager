package mask

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// minLine is the length, in bytes, under which a part of a secret does not count, since it
// would also replace ordinary text.
const minLine = 8

var (
	// entrySign is what comes between the name and the value of an entry in a .env, INI, JSON
	// or YAML file.
	entrySign = regexp.MustCompile(`=|: `)
	// quotedValue is a value in quotes, up to its closing quote.
	quotedValue = regexp.MustCompile(`^("(?:[^"\\]|\\.)*"|'[^']*')(?:[\s,}]|$)`)
	// address is a text that is a URL whole, such as jdbc:postgresql://db/shop.
	address = regexp.MustCompile(`^[A-Za-z][\w+.:-]*://\S*$`)
	// urlPassword is the password of a URL in a text, as it is written, up to the URL's host.
	urlPassword = regexp.MustCompile(`://[^/?#@:\s"]*:([^\s"]*?)@[\w.:\[\]-]+(?:[/?#"'\s,}]|$)`)
	// portAndPath is what comes after the host of a URL with a port and no password.
	portAndPath = regexp.MustCompile(`^\d+/`)
	// placeholder is the name of a variable in the place of a value.
	placeholder = regexp.MustCompile(`^\$(?:\{\w+\}|[A-Z_][A-Z0-9_]*)$`)
	// nextWord is where a word starts in a name such as secretKey.
	nextWord = regexp.MustCompile(`([a-z])([A-Z])`)
	// plainWord is a word that other text has too, such as the password of a test database.
	plainWord = regexp.MustCompile(`^[a-z]{1,12}$`)
	// paddedBase64 is a line of base64 that ends in =.
	paddedBase64 = regexp.MustCompile(`^[\w+/-]{20,}={1,2}$`)
	// publicBlock is in the label of a PEM block that is no secret.
	publicBlock = regexp.MustCompile(`CERTIFICATE|PUBLIC KEY|PARAMETERS`)
)

// secretLines is the parts of text, a secret of several lines, that are secret without the
// rest of it, each of minLine bytes or more: each line of a PEM block that is not public, and
// the [secretParts] of each line outside a block.
func secretLines(text string) []string {
	var out []string
	// block is the PEM block that the line is in, from its -----BEGIN on, "" outside one.
	block := ""
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		begin, end := strings.Index(line, "-----BEGIN "), strings.Contains(line, "-----END ")
		if (begin >= 0) != end {
			block = ""
			if !end {
				block = line[begin:]
			}
			continue
		}
		parts := []string{line}
		if block == "" {
			parts = secretParts(line)
		} else if publicBlock.MatchString(block) || strings.Contains(line, ": ") {
			// A line with ": " is a header of the block, such as Proc-Type.
			continue
		}
		for _, part := range parts {
			if strings.Contains(part, "\n") {
				// A PEM key on one line of a JSON file.
				out = append(out, secretLines(part)...)
			} else if len(part) >= minLine && !plainWord.MatchString(part) && !placeholder.MatchString(part) {
				out = append(out, part)
			}
		}
	}
	return out
}

// secretParts is the parts of line that are secret, nil for none: the password of each URL in
// it; the value of an entry whose name tells of a key, see keyName; and a whole line that is
// no entry, such as one of a list of passwords. A line that other files have too, such as a
// comment, has none.
func secretParts(line string) []string {
	if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "<") {
		return nil
	}
	name, value := "", line
	if at := entrySign.FindStringIndex(line); at != nil && !isPaddedBase64(line) && !strings.Contains(line[:at[0]], "://") {
		name, value = line[:at[0]], entryValue(line[at[1]:])
	}
	parts := urlPasswords(value)
	switch {
	case address.MatchString(value) && (name != "" || parts != nil):
		// A URL is not secret but for its password. A text with a URL in it, such as a JSON
		// object, can have other secrets, and goes on.
		return parts
	case name != "" && !keyName(nextWord.ReplaceAllString(name, "${1}_$2")):
		return parts
	case name == "" && (strings.IndexAny(line, `["'-`) == 0 || strings.HasSuffix(line, ":")):
		return parts
	}
	return append(parts, value)
}

// urlPasswords is the password of each URL in text, as it is written and decoded.
func urlPasswords(text string) []string {
	var out []string
	for _, m := range urlPassword.FindAllStringSubmatch(text, -1) {
		if portAndPath.MatchString(m[1]) {
			continue
		}
		out = append(out, m[1])
		if decoded, err := url.PathUnescape(m[1]); err == nil && decoded != m[1] {
			out = append(out, decoded)
		}
	}
	return out
}

// isPaddedBase64 reports whether line is base64 that ends in =, and not a name with no value:
// base64 of that length has letters in both cases.
func isPaddedBase64(line string) bool {
	return paddedBase64.MatchString(line) && len(line)%4 == 0 && strings.ToUpper(line) != line && strings.ToLower(line) != line
}

// entryValue is the value of an entry: up to its closing quote and without the quotes, or
// without the comma after it in a JSON file and the comment after it in a .env file.
func entryValue(value string) string {
	value = strings.TrimSpace(value)
	if m := quotedValue.FindStringSubmatch(value); m != nil {
		var text string
		if json.Unmarshal([]byte(m[1]), &text) == nil {
			return text
		}
		return m[1][1 : len(m[1])-1]
	}
	value, _, _ = strings.Cut(strings.TrimSuffix(value, ","), " #")
	return strings.Trim(value, `"' `)
}
