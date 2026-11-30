package mask_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/mask"
)

// The alphabets of the default shapes, in the form of key-shapes.json.
const (
	alnum      = "A-Za-z0-9"
	keyChars   = "A-Za-z0-9_-"
	upperDigit = "A-Z0-9"
	tokenChars = "A-Za-z0-9._~+/=-"
	slackChars = "A-Za-z0-9-"
)

// wantShapes is the default shapes: the ten a masker replaced before the shapes came
// from key-shapes.json, with the same prefixes, alphabets and bounds, then the ones
// added with the file.
var wantShapes = []mask.Shape{
	{Name: "anthropic-key", Prefix: "sk-ant-", Alphabet: keyChars, Min: 16, Max: 256},
	{Name: "github-personal-access-token", Prefix: "ghp_", Alphabet: alnum, Min: 36, Max: 256},
	{Name: "github-app-installation-token", Prefix: "ghs_", Alphabet: alnum, Min: 36, Max: 256},
	{Name: "github-oauth-token", Prefix: "gho_", Alphabet: alnum, Min: 36, Max: 256},
	{Name: "github-user-to-server-token", Prefix: "ghu_", Alphabet: alnum, Min: 36, Max: 256},
	{Name: "github-refresh-token", Prefix: "ghr_", Alphabet: alnum, Min: 36, Max: 256},
	{Name: "github-fine-grained-personal-access-token", Prefix: "github_pat_", Alphabet: keyChars, Min: 16, Max: 256},
	{Name: "aws-access-key-id", Prefix: "AKIA", Alphabet: upperDigit, Min: 16, Max: 256},
	{Name: "aws-temporary-access-key-id", Prefix: "ASIA", Alphabet: upperDigit, Min: 16, Max: 256},
	{Name: "http-bearer-token", Prefix: "Bearer", AnyCase: true, Blank: true, Alphabet: tokenChars, Min: 16, Max: mask.MaxSecretSize},
	{Name: "openai-project-key", Prefix: "sk-proj-", Alphabet: keyChars, Min: 16, Max: 256},
	{Name: "openai-service-account-key", Prefix: "sk-svcacct-", Alphabet: keyChars, Min: 16, Max: 256},
	{Name: "openai-admin-key", Prefix: "sk-admin-", Alphabet: keyChars, Min: 16, Max: 256},
	{Name: "google-api-key", Prefix: "AIza", Alphabet: keyChars, Min: 35, Max: 256},
	{Name: "gitlab-personal-access-token", Prefix: "glpat-", Alphabet: keyChars, Min: 20, Max: 256},
	{Name: "slack-xoxa-token", Prefix: "xoxa-", Alphabet: slackChars, Min: 10, Max: 256},
	{Name: "slack-xoxb-token", Prefix: "xoxb-", Alphabet: slackChars, Min: 10, Max: 256},
	{Name: "slack-xoxp-token", Prefix: "xoxp-", Alphabet: slackChars, Min: 10, Max: 256},
	{Name: "slack-xoxr-token", Prefix: "xoxr-", Alphabet: slackChars, Min: 10, Max: 256},
	{Name: "slack-xoxs-token", Prefix: "xoxs-", Alphabet: slackChars, Min: 10, Max: 256},
	{Name: "sk-api-key", Prefix: "sk-", WordStart: true, Alphabet: keyChars, Min: 20, Max: 256},
}

// added is a shape a deployment adds, fake and in none of the default shapes.
var added = mask.Shape{Name: "example-token", Prefix: "exk_", Alphabet: "A-Za-z0-9", Min: 20, Max: 64}

// TestShapesAreTheFile pins the default shapes: Shapes is key-shapes.json, the ten
// shapes of before and the added ones, in the file's order; ShapesJSON of them is the
// file byte for byte; and each call returns a new slice.
func TestShapesAreTheFile(t *testing.T) {
	got := mask.Shapes()
	if !slices.Equal(got, wantShapes) {
		t.Errorf("Shapes:\n%+v\nwant\n%+v", got, wantShapes)
	}
	file, err := fs.ReadFile(contracts.FS, contracts.KeyShapesFile)
	if err != nil {
		t.Fatal(err)
	}
	if b := mask.ShapesJSON(got); !bytes.Equal(b, file) {
		t.Errorf("ShapesJSON(Shapes()) differs from %s:\n%s", contracts.KeyShapesFile, b)
	}
	got[0].Prefix = "changed"
	if mask.Shapes()[0].Prefix != "sk-ant-" {
		t.Error("a change to the slice Shapes returned reached the next call")
	}
	if b := string(mask.ShapesJSON(nil)); b != "{\n  \"shapes\": []\n}\n" {
		t.Errorf("ShapesJSON(nil) = %q", b)
	}
}

// TestMergeKeepsTheOrder pins Merge on lists it accepts: none is the default shapes, and
// added ones follow the default shapes in their order, in a new slice. A max past 256 is
// accepted with Blank, with a byte of the prefix outside the alphabet, also one outside
// it only in its case without AnyCase.
func TestMergeKeepsTheOrder(t *testing.T) {
	got, err := mask.Merge(nil)
	if err != nil || !slices.Equal(got, wantShapes) {
		t.Fatalf("Merge(nil) = %v, %v", got, err)
	}
	second := mask.Shape{Name: "example-header", Prefix: "Session", AnyCase: true, Blank: true, Alphabet: tokenChars, Min: 8, Max: mask.MaxSecretSize}
	got, err = mask.Merge([]mask.Shape{added, second})
	if err != nil {
		t.Fatal(err)
	}
	if want := slices.Concat(wantShapes, []mask.Shape{added, second}); !slices.Equal(got, want) {
		t.Errorf("Merge = %+v, want %+v", got, want)
	}
	for _, long := range []mask.Shape{
		{Name: "example-blank", Prefix: "ak", Blank: true, Alphabet: keyChars, Min: 20, Max: 4096},
		{Name: "example-outside", Prefix: "ak!", Alphabet: keyChars, Min: 20, Max: 4096},
		{Name: "example-case", Prefix: "AK-", Alphabet: "a-z-", Min: 20, Max: 4096},
		{Name: "example-256", Prefix: "ak-", Alphabet: keyChars, Min: 20, Max: 256},
	} {
		if _, err := mask.Merge([]mask.Shape{long}); err != nil {
			t.Errorf("%s: %v", long.Name, err)
		}
	}
	got[0].Name = "changed"
	if mask.Shapes()[0].Name != "anthropic-key" {
		t.Error("a change to the slice Merge returned reached the default shapes")
	}
	fill := make([]mask.Shape, mask.MaxShapes-len(wantShapes))
	for i := range fill {
		fill[i] = added
		fill[i].Name = "example-" + strings.Repeat("x", i+1)
	}
	if _, err := mask.Merge(fill); err != nil {
		t.Errorf("Merge of %d shapes, %d in all: %v", len(fill), mask.MaxShapes, err)
	}
}

// TestMergeRefuses pins each refusal of Merge: a name the default shapes have, a name
// twice, more than MaxShapes shapes in all, and each field outside its bounds. Each error
// starts with the fix, on a first line of at most 100 characters, also for a name of 64
// characters.
func TestMergeRefuses(t *testing.T) {
	with := func(change func(*mask.Shape)) []mask.Shape {
		s := added
		change(&s)
		return []mask.Shape{s}
	}
	long := strings.Repeat("n", 64)
	many := make([]mask.Shape, mask.MaxShapes-len(wantShapes)+1)
	for i := range many {
		many[i] = added
		many[i].Name = "example-" + strings.Repeat("x", i+1)
	}
	for _, c := range []struct {
		name  string
		extra []mask.Shape
		want  string
	}{
		{"a default name", with(func(s *mask.Shape) { s.Name = "github-oauth-token" }), "Rename key shape 1: a default shape has that name.\nThe name is \"github-oauth-token\"."},
		{"a name twice", []mask.Shape{added, with(func(s *mask.Shape) { s.Prefix = "exl_" })[0]}, "Rename key shape 2: key shape 1 has that name.\nThe name is \"example-token\"."},
		{"too many", many, "Add at most 43 key shapes: a masker takes 64, and 21 are the default shapes.\nThe list adds 44."},
		{"an empty name", with(func(s *mask.Shape) { s.Name = "" }), "Set the name of key shape 1 to at most 64 of a-z, 0-9 and single hyphens, such as github-token.\nIt is \"\"."},
		{"a name in upper case", with(func(s *mask.Shape) { s.Name = "Example" }), "Set the name of key shape 1 to"},
		{"a name with two hyphens", with(func(s *mask.Shape) { s.Name = "example--token" }), "Set the name of key shape 1 to"},
		{"a name of 65", with(func(s *mask.Shape) { s.Name = long + "n" }), "Set the name of key shape 1 to at most 64 of a-z, 0-9 and single hyphens, such as github-token.\nIt is 65 characters long."},
		{"an empty prefix", with(func(s *mask.Shape) { s.Prefix = "" }), "Set the prefix of key shape 1 to 1 to 64 printable ASCII characters without a space.\nThe prefix of shape \"example-token\" is \"\"."},
		{"a prefix with a space", with(func(s *mask.Shape) { s.Name, s.Prefix = long, "ex k" }), "Set the prefix of key shape 1 to 1 to 64 printable ASCII characters without a space.\nThe prefix of shape \"" + long + "\" is \"ex k\"."},
		{"a prefix of 65", with(func(s *mask.Shape) { s.Prefix = strings.Repeat("p", 65) }), "Set the prefix of key shape 1 to 1 to 64 printable ASCII characters without a space.\nThe prefix of shape \"example-token\" is 65 characters long."},
		{"a prefix outside ASCII", with(func(s *mask.Shape) { s.Prefix = "é_" }), "Set the prefix of key shape 1 to"},
		{"an empty alphabet", with(func(s *mask.Shape) { s.Alphabet = "" }), "Write the alphabet of key shape 1 as ranges and characters, such as A-Za-z0-9_-.\nThe alphabet is empty. The shape is \"example-token\"."},
		{"an alphabet with a space", with(func(s *mask.Shape) { s.Alphabet = "A-Z " }), "Write the alphabet of key shape 1 as ranges and characters, such as A-Za-z0-9_-.\nCharacter 4 of the alphabet is a space or no printable ASCII character. The shape is \"example-token\"."},
		{"a - inside", with(func(s *mask.Shape) { s.Alphabet = "A-Z-a" }), "Write the alphabet of key shape 1 as ranges and characters, such as A-Za-z0-9_-.\nCharacter 4 of the alphabet is a - that neither joins a range nor ends the alphabet. The shape is \"example-token\"."},
		{"a range down", with(func(s *mask.Shape) { s.Alphabet = "z-a" }), "Write the alphabet of key shape 1 as ranges and characters, such as A-Za-z0-9_-.\nThe range \"z-a\" of the alphabet does not go from a character up to a later one other than -. The shape is \"example-token\"."},
		{"a range to -", with(func(s *mask.Shape) { s.Alphabet = "+--" }), "Write the alphabet of key shape 1 as ranges and characters, such as A-Za-z0-9_-.\nThe range \"+--\""},
		{"a range to DEL", with(func(s *mask.Shape) { s.Alphabet = "a-\x7f" }), "Write the alphabet of key shape 1 as ranges and characters, such as A-Za-z0-9_-.\nThe range \"a-\\x7f\""},
		{"a min of 7", with(func(s *mask.Shape) { s.Min = 7 }), "Set the min of key shape 1 to a number from 8 to 4096.\nShape \"example-token\" has 7."},
		{"a min of 4097", with(func(s *mask.Shape) { s.Min, s.Max = 4097, 4097 }), "Set the min of key shape 1 to a number from 8 to 4096.\nShape \"example-token\" has 4097."},
		{"a max below the min", with(func(s *mask.Shape) { s.Max = 19 }), "Set the max of key shape 1 to a number from its min, 20, to 4096.\nShape \"example-token\" has 19."},
		{"a max of 4097", with(func(s *mask.Shape) { s.Max = 4097 }), "Set the max of key shape 1 to a number from its min, 20, to 4096.\nShape \"example-token\" has 4097."},
		{"a max past 256 with a prefix in the alphabet", with(func(s *mask.Shape) { s.Prefix, s.Alphabet, s.Max = "ak-", "A-Za-z0-9_-", 257 }), "Set the max of key shape 1 to at most 256, set blank, or use a prefix byte outside the alphabet.\nShape \"example-token\" has 257"},
		{"a max past 256 with a prefix in the alphabet in any case", with(func(s *mask.Shape) { s.Prefix, s.Alphabet, s.AnyCase, s.Max = "AK-", "a-z-", true, 4096 }), "Set the max of key shape 1 to at most 256, set blank, or use a prefix byte outside the alphabet.\n" +
			"Shape \"example-token\" has 4096, and each byte of its prefix is in the alphabet, in one case or the other when any_case is true: " +
			"a stream of the prefix repeated is slow to mask."},
	} {
		got, err := mask.Merge(c.extra)
		if err == nil {
			t.Errorf("%s: Merge = %v, want an error", c.name, got)
			continue
		}
		if !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("%s: %q, want it to start with %q", c.name, err, c.want)
		}
		if first, _, _ := strings.Cut(err.Error(), "\n"); len(first) > 100 {
			t.Errorf("%s: the first line has %d characters: %q", c.name, len(first), first)
		}
	}
}

// TestMergeRefusesTheFixturesBeyondTheSchema pins the rules key-shapes.schema.json does
// not state to Merge: each fixtures/invalid/key-shapes-beyond-schema-*.json passes the
// schema, as the contract's tests check, and Merge refuses its shapes.
func TestMergeRefusesTheFixturesBeyondTheSchema(t *testing.T) {
	entries, err := fs.ReadDir(contracts.FS, "fixtures/invalid")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "key-shapes-beyond-schema-") {
			continue
		}
		n++
		b, err := fs.ReadFile(contracts.FS, path.Join("fixtures/invalid", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var f struct {
			Shapes []mask.Shape `json:"shapes"`
		}
		if err := json.Unmarshal(b, &f); err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		if _, err := mask.Merge(f.Shapes); err == nil {
			t.Errorf("%s: Merge accepts it", e.Name())
		}
	}
	if n < 8 {
		t.Errorf("found %d fixtures beyond the schema, want 8 or more", n)
	}
}

// TestNewWithMasksAnAddedShape pins a masker from NewWith with the list of Merge: a key
// of the added shape is a bare *** inside text, as Replace makes it and as a writer
// does with the text split into two writes at every byte and in writes of one byte; the
// default shapes stay; and a masker from New leaves the added shape's key as it is.
// NewWith panics on a list Merge would not return: a shape with a Max past
// MaxSecretSize, and 65 shapes.
func TestNewWithMasksAnAddedShape(t *testing.T) {
	shapes, err := mask.Merge([]mask.Shape{added})
	if err != nil {
		t.Fatal(err)
	}
	m := mask.NewWith(shapes)
	// The key has the first and the last character of each range of the alphabet, and
	// the 20 characters of the shape's Min.
	key := "exk_" + strings.Repeat("AZaz09", 3) + "Az"
	text := "token=" + key + " and ghp_" + strings.Repeat("a", 36) + "\n"
	want := "token=*** and ***\n"
	if got := m.Replace(text); got != want {
		t.Fatalf("Replace = %q, want %q", got, want)
	}
	for k := 0; k <= len(text); k++ {
		if got := writeSplit(m, text, []int{k}); got != want {
			t.Fatalf("split at %d: the writer wrote %q, want %q", k, got, want)
		}
	}
	ones := make([]int, len(text))
	for i := range ones {
		ones[i] = 1
	}
	if got := writeSplit(m, text, ones); got != want {
		t.Fatalf("writes of 1 byte: the writer wrote %q, want %q", got, want)
	}
	if got := mask.New().Replace(key); got != key {
		t.Errorf("a masker from New: Replace(%q) = %q", key, got)
	}
	if got := m.Replace(key[:len(key)-1]); got != key[:len(key)-1] {
		t.Errorf("one character short: Replace = %q", got)
	}
	bad := added
	bad.Max = mask.MaxSecretSize + 1
	many := make([]mask.Shape, mask.MaxShapes+1)
	for i := range many {
		many[i] = added
		many[i].Name = "example-" + strings.Repeat("x", i+1)
	}
	for _, c := range []struct {
		name   string
		shapes []mask.Shape
		want   string
	}{
		{"a max past MaxSecretSize", []mask.Shape{bad}, "mask.NewWith: Set the max of key shape 1"},
		{"65 shapes", many, "mask.NewWith: Give a masker at most 64 shapes.\nThe list has 65."},
	} {
		func() {
			defer func() {
				if r := recover(); r == nil || !strings.HasPrefix(r.(string), c.want) {
					t.Errorf("NewWith of %s: recover() = %v, want %q", c.name, r, c.want)
				}
			}()
			mask.NewWith(c.shapes)
		}()
	}
}

// TestTheAddedDefaultShapesAreMasked pins the default shapes added with key-shapes.json:
// a fake key of each, at its least length, is a bare *** inside text; and a key one
// character short is left as it is, apart from those that start with sk-, which the
// shape sk- with its 20 characters covers.
func TestTheAddedDefaultShapesAreMasked(t *testing.T) {
	m := mask.New()
	for _, key := range []string{
		"sk-proj-" + strings.Repeat("p", 16),
		"sk-svcacct-" + strings.Repeat("s", 16),
		"sk-admin-" + strings.Repeat("a", 16),
		"AIza" + strings.Repeat("G", 34) + "_",
		"glpat-" + strings.Repeat("g", 19) + "-",
		"xoxa-" + strings.Repeat("1", 10),
		"xoxb-" + strings.Repeat("2", 9) + "-",
		"xoxp-" + strings.Repeat("3", 10),
		"xoxr-" + strings.Repeat("4", 10),
		"xoxs-" + strings.Repeat("5", 10),
		"sk-" + strings.Repeat("k", 20),
	} {
		if got := m.Replace("key=" + key + " end"); got != "key=*** end" {
			t.Errorf("%q: Replace %q", key, got)
		}
		short := key[:len(key)-1]
		want := "key=" + short + " end"
		if strings.HasPrefix(key, "sk-") && len(key)-1-len("sk-") >= 20 {
			want = "key=*** end"
		}
		if got := m.Replace("key=" + short + " end"); got != want {
			t.Errorf("%q, one character short: Replace %q, want %q", short, got, want)
		}
	}
}

// TestPrefixesThatOverlapAreMaskedOnce pins the shapes whose prefixes start alike, sk-
// and sk-ant-, sk-proj-: an Anthropic key, an OpenAI project key and a key of the shape
// sk- in one stream are three bare ***, as Replace makes them and as a writer does with
// the text split into two writes at every byte and in writes of one byte.
func TestPrefixesThatOverlapAreMaskedOnce(t *testing.T) {
	m := mask.New()
	text := "a sk-ant-api03-" + strings.Repeat("A", 20) + " b sk-proj-" + strings.Repeat("P", 30) + "_x c sk-" + strings.Repeat("k", 24) + "\n"
	want := "a *** b *** c ***\n"
	if got := m.Replace(text); got != want {
		t.Fatalf("Replace = %q, want %q", got, want)
	}
	for k := 0; k <= len(text); k++ {
		if got := writeSplit(m, text, []int{k}); got != want {
			t.Fatalf("split at %d: the writer wrote %q, want %q", k, got, want)
		}
	}
	ones := make([]int, len(text))
	for i := range ones {
		ones[i] = 1
	}
	if got := writeSplit(m, text, ones); got != want {
		t.Fatalf("writes of 1 byte: the writer wrote %q, want %q", got, want)
	}
}

// TestAWordStartShapeNeedsNoWordBefore pins WordStart on the default shape sk-: a find
// counts only at the start of the text, after a byte that is no ASCII letter, digit or
// _, or after an escape: \ and a letter, \ and one to four octal digits, \u and four
// hex digits, \x and two, or % and two. task-runner-configuration, desk-, disk-, risk-
// and whisk- words, and mask- and foo glued to sk- with 20 characters stay as they are,
// and so do sk- after a digit, after _ and after what is nearly an escape, such as
// \048, \082, \/42, \0/2 and \00042, and 1 and 0042 at the start; sk- with 20
// characters after a space, a quote, \", &quot;, a -, =, :, \n, \t, %3D, \u003d, \x3d,
// \x22, \1, \7, \42, \400, \442, \777, \0042, \0377, \000, \042, \377 and at the start
// is ***, and so is sk- after \\n and \\042, an escaped backslash and n or 042. sk-ant-
// and sk-proj- keys after a letter are *** by their shapes, which have no WordStart. A
// find of sk- that starts inside a GitHub token after a letter does not widen that
// token's ***. A writer agrees with Replace at every split of each text into two writes
// and in writes of one byte, so it reads the bytes before a prefix that earlier writes
// end in. After a Clear that drops the bytes it kept back, and after a Flush, the
// stream goes on as at its start.
func TestAWordStartShapeNeedsNoWordBefore(t *testing.T) {
	m := mask.New()
	k20 := strings.Repeat("k", 20)
	for text, want := range map[string]string{
		"task-runner-configuration":                  "task-runner-configuration",
		"mask-" + k20:                                "mask-" + k20,
		"x9sk-" + k20:                                "x9sk-" + k20,
		"x_sk-" + k20:                                "x_sk-" + k20,
		"the key sk-" + k20 + " end":                 "the key *** end",
		"sk-" + k20:                                  "***",
		`"sk-` + k20 + `"`:                           `"***"`,
		"-sk-" + k20:                                 "-***",
		`{"a":"x\nsk-` + k20 + `"}`:                  `{"a":"x\n***"}`,
		`x\tsk-` + k20:                               `x\t***`,
		"api_key%3Dsk-" + k20:                        "api_key%3D***",
		"api_key%3dsk-" + k20:                        "api_key%3d***",
		"key=sk-" + k20:                              "key=***",
		`key\u003dsk-` + k20:                         `key\u003d***`,
		`key\x3dsk-` + k20:                           `key\x3d***`,
		`x\\nsk-` + k20:                              `x\\n***`,
		`path \042sk-` + k20 + `\042`:                `path \042***\042`,
		`x\377sk-` + k20:                             `x\377***`,
		`x\000sk-` + k20:                             `x\000***`,
		`\042sk-` + k20:                              `\042***`,
		`x\x22sk-` + k20:                             `x\x22***`,
		`{\"k\":\"sk-` + k20 + `\"}`:                 `{\"k\":\"***\"}`,
		"&quot;sk-" + k20 + "&quot;":                 "&quot;***&quot;",
		"token:sk-" + k20:                            "token:***",
		"api_key=sk-" + k20:                          "api_key=***",
		"foosk-" + k20:                               "foosk-" + k20,
		"disk-usage-report-generator-v2":             "disk-usage-report-generator-v2",
		"risk-assessment-checklist-2026":             "risk-assessment-checklist-2026",
		"the desk-reservation-system-for-teams":      "the desk-reservation-system-for-teams",
		"the whisk-attachment-for-stand-mixers":      "the whisk-attachment-for-stand-mixers",
		`x\42sk-` + k20:                              `x\42***`,
		`x\7sk-` + k20:                               `x\7***`,
		`x\400sk-` + k20:                             `x\400***`,
		`x\777sk-` + k20:                             `x\777***`,
		`x\0377sk-` + k20:                            `x\0377***`,
		`x\048sk-` + k20:                             `x\048sk-` + k20,
		`x\442sk-` + k20:                             `x\442***`,
		`x\0042sk-` + k20:                            `x\0042***`,
		`x\00042sk-` + k20:                           `x\00042sk-` + k20,
		"1sk-" + k20:                                 "1sk-" + k20,
		"0042sk-" + k20:                              "0042sk-" + k20,
		`x\082sk-` + k20:                             `x\082sk-` + k20,
		`x\/42sk-` + k20:                             `x\/42sk-` + k20,
		`x\0/2sk-` + k20:                             `x\0/2sk-` + k20,
		`x\\042sk-` + k20:                            `x\\042***`,
		`x/042sk-` + k20:                             `x/042sk-` + k20,
		"x%3Gsk-" + k20:                              "x%3Gsk-" + k20,
		"x%G3sk-" + k20:                              "x%G3sk-" + k20,
		`x\1sk-` + k20:                               `x\1***`,
		`x\x3Gsk-` + k20:                             `x\x3Gsk-` + k20,
		`x\y3dsk-` + k20:                             `x\y3dsk-` + k20,
		`x\u03dsk-` + k20:                            `x\u03dsk-` + k20,
		`x\v003dsk-` + k20:                           `x\v003dsk-` + k20,
		`x\u003gsk-` + k20:                           `x\u003gsk-` + k20,
		`x/u003dsk-` + k20:                           `x/u003dsk-` + k20,
		"keysk-ant-api03-" + strings.Repeat("A", 20): "key***",
		"keysk-proj-" + strings.Repeat("P", 16):      "key***",
		"ghp_" + strings.Repeat("a", 36) + "sk-runner-" + k20: "***-runner-" + k20,
	} {
		if got := m.Replace(text); got != want {
			t.Errorf("Replace(%q) = %q, want %q", text, got, want)
		}
		for k := 0; k <= len(text); k++ {
			if got := writeSplit(m, text, []int{k}); got != want {
				t.Errorf("%q split at %d: the writer wrote %q, want %q", text, k, got, want)
			}
		}
		ones := make([]int, len(text))
		for i := range ones {
			ones[i] = 1
		}
		if got := writeSplit(m, text, ones); got != want {
			t.Errorf("%q in writes of 1 byte: the writer wrote %q, want %q", text, got, want)
		}
	}
	// A prefix after a letter of an earlier write keeps nothing back for sk-.
	var out bytes.Buffer
	w := mask.NewWriter(&out, m)
	w.Write([]byte("ta"))
	w.Write([]byte("sk-runner"))
	if out.String() != "task-runner" {
		t.Errorf("before Flush the writer wrote %q, want %q", out.String(), "task-runner")
	}
	// After a Clear the stream goes on as at its start: sk- right after the dropped
	// ghp_a is at a word start, though ta was written before.
	out.Reset()
	w = mask.NewWriter(&out, m)
	w.Write([]byte("ta"))
	w.Write([]byte("ghp_a"))
	m.Clear()
	w.Write([]byte("sk-" + k20))
	w.Flush()
	if out.String() != "ta***" {
		t.Errorf("after a Clear that drops ghp_a the writer wrote %q, want %q", out.String(), "ta***")
	}

	// After a Flush the stream starts again, though nothing was kept back.
	out.Reset()
	w = mask.NewWriter(&out, m)
	w.Write([]byte("ta"))
	w.Flush()
	w.Write([]byte("sk-" + k20))
	w.Flush()
	if out.String() != "ta***" {
		t.Errorf("after a Flush the writer wrote %q, want %q", out.String(), "ta***")
	}
}

// TestAShapeWhosePrefixRecursStaysFast pins the cost of an added shape whose prefix can
// occur inside its token, such as ak- with A-Z a-z 0-9 _ -: Merge refuses it with a max
// of 4096, which took 15 seconds for 16 KB of ak- repeated in writes of 1 byte, and 3.4
// seconds for 256 KB of tok_ with A-Z a-z 0-9 _ in writes of 64 bytes. With the max of
// 256 Merge accepts both, and ak! with a max of 4096, which also runs a token of 16 KB
// of a. Each stream masks in less than 5 seconds, 150 under the race detector, to what
// one Replace returns.
func TestAShapeWhosePrefixRecursStaysFast(t *testing.T) {
	for _, c := range []struct {
		s     mask.Shape
		text  string
		write int
	}{
		{mask.Shape{Name: "example-ak", Prefix: "ak-", Alphabet: keyChars, Min: 20, Max: 256}, strings.Repeat("ak-", 16<<10/3), 1},
		{mask.Shape{Name: "example-ak", Prefix: "ak!", Alphabet: keyChars, Min: 20, Max: 4096}, strings.Repeat("ak!", 16<<10/3), 1},
		{mask.Shape{Name: "example-ak", Prefix: "ak!", Alphabet: keyChars, Min: 20, Max: 4096}, "ak!" + strings.Repeat("a", 16<<10), 1},
		{mask.Shape{Name: "example-tok", Prefix: "tok_", Alphabet: "A-Za-z0-9_", Min: 20, Max: 256}, strings.Repeat("tok_", 256<<10/4), 64},
	} {
		if c.s.Prefix != "ak!" {
			long := c.s
			long.Max = 4096
			if _, err := mask.Merge([]mask.Shape{long}); err == nil {
				t.Errorf("Merge accepts %s with a max of 4096", c.s.Prefix)
			}
		}
		shapes, err := mask.Merge([]mask.Shape{c.s})
		if err != nil {
			t.Fatal(err)
		}
		m := mask.NewWith(shapes)
		text := c.text
		var out bytes.Buffer
		w := mask.NewWriter(&out, m)
		began := time.Now()
		for i := 0; i < len(text); i += c.write {
			w.Write([]byte(text[i:min(i+c.write, len(text))]))
		}
		w.Flush()
		took := time.Since(began)
		t.Logf("%s max %d: %d bytes in writes of %d: %s", c.s.Prefix, c.s.Max, len(text), c.write, took)
		if limit := slower * 5 * time.Second; took > limit {
			t.Errorf("%s max %d: took %s, want less than %s", c.s.Prefix, c.s.Max, took, limit)
		}
		if want := m.Replace(text); out.String() != want {
			t.Errorf("%s max %d: the writer wrote %d bytes, Replace %d", c.s.Prefix, c.s.Max, out.Len(), len(want))
		}
	}
}
