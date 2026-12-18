package mask

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/qoryai/forager/contracts"
)

// Shape is the form of a kind of key that a masker from [New] or [NewWith] replaces
// with Secret wherever it appears, the prefix included, whether or not the run knows
// the key's value: Prefix, then a token of at least Min characters of Alphabet. The
// find covers the whole token, up to Max characters: the characters after them are
// scanned again as text. A shape is looked for as it is, not percent-encoded or
// JSON-escaped. The JSON form is an entry of key-shapes.json
// (contracts.KeyShapesFile). [Merge] checks the values the schema bounds, but not the
// members: decoding JSON into a Shape drops an unknown member and makes a missing
// boolean false. A caller that decodes a deployment's list refuses unknown members,
// with json.Decoder.DisallowUnknownFields or the KnownFields of a YAML decoder, and a
// missing member, such as by a check against the schema.
type Shape struct {
	// Name is the shape's id: 1 to 64 lower-case letters, digits and single hyphens,
	// such as github-token, once in a list of shapes.
	Name string `json:"name"`
	// Prefix is the text every key of the shape starts with, 1 to 64 printable ASCII
	// characters without a space, compared exactly unless AnyCase is set.
	Prefix string `json:"prefix"`
	// AnyCase compares Prefix regardless of the case of its ASCII letters.
	AnyCase bool `json:"any_case"`
	// Blank requires 1 to MaxBlank spaces or tabs between Prefix and the token; the
	// find covers them.
	Blank bool `json:"blank"`
	// WordStart counts a find only when the prefix starts the text, or the byte before
	// it is not an ASCII letter, digit or _, or the prefix follows an escape: \ and one
	// letter, \ and one to four octal digits, \u and four hex digits, \x and two, or %
	// and two. sk- in task-runner is no find; sk- in \nsk-, \42sk-, \042sk- and %3Dsk-
	// is.
	WordStart bool `json:"word_start"`
	// Alphabet is the characters of the token, printable ASCII without a space, written
	// as ranges and single characters, such as A-Za-z0-9_-: a - between two characters
	// is the range from the first up to the second, and a - at the end is the
	// character - itself.
	Alphabet string `json:"alphabet"`
	// Min is how many characters of Alphabet the token has at least, 8 or more.
	Min int `json:"min"`
	// Max is how many characters of the token a find covers at most, from Min to
	// MaxShapeSize: a writer keeps back at most the prefix, the blanks and Max-1
	// characters of a token that a write ends in.
	Max int `json:"max"`
}

// MaxBlank is how many spaces or tabs a [Shape] with Blank allows after its prefix.
const MaxBlank = 16

// MaxShapes is how many shapes a masker takes: the default ones and the added ones
// together. Each shape is looked for in every scan, so the count stays small.
const MaxShapes = 64

// MaxShapeSize is the largest Min and Max of a [Shape], as key-shapes.schema.json
// states it.
const MaxShapeSize = 4096

// The bounds of a [Shape]: a name and a prefix of at most 64 characters, which [Merge]
// checks and the schema does not state, and a min of at least 8, as in the schema.
const (
	maxNameLen   = 64
	maxPrefixLen = 64
	minToken     = 8
)

// keyShapes is the form of key-shapes.json.
type keyShapes struct {
	Shapes []Shape `json:"shapes"`
}

// defaults is the shapes of the embedded key-shapes.json, read and checked once; a test
// reads the same file, so it reads without an error.
var defaults = sync.OnceValue(func() []Shape {
	b, err := fs.ReadFile(contracts.FS, contracts.KeyShapesFile)
	if err != nil {
		panic(err)
	}
	var f keyShapes
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		panic(contracts.KeyShapesFile + ": " + err.Error())
	}
	if err := check(f.Shapes, 0); err != nil {
		panic(contracts.KeyShapesFile + ": " + err.Error())
	}
	return f.Shapes
})

// Shapes is the default shapes, the ones of key-shapes.json (contracts.KeyShapesFile)
// that a masker from [New] replaces, a new slice on each call. docs/go.md lists them
// with the source of each prefix, alphabet and length.
func Shapes() []Shape { return slices.Clone(defaults()) }

// Merge is the default shapes and then extra, the shapes a deployment adds, a new
// slice. It refuses an entry of extra with a value outside the bounds of the schema of
// key-shapes.json, or one that breaks a rule of the schema's description: a name the
// default shapes have or that extra has twice, and more than MaxShapes shapes in all,
// among them. Merge reads Shape values, so a member that a JSON entry lacks or has
// besides the fields is the caller's to refuse ([Shape]). Each error starts with the
// fix and counts the entries of extra from 1.
func Merge(extra []Shape) ([]Shape, error) {
	d := defaults()
	if len(d)+len(extra) > MaxShapes {
		return nil, fmt.Errorf("Add at most %d key shapes: a masker takes %d, and %d are the default shapes.\nThe list adds %d.", MaxShapes-len(d), MaxShapes, len(d), len(extra))
	}
	out := slices.Concat(d, extra)
	if err := check(out, len(d)); err != nil {
		return nil, err
	}
	return out, nil
}

// check refuses a list of shapes that [Merge] does not return: one with more than
// MaxShapes shapes, with a shape that [Shape.check] refuses, or with a name twice.
// from is how many shapes at the start of list are the default ones, which an error
// does not count: an error counts the others from 1.
func check(list []Shape, from int) error {
	if len(list) > MaxShapes {
		return fmt.Errorf("Give a masker at most %d shapes.\nThe list has %d.", MaxShapes, len(list))
	}
	for i, s := range list {
		if err := s.check(i - from + 1); err != nil {
			return err
		}
		j := slices.IndexFunc(list[:i], func(o Shape) bool { return o.Name == s.Name })
		switch {
		case j < 0:
		case j < from:
			return fmt.Errorf("Rename key shape %d: a default shape has that name.\nThe name is %q.", i-from+1, s.Name)
		default:
			return fmt.Errorf("Rename key shape %d: key shape %d has that name.\nThe name is %q.", i-from+1, j-from+1, s.Name)
		}
	}
	return nil
}

// check refuses a shape the schema of key-shapes.json refuses, or whose alphabet is not
// in the form of [Shape.Alphabet], whose name or prefix has more than 64 characters, or
// whose Max is below its Min. n is the shape's place in its list, from 1.
func (s Shape) check(n int) error {
	if !validName(s.Name) {
		return fmt.Errorf("Set the name of key shape %d to at most %d of a-z, 0-9 and single hyphens, such as github-token.\nIt is %s.", n, maxNameLen, shown(s.Name))
	}
	if s.Prefix == "" || len(s.Prefix) > maxPrefixLen || strings.ContainsFunc(s.Prefix, func(r rune) bool { return r < '!' || r > '~' }) {
		return fmt.Errorf("Set the prefix of key shape %d to 1 to %d printable ASCII characters without a space.\nThe prefix of shape %q is %s.", n, maxPrefixLen, s.Name, shown(s.Prefix))
	}
	if _, err := expand(s.Alphabet); err != nil {
		return fmt.Errorf("Write the alphabet of key shape %d as ranges and characters, such as A-Za-z0-9_-.\n%w The shape is %q.", n, err, s.Name)
	}
	if s.Min < minToken || s.Min > MaxShapeSize {
		return fmt.Errorf("Set the min of key shape %d to a number from %d to %d.\nShape %q has %d.", n, minToken, MaxShapeSize, s.Name, s.Min)
	}
	if s.Max < s.Min || s.Max > MaxShapeSize {
		return fmt.Errorf("Set the max of key shape %d to a number from its min, %d, to %d.\nShape %q has %d.", n, s.Min, MaxShapeSize, s.Name, s.Max)
	}
	if s.Max > keyMax && !s.Blank && s.prefixRecurs() {
		return fmt.Errorf("Set the max of key shape %d to at most %d, set blank, or use a prefix byte outside the alphabet.\n"+
			"Shape %q has %d, and each byte of its prefix is in the alphabet, in one case or the other when any_case is true: "+
			"a stream of the prefix repeated is slow to mask.", n, keyMax, s.Name, s.Max)
	}
	return nil
}

// keyMax is the most a shape's Max may be when its prefix can occur inside its token:
// the default shapes but the bearer token are of keys of 20 to about 160 characters. A
// token whose prefix can occur inside it costs up to Max steps for each byte a writer
// keeps back, so the cap stays small: with a Max of 4096, 16 KB of such a prefix
// repeated took 15 seconds in writes of 1 byte. A prefix cannot occur inside a token
// when one of its bytes is outside the alphabet, or with Blank, since a find needs a
// space or a tab after the prefix and the alphabet has neither.
const keyMax = 256

// prefixRecurs reports whether every byte of the prefix is in the alphabet, in a case
// the shape allows, so the prefix can occur inside a token. The alphabet is checked.
func (s Shape) prefixRecurs() bool {
	set, _ := expand(s.Alphabet)
	for i := 0; i < len(s.Prefix); i++ {
		c := s.Prefix[i]
		in := set[c]
		if s.AnyCase {
			in = set[lowerByte(c)] || set[upperByte(c)]
		}
		if !in {
			return false
		}
	}
	return true
}

// lowerByte and upperByte are c in lower and in upper case, for an ASCII letter.
func lowerByte(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

func upperByte(c byte) byte {
	if 'a' <= c && c <= 'z' {
		return c - 'a' + 'A'
	}
	return c
}

// validName reports whether name is a shape's name: 1 to 64 of a-z and 0-9 in parts
// that single hyphens join, the pattern ^[a-z0-9]+(-[a-z0-9]+)*$ of the schema.
func validName(name string) bool {
	if name == "" || len(name) > maxNameLen {
		return false
	}
	for _, part := range strings.Split(name, "-") {
		if part == "" || strings.ContainsFunc(part, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }) {
			return false
		}
	}
	return true
}

// shown is s quoted for an error, or its length alone once it has more than 64 bytes.
func shown(s string) string {
	if len(s) > 64 {
		return fmt.Sprintf("%d characters long", len(s))
	}
	return strconv.Quote(s)
}

// expand is the set of bytes an alphabet in the form of [Shape.Alphabet] has, or, for
// an alphabet not in that form, an error with the place of its first fault.
func expand(a string) ([256]bool, error) {
	var set [256]bool
	if a == "" {
		return set, errors.New("The alphabet is empty.")
	}
	printable := func(c byte) bool { return '!' <= c && c <= '~' }
	for i := 0; i < len(a); {
		c := a[i]
		switch {
		case !printable(c):
			return set, fmt.Errorf("Character %d of the alphabet is a space or no printable ASCII character.", i+1)
		case c == '-' && i < len(a)-1:
			return set, fmt.Errorf("Character %d of the alphabet is a - that neither joins a range nor ends the alphabet.", i+1)
		case i+2 < len(a) && a[i+1] == '-':
			hi := a[i+2]
			if !printable(hi) || hi == '-' || hi < c {
				return set, fmt.Errorf("The range %s of the alphabet does not go from a character up to a later one other than -.", strconv.Quote(a[i:i+3]))
			}
			for b := int(c); b <= int(hi); b++ {
				set[b] = true
			}
			i += 3
		default:
			set[c] = true
			i++
		}
	}
	return set, nil
}

// ShapesJSON is shapes in the form of key-shapes.json, {"shapes": [...]}, indented by
// two spaces and ending in a line feed: ShapesJSON(Shapes()) is the embedded file, byte
// for byte.
func ShapesJSON(shapes []Shape) []byte {
	if shapes == nil {
		shapes = []Shape{}
	}
	// A Shape has strings, booleans and integers alone, so marshalling cannot fail.
	b, _ := json.MarshalIndent(keyShapes{Shapes: shapes}, "", "  ")
	return append(b, '\n')
}

// shape is a Shape as a masker looks for it. firsts is the first byte of the prefix in
// each case it may have.
type shape struct {
	prefix    []byte
	anyCase   bool
	blank     bool
	wordStart bool
	firsts    string
	alpha     [256]bool
	min       int
	max       int
}

// compile is the shapes as a masker looks for them, and the longest find one of them
// can have: its prefix, its blanks and Max characters.
func compile(shapes []Shape) ([]shape, int) {
	out := make([]shape, len(shapes))
	longest := 0
	for i, s := range shapes {
		sh := shape{prefix: []byte(s.Prefix), anyCase: s.AnyCase, blank: s.Blank, wordStart: s.WordStart, min: s.Min, max: s.Max}
		if s.Prefix != "" {
			sh.firsts = string(bytes.ToLower(sh.prefix[:1])) + string(bytes.ToUpper(sh.prefix[:1]))
		}
		// The shapes are checked before a masker compiles them, so the alphabet expands.
		sh.alpha, _ = expand(s.Alphabet)
		n := len(s.Prefix) + s.Max
		if s.Blank {
			n += MaxBlank
		}
		out[i], longest = sh, max(longest, n)
	}
	return out, longest
}

// maxBefore is how many bytes before a prefix a shape with WordStart reads: the
// longest escape, \u and four hex digits.
const maxBefore = 6

// startsAt reports whether a find of the shape may start at j of in, before being the
// last bytes of the text right before in, none when in starts the text: with
// WordStart, only at a word start ([wordStart]).
func (s *shape) startsAt(in []byte, j int, before []byte) bool {
	if !s.wordStart {
		return true
	}
	p, n := lastBytes(before, in[max(j-maxBefore, 0):j])
	start := wordStart(p[:n])
	// p is a copy of up to 6 bytes of the text, which can be the end of a value.
	clear(p[:])
	return start
}

// lastBytes is the last bytes, at most maxBefore, of before and then b, and how many.
func lastBytes(before, b []byte) (out [maxBefore]byte, n int) {
	if len(b) >= maxBefore {
		return out, copy(out[:], b[len(b)-maxBefore:])
	}
	keep := min(len(before), maxBefore-len(b))
	n = copy(out[:], before[len(before)-keep:])
	return out, n + copy(out[n:], b)
}

// wordStart reports whether a prefix after the bytes p, the last ones of the text
// before it, is at a word start: p is empty, as at the start of the text, or its last
// byte is no ASCII letter, digit or _, or p ends in an escape: \ and one letter, \
// and one to four octal digits, \u and four hex digits, \x and two hex digits, or %
// and two hex digits. JSON escapes = as \u003d, a URL as %3D, and a C string, printf
// or echo -e may write " as \42, \042 or \0042. The octal digits have no cap, since
// decoders differ past 377: printf reads \400 as a NUL byte. An escaped backslash
// before n, \\n, also ends in \ and a letter, so a prefix after it is at a word start
// too.
func wordStart(p []byte) bool {
	n := len(p)
	if n == 0 {
		return true
	}
	c := p[n-1]
	switch {
	case !wordByte(c):
		return true
	case n >= 2 && p[n-2] == '\\' && letterByte(c):
		return true
	case octalEscape(p):
		return true
	case n >= 3 && p[n-3] == '%' && hexDigits(p[n-2:]):
		return true
	case n >= 4 && p[n-4] == '\\' && p[n-3] == 'x' && hexDigits(p[n-2:]):
		return true
	case n >= 6 && p[n-6] == '\\' && p[n-5] == 'u' && hexDigits(p[n-4:]):
		return true
	}
	return false
}

// hexDigits reports whether every byte of b is a hex digit.
func hexDigits(b []byte) bool {
	for _, c := range b {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return false
		}
	}
	return true
}

// octalEscape reports whether p ends in \ and one to four octal digits.
func octalEscape(p []byte) bool {
	n := len(p)
	for k := 1; k <= 4 && k < n; k++ {
		if c := p[n-k]; c < '0' || c > '7' {
			return false
		}
		if p[n-k-1] == '\\' {
			return true
		}
	}
	return false
}

// letterByte reports whether c is an ASCII letter.
func letterByte(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

// wordByte reports whether c is an ASCII letter, a digit or _.
func wordByte(c byte) bool { return letterByte(c) || '0' <= c && c <= '9' || c == '_' }

// isPrefix reports whether b is the prefix, in a case the shape allows.
func (s *shape) isPrefix(b []byte) bool {
	if s.anyCase {
		return bytes.EqualFold(b, s.prefix)
	}
	return bytes.Equal(b, s.prefix)
}

// index is the first place in in where the prefix starts, -1 for none.
func (s *shape) index(in []byte) int {
	if !s.anyCase {
		return bytes.Index(in, s.prefix)
	}
	for i := 0; i < len(in); i++ {
		j := bytes.IndexAny(in[i:], s.firsts)
		if j < 0 {
			return -1
		}
		i += j
		if len(in)-i >= len(s.prefix) && s.isPrefix(in[i:i+len(s.prefix)]) {
			return i
		}
	}
	return -1
}

// at is the length of the shape's find at the start of in, 0 for none, and open reports
// whether bytes after the end of in could change that: in ends inside the prefix,
// inside the blanks, or inside a token of fewer than Max characters.
func (s *shape) at(in []byte) (n int, open bool) {
	p := len(s.prefix)
	if len(in) < p {
		if s.anyCase {
			return 0, bytes.EqualFold(in, s.prefix[:len(in)])
		}
		return 0, bytes.HasPrefix(s.prefix, in)
	}
	if !s.isPrefix(in[:p]) {
		return 0, false
	}
	if s.blank {
		g := 0
		for g < MaxBlank && p+g < len(in) && (in[p+g] == ' ' || in[p+g] == '\t') {
			g++
		}
		if p+g == len(in) {
			return 0, true
		}
		if g == 0 {
			return 0, false
		}
		p += g
	}
	t := 0
	for t < s.max && p+t < len(in) && s.alpha[in[p+t]] {
		t++
	}
	open = t < s.max && p+t == len(in)
	if t < s.min {
		return 0, open
	}
	return p + t, open
}

// next is the start and the length of the shape's first find at or after from that no
// byte after in can change, or that ends with in when final; start is -1 for none.
// before is the last bytes of the text right before in, none when in starts the text.
func (s *shape) next(in []byte, from int, final bool, before []byte) (start, n int) {
	for from < len(in) {
		j := s.index(in[from:])
		if j < 0 {
			break
		}
		j += from
		if !s.startsAt(in, j, before) {
			from = j + 1
			continue
		}
		if n, open := s.at(in[j:]); n > 0 && (final || !open) {
			return j, n
		}
		from = j + 1
	}
	return -1, 0
}
