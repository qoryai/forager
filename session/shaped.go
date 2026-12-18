package session

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/session/runtimes"
)

// The bounds of the members the session cuts in a runtime event, in bytes: text and
// content at maxCut, summary at maxSummary.
const (
	maxCut     = 64 << 10
	maxSummary = 1 << 10
)

// The runtime event types and members shapedRecord reads and writes.
const (
	typeText         = "dev.qory.runtime.text"
	typeResult       = "dev.qory.runtime.result"
	typeToolResult   = "dev.qory.runtime.tool_result"
	typeToolStarted  = "dev.qory.runtime.tool_started"
	typeToolFinished = "dev.qory.runtime.tool_finished"
	typeToolFailed   = "dev.qory.runtime.tool_failed"
	fieldTruncated   = "truncated"
	fieldSummary     = "summary"
)

// shapedRecord is data of an event of type typ, already masked, with the members the
// session sets: text of dev.qory.runtime.text and content of
// dev.qory.runtime.tool_result cut at maxCut; summary of dev.qory.runtime.tool_started,
// tool_finished and tool_failed, the member of input that sum selects for the event's
// tool, cut at maxSummary; and every other string in data, at any depth, cut at maxCut
// too, but for result of dev.qory.runtime.result, which stays whole: Qory Apiary reads
// an Explore run's JSON document of up to 128 KiB from it. The event has truncated:
// true when text or content was cut. A truncated or a summary that the runtime's Map
// returned is left out. sum
// is nil for a runtime with no summaries. The session cuts after masking, so a cut
// never splits a secret before the masker sees it whole.
func shapedRecord(typ string, data map[string]any, sum runtimes.Summaries) map[string]any {
	out := maps.Clone(data)
	if out == nil {
		out = map[string]any{}
	}
	delete(out, fieldTruncated)
	delete(out, fieldSummary)
	cut := false
	switch typ {
	case typeText:
		if s, ok := out["text"].(string); ok {
			out["text"], cut = cutString(s, maxCut)
		}
	case typeToolResult:
		switch c := out["content"].(type) {
		case string:
			out["content"], cut = cutString(c, maxCut)
		case []any:
			out["content"], cut = cutArray(c, maxCut)
		}
	case typeToolStarted, typeToolFinished, typeToolFailed:
		tool, _ := out["tool"].(string)
		input, _ := out["input"].(map[string]any)
		if sum != nil && tool != "" && input != nil {
			if s, ok := sum.Summary(tool, input); ok {
				out[fieldSummary], _ = cutString(s, maxSummary)
			}
		}
	}
	// shortcut: each string is cut, but an event with many long strings can still be
	// over the gateway's 2 MiB batch; bound the whole event if a real run sends one.
	for k, v := range out {
		if typ == typeResult && k == "result" {
			continue
		}
		if c, ok := cutStrings(v); ok {
			out[k] = c
		}
	}
	if cut {
		out[fieldTruncated] = true
	}
	return out
}

// cutStrings is v with each string in it, at any depth of its objects and arrays, cut
// at maxCut as cutString cuts it, and whether one was cut. v is not changed.
func cutStrings(v any) (any, bool) {
	switch x := v.(type) {
	case string:
		return cutString(x, maxCut)
	case map[string]any:
		var out map[string]any
		for k, e := range x {
			if c, ok := cutStrings(e); ok {
				if out == nil {
					out = maps.Clone(x)
				}
				out[k] = c
			}
		}
		if out == nil {
			return x, false
		}
		return out, true
	case []any:
		var out []any
		for i, e := range x {
			if c, ok := cutStrings(e); ok {
				if out == nil {
					out = slices.Clone(x)
				}
				out[i] = c
			}
		}
		if out == nil {
			return x, false
		}
		return out, true
	}
	return v, false
}

// sendable reports whether data passes its type's schema under events/. The gateway
// makes the same check of each event of a batch. If one event fails, it refuses the
// batch and ends the run, so the session drops that event, as the mapper drops an event
// that lacks a from_started field. A tool_use with no name, for example, gives a
// dev.qory.runtime.tool_denied with no tool. For an event read from standard output,
// dev.qory.run.log still has the line. An event of a type with no schema there is
// sendable.
func sendable(typ string, data map[string]any) bool {
	s := eventSchema(typ)
	if s == nil {
		return true
	}
	b, err := json.Marshal(data)
	if err != nil {
		return false
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	return err == nil && s.Validate(doc) == nil
}

// eventSchemas is the compiled schema of each event type's data that eventSchema
// looked up, nil for a type with no schema.
var eventSchemas = struct {
	sync.Mutex
	compiler func() (*jsonschema.Compiler, error)
	byType   map[string]*jsonschema.Schema
}{compiler: sync.OnceValues(contracts.Compiler), byType: map[string]*jsonschema.Schema{}}

// eventSchema is the schema of the data of an event of type typ, the contract's
// events/<typ without dev.qory.>.schema.json, or nil when the contract has none.
func eventSchema(typ string) *jsonschema.Schema {
	eventSchemas.Lock()
	defer eventSchemas.Unlock()
	if s, ok := eventSchemas.byType[typ]; ok {
		return s
	}
	var s *jsonschema.Schema
	if c, err := eventSchemas.compiler(); err == nil && strings.HasPrefix(typ, "dev.qory.") {
		s, _ = c.Compile(contracts.Base + "/events/" + strings.TrimPrefix(typ, "dev.qory.") + ".schema.json")
	}
	eventSchemas.byType[typ] = s
	return s
}

// cutString is s cut to its first n bytes at the end of the last whole character, and
// whether it was cut.
func cutString(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	return s[:boundary(s, n)], true
}

// boundary is the largest index of s up to n that starts a character, or len(s) when n
// is past it.
func boundary(s string, n int) int {
	if n >= len(s) {
		return len(s)
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return n
}

// encodedLen is the length of v as json.Marshal encodes it, the encoding an event's
// data is written in.
func encodedLen(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return len(b)
}

// cutArray is a, an array of content, with its JSON encoding at n bytes or less, and
// whether it was cut. It keeps the elements in order while the encoding fits; the
// first element that does not fit, a string or a block with a string text, is cut at
// a character boundary to the longest that fits, and the elements after it are left
// out. An element of another shape that does not fit is left out with the elements
// after it.
func cutArray(a []any, n int) ([]any, bool) {
	// The encoding of an array is its brackets, its elements and a comma between two.
	size := 2
	for i, e := range a {
		if i > 0 {
			size++
		}
		size += encodedLen(e)
	}
	if size <= n {
		return a, false
	}
	kept := []any{}
	size = 2
	for _, e := range a {
		room := n - size
		if len(kept) > 0 {
			room--
		}
		if l := encodedLen(e); l <= room {
			kept = append(kept, e)
			size += l
			if len(kept) > 1 {
				size++
			}
			continue
		}
		if c, ok := cutElement(e, room); ok {
			kept = append(kept, c)
		}
		break
	}
	return kept, true
}

// cutElement is e cut so that its encoding has room bytes at most: a string to its
// longest prefix that fits, a block with a string text with its text cut so. false for
// an element of another shape, and for one that does not fit with its text empty.
func cutElement(e any, room int) (any, bool) {
	switch v := e.(type) {
	case string:
		if room < 2 {
			return nil, false
		}
		return longestPrefix(v, room), true
	case map[string]any:
		text, ok := v["text"].(string)
		if !ok {
			return nil, false
		}
		out := maps.Clone(v)
		out["text"] = ""
		// The block with an empty text, whose "" stands for the encoded text.
		base := encodedLen(out)
		if base > room {
			return nil, false
		}
		out["text"] = longestPrefix(text, room-base+2)
		return out, true
	}
	return nil, false
}

// longestPrefix is the longest prefix of s that ends at a character boundary and
// whose JSON encoding, quotes included, has room bytes at most. room is 2 or more.
func longestPrefix(s string, room int) string {
	// The encoding of a prefix grows with the prefix, and is at least as long as the
	// prefix plus its quotes, so the prefix has room-2 bytes at most.
	top := min(len(s), room-2)
	k := sort.Search(top+1, func(k int) bool { return encodedLen(s[:boundary(s, k)]) > room })
	return s[:boundary(s, k-1)]
}
