package modelkey

import (
	"encoding/json"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"
)

// FormatOpenAIResponses is the API format of OpenAI's Responses API,
// api-format.schema.json.
const FormatOpenAIResponses = "openai-responses"

func init() { formats[FormatOpenAIResponses] = openaiResponses{} }

// quotaCodes are the error codes of an OpenAI key's refusal at a quota or a spend cap,
// in a 429's body and in a stream's response.failed event, as Codex reads them
// (codex-api/src/api_bridge.rs, codex-api/src/sse/responses_error.rs at 17a0e6f63f):
// their window is spend_limit, as for [SpendLimitCode].
var quotaCodes = map[string]bool{
	QuotaCode: true, "credit_balance_exhausted": true, "organization_spend_limit_exceeded": true,
	"project_spend_limit_exceeded": true, "organization_usage_limit_exceeded": true,
}

// rateLimitCodes are the error codes of an OpenAI rate limit in a stream's
// response.failed event, as Codex reads them.
var rateLimitCodes = map[string]bool{"rate_limit_exceeded": true, "slow_down": true}

// codexPrefix is the prefix of a ChatGPT subscription's two windows, primary and
// secondary, and codexReached the header that marks a refusal at a window's limit;
// openaiPrefix is the prefix of an OpenAI API key's limit headers.
const (
	codexPrefix  = "x-codex-"
	codexReached = "x-codex-rate-limit-reached-type"
	openaiPrefix = "x-ratelimit-"
)

// codexSlots are the two windows of a ChatGPT subscription's x-codex-* headers, in the
// order the gateway reads them.
var codexSlots = []string{"primary", "secondary"}

// codexWindows are the -window-minutes of a subscription's x-codex-* window and their
// windows. A window of 0 minutes is none; any other value is a window the gateway does
// not read.
var codexWindows = map[int64]string{300: "five_hour", 10080: "seven_day"}

// openaiWindows are the header families of an OpenAI API key and their windows.
var openaiWindows = map[string]string{"requests": "requests", "tokens": "tokens"}

// maxFailedData is the limit of a response.failed event's data, and of each of its
// lines: the event can repeat the request's instructions and tools, which pass 4096
// bytes. Its data line can come before its event field, or have none, so the limit
// holds for every line and every event's data of an openai-responses stream.
const maxFailedData = 1 << 20

// openaiResponses is the format openai-responses.
type openaiResponses struct{}

// headers reads the headers every format reads, [readShared], then the x-ratelimit-*
// and x-codex-* headers, in the order of their names.
func (openaiResponses) headers(h http.Header, now time.Time) read {
	r := readShared(h, now)
	var fs families
	// slot is one window of a ChatGPT subscription's x-codex-* headers.
	type slot struct {
		minutes           float64
		used, after       float64
		hasMinutes        bool
		hasUsed, hasAfter bool
		resetAt           time.Time
	}
	slots := map[string]*slot{}
	for _, name := range headerNames(h) {
		value := headerValue(h, name)
		switch {
		case strings.HasPrefix(name, openaiPrefix):
			// x-ratelimit-{limit,remaining,reset}-{requests,tokens}, the field first.
			field, fam, _ := strings.Cut(strings.TrimPrefix(name, openaiPrefix), "-")
			w, ok := openaiWindows[fam]
			if !ok || (field != "limit" && field != "remaining" && field != "reset") {
				r.unknown = append(r.unknown, name)
				continue
			}
			f := fs.of(&r, openaiPrefix+fam, w)
			if field == "reset" {
				// A duration, such as 6m0s or 20ms.
				if d, err := time.ParseDuration(value); err == nil && d >= 0 {
					f.reset = now.Add(min(d, maxReset))
				}
			} else {
				f.count(field, value)
			}
		case strings.HasPrefix(name, codexPrefix):
			rest := strings.TrimPrefix(name, codexPrefix)
			at, field, _ := strings.Cut(rest, "-")
			if !slices.Contains(codexSlots, at) {
				continue
			}
			sl := slots[at]
			if sl == nil {
				sl = &slot{}
				slots[at] = sl
			}
			// Another field, such as -over-secondary-limit-percent, has no window.
			switch field {
			case "window-minutes":
				sl.minutes, sl.hasMinutes = finite(value)
			case "used-percent":
				sl.used, sl.hasUsed = finite(value)
			case "reset-at":
				// A reset that is not after the answer counts as none.
				if t := capped(epoch(value), now, maxReset); t.After(now) {
					sl.resetAt = t
				}
			case "reset-after-seconds":
				if v, ok := finite(value); ok && v >= 0 {
					sl.after, sl.hasAfter = v, true
				}
			}
		}
	}
	reached := headerValue(h, codexReached) != ""
	for _, at := range codexSlots {
		sl := slots[at]
		if sl == nil {
			continue
		}
		w, ok := "", false
		if sl.hasMinutes && sl.minutes == math.Trunc(sl.minutes) {
			w, ok = codexWindows[int64(sl.minutes)]
		}
		if !ok {
			if !sl.hasMinutes || sl.minutes != 0 {
				r.unknown = append(r.unknown, codexPrefix+at+"-window-minutes")
			}
			continue
		}
		s := r.window(w)
		if sl.hasUsed {
			s.utilization, s.has = percent(sl.used/100), true
		}
		switch {
		case !sl.resetAt.IsZero():
			s.resetsAt = sl.resetAt
		case sl.hasAfter:
			s.resetsAt = now.Add(time.Duration(min(sl.after, maxReset.Seconds()) * float64(time.Second)))
		}
		s.exhausted = sl.hasUsed && sl.used >= 100
		// The header has no window in it: it marks the windows the answer shows at
		// their limit.
		if reached && s.exhausted {
			s.status = StatusRejected
		}
	}
	fs.close(&r)
	return r
}

// streamPath is the endpoint's path, then /responses, such as
// /backend-api/codex/responses for https://chatgpt.com/backend-api/codex.
func (openaiResponses) streamPath(endpoint string) string {
	return streamPathAt(endpoint, "/responses")
}

// streamLimit reports an event whose data has the type response.failed, with an event
// field of response.failed or none, and whose response's error has a rate limit's code,
// rate_limit_exceeded or slow_down, or a quota's ([SpendLimit]); the type is empty.
func (openaiResponses) streamLimit(event string, data []byte) (kind, code string, ok bool) {
	if event != "" && event != "response.failed" {
		return "", "", false
	}
	var doc struct {
		Type     string `json:"type"`
		Response struct {
			Error struct {
				Code json.RawMessage `json:"code"`
			} `json:"error"`
		} `json:"response"`
	}
	if json.Unmarshal(data, &doc) != nil || doc.Type != "response.failed" || json.Unmarshal(doc.Response.Error.Code, &code) != nil {
		return "", "", false
	}
	if rateLimitCodes[code] || quotaCodes[code] {
		return "", code, true
	}
	return "", "", false
}

// maxEventData is [maxFailedData].
func (openaiResponses) maxEventData() int { return maxFailedData }

// resends is false: the runtime sends reasoning encrypted for one account, so a session
// keeps one key.
func (openaiResponses) resends() bool { return false }
