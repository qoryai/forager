package modelkey

import (
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/qoryai/forager/policy"
)

// The windows of an answer's headers, model-keys-report.schema.json's window.
const (
	// WindowKey is the window of a limit refusal that has no window.
	WindowKey = "key"
	// WindowSpendLimit is the window of an API key's spend cap: a refusal whose
	// error_code is [SpendLimitCode].
	WindowSpendLimit = "spend_limit"
)

// The statuses of a window, model-keys-report.schema.json's status.
const (
	StatusAllowed        = "allowed"
	StatusAllowedWarning = "allowed_warning"
	StatusRejected       = "rejected"
)

// The sources of a window's cooldown or reset, model-keys-report.schema.json's source.
const (
	SourceProvider = "provider"
	SourceSchedule = "schedule"
	SourcePauseFor = "pause_for"
)

// SpendLimitCode is the error_code of an API key's refusal at its spend cap.
const SpendLimitCode = "enforced_spend_limit_reached"

// QuotaCode is the error code, and the error type, of an OpenAI key's refusal at its
// quota.
const QuotaCode = "insufficient_quota"

// quotaCodes are the error codes of an OpenAI key's refusal at a quota or a spend cap,
// in a 429's body and in a stream's response.failed event, as Codex reads them
// (codex-api/src/api_bridge.rs, codex-api/src/sse/responses_error.rs at 17a0e6f63f):
// their window is spend_limit, as for [SpendLimitCode].
var quotaCodes = map[string]bool{
	QuotaCode: true, "credit_balance_exhausted": true, "organization_spend_limit_exceeded": true,
	"project_spend_limit_exceeded": true, "organization_usage_limit_exceeded": true,
}

// SpendLimit reports whether an error code is a spend cap's or a quota's, whose window
// is spend_limit: [SpendLimitCode] or an OpenAI quota code.
func SpendLimit(code string) bool { return code == SpendLimitCode || quotaCodes[code] }

// RateLimitError is the error type of a provider's limit refusal, in a 429's body and
// in a stream's error event.
const RateLimitError = "rate_limit_error"

// unifiedPrefix is the prefix of a subscription's limit headers, apiPrefix of an API
// key's: the gateway reads them for every format.
const (
	unifiedPrefix = "anthropic-ratelimit-unified-"
	apiPrefix     = "anthropic-ratelimit-"
)

// unifiedWindows are the infixes of the subscription's headers and their windows.
var unifiedWindows = map[string]string{"5h": "five_hour", "7d": "seven_day", "overage": "overage"}

// apiWindows are the header families of an API key and their windows.
var apiWindows = map[string]string{"requests": "requests", "tokens": "tokens", "input-tokens": "input_tokens", "output-tokens": "output_tokens"}

// windowName is the form of a window, the schema's pattern, and of an error's type and
// code.
var windowName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// claimWindows are the values of the subscription's -representative-claim that are a
// window of the report; another value is left out.
var claimWindows = map[string]bool{"five_hour": true, "seven_day": true, "seven_day_opus": true, "seven_day_sonnet": true, "overage": true}

// knownWindows are the 11 windows of the contract, model-keys-report.schema.json's
// window: the group keeps no other.
var knownWindows = map[string]bool{
	"five_hour": true, "seven_day": true, "seven_day_opus": true, "seven_day_sonnet": true, "overage": true,
	"requests": true, "tokens": true, "input_tokens": true, "output_tokens": true, WindowSpendLimit: true, WindowKey: true,
}

// maxReset is the furthest after an answer's arrival that the gateway takes a reset or a
// retry-after of the provider's: a later one counts as this far, so every time a report
// has is a year of four digits. A link refusal's retry_after has the same bound,
// [github.com/qoryai/forager/server.MaxRetryAfter].
const maxReset = 31 * 24 * time.Hour

// seen is what one answer's headers contain of one window.
type seen struct {
	window   string
	status   string
	resetsAt time.Time
	// utilization is the use in whole percent; has is true when the answer contains it.
	utilization int
	has         bool
	// exhausted is true when an API key's family has 0 remaining, or a ChatGPT
	// subscription's window is at 100 percent or more: a limit refusal rejects it.
	exhausted bool
	// cooldown and source are a limit refusal's, set on each window it rejects.
	cooldown time.Time
	source   string
}

// read is what one answer's headers contain: the windows in the order of their first
// header, a retry-after, and the names of limit headers of no window the gateway reads.
type read struct {
	windows    []*seen
	retryAfter time.Duration
	hasRetry   bool
	// overall is the subscription's -status and -reset with no infix, which counts for a
	// cooldown when the answer has no -representative-claim.
	overallStatus string
	overallReset  time.Time
	unknown       []string
}

// window is the entry of w in r, added when there is none.
func (r *read) window(w string) *seen {
	for _, s := range r.windows {
		if s.window == w {
			return s
		}
	}
	s := &seen{window: w}
	r.windows = append(r.windows, s)
	return s
}

// readHeaders reads the limit headers of an answer that arrived at now, for a key of
// the format: the headers of [format.headers]. A header whose value has no form is left
// out.
func readHeaders(h http.Header, now time.Time, format string) read {
	return formatOf(format).headers(h, now)
}

// headerNames are the names of h in lower case, sorted.
func headerNames(h http.Header) []string {
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, strings.ToLower(name))
	}
	slices.Sort(names)
	return names
}

// headerValue is the value of the header name in h, with no space around it.
func headerValue(h http.Header, name string) string { return strings.TrimSpace(h.Get(name)) }

// family is one header family of a key's limit headers, such as
// anthropic-ratelimit-requests-*, and its window.
type family struct {
	window           string
	limit, remaining float64
	hasLimit, hasRem bool
	reset            time.Time
}

// count sets the family's limit or remaining from value, a decimal number. Another
// field, or a value of no such form, changes nothing.
func (f *family) count(field, value string) {
	v, ok := finite(value)
	if !ok {
		return
	}
	switch field {
	case "limit":
		f.limit, f.hasLimit = v, true
	case "remaining":
		f.remaining, f.hasRem = v, true
	}
}

// families are a key's header families, by their prefix and name, in the order of
// their first header.
type families struct {
	by    map[string]*family
	order []string
}

// of is the family key, added with window when there is none: the window then joins r.
func (fs *families) of(r *read, key, window string) *family {
	f := fs.by[key]
	if f == nil {
		if fs.by == nil {
			fs.by = map[string]*family{}
		}
		f = &family{window: window}
		fs.by[key] = f
		fs.order = append(fs.order, key)
		r.window(window)
	}
	return f
}

// close sets the window of each family in r: its reset, whether it is exhausted, and
// its use.
func (fs *families) close(r *read) {
	for _, key := range fs.order {
		f := fs.by[key]
		s := r.window(f.window)
		s.resetsAt = f.reset
		s.exhausted = f.hasRem && f.remaining <= 0
		if f.hasLimit && f.hasRem && f.limit > 0 {
			s.utilization, s.has = percent(1-f.remaining/f.limit), true
		}
	}
}

// readShared reads the limit headers of an answer that arrived at now that the gateway
// reads for every format, in the order of their names: Retry-After and the
// anthropic-ratelimit-* headers.
func readShared(h http.Header, now time.Time) read {
	var r read
	claim := ""
	if c := headerValue(h, unifiedPrefix+"representative-claim"); claimWindows[c] {
		claim = c
	} else if c != "" {
		r.unknown = append(r.unknown, unifiedPrefix+"representative-claim")
	}
	var fs families
	for _, name := range headerNames(h) {
		value := headerValue(h, name)
		switch {
		case name == "retry-after":
			if d, ok := retryAfter(value, now); ok {
				r.retryAfter, r.hasRetry = d, true
			}
		case strings.HasPrefix(name, unifiedPrefix):
			rest := strings.TrimPrefix(name, unifiedPrefix)
			switch rest {
			case "status":
				r.overallStatus = status(value)
				if claim != "" && r.overallStatus != "" {
					r.window(claim).status = r.overallStatus
				}
				continue
			case "reset":
				r.overallReset = capped(epoch(value), now, maxReset)
				if claim != "" && !r.overallReset.IsZero() {
					r.window(claim).resetsAt = r.overallReset
				}
				continue
			case "representative-claim":
				continue
			}
			infix, field, _ := strings.Cut(rest, "-")
			w, ok := unifiedWindows[infix]
			if !ok {
				r.unknown = append(r.unknown, name)
				continue
			}
			s := r.window(w)
			switch field {
			case "status":
				if v := status(value); v != "" {
					s.status = v
				}
			case "reset":
				if t := capped(epoch(value), now, maxReset); !t.IsZero() {
					s.resetsAt = t
				}
			case "utilization":
				if f, ok := finite(value); ok {
					s.utilization, s.has = percent(f), true
				}
			}
		case strings.HasPrefix(name, apiPrefix):
			rest := strings.TrimPrefix(name, apiPrefix)
			cut := strings.LastIndex(rest, "-")
			if cut < 0 {
				r.unknown = append(r.unknown, name)
				continue
			}
			fam, field := rest[:cut], rest[cut+1:]
			if _, ok := apiWindows[fam]; !ok {
				r.unknown = append(r.unknown, name)
				continue
			}
			f := fs.of(&r, apiPrefix+fam, apiWindows[fam])
			if field == "reset" {
				if t, err := time.Parse(time.RFC3339, value); err == nil {
					f.reset = capped(t, now, maxReset)
				}
			} else {
				f.count(field, value)
			}
		}
	}
	fs.close(&r)
	return r
}

// status is v when it is one of the three statuses, else empty.
func status(v string) string {
	switch v {
	case StatusAllowed, StatusAllowedWarning, StatusRejected:
		return v
	}
	return ""
}

// finite reads a decimal number, and reports false for one of no such form, NaN or an
// infinity.
func finite(v string) (float64, bool) {
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// epoch reads a time in seconds since 1970, zero when v has no such form.
func epoch(v string) time.Time {
	f, ok := finite(v)
	if !ok || f <= 0 || f > 1<<40 {
		return time.Time{}
	}
	return time.Unix(int64(f), 0).UTC()
}

// capped is t, or now plus most when t is later; the zero time stays zero.
func capped(t, now time.Time, most time.Duration) time.Time {
	if limit := now.Add(most); t.After(limit) {
		return limit
	}
	return t
}

// percent is a fraction, held to 0 to 1, as whole percent, rounded down. The small term
// keeps a fraction such as 0.29, whose product with 100 is just below 29, at 29.
func percent(f float64) int {
	f = min(max(f, 0), 1)
	return int(min(math.Floor(f*100+1e-9), 100))
}

// retryAfter reads a Retry-After of seconds or an HTTP date, at most [maxReset].
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
		return time.Duration(min(n, int64(maxReset/time.Second))) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		return min(max(t.Sub(now), 0), maxReset), true
	}
	return 0, false
}

// ErrorOf reads the error type and code of a provider's error body: Anthropic's
// {"type":"error","error":{"type":"rate_limit_error","details":{"error_code":"..."}}},
// its error_code in details or in error, and else OpenAI's
// {"error":{"type":"insufficient_quota","code":"insufficient_quota"}}, its code in
// error, or, with no code, [QuotaCode] for the type insufficient_quota. Empty for a
// body of another shape. A type or code of no window's form is left out, and so is a
// code that is no string.
func ErrorOf(body []byte) (kind, code string) {
	var doc struct {
		Error struct {
			Type      string          `json:"type"`
			ErrorCode string          `json:"error_code"`
			Code      json.RawMessage `json:"code"`
			Details   struct {
				ErrorCode string `json:"error_code"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return "", ""
	}
	kind, code = doc.Error.Type, doc.Error.Details.ErrorCode
	if code == "" {
		code = doc.Error.ErrorCode
	}
	if code == "" && len(doc.Error.Code) > 0 && json.Unmarshal(doc.Error.Code, &code) != nil {
		code = ""
	}
	if code == "" && kind == QuotaCode {
		code = QuotaCode
	}
	if !windowName.MatchString(kind) {
		kind = ""
	}
	if !windowName.MatchString(code) {
		code = ""
	}
	return kind, code
}

// format is what the gateway and the proxy read apart in the answers of one API format.
// Each format whose answers they read apart has one file, format_<name>.go, which adds
// it to [formats]; a next format is one such file and one entry in
// api-format.schema.json's enum.
type format interface {
	// headers reads the limit headers of an answer that arrived at now.
	headers(h http.Header, now time.Time) read
	// streamPath is the clean path of the model API's request at endpoint whose streamed
	// answers the proxy reads for a limit event, empty for none.
	streamPath(endpoint string) string
	// streamLimit reports whether one event of a streamed answer, its event field and its
	// data, is a limit refusal, and returns its error type and code.
	streamLimit(event string, data []byte) (kind, code string, ok bool)
	// maxEventData is the most of one line, and of one event's data, of a streamed
	// answer that the proxy reads.
	maxEventData() int
	// resends reports whether the proxy sends a request again with another key after a
	// limit refusal.
	resends() bool
}

// formats are the formats whose answers the gateway reads apart, by their id in
// api-format.schema.json.
var formats = map[string]format{}

// formatOf is the format of id, [otherFormat] for an id with no file.
func formatOf(id string) format {
	if f, ok := formats[id]; ok {
		return f
	}
	return otherFormat{}
}

// defaultEventData is the most of one line, and of one event's data, of a streamed
// answer that the proxy reads, for a format with no other limit.
const defaultEventData = 4096

// otherFormat is the format of an API format with no file, such as openai-chat, and of
// none: the gateway reads Retry-After and the anthropic-ratelimit-* headers of its
// answers, the proxy reads none of its streams and sends its requests again.
type otherFormat struct{}

// headers reads the headers every format reads, [readShared].
func (otherFormat) headers(h http.Header, now time.Time) read { return readShared(h, now) }

// streamPath is empty: the proxy reads no stream of the format.
func (otherFormat) streamPath(string) string { return "" }

// streamLimit reports no limit event.
func (otherFormat) streamLimit(string, []byte) (kind, code string, ok bool) { return "", "", false }

// maxEventData is [defaultEventData].
func (otherFormat) maxEventData() int { return defaultEventData }

// resends is true.
func (otherFormat) resends() bool { return true }

// streamPathAt is the clean path of endpoint's path, then tail, such as
// /anthropic/v1/messages for https://api.deepseek.com/anthropic and /v1/messages.
// Empty for an endpoint that does not parse.
func streamPathAt(endpoint, tail string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	clean, ok := policy.CleanPath(strings.TrimSuffix(u.EscapedPath(), "/") + tail)
	if !ok {
		return ""
	}
	return clean
}

// Resends reports whether the proxy sends a request of the format again with another
// key after a limit refusal, [format.resends]: true for a format with no file.
func Resends(format string) bool { return formatOf(format).resends() }

// StreamPath is the clean path of the request of a model API of the format at endpoint
// whose streamed answers the proxy reads for a limit event, [format.streamPath]. Empty
// for a format with no file, whose stream the proxy does not read, and for an endpoint
// that does not parse.
func StreamPath(format, endpoint string) string { return formatOf(format).streamPath(endpoint) }

// StreamLimit reports whether one event of a streamed answer of a model API of the
// format, its event field and its data, is a limit refusal, and returns the error type
// and code the gateway reads of it, [format.streamLimit]. No event of a format with no
// file is one.
func StreamLimit(format, event string, data []byte) (kind, code string, ok bool) {
	return formatOf(format).streamLimit(event, data)
}

// MaxEventData is the most of one line, and of one event's data, of a streamed answer
// of a model API of the format that the proxy reads for a limit event,
// [format.maxEventData]: 4096 bytes for a format with no file. The proxy passes a longer
// line on unread, and does not read its event.
func MaxEventData(format string) int { return formatOf(format).maxEventData() }
