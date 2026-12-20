package modelkey

import (
	"net/http"
	"time"
)

// FormatAnthropicMessages is the API format of Anthropic's Messages API,
// api-format.schema.json.
const FormatAnthropicMessages = "anthropic-messages"

func init() { formats[FormatAnthropicMessages] = anthropicMessages{} }

// anthropicMessages is the format anthropic-messages.
type anthropicMessages struct{}

// headers reads the headers every format reads, [readShared].
func (anthropicMessages) headers(h http.Header, now time.Time) read { return readShared(h, now) }

// streamPath is the endpoint's path, then /v1/messages, such as /anthropic/v1/messages
// for https://api.deepseek.com/anthropic.
func (anthropicMessages) streamPath(endpoint string) string {
	return streamPathAt(endpoint, "/v1/messages")
}

// streamLimit reports an event whose event field is error and whose data is an error
// of the type rate_limit_error; the code is empty, so the refusal rejects the window
// key, as before openai-responses had a stream check.
func (anthropicMessages) streamLimit(event string, data []byte) (kind, code string, ok bool) {
	if kind, _ := ErrorOf(data); event == "error" && kind == RateLimitError {
		return kind, "", true
	}
	return "", "", false
}

// maxEventData is [defaultEventData].
func (anthropicMessages) maxEventData() int { return defaultEventData }

// resends is true: a session's requests go on with the next key.
func (anthropicMessages) resends() bool { return true }
