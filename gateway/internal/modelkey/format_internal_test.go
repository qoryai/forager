package modelkey

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/qoryai/forager/contracts"
)

// TestEachFormatFileIsAnAPIFormat pins that each format with a file has an id of
// api-format.schema.json's enum.
func TestEachFormatFileIsAnAPIFormat(t *testing.T) {
	doc, err := contracts.Document("api-format.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	enum, _ := doc.(map[string]any)["enum"].([]any)
	if len(formats) == 0 {
		t.Fatal("no format has a file")
	}
	for id := range formats {
		if !slices.Contains(enum, any(id)) {
			t.Errorf("format %s is not in api-format.schema.json's enum %v", id, enum)
		}
	}
}

// TestAFormatWithNoFileKeepsRetryAfter pins a format with no file, openai-chat: its
// answer's Retry-After is read and its x-ratelimit-* headers are not, its stream is not
// read, and its group sends a request again with another key, as with no format set.
func TestAFormatWithNoFileKeepsRetryAfter(t *testing.T) {
	h := http.Header{}
	h.Set("Retry-After", "30")
	h.Set("X-Ratelimit-Remaining-Requests", "0")
	r := readHeaders(h, time.Unix(1_800_000_000, 0), "openai-chat")
	if !r.hasRetry || r.retryAfter != 30*time.Second || len(r.windows) != 0 || len(r.unknown) != 0 {
		t.Errorf("read %+v; want a retry-after of 30s, no window and no unknown header", r)
	}
	if p, n := StreamPath("openai-chat", "https://api.model.example/v1"), MaxEventData("openai-chat"); p != "" || n != 4096 {
		t.Errorf("stream path %q, event data %d; want none and 4096", p, n)
	}
	g := New([]Key{{Name: "one"}}, "", nil)
	if !g.Resends() {
		t.Error("a group with no format set does not send again; want it to")
	}
	g.SetFormat(FormatOpenAIResponses)
	if g.Resends() {
		t.Error("an openai-responses group sends again; want it to keep one key")
	}
	g.SetFormat("openai-chat")
	if !g.Resends() {
		t.Error("an openai-chat group does not send again; want it to")
	}
}
