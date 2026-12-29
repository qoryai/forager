package descriptor_test

import (
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/session/internal/descriptor"
)

const failedCommand = `version: 1
runtime: amp
sources: {output: {format: jsonl}}
rules:
  - source: output
    match: {type: ended, status: failed}
    except: {code: 1, output: ""}
    type: dev.qory.runtime.tool_failed
    data: {tool_use_id: id}
    text: {error: "Exit code {code}\n{output}"}
`

// TestExceptAndTextOfARule pins the two: a record that except matches gives no event; a
// text has the value at each path, without the newlines at its end, and is left out with
// a path to nothing or to an object; braces around anything else stay.
func TestExceptAndTextOfARule(t *testing.T) {
	d, err := descriptor.Parse("amp.yaml", []byte(failedCommand))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		code, output any
		error        any
		none         bool
	}{
		{code: 3.0, output: "a {code}\n\n", error: "Exit code 3\na {code}"},
		{code: 1.0, output: "no", error: "Exit code 1\nno"},
		{code: 2.0, output: "", error: "Exit code 2"},
		{code: 1.0, output: "", none: true},
		{code: nil, output: "x"},
		{code: map[string]any{}, output: "x"},
	} {
		rec := map[string]any{"type": "ended", "status": "failed", "id": "t1", "code": c.code, "output": c.output}
		got := d.Map(descriptor.Record{Source: "output", Record: rec})
		if c.none {
			if len(got) != 0 {
				t.Errorf("%v: %v; want no event", rec, got)
			}
			continue
		}
		want := map[string]any{"tool_use_id": "t1"}
		if c.error != nil {
			want["error"] = c.error
		}
		if len(got) != 1 || !reflect.DeepEqual(got[0].Data, want) {
			t.Errorf("%v: %v; want the data %v", rec, got, want)
		}
	}
	twice := strings.Replace(failedCommand, "{tool_use_id: id}", "{tool_use_id: id, error: output}", 1)
	if _, err := descriptor.Parse("amp.yaml", []byte(twice)); err == nil || !strings.Contains(err.Error(), "not in data and text") {
		t.Errorf("error in data and in text: %v", err)
	}
}

// TestASessionFileSourceNeedsItsPath pins what the schema cannot say: with no hooks and
// with no resume.subagent_path, sources.session_file is refused.
func TestASessionFileSourceNeedsItsPath(t *testing.T) {
	for name, want := range map[string]string{
		"no-hooks":         "add sources.hooks",
		"no-subagent-path": "add resume.subagent_path",
	} {
		file := "descriptor-beyond-schema-session-file-" + name + ".yaml"
		b, err := fs.ReadFile(contracts.FS, "fixtures/invalid/"+file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := descriptor.Parse(file, b); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v; want %q", file, err, want)
		}
	}
}
