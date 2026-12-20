package session_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/session/runtimes"
)

// exiter is a runtime with result: exit, written as data alone, so with no module to
// read its usage: a line {"type":"start",...} of its output is its
// dev.qory.runtime.started.
const exiter = `version: 1
runtime: exiter
result: exit
sources:
  output: {format: jsonl}
rules:
  - source: output
    match: {type: start}
    type: dev.qory.runtime.started
    data: {session_id: session_id}
`

// TestADataOnlyRuntimeWithResultExitWritesItsResult pins result: exit for a runtime
// written as data alone: the session writes the launch's dev.qory.runtime.result right
// before dev.qory.session.exited, with the launch's session id and outcome and no
// usage. A launch with no dev.qory.runtime.started gets none, and so does a runtime
// without result: exit.
func TestADataOnlyRuntimeWithResultExitWritesItsResult(t *testing.T) {
	const id = "0b5f4c1e-2d3a-4b6c-8d7e-9f0a1b2c3d4e"
	start := `echo '{"type":"start","session_id":"` + id + `"}'` + "\n"
	for _, c := range []struct {
		name, doc, script string
		want              []map[string]any
	}{
		{"succeeded", exiter, start + "exit 0", []map[string]any{{"session_id": id, "session": 1.0, "outcome": "success", "is_error": false}}},
		{"failed", exiter, start + "exit 3", []map[string]any{{"session_id": id, "session": 1.0, "outcome": "error_during_execution", "is_error": true}}},
		{"no start", exiter, "exit 0", nil},
		{"no result: exit", strings.Replace(exiter, "result: exit\n", "", 1), start + "exit 0", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			sp, _ := specGateway(t)
			rt, err := runtimes.Described("exiter.yaml", []byte(c.doc), nil)
			if err != nil {
				t.Fatal(err)
			}
			sp.Runtime, sp.Forwarder, sp.RuntimeInstall = rt, nil, nil
			sp.Command, sp.Args = "/bin/sh", []string{"-c", c.script}
			res, err := run(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			evs := events(t, res)
			var results []map[string]any
			for i, e := range evs {
				if e["type"] != "dev.qory.runtime.result" {
					continue
				}
				results = append(results, data(e))
				if i+1 >= len(evs) || evs[i+1]["type"] != event.SessionExited {
					t.Errorf("dev.qory.runtime.result is not right before dev.qory.session.exited: %v", evs[i+1:])
				}
			}
			if !reflect.DeepEqual(results, c.want) {
				t.Errorf("the results %v; want %v", results, c.want)
			}
		})
	}
}
