package session_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/internal/linktest"
	"github.com/qoryai/forager/session"
)

// failuresHead starts a script that stands in for a run of Codex: hook sends the hook $1
// of the call $2, and line appends the end of a command to the rollout: its id, status,
// exit code and output.
const failuresHead = `#!/bin/sh
f="$CODEX_HOME/sessions/2026/11/13/rollout-t-` + rolloutID + `.jsonl"
mkdir -p "${f%/*}"
hook() {
  FAKE_SOCKET_RECORDS='{"source":"hooks","record":{"hook_event_name":"'$1'","session_id":"` + rolloutID + `","transcript_path":"'$f'","tool_name":"Bash","tool_use_id":"'$2'","tool_input":{"command":"x"},"tool_response":""}}' GORACE=atexit_sleep_ms=0 "$TEST_BINARY"
}
line() {
  echo '{"type":"event_msg","payload":{"type":"item_completed","item":{"type":"CommandExecution","id":"'$1'","status":"'$2'","exit_code":'$3',"aggregated_output":"'$4'"}}}' >> "$f"
}
`

// failuresScript is a run with five commands. t1 fails and prints a secret at the event's
// cut, t2 has exit code 1 and prints nothing, t3 succeeds, t4 ends after its turn, and
// t5 fails with no hook after it.
const failuresScript = failuresHead + `echo '{"type":"thread.started","thread_id":"` + rolloutID + `"}'
hook PreToolUse t1; line t1 failed 3 "$OUTPUT"; hook PostToolUse t1
hook PreToolUse t2; line t2 failed 1 ""; hook PostToolUse t2
hook PreToolUse t3; line t3 completed 0 ""; hook PostToolUse t3
hook PreToolUse t4
hook PreToolUse t5; line t5 failed 2 last
echo '{"type":"event_msg","payload":{"type":"task_complete"}}' >> "$f"
line t4 failed 137 ""
`

// TestAFailedCommandOfCodexIsAToolFailed pins the way of a failure through a session:
// the command that failed has one end, dev.qory.runtime.tool_failed, before the end of
// the session, masked before it is cut; exit code 1 with no output and exit code 0 are
// finished; a line at the runtime's end is read, and one after the turn's end is not.
// The transcript's reads, the hooks' connections and the runtime run at the same time,
// which the race detector checks.
func TestAFailedCommandOfCodexIsAToolFailed(t *testing.T) {
	const secret, maxCut = "fake-run-secret-0123456789", 64 << 10
	output := strings.Repeat("a", maxCut-len("Exit code 3\n")-5) + secret
	sp := codexSpec(t, false, filepath.Join(t.TempDir(), "codex-home"), "")
	if err := os.WriteFile(sp.Command, []byte(failuresScript), 0o755); err != nil {
		t.Fatal(err)
	}
	sp.Env = append(sp.Env, "TEST_BINARY="+os.Args[0], "OUTPUT="+output)
	sp.Masker = maskerOf(t, secret)
	res, err := run(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events(t, res) {
		typ, _ := e["type"].(string)
		name, ok := strings.CutPrefix(typ, "dev.qory.runtime.tool_")
		if !ok {
			if typ == "dev.qory.session.exited" {
				got = append(got, "exited")
			}
			continue
		}
		s := fmt.Sprint(name, " ", data(e)["tool_use_id"])
		if text, ok := data(e)["error"].(string); ok {
			if data(e)["summary"] != "x" || strings.Contains(text, "fake-") {
				t.Errorf("%s: summary %v, error ends %q", s, data(e)["summary"], text[max(0, len(text)-40):])
			}
			s += " " + strings.ReplaceAll(text, strings.Repeat("a", maxCut-len("Exit code 3\n")-5), "a…")
		}
		got = append(got, s)
	}
	want := []string{
		"started t1", "failed t1 Exit code 3\na…***",
		"started t2", "finished t2",
		"started t3", "finished t3",
		"started t4", "started t5", "failed t5 Exit code 2\nlast", "exited",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("events\n %q\nwant\n %q", got, want)
	}
}

// TestAFailureIsReadWithNoHookAfterIt pins the two reads that no hook starts: the read of
// each tick, while the runtime runs on until the gateway has the failure, and the last
// one after the runtime's end, when no tick comes. In each the failed command has its
// dev.qory.runtime.tool_failed.
func TestAFailureIsReadWithNoHookAfterIt(t *testing.T) {
	for name, c := range map[string]struct {
		poll time.Duration
		wait string
	}{
		"a tick":            {50 * time.Millisecond, `i=0; until [ -e "$SEEN" ]; do i=$((i+1)); [ $i -lt 400 ] || exit 7; sleep 0.05; done`},
		"the runtime's end": {time.Hour, ""},
	} {
		t.Run(name, func(t *testing.T) {
			sp, g := codexSpecGateway(t, false, filepath.Join(t.TempDir(), "codex-home"), "")
			script := failuresHead + "hook PreToolUse t1; line t1 failed 3 oops\n" + c.wait + "\n"
			if err := os.WriteFile(sp.Command, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			seen := filepath.Join(t.TempDir(), "seen")
			sp.Env = append(sp.Env, "TEST_BINARY="+os.Args[0], "SEEN="+seen)
			session.SetTranscriptPoll(&sp.SessionSpec, c.poll)
			g.OnBatch(func(evs []map[string]any) linktest.Reply {
				if len(ofType(evs, "dev.qory.runtime.tool_failed")) > 0 {
					_ = os.WriteFile(seen, nil, 0o644)
				}
				return linktest.Reply{Status: 200}
			})
			res, err := run(context.Background(), sp)
			if err != nil {
				t.Fatal(err)
			}
			failed := ofType(events(t, res), "dev.qory.runtime.tool_failed")
			if res.ExitCode != 0 || len(failed) != 1 || data(failed[0])["error"] != "Exit code 3\noops" {
				t.Errorf("exit %d, failures %v; want exit 0 and one failure", res.ExitCode, failed)
			}
		})
	}
}
