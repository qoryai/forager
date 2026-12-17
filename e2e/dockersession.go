package e2e

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// dockerSessionScript is the program of a session without SessionSpec.Docker in a run
// whose image has Docker: it prints whether the daemon's socket is there, a line
// "dockerd" for each dockerd process it sees, the capability and NoNewPrivs lines of
// its status, and the result of a write into the workspace.
var dockerSessionScript = `
if [ -e ` + wall.NestSocket + ` ]; then echo socket; else echo no-socket; fi
for c in /proc/[0-9]*/comm; do read -r n < "$c" 2>/dev/null && [ "$n" = dockerd ] && echo dockerd; done
` + capsScript + `
if msg=$( (echo agent > ` + agentFile + `) 2>&1 ); then echo write-ok; else echo "write-failed: $msg"; fi
`

// dockerPerSession checks, with nested Docker, that the daemon is per session: the
// run's first session, with SessionSpec.Docker, reaches a Docker daemon; the next
// session, without Docker and with the workspace read-only, has no daemon, no daemon
// socket, no capability and none to gain, cannot write the workspace, and its
// dev.qory.session.started has no docker.
func dockerPerSession(t *testing.T, o Options, h hosts, outside string) {
	t.Run("only a session with Docker gets a daemon", func(t *testing.T) {
		if !o.Docker {
			t.Skip("the run of the suite with nested Docker checks this")
		}
		var out, errs bytes.Buffer
		var res *session.Result
		var joinErr error
		afterSession := func(run *session.Run, workspace string) {
			res, joinErr = run.Join(t.Context(), session.SessionSpec{
				Command: "sh", Args: []string{"-c", dockerSessionScript},
				Env:               []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
				Dir:               workspace,
				WorkspaceReadOnly: true,
				Stdin:             strings.NewReader(""), Stdout: &out, Stderr: &errs,
				Exec: o.Exec,
			})
		}
		runID := event.NewRunID()
		r, err := runIn(t, o, variant{runID: runID, afterSession: afterSession}, false, h, outside)
		if err != nil {
			t.Fatalf("the run did not start: %v", err)
		}
		if n := r.probe.Nested; n == nil || n.Ping != 200 {
			t.Errorf("the session with Docker reached no daemon: %+v", n)
		}
		if joinErr != nil || res == nil || res.ExitCode != 0 {
			t.Fatalf("the session without Docker: %v, %+v\nstdout:\n%s\nstderr:\n%s", joinErr, res, out.String(), errs.String())
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if !strings.Contains(out.String(), "no-socket\n") || strings.Contains(out.String(), "dockerd\n") {
			t.Errorf("the session without Docker has a daemon or its socket:\n%s", out.String())
		}
		noCapabilities(t, "the session without Docker", out.String())
		if last := lines[len(lines)-1]; !strings.HasPrefix(last, "write-failed: ") || !strings.Contains(strings.ToLower(last), "read-only file system") {
			t.Errorf("the write into the read-only workspace: %q; want a failure with %q", last, "Read-only file system")
		}
		var docker []any
		for _, e := range r.events {
			if e["type"] == event.SessionStarted {
				docker = append(docker, e["data"].(map[string]any)["docker"])
			}
		}
		if len(docker) != 2 || docker[0] != true || docker[1] != nil {
			t.Errorf("the sessions' docker in dev.qory.session.started: %v; want true, then none", docker)
		}
		if o.Leftovers != nil {
			if left, err := o.Leftovers(runID); err != nil || len(left) != 0 {
				t.Errorf("the run left %v (%v)", left, err)
			}
		}
	})
}

// capsScript prints the capability and NoNewPrivs lines of the status of the shell that
// runs it.
const capsScript = `grep -E '^(Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):' /proc/self/status`

// noCapabilities checks out, which holds the lines of [capsScript]: five capability lines,
// each of them empty, the bounding set included, and NoNewPrivs 1. who names the process
// in the errors.
func noCapabilities(t *testing.T, who, out string) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	caps := 0
	for _, l := range lines {
		if name, value, ok := strings.Cut(l, ":"); ok && strings.HasPrefix(name, "Cap") {
			caps++
			if strings.Trim(strings.TrimSpace(value), "0") != "" {
				t.Errorf("%s has %s", who, l)
			}
		}
	}
	if caps != 5 || !slices.ContainsFunc(lines, func(l string) bool { return slices.Equal(strings.Fields(l), []string{"NoNewPrivs:", "1"}) }) {
		t.Errorf("%s printed %d capability lines, want 5, and NoNewPrivs 1:\n%s", who, caps, out)
	}
}
