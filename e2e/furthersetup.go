package e2e

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// serviceLineVar, when set, is what the service of modeService answers in place of
// setupServiceLine.
const serviceLineVar = "PROBE_SERVICE_LINE"

// furtherLine is what the further setup's service answers.
const furtherLine = "the further setup"

// furtherSetup checks a further setup, (*session.Run).Setup with a Name, after a
// session: on a fresh folder it starts a service with another answer; a session
// with no runtime that names it reaches that service by the names qory-setup and its
// name, does not reach the first setup's address, does not see the first workspace,
// and reads the session's environment file;
// a request of each setup container to the run API gets 403, as no session sent it;
// RemoveFurtherSetup removes its container, relay and network; and a later join reaches the
// first setup again.
func furtherSetup(t *testing.T, o Options, h hosts, outside string) {
	const name = "a further setup after a session serves the join that names it"
	if !o.Setup {
		t.Run(name, func(t *testing.T) { t.Skip("the adapter starts no setup container") })
		return
	}
	t.Run(name, func(t *testing.T) {
		var setupErr error
		service := func(env string) session.SetupCommand {
			return session.SetupCommand{Name: "start the service", Args: []string{"sh", "-c", env + o.Probe + " " + modeService + " >/tmp/service.log 2>&1 &"}}
		}
		// Each setup container writes its address and the run API's answer to it into its
		// folder.
		note := session.SetupCommand{Name: "note", Args: []string{"sh", "-c", "hostname -i > setup-addr; wget -O /dev/null \"$QORY_RUN_API\" 2> run-api.txt; true"}}
		bare := func(run *session.Run, dir, setup, script string) string {
			var out, errs strings.Builder
			res, err := run.Join(t.Context(), session.SessionSpec{
				Command: "sh", Args: []string{"-c", script},
				Env: []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
				Dir: dir, SetupName: setup,
				Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errs,
				Forwarder: o.Forwarder, Exec: o.Exec,
			})
			if err != nil || res.ExitCode != 0 {
				t.Errorf("the join that names %q: %v, %+v\nstdout:\n%s\nstderr:\n%s", setup, err, res, out.String(), errs.String())
			}
			return out.String()
		}
		get := func(host string) string {
			return "{ wget -Y off -T 5 -q -O- http://" + net.JoinHostPort(host, setupServicePort) + "/ || printf unreached; }; echo"
		}
		read := func(dir, file string) string {
			b, err := os.ReadFile(filepath.Join(dir, file))
			if err != nil {
				t.Error(err)
			}
			return strings.TrimSpace(string(b))
		}
		// addr is the first address a setup container wrote into its folder dir, empty
		// for none.
		addr := func(dir string) string {
			fields := strings.Fields(read(dir, "setup-addr"))
			if len(fields) == 0 {
				t.Errorf("the setup container of %s wrote no address", dir)
				return ""
			}
			a, err := netip.ParseAddr(fields[0])
			if err != nil {
				t.Errorf("the setup container of %s wrote %q: %v", dir, fields[0], err)
				return ""
			}
			return a.String()
		}
		runID := event.NewRunID()
		afterSession := func(run *session.Run, workspace string) {
			ctx := context.Background()
			var before []string
			if o.Leftovers != nil {
				var err error
				if before, err = o.Leftovers(runID); err != nil {
					t.Error(err)
				}
			}
			fresh := t.TempDir()
			if err := run.Setup(ctx, session.SetupSpec{Name: "verify-3", Dir: fresh, Commands: []session.SetupCommand{service(serviceLineVar + "='" + furtherLine + "' "), note}}); err != nil {
				t.Errorf("the further setup: %v", err)
				return
			}
			first, further := addr(workspace), addr(fresh)
			if first == "" || further == "" {
				return
			}
			got := bare(run, fresh, "verify-3", get("qory-setup")+"; "+get("verify-3")+"; "+get(further)+"; "+get(first)+"; test -e "+workspace+" && echo seen || echo unseen; test -r "+wall.SessionEnvPath+" && echo env || echo no env")
			want := furtherLine + "\n" + furtherLine + "\n" + furtherLine + "\nunreached\nunseen\nenv\n"
			if got != want {
				t.Errorf("the join that names verify-3 got:\n%s\nwant:\n%s", got, want)
			}
			if got, want := bare(run, workspace, "", get(first)+"; "+get(further)), setupServiceLine+"\nunreached\n"; got != want {
				t.Errorf("a join that names no setup got:\n%s\nwant:\n%s", got, want)
			}
			for _, dir := range []string{workspace, fresh} {
				if got := read(dir, "run-api.txt"); !strings.Contains(got, "403") {
					t.Errorf("the run API's answer to the setup container of %s: %q, want 403", dir, got)
				}
			}
			if err := run.RemoveFurtherSetup(ctx, "verify-3"); err != nil {
				t.Errorf("RemoveFurtherSetup: %v", err)
			}
			if o.Leftovers != nil {
				after, err := o.Leftovers(runID)
				if err != nil || !slices.Equal(slices.Sorted(slices.Values(after)), slices.Sorted(slices.Values(before))) {
					t.Errorf("before the further setup the run had %q, and after its removal %q (%v)", before, after, err)
				}
			}
			if got := bare(run, workspace, "", get("qory-setup")); got != setupServiceLine+"\n" {
				t.Errorf("a join after the removal got %q from qory-setup, want %q", got, setupServiceLine)
			}
		}
		_, err := runIn(t, o, variant{runID: runID, server: startRunAPIControl(t), setup: []session.SetupCommand{service(""), note},
			onSetup: func(err error) { setupErr = err }, afterSession: afterSession}, false, h, outside)
		if err != nil || setupErr != nil {
			t.Fatalf("the setup: %v; the run: %v", setupErr, err)
		}
	})
}
