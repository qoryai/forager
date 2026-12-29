package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// runAfter checks (*session.Run).RunAfter between a step container and a join: the
// step's request inside the suite's credential's paths gets no credential and After's
// gets it, the host proxy opened before it is closed and one opens after it, its lines
// have a step and no session, and the join after it runs. It needs Options.Hooks, as
// [afterStep] does.
func runAfter(t *testing.T, o Options, h hosts, outside string) {
	t.Run("RunAfter runs After's container between a step and a join", func(t *testing.T) {
		if !o.Hooks || !o.Setup {
			t.Skip("the adapter starts no step container, or does not bind the hook socket into the enclosure on this machine, so the after step's records do not reach the run")
		}
		ctx := context.Background()
		runID := event.NewRunID()
		var out bytes.Buffer
		var res *session.AfterResult
		var err error
		probe := func(run *session.Run, workspace string) {
			if _, err = run.RunStep(ctx, session.StepSpec{
				Name: "step probe", Command: []string{stepProbeDir + "/bin/claude", modeStep, link.RunAPIURL(runID)}, Dir: workspace, Timeout: time.Minute,
				Mounts: []wall.Mount{{Path: o.Install, ReadOnly: true, Target: stepProbeDir}},
			}); err != nil {
				return
			}
			var proxy session.HostProxy
			if proxy, err = run.HostProxy(); err != nil {
				return
			}
			res, err = run.RunAfter(ctx, session.AfterSpec{
				Command: []string{wall.HelperPath, modeStep, link.RunAPIURL(runID)}, Dir: workspace, Timeout: time.Minute,
				Mounts: []wall.Mount{{Path: workspace}}, Exec: o.Exec, Stdout: &out, Stderr: io.Discard,
			})
			if err != nil {
				return
			}
			i := slices.IndexFunc(proxy.Env, func(kv string) bool { return strings.HasPrefix(kv, "HTTP_PROXY=") })
			u, parseErr := url.Parse(strings.TrimPrefix(proxy.Env[i], "HTTP_PROXY="))
			if err = parseErr; err != nil {
				return
			}
			if c, dialErr := net.Dial("tcp", u.Host); dialErr == nil {
				c.Close()
				t.Error("the host proxy opened before RunAfter still takes a connection")
			}
			proxy, err = run.HostProxy()
			if err == nil {
				proxy.Close()
			}
		}
		r, joinErr := runIn(t, o, variant{runID: runID, server: startRunAPIControl(t), beforeJoin: probe}, false, h, outside)
		if err != nil || joinErr != nil {
			t.Fatalf("RunAfter: %v; the join: %v", err, joinErr)
		}
		if res.State != event.StateSucceeded || res.ExitCode != 0 {
			t.Fatalf("the result %+v; want succeeded, 0", res)
		}
		var p stepReport
		_, report, _ := strings.Cut(out.String(), probePrefix)
		if err := json.Unmarshal([]byte(strings.TrimSpace(report)), &p); err != nil {
			t.Fatalf("After's report %q: %v", out.String(), err)
		}
		if p.Credential == 0 || strings.Contains(p.PushBody, `"unprivileged"`) {
			t.Errorf("After's report %+v; want an answer from the credential's host and no unprivileged", p)
		}
		var credential []string
		lines := 0
		for _, e := range r.events {
			d, _ := e["data"].(map[string]any)
			switch {
			case e["type"] == event.RunEgress && d["path"] == credentialPath:
				credential = append(credential, fmt.Sprint(d["credential"]))
			case e["type"] == event.RunLog && d["step"] == float64(res.Step):
				lines++
				if d["session"] != nil {
					t.Errorf("a line of the after step has the session %v", d["session"])
				}
			}
		}
		if lines == 0 {
			t.Error("the after step has no line in the record")
		}
		if fmt.Sprint(credential) != "[<nil> suite suite]" {
			t.Errorf("the requests inside the credential's paths have the credentials %v; want none for the step's, then After's and the session's", credential)
		}
	})
}
