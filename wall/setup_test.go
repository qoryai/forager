package wall

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// setupLaunch is what the session starts the setup container with: the working folder,
// the run's placeholders and the caller's variables, the run's CA and its forwarder.
func setupLaunch() Launch {
	return Launch{
		Dir: "/work", Env: []string{"APP_ENV=test"}, CA: []byte("not-a-real-ca"),
		Proxy: "127.0.0.1:50123", ProxyToken: "not-a-real-token", Mounts: []Mount{{Path: "/work"}},
	}
}

// TestDockerSetupCommandLines pins every command of a run with setup outside, from
// Prepare to Close: the relay as the run opens, the setup container, detached on the
// internal network alone with the alias qory-setup, the agent's flags, the working
// folder, the helper and the bundle, and the helper with HoldArgs as its command; each
// setup command through docker exec; the agent's container, removed by Unwrap; and the
// rest at Close. The setup container's environment file has the relay's proxy
// variables, the bundle's variables and the launch's, and no proxy token.
func TestDockerSetupCommandLines(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, execOut: "installed\n", execErr: "warning\n"}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, HoldArgs: []string{"run", "hold"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	ctx := context.Background()
	l := setupLaunch()
	l.Proxy = "172.30.0.1:50123"
	if err := e.StartRelay(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err := e.StartSetup(ctx, l); err != nil {
		t.Fatal(err)
	}
	temp := e.temp
	env, err := os.ReadFile(e.setups[""].env)
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(e.setups[""].env); info.Mode().Perm() != 0o600 {
		t.Errorf("the setup container's environment file's mode is %v", info.Mode().Perm())
	}
	var stdout, stderr bytes.Buffer
	code, err := e.ExecSetup(ctx, "", []string{"make", "deps"}, &stdout, &stderr)
	if err != nil || code != 0 || stdout.String() != "installed\n" || stderr.String() != "warning\n" {
		t.Errorf("the command: %d, %v, stdout %q, stderr %q", code, err, stdout.String(), stderr.String())
	}
	agent := launch()
	agent.Proxy = l.Proxy
	agent.CA = l.CA
	if _, err := e.Wrap(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if err := e.Unwrap(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	lines := strings.ReplaceAll(strings.Join(rec.lines, "\n"), temp, "PRIVATEDIR")
	if strings.Count(lines, "rm --force --volumes qory-"+runID+"-agent\n") != 1 {
		t.Errorf("the agent's container was removed other than once:\n%s", lines)
	}
	if strings.Contains(lines+string(env), "not-a-real-token") {
		t.Error("the proxy's token is on a command line or in the setup container's environment file")
	}
	golden(t, "setup", lines+"\n\nsetup environment:\n"+string(env))
}

// TestDockerRemoveSetup pins the removal of the setup container: the one command is
// docker rm --force --volumes with the container's name, Close does not run it again
// and works, and a docker rm that fails with "no such container" is not an error. Any
// other failure returns docker's error, keeps the container's entry in e.made, and Close
// runs the command again: a missing engine socket and a container runtime that fails
// leave the container up, though their text has "no such" or "not found". Each error
// matches ErrContainerKept.
func TestDockerRemoveSetup(t *testing.T) {
	ctx := context.Background()
	rm := "docker rm --force --volumes qory-" + runID + "-setup"
	const noSuch = "Error response from daemon: No such container: qory-x-setup"
	const socket = "failed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct and if the daemon is running: dial unix /var/run/docker.sock: connect: no such file or directory"
	const runtime = "Error response from daemon: Could not kill running container, cannot remove: OCI runtime kill failed: runtime \"runsc\": executable file not found in $PATH"
	for _, c := range []struct {
		name, failOut, wantErr string
		fail                   string
		atClose                int
	}{
		{name: "removed", atClose: 0},
		{name: "gone already", fail: rm, failOut: noSuch, atClose: 0},
		{name: "fails", fail: rm, atClose: 1,
			wantErr: "wall docker: docker rm --force: exit status 1: Error response from daemon: told to fail"},
		{name: "no engine socket", fail: rm, failOut: socket, atClose: 1,
			wantErr: "wall docker: docker rm --force: exit status 1: " + socket},
		{name: "a runtime that fails", fail: rm, failOut: runtime, atClose: 1,
			wantErr: "wall docker: docker rm --force: exit status 1: " + runtime},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, HoldArgs: []string{"run", "hold"}, sys: rec}
			enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "example.com/agent:1"})
			if err != nil {
				t.Fatal(err)
			}
			e := enc.(*dockerEnclosure)
			l := setupLaunch()
			l.Proxy = "172.30.0.1:50123"
			if err := e.StartSetup(ctx, l); err != nil {
				t.Fatal(err)
			}
			before := len(rec.lines)
			rec.fail, rec.failOut = c.fail, c.failOut
			err = e.RemoveSetup(ctx, "")
			if (err == nil) != (c.wantErr == "") || (err != nil && err.Error() != c.wantErr) {
				t.Errorf("RemoveSetup: %v, want %q", err, c.wantErr)
			}
			if err != nil && !errors.Is(err, ErrContainerKept) {
				t.Errorf("RemoveSetup's error %v does not match ErrContainerKept", err)
			}
			if got := rec.lines[before:]; len(got) != 1 || got[0] != rm {
				t.Errorf("the commands %q, want %q alone", got, rm)
			}
			entry := []string{"rm", "--force", "--volumes", "qory-" + runID + "-setup"}
			if got := slices.ContainsFunc(e.made, func(m []string) bool { return slices.Equal(m, entry) }); got != (c.atClose == 1) {
				t.Errorf("the entry in e.made: %v, want %v", got, c.atClose == 1)
			}
			rec.fail, rec.failOut = "", ""
			before = len(rec.lines)
			if err := e.Close(ctx); err != nil {
				t.Errorf("Close: %v", err)
			}
			if got := strings.Count(strings.Join(rec.lines[before:], "\n")+"\n", rm+"\n"); got != c.atClose {
				t.Errorf("Close ran %q %d times, want %d:\n%s", rm, got, c.atClose, strings.Join(rec.lines[before:], "\n"))
			}
		})
	}
}

// TestDockerRemoveSetupAfterUnwrap pins the removal after a session: the setup container
// runs through the session, RemoveSetup after Unwrap runs its one docker rm and leaves
// the relay and the networks, a later Wrap starts the agent's container, and Close
// removes the rest without the setup container.
func TestDockerRemoveSetupAfterUnwrap(t *testing.T) {
	ctx := context.Background()
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, HoldArgs: []string{"run", "hold"}, sys: rec}
	enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	l := setupLaunch()
	l.Proxy = "172.30.0.1:50123"
	if err := e.StartSetup(ctx, l); err != nil {
		t.Fatal(err)
	}
	agent := l
	agent.Command = "agent"
	if _, err := e.Wrap(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if err := e.Unwrap(ctx); err != nil {
		t.Fatal(err)
	}
	made := slices.Clone(e.made)
	before := len(rec.lines)
	if err := e.RemoveSetup(ctx, ""); err != nil {
		t.Fatal(err)
	}
	rm := "docker rm --force --volumes qory-" + runID + "-setup"
	if got := rec.lines[before:]; len(got) != 1 || got[0] != rm {
		t.Errorf("the commands %q, want %q alone", got, rm)
	}
	entry := []string{"rm", "--force", "--volumes", "qory-" + runID + "-setup"}
	want := slices.DeleteFunc(made, func(m []string) bool { return slices.Equal(m, entry) })
	if !slices.EqualFunc(e.made, want, slices.Equal[[]string]) {
		t.Errorf("e.made %q, want %q", e.made, want)
	}
	if _, err := e.Wrap(ctx, agent); err != nil {
		t.Errorf("a later Wrap: %v", err)
	}
	if err := e.Unwrap(ctx); err != nil {
		t.Fatal(err)
	}
	before = len(rec.lines)
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(rec.lines[before:], "\n"); strings.Contains(got, "-setup") {
		t.Errorf("Close touched the setup container:\n%s", got)
	}
}

// TestDockerUnwrapKeepsItsCheck pins Unwrap's reading of a docker rm that fails: only "no
// such container", which docker run --rm leaves for a container that exits, counts as
// gone, in any case. Any other failure is an error and keeps the container's entry in
// e.made, and Close, with the failure still there, returns an error too: a missing engine
// socket and a missing docker command leave the container's state unknown, though their
// text has "no such" or "not found". Each error of Unwrap matches ErrContainerKept.
func TestDockerUnwrapKeepsItsCheck(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		failOut string
		wantErr bool
	}{
		{"Error response from daemon: No such container: qory-x-agent", false},
		{"Error: no container with name or ID \"qory-x-agent\" found: no such container", false},
		{"dial unix /var/run/docker.sock: connect: no such file or directory", true},
		{"failed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct and if the daemon is running: dial unix /var/run/docker.sock: connect: no such file or directory", true},
		{"executable file not found in $PATH", true},
		{"Error response from daemon: told to fail", true},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
		enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "i"})
		if err != nil {
			t.Fatal(err)
		}
		e := enc.(*dockerEnclosure)
		rec.fail, rec.failOut = "-agent", c.failOut
		entry := []string{"rm", "--force", "--volumes", e.agent()}
		e.made = append(e.made, entry)
		err = e.Unwrap(ctx)
		if (err != nil) != c.wantErr {
			t.Errorf("%q: %v, want an error: %v", c.failOut, err, c.wantErr)
		}
		if err != nil && !errors.Is(err, ErrContainerKept) {
			t.Errorf("%q: Unwrap's error %v does not match ErrContainerKept", c.failOut, err)
		}
		if kept := slices.ContainsFunc(e.made, func(m []string) bool { return slices.Equal(m, entry) }); kept != c.wantErr {
			t.Errorf("%q: the container's entry in e.made: %v, want %v", c.failOut, kept, c.wantErr)
		}
		if err := e.Close(ctx); (err != nil) != c.wantErr {
			t.Errorf("%q: Close with the failure still there: %v, want an error: %v", c.failOut, err, c.wantErr)
		}
		rec.fail, rec.failOut = "", ""
	}
}

// TestDockerWaitsForARemovalInProgress pins a docker rm that fails because the engine
// removes the container already, as it does for an exited container of docker run --rm
// at the moment of the rm: Unwrap runs docker rm --force again until it succeeds or its
// output shows no such container, and then counts the container as removed; another
// "already in progress" waits for the next run. A removal that has not ended when the
// context ends, and a docker rm that fails otherwise, are an error that matches
// ErrContainerKept and contains the rm's output, and the entry stays, so Close, through
// the same wait, removes it.
func TestDockerWaitsForARemovalInProgress(t *testing.T) {
	const inProgress = "Error response from daemon: removal of container qory-x-agent is already in progress"
	const noSuch = "Error response from daemon: No such container: qory-x-agent"
	const socket = "dial unix /var/run/docker.sock: connect: no such file or directory"
	for _, c := range []struct {
		name string
		rms  []string
		// wantErr is a part of Unwrap's error text, empty for no error.
		wantErr string
	}{
		{name: "gone at the second rm", rms: []string{inProgress, noSuch}},
		{name: "gone at the fourth rm", rms: []string{inProgress, inProgress, inProgress, noSuch}},
		{name: "removed by the second rm", rms: []string{inProgress, ""}},
		{name: "still in progress when the wait ends", rms: []string{inProgress}, wantErr: "; the container's removal had not ended when the wait ended"},
		{name: "a second rm that fails otherwise", rms: []string{inProgress, socket}, wantErr: "; the next docker rm failed: wall docker: docker rm --force: exit status 1: " + socket},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
			d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
			enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "i"})
			if err != nil {
				t.Fatal(err)
			}
			e := enc.(*dockerEnclosure)
			entry := []string{"rm", "--force", "--volumes", e.agent()}
			e.made = append(e.made, entry)
			rec.rms = c.rms
			before := len(rec.lines)
			ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
			defer cancel()
			err = e.Unwrap(ctx)
			if (err != nil) != (c.wantErr != "") || (err != nil && (!strings.HasPrefix(err.Error(), "wall docker: remove container "+e.agent()+" with docker rm --force: ") || !strings.Contains(err.Error(), inProgress) || !strings.Contains(err.Error(), c.wantErr))) {
				t.Errorf("Unwrap: %v, want an error with %q", err, c.wantErr)
			}
			if err != nil && !errors.Is(err, ErrContainerKept) {
				t.Errorf("Unwrap's error %v does not match ErrContainerKept", err)
			}
			rm := "docker rm --force --volumes " + e.agent()
			ran := 0
			for _, l := range rec.lines[before:] {
				if l != rm {
					t.Errorf("a command other than %q: %q", rm, l)
				}
				ran++
			}
			if c.wantErr == "" && ran != len(c.rms) {
				t.Errorf("%d runs of docker rm, want %d", ran, len(c.rms))
			}
			if kept := slices.ContainsFunc(e.made, func(m []string) bool { return slices.Equal(m, entry) }); kept != (c.wantErr != "") {
				t.Errorf("the container's entry in e.made: %v, want %v", kept, c.wantErr != "")
			}
			rec.rms = []string{inProgress, noSuch}
			if err := e.Close(context.Background()); err != nil {
				t.Errorf("Close once the removal ended: %v", err)
			}
		})
	}
}

// TestDockerCloseReadsEachKindOfRemoval pins what Close counts as gone: for a container,
// only "no such container", so a missing engine socket is an error while the container
// may still run; for a network, also "not found" and a missing engine socket's text. The
// error of a failed container's removal matches ErrContainerKept, and so does a
// network's whose output shows a container still attached, "active endpoints" or "in
// use" in any case; any other network's matches ErrNoContainerKept alone. Each error's
// text is docker's failure.
func TestDockerCloseReadsEachKindOfRemoval(t *testing.T) {
	ctx := context.Background()
	const socket = "dial unix /var/run/docker.sock: connect: no such file or directory"
	const endpoints = "Error response from daemon: error while removing network: network qory-x-inside has active endpoints"
	const inUse = "Error: network qory-x-inside is IN USE by container 0123abcd"
	const podmanInUse = "Error: \"qory-x-inside\" has associated containers with it. Use -f to forcibly delete containers and pods: network is being used"
	const told = "Error response from daemon: told to fail"
	const containerRm = "wall docker: docker rm --force: exit status 1: "
	const networkRm = "wall docker: docker network rm: exit status 1: "
	for _, c := range []struct {
		name, fail, failOut string
		// wantErr is Close's error text, empty for none.
		wantErr string
		// kept has one entry per failure of Close, in order: true for one that matches
		// ErrContainerKept alone, false for one that matches ErrNoContainerKept alone.
		kept []bool
	}{
		{name: "nothing fails"},
		{name: "a container, no engine socket", fail: "docker rm", failOut: socket, wantErr: containerRm + socket, kept: []bool{true}},
		{name: "a container that is gone", fail: "docker rm", failOut: "Error response from daemon: No such container: qory-x-agent"},
		{name: "a container that is gone, in Podman's form", fail: "docker rm", failOut: "Error: no container with name or ID \"qory-x-agent\" found: no such container"},
		{name: "a container, another failure", fail: "docker rm", wantErr: containerRm + told, kept: []bool{true}},
		{name: "a network that is gone", fail: "docker network rm", failOut: "Error response from daemon: network qory-x-inside not found"},
		{name: "a network, no engine socket", fail: "docker network rm", failOut: socket},
		{name: "a network, another failure", fail: "docker network rm", wantErr: networkRm + told + "\n" + networkRm + told, kept: []bool{false, false}},
		{name: "a network with active endpoints", fail: "docker network rm", failOut: endpoints,
			wantErr: networkRm + endpoints + "\n" + networkRm + endpoints, kept: []bool{true, true}},
		{name: "a network in use", fail: "docker network rm", failOut: inUse,
			wantErr: networkRm + inUse + "\n" + networkRm + inUse, kept: []bool{true, true}},
		{name: "a network in use, in Podman's form", fail: "docker network rm", failOut: podmanInUse,
			wantErr: networkRm + podmanInUse + "\n" + networkRm + podmanInUse, kept: []bool{true, true}},
		{name: "a network and a container", fail: "docker network rm|docker rm",
			wantErr: containerRm + told + "\n" + networkRm + told + "\n" + networkRm + told, kept: []bool{true, false, false}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
			d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
			enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "i"})
			if err != nil {
				t.Fatal(err)
			}
			e := enc.(*dockerEnclosure)
			e.made = append(e.made, []string{"rm", "--force", "--volumes", e.agent()})
			rec.fail, rec.failOut = c.fail, c.failOut
			err = e.Close(ctx)
			if (err == nil) != (c.wantErr == "") || (err != nil && err.Error() != c.wantErr) {
				t.Errorf("Close: %v, want %q", err, c.wantErr)
			}
			if got, want := errors.Is(err, ErrContainerKept), slices.Contains(c.kept, true); got != want {
				t.Errorf("Close's error %v matches ErrContainerKept: %v, want %v", err, got, want)
			}
			var failures []error
			if err != nil {
				failures = err.(interface{ Unwrap() []error }).Unwrap()
			}
			if len(failures) != len(c.kept) {
				t.Fatalf("Close's failures %q, want %d", failures, len(c.kept))
			}
			for i, f := range failures {
				if errors.Is(f, ErrContainerKept) != c.kept[i] || errors.Is(f, ErrNoContainerKept) == c.kept[i] {
					t.Errorf("the failure %v matches ErrContainerKept: %v and ErrNoContainerKept: %v, want %v and %v",
						f, errors.Is(f, ErrContainerKept), errors.Is(f, ErrNoContainerKept), c.kept[i], !c.kept[i])
				}
			}
		})
	}
}

// TestDockerCloseOnAPrivateDirectoryThatStays pins Close when only the removal of the
// private directory fails: an error with os.RemoveAll's text, which matches
// ErrNoContainerKept and not ErrContainerKept, since nothing of the run runs in a
// directory.
func TestDockerCloseOnAPrivateDirectoryThatStays(t *testing.T) {
	ctx := context.Background()
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "i"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	e.made = append(e.made, []string{"rm", "--force", "--volumes", e.agent()})
	// os.RemoveAll returns an error for a path whose last name is ".", and removes
	// nothing, also for root.
	temp := t.TempDir() + "/."
	e.temp = temp
	err = e.Close(ctx)
	if want := "RemoveAll " + temp + ": invalid argument"; err == nil || err.Error() != want {
		t.Errorf("Close: %v, want %q", err, want)
	}
	if errors.Is(err, ErrContainerKept) || !errors.Is(err, ErrNoContainerKept) {
		t.Errorf("Close's error %v matches ErrContainerKept, or does not match ErrNoContainerKept", err)
	}
}

// TestContainerKeptError pins ContainerKeptError: the error has err's text, matches
// ErrContainerKept and what err matches, and not ErrNoContainerKept; a nil err stays nil.
func TestContainerKeptError(t *testing.T) {
	failure := errors.New("wall docker: docker rm --force: exit status 1")
	err := ContainerKeptError(failure)
	if err.Error() != failure.Error() {
		t.Errorf("the text %q, want %q", err, failure)
	}
	if !errors.Is(err, ErrContainerKept) || !errors.Is(err, failure) || errors.Is(err, ErrNoContainerKept) {
		t.Errorf("%v matches ErrContainerKept: %v, the failure: %v, ErrNoContainerKept: %v",
			err, errors.Is(err, ErrContainerKept), errors.Is(err, failure), errors.Is(err, ErrNoContainerKept))
	}
	if err := ContainerKeptError(nil); err != nil {
		t.Errorf("ContainerKeptError(nil) = %v", err)
	}
}

// TestDockerSetupRefuses pins what stops the setup container before anything starts: no
// HoldArgs, and a second start; and a command before the start.
func TestDockerSetupRefuses(t *testing.T) {
	ctx := context.Background()
	prepared := func(hold []string) (*dockerEnclosure, *recorder) {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, HoldArgs: hold, sys: rec}
		enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "i"})
		if err != nil {
			t.Fatal(err)
		}
		return enc.(*dockerEnclosure), rec
	}
	e, rec := prepared(nil)
	before := len(rec.lines)
	err := e.StartSetup(ctx, setupLaunch())
	if want := "wall docker: setup needs the helper's arguments that keep the setup container running, HoldArgs"; err == nil || err.Error() != want {
		t.Errorf("no HoldArgs: %v", err)
	}
	if len(rec.lines) != before {
		t.Errorf("commands ran before the refusal: %v", rec.lines[before:])
	}
	e.Close(ctx)

	e, rec = prepared([]string{"run", "hold"})
	if _, err := e.ExecSetup(ctx, "", []string{"true"}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || err.Error() != "wall docker: start the setup container before its commands" {
		t.Errorf("a command before the start: %v", err)
	}
	if err := e.StartSetup(ctx, setupLaunch()); err != nil {
		t.Fatal(err)
	}
	before = len(rec.lines)
	if err := e.StartSetup(ctx, setupLaunch()); err == nil || err.Error() != "wall docker: the setup container of the run started already" {
		t.Errorf("a second start: %v", err)
	}
	if len(rec.lines) != before {
		t.Errorf("commands ran before the refusal: %v", rec.lines[before:])
	}
	e.Close(ctx)
}

// TestASetupCommandsExitStatusIsItsOwn pins the exit status of a setup command: one
// other than 0 is returned while the setup container runs, and is an error with the
// container's output once the container stopped; a docker exec that does not run is an
// error.
func TestASetupCommandsExitStatusIsItsOwn(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		rec     *recorder
		code    int
		wantErr string
	}{
		{"running", &recorder{execCode: 3}, 3, ""},
		{"stopped", &recorder{execCode: 137, setupStopped: true}, -1, "wall docker: the setup container stopped: hold: told to stop"},
		{"no exec", &recorder{fail: " exec --user "}, -1, "wall docker: docker exec: exec: told to fail"},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.rec.t, c.rec.gateway, c.rec.uid = t, "172.30.0.1", 1000
			d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, HoldArgs: []string{"run", "hold"}, sys: c.rec}
			enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "i"})
			if err != nil {
				t.Fatal(err)
			}
			defer enc.Close(ctx)
			e := enc.(*dockerEnclosure)
			if err := e.StartSetup(ctx, setupLaunch()); err != nil {
				t.Fatal(err)
			}
			code, err := e.ExecSetup(ctx, "", []string{"false"}, &bytes.Buffer{}, &bytes.Buffer{})
			if code != c.code || (err == nil) != (c.wantErr == "") || (err != nil && err.Error() != c.wantErr) {
				t.Errorf("code %d, err %v; want %d, %q", code, err, c.code, c.wantErr)
			}
		})
	}
}

// TestTheSetupContainerGetsTheLaunchsLimits pins that the launch's limits reach the setup
// container's docker run with the flags the agent's container gets, and that the zero
// Limits adds no limit flag.
func TestTheSetupContainerGetsTheLaunchsLimits(t *testing.T) {
	flags := []string{"--cpus", "--memory", "--shm-size", "--pids-limit"}
	for _, c := range []struct {
		name   string
		limits Limits
		want   string
	}{
		{"set", Limits{CPUs: "1.5", Memory: "8g", PIDs: 4096, ShmSize: "2g"}, "--cpus 1.5 --memory 8g --shm-size 2g --pids-limit 4096"},
		{"zero", Limits{}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, HoldArgs: []string{"run", "hold"}, sys: rec}
			enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
			if err != nil {
				t.Fatal(err)
			}
			e := enc.(*dockerEnclosure)
			defer e.Close(context.Background())
			l := setupLaunch()
			l.Proxy = "172.30.0.1:50123"
			l.Limits = c.limits
			if err := e.StartSetup(context.Background(), l); err != nil {
				t.Fatal(err)
			}
			var run string
			for _, line := range rec.lines {
				if strings.Contains(line, " run --detach --name qory-"+runID+"-setup ") {
					run = line
				}
			}
			if run == "" {
				t.Fatalf("no docker run of the setup container:\n%s", strings.Join(rec.lines, "\n"))
			}
			if c.want != "" && !strings.Contains(run, c.want) {
				t.Errorf("the setup container's docker run has no %s: %s", c.want, run)
			}
			if c.want == "" {
				for _, f := range flags {
					if strings.Contains(run, " "+f+" ") {
						t.Errorf("the zero Limits added %s: %s", f, run)
					}
				}
			}
		})
	}
}

// TestDockerAfterCommandLines pins After's container, from the agent's removal to Close:
// docker run --rm on the internal network alone, under the run's container runtime,
// started through the helper's nest with --no-daemon, which drops every capability and
// starts the helper's command as the wall's user, with the workspace's mount and the new
// socket's directory alone, the helper and the bundle, no hook socket of the agent's and
// no nested Docker volume; its environment file has the
// relay's proxy variables with no password, the socket's path and the bundle's variables
// and none of the launch's. UnwrapAfter removes it by name, and Close does not run that
// again.
func TestDockerAfterCommandLines(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1", Runtime: "sysbox-runc", Docker: true})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	ctx := context.Background()
	agent := launch()
	agent.Proxy = "172.30.0.1:50123"
	agent.CA = []byte("not-a-real-ca")
	if _, err := e.Wrap(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if err := e.Unwrap(ctx); err != nil {
		t.Fatal(err)
	}
	after := Launch{
		Command: "/opt/qory/qory-linux", Args: []string{"exec", "--after-only", "--after-timeout", "1000", "--after-word", "git"},
		Env: []string{"CA_VAR=/qory/ca.pem"}, Dir: "/work", CA: agent.CA, Proxy: agent.Proxy, ProxyToken: "not-a-real-token",
		Socket: "/tmp/qory-run-2/sock", Mounts: []Mount{{Path: "/work"}},
	}
	got, err := e.WrapAfter(ctx, after)
	if err != nil {
		t.Fatal(err)
	}
	temp := e.temp
	env, err := os.ReadFile(filepath.Join(temp, "after-env"))
	if err != nil {
		t.Fatal(err)
	}
	if got.Command != "docker" || got.Dir != "/work" || !slices.Contains(got.Args, "--rm") || slices.Contains(got.Args, "--interactive") {
		t.Errorf("the launch %+v", got)
	}
	run := words(got.Args)
	for _, want := range []string{"--network qory-" + runID + "-in", "--runtime sysbox-runc", "--user 0:0 --cap-drop ALL --security-opt no-new-privileges", "--entrypoint /qory/qory example.com/agent:1 run nest --no-daemon --user 1000:1000 -- /opt/qory/qory-linux exec --after-only"} {
		if !strings.Contains(run, want) {
			t.Errorf("the docker run %q has no %q", run, want)
		}
	}
	for _, not := range []string{"/qory/hooks/sock", "--volume", "type=volume", "/tmp/qory-run-1", "/home/dev"} {
		if strings.Contains(run, not) {
			t.Errorf("the docker run %q has %q", run, not)
		}
	}
	if !strings.Contains(string(env), "QORY_RUN_SOCKET=/qory/hooks/sock\n") || strings.Contains(string(env), "ANTHROPIC") || strings.Contains(string(env)+run, "not-a-real-token") {
		t.Errorf("the environment file %q", env)
	}
	if err := e.UnwrapAfter(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	lines := strings.ReplaceAll(strings.Join(rec.lines, "\n"), temp, "PRIVATEDIR")
	if n := strings.Count(lines, "rm --force --volumes qory-"+runID+"-after\n"); n != 1 {
		t.Errorf("After's container was removed %d times, want once:\n%s", n, lines)
	}
	golden(t, "after", "docker "+strings.ReplaceAll(run, temp, "PRIVATEDIR")+"\n\n"+lines+"\n\nafter environment:\n"+string(env))
}

// TestDockerSetupAndAfterSysctlFollowTheAgents pins that the setup container and After's
// set the IPv6 sysctl exactly when the agent's container does: not with nested Docker,
// whose runtime sets the container's sysctls.
func TestDockerSetupAndAfterSysctlFollowTheAgents(t *testing.T) {
	const sysctl = "--sysctl net.ipv6.conf.default.disable_ipv6=1"
	for _, nested := range []bool{false, true} {
		t.Run(fmt.Sprintf("nested Docker %v", nested), func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, HoldArgs: []string{"run", "hold"}, sys: rec}
			enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1", Runtime: "sysbox-runc", Docker: nested})
			if err != nil {
				t.Fatal(err)
			}
			e := enc.(*dockerEnclosure)
			agent := launch()
			agent.Proxy = "172.30.0.1:50123"
			l := setupLaunch()
			l.Proxy = agent.Proxy
			if err := e.StartSetup(context.Background(), l); err != nil {
				t.Fatal(err)
			}
			setup := slices.IndexFunc(rec.lines, func(line string) bool {
				return strings.HasPrefix(line, "docker run --detach --name qory-"+runID+"-setup ")
			})
			if setup < 0 {
				t.Fatalf("no setup container was started:\n%s", strings.Join(rec.lines, "\n"))
			}
			setupSets := strings.Contains(rec.lines[setup], sysctl)
			wrapped, err := e.Wrap(context.Background(), agent)
			if err != nil {
				t.Fatal(err)
			}
			after, err := e.WrapAfter(context.Background(), Launch{
				Command: "/opt/qory/qory-linux", Args: []string{"exec", "--after-only"}, Dir: "/work",
				Proxy: agent.Proxy, Socket: "/tmp/qory-run-2/sock", Mounts: []Mount{{Path: "/work"}},
			})
			if err != nil {
				t.Fatal(err)
			}
			agentSets, afterSets := strings.Contains(words(wrapped.Args), sysctl), strings.Contains(words(after.Args), sysctl)
			if agentSets == nested || setupSets != agentSets || afterSets != agentSets {
				t.Errorf("with nested Docker %v the agent's container sets the sysctl %v, the setup container %v and After's %v; want all set unless nested", nested, agentSets, setupSets, afterSets)
			}
		})
	}
}

// TestDockerAfterSharesNoNamespace pins that After's container shares no namespace with
// another container, with and without nested Docker: no flag that joins a PID, IPC, UTS,
// user or cgroup namespace, no container network, no volumes of another container and no
// privilege. Its PID namespace is new, so no process the agent left sees After's
// processes in /proc, and none can write into After's output through /proc/<pid>/fd.
func TestDockerAfterSharesNoNamespace(t *testing.T) {
	joins := []string{"--pid", "--ipc", "--uts", "--userns", "--cgroupns", "--volumes-from", "--privileged"}
	for _, nested := range []bool{false, true} {
		rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
		d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, sys: rec}
		enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1", Runtime: "sysbox-runc", Docker: nested})
		if err != nil {
			t.Fatal(err)
		}
		e := enc.(*dockerEnclosure)
		agent := launch()
		agent.Proxy = "172.30.0.1:50123"
		if _, err := e.Wrap(context.Background(), agent); err != nil {
			t.Fatal(err)
		}
		after, err := e.WrapAfter(context.Background(), Launch{
			Command: "/opt/qory/qory-linux", Args: []string{"exec", "--after-only"}, Dir: "/work",
			Proxy: agent.Proxy, Socket: "/tmp/qory-run-2/sock", Mounts: []Mount{{Path: "/work"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		for i, arg := range after.Args {
			name, value, _ := strings.Cut(arg, "=")
			if slices.Contains(joins, name) {
				t.Errorf("nested Docker %v: After's docker run has %q", nested, arg)
			}
			if name == "--network" && i+1 < len(after.Args) && value == "" {
				value = after.Args[i+1]
			}
			if name == "--network" && strings.HasPrefix(value, "container:") {
				t.Errorf("nested Docker %v: After's docker run joins the network of %q", nested, value)
			}
		}
	}
}

// TestDockerAfterBindsNoRuntimeFolder pins that After's container does not bind the
// launch's installed runtime folder, which the agent's container does at
// /qory/runtime/<runtime>: After runs the caller's command, not the runtime.
func TestDockerAfterBindsNoRuntimeFolder(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	agent := launch()
	agent.Proxy = "172.30.0.1:50123"
	agent.Runtime = RuntimeFolder{Path: "/opt/runtimes/claude/2.1.320", Name: "claude"}
	wrapped, err := e.Wrap(context.Background(), agent)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(words(wrapped.Args), "dst="+RuntimeDir+"/claude,readonly") {
		t.Fatalf("the agent's container has no runtime folder: %s", words(wrapped.Args))
	}
	after, err := e.WrapAfter(context.Background(), Launch{
		Command: "/opt/qory/qory-linux", Args: []string{"exec", "--after-only"}, Dir: "/work",
		Proxy: agent.Proxy, Socket: "/tmp/qory-run-2/sock", Mounts: []Mount{{Path: "/work"}},
		Runtime: agent.Runtime,
	})
	if err != nil {
		t.Fatal(err)
	}
	if run := words(after.Args); strings.Contains(run, RuntimeDir) || strings.Contains(run, "/opt/runtimes") {
		t.Errorf("After's container binds the runtime folder: %s", run)
	}
}

// TestDockerRestartRelayCommandLines pins RestartRelay: the relay removed with docker
// rm --force and created, connected and started again, with the new token in its
// environment file and the old one nowhere; Close removes the new relay once. A relay
// that never started is started.
func TestDockerRestartRelayCommandLines(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	ctx := context.Background()
	if err := e.StartRelay(ctx, Launch{Proxy: "172.30.0.1:50123", ProxyToken: "not-a-real-old-token"}); err != nil {
		t.Fatal(err)
	}
	if err := e.RestartRelay(ctx, Launch{Proxy: "172.30.0.1:50123", ProxyToken: "not-a-real-new-token"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rec.relayEnv, "=not-a-real-new-token\n") || strings.Contains(rec.relayEnv, "old") {
		t.Errorf("the relay's environment after the restart:\n%s", rec.relayEnv)
	}
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	lines := strings.Join(rec.lines, "\n")
	if n := strings.Count(lines, "rm --force --volumes qory-"+runID+"-relay"); n != 2 {
		t.Errorf("the relay was removed %d times, want twice:\n%s", n, lines)
	}
	golden(t, "relay-restart", lines+"\n\nrelay environment:\n"+rec.relayEnv)

	fresh := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	d = &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, sys: fresh}
	enc, err = d.Prepare(ctx, Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := enc.(*dockerEnclosure).RestartRelay(ctx, Launch{Proxy: "172.30.0.1:50123", ProxyToken: "not-a-real-token"}); err != nil {
		t.Fatal(err)
	}
	if lines := strings.Join(fresh.lines, "\n"); !strings.Contains(lines, "docker rm --force --volumes qory-"+runID+"-relay\ndocker create --name qory-"+runID+"-relay") || !strings.Contains(lines, "docker start qory-"+runID+"-relay") {
		t.Errorf("a restart of a relay that never started:\n%s", lines)
	}
}

// TestDockerRestartRelayAfterAFailedRestart pins a restart whose docker start fails after
// docker create made the relay: the next restart removes that container first and
// starts the relay, and the commands that remove what the run made list the relay once.
func TestDockerRestartRelayAfterAFailedRestart(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	ctx := context.Background()
	l := Launch{Proxy: "172.30.0.1:50123", ProxyToken: "not-a-real-token"}
	if err := e.StartRelay(ctx, l); err != nil {
		t.Fatal(err)
	}
	rec.fail = "docker start qory-" + runID + "-relay"
	if err := e.RestartRelay(ctx, l); err == nil {
		t.Fatal("a restart whose docker start fails returned no error")
	}
	rec.fail = ""
	from := len(rec.lines)
	if err := e.RestartRelay(ctx, l); err != nil {
		t.Fatal(err)
	}
	lines := rec.lines[from:]
	if len(lines) < 4 || lines[0] != "docker rm --force --volumes qory-"+runID+"-relay" || !strings.HasPrefix(lines[1], "docker create --name qory-"+runID+"-relay ") || !slices.Contains(lines, "docker start qory-"+runID+"-relay") {
		t.Errorf("the restart after a failed one:\n%s", strings.Join(lines, "\n"))
	}
	relay := []string{"rm", "--force", "--volumes", "qory-" + runID + "-relay"}
	if n := len(slices.DeleteFunc(slices.Clone(e.made), func(c []string) bool { return !slices.Equal(c, relay) })); n != 1 {
		t.Errorf("the relay's removal is listed %d times", n)
	}
}

// TestASetupOrAfterTargetThroughALinkInTheImageIsRefused pins StartSetup's and
// WrapAfter's check of the names from / down to each Target in the image, as Wrap's: a
// Target under a symbolic link fails before the container starts, and the same Target
// under a directory passes.
func TestASetupOrAfterTargetThroughALinkInTheImageIsRefused(t *testing.T) {
	dir := tar.Header{Typeflag: tar.TypeDir, Mode: 0o755}
	link := tar.Header{Typeflag: tar.TypeSymlink, Linkname: "lib", Mode: 0o777}
	const refused = "wall docker: replace the symbolic link in the image with a directory or file.\n" +
		`"/var/lib" is a symbolic link in the image, on the way to the mount at "/var/lib/tool". The engine follows it when it starts `
	for _, container := range []string{"setup", "after"} {
		for name, c := range map[string]struct {
			heads map[string]tar.Header
			want  string
		}{
			"a parent that is a link":      {map[string]tar.Header{"/var": dir, "/var/lib": link}, refused},
			"a parent that is a directory": {map[string]tar.Header{"/var": dir, "/var/lib": dir}, ""},
		} {
			t.Run(container+", "+name, func(t *testing.T) {
				rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, heads: c.heads}
				d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, HoldArgs: []string{"run", "hold"}, sys: rec}
				enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
				if err != nil {
					t.Fatal(err)
				}
				defer enc.Close(context.Background())
				e := enc.(*dockerEnclosure)
				l := setupLaunch()
				l.CA = nil
				l.Mounts = append(l.Mounts, Mount{Path: "/runs/r1/tool", Target: "/var/lib/tool"})
				shown := map[string]string{"setup": "the setup container,", "after": "After's container,"}
				var ran bool
				if container == "setup" {
					err = e.StartSetup(context.Background(), l)
					ran = slices.ContainsFunc(rec.lines, func(l string) bool { return strings.Contains(l, " run --detach --name qory-"+runID+"-setup ") })
				} else {
					// WrapAfter returns the docker run of After's container, which the session starts.
					l.Command = "/opt/qory/qory-linux"
					var got Launch
					got, err = e.WrapAfter(context.Background(), l)
					ran = strings.Contains(words(got.Args), "run --rm --name qory-"+runID+"-after ")
				}
				switch {
				case c.want == "" && (err != nil || !ran):
					t.Fatalf("the %s container: %v, started %v", container, err, ran)
				case c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), c.want+shown[container]) || ran):
					t.Fatalf("the %s container: %v, started %v; want an error that starts with %q", container, err, ran, c.want+shown[container])
				}
			})
		}
	}
}

// TestDockerFurtherSetupCommandLines pins the commands of a further setup that starts
// after a join, beside the first setup: its network, made as the inside network is; its
// relay, on the outside network and on that network alone with the alias qory-proxy,
// listening in that network's subnets; its container on that network alone with the
// aliases qory-setup and its name, with its own environment file and copies of
// /etc/passwd and /etc/group; its commands; the agent's container of a join that names
// it, on that network alone, whose addresses are read there; and RemoveSetup, which
// removes the container, the relay and the network, so Close does not run them again.
func TestDockerFurtherSetupCommandLines(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, agentAddrs: endpointIPv4}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, HoldArgs: []string{"run", "hold"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	ctx := context.Background()
	l := setupLaunch()
	l.Proxy, l.ProxyPeer = "172.30.0.1:50123", true
	if err := e.StartSetup(ctx, l); err != nil {
		t.Fatal(err)
	}
	agent := launch()
	agent.Proxy = l.Proxy
	if _, err := e.Wrap(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if err := e.Unwrap(ctx); err != nil {
		t.Fatal(err)
	}
	first := e.setups[""]
	before := len(rec.lines)
	further := setupLaunch()
	further.Proxy, further.ProxyPeer, further.Setup = l.Proxy, true, "verify-3"
	further.Dir, further.Mounts = "/fresh", []Mount{{Path: "/fresh"}}
	if err := e.StartSetup(ctx, further); err != nil {
		t.Fatal(err)
	}
	if err := e.StartSetup(ctx, further); err == nil {
		t.Error("a second start of the setup verify-3 got no error")
	}
	if got := e.setups[""]; got != first {
		t.Errorf("the first setup's place changed to %v, was %v", got, first)
	}
	relayEnv, err := os.ReadFile(filepath.Join(e.temp, "relay-verify-3-env"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(relayEnv), RelayInsideEnv+"=10.89.0.0/24\n") || !strings.Contains(string(relayEnv), RelayPeerEnv+"=1\n") {
		t.Errorf("the further relay's environment:\n%s", relayEnv)
	}
	if _, err := e.ExecSetup(ctx, "verify-3", []string{"make", "check"}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	checks := launch()
	checks.Proxy, checks.Setup = l.Proxy, "verify-3"
	wrapped, err := e.Wrap(ctx, checks)
	if err != nil {
		t.Fatal(err)
	}
	if args := strings.Join(wrapped.Args, " "); strings.Count(args, "--network ") != 1 || !strings.Contains(args, "--network qory-"+runID+"-in-verify-3 ") {
		t.Errorf("the agent's container of a join that names verify-3 is not on its network alone: %s", args)
	}
	if args := strings.Join(wrapped.Args, " "); !strings.Contains(args, ",dst="+SessionEnvPath+",readonly ") {
		t.Errorf("the agent's container of a join that names verify-3 has no session's environment file: %s", args)
	}
	if _, err := e.AgentAddrs(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Unwrap(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.RemoveSetup(ctx, "verify-3"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.ExecSetup(ctx, "verify-3", []string{"true"}, io.Discard, io.Discard); err == nil {
		t.Error("a command in the removed setup verify-3 got no error")
	}
	temp := e.temp
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	lines := strings.ReplaceAll(strings.Join(rec.lines[before:], "\n"), temp, "PRIVATEDIR")
	for _, name := range []string{"-setup-verify-3", "-relay-verify-3"} {
		if n := strings.Count(lines, "rm --force --volumes qory-"+runID+name+"\n"); n != 1 {
			t.Errorf("qory-%s%s was removed %d times:\n%s", runID, name, n, lines)
		}
	}
	if n := strings.Count(lines, "network rm qory-"+runID+"-in-verify-3\n"); n != 1 {
		t.Errorf("the network of verify-3 was removed %d times:\n%s", n, lines)
	}
	golden(t, "setup-further", lines)
}

// TestDockerRemoveFurtherSetupKeepsNoContainerForItsRelay pins that a further setup's
// relay or network that RemoveSetup could not remove is an error that matches
// ErrNoContainerKept and not ErrContainerKept, and stays for Close, while a setup
// container that could not be removed matches ErrContainerKept.
func TestDockerRemoveFurtherSetupKeepsNoContainerForItsRelay(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		fail string
		kept bool
	}{
		{fail: "docker rm --force --volumes qory-" + runID + "-setup-verify-3", kept: true},
		{fail: "docker rm --force --volumes qory-" + runID + "-relay-verify-3"},
		{fail: "docker network rm qory-" + runID + "-in-verify-3"},
	} {
		t.Run(c.fail, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, HoldArgs: []string{"run", "hold"}, sys: rec}
			enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "example.com/agent:1"})
			if err != nil {
				t.Fatal(err)
			}
			e := enc.(*dockerEnclosure)
			l := setupLaunch()
			l.Proxy, l.Setup = "172.30.0.1:50123", "verify-3"
			if err := e.StartSetup(ctx, l); err != nil {
				t.Fatal(err)
			}
			rec.fail = c.fail
			err = e.RemoveSetup(ctx, "verify-3")
			if err == nil {
				t.Fatal("RemoveSetup got no error")
			}
			if errors.Is(err, ErrContainerKept) != c.kept || errors.Is(err, ErrNoContainerKept) == c.kept {
				t.Errorf("RemoveSetup's error %v: ErrContainerKept %v, ErrNoContainerKept %v", err, errors.Is(err, ErrContainerKept), errors.Is(err, ErrNoContainerKept))
			}
			if len(e.Kept()) != map[bool]int{true: 1, false: 0}[c.kept] {
				t.Errorf("Kept lists %v", e.Kept())
			}
			rec.fail = ""
			before := len(rec.lines)
			if err := e.Close(ctx); err != nil {
				t.Fatal(err)
			}
			if !slices.Contains(rec.lines[before:], c.fail) {
				t.Errorf("Close did not run %s again:\n%s", c.fail, strings.Join(rec.lines[before:], "\n"))
			}
		})
	}
}

// TestUnderSysboxEveryContainerDropsItsCapabilities pins the containers of a run under
// sysbox-runc without Docker, which gives a container every capability whatever
// --cap-drop asks: the setup container, each setup command's docker exec, the agent's
// container and After's start as the enclosure's root through nest with --no-daemon,
// which drops them and becomes the wall's user. Under another runtime each starts as the
// wall's user.
func TestUnderSysboxEveryContainerDropsItsCapabilities(t *testing.T) {
	for _, c := range []struct {
		runtime string
		want    []string
	}{
		{"sysbox-runc", []string{
			"run --detach --name qory-" + runID + "-setup",
			"--runtime sysbox-runc --user 0:0 --cap-drop ALL --security-opt no-new-privileges --init --env HOME=/ --no-healthcheck",
			"--entrypoint /qory/qory example.com/agent:1 nest --no-daemon --user 1000:1000 -- /qory/qory run hold",
			"exec --user 0:0 --workdir /work --env-file SETUPENVFILE qory-" + runID + "-setup /qory/qory nest --no-daemon --user 1000:1000 -- make deps",
			"--entrypoint /qory/qory example.com/agent:1 nest --no-daemon --user 1000:1000 -- claude --settings",
			"--entrypoint /qory/qory example.com/agent:1 nest --no-daemon --user 1000:1000 -- /opt/qory/qory-linux exec --after-only",
		}},
		{"runsc", []string{
			"--runtime runsc --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges --init --no-healthcheck",
			"--entrypoint /qory/qory example.com/agent:1 run hold",
			"exec --user 1000:1000 --workdir /work --env-file SETUPENVFILE qory-" + runID + "-setup make deps",
			"--entrypoint claude example.com/agent:1 --settings",
			"--entrypoint /opt/qory/qory-linux example.com/agent:1 exec --after-only",
		}},
	} {
		t.Run(c.runtime, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"nest"}, HoldArgs: []string{"run", "hold"}, sys: rec}
			enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1", Runtime: c.runtime})
			if err != nil {
				t.Fatal(err)
			}
			e := enc.(*dockerEnclosure)
			ctx := context.Background()
			l := setupLaunch()
			l.Proxy = "172.30.0.1:50123"
			if err := e.StartRelay(ctx, l); err != nil {
				t.Fatal(err)
			}
			if err := e.StartSetup(ctx, l); err != nil {
				t.Fatal(err)
			}
			if _, err := e.ExecSetup(ctx, "", []string{"make", "deps"}, io.Discard, io.Discard); err != nil {
				t.Fatal(err)
			}
			agent := launch()
			agent.Proxy = l.Proxy
			wrapped, err := e.Wrap(ctx, agent)
			if err != nil {
				t.Fatal(err)
			}
			if err := e.Unwrap(ctx); err != nil {
				t.Fatal(err)
			}
			after, err := e.WrapAfter(ctx, Launch{Command: "/opt/qory/qory-linux", Args: []string{"exec", "--after-only"}, Dir: "/work", Proxy: l.Proxy, Mounts: []Mount{{Path: "/work"}}})
			if err != nil {
				t.Fatal(err)
			}
			got := strings.ReplaceAll(strings.Join(rec.lines, "\n")+"\n"+words(wrapped.Args)+"\n"+words(after.Args), e.temp, "PRIVATEDIR")
			if err := e.Close(ctx); err != nil {
				t.Fatal(err)
			}
			for _, want := range c.want {
				if !strings.Contains(got, want) {
					t.Errorf("the commands lack %q:\n%s", want, got)
				}
			}
			if n := strings.Count(got, "--user 0:0"); (c.runtime == "sysbox-runc") != (n == 4) {
				t.Errorf("%d commands start as 0:0:\n%s", n, got)
			}
		})
	}
}
