package wall

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// appRun prepares a run whose image has Docker under sysbox-runc, with the helper's
// NestArgs, on rec.
func appRun(t *testing.T, rec *recorder) *dockerEnclosure {
	t.Helper()
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1-docker", Runtime: "sysbox-runc", Docker: true})
	if err != nil {
		t.Fatal(err)
	}
	return enc.(*dockerEnclosure)
}

// appLaunch is the app's launch as the session passes it: the command, its values, the
// bundle and limits.
func appLaunch() Launch {
	return Launch{
		Command: "sh", Args: []string{"-c", "npm start"}, Env: []string{"APP_MODE=test"}, CA: []byte("not-a-real-ca"),
		Proxy: "172.30.0.1:50123", ProxyToken: "not-a-real-token", Limits: Limits{Memory: "2g"},
	}
}

// TestDockerAppCommandLines pins the app container: docker create with no --rm
// under the run's runtime as the enclosure's root with the store volume, on the inside network with the
// alias qory-app, with the helper, the bundle and the copies of /etc/passwd and
// /etc/group and no other place of this machine; nest's --own, --hold and one --pull per
// image; the launch is docker start --attach. The pulls' results come from a docker exec
// as root once docker inspect shows the container running, the later pulls' from a
// docker exec as root of nest's --pull alone, the copy is a docker exec as root of nest's
// --copy with a tar of the folder's content, a link as a link, and then one with the start
// file alone, the address comes from docker inspect, and the port's wait is a docker exec as the wall's
// user. A step while the app container may run has qory-app in NO_PROXY and no_proxy;
// after RemoveApp it has not, and Close does not remove the app container again.
func TestDockerAppCommandLines(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000,
		agentAddrs: `{"IPAddress":"10.89.0.5","GlobalIPv6Address":"fd8a:1b2c:3d4e:5f60::5"}`,
		appPulled:  `[{"image":"redis:7","digest":"sha256:aa"}]`, appStates: []string{"created", "running"},
		appLater: `[{"image":"example.com/web:3","error":"403 Forbidden"}]`}
	e := appRun(t, rec)
	ctx := context.Background()
	got, err := e.CreateApp(ctx, appLaunch(), []string{"redis:7", "example.com/db@sha256:bb"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Command != "docker" || !slices.Equal(got.Args, []string{"start", "--attach", "qory-" + runID + "-app"}) {
		t.Errorf("the launch %+v", got)
	}
	temp := e.temp
	env, err := os.ReadFile(filepath.Join(temp, "app-env"))
	if err != nil {
		t.Fatal(err)
	}
	pulls, err := e.AppPulled(ctx)
	if err != nil || len(pulls) != 1 || pulls[0] != (AppPull{Image: "redis:7", Digest: "sha256:aa"}) {
		t.Errorf("AppPulled: %+v %v", pulls, err)
	}
	later, err := e.PullApp(ctx, []string{"example.com/web:3", "busybox"})
	if err != nil || len(later) != 1 || later[0] != (AppPull{Image: "example.com/web:3", Error: "403 Forbidden"}) {
		t.Errorf("PullApp: %+v %v", later, err)
	}
	work := t.TempDir()
	os.Mkdir(filepath.Join(work, "src"), 0o750)
	os.WriteFile(filepath.Join(work, "src", "main.js"), []byte("listen()"), 0o640)
	os.Symlink("/etc/passwd", filepath.Join(work, "out"))
	if err := e.CopyApp(ctx, work+"/"); err != nil {
		t.Fatal(err)
	}
	if len(rec.copies) != 2 {
		t.Fatalf("CopyApp sent %d tars, want 2", len(rec.copies))
	}
	var entries []string
	for i, b := range rec.copies {
		r := tar.NewReader(bytes.NewReader(b))
		for {
			h, err := r.Next()
			if err != nil {
				break
			}
			body, _ := io.ReadAll(r)
			if h.Typeflag == tar.TypeSymlink {
				h.Mode = 0 // a link's mode is the system's
			}
			entries = append(entries, fmt.Sprintf("%d %s %c %o %d:%d %s %q", i, h.Name, h.Typeflag, h.Mode, h.Uid, h.Gid, h.Linkname, body))
		}
	}
	if want := []string{
		`0 out 2 0 0:0 /etc/passwd ""`, `0 src/ 5 750 0:0  ""`, `0 src/main.js 0 640 0:0  "listen()"`, `1 start 0 600 0:0  ""`,
	}; !slices.Equal(entries, want) {
		t.Errorf("the tars:\n%s\nwant\n%s", strings.Join(entries, "\n"), strings.Join(want, "\n"))
	}
	addr, err := e.AppAddr(ctx)
	if err != nil || addr != "10.89.0.5" {
		t.Errorf("AppAddr: %q %v", addr, err)
	}
	if err := e.DialApp(ctx, addr, 8080); err != nil {
		t.Fatal(err)
	}
	stepEnv := func() string {
		t.Helper()
		if _, err := e.WrapStep(ctx, stepLaunch()); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(temp, "step-env"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.UnwrapStep(ctx, 0); err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if s := stepEnv(); !strings.Contains(s, "NO_PROXY=localhost,127.0.0.1,::1,qory-app\n") || !strings.Contains(s, "no_proxy=localhost,127.0.0.1,::1,qory-app\n") {
		t.Errorf("a step while the app container runs:\n%s", s)
	}
	if err := e.RemoveApp(ctx); err != nil {
		t.Fatal(err)
	}
	if s := stepEnv(); strings.Contains(s, "qory-app") {
		t.Errorf("a step after RemoveApp:\n%s", s)
	}
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	var create string
	var app []string
	for _, l := range rec.lines {
		l = strings.ReplaceAll(l, temp, "PRIVATEDIR")
		if strings.Contains(l, "-app") {
			app = append(app, l)
		}
		if strings.HasPrefix(l, "docker create --name qory-"+runID+"-app ") {
			create = l
		}
	}
	for _, want := range []string{"--network qory-" + runID + "-in --network-alias qory-app", "--runtime sysbox-runc --user 0:0 --security-opt no-new-privileges --init --mount type=volume,dst=/var/lib/docker", "--memory 2g",
		"--workdir /workspace", "--entrypoint /qory/qory example.com/agent:1-docker run nest --user 1000:1000 --own /workspace --hold /run/qory/app/start --pull redis:7 --pull example.com/db@sha256:bb -- sh -c 'npm start'"} {
		if !strings.Contains(create, want) {
			t.Errorf("the docker create %q has no %q", create, want)
		}
	}
	for _, not := range []string{"--privileged", "--cap-add", "not-a-real-token", "src=/work"} {
		if strings.Contains(create, not) {
			t.Errorf("the docker create %q has %q", create, not)
		}
	}
	if strings.Contains(string(env), "not-a-real-token") || !strings.HasPrefix(string(env), "APP_MODE=test\n") || !strings.Contains(string(env), "HTTPS_PROXY=http://qory-proxy:3128\nhttps_proxy") || !strings.Contains(string(env), "NO_PROXY=localhost,127.0.0.1,::1\n") {
		t.Errorf("the environment file:\n%s", env)
	}
	if n := strings.Count(strings.Join(rec.lines, "\n"), "rm --force --volumes qory-"+runID+"-app"); n != 1 {
		t.Errorf("the app container was removed %d times, want once", n)
	}
	golden(t, "app", strings.Join(app, "\n")+"\n\napp environment:\n"+string(env))
}

// TestDockerAppPulledEndsWithTheContainer pins the wait for the app container to run: a
// container that exited, or is gone, is an error with no docker exec.
func TestDockerAppPulledEndsWithTheContainer(t *testing.T) {
	for _, states := range [][]string{{"created", "exited"}, {"dead"}} {
		rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, appStates: states}
		e := appRun(t, rec)
		if _, err := e.CreateApp(context.Background(), appLaunch(), nil); err != nil {
			t.Fatal(err)
		}
		if _, err := e.AppPulled(context.Background()); err == nil || !strings.Contains(err.Error(), "the app container is "+states[len(states)-1]+", not running") {
			t.Errorf("%q: got %v", states, err)
		}
		if slices.ContainsFunc(rec.lines, func(l string) bool { return strings.Contains(l, " exec ") }) {
			t.Errorf("%q: the exec ran: %q", states, rec.lines)
		}
	}
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, fail: "{{.State.Status}}"}
	e := appRun(t, rec)
	if _, err := e.CreateApp(context.Background(), appLaunch(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.AppPulled(context.Background()); err == nil {
		t.Error("a container that is gone: got nil")
	}
}

// TestDockerAppNeedsDocker pins the refusal of the app container in a run whose image
// has no Docker, before any command.
func TestDockerAppNeedsDocker(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	n := len(rec.lines)
	if _, err := enc.(*dockerEnclosure).CreateApp(context.Background(), appLaunch(), nil); err == nil || !strings.Contains(err.Error(), "has Docker") {
		t.Errorf("got %v", err)
	}
	if len(rec.lines) != n {
		t.Errorf("commands ran: %q", rec.lines[n:])
	}
}

// TestDockerRemoveAppKeepsAFailedRemoval pins a removal that fails: the container is
// listed as kept, a step still has qory-app in NO_PROXY, and a later RemoveApp that
// succeeds clears both.
func TestDockerRemoveAppKeepsAFailedRemoval(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	e := appRun(t, rec)
	ctx := context.Background()
	if _, err := e.CreateApp(ctx, appLaunch(), nil); err != nil {
		t.Fatal(err)
	}
	rec.rms = []string{"Error response from daemon: told to fail", ""}
	if err := e.RemoveApp(ctx); err == nil {
		t.Fatal("the failed removal returned nil")
	}
	if kept := e.Kept(); len(kept) != 1 || kept[0].Name != "qory-"+runID+"-app" || !e.appUp {
		t.Errorf("kept %v, appUp %v", kept, e.appUp)
	}
	if err := e.RemoveApp(ctx); err != nil || len(e.Kept()) != 0 || e.appUp {
		t.Errorf("the second removal: %v, kept %v, appUp %v", err, e.Kept(), e.appUp)
	}
}

// TestDockerAppCopyStartsNothingAfterAFailure pins CopyApp's order: no start file after
// a copy of the files that failed, with its error whether or not it read the tar, or
// after a folder that cannot be copied.
func TestDockerAppCopyStartsNothingAfterAFailure(t *testing.T) {
	work := t.TempDir()
	os.WriteFile(filepath.Join(work, "main.js"), nil, 0o644)
	// A copy that fails before it read the tar shows its own error.
	big := make([]byte, 1<<20)
	os.WriteFile(filepath.Join(work, "big"), big, 0o644)
	for _, unread := range []bool{false, true} {
		rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, fail: "--copy /workspace", inputUnread: unread}
		if err := appRun(t, rec).CopyApp(context.Background(), work); err == nil || !strings.Contains(err.Error(), "told to fail") {
			t.Errorf("a failed copy, unread %v: %v", unread, err)
		}
		if slices.ContainsFunc(rec.lines, func(l string) bool { return strings.Contains(l, "--copy /run/qory/app") }) {
			t.Errorf("the start file went after a failed copy, unread %v", unread)
		}
	}
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	if err := appRun(t, rec).CopyApp(context.Background(), filepath.Join(work, "gone")); err == nil {
		t.Error("a folder that is gone was copied")
	}
	if slices.ContainsFunc(rec.lines, func(l string) bool { return strings.Contains(l, "--copy /run/qory/app") }) {
		t.Error("the start file went after a folder that is gone")
	}
}

// TestDockerAppEnded pins how the app container's state is read, with one docker inspect
// and nothing else: nil while it runs, else its exit status and memory kill, a kill with
// exit status 0 included. A container that is neither running nor ended, one whose state
// is not in that form, and one that is gone are errors.
func TestDockerAppEnded(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		state string
		want  *StepExit
		err   string
	}{
		{"running 0 false", nil, ""},
		{"running 0 true", nil, ""},
		{"exited 3 false", &StepExit{Started: true, ExitCode: 3}, ""},
		{"exited 139 false", &StepExit{Started: true, ExitCode: 139}, ""},
		{"exited 0 true", &StepExit{Started: true, OOMKilled: true}, ""},
		{"created 0 false", nil, "the app container is created, neither running nor ended"},
		{"exited", nil, "the app container's state exited"},
		{"", nil, "wall docker: docker inspect --type"},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, appStates: []string{c.state}}
		e := appRun(t, rec)
		if _, err := e.CreateApp(ctx, appLaunch(), nil); err != nil {
			t.Fatal(err)
		}
		if c.state == "" {
			rec.fail = "{{.State.Status}}"
		}
		n := len(rec.lines)
		got, err := e.AppEnded(ctx)
		if (err != nil) != (c.err != "") || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("%q: the error %v, want %q", c.state, err, c.err)
		}
		if (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%q: got %+v, want %+v", c.state, got, c.want)
		}
		if ran := rec.lines[n:]; len(ran) != 1 || !strings.HasPrefix(ran[0], "docker inspect --type container ") || !strings.HasSuffix(ran[0], " qory-"+runID+"-app") {
			t.Errorf("%q: AppEnded ran %q, want one docker inspect", c.state, ran)
		}
	}
}

// TestDockerRemovesAnAppThatEnded pins that an app container that ended by itself, which
// the engine keeps, is removed with its volumes by RemoveApp, by Close, and by Reap after
// the run's process died, whose list has the containers that do not run too.
func TestDockerRemovesAnAppThatEnded(t *testing.T) {
	ctx := context.Background()
	const app = "qory-" + runID + "-app"
	for _, c := range []struct {
		name   string
		remove func(*dockerEnclosure) error
		want   []string
	}{
		{"RemoveApp", func(e *dockerEnclosure) error { return e.RemoveApp(ctx) }, []string{"docker rm --force --volumes " + app}},
		{"Close", func(e *dockerEnclosure) error { return e.Close(ctx) }, []string{"docker rm --force --volumes " + app}},
		{"Reap", func(e *dockerEnclosure) error { _, err := e.d.Reap(ctx, runID); return err },
			[]string{"docker ps --all --quiet --filter label=dev.qory.run=" + runID, "docker rm --force --volumes 3f2a9c1b7d4e"}},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, appStates: []string{"exited 3 false"}, containers: "3f2a9c1b7d4e\n"}
		e := appRun(t, rec)
		if _, err := e.CreateApp(ctx, appLaunch(), nil); err != nil {
			t.Fatal(err)
		}
		if create := rec.lines[len(rec.lines)-1]; !strings.HasPrefix(create, "docker create ") || !strings.Contains(create, " --label dev.qory.run="+runID+" ") || strings.Contains(create, "--rm") {
			t.Fatalf("the docker create has no label of the run, or has --rm:\n%s", create)
		}
		n := len(rec.lines)
		if err := c.remove(e); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, want := range c.want {
			if !slices.Contains(rec.lines[n:], want) {
				t.Errorf("%s ran %q, want %q among them", c.name, rec.lines[n:], want)
			}
		}
	}
}
