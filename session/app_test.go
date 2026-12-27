package session_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/internal/linktest"
	refusals "github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// The tests of this file pin (*session.Run).StartApp and RemoveApp: the app container.

// appWall is a stepWall whose enclosure runs an app container as the Docker adapter
// does, in calls: CreateApp notes its launch and pulls and returns a shell that prints
// "pulling", waits for the start file CopyApp writes, then runs then; AppPulled returns
// the results of pulls for the images CreateApp got once the shell printed, unless
// stuck, and PullApp those of the images it gets; DialApp returns once the shell wrote
// its listening file, and RemoveApp writes the stop file the shell waits for after it
// listens. calls lists each call in order, RestartRelay among them, with its token.
type appWall struct {
	*stepWall
	appMu     sync.Mutex
	calls     []string
	app       wall.Launch
	pull      []string
	copied    string
	then      string
	pulls     []wall.AppPull
	removeErr error
	removes   int
	files     string
	// run is the run the wall serves; markedAt notes, for each call of create, pulled,
	// pull and RestartRelay, whether its forwarder marked connections then.
	run      *session.Run
	markedAt []bool
	// credentialHosts, when set, are the hosts of a credential of the run's answer,
	// beside a model key.
	credentialHosts []string
	// ended and endErr are what AppEnded returns, and removeCtx the state of the context
	// that RemoveApp got.
	ended     *wall.StepExit
	endErr    error
	removeCtx error
	// refused is what AppRefused returns, and output what it was given.
	refused, output string
	// stuck has the shell never write its pulled file, as when the pulls take longer
	// than the start's time limit.
	stuck bool
}

func newAppWall(t *testing.T) *appWall {
	w := &appWall{stepWall: newStepWall(t), files: t.TempDir(), then: "touch listening; while [ ! -e stop ]; do sleep 0.01; done"}
	return w
}

func (w *appWall) Prepare(ctx context.Context, req wall.Request) (wall.Enclosure, error) {
	w.openWall.Prepare(ctx, req)
	return w, nil
}

func (w *appWall) note(call string) {
	w.appMu.Lock()
	defer w.appMu.Unlock()
	w.calls = append(w.calls, call)
}

func (w *appWall) RestartRelay(ctx context.Context, l wall.Launch) error {
	w.note("restart " + l.ProxyToken)
	if w.run != nil {
		w.markedAt = append(w.markedAt, session.Marking(w.run))
	}
	return w.stepWall.RestartRelay(ctx, l)
}

func (w *appWall) CreateApp(_ context.Context, l wall.Launch, pull []string) (wall.Launch, error) {
	w.note("create " + l.ProxyToken)
	w.markedAt = append(w.markedAt, session.Marking(w.run))
	w.app, w.pull = l, pull
	os.Remove(filepath.Join(w.files, "start"))
	os.Remove(filepath.Join(w.files, "stop"))
	os.Remove(filepath.Join(w.files, "listening"))
	os.Remove(filepath.Join(w.files, "pulled"))
	pulled := "touch pulled; "
	if w.stuck {
		pulled = ""
	}
	script := "cd " + w.files + "; echo pulling; " + pulled + "while [ ! -e start ]; do sleep 0.01; done; echo started; " + w.then
	return wall.Launch{Command: "/bin/sh", Args: []string{"-c", script}}, nil
}

func (w *appWall) AppPulled(ctx context.Context) ([]wall.AppPull, error) {
	w.note("pulled")
	w.markedAt = append(w.markedAt, session.Marking(w.run))
	if err := w.await(ctx, "pulled"); err != nil {
		return nil, err
	}
	return w.results(w.pull), nil
}

func (w *appWall) PullApp(_ context.Context, pull []string) ([]wall.AppPull, error) {
	w.note("pull " + strings.Join(pull, " "))
	w.markedAt = append(w.markedAt, session.Marking(w.run))
	return w.results(pull), nil
}

// results are the pulls of images, in order, up to the first that failed, as nest
// returns them.
func (w *appWall) results(images []string) []wall.AppPull {
	var out []wall.AppPull
	for _, image := range images {
		i := slices.IndexFunc(w.pulls, func(p wall.AppPull) bool { return p.Image == image })
		if i < 0 {
			continue
		}
		out = append(out, w.pulls[i])
		if w.pulls[i].Error != "" {
			break
		}
	}
	return out
}

// await returns once the shell wrote the file name, or ctx ended.
func (w *appWall) await(ctx context.Context, name string) error {
	for {
		if _, err := os.Stat(filepath.Join(w.files, name)); err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (w *appWall) CopyApp(_ context.Context, dir string) error {
	w.note("copy")
	w.copied = dir
	return os.WriteFile(filepath.Join(w.files, "start"), nil, 0o600)
}

func (w *appWall) AppRefused(_ context.Context, output string) (string, error) {
	w.output = output
	if w.removes > 0 {
		return "", errors.New("the app container is gone")
	}
	return w.refused, nil
}

func (w *appWall) AppAddr(context.Context) (string, error) { return "10.89.0.5", nil }

func (w *appWall) DialApp(ctx context.Context, addr string, port int) error {
	w.note(fmt.Sprintf("dial %s:%d", addr, port))
	return w.await(ctx, "listening")
}

func (w *appWall) AppEnded(context.Context) (*wall.StepExit, error) {
	w.note("ended")
	return w.ended, w.endErr
}

func (w *appWall) RemoveApp(ctx context.Context) error {
	w.note("remove")
	w.removes++
	w.removeCtx = ctx.Err()
	os.WriteFile(filepath.Join(w.files, "stop"), nil, 0o600)
	return w.removeErr
}

// called is the list of the wall's calls, each token replaced by its letter in order of
// first sight.
func (w *appWall) called() []string {
	w.appMu.Lock()
	defer w.appMu.Unlock()
	seen := map[string]string{}
	var out []string
	for _, c := range w.calls {
		verb, token, ok := strings.Cut(c, " ")
		if ok && (verb == "restart" || verb == "create") {
			if seen[token] == "" {
				seen[token] = string(rune('A' + len(seen)))
			}
			c = verb + " " + seen[token]
		}
		out = append(out, c)
	}
	return out
}

// openAppRun opens a walled run with w in the image with Docker, with a run API, and
// closes it at the end.
func openAppRun(t *testing.T, w *appWall, masked ...string) (runSpec, *session.Run) {
	t.Helper()
	sp, g := specGateway(t, "FAKE_EXIT=0")
	hasRunAPI(g)
	if w.credentialHosts != nil {
		g.OnRun(func(req server.LinkRunRequest) linktest.Reply {
			a := linktest.RunAnswer(req)
			a["certificate_authority"] = authority
			a["credential_hosts"] = []any{model(), map[string]any{"name": "registry", "hosts": w.credentialHosts, "placeholders": []string{}}}
			return linktest.Reply{Status: http.StatusOK, Body: a}
		})
	}
	sp.Wall, sp.Image, sp.Images = w, "with-docker", images
	sp.RunID = event.NewRunID()
	if len(masked) > 0 {
		sp.Masker = maskerOf(t, masked...)
	}
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(ctx, session.Outcome{State: event.StateSucceeded}) })
	w.run = r
	return sp, r
}

// appSpec is an app's start as qory passes it: a copy of the pass's files, a shell
// command, a port, a value and two images.
func appSpec(t *testing.T) session.AppSpec {
	return session.AppSpec{Name: "app start/first", CopyDir: t.TempDir(), Command: []string{"sh", "-c", "npm start"}, Port: 8080,
		Env: []string{"APP_MODE=test"}, Pull: []string{"redis:7", "example.com/db:2"}, Timeout: time.Minute}
}

// TestStartAppStartsTheAppContainer pins StartApp after a step: the window ends with a
// restart of the relay before the app container exists; the container gets the new
// token, the run's placeholders and the caller's values, no QORY_RUN_API, and the
// images on a host of the run's credential, a port included; the relay starts again
// with another token after those pulls, then the other images are pulled, a name that
// only starts with the credential's host among them, before the copy of the files, and
// the port's wait comes last. The result has qory-app:<port>, the pulled images in the
// spec's order and the output until the port opened, masked; one step of kind app ends
// succeeded. The connections of the relay are not marked while the window ends, the
// container is made and pulls, and are marked from the relay's restart after the pulls
// on, the other pulls included. While the app runs a join is refused
// and a step runs; after RemoveApp, with its wall step, the join ends the window with
// one more restart and the marking.
func TestStartAppStartsTheAppContainer(t *testing.T) {
	w := newAppWall(t)
	w.exit = wall.StepExit{Started: true}
	w.credentialHosts = []string{"registry.example"}
	w.pulls = []wall.AppPull{{Image: "redis:7", Digest: "sha256:aa"}, {Image: "registry.example:5000/db:2", Digest: "sha256:bb"},
		{Image: "registry.example.evil.test/db:2", Digest: "sha256:cc"}}
	w.then = "echo not-a-real-secret; " + w.then
	sp, r := openAppRun(t, w, "not-a-real-secret")
	ctx := context.Background()
	if _, err := r.RunStep(ctx, session.StepSpec{Name: "check", Command: []string{"true"}, Dir: sp.Dir}); err != nil {
		t.Fatal(err)
	}
	spec := appSpec(t)
	spec.Pull = []string{"redis:7", "registry.example:5000/db:2", "registry.example.evil.test/db:2"}
	res, err := r.StartApp(ctx, spec)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"restart A", "create A", "pulled", "restart B", "pull redis:7 registry.example.evil.test/db:2", "copy", "dial 10.89.0.5:8080"}
	if got := w.called(); !slices.Equal(got, want) {
		t.Errorf("the wall's calls %q, want %q", got, want)
	}
	if !slices.Equal(w.markedAt, []bool{false, false, false, true, true}) || !session.Marking(r) {
		t.Errorf("marked at the restart, the create, the pulls, the restart after them and the other pulls %v, after the start %v; want unmarked until the second restart", w.markedAt, session.Marking(r))
	}
	if res.Address != "qory-app:8080" || res.Step != 2 || !slices.Equal(res.Pulled, []session.PulledImage{{Image: "redis:7", Digest: "sha256:aa"},
		{Image: "registry.example:5000/db:2", Digest: "sha256:bb"}, {Image: "registry.example.evil.test/db:2", Digest: "sha256:cc"}}) || res.Ended.Before(res.Started) {
		t.Errorf("the result %+v", res)
	}
	if out := string(res.Output); !strings.Contains(out, "pulling\nstarted\n") || strings.Contains(out, "not-a-real-secret") || !strings.Contains(out, "***") {
		t.Errorf("Output %q", out)
	}
	l := w.app
	if l.Command != "sh" || !slices.Equal(l.Args, []string{"-c", "npm start"}) || !slices.Equal(w.pull, []string{"registry.example:5000/db:2"}) || w.copied != spec.CopyDir {
		t.Errorf("the app's launch %+v, pulls %q, copied %q", l, w.pull, w.copied)
	}
	if !slices.Contains(l.Env, "APP_MODE=test") || slices.ContainsFunc(l.Env, func(kv string) bool { return strings.HasPrefix(kv, session.EnvRunAPI+"=") }) {
		t.Errorf("the app's variables %q", l.Env)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err == nil || !strings.HasPrefix(err.Error(), "Call RemoveApp before the join") {
		t.Errorf("a join while the app runs: %v", err)
	}
	if _, err := r.RunStep(ctx, session.StepSpec{Name: "check app", Command: []string{"true"}, Dir: sp.Dir}); err != nil {
		t.Errorf("a step while the app runs: %v", err)
	}
	if err := r.RemoveApp(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.RemoveApp(ctx); err != nil || w.removes != 1 {
		t.Errorf("a second RemoveApp: %v, %d removals", err, w.removes)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Fatal(err)
	}
	if got := w.called(); len(got) != 9 || got[7] != "remove" || got[8] != "restart C" || session.Marking(r) {
		t.Errorf("after the app: %q, marked %v", got, session.Marking(r))
	}
	evs := events(t, &session.Result{Dir: r.Dir()})
	got := stepOrder(evs)
	for _, s := range []string{"step 2 app app start/first", "step 2 succeeded -1", "step 4 wall remove the app container", "step 4 succeeded -1"} {
		if !slices.Contains(got, s) {
			t.Errorf("the record has no %q:\n%q", s, got)
		}
	}
}

// TestStartAppPullsAnUpperCaseHostAfter pins a name whose first part has upper case and
// no dot or colon: dockerd reads Evil as a host, not as Docker Hub, so the image is
// pulled after the window, also with a credential for Docker Hub.
func TestStartAppPullsAnUpperCaseHostAfter(t *testing.T) {
	w := newAppWall(t)
	w.credentialHosts = []string{"registry-1.docker.io"}
	w.pulls = []wall.AppPull{{Image: "redis:7", Digest: "sha256:aa"}, {Image: "Evil/x:1", Digest: "sha256:bb"}}
	_, r := openAppRun(t, w)
	spec := appSpec(t)
	spec.Pull = []string{"redis:7", "Evil/x:1"}
	if _, err := r.StartApp(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	if got := w.called(); !slices.Equal(w.pull, []string{"redis:7"}) || !slices.Contains(got, "pull Evil/x:1") {
		t.Errorf("the create's pulls %q, the wall's calls %q; want Evil/x:1 after the window", w.pull, got)
	}
}

// TestStartAppWithNoCredentialPullsAfterTheWindow pins a run with no credential, the
// first call of the run: the container is made with no image to pull, so the daemon
// does not start again, and every image is pulled after the relay's restart, with the
// mark on.
func TestStartAppWithNoCredentialPullsAfterTheWindow(t *testing.T) {
	w := newAppWall(t)
	w.pulls = []wall.AppPull{{Image: "redis:7", Digest: "sha256:aa"}, {Image: "example.com/db:2", Digest: "sha256:bb"}}
	_, r := openAppRun(t, w)
	res, err := r.StartApp(context.Background(), appSpec(t))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"create A", "pulled", "restart B", "pull redis:7 example.com/db:2", "copy", "dial 10.89.0.5:8080"}
	if got := w.called(); !slices.Equal(got, want) || len(w.pull) != 0 || !slices.Equal(w.markedAt, []bool{false, false, true, true}) {
		t.Errorf("the wall's calls %q, want %q; the create's pulls %q; marked %v", got, want, w.pull, w.markedAt)
	}
	if len(res.Pulled) != 2 || res.Pulled[1].Image != "example.com/db:2" {
		t.Errorf("the result %+v", res)
	}
}

// TestStartAppEndsAsTheAppEnded pins the ends of a start that fails: an image that does
// not pull, a command that exits or ends on a signal before the port opens, a port that
// does not open in time, and pulls or a container's start that take longer than the
// time limit. Each is an *AppError with the step's number and the
// output, the step ends failed or cancelled with reason timeout, and the container is
// removed, so a join follows.
func TestStartAppEndsAsTheAppEnded(t *testing.T) {
	for _, c := range []struct {
		name    string
		stuck   bool
		noPull  bool
		hosts   []string
		pulls   []wall.AppPull
		then    string
		timeout time.Duration
		check   func(*session.AppError) bool
		state   string
		code    float64
		reason  any
		text    string
	}{
		{"a pull", false, false, nil, []wall.AppPull{{Image: "redis:7", Digest: "sha256:aa"}, {Image: "example.com/db:2", Error: "403 Forbidden: example.com is not allowed"}}, "", time.Minute,
			func(e *session.AppError) bool {
				return e.PullFailed == "example.com/db:2" && e.ExitCode == -1 && len(e.Pulled) == 1
			}, event.StateFailed, -1, nil, "Fix the image's name, or allow its host in the run's policy: example.com/db:2 did not pull.\n403 Forbidden: example.com is not allowed"},
		{"an exit", false, false, nil, nil, "exit 3", time.Minute,
			func(e *session.AppError) bool { return e.ExitCode == 3 && e.Signal == 0 && !e.TimedOut },
			event.StateFailed, 3, nil, "Fix the app's start command: app step 1 exited with 3 before port 8080 opened."},
		{"a signal", false, false, nil, nil, "exit 137", time.Minute,
			func(e *session.AppError) bool { return e.ExitCode == 137 && e.Signal == 9 },
			event.StateFailed, 137, nil, "Fix the app's start command: app step 1 ended on signal 9 before port 8080 opened."},
		{"a timeout", false, false, nil, nil, "while :; do sleep 0.01; done", 500 * time.Millisecond,
			func(e *session.AppError) bool { return e.TimedOut && e.ExitCode == -1 },
			event.StateCancelled, -1, "timeout", "Make the app listen on all addresses, not on loopback alone, or give it more than 500ms: port 8080 did not open in time."},
		{"a timeout in the pulls", true, false, []string{"example.com"}, nil, "", 500 * time.Millisecond,
			func(e *session.AppError) bool { return e.TimedOut && e.ExitCode == -1 },
			event.StateCancelled, -1, "timeout", "Give the app's start more than 500ms, or pull fewer images: the images did not pull in time."},
		{"a timeout before the start, no image on a credential's host", true, false, nil, nil, "", 500 * time.Millisecond,
			func(e *session.AppError) bool { return e.TimedOut && e.ExitCode == -1 },
			event.StateCancelled, -1, "timeout", "Give the app's start more than 500ms: the app container did not start in time."},
		{"a timeout before the start", true, true, nil, nil, "", 500 * time.Millisecond,
			func(e *session.AppError) bool { return e.TimedOut && e.ExitCode == -1 },
			event.StateCancelled, -1, "timeout", "Give the app's start more than 500ms: the app container did not start in time."},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newAppWall(t)
			w.pulls, w.stuck, w.credentialHosts = c.pulls, c.stuck, c.hosts
			if c.then != "" {
				w.then = c.then
			}
			sp, r := openAppRun(t, w)
			ctx := context.Background()
			spec := appSpec(t)
			spec.Timeout = c.timeout
			if c.noPull {
				spec.Pull = nil
			}
			res, err := r.StartApp(ctx, spec)
			var e *session.AppError
			if res != nil || !errors.As(err, &e) || !c.check(e) || e.Step != 1 || e.Name != "app start/first" || !strings.Contains(string(e.Output), "pulling\n") || err.Error() != c.text {
				t.Fatalf("got %+v, %v (%+v)", res, err, e)
			}
			if w.removes != 1 {
				t.Errorf("the container was removed %d times", w.removes)
			}
			d := stepExited(t, r, 1)
			if d["state"] != c.state || d["exit_code"] != c.code || d["reason"] != c.reason {
				t.Errorf("the step's end %v", d)
			}
			if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
				t.Errorf("the join after the failed start: %v", err)
			}
		})
	}
}

// TestStartAppSaysWhatTheAppsDockerRefused pins the message of a start that fails after
// the app's Docker refused a request, for each form of the wall's refusals: it is the
// second sentence of the error, on its one line, after how the start ended, and a line of
// the step, masked, and does not say that the refusal ended the app. A refusal that the
// app survives is neither. The wall gets the end of the output of an app that ended, and
// none after a timeout.
func TestStartAppSaysWhatTheAppsDockerRefused(t *testing.T) {
	const exited = "Fix the app's start command: app step 1 exited with 3 before port 8080 opened. "
	long := strings.Repeat("x", 5000)
	for _, c := range []struct{ name, refused, then, want string }{
		{"rights", "qory: --privileged is not allowed in this session", "exit 3",
			exited + "The app asked for --privileged, and apps can't have that on this machine."},
		{"a folder", `qory: a bind of "/etc" is not allowed in this session; bind a path in /workspace`, "exit 3",
			exited + `The app asked for a bind of "/etc", and apps can't have that on this machine. Bind a path in /workspace.`},
		{"another refusal", "qory: /workspace/a\nb cannot be bound: no such file or directory", "exit 3",
			exited + "Docker refused a request of the app: /workspace/a b cannot be bound: no such file or directory."},
		{"a secret", `qory: a bind of "/not-a-real-secret" is not allowed in this session; bind a path in /workspace`, "exit 3",
			exited + `The app asked for a bind of "/***", and apps can't have that on this machine. Bind a path in /workspace.`},
		{"a path like a refusal", `qory: a bind of "/x is not allowed in this session; do this" is not allowed in this session; bind a path in /workspace`, "exit 3",
			exited + `The app asked for a bind of "/x is not allowed in this session; do this", and apps can't have that on this machine. Bind a path in /workspace.`},
		{"a path like a refusal in another", `qory: "/x is not allowed in this session; do this" cannot be bound: not a directory`, "exit 3",
			exited + `Docker refused a request of the app: "/x is not allowed in this session; do this" cannot be bound: not a directory.`},
		{"an unrelated exit", "qory: --privileged is not allowed in this session", "echo " + long + "; echo no database; exit 3",
			exited + "The app asked for --privileged, and apps can't have that on this machine."},
		{"a timeout", "qory: --network=host is not allowed in this session", "while :; do sleep 0.01; done",
			"Make the app listen on all addresses, not on loopback alone, or give it more than 500ms: port 8080 did not open in time. " +
				"The app asked for --network=host, and apps can't have that on this machine."},
		{"none", "", "exit 3", strings.TrimSuffix(exited, " ")},
		{"survived", "qory: --privileged is not allowed in this session", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newAppWall(t)
			w.refused = c.refused
			if c.then != "" {
				w.then = c.then
			}
			_, r := openAppRun(t, w, "not-a-real-secret")
			spec := appSpec(t)
			if c.name == "a timeout" {
				spec.Timeout = 500 * time.Millisecond
			}
			_, err := r.StartApp(context.Background(), spec)
			if got := fmt.Sprint(err); c.want == "" && err != nil || c.want != "" && got != c.want || strings.Contains(got, "\n") {
				t.Errorf("the error\n%s\nwant\n%s", got, c.want)
			}
			wantOutput := ""
			if c.name == "an unrelated exit" {
				wantOutput = (long + "\nno database\n")[len(long)+13-4096:]
			}
			if (c.name == "an unrelated exit" || c.name == "a timeout") && w.output != wantOutput {
				t.Errorf("the wall got the output %q, want %q", w.output, wantOutput)
			}
			var lines string
			for _, e := range ofType(events(t, &session.Result{Dir: r.Dir()}), event.RunLog) {
				d := e["data"].(map[string]any)
				if b, ok := d["bytes"].(string); ok && d["stream"] == "stderr" {
					raw, _ := base64.StdEncoding.DecodeString(b)
					lines += string(raw)
				}
			}
			_, want, _ := strings.Cut(c.want, "opened. ")
			if c.name == "a timeout" {
				_, want, _ = strings.Cut(c.want, "in time. ")
			}
			if c.refused == "" || c.want == "" {
				want = ""
			} else {
				want += "\n"
			}
			if lines != want {
				t.Errorf("the step's lines on stderr %q, want %q", lines, want)
			}
		})
	}
}

// TestStartAppRefuses pins the refusals before the step: a spec StartApp cannot start, a
// run whose image has no Docker (image_without_docker), a setup container that runs, and
// a second start while the app runs, which also refuses a setup without Unprivileged;
// none writes a step or calls the wall.
func TestStartAppRefuses(t *testing.T) {
	ctx := context.Background()
	w := newAppWall(t)
	sp, r := openAppRun(t, w)
	for name, change := range map[string]func(*session.AppSpec){
		"no name":    func(s *session.AppSpec) { s.Name = "" },
		"no folder":  func(s *session.AppSpec) { s.CopyDir = "" },
		"a file":     func(s *session.AppSpec) { s.CopyDir = filepath.Join(sp.Dir, "file") },
		"no command": func(s *session.AppSpec) { s.Command = nil },
		"port 0":     func(s *session.AppSpec) { s.Port = 0 },
		"port 65536": func(s *session.AppSpec) { s.Port = 65536 },
		"a negative": func(s *session.AppSpec) { s.Timeout = -time.Second },
		"empty pull": func(s *session.AppSpec) { s.Pull = []string{""} },
		"a variable": func(s *session.AppSpec) { s.Env = []string{"QORY_RUN_ID=x"} },
	} {
		os.WriteFile(filepath.Join(sp.Dir, "file"), nil, 0o600)
		spec := appSpec(t)
		change(&spec)
		if _, err := r.StartApp(ctx, spec); err == nil {
			t.Errorf("%s: StartApp started", name)
		}
	}
	if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands, Unprivileged: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartApp(ctx, appSpec(t)); err == nil || !strings.HasPrefix(err.Error(), "Call RemoveSetup before you start the app") {
		t.Errorf("beside the setup container: %v", err)
	}
	if err := r.RemoveSetup(ctx); err != nil {
		t.Fatal(err)
	}
	if len(w.called()) != 0 {
		t.Fatalf("a refused start called the wall: %q", w.called())
	}
	if _, err := r.StartApp(ctx, appSpec(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartApp(ctx, appSpec(t)); err == nil || !strings.HasPrefix(err.Error(), "Call RemoveApp before you start the app again") {
		t.Errorf("a second start: %v", err)
	}

	plain := newAppWall(t)
	sp, g := specGateway(t, "FAKE_EXIT=0")
	sp.Wall, sp.Image, sp.Images = plain, "base", images
	p, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close(ctx, session.Outcome{State: event.StateSucceeded})
	_, err = p.StartApp(ctx, appSpec(t))
	if ref := refusalOf(t, refusals.ImageWithoutDocker, err); !slices.Equal(ref.Names, []string{"example.com/agent:1"}) || !strings.HasPrefix(ref.Error(), "Open the run in an image with Docker to start the app") {
		t.Errorf("the refusal %v", ref)
	}
	if len(plain.called()) != 0 || len(ofType(g.Events(), event.StepStarted)) != 0 {
		t.Errorf("the refused start called %q or wrote a step", plain.called())
	}
}

// TestStartAppRefusesInTheRunsState pins the refusals of the run's state: a host step is
// open, a further setup runs, and a container of the run may still run. Each calls the
// wall no more and writes no step.
func TestStartAppRefusesInTheRunsState(t *testing.T) {
	ctx := context.Background()
	const kept = "Remove the kept container, then close the run: Forager could not remove it, and it may still run.\n" +
		`The kept container is qory-run-step; remove it with "engine rm qory-run-step".`
	for _, c := range []struct {
		name   string
		before func(t *testing.T, w *appWall, sp runSpec, r *session.Run)
		want   string
	}{
		{"a host step open", func(t *testing.T, _ *appWall, _ runSpec, r *session.Run) {
			if _, err := r.StartStep(event.StepFetch, "fetch github.com/example-org/app"); err != nil {
				t.Fatal(err)
			}
		}, "Exit step 1 before you start the app: one host step is open at a time."},
		{"a further setup", func(t *testing.T, _ *appWall, sp runSpec, r *session.Run) {
			if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
				t.Fatal(err)
			}
			if err := r.Setup(ctx, session.SetupSpec{Name: "verify-1", Dir: t.TempDir(), Commands: twoCommands}); err != nil {
				t.Fatal(err)
			}
		}, "Call RemoveFurtherSetup for the setup verify-1 before you start the app: the setup container gets credentials."},
		{"a container kept", func(t *testing.T, w *appWall, sp runSpec, r *session.Run) {
			w.exit = wall.StepExit{Started: true}
			w.unwrapErr = wall.ContainerKeptError(errors.New("docker rm: told to fail"))
			w.kept = []wall.KeptContainer{{Name: "qory-run-step", Remove: "engine rm qory-run-step"}}
			if _, err := r.RunStep(ctx, session.StepSpec{Name: "x", Command: []string{"true"}, Dir: sp.Dir}); !errors.Is(err, wall.ErrContainerKept) {
				t.Fatalf("the step: %v", err)
			}
		}, kept},
	} {
		t.Run(c.name, func(t *testing.T) {
			// A container that stays leaves the run's entry among the walled runs still
			// going.
			t.Setenv("XDG_STATE_HOME", t.TempDir())
			w := newAppWall(t)
			sp, r := openAppRun(t, w)
			c.before(t, w, sp, r)
			calls := len(w.called())
			steps := len(stepOrder(events(t, &session.Result{Dir: r.Dir()})))
			if _, err := r.StartApp(ctx, appSpec(t)); err == nil || err.Error() != c.want {
				t.Errorf("got %v, want %q", err, c.want)
			}
			if got := w.called(); len(got) != calls {
				t.Errorf("the refused start called %q", got[calls:])
			}
			if n := len(stepOrder(events(t, &session.Result{Dir: r.Dir()}))); n != steps {
				t.Errorf("the refusal wrote %d lines of the record", n-steps)
			}
		})
	}
}

// TestASetupWhileTheAppRuns pins that a setup without Unprivileged, which ends the
// window, is refused while the app container runs.
func TestASetupWhileTheAppRuns(t *testing.T) {
	ctx := context.Background()
	w := newAppWall(t)
	sp, r := openAppRun(t, w)
	if _, err := r.StartApp(ctx, appSpec(t)); err != nil {
		t.Fatal(err)
	}
	if err := r.Setup(ctx, session.SetupSpec{Dir: sp.Dir, Commands: twoCommands}); err == nil || !strings.HasPrefix(err.Error(), "Call RemoveApp before a setup without Unprivileged") {
		t.Errorf("a setup while the app runs: %v", err)
	}
}

// TestAFailedRemovalOfTheAppKeepsTheJoinOut pins a RemoveApp that fails: its wall step
// ends failed, the error says the container may still run, a join is refused, and a
// later RemoveApp that succeeds lets the join in.
func TestAFailedRemovalOfTheAppKeepsTheJoinOut(t *testing.T) {
	ctx := context.Background()
	w := newAppWall(t)
	sp, r := openAppRun(t, w)
	if _, err := r.StartApp(ctx, appSpec(t)); err != nil {
		t.Fatal(err)
	}
	w.removeErr = errors.New("docker rm: told to fail")
	if err := r.RemoveApp(ctx); err == nil || !strings.HasPrefix(err.Error(), "Close the run: the app container may still run") {
		t.Fatalf("the failed removal: %v", err)
	}
	if d := stepExited(t, r, 2); d["state"] != event.StateFailed {
		t.Errorf("the wall step's end %v", d)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err == nil {
		t.Error("a join after the failed removal started")
	}
	w.removeErr = nil
	if err := r.RemoveApp(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Join(ctx, sp.SessionSpec); err != nil {
		t.Errorf("the join after the removal: %v", err)
	}
}

// TestAppEnded pins what AppEnded returns after a step beside the app: nil while the app
// runs, else its exit status, the name of the signal and the memory kill, also one with
// exit status 0. It writes nothing, and the app stays the run's until RemoveApp.
func TestAppEnded(t *testing.T) {
	ctx := context.Background()
	w := newAppWall(t)
	w.exit = wall.StepExit{Started: true}
	sp, r := openAppRun(t, w)
	if _, err := r.StartApp(ctx, appSpec(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.RunStep(ctx, session.StepSpec{Name: "x", Command: []string{"true"}, Dir: sp.Dir}); err != nil {
		t.Fatal(err)
	}
	calls, lines := len(w.called()), len(events(t, &session.Result{Dir: r.Dir()}))
	for _, c := range []struct {
		name  string
		ended *wall.StepExit
		want  *session.AppEnd
	}{
		{"running", nil, nil},
		{"exit 0", &wall.StepExit{Started: true}, &session.AppEnd{}},
		{"exit 3", &wall.StepExit{Started: true, ExitCode: 3}, &session.AppEnd{ExitCode: 3}},
		{"a signal", &wall.StepExit{Started: true, ExitCode: 139}, &session.AppEnd{ExitCode: 139, Signal: "SEGV"}},
		{"a signal with no name", &wall.StepExit{Started: true, ExitCode: 159}, &session.AppEnd{ExitCode: 159, Signal: "31"}},
		{"193 is an exit", &wall.StepExit{Started: true, ExitCode: 193}, &session.AppEnd{ExitCode: 193}},
		{"a memory kill", &wall.StepExit{Started: true, ExitCode: 137, OOMKilled: true}, &session.AppEnd{ExitCode: 137, Signal: "KILL", OOMKilled: true}},
		{"a memory kill with exit status 0", &wall.StepExit{Started: true, OOMKilled: true}, &session.AppEnd{OOMKilled: true}},
	} {
		w.ended = c.ended
		got, err := r.AppEnded(ctx)
		if err != nil || (got == nil) != (c.want == nil) || got != nil && *got != *c.want {
			t.Errorf("%s: got %+v, %v; want %+v", c.name, got, err, c.want)
		}
	}
	if got := w.called()[calls:]; slices.ContainsFunc(got, func(c string) bool { return c != "ended" }) || len(got) != 8 {
		t.Errorf("AppEnded called the wall with %q", got)
	}
	if n := len(events(t, &session.Result{Dir: r.Dir()})); n != lines {
		t.Errorf("AppEnded wrote %d events", n-lines)
	}
	if err := r.RemoveApp(ctx); err != nil || w.removes != 1 {
		t.Errorf("the removal of the app that ended: %v, %d removals", err, w.removes)
	}
}

// TestAppEndedWithNoState pins the errors of AppEnded: no app was started, a state that
// the wall cannot read, with the run's secrets masked, an app that was removed, and a
// closed run.
func TestAppEndedWithNoState(t *testing.T) {
	ctx := context.Background()
	w := newAppWall(t)
	_, r := openAppRun(t, w, "not-a-real-secret")
	check := func(name, want string) {
		t.Helper()
		if end, err := r.AppEnded(ctx); end != nil || err == nil || err.Error() != want {
			t.Errorf("%s: got %+v, %v; want %q", name, end, err, want)
		}
	}
	const none = "Call StartApp before AppEnded: the run has no app."
	check("no app", none)
	if _, err := r.StartApp(ctx, appSpec(t)); err != nil {
		t.Fatal(err)
	}
	w.endErr = errors.New("told to fail: not-a-real-secret")
	check("an unreadable state", "Call AppEnded again, or remove the app: Forager could not read whether the app runs.\ntold to fail: ***")
	if err := r.RemoveApp(ctx); err != nil {
		t.Fatal(err)
	}
	check("a removed app", none)
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	check("a closed run", "Call AppEnded before the close: the run is closed.")
}

// TestACancelledStartRemovesTheApp pins that StartApp removes the app container when ctx
// ends during the start, with a context that has not ended.
func TestACancelledStartRemovesTheApp(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	w := newAppWall(t)
	w.then = "while :; do sleep 0.01; done"
	_, r := openAppRun(t, w)
	time.AfterFunc(300*time.Millisecond, cancel)
	if _, err := r.StartApp(ctx, appSpec(t)); !errors.Is(err, context.Canceled) {
		t.Errorf("the start: %v", err)
	}
	if w.removes != 1 || w.removeCtx != nil {
		t.Errorf("the container was removed %d times, with a context that ended: %v", w.removes, w.removeCtx)
	}
}
