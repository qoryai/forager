package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// modeAppGet is the program of a step container that reaches the app container,
// [appGet].
const modeAppGet = "app-get"

// serviceAddrVar, when set, is the address the service of modeService listens on, in
// place of every address at setupServicePort.
const serviceAddrVar = "PROBE_SERVICE_ADDR"

// What the app's service and the service of the container the app starts answer.
const (
	appLine   = "the app"
	innerLine = "the app's container"
)

// appGet prints whether HTTP_PROXY is set, NO_PROXY, then for each URL of args the
// body of a GET through Go's client, which takes the proxy from the environment, or
// the error, each on a line.
func appGet(args []string) int {
	proxy := "unset"
	if os.Getenv("HTTP_PROXY") != "" {
		proxy = "set"
	}
	fmt.Printf("proxy %s\nno_proxy %s\n", proxy, os.Getenv("NO_PROXY"))
	c := &http.Client{Timeout: 10 * time.Second}
	for _, u := range args {
		res, err := c.Get(u)
		if err != nil {
			fmt.Println("error:", err)
			continue
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		fmt.Println(string(b))
	}
	return 0
}

// appScript is the app's start command: it prints its own Uid, Gid, capability and
// NoNewPrivs lines of /proc/<pid>/status, whether /workspace/link is a link,
// whether the step's folder is there, whether the app's user owns the copied files and
// can write in /workspace, whether its daemon started again after the pull of image,
// as its events contain no pull of it, and whether they contain the pull of later;
// whether its daemon pulls image again; then it starts a container of the pulled image
// that publishes the service at port 8081, and serves appLine at setupServicePort.
// It binds a copy of the probe in /workspace, since under runc the app's Docker binds no
// path outside it.
// The events end a second after the script reads the time, as --until takes whole
// seconds and the pull of later may be in the current one.
func appScript(o Options, image, later, stepDir string) string {
	return `set -e
grep -E '^(Uid|Gid|Cap(Inh|Prm|Eff|Bnd|Amb)|NoNewPrivs):' /proc/$$/status
cd /workspace
if [ -L link ]; then echo link; else echo no-link; fi
if [ -e ` + stepDir + ` ]; then echo seen; else echo unseen; fi
if [ -O index ] && : > written 2>/dev/null; then echo owned; else echo not-owned; fi
pulls=$(docker events --since 1h --until "$(($(date +%s) + 1))" --filter type=image --filter event=pull --format '{{.Actor.ID}}')
case "$pulls" in *'` + image + `'*) echo same-daemon;; *) echo restarted;; esac
case "$pulls" in *'` + later + `'*) echo pulled-later;; *) echo not-pulled-later;; esac
if docker pull ` + image + ` >/dev/null 2>&1; then echo pulled-again; else echo no-pull; fi
cp ` + o.Probe + ` probe
docker run --detach --publish 8081:` + setupServicePort + ` --mount type=bind,src=/workspace/probe,dst=/probe,readonly --env ` + serviceLineVar + `="` + innerLine + `" --entrypoint /probe ` + image + ` ` + modeService + ` >/dev/null
exec ` + o.Probe + ` ` + modeService
}

// appContainers checks, with nested Docker, the app container of
// (*session.Run).StartApp: its daemon pulls a private image with the run's credential
// and starts again before the app's files arrive, then pulls an image of a registry on
// another host with no credential, after the window opens, and the app pulls nothing
// more with the credential; a step reaches the app at qory-app:<port>, and a container the app starts with a
// published port, with the proxy variables set; the app has its files, owned by its
// user, with a link as a link, and not the step's folder; a join is refused while it
// runs; an image on a host the policy refuses, an app that exits, one that listens
// on loopback alone and, under runc, one that asks for full rights each end the start;
// AppEnded returns nil beside the app that runs, and the exit status of one that exits
// after its port opened; and after RemoveApp nothing of either is left.
func appContainers(t *testing.T, o Options) {
	const name = "the app container pulls with the run's credential and serves the steps"
	switch {
	case !o.Docker:
		t.Run(name, func(t *testing.T) {
			t.Skip("the image has no Docker inside; the run of the suite with nested Docker checks this")
		})
	case o.Registry.Push == "" || o.Registry.Open == "" || len(o.Recorders) != 3 || !o.Setup:
		t.Run(name, func(t *testing.T) {
			Skip(t, "the adapter's test gives no Registry with Open, no Recorders or no step container: the run's proxy trusts the registry's front by the recorders' authority")
		})
	default:
		t.Run(name, func(t *testing.T) { appContainer(t, o) })
	}
}

// appContainer is [appContainers]'s case.
func appContainer(t *testing.T, o Options) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	dir, runs, files := t.TempDir(), filepath.Join(t.TempDir(), "runs"), t.TempDir()
	if err := errors.Join(os.WriteFile(filepath.Join(files, "index"), []byte("app\n"), 0o644), os.Symlink("index", filepath.Join(files, "link")),
		os.Chmod(files, 0o755), os.Chmod(filepath.Join(files, "index"), 0o644), os.Chmod(dir, 0o777)); err != nil {
		t.Fatal(err)
	}
	front, _, _ := strings.Cut(o.Registry.Push, ":")
	open, _, _ := strings.Cut(o.Registry.Open, ":")
	t.Setenv(registryTokenVar, registryToken)
	runID := event.NewRunID()
	// The path rule makes the run's proxy answer the open front with the run's
	// authority, which the app container's daemon trusts, and record each request.
	g, closeGateway := startGateway(t, gateway.Config{Version: "walltest", Server: variablesServer(t, nil),
		Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{front, open}, Paths: map[string][]string{open: {"/v2/*"}}},
			Credentials: []gateway.PolicyCredential{{Name: registryCred}}},
		Credentials: []gateway.Credential{{Name: registryCred, Env: registryTokenVar, Hosts: []string{front}, Scheme: "bearer"}}}, runs)
	defer closeGateway()
	r, err := session.Open(ctx, session.OpenSpec{RunsDir: runs, Gateway: g, Wall: o.Wall, Image: o.Image, StartImage: "suite",
		Images: []session.Image{{Name: "suite", Ref: o.Image, Runtime: o.Runtime, Docker: true}}, RunID: runID, ForagerVersion: "walltest"})
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1})
		}
	}()
	image, later := o.Registry.Push+"/"+o.Registry.Base, o.Registry.Open+"/"+o.Registry.Base
	start := func(t *testing.T, spec session.AppSpec) (*session.AppResult, *session.AppError) {
		t.Helper()
		spec.Name, spec.CopyDir = "app start/first", files
		res, err := r.StartApp(ctx, spec)
		var appErr *session.AppError
		if err != nil && !errors.As(err, &appErr) {
			t.Fatalf("StartApp: %v", err)
		}
		return res, appErr
	}

	t.Run("an image on a host the policy refuses does not pull", func(t *testing.T) {
		_, e := start(t, session.AppSpec{Command: []string{"sh", "-c", "exit 0"}, Port: 8080, Timeout: time.Minute, Pull: []string{"denied.example/app:1"}})
		if e == nil || e.PullFailed != "denied.example/app:1" {
			t.Errorf("the start: %+v", e)
		}
	})
	t.Run("an app that exits before its port opens fails", func(t *testing.T) {
		_, e := start(t, session.AppSpec{Command: []string{"sh", "-c", "echo starting; exit 3"}, Port: 8080, Timeout: time.Minute})
		if e == nil || e.ExitCode != 3 || !strings.Contains(string(e.Output), "starting") {
			t.Errorf("the start: %+v", e)
		}
	})
	if o.Runtime == "runc" {
		t.Run("an app that asks for full rights fails, and the error and the step say so", func(t *testing.T) {
			_, e := start(t, session.AppSpec{Command: []string{"docker", "run", "--privileged", "denied.example/app:1"}, Port: 8080, Timeout: time.Minute})
			const want = "The app asked for --privileged, and apps can't have that on this machine."
			if e == nil || !strings.HasSuffix(e.Error(), "opened. "+want) {
				t.Fatalf("the start: %v", e)
			}
			// The gateway writes the record, and may do so after the start returned.
			said := false
			for deadline := time.Now().Add(10 * time.Second); !said && time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
				record, err := os.ReadFile(filepath.Join(r.Dir(), "events.jsonl"))
				if err != nil {
					t.Fatal(err)
				}
				for _, line := range strings.Split(strings.TrimSpace(string(record)), "\n") {
					var ev struct {
						Data struct{ Bytes []byte }
					}
					// Another event may have a member bytes of another type.
					if json.Unmarshal([]byte(line), &ev) == nil {
						said = said || strings.HasPrefix(string(ev.Data.Bytes), want)
					}
				}
			}
			if !said {
				t.Errorf("no line of the step says %q", want)
			}
		})
	}
	// Taken after a start: the first start makes the run's image container and volume, kept until Close.
	var before []string
	if o.Leftovers != nil {
		if before, err = o.Leftovers(runID); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("an app that listens on loopback alone does not start", func(t *testing.T) {
		_, e := start(t, session.AppSpec{Command: []string{o.Probe, modeService}, Port: 8080, Timeout: 20 * time.Second,
			Env: []string{serviceAddrVar + "=127.0.0.1:" + setupServicePort}})
		if e == nil || !e.TimedOut {
			t.Errorf("the start: %+v", e)
		}
	})

	res, e := start(t, session.AppSpec{Command: []string{"sh", "-c", appScript(o, image, later, dir)}, Port: 8080, Timeout: 5 * time.Minute,
		Env: []string{serviceLineVar + "=" + appLine}, Pull: []string{later, image}})
	if e != nil {
		t.Fatalf("the app did not start: %+v\n%s", e, e.Output)
	}
	if res.Address != wall.AppAlias+":8080" || len(res.Pulled) != 2 || res.Pulled[0].Image != later || res.Pulled[1].Image != image ||
		!strings.HasPrefix(res.Pulled[0].Digest, "sha256:") || !strings.HasPrefix(res.Pulled[1].Digest, "sha256:") {
		t.Errorf("the result: %+v", res)
	}
	if want := "link\nunseen\nowned\nrestarted\npulled-later\nno-pull\n"; !strings.Contains(string(res.Output), want) {
		t.Errorf("the app's output:\n%s\nwant it to have:\n%s", res.Output, want)
	}
	// The suite's walls name no User, so the wall's user is this process's uid:gid.
	noCapabilities(t, "the app's command", string(res.Output))
	for _, id := range []struct {
		name string
		want int
	}{{"Uid:", os.Getuid()}, {"Gid:", os.Getgid()}} {
		want := strings.Repeat(" "+strconv.Itoa(id.want), 4)
		if !slices.ContainsFunc(strings.Split(string(res.Output), "\n"), func(l string) bool { return strings.Join(strings.Fields(l), " ") == id.name+want }) {
			t.Errorf("the app's command has no line %q, the wall's user:\n%s", id.name+want, res.Output)
		}
	}
	if _, err := r.Join(ctx, session.SessionSpec{Command: "sh", Args: []string{"-c", "true"}, Dir: dir, Exec: o.Exec, Stdin: strings.NewReader("")}); err == nil || !strings.HasPrefix(err.Error(), "Call RemoveApp before the join") {
		t.Errorf("a join while the app runs: %v", err)
	}
	step, err := r.RunStep(ctx, session.StepSpec{Name: "check app/1", Dir: dir, Timeout: time.Minute,
		Command: []string{stepProbeDir + "/bin/claude", modeAppGet, "http://" + res.Address + "/", "http://" + wall.AppAlias + ":8081/"},
		Mounts:  []wall.Mount{{Path: o.Install, ReadOnly: true, Target: stepProbeDir}}})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(step.Output)), "\n")
	if len(lines) != 4 || lines[0] != "proxy set" || !slices.Contains(strings.Split(strings.TrimPrefix(lines[1], "no_proxy "), ","), wall.AppAlias) ||
		lines[2] != appLine || lines[3] != innerLine {
		t.Errorf("the step got:\n%s\nwant the proxy set, %s in NO_PROXY, %q and %q", step.Output, wall.AppAlias, appLine, innerLine)
	}
	if end, err := r.AppEnded(ctx); end != nil || err != nil {
		t.Errorf("AppEnded while the app runs: %+v, %v", end, err)
	}
	// The relay starts again after the pulls, and with it its anonymous volume: the
	// suite's dind image declares VOLUME /var/lib/docker. So volumes are compared by
	// count, and the rest by name.
	remove := func() {
		t.Helper()
		if err := r.RemoveApp(ctx); err != nil {
			t.Fatal(err)
		}
		if o.Leftovers == nil {
			return
		}
		after, err := o.Leftovers(runID)
		isVolume := func(s string) bool { return strings.HasPrefix(s, "volume ") }
		named := func(l []string) []string {
			return slices.Sorted(slices.Values(slices.DeleteFunc(slices.Clone(l), isVolume)))
		}
		volumes := func(l []string) int { return len(l) - len(named(l)) }
		if err != nil || !slices.Equal(named(after), named(before)) || volumes(after) != volumes(before) {
			t.Errorf("before the app the run had %q, and after its removal %q; want the same containers and networks, and as many volumes (%v)", before, after, err)
		}
	}
	remove()
	// The app exits by itself 5 seconds after it starts the service.
	if _, e := start(t, session.AppSpec{Command: []string{"sh", "-c", o.Probe + " " + modeService + " & sleep 5; exit 3"}, Port: 8080, Timeout: time.Minute}); e != nil {
		t.Fatalf("the app that exits later did not start: %+v\n%s", e, e.Output)
	}
	var end *session.AppEnd
	for deadline := time.Now().Add(time.Minute); end == nil && err == nil && time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		end, err = r.AppEnded(ctx)
	}
	if err != nil || end == nil || *end != (session.AppEnd{ExitCode: 3}) {
		t.Errorf("AppEnded after the app exited with 3: %+v, %v", end, err)
	}
	remove()
	if _, err := r.Join(ctx, session.SessionSpec{Command: "sh", Args: []string{"-c", "true"}, Dir: dir, Exec: o.Exec, Stdin: strings.NewReader("")}); err != nil {
		t.Errorf("the join after RemoveApp: %v", err)
	}
	closed = true
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	// The pull of image went through the run's proxy, which set the credential the front
	// needs; the pull of later came after it, and got no credential.
	record, err := os.ReadFile(filepath.Join(r.Dir(), "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	pulled, lastFront, firstOpen, openCredential, openAnswered := false, -1, -1, false, false
	for i, line := range strings.Split(strings.TrimSpace(string(record)), "\n") {
		var ev struct {
			Type string         `json:"type"`
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Type != "dev.qory.run.egress" {
			continue
		}
		switch ev.Data["host"] {
		case front:
			if ev.Data["credential"] == registryCred {
				lastFront = i
				pulled = pulled || fmt.Sprint(ev.Data["status"]) == "200"
			}
		case open:
			if firstOpen < 0 {
				firstOpen = i
			}
			openCredential = openCredential || ev.Data["credential"] != nil && ev.Data["credential"] != ""
			openAnswered = openAnswered || fmt.Sprint(ev.Data["status"]) == "200"
		}
	}
	if !pulled {
		t.Errorf("the record has no request to %s with the credential %s answered 200", front, registryCred)
	}
	if !openAnswered || openCredential || firstOpen < lastFront {
		t.Errorf("the requests to %s: answered 200 %v, with a credential %v, first at line %d, after the last with the credential at line %d", open, openAnswered, openCredential, firstOpen+1, lastFront+1)
	}
}
