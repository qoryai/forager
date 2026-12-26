package e2e_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/e2e"
	"github.com/qoryai/forager/wall"
)

// TestDockerNestedUnderRuncInAPod checks nested Docker under runc in a pod with a user
// namespace, beside the suite of [TestDockerNestedConforms], which runs there too: the
// agent has no capability; the root of its container has the engine's default ones and
// the three that wall/nest-runtimes.json adds; that root cannot mount binfmt_misc, which
// the node must block, since its handlers would apply to the pod's processes; and the
// helper refuses to start in the user namespace that --outer-userns names; and the app
// container has the filter, [appInAPod]. It is skipped unless QORY_WALL_RUNTIME is runc and root here is not the machine's root.
// QORY_WALL_NESTED_IMAGE is the image, as for the suite.
func TestDockerNestedUnderRuncInAPod(t *testing.T) {
	if rt := os.Getenv("QORY_WALL_RUNTIME"); rt != "runc" {
		t.Skipf("needs QORY_WALL_RUNTIME=runc in a pod with a user namespace; it is %q", rt)
	}
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if f := strings.Fields(string(uidMap)); err != nil || len(f) < 3 || f[0] != "0" || f[1] == "0" {
		t.Skipf("needs a pod with a user namespace; the uid map here is %q, %v", uidMap, err)
	}
	image := os.Getenv("QORY_WALL_NESTED_IMAGE")
	if image == "" {
		image = nestedImage
	}
	command, helper := relayEngine(t)
	output := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(command, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%q: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	dir := t.TempDir()
	r := startEnclosureWith(t, command, helper, wall.Request{Image: image, Runtime: "runc", Docker: true}, dir, []wall.Mount{{Path: dir}},
		"-c", "grep ^Cap /proc/self/status > caps.new && mv caps.new caps && sleep 120")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	wait := r.start(ctx, t)
	stopped := false
	stop := func() string {
		stopped = true
		cancel()
		return wait()
	}
	defer func() {
		if !stopped {
			stop()
		}
	}()
	var agent []byte
	for {
		if agent, err = os.ReadFile(filepath.Join(dir, "caps")); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("the agent did not start:\n%s", stop())
		case <-time.After(200 * time.Millisecond):
		}
	}

	t.Run("the agent has no capability", func(t *testing.T) {
		lines := strings.Split(strings.TrimSpace(string(agent)), "\n")
		if len(lines) != 5 {
			t.Fatalf("the agent's capabilities: %q", agent)
		}
		for _, l := range lines {
			if !strings.HasSuffix(l, "\t0000000000000000") {
				t.Errorf("the agent has %s", l)
			}
		}
	})
	t.Run("the container's root has the engine's capabilities and three more", func(t *testing.T) {
		bounding := func(status string) uint64 {
			t.Helper()
			_, v, _ := strings.Cut(status, "CapBnd:\t")
			v, _, _ = strings.Cut(v, "\n")
			n, err := strconv.ParseUint(v, 16, 64)
			if err != nil {
				t.Fatalf("no bounding set in %q", status)
			}
			return n
		}
		const netAdmin, sysPtrace, sysAdmin = 1 << 12, 1 << 19, 1 << 21
		plain := bounding(output("run", "--rm", "--runtime", "runc", "--entrypoint", "cat", image, "/proc/self/status"))
		got := bounding(output("exec", "--user", "0:0", r.container, "cat", "/proc/self/status"))
		if want := plain | netAdmin | sysPtrace | sysAdmin; got != want {
			t.Errorf("the root's bounding set is %x, want %x", got, want)
		}
	})
	t.Run("the container's root cannot mount binfmt_misc", func(t *testing.T) {
		// The mount of a tmpfs shows that this root can mount at all.
		output("exec", "--user", "0:0", r.container, "sh", "-c", "mkdir /run/mnt && mount -t tmpfs tmpfs /run/mnt && umount /run/mnt")
		if out, err := exec.Command(command, "exec", "--user", "0:0", r.container, "mount", "-t", "binfmt_misc", "binfmt_misc", "/run/mnt").CombinedOutput(); err == nil {
			t.Errorf("the mount worked; block binfmt_misc on the node: %s", out)
		}
	})
	t.Run("the helper refuses the user namespace it gets", func(t *testing.T) {
		link, err := os.Readlink("/proc/self/ns/user")
		if err != nil {
			t.Fatal(err)
		}
		id := strings.Trim(link, "user:[]")
		run := func(outer ...string) (string, error) {
			args := []string{"run", "--rm", "--runtime", "runc", "--user", "0:0", "--mount", "type=bind,src=" + helper + ",dst=/walltest,readonly", "--entrypoint", "/walltest", image}
			args = append(append(append(args, e2e.NestArgs...), "--no-daemon"), outer...)
			out, err := exec.Command(command, append(args, "--user", "1000:1000", "--", "true")...).CombinedOutput()
			return string(out), err
		}
		if out, err := run(); err != nil {
			t.Errorf("without --outer-userns: %v: %s", err, out)
		}
		if out, err := run("--outer-userns", id); err == nil || !strings.Contains(out, "no separate user namespace") {
			t.Errorf("with --outer-userns %s: %v: %s", id, err, out)
		}
	})
	t.Run("the app container's Docker has the filter", func(t *testing.T) { appInAPod(t, command, helper, image) })
}

// appInAPod starts an app container as [session.Run.StartApp] does and checks, from the
// app's command, after a pull before and one after the daemon's second start: it has no
// capability; its Docker answers and makes a network; it owns the copy of its files, in a
// mount that no program of the image can be hard-linked into, and may bind it; it reaches
// neither the daemon's socket nor its folder; and a bind outside /workspace and
// --privileged are refused, the last of which the wall reads after the container ended.
func appInAPod(t *testing.T, command, helper, image string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	w := &wall.Docker{Command: command, Helper: helper, RelayArgs: e2e.RelayArgs, NestArgs: e2e.NestArgs}
	enc, err := w.Prepare(ctx, wall.Request{RunID: fmt.Sprintf("walltest-app-%d", os.Getpid()), Image: image, Runtime: "runc", Docker: true})
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close(context.Background())
	app, ok := enc.(interface {
		CreateApp(context.Context, wall.Launch, []string) (wall.Launch, error)
		AppPulled(context.Context) ([]wall.AppPull, error)
		PullApp(context.Context, []string) ([]wall.AppPull, error)
		CopyApp(context.Context, string) error
		AppRefused(context.Context, string) (string, error)
	})
	if !ok {
		t.Fatal("the Docker wall has no app container")
	}
	proxy, err := net.Listen("tcp", enc.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	// Every request ends without an answer, so each pull fails: the daemon starts again
	// after the first all the same.
	go func() {
		for {
			c, err := proxy.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	const missing = "denied.example/app:1"
	const script = `grep ^Cap /proc/self/status
docker network create made >/dev/null && echo network
docker -H unix:///run/qory/dockerd/docker.sock version >/dev/null 2>&1 || echo no-daemon-socket
ls /run/qory/dockerd >/dev/null 2>&1 || echo no-folder
stat -c 'owner %u' /workspace /workspace/copied && echo more >> /workspace/copied && echo written
ln /bin/sh /workspace/sh 2>&1 | grep -io 'cross-device link'
docker create -v /workspace:/w denied.example/app:1 2>&1
docker create -v /etc:/e denied.example/app:1 2>&1
docker create --privileged denied.example/app:1 2>&1
exit 3`
	launch, err := app.CreateApp(ctx, wall.Launch{Command: "sh", Args: []string{"-c", script}, Proxy: proxy.Addr().String(), ProxyToken: relaySecret}, []string{missing})
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	cmd := exec.CommandContext(ctx, launch.Command, launch.Args...)
	cmd.Env, cmd.Stdout, cmd.Stderr = launch.Env, &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pulls := [2][]wall.AppPull{}
	if pulls[0], err = app.AppPulled(ctx); err == nil {
		pulls[1], err = app.PullApp(ctx, []string{missing})
	}
	files := t.TempDir()
	if err == nil {
		err = os.WriteFile(filepath.Join(files, "copied"), nil, 0o600)
	}
	if err == nil {
		err = app.CopyApp(ctx, files)
	}
	if err != nil {
		cancel()
		cmd.Wait()
		t.Fatalf("the app container: %v\n%s", err, out.String())
	}
	cmd.Wait()
	for _, p := range pulls {
		if len(p) != 1 || p[0].Image != missing || p[0].Error == "" || strings.Contains(p[0].Error, "qory:") {
			t.Errorf("the pulls: %+v; want one that got no answer", p)
		}
	}
	if code := cmd.ProcessState.ExitCode(); code != 3 {
		t.Errorf("the app exited with %d, want 3", code)
	}
	if n := strings.Count(out.String(), "\t0000000000000000\n"); n != 5 {
		t.Errorf("%d of the app's 5 capability sets are empty", n)
	}
	for _, want := range []string{"network\n", "no-daemon-socket\n", "no-folder\n",
		fmt.Sprintf("owner %[1]d\nowner %[1]d\nwritten\n", os.Getuid()), "ross-device link\n",
		`qory: a bind of "/etc" is not allowed in this session; bind a path in /workspace`, "qory: --privileged is not allowed in this session"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the app's output lacks %q", want)
		}
	}
	if strings.Contains(out.String(), `a bind of "/workspace"`) {
		t.Error("the app cannot bind /workspace")
	}
	if got, err := app.AppRefused(ctx, ""); err != nil || got != "qory: --privileged is not allowed in this session" {
		t.Errorf("the last refusal: %q, %v", got, err)
	}
	if t.Failed() {
		t.Logf("the app's output:\n%s", out.String())
	}
}
