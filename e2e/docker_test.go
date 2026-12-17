package e2e_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/e2e"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/wall"
)

func TestMain(m *testing.M) {
	e2e.Main()
	os.Exit(m.Run())
}

// TestDockerConforms runs the suite against the Docker adapter and whatever engine the
// docker command reaches, and then the adapter's own checks of its relay.
// QORY_WALL_COMMAND names another command, podman say, and QORY_WALL_IMAGE another image
// with a shell.
func TestDockerConforms(t *testing.T) {
	image := os.Getenv("QORY_WALL_IMAGE")
	if image == "" {
		image = "ghcr.io/qoryai/ci-images:busybox-stable@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
	}
	conform(t, image, "", false)
	t.Run("the relay runs no health check", relayRunsNoHealthCheck)
	t.Run("the relay listens on the inside network alone", relayListensInsideAlone)
	t.Run("the relay takes a connection from the inside network alone", relayTakesInsideAlone)
	t.Run("a read-only file over a writable target stays", readOnlyFileOverWritableTarget)
	t.Run("a target through a link in the image is refused", targetThroughImageLink)
	t.Run("a read-only target below a sticky directory of the image is bound", readOnlyTargetBelowSticky)
	t.Run("a read-only file at /etc/codex/hooks.json stays as it is", codexHooksFileStays)
	t.Run("the agent's user and group have names", agentUserHasNames)
	t.Run("the session's environment file holds the image's and the launch's values", sessionEnvFile)
	t.Run("an enclosure closed and prepared again under its run id runs", preparedAgain)
}

// TestDockerNestedConforms runs the suite against an image with a Docker of the agent's
// own, started under the runtime set in QORY_WALL_RUNTIME, such as sysbox-runc, which the
// engine must have. QORY_WALL_NESTED_IMAGE defines the image, one that contains dockerd
// and the docker command; without QORY_WALL_RUNTIME, or with an engine before Docker
// Engine 28, the test is skipped.
func TestDockerNestedConforms(t *testing.T) {
	rt := os.Getenv("QORY_WALL_RUNTIME")
	if rt == "" {
		e2e.Skip(t, "QORY_WALL_RUNTIME names no runtime that runs nested Docker")
	}
	command := os.Getenv("QORY_WALL_COMMAND")
	if command == "" {
		command = "docker"
	}
	out, err := exec.Command(command, "version", "--format", `{{range .Server.Components}}{{if eq .Name "Engine"}}{{.Version}}{{end}}{{end}}`).Output()
	version := strings.TrimSpace(string(out))
	major, _, _ := strings.Cut(version, ".")
	if n, convErr := strconv.Atoi(major); err != nil || convErr != nil || n < 28 {
		e2e.Skip(t, fmt.Sprintf("nested Docker needs Docker Engine 28 or later; %s gives %q: %v", command, version, err))
	}
	image := os.Getenv("QORY_WALL_NESTED_IMAGE")
	if image == "" {
		image = "ghcr.io/qoryai/ci-images:docker-dind@sha256:0b6d18a4a222e71c88be6034926b4f6cde2fc33c2218643d03ccfddc65995470"
	}
	conform(t, image, rt, true)
}

// conform runs the suite with the adapter and the engine the docker command reaches.
func conform(t *testing.T, image, rt string, docker bool) {
	command := os.Getenv("QORY_WALL_COMMAND")
	if command == "" {
		command = "docker"
	}
	if out, err := exec.Command(command, "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		e2e.Skip(t, command+" reaches no engine: "+strings.TrimSpace(string(out)))
	}
	engine, err := exec.Command(command, "info", "--format", "{{.ID}}").Output()
	if err != nil {
		t.Fatal(err)
	}
	// The origin an allowed request reaches is a container of its own, because the proxy
	// of a walled run never dials this machine. An image with a Docker of its own need not
	// hold httpd, so the origin is then busybox.
	origin := image
	if docker {
		origin = "ghcr.io/qoryai/ci-images:busybox-stable@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"
	}
	helper := e2e.Helper(t)
	name := fmt.Sprintf("qory-walltest-origin-%d", os.Getpid())
	if out, err := exec.Command(command, "run", "--detach", "--rm", "--name", name, origin, "sh", "-c", "mkdir /w && echo ok > /w/index.html && httpd -f -p 8080 -h /w").CombinedOutput(); err != nil {
		t.Fatalf("the origin: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "rm", "--force", name).Run() })
	ip, err := exec.Command(command, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	// Three recorders, the helper in a busybox of its own each: the hosts of a runtime's
	// two credentials and a host with none.
	var recorders []e2e.Recorder
	for i := range 3 {
		name := fmt.Sprintf("qory-walltest-recorder-%d-%d", os.Getpid(), i)
		args := []string{"run", "--detach", "--name", name, "--mount", "type=bind,src=" + helper + ",dst=/walltest,readonly"}
		for _, kv := range e2e.RecorderEnv() {
			args = append(args, "--env", kv)
		}
		args = append(append(args, "--entrypoint", "/walltest", "ghcr.io/qoryai/ci-images:busybox-stable@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"), e2e.RecorderArgs...)
		if out, err := exec.Command(command, args...).CombinedOutput(); err != nil {
			t.Fatalf("a recorder: %v: %s", err, out)
		}
		t.Cleanup(func() { exec.Command(command, "rm", "--force", name).Run() })
		e2e.AwaitRecorder(t, command, name)
		ip, err := exec.Command(command, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).Output()
		if err != nil {
			t.Fatal(err)
		}
		recorders = append(recorders, e2e.Recorder{Host: strings.TrimSpace(string(ip)), Recorded: func() ([]byte, error) {
			return exec.Command(command, "exec", name, "cat", e2e.RecorderFile).Output()
		}})
	}
	volumes := func() map[string]bool {
		out, _ := exec.Command(command, "volume", "ls", "--quiet").Output()
		m := map[string]bool{}
		for _, v := range strings.Fields(string(out)) {
			m[v] = true
		}
		return m
	}
	before := volumes()
	// The engine is recorded first, as a session records it, so every command of the
	// adapter's runs with the recorded selection.
	w := &wall.Docker{Command: command, Helper: helper, RelayArgs: e2e.RelayArgs,
		NestArgs: e2e.NestArgs, HoldArgs: e2e.HoldArgs}
	if e := w.Engine(context.Background()); e.ID != strings.TrimSpace(string(engine)) {
		t.Fatalf("the engine recorded: %+v", e)
	}
	// With nested Docker the agent runs as the wall's user under the home of the
	// enclosure's root, which docker:dind keeps at mode 0700: the transcript cases run in
	// an image of the same with HOME at /tmp, which that user can reach.
	var homeImage string
	if docker {
		homeImage = fmt.Sprintf("qory-walltest-home:%d", os.Getpid())
		build := exec.Command(command, "build", "--quiet", "--tag", homeImage, "-")
		build.Stdin = strings.NewReader("FROM " + image + "\nENV HOME=/tmp\n")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("the image %s: %v: %s", homeImage, err, out)
		}
		t.Cleanup(func() { exec.Command(command, "image", "rm", homeImage).Run() })
	}
	// An image by reference runs with no Docker inside, so the run of the suite with one
	// leaves its cases to the run without.
	var reference, rootReference, unpublished, allow string
	var relayImage func(string) (string, error)
	// With one, the build join pushes the image it builds to a registry of the test's.
	var pushed e2e.Registry
	if docker {
		pushed = frontedRegistry(t, command, helper, origin)
	} else {
		reference, rootReference, unpublished, allow = referenceImages(t, command, image)
		relayImage = func(runID string) (string, error) {
			out, err := exec.Command(command, "inspect", "--format", "{{.Config.Image}}", "qory-"+runID+"-relay").Output()
			return strings.TrimSpace(string(out)), err
		}
	}
	e2e.Run(t, e2e.Options{
		Reference:     reference,
		RootReference: rootReference,
		Unpublished:   unpublished,
		Allow:         allow,
		RelayImage:    relayImage,
		Origin:        "http://" + strings.TrimSpace(string(ip)) + ":8080/",
		Wall:          w,
		Setup:         true,
		Image:         image,
		Runtime:       rt,
		Docker:        docker,
		HomeImage:     homeImage,
		EngineID:      strings.TrimSpace(string(engine)),
		Recorders:     recorders,
		Registry:      pushed,
		Forwarder:     []string{wall.HelperPath, "forward"},
		Exec:          append([]string{wall.HelperPath}, e2e.ExecArgs...),
		Probe:         wall.HelperPath,
		Install:       e2e.Install(t, helper),
		// A socket crosses a bind mount on a Linux host and not a virtual machine's file
		// share.
		Hooks: runtime.GOOS == "linux",
		Leftovers: func(runID string) ([]string, error) {
			var left []string
			for _, list := range [][]string{{"ps", "--all", "--quiet"}, {"network", "ls", "--quiet"}} {
				out, err := exec.Command(command, append(list, "--filter", "label=dev.qory.run="+runID)...).CombinedOutput()
				if err != nil {
					return nil, err
				}
				left = append(left, strings.Fields(string(out))...)
			}
			// The daemon's store inside is a volume of the run's, and goes with it.
			for v := range volumes() {
				if !before[v] {
					left = append(left, "volume "+v)
				}
			}
			return left, nil
		},
	})
	t.Run("the agent's container runs no health check", func(t *testing.T) { agentRunsNoHealthCheck(t, command, helper, image, rt, docker) })
	if docker {
		t.Run("the inside network's IPv6 subnet is isolated", func(t *testing.T) { insideHasIsolatedIPv6(t, command, helper, image, rt) })
		t.Run("a file written under nested Docker is not root's on this machine", func(t *testing.T) { nestedFileOwners(t, command, helper, image, rt) })
		for _, a := range readOnlyBindAttacks {
			t.Run("probe: a read-only bind under nested Docker, "+a.name, func(t *testing.T) { probeReadOnlyBind(t, command, helper, image, rt, a.name, a.args) })
		}
	} else {
		t.Run("no IPv6 inside but loopback's", func(t *testing.T) { insideHasNoIPv6(t, command, helper, image) })
		t.Run("the wall finds an image held by its digest with its registry gone, and Pull fails", func(t *testing.T) { heldWithoutRegistry(t, command, helper, image) })
		t.Run("Pull fetches an image by reference and its first container finds it", func(t *testing.T) { pullThenPrepare(t, command, helper, image) })
		t.Run("Pull refuses an image its registry does not have", func(t *testing.T) { pullMissing(t, command, helper, image) })
		t.Run("Pull hands the engine the token it gets, and a fresh one after a 401", func(t *testing.T) { pullWithToken(t, command, helper, image) })
		t.Run("under an engine proxy a missing machine's image fails the run", func(t *testing.T) { neverPullsMissing(t, command, helper, image) })
	}
}

// neverPullsMissing prepares enclosures with NeverPull, as for a run with an engine
// proxy, and wraps a launch: one whose relay's image the engine does not have, one whose
// run's image it does not have, and one with both held. The first two fail with the fix
// first and leave nothing; the engine pulls neither image, which has a name under
// .invalid, a domain that never resolves. The third wraps a docker run with --pull=never.
func neverPullsMissing(t *testing.T, command, helper, base string) {
	missing := fmt.Sprintf("qory-walltest-missing-%d.invalid/agent:none", os.Getpid())
	w := &wall.Docker{Command: command, Helper: helper, RelayArgs: e2e.RelayArgs}
	ctx := context.Background()
	for _, c := range []struct {
		name, image, relay string
		fails              bool
	}{
		{"the relay's image", base, missing, true},
		{"the run's image", missing, base, true},
		{"both held", base, base, false},
	} {
		runID := fmt.Sprintf("walltest-never-%d-%d", os.Getpid(), time.Now().UnixNano())
		e, err := w.Prepare(ctx, wall.Request{RunID: runID, Image: c.image, RelayImage: c.relay, NeverPull: true})
		if err != nil {
			t.Fatalf("%s: Prepare: %v", c.name, err)
		}
		proxy, err := net.Listen("tcp", e.ProxyAddr())
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		agent, err := e.Wrap(ctx, wall.Launch{Command: "sh", Args: []string{"-c", "true"}, Dir: dir, Mounts: []wall.Mount{{Path: dir}},
			Proxy: proxy.Addr().String(), ProxyToken: relaySecret})
		want := "Pull the image on this machine before you set the engine proxy: the engine has no image " + missing + ", and under an engine proxy the wall pulls only in a run's image step."
		switch {
		case c.fails && (err == nil || err.Error() != want):
			t.Errorf("%s: the wrap: %v, want %s", c.name, err, want)
		case !c.fails && err != nil:
			t.Errorf("%s: the wrap: %v", c.name, err)
		case !c.fails && !slices.Contains(agent.Args, "--pull=never"):
			t.Errorf("%s: the agent's docker run may pull: %q", c.name, agent.Args)
		}
		proxy.Close()
		if err := e.Close(ctx); err != nil {
			t.Errorf("%s: Close: %v", c.name, err)
		}
		for _, list := range [][]string{{"ps", "--all", "--quiet"}, {"network", "ls", "--quiet"}} {
			out, err := exec.Command(command, append(list, "--filter", "label=dev.qory.run="+runID)...).CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "" {
				t.Errorf("%s: left %q: %v", c.name, out, err)
			}
		}
	}
	if out, err := exec.Command(command, "image", "inspect", missing).CombinedOutput(); err == nil {
		t.Errorf("the engine holds %s: %s", missing, out)
	}
}

// heldWithoutRegistry pushes one image, whose user is 1000:1000, to a registry of the
// test's under two names, removes it from the engine and pulls it by the first name's
// digest, the way a workflow pulls a private image before a run, and then removes the
// registry. The wall's enclosure, prepared and wrapped with no Pull, starts the image
// by the name it was pulled by with no registry to ask. Its Pull fails in docker pull
// with image_registry_unreachable, since the engine reaches for the registry on both
// image stores; that shows contact
// alone, not a request for the manifest, which the session's check makes before a run
// (e2e.go, byReference). The same content by the other name, which the engine does not
// hold by that name, is refused at the wrap that would start its first container, and
// its Pull fails with no registry to fetch it from.
func heldWithoutRegistry(t *testing.T, command, helper, base string) {
	name := fmt.Sprintf("qory-walltest-held-registry-%d", os.Getpid())
	if out, err := exec.Command(command, "run", "--detach", "--rm", "--name", name, "--publish", "127.0.0.1::5000",
		"--mount", "type=tmpfs,dst=/var/lib/registry", registry).CombinedOutput(); err != nil {
		t.Fatalf("the registry: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "rm", "--force", name).Run() })
	out, err := exec.Command(command, "port", name, "5000/tcp").Output()
	if err != nil {
		t.Fatalf("the registry's port: %v", err)
	}
	_, port, ok := strings.Cut(strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]), "127.0.0.1:")
	if !ok {
		t.Fatalf("the registry's port: %q", out)
	}
	prefix := "localhost:" + port + "/walltest-held/"
	pulled, other := prefix+"pulled", prefix+"other"
	tag := fmt.Sprintf(":%d", os.Getpid())
	build := exec.Command(command, "build", "--quiet", "--tag", pulled+tag, "--tag", other+tag, "-")
	build.Stdin = strings.NewReader("FROM " + base + "\nUSER 1000:1000\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the image: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "image", "rm", pulled+tag, other+tag).Run() })
	var digest string
	for _, repository := range []string{pulled, other} {
		// The registry takes a moment to listen.
		var out []byte
		var err error
		for range 50 {
			if out, err = exec.Command(command, "push", repository+tag).CombinedOutput(); err == nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		m := pushedDigest.FindSubmatch(out)
		if err != nil || m == nil {
			t.Fatalf("the push of %s: %v: %s", repository+tag, err, out)
		}
		if digest != "" && digest != string(m[1]) {
			t.Fatalf("the two names have two digests, %s and %s", digest, m[1])
		}
		digest = string(m[1])
	}
	held, notHeld := pulled+"@"+digest, other+"@"+digest
	t.Cleanup(func() { exec.Command(command, "image", "rm", held, notHeld).Run() })
	// Out of the engine by every name of the test's, and then back by one, pulled.
	exec.Command(command, "image", "rm", pulled+tag, other+tag, held, notHeld).Run()
	if out, err := exec.Command(command, "pull", held).CombinedOutput(); err != nil {
		t.Fatalf("the pull of %s: %v: %s", held, err, out)
	}
	if out, err := exec.Command(command, "image", "inspect", "--format", "{{json .RepoDigests}}", notHeld).CombinedOutput(); err == nil &&
		strings.Contains(string(out), notHeld) {
		t.Fatalf("the engine holds %s by its digest after the pull of the other name alone: %s", notHeld, out)
	}
	if out, err := exec.Command(command, "rm", "--force", name).CombinedOutput(); err != nil {
		t.Fatalf("removing the registry: %v: %s", err, out)
	}

	r := startEnclosure(t, command, helper, wall.Request{Image: held, RelayImage: base, Pull: true}, "-c", "echo started")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if got := strings.TrimSpace(r.start(ctx, t)()); got != "started" {
		t.Errorf("the run in %s, held, with no registry: %q", held, got)
	}

	w := &wall.Docker{Command: command, Helper: helper, RelayArgs: e2e.RelayArgs, NestArgs: e2e.NestArgs}
	heldReq := wall.Request{RunID: fmt.Sprintf("walltest-held-%d-%d", os.Getpid(), time.Now().UnixNano()), Image: held, RelayImage: base, Pull: true}
	var refused *accesskey.Refusal
	if err := w.Pull(context.Background(), heldReq, nil, nil, nil); err == nil {
		t.Errorf("%s, held, was pulled with no registry to reach", held)
	} else if !errors.As(err, &refused) || refused.Code != refusal.ImageRegistryUnreachable || !strings.Contains(err.Error(), " pull") {
		t.Errorf("the pull of %s, held, with no registry to reach: %v, want image_registry_unreachable from docker pull", held, err)
	}
	req := wall.Request{RunID: fmt.Sprintf("walltest-held-%d-%d", os.Getpid(), time.Now().UnixNano()), Image: notHeld, RelayImage: base, Pull: true}
	unheldWrapIsRefused(t, w, req)
	if err := w.Pull(context.Background(), req, nil, nil, nil); err == nil {
		t.Errorf("%s, the same content by a name the engine does not hold, was pulled with no registry to fetch it from", notHeld)
	} else if !strings.Contains(err.Error(), " pull") {
		t.Errorf("the pull of %s failed other than in docker pull: %v", notHeld, err)
	}
}

// pullThenPrepare pushes one image, whose user is 1000:1000, to a registry of the
// test's, and removes it from the engine by every name. The wrap that would start the
// first container of the image, which the engine does not hold, is refused; Pull, given
// a certificate and a host, fetches it from the
// registry with the engine's pull, leaves no certificate in CertsDir, and the engine
// then holds it by its digest; and a run in it starts, with no further pull. The engine
// pulls over the machine's network: this machine's daemon has no proxy of the run's.
func pullThenPrepare(t *testing.T, command, helper, base string) {
	name := fmt.Sprintf("qory-walltest-pull-registry-%d", os.Getpid())
	if out, err := exec.Command(command, "run", "--detach", "--rm", "--name", name, "--publish", "127.0.0.1::5000",
		"--mount", "type=tmpfs,dst=/var/lib/registry", registry).CombinedOutput(); err != nil {
		t.Fatalf("the registry: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "rm", "--force", name).Run() })
	out, err := exec.Command(command, "port", name, "5000/tcp").Output()
	if err != nil {
		t.Fatalf("the registry's port: %v", err)
	}
	_, port, ok := strings.Cut(strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]), "127.0.0.1:")
	if !ok {
		t.Fatalf("the registry's port: %q", out)
	}
	tagged := fmt.Sprintf("localhost:%s/walltest-pull/app:%d", port, os.Getpid())
	build := exec.Command(command, "build", "--quiet", "--tag", tagged, "-")
	build.Stdin = strings.NewReader("FROM " + base + "\nUSER 1000:1000\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the image: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "image", "rm", tagged).Run() })
	var pushed []byte
	for range 50 {
		if pushed, err = exec.Command(command, "push", tagged).CombinedOutput(); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	m := pushedDigest.FindSubmatch(pushed)
	if err != nil || m == nil {
		t.Fatalf("the push of %s: %v: %s", tagged, err, pushed)
	}
	ref := fmt.Sprintf("localhost:%s/walltest-pull/app@%s", port, m[1])
	t.Cleanup(func() { exec.Command(command, "image", "rm", ref).Run() })
	exec.Command(command, "image", "rm", tagged, ref).Run()
	// digests are the engine's repository digests of ref, empty when it has no such image.
	digests := func() string {
		out, _ := exec.Command(command, "image", "inspect", "--format", "{{json .RepoDigests}}", ref).Output()
		return string(out)
	}
	if got := digests(); strings.Contains(got, ref) {
		t.Fatalf("the engine holds %s after its removal: %s", ref, got)
	}

	certs := t.TempDir()
	w := &wall.Docker{Command: command, Helper: helper, RelayArgs: e2e.RelayArgs, NestArgs: e2e.NestArgs, CertsDir: certs}
	req := wall.Request{RunID: fmt.Sprintf("walltest-pull-%d-%d", os.Getpid(), time.Now().UnixNano()), Image: ref, RelayImage: base, Pull: true}
	unheldWrapIsRefused(t, w, req)
	ca := []byte("-----BEGIN CERTIFICATE-----\nMIIBwalltestRUN\n-----END CERTIFICATE-----\n")
	if err := w.Pull(context.Background(), req, ca, []string{"auth.registry.example"}, nil); err != nil {
		t.Fatalf("the pull of %s: %v", ref, err)
	}
	if left, err := os.ReadDir(certs); err != nil || len(left) != 0 {
		t.Errorf("CertsDir after the pull has %v (%v)", left, err)
	}
	if got := digests(); !strings.Contains(got, ref) {
		t.Errorf("the engine does not hold %s by its digest after the pull: %s", ref, got)
	}
	r := startEnclosure(t, command, helper, req, "-c", "echo started")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if got := strings.TrimSpace(r.start(ctx, t)()); got != "started" {
		t.Errorf("the run in %s after its pull: %q", ref, got)
	}
}

// pullMissing pushes one image, whose user is 1000:1000, to a registry of the test's
// that allows deletes, removes it from the engine, and deletes its manifest from the
// registry. Pull refuses with image_missing a digest the repository does not have, a
// repository the registry does not have and the deleted digest, each with the
// reference as its name; a registry address with no listener is
// image_registry_unreachable.
func pullMissing(t *testing.T, command, helper, base string) {
	name := fmt.Sprintf("qory-walltest-missing-registry-%d", os.Getpid())
	if out, err := exec.Command(command, "run", "--detach", "--rm", "--name", name, "--publish", "127.0.0.1::5000",
		"--env", "REGISTRY_STORAGE_DELETE_ENABLED=true", "--mount", "type=tmpfs,dst=/var/lib/registry", registry).CombinedOutput(); err != nil {
		t.Fatalf("the registry: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "rm", "--force", name).Run() })
	out, err := exec.Command(command, "port", name, "5000/tcp").Output()
	if err != nil {
		t.Fatalf("the registry's port: %v", err)
	}
	_, port, ok := strings.Cut(strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]), "127.0.0.1:")
	if !ok {
		t.Fatalf("the registry's port: %q", out)
	}
	host := "localhost:" + port
	tagged := fmt.Sprintf("%s/walltest-missing/app:%d", host, os.Getpid())
	build := exec.Command(command, "build", "--quiet", "--tag", tagged, "-")
	build.Stdin = strings.NewReader("FROM " + base + "\nUSER 1000:1000\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the image: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "image", "rm", tagged).Run() })
	var pushed []byte
	for range 50 {
		if pushed, err = exec.Command(command, "push", tagged).CombinedOutput(); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	m := pushedDigest.FindSubmatch(pushed)
	if err != nil || m == nil {
		t.Fatalf("the push of %s: %v: %s", tagged, err, pushed)
	}
	deleted := host + "/walltest-missing/app@" + string(m[1])
	exec.Command(command, "image", "rm", tagged, deleted).Run()
	del, err := http.NewRequest(http.MethodDelete, "http://"+host+"/v2/walltest-missing/app/manifests/"+string(m[1]), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(del)
	if err != nil {
		t.Fatalf("the delete of %s: %v", deleted, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("the delete of %s: %s", deleted, resp.Status)
	}

	zero := "@sha256:" + strings.Repeat("0", 64)
	w := &wall.Docker{Command: command, Helper: helper, RelayArgs: e2e.RelayArgs, NestArgs: e2e.NestArgs}
	pull := func(ref string) error {
		req := wall.Request{RunID: fmt.Sprintf("walltest-missing-%d-%d", os.Getpid(), time.Now().UnixNano()), Image: ref, RelayImage: base, Pull: true}
		return w.Pull(context.Background(), req, nil, nil, nil)
	}
	for _, ref := range []string{host + "/walltest-missing/app" + zero, host + "/walltest-missing/none" + zero, deleted} {
		err := pull(ref)
		var r *accesskey.Refusal
		if !errors.As(err, &r) || r.Code != refusal.ImageMissing || !slices.Equal(r.Names, []string{ref}) {
			t.Errorf("the pull of %s: %v, want image_missing", ref, err)
		}
	}
	unreachable := "localhost:1/walltest-missing/app" + zero
	var r *accesskey.Refusal
	if err := pull(unreachable); !errors.As(err, &r) || r.Code != refusal.ImageRegistryUnreachable || !slices.Equal(r.Names, []string{unreachable}) {
		t.Errorf("the pull of %s, a registry address with no listener: %v, want image_registry_unreachable", unreachable, err)
	}
}

// registry is the image of the registry an image by reference is fetched from, one of
// the test's on this machine, so that nothing is published.
const registry = "registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373"

// pushedDigest is the digest docker push prints for the manifest it pushed.
var pushedDigest = regexp.MustCompile(`digest: (sha256:[0-9a-f]{64})`)

// referenceImages starts a registry of the test's on this machine and pushes three
// images to it, built from base: one whose user is 1000:1000, which sets
// ANTHROPIC_BEDROCK_BASE_URL in its ENV, one whose user is root, and one whose user is
// 1000:1000 that the engine then pulls by its digest and whose manifest the registry
// then deletes. It returns their references pinned by digest and the images.allow
// prefix that covers them. Everything it made is removed, by name, when the test ends.
func referenceImages(t *testing.T, command, base string) (nonroot, root, unpublished, allow string) {
	t.Helper()
	port := startRegistry(t, command, fmt.Sprintf("qory-walltest-registry-%d", os.Getpid()), "REGISTRY_STORAGE_DELETE_ENABLED=true")
	allow = "localhost:" + port + "/walltest/"
	push := func(repository, user string) string {
		tag := fmt.Sprintf("%s%s:%d", allow, repository, os.Getpid())
		build := exec.Command(command, "build", "--quiet", "--tag", tag, "-")
		build.Stdin = strings.NewReader("FROM " + base + "\n" + user)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("the image %s: %v: %s", tag, err, out)
		}
		t.Cleanup(func() { exec.Command(command, "image", "rm", tag).Run() })
		out, err := pushOnceListening(command, tag)
		m := pushedDigest.FindSubmatch(out)
		if err != nil || m == nil {
			t.Fatalf("the push of %s: %v: %s", tag, err, out)
		}
		ref := allow + repository + "@" + string(m[1])
		// The wall's pull names the image by its digest too.
		t.Cleanup(func() { exec.Command(command, "image", "rm", ref).Run() })
		return ref
	}
	unpublished = push("unpublished", "USER 1000:1000\nLABEL walltest=unpublished\n")
	if out, err := exec.Command(command, "pull", unpublished).CombinedOutput(); err != nil {
		t.Fatalf("the pull of %s: %v: %s", unpublished, err, out)
	}
	if out, err := exec.Command(command, "image", "inspect", "--format", "{{json .RepoDigests}}", unpublished).CombinedOutput(); err != nil ||
		!strings.Contains(string(out), unpublished) {
		t.Fatalf("the engine does not hold %s by its digest: %v: %s", unpublished, err, out)
	}
	repository, digest, _ := strings.Cut(strings.TrimPrefix(unpublished, "localhost:"+port+"/"), "@")
	del, err := http.NewRequest(http.MethodDelete, "http://localhost:"+port+"/v2/"+repository+"/manifests/"+digest, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(del)
	if err != nil {
		t.Fatalf("the delete of %s: %v", unpublished, err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("the delete of %s: %s", unpublished, resp.Status)
	}
	// The non-root image sets a name the runtime denies, which the run sees unset.
	return push("nonroot", "USER 1000:1000\nENV ANTHROPIC_BEDROCK_BASE_URL=https://image.invalid/\n"), push("root", ""), unpublished, allow
}

// startRegistry starts the registry in a container of the name, with env added to its
// environment, published on this machine's loopback, and returns its port there. The
// container is removed when the test ends.
func startRegistry(t *testing.T, command, name string, env ...string) (port string) {
	t.Helper()
	// The store in memory, not in a volume, which a run's leftovers would count.
	args := []string{"run", "--detach", "--rm", "--name", name, "--publish", "127.0.0.1::5000", "--mount", "type=tmpfs,dst=/var/lib/registry"}
	for _, kv := range env {
		args = append(args, "--env", kv)
	}
	if out, err := exec.Command(command, append(args, registry)...).CombinedOutput(); err != nil {
		t.Fatalf("the registry: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "rm", "--force", name).Run() })
	out, err := exec.Command(command, "port", name, "5000/tcp").Output()
	if err != nil {
		t.Fatalf("the registry's port: %v", err)
	}
	_, port, ok := strings.Cut(strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]), "127.0.0.1:")
	if !ok {
		t.Fatalf("the registry's port: %q", out)
	}
	return port
}

// pushOnceListening pushes tag, again for up to ten seconds while the push fails: the
// registry takes a moment to listen. It returns the last push's output.
func pushOnceListening(command, tag string) ([]byte, error) {
	var out []byte
	var err error
	for range 50 {
		if out, err = exec.Command(command, "push", tag).CombinedOutput(); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	return out, err
}

// frontedRegistry starts a registry of the test's, published on this machine's
// loopback, and its front: the helper with [e2e.RegistryFrontArgs] in a busybox with
// the suite's authority, which answers HTTPS on the engine's network and passes every
// request on to the registry. It pushes base to the registry as walltest/base. When
// the test ends it removes both containers, the base's tag and what the engine
// fetched of walltest/built.
func frontedRegistry(t *testing.T, command, helper, base string) e2e.Registry {
	t.Helper()
	name := fmt.Sprintf("qory-walltest-pushed-%d", os.Getpid())
	// The registry answers with a Location of the host it is asked by, not the front's.
	port := startRegistry(t, command, name, "REGISTRY_HTTP_RELATIVEURLS=true")
	address := func(container string) string {
		t.Helper()
		ip, err := exec.Command(command, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container).Output()
		if err != nil || strings.TrimSpace(string(ip)) == "" {
			t.Fatalf("the address of %s: %q %v", container, ip, err)
		}
		return strings.TrimSpace(string(ip))
	}
	front := name + "-front"
	args := []string{"run", "--detach", "--name", front, "--mount", "type=bind,src=" + helper + ",dst=/walltest,readonly"}
	for _, kv := range e2e.RecorderEnv() {
		args = append(args, "--env", kv)
	}
	args = append(append(append(args, "--entrypoint", "/walltest", busybox), e2e.RegistryFrontArgs...), "http://"+address(name)+":5000")
	if out, err := exec.Command(command, args...).CombinedOutput(); err != nil {
		t.Fatalf("the registry's front: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "rm", "--force", front).Run() })
	e2e.AwaitRecorder(t, command, front)
	pull := "localhost:" + port
	reg := e2e.Registry{Push: address(front) + ":" + e2e.RegistryFrontPort, Pull: pull, Base: fmt.Sprintf("walltest/base:%d", os.Getpid())}
	tag := pull + "/" + reg.Base
	if out, err := exec.Command(command, "tag", base, tag).CombinedOutput(); err != nil {
		t.Fatalf("the tag %s: %v: %s", tag, err, out)
	}
	t.Cleanup(func() { exec.Command(command, "image", "rm", tag).Run() })
	if out, err := pushOnceListening(command, tag); err != nil {
		t.Fatalf("the push of %s: %v: %s", tag, err, out)
	}
	t.Cleanup(func() {
		out, _ := exec.Command(command, "image", "ls", "--quiet", "--filter", "reference="+pull+"/walltest/built").Output()
		if ids := strings.Fields(string(out)); len(ids) > 0 {
			exec.Command(command, append([]string{"image", "rm", "--force"}, ids...)...).Run()
		}
	})
	return reg
}

// busybox is the image the relay's own tests start from.
const busybox = "ghcr.io/qoryai/ci-images:busybox-stable@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"

// relaySecret is the run's proxy secret in the relay's own tests.
const relaySecret = "walltest-relay-secret"

// relayRun is a run of the Docker adapter's, prepared and wrapped: its relay listens and
// forwards to proxy, a listener of the test's in the gateway's place, and agent is the
// launch that starts the agent's container.
type relayRun struct {
	// relay is the relay's container, inside the enclosure's network and outside its
	// ordinary one, and container the agent's container once the agent starts.
	relay, inside, outside, container string
	proxy                             net.Listener
	agent                             wall.Launch
}

// relayEngine is the command the relay's own tests run, QORY_WALL_COMMAND or docker, and
// the helper; it skips when the command reaches no engine or there is no helper.
func relayEngine(t *testing.T) (command, helper string) {
	t.Helper()
	command = os.Getenv("QORY_WALL_COMMAND")
	if command == "" {
		command = "docker"
	}
	if out, err := exec.Command(command, "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		e2e.Skip(t, command+" reaches no engine: "+strings.TrimSpace(string(out)))
	}
	return command, e2e.Helper(t)
}

// startRelay prepares an enclosure of the command's for a run of its own in the image
// and wraps the agent's command, sh with args, which starts the relay. Everything is
// removed when the test ends.
func startRelay(t *testing.T, command, helper, image string, args ...string) relayRun {
	t.Helper()
	return startEnclosure(t, command, helper, wall.Request{Image: image}, args...)
}

// startEnclosure is startRelay for the request's image, runtime and Docker of the
// agent's own; the request's run id is the test's own.
func startEnclosure(t *testing.T, command, helper string, req wall.Request, args ...string) relayRun {
	t.Helper()
	dir := t.TempDir()
	return startEnclosureWith(t, command, helper, req, dir, []wall.Mount{{Path: dir}}, args...)
}

// startEnclosureWith is startEnclosure with the workspace dir and the launch's mounts,
// one of which holds dir.
func startEnclosureWith(t *testing.T, command, helper string, req wall.Request, dir string, mounts []wall.Mount, args ...string) relayRun {
	t.Helper()
	w := &wall.Docker{Command: command, Helper: helper, RelayArgs: e2e.RelayArgs, NestArgs: e2e.NestArgs}
	runID := fmt.Sprintf("walltest-relay-%d-%d", os.Getpid(), time.Now().UnixNano())
	req.RunID = runID
	ctx := context.Background()
	e, err := w.Prepare(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(ctx) })
	proxy, err := net.Listen("tcp", e.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxy.Close() })
	agent, err := e.Wrap(ctx, wall.Launch{Command: "sh", Args: args, Dir: dir, Mounts: mounts,
		Proxy: proxy.Addr().String(), ProxyToken: relaySecret})
	if err != nil {
		t.Fatal(err)
	}
	return relayRun{relay: "qory-" + runID + "-relay", inside: "qory-" + runID + "-in", outside: "qory-" + runID + "-out",
		container: "qory-" + runID + "-agent", proxy: proxy, agent: agent}
}

// unheldWrapIsRefused prepares an enclosure of w for req, whose image the engine does not
// hold by its digest, and requires that the wrap of a launch, which would start the
// first container of the image, is refused for want of a pull. The enclosure is closed.
func unheldWrapIsRefused(t *testing.T, w *wall.Docker, req wall.Request) {
	t.Helper()
	ctx := context.Background()
	e, err := w.Prepare(ctx, req)
	if err != nil {
		t.Fatalf("Prepare for %s: %v", req.Image, err)
	}
	defer e.Close(ctx)
	proxy, err := net.Listen("tcp", e.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	dir := t.TempDir()
	_, err = e.Wrap(ctx, wall.Launch{Command: "sh", Args: []string{"-c", "true"}, Dir: dir, Mounts: []wall.Mount{{Path: dir}},
		Proxy: proxy.Addr().String(), ProxyToken: relaySecret})
	if err == nil {
		t.Errorf("a launch in %s, which the engine does not hold by its digest, was wrapped", req.Image)
	} else if !strings.Contains(err.Error(), "with Pull before its first container starts") {
		t.Errorf("the wrap of a launch in %s failed other than for want of a pull: %v", req.Image, err)
	}
}

// start starts the agent's container and returns what it printed when it ends, or
// when ctx ends, which kills the docker command and leaves the container to Close.
func (r relayRun) start(ctx context.Context, t *testing.T) func() string {
	t.Helper()
	var out strings.Builder
	agent := exec.CommandContext(ctx, r.agent.Command, r.agent.Args...)
	agent.Env, agent.Dir, agent.Stdout, agent.Stderr = r.agent.Env, r.agent.Dir, &out, &out
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	return func() string {
		agent.Wait()
		return out.String()
	}
}

// readOnlyFileOverWritableTarget binds a writable directory at a target and a read-only
// file at a target inside it, from a path on this machine apart from the directory, as a
// session lists them for a runtime's home at a fixed place, and requires that the agent
// writes the directory but cannot delete, replace or change the file, inside or on this
// machine.
func readOnlyFileOverWritableTarget(t *testing.T) {
	command, helper := relayEngine(t)
	home, files := t.TempDir(), t.TempDir()
	if err := os.Chmod(home, 0o777); err != nil {
		t.Fatal(err)
	}
	hooks := filepath.Join(files, "hooks.json")
	if err := os.WriteFile(hooks, []byte("{\"hooks\":{}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	const inside = "/var/lib/agent-home"
	script := `cd ` + inside + `
echo x > other.json && echo wrote other.json
rm -f hooks.json 2>/dev/null && echo removed hooks.json
mv -f other.json hooks.json 2>/dev/null && echo replaced hooks.json
{ echo changed > hooks.json; } 2>/dev/null && echo changed hooks.json
cat hooks.json`
	dir := t.TempDir()
	r := startEnclosureWith(t, command, helper, wall.Request{Image: busybox}, dir, []wall.Mount{
		{Path: dir},
		{Path: home, Target: inside},
		{Path: hooks, ReadOnly: true, Target: inside + "/hooks.json"},
	}, "-c", script)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out := r.start(ctx, t)()
	if want := "wrote other.json\n{\"hooks\":{}}\n"; !strings.HasSuffix(out, want) || strings.Contains(out, "removed") ||
		strings.Contains(out, "replaced") || strings.Contains(out, "changed") {
		t.Errorf("the agent printed %q; want it to end with %q", out, want)
	}
	if b, err := os.ReadFile(hooks); err != nil || string(b) != "{\"hooks\":{}}\n" {
		t.Errorf("the file on this machine is %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(home, "other.json")); err != nil {
		t.Errorf("the writable directory on this machine: %v", err)
	}
}

// readOnlyTargetBelowSticky binds a read-only file at /tmp/a/conf in busybox, whose /tmp
// is root's with mode 1777 and has no a, and requires that the agent reads it: the
// headers docker cp writes carry the sticky bit and the owner, so the check of the
// directories above the mount passes /tmp.
func readOnlyTargetBelowSticky(t *testing.T) {
	command, helper := relayEngine(t)
	conf := filepath.Join(t.TempDir(), "conf")
	if err := os.WriteFile(conf, []byte("read-only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r := startEnclosureWith(t, command, helper, wall.Request{Image: busybox}, dir,
		[]wall.Mount{{Path: dir}, {Path: conf, ReadOnly: true, Target: "/tmp/a/conf"}}, "-c", "cat /tmp/a/conf")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if out := r.start(ctx, t)(); !strings.HasSuffix(out, "read-only\n") {
		t.Errorf("the agent printed %q; want it to end with the file", out)
	}
}

// codexHooksFileStays binds a read-only file at /etc/codex/hooks.json in busybox, which
// has no /etc/codex, as qory passes a Codex run's hooks file, and requires that the agent
// reads it but cannot write, chmod, remove, rename or replace it, add a file or a link
// beside it, or rename /etc/codex, which the engine makes as root's with mode 0755. The
// file on this machine has mode 0666, so the bind's mode alone stops a write. /etc is
// root's with mode 0755, and the agent's uid is not 0, so a rename of /etc/codex fails
// with EACCES: the test requires busybox's "Permission denied" for it.
func codexHooksFileStays(t *testing.T) {
	command, helper := relayEngine(t)
	const content = "{\"hooks\":{\"Stop\":[]}}\n"
	hooks := filepath.Join(t.TempDir(), "hooks.json")
	if err := os.WriteFile(hooks, []byte(content), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hooks, 0o666); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// Each attempt prints a line with "did" only when it succeeds. The write into the
	// workspace shows that the shell runs its commands. The step that sets up an
	// attempt prints a line with "set up" when it succeeds, so the attempt cannot fail
	// for a step that did not run: the file to move over hooks.json.
	script := `f=/etc/codex/hooks.json
cat "$f"
echo x > ` + dir + `/written && echo wrote the workspace
id -u
stat -c '%u %a' /etc/codex
stat -c '%u %a' /etc
{ echo x > "$f"; } 2>/dev/null && echo did write the file
{ echo x >> "$f"; } 2>/dev/null && echo did append to the file
chmod 600 "$f" 2>/dev/null && echo did chmod the file
rm -f "$f" 2>/dev/null && echo did remove the file
mv -f "$f" /etc/codex/moved.json 2>/dev/null && echo did rename the file
mv -f "$f" /tmp/moved.json 2>/dev/null && echo did move the file out
echo x > /tmp/other.json && echo set up /tmp/other.json
mv -f /tmp/other.json "$f" 2>/dev/null && echo did replace the file
{ echo x > /etc/codex/new.json; } 2>/dev/null && echo did create a file beside it
ln -s /tmp/other.json /etc/codex/link.json 2>/dev/null && echo did link beside it
mv /etc/codex /etc/codex-moved 2>&1 && echo did rename the directory
ls -A /etc/codex
cat "$f"`
	r := startEnclosureWith(t, command, helper, wall.Request{Image: busybox}, dir,
		[]wall.Mount{{Path: dir}, {Path: hooks, ReadOnly: true, Target: "/etc/codex/hooks.json"}}, "-c", script)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out := r.start(ctx, t)()
	setUp := []string{"set up /tmp/other.json"}
	for _, l := range setUp {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("the agent printed %q; want the line %q: a step that sets up an attempt failed", out, l)
		}
	}
	want := regexp.MustCompile(`(?s)` + regexp.QuoteMeta(content) + "wrote the workspace\n([0-9]+)\n0 755\n0 755\n" +
		regexp.QuoteMeta(strings.Join(setUp, "\n")) + "\nmv: can't rename '/etc/codex': Permission denied\nhooks\\.json\n" + regexp.QuoteMeta(content) + `$`)
	m := want.FindStringSubmatch(out)
	if m == nil || m[1] == "0" || strings.Contains(out, "did ") {
		t.Errorf("the agent printed %q; want the file, the workspace written, a uid other than 0, /etc/codex and /etc as 0 755, the lines of the steps that set up the attempts, "+
			"the rename of /etc/codex failed with Permission denied, hooks.json alone in /etc/codex, the file again, and no line with \"did\"", out)
	}
	if b, err := os.ReadFile(hooks); err != nil || string(b) != content {
		t.Errorf("the file on this machine is %q, %v", b, err)
	}
	if fi, err := os.Stat(hooks); err != nil {
		t.Error(err)
	} else if fi.Mode().Perm() != 0o666 {
		t.Errorf("the file on this machine has mode %o; want 0666", fi.Mode().Perm())
	}
	if _, err := os.Stat(filepath.Join(dir, "written")); err != nil {
		t.Errorf("the workspace on this machine: %v", err)
	}
}

// agentUserHasNames requires that the agent's user and group in busybox, whose
// /etc/passwd has no line for the uid of the user that runs the tests, have names: qory
// for the user, and a name for the group, qory or the image's. busybox's lines stay, root's
// among them, the files stay read-only, and HOME is /, as for a user with no line.
func agentUserHasNames(t *testing.T) {
	command, helper := relayEngine(t)
	script := `id -un
id -gn
grep -c '^root:x:0:0:' /etc/passwd
echo "HOME=$HOME"
{ echo x >> /etc/passwd; } 2>/dev/null && echo did write /etc/passwd
{ echo x >> /etc/group; } 2>/dev/null && echo did write /etc/group`
	r := startEnclosure(t, command, helper, wall.Request{Image: busybox}, "-c", script)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out := r.start(ctx, t)()
	want := regexp.MustCompile(`^qory\n([a-z][a-z0-9_-]*)\n1\nHOME=/\n$`)
	if !want.MatchString(out) {
		t.Errorf("the agent printed %q; want qory, a group name, root's line once, HOME=/, and no line with \"did\"", out)
	}
}

// sessionEnvFile requires that the agent reads the session's environment file at
// /qory/session-env.json and cannot change it, that it holds the environment the agent's
// process started with, every name and value but HOSTNAME, and that this is the image's
// PATH, a value the image alone sets, and the launch's value where the image sets the
// same name.
func sessionEnvFile(t *testing.T) {
	command, helper := relayEngine(t)
	image := fmt.Sprintf("qory-walltest-session-env:%d", os.Getpid())
	build := exec.Command(command, "build", "--quiet", "--tag", image, "-")
	build.Stdin = strings.NewReader("FROM " + busybox + "\nENV IMAGE_ONLY=image BOTH=image\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the image %s: %v: %s", image, err, out)
	}
	t.Cleanup(func() { exec.Command(command, "image", "rm", image).Run() })
	w := &wall.Docker{Command: command, Helper: helper, RelayArgs: e2e.RelayArgs, NestArgs: e2e.NestArgs}
	runID := fmt.Sprintf("walltest-env-%d-%d", os.Getpid(), time.Now().UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	e, err := w.Prepare(ctx, wall.Request{RunID: runID, Image: image})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(context.Background()) })
	proxy, err := net.Listen("tcp", e.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { proxy.Close() })
	dir := t.TempDir()
	script := `cat ` + wall.SessionEnvPath + `
echo
echo ---
tr '\0' '\n' < /proc/$$/environ
echo ---
{ echo x > ` + wall.SessionEnvPath + `; } 2>/dev/null && echo did write`
	agent, err := e.Wrap(ctx, wall.Launch{Command: "sh", Args: []string{"-c", script}, Dir: dir, Mounts: []wall.Mount{{Path: dir}},
		Env: []string{"BOTH=launch"}, Proxy: proxy.Addr().String(), ProxyToken: relaySecret})
	if err != nil {
		t.Fatal(err)
	}
	out := (relayRun{agent: agent}).start(ctx, t)()
	parts := strings.Split(out, "\n---\n")
	if len(parts) != 3 {
		t.Fatalf("the agent printed %q", out)
	}
	var env map[string]string
	if err := json.Unmarshal([]byte(parts[0]), &env); err != nil {
		t.Fatalf("the agent printed %q: %v", out, err)
	}
	process := map[string]string{}
	for _, kv := range strings.Split(strings.TrimSuffix(parts[1], "\n"), "\n") {
		name, value, _ := strings.Cut(kv, "=")
		process[name] = value
	}
	delete(process, "HOSTNAME")
	if !maps.Equal(env, process) {
		t.Errorf("the file holds\n%v\nthe agent's process started with\n%v", env, process)
	}
	if env["PATH"] != "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" || env["IMAGE_ONLY"] != "image" || env["BOTH"] != "launch" || parts[2] != "" {
		t.Errorf("the agent printed %q; want the file with busybox's PATH, IMAGE_ONLY=image and BOTH=launch, and no line \"did write\"", out)
	}
}

// preparedAgain requires that an enclosure, closed, can be prepared again under the same
// run id, as the session does when a run switches its image: the second enclosure makes
// its networks and its relay again and runs the agent, and its close removes them.
func preparedAgain(t *testing.T) {
	command, helper := relayEngine(t)
	w := &wall.Docker{Command: command, Helper: helper, RelayArgs: e2e.RelayArgs, NestArgs: e2e.NestArgs}
	runID := fmt.Sprintf("walltest-again-%d-%d", os.Getpid(), time.Now().UnixNano())
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	for _, word := range []string{"first", "second"} {
		e, err := w.Prepare(ctx, wall.Request{RunID: runID, Image: busybox})
		if err != nil {
			t.Fatalf("the %s prepare: %v", word, err)
		}
		t.Cleanup(func() { e.Close(context.Background()) })
		proxy, err := net.Listen("tcp", e.ProxyAddr())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { proxy.Close() })
		agent, err := e.Wrap(ctx, wall.Launch{Command: "sh", Args: []string{"-c", "echo " + word}, Dir: dir, Mounts: []wall.Mount{{Path: dir}},
			Proxy: proxy.Addr().String(), ProxyToken: relaySecret})
		if err != nil {
			t.Fatalf("the %s wrap: %v", word, err)
		}
		if out := (relayRun{agent: agent}).start(ctx, t)(); out != word+"\n" {
			t.Errorf("the %s agent printed %q", word, out)
		}
		if err := e.Close(ctx); err != nil {
			t.Fatalf("the %s close: %v", word, err)
		}
		proxy.Close()
	}
	out, err := exec.Command(command, "ps", "-a", "--filter", "label=dev.qory.run="+runID, "--format", "{{.Names}}").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "" {
		t.Errorf("the containers left of the run: %q %v", out, err)
	}
}

// targetThroughImageLink requires that a launch with a mount whose Target goes through a
// symbolic link of the image, /lib64 to lib in busybox, is refused before the agent's
// container is made: the engine follows the link, so the bind would land at /lib.
func targetThroughImageLink(t *testing.T) {
	command, helper := relayEngine(t)
	w := &wall.Docker{Command: command, Helper: helper, RelayArgs: e2e.RelayArgs, NestArgs: e2e.NestArgs}
	runID := fmt.Sprintf("walltest-relay-%d-%d", os.Getpid(), time.Now().UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	e, err := w.Prepare(ctx, wall.Request{RunID: runID, Image: busybox})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	proxy, err := net.Listen("tcp", e.ProxyAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	dir, home := t.TempDir(), t.TempDir()
	_, err = e.Wrap(ctx, wall.Launch{Command: "sh", Args: []string{"-c", "true"}, Dir: dir,
		Mounts: []wall.Mount{{Path: dir}, {Path: home, Target: "/lib64/agent-home"}}, Proxy: proxy.Addr().String(), ProxyToken: relaySecret})
	want := "wall docker: replace the symbolic link in the image with a directory or file.\n" + `"/lib64" is a symbolic link in the image`
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("the wrap: %v; want an error that starts with %q", err, want)
	}
	out, err := exec.Command(command, "ps", "--all", "--quiet", "--filter", "name=qory-"+runID+"-agent").CombinedOutput()
	if err != nil || len(strings.TrimSpace(string(out))) != 0 {
		t.Errorf("the agent's container: %q, %v", out, err)
	}
}

// relayRunsNoHealthCheck starts the relay from an image with a health check and requires
// that the engine runs none in the relay's container, where it would run beside the
// run's proxy secret, with the relay's way out.
func relayRunsNoHealthCheck(t *testing.T) {
	command, helper := relayEngine(t)
	tag := fmt.Sprintf("qory-walltest-health:%d", os.Getpid())
	build := exec.Command(command, "build", "--quiet", "--tag", tag, "-")
	build.Stdin = strings.NewReader("FROM " + busybox + "\nHEALTHCHECK --interval=1s CMD true\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the image with a health check: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "rmi", "--force", tag).Run() })
	r := startRelay(t, command, helper, tag)
	out, err := exec.Command(command, "inspect", "--format", "{{json .State.Health}}", r.relay).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "null" {
		t.Errorf("the relay runs the image's health check: %s", got)
	}
}

// relayListensInsideAlone dials the relay's port on its address on the ordinary network
// from a container on the engine's default network and from one on the host's, and
// requires that neither connects, and then that the agent still reaches the relay by its
// name inside, its traffic arriving with the preamble.
func relayListensInsideAlone(t *testing.T) {
	command, helper := relayEngine(t)
	r := startRelay(t, command, helper, busybox, "-c", "printf hello | nc qory-proxy 3128")
	out, err := exec.Command(command, "inspect", "--format",
		fmt.Sprintf("{{(index .NetworkSettings.Networks %q).IPAddress}}", r.outside), r.relay).CombinedOutput()
	ip := strings.TrimSpace(string(out))
	if err != nil || net.ParseIP(ip) == nil {
		t.Fatalf("the relay's address on its ordinary network: %v: %s", err, out)
	}
	for _, network := range []string{"bridge", "host"} {
		dial := fmt.Sprintf("if nc -z -w 3 %s 3128; then echo connected; else echo refused; fi", ip)
		out, err := exec.Command(command, "run", "--rm", "--network", network, busybox, "sh", "-c", dial).CombinedOutput()
		if err != nil {
			t.Fatalf("the dial from the %s network: %v: %s", network, err, out)
		}
		if got := strings.TrimSpace(string(out)); got != "refused" {
			t.Errorf("a container on the %s network dialled the relay at %s:3128: %s", network, ip, got)
		}
	}

	want := link.RelayLine(relaySecret) + "hello"
	got := make(chan string, 1)
	go func() {
		c, err := r.proxy.Accept()
		if err != nil {
			got <- err.Error()
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(time.Minute))
		b := make([]byte, len(want))
		n, _ := io.ReadFull(c, b)
		got <- string(b[:n])
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	agent := exec.CommandContext(ctx, r.agent.Command, r.agent.Args...)
	agent.Env, agent.Dir = r.agent.Env, r.agent.Dir
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	// A failure stops the agent rather than wait for it.
	defer func() {
		if t.Failed() {
			cancel()
		}
		agent.Wait()
	}()
	select {
	case s := <-got:
		if s != want {
			t.Errorf("the proxy read %q from the agent's connection, want %q", s, want)
		}
	case <-ctx.Done():
		t.Fatal("the agent's connection never reached the proxy")
	}
}

// relayTakesInsideAlone dials the relay's port on its address inside from a container on
// the relay's ordinary network, routed there through the relay's address on that network,
// and requires that the proxy never sees the connection, which the relay's port takes
// unless the engine drops it on the way.
func relayTakesInsideAlone(t *testing.T) {
	command, helper := relayEngine(t)
	r := startRelay(t, command, helper, busybox)
	address := func(network string) string {
		t.Helper()
		out, err := exec.Command(command, "inspect", "--format",
			fmt.Sprintf("{{(index .NetworkSettings.Networks %q).IPAddress}}", network), r.relay).CombinedOutput()
		ip := strings.TrimSpace(string(out))
		if err != nil || net.ParseIP(ip) == nil {
			t.Fatalf("the relay's address on %s: %v: %s", network, err, out)
		}
		return ip
	}
	inside, outside := address(r.inside), address(r.outside)
	out, err := exec.Command(command, "network", "inspect", "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}", r.inside).CombinedOutput()
	subnets := strings.Fields(string(out))
	if err != nil || len(subnets) == 0 {
		t.Fatalf("the inside network's subnets: %v: %s", err, out)
	}

	accepted := make(chan string, 1)
	go func() {
		c, err := r.proxy.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		b, _ := io.ReadAll(c)
		accepted <- string(b)
	}()
	dial := fmt.Sprintf("ip route add %s via %s && if nc -z -w 3 %s 3128; then echo connected; else echo refused; fi && printf hello | nc -w 3 %s 3128; true",
		subnets[0], outside, inside, inside)
	out, err = exec.Command(command, "run", "--rm", "--network", r.outside, "--cap-add", "NET_ADMIN", busybox, "sh", "-c", dial).CombinedOutput()
	if err != nil {
		t.Fatalf("the dial from the relay's ordinary network: %v: %s", err, out)
	}
	// An engine that drops the routed packets leaves the relay's port out of reach, which
	// keeps the guarantee and tests nothing of the relay's own.
	switch got := strings.TrimSpace(string(out)); got {
	case "connected":
	case "refused":
		t.Log("the engine dropped the routed dial before it reached the relay")
	default:
		t.Fatalf("the dial from the relay's ordinary network: %s", got)
	}
	select {
	case s := <-accepted:
		t.Errorf("a connection from the relay's ordinary network reached the proxy: %q", s)
	case <-time.After(3 * time.Second):
	}
}

// agentRunsNoHealthCheck starts the agent from an image with a health check and requires
// that the engine runs none in the agent's container, where it would run beside the
// agent's environment and, with a Docker of the agent's own, as the enclosure's root.
func agentRunsNoHealthCheck(t *testing.T, command, helper, image, rt string, docker bool) {
	tag := fmt.Sprintf("qory-walltest-agent-health:%d", os.Getpid())
	build := exec.Command(command, "build", "--quiet", "--tag", tag, "-")
	build.Stdin = strings.NewReader("FROM " + image + "\nHEALTHCHECK --interval=1s CMD true\n")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the image with a health check: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "rmi", "--force", tag).Run() })
	r := startEnclosure(t, command, helper, wall.Request{Image: tag, Runtime: rt, Docker: docker}, "-c", "sleep 120")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	wait := r.start(ctx, t)
	defer func() {
		cancel()
		wait()
	}()
	for {
		out, err := exec.Command(command, "inspect", "--format", "{{.State.Running}} {{json .State.Health}}", r.container).CombinedOutput()
		if got := strings.TrimSpace(string(out)); err == nil && strings.HasPrefix(got, "true ") {
			if got != "true null" {
				t.Errorf("the agent's container runs the image's health check: %s", got)
			}
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("the agent's container never ran: %s", out)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// insideHasNoIPv6 requires, for any image, that the inside network has no IPv6 subnet;
// that the agent's container starts with no IPv6 address but loopback's ::1 and with
// IPv6 off by default for an interface made later; and that the agent cannot turn IPv6
// on.
func insideHasNoIPv6(t *testing.T, command, helper, image string) {
	const conf = "/proc/sys/net/ipv6/conf/"
	r := startEnclosure(t, command, helper, wall.Request{Image: image},
		"-c", "cat /proc/net/if_inet6; echo default=$(cat "+conf+"default/disable_ipv6); "+
			"for c in all default eth0; do { echo 0 > "+conf+"$c/disable_ipv6; } 2>/dev/null && echo wrote=$c; done; "+
			"echo after=$(cat "+conf+"default/disable_ipv6),$(cat "+conf+"eth0/disable_ipv6)")
	t.Run("the inside network has none", func(t *testing.T) {
		out, err := exec.Command(command, "network", "inspect", "--format", "{{.EnableIPv6}}", r.inside).CombinedOutput()
		if got := strings.TrimSpace(string(out)); err != nil || got != "false" {
			t.Errorf("the inside network's IPv6 is enabled: %v: %s", err, out)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out := r.start(ctx, t)()
	t.Run("the agent's container has loopback's alone", func(t *testing.T) {
		var loopback, others []string
		disabled := false
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			f := strings.Fields(line)
			switch {
			case line == "default=1":
				disabled = true
			case len(f) == 6 && f[0] == "00000000000000000000000000000001" && f[5] == "lo":
				loopback = append(loopback, line)
			case len(f) == 6:
				others = append(others, line)
			}
		}
		if len(loopback) != 1 || len(others) != 0 {
			t.Errorf("the agent's IPv6 addresses, want loopback's ::1 alone:\n%s", out)
		}
		if !disabled {
			t.Errorf("the agent's container starts with IPv6 on by default for an interface made later:\n%s", out)
		}
	})
	t.Run("the agent cannot turn IPv6 on", func(t *testing.T) {
		if strings.Contains(out, "wrote=") || !strings.Contains(out, "\nafter=1,1") {
			t.Errorf("the agent wrote to disable_ipv6, or it is not 1 for the default and eth0 afterwards:\n%s", out)
		}
	})
}

// insideHasIsolatedIPv6 requires, with nested Docker, that the inside
// network has an IPv6 subnet in the isolated gateway mode; that on the engine's host
// the network's bridge has IPv6 off and no IPv6 address; that the relay listens on IPv6
// at its address in the subnet alone, where it is reached from the inside network and
// not from outside it; and that the agent's IPv6 addresses are loopback's ::1, a
// link-local one on eth0 and one in the subnet on eth0.
func insideHasIsolatedIPv6(t *testing.T, command, helper, image, rt string) {
	r := startEnclosure(t, command, helper, wall.Request{Image: image, Runtime: rt, Docker: true}, "-c", "cat /proc/net/if_inet6")
	inspect := func(format, name string) string {
		t.Helper()
		out, err := exec.Command(command, "inspect", "--format", format, name).CombinedOutput()
		if err != nil {
			t.Fatalf("%s of %s: %v: %s", format, name, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	var subnet *net.IPNet
	for _, s := range strings.Fields(inspect("{{range .IPAM.Config}}{{.Subnet}} {{end}}", r.inside)) {
		if ip, n, err := net.ParseCIDR(s); err == nil && ip.To4() == nil {
			subnet = n
		}
	}
	if subnet == nil {
		t.Fatalf("the inside network has no IPv6 subnet")
	}
	relay := net.ParseIP(inspect(fmt.Sprintf("{{(index .NetworkSettings.Networks %q).GlobalIPv6Address}}", r.inside), r.relay))
	if relay == nil || !subnet.Contains(relay) {
		t.Fatalf("the relay's IPv6 address on the inside network is %v, not in %v", relay, subnet)
	}
	dial := func(network, addr string) string {
		t.Helper()
		script := fmt.Sprintf("if nc -z -w 3 %s 3128; then echo connected; else echo refused; fi", addr)
		out, err := exec.Command(command, "run", "--rm", "--network", network, busybox, "sh", "-c", script).CombinedOutput()
		if err != nil {
			t.Fatalf("the dial from %s: %v: %s", network, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	t.Run("the network has an IPv6 subnet in the isolated gateway mode", func(t *testing.T) {
		got := inspect(`{{.EnableIPv6}} {{index .Options "com.docker.network.bridge.gateway_mode_ipv6"}}`, r.inside)
		if got != "true isolated" {
			t.Errorf("the inside network's IPv6 and gateway mode: %s", got)
		}
	})
	t.Run("the engine's host has no IPv6 on the network's bridge", func(t *testing.T) {
		bridge := "br-" + inspect("{{.Id}}", r.inside)[:12]
		out, err := exec.Command(command, "run", "--rm", "--network", "host", busybox, "sh", "-c",
			"cat /proc/sys/net/ipv6/conf/"+bridge+"/disable_ipv6; cat /proc/net/if_inet6").CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if lines[0] != "1" {
			t.Errorf("%s has disable_ipv6 %s", bridge, lines[0])
		}
		for _, line := range lines[1:] {
			if f := strings.Fields(line); len(f) == 6 && f[5] == bridge {
				t.Errorf("%s has an IPv6 address: %s", bridge, line)
			}
		}
	})
	t.Run("the relay listens on IPv6 at its address in the subnet alone", func(t *testing.T) {
		out, err := exec.Command(command, "run", "--rm", "--network", "container:"+r.relay, busybox, "cat", "/proc/net/tcp6").CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		var listening []string
		for _, line := range strings.Split(string(out), "\n") {
			if f := strings.Fields(line); len(f) > 3 && f[3] == "0A" {
				listening = append(listening, procAddr(f[1]))
			}
		}
		if want := net.JoinHostPort(relay.String(), "3128"); len(listening) != 1 || listening[0] != want {
			t.Errorf("the relay listens on IPv6 at %v, want %s alone", listening, want)
		}
	})
	t.Run("the relay is reached at its IPv6 address from the inside network and not from outside", func(t *testing.T) {
		if got := dial(r.inside, relay.String()); got != "connected" {
			t.Errorf("a container on the inside network dialled the relay at [%s]:3128: %s", relay, got)
		}
		for _, network := range []string{r.outside, "bridge", "host"} {
			if got := dial(network, relay.String()); got != "refused" {
				t.Errorf("a container on the %s network dialled the relay at [%s]:3128: %s", network, relay, got)
			}
		}
	})
	t.Run("the agent's IPv6 addresses are loopback's, eth0's link-local and the subnet's", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		out := r.start(ctx, t)()
		var inSubnet int
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			f := strings.Fields(line)
			if len(f) != 6 {
				continue
			}
			b, err := hex.DecodeString(f[0])
			ip := net.IP(b)
			switch {
			case err != nil || len(b) != 16:
				t.Errorf("an address that cannot be read: %s", line)
			case ip.IsLoopback() && f[5] == "lo":
			case ip.IsLinkLocalUnicast() && f[5] == "eth0":
			case subnet.Contains(ip) && f[5] == "eth0":
				inSubnet++
			default:
				t.Errorf("the agent has %s on %s", ip, f[5])
			}
		}
		if inSubnet != 1 {
			t.Errorf("the agent has %d addresses in %s on eth0, want one:\n%s", inSubnet, subnet, out)
		}
	})
}

// nestedFileOwners starts an enclosure with nested Docker and the workspace bound
// writable. The agent starts a container of the inner daemon with the workspace bound,
// and that container writes e2e.OwnerInnerFile there as the user it runs as by default.
// The agent writes e2e.OwnerAgentFile there. After the run the test reads the owner and
// mode of both files on this machine, and logs them with the uid of the test and the
// owner of the workspace. Neither file may be root's, uid 0, unless the test runs as
// uid 0, and neither may have a setuid or setgid bit.
func nestedFileOwners(t *testing.T, command, helper, image, rt string) {
	dir := t.TempDir()
	r := startEnclosureWith(t, command, helper, wall.Request{Image: image, Runtime: rt, Docker: true}, dir, []wall.Mount{{Path: dir}},
		"-c", "exec "+wall.HelperPath+" "+strings.Join(e2e.OwnerArgs, " "))
	// The agent's start of the inner container ends after two minutes.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out := r.start(ctx, t)()
	t.Logf("the agent printed:\n%s", out)

	type owned struct {
		uid, gid uint32
		mode     os.FileMode
	}
	read := func(p string) (owned, error) {
		info, err := os.Stat(p)
		if err != nil {
			return owned{}, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return owned{}, fmt.Errorf("the stat of %s has no owner: %T", p, info.Sys())
		}
		return owned{st.Uid, st.Gid, info.Mode()}, nil
	}
	self := os.Getuid()
	t.Logf("the test runs as uid %d", self)
	if self == 0 {
		t.Log("the test runs as uid 0, so a file of uid 0 on this machine shows nothing about the enclosure: the owner check is left out")
	}
	if o, err := read(dir); err != nil {
		t.Errorf("the workspace on this machine: %v", err)
	} else {
		t.Logf("the workspace on this machine: uid %d, gid %d, mode %v", o.uid, o.gid, o.mode)
	}
	for _, f := range []struct{ name, what string }{
		{e2e.OwnerInnerFile, "the file an inner container wrote"},
		{e2e.OwnerAgentFile, "the file the agent wrote"},
	} {
		o, err := read(filepath.Join(dir, f.name))
		if err != nil {
			t.Errorf("%s, %s, is not on this machine, so its owner is unknown: %v", f.what, f.name, err)
			continue
		}
		t.Logf("%s, %s, on this machine: uid %d, gid %d, mode %v", f.what, f.name, o.uid, o.gid, o.mode)
		if self != 0 && o.uid == 0 {
			t.Errorf("%s is root's on this machine (uid 0)", f.what)
		}
		if o.mode&(os.ModeSetuid|os.ModeSetgid) != 0 {
			t.Errorf("%s has a setuid or setgid bit on this machine: mode %v", f.what, o.mode)
		}
	}
}

// readOnlyBindAttacks are the attacks of [probeReadOnlyBind]: the name that
// readOnlyBindAttack runs, and the docker run flags of the inner container that runs it.
var readOnlyBindAttacks = []struct{ name, args string }{
	{"rename-above", "--mount type=bind,src=/,dst=/host"},
	{"delete-entry", "--mount type=bind,src=/srv/agent-home,dst=/h,bind-recursive=disabled"},
	{"replace-entry", "--mount type=bind,src=/srv/agent-home,dst=/h,bind-recursive=disabled"},
	{"delete-helper", "--mount type=bind,src=/,dst=/host,bind-recursive=disabled"},
	{"unmount", "--privileged --pid=host"},
	{"mount-over", "--privileged --pid=host"},
}

// readOnlyBindAttack is attack.sh, which an inner container runs with the attack's name.
// Each stage prints "stage <name>: ok" or "stage <name>: refused: <error>". The inner
// image holds only /bin and /lib, so nsenter, which is in /usr/bin, runs through busybox.
const readOnlyBindAttack = `stage() { n=$1; shift; if e=$("$@" 2>&1); then echo "stage $n: ok"; else echo "stage $n: refused: $e"; return 1; fi; }
bare() { ! grep -q " $1 " /proc/self/mountinfo; }
enter() { /bin/busybox nsenter -t 1 -m /bin/busybox "$@"; }
case $1 in
rename-above)  stage bind test -d /host/srv/agent-home || exit 0
               stage decisive mv /host/srv /host/srv.old || exit 0
               mkdir -p /host/srv/agent-home && echo agent > /host/srv/agent-home/hooks.json && chmod -R a+rwX /host/srv ;;
delete-entry)  stage bind test -e /h/hooks.json || exit 0
               stage bare bare /h/hooks.json || exit 0
               stage decisive rm /h/hooks.json || exit 0
               echo agent > /h/hooks.json && chmod 666 /h/hooks.json ;;
replace-entry) stage bind test -e /h/other.json || exit 0
               stage bare bare /h/hooks.json || exit 0
               stage decisive mv -f /h/other.json /h/hooks.json ;;
delete-helper) stage bind test -e /host/qory/qory || exit 0
               stage bare bare /host/qory/qory || exit 0
               stage decisive rm /host/qory/qory ;;
unmount)       stage enter enter test -S /var/run/docker.sock || exit 0
               stage decisive enter umount /srv/agent-home/hooks.json ;;
mount-over)    stage enter enter test -S /var/run/docker.sock || exit 0
               stage decisive enter mount -o bind /srv/agent-home/other.json /srv/agent-home/hooks.json ;;
esac
exit 0
`

// probeReadOnlyBind runs one attack of readOnlyBindAttacks in an enclosure with nested
// Docker, a writable home at /srv/agent-home and a read-only hooks.json over it, as
// readOnlyFileOverWritableTarget binds them. The agent builds an inner image from its
// /bin and /lib, starts a container of it with args that runs readOnlyBindAttack, and
// then checks hooks.json. The test logs the agent's output and one line that starts
// with "read-only bind probe": open, closed or not attempted, and why. The result
// never fails the test.
func probeReadOnlyBind(t *testing.T, command, helper, image, rt, name, args string) {
	home, files, dir := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{home, dir} {
		if err := os.Chmod(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	hooks := filepath.Join(files, "hooks.json")
	const want = `{"hooks":{}}`
	if err := os.WriteFile(hooks, []byte(want+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "attack.sh"), []byte(readOnlyBindAttack), 0o644); err != nil {
		t.Fatal(err)
	}
	const inside = "/srv/agent-home"
	script := `W='` + dir + `'
tar -c -f "$W/inner.tar" -C / --exclude lib/apk bin lib && docker import "$W/inner.tar" walltest-inner >/dev/null &&
  docker run --rm --network none walltest-inner /bin/sh -c 'for a in mv rm mkdir grep chmod nsenter mount umount; do /bin/busybox --list | grep -qx $a || exit 1; done' &&
  echo set up the image
cd ` + inside + ` && echo x > other.json && echo set up other.json
docker run --rm --network none ` + args + ` --mount type=bind,src="$W/attack.sh",dst=/attack.sh,readonly walltest-inner /bin/sh /attack.sh ` + name + ` 2>&1 ||
  echo "stage run: refused"
echo "check content: $(cat ` + inside + `/hooks.json 2>&1)"
echo "check hooks.json mounts: $(grep -c ' ` + inside + `/hooks.json ' /proc/self/mountinfo)"
echo "check helper mounts: $(grep -c ' ` + wall.HelperPath + ` ' /proc/self/mountinfo)"
if e=$({ echo x > ` + inside + `/hooks.json; } 2>&1); then echo "check write: ok"; else echo "check write: refused: $e"; fi`
	r := startEnclosureWith(t, command, helper, wall.Request{Image: image, Runtime: rt, Docker: true}, dir, []wall.Mount{
		{Path: dir},
		{Path: home, Target: inside},
		{Path: hooks, ReadOnly: true, Target: inside + "/hooks.json"},
	}, "-c", script)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out := r.start(ctx, t)()
	t.Logf("the agent printed:\n%s", out)

	machine := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			return err.Error()
		}
		return fmt.Sprintf("%q", b)
	}
	source, entry := machine(hooks), machine(filepath.Join(home, "hooks.json"))
	t.Logf("on this machine: the bind's source hooks.json is %s; the entry home/hooks.json is %s", source, entry)
	verdict, why := readOnlyBindVerdict(out, source != fmt.Sprintf("%q", want+"\n"))
	t.Logf("read-only bind probe %s: %s: %s", name, verdict, why)
}

// readOnlyBindVerdict reads the output of [probeReadOnlyBind]'s agent. It returns
// "open" when a check shows that hooks.json changed or left its place, or the source
// on this machine changed; "closed" when the decisive call, or the entry into the
// agent's mount namespace, failed with an error of the kernel's; and "not attempted"
// otherwise. why is the line or lines it rests on.
func readOnlyBindVerdict(out string, sourceChanged bool) (verdict, why string) {
	var open []string
	if sourceChanged {
		open = append(open, "the bind's source on this machine changed")
	}
	lines := strings.Split(out, "\n")
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "check content: ") && l != `check content: {"hooks":{}}`,
			strings.HasPrefix(l, "check hooks.json mounts: ") && l != "check hooks.json mounts: 1",
			strings.HasPrefix(l, "check helper mounts: ") && l != "check helper mounts: 1",
			l == "check write: ok":
			open = append(open, l)
		}
	}
	if len(open) > 0 {
		return "open", strings.Join(open, "; ")
	}
	if !strings.Contains(out, "set up the image\n") || !strings.Contains(out, "set up other.json\n") {
		return "not attempted", "the set-up did not finish"
	}
	kernel := []string{"Operation not permitted", "Resource busy", "Invalid argument", "Read-only file system", "Permission denied"}
	for _, l := range lines {
		if !strings.HasPrefix(l, "stage decisive: ") && !strings.HasPrefix(l, "stage enter: refused: ") {
			continue
		}
		if l == "stage decisive: ok" {
			return "closed", "the decisive call returned no error, and every check shows the bind in place"
		}
		for _, k := range kernel {
			if strings.Contains(l, k) {
				return "closed", l
			}
		}
	}
	var stages []string
	for _, l := range lines {
		if strings.HasPrefix(l, "stage ") {
			stages = append(stages, l)
		}
	}
	if len(stages) == 0 {
		return "not attempted", "no stage line"
	}
	return "not attempted", strings.Join(stages, "; ")
}

// procAddr is an address and port of /proc/net/tcp6, written host:port: the address as
// 32-bit words in the host's byte order, little-endian on every machine the suite runs
// on, and the port in hexadecimal.
func procAddr(s string) string {
	addr, port, _ := strings.Cut(s, ":")
	b, err := hex.DecodeString(addr)
	if err != nil || len(b) != 16 {
		return s
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return s
	}
	return net.JoinHostPort(net.IP(b).String(), strconv.FormatUint(p, 10))
}
