package wall

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/refusal"
)

// byReference is an image a run names by its reference pinned by digest.
const byReference = "registry.example/agents/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// at is the index of the first line that starts with the prefix, -1 when none does.
func at(lines []string, prefix string) int {
	return slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, prefix) })
}

// TestDockerFetchesAnImageByReferenceFirst pins the fetch of an image a run names by its
// reference: Pull runs docker pull of the image, then checks its user; Prepare makes the
// first network and pulls nothing; the relay starts from the request's RelayImage, the machine's default; the
// first use finds the image by its digest after the relay starts and creates a container
// of the image, never started and on no network, before the agent's, removed with the
// rest.
func TestDockerFetchesAnImageByReferenceFirst(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	req := Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}
	if err := d.Pull(context.Background(), req, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	e, err := d.Prepare(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := e.Wrap(context.Background(), launch())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	check := "docker image inspect --format '{{json .RepoDigests}}' " + byReference
	pull, inspect, network := at(rec.lines, "docker pull "+byReference), at(rec.lines, "docker image inspect --format '{{json .Config}}' "+byReference), at(rec.lines, "docker network create")
	listens := at(rec.lines, "docker logs qory-"+runID+"-relay")
	found := -1
	if listens > 0 {
		found = at(rec.lines[listens:], check)
	}
	all := strings.Join(rec.lines, "\n")
	if pull != 0 || inspect != 1 || network != 2 || found != 1 || strings.Count(all, "docker pull ") != 1 || strings.Count(all, check) != 1 {
		t.Errorf("the pull at %d, the user's inspect at %d, the first network at %d, the first use's check %d after the relay listens, and no other check:\n%s", pull, inspect, network, found, all)
	}
	relay := at(rec.lines, "docker create --name qory-"+runID+"-relay ")
	if relay < 0 || !strings.Contains(rec.lines[relay], " --entrypoint /qory/qory example.com/agent:1 relay ") {
		t.Errorf("the relay does not start from the machine's default:\n%s", strings.Join(rec.lines, "\n"))
	}
	image := at(rec.lines, "docker create --name qory-"+runID+"-image --label dev.qory.run="+runID+" --network none --pull=never --entrypoint /qory/qory "+byReference)
	if image < relay {
		t.Errorf("the image's container is not created after the relay:\n%s", strings.Join(rec.lines, "\n"))
	}
	if at(rec.lines, "docker rm --force --volumes qory-"+runID+"-image") < 0 {
		t.Errorf("the image's container is left:\n%s", strings.Join(rec.lines, "\n"))
	}
	if entry := slices.Index(wrapped.Args, "--entrypoint"); entry < 0 || wrapped.Args[entry+2] != byReference {
		t.Errorf("the agent does not start from the image by reference: %s", words(wrapped.Args))
	}
	if never := slices.Index(wrapped.Args, "--pull=never"); never < 0 || never > slices.Index(wrapped.Args, "--entrypoint") {
		t.Errorf("the agent's container may pull the image by reference: %s", words(wrapped.Args))
	}
}

// TestDockerGivesAnImageByReferenceNestedDocker pins an image by reference under a
// prefix with Docker: Pull fetches it and checks its user as for any image by
// reference; the agent's container of a launch with Nest then starts from it as the
// enclosure's root under the request's runtime, with the helper as its entry point,
// which starts the daemon and then the launch as the wall's user, with --pull=never;
// and the relay starts from the machine's default.
func TestDockerGivesAnImageByReferenceNestedDocker(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, NestArgs: []string{"nest"}, sys: rec}
	req := Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true, Runtime: "sysbox-runc", Docker: true}
	if err := d.Pull(context.Background(), req, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	e, err := d.Prepare(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	l := launch()
	l.Nest = true
	wrapped, err := e.Wrap(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	run := words(wrapped.Args)
	for _, want := range []string{
		"--runtime sysbox-runc --user 0:0 --security-opt no-new-privileges --init --mount type=volume,dst=/var/lib/docker",
		"--pull=never --entrypoint /qory/qory " + byReference + " nest --dir /work --user 1000:1000 -- claude",
	} {
		if !strings.Contains(run, want) {
			t.Errorf("the agent's command lacks %q:\n%s", want, run)
		}
	}
	if at(rec.lines, "docker pull "+byReference) != 0 || strings.Count(strings.Join(rec.lines, "\n"), "docker pull ") != 1 {
		t.Errorf("the image was not pulled first, once:\n%s", strings.Join(rec.lines, "\n"))
	}
	relay := at(rec.lines, "docker create --name qory-"+runID+"-relay ")
	if relay < 0 || !strings.Contains(rec.lines[relay], " --entrypoint /qory/qory example.com/agent:1 relay ") {
		t.Errorf("the relay does not start from the machine's default:\n%s", strings.Join(rec.lines, "\n"))
	}
}

// TestDockerPullsAMachinesImageAsBefore pins the containers of an image the machine
// defines: neither the container the wall reads the image's files from nor the agent's
// runs with --pull=never, so the engine pulls an image of the machine's that it does
// not have when it creates them.
func TestDockerPullsAMachinesImageAsBefore(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	req := Request{RunID: runID, Image: "example.com/agent:1", RelayImage: "example.com/relay:1"}
	e, err := d.Prepare(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := e.Wrap(context.Background(), launch())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	image := at(rec.lines, "docker create --name qory-"+runID+"-image ")
	if image < 0 || strings.Contains(rec.lines[image], "--pull") || slices.Contains(wrapped.Args, "--pull=never") {
		t.Errorf("a machine's image with --pull:\n%s\n%s", strings.Join(rec.lines, "\n"), words(wrapped.Args))
	}
}

// TestDockerRefusesAnImageWhoseUserIsRoot pins the user check of an image by reference:
// no user, unset or empty, root, a uid of 0 in any spelling, with or without a group,
// and a name the image's /etc/passwd maps to uid 0 are image_user_root, and so is a
// name it cannot map; any other user passes. Pull makes no network and leaves no
// container either way.
func TestDockerRefusesAnImageWhoseUserIsRoot(t *testing.T) {
	const passwd = "root:x:0:0:root:/root:/bin/sh\ntoor:x:00:0::/:/bin/sh\napp:x:1000:1000::/srv/app:/bin/sh\n"
	for _, c := range []struct {
		user   string
		passwd bool
		root   bool
	}{
		{"none", true, true},
		{"null", true, true},
		{`""`, true, true},
		{`"0"`, true, true},
		{`"00"`, true, true},
		{`"0:1000"`, true, true},
		{`"root"`, true, true},
		{`"root:app"`, true, true},
		{`"toor"`, true, true},
		{`"app"`, false, true},
		{`"nobody"`, true, true},
		{`"1000"`, false, false},
		{`"1000:0"`, false, false},
		{`"app"`, true, false},
		{`"app:app"`, true, false},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: c.user}
		if c.passwd {
			rec.files = map[string]string{"/etc/passwd": passwd}
		}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
		err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, nil)
		var r *accesskey.Refusal
		switch {
		case !c.root && err != nil:
			t.Errorf("user %s (passwd %v): %v", c.user, c.passwd, err)
		case at(rec.lines, "docker create") >= 0 && at(rec.lines, "docker rm --force --volumes qory-"+runID+"-image") < 0:
			t.Errorf("user %s: the image's container is left:\n%s", c.user, strings.Join(rec.lines, "\n"))
		case !c.root:
		case !errors.As(err, &r) || r.Code != refusal.ImageUserRoot || !slices.Equal(r.Names, []string{byReference}):
			t.Errorf("user %s (passwd %v): %v, want image_user_root", c.user, c.passwd, err)
		case at(rec.lines, "docker network") >= 0:
			t.Errorf("user %s: a network was made before the refusal:\n%s", c.user, strings.Join(rec.lines, "\n"))
		}
	}
}

// TestDockerLeavesNothingWhenTheFetchFails pins that an image by reference that cannot
// be fetched is an error of Pull, that the wall made nothing for it, and that Wrap then
// refuses the image, which the engine does not hold, before it creates any container of
// it.
func TestDockerLeavesNothingWhenTheFetchFails(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, fail: "docker pull"}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	req := Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}
	if err := d.Pull(context.Background(), req, nil, nil, nil); err == nil {
		t.Fatal("an image that cannot be fetched was pulled")
	}
	if len(rec.lines) != 1 || at(rec.lines, "docker pull "+byReference) != 0 {
		t.Errorf("commands beside the pull:\n%s", strings.Join(rec.lines, "\n"))
	}
	want := "wall docker: fetch " + byReference + " with Pull before its first container starts: the engine does not hold it by its digest"
	e, err := d.Prepare(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Wrap(context.Background(), launch()); err == nil || err.Error() != want {
		t.Errorf("Wrap of an image the engine does not hold: %v, want %s", err, want)
	}
	e.Close(context.Background())
	if at(rec.lines, "docker create --name qory-"+runID+"-image") >= 0 || strings.Count(strings.Join(rec.lines, "\n"), "docker pull") != 1 {
		t.Errorf("Wrap created a container of the image or pulled it:\n%s", strings.Join(rec.lines, "\n"))
	}
	if _, err := d.Prepare(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "--privileged"}); err == nil {
		t.Error("a flag was taken as the relay's image")
	}
}

// TestDockerRefusesAnImageItsRegistryDoesNotHave pins what docker pull prints when it
// fails: an image whose registry has no manifest of the digest, or no repository of the
// name, is image_missing, with the reference as its name; a denied pull is
// image_access_denied, a rate limit image_rate_limited, and an unreachable registry, a
// 502 of the run's proxy or a timeout image_registry_unreachable, each with the
// reference as its name and the engine's line in its detail; a missing layer, a missing
// platform, a proxy that refuses the engine, a host the run's proxy denies, a proxy's
// 407 and an engine the command does not reach are the pull's error. A word in a
// request's URL or the image's reference, such as a repository build-429, decides
// nothing.
// Docker Engine 29.8.2's lines, containerd image store, are recorded against registry:2
// and Zot on a test machine: a digest or a tag the repository does not have, a
// repository the registry does not have and a deleted digest print the same line, the
// reference twice and then "not found"; a "not found" line whose second reference
// differs from the first is the pull's error. Docker Engine 26.1.5's, classic image
// store, are as its
// distribution/errors.go writes them; the denied lines of the containerd store are as
// moby's daemon/containerd/image_pull.go and registry_errors.go write them. An image the
// engine holds by the digest is pulled and refused the same way, and a failed pull is
// the only command: no network and no container of the image.
func TestDockerRefusesAnImageItsRegistryDoesNotHave(t *testing.T) {
	const name = "registry.example/agents/app"
	resolve := func(tail string) string {
		return `Error response from daemon: failed to resolve reference "` + byReference + `": ` + tail + "\n"
	}
	head := `Head "https://registry.example/v2/agents/app/manifests/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": `
	status := "unexpected status from HEAD request to https://registry.example/v2/agents/app/manifests/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef: "
	const (
		missing     = refusal.ImageMissing
		denied      = refusal.ImageAccessDenied
		limited     = refusal.ImageRateLimited
		unreachable = refusal.ImageRegistryUnreachable
	)
	for _, c := range []struct {
		name, out, code string
	}{
		{"29, a digest, repository or deleted digest the registry lacks", resolve(byReference + ": not found"), missing},
		{"29, not found with another reference", resolve(name + "@sha256:" + strings.Repeat("f", 64) + ": not found"), ""},
		{"29, no login", resolve("pull access denied, repository does not exist or may require authorization: authorization failed: no basic auth credentials"), denied},
		{"29, a token's 401", "Error response from daemon: pull access denied for " + name + ", repository does not exist or may require 'docker login'\n", denied},
		{"29, a 401 to the HEAD", "Error response from daemon: unknown: " + strings.TrimPrefix(resolve(status+"401 Unauthorized"), "Error response from daemon: "), denied},
		{"29, a 401 with the registry's message", "Error response from daemon: error from registry: authentication required\n", denied},
		{"29, DENIED", "Error response from daemon: error from registry: requested access to the resource is denied\n", denied},
		{"29, a 403 to the HEAD", resolve(status + "403 Forbidden"), denied},
		{"29, a 429 to the HEAD", resolve(status + "429 Too Many Requests"), limited},
		{"29, a rate limit with the registry's message", "Error response from daemon: error from registry: You have reached your pull rate limit.\n", limited},
		{"29, unreachable", resolve("failed to do request: " + head + "dial tcp 192.0.2.10:443: connect: connection refused"), unreachable},
		{"29, a timeout", resolve("failed to do request: " + head + "dial tcp 192.0.2.10:443: i/o timeout"), unreachable},
		{"29, a host that does not resolve", resolve("failed to do request: " + head + "dial tcp: lookup registry.example on 127.0.0.53:53: no such host"), unreachable},
		{"29, a certificate the engine does not trust", resolve("failed to do request: " + head + "tls: failed to verify certificate: x509: certificate signed by unknown authority"), unreachable},
		{"29, a proxy that refuses the engine", resolve("failed to do request: " + head + "proxyconnect tcp: dial tcp 127.0.0.1:3129: connect: connection refused"), ""},
		{"29, a proxy's 407", resolve("failed to do request: " + head + "Proxy Authentication Required"), ""},
		{"29, a missing layer", "Error response from daemon: failed to copy: httpReadSeeker: failed open: content at https://registry.example/v2/agents/app/blobs/sha256:89abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567 not found: not found\n", ""},
		{"29, no manifest for the platform", "Error response from daemon: no matching manifest for linux/arm64/v8 in the manifest list entries: no match for platform in manifest: not found\n", ""},
		{"29, a file the engine may not write", "Error response from daemon: failed to register layer: open /var/lib/docker/tmp/x: permission denied\n", ""},
		{"no engine", "permission denied while trying to connect to the docker API at unix:///var/run/docker.sock\n", ""},
		{"26, MANIFEST_UNKNOWN", "Error response from daemon: manifest for " + byReference + " not found: manifest unknown: manifest unknown\n", missing},
		{"26, NAME_UNKNOWN", "Error response from daemon: repository " + name + " not found: name unknown: repository name not known to registry\n", missing},
		{"26, DENIED", "Error response from daemon: pull access denied for " + name + ", repository does not exist or may require 'docker login': denied: requested access to the resource is denied\n", denied},
		{"26, UNAUTHORIZED", "Error response from daemon: unauthorized: authentication required\n", denied},
		{"26, TOOMANYREQUESTS", "Error response from daemon: toomanyrequests: You have reached your pull rate limit.\n", limited},
		{"26, unreachable", `Error response from daemon: Get "https://registry.example/v2/": dial tcp 192.0.2.10:443: connect: connection refused` + "\n", unreachable},
		{"26, a timeout", `Error response from daemon: Get "https://registry.example/v2/": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)` + "\n", unreachable},
		{"the engine's deadline", `Error response from daemon: Get "https://registry.example/v2/": context deadline exceeded` + "\n", unreachable},
		{"the run's proxy denies a layer's host", `Error response from daemon: Get "https://layers.example/agents/app/sha256:89abcdef": Forbidden` + "\n", ""},
		{"the run's proxy does not reach the host", `Error response from daemon: Get "https://registry.example/v2/": Bad Gateway` + "\n", unreachable},
		{"29, a registry's 502 to the HEAD", resolve(status + "502 Bad Gateway"), ""},
		{"the run's proxy at its limit", `Error response from daemon: Get "https://registry.example/v2/": Too Many Requests` + "\n", limited},
		{"a repository path with 429", `Error response from daemon: failed to resolve reference "registry.example/team/build-429@sha256:0123": failed to do request: ` +
			`Head "https://registry.example/v2/team/build-429/manifests/sha256:0123": dial tcp 192.0.2.10:443: connect: connection refused` + "\n", unreachable},
		{"a repository path with forbidden", `Error response from daemon: failed to resolve reference "registry.example/forbidden/app@sha256:0123": failed to do request: ` +
			`Head "https://registry.example/v2/forbidden/app/manifests/sha256:0123": dial tcp 192.0.2.10:443: connect: connection refused` + "\n", unreachable},
		{"a missing layer in a repository path with forbidden", "Error response from daemon: failed to copy: httpReadSeeker: failed open: content at https://registry.example/v2/forbidden/app/blobs/sha256:89abcdef not found: not found\n", ""},
	} {
		for _, held := range []bool{false, true} {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`, fail: "docker pull", failOut: c.out}
			if held {
				rec.held = []string{byReference}
			}
			d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
			err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, nil)
			var r *accesskey.Refusal
			line := strings.TrimSpace(c.out)
			switch {
			case len(rec.lines) != 1 || at(rec.lines, "docker pull "+byReference) != 0:
				t.Errorf("%s, held %v: not the pull alone:\n%s", c.name, held, strings.Join(rec.lines, "\n"))
			case c.code == missing && (!errors.As(err, &r) || r.Code != missing || !slices.Equal(r.Names, []string{byReference}) ||
				r.Detail != "the image "+byReference+" is not in its registry"):
				t.Errorf("%s, held %v: %v, want image_missing", c.name, held, err)
			case c.code != "" && c.code != missing && (!errors.As(err, &r) || r.Code != c.code || !slices.Equal(r.Names, []string{byReference}) ||
				!strings.Contains(r.Detail, byReference) || !strings.HasSuffix(r.Detail, "("+line+")")):
				t.Errorf("%s, held %v: %v, want %s with the engine's line", c.name, held, err, c.code)
			case c.code == "" && (err == nil || errors.As(err, &r) || !strings.Contains(err.Error(), "docker pull")):
				t.Errorf("%s, held %v: %v, want the pull's error", c.name, held, err)
			}
		}
	}
}

// TestDockerNamesTheFixOfAFailedPull pins the fix a pull's refusal names. With
// NeverPull, a pull through the run's proxy, the run's credentials are the fix, and a
// rate limit also names gateway.run_limits, since the run's proxy returns 429 too.
// Without it the engine pulls with its own login on the machine, so no text names the
// run's credentials.
func TestDockerNamesTheFixOfAFailedPull(t *testing.T) {
	denied := "Error response from daemon: error from registry: requested access to the resource is denied\n"
	limited := "Error response from daemon: toomanyrequests: You have reached your pull rate limit.\n"
	for _, c := range []struct {
		out       string
		neverPull bool
		want      []string
		not       []string
	}{
		{denied, true, []string{"Give the run a credential that may pull " + byReference}, []string{"gateway.run_limits", "Docker on the machine"}},
		{limited, true, []string{"give the run a credential with a higher limit", "raise gateway.run_limits of the gateway"}, []string{"Docker on the machine"}},
		{denied, false, []string{"Give Docker on the machine a login that may pull " + byReference}, []string{"credential", "gateway.run_limits"}},
		{limited, false, []string{"give Docker on the machine a login with a higher limit"}, []string{"credential", "gateway.run_limits"}},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`, fail: "docker pull", failOut: c.out}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
		err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true, NeverPull: c.neverPull}, nil, nil, nil)
		var r *accesskey.Refusal
		if !errors.As(err, &r) {
			t.Errorf("%q, NeverPull %v: %v, want a refusal", c.out, c.neverPull, err)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(r.Detail, w) {
				t.Errorf("NeverPull %v: %q lacks %q", c.neverPull, r.Detail, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(r.Detail, n) {
				t.Errorf("NeverPull %v: %q names %q", c.neverPull, r.Detail, n)
			}
		}
	}
}

// TestDockerKeepsTheErrorOfAPullWhoseContextEnded pins that a pull whose context ended
// is the pull's error, with no image code, whatever the engine printed.
func TestDockerKeepsTheErrorOfAPullWhoseContextEnded(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`, fail: "docker pull",
		failOut: `Error response from daemon: Get "https://registry.example/v2/": dial tcp 192.0.2.10:443: i/o timeout` + "\n"}
	ctx, cancel := context.WithCancel(context.Background())
	rec.onPull = cancel
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	err := d.Pull(ctx, Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, nil)
	var r *accesskey.Refusal
	if err == nil || errors.As(err, &r) {
		t.Errorf("a pull whose context ended: %v, want the pull's error", err)
	}
}

// TestDockerPullsAnImageItHoldsByTheDigest pins that Pull runs docker pull of an image
// the engine holds by the reference, so that the image's registry decides whether the
// run may read it: Pull never reads the engine's store, and reads the image's user after
// the pull. An image whose user is root is refused after the pull, and an image the
// engine held with no Config, as a containerd store holds an index with the content of
// none of its platforms, has its user read from what the pull fetched.
func TestDockerPullsAnImageItHoldsByTheDigest(t *testing.T) {
	const digest = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, c := range []struct {
		image string
		held  []string
	}{
		{byReference, []string{byReference}},
		{"docker.io/library/app" + digest, []string{"app" + digest}},
		{byReference, []string{"registry.example/agents/other" + digest}},
		{byReference, nil},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`, held: c.held}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
		if err := d.Pull(context.Background(), Request{RunID: runID, Image: c.image, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, nil); err != nil {
			t.Errorf("%s held as %v: %v", c.image, c.held, err)
			continue
		}
		check, pull, user := at(rec.lines, "docker image inspect --format '{{json .RepoDigests}}' "), at(rec.lines, "docker pull "+c.image), at(rec.lines, "docker image inspect --format '{{json .Config}}' "+c.image)
		if check >= 0 || pull != 0 || user != 1 {
			t.Errorf("%s held as %v: the store's check at %d, the pull at %d, the user's inspect at %d:\n%s", c.image, c.held, check, pull, user, strings.Join(rec.lines, "\n"))
		}
	}

	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"root"`, held: []string{byReference}}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, nil)
	var r *accesskey.Refusal
	if !errors.As(err, &r) || r.Code != refusal.ImageUserRoot {
		t.Errorf("a held image whose user is root: %v, want image_user_root", err)
	}
	if at(rec.lines, "docker pull "+byReference) != 0 || at(rec.lines, "docker network") >= 0 {
		t.Errorf("a held image whose user is root was not pulled first, or a network was made:\n%s", strings.Join(rec.lines, "\n"))
	}

	for _, c := range []struct {
		after string
		root  bool
	}{{`"1000:1000"`, false}, {`"root"`, true}, {"null", true}} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: "null", pulledUser: c.after, held: []string{byReference}}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
		err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, nil)
		var r *accesskey.Refusal
		switch {
		case !c.root && err != nil:
			t.Errorf("held with no Config, %s after the pull: %v", c.after, err)
		case !c.root:
		case !errors.As(err, &r) || r.Code != refusal.ImageUserRoot:
			t.Errorf("held with no Config, %s after the pull: %v, want image_user_root", c.after, err)
		}
		if at(rec.lines, "docker pull "+byReference) != 0 || strings.Count(strings.Join(rec.lines, "\n"), "docker pull ") != 1 {
			t.Errorf("held with no Config, %s after the pull: not one pull first:\n%s", c.after, strings.Join(rec.lines, "\n"))
		}
	}
}

// TestDockerFindsTheImageByItsDigestBeforeItsFirstContainer pins the check of the
// engine's store before the first container of an image by reference: the image's
// repository digests list the reference, in either the short form or in full, or the
// wrap is refused, for the same content under another name, another digest of the name
// or no repository digest. An engine that has no such image is refused the same way;
// any other failure of the inspect is the wrap's error, with what the engine said.
func TestDockerFindsTheImageByItsDigestBeforeItsFirstContainer(t *testing.T) {
	const digest = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	wrap := func(rec *recorder, image string) error {
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
		e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: image, RelayImage: "example.com/agent:1", Pull: true})
		if err != nil {
			return err
		}
		defer e.Close(context.Background())
		_, err = e.Wrap(context.Background(), launch())
		return err
	}
	unheld := func(image string) string {
		return "wall docker: fetch " + image + " with Pull before its first container starts: the engine does not hold it by its digest"
	}
	for _, c := range []struct {
		image string
		held  []string
		found bool
	}{
		{byReference, []string{byReference}, true},
		{byReference, []string{"registry.example/agents/other" + digest, byReference}, true},
		{"docker.io/library/app" + digest, []string{"app" + digest}, true},
		{"app" + digest, []string{"docker.io/library/app" + digest}, true},
		{"example/app" + digest, []string{"index.docker.io/example/app" + digest}, true},
		{byReference, []string{"registry.example/agents/other" + digest}, false},
		{byReference, []string{"registry.example:5000/agents/app" + digest}, false},
		{byReference, []string{"registry.example/agents/app@sha256:" + strings.Repeat("f", 64)}, false},
		{"library/app" + digest, []string{"example/app" + digest}, false},
		{byReference, []string{}, false},
		{byReference, nil, false},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, held: c.held}
		err := wrap(rec, c.image)
		switch {
		case c.found && err != nil:
			t.Errorf("%s held as %v: %v", c.image, c.held, err)
		case !c.found && (err == nil || err.Error() != unheld(c.image)):
			t.Errorf("%s held as %v: %v, want %s", c.image, c.held, err, unheld(c.image))
		}
		if at(rec.lines, "docker pull") >= 0 {
			t.Errorf("%s held as %v: the wrap pulled:\n%s", c.image, c.held, strings.Join(rec.lines, "\n"))
		}
	}

	for _, c := range []struct {
		stderr string
		want   string
	}{
		{"Error response from daemon: No such image: " + byReference, unheld(byReference)},
		{"Error: " + byReference + ": image not known", unheld(byReference)},
		{"permission denied while trying to connect to the Docker daemon socket", "image inspect " + byReference},
	} {
		err := wrap(&recorder{t: t, gateway: "172.30.0.1", uid: 1000, stderr: c.stderr}, byReference)
		if err == nil || !strings.Contains(err.Error(), c.want) || (c.want != unheld(byReference) && !strings.Contains(err.Error(), c.stderr)) {
			t.Errorf("%q: %v, want %s", c.stderr, err, c.want)
		}
	}

	if err := wrap(&recorder{t: t, gateway: "172.30.0.1", uid: 1000, down: true}, byReference); err == nil || !strings.Contains(err.Error(), "Cannot connect to the Docker daemon") {
		t.Errorf("an engine that does not answer: %v", err)
	}
}

// TestDockerReadsTheBundleOutOfTheRunsImage pins that the authorities the enclosure
// trusts are the run's image's, read out of a container of it, when the relay starts
// from another image.
func TestDockerReadsTheBundleOutOfTheRunsImage(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000,
		files: map[string]string{"/etc/ssl/certs/ca-certificates.crt": "-----BEGIN CERTIFICATE-----\nIMAGE\n-----END CERTIFICATE-----\n"}}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:2", RelayImage: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	l := launch()
	l.CA = []byte("-----BEGIN CERTIFICATE-----\nRUN\n-----END CERTIFICATE-----\n")
	if _, err := e.Wrap(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	cp := at(rec.lines, "docker cp --follow-link qory-"+runID+"-image:/etc/ssl/certs/ca-certificates.crt -")
	if cp < 0 || at(rec.lines, "docker cp --follow-link qory-"+runID+"-relay:") >= 0 {
		t.Errorf("the bundle is not read out of the run's image:\n%s", strings.Join(rec.lines, "\n"))
	}
}

// TestDockerShowsAMountAtItsTarget pins a mount shown at another path inside: bound at
// its Target, the working directory under it, the docker command started in the
// workspace's directory on this machine; and a Target that is not absolute, or that is,
// holds or lies under /qory, refused.
func TestDockerShowsAMountAtItsTarget(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "i"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	l := launch()
	l.Dir, l.Mounts = "/workspace/src", []Mount{{Path: "/work", Target: "/workspace"}, {Path: "/work/.qory/runs/" + runID, ReadOnly: true}}
	wrapped, err := e.Wrap(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	line := words(wrapped.Args)
	if !strings.Contains(line, "--workdir /workspace/src") || !strings.Contains(line, "--mount type=bind,src=/work,dst=/workspace ") || wrapped.Dir != "/work/src" {
		t.Errorf("the dir %q, the command %s", wrapped.Dir, line)
	}
	for _, target := range []string{"workspace", "/qory", "/qory/workspace", "/"} {
		l := launch()
		l.Dir, l.Mounts = "/workspace", []Mount{{Path: "/work", Target: target}}
		if target != "workspace" {
			l.Dir = target
		}
		if _, err := e.Wrap(context.Background(), l); err == nil {
			t.Errorf("a mount shown at %q was bound", target)
		}
	}
}

// TestDockerNeedsANumericUserForAnImageByReference pins that the wall's user of a run
// in an image by reference is uid:gid in numbers, neither 0, since the engine would
// look a name, or a uid's groups, up in the image's /etc/passwd and /etc/group: a name,
// a uid alone and a gid of 0 are refused before any command, by Pull and by Prepare,
// uid:gid passes, and a run in the machine's image takes them all.
func TestDockerNeedsANumericUserForAnImageByReference(t *testing.T) {
	for _, c := range []struct {
		user string
		ok   bool
	}{
		{"agent", false},
		{"1000", false},
		{"1000:0", false},
		{"1000:000", false},
		{"agent:1000", false},
		{"1000:1000", true},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`, held: []string{byReference}}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, User: c.user, sys: rec}
		req := Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}
		if err := d.Pull(context.Background(), req, nil, nil, nil); (err == nil) != c.ok || (!c.ok && len(rec.lines) != 0) {
			t.Errorf("%s: Pull: %v, after:\n%s", c.user, err, strings.Join(rec.lines, "\n"))
		}
		rec.lines = nil
		e, err := d.Prepare(context.Background(), req)
		switch {
		case c.ok && err != nil:
			t.Errorf("%s: %v", c.user, err)
		case c.ok:
			e.Close(context.Background())
		case err == nil || !strings.Contains(err.Error(), "uid:gid"):
			t.Errorf("%s: %v, want the wall's user as uid:gid", c.user, err)
		case len(rec.lines) != 0:
			t.Errorf("%s: commands before the refusal:\n%s", c.user, strings.Join(rec.lines, "\n"))
		}
		if c.ok {
			continue
		}
		rec = &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
		d = &Docker{Helper: "/h", RelayArgs: []string{"relay"}, User: c.user, sys: rec}
		e, err = d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
		if err != nil {
			t.Errorf("%s in the machine's image: %v", c.user, err)
			continue
		}
		e.Close(context.Background())
	}
}

// TestDockerNeedsTheMachinesImageForTheRelay pins that a run in an image by reference
// without RelayImage is refused before any command, by Prepare and by Pull: its relay
// would otherwise start from the run's image.
func TestDockerNeedsTheMachinesImageForTheRelay(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	if _, err := d.Prepare(context.Background(), Request{RunID: runID, Image: byReference, Pull: true}); err == nil || !strings.Contains(err.Error(), "RelayImage") {
		t.Errorf("an image by reference without RelayImage: %v", err)
	}
	if err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, Pull: true}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "RelayImage") {
		t.Errorf("the pull of an image by reference without RelayImage: %v", err)
	}
	if len(rec.lines) != 0 {
		t.Errorf("commands before the refusal:\n%s", strings.Join(rec.lines, "\n"))
	}
}

// TestDockerStopsReadingAFileOverTheLimit pins the reads out of a container of the
// run's image: an /etc/passwd whose docker cp writes without end is read no further
// than the limit and its tar headers, the command stopped, and the user it would map
// refused as one that cannot be checked; and a bundle that does is read no further
// either, and the run goes on without it.
func TestDockerStopsReadingAFileOverTheLimit(t *testing.T) {
	const most = fileLimit + tarAllowance + 1
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"app"`, endless: "/etc/passwd"}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, nil)
	var r *accesskey.Refusal
	if !errors.As(err, &r) || r.Code != refusal.ImageUserRoot {
		t.Errorf("an endless /etc/passwd: %v, want image_user_root", err)
	}
	if !rec.stopped || rec.streamed > most+64<<10 {
		t.Errorf("the read went on: %d bytes, stopped %v", rec.streamed, rec.stopped)
	}

	rec = &recorder{t: t, gateway: "172.30.0.1", uid: 1000, endless: "/etc/ssl/certs/ca-certificates.crt"}
	d = &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:2", RelayImage: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	l := launch()
	l.CA = []byte("-----BEGIN CERTIFICATE-----\nRUN\n-----END CERTIFICATE-----\n")
	if _, err := e.Wrap(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	if !rec.stopped || rec.streamed > most+64<<10 {
		t.Errorf("the bundle's read went on: %d bytes, stopped %v", rec.streamed, rec.stopped)
	}
}

// certsOf are the files under dir, by their path from it, with their content.
func certsOf(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && p != dir {
			rel, _ := filepath.Rel(dir, p)
			b, _ := os.ReadFile(p)
			out[rel] = string(b)
		}
		return nil
	})
	return out
}

// TestDockerTrustsTheRunsCertificateForThePullAlone pins the run's certificate in
// CertsDir: during the pull, qory-run-<id>.crt with the certificate in the directory of
// the image's registry host and of each other host once, none for a *. pattern or a
// host that cannot be a directory's name; after the pull, also when it fails or its
// context ends, no file of the run's and no directory Pull made, while a directory
// that was there stays with its files; without a certificate, no file at all.
func TestDockerTrustsTheRunsCertificateForThePullAlone(t *testing.T) {
	ca := "-----BEGIN CERTIFICATE-----\nRUN\n-----END CERTIFICATE-----\n"
	file := "qory-run-" + runID + ".crt"
	hosts := []string{"auth.registry.example", "*.registry.example", "registry.example", "auth.registry.example", "../escape", "[::1]:5000", "Registry.Example"}
	for _, c := range []struct {
		name   string
		fail   string
		cancel bool
		ca     string
	}{{name: "a pull"}, {name: "a pull that fails", fail: "docker pull"}, {name: "a pull whose context ends", fail: "docker pull", cancel: true}, {name: "no certificate"}} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "registry.example"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "registry.example", "ca.crt"), []byte("the machine's"), 0o644); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var during map[string]string
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`, fail: c.fail}
			rec.onPull = func() {
				during = certsOf(t, dir)
				if c.cancel {
					cancel()
				}
			}
			d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, CertsDir: dir, sys: rec}
			var given []byte
			if c.name != "no certificate" {
				given = []byte(ca)
			}
			err := d.Pull(ctx, Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, given, hosts, nil)
			if (err != nil) != (c.fail != "") {
				t.Errorf("the pull: %v", err)
			}
			want := map[string]string{"registry.example": "", "registry.example/ca.crt": "the machine's"}
			if given != nil {
				want["registry.example/"+file] = ca
				want["auth.registry.example"] = ""
				want["auth.registry.example/"+file] = ca
			}
			if !maps.Equal(during, want) {
				t.Errorf("during the pull, CertsDir has %q, want %q", during, want)
			}
			after := map[string]string{"registry.example": "", "registry.example/ca.crt": "the machine's"}
			if got := certsOf(t, dir); !maps.Equal(got, after) {
				t.Errorf("after the pull, CertsDir has %q, want %q", got, after)
			}
		})
	}
}

// TestDockerRemovesTheCertificatesBeforeAFailedWrite pins a write of the run's
// certificate that fails for the second host: Pull returns the error of that host, and
// the first host's file and the directory Pull made for it are gone, with no pull.
func TestDockerRemovesTheCertificatesBeforeAFailedWrite(t *testing.T) {
	ca := []byte("-----BEGIN CERTIFICATE-----\nRUN\n-----END CERTIFICATE-----\n")
	dir := t.TempDir()
	// A file where the second host's directory would be: the write into it fails.
	if err := os.WriteFile(filepath.Join(dir, "auth.registry.example"), []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, CertsDir: dir, sys: rec}
	err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, ca, []string{"auth.registry.example"}, nil)
	want := "Make " + dir + " writable for this user, as the machine's start unit does: the run's certificate for auth.registry.example could not be written ("
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("the second host's write: %v, want an error that starts with %s", err, want)
	}
	if got, after := certsOf(t, dir), map[string]string{"auth.registry.example": "not a directory"}; !maps.Equal(got, after) {
		t.Errorf("after the failed write, CertsDir has %q, want %q", got, after)
	}
	if len(rec.lines) != 0 {
		t.Errorf("commands after the failed write:\n%s", strings.Join(rec.lines, "\n"))
	}
}

// TestDockerRefusesASymbolicLinkInCertsDir pins a symbolic link where the run's
// certificate would be written, at the registry host's directory or at the file in it:
// Pull returns the error whose fix is the link, writes nothing where the link leads,
// leaves the link as it was, and runs no command.
func TestDockerRefusesASymbolicLinkInCertsDir(t *testing.T) {
	ca := []byte("-----BEGIN CERTIFICATE-----\nRUN\n-----END CERTIFICATE-----\n")
	for _, c := range []struct{ name, link, want string }{
		{"a host's directory", "registry.example", "Replace the symbolic link %s with a directory"},
		{"the certificate's file", "registry.example/qory-run-" + runID + ".crt", "Remove the symbolic link %s"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir, elsewhere := t.TempDir(), t.TempDir()
			link := filepath.Join(dir, c.link)
			if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(elsewhere, "target"), link); err != nil {
				t.Fatal(err)
			}
			if c.name == "a host's directory" {
				if err := os.Mkdir(filepath.Join(elsewhere, "target"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
			d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, CertsDir: dir, sys: rec}
			err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, ca, nil, nil)
			want := fmt.Sprintf(c.want, link) + ": the run's certificate for registry.example is not written through the symbolic link."
			if err == nil || err.Error() != want {
				t.Errorf("Pull: %v, want %s", err, want)
			}
			after := map[string]string{}
			if c.name == "a host's directory" {
				after["target"] = ""
			}
			if got := certsOf(t, elsewhere); !maps.Equal(got, after) {
				t.Errorf("where the link leads: %q, want %q", got, after)
			}
			if _, err := os.Readlink(link); err != nil {
				t.Errorf("the link: %v", err)
			}
			if len(rec.lines) != 0 {
				t.Errorf("commands after the refusal:\n%s", strings.Join(rec.lines, "\n"))
			}
		})
	}
}

// TestDockerRefusesALinkMadeAfterItsChecks pins a symbolic link out of CertsDir made
// between Trust's checks and its write, at the host's directory or at the file: the
// write fails, nothing is written where the link leads, and the pull runs no command.
func TestDockerRefusesALinkMadeAfterItsChecks(t *testing.T) {
	ca := []byte("-----BEGIN CERTIFICATE-----\nRUN\n-----END CERTIFICATE-----\n")
	for _, at := range []string{"a host's directory", "the certificate's file"} {
		t.Run(at, func(t *testing.T) {
			dir, elsewhere := t.TempDir(), t.TempDir()
			trustPause = func(f string) {
				link, target := f, filepath.Join(elsewhere, "qory.crt")
				if at == "a host's directory" {
					link, target = filepath.Dir(f), elsewhere
					if err := os.Rename(link, link+".moved"); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink(target, link); err != nil {
					t.Fatal(err)
				}
			}
			defer func() { trustPause = nil }()
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
			d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, CertsDir: dir, sys: rec}
			err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, ca, nil, nil)
			if want := "Make " + dir + " writable for this user"; err == nil || !strings.HasPrefix(err.Error(), want) {
				t.Errorf("Pull: %v, want an error that starts with %s", err, want)
			}
			if got := certsOf(t, elsewhere); len(got) != 0 {
				t.Errorf("where the link leads: %q", got)
			}
			if len(rec.lines) != 0 {
				t.Errorf("commands after the refusal:\n%s", strings.Join(rec.lines, "\n"))
			}
		})
	}
}

// TestDockerCleansUpAPullThatPanics pins a pull that panics while it reads the image's
// /etc/passwd, as a caller that recovers meets it: the run's certificate is removed,
// and so is the container the wall read the file from.
func TestDockerCleansUpAPullThatPanics(t *testing.T) {
	dir := t.TempDir()
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"app"`}
	rec.onCopy = func() { panic("docker cp") }
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, CertsDir: dir, sys: rec}
	recovered := func() (v any) {
		defer func() { v = recover() }()
		d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, []byte("CA"), nil, nil)
		return nil
	}()
	if recovered != "docker cp" {
		t.Errorf("the caller recovered %v", recovered)
	}
	if got := certsOf(t, dir); len(got) != 0 {
		t.Errorf("after the panic, CertsDir has %q", got)
	}
	created, removed := at(rec.lines, "docker create --name qory-"+runID+"-image "), at(rec.lines, "docker rm --force --volumes qory-"+runID+"-image")
	if created < 0 || removed < created {
		t.Errorf("the image's container after the panic:\n%s", strings.Join(rec.lines, "\n"))
	}
}

// TestDockerSaysHowToFixACertificateItCannotWriteOrRemove pins the errors of the run's
// certificate: a CertsDir this user cannot write is an error before any pull, with the
// fix first and no file left; a certificate that cannot be removed after the pull is
// an error whose fix is to remove it by hand.
func TestDockerSaysHowToFixACertificateItCannotWriteOrRemove(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a directory of mode 0500")
	}
	ca := []byte("-----BEGIN CERTIFICATE-----\nRUN\n-----END CERTIFICATE-----\n")
	req := Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o755)
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, CertsDir: dir, sys: rec}
	err := d.Pull(context.Background(), req, ca, nil, nil)
	want := "Make " + dir + " writable for this user, as the machine's start unit does: the run's certificate for registry.example could not be written (mkdir " + filepath.Join(dir, "registry.example") + ": permission denied)."
	if err == nil || err.Error() != want {
		t.Errorf("an unwritable CertsDir: %v, want %s", err, want)
	}
	if len(rec.lines) != 0 {
		t.Errorf("commands after the failed write:\n%s", strings.Join(rec.lines, "\n"))
	}

	dir = t.TempDir()
	host := filepath.Join(dir, "registry.example")
	rec = &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
	rec.onPull = func() { os.Chmod(host, 0o500) }
	defer os.Chmod(host, 0o755)
	d = &Docker{Helper: "/h", RelayArgs: []string{"relay"}, CertsDir: dir, sys: rec}
	err = d.Pull(context.Background(), req, ca, nil, nil)
	f := filepath.Join(host, "qory-run-"+runID+".crt")
	want = "Remove " + f + " by hand: the run's certificate stays trusted for registry.example until it is removed (remove " + f + ": permission denied)."
	if err == nil || err.Error() != want {
		t.Errorf("a certificate that cannot be removed: %v, want %s", err, want)
	}
}

// TestTheWallPrintsAnImageWithoutUserInformation pins the image in the wall's errors
// and refusals for a reference with a registry's credentials in its user information:
// the pull gets the reference whole, and each of these has it without them, the engine's
// output they quote included: image_missing; a pull that fails otherwise;
// image_user_root; an image inspect that fails; an image the engine does not hold by its
// digest at the first use; an image the engine does not have under NeverPull; and a
// reference that is not an image reference.
func TestTheWallPrintsAnImageWithoutUserInformation(t *testing.T) {
	const login = "user:pw@"
	ctx := context.Background()
	pull := func(rec *recorder) error {
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
		return d.Pull(ctx, Request{RunID: runID, Image: login + byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, nil)
	}
	wrap := func(rec *recorder) error {
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
		e, err := d.Prepare(ctx, Request{RunID: runID, Image: login + byReference, RelayImage: "example.com/agent:1", Pull: true})
		if err != nil {
			return err
		}
		defer e.Close(ctx)
		_, err = e.Wrap(ctx, launch())
		return err
	}
	noLogin := func(name string, err error, wants ...string) {
		t.Helper()
		if err == nil || strings.Contains(err.Error(), "pw") {
			t.Errorf("%s: %v, want an error with no login", name, err)
			return
		}
		for _, want := range wants {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v, want %q", name, err, want)
			}
		}
	}

	missing := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`, fail: "docker pull",
		failOut: "Error response from daemon: repository registry.example/agents/app not found: name unknown: repository name not known to registry\n"}
	err := pull(missing)
	var r *accesskey.Refusal
	if at(missing.lines, "docker pull "+login+byReference) != 0 {
		t.Errorf("the pull is not of the reference whole:\n%s", strings.Join(missing.lines, "\n"))
	}
	if !errors.As(err, &r) || r.Code != refusal.ImageMissing || !slices.Equal(r.Names, []string{byReference}) ||
		r.Detail != "the image "+byReference+" is not in its registry" {
		t.Errorf("%v, want image_missing of %s", err, byReference)
	}

	denied := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`, fail: "docker pull",
		failOut: `Error response from daemon: failed to resolve reference "` + login + byReference + `": unauthorized for ` + login + "registry.example\n"}
	noLogin("a denied pull", pull(denied), "its registry denied Docker's pull (Error response from daemon: failed to resolve reference \""+byReference+"\": unauthorized for registry.example)")
	failing := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`, fail: "docker pull",
		failOut: `Error response from daemon: failed to resolve reference "` + login + byReference + `": told to fail for ` + login + "registry.example\n"}
	noLogin("a pull that fails", pull(failing), "docker pull "+byReference+": exit status 1: Error response from daemon: failed to resolve reference \""+byReference+"\": told to fail for registry.example")

	root := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"root"`}
	err = pull(root)
	if !errors.As(err, &r) || r.Code != refusal.ImageUserRoot || !slices.Equal(r.Names, []string{byReference}) || strings.Contains(r.Detail, "pw") {
		t.Errorf("an image whose user is root: %v, want image_user_root of %s", err, byReference)
	}

	noLogin("an image inspect that fails", wrap(&recorder{t: t, gateway: "172.30.0.1", uid: 1000, stderr: "permission denied for " + login + byReference}),
		"wall docker: image inspect "+byReference+": ", ": permission denied for "+byReference)
	noLogin("an image not held", wrap(&recorder{t: t, gateway: "172.30.0.1", uid: 1000}),
		"wall docker: fetch "+byReference+" with Pull before its first container starts: the engine does not hold it by its digest")

	const relay = "example.com/relay:1"
	never := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, fail: "-relay ", failOut: "Error response from daemon: No such image: " + login + relay}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, HoldArgs: []string{"hold"}, sys: never}
	e, err := d.Prepare(ctx, Request{RunID: runID, Image: "example.com/agent:1", RelayImage: login + relay, NeverPull: true})
	if err != nil {
		t.Fatal(err)
	}
	noLogin("an image the engine does not have", e.(*dockerEnclosure).StartSetup(ctx, setupLaunch()), "the engine has no image "+relay+",")
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}

	d = &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: &recorder{t: t, uid: 1000}}
	for _, req := range []Request{{RunID: runID, Image: "-" + login + "x"}, {RunID: runID, Image: "i", RelayImage: "-" + login + "x"}} {
		_, err := d.Prepare(ctx, req)
		if err == nil || err.Error() != `wall docker: "x" is not an image reference` {
			t.Errorf("Prepare of %+v: %v", req, err)
		}
	}
}
