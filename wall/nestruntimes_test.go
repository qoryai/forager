package wall

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// podMap is /proc/self/uid_map in a pod with a user namespace, serverMap on a plain
// server.
const (
	podMap    = "         0 3988062208      65536\n"
	serverMap = "         0          0 4294967295\n"
)

// checkNestRuntimes reads b as nest-runtimes.json and refuses a field or a value that the
// wall does not know.
func checkNestRuntimes(b []byte) error {
	var f map[string]nestRuntime
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return err
	}
	for name, r := range f {
		if !runtimeShape.MatchString(name) {
			return fmt.Errorf("%q is not a runtime's name", name)
		}
		if r.UserNamespace != usernsSeparate && r.UserNamespace != usernsShared {
			return fmt.Errorf("%s: user_namespace %q", name, r.UserNamespace)
		}
		for _, c := range r.CapAdd {
			if c == "ALL" || !regexp.MustCompile(`^[A-Z]+(_[A-Z]+)*$`).MatchString(c) {
				return fmt.Errorf("%s: cap_add %q", name, c)
			}
		}
		for _, o := range r.SecurityOpt {
			if !slices.Contains([]string{"seccomp=unconfined", "systempaths=unconfined", "writable-cgroups=true"}, o) {
				return fmt.Errorf("%s: security_opt %q", name, o)
			}
		}
	}
	return nil
}

// TestNestRuntimesFile pins that nest-runtimes.json has only fields and values the wall
// knows, and that the check finds one it does not.
func TestNestRuntimesFile(t *testing.T) {
	if err := checkNestRuntimes(nestRuntimesJSON); err != nil {
		t.Errorf("nest-runtimes.json: %v", err)
	}
	for _, bad := range []string{
		`{"runc": {"user_namespace": "shared", "privileged": true}}`,
		`{"runc": {"user_namespace": "host"}}`,
		`{"runc": {}}`,
		`{"runc": {"user_namespace": "shared", "cap_add": ["ALL"]}}`,
		`{"runc": {"user_namespace": "shared", "cap_add": ["net_admin"]}}`,
		`{"runc": {"user_namespace": "shared", "security_opt": ["label=disable"]}}`,
		`{"--privileged": {"user_namespace": "shared"}}`,
	} {
		if checkNestRuntimes([]byte(bad)) == nil {
			t.Errorf("%s was taken", bad)
		}
	}
}

// TestNestRuntimeOptions pins the options of each container of a run under each kind of
// runtime: only the agent's container of a session with Docker and the app container get
// those of nest-runtimes.json, and a runtime the file does not name gets none. The app
// container gets them only with the filter, and is kept after its end only then.
func TestNestRuntimeOptions(t *testing.T) {
	const (
		needed   = "--cap-add NET_ADMIN --cap-add SYS_ADMIN --cap-add SYS_PTRACE --security-opt seccomp=unconfined --security-opt systempaths=unconfined --security-opt writable-cgroups=true"
		daemon   = "--user 0:0 --security-opt no-new-privileges --init --mount type=volume,dst=/var/lib/docker "
		helped   = "--user 0:0 --cap-drop ALL --security-opt no-new-privileges --init "
		hardened = "--user 1000:1000 --cap-drop ALL --security-opt no-new-privileges --init "
	)
	for _, c := range []struct {
		runtime, docker, noDocker string
		// outer is what nest gets before --user, and app the app container's options, and
		// filter what its nest gets first.
		outer, app, filter string
	}{
		{"sysbox-runc", daemon + "--no-healthcheck", helped, "--outer-userns 4026532464 ", daemon + "--no-healthcheck", ""},
		{"runc", daemon + needed + " --no-healthcheck", hardened, "", daemon + needed + " --mount type=volume,dst=/workspace --no-healthcheck", "--dir /workspace "},
		{"kata", daemon + "--no-healthcheck", hardened, "", daemon + "--no-healthcheck", ""},
	} {
		t.Run(c.runtime, func(t *testing.T) {
			ctx := context.Background()
			rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, usernsID: "4026532464", uidMap: podMap}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, HoldArgs: []string{"run", "hold"}, sys: rec}
			enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "example.com/agent:1-docker", Runtime: c.runtime, Docker: true})
			if err != nil {
				t.Fatal(err)
			}
			defer enc.Close(ctx)
			e := enc.(*dockerEnclosure)
			l := launch()
			l.Proxy = "172.30.0.1:50123"
			wrap := func(f func(context.Context, Launch) (Launch, error), nest bool) string {
				t.Helper()
				l := l
				l.Nest = nest
				w, err := f(ctx, l)
				if err != nil {
					t.Fatal(err)
				}
				return words(w.Args)
			}
			with, without, after := wrap(e.Wrap, true), wrap(e.Wrap, false), wrap(e.WrapAfter, false)
			if _, err := e.CreateApp(ctx, appLaunch(), nil); err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(rec.lines, func(l string) bool { return strings.Contains(l, "--network-alias "+AppAlias) })
			if i < 0 {
				t.Fatalf("no app container in %q", rec.lines)
			}
			app := rec.lines[i]
			filtered := strings.Contains(app, "--dir "+appWorkspace)
			if filtered != (c.filter != "") || strings.Contains(app, "--rm") == filtered {
				t.Errorf("the app container has the filter %v, want %v, and --rm only without it:\n%s", filtered, c.filter != "", app)
			}
			if !filtered && (strings.Contains(app, "--cap-add") || strings.Contains(app, "dst="+appWorkspace) || strings.Contains(app, "unconfined")) {
				t.Errorf("the app container has options of Docker's and no filter:\n%s", app)
			}
			for _, got := range []struct{ name, line, want, nest string }{
				{"the agent's container with Docker", with, c.docker, "run nest --dir /work " + c.outer + "--user 1000:1000 -- "},
				{"the app container", app, c.app, "run nest " + c.filter + c.outer + "--user 1000:1000 --own "},
				{"the agent's container without Docker", without, c.noDocker, "run nest --no-daemon " + c.outer + "--user 1000:1000 -- "},
				{"After's container", after, c.noDocker, "run nest --no-daemon " + c.outer + "--user 1000:1000 -- "},
			} {
				if !strings.Contains(got.line, "--runtime "+c.runtime+" "+got.want) {
					t.Errorf("%s lacks %q:\n%s", got.name, got.want, got.line)
				}
				if got.want != hardened && !strings.Contains(got.line, got.nest) {
					t.Errorf("%s lacks %q:\n%s", got.name, got.nest, got.line)
				}
				if got.want == c.noDocker && (strings.Contains(got.line, "--cap-add") || strings.Contains(got.line, "unconfined") || strings.Contains(got.line, "writable-cgroups")) {
					t.Errorf("%s has an option of Docker's:\n%s", got.name, got.line)
				}
			}
		})
	}
}

// TestNestChecksTheUserNamespace pins the check of the container's user namespace
// against Forager's, for each value of user_namespace: separate starts only in another
// namespace, shared in either, and a runtime with no entry gets no such check. A machine
// whose namespace cannot be read passes none.
func TestNestChecksTheUserNamespace(t *testing.T) {
	for _, c := range []struct {
		runtime, outer, own string
		ok                  bool
	}{
		{"sysbox-runc", "4026532464", "4026532700", true},
		{"sysbox-runc", "4026532464", "4026532464", false},
		{"sysbox-runc", "4026532464", "", false},
		{"sysbox-runc", "", "4026532464", true},
		{"runc", "4026532464", "4026532700", true},
		{"runc", "4026532464", "4026532464", true},
		{"kata", "4026532464", "4026532464", true},
	} {
		e := &dockerEnclosure{sys: &recorder{t: t, usernsID: c.outer}, user: "1000:1000", req: Request{Runtime: c.runtime}}
		n, err := parseNest(append(append([]string{"--no-daemon"}, e.nestUser()...), "--", "sh"))
		if err != nil {
			t.Fatal(err)
		}
		if n.outer != "" {
			err = separateUserns(c.own, n.outer)
		}
		if (err == nil) != c.ok {
			t.Errorf("%s in %q from %q: %v, want accepted %v", c.runtime, c.own, c.outer, err, c.ok)
		}
	}
}

// TestDockerUnderASharedNamespaceNeedsAPod pins that nested Docker under runc is refused
// before any command of the engine's where root is the machine's root or the map cannot be
// read, and that a run without Docker, and one under another runtime, is not.
func TestDockerUnderASharedNamespaceNeedsAPod(t *testing.T) {
	const fix = "Set the image's runtime to sysbox-runc, or start the run in a pod with hostUsers: false.\n" +
		"Docker inside a run under runc needs a user namespace whose root is not the machine's root. "
	const unread = fix + "/proc/self/uid_map does not show such a namespace here."
	for name, c := range map[string]struct {
		uidMap, runtime string
		docker          bool
		want            string
	}{
		"a pod":                        {podMap, "runc", true, ""},
		"a plain server":               {serverMap, "runc", true, fix + "Root here is the machine's root."},
		"no map, as on a Mac":          {"", "runc", true, unread},
		"a map without root":           {"1000 1000 1\n", "runc", true, unread},
		"a plain server, no Docker":    {serverMap, "runc", false, ""},
		"a plain server, sysbox-runc":  {serverMap, "sysbox-runc", true, ""},
		"a plain server, no entry":     {serverMap, "kata", true, ""},
		"no map, as on a Mac, sysbox":  {"", "sysbox-runc", true, ""},
		"a plain server, no runtime":   {serverMap, "", false, ""},
		"a pod, runc without a Docker": {podMap, "runc", false, ""},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, uidMap: c.uidMap}
		d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, sys: rec}
		e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1-docker", Runtime: c.runtime, Docker: c.docker})
		if err == nil {
			e.Close(context.Background())
		}
		if got := fmt.Sprint(err); c.want == "" && err != nil || c.want != "" && got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
		if c.want != "" && len(rec.lines) != 0 {
			t.Errorf("%s: commands ran: %q", name, rec.lines)
		}
	}
}

// TestDockerNeedsTheUserNamespaceOnLinux pins that a separate runtime is refused on Linux,
// before any command of the engine's, when Forager's user namespace cannot be read.
func TestDockerNeedsTheUserNamespaceOnLinux(t *testing.T) {
	const want = "Let Forager read /proc/self/ns/user.\n" +
		"A run under sysbox-runc starts only when Forager can compare that file with the container's, and it can't be read here."
	for _, c := range []struct{ os, id, runtime, want string }{
		{"linux", "", "sysbox-runc", want},
		{"linux", "4026532464", "sysbox-runc", ""},
		{"linux", "", "runc", ""},
		{"darwin", "", "sysbox-runc", ""},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, os: c.os, usernsID: c.id}
		d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, sys: rec}
		e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1", Runtime: c.runtime})
		if err == nil {
			e.Close(context.Background())
		}
		if c.want == "" && err != nil || c.want != "" && (fmt.Sprint(err) != c.want || len(rec.lines) != 0) {
			t.Errorf("%+v: %v after %q", c, err, rec.lines)
		}
	}
}

// TestDockerAppRefused pins the read of the filter's last refusal out of the app
// container: under runc the content of the file, or an error when it is not there, or
// before it what the end of the app's output says of a build on the host's network; and
// under sysbox-runc, whose app container has no filter, nothing. The outputs are what
// Docker 29.8.1 with buildx v0.37.2 and Compose v5.5.0 printed.
func TestDockerAppRefused(t *testing.T) {
	const (
		text    = "qory: --privileged is not allowed in this session"
		network = "qory: the machine's network is not allowed in this session"
		build   = "ERROR: failed to build: failed to solve: granting entitlement network.host is not allowed by build daemon configuration\n"
		run     = "ERROR: failed to build: failed to solve: failed to load LLB: network.host is not allowed\n"
		compose = "additional privileges requested: pass \"--allow=network.host\" to grant requested privileges\n"
	)
	refused := map[string]string{nestRefused: text}
	for _, c := range []struct {
		runtime, output, text string
		files                 map[string]string
		fails                 bool
	}{
		{"runc", "", text, refused, false},
		{"runc", "no database\n", text, refused, false},
		{"runc", build, network, refused, false},
		{"runc", run, network, refused, false},
		{"runc", compose, network, refused, false},
		{"runc", "", "", map[string]string{nestRefused: ""}, false},
		{"runc", "", "", nil, true},
		{"sysbox-runc", "", "", nil, false},
		{"sysbox-runc", compose, "", nil, false},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, files: c.files}
		e := &dockerEnclosure{d: &Docker{}, sys: rec, base: "qory-" + runID, req: Request{RunID: runID, Runtime: c.runtime, Docker: true}}
		got, err := e.AppRefused(context.Background(), c.output)
		if got != c.text || (err != nil) != c.fails {
			t.Errorf("%s with %v and %q: %q, %v", c.runtime, c.files, c.output, got, err)
		}
		if n := len(rec.lines); (n > 0) != (c.runtime == "runc" && got != network) {
			t.Errorf("%s: commands ran: %q", c.runtime, rec.lines)
		}
	}
}
