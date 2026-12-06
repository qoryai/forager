package wall

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/refusal"
)

// pulledConfig is what one docker pull with DOCKER_CONFIG found in that directory: the
// directory, the modes of it and of its config.json, config.json's content, where its
// contexts link leads, empty for none, and the pull's selection.
type pulledConfig struct {
	dir               string
	dirMode, fileMode fs.FileMode
	config            string
	contexts          string
	env               []string
}

// notePull notes the configuration of a docker pull whose selection sets DOCKER_CONFIG
// to a directory of the wall's, tempPrefix.
func (r *recorder) notePull(env []string) {
	for _, kv := range env {
		dir, ok := strings.CutPrefix(kv, "DOCKER_CONFIG=")
		if !ok || !strings.HasPrefix(filepath.Base(dir), tempPrefix) {
			continue
		}
		p := pulledConfig{dir: dir, env: slices.Clone(env)}
		if info, err := os.Stat(dir); err == nil {
			p.dirMode = info.Mode().Perm()
		}
		if info, err := os.Stat(filepath.Join(dir, "config.json")); err == nil {
			p.fileMode = info.Mode().Perm()
		}
		b, _ := os.ReadFile(filepath.Join(dir, "config.json"))
		p.config = string(b)
		p.contexts, _ = os.Readlink(filepath.Join(dir, "contexts"))
		r.pulled = append(r.pulled, p)
	}
}

// tokens is a token source that gives each of its values in turn and counts the calls.
type tokens struct {
	values []string
	calls  int
	err    error
}

func (s *tokens) get(context.Context) (string, error) {
	s.calls++
	if s.err != nil {
		return "", s.err
	}
	return s.values[min(s.calls, len(s.values))-1], nil
}

// The lines Docker Engine 29.8.2 prints, containerd image store, for a 401 to the HEAD
// of the manifest, as recorded on a test machine against a registry that took only
// another token; and what the classic store prints for UNAUTHORIZED.
const (
	headUnauthorized    = `Error response from daemon: unknown: failed to resolve reference "` + byReference + `": unexpected status from HEAD request to https://registry.example/v2/agents/app/manifests/sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef: 401 Unauthorized` + "\n"
	classicUnauthorized = "Error response from daemon: unauthorized: authentication required\n"
)

// TestDockerHandsThePullTheTokenItGets pins the pull with a token source: the token
// comes right before each docker pull, in config.json of a private directory, mode 0700,
// as the registrytoken of the image's registry, 0600, under the key the docker command
// looks it up by; the pull runs with DOCKER_CONFIG set to that directory and
// DOCKER_AUTH_CONFIG empty, and the directory is gone after the pull. A pull the
// registry answers 401 gets a fresh token and runs once more; a second 401 is the
// pull's error, and so is any other failure, with no second pull. The token is on no
// command line and in no error. An empty token is a pull as without a source, and a
// source that fails pulls nothing.
func TestDockerHandsThePullTheTokenItGets(t *testing.T) {
	noEngineVariables(t)
	t.Setenv("DOCKER_CONFIG", t.TempDir())
	const hub = "docker.io/library/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, c := range []struct {
		name, image string
		outs        []string
		key         string
		calls       int
		fails       bool
	}{
		{name: "a pull that passes", image: byReference, key: "registry.example", calls: 1},
		{name: "Docker Hub", image: hub, key: "https://index.docker.io/v1/", calls: 1},
		{name: "a reference with user information", image: "user:secret@" + byReference, key: "registry.example", calls: 1},
		{name: "a 401, then a pull that passes", image: byReference, outs: []string{headUnauthorized}, key: "registry.example", calls: 2},
		{name: "a 401 on the classic store, then a pull that passes", image: byReference, outs: []string{classicUnauthorized}, key: "registry.example", calls: 2},
		{name: "a 401 twice", image: byReference, outs: []string{headUnauthorized, headUnauthorized + "Bearer tok-2\n"}, key: "registry.example", calls: 2, fails: true},
		{name: "another failure", image: byReference, outs: []string{"Error response from daemon: told to fail tok-1\n"}, key: "registry.example", calls: 1, fails: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`, pullOuts: slices.Clone(c.outs)}
			d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
			src := &tokens{values: []string{"tok-1", "tok-2"}}
			err := d.Pull(context.Background(), Request{RunID: runID, Image: c.image, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, src.get)
			if (err != nil) != c.fails {
				t.Fatalf("the pull: %v", err)
			}
			if err != nil && strings.Contains(err.Error(), "tok-") {
				t.Errorf("the error shows the token: %v", err)
			}
			var refused *accesskey.Refusal
			var hidden *hiddenError
			if err != nil && !errors.As(err, &refused) && (!errors.As(err, &hidden) || hidden.Unwrap() == nil) {
				t.Errorf("the error with the token hidden wraps nothing: %v", err)
			}
			if src.calls != c.calls || len(rec.pulled) != c.calls || strings.Count(strings.Join(rec.lines, "\n"), "docker pull "+c.image) != c.calls {
				t.Fatalf("%d tokens and %d pulls with a configuration, want %d:\n%s", src.calls, len(rec.pulled), c.calls, strings.Join(rec.lines, "\n"))
			}
			for i, p := range rec.pulled {
				var config map[string]any
				if err := json.Unmarshal([]byte(p.config), &config); err != nil {
					t.Fatalf("pull %d: config.json %q: %v", i, p.config, err)
				}
				want := map[string]any{"auths": map[string]any{c.key: map[string]any{"registrytoken": src.values[i]}}}
				if !jsonEqual(config, want) {
					t.Errorf("pull %d: config.json %s, want %v", i, p.config, want)
				}
				if p.dirMode != 0o700 || p.fileMode != 0o600 {
					t.Errorf("pull %d: the directory has mode %o and config.json %o", i, p.dirMode, p.fileMode)
				}
				if !slices.Contains(p.env, "DOCKER_AUTH_CONFIG=") {
					t.Errorf("pull %d: the selection %q leaves DOCKER_AUTH_CONFIG", i, p.env)
				}
				if _, err := os.Stat(p.dir); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("pull %d: %s is left (%v)", i, p.dir, err)
				}
			}
			if all := strings.Join(rec.lines, "\n"); strings.Contains(all, "tok-") {
				t.Errorf("a command line has the token:\n%s", all)
			}
		})
	}

	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	empty := &tokens{values: []string{""}}
	if err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, empty.get); err != nil {
		t.Fatal(err)
	}
	if empty.calls != 1 || len(rec.pulled) != 0 || rec.envs[0] != nil {
		t.Errorf("an empty token: %d calls, configurations %v, the pull's selection %q", empty.calls, rec.pulled, rec.envs[0])
	}

	rec = &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
	d = &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	denied := refusal.New(refusal.ImageAccessDenied, []string{byReference}, "the realm said no")
	failing := &tokens{err: denied}
	var r *accesskey.Refusal
	if err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, failing.get); !errors.As(err, &r) || r.Code != refusal.ImageAccessDenied {
		t.Errorf("a token source that fails: %v, want its refusal", err)
	}
	if at(rec.lines, "docker pull") >= 0 {
		t.Errorf("a token source that fails pulled:\n%s", strings.Join(rec.lines, "\n"))
	}
}

// noEngineVariables unsets every variable that selects an engine for the test.
func noEngineVariables(t *testing.T) {
	for _, name := range engineVariables {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
}

// jsonEqual reports whether a and b are the same JSON value.
func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// TestDockerKeepsTheEngineForAPullWithAToken pins the engine a pull with a token
// reaches: with no recorded selection, the engine variables of Forager's environment, DOCKER_HOST
// among them; the configuration's contexts, linked; and its currentContext when no
// variable names the engine, none when DOCKER_CONTEXT does. With a recorded selection,
// the selection, its DOCKER_CONFIG replaced. The TLS files stay the configuration's:
// DOCKER_CERT_PATH is its directory when the selection sets none.
func TestDockerKeepsTheEngineForAPullWithAToken(t *testing.T) {
	conf := t.TempDir()
	if err := os.Mkdir(filepath.Join(conf, "contexts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(conf, "config.json"), []byte(`{"currentContext":"remote","HttpHeaders":{"X-Engine-Gate":"walltest"},"auths":{"registry.example":{"auth":"dXNlcjpwYXNz"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	noEngineVariables(t)
	t.Setenv("DOCKER_CONFIG", conf)
	pull := func(selected []string) pulledConfig {
		t.Helper()
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
		if selected != nil {
			d.recorded = &Engine{Env: selected}
		}
		src := &tokens{values: []string{"tok-1"}}
		if err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, src.get); err != nil {
			t.Fatal(err)
		}
		if len(rec.pulled) != 1 {
			t.Fatalf("pulls with a configuration: %v", rec.pulled)
		}
		return rec.pulled[0]
	}
	p := pull(nil)
	if p.contexts != filepath.Join(conf, "contexts") || !strings.Contains(p.config, `"currentContext":"remote"`) || strings.Contains(p.config, "dXNlcjpwYXNz") ||
		!strings.Contains(p.config, `"HttpHeaders":{"X-Engine-Gate":"walltest"}`) {
		t.Errorf("no variable names the engine: contexts %q, config.json %s", p.contexts, p.config)
	}
	// A relative DOCKER_CONFIG links the contexts by their absolute path.
	t.Chdir(filepath.Dir(conf))
	t.Setenv("DOCKER_CONFIG", filepath.Base(conf))
	if p = pull(nil); p.contexts != filepath.Join(conf, "contexts") || !slices.Contains(p.env, "DOCKER_CERT_PATH="+conf) {
		t.Errorf("a relative DOCKER_CONFIG: contexts %q, the selection %q", p.contexts, p.env)
	}
	t.Setenv("DOCKER_CONFIG", conf)
	t.Setenv("DOCKER_HOST", "tcp://192.0.2.20:2376")
	p = pull(nil)
	if !slices.Contains(p.env, "DOCKER_HOST=tcp://192.0.2.20:2376") || strings.Contains(p.config, "currentContext") || slices.Contains(p.env, "DOCKER_CONFIG="+conf) {
		t.Errorf("DOCKER_HOST: the selection %q, config.json %s", p.env, p.config)
	}
	p = pull([]string{"DOCKER_CONFIG=" + conf, "DOCKER_CERT_PATH=/etc/engine-tls", "DOCKER_HOST=tcp://192.0.2.20:2376"})
	if want := []string{"DOCKER_CERT_PATH=/etc/engine-tls", "DOCKER_HOST=tcp://192.0.2.20:2376", "DOCKER_CONFIG=" + p.dir, "DOCKER_AUTH_CONFIG="}; !slices.Equal(p.env, want) {
		t.Errorf("a selection with DOCKER_CERT_PATH: %q, want %q", p.env, want)
	}
	p = pull([]string{"DOCKER_CONFIG=" + conf, "DOCKER_CONTEXT=remote", "DOCKER_TLS_VERIFY=1"})
	if want := []string{"DOCKER_CONTEXT=remote", "DOCKER_TLS_VERIFY=1", "DOCKER_CERT_PATH=" + conf, "DOCKER_CONFIG=" + p.dir, "DOCKER_AUTH_CONFIG="}; !slices.Equal(p.env, want) || strings.Contains(p.config, "currentContext") || p.contexts != filepath.Join(conf, "contexts") {
		t.Errorf("a recorded selection: %q, want %q; config.json %s, contexts %q", p.env, want, p.config, p.contexts)
	}
}

// TestDockerFindsTheConfigurationWithNoHome pins a pull with a token where HOME is
// unset: the docker command's configuration is in .docker of the home of the user's
// entry in the system's user database, as the command finds it, and the pull's TLS
// files stay there.
func TestDockerFindsTheConfigurationWithNoHome(t *testing.T) {
	u, err := user.Current()
	if err != nil || u.HomeDir == "" {
		t.Skipf("this user has no home in the user database: %v", err)
	}
	noEngineVariables(t)
	t.Setenv("HOME", "")
	os.Unsetenv("HOME")
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	src := &tokens{values: []string{"tok-1"}}
	if err := d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, src.get); err != nil {
		t.Fatal(err)
	}
	if want := "DOCKER_CERT_PATH=" + filepath.Join(u.HomeDir, ".docker"); len(rec.pulled) != 1 || !slices.Contains(rec.pulled[0].env, want) {
		t.Errorf("the pulls %+v, want one with %s", rec.pulled, want)
	}
	if got := d.Files(); !slices.Contains(got, filepath.Join(u.HomeDir, ".docker")) {
		t.Errorf("the adapter's files %q leave out %s", got, filepath.Join(u.HomeDir, ".docker"))
	}
}

// TestDockerRemovesThePullsTokenOnAPanic pins that the directory with the pull's token
// is gone when the pull panics.
func TestDockerRemovesThePullsTokenOnAPanic(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000:1000"`}
	rec.onPull = func() { panic("docker pull") }
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	src := &tokens{values: []string{"tok-1"}}
	recovered := func() (v any) {
		defer func() { v = recover() }()
		d.Pull(context.Background(), Request{RunID: runID, Image: byReference, RelayImage: "example.com/agent:1", Pull: true}, nil, nil, src.get)
		return nil
	}()
	if recovered != "docker pull" || len(rec.pulled) != 1 {
		t.Fatalf("the caller recovered %v after %d pulls", recovered, len(rec.pulled))
	}
	if _, err := os.Stat(rec.pulled[0].dir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("%s is left after the panic (%v)", rec.pulled[0].dir, err)
	}
}

// TestDockerKnowsAnUnauthorizedPull pins the lines that make a pull with a token get a
// fresh one: Docker Engine 29's for a 401 to a HEAD, and to a GET with the error body of
// registry:2 and Zot or with "not authorized", the classic store's UNAUTHORIZED; and not
// the lines of a missing image, a denied pull, an unreachable registry, a rate limit or
// a proxy's 407.
func TestDockerKnowsAnUnauthorizedPull(t *testing.T) {
	for _, c := range []struct {
		out  string
		want bool
	}{
		{headUnauthorized, true},
		{"Error response from daemon: error from registry: authentication required\n", true},
		{"Error response from daemon: error from registry: authentication required - [map[Action:pull Class: Name:agents/app Type:repository]]\n", true},
		{classicUnauthorized, true},
		{"Error response from daemon: error from registry: access to the requested resource is not authorized\n", true},
		{`Error response from daemon: failed to resolve reference "` + byReference + `": ` + byReference + ": not found\n", false},
		{"Error response from daemon: error from registry: requested access to the resource is denied\n", false},
		{`Error response from daemon: Get "https://registry.example/v2/": dial tcp 192.0.2.10:443: connect: connection refused` + "\n", false},
		{"Error response from daemon: error from registry: toomanyrequests: rate limit exceeded\n", false},
		{`Error response from daemon: Get "https://registry.example/v2/": Proxy Authentication Required` + "\n", false},
		{"Error response from daemon: 407 Proxy Authentication Required\n", false},
	} {
		if got := unauthorized([]byte(c.out)); got != c.want {
			t.Errorf("%q: %v, want %v", c.out, got, c.want)
		}
	}
}
