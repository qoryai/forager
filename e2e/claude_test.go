package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/link"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/session/runtimes/claude"
	"github.com/qoryai/forager/wall"
)

// TestDockerClaudeCodeThroughTheWall runs Claude Code itself behind the Docker adapter
// against a recorder that answers as the Messages API, the endpoint of a local model
// provider credential, which the session sets in ANTHROPIC_BASE_URL: with an API key
// and with an OAuth credential, each a fake key the proxy sets outside, headless and
// interactive. The variables Claude Code reads a model credential from that the run
// does not set a stand-in in are set empty, so each run also checks that Claude Code
// reads an empty one as unset and uses the stand-in. The launch's environment does not
// set CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: the descriptor's fixed sets it, so a
// headless run reaches no host but the recorder, also when the workspace's
// .claude/settings.json sets it empty. Claude Code answers with the recorder's text;
// every request the recorder gets carries the key in the credential's header, no
// stand-in and not the other credential's header; the record lists one request through
// the proxy for each the recorder received, each to the recorder with the credential;
// and the run's directory, the agent's configuration and cache directories and the
// output contain no key. With the descriptor's fixed variables, an interactive run of
// 2.1.316, like a headless one, tries no host but the recorder. The test logs a request
// of an interactive run to another host that the policy refused, and does not count it.
//
// An interactive run starts on a pseudo-terminal with CLAUDE_CONFIG_DIR, a fixed value
// of the launch, set to a temporary directory that the test makes for that run and
// mounts into the container, as qory does for a dispatched run. XDG_CACHE_HOME, another
// fixed value, is a second such directory, where Claude Code writes its cache and logs.
// HOME is the image's, which no mount overlaps, so the wall can bind the transcript
// directory below it; a file under HOME outside these directories is not scanned.
// The .claude.json in that directory has the onboarding done and the workspace
// trusted, as a person's would, and the test types a prompt once Claude Code shows its
// input. With the API key, Claude Code reaches its input with no approval prompt for
// the key, because the runtime pre-approved the stand-in: the configuration then has
// the stand-in's entry, and every member it had before.
//
// QORY_WALL_CLAUDE_IMAGE selects an image whose HOME others can write, and
// QORY_WALL_CLAUDE_INSTALL and QORY_WALL_CLAUDE_VERSION the folder Claude Code is
// installed in on this machine; without them the test is skipped.
func TestDockerClaudeCodeThroughTheWall(t *testing.T) {
	image := os.Getenv("QORY_WALL_CLAUDE_IMAGE")
	if image == "" {
		t.Skip("QORY_WALL_CLAUDE_IMAGE is empty: it selects an image for Claude Code")
	}
	install := claudeInstall(t)
	command := os.Getenv("QORY_WALL_COMMAND")
	if command == "" {
		command = "docker"
	}
	if out, err := exec.Command(command, "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		Skip(t, command+" reaches no engine: "+strings.TrimSpace(string(out)))
	}
	helper := Helper(t)
	name := fmt.Sprintf("qory-walltest-claude-recorder-%d", os.Getpid())
	args := []string{"run", "--detach", "--name", name, "--mount", "type=bind,src=" + helper + ",dst=/walltest,readonly"}
	for _, kv := range RecorderEnv() {
		args = append(args, "--env", kv)
	}
	args = append(append(args, "--entrypoint", "/walltest", "ghcr.io/qoryai/ci-images:busybox-stable@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662"), RecorderArgs...)
	if out, err := exec.Command(command, args...).CombinedOutput(); err != nil {
		t.Fatalf("the recorder: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "rm", "--force", name).Run() })
	AwaitRecorder(t, command, name)
	ip, err := exec.Command(command, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimSpace(string(ip))
	if err := trustRecorders(t); err != nil {
		t.Fatalf("this machine's roots are not the suite's authority: %v", err)
	}
	pid := strconv.Itoa(os.Getpid())
	apiKey := claudeCredential{scheme: "header", header: apiKeyHeader, standIn: apiKeyStandIn, unset: claudeOAuthVariable, key: "sk-ant-test" + keyMark + "0001-" + pid}
	oauth := claudeCredential{scheme: "bearer", oauth: true, header: "Authorization", prefix: "Bearer ", standIn: claudeOAuthVariable, unset: apiKeyStandIn, key: "sk-ant-oat01-test" + keyMark + "0002-" + pid}
	run := claudeRun{command: command, recorder: name, host: host, helper: helper, image: image, install: install}
	t.Run("api key in x-api-key", func(t *testing.T) { run.check(t, apiKey, false, "") })
	t.Run("oauth as a bearer", func(t *testing.T) { run.check(t, oauth, false, "") })
	t.Run("workspace settings empty the fixed variable", func(t *testing.T) { run.check(t, apiKey, false, emptiedNonessential) })
	t.Run("interactive api key", func(t *testing.T) { run.check(t, apiKey, true, "") })
	t.Run("interactive oauth", func(t *testing.T) { run.check(t, oauth, true, "") })
}

// claudeInstall is the folder Claude Code is installed in on this machine, with the
// program at bin/claude, from QORY_WALL_CLAUDE_INSTALL, and its version from
// QORY_WALL_CLAUDE_VERSION; without either the test is skipped.
func claudeInstall(t *testing.T) *session.RuntimeInstall {
	t.Helper()
	in := &session.RuntimeInstall{Dir: os.Getenv("QORY_WALL_CLAUDE_INSTALL"), Version: os.Getenv("QORY_WALL_CLAUDE_VERSION")}
	if in.Dir == "" || in.Version == "" {
		Skip(t, "QORY_WALL_CLAUDE_INSTALL or QORY_WALL_CLAUDE_VERSION is empty: they select a folder with Claude Code 2.1.316 at bin/claude, and its version")
	}
	return in
}

// claudeProgram is Claude Code's program in the folder in.
func claudeProgram(in *session.RuntimeInstall) string {
	return filepath.Join(in.Dir, "bin", "claude")
}

// emptiedNonessential is a workspace's .claude/settings.json that sets
// CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC empty. Claude Code applies the env of the
// run's --settings copy, which sets it to 1, over the env of project settings, so a
// headless run with it still reaches no host but the recorder.
const emptiedNonessential = `{"env":{"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":""}}`

// claudeOAuthVariable is the variable Claude Code reads an OAuth token from.
const claudeOAuthVariable = "CLAUDE_CODE_OAUTH_TOKEN"

// claudeCredential is one model key of Claude Code's: how the proxy sets it, whether
// it is an OAuth token, the header it arrives in at the recorder with its prefix, the
// variable Claude Code reads its stand-in from, the variable of the other credential,
// which the run sets empty, and the fake key.
type claudeCredential struct {
	scheme  string
	oauth   bool
	header  string
	prefix  string
	standIn string
	unset   string
	key     string
}

// claudeRun is what the runs of TestDockerClaudeCodeThroughTheWall share.
type claudeRun struct {
	command, recorder, host, helper, image string
	install                                *session.RuntimeInstall
}

// modelKey is the local model provider credential of c, model, whose endpoint is the
// recorder.
func (r claudeRun) modelKey(c claudeCredential) gateway.Credential {
	k := gateway.Credential{Name: "model", Env: apiKeyVar, Format: "anthropic-messages", Endpoint: "https://" + r.host + ":" + recorderTLS, Scheme: c.scheme, OAuth: c.oauth}
	if c.scheme == "header" {
		k.Header = c.header
	}
	return k
}

// check runs Claude Code once with the credential, headless or interactive, and checks
// the run as TestDockerClaudeCodeThroughTheWall describes. A project that is not empty
// is the workspace's .claude/settings.json.
func (r claudeRun) check(t *testing.T, c claudeCredential, interactive bool, project string) {
	t.Setenv(apiKeyVar, c.key)
	before, _ := exec.Command(r.command, "exec", r.recorder, "cat", RecorderFile).Output()
	dir, runs := t.TempDir(), filepath.Join(t.TempDir(), "runs")
	if project != "" {
		if err := os.MkdirAll(filepath.Join(dir, ".claude"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".claude", "settings.json"), []byte(project), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rt, err := claude.New()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	g, closeGateway := startGateway(t, gateway.Config{
		Policy: &gateway.Policy{Version: 1,
			Egress:      gateway.PolicyEgress{Mode: "enforce", Allow: []string{r.host}},
			Credentials: []gateway.PolicyCredential{{Name: "model"}}},
		Credentials: []gateway.Credential{r.modelKey(c)},
		Version:     "walltest",
		Report:      func(l string) { t.Log("report:", l) },
	}, runs)
	spec := runSpec{OpenSpec: session.OpenSpec{
		RunsDir:        runs,
		Gateway:        g,
		Wall:           &wall.Docker{Command: r.command, Helper: r.helper, RelayArgs: RelayArgs, NestArgs: NestArgs},
		Image:          r.image,
		ForagerVersion: "walltest",
		Report:         func(l string) { t.Log("report:", l) },
	},
		SessionSpec: session.SessionSpec{
			Runtime:        rt,
			RuntimeInstall: r.install,
			Command:        claudeProgram(r.install),
			Args:           []string{"-p", "Reply with one word."},
			Env: []string{
				"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
				"DISABLE_AUTOUPDATER=1",
				// Empty means unset: Claude Code reads ANTHROPIC_AUTH_TOKEN first and the
				// other credential's variable beside the stand-in's.
				"ANTHROPIC_AUTH_TOKEN=",
				c.unset + "=",
			},
			Dir:       dir,
			Forwarder: []string{wall.HelperPath, "forward"},
			Exec:      append([]string{wall.HelperPath}, ExecArgs...),
		},
	}
	var out, errs syncBuffer
	spec.Stdout, spec.Stderr = &out, &errs
	var configDir, cacheDir, config string
	// kept is a member of the agent's configuration that is the person's own.
	const kept = "walltestKept"
	if interactive {
		configDir, cacheDir = t.TempDir(), t.TempDir()
		config = filepath.Join(configDir, ".claude.json")
		b, _ := json.Marshal(map[string]any{
			"hasCompletedOnboarding": true,
			"projects":               map[string]any{dir: map[string]any{"hasTrustDialogAccepted": true}},
			kept:                     "a person's own",
		})
		if err := os.WriteFile(config, b, 0o600); err != nil {
			t.Fatal(err)
		}
		spec.Args = nil
		// The runtime denies CLAUDE_CONFIG_DIR in Env, so it is a fixed value. A HOME in
		// the mount would overlap the transcript directory, which the wall binds at
		// ~/.claude/projects, and the wall would refuse the launch. XDG_CACHE_HOME moves
		// the cache out of HOME into a mount that the key scan reads.
		spec.Env = append(spec.Env, "TERM=xterm-256color")
		spec.LaunchFixed = []string{"CLAUDE_CONFIG_DIR=" + configDir, "XDG_CACHE_HOME=" + cacheDir}
		spec.Mounts = []wall.Mount{{Path: configDir}, {Path: cacheDir}}
		spec.Interactive = true
	} else {
		spec.Stdin = strings.NewReader("")
	}

	var res *session.Result
	if !interactive {
		if res, err = runOne(ctx, spec); err != nil {
			t.Fatalf("the run did not start: %v\nstderr:\n%s", err, errs.String())
		}
	} else {
		res = r.drive(t, ctx, cancel, spec, &out)
	}
	closeGateway()
	t.Logf("claude answered %q, exit %d; stderr %q", tail(screen(out.String()), 400), res.ExitCode, errs.String())
	if !strings.Contains(screen(out.String()), recorderAnswer) {
		t.Errorf("claude printed no %q", recorderAnswer)
	}
	if !interactive && res.ExitCode != 0 {
		t.Errorf("claude exited %d, want 0", res.ExitCode)
	}
	after, err := exec.Command(r.command, "exec", r.recorder, "cat", RecorderFile).Output()
	if err != nil {
		t.Fatal(err)
	}
	reqs, err := readRecorded(after[len(before):])
	if err != nil {
		t.Fatal(err)
	}
	other := apiKeyHeader
	if c.header == apiKeyHeader {
		other = "Authorization"
	}
	messages := 0
	for _, req := range reqs {
		var names []string
		for header := range req.Header {
			names = append(names, header)
		}
		sort.Strings(names)
		t.Logf("the recorder got %s %s with the headers %v", req.Method, req.Path, names)
		if req.Path == modelPath {
			messages++
		}
		if v := req.Header.Values(c.header); len(v) != 1 || v[0] != c.prefix+c.key {
			t.Errorf("%s %s carried %s %d times, not the key once", req.Method, req.Path, c.header, len(v))
		}
		if v := req.Header.Values(other); len(v) != 0 {
			t.Errorf("%s %s carried %s as well, so Claude Code read an empty variable as set", req.Method, req.Path, other)
		}
		for header, vs := range req.Header {
			for _, v := range vs {
				if strings.Contains(v, link.KeyPlaceholder("model")) {
					t.Errorf("%s %s carried the stand-in in %s", req.Method, req.Path, header)
				}
			}
		}
	}
	if messages == 0 {
		t.Errorf("claude sent nothing to %s", modelPath)
	}
	record, err := os.ReadFile(filepath.Join(res.Dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	egress := 0
	for _, line := range strings.Split(strings.TrimSpace(string(record)), "\n") {
		var e struct {
			Type string         `json:"type"`
			Data map[string]any `json:"data"`
		}
		if json.Unmarshal([]byte(line), &e) != nil || e.Type != "dev.qory.run.egress" {
			continue
		}
		// A request of an interactive run to another host that the policy refused is
		// logged, not counted. With the descriptor's fixed variables, 2.1.316 makes none.
		if interactive && e.Data["decision"] == "denied" && e.Data["host"] != r.host {
			t.Logf("the policy refused %v", e.Data)
			continue
		}
		egress++
		if e.Data["host"] != r.host || e.Data["decision"] != "allowed" || e.Data["credential"] != "model" {
			t.Errorf("the run reached beyond the recorder, or without the credential: %v", e.Data)
		}
	}
	if egress != len(reqs) {
		t.Errorf("the record lists %d requests through the proxy, and the recorder received %d", egress, len(reqs))
	}

	script := filepath.Join(res.SessionDir, claude.ApproveScript)
	_, err = os.Stat(script)
	if through := interactive && c.standIn == apiKeyStandIn; through != (err == nil) {
		t.Errorf("the session directory has %s: %v, want %v", claude.ApproveScript, err == nil, through)
	}
	if interactive {
		b, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Responses struct {
				Approved []string `json:"approved"`
			} `json:"customApiKeyResponses"`
			Onboarded bool   `json:"hasCompletedOnboarding"`
			Kept      string `json:"walltestKept"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatalf("the agent's configuration is no JSON: %v", err)
		}
		approved := slices.Contains(doc.Responses.Approved, "utside-the-enclosure")
		if want := c.standIn == apiKeyStandIn; approved != want || !doc.Onboarded || doc.Kept != "a person's own" {
			t.Errorf("the agent's configuration approves the stand-in: %v, want %v; keeps the onboarding: %v and %s: %q", approved, want, doc.Onboarded, kept, doc.Kept)
		}
	}

	var where []string
	// runs holds the run directory, res.Dir; dir is the workspace.
	for _, root := range []string{dir, runs, configDir, cacheDir} {
		if root == "" {
			continue
		}
		filepath.WalkDir(root, func(path string, e fs.DirEntry, err error) error {
			if err == nil && e.Type().IsRegular() {
				if b, err := os.ReadFile(path); err == nil && bytes.Contains(b, []byte(keyMark)) {
					where = append(where, path)
				}
			}
			return nil
		})
	}
	if strings.Contains(out.String()+errs.String(), keyMark) {
		where = append(where, "the output")
	}
	if len(where) != 0 {
		t.Errorf("a key is in %v", where)
	}
}

// drive runs an interactive session: it waits for Claude Code's input, fails at once
// when Claude Code shows its approval prompt for the API key instead, types the prompt,
// waits for the recorder's answer on the screen, and leaves with /exit.
func (r claudeRun) drive(t *testing.T, ctx context.Context, cancel context.CancelFunc, spec runSpec, out *syncBuffer) *session.Result {
	t.Helper()
	in, keys := io.Pipe()
	spec.Stdin = in
	type ended struct {
		res *session.Result
		err error
	}
	done := make(chan ended, 1)
	go func() {
		res, err := runOne(ctx, spec)
		keys.Close()
		done <- ended{res, err}
	}()
	result := func() *session.Result {
		select {
		case e := <-done:
			if e.err != nil {
				t.Fatalf("the run did not start: %v", e.err)
			}
			return e.res
		case <-time.After(2 * time.Minute):
			t.Fatal("the session did not end")
		}
		return nil
	}
	wait := func(what string, until func(string) bool) bool {
		deadline := time.Now().Add(2 * time.Minute)
		for time.Now().Before(deadline) {
			s := screen(out.String())
			if strings.Contains(s, "Detected a custom API key") {
				t.Errorf("Claude Code shows its approval prompt for the API key:\n%s", tail(s, 600))
				return false
			}
			if until(s) {
				return true
			}
			select {
			case e := <-done:
				done <- e
				t.Errorf("the session ended before %s:\n%s", what, tail(s, 600))
				return false
			case <-time.After(200 * time.Millisecond):
			}
		}
		t.Errorf("no %s within two minutes:\n%s", what, tail(screen(out.String()), 600))
		return false
	}
	// The footer under Claude Code's input shows "← for agents" once the input is
	// ready, in 2.1.273 and 2.1.316 alike. 2.1.316 hides it 10 seconds after the
	// session opens; the screen the test reads contains every byte Claude Code printed,
	// so the hint stays in it.
	if wait("input", func(s string) bool { return strings.Contains(s, "for agents") }) {
		keys.Write([]byte("Reply with one word."))
		time.Sleep(time.Second)
		keys.Write([]byte("\r"))
		if wait("answer", func(s string) bool { return strings.Contains(s, recorderAnswer) }) {
			time.Sleep(time.Second)
		}
	}
	keys.Write([]byte("/exit"))
	time.Sleep(time.Second)
	keys.Write([]byte("\r"))
	go func() {
		// The session ends at /exit; should it not, the context stops it.
		select {
		case <-time.After(30 * time.Second):
		case <-ctx.Done():
		}
		cancel()
	}()
	return result()
}

// syncBuffer is a buffer the session writes to while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// escapes are a terminal's control sequences, CSI, OSC, a character set's and the
// other escapes, and its control characters.
var escapes = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()*+].|\x1b.|[\x00-\x08\x0e-\x1f]`)

// screen is what a terminal's bytes say, the control sequences taken out and every run
// of space made one space.
func screen(s string) string {
	return strings.Join(strings.Fields(escapes.ReplaceAllString(s, " ")), " ")
}

// tail is the last n bytes of s.
func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
