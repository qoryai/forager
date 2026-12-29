package e2e

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/wall"
)

// The tests of Codex run Codex 0.167.2 itself behind the wall against a stub of the
// Responses API: fake model keys from a fake Qory Apiary, each set by the gateway's
// proxy on the paths of its credential alone. The stub reads the key's mark in the
// value, -SERV-, -LIMT- or -UNAU-, and serves each POST to /v1/responses by it: a
// streamed answer with a text, a 429 with the x-codex-* headers and the body of a
// usage limit, or a 401. It returns 404 for every other request. With the mark -SPWN-
// it serves a turn that starts one child agent, with known token counts
// ([codexSpawnAnswer]), and with -HOOK- a turn of two commands ([codexHooksAnswer]).

// The stub's mode, the file it logs each request to inside its container, and the
// marks that choose what it serves.
const (
	modeCodexStub = "codex-stub"
	codexStubLog  = "/tmp/e2e-codex-stub.jsonl"

	codexServe        = "SERV"
	codexLimit        = "LIMT"
	codexUnauthorized = "UNAU"
	codexSpawn        = "SPWN"
	codexHooks        = "HOOK"
)

// codexPath is the path Codex sends a request of the Responses format to: the
// endpoint's /v1, then /responses.
const codexPath = "/v1/responses"

// The account header and claim of a subscription login's token, as the subscription
// entry of the model catalog sets them for Codex.
const (
	codexAccountHeader = "chatgpt-account-id"
	codexAccountClaim  = "/https:~1~1api.openai.com~1auth/chatgpt_account_id"
)

// codexHome is CODEX_HOME in the wall, the folder qory sets for Codex in every image,
// which the image makes writable: Codex writes its state and the transcript of its
// session below it. Codex 0.167.2 makes no helper binaries in a home under /tmp.
const codexHome = "/var/lib/qory-codex-home"

// codexRun is the script in [codexFolder] the launch starts.
const codexRun = "codex-run"

// codexArgs are the arguments of the launch before the test's and the prompt: codex
// exec --json with Codex's sandbox off (--sandbox danger-full-access), as qory starts
// it behind the wall, in a workspace that is no git repository, with a model id the
// stub accepts.
var codexArgs = []string{"exec", "--json", "--skip-git-repo-check", "--sandbox", "danger-full-access", "--model", "gpt-e2e"}

// codexResumable are [codexArgs] with --add-dir /tmp, as a composer passes an inputs
// folder: the session puts resume <thread id> right before the prompt, after every
// option of codex exec, --sandbox and --add-dir among them.
var codexResumable = slices.Concat(codexArgs, []string{"--add-dir", "/tmp"})

func init() {
	if len(os.Args) > 1 && os.Args[1] == modeCodexStub {
		os.Exit(serveCodexStub())
	}
}

// codexKey is a fake API key with mark.
func codexKey(mark string) string {
	return "sk-e2e-codex-" + mark + "-" + strconv.Itoa(os.Getpid())
}

// codexToken is a fake subscription login's token with mark: a JWT whose payload has
// the account id acct-<mark> under the claim of [codexAccountClaim], and whose
// signature part has the mark.
func codexToken(mark string) string {
	enc := base64.RawURLEncoding
	payload, _ := json.Marshal(map[string]any{"https://api.openai.com/auth": map[string]any{"chatgpt_account_id": "acct-" + mark}})
	return enc.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + enc.EncodeToString(payload) + ".e2e-codex-" + mark + "-" + strconv.Itoa(os.Getpid())
}

// codexEntry is one request the stub logs: its number, method and path, the key's
// mark, "other" for any other credential and "" for none, the account header, and the
// status of the answer; for a request of the Responses format, the first 200 bytes of
// its instructions and the text of each message of its input, each cut at 200 bytes,
// with the message's role before it, such as "user: Say hi".
type codexEntry struct {
	N            int      `json:"n"`
	Method       string   `json:"method"`
	Path         string   `json:"path"`
	Key          string   `json:"key"`
	Account      string   `json:"account"`
	Status       int      `json:"status"`
	Instructions string   `json:"instructions,omitempty"`
	Texts        []string `json:"texts,omitempty"`
}

// codexRequest is what the stub reads of a request of the Responses format.
type codexRequest struct {
	Instructions string `json:"instructions"`
	Input        []struct {
		Role    string `json:"role"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	} `json:"input"`
}

// cut is s cut at n bytes.
func cut(s string, n int) string { return s[:min(len(s), n)] }

// codexMark is the mark of the key in a request's Authorization header.
func codexMark(h http.Header) string {
	v := h.Get("Authorization")
	for _, m := range []string{codexServe, codexLimit, codexUnauthorized, codexSpawn, codexHooks} {
		if strings.Contains(v, "-"+m+"-") {
			return m
		}
	}
	if v != "" {
		return "other"
	}
	return ""
}

// codexStub is the stub's handler, which logs each request to log.
type codexStub struct {
	log string
	mu  sync.Mutex
	n   int
	// spawned is the count of requests with the key of the mark -SPWN-.
	spawned int
}

func (s *codexStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.n++
	e := codexEntry{N: s.n, Method: r.Method, Path: r.URL.Path, Key: codexMark(r.Header), Account: r.Header.Get(codexAccountHeader)}
	if e.Key == codexSpawn && r.Method == http.MethodPost && r.URL.Path == codexPath {
		s.spawned++
	}
	spawned := s.spawned
	s.mu.Unlock()
	var req codexRequest
	if json.Unmarshal(body, &req) == nil {
		e.Instructions = cut(req.Instructions, 200)
		for _, m := range req.Input {
			for _, c := range m.Content {
				if c.Text != "" {
					e.Texts = append(e.Texts, m.Role+": "+cut(c.Text, 200))
				}
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method != http.MethodPost || r.URL.Path != codexPath:
		e.Status = http.StatusNotFound
		w.WriteHeader(e.Status)
		io.WriteString(w, `{"error":{"message":"stub: not found","type":"invalid_request_error"}}`)
	case e.Key == codexLimit:
		e.Status = codexUsageLimit(w)
	case e.Key == codexSpawn:
		e.Status = http.StatusOK
		codexSpawnAnswer(w, body, spawned)
	case e.Key == codexHooks:
		e.Status = http.StatusOK
		codexHooksAnswer(w, body, e.N)
	case e.Key == codexUnauthorized:
		e.Status = http.StatusUnauthorized
		w.WriteHeader(e.Status)
		io.WriteString(w, `{"error":{"message":"Incorrect API key provided.","type":"invalid_request_error","code":"invalid_api_key"}}`)
	default:
		e.Status = http.StatusOK
		codexAnswer(w, e.N)
	}
	b, _ := json.Marshal(e)
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.log, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		fmt.Fprintln(os.Stderr, "stub:", err)
		return
	}
	f.Write(append(b, '\n'))
	f.Close()
}

// codexUsageLimit returns a subscription's usage limit: a 429 whose x-codex-* headers
// put the five-hour window at 100 percent, reset in an hour, with the body of
// usage_limit_reached and no Retry-After. Codex 0.167.2 ends its turn on it.
func codexUsageLimit(w http.ResponseWriter) int {
	hd := w.Header()
	reset := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	hd.Set("x-codex-primary-used-percent", "100")
	hd.Set("x-codex-primary-window-minutes", "300")
	hd.Set("x-codex-primary-reset-at", reset)
	hd.Set("x-codex-secondary-used-percent", "40")
	hd.Set("x-codex-secondary-window-minutes", "10080")
	hd.Set("x-codex-secondary-reset-at", strconv.FormatInt(time.Now().Add(72*time.Hour).Unix(), 10))
	hd.Set("x-codex-rate-limit-reached-type", "rate_limit_reached")
	w.WriteHeader(http.StatusTooManyRequests)
	io.WriteString(w, `{"error":{"type":"usage_limit_reached","message":"The usage limit has been reached","plan_type":"example","resets_at":`+reset+`,"limit_window_minutes":300}}`)
	return http.StatusTooManyRequests
}

// codexAnswer streams a Responses answer with one assistant message, the text Hi.
func codexAnswer(w http.ResponseWriter, n int) {
	codexItem(w, n, map[string]any{"type": "message", "role": "assistant", "id": fmt.Sprintf("msg_e2e_%d", n),
		"content": []any{map[string]any{"type": "output_text", "text": "Hi"}}})
}

// codexItem streams a Responses answer to request n with item: response.created, the
// item's response.output_item.done and response.completed.
func codexItem(w http.ResponseWriter, n int, item map[string]any) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	id := fmt.Sprintf("resp_e2e_%d", n)
	for _, e := range []map[string]any{
		{"type": "response.created", "response": map[string]any{"id": id}},
		{"type": "response.output_item.done", "item": item},
		{"type": "response.completed", "response": map[string]any{"id": id,
			"usage": map[string]any{"input_tokens": 1, "output_tokens": 1, "total_tokens": 2}}},
	} {
		b, _ := json.Marshal(e)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e["type"], b)
	}
}

// The texts of [codexSpawnAnswer]: the child agent's task, which the child's request
// contains, and the mark of a resumed launch's prompt; and the ids of its calls.
const (
	codexChildTask  = "E2E-CHILD-TASK"
	codexSecondTurn = "E2E-SECOND-TURN"
	codexSpawnCall  = "call_e2e_spawn"
	codexWaitCall   = "call_e2e_wait"
)

// codexAgentID is the child's id in the output of spawn_agent.
var codexAgentID = regexp.MustCompile(`agent_id\\?"\s*:\s*\\?"([^"\\]+)`)

// codexSpawnRequest is what [codexSpawnAnswer] reads of a request.
type codexSpawnRequest struct {
	Input []struct {
		Type    string          `json:"type"`
		Role    string          `json:"role"`
		CallID  string          `json:"call_id"`
		Output  json.RawMessage `json:"output"`
		Content json.RawMessage `json:"content"`
	} `json:"input"`
}

// codexSpawnAnswer streams the answer to request n of the mark -SPWN-, whose body is
// body. Its usage has each count as one digit times 10^(n-1): input 5, cached 1, cache
// write 2, output 4, reasoning 3, total 9. With no tool output in the input, the answer
// is a call of spawn_agent with [codexChildTask]; after spawn_agent's output, a call of
// wait_agent for the child; after wait_agent's output, a message. The child's request,
// with the task, and a resumed launch's, with [codexSecondTurn], get a message.
func codexSpawnAnswer(w http.ResponseWriter, body []byte, n int) {
	var req codexSpawnRequest
	_ = json.Unmarshal(body, &req)
	var spawnOut string
	var spawned, waited, child, second bool
	for _, m := range req.Input {
		switch {
		case m.Type == "function_call_output" && m.CallID == codexSpawnCall:
			spawned, spawnOut = true, string(m.Output)
		case m.Type == "function_call_output" && m.CallID == codexWaitCall:
			waited = true
		}
		var parts []struct {
			Text string `json:"text"`
		}
		if m.Role == "user" && json.Unmarshal(m.Content, &parts) == nil {
			for _, c := range parts {
				child = child || strings.Contains(c.Text, codexChildTask)
				second = second || strings.Contains(c.Text, codexSecondTurn)
			}
		}
	}
	message := func(text string) map[string]any {
		return map[string]any{"type": "message", "role": "assistant", "id": fmt.Sprintf("msg_e2e_%d", n),
			"content": []any{map[string]any{"type": "output_text", "text": text}}}
	}
	call := func(id, name string, args any) map[string]any {
		b, _ := json.Marshal(args)
		return map[string]any{"type": "function_call", "id": fmt.Sprintf("fc_e2e_%d", n), "call_id": id, "name": name, "namespace": "multi_agent_v1", "arguments": string(b)}
	}
	var item map[string]any
	switch {
	case second, child, waited:
		item = message("done")
	case spawned:
		id := ""
		if m := codexAgentID.FindStringSubmatch(spawnOut); m != nil {
			id = m[1]
		}
		item = call(codexWaitCall, "wait_agent", map[string]any{"targets": []string{id}, "timeout_ms": 120000})
	default:
		item = call(codexSpawnCall, "spawn_agent", map[string]any{"message": codexChildTask + ": reply with the word done."})
	}
	p := int64(1)
	for range n - 1 {
		p *= 10
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	id := fmt.Sprintf("resp_e2e_%d", n)
	for _, e := range []map[string]any{
		{"type": "response.created", "response": map[string]any{"id": id}},
		{"type": "response.output_item.done", "item": item},
		{"type": "response.completed", "response": map[string]any{"id": id, "usage": map[string]any{
			"input_tokens": 5 * p, "input_tokens_details": map[string]any{"cached_tokens": p, "cache_write_tokens": 2 * p},
			"output_tokens": 4 * p, "output_tokens_details": map[string]any{"reasoning_tokens": 3 * p}, "total_tokens": 9 * p,
		}}},
	} {
		b, _ := json.Marshal(e)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e["type"], b)
	}
}

// The commands of [codexHooksAnswer]. The first two write a file in the workspace, and
// the hook of [codexRefusingHook] refuses the second; the third fails.
const (
	codexAllowedCommand = "echo e2e-allowed | tee allowed.txt"
	codexRefusedCommand = "echo e2e-refused | tee refused.txt"
	codexFailingCommand = "echo e2e-failed; exit 3"
	codexRefusal        = "e2e: the harness refuses"
)

// codexHooksAnswer streams the answer to request n of the mark -HOOK-, whose body is
// body: a shell call of [codexAllowedCommand], after its output one of
// [codexRefusedCommand], then one of [codexFailingCommand], and after that call's a
// message. The calls' ids are call_e2e_0 to call_e2e_2.
func codexHooksAnswer(w http.ResponseWriter, body []byte, n int) {
	var req codexSpawnRequest
	_ = json.Unmarshal(body, &req)
	done := 0
	for _, m := range req.Input {
		if m.Type == "function_call_output" {
			done++
		}
	}
	commands := []string{codexAllowedCommand, codexRefusedCommand, codexFailingCommand}
	if done == len(commands) {
		codexAnswer(w, n)
		return
	}
	args, _ := json.Marshal(map[string]any{"cmd": commands[done]})
	codexItem(w, n, map[string]any{"type": "function_call", "id": fmt.Sprintf("fc_e2e_%d", n), "call_id": fmt.Sprintf("call_e2e_%d", done),
		"name": "exec_command", "arguments": string(args)})
}

// serveCodexStub is the stub in a container: it serves HTTPS on 8443 with a
// certificate of the suite's authority for the container's addresses, logs every
// request to codexStubLog, and prints RecorderReady once it listens.
func serveCodexStub() int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "stub:", err)
		return 1
	}
	certDER, err1 := base64.StdEncoding.DecodeString(os.Getenv(envAuthority))
	keyDER, err2 := base64.StdEncoding.DecodeString(os.Getenv(envAuthorityKey))
	if err := errors.Join(err1, err2); err != nil {
		return fail(err)
	}
	ca, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fail(err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return fail(err)
	}
	caKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return fail(errors.New("the authority's key is not ECDSA"))
	}
	var ips []net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			ips = append(ips, n.IP)
		}
	}
	leaf, err := sign(ca, caKey, ips)
	if err != nil {
		return fail(err)
	}
	ln, err := tls.Listen("tcp", ":"+recorderTLS, &tls.Config{Certificates: []tls.Certificate{*leaf}})
	if err != nil {
		return fail(err)
	}
	fmt.Println(RecorderReady)
	return fail(http.Serve(ln, &codexStub{log: codexStubLog}))
}

// codexWall is what the walled tests of Codex share: the docker command, the helper,
// the image with Codex, the stub's container and its address, and the folder of
// [codexFolder].
type codexWall struct {
	keysWall
	stub, host, folder string
	// launch, when set, replaces [codexArgs].
	launch []string
	// system, when set, is a folder the run mounts read-only at /etc/codex, as qory does.
	system string
}

// newCodexWall skips the test without an engine, without a Linux build of the test
// binary off Linux, and without an image with Codex in QORY_WALL_CODEX_IMAGE; each skip
// fails under QORY_WALL_REQUIRE. It points this machine's roots at the suite's
// authority, and starts the stub in a container that is removed when it stops, at the
// test's end.
func newCodexWall(t *testing.T) codexWall {
	t.Helper()
	command := os.Getenv("QORY_WALL_COMMAND")
	if command == "" {
		command = "docker"
	}
	if out, err := exec.Command(command, "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		Skip(t, command+" reaches no engine: "+strings.TrimSpace(string(out)))
	}
	helper := Helper(t)
	image := os.Getenv("QORY_WALL_CODEX_IMAGE")
	if image == "" {
		Skip(t, "QORY_WALL_CODEX_IMAGE is empty: it selects an image with Codex 0.167.2 at codex on its PATH")
	}
	if err := trustRecorders(t); err != nil {
		t.Fatalf("this machine's roots are not the suite's authority: %v", err)
	}
	k := codexWall{keysWall: keysWall{command: command, helper: helper, image: image}}
	// The engine removes a stopped stub after docker stop returns, so the name has the
	// time the stub starts: the next test's stub may start before the last one is gone.
	k.stub = fmt.Sprintf("qory-walltest-codex-%d-%d", os.Getpid(), time.Now().UnixNano())
	args := []string{"run", "--rm", "--detach", "--name", k.stub, "--mount", "type=bind,src=" + helper + ",dst=/walltest,readonly"}
	for _, kv := range RecorderEnv() {
		args = append(args, "--env", kv)
	}
	args = append(args, "--entrypoint", "/walltest", keysBusybox, modeCodexStub)
	if out, err := exec.Command(command, args...).CombinedOutput(); err != nil {
		t.Fatalf("the stub: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "stop", "--time", "1", k.stub).Run() })
	AwaitRecorder(t, command, k.stub)
	ip, err := exec.Command(command, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", k.stub).Output()
	if err != nil {
		t.Fatal(err)
	}
	k.host = strings.TrimSpace(string(ip))
	k.folder = codexFolder(t)
	return k
}

// codexFolder makes a folder in t.TempDir() with codex-run, a script that starts codex
// with its arguments, then writes rollout=<path> on standard error for each transcript
// below $CODEX_HOME/sessions, and exits with codex's status. The wall mounts the folder
// read-only at the same path.
func codexFolder(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\ncodex \"$@\"\nstatus=$?\n" +
		"for f in \"$CODEX_HOME\"/sessions/*/*/*/rollout-*.jsonl; do [ -f \"$f\" ] && echo \"rollout=$f\" >&2; done\nexit $status\n"
	if err := os.WriteFile(filepath.Join(dir, codexRun), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// log is the stub's log, from entry from on.
func (k codexWall) log(t *testing.T, from int) []codexEntry {
	t.Helper()
	b, err := exec.Command(k.command, "exec", k.stub, "cat", codexStubLog).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && from == 0 {
			return nil
		}
		t.Fatalf("the stub's log: %v", err)
	}
	var out []codexEntry
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var e codexEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("the stub's log: %v: %s", err, sc.Bytes())
		}
		out = append(out, e)
	}
	if from > len(out) {
		return nil
	}
	return out[from:]
}

// codexCredential is one key of a run configuration: the Responses format on the
// endpoint, set only on /v1/responses, with a cooldown of an hour after a refusal with
// no reset; a subscription login's token as a bearer with oauth and the account
// header from its claim, or an API key as a bearer.
func codexCredential(name, endpoint string, login bool) map[string]any {
	auth := map[string]any{"scheme": "bearer"}
	if login {
		auth = map[string]any{"scheme": "bearer", "oauth": true, "account_header": codexAccountHeader, "account_claim": codexAccountClaim}
	}
	return map[string]any{"name": name, "group": "openai", "format": "openai-responses", "endpoint": endpoint, "auth": auth,
		"paths": []string{codexPath}, "pause_for_s": 3600}
}

// run runs Codex once with the keys, each a name and a value, the first the default
// model provider credential, as subscription logins' tokens or as API keys, and returns
// the outcome and the requests the stub got during the run.
func (k codexWall) run(t *testing.T, login bool, keys ...[2]string) (keysOutcome, []codexEntry, keysSession) {
	t.Helper()
	return k.runOn(t, startKeysControl(t), event.NewRunID(), "Say hi in one word.", nil, login, keys...)
}

// runOn is [codexWall.run] with Qory Apiary ctl, the run's id runID, the prompt,
// and the run configuration's resume when it is not nil.
func (k codexWall) runOn(t *testing.T, ctl *keysControl, runID, prompt string, resume map[string]any, login bool, keys ...[2]string) (keysOutcome, []codexEntry, keysSession) {
	t.Helper()
	before := len(k.log(t, 0))
	endpoint := "https://" + k.host + ":" + recorderTLS + "/v1"
	var creds []map[string]any
	var values []string
	for _, kv := range keys {
		creds = append(creds, codexCredential(kv[0], endpoint, login))
		values = append(values, kv[1])
	}
	ctl.configure(t, runID, k.host, creds, values, resume)
	s := keysSession{runID: runID, server: ctl.server, allow: []string{k.host}, prompt: prompt,
		dir: t.TempDir(), walled: &k.keysWall, timeout: 4 * time.Minute, codex: k.folder, codexArgs: k.launch, codexSystem: k.system}
	o := s.run(t)
	log := k.log(t, before)
	t.Logf("the session ended %s, reason %q, exit %d; the stub got:%s", o.res.State, o.res.Reason, o.res.ExitCode, codexEntries(log))
	t.Logf("the run's egress:%s", codexEgress(o))
	t.Logf("the turns: finished %v, failed %v", o.of("dev.qory.runtime.turn_finished"), o.of("dev.qory.runtime.turn_failed"))
	return o, log, s
}

// codexEntries is the log as lines "<n> <method> <path> <key> <account> <status>
// <texts>".
func codexEntries(log []codexEntry) string {
	var b strings.Builder
	for _, e := range log {
		fmt.Fprintf(&b, "\n  %d %s %s key=%q account=%q %d texts=%q", e.N, e.Method, e.Path, e.Key, e.Account, e.Status, e.Texts)
	}
	return b.String()
}

// codexEgress is every request of the run's dev.qory.run.egress, CONNECT and those
// inside it, as lines "<method> <host>:<port> <path> <decision> <outcome> <status>
// <credential>".
func codexEgress(o keysOutcome) string {
	var b strings.Builder
	for _, d := range o.of(event.RunEgress) {
		method := d["method"]
		if m, ok := d["request_method"]; ok {
			method = fmt.Sprint(d["method"], "/", m)
		}
		fmt.Fprintf(&b, "\n  %v %v:%v %v %v %v %v %v", method, d["host"], d["port"], d["path"], d["decision"], d["outcome"], d["status"], d["credential"])
	}
	return b.String()
}

// otherHosts are the hosts of the run's egress other than host, each once.
func otherHosts(o keysOutcome, host string) []string {
	var out []string
	for _, d := range o.of(event.RunEgress) {
		h := fmt.Sprint(d["host"], ":", d["port"])
		if d["host"] != host && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// codexNoKeyValue fails the test when a file under one of roots, the run's record or
// the output contains a key's value.
func codexNoKeyValue(t *testing.T, o keysOutcome, values []string, roots ...string) {
	t.Helper()
	var where []string
	for _, root := range append(roots, filepath.Dir(o.res.Dir)) {
		filepath.WalkDir(root, func(p string, e os.DirEntry, err error) error {
			if err == nil && e.Type().IsRegular() {
				if b, err := os.ReadFile(p); err == nil && slices.ContainsFunc(values, func(v string) bool { return bytes.Contains(b, []byte(v)) }) {
					where = append(where, p)
				}
			}
			return nil
		})
	}
	if slices.ContainsFunc(values, func(v string) bool { return strings.Contains(o.out+o.errs+o.lines, v) }) {
		where = append(where, "the output or a report")
	}
	if len(where) > 0 {
		t.Errorf("a key's value is in %v", where)
	}
}

// TestDockerCodexThroughTheWall runs Codex 0.167.2 behind the Docker adapter with an
// API key and with a subscription login's token, each a fake key of the run
// configuration on the stub, set on /v1/responses alone. The session passes the
// provider qory and the key's endpoint as --config pairs, and OPENAI_API_KEY is the
// key's placeholder. Codex prints the stub's text and the session succeeds; each
// request the stub gets is a POST to /v1/responses with the key as a bearer, and with
// the token, the account header from its claim. The run's events contain
// dev.qory.runtime.started from startup with Codex's thread id, and
// dev.qory.runtime.turn_finished with the same id, and Codex wrote its transcript at
// CODEX_HOME/sessions/<yyyy>/<mm>/<dd>/rollout-<time>-<thread id>.jsonl, the path the
// resume of the descriptor is to match. The run reaches no host but the stub, and the
// test logs every request of the run's egress. No file of the run, the workspace or
// the output contains a key's value.
func TestDockerCodexThroughTheWall(t *testing.T) {
	k := newCodexWall(t)
	for _, c := range []struct {
		name    string
		login   bool
		key     string
		account string
	}{
		{"api key", false, codexKey(codexServe), ""},
		{"subscription login", true, codexToken(codexServe), "acct-" + codexServe},
	} {
		t.Run(c.name, func(t *testing.T) {
			o, log, s := k.run(t, c.login, [2]string{"model", c.key})
			if o.res.State != event.StateSucceeded || o.res.ExitCode != 0 {
				t.Fatalf("the session ended %s, exit %d; want succeeded\nstderr:\n%s\nstdout:\n%s", o.res.State, o.res.ExitCode, tail(o.errs, 4000), tail(o.out, 4000))
			}
			if !strings.Contains(o.out, `"text":"Hi"`) {
				t.Errorf("Codex printed no agent message with the stub's text:\n%s", tail(o.out, 4000))
			}
			if len(log) == 0 {
				t.Fatal("the stub got no request")
			}
			for _, e := range log {
				if e.Method != http.MethodPost || e.Path != codexPath || e.Key != codexServe || e.Account != c.account || e.Status != http.StatusOK {
					t.Errorf("the stub got %+v; want a POST to %s with the key and account %q", e, codexPath, c.account)
				}
			}
			started := o.of("dev.qory.runtime.started")
			if len(started) != 1 || started[0]["source"] != "startup" {
				t.Fatalf("dev.qory.runtime.started is %v; want one, from startup", started)
			}
			id, _ := started[0]["session_id"].(string)
			if finished := o.of("dev.qory.runtime.turn_finished"); len(finished) != 1 || id == "" || finished[0]["session_id"] != id {
				t.Errorf("dev.qory.runtime.turn_finished is %v; want one, with the thread id %q of the start", finished, id)
			}
			rollout := regexp.MustCompile(`(?m)^rollout=` + regexp.QuoteMeta(codexHome) + `/sessions/[0-9]{4}/[0-9]{2}/[0-9]{2}/rollout-[^/]*-` +
				regexp.QuoteMeta(id) + `\.jsonl\r?$`)
			if id == "" || !rollout.MatchString(o.errs) {
				t.Errorf("Codex wrote no transcript at %s/sessions/*/*/*/rollout-*-%s.jsonl; stderr:\n%s", codexHome, id, tail(o.errs, 4000))
			}
			sessions := o.of(event.SessionStarted)
			if len(sessions) != 1 {
				t.Fatalf("dev.qory.session.started is %v; want one", sessions)
			}
			args, _ := sessions[0]["args"].([]any)
			at := slices.Index(args, any("exec"))
			for _, pair := range []string{`model_provider="qory"`, `model_providers.qory.base_url="https://` + k.host + `:` + recorderTLS + `/v1"`,
				`model_providers.qory.env_key="OPENAI_API_KEY"`, `web_search="disabled"`} {
				if i := slices.Index(args, any(pair)); i < 1 || args[i-1] != "--config" || at < i {
					t.Errorf("the launch's arguments %q have no --config %s before exec", args, pair)
				}
			}
			// Codex prints a deprecation as an error item on standard output, such as the
			// one for features.connectors, and a warning on standard error. Codex prints
			// neither for the session's pairs, otel.exporter and otel.trace_exporter among
			// them.
			if strings.Contains(strings.ToLower(o.out), "deprecated") || strings.Contains(strings.ToLower(o.errs), "warning") {
				t.Errorf("Codex warned about its settings\nstdout:\n%s\nstderr:\n%s", tail(o.out, 4000), tail(o.errs, 4000))
			}
			if hosts := otherHosts(o, k.host); len(hosts) > 0 {
				t.Errorf("the run reached hosts other than the stub: %q", hosts)
			}
			// The stub's answer has input 1 and output 1, with no cache.
			n := float64(len(log))
			codexResult(t, o, "success", false, map[string]any{"input": n, "output": n, "cache_read": 0.0, "cache_write": 0.0})
			codexNoKeyValue(t, o, []string{c.key}, s.dir)
		})
	}
}

// TestDockerCodexPausesOnAUsageLimit runs Codex 0.167.2 behind the wall with one key,
// on which the stub returns a usage limit: a 429 with the x-codex-* headers. The
// gateway cools the key and passes the 429 on, Codex ends its turn, and the gateway's
// answer to the session's batch stops the session: dev.qory.session.exited and the
// run's dev.qory.run.exited are paused with model_key_limit. Codex's turn.failed may come
// after the stop ([codexTurnFailedOnce]).
func TestDockerCodexPausesOnAUsageLimit(t *testing.T) {
	k := newCodexWall(t)
	o, log, s := k.run(t, true, [2]string{"model", codexToken(codexLimit)})
	if o.res.State != event.StatePaused || o.res.Reason != event.ReasonModelKeyLimit {
		t.Errorf("the session ended %s, %q, exit %d; want paused, model_key_limit\nstderr:\n%s\nstdout:\n%s",
			o.res.State, o.res.Reason, o.res.ExitCode, tail(o.errs, 4000), tail(o.out, 4000))
	}
	codexExited(t, o, event.StatePaused, event.ReasonModelKeyLimit)
	codexTurnFailedOnce(t, o)
	// No response completed, so the rollout has no total.
	codexResult(t, o, "error_during_execution", false, nil)
	if len(log) == 0 || log[0].Key != codexLimit || log[0].Status != http.StatusTooManyRequests {
		t.Errorf("the stub got:%s\nwant a 429 with the key first", codexEntries(log))
	}
	for _, e := range log {
		if e.Status != http.StatusTooManyRequests {
			t.Errorf("the stub got %+v after the limit; want no request served", e)
		}
	}
	codexNoKeyValue(t, o, []string{codexToken(codexLimit)}, s.dir)
}

// TestDockerCodexEndsOrSwitchesOnARejectedKey runs Codex 0.167.2 behind the wall with
// a key for which the stub returns 401; Codex's turn.failed may come after the stop
// ([codexTurnFailedOnce]). With that key alone, the gateway takes it out, no key is
// left, and the session and the run end failed with model_key_unauthorized. With a
// second key, the gateway passes the 401 on and sends nothing with the second key in
// that session: the session and the run end paused with model_key_switch, for the
// continuation to start on the second key.
func TestDockerCodexEndsOrSwitchesOnARejectedKey(t *testing.T) {
	k := newCodexWall(t)
	t.Run("one key", func(t *testing.T) {
		o, log, s := k.run(t, false, [2]string{"model", codexKey(codexUnauthorized)})
		if o.res.State != event.StateFailed || o.res.Reason != event.ReasonModelKeyUnauthorized {
			t.Errorf("the session ended %s, %q, exit %d; want failed, model_key_unauthorized\nstderr:\n%s\nstdout:\n%s",
				o.res.State, o.res.Reason, o.res.ExitCode, tail(o.errs, 4000), tail(o.out, 4000))
		}
		codexExited(t, o, event.StateFailed, event.ReasonModelKeyUnauthorized)
		codexTurnFailedOnce(t, o)
		if len(log) == 0 || log[0].Key != codexUnauthorized || log[0].Status != http.StatusUnauthorized {
			t.Errorf("the stub got:%s\nwant a 401 with the key first", codexEntries(log))
		}
		codexNoKeyValue(t, o, []string{codexKey(codexUnauthorized)}, s.dir)
	})
	t.Run("two keys", func(t *testing.T) {
		o, log, s := k.run(t, false, [2]string{"model", codexKey(codexUnauthorized)}, [2]string{"model-b", codexKey(codexServe)})
		if o.res.State != event.StatePaused || o.res.Reason != event.ReasonModelKeySwitch {
			t.Errorf("the session ended %s, %q, exit %d; want paused, model_key_switch\nstderr:\n%s\nstdout:\n%s",
				o.res.State, o.res.Reason, o.res.ExitCode, tail(o.errs, 4000), tail(o.out, 4000))
		}
		codexExited(t, o, event.StatePaused, event.ReasonModelKeySwitch)
		codexTurnFailedOnce(t, o)
		if len(log) == 0 || log[0].Key != codexUnauthorized || log[0].Status != http.StatusUnauthorized {
			t.Errorf("the stub got:%s\nwant a 401 with the first key first", codexEntries(log))
		}
		for _, e := range log {
			if e.Key == codexServe {
				t.Errorf("the stub got %+v with the second key; an openai-responses session keeps its key", e)
			}
		}
		codexNoKeyValue(t, o, []string{codexKey(codexUnauthorized), codexKey(codexServe)}, s.dir)
	})
}

// codexTurnFailedOnce checks that the run's events contain at most one
// dev.qory.runtime.turn_failed, with error unknown and the session id of the one
// dev.qory.runtime.started. Codex 0.167.2 ends its turn with turn.failed on a 429 of a
// usage limit, and after a 401 once the proxy's local 429s end its retries; the gateway's
// stop, in the answer to the session's next batch, may stop Codex first in both cases.
// The chunks of Codex's transcript and the events of its hooks add to the session's
// batches, so the stop comes early. The fixture turn-failed of Codex's descriptor pins
// the event of a turn.failed line.
func codexTurnFailedOnce(t *testing.T, o keysOutcome) {
	t.Helper()
	started, failed := o.of("dev.qory.runtime.started"), o.of("dev.qory.runtime.turn_failed")
	if len(started) != 1 || len(failed) > 1 || len(failed) == 1 && (failed[0]["error"] != "unknown" || failed[0]["session_id"] != started[0]["session_id"]) {
		t.Errorf("dev.qory.runtime.turn_failed is %v after the start %v; want at most one, error unknown, with the start's session_id", failed, started)
	}
}

// TestDockerCodexRefusesAnArgumentThatSetsASessionSetting starts Codex behind the wall
// with launch arguments that set a setting the session passes: model_provider through
// --config, the endpoint's setting through -c, the provider through --profile, and a
// remote app server through --remote. The test resolves Codex through catalog.Lookup,
// as qory does. The join returns an error that starts with the fix and contains the
// flag, Codex does not start, and the stub gets no request. The error contains no value
// of the arguments.
func TestDockerCodexRefusesAnArgumentThatSetsASessionSetting(t *testing.T) {
	k := newCodexWall(t)
	const value = "e2e-value-not-shown"
	for _, c := range []struct {
		name, flag string
		args       []string
	}{
		{"--config", "--config", []string{"--config", "model_provider=" + value}},
		{"-c", "-c", []string{"-c", "model_providers.qory.base_url=" + value}},
		{"--profile", "--profile", []string{"--profile=" + value}},
		{"--remote", "--remote", []string{"--remote", "ws://" + value + ".example"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := len(k.log(t, 0))
			ctl := startKeysControl(t)
			endpoint := "https://" + k.host + ":" + recorderTLS + "/v1"
			runID := event.NewRunID()
			ctl.configure(t, runID, k.host, []map[string]any{codexCredential("model", endpoint, false)}, []string{codexKey(codexServe)}, nil)
			s := keysSession{runID: runID, server: ctl.server, allow: []string{k.host}, prompt: "Say hi in one word.", args: c.args,
				dir: t.TempDir(), walled: &k.keysWall, timeout: 4 * time.Minute, codex: k.folder, joinFails: true}
			o := s.run(t)
			if o.joined == nil || !strings.HasPrefix(o.joined.Error(), "remove ") || !strings.Contains(o.joined.Error(), c.flag) ||
				strings.Contains(o.joined.Error(), value) {
				t.Errorf("the join returned %v; want an error that starts with remove, contains %s and contains no value", o.joined, c.flag)
			}
			if strings.Contains(o.out+o.errs, value) {
				t.Errorf("the output contains the argument's value:\n%s\n%s", o.out, o.errs)
			}
			if log := k.log(t, before); len(log) > 0 {
				t.Errorf("the stub got:%s\nwant no request", codexEntries(log))
			}
		})
	}
}

// codexExited checks that the session's dev.qory.session.exited and the run's one
// dev.qory.run.exited have state and reason, and that the close succeeded.
func codexExited(t *testing.T, o keysOutcome, state, reason string) {
	t.Helper()
	if d := o.exited(); d == nil || d["state"] != state || d["reason"] != reason {
		t.Errorf("dev.qory.session.exited is %v; want %s, %s", d, state, reason)
	}
	if o.closed != nil {
		t.Errorf("the close with %s: %v", reason, o.closed)
	}
	if es := o.of(event.RunExited); len(es) != 1 || es[0]["state"] != state || es[0]["reason"] != reason {
		t.Errorf("dev.qory.run.exited is %v; want one, %s with %s", es, state, reason)
	}
}

// TestDockerCodexResumesAPausedRunUnderAnotherKey runs Codex 0.167.2 twice behind the
// wall, with CODEX_HOME at /var/lib/qory-codex-home as a fixed value of the launch and
// an empty environment otherwise, as qory starts it, with --sandbox and --add-dir
// ([codexResumable]). Run 1, with one key, prints the stub's Hi; its session looks up
// the rollout below ${CODEX_HOME}/sessions/, in the transcript directory the wall binds
// there, and sends it as dev.qory.session.transcript chunks, which Qory Apiary
// stores. Run 2's run configuration has resume, with run 1's id, thread id and rollout
// path, and another key; Qory Apiary serves run 1's chunks. Run 2 restores the
// rollout alone at the same path, starts codex exec with its options and resume <thread
// id> right before the prompt, and its first request goes with the second key and
// contains run 1's prompt and Codex's answer to it, then run 2's prompt. Run 2's
// dev.qory.runtime.started has source resume and run 1's thread id, both runs end
// succeeded, and run 2 sends the restored rollout with its turn appended from offset 0,
// under run 1's path. The test logs the instructions of each run's first request.
func TestDockerCodexResumesAPausedRunUnderAnotherKey(t *testing.T) {
	k := newCodexWall(t)
	k.launch = codexResumable
	ctl := startKeysControl(t)
	const prompt1, prompt2 = "Say hi in one word.", "Now say it again."
	run1 := event.NewRunID()
	o1, log1, s1 := k.runOn(t, ctl, run1, prompt1, nil, false, [2]string{"model", codexKey(codexServe)})
	if o1.res.State != event.StateSucceeded {
		t.Fatalf("run 1 ended %s, exit %d; want succeeded\nstderr:\n%s", o1.res.State, o1.res.ExitCode, tail(o1.errs, 4000))
	}
	transcript, threadID, tpath := storedTranscript(t, ctl, run1)
	rollout := regexp.MustCompile(`^` + regexp.QuoteMeta(codexHome) + `/sessions/[0-9]{4}/[0-9]{2}/[0-9]{2}/rollout-[^/]*-` + regexp.QuoteMeta(threadID) + `\.jsonl$`)
	if !rollout.MatchString(tpath) || !bytes.Contains(transcript, []byte(prompt1)) {
		t.Fatalf("run 1's transcript: %d bytes of %s, thread %s; want the rollout with the prompt", len(transcript), tpath, threadID)
	}

	run2 := event.NewRunID()
	ctl.mu.Lock()
	ctl.transcripts[run2] = transcript
	ctl.mu.Unlock()
	key2 := strings.Replace(codexKey(codexServe), "codex", "codex-b", 1)
	o2, log2, s2 := k.runOn(t, ctl, run2, prompt2, map[string]any{"run_id": run1, "session_id": threadID, "path": tpath}, false, [2]string{"model-b", key2})
	if o2.res.State != event.StateSucceeded {
		t.Fatalf("run 2 ended %s, exit %d; want succeeded\nstderr:\n%s\nstdout:\n%s", o2.res.State, o2.res.ExitCode, tail(o2.errs, 4000), tail(o2.out, 4000))
	}
	for _, d := range o2.of(event.RunLog) {
		if b, _ := base64.StdEncoding.DecodeString(fmt.Sprint(d["bytes"])); bytes.Contains(b, []byte("without a resume")) {
			t.Errorf("run 2 wrote: %s", b)
		}
	}
	sessions := o2.of(event.SessionStarted)
	if len(sessions) != 1 {
		t.Fatalf("run 2's dev.qory.session.started is %v; want one", sessions)
	}
	args, _ := sessions[0]["args"].([]any)
	if n := len(args); n < 3 || args[n-3] != "resume" || args[n-2] != threadID || args[n-1] != prompt2 || !slices.Contains(args, any("--model")) ||
		!slices.Contains(args, any("--add-dir")) || !slices.Contains(args, any("--sandbox")) {
		t.Errorf("run 2's arguments %q; want --model, --sandbox, --add-dir, then resume %s before the prompt", args, threadID)
	}
	if started := o2.of("dev.qory.runtime.started"); len(started) != 1 || started[0]["source"] != "resume" || started[0]["session_id"] != threadID {
		t.Errorf("run 2's dev.qory.runtime.started is %v; want one, from resume, with thread %s", started, threadID)
	}
	if len(log2) == 0 || log2[0].Key != codexServe || !slices.Contains(log2[0].Texts, "user: "+prompt1) || !slices.Contains(log2[0].Texts, "assistant: Hi") ||
		!slices.Contains(log2[0].Texts, "user: "+prompt2) {
		t.Errorf("run 2's requests:%s\nwant the first with run 1's prompt, its answer and run 2's prompt", codexEntries(log2))
	}
	if len(log1) > 0 && len(log2) > 0 {
		t.Logf("the instructions of run 1's first request: %q\nof run 2's: %q", log1[0].Instructions, log2[0].Instructions)
	}
	continued(t, ctl, run2, transcript, threadID, tpath)
	codexNoKeyValue(t, o1, []string{codexKey(codexServe)}, s1.dir)
	codexNoKeyValue(t, o2, []string{key2}, s2.dir)
}

// codexResult checks that the run's events contain one dev.qory.runtime.result, with
// the session id of the one dev.qory.runtime.started, outcome, isError and usage, nil
// for none, and no line or turns, and returns it.
func codexResult(t *testing.T, o keysOutcome, outcome string, isError bool, usage map[string]any) map[string]any {
	t.Helper()
	started, results := o.of("dev.qory.runtime.started"), o.of("dev.qory.runtime.result")
	if len(started) != 1 || len(results) != 1 {
		t.Fatalf("dev.qory.runtime.result is %v after the start %v; want one", results, started)
	}
	r := results[0]
	t.Logf("dev.qory.runtime.result: %v", r)
	if r["session_id"] != started[0]["session_id"] || r["outcome"] != outcome || r["is_error"] != isError || r["line"] != nil || r["turns"] != nil {
		t.Errorf("dev.qory.runtime.result is %v; want %s, is_error %v, the start's session_id, and no line or turns", r, outcome, isError)
	}
	if got, _ := r["usage"].(map[string]any); usage == nil && r["usage"] != nil || usage != nil && !reflect.DeepEqual(got, usage) {
		t.Errorf("the result's usage is %v; want %v", r["usage"], usage)
	}
	return r
}

// TestDockerCodexCountsItsChildAgentsInTheResult runs Codex 0.167.2 twice behind the
// wall on the stub's turn with a child agent (the mark -SPWN-), whose request n has each
// count as one digit times 10^(n-1). Launch 1 sends requests 1 to 4: the thread's 1, 2
// and 4, and the child's 3. Its dev.qory.runtime.result is success with the usage of
// all four, each input less the cached and cache-write tokens: 1111 of each digit, so
// input 2222, output 4444, cache_read 1111 and cache_write 2222. Launch 2 resumes the
// thread from launch 1's restored rollout and sends request 5: its usage is 10000 of
// each digit, so input 20000, output 40000, cache_read 10000 and cache_write 20000,
// with none of launch 1's tokens.
func TestDockerCodexCountsItsChildAgentsInTheResult(t *testing.T) {
	k := newCodexWall(t)
	k.launch = codexResumable
	ctl := startKeysControl(t)
	key := codexKey(codexSpawn)
	run1 := event.NewRunID()
	o1, log1, s1 := k.runOn(t, ctl, run1, "Start one helper agent, wait for it, then reply.", nil, false, [2]string{"model", key})
	if o1.res.State != event.StateSucceeded {
		t.Fatalf("launch 1 ended %s, exit %d; want succeeded\nstderr:\n%s\nstdout:\n%s", o1.res.State, o1.res.ExitCode, tail(o1.errs, 4000), tail(o1.out, 4000))
	}
	if len(log1) != 4 {
		t.Fatalf("the stub got:%s\nwant 4 requests: the spawn, the wait, the child's and the reply", codexEntries(log1))
	}
	codexResult(t, o1, "success", false, map[string]any{"input": 2222.0, "output": 4444.0, "cache_read": 1111.0, "cache_write": 2222.0})

	transcript, threadID, tpath := storedTranscript(t, ctl, run1)
	run2 := event.NewRunID()
	ctl.mu.Lock()
	ctl.transcripts[run2] = transcript
	ctl.mu.Unlock()
	o2, log2, s2 := k.runOn(t, ctl, run2, codexSecondTurn+": reply again.", map[string]any{"run_id": run1, "session_id": threadID, "path": tpath}, false, [2]string{"model", key})
	if o2.res.State != event.StateSucceeded {
		t.Fatalf("launch 2 ended %s, exit %d; want succeeded\nstderr:\n%s\nstdout:\n%s", o2.res.State, o2.res.ExitCode, tail(o2.errs, 4000), tail(o2.out, 4000))
	}
	if len(log2) != 1 {
		t.Fatalf("the stub got:%s\nwant 1 request", codexEntries(log2))
	}
	if r := codexResult(t, o2, "success", false, map[string]any{"input": 20000.0, "output": 40000.0, "cache_read": 10000.0, "cache_write": 20000.0}); r["session_id"] != threadID {
		t.Errorf("launch 2's result has the thread %v; want %s", r["session_id"], threadID)
	}
	codexNoKeyValue(t, o1, []string{key}, s1.dir)
	codexNoKeyValue(t, o2, []string{key}, s2.dir)
}

// codexRefusingHook makes a folder in t.TempDir() with the hooks.json of a harness: a
// hook before each shell command that refuses [codexRefusedCommand] with
// [codexRefusal], then reports the call as a ToolDenied through Forager's helper.
func codexRefusingHook(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	hook := `call=$(cat); case "$call" in *e2e-refused*) echo '` + codexRefusal + `' >&2; printf %s "$call" |` +
		` sed 's/"hook_event_name": *"PreToolUse"/"hook_event_name":"ToolDenied","reason":"` + codexRefusal + `"/' |` +
		` ` + wall.HelperPath + ` forward; exit 2;; esac; exit 0`
	b, err := json.Marshal(map[string]any{"hooks": map[string]any{"PreToolUse": []any{map[string]any{"matcher": "^Bash$",
		"hooks": []any{map[string]any{"type": "command", "command": hook}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "hooks.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestDockerCodexHooksReachTheSessionBehindTheWall runs Codex 0.167.2 behind the wall
// with a harness's hooks.json in a read-only mount at /etc/codex, as qory mounts it, on
// the stub's turn with three commands (the mark -HOOK-). The session's hooks and the
// harness's hook run in the same launch: the run's events have the prompt, the first
// command's start and end and the second's start, each from Codex's hooks through the
// socket the wall binds into the agent's container, and the harness's hook refuses the
// second command, which writes no file, and reports it: its end is one
// dev.qory.runtime.tool_denied with the hook's reason. The third command fails: its end is
// one dev.qory.runtime.tool_failed, from Codex's rollout. The final text comes from the
// output. The harness's file on this machine stays as it is.
func TestDockerCodexHooksReachTheSessionBehindTheWall(t *testing.T) {
	if runtime.GOOS != "linux" {
		Skip(t, "run this test on Linux, as CI does: on this machine the engine runs in a virtual machine, and a hook inside the wall cannot reach the session's socket")
	}
	k := newCodexWall(t)
	k.system = codexRefusingHook(t)
	file := filepath.Join(k.system, "hooks.json")
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	o, log, s := k.run(t, false, [2]string{"model", codexKey(codexHooks)})
	if o.res.State != event.StateSucceeded || len(log) != 4 {
		t.Fatalf("the session ended %s, exit %d, after the requests%s\nwant succeeded after 4\nstderr:\n%s\nstdout:\n%s",
			o.res.State, o.res.ExitCode, codexEntries(log), tail(o.errs, 4000), tail(o.out, 4000))
	}
	started := o.of("dev.qory.runtime.started")
	if len(started) != 1 {
		t.Fatalf("dev.qory.runtime.started is %v; want one", started)
	}
	id := started[0]["session_id"]
	if p := o.of("dev.qory.runtime.prompt_submitted"); len(p) != 1 || p[0]["prompt"] != s.prompt || p[0]["session_id"] != id {
		t.Errorf("dev.qory.runtime.prompt_submitted is %v; want the prompt once, with session_id %v", p, id)
	}
	call := func(n int, command string) map[string]any {
		return map[string]any{"session_id": id, "session": 1.0, "tool": "Bash", "tool_use_id": fmt.Sprintf("call_e2e_%d", n),
			"input": map[string]any{"command": command}, "summary": command}
	}
	allowed, refused, failing := call(0, codexAllowedCommand), call(1, codexRefusedCommand), call(2, codexFailingCommand)
	if got := o.of("dev.qory.runtime.tool_started"); !reflect.DeepEqual(got, []map[string]any{allowed, refused, failing}) {
		t.Errorf("dev.qory.runtime.tool_started is %v; want %v", got, []map[string]any{allowed, refused, failing})
	}
	allowed["response"] = "e2e-allowed\n"
	if got := o.of("dev.qory.runtime.tool_finished"); !reflect.DeepEqual(got, []map[string]any{allowed}) {
		t.Errorf("dev.qory.runtime.tool_finished is %v; want %v", got, allowed)
	}
	denied := map[string]any{"session_id": id, "session": 1.0, "tool": "Bash", "tool_use_id": "call_e2e_1", "message": codexRefusal}
	if got := o.of("dev.qory.runtime.tool_denied"); !reflect.DeepEqual(got, []map[string]any{denied}) {
		t.Errorf("dev.qory.runtime.tool_denied is %v; want %v", got, denied)
	}
	failing["error"] = "Exit code 3\ne2e-failed"
	if got := o.of("dev.qory.runtime.tool_failed"); !reflect.DeepEqual(got, []map[string]any{failing}) {
		t.Errorf("dev.qory.runtime.tool_failed is %v; want %v", got, failing)
	}
	if texts := o.of("dev.qory.runtime.text"); len(texts) != 1 || texts[0]["text"] != "Hi" || texts[0]["session_id"] != id {
		t.Errorf("dev.qory.runtime.text is %v; want the stub's text once, with session_id %v", texts, id)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "allowed.txt")); err != nil {
		t.Errorf("the allowed command wrote no file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "refused.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file of the command that the harness's hook refuses: %v; want none", err)
	}
	if after, err := os.ReadFile(file); err != nil || !bytes.Equal(after, before) {
		t.Errorf("the harness's hooks.json is now %s, %v; want it unchanged", after, err)
	}
}
