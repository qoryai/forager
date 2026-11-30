package e2e

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway"
	"github.com/qoryai/forager/session"
	"github.com/qoryai/forager/wall"
)

// What the package source test uses: the variable of this process with the source's
// fake token, the token, and the start of each line the origin and the step print.
const (
	sourceVar      = "WALLTEST_SOURCE_TOKEN"
	sourceValue    = "fake-source-token-0001"
	sourceLine     = "walltest-origin "
	sourcePutLine  = "walltest-put "
	sourceDir      = "/tmp/origin"
	sourceCredName = "npm-source"
)

// sourceOrigin is the program of the origin container: once the file ready is in
// sourceDir, an HTTPS server on port 8443 with sourceDir's cert.pem and key.pem. It
// prints sourceLine and the method, the path and the Authorization of each request. It
// answers 401 to a request without Bearer and the value of SOURCE_TOKEN, the package
// document at /npm/nodePackage, and "ok" at every other path.
const sourceOrigin = `const fs = require("fs");
const doc = JSON.stringify({name: "` + nodePackage + `", "dist-tags": {latest: "` + nodeVersion + `"},
  versions: {"` + nodeVersion + `": {name: "` + nodePackage + `", version: "` + nodeVersion + `"}}});
const wait = setInterval(() => {
  if (!fs.existsSync("` + sourceDir + `/ready")) return;
  clearInterval(wait);
  require("https").createServer({cert: fs.readFileSync("` + sourceDir + `/cert.pem"), key: fs.readFileSync("` + sourceDir + `/key.pem")}, (req, res) => {
    console.log("` + sourceLine + `" + JSON.stringify({method: req.method, path: req.url, auth: req.headers.authorization || ""}));
    if (req.headers.authorization !== "Bearer " + process.env.SOURCE_TOKEN) {
      res.statusCode = 401;
      res.end("unauthorized");
      return;
    }
    if (req.url === "/npm/` + nodePackage + `") {
      res.setHeader("content-type", "application/json");
      res.end(doc);
      return;
    }
    res.end("ok");
  }).listen(8443, () => console.log("` + sourceLine + `listening"));
}, 200);`

// sourcePut is the script the step runs with node after npm view: a PUT of the package
// to its argument, with an Authorization of the step's, through the proxy. It prints
// sourcePutLine and the status, or the error.
const sourcePut = `fetch(process.argv[2], {method: "PUT", headers: {authorization: "Bearer step-token", "content-type": "application/json"}, body: "{}",
  signal: AbortSignal.timeout(30000)}).then(
  r => console.log("` + sourcePutLine + `" + r.status),
  e => console.log("` + sourcePutLine + `" + (e.cause ? e.cause.message : e.message)));`

// sourceHit is one request the origin printed.
type sourceHit struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Auth   string `json:"auth"`
}

// TestDockerAStepDownloadsFromAPrivateSource runs a step behind the Docker adapter in
// the image of QORY_WALL_NODE_IMAGE, with a credential of the machine's with steps read
// for a private package source: an origin container of the same image that answers
// HTTPS with a certificate of the suite's authority and 401 without the credential. In
// the step, npm view, with the source as its registry, no login and strict-ssl off,
// prints the package's version: the proxy set the credential on its GET. A PUT from the step, with
// an Authorization of the step's, gets the proxy's 403 and never reaches the origin.
// The step's output has no value, the record lists the credential with steps read, the
// GET with the credential and the PUT as denied with the rule wall:steps-read.
//
// The proxy verifies the origin against this machine's roots, which trustRecorders
// sets through SSL_CERT_FILE; Go reads that variable on Linux alone, so the test is
// skipped on other systems. It is skipped without QORY_WALL_NODE_IMAGE, without an
// engine the docker command reaches, and without a Linux build of the test binary in
// QORY_WALL_HELPER where one is needed.
func TestDockerAStepDownloadsFromAPrivateSource(t *testing.T) {
	if runtime.GOOS != "linux" {
		Skip(t, "Go reads this machine's roots from SSL_CERT_FILE on Linux alone, and the proxy verifies the origin against them")
	}
	image := os.Getenv("QORY_WALL_NODE_IMAGE")
	if image == "" {
		Skip(t, "QORY_WALL_NODE_IMAGE is empty: it selects an image with Node 24 and npm")
	}
	command := os.Getenv("QORY_WALL_COMMAND")
	if command == "" {
		command = "docker"
	}
	if out, err := exec.Command(command, "version", "--format", "{{.Server.Version}}").CombinedOutput(); err != nil {
		Skip(t, command+" reaches no engine: "+strings.TrimSpace(string(out)))
	}
	if err := trustRecorders(t); err != nil {
		t.Fatalf("this machine's roots are not the suite's authority: %v", err)
	}
	helper := Helper(t)
	name := fmt.Sprintf("qory-walltest-source-origin-%d", os.Getpid())
	if out, err := exec.Command(command, "run", "--detach", "--rm", "--name", name, "--env", "SOURCE_TOKEN="+sourceValue,
		"--entrypoint", "node", image, "-e", sourceOrigin).CombinedOutput(); err != nil {
		t.Fatalf("the origin: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command(command, "kill", name).Run() })
	ip, err := exec.Command(command, "inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name).Output()
	if err != nil {
		t.Fatal(err)
	}
	origin := strings.TrimSpace(string(ip))
	writeSourceCert(t, command, name, origin)
	logs := func() string {
		out, _ := exec.Command(command, "logs", name).CombinedOutput()
		return string(out)
	}
	for i := 0; !strings.Contains(logs(), sourceLine+"listening"); i++ {
		if i == 30 {
			t.Fatalf("the origin did not listen on port 8443 within 30 seconds; its log:\n%s", logs())
		}
		time.Sleep(time.Second)
	}

	t.Setenv(sourceVar, sourceValue)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "put.js"), []byte(sourcePut), 0o644); err != nil {
		t.Fatal(err)
	}
	runs := filepath.Join(t.TempDir(), "runs")
	var reports reportLines
	gw, closeGateway := startGateway(t, gateway.Config{Version: "walltest",
		Credentials: []gateway.Credential{{Name: sourceCredName, Env: sourceVar, Hosts: []string{origin}, Scheme: "bearer", Paths: []string{"/npm/*"}, Steps: "read"}},
		Policy: &gateway.Policy{Version: 1, Egress: gateway.PolicyEgress{Mode: "enforce", Allow: []string{origin}},
			Credentials: []gateway.PolicyCredential{{Name: sourceCredName}}},
		Report: func(l string) { reports.add(t, l) }}, runs)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	r, err := session.Open(ctx, session.OpenSpec{RunsDir: runs, RunID: event.NewRunID(), Gateway: gw, ForagerVersion: "walltest",
		Wall:  &wall.Docker{Command: command, Helper: helper, RelayArgs: RelayArgs, NestArgs: NestArgs, HoldArgs: HoldArgs},
		Image: image, Report: func(l string) { reports.add(t, l) }})
	if err != nil {
		t.Fatal(err)
	}
	registry := "https://" + net.JoinHostPort(origin, "8443") + "/npm/"
	// npm's proxy agent checks the certificate of a host given by its address against
	// the name localhost, so no certificate passes: npm view checks none here. The proxy
	// still verifies the origin, and the PUT from node checks the proxy's certificate.
	script := `npm_config_cache=/workspace/.npm npm_config_update_notifier=false npm_config_strict_ssl=false npm view --registry "$1" ` + nodePackage + ` version; /usr/local/bin/node put.js "$1` + nodePackage + `"`
	step, stepErr := r.RunStep(ctx, session.StepSpec{Name: "npm view", Command: []string{"/bin/sh", "-c", script, "sh", registry}, Dir: dir, Timeout: 2 * time.Minute})
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	closeGateway()
	if stepErr != nil {
		t.Fatalf("the step: %v", stepErr)
	}
	output := string(step.Output)

	t.Run("npm view in a step gets the package with the credential", func(t *testing.T) {
		if step.ExitCode != 0 || !strings.Contains(output, "\n"+nodeVersion+"\n") && !strings.HasPrefix(output, nodeVersion+"\n") {
			t.Errorf("the step exited %d; want 0 and the version %s from npm view\n%s", step.ExitCode, nodeVersion, output)
		}
	})
	var hits []sourceHit
	for _, line := range strings.Split(logs(), "\n") {
		var h sourceHit
		if rest, ok := strings.CutPrefix(line, sourceLine); ok && json.Unmarshal([]byte(rest), &h) == nil {
			hits = append(hits, h)
		}
	}
	t.Run("the origin gets the credential on the GET and no PUT", func(t *testing.T) {
		got := false
		for _, h := range hits {
			switch {
			case h.Method == "PUT":
				t.Errorf("the origin got a PUT from the step: %+v", h)
			case h.Method == "GET" && h.Path == "/npm/"+nodePackage && h.Auth == "Bearer "+sourceValue:
				got = true
			}
		}
		if !got {
			t.Errorf("the origin got no GET of the package with the credential: %+v", hits)
		}
	})
	t.Run("a PUT from a step gets the proxy's 403", func(t *testing.T) {
		if !strings.Contains(output, sourcePutLine+"403\n") {
			t.Errorf("want %s403 in the step's output:\n%s", sourcePutLine, output)
		}
	})
	t.Run("the step's output has no value", func(t *testing.T) {
		if strings.Contains(output, sourceValue) {
			t.Errorf("the step's output has the credential's value:\n%s", output)
		}
	})
	t.Run("the record lists the credential, the GET and the PUT", func(t *testing.T) {
		b, err := os.ReadFile(filepath.Join(r.Dir(), "events.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), sourceValue) {
			t.Error("the record has the credential's value")
		}
		var steps, keyed, refused bool
		for _, e := range readEvents(t, filepath.Join(r.Dir(), "events.jsonl")) {
			d, _ := e["data"].(map[string]any)
			switch e["type"] {
			case event.PolicyApplied:
				creds, _ := d["credentials"].([]any)
				for _, c := range creds {
					if m, _ := c.(map[string]any); m["name"] == sourceCredName && m["steps"] == "read" {
						steps = true
					}
				}
			case event.RunEgress:
				if d["host"] != origin {
					continue
				}
				if d["credential"] == sourceCredName && d["decision"] == "allowed" {
					keyed = true
				}
				if d["path_rule"] == "wall:steps-read" && d["decision"] == "denied" {
					refused = true
				}
			}
		}
		if !steps || !keyed || !refused {
			t.Errorf("policy_applied with steps read: %v; a request with the credential: %v; a denied PUT: %v", steps, keyed, refused)
		}
	})
}

// writeSourceCert copies a certificate of the suite's authority for ip, its key and the
// file ready into sourceDir of the container name, in that order.
func writeSourceCert(t *testing.T, command, name, ip string) {
	t.Helper()
	cert, key := authority()
	leaf, err := sign(cert, key, []net.IP{net.ParseIP(ip)})
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	var chain []byte
	for _, c := range leaf.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c})...)
	}
	files := filepath.Join(t.TempDir(), "origin")
	if err := os.Mkdir(files, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(files, "cert.pem"), chain, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(files, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(command, "cp", files+"/.", name+":"+sourceDir).CombinedOutput(); err != nil {
		t.Fatalf("the origin's certificate: %v: %s", err, out)
	}
	ready := filepath.Join(t.TempDir(), "ready")
	if err := os.WriteFile(ready, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(command, "cp", ready, name+":"+sourceDir+"/ready").CombinedOutput(); err != nil {
		t.Fatalf("the origin's ready file: %v: %s", err, out)
	}
}
