package wall

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/accesskey"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// recorder is a machine with no Docker: it records every command and answers the two
// the adapter reads.
type recorder struct {
	// containers is what the engine lists of a run's containers, engineID its id and
	// context the context the command shows; env are the variables it was asked with.
	containers string
	engineID   string
	context    string
	env        []string
	// envs are the selections the adapter's commands ran with, one per command.
	envs     [][]string
	relayEnv string
	t        *testing.T
	gateway  string
	local_   bool
	uid      int
	// usernsID and uidMap are Forager's user namespace; empty is a machine where
	// neither can be read.
	usernsID string
	// os is what goos returns.
	os     string
	uidMap string
	lines  []string
	fail   string
	// failOut, when set, is what a command that fail selects prints, in place of
	// "Error response from daemon: told to fail".
	failOut string
	// pullOuts are what the docker pulls print in turn: each non-empty one fails the
	// pull, an empty one passes it, and the pulls after them pass. pulled are what each
	// docker pull with a configuration of its own, DOCKER_CONFIG in its selection, found
	// in it, [pulledConfig].
	pullOuts []string
	pulled   []pulledConfig
	// version is what docker version prints; empty prints 28.0.0. noIPv6 has the
	// engine give a network created with --ipv6 no IPv6 subnet; ipv6 notes that the
	// inside network was created with --ipv6.
	version string
	noIPv6  bool
	ipv6    bool
	// user is the image's user as a JSON value, the User of the Config image inspect
	// prints, or none or empty for a Config without one and null for no Config; files are the files
	// docker cp reads out of a container, by the path inside.
	user  string
	files map[string]string
	// imageHome, when set, is HOME in the Env of the image's Config.
	imageHome string
	// held are the repository digests the engine lists for the image a run names by its
	// reference; nil is an engine that has no such image. down has the engine answer
	// no image inspect of the repository digests at all.
	held []string
	down bool
	// stderr, when set, has the inspect of the repository digests exit 1 with it on
	// standard error, as an *exec.ExitError carries it.
	stderr string
	// pulledUser, when set, is the image's user once a docker pull has run, in place of
	// user: an image the engine held without its Config until the pull.
	pulledUser string
	// endless is the file of a container whose docker cp writes without end, a header
	// for an enormous file and then zeros; streamed counts what was read of it, and
	// stopped says the reader closed it before its end.
	endless  string
	streamed int64
	stopped  bool
	// onPull, when set, is called at each docker pull, before the pull's answer, and
	// onCopy at each docker cp.
	onPull func()
	onCopy func()
	// execCode is the exit status of each docker exec, and execOut and execErr what it
	// writes on its standard output and standard error; setupStopped makes the inspect of
	// the setup container's state return false.
	execCode     int
	execOut      string
	execErr      string
	setupStopped bool
	// dirs are the paths the image has, for a docker cp that checks one, each a directory
	// owned by root of mode 0755, and heads the paths with another first tar header;
	// copied is the tar of the last command that read one on its standard input, a
	// docker cp into a container or a docker exec of nest's --copy, and copies are the
	// tars of all of them, in order.
	dirs   map[string]bool
	heads  map[string]tar.Header
	copied []byte
	copies [][]byte
	// inputUnread makes a command that reads its standard input and fails read none of it.
	inputUnread bool
	// rms, when set, are what each docker rm prints, in place of fail and failOut, in
	// order, the last one again once the others are used: an empty output succeeds, any
	// other fails with exit status 1.
	rms []string
	// agentAddrs is what the inspect of the agent's container's addresses prints, and of
	// the app container's.
	agentAddrs string
	// appPulled is what the docker exec that waits for the app container's pulls prints.
	// appStates are what the inspects of the app container's state print in turn, the
	// last one again once the others are used, running when empty; that exec fails as
	// the engine fails it until an inspect printed running.
	appPulled  string
	appStates  []string
	appRunning bool
	// appLater is what the docker exec of nest's --pull alone prints.
	appLater string
	// stepState is what the inspect of the step container's state prints, "exited 0
	// false" when empty.
	stepState string
	// stepSize is what docker inspect --size of the step container prints.
	stepSize string
	// cpus are the machine's [cpuFiles] that the relay prints.
	cpus map[string]string
	// info is what docker info prints for the step's engine check: the security options
	// as JSON, then the default runtime; seccomp with the built-in profile and runc when
	// empty.
	info string
}

// statPath is the path inside of a docker cp that checks one, of the form docker cp
// <container>:<path> -, and whether line is one.
func statPath(line string) (string, bool) {
	f := strings.Fields(line)
	if len(f) != 4 || f[1] != "cp" || f[3] != "-" {
		return "", false
	}
	_, inside, ok := strings.Cut(f[2], ":")
	return inside, ok
}

// etcRead reports whether p is a path [dockerEnclosure.imageEtc] reads out of the image.
func etcRead(p string) bool {
	return p == "/etc" || p == passwdFile || p == groupFile
}

// dirTar is a tar stream of one directory, as docker cp writes one.
func dirTar(name string) []byte {
	return headTar(tar.Header{Name: path.Base(name) + "/", Typeflag: tar.TypeDir, Mode: 0o755})
}

// headTar is a tar stream of the one entry h, with no content.
func headTar(h tar.Header) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	w.WriteHeader(&h)
	w.Close()
	return b.Bytes()
}

func (r *recorder) input(_ context.Context, argv, env []string, stdin io.Reader) ([]byte, error) {
	line := words(argv)
	r.lines, r.envs = append(r.lines, line), append(r.envs, env)
	if r.inputUnread && r.fails(line) {
		return []byte("Error response from daemon: told to fail"), errors.New("exit status 1")
	}
	b, err := io.ReadAll(stdin)
	if err != nil {
		return nil, err
	}
	r.copied = b
	r.copies = append(r.copies, b)
	if r.fails(line) {
		return []byte("Error response from daemon: told to fail"), errors.New("exit status 1")
	}
	return nil, nil
}

func (r *recorder) stream(_ context.Context, argv, env []string, stdout, stderr io.Writer) (int, error) {
	argv = append([]string{}, argv...)
	for i, a := range argv {
		if a == "--env-file" {
			argv[i+1] = "SETUPENVFILE"
		}
	}
	line := words(argv)
	r.lines, r.envs = append(r.lines, line), append(r.envs, env)
	if r.fails(line) {
		return -1, errors.New("exec: told to fail")
	}
	io.WriteString(stdout, r.execOut)
	io.WriteString(stderr, r.execErr)
	return r.execCode, nil
}

func (r *recorder) run(_ context.Context, argv, env []string) ([]byte, error) {
	r.envs = append(r.envs, env)
	argv = append([]string{}, argv...)
	for i, a := range argv {
		// The relay's environment file is in a directory of the test's; its content is
		// what matters, and it is kept for the test to read.
		if a == "--env-file" {
			if b, err := os.ReadFile(argv[i+1]); err == nil {
				r.relayEnv = string(b)
			}
			argv[i+1] = "RELAYENVFILE"
		}
	}
	line := words(argv)
	r.lines = append(r.lines, line)
	pull := strings.HasPrefix(line, "docker pull ")
	if pull {
		r.notePull(env)
	}
	if r.onPull != nil && pull {
		r.onPull()
	}
	switch {
	case pull && len(r.pullOuts) > 0:
		out := r.pullOuts[0]
		r.pullOuts = r.pullOuts[1:]
		if out != "" {
			return []byte(out), errors.New("exit status 1")
		}
		return nil, nil
	case strings.HasPrefix(line, "docker rm ") && len(r.rms) > 0:
		out := r.rms[0]
		if len(r.rms) > 1 {
			r.rms = r.rms[1:]
		}
		if out != "" {
			return []byte(out), errors.New("exit status 1")
		}
		return nil, nil
	case r.fails(line) && r.failOut != "":
		return []byte(r.failOut), errors.New("exit status 1")
	case r.fails(line):
		return []byte("Error response from daemon: told to fail"), errors.New("exit status 1")
	case strings.HasPrefix(line, "docker cp "):
		if inside, ok := statPath(line); ok {
			if h, ok := r.heads[inside]; ok {
				return headTar(h), nil
			}
			if r.dirs[inside] {
				return dirTar(inside), nil
			}
			return []byte("Error response from daemon: Could not find the file " + inside + " in container " + strings.Split(strings.Fields(line)[2], ":")[0]), errors.New("exit status 1")
		}
	case strings.Contains(line, " --size --format "):
		return []byte(r.stepSize), nil
	case strings.Contains(line, " info --format "):
		if r.info == "" {
			return []byte(`["name=seccomp,profile=builtin","name=cgroupns"]` + "\nrunc\n"), nil
		}
		return []byte(r.info), nil
	case strings.Contains(line, " version --format "):
		if r.version == "" {
			return []byte("28.0.0\n"), nil
		}
		return []byte(r.version), nil
	case strings.Contains(line, "network create --internal --ipv6 "):
		r.ipv6 = true
	case strings.Contains(line, "{{.Subnet}}") && r.ipv6 && !r.noIPv6:
		return []byte("10.89.0.0/24 fd8a:1b2c:3d4e:5f60::/64 \n"), nil
	case strings.Contains(line, "{{.Subnet}}"):
		return []byte("10.89.0.0/24 \n"), nil
	case strings.Contains(line, "network inspect"):
		return []byte(r.gateway + " \n"), nil
	case strings.Contains(line, " inspect --format '{{.State.Running}}' ") && strings.HasSuffix(line, "-setup"):
		if r.setupStopped {
			return []byte("false\n"), nil
		}
		return []byte("true\n"), nil
	case strings.Contains(line, " ps --all --quiet "):
		return []byte(r.containers), nil
	case strings.Contains(line, "{{.State.Status}}") && strings.HasSuffix(line, "-app"):
		state := "running"
		if len(r.appStates) > 0 {
			state = r.appStates[0]
			if len(r.appStates) > 1 {
				r.appStates = r.appStates[1:]
			}
		}
		r.appRunning = r.appRunning || state == "running"
		return []byte(state + "\n"), nil
	case strings.Contains(line, " inspect --format {{.State"):
		return []byte("true\n"), nil
	case strings.Contains(line, "{{.State.Status}}") && r.stepState != "":
		return []byte(r.stepState + "\n"), nil
	case strings.Contains(line, "{{.State.Status}}"):
		return []byte("exited 0 false\n"), nil
	case strings.Contains(line, ".NetworkSettings.Networks"):
		return []byte(r.agentAddrs), nil
	case strings.Contains(line, " --wait "+appPulled) && !r.appRunning:
		return []byte("Error response from daemon: container " + strings.Fields(line)[4] + " is not running"), errors.New("exit status 1")
	case strings.Contains(line, " --wait "+appPulled):
		return []byte(r.appPulled + "\n"), nil
	case strings.Contains(line, " nest --pull "):
		return []byte(r.appLater + "\n"), nil
	case strings.Contains(line, " logs ") && strings.HasSuffix(line, "-setup"):
		return []byte("hold: told to stop\n"), nil
	case strings.Contains(line, " logs "):
		return []byte(RelayReady + "\n"), nil
	}
	return nil, nil
}
func (r *recorder) output(_ context.Context, argv, env []string) ([]byte, error) {
	line := words(argv)
	r.lines, r.envs = append(r.lines, line), append(r.envs, env)
	if r.pulledUser != "" && slices.ContainsFunc(r.lines, func(l string) bool { return strings.HasPrefix(l, "docker pull ") }) {
		r.user = r.pulledUser
	}
	switch {
	case strings.HasSuffix(line, " "+cpuFilesArg):
		return json.Marshal(r.cpus)
	case strings.Contains(line, " image inspect --format '{{json .RepoDigests}}' ") && r.stderr != "":
		return nil, &exec.ExitError{Stderr: []byte(r.stderr + "\n")}
	case strings.Contains(line, " image inspect --format '{{json .RepoDigests}}' ") && r.down:
		return nil, errors.New("exit status 1: Cannot connect to the Docker daemon. Is the docker daemon running?")
	case strings.Contains(line, " image inspect --format '{{json .RepoDigests}}' ") && r.heldNow() == nil:
		return nil, errors.New("exit status 1: Error response from daemon: No such image: " + argv[len(argv)-1])
	case strings.Contains(line, " image inspect --format '{{json .RepoDigests}}' "):
		b, _ := json.Marshal(r.heldNow())
		return append(b, '\n'), nil
	case strings.Contains(line, " image inspect ") && (r.user == "none" || r.user == ""):
		return []byte(`{"Env":["PATH=/bin"],"Cmd":["sh"]}` + "\n"), nil
	case strings.Contains(line, " image inspect ") && r.user == "null":
		return []byte("null\n"), nil
	case strings.Contains(line, " image inspect ") && r.user != "" && r.imageHome != "":
		return []byte(`{"Env":["PATH=/bin","HOME=` + r.imageHome + `"],"User":` + r.user + "}\n"), nil
	case strings.Contains(line, " image inspect ") && r.user != "":
		return []byte(`{"Env":["PATH=/bin"],"User":` + r.user + "}\n"), nil
	case strings.HasPrefix(line, "docker cp ") && !strings.Contains(line, " --follow-link "):
		if inside, ok := statPath(line); ok && !r.fails(line) {
			if h, ok := r.heads[inside]; ok {
				return headTar(h), nil
			}
			if r.dirs[inside] {
				return dirTar(inside), nil
			}
		}
	case strings.Contains(line, " cp --follow-link "):
		if r.onCopy != nil {
			r.onCopy()
		}
		_, inside, _ := strings.Cut(argv[len(argv)-2], ":")
		if f, ok := r.files[inside]; ok {
			return tarred(f), nil
		}
	}
	return nil, errors.New("no such file")
}

// heldNow are the repository digests the engine lists for the image: held, and each
// image a docker pull fetched; nil when there are none and held is nil.
func (r *recorder) heldNow() []string {
	out := r.held
	for _, l := range r.lines {
		if ref, ok := strings.CutPrefix(l, "docker pull "); ok && !r.fails(l) {
			out = append(slices.Clone(out), ref)
		}
	}
	return out
}

func (r *recorder) stdout(ctx context.Context, argv, env []string) (io.ReadCloser, error) {
	if _, inside, _ := strings.Cut(argv[len(argv)-2], ":"); r.endless != "" && inside == r.endless {
		r.lines, r.envs = append(r.lines, words(argv)), append(r.envs, env)
		var head bytes.Buffer
		w := tar.NewWriter(&head)
		w.WriteHeader(&tar.Header{Name: "file", Typeflag: tar.TypeReg, Mode: 0o644, Size: 1 << 40})
		w.Flush()
		return &endless{r: r, rest: io.MultiReader(&head, zeros{})}, nil
	}
	out, err := r.output(ctx, argv, env)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(bytes.NewReader(out)), nil
}

// endless is a docker cp that never ends, counted into its recorder.
type endless struct {
	r    *recorder
	rest io.Reader
}

func (e *endless) Read(b []byte) (int, error) {
	n, err := e.rest.Read(b)
	e.r.streamed += int64(n)
	return n, err
}

func (e *endless) Close() error { e.r.stopped = true; return nil }

// zeros is an endless stream of zero bytes.
type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// tarred is a tar stream of one file, as docker cp writes one.
func tarred(content string) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	w.WriteHeader(&tar.Header{Name: "file", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(content))})
	w.Write([]byte(content))
	w.Close()
	return b.Bytes()
}

// fails reports whether the recorder fails the command: fail holds substrings of the
// commands that fail, separated by "|".
func (r *recorder) fails(line string) bool {
	if r.fail == "" {
		return false
	}
	return slices.ContainsFunc(strings.Split(r.fail, "|"), func(f string) bool {
		return strings.Contains(line, f)
	})
}

func (r *recorder) engine(_ context.Context, argv, env []string) ([]byte, error) {
	line := words(argv)
	r.lines, r.env = append(r.lines, line), env
	switch {
	case r.fails(line):
		return nil, errors.New("exit status 1: Cannot connect to the Docker daemon")
	case strings.Contains(line, " info "):
		return []byte(r.engineID + "\n"), nil
	case strings.Contains(line, " context show"):
		return []byte(r.context + "\n"), nil
	}
	return []byte(r.containers), nil
}
func (r *recorder) local(string) bool { return r.local_ }

// tempDir is a directory of the test's named as the adapter names one: a test's name
// may hold a comma, which a mount's path cannot.
func (r *recorder) tempDir() (string, error) {
	dir, err := os.MkdirTemp("", tempPrefix)
	if err == nil {
		r.t.Cleanup(func() { os.RemoveAll(dir) })
	}
	return dir, err
}
func (r *recorder) ids() (int, int)          { return r.uid, 1000 }
func (r *recorder) userns() (string, string) { return r.usernsID, r.uidMap }
func (r *recorder) goos() string             { return r.os }
func (r *recorder) checkHelper(string) error { return nil }
func (r *recorder) socket(p string) bool     { return strings.HasSuffix(p, ".sock") }

const runID = "0191f2a4-3c5e-7b8d-9e0f-1a2b3c4d5e6f"

func launch() Launch {
	return Launch{
		Command: "claude", Args: []string{"--settings", "/work/.qory/runs/" + runID + "/settings.json", "-p", "say hi"},
		Env: []string{"ANTHROPIC_API_KEY=not-a-real-key", "QORY_RUN_ID=" + runID}, Dir: "/work",
		Proxy: "127.0.0.1:50123", ProxyToken: "not-a-real-token", Socket: "/tmp/qory-run-1/sock", Mounts: []Mount{{Path: "/work"}, {Path: "/home/dev/.qory/homes/work", ReadOnly: true}, {Path: "/work/.qory/runs/" + runID, ReadOnly: true}},
	}
}

// words writes a command the way a shell would read it back.
func words(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if out[i] = a; strings.ContainsAny(a, " {") {
			out[i] = "'" + a + "'"
		}
	}
	return strings.Join(out, " ")
}

// golden compares got with the file, or rewrites the file under -update.
func golden(t *testing.T, name, got string) {
	t.Helper()
	file := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs; run go test ./wall -update and read the diff\ngot:\n%s\nwant:\n%s", file, got, want)
	}
}

// TestDockerCommandLines pins every command the adapter runs, in order, from Prepare to
// Close, the command it hands back and the environment file, on the two kinds of
// machine: a Linux host that holds the network's gateway address, where the proxy binds
// it, and an engine in a virtual machine, where the proxy stays on loopback and the
// relay reaches it by name.
func TestDockerCommandLines(t *testing.T) {
	t.Setenv("QORY_RUN_KEY", "qrk_not-a-real-one.sig")
	for _, c := range []struct {
		name        string
		local       bool
		interactive bool
		proxyAddr   string
	}{
		{"linux-host", true, false, "172.30.0.1:0"},
		{"engine-in-vm", false, true, "127.0.0.1:0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", local_: c.local, uid: 1000}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, sys: rec}
			e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
			if err != nil {
				t.Fatal(err)
			}
			if e.ProxyAddr() != c.proxyAddr {
				t.Errorf("the proxy is told to listen on %s, want %s", e.ProxyAddr(), c.proxyAddr)
			}
			l := launch()
			l.Interactive = c.interactive
			if c.local {
				l.Proxy = "172.30.0.1:50123"
			}
			wrapped, err := e.Wrap(context.Background(), l)
			if err != nil {
				t.Fatal(err)
			}
			// The docker command gets Forager's environment without the access key's
			// variables and the run key's; no engine is recorded here, so no selection
			// replaces any.
			if !slices.Equal(wrapped.Env, accesskey.WithoutVariables(os.Environ())) {
				t.Errorf("the docker command gets an environment of %d variables of its own",
					len(wrapped.Env))
			}
			if slices.ContainsFunc(wrapped.Env, func(kv string) bool { return strings.HasPrefix(kv, "QORY_RUN_KEY=") }) {
				t.Error("the docker command gets QORY_RUN_KEY")
			}
			envFile := ""
			for i, a := range wrapped.Args {
				if a == "--env-file" {
					envFile = wrapped.Args[i+1]
					wrapped.Args[i+1] = "ENVFILE"
				}
			}
			env, err := os.ReadFile(envFile)
			if err != nil {
				t.Fatal(err)
			}
			if info, _ := os.Stat(envFile); info.Mode().Perm() != 0o600 {
				t.Errorf("the environment file's mode is %v", info.Mode().Perm())
			}
			if err := e.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(envFile); err == nil {
				t.Error("Close left the environment file")
			}
			// The private directory's name is random: the binds of the files in it show
			// PRIVATEDIR.
			run := strings.ReplaceAll(words(append([]string{wrapped.Command}, wrapped.Args...)), filepath.Dir(envFile), "PRIVATEDIR")
			got := strings.Join(rec.lines, "\n") + "\n\nwrapped:\n" + run + "\n\nenvironment:\n" + string(env)
			if rec.relayEnv != RelayInsideEnv+"=10.89.0.0/24\n"+RelayTokenEnv+"=not-a-real-token\n" || strings.Contains(got, "not-a-real-token") {
				t.Errorf("the proxy's token belongs in the relay's environment file and nowhere else; the file holds %q", rec.relayEnv)
			}
			if strings.Contains(strings.Join(rec.lines, "\n")+strings.Join(wrapped.Args, " "), "not-a-real-key") {
				t.Error("a value of the environment is on a command line")
			}
			golden(t, c.name, got)
		})
	}
}

// TestDockerRefuses pins what stops a wall before anything is created.
func TestDockerRefuses(t *testing.T) {
	ok := func() *Docker {
		return &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: &recorder{t: t, uid: 1000}}
	}
	req := Request{RunID: runID, Image: "i"}
	for name, c := range map[string]struct {
		d   *Docker
		req Request
	}{
		"no image":             {ok(), Request{RunID: runID}},
		"no helper":            {&Docker{RelayArgs: []string{"relay"}, sys: &recorder{t: t, uid: 1000}}, req},
		"root":                 {&Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: &recorder{t: t, uid: 0}}, req},
		"root by name":         {&Docker{Helper: "/h", RelayArgs: []string{"relay"}, User: "root", sys: &recorder{t: t, uid: 1000}}, req},
		"not an ELF":           {&Docker{Helper: "docker_test.go", RelayArgs: []string{"relay"}}, req},
		"missing file":         {&Docker{Helper: "testdata/none", RelayArgs: []string{"relay"}}, req},
		"no relay args":        {&Docker{Helper: "/h", sys: &recorder{t: t, uid: 1000}}, req},
		"root as 00":           {&Docker{Helper: "/h", RelayArgs: []string{"relay"}, User: "00:0", sys: &recorder{t: t, uid: 1000}}, req},
		"a flag as the user":   {&Docker{Helper: "/h", RelayArgs: []string{"relay"}, User: "--privileged", sys: &recorder{t: t, uid: 1000}}, req},
		"a flag as the image":  {ok(), Request{RunID: runID, Image: "--privileged"}},
		"a flag as the run id": {ok(), Request{RunID: "-x", Image: "i"}},
	} {
		if _, err := c.d.Prepare(context.Background(), c.req); err == nil {
			t.Errorf("%s: a wall was prepared", name)
		} else if rec, ok := c.d.sys.(*recorder); ok && len(rec.lines) > 0 {
			t.Errorf("%s: commands ran before the refusal: %v", name, rec.lines)
		}
	}
}

// TestDockerRemovesWhatItMadeWhenAStepFails pins that a failure half way leaves
// nothing: Prepare cleans up after itself, and Close after a failed Wrap.
func TestDockerRemovesWhatItMadeWhenAStepFails(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, fail: "network inspect"}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	if _, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "i"}); err == nil {
		t.Fatal("Prepare succeeded")
	}
	if got := strings.Join(rec.lines, "\n"); !strings.Contains(got, "network rm qory-"+runID+"-out") || !strings.Contains(got, "network rm qory-"+runID+"-in") {
		t.Errorf("the networks were left:\n%s", got)
	}

	rec = &recorder{t: t, gateway: "172.30.0.1", uid: 1000, fail: "start"}
	d = &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "i"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Wrap(context.Background(), launch()); err == nil {
		t.Fatal("Wrap succeeded")
	}
	e.Close(context.Background())
	if got := strings.Join(rec.lines, "\n"); !strings.Contains(got, "rm --force --volumes qory-"+runID+"-relay") {
		t.Errorf("the relay was left:\n%s", got)
	}
}

// TestDockerRefusesAPathItCannotMount pins that a comma in a path is an error, not a
// mount of something else.
func TestDockerRefusesAPathItCannotMount(t *testing.T) {
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: &recorder{t: t, gateway: "172.30.0.1", uid: 1000}}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "i"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	l := launch()
	l.Dir = "/work,dst=/etc"
	l.Mounts = append(l.Mounts, Mount{Path: l.Dir})
	if _, err := e.Wrap(context.Background(), l); err == nil {
		t.Error("a workspace with a comma was mounted")
	}
	for _, env := range []string{"A=one\nB=two", "AWS_SECRET_ACCESS_KEY", "#A=1", " A=1", "=1"} {
		l = launch()
		l.Env = []string{env}
		if _, err := e.Wrap(context.Background(), l); err == nil {
			t.Errorf("%q was written to the environment file", env)
		}
	}
}

// TestDockerLimitsTheAgentAndRefusesASocket pins that the run's limits reach the
// agent's command line and not the relay's, that a limit in no known shape is refused,
// and that a socket is never mounted.
func TestDockerLimitsTheAgentAndRefusesASocket(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "i"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	l := launch()
	l.Limits = Limits{CPUs: "1.5", Memory: "8g", PIDs: 4096, ShmSize: "2g"}
	got, err := e.Wrap(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	if line := words(got.Args); !strings.Contains(line, "--cpus 1.5 --memory 8g --shm-size 2g --pids-limit 4096") {
		t.Errorf("the agent's command carries no limits: %s", line)
	}
	for _, line := range rec.lines {
		if strings.Contains(line, "--cpus") {
			t.Errorf("a limit on a command of the wall's own: %s", line)
		}
	}
	for name, lim := range map[string]Limits{
		"a flag as cpus":   {CPUs: "--privileged"},
		"a unit of t":      {Memory: "1t"},
		"a flag as shm":    {ShmSize: "-1"},
		"a negative count": {PIDs: -1},
	} {
		l = launch()
		l.Limits = lim
		if _, err := e.Wrap(context.Background(), l); err == nil {
			t.Errorf("%s: the limit was accepted", name)
		}
	}
	l = launch()
	l.Mounts = append(l.Mounts, Mount{Path: "/var/run/docker.sock"})
	if _, err := e.Wrap(context.Background(), l); err == nil {
		t.Error("the engine's socket was mounted")
	}
}

// TestTheRelayRunsNoHealthCheck pins that the relay's container is created without the
// image's health check, which would run beside the relay's environment, and that the
// agent's container runs none either, for any image and for one with a Docker of the
// agent's own, where it would run as the enclosure's root.
func TestTheRelayRunsNoHealthCheck(t *testing.T) {
	for _, docker := range []bool{false, true} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, NestArgs: []string{"nest"}, sys: rec}
		req := Request{RunID: runID, Image: "i"}
		if docker {
			req.Runtime, req.Docker = "sysbox-runc", true
		}
		e, err := d.Prepare(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.Wrap(context.Background(), launch())
		if err != nil {
			t.Fatal(err)
		}
		e.Close(context.Background())
		created := false
		for _, line := range rec.lines {
			if strings.HasPrefix(line, "docker create --name qory-"+runID+"-relay ") {
				created = true
				if !strings.Contains(line, " --read-only --no-healthcheck ") {
					t.Errorf("the relay is created with the image's health check: %s", line)
				}
			}
		}
		if !created {
			t.Fatalf("no relay was created:\n%s", strings.Join(rec.lines, "\n"))
		}
		entry := slices.Index(got.Args, "--entrypoint")
		if !slices.Contains(got.Args[:max(entry, 0)], "--no-healthcheck") {
			t.Errorf("with nested Docker %v, the agent runs the image's health check: %s", docker, words(got.Args))
		}
	}
}

// TestDockerReapsWhatARunLeft pins that a reap asks by the run's label and removes the
// containers before the networks.
func TestDockerReapsWhatARunLeft(t *testing.T) {
	rec := &recorder{t: t, uid: 1000}
	d := &Docker{sys: rec}
	if _, err := d.Reap(context.Background(), "-x"); err == nil {
		t.Error("a flag was taken as a run id")
	}
	if _, err := d.Reap(context.Background(), runID); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rec.lines, "\n")
	ps, ls := strings.Index(got, "ps --all --quiet --filter label=dev.qory.run="+runID), strings.Index(got, "network ls --quiet --filter label=dev.qory.run="+runID)
	if ps < 0 || ls < ps {
		t.Errorf("the reap asked:\n%s", got)
	}
}

// TestDockerNestedCommandLine pins the agent's command for an image with Docker, for
// a launch with Nest and one without, under the named runtime either way. Either way it
// starts as the enclosure's root with the helper as its entry point. With Nest the
// helper starts the daemon and the filter for the working folder and then the launch as
// the run's user. Without Nest it starts no daemon: with --no-daemon it drops every
// capability, the bounding set included, and starts the launch as the run's user, in a
// container with no daemon store and HOME as the run's user gets it. The relay is the
// same as for any image.
func TestDockerNestedCommandLine(t *testing.T) {
	for _, c := range []struct {
		golden string
		nest   bool
		want   []string
		absent []string
	}{
		{"nested", true, []string{
			"--runtime sysbox-runc --user 0:0 --security-opt no-new-privileges --init --mount type=volume,dst=/var/lib/docker",
			"--entrypoint /qory/qory example.com/agent:1-docker run nest --dir /work --user 1000:1000 -- claude --settings",
		}, []string{"--cap-drop", "--privileged", "--no-daemon", "--env HOME"}},
		{"nested-off", false, []string{
			"--runtime sysbox-runc --user 0:0 --cap-drop ALL --security-opt no-new-privileges --init --env HOME=/ --no-healthcheck",
			"--entrypoint /qory/qory example.com/agent:1-docker run nest --no-daemon --user 1000:1000 -- claude --settings",
		}, []string{"--user 1000:1000 --cap-drop", "/var/lib/docker", "--privileged", "--dir"}},
	} {
		t.Run(c.golden, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, sys: rec}
			e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1-docker", Runtime: "sysbox-runc", Docker: true})
			if err != nil {
				t.Fatal(err)
			}
			l := launch()
			l.Proxy, l.Nest = "172.30.0.1:50123", c.nest
			wrapped, err := e.Wrap(context.Background(), l)
			if err != nil {
				t.Fatal(err)
			}
			temp := ""
			for i, a := range wrapped.Args {
				if a == "--env-file" {
					temp = filepath.Dir(wrapped.Args[i+1])
					wrapped.Args[i+1] = "ENVFILE"
				}
			}
			if err := e.Close(context.Background()); err != nil {
				t.Fatal(err)
			}
			run := strings.ReplaceAll(words(append([]string{wrapped.Command}, wrapped.Args...)), temp, "PRIVATEDIR")
			for _, want := range c.want {
				if !strings.Contains(run, want) {
					t.Errorf("the agent's command lacks %q:\n%s", want, run)
				}
			}
			for _, absent := range c.absent {
				if strings.Contains(run, absent) {
					t.Errorf("the agent's command has %q:\n%s", absent, run)
				}
			}
			for _, line := range rec.lines {
				if strings.Contains(line, "create --name") && (!strings.Contains(line, "--user 1000:1000 --cap-drop ALL --security-opt no-new-privileges --init") || strings.Contains(line, "--runtime")) {
					t.Errorf("the relay is not hardened as for any image, or runs under the image's runtime:\n%s", line)
				}
			}
			golden(t, c.golden, strings.Join(rec.lines, "\n")+"\n\nwrapped:\n"+run+"\n")
		})
	}
}

// TestDockerRefusesNestWithoutDocker pins that a launch with Nest in a run whose image
// has no Docker is not wrapped.
func TestDockerRefusesNestWithoutDocker(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	l := launch()
	l.Nest = true
	if _, err := e.Wrap(context.Background(), l); err == nil || !strings.Contains(err.Error(), "needs a run whose image has Docker") {
		t.Errorf("Wrap with Nest and no Docker: %v; want the refusal", err)
	}
}

// TestDockerWritesTheSessionsEnvironmentFile pins the session's environment file: bound
// read-only at /qory/session-env.json, mode 0600, one JSON object of strings with the
// image's ENV, then the launch's environment and the proxy variables, the last entry of
// a name winning, without the launch's Unset names, even one the image sets. When
// neither sets them, HOME is the image's /etc/passwd's, TERM is xterm on a terminal,
// and with Nest DOCKER_CONFIG is the wall's docker configuration. A launch without Nest
// in a run whose image has Docker gets neither.
func TestDockerWritesTheSessionsEnvironmentFile(t *testing.T) {
	for _, c := range []struct {
		name       string
		image      bool
		nested     bool
		terminal   bool
		env, unset []string
		want       map[string]string
		gone       []string
	}{
		{name: "last wins, unset left out", env: []string{"A=1", "A=2", "DROP=x"}, unset: []string{"DROP"}, want: map[string]string{"PATH": "/bin", "A": "2", "HOME": "/home/dev"}, gone: []string{"DROP", "TERM", "DOCKER_CONFIG"}},
		{name: "the launch wins over the image", env: []string{"PATH=/launch/bin", "HOME=/launch"}, unset: []string{"A"}, want: map[string]string{"PATH": "/launch/bin", "HOME": "/launch"}, gone: []string{"A"}},
		{name: "an image's value unset", unset: []string{"PATH"}, want: map[string]string{"HOME": "/home/dev"}, gone: []string{"PATH"}},
		{name: "a terminal", terminal: true, want: map[string]string{"TERM": "xterm"}},
		{name: "a terminal with TERM", terminal: true, env: []string{"TERM=dumb"}, want: map[string]string{"TERM": "dumb"}},
		{name: "nested Docker", nested: true, want: map[string]string{"DOCKER_CONFIG": nestConfig, "HOME": "/"}},
		{name: "nested Docker with an empty DOCKER_CONFIG", nested: true, env: []string{"DOCKER_CONFIG="}, want: map[string]string{"DOCKER_CONFIG": nestConfig}},
		{name: "nested Docker with a DOCKER_CONFIG", nested: true, env: []string{"DOCKER_CONFIG=/etc/agent-docker"}, want: map[string]string{"DOCKER_CONFIG": "/etc/agent-docker"}},
		{name: "an image with Docker, no Nest", image: true, want: map[string]string{"HOME": "/home/dev"}, gone: []string{"DOCKER_CONFIG"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000"`,
				heads: map[string]tar.Header{passwdFile: {Typeflag: tar.TypeReg}, groupFile: {Typeflag: tar.TypeReg}},
				files: map[string]string{passwdFile: "dev:x:1000:1000::/home/dev:/bin/sh\n", groupFile: "dev:x:1000:\n"}}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, NestArgs: []string{"run", "nest"}, sys: rec}
			req := Request{RunID: runID, Image: "example.com/agent:1"}
			if c.image || c.nested {
				req.Runtime, req.Docker = "sysbox-runc", true
			}
			e, err := d.Prepare(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close(context.Background())
			l := launch()
			l.Env, l.Unset, l.Interactive, l.Nest = c.env, c.unset, c.terminal, c.nested
			wrapped, err := e.Wrap(context.Background(), l)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(e.(*dockerEnclosure).temp, "session-env.json")
			if want := "type=bind,src=" + file + ",dst=/qory/session-env.json,readonly"; !slices.Contains(wrapped.Args, want) {
				t.Errorf("the agent's command lacks --mount %s: %q", want, wrapped.Args)
			}
			fi, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("mode %v; want 0600", fi.Mode().Perm())
			}
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]string
			if err := json.Unmarshal(b, &got); err != nil {
				t.Fatalf("the file is not one object of strings: %v: %s", err, b)
			}
			for name, value := range c.want {
				if v, ok := got[name]; !ok || v != value {
					t.Errorf("%s is %q; want %q", name, v, value)
				}
			}
			for _, name := range c.gone {
				if _, ok := got[name]; ok {
					t.Errorf("the file has %s", name)
				}
			}
			if got["HTTPS_PROXY"] != "http://qory-proxy:3128" {
				t.Errorf("HTTPS_PROXY is %q; want the relay", got["HTTPS_PROXY"])
			}
		})
	}
}

// TestDockerGivesANestAnIsolatedIPv6Subnet pins the inside network of an enclosure with
// nested Docker: created with an IPv6 subnet in the isolated gateway mode,
// with the bridge's IPv4 address inhibited as for any image; the relay listening in both
// of its subnets and taking no router advertisement; and the agent's container started
// without the sysctl that turns IPv6 off for any image.
func TestDockerGivesANestAnIsolatedIPv6Subnet(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, NestArgs: []string{"nest"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "i", Runtime: "sysbox-runc", Docker: true})
	if err != nil {
		t.Fatal(err)
	}
	l := launch()
	l.Proxy = "172.30.0.1:50123"
	wrapped, err := e.Wrap(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	e.Close(context.Background())
	want := "docker network create --internal --ipv6 --opt com.docker.network.bridge.gateway_mode_ipv6=isolated --opt com.docker.network.bridge.inhibit_ipv4=true --label dev.qory.run=" + runID + " qory-" + runID + "-in"
	if !slices.Contains(rec.lines, want) {
		t.Errorf("the inside network is not created as\n%s\n%s", want, strings.Join(rec.lines, "\n"))
	}
	if rec.relayEnv != RelayInsideEnv+"=10.89.0.0/24,fd8a:1b2c:3d4e:5f60::/64\n"+RelayTokenEnv+"=not-a-real-token\n" {
		t.Errorf("the relay's environment file holds %q", rec.relayEnv)
	}
	for _, line := range rec.lines {
		if strings.HasPrefix(line, "docker create --name qory-"+runID+"-relay ") && !strings.Contains(line, " --sysctl net.ipv6.conf.all.accept_ra=0 --sysctl net.ipv6.conf.default.accept_ra=0 ") {
			t.Errorf("the relay takes router advertisements: %s", line)
		}
	}
	if run := words(wrapped.Args); strings.Contains(run, "disable_ipv6") {
		t.Errorf("the agent's container turns IPv6 off: %s", run)
	}
}

// TestDockerRefusesAnEngineANestCannotHave pins that nested Docker is refused before
// anything is made without the docker command and Docker Engine 28 or later, with the
// refusal's words; an engine at the floor or later is taken.
func TestDockerRefusesAnEngineANestCannotHave(t *testing.T) {
	for name, c := range map[string]struct {
		command, version, fail, want string
	}{
		"podman":          {command: "podman", want: "wall docker: nested Docker needs the docker command and Docker Engine 28 or later, not podman"},
		"nerdctl by path": {command: "/usr/local/bin/nerdctl", want: "wall docker: nested Docker needs the docker command and Docker Engine 28 or later, not nerdctl"},
		"27.5.1":          {version: "27.5.1\n", want: "wall docker: nested Docker needs Docker Engine 28 or later; the engine is 27.5.1"},
		"26.1.4":          {version: "26.1.4\n", want: "wall docker: nested Docker needs Docker Engine 28 or later; the engine is 26.1.4"},
		"empty":           {version: "\n", want: "wall docker: nested Docker needs Docker Engine 28 or later; the engine gave no Docker Engine version"},
		"garbage":         {version: "not a version\n", want: "wall docker: nested Docker needs Docker Engine 28 or later; the engine gave no Docker Engine version"},
		"no engine":       {fail: " version ", want: "wall docker: docker version: exit status 1: Error response from daemon: told to fail"},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, version: c.version, fail: c.fail}
		d := &Docker{Command: c.command, Helper: "/h", RelayArgs: []string{"relay"}, NestArgs: []string{"nest"}, sys: rec}
		_, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "i", Runtime: "sysbox-runc", Docker: true})
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
		for _, line := range rec.lines {
			if !strings.Contains(line, " version --format ") {
				t.Errorf("%s: a command ran before the refusal: %s", name, line)
			}
		}
	}
	for _, version := range []string{"28.0.0", "28.5.2", "29.4.0\n", "30.0.0-rc.1"} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, version: version}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, NestArgs: []string{"nest"}, sys: rec}
		e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "i", Runtime: "sysbox-runc", Docker: true})
		if err != nil {
			t.Errorf("Docker Engine %q is refused: %v", version, err)
			continue
		}
		e.Close(context.Background())
	}
}

// TestDockerRefusesANestWhoseNetworkGotNoIPv6Subnet pins that an inside network the
// engine gave no IPv6 subnet is refused for nested Docker, and that what was made is
// removed.
func TestDockerRefusesANestWhoseNetworkGotNoIPv6Subnet(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, noIPv6: true}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, NestArgs: []string{"nest"}, sys: rec}
	_, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "i", Runtime: "sysbox-runc", Docker: true})
	if want := "wall docker: the inside network got no IPv6 subnet"; err == nil || err.Error() != want {
		t.Errorf("%v, want %s", err, want)
	}
	if got := strings.Join(rec.lines, "\n"); !strings.Contains(got, "network rm qory-"+runID+"-out") || !strings.Contains(got, "network rm qory-"+runID+"-in") {
		t.Errorf("the networks were left:\n%s", got)
	}
}

// TestDockerRefusesANestWithoutItsRuntime pins that a Docker of the agent's own is
// refused before anything is created without a runtime that nests without privileges,
// without the helper's arguments that start it, and with a runtime named as a flag.
func TestDockerRefusesANestWithoutItsRuntime(t *testing.T) {
	for name, c := range map[string]struct {
		nest []string
		req  Request
	}{
		"no runtime":          {[]string{"nest"}, Request{RunID: runID, Image: "i", Docker: true}},
		"no nest args":        {nil, Request{RunID: runID, Image: "i", Runtime: "sysbox-runc", Docker: true}},
		"a flag as a runtime": {[]string{"nest"}, Request{RunID: runID, Image: "i", Runtime: "--privileged"}},
	} {
		rec := &recorder{t: t, uid: 1000}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, NestArgs: c.nest, sys: rec}
		if _, err := d.Prepare(context.Background(), c.req); err == nil {
			t.Errorf("%s: a wall was prepared", name)
		} else if len(rec.lines) > 0 {
			t.Errorf("%s: commands ran before the refusal: %v", name, rec.lines)
		}
	}
}

// TestTheDockerCLIReceivesNoAccessKeyVariable pins that a command the wall runs on the
// machine, the docker CLI and the credential helpers it starts, has Forager's
// environment without the access key's variables and the run key's.
func TestTheDockerCLIReceivesNoAccessKeyVariable(t *testing.T) {
	t.Setenv("QORY_RUN_KEY", "qrk_not-a-real-one.sig")
	t.Setenv("QORY_ACCESS_KEY_SECRET", "qak_not-a-real-one")
	t.Setenv("QORY_ACCESS_KEY_ID", "ak_f1xt0re000000000")
	t.Setenv("QORY_APIARY_PUBLIC_KEY", "[]")
	t.Setenv("DOCKER_SEES", "yes")
	out, err := hostSystem{}.output(context.Background(), []string{"env"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "QORY_ACCESS_KEY_") || strings.Contains(string(out), "QORY_APIARY_") || strings.Contains(string(out), "QORY_RUN_KEY") || !strings.Contains(string(out), "DOCKER_SEES=yes") {
		t.Errorf("the command's environment:\n%s", out)
	}
	// With the engine's selection, the same, Forager's DOCKER_CONTEXT replaced.
	t.Setenv("DOCKER_CONTEXT", "another-context")
	out, err = hostSystem{}.output(context.Background(), []string{"env"},
		[]string{"DOCKER_CONTEXT=pinned"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "QORY_ACCESS_KEY_") ||
		strings.Contains(string(out), "QORY_RUN_KEY") ||
		strings.Contains(string(out), "another-context") ||
		!strings.Contains(string(out), "DOCKER_CONTEXT=pinned") ||
		!strings.Contains(string(out), "DOCKER_SEES=yes") {
		t.Errorf("the command's environment with a selection:\n%s", out)
	}
}

// TestDockerFilesAreItsProgramsAndConfiguration pins the adapter's own files: the
// directory of the docker command as PATH finds it and of the file a link to it leads
// to, the helper's directory, the command's configuration directory, DOCKER_CONFIG
// or else ~/.docker, and the engine's registry authorities, CertsDir or else
// /etc/docker/certs.d.
func TestDockerFilesAreItsProgramsAndConfiguration(t *testing.T) {
	bin, libexec, helpers, conf, home := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(libexec, "docker"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(libexec, "docker"), filepath.Join(bin, "docker")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	t.Setenv("HOME", home)
	t.Setenv("DOCKER_CONFIG", conf)
	d := &Docker{Helper: filepath.Join(helpers, "qory"), RelayArgs: []string{"relay"}}
	files := d.Files()
	resolved, err := filepath.EvalSymlinks(libexec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{bin, resolved, helpers, conf} {
		if !slices.Contains(files, want) {
			t.Errorf("files %q lack %s", files, want)
		}
	}
	t.Setenv("DOCKER_CONFIG", "")
	if files := d.Files(); !slices.Contains(files, filepath.Join(home, ".docker")) || slices.Contains(files, conf) {
		t.Errorf("without DOCKER_CONFIG, files %q", files)
	}
	if files := d.Files(); !slices.Contains(files, "/etc/docker/certs.d") {
		t.Errorf("without CertsDir, files %q lack /etc/docker/certs.d", files)
	}
	certs := t.TempDir()
	d.CertsDir = certs
	if files := d.Files(); !slices.Contains(files, certs) || slices.Contains(files, "/etc/docker/certs.d") {
		t.Errorf("with CertsDir %s, files %q", certs, files)
	}
	var _ Filer = d
}

// TestTempDirsMatchesWhatTheAdapterMakes pins that the pattern of the adapter's private
// directories matches the one it makes.
func TestTempDirsMatchesWhatTheAdapterMakes(t *testing.T) {
	dir, err := hostSystem{}.tempDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if ok, _ := filepath.Match(TempDirs(), dir); !ok {
		t.Errorf("%s does not match %s", dir, TempDirs())
	}
}

// TestDockerBindsTheWorkspaceThroughItsMount pins one bind for a checkout: a workspace
// below a mount is the working directory inside and gets no bind of its own, by whole
// components of the paths; a launch whose workspace no mount holds is refused, since
// the adapter binds nothing the launch does not list.
func TestDockerBindsTheWorkspaceThroughItsMount(t *testing.T) {
	for _, c := range []struct {
		name, dir string
		mounts    []Mount
		binds     []string
	}{
		{"below the mount", "/work/src/app", []Mount{{Path: "/work"}},
			[]string{"type=bind,src=/work,dst=/work"}},
		{"the mount itself", "/work", []Mount{{Path: "/work/"}},
			[]string{"type=bind,src=/work/,dst=/work/"}},
		{"beside the mount", "/workshop", []Mount{{Path: "/work", ReadOnly: true}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
			req := Request{RunID: runID, Image: "example.com/agent:1"}
			e, err := d.Prepare(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			l := launch()
			l.Dir, l.Mounts, l.Socket = c.dir, c.mounts, ""
			wrapped, err := e.Wrap(context.Background(), l)
			if c.binds == nil {
				want := "lies in none of the launch's mounts"
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Fatalf("a workspace no mount holds: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var binds []string
			workdir := ""
			for i, a := range wrapped.Args {
				switch {
				case a == "--workdir":
					workdir = wrapped.Args[i+1]
				case a == "--mount" && strings.HasPrefix(wrapped.Args[i+1], "type=bind,src=/work"):
					binds = append(binds, wrapped.Args[i+1])
				}
			}
			if !slices.Equal(binds, c.binds) || workdir != c.dir || wrapped.Dir != c.dir {
				t.Errorf("binds %q, working directory %q, dir %q", binds, workdir, wrapped.Dir)
			}
		})
	}
}

// TestDockerBindsMountsAtTheirTargets pins mounts with a Target: each is bound at its
// Target, read-only where the launch says so, in the launch's order, so a read-only
// file is bound over the writable directory listed before it; and the workspace stays
// the working directory through the mount at its path.
func TestDockerBindsMountsAtTheirTargets(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	l := launch()
	l.Socket = ""
	l.Mounts = []Mount{
		{Path: "/work"},
		{Path: "/runs/r1/codex-home", Target: "/var/lib/agent-home"},
		{Path: "/runs/r1/files/hooks.json", ReadOnly: true, Target: "/var/lib/agent-home/hooks.json"},
		{Path: "/runs/r1/files/skills", ReadOnly: true, Target: "/var/lib/agent-home/skills"},
	}
	wrapped, err := e.Wrap(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	var binds []string
	workdir := ""
	for i, a := range wrapped.Args {
		switch {
		case a == "--workdir":
			workdir = wrapped.Args[i+1]
		case a == "--mount" && (strings.Contains(wrapped.Args[i+1], "src=/work,") || strings.Contains(wrapped.Args[i+1], "src=/runs/r1/")):
			binds = append(binds, wrapped.Args[i+1])
		}
	}
	want := []string{
		"type=bind,src=/work,dst=/work",
		"type=bind,src=/runs/r1/codex-home,dst=/var/lib/agent-home",
		"type=bind,src=/runs/r1/files/hooks.json,dst=/var/lib/agent-home/hooks.json,readonly",
		"type=bind,src=/runs/r1/files/skills,dst=/var/lib/agent-home/skills,readonly",
	}
	if !slices.Equal(binds, want) || workdir != "/work" {
		t.Errorf("binds %q, working directory %q\nwant %q", binds, workdir, want)
	}
}

// TestATargetThroughALinkInTheImageIsRefused pins the check of the names from / down to
// each Target in the image: a symbolic link among them, which the engine follows, fails
// the wrap before the agent's container is made, at another mount's place too; a name
// inside another mount's place inside is not read, nor one below a name the image does
// not have.
func TestATargetThroughALinkInTheImageIsRefused(t *testing.T) {
	dir := tar.Header{Typeflag: tar.TypeDir, Mode: 0o755}
	link := tar.Header{Typeflag: tar.TypeSymlink, Linkname: "lib", Mode: 0o777}
	home := []Mount{{Path: "/runs/r1/home", Target: "/var/lib/agent-home"},
		{Path: "/runs/r1/hooks.json", ReadOnly: true, Target: "/var/lib/agent-home/hooks.json"}}
	for name, c := range map[string]struct {
		heads  map[string]tar.Header
		mounts []Mount
		want   string
		read   []string
	}{
		"a parent that is a link": {map[string]tar.Header{"/var": dir, "/var/lib": link}, home,
			"wall docker: replace the symbolic link in the image with a directory or file.\n" +
				`"/var/lib" is a symbolic link in the image, on the way to the mount at "/var/lib/agent-home". The engine ` +
				"follows it when it starts the agent's container, so the bind could land over another mount or over /qory.",
			[]string{"/var", "/var/lib"}},
		"the target is a link": {map[string]tar.Header{"/var": dir, "/var/lib": dir, "/var/lib/agent-home": link}, home,
			"wall docker: replace the symbolic link in the image with a directory or file.\n" + `"/var/lib/agent-home" is a symbolic link`, nil},
		"a link inside another mount": {map[string]tar.Header{"/var": dir, "/var/lib": dir, "/var/lib/agent-home": dir,
			"/var/lib/agent-home/hooks.json": link}, home, "", []string{"/var", "/var/lib", "/var/lib/agent-home"}},
		"a link below a missing name": {map[string]tar.Header{"/var": dir, "/var/lib/agent-home": link}, home, "",
			[]string{"/var", "/var/lib"}},
		"a link at another mount's place": {map[string]tar.Header{"/work": link},
			[]Mount{{Path: "/runs/r1/config", Target: "/work/.config"}},
			"wall docker: replace the symbolic link in the image with a directory or file.\n" + `"/work" is a symbolic link`, nil},
		"a link inside the workspace": {map[string]tar.Header{"/work": dir, "/work/.config": link},
			[]Mount{{Path: "/runs/r1/config", Target: "/work/.config"}}, "", []string{"/work"}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, heads: c.heads}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
			e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close(context.Background())
			l := launch()
			l.Socket, l.Mounts = "", append([]Mount{{Path: "/work"}}, c.mounts...)
			_, err = e.Wrap(context.Background(), l)
			switch {
			case c.want == "" && err != nil:
				t.Fatal(err)
			case c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), c.want)):
				t.Fatalf("the wrap: %v; want an error that starts with %q", err, c.want)
			case c.want != "" && slices.ContainsFunc(rec.lines, func(l string) bool { return strings.Contains(l, " run --rm ") || strings.Contains(l, " create --rm ") }):
				t.Errorf("the agent's container was made: %q", rec.lines)
			}
			if c.read == nil {
				return
			}
			var read []string
			for _, line := range rec.lines {
				// A docker cp of a name the image does not have runs twice. The reads of
				// the files that name users are left out.
				if q, ok := statPath(line); ok && !etcRead(q) && (len(read) == 0 || read[len(read)-1] != q) {
					read = append(read, q)
				}
			}
			if !slices.Equal(read, c.read) {
				t.Errorf("the names read out of the image %q; want %q", read, c.read)
			}
		})
	}
}

// TestADirectoryTheAgentWritesAboveAReadOnlyTargetIsRefused pins the check of the
// directories of the image on the way to the outermost mount whose place inside
// contains a read-only mount's Target, the parent of that place left out: one in which
// the agent can rename the next name fails the wrap before the agent's container is
// made, since the bind would move. The agent can in a directory it owns, whatever the
// mode, and in one its group or the others may write, unless it has the sticky bit and
// the agent does not own the next name. Any group counts for a wall's user that is a uid
// with no group. A name the image does not have, and the names below it, pass; and a
// launch with no read-only mount with a Target reads nothing for it.
func TestADirectoryTheAgentWritesAboveAReadOnlyTargetIsRefused(t *testing.T) {
	root := tar.Header{Typeflag: tar.TypeDir, Mode: 0o755}
	dir := func(mode int64, uid, gid int) tar.Header {
		return tar.Header{Typeflag: tar.TypeDir, Mode: mode, Uid: uid, Gid: gid}
	}
	conf := []Mount{{Path: "/runs/r1/conf", ReadOnly: true, Target: "/x/y/conf"}}
	refused := "wall docker: give the folder in the image to root, writable by root alone, or move the mount.\n" +
		`The folder "/x" has mode %04o and owner %d:%d in the image, so the agent's container, running as 1000:1000, ` +
		`can rename "/x/y" on the way to the read-only mount "/runs/r1/conf" at "/x/y/conf", and the bind moves with it. ` +
		`To move the mount, show it at a place outside "/x".`
	for name, c := range map[string]struct {
		user   string
		heads  map[string]tar.Header
		mounts []Mount
		want   string
	}{
		"owned by the agent": {"1000:1000", map[string]tar.Header{"/x": dir(0o755, 1000, 1000)}, conf,
			fmt.Sprintf(refused, 0o755, 1000, 1000)},
		"owned by the agent, read-only": {"1000:1000", map[string]tar.Header{"/x": dir(0o555, 1000, 1000)}, conf,
			fmt.Sprintf(refused, 0o555, 1000, 1000)},
		"owned by the agent, sticky": {"1000:1000", map[string]tar.Header{"/x": dir(0o1755, 1000, 1000), "/x/y": root}, conf,
			fmt.Sprintf(refused, 0o1755, 1000, 1000)},
		"the agent's group may write it": {"1000:1000", map[string]tar.Header{"/x": dir(0o775, 0, 1000)}, conf,
			fmt.Sprintf(refused, 0o775, 0, 1000)},
		"another group may write it": {"1000:1000", map[string]tar.Header{"/x": dir(0o775, 0, 50)}, conf, ""},
		"a group may write it, no group given": {"1000", map[string]tar.Header{"/x": dir(0o775, 0, 50)}, conf,
			"wall docker: give the folder in the image to root, writable by root alone, or move the mount.\n" + `The folder "/x" has mode 0775`},
		"anyone may write it": {"1000:1000", map[string]tar.Header{"/x": dir(0o777, 0, 0)}, conf,
			fmt.Sprintf(refused, 0o777, 0, 0)},
		"a deeper one": {"1000:1000", map[string]tar.Header{"/x": root, "/x/y": dir(0o700, 1000, 0)},
			[]Mount{{Path: "/runs/r1/conf", ReadOnly: true, Target: "/x/y/z/conf"}},
			"wall docker: give the folder in the image to root, writable by root alone, or move the mount.\n" +
				`The folder "/x/y" has mode 0700 and owner 1000:0 in the image, so the agent's container, running as ` +
				`1000:1000, can rename "/x/y/z" on the way`},
		"sticky, the next name the agent's": {"1000:1000", map[string]tar.Header{"/x": dir(0o1777, 0, 0),
			"/x/y": dir(0o755, 1000, 0)}, conf, fmt.Sprintf(refused, 0o1777, 0, 0)},
		"sticky, the next name root's":  {"1000:1000", map[string]tar.Header{"/x": dir(0o1777, 0, 0), "/x/y": root}, conf, ""},
		"sticky, the next name missing": {"1000:1000", map[string]tar.Header{"/x": dir(0o1777, 0, 0)}, conf, ""},
		"the parent of the place": {"1000:1000", map[string]tar.Header{"/x": dir(0o755, 1000, 1000)},
			[]Mount{{Path: "/runs/r1/conf", ReadOnly: true, Target: "/x/conf"}}, ""},
		"root's alone": {"1000:1000", map[string]tar.Header{"/x": root, "/x/y": root}, conf, ""},
		"missing":      {"1000:1000", nil, conf, ""},
		"above the outermost mount": {"1000:1000", map[string]tar.Header{"/x": root, "/x/y": dir(0o777, 0, 0)},
			[]Mount{{Path: "/runs/r1/home", Target: "/x/y"}, {Path: "/runs/r1/conf", ReadOnly: true, Target: "/x/y/conf"}}, ""},
		"a writable target": {"1000:1000", map[string]tar.Header{"/x": dir(0o777, 0, 0)},
			[]Mount{{Path: "/runs/r1/conf", Target: "/x/y/conf"}}, ""},
		// A wall's user that is a name has ids the check does not know.
		"a name's, a user other than root's": {"agent", map[string]tar.Header{"/x": dir(0o555, 1000, 1000)}, conf,
			"wall docker: give the folder in the image to root, writable by root alone, or move the mount.\n" +
				`The agent's container runs as "agent", whose ids are not checked, and the folder "/x" has mode 0555 and owner ` +
				`1000:1000 in the image, owned by a user other than root, so it can rename "/x/y" on the way to the ` +
				`read-only mount "/runs/r1/conf" at "/x/y/conf", and the bind moves with it.`},
		"a name's, a group may write it": {"agent", map[string]tar.Header{"/x": dir(0o775, 0, 50)}, conf,
			"wall docker: give the folder in the image to root, writable by root alone, or move the mount.\n" +
				`The agent's container runs as "agent", whose ids are not checked, and the folder "/x" has mode 0775 and owner ` +
				`0:50 in the image, writable by its group or by other users, so it can rename "/x/y"`},
		"a name's, sticky, the next name root's": {"agent", map[string]tar.Header{"/x": dir(0o1777, 0, 0), "/x/y": root}, conf, ""},
		"a name's, sticky, the next name another's": {"agent", map[string]tar.Header{"/x": dir(0o1777, 0, 0),
			"/x/y": dir(0o755, 1000, 0)}, conf, "wall docker: give the folder in the image to root, writable by root alone, or move the mount.\n" + `The agent's container runs as "agent"`},
		"a name's, root's alone": {"agent", map[string]tar.Header{"/x": root, "/x/y": root}, conf, ""},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, heads: c.heads}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, User: c.user, sys: rec}
			e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close(context.Background())
			l := launch()
			l.Socket, l.Mounts = "", append([]Mount{{Path: "/work"}}, c.mounts...)
			_, err = e.Wrap(context.Background(), l)
			switch {
			case c.want == "" && err != nil:
				t.Fatal(err)
			case c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), c.want)):
				t.Fatalf("the wrap: %v; want an error that starts with %q", err, c.want)
			case c.want != "" && agentCreate(rec) != "":
				t.Errorf("the agent's container was made: %q", agentCreate(rec))
			}
		})
	}
}

// TestADirectoryMadeForTheTranscriptAboveAReadOnlyTargetIsRefused pins a directory the
// wall makes for the transcript bind, owned by the agent with mode 0700: the rename
// check takes it as the agent's, where the image has no such name, and refuses a
// read-only mount with a Target below it.
func TestADirectoryMadeForTheTranscriptAboveAReadOnlyTargetIsRefused(t *testing.T) {
	heads := map[string]tar.Header{"/home": {Typeflag: tar.TypeDir, Mode: 0o755}, "/home/agent": {Typeflag: tar.TypeDir, Mode: 0o755}}
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, heads: heads}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, User: "1000:1000", sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	l := transcriptLaunch("HOME=/home/agent")
	l.Socket = ""
	l.Mounts = append(l.Mounts, Mount{Path: "/runs/r1/skill.md", ReadOnly: true, Target: "/home/agent/.claude/skills/x/SKILL.md"})
	_, err = e.Wrap(context.Background(), l)
	want := "wall docker: show the read-only mount at a place outside the transcript directory's folders.\n" +
		`The wall makes "/home/agent/.claude" for the transcript directory, mode 0700 and owned by 1000:1000, so the ` +
		`agent's container can rename "/home/agent/.claude/skills" on the way to the read-only mount "/runs/r1/skill.md" ` +
		`at "/home/agent/.claude/skills/x/SKILL.md", and the bind moves with it.`
	if err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("the wrap: %v; want an error that starts with %q", err, want)
	}
	if agentCreate(rec) != "" {
		t.Errorf("the agent's container was made: %q", agentCreate(rec))
	}
}

// TestDockerListsItsOwnBinds pins the adapter's own binds: the helper, read-only, the
// hook socket's directory, writable, and the private directory it writes the run's
// files in, read-only, the one Wrap then writes them in.
func TestDockerListsItsOwnBinds(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
	req := Request{RunID: runID, Image: "example.com/agent:1"}
	e, err := d.Prepare(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	l := launch()
	l.CA = []byte("-----BEGIN CERTIFICATE-----\n")
	binds, err := e.(Binder).Binds(l)
	if err != nil {
		t.Fatal(err)
	}
	temp := e.(*dockerEnclosure).temp
	want := []Bind{
		{Path: "/opt/qory/qory-linux", ReadOnly: true, Helper: true},
		{Path: "/tmp/qory-run-1"},
		{Path: temp, ReadOnly: true},
	}
	if temp == "" || !slices.Equal(binds, want) {
		t.Fatalf("binds %+v, want %+v", binds, want)
	}
	wrapped, err := e.Wrap(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	bundle := "type=bind,src=" + filepath.Join(temp, "ca-bundle.pem") +
		",dst=" + BundlePath + ",readonly"
	if !slices.Contains(wrapped.Args, bundle) {
		t.Errorf("the bundle is not bound from %s: %q", temp, wrapped.Args)
	}
}

// TestTheBundleEndsWithTheRunsCertificate pins the order qory relies on: ca-bundle.pem
// is the image's bundle, then the run's certificate as its last PEM block, whether or
// not the image's bundle ends with a line break.
func TestTheBundleEndsWithTheRunsCertificate(t *testing.T) {
	image := []byte("image certificate 1")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("run certificate")})
	imagePEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: image}))
	for _, c := range []struct{ name, bundle string }{
		{"with a line break", imagePEM},
		{"without a line break", strings.TrimSuffix(imagePEM, "\n")},
	} {
		t.Run(c.name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000,
				files: map[string]string{"/etc/ssl/certs/ca-certificates.crt": c.bundle}}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
			e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close(context.Background())
			l := launch()
			l.CA = ca
			if _, err := e.Wrap(context.Background(), l); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(filepath.Join(e.(*dockerEnclosure).temp, "ca-bundle.pem"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.HasPrefix(b, []byte(c.bundle)) || !bytes.HasSuffix(b, ca) {
				t.Fatalf("ca-bundle.pem is %q, want the image's %q and then the run's %q", b, c.bundle, ca)
			}
			var blocks [][]byte
			for rest := b; ; {
				var p *pem.Block
				if p, rest = pem.Decode(rest); p == nil {
					break
				}
				blocks = append(blocks, p.Bytes)
			}
			if want := [][]byte{image, []byte("run certificate")}; !slices.EqualFunc(blocks, want, bytes.Equal) {
				t.Errorf("the PEM blocks of ca-bundle.pem are %q, want %q", blocks, want)
			}
		})
	}
}

// TestTheEngineIsAskedForARunsContainersInEveryState pins the liveness query: by the
// run's label, in every state, with the command and the variables recorded, and
// whether any container is listed.
func TestTheEngineIsAskedForARunsContainersInEveryState(t *testing.T) {
	e := Engine{Wall: "docker", Command: "/opt/engine/docker", Pinned: true,
		Env: []string{"DOCKER_HOST=unix:///run/other.sock", "DOCKER_CONTEXT=other"},
		ID:  "4c1f0a2e-engine"}
	for _, c := range []struct {
		listed string
		exists bool
	}{{"", false}, {"\n", false}, {"3f2a9c1b7d4e\n", true}} {
		rec := &recorder{t: t, containers: c.listed, engineID: e.ID}
		exists, err := runContainersExist(context.Background(), rec, e, runID)
		if err != nil || exists != c.exists {
			t.Errorf("listed %q: exists %v, %v", c.listed, exists, err)
		}
		want := "/opt/engine/docker ps --all --quiet --filter label=dev.qory.run=" + runID
		if len(rec.lines) != 2 || rec.lines[1] != want || !slices.Equal(rec.env, e.Env) {
			t.Errorf("asked %q with %q", rec.lines, rec.env)
		}
	}
	rec := &recorder{t: t, fail: " ps ", engineID: e.ID}
	if _, err := runContainersExist(context.Background(), rec, e, runID); err == nil ||
		!strings.Contains(err.Error(), "Cannot connect to the Docker daemon") {
		t.Errorf("an engine that fails: %v", err)
	}
	for _, bad := range []Engine{
		{Wall: "other", Command: "docker"},
		{Wall: "docker"},
		{Wall: "docker", Command: "docker", Env: []string{"PATH=/tmp"}},
	} {
		if _, err := runContainersExist(context.Background(), rec, bad, runID); err == nil {
			t.Errorf("%+v was asked", bad)
		}
	}
}

// unsetEngine leaves no variable that selects an engine in the test's environment.
func unsetEngine(t *testing.T) {
	for _, name := range engineVariables {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
}

// TestTheEngineRecordedHoldsNoPassword pins what a run records of its engine: the
// command and the variables that select it, a password in an address left out; with
// DOCKER_HOST set, the selection is pinned and no context is asked.
func TestTheEngineRecordedHoldsNoPassword(t *testing.T) {
	unsetEngine(t)
	t.Setenv("DOCKER_HOST", "tcp://builder:not-a-real-password@engine.example:2376")
	t.Setenv("DOCKER_CONFIG", "conf")
	rec := &recorder{t: t, engineID: "4c1f0a2e-engine", context: "other"}
	e := (&Docker{Command: "/opt/engine/docker", sys: rec}).Engine(context.Background())
	conf, _ := filepath.Abs("conf")
	want := []string{"DOCKER_HOST=tcp://builder@engine.example:2376",
		"DOCKER_CONFIG=" + conf}
	if e.Wall != "docker" || e.Command != "/opt/engine/docker" ||
		!slices.Equal(e.Env, want) || e.ID != "4c1f0a2e-engine" || !e.Pinned {
		t.Errorf("engine %+v", e)
	}
	for _, line := range rec.lines {
		if strings.Contains(line, "context show") {
			t.Errorf("a context was pinned beside DOCKER_HOST: %q", rec.lines)
		}
	}
}

// TestAnUnreadableAddressLeavesTheEngineUnpinned pins an engine-selecting address that
// cannot be read: it is left out whole, password and all, and the selection is not
// pinned. Neither the context nor the id is asked, since without the address the
// command reaches another engine; a later question is no answer.
func TestAnUnreadableAddressLeavesTheEngineUnpinned(t *testing.T) {
	for _, name := range []string{"DOCKER_HOST", "CONTAINER_HOST"} {
		unsetEngine(t)
		t.Setenv(name, "ssh://builder:not-a-real-password@%zz/run/engine.sock")
		rec := &recorder{t: t, engineID: "4c1f0a2e-engine", context: "orbstack"}
		d := &Docker{Command: "/opt/engine/docker", sys: rec}
		e := d.Engine(context.Background())
		if e.Pinned || e.ID != "" || len(rec.lines) != 0 ||
			strings.Contains(strings.Join(e.Env, " "), "not-a-real-password") {
			t.Errorf("%s: engine %+v, asked %q", name, e, rec.lines)
		}
		// The adapter's commands keep Forager's own environment, and the id is not
		// asked later either.
		if sel := d.selected(); sel != nil {
			t.Errorf("%s: the adapter's commands run with %q", name, sel)
		}
		if id, err := d.EngineID(context.Background()); err == nil || id != "" {
			t.Errorf("%s: the id was asked later: %q", name, id)
		}
		if _, err := runContainersExist(context.Background(), rec, e, runID); err == nil {
			t.Errorf("%s: an unpinned engine without an id was asked", name)
		}
	}
}

// TestTheEngineIsPinnedWhenNothingSelectsIt pins a run with no variable that selects
// the engine: the context the command shows and the configuration directory are
// recorded, so a later `context use` does not change the engine asked; the engine's id
// is asked through them.
func TestTheEngineIsPinnedWhenNothingSelectsIt(t *testing.T) {
	unsetEngine(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	rec := &recorder{t: t, engineID: "4c1f0a2e-engine", context: "orbstack"}
	e := (&Docker{Command: "/opt/engine/docker", sys: rec}).Engine(context.Background())
	want := []string{"DOCKER_CONFIG=" + filepath.Join(home, ".docker"),
		"DOCKER_CONTEXT=orbstack"}
	if !slices.Equal(e.Env, want) || e.ID != "4c1f0a2e-engine" ||
		!slices.Equal(rec.env, want) {
		t.Errorf("engine %+v, asked with %q", e, rec.env)
	}
}

// TestAnEngineReachedElsewhereIsNoAnswer pins the id: an engine that answers with
// another id, or none, is not the one the run was in, so the question fails and the
// containers are not listed there.
func TestAnEngineReachedElsewhereIsNoAnswer(t *testing.T) {
	e := Engine{Wall: "docker", Command: "/opt/engine/docker", ID: "4c1f0a2e-engine"}
	for _, other := range []string{"9d7b3e10-other", ""} {
		rec := &recorder{t: t, engineID: other}
		exists, err := runContainersExist(context.Background(), rec, e, runID)
		if err == nil || exists {
			t.Errorf("engine %q: exists %v, %v", other, exists, err)
		}
		for _, line := range rec.lines {
			if strings.Contains(line, " ps ") {
				t.Errorf("engine %q was asked for containers: %q", other, rec.lines)
			}
		}
	}
	rec := &recorder{t: t, engineID: "4c1f0a2e-engine", containers: "3f2a9c1b7d4e\n"}
	if exists, err := runContainersExist(context.Background(), rec, e, runID); !exists ||
		err != nil || len(rec.lines) != 2 {
		t.Errorf("the same engine: exists %v, %v, asked %q", exists, err, rec.lines)
	}
}

// TestAnEngineWithNeitherPinNorIDIsNoAnswer pins an engine recorded with neither a
// pinned selection nor an id: podman with nothing set, which shows no context and gives
// no id, and a docker whose context show fails and that gives no id. The run starts,
// recorded so, and a later question is no answer, so its entry is never removed on an
// answer that may be another engine's. The adapter is docker whichever command it runs.
func TestAnEngineWithNeitherPinNorIDIsNoAnswer(t *testing.T) {
	for _, command := range []string{"podman", "/opt/engine/docker"} {
		unsetEngine(t)
		rec := &recorder{t: t, fail: " context show| info "}
		e := (&Docker{Command: command, sys: rec}).Engine(context.Background())
		if e.Wall != "docker" || e.ID != "" || e.Pinned {
			t.Fatalf("%s: engine %+v", command, e)
		}
		rec = &recorder{t: t, containers: "3f2a9c1b7d4e\n"}
		_, err := runContainersExist(context.Background(), rec, e, runID)
		if err == nil || len(rec.lines) != 0 {
			t.Errorf("%s: %v, asked %q", command, err, rec.lines)
		}
	}
}

// TestTheIDIsAskedAgainThroughTheSelection pins the second question: an engine that
// gave no id when the run started is asked again through the selection recorded, with
// the command recorded.
func TestTheIDIsAskedAgainThroughTheSelection(t *testing.T) {
	unsetEngine(t)
	t.Setenv("DOCKER_CONTEXT", "orbstack")
	rec := &recorder{t: t, fail: " info "}
	d := &Docker{Command: "/opt/engine/docker", sys: rec}
	if e := d.Engine(context.Background()); e.ID != "" || !e.Pinned {
		t.Fatalf("engine %+v", e)
	}
	rec.fail, rec.engineID = "", "4c1f0a2e-engine"
	id, err := d.EngineID(context.Background())
	if err != nil || id != "4c1f0a2e-engine" ||
		!strings.HasPrefix(rec.lines[len(rec.lines)-1], "/opt/engine/docker info ") ||
		!slices.Contains(rec.env, "DOCKER_CONTEXT=orbstack") {
		t.Errorf("id %q, %v, asked %q with %q", id, err, rec.lines, rec.env)
	}
	if _, err := (&Docker{sys: rec}).EngineID(context.Background()); err == nil {
		t.Error("an adapter with no engine recorded was asked for its id")
	}
}

// TestOnlyTheCommandsOwnVariablesPin pins Pinned to the variables the command reads:
// podman's CONTAINER_HOST and CONTAINER_CONNECTION, any other command's DOCKER_HOST and
// DOCKER_CONTEXT or the context it shows. A variable of the other command's stays
// recorded and never pins, so podman with DOCKER_HOST alone, and no id, is no answer
// later; docker with CONTAINER_HOST alone is pinned by the context it shows, and is
// unpinned when it shows none. Only podman, pinned, is asked later without an id.
func TestOnlyTheCommandsOwnVariablesPin(t *testing.T) {
	for _, c := range []struct {
		name, command, variable, value, fail string
		pinned, shown                        bool
	}{
		{"podman with DOCKER_HOST", "podman", "DOCKER_HOST",
			"unix:///run/docker.sock", " info ", false, false},
		{"podman with DOCKER_CONTEXT", "podman", "DOCKER_CONTEXT",
			"builder", " info ", false, false},
		{"podman with CONTAINER_CONNECTION", "podman", "CONTAINER_CONNECTION",
			"builder", " info ", true, false},
		{"docker with CONTAINER_HOST", "/opt/engine/docker", "CONTAINER_HOST",
			"unix:///run/podman.sock", " info ", true, true},
		{"docker with CONTAINER_HOST, no context", "/opt/engine/docker", "CONTAINER_HOST",
			"unix:///run/podman.sock", " context show| info ", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			unsetEngine(t)
			t.Setenv(c.variable, c.value)
			rec := &recorder{t: t, context: "orbstack", fail: c.fail}
			e := (&Docker{Command: c.command, sys: rec}).Engine(context.Background())
			asked := slices.ContainsFunc(rec.lines, func(l string) bool {
				return strings.Contains(l, "context show")
			})
			if e.Pinned != c.pinned || e.ID != "" ||
				!slices.Contains(e.Env, c.variable+"="+c.value) ||
				asked != (c.command != "podman") ||
				slices.Contains(e.Env, "DOCKER_CONTEXT=orbstack") != c.shown {
				t.Fatalf("engine %+v, asked %q", e, rec.lines)
			}
			rec = &recorder{t: t, containers: "3f2a9c1b7d4e\n"}
			exists, err := runContainersExist(context.Background(), rec, e, runID)
			answers := c.pinned && c.command == "podman"
			if answers && (!exists || err != nil) || !answers && (err == nil ||
				len(rec.lines) != 0) {
				t.Errorf("exists %v, %v, asked %q", exists, err, rec.lines)
			}
		})
	}
}

// TestADockerEngineIsAskedByItsID pins a command other than podman, whatever engine
// it reaches under that name: it is asked by its id, through its pinned selection, and
// one that gave no id is no answer, though DOCKER_HOST pins its selection, since podman
// installed as docker reads no DOCKER_HOST.
func TestADockerEngineIsAskedByItsID(t *testing.T) {
	unsetEngine(t)
	t.Setenv("DOCKER_HOST", "unix:///run/docker.sock")
	rec := &recorder{t: t, fail: " info "}
	e := (&Docker{Command: "/opt/engine/docker", sys: rec}).Engine(context.Background())
	if !e.Pinned || e.ID != "" {
		t.Fatalf("engine %+v", e)
	}
	rec = &recorder{t: t, containers: "3f2a9c1b7d4e\n", engineID: "4c1f0a2e-engine"}
	if _, err := runContainersExist(context.Background(), rec, e, runID); err == nil ||
		len(rec.lines) != 0 {
		t.Errorf("an engine with no id was asked: %v, %q", err, rec.lines)
	}
	e.ID = "4c1f0a2e-engine"
	exists, err := runContainersExist(context.Background(), rec, e, runID)
	if !exists || err != nil || len(rec.lines) != 2 ||
		!slices.Contains(rec.env, "DOCKER_HOST=unix:///run/docker.sock") {
		t.Errorf("exists %v, %v, asked %q with %q", exists, err, rec.lines, rec.env)
	}
}

// TestAPinnedEngineWithoutAnIDIsAskedByItsSelection pins an engine pinned by its
// selection that gives no id: the question goes by the selection alone.
func TestAPinnedEngineWithoutAnIDIsAskedByItsSelection(t *testing.T) {
	unsetEngine(t)
	t.Setenv("CONTAINER_HOST", "unix:///run/user/1000/podman/podman.sock")
	rec := &recorder{t: t, fail: " info "}
	e := (&Docker{Command: "podman", sys: rec}).Engine(context.Background())
	if e.Wall != "docker" || e.ID != "" || !e.Pinned {
		t.Fatalf("engine %+v", e)
	}
	rec = &recorder{t: t, containers: "3f2a9c1b7d4e\n"}
	exists, err := runContainersExist(context.Background(), rec, e, runID)
	if !exists || err != nil || len(rec.lines) != 1 ||
		!strings.Contains(rec.lines[0], " ps ") {
		t.Errorf("exists %v, %v, asked %q", exists, err, rec.lines)
	}
}

// TestTheAdaptersCommandsRunWithTheRecordedSelection pins that once the engine is
// recorded, every engine command of the run's, and the launch, runs with the recorded
// selection, the context pinned where none was set, so the containers are on the
// engine recorded.
func TestTheAdaptersCommandsRunWithTheRecordedSelection(t *testing.T) {
	unsetEngine(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, engineID: "4c1f0a2e-engine",
		context: "orbstack"}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
	d.Engine(context.Background())
	e, err := d.Prepare(context.Background(),
		Request{RunID: runID, Image: "example.com/agent:1"})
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
	want := []string{"DOCKER_CONFIG=" + filepath.Join(home, ".docker"),
		"DOCKER_CONTEXT=orbstack"}
	if len(rec.envs) == 0 {
		t.Fatal("no command ran")
	}
	for i, env := range rec.envs {
		if !slices.Equal(env, want) {
			t.Errorf("command %d ran with %q", i, env)
		}
	}
	if !slices.Contains(wrapped.Env, "DOCKER_CONTEXT=orbstack") {
		t.Errorf("the launch runs with %q", wrapped.Env)
	}
}

// TestTheRelayURLHasTheLaunchsPassword pins the proxy URL the agent's container gets:
// the relay alone, and with Launch.ProxyPassword the password under the user qory.
func TestTheRelayURLHasTheLaunchsPassword(t *testing.T) {
	if got := relayURL(""); got != "http://qory-proxy:3128" {
		t.Errorf("without a password: %q", got)
	}
	if got := relayURL("pass-word"); got != "http://qory:pass-word@qory-proxy:3128" {
		t.Errorf("with a password: %q", got)
	}
}

// TestTheAgentsProxyVariablesHaveThePassword pins Wrap with Launch.ProxyPassword: each
// of HTTP_PROXY, HTTPS_PROXY, http_proxy and https_proxy in the agent's environment file
// is the relay's URL with the password, NODE_USE_ENV_PROXY is 1, and the password is on
// no command line.
func TestTheAgentsProxyVariablesHaveThePassword(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	l := launch()
	l.ProxyPassword = "pass-word"
	wrapped, err := e.Wrap(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.Index(wrapped.Args, "--env-file")
	if i < 0 {
		t.Fatalf("no environment file in %q", wrapped.Args)
	}
	b, err := os.ReadFile(wrapped.Args[i+1])
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		name, value, _ := strings.Cut(line, "=")
		env[name] = value
	}
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if got := env[name]; got != "http://qory:pass-word@qory-proxy:3128" {
			t.Errorf("%s=%q", name, got)
		}
	}
	if got := env["NODE_USE_ENV_PROXY"]; got != "1" {
		t.Errorf("NODE_USE_ENV_PROXY=%q, want 1", got)
	}
	if strings.Contains(strings.Join(rec.lines, "\n")+strings.Join(wrapped.Args, " "), "pass-word") {
		t.Error("the password is on a command line")
	}
}

// TestTheRelayWritesThePeerLineWhenTold pins Launch.ProxyPeer: the relay's environment
// file has RelayPeerEnv=1 with it and not without it.
func TestTheRelayWritesThePeerLineWhenTold(t *testing.T) {
	for _, peer := range []bool{false, true} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000}
		d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, sys: rec}
		e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.(*dockerEnclosure).StartRelay(context.Background(), Launch{Proxy: "127.0.0.1:50123", ProxyToken: "not-a-real-token", ProxyPeer: peer}); err != nil {
			t.Fatal(err)
		}
		e.Close(context.Background())
		if got := strings.Contains(rec.relayEnv, RelayPeerEnv+"=1\n"); got != peer {
			t.Errorf("with ProxyPeer %v the relay's environment is %q", peer, rec.relayEnv)
		}
	}
}

// endpointIPv4 and endpointIPv6 are what docker inspect of Docker Engine 29.8 prints
// for {{json (index .NetworkSettings.Networks NAME)}} of a running container, on a
// network without IPv6 and on one with it. Docker 29 prints the unset
// GlobalIPv6Address of endpointIPv4 as "invalid IP" in a template, and as "" in JSON.
const (
	endpointIPv4 = `{"IPAMConfig":null,"Links":null,"Aliases":null,"DriverOpts":null,"GwPriority":0,"NetworkID":"2b321507678f16dd0dbd68b0a9adb7c5501b0c61738df5597cca84f65108cdb6","EndpointID":"b19ebdd6a595b0df2ac7266f322cb393c3322720dde6d6f51d07ff7fdfb60201","Gateway":"10.89.0.1","IPAddress":"10.89.0.2","MacAddress":"7e:79:8c:41:6b:ac","IPPrefixLen":24,"IPv6Gateway":"","GlobalIPv6Address":"","GlobalIPv6PrefixLen":0,"DNSNames":["qory-run-agent","9879f8c2ce26"]}` + "\n"
	endpointIPv6 = `{"IPAMConfig":null,"Links":null,"Aliases":null,"DriverOpts":null,"GwPriority":0,"NetworkID":"cb87d4ec8a4cc8378e9aeaf166bf40712bfddbfc29c9fc35c944b7a915638bc9","EndpointID":"10d7b888b4b084881cb129ba53ff1d34a7850ec0f53fac617f6babe31c475b7f","Gateway":"10.89.0.1","IPAddress":"10.89.0.2","MacAddress":"6e:3a:0c:77:c7:64","IPPrefixLen":24,"IPv6Gateway":"fd8a:1b2c:3d4e:5f60::1","GlobalIPv6Address":"fd8a:1b2c:3d4e:5f60::2","GlobalIPv6PrefixLen":64,"DNSNames":["qory-run-agent","7dfaae39045e"]}` + "\n"
)

// TestTheAgentsAddressesComeFromTheEngine pins AgentAddrs: the inspect of the agent's
// container reads its endpoint on the inside network as JSON, with its IPv4 and IPv6
// addresses; a container that does not run (no output) or is not on the network
// (null), an endpoint with no address, an unreadable address or endpoint, and a failed
// inspect are errors.
func TestTheAgentsAddressesComeFromTheEngine(t *testing.T) {
	for _, c := range []struct {
		out, fail string
		want      []netip.Addr
	}{
		{out: endpointIPv4, want: []netip.Addr{netip.MustParseAddr("10.89.0.2")}},
		{out: endpointIPv6, want: []netip.Addr{netip.MustParseAddr("10.89.0.2"), netip.MustParseAddr("fd8a:1b2c:3d4e:5f60::2")}},
		{out: `{"IPAddress":"::ffff:10.89.0.2","GlobalIPv6Address":""}`, want: []netip.Addr{netip.MustParseAddr("10.89.0.2")}},
		{out: "\n"},
		{out: "null\n"},
		{out: `{"IPAddress":"","GlobalIPv6Address":""}`},
		{out: `{"IPAddress":"not-an-address","GlobalIPv6Address":""}`},
		{out: `{"IPAddress":"10.89.0.2","GlobalIPv6Address":"invalid IP"}`},
		{out: "10.89.0.2 \n"},
		{out: endpointIPv4, fail: "NetworkSettings"},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, agentAddrs: c.out, fail: c.fail}
		d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, sys: rec}
		e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
		if err != nil {
			t.Fatal(err)
		}
		got, err := e.(AgentAddresser).AgentAddrs(context.Background())
		e.Close(context.Background())
		if !slices.Equal(got, c.want) || (err == nil) != (c.want != nil) {
			t.Errorf("%q, failing %q: %v %v, want %v", c.out, c.fail, got, err, c.want)
		}
		i := slices.IndexFunc(rec.lines, func(l string) bool { return strings.Contains(l, "NetworkSettings") })
		if i < 0 || !strings.HasSuffix(rec.lines[i], "-agent") || !strings.Contains(rec.lines[i], "-in") || !strings.Contains(rec.lines[i], "{{json (index .NetworkSettings.Networks") {
			t.Errorf("the inspect does not read the JSON of the agent's container on the inside network: %q", rec.lines)
		}
	}
}
