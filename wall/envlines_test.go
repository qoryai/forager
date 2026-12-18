package wall

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// lineValues are values an --env-file cannot hold, each with a line break, and one of
// each other kind the file of values with a line break may hold.
var lineValues = []string{
	"PEM=-----BEGIN TEST-----\nnot-a-real-key\n-----END TEST-----\n",
	"CR=one\rtwo\r\n",
	"EMPTY=",
	"EQUALS=a=b\nc=d",
	"BYTES=\xff\xfe\n",
}

// TestTheFileOfValuesWithALineBreakReadsBackAsWritten pins encodeLines and parseLines:
// a value with LF, CR and CRLF, an empty value, a value with =, and bytes that are no
// UTF-8 read back unchanged, and a file that is empty, lacks its last NUL or has an
// entry that is not NAME=value is refused.
func TestTheFileOfValuesWithALineBreakReadsBackAsWritten(t *testing.T) {
	got, err := parseLines(encodeLines(lineValues))
	if err != nil || !slices.Equal(got, lineValues) {
		t.Errorf("read back %q, %v; want %q", got, err, lineValues)
	}
	for name, b := range map[string][]byte{
		"empty":         nil,
		"no last NUL":   []byte("A=1\x00B=2"),
		"no name":       []byte("=1\x00"),
		"a bare name":   []byte("A\x00"),
		"an empty item": []byte("A=1\x00\x00"),
	} {
		if _, err := parseLines(b); err == nil {
			t.Errorf("%s: %q was read", name, b)
		}
	}
}

// TestNestSetsTheValuesWithALineBreakAndExecutes runs Nest's --env-lines form in a
// process of the test binary's: the program it executes gets each value of the file
// exactly, and a variable the file does not name as it was; a value the file names
// wins over the process's. A file that is not in the format starts nothing.
func TestNestSetsTheValuesWithALineBreakAndExecutes(t *testing.T) {
	if file := os.Getenv("WALL_TEST_NEST_LINES"); file != "" {
		err := Nest([]string{linesFlag, file, "--", "sh", "-c", `printf '%s\0' "$PEM" "$CR" "$EMPTY" "$EQUALS" "$BYTES" "$KEPT"`})
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	}
	dir := t.TempDir()
	run := func(content []byte) (string, string, error) {
		file := filepath.Join(dir, "env-lines")
		if err := os.WriteFile(file, content, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestNestSetsTheValuesWithALineBreakAndExecutes$")
		cmd.Env = append(os.Environ(), "WALL_TEST_NEST_LINES="+file, "KEPT=kept", "PEM=old")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err
	}
	out, stderr, err := run(encodeLines(lineValues))
	var want strings.Builder
	for _, kv := range lineValues {
		_, v, _ := strings.Cut(kv, "=")
		want.WriteString(v + "\x00")
	}
	want.WriteString("kept\x00")
	if err != nil || out != want.String() {
		t.Errorf("the program printed %q, %v, stderr %q; want %q", out, err, stderr, want.String())
	}
	out, stderr, err = run([]byte("PEM=no last NUL"))
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 || out != "" || !strings.Contains(stderr, "does not end with a NUL") {
		t.Errorf("a file not in the format: %v, stdout %q, stderr %q", err, out, stderr)
	}
}

// TestTheWallPassesAValueWithALineBreakThroughTheHelper pins each container that may
// get one: the agent's, After's, the setup container and its commands. Values with a
// line break go to a second file, mode 0600 beside the --env-file, bound read-only at
// linesPath, and the command starts through the helper's --env-lines form; the
// --env-file keeps every other value. Of a name set twice the last value wins in
// either file. No value is on a command line. The files go with the private directory
// at Close.
func TestTheWallPassesAValueWithALineBreakThroughTheHelper(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, HoldArgs: []string{"run", "hold"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	ctx := context.Background()
	env := append(slices.Clone(lineValues), "ONE=1", "LATER=a\nb", "LATER=one line", "BACK=one line", "BACK=two\nlines")
	wantLines := []string{lineValues[0], lineValues[1], lineValues[3], lineValues[4], "BACK=two\nlines"}
	helper := "/qory/qory run nest --env-lines /qory/env-lines --"
	check := func(who, envName string, args []string) {
		t.Helper()
		file := filepath.Join(e.temp, envName)
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, kv := range []string{"EMPTY=\n", "ONE=1\n", "LATER=one line\n", "BACK=one line\n"} {
			if !strings.Contains(string(b), kv) {
				t.Errorf("%s: the --env-file lacks %q:\n%s", who, kv, b)
			}
		}
		if strings.Contains(string(b), "PEM") || strings.Contains(string(b), "LATER=a") {
			t.Errorf("%s: the --env-file has a value with a line break:\n%s", who, b)
		}
		lines := file + "-lines"
		info, err := os.Stat(lines)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: the file of values with a line break: %v, %v", who, info, err)
		}
		b, err = os.ReadFile(lines)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := parseLines(b); err != nil || !slices.Equal(got, wantLines) {
			t.Errorf("%s: the file of values with a line break holds %q, %v; want %q", who, got, err, wantLines)
		}
		if args != nil && !slices.Contains(args, "type=bind,src="+lines+",dst=/qory/env-lines,readonly") {
			t.Errorf("%s: the file is not bound read-only at /qory/env-lines: %q", who, args)
		}
	}

	agent := launch()
	agent.Env = env
	wrapped, err := e.Wrap(ctx, agent)
	if err != nil {
		t.Fatal(err)
	}
	check("the agent's container", "env", wrapped.Args)
	argvs := []string{words(wrapped.Args)}
	if want := "--entrypoint /qory/qory example.com/agent:1 run nest --env-lines /qory/env-lines -- claude --settings"; !strings.Contains(words(wrapped.Args), want) {
		t.Errorf("the agent's command does not start through the helper:\n%s", words(wrapped.Args))
	}
	if err := e.Unwrap(ctx); err != nil {
		t.Fatal(err)
	}
	after := Launch{Command: "/opt/qory/qory-linux", Args: []string{"exec", "--after-only"}, Env: env, Dir: "/work", Proxy: "127.0.0.1:50123", ProxyToken: "not-a-real-token", Mounts: []Mount{{Path: "/work"}}}
	wrapped, err = e.WrapAfter(ctx, after)
	if err != nil {
		t.Fatal(err)
	}
	check("After's container", "after-env", wrapped.Args)
	argvs = append(argvs, words(wrapped.Args))
	if want := "example.com/agent:1 run nest --env-lines /qory/env-lines -- /opt/qory/qory-linux exec --after-only"; !strings.Contains(words(wrapped.Args), want) {
		t.Errorf("After's command does not start through the helper:\n%s", words(wrapped.Args))
	}

	setup := setupLaunch()
	setup.Env = env
	rec.lines = nil
	if err := e.StartSetup(ctx, setup); err != nil {
		t.Fatal(err)
	}
	check("the setup container", "setup-env", nil)
	run := strings.Join(rec.lines, "\n")
	argvs = append(argvs, run)
	if !strings.Contains(run, "type=bind,src="+e.temp+"/setup-env-lines,dst=/qory/env-lines,readonly") || strings.Contains(run, "--env-lines") {
		t.Errorf("the setup container's docker run does not bind the file, or Hold starts through --env-lines:\n%s", run)
	}
	rec.lines = nil
	if _, err := e.ExecSetup(ctx, "", []string{"make", "deps"}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if want := "qory-" + runID + "-setup " + helper + " make deps"; len(rec.lines) == 0 || !strings.HasSuffix(rec.lines[0], want) {
		t.Errorf("the setup command does not start through the helper: %q", rec.lines)
	}

	for _, line := range append(argvs, rec.lines...) {
		for _, kv := range wantLines {
			_, v, _ := strings.Cut(kv, "=")
			if strings.Contains(line, v) {
				t.Errorf("the value %q is on a command line: %s", v, line)
			}
		}
	}
	temp := e.temp
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(temp); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the private directory stays after Close: %v", err)
	}
}

// TestAValueWithALineBreakIsRefusedWhereNoHelperSetsIt pins the refusals, before any
// container starts: a wall without NestArgs, whose helper cannot set the value, and
// the step container, which has no helper. A NUL is refused everywhere.
func TestAValueWithALineBreakIsRefusedWhereNoHelperSetsIt(t *testing.T) {
	ctx := context.Background()
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, stepState: "exited 0 false"}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, sys: rec}
	enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	t.Cleanup(func() { e.Close(ctx) })
	agent := launch()
	agent.Env = []string{"PEM=a\nb"}
	if _, err := e.Wrap(ctx, agent); err == nil || !strings.HasPrefix(err.Error(), "wall docker: set the helper's NestArgs") {
		t.Errorf("a wall without NestArgs: %v", err)
	}
	e.d.NestArgs = []string{"run", "nest"}
	step := stepLaunch()
	step.Env = []string{"PEM=a\nb"}
	if _, err := e.WrapStep(ctx, step); err == nil || !strings.Contains(err.Error(), "holds a line break and cannot be passed") {
		t.Errorf("a step: %v", err)
	}
	agent.Env = []string{"PEM=a\x00b"}
	if _, err := e.Wrap(ctx, agent); err == nil || !strings.Contains(err.Error(), "holds a NUL") {
		t.Errorf("a NUL: %v", err)
	}
	if slices.ContainsFunc(rec.lines, func(line string) bool {
		return strings.HasPrefix(line, "docker run ") && !strings.Contains(line, "-relay")
	}) || slices.ContainsFunc(rec.lines, func(line string) bool { return strings.HasPrefix(line, "docker create ") }) {
		t.Errorf("a refused launch started a container:\n%s", strings.Join(rec.lines, "\n"))
	}
}

// TestAValueWithALineBreakNeedsTheMachinesUser pins the refusal, before any container
// starts, of a value with a line break when the wall's user is a uid other than this
// process's, root's 0 among them: the helper, as the wall's user, could not read the
// file of such values. The same uid, with leading zeros, and a value with no line break
// pass. A wall user of 0 is refused before, as root.
func TestAValueWithALineBreakNeedsTheMachinesUser(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		user    string
		uid     int
		refused bool
	}{{"2000:2000", 1000, true}, {"2000", 1000, true}, {"01000:1000", 1000, false}, {"1000", 0, true}} {
		user, refused := c.user, c.refused
		rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: c.uid}
		d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, User: user, sys: rec}
		enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "example.com/agent:1"})
		if err != nil {
			t.Fatal(err)
		}
		e := enc.(*dockerEnclosure)
		agent := launch()
		agent.Env = []string{"PEM=a\nb"}
		_, err = e.Wrap(ctx, agent)
		want := fmt.Sprintf("wall docker: set the wall's user to uid %d, this machine's user, to pass the value of PEM: a value with a line break is in a file only that user reads", c.uid)
		if refused && (err == nil || err.Error() != want) || !refused && err != nil {
			t.Errorf("user %s: %v", user, err)
		}
		if refused {
			agent.Env = []string{"PEM=a b"}
			if _, err := e.Wrap(ctx, agent); err != nil {
				t.Errorf("user %s, a value with no line break: %v", user, err)
			}
		}
		e.Close(ctx)
	}
}

// TestUnderSysboxAValueWithALineBreakIsSetAsTheWallsUser pins the order where a
// container starts through Nest as the enclosure's root: the --env-lines form follows
// Nest's own --, so it reads the file as the wall's user, for the agent's container
// with and without nested Docker, After's, a setup command and the app container. No
// value is in the docker command's environment.
func TestUnderSysboxAValueWithALineBreakIsSetAsTheWallsUser(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, appStates: []string{"running"}}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, NestArgs: []string{"run", "nest"}, HoldArgs: []string{"run", "hold"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1-docker", Runtime: "sysbox-runc", Docker: true})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	ctx := context.Background()
	t.Cleanup(func() { e.Close(ctx) })
	const lines = "/qory/qory run nest --env-lines /qory/env-lines --"
	var envs [][]string
	has := func(who string, argv []string, want ...string) {
		t.Helper()
		line := words(argv)
		for _, w := range want {
			if !strings.Contains(line, w) {
				t.Errorf("%s: no %q in\n%s", who, w, line)
			}
		}
	}
	for _, nest := range []bool{true, false} {
		agent := launch()
		agent.Env, agent.Nest = lineValues, nest
		wrapped, err := e.Wrap(ctx, agent)
		if err != nil {
			t.Fatal(err)
		}
		envs = append(envs, wrapped.Env)
		if nest {
			has("the agent's container with nested Docker", wrapped.Args, "dst=/qory/env-lines,readonly", "--dir /work --user 1000:1000 -- "+lines+" claude --settings")
		} else {
			has("the agent's container", wrapped.Args, "dst=/qory/env-lines,readonly", "--no-daemon --user 1000:1000 -- "+lines+" claude --settings")
		}
		if err := e.Unwrap(ctx); err != nil {
			t.Fatal(err)
		}
	}
	after := Launch{Command: "/opt/qory/qory-linux", Args: []string{"exec", "--after-only"}, Env: lineValues, Dir: "/work", Proxy: "127.0.0.1:50123", ProxyToken: "not-a-real-token", Mounts: []Mount{{Path: "/work"}}}
	wrapped, err := e.WrapAfter(ctx, after)
	if err != nil {
		t.Fatal(err)
	}
	envs = append(envs, wrapped.Env)
	has("After's container", wrapped.Args, "dst=/qory/env-lines,readonly", "--no-daemon --user 1000:1000 -- "+lines+" /opt/qory/qory-linux exec --after-only")
	setup := setupLaunch()
	setup.Env = lineValues
	if err := e.StartSetup(ctx, setup); err != nil {
		t.Fatal(err)
	}
	rec.lines = nil
	if _, err := e.ExecSetup(ctx, "", []string{"make", "deps"}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if want := "--user 0:0 --workdir /work --env-file SETUPENVFILE qory-" + runID + "-setup /qory/qory run nest --no-daemon --user 1000:1000 -- " + lines + " make deps"; len(rec.lines) == 0 || !strings.HasSuffix(rec.lines[0], want) {
		t.Errorf("the setup command: %q; want it to end with %q", rec.lines, want)
	}
	app := appLaunch()
	app.Env = lineValues
	rec.lines = nil
	got, err := e.CreateApp(ctx, app, nil)
	if err != nil {
		t.Fatal(err)
	}
	envs = append(envs, got.Env)
	create := strings.Join(rec.lines, "\n")
	if !strings.Contains(create, "dst=/qory/env-lines,readonly") || !strings.Contains(create, "--hold "+appStart+" -- "+lines+" sh -c 'npm start'") {
		t.Errorf("the app container:\n%s", create)
	}
	for _, env := range append(envs, rec.envs...) {
		for _, kv := range env {
			if strings.Contains(kv, "not-a-real-key") || strings.Contains(kv, "one\rtwo") {
				t.Errorf("the docker command's environment has a value of the run's: %q", kv)
			}
		}
	}
}
