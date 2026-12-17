package wall

import (
	"archive/tar"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// stepLaunch is a step's launch as the session passes it: a shell command, the working
// folder, the bundle and limits, and no environment of the caller's.
func stepLaunch() Launch {
	return Launch{
		Command: "/bin/sh", Args: []string{"-c", "make test"}, Dir: "/work", CA: []byte("not-a-real-ca"),
		Proxy: "172.30.0.1:50123", ProxyToken: "not-a-real-token", Mounts: []Mount{{Path: "/work"}, {Path: "/data", ReadOnly: true}},
		Limits: Limits{Memory: "1g"},
	}
}

// TestDockerStepCommandLines pins WrapStep and UnwrapStep: the step container is created
// on the inside network under the engine's default runtime, not the run's, with the
// hardening flags, the limits, the mounts and the bundle, no helper, no --rm, no hook
// socket, no nested Docker and no token, its environment file has the proxy variables
// with no password and the bundle's variables; the launch is docker start --attach;
// UnwrapStep stops it with the grace, reads its state and removes it, and Close does not
// remove it again.
func TestDockerStepCommandLines(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, stepState: "exited 2 false"}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1", Runtime: "crun"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	ctx := context.Background()
	got, err := e.WrapStep(ctx, stepLaunch())
	if err != nil {
		t.Fatal(err)
	}
	if got.Command != "docker" || got.Dir != "/work" || !slices.Equal(got.Args, []string{"start", "--attach", "qory-" + runID + "-step"}) {
		t.Errorf("the launch %+v", got)
	}
	temp := e.temp
	env, err := os.ReadFile(filepath.Join(temp, "step-env"))
	if err != nil {
		t.Fatal(err)
	}
	exit, err := e.UnwrapStep(ctx, 5*time.Second)
	if err != nil || exit != (StepExit{Started: true, ExitCode: 2}) {
		t.Fatalf("UnwrapStep: %+v, %v", exit, err)
	}
	if kept := e.Kept(); len(kept) != 0 {
		t.Errorf("kept %v", kept)
	}
	if err := e.Close(ctx); err != nil {
		t.Fatal(err)
	}
	lines := strings.ReplaceAll(strings.Join(rec.lines, "\n"), temp, "PRIVATEDIR")
	create := ""
	for _, l := range rec.lines {
		if strings.HasPrefix(l, "docker create --name qory-"+runID+"-step ") {
			create = strings.ReplaceAll(l, temp, "PRIVATEDIR")
		}
	}
	for _, want := range []string{"--network qory-" + runID + "-in", "--cap-drop ALL", "--security-opt no-new-privileges", "--security-opt seccomp=builtin", "--memory 1g", "type=bind,src=/data,dst=/data,readonly", "--entrypoint /bin/sh example.com/agent:1 -c 'make test'"} {
		if !strings.Contains(create, want) {
			t.Errorf("the docker create %q has no %q", create, want)
		}
	}
	for _, not := range []string{"--runtime", "--rm", "--interactive", "/qory/hooks", "--user 0:0", "type=volume", "not-a-real-token"} {
		if strings.Contains(create, not) {
			t.Errorf("the docker create %q has %q", create, not)
		}
	}
	if strings.Contains(string(env), "not-a-real-token") || strings.Contains(string(env), "QORY_RUN_API") || !strings.Contains(string(env), "HTTPS_PROXY=http://qory-proxy:3128\n") {
		t.Errorf("the environment file:\n%s", env)
	}
	if n := strings.Count(lines, "rm --force --volumes qory-"+runID+"-step\n"); n != 1 {
		t.Errorf("the step container was removed %d times, want once:\n%s", n, lines)
	}
	golden(t, "step", lines+"\n\nstep environment:\n"+string(env))
}

// TestDockerStepVariablesByName pins l.Env of a step: docker create gets each name as
// --env NAME after the environment file, and each value in its environment, after this
// machine's variables; no value is in an argument or in a file of the enclosure. An
// entry that is not NAME=value is refused before docker create.
func TestDockerStepVariablesByName(t *testing.T) {
	const value = "not-a-real-step-value-2c9e"
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, stepState: "exited 0 false"}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	ctx := context.Background()
	l := stepLaunch()
	l.Env = []string{"DEMO_TOKEN=" + value, "LANG_CODE=en"}
	if _, err := e.WrapStep(ctx, l); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(ctx) })
	file, err := os.ReadFile(filepath.Join(e.temp, "step-env"))
	if err != nil {
		t.Fatal(err)
	}
	create := ""
	for _, line := range rec.lines {
		if strings.HasPrefix(line, "docker create --name qory-"+runID+"-step ") {
			create = line
		}
	}
	if !strings.Contains(create, "--env-file RELAYENVFILE --env DEMO_TOKEN --env LANG_CODE --workdir /work") || strings.Contains(create, value) || strings.Contains(create, "=en") {
		t.Errorf("the docker create %q", create)
	}
	if strings.Contains(string(file), value) || strings.Contains(string(file), "LANG_CODE") || !strings.Contains(string(file), "HTTPS_PROXY=http://qory-proxy:3128\n") {
		t.Errorf("the environment file:\n%s", file)
	}
	if !slices.ContainsFunc(rec.envs, func(env []string) bool { return len(env) > 2 && slices.Equal(env[len(env)-2:], l.Env) }) {
		t.Errorf("no docker command ran with the step's values last")
	}
	for _, line := range rec.lines {
		if strings.Contains(line, value) {
			t.Errorf("the docker command %q has the value", line)
		}
	}
	filepath.WalkDir(e.temp, func(p string, d os.DirEntry, err error) error {
		if b, _ := os.ReadFile(p); err == nil && !d.IsDir() && strings.Contains(string(b), value) {
			t.Errorf("the file %s has the value", p)
		}
		return nil
	})

	l.Env = []string{"DEMO_TOKEN"}
	rec.lines = nil
	if _, err := e.WrapStep(ctx, l); err == nil || !strings.Contains(err.Error(), "is not NAME=value") {
		t.Errorf("a bare name: %v", err)
	}
	if slices.ContainsFunc(rec.lines, func(line string) bool { return strings.HasPrefix(line, "docker create ") }) {
		t.Errorf("a bare name ran docker create:\n%s", strings.Join(rec.lines, "\n"))
	}
}

// TestDockerStepInASysboxRun pins a step in a run whose image starts nested Docker
// under sysbox-runc: the step container runs under the engine's default runtime, runc,
// as the wall's user, with no IPv6 sysctl and no store volume.
func TestDockerStepInASysboxRun(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, stepState: "exited 0 false"}
	d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, NestArgs: []string{"nest"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1", Runtime: "sysbox-runc", Docker: true})
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close(context.Background())
	e := enc.(*dockerEnclosure)
	if _, err := e.WrapStep(context.Background(), stepLaunch()); err != nil {
		t.Fatal(err)
	}
	create := ""
	for _, l := range rec.lines {
		if strings.HasPrefix(l, "docker create --name qory-"+runID+"-step ") {
			create = l
		}
	}
	if create == "" {
		t.Fatalf("no step container was created:\n%s", strings.Join(rec.lines, "\n"))
	}
	for _, want := range []string{"--user " + e.user, "--security-opt seccomp=builtin"} {
		if !strings.Contains(create, want) {
			t.Errorf("the docker create %q has no %q", create, want)
		}
	}
	for _, not := range []string{"--runtime", "sysbox-runc", "--user 0:0", "type=volume", "--sysctl"} {
		if strings.Contains(create, not) {
			t.Errorf("the docker create %q has %q", create, not)
		}
	}
}

// TestStepExit pins how docker inspect's state of the step container is read: a
// container that never started has no exit, 128+N is kept as the exit code, and
// OOMKilled is read; anything else is an error.
func TestStepExit(t *testing.T) {
	for out, want := range map[string]StepExit{
		"exited 0 false\n":   {Started: true},
		"exited 137 true\n":  {Started: true, ExitCode: 137, OOMKilled: true},
		"exited 143 false\n": {Started: true, ExitCode: 143},
		"created 0 false\n":  {},
	} {
		if got, err := stepExit(out); err != nil || got != want {
			t.Errorf("%q: %+v, %v; want %+v", out, got, err, want)
		}
	}
	for _, out := range []string{"", "exited", "exited x false"} {
		if _, err := stepExit(out); err == nil {
			t.Errorf("%q is no error", out)
		}
	}
}

// TestDockerUnwrapStepKeepsAFailedRemoval pins UnwrapStep when docker rm fails beside a
// setup container that runs: the error matches ErrContainerKept, Kept lists the step
// container alone, and a later UnwrapStep that removes it clears the list. Without a
// WrapStep, UnwrapStep runs nothing.
func TestDockerUnwrapStepKeepsAFailedRemoval(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, HoldArgs: []string{"run", "hold"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	ctx := context.Background()
	before := len(rec.lines)
	if exit, err := e.UnwrapStep(ctx, time.Second); err != nil || exit != (StepExit{}) || len(rec.lines) != before {
		t.Fatalf("UnwrapStep with no step container: %+v, %v, ran %q", exit, err, rec.lines[before:])
	}
	setup := setupLaunch()
	setup.Proxy = "172.30.0.1:50123"
	if err := e.StartSetup(ctx, setup); err != nil {
		t.Fatal(err)
	}
	if _, err := e.WrapStep(ctx, stepLaunch()); err != nil {
		t.Fatal(err)
	}
	rec.rms = []string{"Error response from daemon: told to fail", ""}
	exit, err := e.UnwrapStep(ctx, time.Second)
	if !errors.Is(err, ErrContainerKept) || !exit.Started {
		t.Fatalf("a failed removal: %+v, %v", exit, err)
	}
	if kept := e.Kept(); !slices.Equal(kept, []KeptContainer{{Name: "qory-" + runID + "-step", Remove: "docker rm -f qory-" + runID + "-step"}}) {
		t.Errorf("kept %v", kept)
	}
	if _, err := e.UnwrapStep(ctx, time.Second); err != nil || len(e.Kept()) != 0 {
		t.Errorf("the second UnwrapStep: %v, kept %v", err, e.Kept())
	}
}

// TestAStepTargetThroughALinkInTheImageIsRefused pins WrapStep's check of the names from
// / down to each Target in the image, as Wrap's: a Target under a symbolic link fails
// before the step container is made, and the same Target under a directory passes.
func TestAStepTargetThroughALinkInTheImageIsRefused(t *testing.T) {
	dir := tar.Header{Typeflag: tar.TypeDir, Mode: 0o755}
	link := tar.Header{Typeflag: tar.TypeSymlink, Linkname: "lib", Mode: 0o777}
	for name, c := range map[string]struct {
		heads map[string]tar.Header
		want  string
	}{
		"a parent that is a link": {map[string]tar.Header{"/var": dir, "/var/lib": link},
			"wall docker: replace the symbolic link in the image with a directory or file.\n" + `"/var/lib" is a symbolic link in the ` +
				`image, on the way to the mount at "/var/lib/tool". The engine follows it when it starts the step container,`},
		"a parent that is a directory": {map[string]tar.Header{"/var": dir, "/var/lib": dir}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, heads: c.heads}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
			enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
			if err != nil {
				t.Fatal(err)
			}
			defer enc.Close(context.Background())
			l := stepLaunch()
			l.CA = nil
			l.Mounts = append(l.Mounts, Mount{Path: "/runs/r1/tool", Target: "/var/lib/tool"})
			_, err = enc.(*dockerEnclosure).WrapStep(context.Background(), l)
			created := slices.ContainsFunc(rec.lines, func(l string) bool { return strings.Contains(l, " create --name qory-"+runID+"-step ") })
			switch {
			case c.want == "" && (err != nil || !created):
				t.Fatalf("the step: %v, created %v", err, created)
			case c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), c.want) || created):
				t.Fatalf("the step: %v, created %v; want an error that starts with %q", err, created, c.want)
			}
		})
	}
}

// TestAStepBindsPlacesOverItsWorkingFolder pins WrapStep with the binds of a step
// whose places lie below its working folder, shown at /workspace: the step container is
// made with each bind after the one it lies in, each with its mode.
func TestAStepBindsPlacesOverItsWorkingFolder(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, heads: map[string]tar.Header{"/workspace": {Typeflag: tar.TypeDir, Mode: 0o755}}}
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
	enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close(context.Background())
	l := stepLaunch()
	l.CA, l.Dir = nil, "/workspace"
	l.Mounts = []Mount{
		{Path: "/work", Target: "/workspace"},
		{Path: "/work/checks", Target: "/workspace/checks"},
		{Path: "/work/checks/locked", ReadOnly: true, Target: "/workspace/checks/locked"},
		{Path: "/work/checks/check.sh", ReadOnly: true, Target: "/workspace/checks/check.sh"},
	}
	if _, err := enc.(*dockerEnclosure).WrapStep(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	create := ""
	for _, line := range rec.lines {
		if strings.Contains(line, " create --name qory-"+runID+"-step ") {
			create = line
		}
	}
	at := 0
	for _, want := range []string{
		"type=bind,src=/work,dst=/workspace ",
		"type=bind,src=/work/checks,dst=/workspace/checks ",
		"type=bind,src=/work/checks/locked,dst=/workspace/checks/locked,readonly ",
		"type=bind,src=/work/checks/check.sh,dst=/workspace/checks/check.sh,readonly ",
	} {
		k := strings.Index(create[at:], want)
		if k < 0 {
			t.Fatalf("the docker create %q has no %q after the binds before it", create, want)
		}
		at += k + len(want)
	}
}

// TestKeptRemovesFromTheRunsEngine pins Remove of a kept container: docker rm -f of its
// name alone with no engine selection; with one, its variables first, as the run's
// commands run with them, a value with a space in single quotes.
func TestKeptRemovesFromTheRunsEngine(t *testing.T) {
	step := "qory-" + runID + "-step"
	for name, c := range map[string]struct {
		selection []string
		want      string
	}{
		"no selection": {nil, "docker rm -f " + step},
		"a selection": {[]string{"DOCKER_HOST=tcp://engine.example:2376", "DOCKER_TLS_VERIFY=1", "DOCKER_CERT_PATH=/home/u/certs", "DOCKER_CONFIG=/home/u/my docker"},
			"DOCKER_HOST=tcp://engine.example:2376 DOCKER_TLS_VERIFY=1 DOCKER_CERT_PATH=/home/u/certs DOCKER_CONFIG='/home/u/my docker' docker rm -f " + step},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, sys: rec}
			if c.selection != nil {
				d.recorded = &Engine{Command: "docker", Env: c.selection}
			}
			enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
			if err != nil {
				t.Fatal(err)
			}
			e := enc.(*dockerEnclosure)
			e.kept = []string{step}
			if kept := e.Kept(); len(kept) != 1 || kept[0].Name != step || kept[0].Remove != c.want {
				t.Errorf("Kept %+v; want Remove %q", kept, c.want)
			}
		})
	}
}

// TestShellWord pins shellWord: a plain word as it is, any other in single quotes, a
// single quote inside closed, escaped and opened again.
func TestShellWord(t *testing.T) {
	for in, want := range map[string]string{
		"tcp://engine.example:2376": "tcp://engine.example:2376",
		"/home/u/my docker":         "'/home/u/my docker'",
		"it's":                      `'it'\''s'`,
		"":                          "''",
		"$(rm -rf /)":               "'$(rm -rf /)'",
	} {
		if got := shellWord(in); got != want {
			t.Errorf("shellWord(%q) = %s; want %s", in, got, want)
		}
	}
}

// TestAStepRefusesAnEngineThatAllowsMounts pins WrapStep's check of the engine before
// anything of the step is made: a command other than docker, a Docker engine that
// reports no seccomp, an engine's default runtime that step-runtimes.json does not list,
// and a run's runtime that StepRunRuntimes does not list are refused with the fix first;
// seccomp with a listed default runtime passes, under a run's runtime that
// StepRunRuntimes lists, and the engine is asked once per run.
func TestAStepRefusesAnEngineThatAllowsMounts(t *testing.T) {
	const fix = "Run steps on an engine with seccomp on and a default runtime that steps support.\n"
	const seccomp = `["name=apparmor","name=seccomp,profile=unconfined"]`
	for name, c := range map[string]struct {
		command, runtime, info, want string
	}{
		"runc":                              {"", "", seccomp + "\nrunc\n", ""},
		"containerd's runc":                 {"", "", seccomp + "\nio.containerd.runc.v2\n", ""},
		"crun":                              {"", "", seccomp + "\ncrun\n", ""},
		"crun run on a sysbox-runc default": {"", "crun", seccomp + "\nsysbox-runc\n", fix + `The engine's default runtime is "sysbox-runc"; steps run only under runc, io.containerd.runc.v2, crun.`},
		"sysbox-runc run on a runc default": {"", "sysbox-runc", seccomp + "\nrunc\n", ""},
		"no seccomp":                        {"", "", `["name=cgroupns"]` + "\nrunc\n", fix + "The engine reports no seccomp, so a step could mount over its read-only places."},
		"another default runtime":           {"", "", seccomp + "\nsysbox-runc\n", fix + `The engine's default runtime is "sysbox-runc"; steps run only under runc, io.containerd.runc.v2, crun.`},
		"runsc run on a runc default":       {"", "runsc", seccomp + "\nrunc\n", "Run steps in an image with a runtime that steps support.\n" + `The run's runtime is "runsc". Steps run in an image that sets no runtime or one of runc, io.containerd.runc.v2, crun, sysbox-runc.`},
		"podman":                            {"/usr/bin/podman", "", "", "Use the docker command for a run with steps: the wall's command is podman."},
		"nerdctl":                           {"nerdctl", "", "", "Use the docker command for a run with steps: the wall's command is nerdctl."},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, info: c.info}
			d := &Docker{Command: c.command, Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, NestArgs: []string{"nest"}, sys: rec}
			enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1", Runtime: c.runtime})
			if err != nil {
				t.Fatal(err)
			}
			defer enc.Close(context.Background())
			e := enc.(*dockerEnclosure)
			l := stepLaunch()
			l.CA = nil
			for range 2 {
				_, err = e.WrapStep(context.Background(), l)
				if err == nil {
					if _, err := e.UnwrapStep(context.Background(), time.Second); err != nil {
						t.Fatal(err)
					}
				}
			}
			created := slices.ContainsFunc(rec.lines, func(l string) bool { return strings.Contains(l, " create --name qory-"+runID+"-step ") })
			asked := 0
			for _, l := range rec.lines {
				if strings.Contains(l, " info --format ") {
					asked++
				}
			}
			switch {
			case c.want == "" && (err != nil || !created || asked != 1):
				t.Fatalf("the step: %v, created %v, the engine asked %d times", err, created, asked)
			case c.want != "" && (err == nil || err.Error() != c.want || created):
				t.Fatalf("the step: %v, created %v; want %q", err, created, c.want)
			}
		})
	}
}

// TestStepDataDirIsOnThisMachine pins StepDataDir: the engine's DockerRootDir from the
// engine check's docker info, when it is a folder on this machine, and "" when it is
// missing here, as on Docker Desktop or with a remote daemon, or not reported.
func TestStepDataDirIsOnThisMachine(t *testing.T) {
	const seccomp = `["name=seccomp,profile=builtin"]` + "\nrunc\n"
	root := t.TempDir()
	for name, c := range map[string]struct{ info, want string }{
		"on this machine": {seccomp + root + "\n", root},
		"missing here":    {seccomp + "/var/lib/no-such-docker\n", ""},
		"not reported":    {seccomp, ""},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, info: c.info}
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
			enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
			if err != nil {
				t.Fatal(err)
			}
			defer enc.Close(context.Background())
			e := enc.(*dockerEnclosure)
			l := stepLaunch()
			l.CA = nil
			if _, err := e.WrapStep(context.Background(), l); err != nil {
				t.Fatal(err)
			}
			if got := e.StepDataDir(); got != c.want {
				t.Errorf("StepDataDir %q, want %q", got, c.want)
			}
		})
	}
}

// TestStepSizeReadsTheWritableLayer pins StepSize: docker inspect --size of the step
// container, its SizeRw as a number, and 0 for an engine that prints none.
func TestStepSizeReadsTheWritableLayer(t *testing.T) {
	for out, want := range map[string]int64{"1234\n": 1234, "<no value>\n": 0, "\n": 0} {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, stepSize: out}
		d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
		enc, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
		if err != nil {
			t.Fatal(err)
		}
		n, err := enc.(*dockerEnclosure).StepSize(context.Background())
		if err != nil || n != want {
			t.Errorf("StepSize for %q: %d, %v; want %d", out, n, err, want)
		}
		if !slices.Contains(rec.lines, "docker inspect --type container --size --format '{{.SizeRw}}' qory-"+runID+"-step") {
			t.Errorf("the commands %q", rec.lines)
		}
		enc.Close(context.Background())
	}
}
