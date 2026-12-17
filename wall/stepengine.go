package wall

import (
	"bytes"
	"context"
	_ "embed" // step-runtimes.json
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/qoryai/forager/accesskey"
)

// stepRuntimesJSON is step-runtimes.json: the runtimes under which the binds of a step
// container stay in place, since each applies the seccomp profile the wall pins. A
// runtime joins the list as data, with no change to the code.
//
//go:embed step-runtimes.json
var stepRuntimesJSON []byte

// StepRuntimes are the runtimes a step container may run under, step-runtimes.json's
// default_runtimes. A step runs under the engine's default runtime, which the wall
// checks against them.
func StepRuntimes() []string { return slices.Clone(stepRuntimes) }

// StepRunRuntimes are the runtimes a run's image may set for a run with steps:
// [StepRuntimes] and step-runtimes.json's run_runtimes, such as sysbox-runc. The
// session and the wall refuse a step in a run under any other runtime.
func StepRunRuntimes() []string { return slices.Clone(stepRunRuntimes) }

// stepRuntimes are the names of step-runtimes.json's default_runtimes, and
// stepRunRuntimes those and its run_runtimes.
var stepRuntimes, stepRunRuntimes = func() ([]string, []string) {
	var f struct {
		DefaultRuntimes []string `json:"default_runtimes"`
		RunRuntimes     []string `json:"run_runtimes"`
	}
	if err := json.Unmarshal(stepRuntimesJSON, &f); err != nil || len(f.DefaultRuntimes) == 0 {
		panic("wall: step-runtimes.json has no default_runtimes")
	}
	return f.DefaultRuntimes, append(slices.Clone(f.DefaultRuntimes), f.RunRuntimes...)
}()

// stepEngineFix is the first line of the refusals of [dockerEnclosure.stepEngine] that
// docker info answers.
const stepEngineFix = "Run steps on an engine with seccomp on and a default runtime that steps support."

// stepEngineInfo is the format that makes docker info print the engine's security
// options as JSON on one line, its default runtime on the next, and the folder where it
// keeps containers' writable layers, DockerRootDir, on the third.
const stepEngineInfo = `{{json .SecurityOptions}}{{"\n"}}{{.DefaultRuntime}}{{"\n"}}{{.DockerRootDir}}`

// stepEngine refuses an engine on which a step could mount over its read-only places:
// a command other than docker, whose engine information is not checked yet; a Docker
// engine that reports no seccomp, where the pinned profile does not apply; and one whose
// default runtime, under which the step runs, step-runtimes.json does not list. It also
// refuses a run's runtime that [StepRunRuntimes] does not list, such as runsc. It asks
// the engine once per run, and runs before anything of the step is made.
func (e *dockerEnclosure) stepEngine(ctx context.Context) error {
	if e.stepEngineOK {
		return nil
	}
	if name := e.d.Name(); name != "docker" {
		return fmt.Errorf("Use the docker command for a run with steps: the wall's command is %s.", accesskey.ShownValue(name, false))
	}
	out, err := e.sys.run(ctx, []string{e.command(), "info", "--format", stepEngineInfo}, e.env)
	if err != nil {
		if said := bytes.TrimSpace(out); len(said) > 0 {
			err = fmt.Errorf("%w: %s", accesskey.ShownError(err), accesskey.ShownValue(string(said), false))
		}
		return fmt.Errorf("wall docker: docker info: %w", accesskey.ShownError(err))
	}
	options, rest, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	runtime, dataDir, _ := strings.Cut(rest, "\n")
	var opts []string
	if err := json.Unmarshal([]byte(options), &opts); err != nil {
		return fmt.Errorf("wall docker: docker info printed security options that are not a JSON list: %s", accesskey.ShownValue(options, false))
	}
	seccomp := slices.ContainsFunc(opts, func(o string) bool {
		name, _, _ := strings.Cut(o, ",")
		return name == "name=seccomp"
	})
	if !seccomp {
		return fmt.Errorf("%s\nThe engine reports no seccomp, so a step could mount over its read-only places.", stepEngineFix)
	}
	if e.req.Runtime != "" && !slices.Contains(stepRunRuntimes, e.req.Runtime) {
		return fmt.Errorf("Run steps in an image with a runtime that steps support.\n"+
			"The run's runtime is %s. Steps run in an image that sets no runtime or one of %s.",
			accesskey.ShownValue(e.req.Runtime, true), strings.Join(stepRunRuntimes, ", "))
	}
	if runtime = strings.TrimSpace(runtime); !slices.Contains(stepRuntimes, runtime) {
		return fmt.Errorf("%s\nThe engine's default runtime is %s; steps run only under %s.", stepEngineFix,
			accesskey.ShownValue(runtime, true), strings.Join(stepRuntimes, ", "))
	}
	e.stepEngineOK = true
	// On Docker Desktop and with a remote daemon, the folder is on the daemon's disk, not
	// on this machine's, where it is then missing as a rule, and is skipped.
	if dataDir = strings.TrimSpace(dataDir); filepath.IsAbs(dataDir) {
		if info, err := os.Stat(dataDir); err == nil && info.IsDir() {
			e.stepDataDir = dataDir
		}
	}
	return nil
}

// StepDataDir is the folder where the engine keeps the step container's writable layer,
// DockerRootDir as docker info reports it, once WrapStep checked the engine; "" when this
// machine has no such folder, as on Docker Desktop or with a remote daemon.
func (e *dockerEnclosure) StepDataDir() string { return e.stepDataDir }
