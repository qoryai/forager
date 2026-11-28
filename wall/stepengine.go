package wall

import (
	"bytes"
	"context"
	_ "embed" // step-runtimes.json
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/qoryai/forager/accesskey"
)

// stepRuntimesJSON is step-runtimes.json: the engine default runtimes under which a step
// container's binds hold, since each applies the seccomp profile the wall pins. A
// runtime joins the list as data, with no change to the code.
//
//go:embed step-runtimes.json
var stepRuntimesJSON []byte

// stepRuntimes are the names of step-runtimes.json's default_runtimes.
var stepRuntimes = func() []string {
	var f struct {
		DefaultRuntimes []string `json:"default_runtimes"`
	}
	if err := json.Unmarshal(stepRuntimesJSON, &f); err != nil || len(f.DefaultRuntimes) == 0 {
		panic("wall: step-runtimes.json has no default_runtimes")
	}
	return f.DefaultRuntimes
}()

// stepEngineFix is the first line of each refusal of [dockerEnclosure.stepEngine].
const stepEngineFix = "Run steps on an engine with seccomp on and runc or crun as its default runtime."

// stepEngineInfo is the format that makes docker info print the engine's security
// options as JSON on one line and its default runtime on the next.
const stepEngineInfo = `{{json .SecurityOptions}}{{"\n"}}{{.DefaultRuntime}}`

// stepEngine refuses an engine on which a step could mount over its read-only places:
// a command other than docker, whose engine information is not checked yet; a Docker
// engine that reports no seccomp, where the pinned profile does not apply; and one whose
// runtime for the step, the run's or else the engine's default, step-runtimes.json does
// not list. It asks the engine once per run, and
// runs before anything of the step is made.
func (e *dockerEnclosure) stepEngine(ctx context.Context) error {
	if e.stepEngineOK {
		return nil
	}
	if name := e.d.Name(); name != "docker" {
		return fmt.Errorf("%s\nForager checks this on Docker only, and the wall's command is %s.", stepEngineFix, accesskey.ShownValue(name, false))
	}
	out, err := e.sys.run(ctx, []string{e.command(), "info", "--format", stepEngineInfo}, e.env)
	if err != nil {
		if said := bytes.TrimSpace(out); len(said) > 0 {
			err = fmt.Errorf("%w: %s", accesskey.ShownError(err), accesskey.ShownValue(string(said), false))
		}
		return fmt.Errorf("wall docker: docker info: %w", accesskey.ShownError(err))
	}
	options, runtime, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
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
	which := "The engine's default runtime"
	if runtime = strings.TrimSpace(runtime); e.req.Runtime != "" {
		which, runtime = "The run's runtime", e.req.Runtime
	}
	if !slices.Contains(stepRuntimes, runtime) {
		return fmt.Errorf("%s\n%s is %s; steps run only under %s.", stepEngineFix, which,
			accesskey.ShownValue(runtime, true), strings.Join(stepRuntimes, ", "))
	}
	e.stepEngineOK = true
	return nil
}
