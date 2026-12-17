package wall

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/link"
)

// StepWrapper is an enclosure that runs a step: a caller's command in a step container,
// a new container of the run's image on the inside network, whose only way out is the
// relay. The session marks every connection of the relay while a step container may run,
// so the gateway's proxy applies the run's allow list to its requests and records them,
// sets no credential on them but one with steps read on an exact GET or HEAD, and
// returns 403 for its run API requests. A step container gets no nested Docker daemon,
// no hook socket, no home and no transcript.
type StepWrapper interface {
	// WrapStep creates the step container and returns the launch that starts it and
	// attaches to its output, on the pipes of whoever starts it and with no input. Only
	// l.Command, l.Args, l.Env, l.Dir, l.Proxy, l.CA, l.Mounts and l.Limits are read:
	// l.Command is the container's entrypoint, inside the image. After an error the
	// container may exist: call UnwrapStep.
	WrapStep(ctx context.Context, l Launch) (Launch, error)
	// UnwrapStep stops the step container, with SIGTERM and then SIGKILL after grace
	// when its command still runs, reads how it ended, and removes it, as
	// [Enclosure.Close] would, returning once the engine removed it. A container that is
	// gone is not an error, and returns the zero StepExit. A failed removal matches
	// [ErrContainerKept]: the container may still run, and Close tries again.
	UnwrapStep(ctx context.Context, grace time.Duration) (StepExit, error)
	// StepSize is the bytes the step container wrote to its writable layer, outside its
	// binds, as the engine reports them; 0 when the engine reports none. The session
	// reads it while the step runs to stop a step that writes too much.
	StepSize(ctx context.Context) (int64, error)
	// StepDataDir is the folder on this machine where the engine keeps the step
	// container's writable layer, after WrapStep; "" when the engine's disk is not this
	// machine's, as on Docker Desktop or with a remote daemon. The session checks the free
	// space there too, since a file the step deletes and keeps open in its writable layer
	// is in no count of bytes.
	StepDataDir() string
	// Kept lists the run's containers whose last removal failed and that may still run:
	// the agent's, After's, the setup container or the step container. The relay, which
	// binds the helper alone, is not listed.
	Kept() []KeptContainer
}

// KeptContainer is a container of the run whose last removal failed.
type KeptContainer struct {
	// Name is the container's name.
	Name string
	// Remove is the command line that removes the container on this machine, for a
	// person to run.
	Remove string
}

// StepExit is how a step container ended, as the engine reports it.
type StepExit struct {
	// Started is true when the container's command started.
	Started bool
	// ExitCode is the exit status of the container's init: the command's, or 128+N when
	// signal N ended the command.
	ExitCode int
	// OOMKilled is true when the kernel ended a process of the container for lack of
	// memory.
	OOMKilled bool
}

// step is the name of the run's step container.
func (e *dockerEnclosure) step() string { return e.base + "-step" }

// WrapStep creates the step container with docker create, as WrapAfter's container
// starts: on the inside network, from the run's image under the engine's default
// runtime, as the wall's user with no capability and none to gain, with the launch's
// mounts at their paths or their Targets, the working directory, with l.CA the bundle,
// and the launch's limits; the helper is not mounted, since nothing in the step
// container runs it. Its environment is the proxy variables, set to the relay's address
// with no password, with [AppAlias] in NO_PROXY and no_proxy while the app container may
// run, and, with l.CA, the variables that point at the bundle, through a file, and then
// l.Env. Each name of l.Env is an --env NAME of docker create, and its value is in the
// environment docker create runs with, so no value of l.Env is in a file or an argument.
// An entry of l.Env that is not NAME=value is refused. It has no --rm, so UnwrapStep
// reads its exit before it removes it, and no hook socket. With nested Docker it has no
// root, no daemon, no store volume and no IPv6 sysctl. It pins the engine's built-in
// seccomp profile. The entrypoint is l.Command. Before anything starts, it refuses an
// engine on which a step could mount,
// [dockerEnclosure.stepEngine], and a mount whose Target goes through a symbolic link in
// the image, [dockerEnclosure.targetLinks], as Wrap does. It starts the relay and runs
// the run's first use of the enclosure when neither ran, and binds the copies of
// /etc/passwd and /etc/group, as Wrap does, and returns docker start --attach of the
// container.
func (e *dockerEnclosure) WrapStep(ctx context.Context, l Launch) (Launch, error) {
	if err := e.stepEngine(ctx); err != nil {
		return Launch{}, err
	}
	l.Socket = ""
	mounts, dir, err := e.mounts(l)
	if err != nil {
		return Launch{}, err
	}
	// As for the agent's container: a Target through a symbolic link in the image could
	// put the bind over another mount.
	if err := e.targetLinks(ctx, l, "the step container"); err != nil {
		return Launch{}, err
	}
	limits, err := limits(l.Limits)
	if err != nil {
		return Launch{}, err
	}
	// A bare name in --env would give the step the value of docker create's variable of
	// that name, this machine's.
	var names []string
	for _, kv := range l.Env {
		name, _, _ := strings.Cut(kv, "=")
		if !envShape.MatchString(kv) {
			return Launch{}, fmt.Errorf("wall docker: the environment entry %s is not NAME=value", accesskey.ShownName(name, true))
		}
		names = append(names, "--env", name)
	}
	var env []string
	proxy := link.ProxyEnv(relayURL(""))
	if e.appUp {
		// The step reaches the app container directly on the inside network: the
		// gateway's proxy does not reach that network.
		proxy = appNoProxy(proxy)
	}
	env = append(env, proxy...)
	if len(l.CA) > 0 {
		for _, n := range e.d.SetsWithAuthority() {
			env = append(env, n+"="+BundlePath)
		}
	}
	envFile, err := e.envFile("step-env", env)
	if err != nil {
		return Launch{}, err
	}
	if err := e.StartRelay(ctx, l); err != nil {
		return Launch{}, err
	}
	bundle, err := e.firstUse(ctx, l.CA)
	if err != nil {
		return Launch{}, err
	}
	users, err := e.userMounts(ctx, "step", l, false)
	if err != nil {
		return Launch{}, err
	}
	// Under the engine's default runtime, which stepEngine checked, not the run's: a
	// runtime such as sysbox-runc lets a process in the container mount.
	create := []string{"create", "--name", e.step(), "--label", e.label(), "--network", e.inside()}
	create = append(create, e.hardening()...)
	// The engine's built-in seccomp profile, whatever profile the daemon sets for other
	// containers: it refuses mount and unshare to a process with no capability, so the
	// step cannot mount over its read-only places.
	create = append(create, "--security-opt", "seccomp=builtin", "--no-healthcheck")
	if !e.req.Docker {
		// As After's container, which follows the agent's.
		create = append(create, "--sysctl", "net.ipv6.conf.default.disable_ipv6=1")
	}
	create = append(create, limits...)
	create = append(create, "--env-file", envFile)
	create = append(create, names...)
	create = append(create, "--workdir", l.Dir)
	for _, m := range mounts {
		create = append(create, "--mount", m)
	}
	if bundle != "" {
		create = append(create, "--mount", bundle)
	}
	for _, m := range users {
		create = append(create, "--mount", m)
	}
	create = append(create, e.neverPull()...)
	create = append(create, "--entrypoint", l.Command, e.req.Image)
	create = append(create, l.Args...)
	if rm := []string{"rm", "--force", "--volumes", e.step()}; !slices.ContainsFunc(e.made, func(c []string) bool { return slices.Equal(c, rm) }) {
		e.made = append(e.made, rm)
	}
	cli := accesskey.WithoutVariables(os.Environ())
	if e.env != nil {
		cli = withSelection(cli, e.env)
	}
	made, cancel := context.WithTimeout(ctx, relayWait)
	var out []byte
	if len(l.Env) == 0 {
		out, err = e.docker(made, create...)
	} else {
		// The values of l.Env come after this machine's variables of the same names.
		out, err = e.dockerWith(made, slices.Concat(cli, l.Env), create...)
	}
	cancel()
	if err != nil {
		return Launch{}, e.unpulled(e.req.Image, out, err)
	}
	return Launch{Command: e.command(), Args: []string{"start", "--attach", e.step()}, Env: cli, Dir: dir}, nil
}

// UnwrapStep stops the step container with docker stop -t, reads its state with
// docker inspect and removes it with docker rm --force, within the stop's grace and
// closeWait. For a container that is gone it returns the zero StepExit and no error.
func (e *dockerEnclosure) UnwrapStep(ctx context.Context, grace time.Duration) (StepExit, error) {
	if !slices.ContainsFunc(e.made, func(c []string) bool { return slices.Equal(c, []string{"rm", "--force", "--volumes", e.step()}) }) {
		return StepExit{}, nil
	}
	stop, cancel := context.WithTimeout(ctx, grace+closeWait)
	defer cancel()
	seconds := strconv.Itoa(int(grace.Round(time.Second) / time.Second))
	var exit StepExit
	var readErr error
	if out, err := e.docker(stop, "stop", "-t", seconds, e.step()); err != nil && !noSuchContainer(string(out)) {
		readErr = err
	}
	if readErr == nil {
		out, err := e.docker(stop, "inspect", "--type", "container", "--format", "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}", e.step())
		switch {
		case err != nil && noSuchContainer(string(out)):
		case err != nil:
			readErr = err
		default:
			exit, readErr = stepExit(string(out))
		}
	}
	if err := e.removeContainer(ctx, e.step(), noSuchContainer); err != nil {
		return exit, err
	}
	return exit, readErr
}

// StepSize reads the step container's SizeRw with docker inspect --size: the bytes in
// its writable layer. An engine that prints no number for it reports 0.
func (e *dockerEnclosure) StepSize(ctx context.Context) (int64, error) {
	out, err := e.docker(ctx, "inspect", "--type", "container", "--size", "--format", "{{.SizeRw}}", e.step())
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || n < 0 {
		return 0, nil
	}
	return n, nil
}

// stepExit reads docker inspect's status, exit code and OOMKilled of the step container.
func stepExit(out string) (StepExit, error) {
	f := strings.Fields(out)
	if len(f) != 3 {
		return StepExit{}, fmt.Errorf("wall docker: the step container's state %s", accesskey.ShownValue(strings.TrimSpace(out), false))
	}
	code, err := strconv.Atoi(f[1])
	if err != nil {
		return StepExit{}, fmt.Errorf("wall docker: the step container's exit code %s", accesskey.ShownValue(f[1], false))
	}
	return StepExit{Started: f[0] != "created", ExitCode: code, OOMKilled: f[2] == "true"}, nil
}

// Kept lists the containers whose last removal failed, apart from the relays, in the
// order the removals failed, each with docker rm -f of its name as Remove. When the
// run's commands run with an engine selection, Remove starts with its variables, such
// as DOCKER_HOST=tcp://engine.example:2376, so it reaches the same engine. The selection
// has no password: [Docker.Engine] takes it out of DOCKER_HOST and CONTAINER_HOST.
func (e *dockerEnclosure) Kept() []KeptContainer {
	var prefix string
	for _, kv := range e.env {
		name, value, _ := strings.Cut(kv, "=")
		prefix += name + "=" + shellWord(accesskey.ShownValue(value, false)) + " "
	}
	var out []KeptContainer
	for _, name := range e.kept {
		if name != e.relay() && !strings.HasPrefix(name, e.relay()+"-") {
			out = append(out, KeptContainer{Name: name, Remove: prefix + shellWord(e.command()) + " rm -f " + name})
		}
	}
	return out
}

// shellWord is s as one word of a POSIX shell's command line: as it is when it has only
// letters, digits and the characters @%+=:,./_-, else in single quotes.
func shellWord(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@%+=:,./_-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
