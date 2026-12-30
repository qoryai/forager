package wall

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/link"
)

// AppAlias is the name a step container reaches the app container by on the inside
// network, such as qory-app:8080.
const AppAlias = "qory-app"

// appWorkspace is where the app container has the files [dockerEnclosure.CopyApp]
// copies in, and its working directory.
const appWorkspace = "/workspace"

// app is the name of the run's app container.
func (e *dockerEnclosure) app() string { return e.base + "-app" }

// CreateApp creates the app container with docker create and returns the docker start
// --attach that starts it, on the pipes of whoever starts it, with no input. It has no
// --rm: docker start --attach would end only after the engine removed the container and
// its volumes, and [dockerEnclosure.AppEnded] and [dockerEnclosure.AppRefused] read the
// container after it ended. The container is of the run's image, which must have Docker:
// under the run's runtime, as the enclosure's root with no new privileges and an init, the daemon's store a volume of
// the run's, on the inside network alone with the alias [AppAlias], with the helper, with l.CA the
// bundle and the copies of the trust stores, [dockerEnclosure.appTrustMounts],
// and the copies of /etc/passwd and /etc/group; no other place of this machine. Its environment, through a file, is l.Env, then the relay's proxy
// variables with no password and, with l.CA, the variables that point at the bundle; a
// value with a line break goes through a second file, which the helper sets before
// l.Command, [dockerEnclosure.envFiles]. Its entrypoint is the helper with NestArgs: nest starts the daemon, with
// [dockerEnclosure.appFilter] behind the agent's filter for [appWorkspace], pulls each of
// pull and, when there were any, starts the daemon again, and waits for the start file that
// [dockerEnclosure.CopyApp] copies in after the files; it then gives [appWorkspace] to
// the wall's user and runs l.Command and l.Args as that user there. Only l.Command,
// l.Args, l.Env, l.CA, l.Limits, l.Proxy, l.ProxyToken and l.ProxyPeer are read. It
// starts the relay and runs the run's first use of the enclosure when neither ran.
// After an error the container may exist: call RemoveApp. While the container may
// exist, WrapStep adds AppAlias to the step container's NO_PROXY and no_proxy.
func (e *dockerEnclosure) CreateApp(ctx context.Context, l Launch, pull []string) (Launch, error) {
	if !e.req.Docker || len(e.d.NestArgs) == 0 {
		return Launch{}, errors.New("wall docker: the app container needs a run whose image has Docker and the helper's NestArgs")
	}
	helper, err := mount(e.d.Helper, HelperPath, true)
	if err != nil {
		return Launch{}, err
	}
	limits, err := limits(l.Limits)
	if err != nil {
		return Launch{}, err
	}
	env := append([]string(nil), l.Env...)
	env = append(env, link.ProxyEnv(relayURL(""))...)
	if len(l.CA) > 0 {
		for _, n := range e.d.SetsWithAuthority() {
			env = append(env, n+"="+BundlePath)
		}
	}
	envFile, lines, err := e.envFiles("app-env", env)
	if err != nil {
		return Launch{}, err
	}
	linesBind, err := linesMount(lines)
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
	users, err := e.userMounts(ctx, "app", l, true)
	if err != nil {
		return Launch{}, err
	}
	cpus, err := e.cpuMounts(ctx, "app", e.req.Runtime, l)
	if err != nil {
		return Launch{}, err
	}
	options, filter := e.appFilter()
	create := []string{"create", "--name", e.app(), "--label", e.label(), "--network", e.inside(), "--network-alias", AppAlias}
	if e.req.Runtime != "" {
		create = append(create, "--runtime", e.req.Runtime)
	}
	// As the agent's container with nested Docker: the daemon needs the enclosure's root,
	// and nest drops to the wall's user before the app's command.
	create = append(create, "--user", "0:0", "--security-opt", "no-new-privileges", "--init", "--mount", "type=volume,dst="+nestStore)
	create = append(create, options...)
	create = append(create, "--no-healthcheck")
	create = append(create, limits...)
	create = append(create, cpus...)
	create = append(create, "--env-file", envFile, "--workdir", appWorkspace, "--mount", helper)
	if bundle != "" {
		create = append(create, "--mount", bundle)
	}
	for _, m := range users {
		create = append(create, "--mount", m)
	}
	create = append(create, linesBind...)
	create = append(create, e.appTrustMounts(create)...)
	create = append(create, e.neverPull()...)
	create = append(create, "--entrypoint", HelperPath, e.req.Image)
	create = append(create, e.d.NestArgs...)
	create = append(create, filter...)
	create = append(create, e.nestUser()...)
	create = append(create, "--own", appWorkspace, "--hold", appStart)
	for _, p := range pull {
		create = append(create, "--pull", p)
	}
	create = append(create, "--")
	create = append(create, e.withLines(lines, l.Command)...)
	create = append(create, l.Args...)
	if rm := []string{"rm", "--force", "--volumes", e.app()}; !slices.ContainsFunc(e.made, func(c []string) bool { return slices.Equal(c, rm) }) {
		e.made = append(e.made, rm)
	}
	e.appUp = true
	made, cancel := context.WithTimeout(ctx, relayWait)
	out, err := e.docker(made, create...)
	cancel()
	if err != nil {
		return Launch{}, e.unpulled(e.req.Image, out, err)
	}
	cli := accesskey.WithoutVariables(os.Environ())
	if e.env != nil {
		cli = withSelection(cli, e.env)
	}
	return Launch{Command: e.command(), Args: []string{"start", "--attach", e.app()}, Env: cli}, nil
}

// appPoll is how often [dockerEnclosure.AppPulled] reads the app container's state while
// it is created and not running yet.
const appPoll = 100 * time.Millisecond

// AppPulled waits until the app container runs, then waits, with docker exec as the
// enclosure's root, for the results nest writes once it pulled the images and started
// the daemon again, and returns them. Call it after the launch of CreateApp started,
// before CopyApp: no file of the app is in the container yet. A container in any state
// but created or running, or one that is gone, is an error: the launch ended.
func (e *dockerEnclosure) AppPulled(ctx context.Context) ([]AppPull, error) {
	// docker start returns to its caller before the container runs, and an exec into a
	// container that does not run fails at once.
	for {
		out, err := e.docker(ctx, "inspect", "--type", "container", "--format", "{{.State.Status}}", e.app())
		if err != nil {
			return nil, err
		}
		state := strings.TrimSpace(string(out))
		if state == "running" {
			break
		}
		if state != "created" {
			return nil, fmt.Errorf("wall docker: the app container is %s, not running", accesskey.ShownValue(state, false))
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(appPoll):
		}
	}
	argv := append([]string{"exec", "--user", "0:0", e.app(), HelperPath}, e.d.NestArgs...)
	return e.appPulls(ctx, append(argv, "--wait", appPulled))
}

// PullApp pulls each of pull through the app container's daemon, with a docker exec as
// the enclosure's root of nest's --pull, and returns the results in order, up to the
// first that failed. Call it after AppPulled, before CopyApp.
func (e *dockerEnclosure) PullApp(ctx context.Context, pull []string) ([]AppPull, error) {
	argv := append([]string{"exec", "--user", "0:0", e.app(), HelperPath}, e.d.NestArgs...)
	for _, p := range pull {
		argv = append(argv, "--pull", p)
	}
	return e.appPulls(ctx, argv)
}

// appPulls runs the docker command argv and reads the pulls' results from the last line
// it prints.
func (e *dockerEnclosure) appPulls(ctx context.Context, argv []string) ([]AppPull, error) {
	out, err := e.docker(ctx, argv...)
	if err != nil {
		return nil, err
	}
	var pulls []AppPull
	if err := json.Unmarshal([]byte(lastLine(out)), &pulls); err != nil {
		return nil, fmt.Errorf("wall docker: the app container's pulls %s: %w", accesskey.ShownValue(lastLine(out), false), err)
	}
	return pulls, nil
}

// CopyApp copies what dir holds into [appWorkspace] of the app container, and then the
// start file, so nest starts the app's command. Each copy is a tar on the standard input
// of a docker exec, as the enclosure's root, of nest's --copy, which keeps a link as a
// link and writes nothing outside its folder. The start file goes only after the files
// were all copied. docker cp cannot write into a container that runs under sysbox-runc
// once the engine keeps its images in containerd (nestybox/sysbox#1017).
func (e *dockerEnclosure) CopyApp(ctx context.Context, dir string) error {
	pr, pw := io.Pipe()
	written := make(chan error, 1)
	go func() {
		err := writeTree(pw, filepath.Clean(dir))
		pw.CloseWithError(err)
		written <- err
	}()
	_, err := e.appCopy(ctx, appWorkspace, pr)
	// A copy that ended before it read the whole tar leaves the writer with
	// io.ErrClosedPipe, and its own error is the one to show.
	pr.Close()
	if werr := <-written; werr != nil && !errors.Is(werr, io.ErrClosedPipe) {
		return fmt.Errorf("wall docker: the app's files: %w", accesskey.ShownError(werr))
	}
	if err != nil {
		return err
	}
	var start bytes.Buffer
	w := tar.NewWriter(&start)
	if err := w.WriteHeader(&tar.Header{Name: filepath.Base(appStart), Typeflag: tar.TypeReg, Mode: 0o600, ModTime: time.Now()}); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_, err = e.appCopy(ctx, filepath.Dir(appStart), &start)
	return err
}

// appCopy runs nest's --copy into dir of the app container with tree, a tar, on its
// standard input.
func (e *dockerEnclosure) appCopy(ctx context.Context, dir string, tree io.Reader) ([]byte, error) {
	argv := append([]string{e.command(), "exec", "--interactive", "--user", "0:0", e.app(), HelperPath}, e.d.NestArgs...)
	argv = append(argv, "--copy", dir)
	out, err := e.sys.input(ctx, argv, e.env, tree)
	if err != nil {
		return out, fmt.Errorf("wall docker: docker exec %s: %w: %s", accesskey.ShownValue(dir, false), accesskey.ShownError(err), accesskey.ShownValue(e.withoutLogins(string(bytes.TrimSpace(out))), false))
	}
	return out, nil
}

// writeTree writes what dir holds to w as a tar, as docker cp of dir/. would: folders,
// files and links, each link as a link, names relative to dir. Any other kind of entry
// is an error.
func writeTree(w io.Writer, dir string) error {
	tw := tar.NewWriter(w)
	root := dir + string(filepath.Separator) + "."
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil || rel == "." {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		var link string
		switch {
		case info.Mode().IsDir(), info.Mode().IsRegular():
		case info.Mode()&fs.ModeSymlink != 0:
			if link, err = os.Readlink(p); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s is not a folder, a file or a link", accesskey.ShownValue(rel, true))
		}
		h, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		h.Name = filepath.ToSlash(rel)
		if info.IsDir() {
			h.Name += "/"
		}
		h.Uid, h.Gid, h.Uname, h.Gname = 0, 0, "", ""
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

// AppRefused is the text of the last request of the app's docker command that the filter
// refused, such as "qory: --privileged is not allowed in this session"; "" when it
// refused none, or the container has no filter. output is the end of the output of an app
// that ended, "" otherwise: a build's refusal in it comes first, [buildRefused]. Call it
// before RemoveApp, also after the container ended.
func (e *dockerEnclosure) AppRefused(ctx context.Context, output string) (string, error) {
	if _, filter := e.appFilter(); filter == nil {
		return "", nil
	}
	if buildRefused(output) {
		return "qory: the machine's network is not allowed in this session", nil
	}
	b, _, err := e.copyOut(ctx, e.app(), nestRefused)
	if err != nil {
		return "", fmt.Errorf("wall docker: what the app's Docker refused: %w", err)
	}
	return string(b), nil
}

// buildRefused reports whether output holds the refusal of a build on the host's network,
// which does not come from the filter: BuildKit's, under [nestDaemonSettings], in
// util/entitlements of moby/buildkit v0.33.0, which Docker 29.8.1 has, for docker build
// --network=host and for RUN --network=host; or, for build.network of docker compose,
// that of docker buildx bake, in bake/entitlements.go of docker/buildx v0.37.2.
func buildRefused(output string) bool {
	return strings.Contains(output, "network.host is not allowed") ||
		strings.Contains(output, `additional privileges requested: pass "--allow=network.host`)
}

// AppAddr is the app container's IPv4 address on the inside network, read with docker
// inspect.
func (e *dockerEnclosure) AppAddr(ctx context.Context) (string, error) {
	format := fmt.Sprintf("{{json (index .NetworkSettings.Networks %q)}}", e.inside())
	out, err := e.docker(ctx, "inspect", "--type", "container", "--format", format, e.app())
	if err != nil {
		return "", err
	}
	var endpoint struct{ IPAddress string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &endpoint); err != nil || net.ParseIP(endpoint.IPAddress) == nil {
		return "", fmt.Errorf("wall docker: the app container has no IPv4 address on the inside network: %s", accesskey.ShownValue(strings.TrimSpace(string(out)), false))
	}
	return endpoint.IPAddress, nil
}

// DialApp returns once a connection to addr:port opens from inside the app container:
// a docker exec as the wall's user of nest's --dial, which ends with ctx.
func (e *dockerEnclosure) DialApp(ctx context.Context, addr string, port int) error {
	argv := append([]string{"exec", "--user", e.user, e.app(), HelperPath}, e.d.NestArgs...)
	_, err := e.docker(ctx, append(argv, "--dial", net.JoinHostPort(addr, strconv.Itoa(port)))...)
	return err
}

// AppEnded reads the app container's state with one docker inspect: nil while it runs,
// else how it ended. A container that is neither running nor ended is an error, and so
// is one that is gone.
func (e *dockerEnclosure) AppEnded(ctx context.Context) (*StepExit, error) {
	out, err := e.docker(ctx, "inspect", "--type", "container", "--format", exitFormat, e.app())
	if err != nil {
		return nil, err
	}
	exit, err := stepExit("app", string(out))
	if err != nil {
		return nil, err
	}
	switch state, _, _ := strings.Cut(strings.TrimSpace(string(out)), " "); state {
	case "running":
		return nil, nil
	case "exited", "dead":
		return &exit, nil
	default:
		return nil, fmt.Errorf("wall docker: the app container is %s, neither running nor ended", accesskey.ShownValue(state, false))
	}
}

// RemoveApp removes the app container, within closeWait, as RemoveSetup removes the
// setup container: a container that is gone is not an error, and any other failure
// matches [ErrContainerKept] and keeps it for a later call or Close.
func (e *dockerEnclosure) RemoveApp(ctx context.Context) error {
	if err := e.removeContainer(ctx, e.app(), noSuchContainer); err != nil {
		return err
	}
	e.appUp = false
	return nil
}

// appNoProxy is env with [AppAlias] added to the value of each NO_PROXY and no_proxy.
func appNoProxy(env []string) []string {
	out := make([]string, len(env))
	for i, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		if name == "NO_PROXY" || name == "no_proxy" {
			kv += "," + AppAlias
			if value == "" {
				kv = name + "=" + AppAlias
			}
		}
		out[i] = kv
	}
	return out
}
