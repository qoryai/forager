package wall

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/qoryai/forager/accesskey"
)

// Where things are inside an enclosure with a Docker of the agent's own.
const (
	// NestSocket is the inner daemon's socket, where a docker command looks first. It
	// is the only address the daemon listens on: never a port of the enclosure's
	// network, which the relay's side reaches.
	NestSocket = "/var/run/docker.sock"
	// NestLog is where the daemon's output goes, so it is not the session's.
	NestLog = "/var/log/qory-dockerd.log"
	// nestStore is the daemon's store, a volume of the run's.
	nestStore = "/var/lib/docker"
	// nestConfig is the agent's docker configuration, DOCKER_CONFIG, unless the
	// enclosure's environment has a non-empty DOCKER_CONFIG, the image's included: the
	// proxy for the containers the agent starts. It is the agent's alone, in a
	// directory of root's that the agent passes through.
	nestConfig = "/run/qory/docker"
)

// NestSets lists the variables [Nest] sets in the agent's environment for a run with
// nested Docker: DOCKER_CONFIG, the agent's docker configuration, unless the
// enclosure's environment has a non-empty DOCKER_CONFIG, the image's included.
func NestSets() []string { return []string{"DOCKER_CONFIG"} }

// nestWait is how long the daemon has to answer on its socket.
const nestWait = 2 * 60

// Nest is the program that starts an enclosure with a Docker of the agent's own. It
// runs as the enclosure's root, which the runtime maps to a user of the machine's that
// is not root: it starts dockerd on a socket of root's alone, in a session of its own so
// the terminal's signals do not reach it, with none of the run's environment but the
// proxy, and with BuildKit granting no build the host's network; starts the filter on
// [NestSocket], the only socket the agent reaches, in the agent's group with mode 0660;
// waits until the daemon answers through the filter; writes the agent's docker
// configuration, which sets the proxy for the containers the agent starts by its
// address, since they do not resolve its name; then starts the launch as the agent's
// user, with the run's environment and no capability, the bounding set included. Nest
// stays the launch's parent, as root, which the agent cannot signal or trace: it passes
// on the signals docker-init passes on, and when the launch ends it has the filter stop
// the containers the agent left running and hand back their binds, then exits with the
// launch's status. The session starts every walled launch through the helper's exec,
// session.Exec, so the process that waits for the runtime and measures the enclosure
// runs as the agent's user, with no capability. It returns only on an error.
//
// The filter passes a request on to the daemon only when the session allows it: no
// privileged container or exec, no namespace of the host's, no added capability, device,
// security option but no-new-privileges, or other runtime, and no bind but of a path in
// the working folder, read-only when it is or holds a read-only path. The filter binds
// each such path itself, opened without following a symbolic link, and the daemon gets
// that bind in its place. When a container the agent started ends, the filter gives the
// agent's user and group every entry in those binds that another user or group owns.
// When the launch ends, the filter stops the containers that still run, each with 3
// seconds before the daemon kills it, and hands back their binds before the enclosure
// ends.
//
// With --no-daemon it starts no daemon or filter and writes no docker configuration: it
// only drops every capability, becomes the agent's user and executes the launch. The
// wall starts each container of a run under sysbox-runc that has no daemon that way,
// since that runtime gives a container the full bounding set whatever the engine asks.
//
// Its arguments are --dir, the working folder, or --no-daemon, then --user, uid:gid or a
// name of the image's, then -- and the launch. Before --, --outer-userns gives the id of
// the user namespace of Forager's process: Nest refuses to start in that same namespace.
// The wall passes it under a runtime that gives each container a separate one. The
// caller's binary runs it in a hidden mode, as it runs [Relay]; Nest starts the filter by running the same binary again,
// with the arguments before Nest's and then --filter, --dir and the working folder, and
// --owner and the agent's uid:gid, so the arguments the binary passes to Nest are the
// last of its command line.
//
// The app container, session.Run.StartApp's, starts it without --no-daemon and with more
// arguments before --: --hold, the file it waits for before the launch; --own, the folder
// it gives to the agent's user then, without following a link; and --pull, once per image. With --dir, which the wall passes under a runtime
// whose container may share the pod's user namespace, it starts the filter for that
// folder on [NestSocket] and dockerd behind it, as for the agent, so the app has no way
// to the daemon's socket at any time. Without --dir it starts dockerd on [NestSocket]
// itself, in the agent's group with mode 0660, with no filter, since the container holds
// no place of the machine's but read-only ones. It pulls each image through the daemon,
// stops the daemon and its containerd and starts the daemon again, so no process keeps a
// registry's token, writes the pulls' results to /run/qory/app/pulled, and waits for the
// --hold file. It then drops every capability, becomes the agent's user and executes the
// launch, as with --no-daemon, but with the agent's docker configuration. Four
// more forms serve the host's docker exec into that container, each the whole argument
// list: --wait file prints the file once it exists; --dial host:port returns once a
// connection to that address opens; --pull image, once per image, pulls each
// through the daemon that runs and prints the results as --wait prints the pulls'; and
// --copy folder writes the tar on its standard input into that folder, which exists:
// folders, files and links, each link as a link, and nothing outside the folder. Each
// of the four exits 0 on success.
//
// One more form, --env-lines file -- command [args], starts the launch as the wall's
// user, after any other form: it reads the file, the container's values with a line
// break in [encodeLines]'s format, which the wall binds read-only, since an --env-file
// cannot hold them; sets each; and executes the command in its place, found in PATH as
// the environment then has it. For a file it cannot read or that is not in that format
// it returns an error and starts nothing.
//
// Experimental: see contracts/forager/v1/README.md §The wall.
func Nest(args []string) error {
	if len(args) >= 4 && args[0] == linesFlag && args[2] == "--" && args[3] != "" {
		return nestLines(args[1], args[3:])
	}
	if len(args) == 5 && args[0] == "--filter" && args[1] == "--dir" && args[3] == "--owner" {
		dir, err := workingFolder(args[2])
		if err != nil {
			return err
		}
		u, g, ok := strings.Cut(args[4], ":")
		uid, err1 := strconv.Atoi(u)
		gid, err2 := strconv.Atoi(g)
		if !ok || err1 != nil || err2 != nil || uid <= 0 || gid <= 0 {
			return fmt.Errorf("nest: the filter's owner %s is not uid:gid of a user that is not root", accesskey.ShownValue(args[4], false))
		}
		return nestServe(dir, nestOwner{uid, gid})
	}
	n, err := parseNest(args)
	if err != nil {
		return err
	}
	switch {
	case n.wait != "":
		return nestWaitFile(n.wait)
	case n.dial != "":
		return nestDial(n.dial)
	case n.pullOnly:
		return nestPullNow(n.pull)
	case n.copy != "":
		return nestCopy(n.copy)
	case n.dir == "":
		return nest(n, nil)
	}
	k := len(os.Args) - len(args)
	if k < 1 || !slices.Equal(os.Args[k:], args) {
		return errors.New("nest: its arguments are not the last of the command line, so it cannot start the filter")
	}
	filter := append(slices.Clone(os.Args[:k]), "--filter", "--dir", n.dir)
	return nest(n, filter)
}

// nestForwarded are the signals nest passes on to the launch: those docker-init passes
// on, as session.Exec does.
var nestForwarded = []os.Signal{
	syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGABRT, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGALRM,
	syscall.SIGTERM, syscall.SIGCONT, syscall.SIGTSTP, syscall.SIGTTIN, syscall.SIGTTOU, syscall.SIGWINCH,
}

// nestExitCode is the status nest exits with for the launch's, ws: the launch's exit
// code, or 128 and the signal that ended it, as docker-init gives.
func nestExitCode(ws syscall.WaitStatus) int {
	if ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ws.ExitStatus()
}

// noDaemon is the argument that makes [Nest] start no daemon.
const noDaemon = "--no-daemon"

// linesFlag is the argument of [Nest]'s form that sets the values of a file the wall
// wrote and executes the launch.
const linesFlag = "--env-lines"

// encodeLines is the file of the variables env, NAME=value each, as [nestLines] reads
// it: each variable and a NUL after it. A value may hold any byte but NUL, as a
// process's environment may.
func encodeLines(env []string) []byte {
	var b []byte
	for _, kv := range env {
		b = append(append(b, kv...), 0)
	}
	return b
}

// parseLines reads the file [encodeLines] wrote: NAME=value entries, each ended by a
// NUL. It refuses a file with no entry, one whose last entry has no NUL after it, and
// an entry that is not NAME=value.
func parseLines(b []byte) ([]string, error) {
	if len(b) == 0 || b[len(b)-1] != 0 {
		return nil, errors.New("nest: the file of values with a line break does not end with a NUL")
	}
	var env []string
	for _, kv := range strings.Split(string(b[:len(b)-1]), "\x00") {
		if !envShape.MatchString(kv) {
			name, _, _ := strings.Cut(kv, "=")
			return nil, fmt.Errorf("nest: the file of values with a line break has an entry %s that is not NAME=value", accesskey.ShownName(name, true))
		}
		env = append(env, kv)
	}
	return env, nil
}

// nestLines sets the variables of file, [parseLines]'s, in its environment and
// executes argv in its place. It returns only on an error.
func nestLines(file string, argv []string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("nest: reading the values with a line break: %w", accesskey.ShownError(err))
	}
	env, err := parseLines(b)
	if err != nil {
		return err
	}
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		if err := os.Setenv(name, value); err != nil {
			return fmt.Errorf("nest: setting %s: %w", accesskey.ShownName(name, false), err)
		}
	}
	program := accesskey.ShownValue(argv[0], false)
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return fmt.Errorf("nest: %s: not found or not run: %w", program, accesskey.ShownError(err))
	}
	return fmt.Errorf("nest: exec %s: %w", program, syscall.Exec(path, argv, os.Environ()))
}

// nestArgs are Nest's arguments, read.
type nestArgs struct {
	// daemon is false with --no-daemon; dir is --dir, the working folder.
	daemon bool
	dir    string
	// user is --user, argv the launch after --.
	user string
	argv []string
	// outer is --outer-userns, the id of the user namespace nest does not start in; ""
	// is no such check.
	outer string
	// hold, own and pull are the app container's: see [Nest].
	hold, own string
	pull      []string
	// wait, dial and copy are three forms of the host's docker exec; pullOnly is the
	// fourth, with the images in pull.
	wait, dial, copy string
	pullOnly         bool
}

// errNestArgs is the error of arguments Nest does not take.
var errNestArgs = errors.New("nest: want --dir folder or --no-daemon, then --user uid:gid -- command [args]; [--dir folder] --user uid:gid --hold file --own dir [--pull image]... -- command [args], each with --outer-userns id before --; --env-lines file -- command [args]; --wait file; --dial host:port; --copy folder; or --pull image [--pull image]...")

// parseNest reads Nest's arguments.
func parseNest(args []string) (nestArgs, error) {
	n := nestArgs{daemon: true}
	if len(args) == 2 && args[1] != "" {
		switch args[0] {
		case "--wait":
			n.wait = args[1]
			return n, nil
		case "--dial":
			n.dial = args[1]
			return n, nil
		case "--copy":
			dir, err := workingFolder(args[1])
			if err != nil {
				return nestArgs{}, err
			}
			n.copy = dir
			return n, nil
		}
	}
	switch {
	case len(args) > 0 && args[0] == noDaemon:
		n.daemon, args = false, args[1:]
	case len(args) > 1 && args[0] == "--dir":
		dir, err := workingFolder(args[1])
		if err != nil {
			return nestArgs{}, err
		}
		n.dir, args = dir, args[2:]
	}
	// Without the working folder and --no-daemon it is the app container's form, or --pull
	// alone.
	app := n.daemon && n.dir == ""
	for i := 0; i < len(args); i += 2 {
		if args[i] == "--" {
			if n.user == "" || i+1 >= len(args) || args[i+1] == "" || (n.hold == "") != (n.own == "") || len(n.pull) > 0 && n.hold == "" || app && n.hold == "" || !n.daemon && n.hold != "" {
				return nestArgs{}, errNestArgs
			}
			n.argv = args[i+1:]
			return n, nil
		}
		if i+1 >= len(args) || args[i+1] == "" {
			return nestArgs{}, errNestArgs
		}
		v := args[i+1]
		switch {
		case args[i] == "--user" && n.user == "":
			n.user = v
		case args[i] == outerFlag && n.outer == "":
			if _, err := strconv.ParseUint(v, 10, 64); err != nil {
				return nestArgs{}, errNestArgs
			}
			n.outer = v
		case args[i] == "--hold" && n.hold == "":
			n.hold = v
		case args[i] == "--own" && n.own == "":
			n.own = v
		case args[i] == "--pull":
			n.pull = append(n.pull, v)
		default:
			return nestArgs{}, errNestArgs
		}
	}
	if app && n.user == "" && n.outer == "" && n.hold == "" && n.own == "" && len(n.pull) > 0 {
		n.pullOnly = true
		return n, nil
	}
	return nestArgs{}, errNestArgs
}

// workingFolder checks the working folder: an absolute, clean path that is not /.
func workingFolder(dir string) (string, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return "", fmt.Errorf("nest: the working folder %s is not an absolute path below /", accesskey.ShownValue(dir, false))
	}
	return dir, nil
}

// errMachineRoot is [userNamespaced]'s error for a map of the enclosure's root to the
// machine's.
var errMachineRoot = errors.New("nest: the enclosure's root is the machine's root; nested Docker needs a runtime that maps it to a user of the machine's that is not root, such as sysbox-runc")

// userNamespaced reports whether a uid_map, /proc/self/uid_map's content, maps the
// enclosure's root to a user of the machine's that is not root: the one thing that makes
// a root inside it no root outside. A map that cannot be read is no such map.
func userNamespaced(uidMap string) error {
	for _, line := range strings.Split(strings.TrimSpace(uidMap), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			return fmt.Errorf("nest: the user map %s cannot be read", accesskey.ShownValue(strings.TrimSpace(uidMap), true))
		}
		inside, err1 := strconv.ParseUint(f[0], 10, 32)
		outside, err2 := strconv.ParseUint(f[1], 10, 32)
		count, err3 := strconv.ParseUint(f[2], 10, 32)
		if err1 != nil || err2 != nil || err3 != nil || count == 0 {
			return fmt.Errorf("nest: the user map %s cannot be read", accesskey.ShownValue(strings.TrimSpace(uidMap), true))
		}
		if inside == 0 {
			if outside == 0 {
				return errMachineRoot
			}
			return nil
		}
	}
	return errors.New("nest: the user map does not map the enclosure's root")
}

// daemonDirs are where [Nest] looks for dockerd, and the daemon's PATH, where it looks
// for what it starts, containerd, runc and iptables among them: the image's system
// directories, never the run's PATH, which may list a directory of the workspace.
var daemonDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// daemonEnv is the daemon's environment, which the programs it starts as the enclosure's
// root inherit: [daemonDirs] as PATH; the proxy the enclosure's environment defines,
// env's HTTP_PROXY, HTTPS_PROXY and NO_PROXY in either case, for its pulls, each proxy
// URL without its user name and password ([withoutLogin]); and bundle as SSL_CERT_FILE
// when the run has one, so it trusts the hosts the proxy answers as. Nothing else of
// the run's environment reaches it: the run sets that for the agent, and a variable
// such as LD_PRELOAD, LD_LIBRARY_PATH, XTABLES_LIBDIR or DOCKER_TMPDIR would choose,
// from the workspace, what root loads or where it writes.
func daemonEnv(env func(string) string, bundle string) []string {
	out := []string{"PATH=" + strings.Join(daemonDirs, ":")}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if v := env(k); v != "" {
			if !strings.EqualFold(k, "NO_PROXY") {
				v = withoutLogin(v)
			}
			out = append(out, k+"="+v)
		}
	}
	if bundle != "" {
		out = append(out, "SSL_CERT_FILE="+bundle)
	}
	return out
}

// findDaemon is the first executable dockerd in dirs.
func findDaemon(dirs []string) (string, error) {
	for _, d := range dirs {
		p := filepath.Join(d, "dockerd")
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New("nest: the image holds no dockerd in " + strings.Join(dirs, ", ") + "; an image with nested Docker carries the daemon")
}

// nestIDs are the agent's user and group, from uid:gid, or from the image's own users
// and groups when named. A user named by number alone must be one of the image's, for
// its group: the daemon's socket is given to that group.
func nestIDs(spec string, lookup func(kind, key string) (int, int, bool)) (int, int, error) {
	name, group, hasGroup := strings.Cut(spec, ":")
	uid, err := strconv.Atoi(name)
	gid := -1
	if err != nil {
		u, g, ok := lookup("name", name)
		if !ok {
			return 0, 0, fmt.Errorf("nest: the image has no user %s", accesskey.ShownName(name, true))
		}
		uid, gid = u, g
	} else if !hasGroup {
		_, g, ok := lookup("uid", name)
		if !ok {
			return 0, 0, fmt.Errorf("nest: the user %d is not the image's; name the group as uid:gid", uid)
		}
		gid = g
	}
	if hasGroup {
		if gid, err = strconv.Atoi(group); err != nil {
			_, g, ok := lookup("group", group)
			if !ok {
				return 0, 0, fmt.Errorf("nest: the image has no group %s", accesskey.ShownName(group, true))
			}
			gid = g
		}
	}
	if uid == 0 || gid == 0 {
		return 0, 0, errors.New("nest: the agent does not run as root")
	}
	return uid, gid, nil
}

// passwd looks a user up by name or uid, or a group by name, in the image's files.
func passwd(kind, key string) (int, int, bool) {
	file, match, idCol := "/etc/passwd", 0, 2
	switch kind {
	case "uid":
		match = 2
	case "group":
		file = "/etc/group"
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 || f[match] != key {
			continue
		}
		id, err := strconv.Atoi(f[idCol])
		if err != nil {
			return 0, 0, false
		}
		if kind == "group" {
			return 0, id, true
		}
		if len(f) < 4 {
			return 0, 0, false
		}
		gid, err := strconv.Atoi(f[3])
		return id, gid, err == nil
	}
	return 0, 0, false
}

// withoutLogin is the proxy URL v without its user name and password, the session's
// proxy password among them, so no container or build that the agent starts through
// the inner daemon gets the password, and no image layer can contain it. A value that
// is not a URL with a user, such as one with no scheme, is returned as it is.
func withoutLogin(v string) string {
	u, err := url.Parse(v)
	if err != nil || u.User == nil {
		return v
	}
	u.User = nil
	return u.String()
}

// nestProxies is the agent's docker configuration: the proxy the enclosure's
// environment names, by the address its name resolves to and with no user name or
// password, for every container the agent starts and every build. Empty when the
// environment names no proxy. Of the addresses, the first IPv4 one is taken, since the
// containers the agent starts have IPv4 alone; the first of any family when there is
// none.
func nestProxies(env func(string) string, resolve func(string) ([]string, error)) ([]byte, error) {
	raw := env("HTTPS_PROXY")
	if raw == "" {
		raw = env("HTTP_PROXY")
	}
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("nest: the proxy %s is not a URL", accesskey.ShownValue(raw, true))
	}
	if net.ParseIP(u.Hostname()) == nil {
		addrs, err := resolve(u.Hostname())
		if err != nil || len(addrs) == 0 {
			if err != nil {
				err = accesskey.ShownError(err)
			}
			return nil, fmt.Errorf("nest: the proxy's name %s does not resolve: %v", accesskey.ShownValue(u.Hostname(), false), err)
		}
		addr := addrs[0]
		if i := slices.IndexFunc(addrs, func(a string) bool {
			ip := net.ParseIP(a)
			return ip != nil && ip.To4() != nil
		}); i >= 0 {
			addr = addrs[i]
		}
		u.Host = net.JoinHostPort(addr, u.Port())
	}
	u.User = nil
	p := map[string]string{"httpProxy": u.String(), "httpsProxy": u.String()}
	if no := env("NO_PROXY"); no != "" {
		p["noProxy"] = no
	}
	return json.MarshalIndent(map[string]any{"proxies": map[string]any{"default": p}}, "", "  ")
}

// nestAgentEnv is the agent's environment: environ, the run's, with the agent's docker
// configuration when the run sets none of its own. The run sets its own with a
// DOCKER_CONFIG that is not empty in environ's first entry for it, the one getenv reads;
// the docker command reads an empty DOCKER_CONFIG as none set. Otherwise write writes
// the configuration and reports whether it wrote one, which it does when the run has a
// proxy. When it wrote one, every DOCKER_CONFIG entry of environ is dropped and
// DOCKER_CONFIG=[nestConfig] is appended, so the environment contains one, the wall's:
// an empty entry left before it would be the one getenv reads. An error of write's is
// returned as it is.
//
// os.Environ already keeps only the first entry for a name, so the environ [Nest] reads
// contains at most one DOCKER_CONFIG; the function drops every one all the same, for an
// environ built elsewhere.
func nestAgentEnv(environ []string, write func() (bool, error)) ([]string, error) {
	for _, e := range environ {
		if v, ok := strings.CutPrefix(e, "DOCKER_CONFIG="); ok {
			if v != "" {
				return environ, nil
			}
			break
		}
	}
	wrote, err := write()
	if err != nil || !wrote {
		return environ, err
	}
	out := make([]string, 0, len(environ)+1)
	for _, e := range environ {
		if !strings.HasPrefix(e, "DOCKER_CONFIG=") {
			out = append(out, e)
		}
	}
	return append(out, "DOCKER_CONFIG="+nestConfig), nil
}

// nestOwner is a user and a group, by id: the owner a file is set to.
type nestOwner struct{ uid, gid int }

// writeNestConfig writes the agent's docker configuration, config.json in dir, for the
// agent alone: dir is owned by agent with mode 0700 and the file with mode 0600, since
// the docker command reads its configuration as the agent's user and writes to it as
// well. The directory above dir, /run/qory, is Forager's: it is owned by root, the
// enclosure's root, with mode 0755, so the agent's user passes through it to dir and
// writes nothing in it. Were it narrower, the docker command could not read the
// configuration and would start the agent's containers without a proxy.
//
// Both modes are set whatever the umask, and whatever the image contains there: a
// directory the image made narrower, or set to another owner, is changed rather than
// refused, since Forager keeps nothing else in it and a narrower mode only hides the
// agent's configuration from the agent. A link or a file in either place is refused,
// since the owner and the mode would land where it points. The file is written anew.
func writeNestConfig(dir string, config []byte, root, agent nestOwner) error {
	forager := filepath.Dir(dir)
	if err := os.MkdirAll(filepath.Dir(forager), 0o755); err != nil {
		return err
	}
	if err := nestDir(forager, 0o755, root); err != nil {
		return err
	}
	if err := nestDir(dir, 0o700, agent); err != nil {
		return err
	}
	file := filepath.Join(dir, "config.json")
	if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(config)
	if err == nil {
		err = f.Chown(agent.uid, agent.gid)
	}
	if err == nil {
		err = f.Chmod(0o600)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// nestDir makes dir, or uses the directory already in the image, and sets its owner to
// o and its mode to mode, after the umask has narrowed what Mkdir made. A link or a
// file at dir is refused.
func nestDir(dir string, mode fs.FileMode, o nestOwner) error {
	if err := os.Mkdir(dir, mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory but %v", dir, info.Mode().Type())
	}
	if err := os.Chown(dir, o.uid, o.gid); err != nil {
		return err
	}
	return os.Chmod(dir, mode)
}
