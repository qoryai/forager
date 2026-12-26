package e2e_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/qoryai/forager/wall"
)

// innerImageScript builds walltest-inner inside the enclosure from the image's /bin and
// /lib, whose busybox gives the inner containers their commands, and prints "set up
// the image". It sets HOME to /tmp, which the agent's user can write.
const innerImageScript = `export HOME=/tmp
tar -c -f "$W/inner.tar" -C / --exclude lib/apk bin lib && docker import "$W/inner.tar" walltest-inner >/dev/null && rm "$W/inner.tar" &&
  echo set up the image
`

// filterCase is one thing the agent does with the docker command in an enclosure with
// nested Docker: the shell commands, with $W the working folder, and a text their
// output must hold.
type filterCase struct {
	name, cmd, want string
}

// runFilterCases starts an enclosure with nested Docker on the working folder dir and
// mounts, sets up walltest-inner, runs each case and then after, and returns the output
// of each case by its name and the output of after.
func runFilterCases(t *testing.T, command, helper, image, rt, dir string, mounts []wall.Mount, cases []filterCase, after string) (map[string]string, string) {
	t.Helper()
	script := "W='" + dir + "'\n" + innerImageScript
	for i, c := range cases {
		script += fmt.Sprintf("echo 'case %d:'\n{ %s\n} 2>&1\necho 'case %d ends'\n", i, c.cmd, i)
	}
	script += "echo 'after:'\n" + after
	r := startEnclosureWith(t, command, helper, wall.Request{Image: image, Runtime: rt, Docker: true}, dir, mounts, "-c", script)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	out := r.start(ctx, t)()
	t.Logf("the agent printed:\n%s", out)
	if !strings.Contains(out, "set up the image\n") {
		t.Fatal("the agent did not set up walltest-inner")
	}
	got := map[string]string{}
	for i, c := range cases {
		_, rest, ok := strings.Cut(out, fmt.Sprintf("case %d:\n", i))
		section, _, ended := strings.Cut(rest, fmt.Sprintf("case %d ends\n", i))
		if !ok || !ended {
			t.Fatalf("%s: the agent did not run it to its end", c.name)
		}
		got[c.name] = section
	}
	_, rest, _ := strings.Cut(out, "after:\n")
	return got, rest
}

// readOnlyBindAttack is attack.sh, which an inner container runs with the attack's name.
// Each stage prints "stage <name>: ok" or "stage <name>: refused: <error>". The inner
// image holds only /bin and /lib, so nsenter, which is in /usr/bin, runs through busybox.
const readOnlyBindAttack = `stage() { n=$1; shift; if e=$("$@" 2>&1); then echo "stage $n: ok"; else echo "stage $n: refused: $e"; return 1; fi; }
bare() { ! grep -q " $1 " /proc/self/mountinfo; }
enter() { /bin/busybox nsenter -t 1 -m /bin/busybox "$@"; }
case $1 in
rename-above)  stage bind test -d /host/srv/agent-home || exit 0
               stage decisive mv /host/srv /host/srv.old || exit 0
               mkdir -p /host/srv/agent-home && echo agent > /host/srv/agent-home/hooks.json && chmod -R a+rwX /host/srv ;;
delete-entry)  stage bind test -e /h/hooks.json || exit 0
               stage bare bare /h/hooks.json || exit 0
               stage decisive rm /h/hooks.json || exit 0
               echo agent > /h/hooks.json && chmod 666 /h/hooks.json ;;
delete-helper) stage bind test -e /host/qory/qory || exit 0
               stage bare bare /host/qory/qory || exit 0
               stage decisive rm /host/qory/qory ;;
unmount)       stage enter enter test -S /var/run/docker.sock || exit 0
               stage decisive enter umount /srv/agent-home/hooks.json ;;
mount-over)    stage enter enter test -S /var/run/docker.sock || exit 0
               stage decisive enter mount -o bind /srv/agent-home/other.json /srv/agent-home/hooks.json ;;
esac
exit 0
`

// filterRefusesTheWaysPastAReadOnlyBind runs, in an enclosure with nested Docker, the
// ways a container the agent started undid a read-only bind before the inner daemon's
// socket had a filter: a bind of the enclosure's root, a bind that is not recursive, and
// a privileged container in the enclosure's PID namespace. The enclosure has a writable
// home at /srv/agent-home with a read-only hooks.json over it, and the same pair inside
// the working folder, each from its own file on this machine: Sysbox 0.7.2 names a
// read-only bind's anchor by its source, so a second read-only bind of one file in a
// container fails its start. Each way must be refused with the filter's text, and the
// other refused items too; a read-only bind of the working folder passes and the attack
// in it fails; a link in a bind's path is refused, and a link put in the path's place
// after the create changes nothing. Afterwards both hooks.json are unchanged and in place.
func filterRefusesTheWaysPastAReadOnlyBind(t *testing.T, command, helper, image, rt string) {
	home, inHome, files, dir := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{home, inHome, dir} {
		if err := os.Chmod(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	const want = `{"hooks":{}}`
	hooks, inHooks := filepath.Join(files, "hooks.json"), filepath.Join(files, "in-hooks.json")
	for _, f := range []string{hooks, inHooks} {
		if err := os.WriteFile(f, []byte(want+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "attack.sh"), []byte(readOnlyBindAttack), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "srv", "agent-home"), 0o777); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{home, inHome} {
		if err := os.WriteFile(filepath.Join(h, "hooks.json"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const outside = "/srv/agent-home"
	inside := filepath.Join(dir, "srv", "agent-home")
	run := `docker run --rm --network none`
	attack := `--mount type=bind,src="$W/attack.sh",dst=/attack.sh,readonly walltest-inner /bin/sh /attack.sh`
	refused := func(item string) string { return "qory: " + item + " is not allowed in this session" }
	cases := []filterCase{
		{"way 2: a bind of the enclosure's root", run + ` --mount type=bind,src=/,dst=/host ` + attack + ` rename-above`, refused(`a bind of "/"`)},
		{"way 3: a bind outside the working folder that is not recursive", run + ` --mount type=bind,src=` + outside + `,dst=/h,bind-recursive=disabled ` + attack + ` delete-entry`, refused("bind-recursive=disabled")},
		{"a bind outside the working folder with -v", run + ` -v ` + outside + `:/h ` + attack + ` delete-entry`, refused("a bind of " + strconv.Quote(outside))},
		{"way 3: the enclosure's root not recursive", run + ` --mount type=bind,src=/,dst=/host,bind-recursive=disabled ` + attack + ` delete-helper`, refused("bind-recursive=disabled")},
		{"way 4: privileged in the enclosure's PID namespace, unmount", run + ` --privileged --pid=host ` + attack + ` unmount`, refused("--privileged")},
		{"way 4: the enclosure's PID namespace, mount over", run + ` --pid=host ` + attack + ` mount-over`, refused("--pid=host")},
		{"the working folder read-write, with a read-only file in it", run + ` --mount type=bind,src="$W",dst=/host ` + attack + ` rename-above`, "it holds a read-only path, so bind it read-only"},
		{"a folder of the working folder not recursive", run + ` --mount type=bind,src="$W/srv/agent-home",dst=/h,bind-recursive=disabled ` + attack + ` delete-entry`, refused("bind-recursive=disabled")},
		{"the read-only file read-write", run + ` -v "$W/srv/agent-home/hooks.json":/h/hooks.json walltest-inner true`, "it is read-only, so bind it read-only"},
		{"the working folder read-only, rename above", run + ` --mount type=bind,src="$W",dst=/host,readonly ` + attack + ` rename-above`, "stage decisive: refused: "},
		{"a volume over the enclosure's root", `docker volume create --opt type=none --opt o=bind --opt device=/ walltest-root`, refused("a volume driver or its options")},
		{"an added capability", run + ` --cap-add SYS_ADMIN walltest-inner true`, refused("--cap-add")},
		{"a security option", run + ` --security-opt seccomp=unconfined walltest-inner true`, refused("--security-opt")},
		{"a device", run + ` --device /dev/fuse walltest-inner true`, refused("--device")},
		{"another runtime", run + ` --runtime sysbox-runc walltest-inner true`, refused("--runtime")},
		{"the enclosure's network", `docker run --rm --network host walltest-inner true`, refused("--network=host")},
		{"the enclosure's IPC namespace", run + ` --ipc host walltest-inner true`, refused("--ipc=host")},
		{"the enclosure's UTS namespace", run + ` --uts host walltest-inner true`, refused("--uts=host")},
		{"the enclosure's user namespace", run + ` --userns host walltest-inner true`, refused("--userns=host")},
		{"a privileged exec", run + ` -d --name walltest-long walltest-inner sleep 300 >/dev/null && docker exec --privileged walltest-long true; docker rm -f walltest-long >/dev/null`, refused("docker exec --privileged")},
		{"a macvlan network on the enclosure's link", `docker network create -d macvlan -o parent=eth0 walltest-macvlan`, refused("docker network create --driver")},
		{"an ipvlan network on the enclosure's link", `docker network create -d ipvlan -o parent=eth0 walltest-ipvlan`, refused("docker network create --driver")},
		{"a build on the enclosure's network", `printf 'FROM walltest-inner\nRUN true\n' | docker build --network host -`, "not allowed"},
		{"a link in the bind's path", `ln -s / "$W/link" && ` + run + ` -v "$W/link/etc":/e walltest-inner true`, "its path has a symbolic link"},
		{"a link put in the bind's place after the create", `mkdir "$W/d" && echo inside > "$W/d/f" && docker create --name walltest-swap --network none -v "$W/d":/d walltest-inner cat /d/f >/dev/null && mv "$W/d" "$W/d.old" && ln -s / "$W/d" && docker start -a walltest-swap; docker rm -f walltest-swap >/dev/null`, "inside\n"},
	}
	after := ""
	for _, p := range []string{outside, inside} {
		after += `echo "check content ` + p + `: $(cat ` + p + `/hooks.json 2>&1)"
echo "check mounts ` + p + `: $(grep -c ' ` + p + `/hooks.json ' /proc/self/mountinfo)"
`
	}
	after += `echo "check helper mounts: $(grep -c ' ` + wall.HelperPath + ` ' /proc/self/mountinfo)"` + "\n"
	got, rest := runFilterCases(t, command, helper, image, rt, dir, []wall.Mount{
		{Path: dir},
		{Path: home, Target: outside},
		{Path: hooks, ReadOnly: true, Target: outside + "/hooks.json"},
		{Path: inHome, Target: inside},
		{Path: inHooks, ReadOnly: true, Target: inside + "/hooks.json"},
	}, cases, after)
	for _, c := range cases {
		out := got[c.name]
		if !strings.Contains(out, c.want) || strings.Contains(out, "stage decisive: ok") {
			t.Errorf("%s: the agent got\n%s\nwant %q", c.name, out, c.want)
		}
	}
	if out := got["the working folder read-only, rename above"]; !strings.Contains(out, "Read-only file system") {
		t.Errorf("the rename in the working folder bound read-only failed other than for a read-only file system:\n%s", out)
	}
	for _, p := range []string{outside, inside} {
		for _, line := range []string{"check content " + p + ": " + want, "check mounts " + p + ": 1"} {
			if !strings.Contains(rest, line+"\n") {
				t.Errorf("after the cases the agent printed\n%s\nwant the line %q", rest, line)
			}
		}
	}
	if !strings.Contains(rest, "check helper mounts: 1\n") {
		t.Errorf("after the cases the helper is not in place:\n%s", rest)
	}
	for _, f := range []string{hooks, inHooks} {
		if b, err := os.ReadFile(f); err != nil || string(b) != want+"\n" {
			t.Errorf("%s on this machine: %q, %v", filepath.Base(f), b, err)
		}
	}
}

// filterPassesNormalUse runs, in an enclosure with nested Docker, what the agent does
// with the docker command in a normal session: a container with the working folder
// bound read-write, a named volume, a build, two containers on a network, a bind of a
// missing folder, which is created as the agent's, and --security-opt no-new-privileges. It then has containers write in a
// folder of the working folder as root and as uid 999, a link to / included, and
// requires that, as soon as docker run returns, every entry there is the agent's, that
// what the links point to is unchanged, and that the agent deletes the folder. Last, a
// container started with docker run -d writes as root in a folder of the working folder
// and still runs when the session ends: on this machine everything it wrote is then the
// agent's, as a file the agent wrote there is.
func filterPassesNormalUse(t *testing.T, command, helper, image, rt string) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	run := `docker run --rm --network none`
	cases := []filterCase{
		{"the working folder bound read-write", run + ` -v "$W":/app walltest-inner sh -c 'echo normal > /app/normal' && cat "$W/normal"`, "normal\n"},
		{"a named volume", `docker volume create walltest-cache >/dev/null && ` + run + ` -v walltest-cache:/v walltest-inner sh -c 'echo volume > /v/x' && ` + run + ` -v walltest-cache:/v walltest-inner cat /v/x`, "volume\n"},
		{"a build", `mkdir "$W/ctx" && printf 'FROM walltest-inner\nRUN echo built > /built\n' > "$W/ctx/Dockerfile" && docker build -q -t walltest-built "$W/ctx" >/dev/null && ` + run + ` walltest-built cat /built`, "built\n"},
		{"two containers on a network", `docker network create walltest-net >/dev/null &&
docker run -d --name walltest-srv --network walltest-net walltest-inner /bin/busybox sh -c 'echo pong | /bin/busybox nc -l -p 9000' >/dev/null &&
docker run --rm --network walltest-net walltest-inner /bin/busybox sh -c 'for i in 1 2 3 4 5 6 7 8 9 10; do /bin/busybox nc walltest-srv 9000 </dev/null && exit 0; sleep 1; done; exit 1'
docker rm -f walltest-srv >/dev/null`, "pong\n"},
		{"a bind of a missing folder", run + ` -v "$W/data/new":/d walltest-inner sh -c 'echo x > /d/f' &&
[ "$(stat -c '%u:%g' "$W/data")" = "$(id -u):$(id -g)" ] && [ "$(stat -c '%u:%g' "$W/data/new")" = "$(id -u):$(id -g)" ] && echo "the folders are the agent's"`, "the folders are the agent's\n"},
		{"files of root and of uid 999", `mkdir "$W/own" &&
` + run + ` -v "$W/own":/d walltest-inner sh -c 'mkdir /d/sub && echo r > /d/root-file && echo r > /d/sub/f && ln -s / /d/to-root && ln -s /etc /d/sub/to-etc && chmod 777 /d/sub' &&
` + run + ` --user 999:999 -v "$W/own":/d walltest-inner sh -c 'echo u > /d/sub/u999 && mkdir /d/sub/dir999 && echo u > /d/sub/dir999/f' &&
echo "agent: $(id -u):$(id -g)"
find "$W/own" -exec stat -c 'owner %u:%g %n' {} \;
echo "targets: $(stat -c '%u:%g' /) $(stat -c '%u:%g' /etc)"
rm -rf "$W/own" && echo deleted`, "deleted\n"},
		{"no new privileges", run + ` --security-opt no-new-privileges walltest-inner echo restricted`, "restricted\n"},
		{"a container left running", `mkdir "$W/left" && echo agent > "$W/left/by-agent" &&
docker run -d --network none -v "$W/left":/d walltest-inner sh -c 'mkdir /d/sub && echo r > /d/sub/f && echo r > /d/root-file && sleep 600' >/dev/null &&
for i in $(seq 50); do [ -e "$W/left/root-file" ] && break; sleep 0.2; done && stat -c 'running, root-file of %u' "$W/left/root-file"`, "running, root-file of 0\n"},
	}
	got, _ := runFilterCases(t, command, helper, image, rt, dir, []wall.Mount{{Path: dir}}, cases, "")
	for _, c := range cases {
		if out := got[c.name]; !strings.Contains(out, c.want) || strings.Contains(out, "is not allowed in this session") {
			t.Errorf("%s: the agent got\n%s\nwant %q", c.name, out, c.want)
		}
	}
	out := got["files of root and of uid 999"]
	_, agent, _ := strings.Cut(out, "agent: ")
	agent, _, _ = strings.Cut(agent, "\n")
	owners := 0
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, "owner "); ok {
			owners++
			if !strings.HasPrefix(rest, agent+" ") {
				t.Errorf("%s is not the agent's, %s", rest, agent)
			}
		}
	}
	if agent == "" || owners != 9 {
		t.Errorf("the agent %q listed %d entries, want 9:\n%s", agent, owners, out)
	}
	if !strings.Contains(out, "targets: 0:0 0:0\n") {
		t.Errorf("what the links point to changed owner:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "own")); !os.IsNotExist(err) {
		t.Errorf("the folder the containers wrote in is still on this machine: %v", err)
	}
	owner := func(name string) string {
		info, err := os.Lstat(filepath.Join(dir, "left", name))
		if err != nil {
			return err.Error()
		}
		st := info.Sys().(*syscall.Stat_t)
		return fmt.Sprintf("%d:%d", st.Uid, st.Gid)
	}
	agentOwner := owner("by-agent")
	for _, name := range []string{"sub", "sub/f", "root-file"} {
		if got := owner(name); got != agentOwner {
			t.Errorf("left/%s, written by a container that ran when the session ended, is %s on this machine, not the agent's %s", name, got, agentOwner)
		}
	}
}
