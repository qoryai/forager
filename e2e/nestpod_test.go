package e2e_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/qoryai/forager/e2e"
	"github.com/qoryai/forager/wall"
)

// TestDockerNestedUnderRuncInAPod checks nested Docker under runc in a pod with a user
// namespace, beside the suite of [TestDockerNestedConforms], which runs there too: the
// agent has no capability; the root of its container has the engine's default ones and
// the three that wall/nest-runtimes.json adds; that root cannot mount binfmt_misc, which
// the node must block, since its handlers would apply to the pod's processes; and the
// helper refuses to start in the user namespace that --outer-userns names. It is skipped
// unless QORY_WALL_RUNTIME is runc and root here is not the machine's root.
// QORY_WALL_NESTED_IMAGE is the image, as for the suite.
func TestDockerNestedUnderRuncInAPod(t *testing.T) {
	if rt := os.Getenv("QORY_WALL_RUNTIME"); rt != "runc" {
		t.Skipf("needs QORY_WALL_RUNTIME=runc in a pod with a user namespace; it is %q", rt)
	}
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if f := strings.Fields(string(uidMap)); err != nil || len(f) < 3 || f[0] != "0" || f[1] == "0" {
		t.Skipf("needs a pod with a user namespace; the uid map here is %q, %v", uidMap, err)
	}
	image := os.Getenv("QORY_WALL_NESTED_IMAGE")
	if image == "" {
		image = nestedImage
	}
	command, helper := relayEngine(t)
	output := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(command, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%q: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}

	dir := t.TempDir()
	r := startEnclosureWith(t, command, helper, wall.Request{Image: image, Runtime: "runc", Docker: true}, dir, []wall.Mount{{Path: dir}},
		"-c", "grep ^Cap /proc/self/status > caps.new && mv caps.new caps && sleep 120")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	wait := r.start(ctx, t)
	stopped := false
	stop := func() string {
		stopped = true
		cancel()
		return wait()
	}
	defer func() {
		if !stopped {
			stop()
		}
	}()
	var agent []byte
	for {
		if agent, err = os.ReadFile(filepath.Join(dir, "caps")); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("the agent did not start:\n%s", stop())
		case <-time.After(200 * time.Millisecond):
		}
	}

	t.Run("the agent has no capability", func(t *testing.T) {
		lines := strings.Split(strings.TrimSpace(string(agent)), "\n")
		if len(lines) != 5 {
			t.Fatalf("the agent's capabilities: %q", agent)
		}
		for _, l := range lines {
			if !strings.HasSuffix(l, "\t0000000000000000") {
				t.Errorf("the agent has %s", l)
			}
		}
	})
	t.Run("the container's root has the engine's capabilities and three more", func(t *testing.T) {
		bounding := func(status string) uint64 {
			t.Helper()
			_, v, _ := strings.Cut(status, "CapBnd:\t")
			v, _, _ = strings.Cut(v, "\n")
			n, err := strconv.ParseUint(v, 16, 64)
			if err != nil {
				t.Fatalf("no bounding set in %q", status)
			}
			return n
		}
		const netAdmin, sysPtrace, sysAdmin = 1 << 12, 1 << 19, 1 << 21
		plain := bounding(output("run", "--rm", "--runtime", "runc", "--entrypoint", "cat", image, "/proc/self/status"))
		got := bounding(output("exec", "--user", "0:0", r.container, "cat", "/proc/self/status"))
		if want := plain | netAdmin | sysPtrace | sysAdmin; got != want {
			t.Errorf("the root's bounding set is %x, want %x", got, want)
		}
	})
	t.Run("the container's root cannot mount binfmt_misc", func(t *testing.T) {
		// The mount of a tmpfs shows that this root can mount at all.
		output("exec", "--user", "0:0", r.container, "sh", "-c", "mkdir /run/mnt && mount -t tmpfs tmpfs /run/mnt && umount /run/mnt")
		if out, err := exec.Command(command, "exec", "--user", "0:0", r.container, "mount", "-t", "binfmt_misc", "binfmt_misc", "/run/mnt").CombinedOutput(); err == nil {
			t.Errorf("the mount worked; block binfmt_misc on the node: %s", out)
		}
	})
	t.Run("the helper refuses the user namespace it gets", func(t *testing.T) {
		link, err := os.Readlink("/proc/self/ns/user")
		if err != nil {
			t.Fatal(err)
		}
		id := strings.Trim(link, "user:[]")
		run := func(outer ...string) (string, error) {
			args := []string{"run", "--rm", "--runtime", "runc", "--user", "0:0", "--mount", "type=bind,src=" + helper + ",dst=/walltest,readonly", "--entrypoint", "/walltest", image}
			args = append(append(append(args, e2e.NestArgs...), "--no-daemon"), outer...)
			out, err := exec.Command(command, append(args, "--user", "1000:1000", "--", "true")...).CombinedOutput()
			return string(out), err
		}
		if out, err := run(); err != nil {
			t.Errorf("without --outer-userns: %v: %s", err, out)
		}
		if out, err := run("--outer-userns", id); err == nil || !strings.Contains(out, "no separate user namespace") {
			t.Errorf("with --outer-userns %s: %v: %s", id, err, out)
		}
	})
}
