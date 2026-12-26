package wall

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// TestNestFilterHandsBackWhatAContainerLeft pins the walk that gives the agent what a
// container left in a bind: every entry that another user or group owns becomes the
// agent's, a link itself and not what it points to, but a path left out and what is
// under it, and nothing outside the folder changes. It needs root, to set the owners a
// container leaves.
func TestNestFilterHandsBackWhatAContainerLeft(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("setting another user's owner needs root")
	}
	root, outside := t.TempDir(), t.TempDir()
	target := filepath.Join(outside, "etc-passwd")
	if err := os.WriteFile(target, []byte("root\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustOwn := func(p string, uid, gid int) {
		t.Helper()
		if err := os.Lchown(p, uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	mustOwn(target, 0, 0)
	for _, d := range []string{"a", "a/b", "a/kept", "a/kept/sub"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"a/root-file", "a/b/user-file", "mine"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, to := range map[string]string{"a/to-root": "/", "a/b/to-file": target, "a/to-dir": outside} {
		if err := os.Symlink(to, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	mustOwn(filepath.Join(root, "a"), 0, 0)
	mustOwn(filepath.Join(root, "a/root-file"), 0, 0)
	mustOwn(filepath.Join(root, "a/b"), 999, 999)
	mustOwn(filepath.Join(root, "a/b/user-file"), 999, 0)
	mustOwn(filepath.Join(root, "a/to-root"), 0, 0)
	mustOwn(filepath.Join(root, "a/b/to-file"), 999, 999)
	mustOwn(filepath.Join(root, "mine"), 1234, 999)
	mustOwn(filepath.Join(root, "a/kept"), 999, 999)
	mustOwn(filepath.Join(root, "a/kept/sub"), 999, 999)
	mustOwn(root, 1234, 1234)

	if err := handBack(root, nestOwner{1234, 1234}, []string{"a/kept"}); err != nil {
		t.Fatal(err)
	}
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			t.Error(err)
			return nil
		}
		if rel, _ := filepath.Rel(root, p); rel == "a/kept" || strings.HasPrefix(rel, "a/kept/") {
			if st := info.Sys().(*syscall.Stat_t); st.Uid != 999 {
				t.Errorf("%s, left out, is now %d:%d", p, st.Uid, st.Gid)
			}
			return nil
		}
		if st := info.Sys().(*syscall.Stat_t); st.Uid != 1234 || st.Gid != 1234 {
			t.Errorf("%s is %d:%d, want 1234:1234", p, st.Uid, st.Gid)
		}
		return nil
	})
	for _, p := range []string{target, outside, "/"} {
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st := info.Sys().(*syscall.Stat_t); st.Uid == 1234 || st.Gid == 1234 {
			t.Errorf("%s, outside the bind, is now %d:%d", p, st.Uid, st.Gid)
		}
	}
}

// TestNestFilterBindsWhatItOpened pins the binds the filter makes: of a path in the
// working folder, opened without following a link, its missing folders created as the
// agent's for a bind that creates them and refused for one that does not; a link or a
// path outside refused; a read-write bind that is or holds a read-only path refused; and
// the bind kept on what was opened when a link takes the path's place later. It needs
// root and the right to mount.
func TestNestFilterBindsWhatItOpened(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("binding needs root")
	}
	dir, binds := t.TempDir(), t.TempDir()
	for _, d := range []string{"sub", "ro", "parent/ro"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "f"), []byte("inside\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	ro := filepath.Join(dir, "parent", "ro")
	if err := unix.Mount(ro, ro, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("binding needs the right to mount: %v", err)
	}
	t.Cleanup(func() { unix.Unmount(ro, unix.MNT_DETACH) })
	if err := unix.Mount("", ro, "", unix.MS_BIND|unix.MS_REMOUNT|unix.MS_RDONLY, ""); err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	b := &nestBinder{dir: dir, fd: fd, root: binds, agent: nestOwner{1234, 1234}}

	for rel, want := range map[string]string{
		"link":          "its path has a symbolic link",
		"link/etc":      "its path has a symbolic link",
		"link/new":      "its path has a symbolic link",
		"sub/f/new":     "not a directory",
		"../":           "cannot be bound",
		"parent":        "it holds a read-only path, so bind it read-only",
		"parent/ro":     "it is read-only, so bind it read-only",
		"parent/ro/../": "it holds a read-only path",
	} {
		target, remove, err := b.bind(rel, false, true)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %s %v, want %q", rel, target, err, want)
			if remove != nil {
				remove()
			}
		}
	}
	for rel, want := range map[string]string{
		"link/a is not allowed in this session; do this":  "qory: a bind of %q is not allowed in this session; its path has a symbolic link",
		"sub/f/a is not allowed in this session; do this": "qory: %q cannot be bound: not a directory",
	} {
		for _, create := range []bool{true, false} {
			if _, _, err := b.bind(rel, false, create); fmt.Sprint(err) != fmt.Sprintf(want, filepath.Join(dir, rel)) {
				t.Errorf("%s, create %v: %v", rel, create, err)
			}
		}
	}
	if _, err := os.Lstat("/new"); err == nil {
		t.Errorf("a bind of link/new made /new")
	}
	if target, _, err := b.bind("missing/deeper", false, false); err == nil || !strings.Contains(err.Error(), "no such file or directory") {
		t.Errorf("a missing path not to be created: %s %v, want no such file or directory", target, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "missing")); err == nil {
		t.Errorf("a bind not to create its source created missing")
	}
	target, remove, err := b.bind("data/deeper", false, true)
	if err != nil {
		t.Fatalf("a missing data/deeper: %v", err)
	}
	remove()
	for _, d := range []string{"data", "data/deeper"} {
		info, err := os.Lstat(filepath.Join(dir, d))
		if err != nil || !info.IsDir() {
			t.Fatalf("%s: %v, want a folder", d, err)
		}
		if st := info.Sys().(*syscall.Stat_t); st.Uid != 1234 || st.Gid != 1234 {
			t.Errorf("%s is %d:%d, want the agent's, 1234:1234", d, st.Uid, st.Gid)
		}
	}
	target, remove, err = b.bind("parent", true, true)
	if err != nil {
		t.Fatalf("parent, read-only: %v", err)
	}
	remove()
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Errorf("%s is still there after its removal: %v", target, err)
	}

	target, remove, err = b.bind("sub", false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	if err := os.Rename(filepath.Join(dir, "sub"), filepath.Join(dir, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(dir, "sub")); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(target, "f")); err != nil || string(got) != "inside\n" {
		t.Errorf("the bind after a link took the path's place: %q %v, want the folder that was opened", got, err)
	}
}

// TestKeepRefusal pins the file of the last refusal: the last text alone, or a fixed one
// for a long text, in a file that only its owner reads.
func TestKeepRefusal(t *testing.T) {
	file := filepath.Join(t.TempDir(), "refused")
	keep := keepRefusal(file, log.New(io.Discard, "", 0))
	for text, want := range map[string]string{
		"qory: --privileged is not allowed in this session": "qory: --privileged is not allowed in this session",
		strings.Repeat("ä", refusalLimit):                   longRefusal,
	} {
		keep("an earlier refusal")
		keep(text)
		got, err := os.ReadFile(file)
		if err != nil || string(got) != want {
			t.Errorf("%.20s: the file has %q, %v", text, got, err)
		}
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file's mode: %v, %v", info, err)
	}
}
