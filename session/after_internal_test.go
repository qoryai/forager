package session

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestParseExecReadsAfter pins Exec's After options: --after-only, --after-timeout,
// --after-mount and --after-word go together and take no program; the program of any other launch follows
// --, and no option of After goes with it.
func TestParseExecReadsAfter(t *testing.T) {
	opts, argv, err := parseExec([]string{"--after-only", "--after-timeout", "1500", "--after-word", "git", "--after-word", "--"})
	if err != nil || !opts.afterOnly || argv != nil {
		t.Fatalf("parseExec: %+v, %q, %v", opts, argv, err)
	}
	if want := (afterLaunch{words: []string{"git", "--"}, timeout: 1500 * time.Millisecond}); !slices.Equal(opts.after.words, want.words) || opts.after.timeout != want.timeout {
		t.Errorf("after %+v, want %+v", opts.after, want)
	}
	for _, args := range [][]string{
		{"--after-timeout", "1000", "--", "p"},
		{"--after-word", "git", "--", "p"},
		{"--after-only", "--after-timeout", "1000", "--after-word", "git", "--", "p"},
		{"--after-only", "--after-word", "git"},
		{"--after-only", "--after-timeout", "1000"},
		{"--after-only", "--after-timeout", "0", "--after-word", "git"},
		{"--after-only", "--after-timeout", "-5", "--after-word", "git"},
		{"--after-only", "--after-timeout", "1s", "--after-word", "git"},
		{"--after-only", "--after-timeout", "1000", "--after-word", ""},
		{"--after-only", "--after-timeout", "1000", "--after-word", "git", "--unset", "A"},
		{"--after-only", "--after-timeout", "1000", "--after-mount", "work", "--after-word", "git"},
		{"--after-mount", "/work", "--", "p"},
		{"--after-docker", "--", "p"},
		{"--after-only", "--after-timeout"},
		{"--after-word"},
	} {
		if _, _, err := parseExec(args); err == nil {
			t.Errorf("parseExec(%q) took it", args)
		}
	}
	// The options afterCommand writes are those parseExec reads.
	a := afterLaunch{words: []string{"/bin/sh", "-c", "git commit"}, timeout: 2 * time.Second, mount: "/work"}
	command, args := afterCommand([]string{"helper", "exec"}, a)
	opts, argv, err = parseExec(args[1:])
	if command != "helper" || err != nil || !opts.afterOnly || !slices.Equal(opts.after.words, a.words) || opts.after.timeout != a.timeout || opts.after.mount != a.mount || argv != nil {
		t.Errorf("parseExec(%q): %+v, %q, %v", args, opts, argv, err)
	}
	// The launch of the runtime has no option of After.
	if _, args := withExec([]string{"helper", "exec"}, []string{"B"}, "runtime", nil); slices.ContainsFunc(args, func(w string) bool { return strings.HasPrefix(w, "--after") }) {
		t.Errorf("withExec: %q", args)
	}
}

// TestAfterEnvDropsGitsRedirections pins After's environment: no variable that points
// git elsewhere or makes a shell or the linker run a file, no PATH, no socket, and the
// settings that win over every configuration file.
func TestAfterEnvDropsGitsRedirections(t *testing.T) {
	env := afterEnv([]string{
		"HOME=/home/agent", "PATH=/tmp/bin", "GIT_DIR=/x", "GIT_WORK_TREE=/x", "GIT_INDEX_FILE=/x", "GIT_EXEC_PATH=/x",
		"GIT_CONFIG=/x", "GIT_CONFIG_PARAMETERS='core.hooksPath'='/x'", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=core.hooksPath",
		"GIT_CONFIG_VALUE_0=/x", "GIT_SSH_COMMAND=/x", "GIT_ASKPASS=/x", "BASH_ENV=/x", "ENV=/x", "LD_PRELOAD=/x",
		"LD_LIBRARY_PATH=/x", EnvSocket + "=/x", "GIT_AUTHOR_NAME=agent", "NOEQUALS", "XDG_CONFIG_HOME=/x", "XDG_DATA_HOME=/x",
	}, "/empty")
	for _, kv := range env {
		if strings.HasSuffix(kv, "=/x") || strings.HasPrefix(kv, "PATH=") || kv == "NOEQUALS" || strings.Contains(kv, "'/x'") {
			t.Errorf("After's environment has %s", kv)
		}
	}
	if slices.Contains(env, "HOME=/home/agent") {
		t.Errorf("After's environment has the agent's HOME: %q", env)
	}
	for _, kv := range []string{"HOME=/empty", "GIT_AUTHOR_NAME=agent", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0", "GIT_PAGER=cat", "GIT_EDITOR=:", "GIT_CONFIG_COUNT=40", "GIT_CONFIG_KEY_0=core.hooksPath",
		"GIT_CONFIG_VALUE_0=/dev/null", "GIT_CONFIG_KEY_3=protocol.allow", "GIT_CONFIG_VALUE_3=never",
		"GIT_CONFIG_KEY_4=protocol.https.allow", "GIT_CONFIG_VALUE_4=always", "GIT_CONFIG_KEY_9=credential.helper", "GIT_CONFIG_VALUE_9=",
		"GIT_CONFIG_KEY_15=hook.pre-commit.enabled", "GIT_CONFIG_VALUE_15=false"} {
		if !slices.Contains(env, kv) {
			t.Errorf("After's environment has no %s: %q", kv, env)
		}
	}
}

// TestAfterPathLeavesOutTheMount pins After's PATH: an empty or relative entry, a
// directory that does not exist, the mount of the working directory, a directory under
// it, a link into it and a link in it that points out of it are left out; with none left it is /usr/bin:/bin. A directory
// outside the mount stays, also one its group may write, as an image's npm folder is:
// After's container is new from the image, so no agent changed it.
func TestAfterPathLeavesOutTheMount(t *testing.T) {
	mount := t.TempDir()
	under := filepath.Join(mount, "node_modules", ".bin")
	if err := os.MkdirAll(under, 0o755); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(t.TempDir(), "npm-global", "bin")
	if err := os.MkdirAll(image, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(image, 0o2775); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "bin")
	if err := os.Symlink(under, link); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(mount, "out")
	if err := os.Symlink(image, out); err != nil {
		t.Fatal(err)
	}
	got := afterPath(strings.Join([]string{"", ".", "bin", mount, under, link, out, "/nonexistent/bin", image, "/usr/bin", "/usr/bin/", "/bin"}, ":"), mount)
	if want := image + ":/usr/bin:/bin"; got != want {
		t.Errorf("afterPath: %q, want %q", got, want)
	}
	if got := afterPath(under, mount); got != "/usr/bin:/bin" {
		t.Errorf("afterPath of a directory in the mount alone: %q", got)
	}
	if got := afterPath(under, ""); got != under {
		t.Errorf("afterPath with no mount: %q", got)
	}
}

// TestAfterProgramRefusesTheMount pins the program check: a program in the mount of the
// working directory, or a link to one, does not run; one outside it does.
func TestAfterProgramRefusesTheMount(t *testing.T) {
	mount := t.TempDir()
	program := filepath.Join(mount, "git")
	if err := os.WriteFile(program, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "git")
	if err := os.Symlink(program, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{program, link} {
		if _, err := afterProgram(p, mount); !errors.Is(err, errAgentProgram) {
			t.Errorf("afterProgram of %s: %v", p, err)
		}
	}
	if got, err := afterProgram("/bin/sh", mount); err != nil || got == "" {
		t.Errorf("afterProgram of /bin/sh: %q, %v", got, err)
	}
}

// TestOOMKillsReadsMemoryEvents pins the count After's out_of_memory compares.
func TestOOMKillsReadsMemoryEvents(t *testing.T) {
	root := t.TempDir()
	if _, ok := oomKills(root); ok {
		t.Error("a missing memory.events was read")
	}
	os.WriteFile(filepath.Join(root, "memory.events"), []byte("low 0\nhigh 0\nmax 3\noom 2\noom_kill 2\n"), 0o600)
	if n, ok := oomKills(root); !ok || n != 2 {
		t.Errorf("oomKills: %d, %v", n, ok)
	}
}

// TestAfterDoesNotRunWithoutTheSocket pins the helper's exec in its after-only mode: when
// it cannot connect to the session's socket, After does not run, so no push goes
// unrecorded, and the reason goes to stderr with the exit status 125.
func TestAfterDoesNotRunWithoutTheSocket(t *testing.T) {
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	touch, err := exec.LookPath("touch")
	if err != nil {
		t.Skip("no touch in PATH")
	}
	t.Setenv(EnvSocket, filepath.Join(dir, "no-socket"))
	// The helper runs in a process of the test binary, not the test's: on Linux it closes every descriptor above
	// 2 of the process it runs in, which the test's other tests need.
	cmd := exec.Command(os.Args[0], "exec", "--after-only", "--after-timeout", "1000", "--after-word", touch, "--after-word", ran)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err = cmd.Run()
	code := -1
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		code = exit.ExitCode()
	}
	if _, err := os.Stat(ran); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("After ran (%v); want it not run", err)
	}
	if code != setupRunnerFailed || !strings.Contains(stderr.String(), "so After did not run") {
		t.Errorf("exit %d, stderr %q; want 125 and the reason After did not run", code, stderr.String())
	}
}
