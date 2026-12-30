package wall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/qoryai/forager/accesskey"
)

// The files a program counts the machine's CPUs from. The engine's --cpus changes none
// of them.
const (
	statFile   = "/proc/stat"
	onlineFile = "/sys/devices/system/cpu/online"
)

// cpuFiles are the files [dockerEnclosure.cpuMounts] binds. /proc/cpuinfo is not one:
// Chromium on arm64 crashes when it lists fewer CPUs than the process may run on.
var cpuFiles = []string{statFile, onlineFile}

// cpuFilesArg is the one argument with which [Relay] prints the machine's [cpuFiles]
// and returns.
const cpuFilesArg = "cpu-files"

// writeCPUFiles writes the content of each of [cpuFiles] this machine has to w, as one
// JSON object by path. The wall reads them in the relay, since on a Mac the engine's
// machine is not Forager's.
func writeCPUFiles(w io.Writer) error {
	files := map[string]string{}
	for _, p := range cpuFiles {
		b, err := os.ReadFile(p)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// A bind over a file /proc or /sys does not have fails the container's start.
			continue
		case err != nil:
			return fmt.Errorf("relay: %w", err)
		}
		files[p] = string(b)
	}
	return json.NewEncoder(w).Encode(files)
}

// cpuMounts are the --mount flags of a container with a CPU limit: read-only copies of
// the machine's [cpuFiles] cut to its first CPUs, as many as the limit rounded up, and
// at most as many as the machine has. Without a limit, 0 as the engine reads it
// included, there are none. name tells the copies of one container from the others', as
// for [dockerEnclosure.envFile], and runtime is the container's, empty for the engine's
// default. A file is not bound when a mount of the launch shows something at it. The
// relay must run: the machine's files are read in it, once per enclosure.
//
// shortcut: a container under a runtime nest-runtimes.json does not list, such as runsc,
// gets no copy, since a runtime may refuse a bind there; list a runtime there once it is
// tested.
func (e *dockerEnclosure) cpuMounts(ctx context.Context, name, runtime string, l Launch) ([]string, error) {
	n := cpuCount(l.Limits.CPUs)
	if _, known := nestRuntimes[runtime]; n == 0 || (runtime != "" && !known) {
		return nil, nil
	}
	if e.cpus == nil {
		argv := append([]string{e.command(), "exec", e.relay(), HelperPath}, e.d.RelayArgs...)
		out, err := e.sys.output(ctx, append(argv, cpuFilesArg), e.env)
		if err != nil {
			return nil, fmt.Errorf("wall docker: reading the machine's CPUs in the relay: %w", accesskey.ShownError(err))
		}
		if err := json.Unmarshal(out, &e.cpus); err != nil {
			return nil, fmt.Errorf("wall docker: reading the machine's CPUs in the relay: %w", err)
		}
	}
	if err := e.makeTemp(); err != nil {
		return nil, err
	}
	var out []string
	for _, p := range cpuFiles {
		content, ok := e.cpus[p]
		if !ok || shownAt(l.Mounts, p) {
			continue
		}
		file := filepath.Join(e.temp, name+"-cpu-"+path.Base(p))
		if err := os.WriteFile(file, []byte(firstCPUs(p, content, n)), 0o644); err != nil {
			return nil, accesskey.ShownError(err)
		}
		m, err := mount(file, p, true)
		if err != nil {
			return nil, err
		}
		out = append(out, "--mount", m)
	}
	return out, nil
}

// cpuCount is the limit cpus, a number [cpusShape] matches or empty, rounded up; 0 is no
// limit.
func cpuCount(cpus string) int {
	f, err := strconv.ParseFloat(cpus, 64)
	if err != nil {
		return 0
	}
	return int(min(math.Ceil(f), math.MaxInt32))
}

// cpuLine is the line of one CPU in /proc/stat.
var cpuLine = regexp.MustCompile(`^cpu[0-9]+ `)

// firstCPUs is content, the machine's file at p of [cpuFiles], with its first n CPUs
// alone. What the file says of no single CPU stays, such as the sum over all CPUs in
// /proc/stat.
func firstCPUs(p, content string, n int) string {
	if p != statFile {
		return firstIDs(content, n)
	}
	var out []string
	for _, line := range strings.Split(content, "\n") {
		if cpuLine.MatchString(line) {
			if n == 0 {
				continue
			}
			n--
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// firstIDs is a list of CPUs as the kernel writes one, such as 0-3,8-11, cut to its
// first n. A list in another form stays as it is.
func firstIDs(list string, n int) string {
	var out []string
	for _, r := range strings.Split(strings.TrimSpace(list), ",") {
		from, to, ranged := strings.Cut(r, "-")
		if !ranged {
			to = from
		}
		a, errA := strconv.Atoi(from)
		b, errB := strconv.Atoi(to)
		if errA != nil || errB != nil || b < a {
			return list
		}
		if n == 0 {
			break
		}
		b = min(b, a+n-1)
		n -= b - a + 1
		if a == b {
			out = append(out, strconv.Itoa(a))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", a, b))
		}
	}
	return strings.Join(out, ",") + "\n"
}
