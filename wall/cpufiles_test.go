package wall

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// machineCPUs are the [cpuFiles] of a machine with n CPUs, with /proc/cpuinfo in the
// form of arch.
func machineCPUs(n int, arch string) map[string]string {
	stat, info := "cpu  90 0 0 900 0 0 0 0 0 0\n", ""
	for i := range n {
		stat += fmt.Sprintf("cpu%d %d 0 0 100 0 0 0 0 0 0\n", i, i)
		if arch == "amd64" {
			info += fmt.Sprintf("processor\t: %d\nvendor_id\t: GenuineIntel\nsiblings\t: %d\ncore id\t\t: %d\nflags\t\t: fpu vme\n\n", i, n, i)
		} else {
			info += fmt.Sprintf("processor\t: %d\nBogoMIPS\t: 48.00\nFeatures\t: fp asimd\nCPU part\t: 0x000\n\n", i)
		}
	}
	files := map[string]string{statFile: stat + "intr 5 0 1\nctxt 7\nbtime 1700000000\n", cpuinfoFile: info}
	for _, p := range cpuFiles[2:] {
		files[p] = fmt.Sprintf("0-%d\n", n-1)
	}
	return files
}

// shownCPUs are how many CPUs the container's copy of each of [cpuFiles] has, by path,
// read from the read-only binds in the docker command args; and the copies' content.
func shownCPUs(t *testing.T, args string) (map[string]int, map[string]string) {
	t.Helper()
	counts, contents := map[string]int{}, map[string]string{}
	for _, p := range cpuFiles {
		m := regexp.MustCompile(`type=bind,src=([^, ]+),dst=`+regexp.QuoteMeta(p)+`,readonly`).FindAllStringSubmatch(args, -1)
		if len(m) == 0 {
			continue
		}
		b, err := os.ReadFile(m[0][1])
		if err != nil || len(m) > 1 {
			t.Fatalf("%d binds of %s, %v", len(m), p, err)
		}
		contents[p] = string(b)
		switch p {
		case statFile:
			counts[p] = len(regexp.MustCompile(`(?m)^cpu[0-9]+ `).FindAllString(string(b), -1))
		case cpuinfoFile:
			counts[p] = strings.Count(string(b), "processor\t:")
		default:
			var last int
			if string(b) != "0\n" {
				if _, err := fmt.Sscanf(string(b), "0-%d\n", &last); err != nil {
					t.Fatalf("%s: %q", p, b)
				}
			}
			counts[p] = last + 1
		}
	}
	return counts, contents
}

// TestTheContainersShowTheirCPULimit pins the CPUs that programs count in each of the
// five containers with the launch's limits: as many as the limit, rounded up, and at
// most the machine's, which the relay prints once per enclosure. Without a limit, or
// with 0, which the engine reads as none, nothing is bound and nothing is read.
func TestTheContainersShowTheirCPULimit(t *testing.T) {
	ctx := context.Background()
	containers := map[string]func(*dockerEnclosure, *recorder, Limits) (string, error){
		"agent": func(e *dockerEnclosure, _ *recorder, lim Limits) (string, error) {
			l := launch()
			l.Limits = lim
			got, err := e.Wrap(ctx, l)
			return words(got.Args), err
		},
		"after": func(e *dockerEnclosure, _ *recorder, lim Limits) (string, error) {
			l := launch()
			l.Limits = lim
			got, err := e.WrapAfter(ctx, l)
			return words(got.Args), err
		},
		"setup": func(e *dockerEnclosure, rec *recorder, lim Limits) (string, error) {
			l := setupLaunch()
			l.Limits = lim
			err := e.StartSetup(ctx, l)
			return lineOf(rec, "docker run --detach "), err
		},
		"step": func(e *dockerEnclosure, rec *recorder, lim Limits) (string, error) {
			l := stepLaunch()
			l.Limits = lim
			_, err := e.WrapStep(ctx, l)
			return lineOf(rec, "docker create --name qory-"+runID+"-step "), err
		},
		"app": func(e *dockerEnclosure, rec *recorder, lim Limits) (string, error) {
			l := appLaunch()
			l.Limits = lim
			_, err := e.CreateApp(ctx, l, nil)
			return lineOf(rec, "docker create --name qory-"+runID+"-app "), err
		},
	}
	for name, start := range containers {
		for limit, want := range map[string]int{"": 0, "0": 0, "0.5": 1, "1": 1, "3.5": 4, "4": 4, "18": 18, "40": 18} {
			t.Run(name+" with "+limit, func(t *testing.T) {
				rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000, cpus: machineCPUs(18, "arm64")}
				e := appRun(t, rec)
				e.d.HoldArgs = []string{"run", "hold"}
				defer e.Close(ctx)
				line, err := start(e, rec, Limits{CPUs: limit})
				if err != nil {
					t.Fatal(err)
				}
				if limit != "" && !strings.Contains(line, " --cpus "+limit+" ") {
					t.Fatalf("no --cpus %s: %s", limit, line)
				}
				got, _ := shownCPUs(t, line)
				if want == 0 && len(got) > 0 {
					t.Errorf("CPUs shown without a limit: %v", got)
				}
				for _, p := range cpuFiles {
					if got[p] != want {
						t.Errorf("%s shows %d CPUs, want %d", p, got[p], want)
					}
				}
				read := "docker exec qory-" + runID + "-relay " + HelperPath + " run relay " + cpuFilesArg
				reads := slices.DeleteFunc(slices.Clone(rec.lines), func(l string) bool { return l != read })
				if len(reads) != min(want, 1) {
					t.Errorf("the relay printed the machine's CPUs %d times", len(reads))
				}
			})
		}
	}
}

// lineOf is the first command of the recorder that starts with prefix.
func lineOf(rec *recorder, prefix string) string {
	for _, l := range rec.lines {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

// TestTheCPUFilesAreTheMachinesCut pins the copies' text: the machine's lines for its
// first CPUs, on amd64 and arm64, and each line that is about no single CPU.
func TestTheCPUFilesAreTheMachinesCut(t *testing.T) {
	for _, arch := range []string{"amd64", "arm64"} {
		all, two := machineCPUs(8, arch), machineCPUs(2, arch)
		want := two[cpuinfoFile]
		if arch == "amd64" {
			// What the machine says of a CPU stays, its siblings included.
			want = strings.ReplaceAll(want, "siblings\t: 2", "siblings\t: 8")
		}
		if got := firstCPUs(cpuinfoFile, all[cpuinfoFile], 2); got != want {
			t.Errorf("%s: %q, want %q", arch, got, want)
		}
		if got := firstCPUs(statFile, all[statFile], 2); got != two[statFile] {
			t.Errorf("%s: %q, want %q", arch, got, two[statFile])
		}
	}
	for _, c := range []struct {
		list string
		n    int
		want string
	}{
		{"0-17\n", 4, "0-3\n"}, {"0-17\n", 1, "0\n"}, {"0-17\n", 40, "0-17\n"}, {"0\n", 4, "0\n"},
		{"0-1,4-7\n", 4, "0-1,4-5\n"}, {"0,2,4,6\n", 2, "0,2\n"}, {"0-1,4-7\n", 2, "0-1\n"}, {"none\n", 2, "none\n"},
	} {
		if got := firstCPUs(onlineFile, c.list, c.n); got != c.want {
			t.Errorf("the first %d of %q are %q, want %q", c.n, c.list, got, c.want)
		}
	}
}

// TestACPUFileThatCannotBeBoundIsLeftOut pins what starts a container as without the
// copies: a file the machine does not have, one the launch shows something at, and a
// runtime the wall does not know.
func TestACPUFileThatCannotBeBoundIsLeftOut(t *testing.T) {
	wrap := func(rt string, cpus map[string]string, mounts ...Mount) (map[string]int, error) {
		rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, cpus: cpus}
		d := &Docker{Helper: "/h", RelayArgs: []string{"relay"}, sys: rec}
		e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "i", Runtime: rt})
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close(context.Background())
		l := launch()
		l.Limits, l.Mounts = Limits{CPUs: "2"}, append(l.Mounts, mounts...)
		got, err := e.Wrap(context.Background(), l)
		if err != nil {
			return nil, err
		}
		counts, _ := shownCPUs(t, words(got.Args))
		return counts, nil
	}
	noOnline := machineCPUs(8, "amd64")
	delete(noOnline, onlineFile)
	if got, err := wrap("", noOnline); err != nil || got[onlineFile] != 0 || got[statFile] != 2 {
		t.Errorf("without %s on the machine: %v, %v", onlineFile, got, err)
	}
	if got, err := wrap("", machineCPUs(8, "amd64"), Mount{Path: "/data/stat", Target: statFile}); err != nil || got[statFile] != 0 || got[cpuinfoFile] != 2 {
		t.Errorf("with a mount at %s: %v, %v", statFile, got, err)
	}
	if got, err := wrap("runsc", machineCPUs(8, "amd64")); err != nil || len(got) != 0 {
		t.Errorf("under a runtime the wall does not know: %v, %v", got, err)
	}
}

// TestTheRelayPrintsTheMachinesCPUs pins the relay's mode that the wall reads: the files
// this machine has, whole, and no forward.
func TestTheRelayPrintsTheMachinesCPUs(t *testing.T) {
	var out bytes.Buffer
	if err := Relay(context.Background(), []string{cpuFilesArg}, &out); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v: %q", err, out.String())
	}
	if runtime.GOOS != "linux" {
		return
	}
	for _, p := range cpuFiles {
		if got[p] == "" {
			t.Errorf("no %s", p)
		}
	}
}
