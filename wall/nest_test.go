package wall

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestNestReadsItsArguments pins the shapes Nest takes: the working folder or
// --no-daemon, the user, then the launch after --; the app container's --hold, --own and
// --pull before --, with neither the working folder nor --no-daemon; and the three whole
// forms of the host's docker exec, --wait, --dial and --pull alone. The working folder is
// an absolute, clean path below /.
func TestNestReadsItsArguments(t *testing.T) {
	n, err := parseNest([]string{"--dir", "/workspace", "--user", "1000:1000", "--", "claude", "-p", "hi"})
	if err != nil || !n.daemon || n.dir != "/workspace" || n.user != "1000:1000" || !slices.Equal(n.argv, []string{"claude", "-p", "hi"}) || n.hold != "" {
		t.Errorf("got %+v %v", n, err)
	}
	n, err = parseNest([]string{"--no-daemon", "--user", "1000:1000", "--", "sh", "-c", "id"})
	if err != nil || n.daemon || n.dir != "" || n.user != "1000:1000" || !slices.Equal(n.argv, []string{"sh", "-c", "id"}) {
		t.Errorf("with --no-daemon: got %+v %v", n, err)
	}
	n, err = parseNest([]string{"--no-daemon", "--outer-userns", "4026531837", "--user", "1000:1000", "--", "sh"})
	if err != nil || n.outer != "4026531837" || n.user != "1000:1000" || !slices.Equal(n.argv, []string{"sh"}) {
		t.Errorf("with --outer-userns: got %+v %v", n, err)
	}
	n, err = parseNest([]string{"--user", "1000:1000", "--own", "/workspace", "--hold", "/run/qory/app/start", "--pull", "redis:7", "--pull", "example.com/db@sha256:00", "--", "sh", "-c", "--pull x"})
	if err != nil || !n.daemon || n.dir != "" || n.own != "/workspace" || n.hold != "/run/qory/app/start" || !slices.Equal(n.pull, []string{"redis:7", "example.com/db@sha256:00"}) || !slices.Equal(n.argv, []string{"sh", "-c", "--pull x"}) {
		t.Errorf("the app container's: got %+v %v", n, err)
	}
	n, err = parseNest([]string{"--dir", "/workspace", "--user", "1000:1000", "--own", "/workspace", "--hold", "/run/qory/app/start", "--", "sh"})
	if err != nil || !n.daemon || n.dir != "/workspace" || n.own != "/workspace" || n.hold != "/run/qory/app/start" {
		t.Errorf("the app container's with the filter: got %+v %v", n, err)
	}
	if n, err := parseNest([]string{"--wait", "/run/qory/app/pulled"}); err != nil || n.wait != "/run/qory/app/pulled" {
		t.Errorf("--wait: got %+v %v", n, err)
	}
	if n, err := parseNest([]string{"--dial", "172.25.0.4:8080"}); err != nil || n.dial != "172.25.0.4:8080" {
		t.Errorf("--dial: got %+v %v", n, err)
	}
	if n, err := parseNest([]string{"--pull", "redis:7", "--pull", "example.com/db:2"}); err != nil || !n.pullOnly || !slices.Equal(n.pull, []string{"redis:7", "example.com/db:2"}) {
		t.Errorf("--pull alone: got %+v %v", n, err)
	}
	if n, err := parseNest([]string{"--copy", "/workspace"}); err != nil || n.copy != "/workspace" {
		t.Errorf("--copy: got %+v %v", n, err)
	}
	for _, args := range [][]string{
		{"--copy", ""}, {"--copy", "workspace"}, {"--copy", "/"}, {"--copy", "/w/../etc"}, {"--copy", "/w", "--", "sh"},
		nil, {"--user", "1000", "--", "claude"}, {"--dir", "/w", "--user", "1000"}, {"--dir", "/w", "--user", "1000", "claude"},
		{"--dir", "/w", "--user", "1000", "--"}, {"--dir", "/w", "--user", "1000", "--", ""}, {"--dir", "/w", "-u", "1000", "--", "claude"},
		{"--dir", "w", "--user", "1000", "--", "claude"}, {"--dir", "/", "--user", "1000", "--", "claude"},
		{"--dir", "/w/../etc", "--user", "1000", "--", "claude"}, {"--dir", "/w/", "--user", "1000", "--", "claude"},
		{"--dir", "", "--user", "1000", "--", "claude"},
		{"--no-daemon"}, {"--no-daemon", "--user", "1000"}, {"--no-daemon", "--user", "1000", "claude"}, {"--no-daemon", "--user", "1000", "--"},
		{"--no-daemon", "--user", "1000", "--", ""}, {"--no-daemon", "-u", "1000", "--", "claude"}, {"--user", "1000", "--no-daemon", "--", "claude"},
		{"--no-daemon", "--no-daemon", "--user", "1000", "--", "claude"}, {"--no-daemon", "--dir", "/w", "--user", "1000", "--", "claude"},
		{"--dir", "/w", "--no-daemon", "--user", "1000", "--", "claude"},
		{"--dir", "/w", "--user", "1000", "--user", "1001", "--", "sh"}, {"--hold", "/f", "--own", "/w", "--", "sh"},
		{"--user", "1000", "--hold", "/f", "--", "sh"}, {"--user", "1000", "--own", "/w", "--", "sh"},
		{"--user", "1000", "--pull", "redis", "--", "sh"}, {"--user", "1000", "--pull", "", "--hold", "/f", "--own", "/w", "--", "sh"},
		{"--wait", ""}, {"--dial", ""}, {"--wait", "/f", "--", "sh"},
		{"--pull"}, {"--pull", ""}, {"--pull", "redis", "--hold", "/f"}, {"--pull", "redis", "--wait", "/f"},
		{"--dir", "/w", "--user", "1000", "--own", "/w", "--", "sh"}, {"--dir", "/w", "--user", "1000", "--pull", "redis", "--", "sh"},
		{"--no-daemon", "--user", "1000", "--own", "/w", "--hold", "/f", "--", "sh"},
		{"--no-daemon", "--user", "1000", "--pull", "redis", "--", "sh"},
		{"--no-daemon", "--outer-userns", "", "--user", "1000", "--", "sh"}, {"--no-daemon", "--outer-userns", "user:[1]", "--user", "1000", "--", "sh"},
		{"--no-daemon", "--outer-userns", "1", "--outer-userns", "2", "--user", "1000", "--", "sh"}, {"--outer-userns", "1", "--pull", "redis"},
		{"--dir", "/w", "--pull", "redis"}, {"--no-daemon", "--pull", "redis"}, {"--no-daemon", "--wait", "/f"},
	} {
		if n, err := parseNest(args); err == nil {
			t.Errorf("%q was read: %+v", args, n)
		}
	}
}

// TestNestPullsThroughTheDaemonsAPI pins the app container's pulls: a name with no tag
// gets latest, a tag or a digest is kept, the digest is the one the daemon reports, a
// pull's error in the stream or in the answer's status is the image's error, and the
// first failure ends the pulls.
func TestNestPullsThroughTheDaemonsAPI(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from := r.URL.Query().Get("fromImage")
		asked = append(asked, r.Method+" "+r.URL.Path+" "+from)
		switch from {
		case "localhost:5000/denied:latest":
			w.WriteHeader(http.StatusForbidden)
			io.WriteString(w, `{"message":"Get https://localhost:5000/v2/: Forbidden"}`)
		case "example.com/missing:1":
			io.WriteString(w, `{"status":"Pulling from missing"}`+"\n"+`{"errorDetail":{"message":"manifest unknown"},"error":"manifest unknown"}`+"\n")
		default:
			io.WriteString(w, `{"status":"Pulling from x"}`+"\n"+`{"status":"Digest: sha256:aa"}`+"\n"+`{"status":"Status: Downloaded newer image"}`+"\n")
		}
	}))
	defer srv.Close()
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}}
	got := nestPulls(c, []string{"redis", "localhost:5000/db:2", "example.com/db@sha256:bb", "example.com/missing:1", "redis:7"})
	want := []AppPull{{Image: "redis", Digest: "sha256:aa"}, {Image: "localhost:5000/db:2", Digest: "sha256:aa"},
		{Image: "example.com/db@sha256:bb", Digest: "sha256:aa"}, {Image: "example.com/missing:1", Error: "manifest unknown"}}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if want := []string{"POST /images/create redis:latest", "POST /images/create localhost:5000/db:2", "POST /images/create example.com/db@sha256:bb", "POST /images/create example.com/missing:1"}; !slices.Equal(asked, want) {
		t.Errorf("asked %q", asked)
	}
	if got := nestPulls(c, []string{"localhost:5000/denied"}); len(got) != 1 || got[0].Error != "403 Forbidden: Get https://localhost:5000/v2/: Forbidden" {
		t.Errorf("a refused pull: %+v", got)
	}
}

// TestNestWritesThePullsAllAtOnce pins the results file: a JSON list, an empty one for no
// pulls, in a folder of mode 0700 and a file of mode 0600, which waitFile reads once it
// exists.
func TestNestWritesThePullsAllAtOnce(t *testing.T) {
	file := filepath.Join(t.TempDir(), "app", "pulled")
	done := make(chan []byte)
	go func() {
		b, _ := waitFile(file, time.Millisecond)
		done <- b
	}()
	if err := writeAppPulled(file, nil); err != nil {
		t.Fatal(err)
	}
	if b := <-done; string(b) != "[]" {
		t.Errorf("waitFile read %q", b)
	}
	if err := writeAppPulled(file, []AppPull{{Image: "redis", Digest: "sha256:aa"}}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(file)
	var got []AppPull
	if err := json.Unmarshal(b, &got); err != nil || len(got) != 1 || got[0].Digest != "sha256:aa" {
		t.Errorf("the file %s: %v", b, err)
	}
	for p, mode := range map[string]fs.FileMode{filepath.Dir(file): 0o700, file: 0o600} {
		if info, err := os.Stat(p); err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: %v %v, want %v", p, info.Mode(), err, mode)
		}
	}
}

// TestNestAppRestartsTheDaemonAfterThePulls pins the order of the app container's part
// of nest: with images to pull, the daemon starts again after the pulls and before the
// results are written, so the wall copies no file in while a process may hold a token;
// with none, it does not start again; and a restart that fails writes no results.
func TestNestAppRestartsTheDaemonAfterThePulls(t *testing.T) {
	agent := nestOwner{os.Getuid(), os.Getgid()}
	for _, c := range []struct {
		name       string
		pull       []string
		restartErr error
		calls      string
		results    string
	}{
		{"pulls", []string{"redis:7"}, nil, "pull restart", `[{"image":"redis:7","digest":"sha256:aa"}]`},
		{"no pulls", nil, nil, "pull", "[]"},
		{"a failed restart", []string{"redis:7"}, errors.New("nest: dockerd: told to fail"), "pull restart", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			pulled, hold, own := filepath.Join(dir, "app", "pulled"), filepath.Join(dir, "start"), filepath.Join(dir, "workspace")
			if err := errors.Join(os.WriteFile(hold, nil, 0o600), os.Mkdir(own, 0o755)); err != nil {
				t.Fatal(err)
			}
			var calls []string
			pull := func(images []string) []AppPull {
				calls = append(calls, "pull")
				var out []AppPull
				for _, i := range images {
					out = append(out, AppPull{Image: i, Digest: "sha256:aa"})
				}
				return out
			}
			restart := func() error {
				calls = append(calls, "restart")
				if _, err := os.Stat(pulled); err == nil {
					t.Error("the results were written before the restart")
				}
				return c.restartErr
			}
			err := nestApp(nestArgs{pull: c.pull, hold: hold, own: own}, pull, restart, pulled, agent)
			if !errors.Is(err, c.restartErr) || strings.Join(calls, " ") != c.calls {
				t.Errorf("got %v after %q", err, calls)
			}
			b, _ := os.ReadFile(pulled)
			if string(b) != c.results {
				t.Errorf("the results %q, want %q", b, c.results)
			}
		})
	}
}

// TestNestOwnsTheTreeWithoutFollowingLinks pins --own: every entry under the folder is
// changed, a link itself and not its target, and nothing through a linked folder.
func TestNestOwnsTheTreeWithoutFollowingLinks(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("changing a file's owner needs root")
	}
	dir, outside := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(outside, "f"), nil, 0o644)
	os.Mkdir(filepath.Join(dir, "sub"), 0o755)
	os.WriteFile(filepath.Join(dir, "sub", "f"), nil, 0o644)
	os.Symlink(outside, filepath.Join(dir, "out"))
	if err := ownTree(dir, 4321, 4321); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, filepath.Join(dir, "sub"), filepath.Join(dir, "sub", "f"), filepath.Join(dir, "out")} {
		if info, err := os.Lstat(p); err != nil || info.Sys().(*syscall.Stat_t).Uid != 4321 {
			t.Errorf("%s is not 4321's", p)
		}
	}
	if info, _ := os.Stat(filepath.Join(outside, "f")); info.Sys().(*syscall.Stat_t).Uid == 4321 {
		t.Error("the link's target changed its owner")
	}
}

// TestNestCopiesATreeIntoItsFolder pins --copy: folders, files and links with the tar's
// modes and times, a link written as a link and not followed, a file or a link of the
// folder replaced rather than written through, and a name or a link that leads out of
// the folder refused.
func TestNestCopiesATreeIntoItsFolder(t *testing.T) {
	tarOf := func(hs ...tar.Header) io.Reader {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for _, h := range hs {
			w.WriteHeader(&h)
			if h.Typeflag == tar.TypeReg {
				w.Write(make([]byte, h.Size))
			}
		}
		w.Close()
		return &b
	}
	when := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	dir, outside := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(outside, "f"), []byte("kept"), 0o644)
	os.Symlink(filepath.Join(outside, "f"), filepath.Join(dir, "was-a-link"))
	err := copyTree(tarOf(
		tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		tar.Header{Name: "src/", Typeflag: tar.TypeDir, Mode: 0o750, ModTime: when},
		tar.Header{Name: "src/main.js", Typeflag: tar.TypeReg, Mode: 0o640, Size: 3, ModTime: when},
		tar.Header{Name: "out", Typeflag: tar.TypeSymlink, Linkname: filepath.Join(outside, "f")},
		tar.Header{Name: "was-a-link", Typeflag: tar.TypeReg, Mode: 0o600, Size: 1},
	), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		mode fs.FileMode
	}{{"src", fs.ModeDir | 0o750}, {"src/main.js", 0o640}, {"was-a-link", 0o600}} {
		info, err := os.Lstat(filepath.Join(dir, c.name))
		if err != nil || info.Mode() != c.mode {
			t.Errorf("%s: %v %v, want %v", c.name, info.Mode(), err, c.mode)
		} else if c.name != "was-a-link" && !info.ModTime().Equal(when) {
			t.Errorf("%s: the time %v, want %v", c.name, info.ModTime(), when)
		}
	}
	if link, err := os.Readlink(filepath.Join(dir, "out")); err != nil || link != filepath.Join(outside, "f") {
		t.Errorf("the link: %q %v", link, err)
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "f")); string(b) != "kept" {
		t.Errorf("a link of the folder was written through: %q", b)
	}
	for _, h := range []tar.Header{
		{Name: "../escape", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "/etc/escape", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "out/escape", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "src", Typeflag: tar.TypeReg, Mode: 0o644},
		{Name: "fifo", Typeflag: tar.TypeFifo, Mode: 0o644},
	} {
		if err := copyTree(tarOf(h), dir); err == nil {
			t.Errorf("%s was copied", h.Name)
		}
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 1 {
		t.Errorf("the copy wrote outside its folder: %v", entries)
	}
	if _, err := os.Lstat(filepath.Join(dir, "fifo")); err == nil {
		t.Error("a fifo was copied")
	}
}

// TestNestDialsUntilThePortOpens pins --dial's wait: it returns once a listener takes the
// connection.
func TestNestDialsUntilThePortOpens(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	done := make(chan struct{})
	go func() { dialUntil(addr, time.Millisecond); close(done) }()
	select {
	case <-done:
		t.Fatal("dialUntil returned before the port opened")
	case <-time.After(50 * time.Millisecond):
	}
	ln, err = net.Listen("tcp", addr)
	if err != nil {
		t.Skip("the port was taken again:", err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			c.Close()
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("dialUntil did not return once the port opened")
	}
}

// TestNestFindsTheAgentsIDs pins how the agent's user and group are found: numbers as
// given, names in the image's files, and a number with no group only for a user of the
// image's, since the daemon's socket goes to that group. Root is refused either way.
func TestNestFindsTheAgentsIDs(t *testing.T) {
	image := func(kind, key string) (int, int, bool) {
		switch kind + ":" + key {
		case "name:agent", "uid:1000":
			return 1000, 1001, true
		case "group:docker":
			return 0, 2375, true
		case "name:root", "uid:0":
			return 0, 0, true
		}
		return 0, 0, false
	}
	for spec, want := range map[string][2]int{
		"1000:1000":    {1000, 1000},
		"agent":        {1000, 1001},
		"1000":         {1000, 1001},
		"agent:docker": {1000, 2375},
		"1000:2375":    {1000, 2375},
		"5000:5000":    {5000, 5000},
	} {
		uid, gid, err := nestIDs(spec, image)
		if err != nil || uid != want[0] || gid != want[1] {
			t.Errorf("%s: got %d:%d %v, want %d:%d", spec, uid, gid, err, want[0], want[1])
		}
	}
	for _, spec := range []string{"5000", "nobody", "1000:nogroup", "0:0", "root", "1000:0", "0"} {
		if uid, gid, err := nestIDs(spec, image); err == nil {
			t.Errorf("%s: got %d:%d", spec, uid, gid)
		}
	}
}

// TestNestGivesTheInnerContainersTheProxyByAddress pins the agent's docker
// configuration: the proxy the enclosure's environment names, its name resolved, since
// the containers the agent starts do not resolve it, to its IPv4 address when it has
// one, with NO_PROXY carried and with no user name or password; nothing when there is
// no proxy; an error when the name does not resolve.
func TestNestGivesTheInnerContainersTheProxyByAddress(t *testing.T) {
	resolve := func(name string) ([]string, error) {
		switch name {
		case "qory-proxy":
			return []string{"172.25.0.2"}, nil
		case "qory-proxy-both":
			return []string{"fd8a:1b2c:3d4e:5f60::2", "172.25.0.2"}, nil
		case "qory-proxy-v6":
			return []string{"fd8a:1b2c:3d4e:5f60::2"}, nil
		}
		return nil, errors.New("no such host")
	}
	env := func(vars map[string]string) func(string) string {
		return func(k string) string { return vars[k] }
	}
	proxies := func(b []byte) map[string]string {
		t.Helper()
		var c struct {
			Proxies struct{ Default map[string]string } `json:"proxies"`
		}
		if err := json.Unmarshal(b, &c); err != nil {
			t.Fatal(err)
		}
		return c.Proxies.Default
	}

	b, err := nestProxies(env(map[string]string{"HTTPS_PROXY": "http://qory-proxy:3128", "NO_PROXY": "localhost,127.0.0.1"}), resolve)
	if err != nil {
		t.Fatal(err)
	}
	if p := proxies(b); p["httpProxy"] != "http://172.25.0.2:3128" || p["httpsProxy"] != "http://172.25.0.2:3128" || p["noProxy"] != "localhost,127.0.0.1" {
		t.Errorf("got %v", p)
	}
	b, err = nestProxies(env(map[string]string{"HTTP_PROXY": "http://10.0.0.5:3128"}), resolve)
	if err != nil {
		t.Fatal(err)
	}
	if p := proxies(b); p["httpsProxy"] != "http://10.0.0.5:3128" || p["noProxy"] != "" {
		t.Errorf("an address is kept as it is: got %v", p)
	}
	for name, want := range map[string]string{"qory-proxy-both": "http://172.25.0.2:3128", "qory-proxy-v6": "http://[fd8a:1b2c:3d4e:5f60::2]:3128"} {
		b, err = nestProxies(env(map[string]string{"HTTPS_PROXY": "http://" + name + ":3128"}), resolve)
		if err != nil {
			t.Fatal(err)
		}
		if p := proxies(b); p["httpsProxy"] != want {
			t.Errorf("%s: the IPv4 address is taken first, else the first: got %v, want %s", name, p, want)
		}
	}
	if b, err := nestProxies(env(nil), resolve); b != nil || err != nil {
		t.Errorf("no proxy, and a configuration: %s %v", b, err)
	}
	if _, err := nestProxies(env(map[string]string{"HTTPS_PROXY": "http://elsewhere:3128"}), resolve); err == nil {
		t.Error("a name that does not resolve was written")
	}
	if _, err := nestProxies(env(map[string]string{"HTTPS_PROXY": "::"}), resolve); err == nil {
		t.Error("a proxy that is not a URL was written")
	}
	// The session's proxy password stays out of the configuration, so no container or
	// build the agent starts gets it: with a port, without one, by a name that resolves
	// to an IPv6 address, and with an IPv6 address.
	for raw, want := range map[string]string{
		"http://qory:" + nestPassword + "@qory-proxy:3128":    "http://172.25.0.2:3128",
		"http://qory:" + nestPassword + "@10.0.0.5":           "http://10.0.0.5",
		"http://qory:" + nestPassword + "@qory-proxy-v6:3128": "http://[fd8a:1b2c:3d4e:5f60::2]:3128",
		"http://qory:" + nestPassword + "@[fd00::5]:3128":     "http://[fd00::5]:3128",
		"http://qory@qory-proxy:3128":                         "http://172.25.0.2:3128",
	} {
		b, err := nestProxies(env(map[string]string{"HTTPS_PROXY": raw}), resolve)
		if err != nil {
			t.Fatal(err)
		}
		if p := proxies(b); p["httpProxy"] != want || p["httpsProxy"] != want || strings.Contains(string(b), nestPassword) {
			t.Errorf("%s: got %s, want %s for both", raw, b, want)
		}
	}
}

// nestPassword stands in for a session's proxy password; it is no real one.
const nestPassword = "fakenestpasswordforthisexampleonly0123456"

// TestNestNeedsAUserNamespace pins that a Docker of the agent's own starts only where
// the enclosure's root is not the machine's: a map that says otherwise, or cannot be
// read, is refused.
func TestNestNeedsAUserNamespace(t *testing.T) {
	for _, tc := range []struct {
		uidMap string
		ok     bool
	}{
		{"         0     100000      65536\n", true},
		{"0 100000 65536\n65536 200000 1000\n", true},
		{"         0          0 4294967295\n", false},
		{"1000 1000 1\n", false},
		{"", false},
		{"not a map", false},
		{"0 100000 0", false},
	} {
		if err := userNamespaced(tc.uidMap); (err == nil) != tc.ok {
			t.Errorf("%q: %v, want accepted %v", tc.uidMap, err, tc.ok)
		}
	}
}

// TestNestFindsTheDaemonInTheSystemDirectories pins that dockerd is looked for in the
// directories given, in order, and only as an executable file.
func TestNestFindsTheDaemonInTheSystemDirectories(t *testing.T) {
	first, second, empty := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(first, "dockerd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(second, "dockerd"), []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := findDaemon([]string{empty, first, second}); err == nil {
		t.Error("a directory, or a file that is not executable, is taken for the daemon")
	}
	if err := os.Chmod(filepath.Join(second, "dockerd"), 0o755); err != nil {
		t.Fatal(err)
	}
	third := t.TempDir()
	if err := os.WriteFile(filepath.Join(third, "dockerd"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := findDaemon([]string{empty, first, second, third}); err != nil || got != filepath.Join(second, "dockerd") {
		t.Errorf("found %q, %v; want the first executable, in %s", got, err, second)
	}
	for i, d := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		if daemonDirs[i] != d {
			t.Errorf("the daemon is looked for in %v", daemonDirs)
			break
		}
	}
}

// TestNestWritesTheAgentsDockerConfigurationForItAlone pins the owners and modes of the
// agent's docker configuration: the directory above it is root's with mode 0755, so the
// agent's user passes through it and writes nothing there, whatever the umask or the
// image made it; the configuration's directory and file are the agent's, 0700 and 0600,
// and the file is written anew. A link where either directory goes is refused, and what
// it points at is left as it was. As root the test uses another user for the agent;
// otherwise its own, and the owners it checks are that one.
func TestNestWritesTheAgentsDockerConfigurationForItAlone(t *testing.T) {
	root := nestOwner{os.Getuid(), os.Getgid()}
	agent := root
	if root.uid == 0 {
		agent = nestOwner{1000, 1001}
	}
	defer syscall.Umask(syscall.Umask(0o077))
	is := func(p string, mode fs.FileMode, o nestOwner) {
		t.Helper()
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*syscall.Stat_t)
		if info.Mode().Perm() != mode || int(st.Uid) != o.uid || int(st.Gid) != o.gid {
			t.Errorf("%s is %v %d:%d, want %v %d:%d", p, info.Mode().Perm(), st.Uid, st.Gid, mode, o.uid, o.gid)
		}
	}
	config := []byte(`{"proxies":{"default":{"httpProxy":"http://172.25.0.2:3128"}}}`)
	written := func(dir string) {
		t.Helper()
		is(filepath.Dir(dir), 0o755, root)
		is(dir, 0o700, agent)
		is(filepath.Join(dir, "config.json"), 0o600, agent)
		if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err != nil || string(b) != string(config) {
			t.Errorf("the configuration is %q, %v", b, err)
		}
	}

	// Nothing there, not even /run, under a umask that narrows a new /run/qory to 0700.
	dir := filepath.Join(t.TempDir(), "run", "qory", "docker")
	if err := writeNestConfig(dir, config, root, agent); err != nil {
		t.Fatal(err)
	}
	written(dir)

	// The image contains a narrower /run/qory, a wider configuration's directory, and a
	// configuration of its own. The umask while the configuration is written creates
	// config.json 0400, so the file is 0600 only when its mode is set after.
	dir = filepath.Join(t.TempDir(), "run", "qory", "docker")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"auths":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for p, mode := range map[string]fs.FileMode{filepath.Dir(dir): 0o700, dir: 0o777, filepath.Join(dir, "config.json"): 0o644} {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	func() {
		defer syscall.Umask(syscall.Umask(0o377))
		if err := writeNestConfig(dir, config, root, agent); err != nil {
			t.Fatal(err)
		}
	}()
	written(dir)

	// A link where either directory goes.
	for _, link := range []string{"qory", "qory/docker"} {
		run := filepath.Join(t.TempDir(), "run")
		elsewhere := filepath.Join(filepath.Dir(run), "elsewhere")
		for _, d := range []string{elsewhere, filepath.Dir(filepath.Join(run, link))} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(elsewhere, filepath.Join(run, link)); err != nil {
			t.Fatal(err)
		}
		if err := writeNestConfig(filepath.Join(run, "qory", "docker"), config, root, agent); err == nil {
			t.Errorf("run/%s as a link was taken", link)
		}
		is(elsewhere, 0o700, root)
		if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
			t.Errorf("run/%s as a link: %d entries written where it points", link, len(entries))
		}
	}
}

// TestNestStartsTheDaemonWithTheProxyAndTheSystemPath pins what the daemon, and
// everything it starts as the enclosure's root, runs with: the system directories as
// PATH whatever the run's lists, the proxy in both cases without its user name and
// password, and the wall's bundle when the run has one. What the run sets for the
// agent, a PATH into the workspace, a library to preload, where the daemon keeps
// things, stays the agent's.
func TestNestStartsTheDaemonWithTheProxyAndTheSystemPath(t *testing.T) {
	run := map[string]string{
		"PATH":              "/work/node_modules/.bin:/work/bin:/usr/bin:/bin",
		"LD_PRELOAD":        "/work/preload.so",
		"LD_LIBRARY_PATH":   "/work/lib",
		"XTABLES_LIBDIR":    "/work/xtables",
		"DOCKER_TMPDIR":     "/work/tmp",
		"DOCKER_DRIVER":     "vfs",
		"DOCKER_HOST":       "tcp://0.0.0.0:2375",
		"DOCKER_CERT_PATH":  "/work/certs",
		"DOCKER_TLS_VERIFY": "1",
		"SSL_CERT_FILE":     "/work/ca.pem",
		"HOME":              "/work",
		"TMPDIR":            "/work/tmp",
		"HTTP_PROXY":        "http://qory-proxy:3128",
		"HTTPS_PROXY":       "http://qory-proxy:3128",
		"NO_PROXY":          "localhost,127.0.0.1,::1",
		"http_proxy":        "http://qory-proxy:3128",
		"https_proxy":       "http://qory-proxy:3128",
		"no_proxy":          "localhost,127.0.0.1,::1",
	}
	env := func(vars map[string]string) func(string) string {
		return func(k string) string { return vars[k] }
	}
	system := "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	proxies := []string{
		"HTTP_PROXY=http://qory-proxy:3128", "HTTPS_PROXY=http://qory-proxy:3128", "NO_PROXY=localhost,127.0.0.1,::1",
		"http_proxy=http://qory-proxy:3128", "https_proxy=http://qory-proxy:3128", "no_proxy=localhost,127.0.0.1,::1",
	}
	for _, tc := range []struct {
		vars   map[string]string
		bundle string
		want   []string
	}{
		{run, BundlePath, append(append([]string{system}, proxies...), "SSL_CERT_FILE="+BundlePath)},
		{run, "", append([]string{system}, proxies...)},
		{map[string]string{"PATH": "/work/bin", "LD_PRELOAD": "/work/preload.so"}, "", []string{system}},
		// The session's proxy password stays out of the daemon's environment: with a
		// port, without one, and with an IPv6 address. A value with no user name, or
		// that is not a URL, stays as it is.
		{map[string]string{
			"HTTP_PROXY":  "http://qory:" + nestPassword + "@qory-proxy:3128",
			"HTTPS_PROXY": "http://qory:" + nestPassword + "@qory-proxy",
			"http_proxy":  "http://qory:" + nestPassword + "@[fd00::5]:3128",
			"https_proxy": "qory-proxy:3128",
			"NO_PROXY":    "localhost,127.0.0.1,::1",
		}, "", []string{system,
			"HTTP_PROXY=http://qory-proxy:3128", "HTTPS_PROXY=http://qory-proxy", "NO_PROXY=localhost,127.0.0.1,::1",
			"http_proxy=http://[fd00::5]:3128", "https_proxy=qory-proxy:3128",
		}},
	} {
		if got := daemonEnv(env(tc.vars), tc.bundle); strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
			t.Errorf("bundle %q: got\n%s\nwant\n%s", tc.bundle, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
		}
	}
}

// TestNestSetsOneDockerConfigForTheAgent pins the agent's DOCKER_CONFIG. A run that
// sets none, or an empty one, which the docker command reads as none, has the agent's
// docker configuration written, and once it is written the agent's environment contains
// one DOCKER_CONFIG, the wall's, first for getenv as well; the run's other variables stay
// as they are, in their order. A run with no proxy has none written and keeps its
// environment, and an error writing it is returned. A run that sets a non-empty
// DOCKER_CONFIG keeps its own, and nothing is written.
func TestNestSetsOneDockerConfigForTheAgent(t *testing.T) {
	getenv := func(environ []string, k string) (string, bool) {
		for _, e := range environ {
			if v, ok := strings.CutPrefix(e, k+"="); ok {
				return v, true
			}
		}
		return "", false
	}
	ours := "DOCKER_CONFIG=" + nestConfig
	failed := errors.New("read-only file system")
	for _, tc := range []struct {
		name    string
		environ []string
		wrote   bool  // what write returns
		err     error // what write returns
		called  bool  // whether write is called
		want    []string
	}{
		{"unset", []string{"PATH=/usr/bin:/bin", "HOME=/work"}, true, nil, true,
			[]string{"PATH=/usr/bin:/bin", "HOME=/work", ours}},
		{"empty", []string{"PATH=/usr/bin:/bin", "DOCKER_CONFIG=", "HOME=/work"}, true, nil, true,
			[]string{"PATH=/usr/bin:/bin", "HOME=/work", ours}},
		{"empty, then a directory", []string{"DOCKER_CONFIG=", "HOME=/work", "DOCKER_CONFIG=/work/.docker"}, true, nil, true,
			[]string{"HOME=/work", ours}},
		{"empty twice", []string{"DOCKER_CONFIG=", "DOCKER_CONFIG=", "HOME=/work"}, true, nil, true,
			[]string{"HOME=/work", ours}},
		{"empty, no proxy", []string{"DOCKER_CONFIG=", "HOME=/work"}, false, nil, true,
			[]string{"DOCKER_CONFIG=", "HOME=/work"}},
		{"unset, the write failing", []string{"HOME=/work"}, false, failed, true, nil},
		{"the run's own", []string{"DOCKER_CONFIG=/work/.docker", "HOME=/work"}, true, nil, false,
			[]string{"DOCKER_CONFIG=/work/.docker", "HOME=/work"}},
		{"the run's own, then empty", []string{"DOCKER_CONFIG=/work/.docker", "DOCKER_CONFIG=", "HOME=/work"}, true, nil, false,
			[]string{"DOCKER_CONFIG=/work/.docker", "DOCKER_CONFIG=", "HOME=/work"}},
	} {
		called := false
		got, err := nestAgentEnv(slices.Clone(tc.environ), func() (bool, error) {
			called = true
			return tc.wrote, tc.err
		})
		if called != tc.called {
			t.Errorf("%s: write called: %v, want %v", tc.name, called, tc.called)
		}
		if tc.err != nil {
			if !errors.Is(err, tc.err) {
				t.Errorf("%s: got %v, want %v", tc.name, err, tc.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
			t.Errorf("%s: got\n%s\nwant\n%s", tc.name, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
		}
		if tc.called && tc.wrote {
			n := 0
			for _, e := range got {
				if strings.HasPrefix(e, "DOCKER_CONFIG=") {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%s: %d DOCKER_CONFIG entries, want 1", tc.name, n)
			}
		}
		want, _ := getenv(tc.want, "DOCKER_CONFIG")
		if v, _ := getenv(got, "DOCKER_CONFIG"); v != want {
			t.Errorf("%s: getenv reads DOCKER_CONFIG as %q, want %q", tc.name, v, want)
		}
	}
}

// TestNestExitsWithTheLaunchsStatus pins the status nest exits with: the launch's exit
// code, or 128 and the signal that ended it.
func TestNestExitsWithTheLaunchsStatus(t *testing.T) {
	for _, c := range []struct {
		ws   syscall.WaitStatus
		want int
	}{{0, 0}, {3 << 8, 3}, {syscall.WaitStatus(syscall.SIGTERM), 143}, {syscall.WaitStatus(syscall.SIGKILL), 137}} {
		if got := nestExitCode(c.ws); got != c.want {
			t.Errorf("%#x: exits %d, want %d", uint32(c.ws), got, c.want)
		}
	}
}
