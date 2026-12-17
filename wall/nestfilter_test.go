package wall

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNestFilterRoutes pins the endpoints the filter passes on, with and without the
// version prefix, and the requests it refuses before their body.
func TestNestFilterRoutes(t *testing.T) {
	for _, c := range []struct {
		method, path, raw, query, contentType string
		kind                                  int
		refused                               string
	}{
		{method: "GET", path: "/_ping"},
		{method: "HEAD", path: "/v1.47/_ping"},
		{method: "GET", path: "/v1.47/version"},
		{method: "GET", path: "/info"},
		{method: "GET", path: "/v1.47/events"},
		{method: "GET", path: "/v1.47/system/df"},
		{method: "POST", path: "/v1.47/auth"},
		{method: "GET", path: "/v1.47/containers/json"},
		{method: "POST", path: "/v1.47/containers/abc/attach"},
		{method: "POST", path: "/v1.47/containers/abc/start"},
		{method: "POST", path: "/v1.47/exec/abc/start"},
		{method: "POST", path: "/v1.47/images/create"},
		{method: "GET", path: "/v1.47/images/library/alpine:3/json"},
		{method: "POST", path: "/v1.47/session"},
		{method: "POST", path: "/grpc"},
		{method: "POST", path: "/v1.47/networks/create"},
		{method: "GET", path: "/v1.47/distribution/alpine/json"},
		{method: "POST", path: "/v1.47/commit"},
		{method: "POST", path: "/v1.47/build", query: "t=app&networkmode=default"},
		{method: "POST", path: "/v1.47/build/prune"},
		{method: "POST", path: "/v1.47/containers/create", kind: bodyCreate},
		{method: "post", path: "/containers/create", kind: bodyCreate},
		{method: "POST", path: "/v1.47/containers/abc/exec", kind: bodyExec},
		{method: "POST", path: "/v1.47/volumes/create", kind: bodyVolume},
		{method: "GET", path: "/v1.47/plugins", refused: "/plugins of the Docker API"},
		{method: "POST", path: "/v1.47/plugins/pull", refused: "/plugins/pull of the Docker API"},
		{method: "GET", path: "/swarm", refused: "/swarm of the Docker API"},
		{method: "GET", path: "/v1.47/services", refused: "/services of the Docker API"},
		{method: "GET", path: "/v1.47/nodes", refused: "/nodes of the Docker API"},
		{method: "GET", path: "/v1.47/tasks", refused: "/tasks of the Docker API"},
		{method: "GET", path: "/v1.47/secrets", refused: "/secrets of the Docker API"},
		{method: "GET", path: "/v1.47/configs", refused: "/configs of the Docker API"},
		{method: "GET", path: "/v1.47/system/other", refused: "/system/other of the Docker API"},
		{method: "GET", path: "/v1.47", refused: " of the Docker API"},
		{method: "GET", path: "/", refused: "/ of the Docker API"},
		{method: "POST", path: "/v1.47/containers/../plugins/pull", refused: "the path"},
		{method: "POST", path: "/v1.47//containers/create", refused: "the path"},
		{method: "POST", path: "/v1.47/containers/create/", refused: "the path"},
		{method: "POST", path: "/v1.47/containers/a/b/exec", raw: "/v1.47/containers/a%2Fb/exec", refused: "the path"},
		{method: "POST", path: "/v1.47/build", query: "networkmode=host", refused: "docker build --network=host"},
		{method: "POST", path: "/build", query: "networkmode=default&networkmode=HOST", refused: "docker build --network=host"},
		{method: "POST", path: "/v1.47/build", contentType: "application/x-www-form-urlencoded; charset=utf-8", refused: "a form body on /build"},
	} {
		q, _ := url.ParseQuery(c.query)
		kind, err := nestRoute(c.method, c.path, c.raw, q, c.contentType)
		if c.refused != "" {
			if err == nil || !strings.Contains(err.Error(), c.refused) || !strings.HasSuffix(err.Error(), "is not allowed in this session") {
				t.Errorf("%s %s?%s: %v, want a refusal of %q", c.method, c.path, c.query, err, c.refused)
			}
			continue
		}
		if err != nil || kind != c.kind {
			t.Errorf("%s %s?%s: %d %v, want %d", c.method, c.path, c.query, kind, err, c.kind)
		}
	}
}

// fakeBinds records the binds a filter makes in a test, by the path in the working
// folder, and refuses the paths in refuse.
type fakeBinds struct {
	made    []string
	removed []string
	refuse  map[string]error
}

func (b *fakeBinds) bind(rel string, readOnly bool) (string, func(), error) {
	if err := b.refuse[rel]; err != nil {
		return "", nil, err
	}
	mode := "rw"
	if readOnly {
		mode = "ro"
	}
	made := filepath.Join(nestBinds, rel+"-"+mode)
	b.made = append(b.made, rel+" "+mode)
	return made, func() { b.removed = append(b.removed, rel) }, nil
}

// TestNestFilterChecksTheCreate pins each item of a container's create that the filter
// refuses, in the forms the daemon reads, and what it passes.
func TestNestFilterChecksTheCreate(t *testing.T) {
	for _, c := range []struct {
		name, body, refused string
	}{
		{"privileged", `{"HostConfig":{"Privileged":true}}`, "qory: --privileged is not allowed in this session"},
		{"privileged in lower case", `{"hostconfig":{"privileged":true}}`, "--privileged"},
		{"pid host", `{"HostConfig":{"PidMode":"host"}}`, "--pid=host"},
		{"network host", `{"HostConfig":{"NetworkMode":"host"}}`, "--network=host"},
		{"ipc host", `{"HostConfig":{"IpcMode":"host"}}`, "--ipc=host"},
		{"uts host", `{"HostConfig":{"UTSMode":"host"}}`, "--uts=host"},
		{"userns host", `{"HostConfig":{"UsernsMode":"host"}}`, "--userns=host"},
		{"cgroupns host", `{"HostConfig":{"CgroupnsMode":"host"}}`, "--cgroupns=host"},
		{"cap add", `{"HostConfig":{"CapAdd":["SYS_ADMIN"]}}`, "--cap-add"},
		{"cap add as a string", `{"HostConfig":{"CapAdd":"SYS_ADMIN"}}`, "--cap-add"},
		{"device", `{"HostConfig":{"Devices":[{"PathOnHost":"/dev/fuse","PathInContainer":"/dev/fuse","CgroupPermissions":"rwm"}]}}`, "--device"},
		{"device request", `{"HostConfig":{"DeviceRequests":[{"Count":-1}]}}`, "--gpus"},
		{"device cgroup rule", `{"HostConfig":{"DeviceCgroupRules":["c 10:229 rwm"]}}`, "--device-cgroup-rule"},
		{"security option", `{"HostConfig":{"SecurityOpt":["apparmor=unconfined"]}}`, "--security-opt"},
		{"runtime", `{"HostConfig":{"Runtime":"sysbox-runc"}}`, "--runtime sysbox-runc"},
		{"bind of /", `{"HostConfig":{"Binds":["/:/host"]}}`, "qory: a bind of / is not allowed in this session; bind a path in /workspace"},
		{"bind beside the folder", `{"HostConfig":{"Binds":["/workspace2:/w"]}}`, "a bind of /workspace2 is not allowed"},
		{"bind out by dots", `{"HostConfig":{"Binds":["/workspace/../etc:/e:ro"]}}`, "a bind of /workspace/../etc is not allowed"},
		{"mount of /", `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/","Target":"/host"}]}}`, "a bind of / is not allowed"},
		{"mount in lower case", `{"HostConfig":{"Mounts":[{"type":"bind","source":"/srv","target":"/h"}]}}`, "a bind of /srv is not allowed"},
		{"bind not recursive", `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/workspace","Target":"/w","BindOptions":{"NonRecursive":true}}]}}`, "bind-recursive=disabled"},
		{"volume driver", `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"v","Target":"/v","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/"}}}}]}}`, "a volume driver or its options"},
		{"named pipe", `{"HostConfig":{"Mounts":[{"Type":"npipe","Source":"/p","Target":"/p"}]}}`, "--mount type=npipe"},
		{"image", `{"HostConfig":{"Mounts":[{"Type":"image","Source":"alpine","Target":"/i"}]}}`, "--mount type=image"},
		{"bind with no source", `{"HostConfig":{"Mounts":[{"Type":"bind","Target":"/w"}]}}`, "cannot be read"},
		{"two keys for one field", `{"HostConfig":{"Privileged":false,"privileged":true}}`, "cannot be read"},
		{"two keys for HostConfig", `{"HostConfig":{},"hostConfig":{"Privileged":true}}`, "cannot be read"},
		{"two keys in a mount", `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/workspace","source":"/","Target":"/w"}]}}`, "cannot be read"},
		{"privileged not a bool", `{"HostConfig":{"Privileged":"yes"}}`, "cannot be read"},
		{"not JSON", `{"HostConfig":`, "cannot be read"},
		{"bind of four parts", `{"HostConfig":{"Binds":["/workspace:/w:ro:x"]}}`, "cannot be read"},
	} {
		b := &fakeBinds{}
		f := &nestFilter{dir: "/workspace", bind: b.bind}
		out, undo, err := f.checkCreate([]byte(c.body))
		var no nestRefusal
		if !errors.As(err, &no) || !strings.Contains(err.Error(), c.refused) || out != nil || undo != nil {
			t.Errorf("%s: %s, %v; want the refusal %q", c.name, out, err, c.refused)
		}
	}

	for _, c := range []struct {
		name, body string
		made       []string
		// host is the HostConfig passed on, with the binds the filter made.
		host string
	}{
		{name: "no host configuration", body: `{"Image":"alpine","Cmd":["true"]}`},
		{name: "plain", body: `{"Image":"alpine","HostConfig":{"Privileged":false,"NetworkMode":"default","PidMode":"container:abc","CapDrop":["ALL"],"Runtime":"runc","SecurityOpt":[],"Tmpfs":{"/run":""}}}`,
			host: `{"CapDrop":["ALL"],"NetworkMode":"default","PidMode":"container:abc","Privileged":false,"Runtime":"runc","SecurityOpt":[],"Tmpfs":{"/run":""}}`},
		{name: "the working folder", body: `{"HostConfig":{"Binds":["/workspace:/app"]}}`, made: []string{". rw"},
			host: `{"Binds":["/run/qory/dockerd/binds/.-rw:/app"]}`},
		{name: "read-only binds", body: `{"HostConfig":{"Binds":["/workspace/src:/src:ro,z","/workspace/data/:/data:rw"]}}`, made: []string{"src ro", "data rw"},
			host: `{"Binds":["/run/qory/dockerd/binds/src-ro:/src:ro,z","/run/qory/dockerd/binds/data-rw:/data:rw"]}`},
		{name: "volumes", body: `{"HostConfig":{"Binds":["cache:/cache","/anonymous","cache:/c2:ro"],"Mounts":[{"Type":"volume","Source":"v","Target":"/v","VolumeOptions":{"NoCopy":true}},{"Type":"tmpfs","Target":"/t"}]}}`,
			host: `{"Binds":["cache:/cache","/anonymous","cache:/c2:ro"],"Mounts":[{"Source":"v","Target":"/v","Type":"volume","VolumeOptions":{"NoCopy":true}},{"Target":"/t","Type":"tmpfs"}]}`},
		{name: "mounts", body: `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/workspace/a","Target":"/a","ReadOnly":true,"BindOptions":{"Propagation":"rprivate"}},{"type":"bind","source":"/workspace","target":"/w"}]}}`,
			made: []string{"a ro", ". rw"},
			host: `{"Mounts":[{"BindOptions":{"Propagation":"rprivate"},"ReadOnly":true,"Source":"/run/qory/dockerd/binds/a-ro","Target":"/a","Type":"bind"},{"source":"/run/qory/dockerd/binds/.-rw","target":"/w","type":"bind"}]}`},
		{name: "the last of two HostConfig keys", body: `{"HostConfig":{"Privileged":true},"HostConfig":{"Binds":["/workspace:/w"]}}`, made: []string{". rw"},
			host: `{"Binds":["/run/qory/dockerd/binds/.-rw:/w"]}`},
	} {
		b := &fakeBinds{}
		f := &nestFilter{dir: "/workspace", bind: b.bind}
		out, undo, err := f.checkCreate([]byte(c.body))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if strings.Join(b.made, "; ") != strings.Join(c.made, "; ") || (undo != nil) != (len(c.made) > 0) {
			t.Errorf("%s: made %q (undo %v), want %q", c.name, b.made, undo != nil, c.made)
		}
		var top map[string]json.RawMessage
		if err := json.Unmarshal(out, &top); err != nil {
			t.Errorf("%s: %s: %v", c.name, out, err)
			continue
		}
		if c.host != "" && string(top["HostConfig"]) != c.host {
			t.Errorf("%s: the HostConfig passed on is\n%s\nwant\n%s", c.name, top["HostConfig"], c.host)
		}
	}
}

// TestNestFilterRemovesItsBindsOnARefusal pins that the binds a create's check made are
// removed when a later bind of the same create is refused.
func TestNestFilterRemovesItsBindsOnARefusal(t *testing.T) {
	b := &fakeBinds{refuse: map[string]error{"link": nestRefusal("qory: a bind of /workspace/link is not allowed in this session; its path has a symbolic link")}}
	f := &nestFilter{dir: "/workspace", bind: b.bind}
	_, undo, err := f.checkCreate([]byte(`{"HostConfig":{"Binds":["/workspace/a:/a","/workspace/link:/l"]}}`))
	if err == nil || !strings.Contains(err.Error(), "symbolic link") || undo != nil {
		t.Fatalf("%v", err)
	}
	if strings.Join(b.removed, " ") != "a" {
		t.Errorf("removed %q, want a", b.removed)
	}
}

// TestNestFilterChecksExecAndVolumes pins the checks of an exec's create and a volume's.
func TestNestFilterChecksExecAndVolumes(t *testing.T) {
	for body, refused := range map[string]string{
		`{"Cmd":["sh"]}`:                         "",
		`{"Cmd":["sh"],"Privileged":false}`:      "",
		`{"Cmd":["sh"],"Privileged":true}`:       "docker exec --privileged",
		`{"privileged":true}`:                    "docker exec --privileged",
		`{"Privileged":true,"privileged":false}`: "cannot be read",
	} {
		err := checkExec([]byte(body))
		if refused == "" && err != nil || refused != "" && (err == nil || !strings.Contains(err.Error(), refused)) {
			t.Errorf("exec %s: %v, want %q", body, err, refused)
		}
	}
	for body, refused := range map[string]string{
		`{"Name":"cache"}`:                                                     "",
		`{"Name":"cache","Driver":"local"}`:                                    "",
		`{"Name":"cache","DriverOpts":{}}`:                                     "",
		`{"Name":"root","DriverOpts":{"type":"none","o":"bind","device":"/"}}`: "a volume driver or its options",
		`{"Name":"t","Driver":"local","driveropts":{"type":"tmpfs"}}`:          "a volume driver or its options",
		`{"Name":"x","Driver":"sshfs"}`:                                        "a volume driver or its options",
	} {
		err := checkVolume([]byte(body))
		if refused == "" && err != nil || refused != "" && (err == nil || !strings.Contains(err.Error(), refused)) {
			t.Errorf("volume %s: %v, want %q", body, err, refused)
		}
	}
}

// TestNestFilterReadsMountinfo pins the reading of /proc/self/mountinfo and the
// refusal of a read-write bind that is, or holds, a read-only path.
func TestNestFilterReadsMountinfo(t *testing.T) {
	info := `22 1 0:21 / / rw,relatime - overlay overlay rw,lowerdir=/l
30 22 0:30 / /workspace rw,relatime shared:5 - ext4 /dev/sda1 rw
31 30 0:30 /hooks.json /workspace/my\040dir/hooks.json ro,relatime - ext4 /dev/sda1 rw
40 22 0:40 / /run/qory/dockerd/binds/1 rw,relatime - ext4 /dev/sda1 rw
41 40 0:30 /hooks.json /run/qory/dockerd/binds/1/my\040dir/hooks.json ro,relatime - ext4 /dev/sda1 rw
42 22 0:41 / /run/qory/dockerd/binds/2 rw,relatime - squashfs /dev/loop0 ro
43 22 0:30 / /run/qory/dockerd/binds/3 rw,relatime - ext4 /dev/sda1 rw
44 22 0:30 / /run/qory/dockerd/binds/30 ro,relatime - ext4 /dev/sda1 rw
`
	mounts := parseMountinfo([]byte(info))
	if len(mounts) != 8 || mounts[2].point != "/workspace/my dir/hooks.json" || !mounts[2].readOnly || mounts[1].readOnly || !mounts[5].readOnly {
		t.Fatalf("%+v", mounts)
	}
	for target, want := range map[string]string{
		"/run/qory/dockerd/binds/1": "it holds a read-only path, so bind it read-only",
		"/run/qory/dockerd/binds/2": "it is read-only, so bind it read-only",
		"/run/qory/dockerd/binds/3": "",
	} {
		err := readOnlyUnder(mounts, target, "/workspace")
		if want == "" && err != nil || want != "" && (err == nil || !strings.HasPrefix(err.Error(), "qory: a read-write bind of /workspace is not allowed in this session; ") || !strings.HasSuffix(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", target, err, want)
		}
	}
}

// TestNestFilterPassesOnAndRefuses runs the filter's handler in front of a daemon of
// the test's: a refusal is a 403 with the message, an allowed request reaches the daemon
// with the body the filter passes on, a create the daemon refuses removes its binds, and
// an upgraded stream carries both ways, each closed on its own. When the daemon's events
// say a container died, what the filter bound for it is handed back.
func TestNestFilterPassesOnAndRefuses(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "qory-filter-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	daemonSocket, filterSocket := filepath.Join(dir, "d.sock"), filepath.Join(dir, "f.sock")

	got := make(chan string, 10)
	daemon := http.NewServeMux()
	daemon.HandleFunc("/v1.47/containers/create", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
		if strings.Contains(string(b), "fail") {
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"message":"no such image"}`)
			return
		}
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"Id":"abc"}`)
	})
	daemon.HandleFunc("/v1.47/containers/abc/attach", func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
		rw.Flush()
		in, _ := io.ReadAll(rw)
		rw.WriteString("got " + string(in))
		rw.Flush()
	})
	daemon.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("since") == "" || r.URL.Query().Get("filters") != `{"type":["container"],"event":["die"]}` {
			t.Errorf("the events' query: %s", r.URL.RawQuery)
		}
		io.WriteString(w, `{"status":"die","id":"other","Type":"container","Action":"die","Actor":{"ID":"other"},"timeNano":1700000000000000001}`+"\n")
		io.WriteString(w, `{"status":"die","id":"abc","Type":"container","Action":"die","Actor":{"ID":"abc"},"timeNano":1700000000000000002}`+"\n")
	})
	dl, err := net.Listen("unix", daemonSocket)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(dl, daemon)
	t.Cleanup(func() { dl.Close() })

	b := &fakeBinds{}
	handedBack := make(chan string, 10)
	f := &nestFilter{dir: "/workspace", bind: b.bind, handBack: func(target string) { handedBack <- target }}
	fl, err := net.Listen("unix", filterSocket)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(fl, f.handler(daemonSocket, log.New(io.Discard, "", 0)))
	t.Cleanup(func() { fl.Close() })

	client := &http.Client{Transport: &http.Transport{Dial: func(_, _ string) (net.Conn, error) { return net.Dial("unix", filterSocket) }}}
	post := func(p, body string) (int, string) {
		t.Helper()
		resp, err := client.Post("http://docker"+p, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}

	status, out := post("/v1.47/containers/create", `{"Image":"alpine","HostConfig":{"Privileged":true}}`)
	if status != http.StatusForbidden || out != `{"message":"qory: --privileged is not allowed in this session"}`+"\n" {
		t.Errorf("the privileged create: %d %s", status, out)
	}
	status, out = post("/v1.47/containers/create", `{"Image":"alpine","HostConfig":{"Binds":["/workspace:/w"]}}`)
	if status != http.StatusCreated || <-got != `{"HostConfig":{"Binds":["/run/qory/dockerd/binds/.-rw:/w"]},"Image":"alpine"}` || len(b.removed) != 0 {
		t.Errorf("the create: %d %s; removed %q", status, out, b.removed)
	}
	status, _ = post("/v1.47/containers/create", `{"Image":"fail","HostConfig":{"Binds":["/workspace/src:/w"]}}`)
	<-got
	if status != http.StatusBadRequest || strings.Join(b.removed, " ") != "src" {
		t.Errorf("the failed create: %d; removed %q, want src", status, b.removed)
	}

	stop := make(chan struct{})
	go f.watch(daemonSocket, time.Now(), log.New(io.Discard, "", 0), stop)
	if got := <-handedBack; got != "/run/qory/dockerd/binds/.-rw" {
		t.Errorf("handed back %s when abc ended, want its bind", got)
	}
	close(stop)

	conn, err := net.Dial("unix", filterSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "POST /v1.47/containers/abc/attach?stream=1&stdin=1&stdout=1 HTTP/1.1\r\nHost: docker\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Length: 0\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("the attach: %v %v", resp, err)
	}
	io.WriteString(conn, "input")
	conn.(*net.UnixConn).CloseWrite()
	rest, _ := io.ReadAll(br)
	if string(rest) != "got input" {
		t.Errorf("the attach's stream: %q, want %q", rest, "got input")
	}
}
