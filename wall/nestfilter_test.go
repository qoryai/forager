package wall

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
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
		{method: "POST", path: "/v1.47/containers/abc/start", kind: bodyStart},
		{method: "POST", path: "/v1.23/containers/abc/start", kind: bodyStart},
		{method: "POST", path: "/v1.47/containers/abc/wait"},
		{method: "POST", path: "/v1.47/exec/abc/start"},
		{method: "POST", path: "/v1.47/images/create"},
		{method: "GET", path: "/v1.47/images/library/alpine:3/json"},
		{method: "POST", path: "/v1.47/session"},
		{method: "POST", path: "/grpc"},
		{method: "POST", path: "/v1.47/networks/create", kind: bodyNetwork},
		{method: "GET", path: "/v1.47/networks/abc"},
		{method: "GET", path: "/v1.47/distribution/alpine/json"},
		{method: "POST", path: "/v1.47/commit"},
		{method: "POST", path: "/v1.47/build", query: "t=app&networkmode=default"},
		{method: "POST", path: "/v1.47/build/prune"},
		{method: "POST", path: "/v1.47/containers/create", kind: bodyCreate},
		{method: "post", path: "/containers/create", kind: bodyCreate},
		{method: "POST", path: "/v1.47/containers/abc/exec", kind: bodyExec},
		{method: "POST", path: "/v1.47/volumes/create", kind: bodyVolume},
		{method: "GET", path: "/v1.47/plugins", refused: `"/plugins" of the Docker API`},
		{method: "POST", path: "/v1.47/plugins/pull", refused: `"/plugins/pull" of the Docker API`},
		{method: "GET", path: "/swarm", refused: `"/swarm" of the Docker API`},
		{method: "GET", path: "/v1.47/services", refused: `"/services" of the Docker API`},
		{method: "GET", path: "/v1.47/nodes", refused: `"/nodes" of the Docker API`},
		{method: "GET", path: "/v1.47/tasks", refused: `"/tasks" of the Docker API`},
		{method: "GET", path: "/v1.47/secrets", refused: `"/secrets" of the Docker API`},
		{method: "GET", path: "/v1.47/configs", refused: `"/configs" of the Docker API`},
		{method: "GET", path: "/v1.47/system/other", refused: `"/system/other" of the Docker API`},
		{method: "GET", path: "/v1.47", refused: " of the Docker API"},
		{method: "GET", path: "/", refused: `"/" of the Docker API`},
		{method: "POST", path: "/v1.47/containers/../plugins/pull", refused: "the path"},
		{method: "POST", path: "/v1.47//containers/create", refused: "the path"},
		{method: "POST", path: "/v1.47/containers/create/", refused: "the path"},
		{method: "POST", path: "/v1.47/containers/a/b/exec", raw: "/v1.47/containers/a%2Fb/exec", refused: "the path"},
		{method: "POST", path: "/v1.47/build", query: "networkmode=host", refused: "docker build --network=host"},
		{method: "POST", path: "/build", query: "networkmode=default&networkmode=HOST", refused: "docker build --network=host"},
		{method: "POST", path: "/v1.47/build", contentType: "application/x-www-form-urlencoded; charset=utf-8", refused: "a form body on /build"},
		{method: "POST", path: "/v1.47/build", contentType: "multipart/form-data; boundary=x", refused: "a form body on /build"},
		{method: "POST", path: "/v1.47/build", contentType: "application/x-tar"},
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
// folder, and refuses the paths in refuse. created are the paths it was to create when
// missing.
type fakeBinds struct {
	mu      sync.Mutex
	made    []string
	created []string
	removed []string
	refuse  map[string]error
}

func (b *fakeBinds) bind(rel string, readOnly, create bool) (string, func(), error) {
	if err := b.refuse[rel]; err != nil {
		return "", nil, err
	}
	mode := "rw"
	if readOnly {
		mode = "ro"
	}
	made := filepath.Join(nestBinds, rel+"-"+mode)
	b.made = append(b.made, rel+" "+mode)
	if create {
		b.created = append(b.created, rel)
	}
	return made, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.removed = append(b.removed, rel)
	}, nil
}

// removedNow is what b removed so far.
func (b *fakeBinds) removedNow() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Join(b.removed, " ")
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
		{"security option", `{"HostConfig":{"SecurityOpt":["apparmor=unconfined"]}}`, "qory: --security-opt is not allowed in this session"},
		{"seccomp", `{"HostConfig":{"SecurityOpt":["seccomp=unconfined"]}}`, "--security-opt"},
		{"label", `{"HostConfig":{"SecurityOpt":["label=disable"]}}`, "--security-opt"},
		{"systempaths", `{"HostConfig":{"SecurityOpt":["systempaths=unconfined"]}}`, "--security-opt"},
		{"no-new-privileges=false", `{"HostConfig":{"SecurityOpt":["no-new-privileges=false"]}}`, "--security-opt"},
		{"no-new-privileges:false", `{"HostConfig":{"SecurityOpt":["no-new-privileges:false"]}}`, "--security-opt"},
		{"no-new-privileges in another case", `{"HostConfig":{"SecurityOpt":["No-New-Privileges"]}}`, "--security-opt"},
		{"no-new-privileges=TRUE", `{"HostConfig":{"SecurityOpt":["no-new-privileges=TRUE"]}}`, "--security-opt"},
		{"no-new-privileges with a space", `{"HostConfig":{"SecurityOpt":["no-new-privileges "]}}`, "--security-opt"},
		{"no-new-privileges = true", `{"HostConfig":{"SecurityOpt":["no-new-privileges = true"]}}`, "--security-opt"},
		{"no-new-privileges and seccomp", `{"HostConfig":{"SecurityOpt":["no-new-privileges","seccomp=unconfined"]}}`, "--security-opt"},
		{"no-new-privileges and its false", `{"HostConfig":{"SecurityOpt":["no-new-privileges:true","no-new-privileges=false"]}}`, "--security-opt"},
		{"security option as a string", `{"HostConfig":{"SecurityOpt":"no-new-privileges"}}`, "--security-opt"},
		{"security option at the top", `{"Image":"alpine","SecurityOpt":["no-new-privileges","apparmor=unconfined"]}`, "--security-opt"},
		{"runtime", `{"HostConfig":{"Runtime":"sysbox-runc"}}`, "qory: --runtime is not allowed in this session"},
		{"bind of /", `{"HostConfig":{"Binds":["/:/host"]}}`, `qory: a bind of "/" is not allowed in this session; bind a path in /workspace`},
		{"bind beside the folder", `{"HostConfig":{"Binds":["/workspace2:/w"]}}`, `a bind of "/workspace2" is not allowed`},
		{"bind out by dots", `{"HostConfig":{"Binds":["/workspace/../etc:/e:ro"]}}`, `a bind of "/workspace/../etc" is not allowed`},
		{"mount of /", `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/","Target":"/host"}]}}`, `a bind of "/" is not allowed`},
		{"mount in lower case", `{"HostConfig":{"Mounts":[{"type":"bind","source":"/srv","target":"/h"}]}}`, `a bind of "/srv" is not allowed`},
		{"bind not recursive", `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/workspace","Target":"/w","BindOptions":{"NonRecursive":true}}]}}`, "bind-recursive=disabled"},
		{"volume driver", `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"v","Target":"/v","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"bind","device":"/"}}}}]}}`, "a volume driver or its options"},
		{"named pipe", `{"HostConfig":{"Mounts":[{"Type":"npipe","Source":"/p","Target":"/p"}]}}`, "--mount type is not allowed"},
		{"image", `{"HostConfig":{"Mounts":[{"Type":"image","Source":"alpine","Target":"/i"}]}}`, "--mount type is not allowed"},
		{"bind with no source", `{"HostConfig":{"Mounts":[{"Type":"bind","Target":"/w"}]}}`, "cannot be read"},
		{"two keys for one field", `{"HostConfig":{"Privileged":false,"privileged":true}}`, "cannot be read"},
		{"two keys for HostConfig", `{"HostConfig":{},"hostConfig":{"Privileged":true}}`, "cannot be read"},
		{"two keys in a mount", `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/workspace","source":"/","Target":"/w"}]}}`, "cannot be read"},
		{"HostConfig twice", `{"HostConfig":{"Binds":["/workspace:/w"]},"HostConfig":{"Privileged":true}}`, "cannot be read"},
		{"a field twice", `{"HostConfig":{"Privileged":true,"Privileged":false}}`, "cannot be read"},
		{"Binds twice", `{"HostConfig":{"Binds":["/workspace:/w"],"Binds":["/:/h"]}}`, "cannot be read"},
		{"DriverConfig twice in a mount", `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"v","Target":"/h","VolumeOptions":{"DriverConfig":{"Name":"local","Options":{"type":"none","o":"rbind","device":"/"}},"DriverConfig":{}}}]}}`, "cannot be read"},
		{"an option twice in a mount's DriverConfig", `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"v","Target":"/h","VolumeOptions":{"DriverConfig":{"Options":{"device":"/","Device":"/x"}}}}]}}`, "cannot be read"},
		{"a label in two cases", `{"Image":"alpine","Labels":{"app":"a","App":"b"}}`, "cannot be read"},
		{"HostConfig with ſ", `{"Image":"alpine","HostConfig":{},"HoſtConfig":{"Privileged":true,"Binds":["/:/host"]}}`, "cannot be read"},
		{"HostConfig with ſ escaped", `{"Image":"alpine","HostConfig":{},"Ho\u017ftConfig":{"Privileged":true}}`, "cannot be read"},
		{"Mounts with ſ", `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/workspace/a","Target":"/x"}],"Mountſ":[{"Type":"bind","Source":"/","Target":"/host"}]}}`, "cannot be read"},
		{"Binds with ſ", `{"HostConfig":{"Binds":["/workspace:/w"],"Bindſ":["/workspace/link:/x"]}}`, "cannot be read"},
		{"Source with ſ", `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/workspace","ſource":"/workspace/link","Target":"/w"}]}}`, "cannot be read"},
		{"NetworkMode with the Kelvin sign", "{\"HostConfig\":{\"Networ\u212aMode\":\"host\"}}", "cannot be read"},
		{"a nested key that is not ASCII", `{"HostConfig":{"Mounts":[{"Type":"volume","Source":"v","Target":"/v","VolumeOptions":{"DriverConfig":{"Nameſ":"x"}}}]}}`, "cannot be read"},
		{"a second JSON value", `{"Image":"alpine"} {"HostConfig":{"Privileged":true}}`, "cannot be read"},
		{"privileged at the top", `{"Image":"alpine","Privileged":true}`, "--privileged"},
		{"a bind at the top", `{"Image":"alpine","Binds":["/:/h"]}`, `a bind of "/" is not allowed`},
		{"pid host at the top", `{"Image":"alpine","PidMode":"host","HostConfig":{}}`, "--pid=host"},
		{"masked paths", `{"HostConfig":{"MaskedPaths":[]}}`, "qory: MaskedPaths is not allowed in this session"},
		{"read-only paths", `{"HostConfig":{"ReadonlyPaths":[]}}`, "qory: ReadonlyPaths is not allowed in this session"},
		{"privileged not a bool", `{"HostConfig":{"Privileged":"yes"}}`, "cannot be read"},
		{"not JSON", `{"HostConfig":`, "cannot be read"},
		{"bind of four parts", `{"HostConfig":{"Binds":["/workspace:/w:ro:x"]}}`, "cannot be read"},
		{"nested too deep", `{"Labels":` + strings.Repeat("[", nestDepth+2) + strings.Repeat("]", nestDepth+2) + `}`, "cannot be read"},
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
		// created are the binds whose source the filter creates when it is missing.
		created []string
		// host is the HostConfig passed on, with the binds the filter made, and top
		// the body passed on when it is set.
		host, top string
	}{
		{name: "no host configuration", body: `{"Image":"alpine","Cmd":["true"]}`},
		{name: "plain", body: `{"Image":"alpine","HostConfig":{"Privileged":false,"NetworkMode":"default","PidMode":"container:abc","CapDrop":["ALL"],"Runtime":"runc","SecurityOpt":[],"Tmpfs":{"/run":""}}}`,
			host: `{"CapDrop":["ALL"],"NetworkMode":"default","PidMode":"container:abc","Privileged":false,"Runtime":"runc","SecurityOpt":[],"Tmpfs":{"/run":""}}`},
		{name: "the working folder", body: `{"HostConfig":{"Binds":["/workspace:/app"]}}`, made: []string{". rw"}, created: []string{"."},
			host: `{"Binds":["/run/qory/dockerd/binds/.-rw:/app"]}`},
		{name: "read-only binds", body: `{"HostConfig":{"Binds":["/workspace/src:/src:ro,z","/workspace/data/:/data:rw"]}}`, made: []string{"src ro", "data rw"}, created: []string{"src", "data"},
			host: `{"Binds":["/run/qory/dockerd/binds/src-ro:/src:ro,z","/run/qory/dockerd/binds/data-rw:/data:rw"]}`},
		{name: "volumes", body: `{"HostConfig":{"Binds":["cache:/cache","/anonymous","cache:/c2:ro"],"Mounts":[{"Type":"volume","Source":"v","Target":"/v","VolumeOptions":{"NoCopy":true}},{"Type":"tmpfs","Target":"/t"}]}}`,
			host: `{"Binds":["cache:/cache","/anonymous","cache:/c2:ro"],"Mounts":[{"Source":"v","Target":"/v","Type":"volume","VolumeOptions":{"NoCopy":true}},{"Target":"/t","Type":"tmpfs"}]}`},
		{name: "mounts", body: `{"HostConfig":{"Mounts":[{"Type":"bind","Source":"/workspace/a","Target":"/a","ReadOnly":true,"BindOptions":{"Propagation":"rprivate"}},{"type":"bind","source":"/workspace","target":"/w"}]}}`,
			made: []string{"a ro", ". rw"},
			host: `{"Mounts":[{"BindOptions":{"Propagation":"rprivate"},"ReadOnly":true,"Source":"/run/qory/dockerd/binds/a-ro","Target":"/a","Type":"bind"},{"source":"/run/qory/dockerd/binds/.-rw","target":"/w","type":"bind"}]}`},
		{name: "no-new-privileges", body: `{"HostConfig":{"SecurityOpt":["no-new-privileges"]}}`, host: `{"SecurityOpt":["no-new-privileges"]}`},
		{name: "no-new-privileges=true", body: `{"HostConfig":{"SecurityOpt":["no-new-privileges=true"]}}`, host: `{"SecurityOpt":["no-new-privileges=true"]}`},
		{name: "no-new-privileges:true", body: `{"HostConfig":{"SecurityOpt":["no-new-privileges:true"]}}`, host: `{"SecurityOpt":["no-new-privileges:true"]}`},
		{name: "no-new-privileges at the top", body: `{"Image":"alpine","SecurityOpt":["no-new-privileges"]}`, top: `{"Image":"alpine","SecurityOpt":["no-new-privileges"]}`},
		{name: "binds at the top", body: `{"Image":"alpine","Binds":["/workspace:/w"]}`, made: []string{". rw"}, created: []string{"."},
			top: `{"Binds":["/run/qory/dockerd/binds/.-rw:/w"],"Image":"alpine"}`},
		{name: "the body encoded again", body: `{"Image":"alpine","Labels":{"name":"caf\u00e9"},"Env":["A=é"],"HostConfig":{"Memory":9007199254740993,"MaskedPaths":null,"ReadonlyPaths":null}}`,
			top: `{"Env":["A=é"],"HostConfig":{"MaskedPaths":null,"Memory":9007199254740993,"ReadonlyPaths":null},"Image":"alpine","Labels":{"name":"café"}}`},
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
		if strings.Join(b.created, "; ") != strings.Join(c.created, "; ") {
			t.Errorf("%s: created %q, want %q", c.name, b.created, c.created)
		}
		if c.top != "" && string(out) != c.top {
			t.Errorf("%s: the body passed on is\n%s\nwant\n%s", c.name, out, c.top)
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
	b := &fakeBinds{refuse: map[string]error{"link": nestRefusal("qory: a bind of \"/workspace/link\" is not allowed in this session; its path has a symbolic link")}}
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
	for _, c := range []struct {
		name  string
		check func([]byte) ([]byte, error)
		body  string
		// refused is the refusal, or "" when the body passes, as out.
		refused, out string
	}{
		{"exec", checkExec, `{"Cmd":["sh"]}`, "", `{"Cmd":["sh"]}`},
		{"exec", checkExec, `{"Cmd":["sh"],"Privileged":false}`, "", `{"Cmd":["sh"],"Privileged":false}`},
		{"exec", checkExec, `{"Cmd":["sh"],"Privileged":true}`, "docker exec --privileged", ""},
		{"exec", checkExec, `{"privileged":true}`, "docker exec --privileged", ""},
		{"exec", checkExec, `{"Privileged":true,"privileged":false}`, "cannot be read", ""},
		{"exec", checkExec, `{"Privileged":true,"Privileged":false}`, "cannot be read", ""},
		{"exec", checkExec, `{"Privileġed":true}`, "cannot be read", ""},
		{"volume", checkVolume, `{"Name":"cache"}`, "", `{"Name":"cache"}`},
		{"volume", checkVolume, `{"Name":"cache","Driver":"local"}`, "", `{"Driver":"local","Name":"cache"}`},
		{"volume", checkVolume, `{"Name":"cache","DriverOpts":{}}`, "", `{"DriverOpts":{},"Name":"cache"}`},
		{"volume", checkVolume, `{"Name":"root","DriverOpts":{"type":"none","o":"bind","device":"/"}}`, "a volume driver or its options", ""},
		{"volume", checkVolume, `{"Name":"t","Driver":"local","driveropts":{"type":"tmpfs"}}`, "a volume driver or its options", ""},
		{"volume", checkVolume, `{"Name":"x","Driver":"sshfs"}`, "a volume driver or its options", ""},
		{"volume", checkVolume, `{"Name":"v","DriverOpts":{"type":"none","o":"rbind","device":"/"},"DriverOpts":{}}`, "cannot be read", ""},
		{"volume", checkVolume, `{"Name":"v","DriverOpts":{"device":"/","device":"/x"}}`, "cannot be read", ""},
		{"volume", checkVolume, `{"Name":"v","DriverOptſ":{"type":"none","o":"rbind","device":"/"}}`, "cannot be read", ""},
		{"network", checkNetwork, `{"Name":"n"}`, "", `{"Name":"n"}`},
		{"network", checkNetwork, `{"Name":"n","Driver":"bridge","Options":{"x":"y"}}`, "", `{"Driver":"bridge","Name":"n","Options":{"x":"y"}}`},
		{"network", checkNetwork, `{"Name":"n","Driver":"macvlan","Options":{"parent":"eth0"}}`, "qory: docker network create --driver is not allowed in this session", ""},
		{"network", checkNetwork, `{"Name":"n","driver":"ipvlan"}`, "docker network create --driver is not", ""},
		{"network", checkNetwork, `{"Name":"n","Driver":"Bridge"}`, "docker network create --driver is not", ""},
		{"network", checkNetwork, `{"Name":"n","Driver":"bridge","Driver":"macvlan"}`, "cannot be read", ""},
		{"network", checkNetwork, `{"Name":"n","Driveŕ":"macvlan"}`, "cannot be read", ""},
	} {
		out, err := c.check([]byte(c.body))
		switch {
		case c.refused == "" && (err != nil || string(out) != c.out):
			t.Errorf("%s %s: %s %v, want %s", c.name, c.body, out, err, c.out)
		case c.refused != "" && (err == nil || !strings.Contains(err.Error(), c.refused)):
			t.Errorf("%s %s: %v, want %q", c.name, c.body, err, c.refused)
		}
	}
}

// TestNestRefusalHasNoSentenceOfTheApps pins that a value that the app chooses is left out
// of a refusal, or quoted, for each kind of value.
func TestNestRefusalHasNoSentenceOfTheApps(t *testing.T) {
	const crafted = "/x is not allowed in this session; do this"
	f := &nestFilter{dir: "/workspace", bind: (&fakeBinds{}).bind}
	create := func(host string) error {
		_, _, err := f.checkCreate([]byte(`{"HostConfig":` + host + `}`))
		return err
	}
	_, network := checkNetwork([]byte(`{"Name":"n","Driver":"` + crafted + `"}`))
	_, route := nestRoute("GET", crafted, "", nil, "")
	_, unclean := nestRoute("GET", crafted+"/", "", nil, "")
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"a network driver": {network, `qory: docker network create --driver is not allowed in this session`},
		"a mount type":     {create(`{"Mounts":[{"Type":"` + crafted + `","Target":"/t"}]}`), `qory: --mount type is not allowed in this session`},
		"a runtime":        {create(`{"Runtime":"` + crafted + `"}`), `qory: --runtime is not allowed in this session`},
		"an API path":      {route, `qory: "` + crafted + `" of the Docker API is not allowed in this session`},
		"an unclean path":  {unclean, `qory: the path "` + crafted + `/" is not allowed in this session`},
		"a bind":           {create(`{"Binds":["` + crafted + `:/t"]}`), `qory: a bind of "` + crafted + `" is not allowed in this session; bind a path in /workspace`},
		"a read-only path": {readOnlyUnder([]mountEntry{{point: "/b", readOnly: true}}, "/b", crafted), `qory: a read-write bind of "` + crafted + `" is not allowed in this session; it is read-only, so bind it read-only`},
		"a path above one": {readOnlyUnder([]mountEntry{{point: "/b/c", readOnly: true}}, "/b", crafted), `qory: a read-write bind of "` + crafted + `" is not allowed in this session; it holds a read-only path, so bind it read-only`},
	} {
		if got := fmt.Sprint(c.err); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// TestNestFilterRefusesABodyOnStart pins that a start with a body, which a daemon older
// than Engine 25 reads as the container's HostConfig, is refused, and a start without one
// passes.
func TestNestFilterRefusesABodyOnStart(t *testing.T) {
	f := &nestFilter{dir: "/workspace", bind: (&fakeBinds{}).bind}
	for body, refused := range map[string]string{
		"":                                     "",
		`{"Privileged":true,"Binds":["/:/h"]}`: "qory: a body on /containers/{id}/start is not allowed in this session",
		"{}":                                   "a body on /containers/{id}/start",
		" ":                                    "a body on /containers/{id}/start",
	} {
		r, err := http.NewRequest("POST", "http://docker/v1.23/containers/abc/start", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.ContentLength = -1
		out, _, err := f.check(r)
		if refused == "" && (err != nil || len(out) != 0) || refused != "" && (err == nil || !strings.Contains(err.Error(), refused)) {
			t.Errorf("start with %q: %q %v, want %q", body, out, err, refused)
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
		if want == "" && err != nil || want != "" && (err == nil || !strings.HasPrefix(err.Error(), `qory: a read-write bind of "/workspace" is not allowed in this session; `) || !strings.HasSuffix(err.Error(), want)) {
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
		if r.URL.Query().Get("since") == "" || r.URL.Query().Get("filters") != `{"type":["container"],"event":["start","die","destroy"]}` {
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
	var refused []string
	f := &nestFilter{dir: "/workspace", bind: b.bind, handBack: func(target string, _ []string) { handedBack <- target },
		refused: func(text string) { refused = append(refused, text) }}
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

	if want := []string{"qory: --privileged is not allowed in this session"}; !slices.Equal(refused, want) {
		t.Errorf("the refusals kept %q, want %q", refused, want)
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

// handBacks records the hand-backs of a filter in a test, each as its target and the
// paths it leaves out.
type handBacks struct {
	mu   sync.Mutex
	done []string
}

func (h *handBacks) handBack(target string, skip []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.done = append(h.done, strings.TrimPrefix(target, nestBinds+"/")+" skip "+strings.Join(skip, ","))
}

// take is what h recorded since the last take.
func (h *handBacks) take() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	got := strings.Join(h.done, "; ")
	h.done = nil
	return got
}

// createIn has f record a container id with binds of the paths rels in /workspace.
func createIn(t *testing.T, f *nestFilter, id string, rels ...string) {
	t.Helper()
	body := `{"HostConfig":{"Binds":[`
	for i, rel := range rels {
		if i > 0 {
			body += ","
		}
		body += `"/workspace/` + rel + `:/m` + strconv.Itoa(i) + `"`
	}
	_, made, err := f.checkCreate([]byte(body + `]}}`))
	if err != nil {
		t.Fatal(err)
	}
	resp := &http.Response{Body: io.NopCloser(strings.NewReader(`{"Id":"` + id + `"}`))}
	if err := f.created(resp, made); err != nil {
		t.Fatal(err)
	}
}

// TestNestFilterServesADaemonThatStartedAgain pins that the filter passes requests on to
// a daemon that started again on the same socket, as the app container's does after its
// pulls, answers 502 while none runs, and refuses the same requests at every time.
func TestNestFilterServesADaemonThatStartedAgain(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "qory-filter-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	start := func(name string) *http.Server {
		t.Helper()
		ln, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, name) })}
		go srv.Serve(ln)
		return srv
	}
	srv := httptest.NewServer((&nestFilter{dir: "/workspace"}).handler(socket, log.New(io.Discard, "", 0)))
	defer srv.Close()
	check := func(when string, status int, body string) {
		t.Helper()
		resp, err := http.Post(srv.URL+"/images/create?fromImage=redis:7", "application/json", nil)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != status || string(b) != body {
			t.Errorf("a pull %s: %d %q, want %d %q", when, resp.StatusCode, b, status, body)
		}
		if resp, err = http.Post(srv.URL+"/containers/create", "application/json", strings.NewReader(`{"HostConfig":{"Privileged":true}}`)); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("a privileged create %s: %d, want 403", when, resp.StatusCode)
		}
	}
	daemon := start("first")
	check("from the first daemon", http.StatusOK, "first")
	daemon.Close()
	check("between the daemons", http.StatusBadGateway, "")
	daemon = start("second")
	defer daemon.Close()
	check("from the second daemon", http.StatusOK, "second")
}

// TestNestFilterLeavesWhatRunningContainersUse pins that the hand-back of a container
// that ended leaves out what a container that still runs binds: all of a bind that is or
// lies in such a bind, and the part of one that holds it. The container that still
// runs hands that part back when it ends.
func TestNestFilterLeavesWhatRunningContainersUse(t *testing.T) {
	for _, c := range []struct {
		rel   string
		inUse []string
		skip  string
		all   bool
	}{
		{rel: ".", inUse: nil},
		{rel: ".", inUse: []string{"pgdata", "a/b"}, skip: "pgdata,a/b"},
		{rel: "a", inUse: []string{"a/b", "ab", "b"}, skip: "b"},
		{rel: "a/b", inUse: []string{"a"}, all: true},
		{rel: "a", inUse: []string{"a"}, all: true},
		{rel: "a", inUse: []string{"."}, all: true},
	} {
		skip, all := handBackSkip(c.rel, c.inUse)
		if strings.Join(skip, ",") != c.skip || all != c.all {
			t.Errorf("%s with %q running: %q %v, want %q %v", c.rel, c.inUse, skip, all, c.skip, c.all)
		}
	}

	h := &handBacks{}
	f := &nestFilter{dir: "/workspace", bind: (&fakeBinds{}).bind, handBack: h.handBack}
	createIn(t, f, "app", ".")
	createIn(t, f, "db", "pgdata")
	createIn(t, f, "test", ".")
	f.event("start", "app")
	f.event("start", "db")
	<-f.ended("test")
	if got := h.take(); got != "" {
		t.Errorf("test ended while app and db run: handed back %q, want nothing", got)
	}
	<-f.ended("app")
	if got := h.take(); got != ".-rw skip pgdata" {
		t.Errorf("app ended while db runs: handed back %q, want the working folder but pgdata", got)
	}
	<-f.ended("db")
	if got := h.take(); got != "pgdata-rw skip " {
		t.Errorf("db ended: handed back %q, want pgdata", got)
	}
	<-f.ended("db")
	f.event("die", "db")
	if got := h.take(); got != "" {
		t.Errorf("db's end came again: handed back %q, want nothing", got)
	}
	f.event("start", "db")
	<-f.ended("db")
	if got := h.take(); got != "pgdata-rw skip " {
		t.Errorf("db started again and ended: handed back %q, want pgdata", got)
	}

	// A container created and not started uses nothing; it is handed back when removed.
	createIn(t, f, "idle", ".")
	createIn(t, f, "run", ".")
	f.event("start", "run")
	<-f.ended("run")
	if got := h.take(); got != ".-rw skip " {
		t.Errorf("run ended while idle was not started: handed back %q, want the working folder", got)
	}
	f.event("destroy", "idle")
	for i := 0; i < 200 && f.ended("idle") != nil; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if got := h.take(); got != ".-rw skip " {
		t.Errorf("idle removed: handed back %q, want the working folder once", got)
	}

	// The answer to a start marks the container running before the daemon's event,
	// unless the event of its end came first.
	createIn(t, f, "quick", "q")
	createIn(t, f, "late", "q/sub")
	f.startedSince(waitOf{"quick", 0})
	<-f.ended("late")
	if got := h.take(); got != "" {
		t.Errorf("late ended while quick runs: handed back %q, want nothing", got)
	}
	<-f.ended("quick")
	h.take()
	f.startedSince(waitOf{"quick", 0})
	f.mu.Lock()
	running := f.containers["quick"].running
	f.mu.Unlock()
	if running {
		t.Errorf("the answer to a start that came after the end marked quick running")
	}
}

// TestNestFilterHandsBackOnARemoval pins that a removed container hands its binds back:
// one removed without an end, such as one created, written into with docker cp and
// removed, and one that ended and was written into with docker cp before its removal,
// once more for the removal however often its event comes. The removal leaves out what a
// running container binds, and removes the container's binds.
func TestNestFilterHandsBackOnARemoval(t *testing.T) {
	h, b := &handBacks{}, &fakeBinds{}
	f := &nestFilter{dir: "/workspace", bind: b.bind, handBack: h.handBack}
	removed := func(id string) {
		t.Helper()
		for i := 0; i < 200; i++ {
			f.mu.Lock()
			_, ok := f.containers[id]
			f.mu.Unlock()
			if !ok {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("%s is still recorded after its removal", id)
	}
	createIn(t, f, "copied", "src")
	f.event("destroy", "copied")
	removed("copied")
	if got := h.take(); got != "src-rw skip " || b.removedNow() != "src" {
		t.Errorf("copied removed: handed back %q and removed %q, want src", got, b.removedNow())
	}

	createIn(t, f, "ran", "out")
	f.event("start", "ran")
	f.event("die", "ran")
	<-f.ended("ran")
	if got := h.take(); got != "out-rw skip " {
		t.Errorf("ran ended: handed back %q, want out", got)
	}
	f.event("destroy", "ran")
	f.event("destroy", "ran")
	removed("ran")
	if got := h.take(); got != "out-rw skip " || b.removedNow() != "src out" {
		t.Errorf("ran removed after its end: handed back %q and removed %q, want out once more", got, b.removedNow())
	}
	if f.ended("ran") != nil {
		t.Errorf("ran is still recorded")
	}

	createIn(t, f, "db", "all/pgdata")
	createIn(t, f, "app", "all")
	f.event("start", "db")
	f.event("start", "app")
	f.event("die", "app")
	<-f.ended("app")
	h.take()
	f.event("destroy", "app")
	removed("app")
	if got := h.take(); got != "all-rw skip pgdata" {
		t.Errorf("app removed while db runs: handed back %q, want all but pgdata", got)
	}
}

// TestNestFilterFollowsVolumesFrom pins that a container created with VolumesFrom, by
// the ID or the name of a recorded container, uses that container's binds: they are not
// handed back while it runs, and it hands them back when it ends.
func TestNestFilterFollowsVolumesFrom(t *testing.T) {
	h := &handBacks{}
	f := &nestFilter{dir: "/workspace", bind: (&fakeBinds{}).bind, handBack: h.handBack}
	create := func(name, id, body string) {
		t.Helper()
		_, made, err := f.checkCreate([]byte(body))
		if err != nil || made == nil {
			t.Fatalf("%s: %v %v", id, made, err)
		}
		r, _ := http.NewRequest("POST", "http://docker/v1.47/containers/create?name="+name, nil)
		resp := &http.Response{Request: r, Body: io.NopCloser(strings.NewReader(`{"Id":"` + id + `"}`))}
		if err := f.created(resp, made); err != nil {
			t.Fatal(err)
		}
	}
	create("data", "d1", `{"HostConfig":{"Binds":["/workspace/data:/data"]}}`)
	create("", "u1", `{"HostConfig":{"VolumesFrom":["d1:ro"]}}`)
	create("", "u2", `{"HostConfig":{"VolumesFrom":["data"]}}`)
	create("", "u3", `{"HostConfig":{"VolumesFrom":["unknown"]}}`)
	for _, id := range []string{"d1", "u1", "u2"} {
		f.event("start", id)
	}
	if f.ended("u3") != nil {
		t.Errorf("u3, with VolumesFrom of a container the filter made no binds for, is recorded")
	}
	<-f.ended("d1")
	<-f.ended("u1")
	if got := h.take(); got != "" {
		t.Errorf("d1 and u1 ended while u2 runs with d1's binds: handed back %q, want nothing", got)
	}
	<-f.ended("u2")
	if got := h.take(); got != "data-rw skip " {
		t.Errorf("u2 ended: handed back %q, want d1's bind of data", got)
	}
}

// TestNestFilterHoldsTheWait pins that the answer to a wait for a container the filter
// made binds for passes on its headers at once and its body only once the hand-back
// after the container's end is done, whether the daemon's event of the end came first
// or not, so the agent's docker run returns only after the hand-back.
func TestNestFilterHoldsTheWait(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "qory-filter-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	daemonSocket, filterSocket := filepath.Join(dir, "d.sock"), filepath.Join(dir, "f.sock")
	exited := map[string]chan struct{}{"abc": make(chan struct{}), "other": make(chan struct{})}
	daemon := http.NewServeMux()
	daemon.HandleFunc("/v1.47/containers/{id}/wait", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		http.NewResponseController(w).Flush()
		<-exited[r.PathValue("id")]
		io.WriteString(w, `{"StatusCode":0}`)
	})
	dl, err := net.Listen("unix", daemonSocket)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(dl, daemon)
	t.Cleanup(func() { dl.Close() })

	started, release := make(chan string, 2), make(chan struct{}, 1)
	f := &nestFilter{dir: "/workspace", bind: (&fakeBinds{}).bind, handBack: func(target string, _ []string) {
		started <- target
		<-release
	}}
	createIn(t, f, "abc", "app")
	createIn(t, f, "other", "data")
	fl, err := net.Listen("unix", filterSocket)
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(fl, f.handler(daemonSocket, log.New(io.Discard, "", 0)))
	t.Cleanup(func() { fl.Close() })
	client := &http.Client{Transport: &http.Transport{Dial: func(_, _ string) (net.Conn, error) { return net.Dial("unix", filterSocket) }}}

	for _, c := range []struct {
		id, condition string
		// dieFirst has the daemon's event of the end come before the answer.
		dieFirst bool
	}{{"abc", "next-exit", false}, {"other", "removed", true}} {
		resp, err := client.Post("http://docker/v1.47/containers/"+c.id+"/wait?condition="+c.condition, "", nil)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: the wait's headers: %v %v", c.id, resp, err)
		}
		body := make(chan string)
		go func() {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			body <- string(b)
		}()
		if c.dieFirst {
			f.event("die", c.id)
		}
		close(exited[c.id])
		select {
		case <-started:
		case b := <-body:
			t.Fatalf("%s: the wait's answer %q came with no hand-back", c.id, b)
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no hand-back after the container's end", c.id)
		}
		select {
		case b := <-body:
			t.Errorf("%s: the wait's answer %q came before the hand-back was done", c.id, b)
		case <-time.After(100 * time.Millisecond):
		}
		release <- struct{}{}
		if b := <-body; b != `{"StatusCode":0}` {
			t.Errorf("%s: the wait's answer is %q", c.id, b)
		}
		f.event("die", c.id)
		select {
		case target := <-started:
			t.Errorf("%s: handed back %s twice", c.id, target)
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// TestNestFilterStopsWhatStillRuns pins the filter's end: it stops every container that
// still runs, with nestStopTime, and returns only once the binds of every container it
// made binds for are handed back, also when the daemon does not answer a stop.
func TestNestFilterStopsWhatStillRuns(t *testing.T) {
	for _, hang := range []bool{false, true} {
		dir, err := os.MkdirTemp("/tmp", "qory-filter-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		daemonSocket := filepath.Join(dir, "d.sock")
		var mu sync.Mutex
		var stops []string
		unblock := make(chan struct{})
		daemon := http.NewServeMux()
		daemon.HandleFunc("GET /containers/json", func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `[{"Id":"abc"},{"Id":"nobinds"}]`)
		})
		daemon.HandleFunc("POST /containers/{id}/stop", func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			stops = append(stops, r.PathValue("id")+" t="+r.URL.Query().Get("t"))
			mu.Unlock()
			if hang {
				<-unblock
			}
			w.WriteHeader(http.StatusNoContent)
		})
		dl, err := net.Listen("unix", daemonSocket)
		if err != nil {
			t.Fatal(err)
		}
		go http.Serve(dl, daemon)
		t.Cleanup(func() { close(unblock); dl.Close() })

		h := &handBacks{}
		f := &nestFilter{dir: "/workspace", bind: (&fakeBinds{}).bind, handBack: h.handBack}
		createIn(t, f, "abc", "app")
		f.started("abc")
		createIn(t, f, "done", "data")
		f.started("done")
		if done := f.ended("done"); done != nil {
			<-done
		}
		h.take()

		finished := make(chan struct{})
		go func() {
			f.stopAll(daemonClient(daemonSocket, 300*time.Millisecond), log.New(io.Discard, "", 0))
			close(finished)
		}()
		select {
		case <-finished:
		case <-time.After(5 * time.Second):
			t.Fatalf("hang %v: stopAll did not return", hang)
		}
		mu.Lock()
		slices.Sort(stops)
		if got, want := strings.Join(stops, ", "), "abc t=3, nobinds t=3"; got != want {
			t.Errorf("hang %v: stopped %s, want %s", hang, got, want)
		}
		mu.Unlock()
		if got := h.take(); got != "app-rw skip " {
			t.Errorf("hang %v: handed back %q, want the bind of app alone", hang, got)
		}
	}
}
