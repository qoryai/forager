package wall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Where the inner daemon keeps what is root's alone, inside an enclosure with nested
// Docker. The agent's docker command reaches the daemon only through the filter on
// [NestSocket].
const (
	// nestDaemonDir is the daemon's directory, owned by root with mode 0700.
	nestDaemonDir = "/run/qory/dockerd"
	// nestDaemonSocket is the daemon's socket, which only the filter dials.
	nestDaemonSocket = nestDaemonDir + "/docker.sock"
	// nestDaemonConfig is the daemon's configuration file, [nestDaemonSettings].
	nestDaemonConfig = nestDaemonDir + "/daemon.json"
	// nestBinds holds the binds the filter makes, one for each bind of a container the
	// agent creates.
	nestBinds = nestDaemonDir + "/binds"
)

// nestDaemonSettings is the daemon's configuration: BuildKit grants no build the host's
// network, so a RUN step with --network=host fails.
var nestDaemonSettings = []byte(`{"builder": {"entitlements": {"network-host": false}}}` + "\n")

// nestBodyLimit is the largest request body the filter reads to check it.
const nestBodyLimit = 4 << 20

// nestRefusal is a request the filter does not pass on to the daemon. Its text is what the
// agent's docker command prints after "Error response from daemon: ".
type nestRefusal string

func (r nestRefusal) Error() string { return string(r) }

// notAllowed is the refusal of what, one item of a request.
func notAllowed(what string) nestRefusal {
	return nestRefusal("qory: " + what + " is not allowed in this session")
}

// unreadable is the refusal of a request whose body the filter cannot read.
func unreadable(err error) nestRefusal {
	return nestRefusal("qory: the request cannot be read: " + err.Error())
}

// nestEndpoints are the first path segments of the Engine API the filter passes on,
// after the version prefix. /system/df is passed as well. Plugins, swarm, services,
// nodes, tasks, secrets and configs are refused.
var nestEndpoints = map[string]bool{
	"_ping": true, "version": true, "info": true, "events": true, "auth": true,
	"containers": true, "exec": true, "images": true, "build": true, "session": true,
	"grpc": true, "networks": true, "volumes": true, "distribution": true, "commit": true,
}

// apiVersion is the version prefix of an Engine API path, such as /v1.47.
var apiVersion = regexp.MustCompile(`^/v[0-9.]+(/|$)`)

// Kinds of request whose body the filter checks.
const (
	bodyNone = iota
	bodyCreate
	bodyExec
	bodyVolume
)

// nestRoute is what the filter does with a request before its body: a refusal, or the
// kind of body to check. p is the request's path, decoded, and raw its encoded path when
// it differs, which is refused.
func nestRoute(method, p, raw string, query url.Values, contentType string) (int, error) {
	if raw != "" || p == "" || p[0] != '/' || path.Clean(p) != p {
		return bodyNone, notAllowed("the path " + strconv.Quote(p))
	}
	if m := apiVersion.FindString(p); m != "" {
		p = p[len(strings.TrimSuffix(m, "/")):]
	}
	segment, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if !nestEndpoints[segment] && p != "/system/df" {
		return bodyNone, notAllowed(p + " of the Docker API")
	}
	if !strings.EqualFold(method, http.MethodPost) {
		return bodyNone, nil
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	switch {
	case p == "/containers/create":
		return bodyCreate, nil
	case len(parts) == 3 && parts[0] == "containers" && parts[2] == "exec":
		return bodyExec, nil
	case p == "/volumes/create":
		return bodyVolume, nil
	case p == "/build":
		// The daemon reads the build's settings from a form body as well as the query.
		if t, _, _ := mime.ParseMediaType(contentType); t == "application/x-www-form-urlencoded" {
			return bodyNone, notAllowed("a form body on /build")
		}
		for _, v := range query["networkmode"] {
			if strings.EqualFold(v, "host") {
				return bodyNone, notAllowed("docker build --network=host")
			}
		}
	}
	return bodyNone, nil
}

// nestFilter checks the requests of the agent's docker command. dir is the working
// folder, the only place a container the agent creates may bind. bind makes the bind of
// rel, a path inside dir, and returns the source the daemon gets in its place and the
// function that removes the bind; an error is a refusal. handBack gives the agent what
// is in a bind the filter made, target, once the container that had it ends.
type nestFilter struct {
	dir      string
	bind     func(rel string, readOnly bool) (target string, remove func(), err error)
	handBack func(target string)

	mu sync.Mutex
	// containers are the binds the filter made for each container, by its ID.
	containers map[string][]string
}

// hostConfig is what the filter checks of a container's HostConfig, decoded as the
// daemon decodes it: names match whatever their case.
type hostConfig struct {
	Privileged        bool
	PidMode           string
	NetworkMode       string
	IpcMode           string
	UTSMode           string
	UsernsMode        string
	CgroupnsMode      string
	CapAdd            json.RawMessage
	Devices           json.RawMessage
	DeviceRequests    json.RawMessage
	DeviceCgroupRules json.RawMessage
	SecurityOpt       json.RawMessage
	Runtime           string
	Binds             []string
}

// mountSpec is what the filter checks of an entry of HostConfig.Mounts.
type mountSpec struct {
	Type        string
	Source      string
	ReadOnly    bool
	BindOptions *struct {
		NonRecursive bool
	}
	VolumeOptions *struct {
		DriverConfig json.RawMessage
	}
}

// set reports whether a raw JSON value holds something: not absent, null, or an empty
// string, list or object.
func set(raw json.RawMessage) bool {
	switch string(bytes.TrimSpace(raw)) {
	case "", "null", `""`, "[]", "{}":
		return false
	}
	return true
}

// object decodes a JSON object into its keys and raw values. Two keys that differ only
// in case are refused: the daemon takes either for one field, and the filter would pass
// on the one it did not check.
func object(raw []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, unreadable(err)
	}
	seen := map[string]string{}
	for k := range m {
		l := strings.ToLower(k)
		if other, ok := seen[l]; ok {
			return nil, unreadable(fmt.Errorf("the keys %q and %q name one field", other, k))
		}
		seen[l] = k
	}
	return m, nil
}

// key is the key of m that names field, whatever its case, or "".
func key(m map[string]json.RawMessage, field string) string {
	for k := range m {
		if strings.EqualFold(k, field) {
			return k
		}
	}
	return ""
}

// checkHost refuses a HostConfig with an item the session does not allow.
func checkHost(h hostConfig) error {
	if h.Privileged {
		return notAllowed("--privileged")
	}
	for _, m := range []struct{ flag, mode string }{
		{"--pid", h.PidMode}, {"--network", h.NetworkMode}, {"--ipc", h.IpcMode},
		{"--uts", h.UTSMode}, {"--userns", h.UsernsMode}, {"--cgroupns", h.CgroupnsMode},
	} {
		if strings.EqualFold(m.mode, "host") {
			return notAllowed(m.flag + "=host")
		}
	}
	for _, f := range []struct {
		flag string
		raw  json.RawMessage
	}{
		{"--cap-add", h.CapAdd}, {"--device", h.Devices}, {"--gpus", h.DeviceRequests},
		{"--device-cgroup-rule", h.DeviceCgroupRules}, {"--security-opt", h.SecurityOpt},
	} {
		if set(f.raw) {
			return notAllowed(f.flag)
		}
	}
	if h.Runtime != "" && h.Runtime != "runc" {
		return notAllowed("--runtime " + h.Runtime)
	}
	return nil
}

// source is the path of a bind's source inside the working folder, relative to it, or
// the refusal of a source outside it.
func (f *nestFilter) source(src string) (string, error) {
	clean := path.Clean(src)
	if clean == f.dir {
		return ".", nil
	}
	if rel, ok := strings.CutPrefix(clean, f.dir+"/"); ok {
		return rel, nil
	}
	return "", nestRefusal(fmt.Sprintf("qory: a bind of %s is not allowed in this session; bind a path in %s", src, f.dir))
}

// bindsMade are the binds a create's check made: the paths the daemon gets, and the
// functions that remove them.
type bindsMade struct {
	targets []string
	removes []func()
}

// remove removes the binds.
func (b *bindsMade) remove() {
	for _, r := range b.removes {
		r()
	}
}

// bindSource makes the bind of src and returns the source the daemon gets, adding it
// to made.
func (f *nestFilter) bindSource(src string, readOnly bool, made *bindsMade) (string, error) {
	rel, err := f.source(src)
	if err != nil {
		return "", err
	}
	target, remove, err := f.bind(rel, readOnly)
	if err != nil {
		return "", err
	}
	made.targets = append(made.targets, target)
	made.removes = append(made.removes, remove)
	return target, nil
}

// readOnlyMode reports whether a bind's mode, the third part of a Binds entry, makes
// it read-only.
func readOnlyMode(mode string) bool {
	for _, m := range strings.Split(mode, ",") {
		if m == "ro" {
			return true
		}
	}
	return false
}

// checkCreate checks the body of a container's create. It returns the body to pass on,
// with each bind's source replaced by the one the filter made, and those binds, nil for
// none, which the filter removes when the create fails. The objects it checks, the body, its
// HostConfig and each mount, are passed on as it decoded them, each key once, so the
// daemon reads what the filter checked.
func (f *nestFilter) checkCreate(body []byte) (out []byte, binds *bindsMade, err error) {
	made := &bindsMade{}
	defer func() {
		if err != nil {
			made.remove()
		}
	}()
	top, err := object(body)
	if err != nil {
		return nil, nil, err
	}
	if hk := key(top, "HostConfig"); hk != "" && set(top[hk]) {
		if top[hk], err = f.checkHostConfig(top[hk], made); err != nil {
			return nil, nil, err
		}
	}
	if out, err = json.Marshal(top); err != nil {
		return nil, nil, err
	}
	if len(made.targets) == 0 {
		return out, nil, nil
	}
	return out, made, nil
}

// checkHostConfig checks a container's HostConfig and returns it to pass on, adding the
// binds it made to made.
func (f *nestFilter) checkHostConfig(raw json.RawMessage, made *bindsMade) (json.RawMessage, error) {
	host, err := object(raw)
	if err != nil {
		return nil, err
	}
	if raw, err = json.Marshal(host); err != nil {
		return nil, err
	}
	var h hostConfig
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, unreadable(err)
	}
	if err := checkHost(h); err != nil {
		return nil, err
	}
	if bk := key(host, "Binds"); bk != "" && len(h.Binds) > 0 {
		binds := make([]string, len(h.Binds))
		for i, b := range h.Binds {
			parts := strings.Split(b, ":")
			if len(parts) > 3 {
				return nil, unreadable(fmt.Errorf("the bind %q has more than three parts", b))
			}
			// One part is a volume with no name, and a source that is not a path a named
			// volume.
			if len(parts) == 1 || !strings.HasPrefix(parts[0], "/") {
				binds[i] = b
				continue
			}
			ro := len(parts) == 3 && readOnlyMode(parts[2])
			if parts[0], err = f.bindSource(parts[0], ro, made); err != nil {
				return nil, err
			}
			binds[i] = strings.Join(parts, ":")
		}
		if host[bk], err = json.Marshal(binds); err != nil {
			return nil, err
		}
	}
	if mk := key(host, "Mounts"); mk != "" && set(host[mk]) {
		var mounts []json.RawMessage
		if err := json.Unmarshal(host[mk], &mounts); err != nil {
			return nil, unreadable(err)
		}
		for i := range mounts {
			if mounts[i], err = f.checkMount(mounts[i], made); err != nil {
				return nil, err
			}
		}
		if host[mk], err = json.Marshal(mounts); err != nil {
			return nil, err
		}
	}
	return json.Marshal(host)
}

// checkMount checks an entry of HostConfig.Mounts and returns it to pass on.
func (f *nestFilter) checkMount(raw json.RawMessage, made *bindsMade) (json.RawMessage, error) {
	m, err := object(raw)
	if err != nil {
		return nil, err
	}
	if raw, err = json.Marshal(m); err != nil {
		return nil, err
	}
	var spec mountSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, unreadable(err)
	}
	switch spec.Type {
	case "tmpfs":
		return raw, nil
	case "volume":
		if spec.VolumeOptions != nil && set(spec.VolumeOptions.DriverConfig) {
			return nil, notAllowed("a volume driver or its options")
		}
		return raw, nil
	case "bind":
	default:
		return nil, notAllowed("--mount type=" + spec.Type)
	}
	if spec.BindOptions != nil && spec.BindOptions.NonRecursive {
		return nil, notAllowed("bind-recursive=disabled")
	}
	sk := key(m, "Source")
	if sk == "" || !strings.HasPrefix(spec.Source, "/") {
		return nil, unreadable(errors.New("a bind mount has no source path"))
	}
	src, err := f.bindSource(spec.Source, spec.ReadOnly, made)
	if err != nil {
		return nil, err
	}
	if m[sk], err = json.Marshal(src); err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

// checkExec checks the body of an exec's create.
func checkExec(body []byte) error {
	if _, err := object(body); err != nil {
		return err
	}
	var e struct{ Privileged bool }
	if err := json.Unmarshal(body, &e); err != nil {
		return unreadable(err)
	}
	if e.Privileged {
		return notAllowed("docker exec --privileged")
	}
	return nil
}

// checkVolume checks the body of a volume's create: the local driver with no options,
// so no volume binds a path of the enclosure.
func checkVolume(body []byte) error {
	if _, err := object(body); err != nil {
		return err
	}
	var v struct {
		Driver     string
		DriverOpts json.RawMessage
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return unreadable(err)
	}
	if v.Driver != "" && v.Driver != "local" || set(v.DriverOpts) {
		return notAllowed("a volume driver or its options")
	}
	return nil
}

// check checks one request. It returns the body to pass on in place of the request's,
// nil to pass the request's on, and the binds a create's check made, nil for none.
func (f *nestFilter) check(r *http.Request) ([]byte, *bindsMade, error) {
	kind, err := nestRoute(r.Method, r.URL.Path, r.URL.RawPath, r.URL.Query(), r.Header.Get("Content-Type"))
	if err != nil || kind == bodyNone {
		return nil, nil, err
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, nestBodyLimit+1))
	if err != nil {
		return nil, nil, unreadable(err)
	}
	if len(body) > nestBodyLimit {
		return nil, nil, unreadable(fmt.Errorf("the body is larger than %d bytes", nestBodyLimit))
	}
	switch kind {
	case bodyCreate:
		return f.checkCreate(body)
	case bodyExec:
		return body, nil, checkExec(body)
	default:
		return body, nil, checkVolume(body)
	}
}

// bindsKey carries, in a create's context, the binds its check made.
type bindsKey struct{}

// created records the binds of the container a create made, by the ID in the daemon's
// answer, resp, whose body it reads and puts back.
func (f *nestFilter) created(resp *http.Response, made *bindsMade) error {
	body, err := io.ReadAll(io.LimitReader(resp.Body, nestBodyLimit))
	resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return err
	}
	var c struct{ ID string }
	if err := json.Unmarshal(body, &c); err != nil || c.ID == "" {
		return fmt.Errorf("the daemon's answer to a create holds no ID: %s", bytes.TrimSpace(body))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.containers == nil {
		f.containers = map[string][]string{}
	}
	f.containers[c.ID] = made.targets
	return nil
}

// ended hands back to the agent what a container that ended left in the binds the
// filter made for it, with handBack.
func (f *nestFilter) ended(id string) {
	if f.handBack == nil {
		return
	}
	f.mu.Lock()
	targets := f.containers[id]
	f.mu.Unlock()
	for _, t := range targets {
		f.handBack(t)
	}
}

// watch follows the daemon's events, from since on, and calls ended for each container
// that dies, whether it exited or was stopped. It dials the daemon again when the
// stream ends, from the last event on, and returns only when stop is closed.
func (f *nestFilter) watch(daemon string, since time.Time, logger *log.Logger, stop <-chan struct{}) {
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", daemon)
		},
	}}
	filters := url.QueryEscape(`{"type":["container"],"event":["die"]}`)
	from := since.UnixNano()
	for {
		u := fmt.Sprintf("http://docker/events?filters=%s&since=%d.%09d", filters, from/1e9, from%1e9)
		if resp, err := client.Get(u); err == nil {
			dec := json.NewDecoder(resp.Body)
			for {
				var e struct {
					ID       string `json:"id"`
					Actor    struct{ ID string }
					TimeNano int64 `json:"timeNano"`
				}
				if err := dec.Decode(&e); err != nil {
					break
				}
				if e.Actor.ID == "" {
					e.Actor.ID = e.ID
				}
				if e.TimeNano > from {
					from = e.TimeNano
				}
				go f.ended(e.Actor.ID)
			}
			resp.Body.Close()
		}
		select {
		case <-stop:
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// handler is the filter's HTTP handler: it refuses a request with 403 and a message,
// and passes on every other to the daemon's socket, the upgraded streams of attach,
// exec, build sessions and gRPC included.
func (f *nestFilter) handler(daemon string, logger *log.Logger) http.Handler {
	made := func(r *http.Request) *bindsMade {
		m, _ := r.Context().Value(bindsKey{}).(*bindsMade)
		return m
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host = "http", "docker"
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", daemon)
			},
			DisableCompression: true,
		},
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			m := made(resp.Request)
			switch {
			case m == nil:
			case resp.StatusCode >= 300:
				m.remove()
			default:
				if err := f.created(resp, m); err != nil {
					logger.Printf("%s %s: %v", resp.Request.Method, resp.Request.URL.Path, err)
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if m := made(r); m != nil {
				m.remove()
			}
			logger.Printf("%s %s: %v", r.Method, r.URL.Path, err)
			w.WriteHeader(http.StatusBadGateway)
		},
		ErrorLog: logger,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, m, err := f.check(r)
		if err != nil {
			status, message := http.StatusForbidden, err.Error()
			var no nestRefusal
			if !errors.As(err, &no) {
				status, message = http.StatusInternalServerError, "qory: the filter in front of the Docker daemon failed: "+message
			}
			logger.Printf("%s %s: %s", r.Method, r.URL.Path, message)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			json.NewEncoder(w).Encode(map[string]string{"message": message})
			return
		}
		if body != nil {
			r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
		}
		if m != nil {
			r = r.WithContext(context.WithValue(r.Context(), bindsKey{}, m))
		}
		proxy.ServeHTTP(w, r)
	})
}

// mountEntry is a line of /proc/self/mountinfo: the mount point and whether the mount
// or its file system is read-only.
type mountEntry struct {
	point    string
	readOnly bool
}

// parseMountinfo reads the lines of /proc/self/mountinfo.
func parseMountinfo(b []byte) []mountEntry {
	var out []mountEntry
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+3 >= len(f) {
			continue
		}
		ro := slices.Contains(strings.Split(f[5], ","), "ro") || slices.Contains(strings.Split(f[sep+3], ","), "ro")
		out = append(out, mountEntry{point: unescapeMount(f[4]), readOnly: ro})
	}
	return out
}

// unescapeMount decodes the octal escapes of a path in /proc/self/mountinfo, such as
// \040 for a space.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// readOnlyUnder is the refusal of a read-write bind at target, a mount the filter
// made of src, when target or a mount under it is read-only in mounts.
func readOnlyUnder(mounts []mountEntry, target, src string) error {
	for _, m := range mounts {
		if !m.readOnly {
			continue
		}
		if m.point == target {
			return nestRefusal(fmt.Sprintf("qory: a read-write bind of %s is not allowed in this session; it is read-only, so bind it read-only", src))
		}
		if strings.HasPrefix(m.point, target+"/") {
			return nestRefusal(fmt.Sprintf("qory: a read-write bind of %s is not allowed in this session; it holds a read-only path, so bind it read-only", src))
		}
	}
	return nil
}
