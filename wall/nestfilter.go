package wall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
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
	"unicode/utf8"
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
	// nestRefused is the file with the text of the last refusal of the filter, empty
	// before the first.
	nestRefused = nestDaemonDir + "/refused"
)

// nestDaemonSettings is the daemon's configuration: BuildKit grants no build the host's
// network, so a RUN step with --network=host fails.
var nestDaemonSettings = []byte(`{"builder": {"entitlements": {"network-host": false}}}` + "\n")

// nestBodyLimit is the largest request body the filter reads to check it.
const nestBodyLimit = 4 << 20

// nestDepth is the deepest nesting of objects and lists in a body the filter reads, as
// in encoding/json.
const nestDepth = 10000

// nestRefusal is a request the filter does not pass on to the daemon. Its text is what the
// agent's docker command prints after "Error response from daemon: ".
type nestRefusal string

func (r nestRefusal) Error() string { return string(r) }

// notAllowed is the refusal of what, one item of a request. A value of the request's is
// left out of a refusal's text or quoted, so it cannot read as a sentence of Forager's.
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
	bodyNetwork
	bodyStart
)

// apiPath is p, a path of the Engine API, without its version prefix.
func apiPath(p string) string {
	if m := apiVersion.FindString(p); m != "" {
		p = p[len(strings.TrimSuffix(m, "/")):]
	}
	return p
}

// nestRoute is what the filter does with a request before its body: a refusal, or the
// kind of body to check. p is the request's path, decoded, and raw its encoded path when
// it differs, which is refused.
func nestRoute(method, p, raw string, query url.Values, contentType string) (int, error) {
	if raw != "" || p == "" || p[0] != '/' || path.Clean(p) != p {
		return bodyNone, notAllowed("the path " + strconv.Quote(p))
	}
	p = apiPath(p)
	segment, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if !nestEndpoints[segment] && p != "/system/df" {
		return bodyNone, notAllowed(strconv.Quote(p) + " of the Docker API")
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
	case len(parts) == 3 && parts[0] == "containers" && parts[2] == "start":
		// A daemon older than Engine 25 applies a HostConfig in the body of a start.
		return bodyStart, nil
	case p == "/volumes/create":
		return bodyVolume, nil
	case p == "/networks/create":
		return bodyNetwork, nil
	case p == "/build":
		// The daemon reads the build's settings from a form body, multipart included, as
		// well as from the query.
		if t, _, _ := mime.ParseMediaType(contentType); t == "application/x-www-form-urlencoded" || strings.HasPrefix(t, "multipart/") {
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
// rel, a path inside dir, first creating rel and the folders above it that are missing
// when create is set, and returns the source the daemon gets in its place and the
// function that removes the bind; an error is a refusal. handBack gives the agent what
// is in a bind the filter made, target, once the container that had it ends, but the
// paths in skip, relative to target.
type nestFilter struct {
	dir      string
	bind     func(rel string, readOnly, create bool) (target string, remove func(), err error)
	handBack func(target string, skip []string)
	// refused, when set, gets the text of each refusal before its answer is sent.
	refused func(text string)

	mu sync.Mutex
	// containers are the containers the filter made binds for, by their ID.
	containers map[string]*nestContainer
}

// nestContainer is a container the filter made binds for.
type nestContainer struct {
	binds *bindsMade
	// name is the name the create gave the container, or "".
	name string
	// removed is set once the daemon removed the container.
	removed bool
	// owed is set from the container's create or start until its hand-back starts.
	owed bool
	// running is set from the container's start until it ends.
	running bool
	// exits counts the times it ended.
	exits int
	// handed is closed when the hand-back after its last end is done.
	handed chan struct{}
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
	MaskedPaths       json.RawMessage
	ReadonlyPaths     json.RawMessage
	Binds             []string
	VolumesFrom       []string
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

// canonical reads a JSON body and returns it encoded again: what the filter checks and
// passes on in place of the body. It refuses an object key that is not ASCII, and a key
// that an object has twice, exactly or in another case, at any depth. The daemon matches a
// key to a field whatever its case, with Unicode folding, so that ſ is s, and takes the
// last of two keys for one field, or merges two objects into one, so either would let the
// daemon read a value the filter did not check.
func canonical(body []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	v, err := jsonValue(dec, 0)
	if err == nil {
		if _, end := dec.Token(); end != io.EOF {
			err = errors.New("the body has more than one JSON value")
		}
	}
	if err != nil {
		return nil, unreadable(err)
	}
	return json.Marshal(v)
}

// jsonValue reads the next JSON value from dec, at depth, for [canonical].
func jsonValue(dec *json.Decoder, depth int) (any, error) {
	if depth > nestDepth {
		return nil, fmt.Errorf("the body is nested deeper than %d", nestDepth)
	}
	t, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		obj, seen := map[string]any{}, map[string]string{}
		for dec.More() {
			t, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k := t.(string)
			for i := 0; i < len(k); i++ {
				if k[i] >= utf8.RuneSelf {
					return nil, fmt.Errorf("the key %q is not ASCII", k)
				}
			}
			if other, ok := seen[strings.ToLower(k)]; ok {
				return nil, fmt.Errorf("the keys %q and %q name one field", other, k)
			}
			seen[strings.ToLower(k)] = k
			if obj[k], err = jsonValue(dec, depth+1); err != nil {
				return nil, err
			}
		}
		_, err := dec.Token()
		return obj, err
	case json.Delim('['):
		list := []any{}
		for dec.More() {
			v, err := jsonValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := dec.Token()
		return list, err
	}
	return t, nil
}

// object decodes a JSON object, from a body [canonical] gave, into its keys and raw
// values.
func object(raw []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, unreadable(err)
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
		{"--device-cgroup-rule", h.DeviceCgroupRules},
	} {
		if set(f.raw) {
			return notAllowed(f.flag)
		}
	}
	if !onlyNoNewPrivileges(h.SecurityOpt) {
		return notAllowed("--security-opt")
	}
	if h.Runtime != "" && h.Runtime != "runc" {
		return notAllowed("--runtime")
	}
	// An empty list unmasks /proc, as --security-opt systempaths=unconfined does.
	for _, p := range []struct {
		field string
		raw   json.RawMessage
	}{{"MaskedPaths", h.MaskedPaths}, {"ReadonlyPaths", h.ReadonlyPaths}} {
		if p.raw != nil && string(p.raw) != "null" {
			return notAllowed(p.field)
		}
	}
	return nil
}

// onlyNoNewPrivileges reports whether a SecurityOpt list is empty or has only entries
// that turn no-new-privileges on, which only adds a restriction. The match is exact:
// the daemon reads other spellings, such as no-new-privileges=false, differently.
func onlyNoNewPrivileges(raw json.RawMessage) bool {
	if !set(raw) {
		return true
	}
	var opts []string
	if err := json.Unmarshal(raw, &opts); err != nil {
		return false
	}
	for _, o := range opts {
		switch o {
		case "no-new-privileges", "no-new-privileges=true", "no-new-privileges:true":
		default:
			return false
		}
	}
	return true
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
	return "", nestRefusal(fmt.Sprintf("qory: a bind of %q is not allowed in this session; bind a path in %s", src, f.dir))
}

// bindsMade are the binds a create's check made: their paths in the working folder, the
// paths the daemon gets, and the functions that remove them. from are the create's
// VolumesFrom entries, whose binds the container uses as well.
type bindsMade struct {
	rels    []string
	targets []string
	removes []func()
	from    []string
}

// remove removes the binds.
func (b *bindsMade) remove() {
	for _, r := range b.removes {
		r()
	}
}

// bindSource makes the bind of src, creating it when create is set, and returns the
// source the daemon gets, adding it to made.
func (f *nestFilter) bindSource(src string, readOnly, create bool, made *bindsMade) (string, error) {
	rel, err := f.source(src)
	if err != nil {
		return "", err
	}
	target, remove, err := f.bind(rel, readOnly, create)
	if err != nil {
		return "", err
	}
	made.rels = append(made.rels, rel)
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
// as [canonical] gave it, with each bind's source replaced by the one the filter made,
// and those binds, nil for none, which the filter removes when the create fails.
func (f *nestFilter) checkCreate(body []byte) (out []byte, binds *bindsMade, err error) {
	made := &bindsMade{}
	defer func() {
		if err != nil {
			made.remove()
		}
	}()
	if body, err = canonical(body); err != nil {
		return nil, nil, err
	}
	// A daemon older than Engine 25 reads HostConfig's fields at the top level of the
	// body, when it has no HostConfig, so the top level is checked as a HostConfig too.
	if body, err = f.checkHostConfig(body, made); err != nil {
		return nil, nil, err
	}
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
	if len(made.targets) == 0 && len(made.from) == 0 {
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
	var h hostConfig
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, unreadable(err)
	}
	if err := checkHost(h); err != nil {
		return nil, err
	}
	made.from = append(made.from, h.VolumesFrom...)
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
			// Docker creates a missing source of a bind in this form.
			if parts[0], err = f.bindSource(parts[0], ro, true, made); err != nil {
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
		return nil, notAllowed("--mount type")
	}
	if spec.BindOptions != nil && spec.BindOptions.NonRecursive {
		return nil, notAllowed("bind-recursive=disabled")
	}
	sk := key(m, "Source")
	if sk == "" || !strings.HasPrefix(spec.Source, "/") {
		return nil, unreadable(errors.New("a bind mount has no source path"))
	}
	// Docker refuses a mount whose source is missing, and so does the filter.
	src, err := f.bindSource(spec.Source, spec.ReadOnly, false, made)
	if err != nil {
		return nil, err
	}
	if m[sk], err = json.Marshal(src); err != nil {
		return nil, err
	}
	return json.Marshal(m)
}

// checked reads body with [canonical] as an object, decodes it into v and returns it to
// pass on.
func checked(body []byte, v any) ([]byte, error) {
	body, err := canonical(body)
	if err != nil {
		return nil, err
	}
	if _, err := object(body); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return nil, unreadable(err)
	}
	return body, nil
}

// checkExec checks the body of an exec's create and returns it to pass on.
func checkExec(body []byte) ([]byte, error) {
	var e struct{ Privileged bool }
	body, err := checked(body, &e)
	if err == nil && e.Privileged {
		err = notAllowed("docker exec --privileged")
	}
	return body, err
}

// checkVolume checks the body of a volume's create, the local driver with no options, so
// no volume binds a path of the enclosure, and returns it to pass on.
func checkVolume(body []byte) ([]byte, error) {
	var v struct {
		Driver     string
		DriverOpts json.RawMessage
	}
	body, err := checked(body, &v)
	if err == nil && (v.Driver != "" && v.Driver != "local" || set(v.DriverOpts)) {
		err = notAllowed("a volume driver or its options")
	}
	return body, err
}

// checkNetwork checks the body of a network's create, the bridge driver, so no container
// joins a link of the enclosure as a macvlan or ipvlan network would, and returns it to
// pass on.
func checkNetwork(body []byte) ([]byte, error) {
	var n struct{ Driver string }
	body, err := checked(body, &n)
	if err == nil && n.Driver != "" && n.Driver != "bridge" {
		err = notAllowed("docker network create --driver")
	}
	return body, err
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
		body, err = checkExec(body)
	case bodyVolume:
		body, err = checkVolume(body)
	case bodyNetwork:
		body, err = checkNetwork(body)
	case bodyStart:
		if len(body) > 0 {
			err = notAllowed("a body on /containers/{id}/start")
		}
	}
	if err != nil {
		return nil, nil, err
	}
	return body, nil, nil
}

// bindsKey carries, in a create's context, the binds its check made.
type bindsKey struct{}

// waitKey carries, in the context of a wait for a container the filter made binds for, a
// waitOf.
type waitKey struct{}

// waitOf is a wait for, or a start of, the container id, sent when it had ended exits
// times.
type waitOf struct {
	id    string
	exits int
}

// created records the binds of the container a create made, by the ID in the daemon's
// answer, resp, whose body it reads and puts back, and by the name the create gave. The
// container also uses the binds of the recorded containers its VolumesFrom names, by ID
// or name, and hands them back when it ends; their removal stays with those containers.
// shortcut: a VolumesFrom entry with a prefix of an ID is not followed; docker and
// compose name the container in full. Resolve prefixes when a client uses one.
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
		f.containers = map[string]*nestContainer{}
	}
	name := ""
	if resp.Request != nil {
		name = strings.TrimPrefix(resp.Request.URL.Query().Get("name"), "/")
	}
	binds := &bindsMade{rels: made.rels, targets: made.targets, removes: made.removes}
	for _, from := range made.from {
		from, _, _ = strings.Cut(strings.TrimPrefix(from, "/"), ":")
		for id, o := range f.containers {
			if id == from || o.name != "" && o.name == from {
				binds.rels = append(binds.rels, o.binds.rels...)
				binds.targets = append(binds.targets, o.binds.targets...)
				break
			}
		}
	}
	if len(binds.rels) > 0 {
		f.containers[c.ID] = &nestContainer{binds: binds, name: name, owed: true}
	}
	return nil
}

// started records that the container id started: it uses its binds, and owes a
// hand-back when it ends.
func (f *nestFilter) started(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.containers[id]; c != nil {
		c.owed, c.running = true, true
	}
}

// within reports whether rel is the path in or lies in it, both paths in the working
// folder.
func within(rel, in string) bool {
	return in == "." || rel == in || strings.HasPrefix(rel, in+"/")
}

// handBackSkip is what the hand-back of a bind of rel leaves out while the containers
// that bind the paths inUse still run: all of it, with all set, when rel is or lies in
// one of those paths, and otherwise those that lie in rel, relative to rel. A container
// that still runs hands its binds back when it ends.
func handBackSkip(rel string, inUse []string) (skip []string, all bool) {
	for _, u := range inUse {
		switch {
		case within(rel, u):
			return nil, true
		case rel == ".":
			skip = append(skip, u)
		case within(u, rel):
			skip = append(skip, strings.TrimPrefix(u, rel+"/"))
		}
	}
	return skip, false
}

// startedSince is [nestFilter.started] for the answer to a start, s, unless the
// container ended since s was sent: then the event of its end came first.
func (f *nestFilter) startedSince(s waitOf) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.containers[s.id]; c != nil && c.exits == s.exits {
		c.owed, c.running = true, true
	}
}

// ended records that the container id ended and starts the hand-back of its binds,
// once for each end. It returns a channel that is closed when that hand-back is done,
// or nil when the filter made no binds for id.
func (f *nestFilter) ended(id string) <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.endedLocked(id, false)
}

// endedLocked is [nestFilter.ended] with f.mu held. When removed is set, the container
// was removed, and its binds are handed back once more, after any hand-back before, for
// what was written into them since its end, such as with docker cp.
func (f *nestFilter) endedLocked(id string, removed bool) <-chan struct{} {
	c := f.containers[id]
	if c == nil {
		return nil
	}
	if !c.owed && (!removed || c.removed) {
		return c.handed
	}
	before := c.handed
	c.removed = c.removed || removed
	c.owed, c.running, c.exits, c.handed = false, false, c.exits+1, make(chan struct{})
	var inUse []string
	for other, o := range f.containers {
		if other != id && o.running {
			inUse = append(inUse, o.binds.rels...)
		}
	}
	type part struct {
		target string
		skip   []string
	}
	var parts []part
	for i, rel := range c.binds.rels {
		if skip, all := handBackSkip(rel, inUse); !all {
			parts = append(parts, part{c.binds.targets[i], skip})
		}
	}
	go func(done, before chan struct{}) {
		defer close(done)
		if before != nil {
			<-before
		}
		if f.handBack == nil {
			return
		}
		for _, p := range parts {
			f.handBack(p.target, p.skip)
		}
	}(c.handed, before)
	return c.handed
}

// endedSince is [nestFilter.ended] for the answer to w: when the container has ended
// since w was sent, it returns the channel of that hand-back and starts none.
func (f *nestFilter) endedSince(w waitOf) <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.containers[w.id]; c != nil && c.exits > w.exits {
		return c.handed
	}
	return f.endedLocked(w.id, false)
}

// event follows an event of the daemon's for the container id, in the order the daemon
// sent them; each may come twice. A container that starts uses its binds. One that ends
// hands them back. One that is removed hands them back again, once, and then its binds
// are removed.
func (f *nestFilter) event(action, id string) {
	switch action {
	case "start":
		f.started(id)
	case "die":
		f.ended(id)
	case "destroy":
		f.mu.Lock()
		done := f.endedLocked(id, true)
		f.mu.Unlock()
		if done == nil {
			return
		}
		go func() {
			<-done
			f.mu.Lock()
			c := f.containers[id]
			delete(f.containers, id)
			f.mu.Unlock()
			if c != nil {
				c.binds.remove()
			}
		}()
	}
}

// watch follows the daemon's events, from since on, and calls event for each container
// that starts, dies, whether it exited or was stopped, or is removed. It dials the
// daemon again when the stream ends, from the last event on, and returns only when stop
// is closed.
func (f *nestFilter) watch(daemon string, since time.Time, logger *log.Logger, stop <-chan struct{}) {
	client := daemonClient(daemon, 0)
	filters := url.QueryEscape(`{"type":["container"],"event":["start","die","destroy"]}`)
	from := since.UnixNano()
	// failed is the last failure logged, so a daemon that is not up yet is logged once.
	failed := ""
	fail := func(err error) {
		if err.Error() != failed {
			failed = err.Error()
			logger.Printf("the daemon's events: %v", err)
		}
	}
	for {
		u := fmt.Sprintf("http://docker/events?filters=%s&since=%d.%09d", filters, from/1e9, from%1e9)
		if resp, err := client.Get(u); err != nil {
			fail(err)
		} else {
			failed = ""
			dec := json.NewDecoder(resp.Body)
			for {
				var e struct {
					Status   string `json:"status"`
					ID       string `json:"id"`
					Action   string
					Actor    struct{ ID string }
					TimeNano int64 `json:"timeNano"`
				}
				if err := dec.Decode(&e); err != nil {
					if !errors.Is(err, io.EOF) {
						fail(err)
					}
					break
				}
				if e.Actor.ID == "" {
					e.Actor.ID = e.ID
				}
				if e.Action == "" {
					e.Action = e.Status
				}
				if e.TimeNano > from {
					from = e.TimeNano
				}
				f.event(e.Action, e.Actor.ID)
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

// daemonClient is a client of the daemon's socket, daemon, whose requests end after
// timeout, or never when it is 0.
func daemonClient(daemon string, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", daemon)
		},
	}}
}

// nestStopTime is how long, in seconds, a container the agent left running gets to stop
// as the session ends, before the daemon kills it: the hand-back after it has to fit in
// the session's stop time, 10 seconds unless the session names another.
const nestStopTime = 3

// stopAll stops, through the daemon's socket with client, every container that still
// runs, all at once, each with [nestStopTime] seconds before the daemon kills it. It
// returns once the hand-back after the end of every container the filter made binds for
// is done. A request to the daemon that fails is logged, and the binds are handed back
// all the same.
func (f *nestFilter) stopAll(client *http.Client, logger *log.Logger) {
	var running []struct{ ID string }
	resp, err := client.Get("http://docker/containers/json")
	if err == nil {
		if resp.StatusCode != http.StatusOK {
			err = fmt.Errorf("status %s", resp.Status)
		} else {
			err = json.NewDecoder(io.LimitReader(resp.Body, nestBodyLimit)).Decode(&running)
		}
		resp.Body.Close()
	}
	if err != nil {
		logger.Printf("listing the containers that still run: %v", err)
	}
	var wg sync.WaitGroup
	for _, c := range running {
		wg.Go(func() {
			resp, err := client.Post("http://docker/containers/"+url.PathEscape(c.ID)+"/stop?t="+strconv.Itoa(nestStopTime), "", nil)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
					err = fmt.Errorf("status %s", resp.Status)
				}
			}
			if err != nil {
				logger.Printf("stopping the container %s: %v", c.ID, err)
			}
		})
	}
	wg.Wait()
	f.mu.Lock()
	ids := slices.Collect(maps.Keys(f.containers))
	f.mu.Unlock()
	for _, id := range ids {
		if done := f.ended(id); done != nil {
			<-done
		}
	}
}

// heldBody is a response body whose first byte is passed on only after hold returns.
type heldBody struct {
	io.ReadCloser
	hold func()
	once sync.Once
}

func (b *heldBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.once.Do(b.hold)
	}
	return n, err
}

// containerRequest is the container of a request POST /containers/{id}/<action>, or "".
// shortcut: a start or wait by the container's name or a prefix of its ID is not
// followed; docker run and docker compose run use the full ID. Resolve names when a
// client uses one.
func containerRequest(method, p, action string) string {
	parts := strings.Split(strings.TrimPrefix(apiPath(p), "/"), "/")
	if !strings.EqualFold(method, http.MethodPost) || len(parts) != 3 || parts[0] != "containers" || parts[2] != action {
		return ""
	}
	return parts[1]
}

// startKey carries, in the context of a start of a container the filter made binds for,
// a waitOf: its ID and the times it had ended when the start was sent.
type startKey struct{}

// handler is the filter's HTTP handler: it refuses a request with 403 and a message,
// and passes on every other to the daemon's socket, the upgraded streams of attach,
// exec, build sessions and gRPC included. The answer to a wait for a container the
// filter made binds for is held until the hand-back after the container's end is done,
// so the agent's docker run returns only once the agent can change what the container
// left.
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
			// The container uses its binds from the answer to its start on, before the
			// daemon's event of the start comes.
			if s, ok := resp.Request.Context().Value(startKey{}).(waitOf); ok && resp.StatusCode < 300 {
				f.startedSince(s)
			}
			if w, ok := resp.Request.Context().Value(waitKey{}).(waitOf); ok && resp.StatusCode == http.StatusOK {
				resp.Body = &heldBody{ReadCloser: resp.Body, hold: func() {
					if done := f.endedSince(w); done != nil {
						<-done
					}
				}}
			}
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
			if status == http.StatusForbidden && f.refused != nil {
				f.refused(message)
			}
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
		f.mu.Lock()
		if id := containerRequest(r.Method, r.URL.Path, "wait"); f.containers[id] != nil {
			r = r.WithContext(context.WithValue(r.Context(), waitKey{}, waitOf{id, f.containers[id].exits}))
		}
		if id := containerRequest(r.Method, r.URL.Path, "start"); f.containers[id] != nil {
			r = r.WithContext(context.WithValue(r.Context(), startKey{}, waitOf{id, f.containers[id].exits}))
		}
		f.mu.Unlock()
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
			return nestRefusal(fmt.Sprintf("qory: a read-write bind of %q is not allowed in this session; it is read-only, so bind it read-only", src))
		}
		if strings.HasPrefix(m.point, target+"/") {
			return nestRefusal(fmt.Sprintf("qory: a read-write bind of %q is not allowed in this session; it holds a read-only path, so bind it read-only", src))
		}
	}
	return nil
}
