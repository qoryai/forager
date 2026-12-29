package wall

import (
	"archive/tar"
	"context"
	"slices"
	"strings"
	"testing"
)

// homeFilePath is the home file of homeLaunch on this machine.
const homeFilePath = "/home/dev/.qory/runs/" + runID + "/sessions/1/home-hooks.json"

// homeLaunch is launch with a home file at .agent/hooks.json below the home inside,
// and env added.
func homeLaunch(env ...string) Launch {
	l := launch()
	l.Env = append(l.Env, env...)
	l.HomeFiles = []HomeFile{{Path: homeFilePath, Under: ".agent/hooks.json"}}
	return l
}

// homeEnclosure is a prepared enclosure of rec.
func homeEnclosure(t *testing.T, rec *recorder) Enclosure {
	t.Helper()
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close(context.Background()) })
	return e
}

// TestAHomeFileIsReadFromTheImageAndBoundReadOnly pins a launch's home file: the
// enclosure reads the image's file at its place below the home, and binds the file
// read-only there, with no directory made when the image has every one.
func TestAHomeFileIsReadFromTheImageAndBoundReadOnly(t *testing.T) {
	place := "/home/agent/.agent/hooks.json"
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000"`,
		files: map[string]string{place: `{"hooks": {}}`},
		dirs:  map[string]bool{"/home": true, "/home/agent": true, "/home/agent/.agent": true},
		heads: map[string]tar.Header{place: {Name: "hooks.json", Typeflag: tar.TypeReg, Mode: 0o644}}}
	e := homeEnclosure(t, rec)
	l := homeLaunch("HOME=/home/agent")
	b, err := e.(HomeFileReader).ReadHomeFile(context.Background(), l.Env, l.HomeFiles[0])
	if err != nil || string(b) != `{"hooks": {}}` {
		t.Fatalf("the image's file is %q, %v; want its content", b, err)
	}
	wrapped, err := e.Wrap(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	want := "--mount type=bind,src=" + homeFilePath + ",dst=" + place + ",readonly "
	if run := words(wrapped.Args); !strings.HasPrefix(run, "run --rm --interactive ") || !strings.Contains(run, want) {
		t.Errorf("the launch is %q; want the agent's docker run with %s", run, want)
	}
	if slices.Contains(rec.lines, "docker cp - qory-"+runID+"-agent:/") {
		t.Error("a docker cp into the agent's container; want none when the image has every directory")
	}
}

// TestAHomeFileTheImageLacksIsBoundWithItsFolderMade pins a home file the image does
// not have: none is read, and the folder between the home and it is made in the agent's
// container, owned by the agent's user, before it starts.
func TestAHomeFileTheImageLacksIsBoundWithItsFolderMade(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000"`,
		files: map[string]string{}, dirs: map[string]bool{"/home": true, "/home/agent": true}}
	e := homeEnclosure(t, rec)
	l := homeLaunch("HOME=/home/agent")
	if b, err := e.(HomeFileReader).ReadHomeFile(context.Background(), l.Env, l.HomeFiles[0]); err != nil || b != nil {
		t.Fatalf("the image's file is %q, %v; want none", b, err)
	}
	if _, err := e.Wrap(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(agentCreate(rec), "--mount type=bind,src="+homeFilePath+",dst=/home/agent/.agent/hooks.json,readonly ") {
		t.Errorf("the agent's docker create %q; want the home file bound read-only", agentCreate(rec))
	}
	want := []tar.Header{{Name: "home/agent/.agent/", Typeflag: tar.TypeDir, Mode: 0o700, Uid: 1000, Gid: 1000}}
	if got := copiedDirs(t, rec); !slices.EqualFunc(got, want, func(a, b tar.Header) bool {
		return a.Name == b.Name && a.Typeflag == b.Typeflag && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid
	}) {
		t.Errorf("the tar has %+v; want %+v", got, want)
	}
}

// TestAHomeFilePlaceTheWallCannotBindIsRefused pins the places the enclosure does not
// bind a home file at: one reached through a symbolic link, one below a file, one that
// is no regular file, one inside /qory, and one that overlaps a mount.
func TestAHomeFilePlaceTheWallCannotBindIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		home  string
		heads map[string]tar.Header
		want  string
	}{
		"a link on the way": {"/home/agent", map[string]tar.Header{"/home/agent/.agent": {Name: ".agent", Typeflag: tar.TypeSymlink, Linkname: "/qory"}},
			`make "/home/agent/.agent" no symbolic link in the image`},
		"a file on the way": {"/home/agent", map[string]tar.Header{"/home/agent/.agent": {Name: ".agent", Typeflag: tar.TypeReg}},
			`make "/home/agent/.agent" a directory in the image`},
		"a folder at the place": {"/home/agent", map[string]tar.Header{"/home/agent/.agent/hooks.json": {Name: "hooks.json", Typeflag: tar.TypeDir}},
			`make "/home/agent/.agent/hooks.json" a regular file in the image`},
		"inside /qory":   {"/qory/home", nil, "set the runtime's home to a directory outside /qory"},
		"inside a mount": {"/work", nil, `remove the mount at, around or inside "/work/.agent/hooks.json"`},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000"`, files: map[string]string{},
				dirs: map[string]bool{"/home": true, "/home/agent": true, "/home/agent/.agent": true}, heads: c.heads}
			e := homeEnclosure(t, rec)
			l := homeLaunch("HOME=" + c.home)
			if _, err := e.Wrap(context.Background(), l); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("Wrap: %v; want %s", err, c.want)
			}
			if agentCreate(rec) != "" {
				t.Errorf("commands %q; want no agent's container", rec.lines)
			}
		})
	}
}

// TestAHomeFileAtAnAbsolutePlaceIsBoundThere pins a home file below the value of a home
// variable, which the session makes absolute: it is bound read-only at that place, and
// one whose place lies inside a mount, such as a home the caller binds writable, is
// refused, since the bind would make its mount point in the caller's folder.
func TestAHomeFileAtAnAbsolutePlaceIsBoundThere(t *testing.T) {
	rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000"`, files: map[string]string{},
		dirs: map[string]bool{"/srv": true, "/srv/agent": true}}
	e := homeEnclosure(t, rec)
	l := homeLaunch()
	l.HomeFiles[0].Under = "/srv/agent/hooks.json"
	wrapped, err := e.Wrap(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	if want := "--mount type=bind,src=" + homeFilePath + ",dst=/srv/agent/hooks.json,readonly "; !strings.Contains(words(wrapped.Args), want) {
		t.Errorf("the launch is %q; want %s", words(wrapped.Args), want)
	}

	rec = &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000"`, files: map[string]string{}}
	e = homeEnclosure(t, rec)
	l = homeLaunch()
	l.HomeFiles[0].Under = "/srv/agent/hooks.json"
	l.Mounts = append(l.Mounts, Mount{Path: "/home/dev/agent-home", Target: "/srv/agent"})
	if _, err := e.Wrap(context.Background(), l); err == nil || !strings.Contains(err.Error(), `remove the mount at, around or inside "/srv/agent/hooks.json"`) {
		t.Errorf("a home file inside a mount: %v", err)
	}
}

// TestAHomeFileInAReadOnlyMountIsBoundOverTheMountsFile pins a home file with In: it is
// bound read-only over the file of the read-only mount with that Target, with nothing
// read out of the image there. Every other overlap is refused as without In: a writable
// mount, another mount around, at or below the place, a mount with no Target, an In that
// is no mount's, and a place outside In.
func TestAHomeFileInAReadOnlyMountIsBoundOverTheMountsFile(t *testing.T) {
	const place = "/etc/agent/hooks.json"
	folder := Mount{Path: "/home/dev/run/etc-agent", Target: "/etc/agent", ReadOnly: true}
	overlap := `remove the mount at, around or inside "/etc/agent/hooks.json"`
	for name, c := range map[string]struct {
		in, under string
		mounts    []Mount
		want      string
	}{
		"the read-only mount":     {"/etc/agent", place, []Mount{folder}, ""},
		"a writable mount":        {"/etc/agent", place, []Mount{{Path: folder.Path, Target: folder.Target}}, overlap},
		"another mount around it": {"/etc/agent", place, []Mount{folder, {Path: "/home/dev/run/etc", Target: "/etc", ReadOnly: true}}, overlap},
		"another mount at it":     {"/etc/agent", place, []Mount{folder, {Path: "/home/dev/run/other.json", Target: place, ReadOnly: true}}, overlap},
		"a mount with no target":  {"/etc/agent", place, []Mount{{Path: "/etc/agent", ReadOnly: true}}, overlap},
		"no in":                   {"", place, []Mount{folder}, overlap},
		"a place outside in":      {"/etc/agent", "/etc/other/hooks.json", []Mount{folder}, `in the mount at "/etc/agent"`},
		"a place below the home":  {"/etc/agent", ".agent/hooks.json", []Mount{folder}, `in the mount at "/etc/agent"`},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000"`, files: map[string]string{}, dirs: map[string]bool{"/etc": true}}
			e := homeEnclosure(t, rec)
			l := homeLaunch("HOME=/home/agent")
			l.HomeFiles[0].Under, l.HomeFiles[0].In = c.under, c.in
			l.Mounts = append(l.Mounts, c.mounts...)
			wrapped, err := e.Wrap(context.Background(), l)
			if c.want != "" {
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("Wrap: %v; want %s", err, c.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			run := words(wrapped.Args)
			for _, want := range []string{"type=bind,src=" + folder.Path + ",dst=/etc/agent,readonly ", "type=bind,src=" + homeFilePath + ",dst=" + place + ",readonly "} {
				if !strings.Contains(run, want) {
					t.Errorf("the launch is %q; want %s", run, want)
				}
			}
			if slices.ContainsFunc(rec.lines, func(l string) bool { return strings.Contains(l, ":"+place) }) {
				t.Errorf("commands %q; want no read of the image's file", rec.lines)
			}
		})
	}
}
