package wall

import (
	"archive/tar"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestTheLineForTheWallsUser pins the lines added to an /etc/passwd or /etc/group: one
// for an id no line has, none for an id a line has in any spelling, the name qory-<id>
// when a line has the name qory, and a line break before it when the file lacks a last
// one. Every line of the file stays.
func TestTheLineForTheWallsUser(t *testing.T) {
	const line = "qory:x:1002:1002::/home/agent:/bin/sh"
	for name, c := range map[string]struct {
		file string
		id   int
		want string
	}{
		"no file":             {"", 1002, "qory\n"},
		"no line for the id":  {"root:x:0:0:root:/root:/bin/sh\n", 1002, "root:x:0:0:root:/root:/bin/sh\nqory\n"},
		"no last line break":  {"root:x:0:0:root:/root:/bin/sh", 1002, "root:x:0:0:root:/root:/bin/sh\nqory\n"},
		"a line for the id":   {"root:x:0:0:root:/root:/bin/sh\ndev:x:1002:1002::/home/dev:/bin/bash\n", 1002, ""},
		"the id with zeros":   {"dev:x:01002:1002::/home/dev:/bin/bash\n", 1002, ""},
		"the name qory taken": {"qory:x:1000:1000::/home/qory:/bin/sh\n", 1002, "qory:x:1000:1000::/home/qory:/bin/sh\nqory-1002\n"},
		"a short line":        {"broken\n", 1002, "broken\nqory\n"},
	} {
		t.Run(name, func(t *testing.T) {
			file := []byte(c.file)
			got := ""
			if !hasID(file, c.id) {
				got = string(withLine(file, freeName(file, c.id)))
			}
			if got != c.want {
				t.Errorf("got %q; want %q", got, c.want)
			}
			if c.file != "" && got != "" && !strings.HasPrefix(got, strings.TrimSuffix(c.file, "\n")) {
				t.Errorf("got %q; want the file's lines kept", got)
			}
		})
	}
	if got := string(withLine([]byte("root:x:0:0:root:/root:/bin/sh\n"), line)); got != "root:x:0:0:root:/root:/bin/sh\n"+line+"\n" {
		t.Errorf("withLine: %q", got)
	}
}

// etcRecorder is a recorder of an image with passwd and group as its /etc/passwd and
// /etc/group, regular files; an empty one is a file the image does not have.
func etcRecorder(t *testing.T, passwd, group string) *recorder {
	heads, files := map[string]tar.Header{}, map[string]string{}
	for p, content := range map[string]string{passwdFile: passwd, groupFile: group} {
		if content != "" {
			heads[p], files[p] = tar.Header{Typeflag: tar.TypeReg, Mode: 0o644}, content
		}
	}
	return &recorder{t: t, gateway: "172.30.0.1", uid: 1000, user: `"1000"`, heads: heads, files: files}
}

// boundFiles are the files of the adapter's private directories that the docker command
// args bind read-only over /etc/passwd and /etc/group, by the path inside, with their
// content.
func boundFiles(t *testing.T, args []string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for i, a := range args {
		if a != "--mount" || i+1 == len(args) {
			continue
		}
		m := args[i+1]
		for _, p := range []string{passwdFile, groupFile} {
			if !strings.HasSuffix(m, ",dst="+p+",readonly") {
				continue
			}
			src := strings.TrimSuffix(strings.TrimPrefix(m, "type=bind,src="), ",dst="+p+",readonly")
			if !strings.HasPrefix(src, filepath.Join(os.TempDir(), tempPrefix)) {
				continue
			}
			b, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			out[p] = string(b)
		}
	}
	return out
}

// TestTheWallsUserGetsALine pins the binds over /etc/passwd and /etc/group of the
// agent's container: a copy of the image's file with a line for the wall's uid or gid
// when no line has it, the launch's HOME, else the image's, else / as the home, and no
// bind for a file that has the line, is a symbolic link or lies in an /etc that is one,
// is too large to copy whole, or that a mount of the launch shows something at, nor for
// a wall's user given by name. With nested Docker the home is root's in the image, since
// the agent keeps root's HOME. For an image by reference the files are read out of the
// container of the run's image that is never started.
func TestTheWallsUserGetsALine(t *testing.T) {
	const passwd = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/bin/false\n"
	const group = "root:x:0:\nnobody:x:65534:\n"
	link := tar.Header{Typeflag: tar.TypeSymlink, Linkname: "/run/passwd"}
	for name, c := range map[string]struct {
		rec  func(t *testing.T) *recorder
		user string
		req  Request
		edit func(l *Launch)
		want map[string]string
	}{
		"nested Docker": {
			rec:  func(t *testing.T) *recorder { return etcRecorder(t, passwd, group) },
			req:  Request{Runtime: "sysbox-runc", Docker: true},
			edit: func(l *Launch) { l.Nest = true },
			want: map[string]string{passwdFile: passwd + "qory:x:1000:1000::/root:/bin/sh\n", groupFile: group + "qory:x:1000:\n"},
		},
		"an image with Docker, no Nest": {
			rec:  func(t *testing.T) *recorder { return etcRecorder(t, passwd, group) },
			req:  Request{Runtime: "sysbox-runc", Docker: true},
			want: map[string]string{passwdFile: passwd + "qory:x:1000:1000::/:/bin/sh\n", groupFile: group + "qory:x:1000:\n"},
		},
		"an image by reference": {
			rec: func(t *testing.T) *recorder {
				r := etcRecorder(t, passwd, group)
				r.held = []string{byReference}
				return r
			},
			req:  Request{Image: byReference, RelayImage: "example.com/agent:1", Pull: true},
			want: map[string]string{passwdFile: passwd + "qory:x:1000:1000::/:/bin/sh\n", groupFile: group + "qory:x:1000:\n"},
		},
		"neither has a line": {
			rec:  func(t *testing.T) *recorder { return etcRecorder(t, passwd, group) },
			want: map[string]string{passwdFile: passwd + "qory:x:1000:1000::/:/bin/sh\n", groupFile: group + "qory:x:1000:\n"},
		},
		"the launch's HOME": {
			rec:  func(t *testing.T) *recorder { return etcRecorder(t, passwd, group) },
			edit: func(l *Launch) { l.Env = append(l.Env, "HOME=/home/agent") },
			want: map[string]string{passwdFile: passwd + "qory:x:1000:1000::/home/agent:/bin/sh\n", groupFile: group + "qory:x:1000:\n"},
		},
		"the image's HOME": {
			rec: func(t *testing.T) *recorder {
				r := etcRecorder(t, passwd, group)
				r.imageHome = "/srv/agent"
				return r
			},
			want: map[string]string{passwdFile: passwd + "qory:x:1000:1000::/srv/agent:/bin/sh\n", groupFile: group + "qory:x:1000:\n"},
		},
		"no files": {
			rec:  func(t *testing.T) *recorder { return etcRecorder(t, "", "") },
			want: map[string]string{passwdFile: "qory:x:1000:1000::/:/bin/sh\n", groupFile: "qory:x:1000:\n"},
		},
		"the uid has a line": {
			rec: func(t *testing.T) *recorder {
				return etcRecorder(t, passwd+"dev:x:1000:1000::/home/dev:/bin/bash\n", group)
			},
			want: map[string]string{groupFile: group + "qory:x:1000:\n"},
		},
		"both have a line": {
			rec: func(t *testing.T) *recorder {
				return etcRecorder(t, "dev:x:1000:1000::/home/dev:/bin/bash\n", "dev:x:1000:\n")
			},
			want: map[string]string{},
		},
		"the name qory is taken": {
			rec:  func(t *testing.T) *recorder { return etcRecorder(t, "qory:x:999:999::/:/bin/sh\n", "qory:x:999:\n") },
			want: map[string]string{passwdFile: "qory:x:999:999::/:/bin/sh\nqory-1000:x:1000:1000::/:/bin/sh\n", groupFile: "qory:x:999:\nqory-1000:x:1000:\n"},
		},
		"/etc/passwd is a link": {
			rec: func(t *testing.T) *recorder {
				r := etcRecorder(t, passwd, group)
				r.heads[passwdFile] = link
				return r
			},
			want: map[string]string{groupFile: group + "qory:x:1000:\n"},
		},
		"/etc is a link": {
			rec: func(t *testing.T) *recorder {
				r := etcRecorder(t, passwd, group)
				r.heads["/etc"] = tar.Header{Typeflag: tar.TypeSymlink, Linkname: "/usr/etc"}
				return r
			},
			want: map[string]string{},
		},
		"/etc/passwd is too large": {
			rec: func(t *testing.T) *recorder {
				r := etcRecorder(t, passwd, group)
				r.endless = passwdFile
				return r
			},
			want: map[string]string{groupFile: group + "qory:x:1000:\n"},
		},
		"a mount shows /etc": {
			rec:  func(t *testing.T) *recorder { return etcRecorder(t, passwd, group) },
			edit: func(l *Launch) { l.Mounts = append(l.Mounts, Mount{Path: "/srv/etc", ReadOnly: true, Target: "/etc"}) },
			want: map[string]string{},
		},
		"a mount shows /etc/group": {
			rec: func(t *testing.T) *recorder { return etcRecorder(t, passwd, group) },
			edit: func(l *Launch) {
				l.Mounts = append(l.Mounts, Mount{Path: "/srv/group", ReadOnly: true, Target: groupFile})
			},
			want: map[string]string{passwdFile: passwd + "qory:x:1000:1000::/:/bin/sh\n"},
		},
		"a user by name": {
			rec:  func(t *testing.T) *recorder { return etcRecorder(t, passwd, group) },
			user: "dev",
			want: map[string]string{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			rec := c.rec(t)
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, NestArgs: []string{"nest"}, User: c.user, sys: rec}
			req := c.req
			req.RunID = runID
			if req.Image == "" {
				req.Image = "example.com/agent:1"
			}
			e, err := d.Prepare(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close(context.Background())
			l := launch()
			if c.edit != nil {
				c.edit(&l)
			}
			wrapped, err := e.Wrap(context.Background(), l)
			if err != nil {
				t.Fatal(err)
			}
			got := boundFiles(t, wrapped.Args)
			if len(got) != len(c.want) {
				t.Errorf("bound %q; want %q", got, c.want)
			}
			if c.req.Pull && slices.ContainsFunc(rec.lines, func(l string) bool { return strings.Contains(l, "-relay:/etc") }) {
				t.Errorf("commands %q; want the image's files read out of the container of the run's image alone", rec.lines)
			}
			for p, want := range c.want {
				if got[p] != want {
					t.Errorf("%s bound as %q; want %q", p, got[p], want)
				}
			}
		})
	}
}

// TestAnUnreadableUserFileFailsTheWrap pins an /etc/passwd the image has that cannot be
// read: the wrap fails, and no copy of part of it hides the image's other users.
func TestAnUnreadableUserFileFailsTheWrap(t *testing.T) {
	rec := etcRecorder(t, "root:x:0:0:root:/root:/bin/sh\n", "root:x:0:\n")
	delete(rec.files, passwdFile)
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	if _, err := e.Wrap(context.Background(), launch()); err == nil || !strings.Contains(err.Error(), "reading /etc/passwd of the image") {
		t.Errorf("the wrap: %v; want the failed read of /etc/passwd", err)
	}
}

// TestEachContainerGetsTheLineWithItsHome pins the binds of the setup, step and After
// containers: each gets a copy with the home of its launch, and the image's files are
// read once for the run.
func TestEachContainerGetsTheLineWithItsHome(t *testing.T) {
	rec := etcRecorder(t, "root:x:0:0:root:/root:/bin/sh\n", "root:x:0:\n")
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, HoldArgs: []string{"hold"}, sys: rec}
	e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close(context.Background())
	de := e.(*dockerEnclosure)
	at := func(home string) Launch {
		return Launch{Command: "/bin/sh", Dir: "/work", Mounts: []Mount{{Path: "/work"}}, Env: []string{"HOME=" + home}, Proxy: "127.0.0.1:50123"}
	}
	if err := de.StartSetup(context.Background(), at("/home/setup")); err != nil {
		t.Fatal(err)
	}
	if _, err := de.WrapStep(context.Background(), at("/home/step")); err != nil {
		t.Fatal(err)
	}
	after, err := de.WrapAfter(context.Background(), at("/home/after"))
	if err != nil {
		t.Fatal(err)
	}
	var setupRun, stepCreate []string
	for _, line := range rec.lines {
		f := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, "docker run --detach --name qory-"+runID+"-setup "):
			setupRun = f
		case strings.HasPrefix(line, "docker create --name qory-"+runID+"-step "):
			stepCreate = f
		}
	}
	for who, c := range map[string]struct {
		args []string
		home string
	}{
		"setup": {setupRun, "/home/setup"},
		"step":  {stepCreate, "/home/step"},
		"after": {after.Args, "/home/after"},
	} {
		got := boundFiles(t, c.args)
		if want := "root:x:0:0:root:/root:/bin/sh\nqory:x:1000:1000::" + c.home + ":/bin/sh\n"; got[passwdFile] != want {
			t.Errorf("the %s container's /etc/passwd %q; want %q", who, got[passwdFile], want)
		}
		if want := "root:x:0:\nqory:x:1000:\n"; got[groupFile] != want {
			t.Errorf("the %s container's /etc/group %q; want %q", who, got[groupFile], want)
		}
	}
	reads := 0
	for _, line := range rec.lines {
		if strings.Contains(line, " cp --follow-link ") && strings.HasSuffix(line, ":"+passwdFile+" -") {
			reads++
		}
	}
	if reads != 1 {
		t.Errorf("the image's /etc/passwd was read %d times; want once", reads)
	}
}

// TestAContainerThroughNestGetsTheWallsUsersHome pins HOME of a container that starts
// as the enclosure's root through Nest with --no-daemon, the agent's without Nest and
// After's in a run whose image has Docker: the HOME the wall's user gets, set with
// --env when the launch sets none, since the engine would set root's. A launch with
// Nest keeps root's HOME.
func TestAContainerThroughNestGetsTheWallsUsersHome(t *testing.T) {
	const passwd = "root:x:0:0:root:/root:/bin/sh\ndev:x:1000:1000::/home/dev:/bin/bash\n"
	for name, c := range map[string]struct {
		imageHome string
		edit      func(l *Launch)
		after     bool
		want      string
	}{
		"the user's line":     {want: "--env HOME=/home/dev"},
		"the image's HOME":    {imageHome: "/srv/agent", want: "--env HOME=/srv/agent"},
		"the launch's HOME":   {edit: func(l *Launch) { l.Env = append(l.Env, "HOME=/home/agent") }},
		"a launch with Nest":  {edit: func(l *Launch) { l.Nest = true }},
		"After":               {after: true, want: "--env HOME=/home/dev"},
		"After's launch HOME": {after: true, edit: func(l *Launch) { l.Env = append(l.Env, "HOME=/home/after") }},
	} {
		t.Run(name, func(t *testing.T) {
			rec := etcRecorder(t, passwd, "root:x:0:\ndev:x:1000:\n")
			rec.imageHome = c.imageHome
			d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"relay"}, NestArgs: []string{"nest"}, sys: rec}
			e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1", Runtime: "sysbox-runc", Docker: true})
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close(context.Background())
			l := launch()
			if c.edit != nil {
				c.edit(&l)
			}
			wrap := e.Wrap
			if c.after {
				wrap = e.(*dockerEnclosure).WrapAfter
			}
			wrapped, err := wrap(context.Background(), l)
			if err != nil {
				t.Fatal(err)
			}
			run := words(wrapped.Args)
			if c.want != "" && !strings.Contains(run, c.want+" ") {
				t.Errorf("the docker run has no %q:\n%s", c.want, run)
			}
			if n := strings.Count(run, "--env HOME="); (c.want == "" && n != 0) || (c.want != "" && n != 1) {
				t.Errorf("the docker run sets HOME %d times:\n%s", n, run)
			}
		})
	}
}
