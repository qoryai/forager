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

// TestShippedTrustStores pins the entries of trust-stores.json to the lists the wall
// had before they were data: BundleFiles in their order, and DefaultCAEnv.
func TestShippedTrustStores(t *testing.T) {
	if want := []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"}; !slices.Equal(BundleFiles(), want) {
		t.Errorf("BundleFiles() = %q, want %q", BundleFiles(), want)
	}
	if want := []string{"SSL_CERT_FILE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "AWS_CA_BUNDLE"}; !slices.Equal(DefaultCAEnv, want) {
		t.Errorf("DefaultCAEnv = %q, want %q", DefaultCAEnv, want)
	}
}

// TestCATrustChecked requires that Prepare refuses an entry of CATrust the wall cannot
// use, before any command runs, and passes a path and a variable.
func TestCATrustChecked(t *testing.T) {
	for _, c := range []struct {
		store TrustStore
		want  string
	}{
		{TrustStore{Encoding: "pkcs12", Path: "/etc/java/cacerts"}, "set the encoding of trust store 1 of CATrust to one the wall writes, pem: "},
		{TrustStore{Encoding: "pem"}, "a path or a variable, not both"},
		{TrustStore{Encoding: "pem", Path: "/etc/a.pem", Variable: "A"}, "a path or a variable, not both"},
		{TrustStore{Encoding: "pem", Path: "etc/a.pem"}, "an absolute, clean path outside /qory"},
		{TrustStore{Encoding: "pem", Path: "/etc/../a.pem"}, "an absolute, clean path outside /qory"},
		{TrustStore{Encoding: "pem", Path: "/qory/ca.pem"}, "an absolute, clean path outside /qory"},
		{TrustStore{Encoding: "pem", Path: "/etc/a,b.pem"}, "with no comma"},
		{TrustStore{Encoding: "pem", Variable: "A-B"}, "a variable's name"},
		{TrustStore{Encoding: "pem", Path: "/etc/a.pem"}, ""},
		{TrustStore{Encoding: "pem", Variable: "JAVA_CA"}, ""},
	} {
		rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
		d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, CATrust: []TrustStore{c.store}, sys: rec}
		e, err := d.Prepare(context.Background(), Request{RunID: runID, Image: "example.com/agent:1"})
		if e != nil {
			e.Close(context.Background())
		}
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%+v: %v", c.store, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%+v: %v, want an error with %q", c.store, err, c.want)
		case c.want != "" && len(rec.lines) > 0:
			t.Errorf("%+v: commands ran before the refusal: %q", c.store, rec.lines)
		}
	}
}

// TestOnlyPemListed requires that BundleFiles, DefaultCAEnv and the variables set to
// the bundle come from pem entries alone, and that the pem encoder writes the image's
// file, a line break when it ends without one, and the run's certificate.
func TestOnlyPemListed(t *testing.T) {
	list := []TrustStore{{Encoding: "pkcs12", Path: "/etc/java/cacerts"}, {Encoding: "pkcs12", Variable: "JAVA_CA"}, {Encoding: "pem", Path: "/a.pem"}, {Encoding: "pem", Variable: "A"}}
	if got := storePaths(list); !slices.Equal(got, []string{"/a.pem"}) {
		t.Errorf("storePaths = %q", got)
	}
	if got := storeVariables(list); !slices.Equal(got, []string{"A"}) {
		t.Errorf("storeVariables = %q", got)
	}
	for in, want := range map[string]string{"": "CA\n", "A": "A\nCA\n", "A\n": "A\nCA\n"} {
		if got := string(encoders["pem"]([]byte(in), []byte("CA\n"))); got != want {
			t.Errorf("pem of %q = %q, want %q", in, got, want)
		}
	}
}

// TestCATrustVariables requires that the variables of CATrust follow CAEnv, or
// DefaultCAEnv when it is nil, each once.
func TestCATrustVariables(t *testing.T) {
	extra := []TrustStore{{Encoding: "pem", Variable: "JAVA_CA"}, {Encoding: "pem", Variable: "SSL_CERT_FILE"}, {Encoding: "pem", Path: "/etc/a.pem"}}
	d := &Docker{CATrust: extra}
	if got, want := d.SetsWithAuthority(), append(slices.Clone(DefaultCAEnv), "JAVA_CA"); !slices.Equal(got, want) {
		t.Errorf("with DefaultCAEnv: %q, want %q", got, want)
	}
	d.CAEnv = []string{"ONLY"}
	if got, want := d.SetsWithAuthority(), []string{"ONLY", "JAVA_CA", "SSL_CERT_FILE"}; !slices.Equal(got, want) {
		t.Errorf("with CAEnv: %q, want %q", got, want)
	}
}

// tarFile, tarDir and tarLink are tar headers of the image, as docker cp writes them.
func tarFile(uid, gid int, mode int64) *tar.Header {
	return &tar.Header{Typeflag: tar.TypeReg, Uid: uid, Gid: gid, Mode: mode}
}

func tarDir(uid int, mode int64) *tar.Header {
	return &tar.Header{Typeflag: tar.TypeDir, Uid: uid, Mode: mode}
}

func tarLink(to string) *tar.Header { return &tar.Header{Typeflag: tar.TypeSymlink, Linkname: to} }

// TestStoreFile pins each rule of storeFile: where a store's path leads in the image,
// and when the wall leaves the store as the image has it.
func TestStoreFile(t *testing.T) {
	base := func() map[string]*tar.Header {
		return map[string]*tar.Header{
			"/etc": tarDir(0, 0o755), "/etc/ssl": tarDir(0, 0o755), "/etc/ssl/certs": tarDir(0, 0o755),
			"/etc/ssl/certs/ca-certificates.crt": tarFile(0, 0, 0o644),
		}
	}
	known := &renamer{uid: 1000, gid: 1000}
	for _, c := range []struct {
		name  string
		p     string
		edit  func(map[string]*tar.Header)
		ids   *renamer
		place string
	}{
		{"a regular file root writes alone", "/etc/ssl/certs/ca-certificates.crt", nil, known, "/etc/ssl/certs/ca-certificates.crt"},
		{"a relative link to it, as Alpine has", "/etc/ssl/cert.pem", func(m map[string]*tar.Header) { m["/etc/ssl/cert.pem"] = tarLink("certs/ca-certificates.crt") }, known, "/etc/ssl/certs/ca-certificates.crt"},
		{"an absolute link to it", "/etc/ssl/cert.pem", func(m map[string]*tar.Header) { m["/etc/ssl/cert.pem"] = tarLink("/etc/ssl/certs/ca-certificates.crt") }, known, "/etc/ssl/certs/ca-certificates.crt"},
		{"a link to a folder on the way", "/etc/pki/tls/certs/ca-certificates.crt", func(m map[string]*tar.Header) {
			m["/etc/pki"], m["/etc/pki/tls"], m["/etc/pki/tls/certs"] = tarDir(0, 0o755), tarDir(0, 0o755), tarLink("../../ssl/certs")
		}, known, "/etc/ssl/certs/ca-certificates.crt"},
		{"a .. after a link is taken from the link's end", "/etc/l/../certs/ca-certificates.crt", func(m map[string]*tar.Header) {
			m["/etc/l"], m["/etc/x"], m["/etc/x/y"], m["/etc/x/certs"] = tarLink("x/y"), tarDir(0, 0o755), tarDir(0, 0o755), tarDir(0, 0o755)
			m["/etc/x/certs/ca-certificates.crt"] = tarFile(0, 0, 0o644)
		}, known, "/etc/x/certs/ca-certificates.crt"},
		{"a missing file", "/etc/pki/tls/certs/ca-bundle.crt", nil, known, ""},
		{"a dangling link", "/etc/ssl/cert.pem", func(m map[string]*tar.Header) { m["/etc/ssl/cert.pem"] = tarLink("missing.pem") }, known, ""},
		{"a loop of links", "/etc/ssl/a", func(m map[string]*tar.Header) { m["/etc/ssl/a"], m["/etc/ssl/b"] = tarLink("b"), tarLink("a") }, known, ""},
		{"a folder", "/etc/ssl/certs", nil, known, ""},
		{"a file under a file", "/etc/ssl/certs/ca-certificates.crt/x", nil, known, ""},
		{"a link to /etc/hosts, which the engine binds", "/etc/ssl/cert.pem", func(m map[string]*tar.Header) {
			m["/etc/ssl/cert.pem"], m["/etc/hosts"] = tarLink("/etc/hosts"), tarFile(0, 0, 0o644)
		}, known, ""},
		{"a file in /run/qory", "/run/qory/app/start", func(m map[string]*tar.Header) {
			m["/run"], m["/run/qory"], m["/run/qory/app"], m["/run/qory/app/start"] = tarDir(0, 0o755), tarDir(0, 0o755), tarDir(0, 0o755), tarFile(0, 0, 0o644)
		}, known, ""},
		{"a link to a place with a comma", "/etc/ssl/cert.pem", func(m map[string]*tar.Header) {
			m["/etc/ssl/cert.pem"], m["/etc/ssl/a,b.pem"] = tarLink("a,b.pem"), tarFile(0, 0, 0o644)
		}, known, ""},
		{"a file the agent cannot read", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(0, 0, 0o600) }, known, ""},
		{"a file the agent's group reads", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(0, 1000, 0o640) }, known, "/etc/ssl/certs/ca-certificates.crt"},
		{"a file the others read and the agent's group does not", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(0, 1000, 0o604) }, known, ""},
		{"a file the others read, the agent's groups unknown", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(0, 50, 0o604) }, &renamer{uid: 1000, gid: 1000, anyGroup: true}, ""},
		{"ids not known, a file the others read", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(0, 0, 0o604) }, &renamer{uid: -1, gid: -1}, ""},
		{"a file another group reads", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(0, 50, 0o640) }, known, ""},
		{"ids not known, a file the group reads", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(0, 1000, 0o640) }, &renamer{uid: -1, gid: -1}, ""},
		{"a file over the limit", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) {
			m["/etc/ssl/certs/ca-certificates.crt"] = &tar.Header{Typeflag: tar.TypeReg, Mode: 0o644, Size: fileLimit + 1}
		}, known, ""},
		{"a link into /qory", "/etc/ssl/cert.pem", func(m map[string]*tar.Header) {
			m["/etc/ssl/cert.pem"], m["/qory"], m["/qory/ca-bundle.pem"] = tarLink("/qory/ca-bundle.pem"), tarDir(0, 0o755), tarFile(0, 0, 0o644)
		}, known, ""},
		{"a link to /etc/passwd", "/etc/ssl/cert.pem", func(m map[string]*tar.Header) {
			m["/etc/ssl/cert.pem"], m["/etc/passwd"] = tarLink("../passwd"), tarFile(0, 0, 0o644)
		}, known, ""},
		{"a file in /proc", "/proc/certs.pem", func(m map[string]*tar.Header) {
			m["/proc"], m["/proc/certs.pem"] = tarDir(0, 0o555), tarFile(0, 0, 0o644)
		}, known, ""},
		{"a file the agent owns", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(1000, 0, 0o444) }, known, ""},
		{"a file the others write", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(0, 0, 0o646) }, known, ""},
		{"a file the agent's group writes", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(0, 1000, 0o664) }, known, ""},
		{"a file another group writes", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(0, 50, 0o664) }, known, "/etc/ssl/certs/ca-certificates.crt"},
		{"a file any group writes, the agent's groups unknown", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(0, 50, 0o664) }, &renamer{uid: 1000, gid: 1000, anyGroup: true}, ""},
		{"ids not known, a file of another user", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs/ca-certificates.crt"] = tarFile(5, 0, 0o644) }, &renamer{uid: -1, gid: -1}, ""},
		{"ids not known, root's file", "/etc/ssl/certs/ca-certificates.crt", nil, &renamer{uid: -1, gid: -1}, "/etc/ssl/certs/ca-certificates.crt"},
		{"a folder on the way the agent can rename", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl"] = tarDir(1000, 0o755) }, known, ""},
		{"a folder above the agent can write", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc"] = tarDir(0, 0o777) }, known, ""},
		{"a sticky folder above, its entry root's", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc"] = tarDir(0, 0o1777) }, known, "/etc/ssl/certs/ca-certificates.crt"},
		{"the file's folder the agent writes", "/etc/ssl/certs/ca-certificates.crt", func(m map[string]*tar.Header) { m["/etc/ssl/certs"] = tarDir(1000, 0o755) }, known, "/etc/ssl/certs/ca-certificates.crt"},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := base()
			if c.edit != nil {
				c.edit(m)
			}
			head := func(q string) (*tar.Header, error) {
				if strings.HasPrefix(q, "/etc/ssl/certs/ca-certificates.crt/") {
					t.Errorf("read %s, below a file", q)
				}
				return m[q], nil
			}
			place, err := storeFile(c.p, c.ids, head)
			if err != nil || place != c.place {
				t.Errorf("storeFile(%s) = %q, %v; want %q", c.p, place, err, c.place)
			}
		})
	}
}

// TestTrustMounts requires that a container gets each store bind but one whose place
// another mount of it is at, above or below.
func TestTrustMounts(t *testing.T) {
	e := &dockerEnclosure{stores: []storeBind{
		{"/etc/ssl/certs/ca-certificates.crt", "type=bind,src=/p/trust-store-1.pem,dst=/etc/ssl/certs/ca-certificates.crt,readonly"},
		{"/etc/pki/tls/certs/ca-bundle.crt", "type=bind,src=/p/trust-store-2.pem,dst=/etc/pki/tls/certs/ca-bundle.crt,readonly"},
		{"/opt/certs/ca.pem", "type=bind,src=/p/trust-store-5.pem,dst=/opt/certs/ca.pem,readonly"},
	}}
	args := []string{"run", "--mount", "type=bind,src=/x,dst=/etc/ssl", "--workdir", "/etc/pki", "--mount", "type=volume,dst=/opt/certs/ca.pem/"}
	got := e.trustMounts(args)
	if want := []string{"--mount", "type=bind,src=/p/trust-store-2.pem,dst=/etc/pki/tls/certs/ca-bundle.crt,readonly"}; !slices.Equal(got, want) {
		t.Errorf("trustMounts = %q, want %q", got, want)
	}
	if got := (&dockerEnclosure{}).trustMounts(args); got != nil {
		t.Errorf("a run without an authority: %q", got)
	}
}

// storeImage has the recorder's image keep a Debian store, with an Alpine link to it,
// and a store the agent can write at /etc/ssl/ca-bundle.pem.
func storeImage(rec *recorder) {
	rec.dirs = map[string]bool{"/etc": true, "/etc/ssl": true, "/etc/ssl/certs": true}
	rec.heads = map[string]tar.Header{
		"/etc/ssl/certs/ca-certificates.crt": {Name: "ca-certificates.crt", Typeflag: tar.TypeReg, Mode: 0o644},
		"/etc/ssl/cert.pem":                  {Name: "cert.pem", Typeflag: tar.TypeSymlink, Linkname: "certs/ca-certificates.crt"},
		"/etc/ssl/ca-bundle.pem":             {Name: "ca-bundle.pem", Typeflag: tar.TypeReg, Mode: 0o666},
	}
	rec.files = map[string]string{
		"/etc/ssl/certs/ca-certificates.crt": "IMAGE CERTIFICATES",
		"/etc/ssl/ca-bundle.pem":             "WRITABLE",
	}
}

// TestStoreBindsInEachContainer requires that the agent's, After's, the setup and the
// step container each bind the copy of the image's store read-only at the store's file:
// one bind for the store and the link to it, none for the store the agent can write, and
// none for a run without an authority. After's container with a mount over the store's
// folder binds none. The copy is the image's file, then the run's certificate.
func TestStoreBindsInEachContainer(t *testing.T) {
	const bind = ",dst=/etc/ssl/certs/ca-certificates.crt,readonly"
	ctx := context.Background()
	rec := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	storeImage(rec)
	d := &Docker{Helper: "/opt/qory/qory-linux", RelayArgs: []string{"run", "relay"}, HoldArgs: []string{"run", "hold"}, sys: rec}
	enc, err := d.Prepare(ctx, Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	e := enc.(*dockerEnclosure)
	defer e.Close(ctx)
	l := launch()
	l.Proxy, l.CA = "172.30.0.1:50123", []byte("RUN CA\n")
	count := func(line string) int { return strings.Count(line, "dst=/etc/ssl/") }
	agent, err := e.Wrap(ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	if run := words(agent.Args); !strings.Contains(run, bind) || count(run) != 1 {
		t.Errorf("the agent's container:\n%s", run)
	}
	if len(e.stores) != 1 {
		t.Fatalf("the store binds: %+v", e.stores)
	}
	src := strings.TrimPrefix(strings.Split(e.stores[0].mount, ",")[1], "src=")
	if b, err := os.ReadFile(src); err != nil || string(b) != "IMAGE CERTIFICATES\nRUN CA\n" || filepath.Base(src) != "trust-store-1" {
		t.Errorf("the copy %s: %q, %v", src, b, err)
	}
	if info, err := os.Stat(src); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("the copy's mode: %v, %v", info, err)
	}
	after := l
	after.Command, after.Args = "/opt/qory/qory-linux", []string{"exec", "--after-only"}
	wrapped, err := e.WrapAfter(ctx, after)
	if err != nil {
		t.Fatal(err)
	}
	if run := words(wrapped.Args); !strings.Contains(run, bind) {
		t.Errorf("After's container:\n%s", run)
	}
	after.Mounts = []Mount{{Path: "/work"}, {Path: "/certs", ReadOnly: true, Target: "/etc/ssl"}}
	wrapped, err = e.WrapAfter(ctx, after)
	if err != nil {
		t.Fatal(err)
	}
	if run := words(wrapped.Args); !strings.Contains(run, "dst=/etc/ssl,readonly") || strings.Contains(run, bind) {
		t.Errorf("After's container, with a mount at /etc/ssl, has the store's bind:\n%s", run)
	}
	if err := e.StartSetup(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := e.WrapStep(ctx, Launch{Command: "/bin/sh", Dir: "/work", CA: l.CA, Proxy: l.Proxy, ProxyToken: "t", Mounts: []Mount{{Path: "/work"}}}); err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, line := range rec.lines {
		switch {
		case strings.HasPrefix(line, "docker run --detach --name qory-"+runID+"-setup "):
			seen++
			if !strings.Contains(line, bind) {
				t.Errorf("the setup container:\n%s", line)
			}
		case strings.HasPrefix(line, "docker create --name qory-"+runID+"-step "):
			seen++
			if !strings.Contains(line, bind) {
				t.Errorf("the step container:\n%s", line)
			}
		}
	}
	if seen != 2 {
		t.Errorf("found %d of the setup and step containers' commands:\n%s", seen, strings.Join(rec.lines, "\n"))
	}
	plain := &recorder{t: t, gateway: "172.30.0.1", local_: true, uid: 1000}
	storeImage(plain)
	d.sys = plain
	enc, err = d.Prepare(ctx, Request{RunID: runID, Image: "example.com/agent:1"})
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close(ctx)
	l.CA = nil
	if agent, err := enc.Wrap(ctx, l); err != nil || count(words(agent.Args)) != 0 {
		t.Errorf("a run without an authority: %v\n%s", err, words(agent.Args))
	}
}
