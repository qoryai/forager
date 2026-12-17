package wall

import (
	"archive/tar"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/qoryai/forager/accesskey"
)

// Where nest and the wall meet in the app container: a folder of the enclosure's root
// that the app's code never gets to write, since nest leaves it before the launch.
const (
	// appDir holds appPulled and appStart.
	appDir = "/run/qory/app"
	// appPulled is where nest writes the pulls' results, a JSON list of [AppPull], once
	// the daemon started again after the pulls.
	appPulled = appDir + "/pulled"
	// appStart is the --hold file: the wall copies it in after the app's files.
	appStart = appDir + "/start"
)

// AppPull is what the pull of one image of the app container's did: the digest the
// daemon pulled, or the daemon's error.
type AppPull struct {
	Image  string `json:"image"`
	Digest string `json:"digest,omitempty"`
	Error  string `json:"error,omitempty"`
}

// nestApp is the app container's part of nest, between the daemon's start and the
// launch: pull pulls n.pull through the daemon; when there were any, restart stops the
// daemon and starts another, so no process holds a token the pulls got; then the results
// go to pulled, nest waits for n.hold and gives n.own to agent.
func nestApp(n nestArgs, pull func([]string) []AppPull, restart func() error, pulled string, agent nestOwner) error {
	pulls := pull(n.pull)
	if len(n.pull) > 0 {
		if err := restart(); err != nil {
			return err
		}
	}
	if err := writeAppPulled(pulled, pulls); err != nil {
		return fmt.Errorf("nest: the pulls' results: %w", err)
	}
	if _, err := waitFile(n.hold, 100*time.Millisecond); err != nil {
		return err
	}
	if err := ownTree(n.own, agent.uid, agent.gid); err != nil {
		return fmt.Errorf("nest: giving %s to the agent's user: %w", accesskey.ShownValue(n.own, false), err)
	}
	return nil
}

// nestWaitFile prints file once it exists and exits 0: the host's docker exec that waits
// for the pulls' results.
func nestWaitFile(file string) error {
	b, err := waitFile(file, 100*time.Millisecond)
	if err != nil {
		return err
	}
	os.Stdout.Write(b)
	os.Exit(0)
	return nil
}

// nestPullNow pulls images through the daemon that runs, prints the results as one line
// of JSON and exits 0: the host's docker exec of the pulls after the window opens.
func nestPullNow(images []string) error {
	b, err := json.Marshal(nestPulls(nestClient(), images))
	if err != nil {
		return fmt.Errorf("nest: the pulls' results: %w", err)
	}
	os.Stdout.Write(append(b, '\n'))
	os.Exit(0)
	return nil
}

// nestCopy writes the tar on standard input into dir and exits 0: the host's docker exec
// that copies the app's files in, and then the start file.
func nestCopy(dir string) error {
	if err := copyTree(os.Stdin, dir); err != nil {
		return fmt.Errorf("nest: the copy into %s: %w", accesskey.ShownValue(dir, false), err)
	}
	os.Exit(0)
	return nil
}

// copyTree writes the tar r into dir, which exists: folders, files and links, with the
// mode and the time of the tar, owned by whoever runs it. A link is written as a link
// and never followed out of dir, and no name leads out of it. An entry of another kind
// is an error, and so is a file or a link in place of a folder that dir holds.
func copyTree(r io.Reader, dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	type dirTime struct {
		name string
		t    time.Time
	}
	var dirs []dirTime
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(filepath.FromSlash(h.Name))
		if name == "." {
			continue
		}
		mode := fs.FileMode(h.Mode).Perm()
		info, err := root.Lstat(name)
		switch {
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return err
		case err == nil && info.IsDir() && h.Typeflag != tar.TypeDir:
			return fmt.Errorf("%s is a folder", accesskey.ShownValue(h.Name, true))
		case err == nil && !info.IsDir():
			// A file or a link of the folder is replaced, never written through.
			if err := root.Remove(name); err != nil {
				return err
			}
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := root.Mkdir(name, mode); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			if err := root.Chmod(name, mode); err != nil {
				return err
			}
			dirs = append(dirs, dirTime{name, h.ModTime})
		case tar.TypeReg:
			f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, tr)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
			if err := root.Chmod(name, mode); err != nil {
				return err
			}
			if err := root.Chtimes(name, h.ModTime, h.ModTime); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := root.Symlink(h.Linkname, name); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%s is not a folder, a file or a link", accesskey.ShownValue(h.Name, true))
		}
	}
	// A folder's time changes as entries are written into it.
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := root.Chtimes(dirs[i].name, dirs[i].t, dirs[i].t); err != nil {
			return err
		}
	}
	return nil
}

// waitFile reads file once it exists, looking every interval.
func waitFile(file string, interval time.Duration) ([]byte, error) {
	for {
		b, err := os.ReadFile(file)
		if err == nil {
			return b, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("nest: %w", err)
		}
		time.Sleep(interval)
	}
}

// nestDial exits 0 once a connection to addr opens: the host's docker exec that waits
// for the app's port.
func nestDial(addr string) error {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("nest: the address %s: %w", accesskey.ShownValue(addr, false), err)
	}
	dialUntil(addr, 100*time.Millisecond)
	os.Exit(0)
	return nil
}

// dialUntil returns once a TCP connection to addr opens, trying every interval.
func dialUntil(addr string, interval time.Duration) {
	for {
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			return
		}
		time.Sleep(interval)
	}
}

// nestClient is a client of the daemon's API on [NestSocket], with no time limit: a
// pull takes as long as its image needs, and the removal of the container ends it.
func nestClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", NestSocket)
		},
	}}
}

// nestPulls pulls each image through c, in order, and stops at the first that fails.
func nestPulls(c *http.Client, images []string) []AppPull {
	var out []AppPull
	for _, image := range images {
		digest, err := nestPull(c, image)
		p := AppPull{Image: image, Digest: digest}
		if err != nil {
			p.Error = err.Error()
		}
		out = append(out, p)
		if err != nil {
			break
		}
	}
	return out
}

// nestPull pulls image with the daemon's API and returns the digest the daemon reports.
// A name with no tag and no digest gets the tag latest, as the docker command gives it:
// the API pulls every tag of a name alone.
func nestPull(c *http.Client, image string) (string, error) {
	ref := image
	if !strings.Contains(ref, "@") && !strings.Contains(ref[strings.LastIndex(ref, "/")+1:], ":") {
		ref += ":latest"
	}
	resp, err := c.Post("http://docker/images/create?fromImage="+url.QueryEscape(ref), "application/json", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var m struct{ Message string }
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if json.Unmarshal(b, &m) != nil || m.Message == "" {
			m.Message = strings.TrimSpace(string(b))
		}
		return "", fmt.Errorf("%s: %s", resp.Status, m.Message)
	}
	// The answer is one JSON object per event of the pull; an error ends it.
	dec := json.NewDecoder(resp.Body)
	var digest string
	for {
		var m struct{ Status, Error string }
		if err := dec.Decode(&m); errors.Is(err, io.EOF) {
			return digest, nil
		} else if err != nil {
			return "", err
		}
		if m.Error != "" {
			return "", errors.New(m.Error)
		}
		if d, ok := strings.CutPrefix(m.Status, "Digest: "); ok {
			digest = d
		}
	}
}

// writeAppPulled writes the pulls' results to file, in a folder of root's that no one
// else reads, all at once: [nestWaitFile] never reads half of it.
func writeAppPulled(file string, pulls []AppPull) error {
	if pulls == nil {
		pulls = []AppPull{}
	}
	b, err := json.Marshal(pulls)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	temp := file + ".new"
	if err := os.WriteFile(temp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(temp, file)
}

// ownTree gives dir and everything in it to uid:gid. It changes a link itself, never
// what it points to, and goes into no linked folder: the tree is the change's.
func ownTree(dir string, uid, gid int) error {
	return filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, uid, gid)
	})
}
