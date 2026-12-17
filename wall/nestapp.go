package wall

import (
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
