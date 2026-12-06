package wall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/qoryai/forager/accesskey"
)

// hiddenToken is what replaces a pull's registry token in what the wall returns.
const hiddenToken = "***"

// pullImage runs docker pull of the run's image. Without a token source it runs as it
// always did. With one, each pull gets its token right before it starts,
// [dockerEnclosure.tokenPull]. When the registry answers 401 to a pull with a token,
// [unauthorizedPull], the wall gets a fresh token and pulls once more. When that pull
// fails too, the error is the second pull's.
func (e *dockerEnclosure) pullImage(ctx context.Context) ([]byte, error) {
	if e.token == nil {
		return e.docker(ctx, "pull", e.req.Image)
	}
	out, sent, err := e.tokenPull(ctx)
	if err != nil && sent && ctx.Err() == nil && unauthorizedPull.Match(out) {
		out, _, err = e.tokenPull(ctx)
	}
	return out, err
}

// tokenPull gets a token and runs docker pull of the run's image with it, and reports
// whether the pull had a token. An empty token is a pull with none, as without a token
// source. The token goes into config.json in a private directory, [Docker]'s system's
// tempDir. The pull reads it there as the registrytoken of the image's registry,
// [dockerEnclosure.tokenEnv]. A deferred call removes the directory, also when the
// pull fails or panics. A directory that cannot be removed is an error that names it.
// The token never goes on a command line. The output and the error have it replaced
// with ***.
func (e *dockerEnclosure) tokenPull(ctx context.Context) (out []byte, sent bool, err error) {
	token, err := e.token(ctx)
	if err != nil {
		return nil, false, err
	}
	if token == "" {
		out, err := e.docker(ctx, "pull", e.req.Image)
		return out, false, err
	}
	dir, err := e.sys.tempDir()
	if err != nil {
		return nil, false, accesskey.ShownError(err)
	}
	defer func() {
		if rm := os.RemoveAll(dir); rm != nil {
			err = errors.Join(err, fmt.Errorf("Remove %s by hand: it holds the registry token of the image's pull (%s).", accesskey.ShownValue(dir, false), accesskey.ShownError(rm)))
		}
	}()
	env, err := e.tokenEnv(dir, token)
	if err != nil {
		return nil, false, err
	}
	out, err = e.dockerWith(ctx, env, "pull", e.req.Image)
	out = bytes.ReplaceAll(out, []byte(token), []byte(hiddenToken))
	if err != nil && strings.Contains(err.Error(), token) {
		err = errors.New(strings.ReplaceAll(err.Error(), token, hiddenToken))
	}
	return out, true, err
}

// tokenEnv writes dir/config.json, mode 0600, the docker command's configuration for
// one pull, and returns the variables the pull runs with. The configuration holds the
// token as the registrytoken of the image's registry, under the key the command looks
// it up by, [authKey]. The engine then sends the token as the pull's Bearer and asks
// no token realm. A context of the command's own configuration still selects the
// engine: dir/contexts links to the configuration's contexts. When no variable names
// the engine, config.json also holds the configuration's currentContext. The TLS files
// stay the configuration's: DOCKER_CERT_PATH, when unset, is set to its directory. The
// variables are the engine's selection, or Forager's own engine variables when none is
// recorded, with DOCKER_CONFIG set to dir. DOCKER_AUTH_CONFIG is set empty, since the command
// would read credentials from it first.
func (e *dockerEnclosure) tokenEnv(dir, token string) ([]string, error) {
	selection := e.env
	if selection == nil {
		for _, name := range engineVariables {
			if value, ok := os.LookupEnv(name); ok {
				selection = append(selection, name+"="+value)
			}
		}
	}
	var env []string
	conf, named, certs := "", false, false
	for _, kv := range selection {
		name, value, _ := strings.Cut(kv, "=")
		switch name {
		case "DOCKER_CONFIG":
			conf = value
			continue
		case "DOCKER_HOST", "DOCKER_CONTEXT":
			named = named || value != ""
		case "DOCKER_CERT_PATH":
			certs = value != ""
		}
		env = append(env, kv)
	}
	if conf == "" {
		if home, err := os.UserHomeDir(); err == nil {
			conf = filepath.Join(home, ".docker")
		}
	}
	// The docker command reads its TLS files from the configuration's directory when
	// DOCKER_CERT_PATH is unset.
	if conf != "" && !certs {
		env = append(env, "DOCKER_CERT_PATH="+conf)
	}
	config := map[string]any{"auths": map[string]any{authKey(registryHost(e.req.Image)): map[string]string{"registrytoken": token}}}
	if conf != "" {
		if !named {
			if current := currentContext(conf); current != "" {
				config["currentContext"] = current
			}
		}
		contexts := filepath.Join(conf, "contexts")
		if _, err := os.Stat(contexts); err == nil {
			if err := os.Symlink(contexts, filepath.Join(dir, "contexts")); err != nil {
				return nil, fmt.Errorf("wall docker: the pull's configuration cannot link the engine's contexts (%s)", accesskey.ShownError(err))
			}
		}
	}
	b, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600); err != nil {
		return nil, fmt.Errorf("wall docker: the pull's configuration cannot be written (%s)", accesskey.ShownError(err))
	}
	return append(env, "DOCKER_CONFIG="+dir, "DOCKER_AUTH_CONFIG="), nil
}

// currentContext is the currentContext of the docker command's configuration in dir,
// empty when it has none or cannot be read.
func currentContext(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return ""
	}
	var c struct {
		CurrentContext string `json:"currentContext"`
	}
	if json.Unmarshal(b, &c) != nil {
		return ""
	}
	return c.CurrentContext
}

// authKey is the key of config.json's auths that the docker command looks the
// credentials of a registry host up by: https://index.docker.io/v1/ for Docker Hub,
// the host as it is for any other.
func authKey(host string) string {
	if host == "docker.io" || host == "index.docker.io" {
		return "https://index.docker.io/v1/"
	}
	return host
}

// unauthorizedPull matches what docker pull prints when the registry answers 401 to a
// request with the token. Docker Engine 29, containerd image store (moby's
// daemon/containerd/registry_errors.go, containerd 2.2's core/remotes/errors): a HEAD
// has no body, and the line ends "401 Unauthorized". A GET with an error body shows the
// registry's message after "error from registry: ", such as "authentication required".
// The classic image store prints the error code first, "unauthorized: ".
//
// shortcut: the containerd store shows no status for a 401 with a body, so a registry
// whose 401 message says neither "unauthorized" nor "authentication required" gets no
// second pull. Replace this with the engine's API status when the wall calls the API.
var unauthorizedPull = regexp.MustCompile(`(?i)\bunauthorized\b|\bauthentication required\b`)
