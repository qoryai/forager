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
	"github.com/qoryai/forager/policy"
)

// hiddenToken is what replaces a pull's registry token in what the wall returns.
const hiddenToken = "***"

// pullImage runs docker pull of the run's image. Without a token source it runs as it
// always did. With one, each pull gets its token right before it starts,
// [dockerEnclosure.tokenPull]. When the registry answers 401 to a pull with a token,
// [unauthorized], the wall gets a fresh token and pulls once more. When that pull
// fails too, the error is the second pull's.
func (e *dockerEnclosure) pullImage(ctx context.Context) ([]byte, error) {
	if e.token == nil {
		return e.docker(ctx, "pull", e.req.Image)
	}
	out, sent, err := e.tokenPull(ctx)
	if err != nil && sent && ctx.Err() == nil && unauthorized(out) {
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
// The token never goes on a command line. The output and the error's text have it
// replaced with ***.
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
		return nil, false, fmt.Errorf("Check that this user can make a folder in %s: the pull's configuration needs one (%s).", accesskey.ShownValue(os.TempDir(), false), accesskey.ShownError(err))
	}
	defer func() {
		if rm := os.RemoveAll(dir); rm != nil {
			err = errors.Join(err, fmt.Errorf("Remove %s by hand: it contains the registry token of the image's pull (%s).", accesskey.ShownValue(dir, false), accesskey.ShownError(rm)))
		}
	}()
	env, err := e.tokenEnv(dir, token)
	if err != nil {
		return nil, false, err
	}
	out, err = e.dockerWith(ctx, env, "pull", e.req.Image)
	out = bytes.ReplaceAll(out, []byte(token), []byte(hiddenToken))
	if err != nil && strings.Contains(err.Error(), token) {
		err = &hiddenError{err: err, text: strings.ReplaceAll(err.Error(), token, hiddenToken)}
	}
	return out, true, err
}

// hiddenError is err with text, err's text with the token replaced, as its text.
type hiddenError struct {
	err  error
	text string
}

func (h *hiddenError) Error() string { return h.text }
func (h *hiddenError) Unwrap() error { return h.err }

// tokenEnv writes dir/config.json, mode 0600, the docker command's configuration for
// one pull, and returns the variables the pull runs with. The configuration holds the
// token as the registrytoken of the image's registry, under the key the command looks
// it up by, [authKey], from the reference without its user information. The engine
// then sends the token as the pull's Bearer and asks no token realm. The pull keeps
// what the docker command read from its usual configuration, the folder of
// DOCKER_CONFIG or ~/.docker ([homeDir]): dir/contexts links to its contexts, so a
// context still selects the engine; config.json gets its HttpHeaders, and its
// currentContext when no variable names the engine; and DOCKER_CERT_PATH, when unset,
// is set to that folder, where the command reads its TLS files. The variables are the
// engine's selection, or the engine variables of Forager's environment when none is
// recorded, with DOCKER_CONFIG set to dir. DOCKER_AUTH_CONFIG is set empty, since the
// command would read credentials from it first.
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
		if home, err := homeDir(); err == nil {
			conf = filepath.Join(home, ".docker")
		}
	}
	if abs, err := filepath.Abs(conf); err == nil && conf != "" {
		conf = abs
	}
	// The docker command reads its TLS files from the configuration's directory when
	// DOCKER_CERT_PATH is unset.
	if conf != "" && !certs {
		env = append(env, "DOCKER_CERT_PATH="+conf)
	}
	host := registryHost(policy.ImageWithoutUserInfo(e.req.Image))
	config := map[string]any{"auths": map[string]any{authKey(host): map[string]string{"registrytoken": token}}}
	if conf != "" {
		usual := usualConfig(conf)
		if !named && usual.CurrentContext != "" {
			config["currentContext"] = usual.CurrentContext
		}
		if len(usual.HTTPHeaders) > 0 {
			config["HttpHeaders"] = usual.HTTPHeaders
		}
		contexts := filepath.Join(conf, "contexts")
		if _, err := os.Stat(contexts); err == nil {
			if err := os.Symlink(contexts, filepath.Join(dir, "contexts")); err != nil {
				return nil, fmt.Errorf("Check that this user can write in %s: the pull's configuration could not link the engine's contexts (%s).", accesskey.ShownValue(dir, false), accesskey.ShownError(err))
			}
		}
	}
	b, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600); err != nil {
		return nil, fmt.Errorf("Check that this user can write in %s: the pull's configuration could not be written (%s).", accesskey.ShownValue(dir, false), accesskey.ShownError(err))
	}
	return append(env, "DOCKER_CONFIG="+dir, "DOCKER_AUTH_CONFIG="), nil
}

// dockerConfig is what a pull with a token keeps of the docker command's config.json.
type dockerConfig struct {
	CurrentContext string            `json:"currentContext"`
	HTTPHeaders    map[string]string `json:"HttpHeaders"`
}

// usualConfig is what config.json in dir holds of [dockerConfig], none when it cannot
// be read.
func usualConfig(dir string) dockerConfig {
	var c dockerConfig
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
		if json.Unmarshal(b, &c) != nil {
			return dockerConfig{}
		}
	}
	return c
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

// unauthorized reports whether the output of docker pull says that the registry
// answered 401: it says "unauthorized", "not authorized" or "authentication required",
// other than in a proxy's "Proxy Authentication Required", a 407 that a token does not
// change. Docker Engine 29, containerd image store (moby's
// daemon/containerd/registry_errors.go, containerd 2.2's core/remotes/errors): a HEAD
// has no body, and the line ends "401 Unauthorized". A GET with an error body shows the
// registry's message after "error from registry: ", such as "authentication required".
// The classic image store prints the error code first, "unauthorized: ".
//
// shortcut: the containerd store shows no status for a 401 with a body, so a registry
// whose 401 message says none of the three gets no second pull. Replace this with the
// engine's API status when the wall calls the API.
func unauthorized(out []byte) bool {
	return unauthorizedPull.Match(proxyAuthentication.ReplaceAll(out, nil))
}

var (
	unauthorizedPull    = regexp.MustCompile(`(?i)\bunauthorized\b|\bnot authorized\b|\bauthentication required\b`)
	proxyAuthentication = regexp.MustCompile(`(?i)\bproxy authentication required\b`)
)
