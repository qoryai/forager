package wall

import (
	_ "embed" // nest-runtimes.json
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// nestRuntimesJSON is nest-runtimes.json: what the wall does for a run under each
// runtime it names. A runtime joins the file as data, with no change to the code; one the
// file does not name gets no option and only the check of [userNamespaced].
//
//go:embed nest-runtimes.json
var nestRuntimesJSON []byte

// nestRuntime is one runtime's entry in nest-runtimes.json.
type nestRuntime struct {
	// UserNamespace is usernsSeparate or usernsShared.
	UserNamespace string `json:"user_namespace"`
	// IgnoresCapDrop is true for a runtime that gives a container every capability, the
	// full bounding set included, whatever --cap-drop asks.
	IgnoresCapDrop bool `json:"ignores_cap_drop"`
	// CapAdd and SecurityOpt are the --cap-add and --security-opt values that a Docker
	// daemon in a container needs under the runtime.
	CapAdd      []string `json:"cap_add"`
	SecurityOpt []string `json:"security_opt"`
}

// The values of [nestRuntime]'s UserNamespace.
const (
	// usernsSeparate is a runtime that gives each container a separate user namespace.
	// [Nest] refuses a container that has the namespace of Forager's process.
	usernsSeparate = "separate"
	// usernsShared is a runtime under which a container's user namespace may be the
	// pod's, the one of Forager's process. [sharedUserns] refuses nested Docker under it
	// where root in that namespace is the machine's root.
	usernsShared = "shared"
)

// nestRuntimes are the entries of nest-runtimes.json, by the runtime's name.
var nestRuntimes = func() map[string]nestRuntime {
	var f map[string]nestRuntime
	if err := json.Unmarshal(nestRuntimesJSON, &f); err != nil || len(f) == 0 {
		panic("wall: nest-runtimes.json has no runtimes")
	}
	return f
}()

// nestOptions are the options that the run's runtime needs for a container with a Docker
// daemon: the agent's with [Launch.Nest], and through [dockerEnclosure.appFilter] the app
// container.
func (e *dockerEnclosure) nestOptions() []string {
	r := nestRuntimes[e.req.Runtime]
	var out []string
	for _, c := range r.CapAdd {
		out = append(out, "--cap-add", c)
	}
	for _, o := range r.SecurityOpt {
		out = append(out, "--security-opt", o)
	}
	return out
}

// appFilter is what the app container gets under a runtime with usernsShared, both parts
// or neither: options, [dockerEnclosure.nestOptions] and a volume at [appWorkspace], and nest, the arguments that make
// [Nest] put the filter in front of the container's daemon. With the options and no
// filter, the app could start a privileged container and be root in the pod's user
// namespace. The volume makes the app's folder a separate mount, so the app cannot
// hard-link a program of root's into it and change that through a bind.
func (e *dockerEnclosure) appFilter() (options, nest []string) {
	if nestRuntimes[e.req.Runtime].UserNamespace != usernsShared {
		return nil, nil
	}
	return append(e.nestOptions(), "--mount", "type=volume,dst="+appWorkspace), []string{"--dir", appWorkspace}
}

// outerFlag is the argument of [Nest] with the id of the user namespace of Forager's
// process.
const outerFlag = "--outer-userns"

// nestUser are the arguments of [Nest] that name the wall's user and, under a runtime
// with usernsSeparate, the user namespace that the container must not have. On a machine
// whose namespace cannot be read, such as a Mac, the second is left out;
// [unreadUserns] refuses that on Linux.
func (e *dockerEnclosure) nestUser() []string {
	var out []string
	if nestRuntimes[e.req.Runtime].UserNamespace == usernsSeparate {
		if id, _ := e.sys.userns(); id != "" {
			out = append(out, outerFlag, id)
		}
	}
	return append(out, "--user", e.user)
}

// sharedUserns refuses nested Docker under runtime, one with usernsShared, unless
// uidMap, /proc/self/uid_map's content for Forager's process, shows that root there is
// not the machine's root. The container's root may be that same root.
func sharedUserns(runtime, uidMap string) error {
	err := userNamespaced(uidMap)
	if err == nil {
		return nil
	}
	why := "/proc/self/uid_map does not show such a namespace here."
	if errors.Is(err, errMachineRoot) {
		why = "Root here is the machine's root."
	}
	return fmt.Errorf("Set the image's runtime to sysbox-runc, or start the run in a pod with hostUsers: false.\n"+
		"Docker inside a run under %s needs a user namespace whose root is not the machine's root. %s", runtime, why)
}

// unreadUserns refuses a runtime with usernsSeparate on Linux when id, the one of the user
// namespace of Forager's process, could not be read: [Nest] could not compare.
func unreadUserns(runtime, goos, id string) error {
	if goos != "linux" || id != "" || nestRuntimes[runtime].UserNamespace != usernsSeparate {
		return nil
	}
	return fmt.Errorf("Let Forager read /proc/self/ns/user.\n"+
		"A run under %s starts only when Forager can compare that file with the container's, and it can't be read here.", runtime)
}

// usernsID is the id of this process's user namespace, such as 4026531837, or "" where it
// cannot be read, as on a system other than Linux.
func usernsID() string {
	link, err := os.Readlink("/proc/self/ns/user")
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.TrimPrefix(link, "user:["), "]")
}

// separateUserns refuses a container whose user namespace, own, is outer, the one of
// Forager's process: its root is then also root outside the container. An own that could
// not be read is refused too.
func separateUserns(own, outer string) error {
	switch own {
	case "":
		return errors.New("nest: the container's user namespace, /proc/self/ns/user, cannot be read")
	case outer:
		return errors.New("nest: the runtime gave the container no separate user namespace, so its root is also root outside it; check how that runtime is set up in the engine")
	}
	return nil
}
