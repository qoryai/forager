package session

import (
	"errors"
	"fmt"
	"regexp"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/policy"
	"github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/session/internal/variables"
)

// Variables are the run's and the machine's variables and how a run takes the
// server's: for qory, --env and wall.env.
//
// For each name the highest source that sets it wins: the run's fixed names, those
// Forager, the wall, the runtime's preparation and the placeholders set and
// [SessionSpec.LaunchFixed]; the server's variables, which it resolved among its own levels;
// Run; Machine; [SessionSpec.LaunchDefaults]; [SessionSpec.Env]. A walled run refuses first what
// must stay outside the enclosure: a QORY_ name other than QORY_RUN_ID and
// QORY_RUN_SOCKET, or a variable a machine value is read from, from any of them,
// variable_reserved; any run refuses a value for a placeholder, placeholder_conflict.
// The deny list, the contract's denied-variables.json, the runtime's denies and Deny,
// then leaves out a value of the server, Run, Machine or LaunchDefaults; the built-in
// list alone leaves out one of LaunchFixed. The server's values of QORY_RUN_SYSTEM and
// QORY_RUN_REPOSITORIES, the system and the repositories a session's setup commands
// may use, as the server sets them, are the two QORY_ names it leaves in, by these
// names exactly: the runtime's denies and Deny still apply to them, and a value of
// any other source is held to the rules of any QORY_ name. The server's are left out of a run
// without a wall unless Unwalled is [UnwalledAccept]. A value that loses is left out
// and the run starts; dev.qory.run.policy_applied records each name, its source and
// what lost, never a value, and [SessionSpec.OnVariables] receives the same.
type Variables struct {
	// Run are the run's own variables, NAME=value: for qory, --env. They apply with or
	// without a wall.
	Run []string
	// Machine are the machine's variables, NAME=value: for qory, wall.env.
	Machine []string
	// Deny are names and patterns, in which * matches any run of characters, of
	// variables the run leaves out of the server's, Run, Machine and
	// [SessionSpec.LaunchDefaults], matched regardless of case. qory sets none.
	Deny []string
	// Unwalled is how a run without a Wall takes the server's variables:
	// [UnwalledAccept] applies them as a walled run does, after the deny list;
	// [UnwalledIgnore], which empty means, leaves them all out. The deny list keeps the
	// wall and Forager whole, not the developer's shell, which accept opens to the
	// server.
	Unwalled string
}

// Applied is the run's variables as resolved: one entry per name, sorted by name, as
// dev.qory.run.policy_applied records them. A name is in it when the server, the run,
// the machine or the harness's defaults set it; a fixed name, and a name of the
// environment the run inherits, only beside one of those.
type Applied []AppliedVariable

// AppliedVariable is one name, as the container gets it: the source whose value the run
// applies, empty when none does, the name that value was passed by when it differs
// from Name, as AGENT_X for X, the values that lost, in the order of the sources, and,
// behind a wall, why the endpoint rule kept the value of the runtime's model endpoint
// variable, nil otherwise.
type AppliedVariable struct {
	Name, From string
	Given      string
	Lost       []Loss
	Kept       *Kept
}

// Kept is why the endpoint rule kept a value: [KeptEndpointCovered], and the name of
// the model credential whose hosts include the value's host.
type Kept struct {
	Why, Credential string
}

// Loss is one source's value that lost, and why: Given is the name the value was passed
// by when it differs from the variable's name. WithPrefix is [WithPrefixApplies], or a
// value of Why: what would happen to a value lost as [WhyNotAgent], whose name does not
// start with AGENT_, if the same source passed it as AGENT_ followed by the name, empty
// when that source passed AGENT_ followed by the name too, and on every other loss.
type Loss struct {
	From, Why, Given string
	WithPrefix       string
}

// The sources of a variable, the highest first, why a value lost, and what an AGENT_
// name would do, as [AppliedVariable] and [Loss] contain them.
const (
	FromFixed   = variables.FromFixed
	FromSecret  = variables.FromSecret
	FromApiary  = variables.FromApiary
	FromRun     = variables.FromRun
	FromMachine = variables.FromMachine
	FromHarness = variables.FromHarness
	FromShell   = variables.FromShell

	WhyOverridden = variables.WhyOverridden
	WhyDenied     = variables.WhyDenied
	WhyFixed      = variables.WhyFixed
	WhyUnwalled   = variables.WhyUnwalled
	WhyNotAgent   = variables.WhyNotAgent
	WhyBuild      = variables.WhyBuild

	WhyEndpointUncovered  = variables.WhyEndpointUncovered
	WhyEndpointUnreadable = variables.WhyEndpointUnreadable
	KeptEndpointCovered   = variables.KeptEndpointCovered

	WithPrefixApplies = variables.WithPrefixApplies
)

// applied is the record of a resolution as [SessionSpec.OnVariables] receives it.
func applied(entries []variables.Entry) Applied {
	out := make(Applied, len(entries))
	for i, e := range entries {
		lost := make([]Loss, len(e.Lost))
		for j, l := range e.Lost {
			lost[j] = Loss{From: l.From, Why: l.Why, Given: l.Given, WithPrefix: l.WithPrefix}
		}
		out[i] = AppliedVariable{Name: e.Name, From: e.From, Given: e.Given, Lost: lost}
		if e.Kept != nil {
			out[i].Kept = &Kept{Why: e.Kept.Why, Credential: e.Kept.Credential}
		}
	}
	return out
}

// The two values of [Variables.Unwalled].
const (
	UnwalledAccept = variables.Accept
	UnwalledIgnore = variables.Ignore
)

// Image is one image as the machine defines it, [OpenSpec.Images]: what an agent's
// enclosure is started from, and how. A run's policy selects one by name, or names one
// by its reference pinned by digest under one of [OpenSpec.ImagesAllow] or
// [OpenSpec.ImagePrefixes], so a repository chooses what it runs under only among what
// the machine allows.
type Image struct {
	// Name is what a policy, [OpenSpec.StartImage] or [OpenSpec.Image] selects it by.
	Name string
	// Ref is the image's reference, pinned by digest where the machine wants the same
	// image every time.
	Ref string
	// Runtime is the container runtime the wall starts the image under, one the
	// machine's engine has: sysbox-runc, or runc in a pod with a user namespace. Empty is
	// the engine's default.
	Runtime string
	// Docker gives the agent a Docker daemon of its own, inside the enclosure: the
	// image holds dockerd, and the wall starts it before the agent. It needs a Runtime
	// that runs a daemon in a container without privileges. Experimental: see contracts/forager/v1/README.md §The wall.
	Docker bool
}

// Check refuses a definition that cannot be one, so a command reading the machine's
// configuration says so before any run selects it.
func (i Image) Check() error {
	if !imageNameShape.MatchString(i.Name) {
		return fmt.Errorf("the image name %s is not 1 to 64 of a-z, 0-9, underscore, dot and dash", accesskey.ShownName(i.Name, true))
	}
	if i.Ref == "" {
		return fmt.Errorf("image %s: the reference is empty", accesskey.ShownName(i.Name, false))
	}
	if i.Docker && i.Runtime == "" {
		return fmt.Errorf("image %s: nested Docker needs a runtime that runs it without privileges: sysbox-runc, or runc in a pod with a user namespace", accesskey.ShownName(i.Name, false))
	}
	return nil
}

var imageNameShape = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,63}$`)

// ImagePrefix is an entry of [OpenSpec.ImagePrefixes]: a prefix in the grammar of an
// entry of [OpenSpec.ImagesAllow], the container runtime an image under it starts
// under, empty for the default image's, and whether it gives the agent a nested Docker
// daemon, which needs a Runtime that runs one without privileges: sysbox-runc, or
// runc in a pod with a user namespace. Experimental, as [Image.Docker] is.
type ImagePrefix struct {
	Prefix  string
	Runtime string
	Docker  bool
}

// checkImages refuses the machine's image table when it cannot be one, before the run
// request is sent: a definition that cannot be one, a Docker of the agent's own without
// a runtime among them, a name defined twice, an entry of ImagesAllow or ImagePrefixes
// that cannot be one, an empty one, *, or one that is not the start of a reference in
// lower case, an entry of ImagePrefixes with Docker and no runtime, a prefix of
// ImagePrefixes that is in ImagesAllow or twice in ImagePrefixes, and either list
// without a default Image. The gateway resolves the policy's selection
// against the table; these checks have no code. A StartImage that names none of Images
// is image_unknown, the gateway's code for it.
func checkImages(spec OpenSpec) error {
	for _, d := range spec.Images {
		if err := d.Check(); err != nil {
			return err
		}
	}
	seen := map[string]bool{}
	for _, d := range spec.Images {
		if seen[d.Name] {
			return fmt.Errorf("the image %s is defined twice", accesskey.ShownName(d.Name, false))
		}
		seen[d.Name] = true
	}
	listed := map[string]bool{}
	for _, entry := range spec.ImagesAllow {
		if err := policy.CheckImagePrefix(entry); err != nil {
			return err
		}
		listed[entry] = true
	}
	for _, entry := range spec.ImagePrefixes {
		if err := policy.CheckImagePrefix(entry.Prefix); err != nil {
			return err
		}
		if entry.Docker && entry.Runtime == "" {
			return fmt.Errorf("images.allow holds %s with nested Docker and no runtime: nested Docker needs a runtime that runs it without privileges: sysbox-runc, or runc in a pod with a user namespace", accesskey.ShownValue(entry.Prefix, false))
		}
		if listed[entry.Prefix] {
			return fmt.Errorf("images.allow holds %s twice: list it once", accesskey.ShownValue(entry.Prefix, false))
		}
		listed[entry.Prefix] = true
	}
	if len(listed) > 0 && spec.Image == "" {
		return errors.New("images.allow needs a default image, whose runtime an image by reference starts under")
	}
	if spec.StartImage != "" && !seen[spec.StartImage] {
		// A reference here may contain a registry's credentials: leave them out.
		start := policy.ImageWithoutUserInfo(spec.StartImage)
		return refusal.New(refusal.ImageUnknown, []string{accesskey.ShownName(start, false)},
			"Set StartImage to the name of one of Images: %s is not one of their names", accesskey.ShownName(start, true))
	}
	return nil
}
