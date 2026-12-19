// Package refusal is a run Forager refuses before it starts, with the refusal code
// of the contract, contracts/forager/v1, that says why, and the names it concerns.
//
// A refusal is an [*accesskey.Refusal], the type of every refused run, the server's
// codes included. Its Detail reads as a sentence for the caller's user and contains
// names alone: a variable's name, a tool's, an image's, never a value.
//
// It also holds the code a gateway decides of a session's run request, which Forager
// does not: a session reads it from the gateway's answer on the link, unsigned and
// authenticated by the transport, as it reads the server's refusal from the server's
// signed answer.
package refusal

import (
	"fmt"
	"slices"
	"strings"

	"github.com/qoryai/forager/accesskey"
)

// The codes Forager decides.
const (
	// RunConfigurationInvalid is a run configuration the decoder, the schema or the
	// limits refuse, a fetched security_policy included.
	RunConfigurationInvalid = "run_configuration_invalid"
	// ToolUnknown is a tool the machine does not define, or one a server selects that
	// the node's policy leaves out.
	ToolUnknown = "tool_unknown"
	// ImageUnknown is an image the machine does not define, a server's image other
	// than the one the node's policy selects, or a start image that names none of the
	// machine's images.
	ImageUnknown = "image_unknown"
	// ImageNotAllowed is an image a policy names by its reference pinned by digest
	// that no prefix of the machine's images.allow covers: its name is the reference.
	ImageNotAllowed = "image_not_allowed"
	// ImageUserRoot is an image a policy names by its reference whose user is root, as
	// the wall reads it from the image after it fetches it: its name is the reference.
	ImageUserRoot = "image_user_root"
	// ImageMissing is an image that a policy sets by reference that its registry does not
	// have, as the session's check of its manifest or the engine's pull reports it: no
	// manifest of that digest, or no repository of that name. Its name is the reference.
	ImageMissing = "image_missing"
	// ImageAccessDenied is an image that a policy sets by reference that the session's
	// check of its manifest or the engine's pull may not read: a 401 from its registry
	// after the token, a 401 with no Bearer challenge, a 403 from its registry or the
	// run's proxy, or a 401 or 403 from its token realm. Its name is the reference.
	ImageAccessDenied = "image_access_denied"
	// ImageRateLimited is an image that a policy sets by reference whose check of its
	// manifest or the engine's pull got 429 from its registry, its token realm or the
	// run's proxy. Its name is the reference.
	ImageRateLimited = "image_rate_limited"
	// ImageRegistryUnreachable is an image that a policy sets by reference whose check
	// of its manifest or the engine's pull did not reach its registry or token realm: a
	// host name that does not resolve, a connection refused or reset, a TLS handshake or
	// certificate that fails, or a timeout. Its name is the reference.
	ImageRegistryUnreachable = "image_registry_unreachable"
	// VariableReserved is a walled run whose environment passes a QORY_ variable, or a
	// variable a machine value is read from, into the enclosure.
	VariableReserved = "variable_reserved"
	// PlaceholderConflict is a run that passes a value for a placeholder.
	PlaceholderConflict = "placeholder_conflict"
	// ModelKeyMissing is a run whose gateway holds credentials for it, none of them a
	// model key for the runtime's model host, and to which the node passes no value for
	// a variable the runtime reads a model key from: behind a wall, or without one when a
	// credential has a placeholder of such a variable. Its names are those variables.
	ModelKeyMissing = "model_key_missing"
	// MountContainsForagerFiles is a walled run with a mount that is, contains or lies
	// inside one of Forager's files: its names are the mount and the file, in that
	// order.
	MountContainsForagerFiles = "mount_contains_forager_files"
	// MountModeConflict is a walled run with a mount, or the workspace, inside another
	// one, or the same, of the other mode, writable or read-only, by their paths on this
	// machine; or, when one of them has a Target, a writable place inside a read-only
	// one by their places inside, or a read-only place more than one name inside a
	// writable one with a directory between them that is no read-only place. Its names
	// are the inner and the outer, in that order.
	MountModeConflict = "mount_mode_conflict"
	// MountTargetConflict is a walled run with a mount whose place inside, its Target,
	// clashes: two mounts at one place inside, a Target that is, contains or lies inside
	// the workspace or the session's directory inside, a mount with a Target whose path
	// on this machine is, contains or lies inside another place's of the same mode, or a
	// symbolic link on this machine among the names from the outer place's path, of
	// either mode, down to the inner place inside it. Its names are the inner place and
	// the outer one, in that order, each as passed.
	MountTargetConflict = "mount_target_conflict"
	// MountSharedWithRun is a walled run with a bind inside, or reached through, a
	// writable bind of another walled run of this user's still going, a writable bind
	// that holds one of that run's binds or the way to one, a bind that is, holds or
	// lies inside that run's run directory, or one that lies inside a writable directory
	// that run's wall binds of its own: its names are this run's path, the other run's
	// id and its path.
	MountSharedWithRun = "mount_shared_with_run"
	// MountThroughLink is a walled run with a mount, or the workspace, whose path goes
	// through a link inside another of its places, or inside a place the caller records
	// as written by walled runs, and does not resolve into that place: its names are the
	// place, the link and the other place, the place and the other one as passed.
	MountThroughLink = "mount_through_link"
	// EngineUnreachable is a walled run that cannot check with the container engine
	// whether an earlier walled run, whose session is gone, still has containers: its
	// names are the earlier run's id and the path of its entry in the registry.
	EngineUnreachable = "engine_unreachable"
	// WorkspaceSharedWithBuild is a walled run's join with a read-only workspace whose
	// working directory is, contains or lies inside a place the run's build join could
	// write: its workspace or one of its writable mounts. Its names are the working
	// directory and that place, in that order.
	WorkspaceSharedWithBuild = "workspace_shared_with_build"
	// CredentialConflict is two credentials, or two apply items of one, that claim one
	// host where one has no paths or their paths overlap. Its names are the credentials'
	// names, one when both items are of one credential.
	CredentialConflict = "credential_conflict"
)

// Decides reports whether Forager decides the code, one of this package's: a
// refusal of the run's own configuration rather than of an answer of the server's.
func Decides(code string) bool {
	switch code {
	case RunConfigurationInvalid, ToolUnknown, ImageUnknown, ImageNotAllowed, ImageUserRoot, ImageMissing,
		ImageAccessDenied, ImageRateLimited, ImageRegistryUnreachable, VariableReserved, PlaceholderConflict, ModelKeyMissing, MountContainsForagerFiles, MountModeConflict, MountTargetConflict, MountSharedWithRun,
		MountThroughLink, EngineUnreachable, WorkspaceSharedWithBuild, CredentialConflict:
		return true
	}
	return false
}

// ImageWithoutDocker is a join that asks for a Docker daemon, session.SessionSpec.Docker,
// or a start of the app container, session.Run.StartApp, in a run whose image has no
// Docker: its name is the run's image. Forager decides it
// before the join request and writes nothing, so it is in no event and is not one of
// [Decides].
const ImageWithoutDocker = "image_without_docker"

// RunIDUsed is the link's run request whose run_id already names a run at this
// gateway: the session chooses the run id, and the gateway takes only an unused one. It
// is also the server's signed 409 to a run's registration whose run id it accepted from
// another node, even with the same bytes, or with other bytes. It has no names. A run_id that is not a
// canonical lower-case UUID is invalid_request.
const RunIDUsed = "run_id_used"

// GatewayDecides reports whether a gateway decides the code, a refusal of what the
// session sends in its run request: run_id_used. Forager does not decide it, so
// [Decides] reports false for it.
func GatewayDecides(code string) bool { return code == RunIDUsed }

// New is a refusal with the code, the names, sorted and each once, and the reason
// written as fmt writes it, as its Detail. It is an [*accesskey.Refusal], the one type
// of a run that does not start whatever decided it.
func New(code string, names []string, format string, a ...any) *accesskey.Refusal {
	var sorted []string
	if len(names) > 0 {
		sorted = slices.Clone(names)
		slices.Sort(sorted)
		sorted = slices.Compact(sorted)
	}
	return &accesskey.Refusal{Code: code, Names: sorted, Detail: fmt.Sprintf(format, a...)}
}

// Shown are names as a refusal lists them: each that contains an access key secret, a run
// key, a run code or an enrolment code, [accesskey.ContainsSecret], is its phrase,
// [accesskey.ShownName] unquoted, since a refusal's names reach its text and the answer
// that contains it. [New] lists a phrase once, even when two names become that phrase.
// Nil when names is empty.
func Shown(names ...string) []string {
	var out []string
	for _, n := range names {
		out = append(out, accesskey.ShownName(n, false))
	}
	return out
}

// ByGateway is the refusal [New] makes, decided by a gateway: its From is
// [accesskey.FromGateway].
func ByGateway(code string, names []string, format string, a ...any) *accesskey.Refusal {
	r := New(code, names, format, a...)
	r.From = accesskey.FromGateway
	return r
}

// WallRequired is the gateway's link's code, and the link's alone, of a run without a
// wall whose policy in force selects what needs one: a 403 from the gateway whose names
// are tools and paths, each one the policy selects, image=<name>, or session_secrets,
// for a run configuration with session secrets. A credential needs no wall. It is not one
// of [Decides], so a session never posts it: the session turns it back into the error it
// gives today, [NeedsWall]. A gateway whose server accepted the run writes it in its
// dev.qory.run.refused.
const WallRequired = "wall_required"

// NeedsWall is a run without a wall whose policy selects what needs one, with the names
// of [WallRequired]: tools and paths, each one the policy selects, image=<name> for an
// image it selects, and session_secrets for a run configuration with session secrets.
// Its Error starts with the fix for tools and paths, and for session secrets without
// tools or paths, and is the image's text, word for word as it has always been, for an
// image alone.
type NeedsWall struct {
	Names []string
}

func (e *NeedsWall) Error() string {
	if slices.Contains(e.Names, "session_secrets") && !slices.Contains(e.Names, "tools") && !slices.Contains(e.Names, "paths") {
		return "run it with a wall: the run configuration has session secrets, which reach only the containers of a walled run"
	}
	for _, n := range e.Names {
		if image, ok := strings.CutPrefix(n, "image="); ok && len(e.Names) == 1 {
			return fmt.Sprintf("the policy selects the image %s, which needs a wall: without one the runtime is this machine's process", accesskey.ShownName(image, !accesskey.IsNamePhrase(image)))
		}
	}
	return "run it with a wall: the policy selects tools or has path rules, and without a wall a program that ignores the proxy is bound by neither"
}
