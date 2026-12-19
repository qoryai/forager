package refusal

import (
	"slices"
	"strings"
	"testing"

	"github.com/qoryai/forager/accesskey"
)

// TestDeciders pins who decides each code: Forager decides its own and none of a
// gateway's, and a gateway decides its own and none of Forager's.
func TestDeciders(t *testing.T) {
	forager := []string{
		RunConfigurationInvalid, ToolUnknown, ImageUnknown, ImageNotAllowed, ImageUserRoot, ImageMissing,
		ImageAccessDenied, ImageRateLimited, ImageRegistryUnreachable,
		VariableReserved, PlaceholderConflict, ModelKeyMissing, MountContainsForagerFiles, MountModeConflict, MountTargetConflict, MountSharedWithRun,
		MountThroughLink, EngineUnreachable, WorkspaceSharedWithBuild, CredentialConflict,
	}
	gateway := []string{RunIDUsed}
	for _, code := range forager {
		if !Decides(code) || GatewayDecides(code) {
			t.Errorf("%s: Decides %v, GatewayDecides %v; want true, false", code, Decides(code), GatewayDecides(code))
		}
	}
	for _, code := range gateway {
		if Decides(code) || !GatewayDecides(code) {
			t.Errorf("%s: Decides %v, GatewayDecides %v; want false, true", code, Decides(code), GatewayDecides(code))
		}
	}
	if Decides("run_closed") || GatewayDecides("run_closed") {
		t.Error("run_closed is the gateway's 410 to a run already ended, no refusal of a run; want neither to decide it")
	}
	for _, code := range []string{"run_credential_refused", "target_differs_from_credential", "differs_from_credential"} {
		if Decides(code) || GatewayDecides(code) {
			t.Errorf("%s is a reserved old code no one decides any more", code)
		}
	}
}

// TestByGateway pins that New leaves From empty, a session's refusal, and ByGateway
// sets it to gateway, with the same code, names, detail and text.
func TestByGateway(t *testing.T) {
	s := New(RunIDUsed, []string{"b", "a", "b"}, "run %s", "r1")
	g := ByGateway(RunIDUsed, []string{"b", "a", "b"}, "run %s", "r1")
	if s.From != "" || g.From != accesskey.FromGateway {
		t.Errorf("From: New %q, ByGateway %q", s.From, g.From)
	}
	if g.Code != s.Code || g.Detail != s.Detail || !slices.Equal(g.Names, []string{"a", "b"}) || g.Error() != s.Error() {
		t.Errorf("ByGateway %+v, New %+v", g, s)
	}
}

// TestNeedsWallSaysWhatARunAlwaysSaid pins the text of a run without a wall whose policy
// selects what needs one, rebuilt from the link's names word for word: the fix for
// tools and path rules first, the fix for session secrets without them, and the image's
// text for an image alone.
func TestNeedsWallSaysWhatARunAlwaysSaid(t *testing.T) {
	const selects = "run it with a wall: the policy selects tools or has path rules, and without a wall a program that ignores the proxy is bound by neither"
	for names, want := range map[string]string{
		"tools":                      selects,
		"paths":                      selects,
		"tools,paths":                selects,
		"tools,image=base":           selects,
		"tools,session_secrets":      selects,
		"session_secrets":            "run it with a wall: the run configuration has session secrets, which reach only the containers of a walled run",
		"image=base,session_secrets": "run it with a wall: the run configuration has session secrets, which reach only the containers of a walled run",
		"image=base":                 `the policy selects the image "base", which needs a wall: without one the runtime is this machine's process`,
		// A name the gateway's link sends as its phrase prints as the image's phrase does.
		"image=qrk_FAKE":                          `the policy selects the image (a name that contains a run key), which needs a wall: without one the runtime is this machine's process`,
		"image=(a name that contains a run key)":  `the policy selects the image (a name that contains a run key), which needs a wall: without one the runtime is this machine's process`,
		"image=QECR_FAKE":                         `the policy selects the image (a name that contains a run code), which needs a wall: without one the runtime is this machine's process`,
		"image=(a name that contains a run code)": `the policy selects the image (a name that contains a run code), which needs a wall: without one the runtime is this machine's process`,
	} {
		if got := (&NeedsWall{Names: strings.Split(names, ",")}).Error(); got != want {
			t.Errorf("%s: %s", names, got)
		}
	}
}

// TestShownListsAPhraseForASecret pins Shown: a name that contains qak_, qrk_, qecr_,
// qecn_, qecp_, qecg_, qeci_, qecd_ or qecm_ in any case is its phrase, a clean name is
// as it is, and New lists a phrase once, even when two names become that phrase.
func TestShownListsAPhraseForASecret(t *testing.T) {
	got := New(RunConfigurationInvalid, Shown("x-qak_one", "model", "QAK_two", "qrk_three", "QECR_four", "qecr_five", "qecn_six", "QeCp_seven", "qecg_eight", "QECI_nine", "QeCd_ten", "qEcM_eleven"), "refused").Names
	want := []string{"(a name that contains a run code)", "(a name that contains a run key)", "(a name that contains an access key secret)", "(a name that contains an enrolment code)", "model"}
	if !slices.Equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}
	if Shown() != nil {
		t.Error("Shown() is not nil")
	}
}
