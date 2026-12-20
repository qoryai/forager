package session

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/session/internal/runfile"
	"github.com/qoryai/forager/session/runtimes"
)

// maxResumeTranscript is the largest transcript the session reads, [server.MaxTranscript].
var maxResumeTranscript = server.MaxTranscript

// resumeWait is how long the session waits for the transcript.
const resumeWait = 10 * time.Minute

// resumeLaunch is the launch of a session that resumes the runtime session of the paused
// run of the run answer's resume, with the outcome restored; or launch as it is, with
// the outcome of a failed resume, not_restored with its fix and cause, whose two lines
// the session writes on stderr once its dev.qory.session.started is written. Only the
// run's first session whose runtime has resume tries; a session before it whose runtime,
// named runtime, has no resume gets not_restored, and a later session the zero outcome,
// for no dev.qory.session.resume. A run answer with no resume is not_asked. It reads
// the transcript over the gateway's link, [server.Link.Transcript], which on the local
// link is GET /v1/run-configuration/<run_id>/transcript, writes the bytes before the
// launch starts, and adds the descriptor's resume.args to launch, {session_id} replaced
// by resume.session_id, at [resumePlace]: right after the first argument equal to the
// descriptor's resume.after, or at the end ([resumeAt]).
//
// Without a wall the session writes the bytes at resume.path: below the runtime's home,
// HOME of env, the launch's environment, or the user's home when that is empty, where
// the session reads the transcript ([Run.newSessionTranscript]); or at an absolute
// resume.path. It makes each missing directory, mode 0700, and replaces the file, mode
// 0600, through any symbolic link above it. No home for a resume.prefix that starts with
// ~/, and a write that fails, are a failed resume.
//
// Behind a wall, root is where the session reads the transcript: its transcript
// directory, which the wall binds at resume.prefix inside, or the writable mount whose
// place contains an absolute resume.prefix. The session writes the bytes there, at the run
// configuration's resume.path below resume.prefix, before the agent's container starts
// ([writeBeneath]). A resume.session_id not of [sessionIDShape], or that matches
// another in all but case ([caseClash], [Run.claimID]), is a failed resume, and so is
// a walled session with no transcript directory, root's dir empty, with root's
// unbound as the fix and the cause when it has one. With a wall or without one, a
// resume.path that does not match the descriptor's resume.path with resume.session_id,
// {cwd_slug} any slug, is a failed resume. A resume.prefix that starts with ~/ is
// below the runtime's home, and an absolute one is that path.
//
// rs is the runtime's resume, nil for none, with resume.home_var resolved ([resumeOf]).
// For a descriptor with home_var, resume.path is the paused run's absolute path, below
// that run's value of the variable: the session restores the file at the same names
// below this session's resolved resume.prefix ([sessionResume.moved]), and a
// resume.path that has no such names is a failed resume. A home_var with no usable
// value, rs.unset, is a failed resume, with its fix and cause.
//
// A restore also returns the [restored] transcript: the session reads the transcript
// the resumed runtime appends to at resume.path, under the paused run's slug, and the
// session takes the arguments off again when the enclosure binds no transcript
// directory ([wall.TranscriptChecker]).
//
// check gets the place in launch's arguments where the resume arguments go, and those
// arguments, before the transcript is fetched: its error is the error of the join, as
// for arguments that set a setting the session passes only once the resume arguments
// are among them.
func (r *Run) resumeLaunch(ctx context.Context, runtime string, rs *sessionResume, walled bool, root transcriptRoot, env []string, launch runtimes.Launch, check func(at int, added []string) error) (runtimes.Launch, resumeOutcome, *restored, error) {
	failed := func(fix, cause string) (runtimes.Launch, resumeOutcome, *restored, error) {
		return launch, notRestored(fix, cause), nil, nil
	}
	switch {
	case r.answer.Resume == nil:
		return launch, resumeOutcome{state: event.ResumeNotAsked}, nil, nil
	case r.resumeTried:
		return launch, resumeOutcome{}, nil, nil
	case rs == nil:
		return failed("Use a runtime that can resume a conversation", fmt.Sprintf("the runtime %s has no resume", accesskey.ShownName(runtime, false)))
	}
	// want is a copy: a resume.path below another run's home_var moves below this
	// session's, and the run answer stays as the gateway sent it.
	want := *r.answer.Resume
	r.resumeTried = true
	if u := rs.unset; u != nil {
		return failed(u.Fix, u.Cause)
	}
	checkPath := "Check resume.path in the run configuration"
	moved, ok := rs.moved(want.Path)
	if !ok {
		return failed(checkPath, rs.notMoved(want.Path))
	}
	want.Path = moved
	rel, ok := strings.CutPrefix(want.Path, leadOf(rs.Prefix))
	if !ok || !strings.HasPrefix(want.Path, rs.Prefix) || len(want.Path) == len(rs.Prefix) || dotted(rel) {
		return failed(checkPath, fmt.Sprintf("its path %s lies outside %s", want.Path, rs.Prefix))
	}
	// The session id goes into the runtime's arguments: one that starts with - would be
	// read as an option. Behind a wall it must also have [sessionIDShape], below.
	if strings.HasPrefix(want.SessionID, "-") {
		return failed("Check resume.session_id in the run configuration", fmt.Sprintf("its session id %s starts with -, so the runtime would read it as an option", accesskey.ShownName(want.SessionID, false)))
	}
	args := make([]string, len(rs.Args))
	for i, a := range rs.Args {
		args[i] = strings.ReplaceAll(a, "{session_id}", want.SessionID)
	}
	at, ok := resumePlace(launch.Args, rs.Resume)
	if !ok {
		return failed(fmt.Sprintf("Put the prompt as the launch's last argument, after %s", rs.After),
			fmt.Sprintf("the launch has no argument after %s, and resume.place %s puts resume.args before the last one", rs.After, rs.Place))
	}
	below := strings.TrimPrefix(want.Path, rs.Prefix)
	if walled {
		if root.dir == "" {
			if u := root.unbound; u != nil {
				return failed(u.Fix, u.Cause)
			}
			return failed("Use a runtime whose resume.prefix is a directory below the runtime's home, or an absolute one", "the session has no transcript directory behind the wall")
		}
		if !safeSessionID(want.SessionID) {
			return failed("Check resume.session_id in the run configuration", fmt.Sprintf("its session id %s is not 1 to %d letters, digits, - or _, starting with a letter or digit", accesskey.ShownName(want.SessionID, false), maxSessionID))
		}
	}
	// base is the directory without a wall that rel lies below: the runtime's home, or /.
	base := "/"
	if !walled && leadOf(rs.Prefix) == "~/" {
		if base = launchHome(env); base == "" {
			return failed("Set HOME for the runtime", "the runtime has no home, so the session has no place to restore the transcript")
		}
	}
	if pattern := newPathPattern(strings.TrimPrefix(rs.Path, rs.Prefix), want.SessionID, "", true); !pattern.matches(below) {
		return failed(checkPath, fmt.Sprintf("its path %s does not match %s%s, with {cwd_slug} a slug", r.answer.Resume.Path, rs.prefix, pattern.shown))
	}
	// On a case-insensitive transcript directory, the restored file would replace a
	// file whose session id differs only in case ([caseClash]).
	if walled {
		other := r.claimID(want.SessionID, want.Path)
		if other == "" {
			rel, err := caseClash(root.dir, root.under, strings.TrimPrefix(rs.Path, rs.Prefix), want.SessionID, "", true)
			if errors.Is(err, errTooManyEntries) {
				return failed(tooManyEntriesFix(rs.Prefix), fmt.Sprintf("the search below %s for transcripts of the session id %s in all but case listed more", rs.Prefix, accesskey.ShownName(want.SessionID, false)))
			}
			if err != nil {
				return failed("Check the session's transcript directory "+pathShown(root.dir), fmt.Sprintf("the search below %s for transcripts of the session id %s in all but case failed: %s", rs.Prefix, accesskey.ShownName(want.SessionID, false), accesskey.ShownError(err).Error()))
			}
			if rel != "" {
				other = rs.Prefix + rel
			}
		}
		if other != "" {
			return failed(caseClashFix, fmt.Sprintf("its session id %s matches transcript %q in all but case", accesskey.ShownName(want.SessionID, false), shownClash(other)))
		}
	}
	if err := check(at, args); err != nil {
		return launch, resumeOutcome{}, nil, err
	}
	b, err := r.fetchTranscript(ctx)
	if err != nil {
		return failed(fetchFix(want.RunID), err.Error())
	}
	if walled {
		if err := writeBeneath(root.dir, path.Join(root.under, below), b); err != nil {
			return failed("Check the session's transcript directory "+pathShown(root.dir), fmt.Sprintf("the write to %s failed: %s", want.Path, accesskey.ShownError(err).Error()))
		}
	} else if err := writeUnwalled(base, rel, b); err != nil {
		// The cause has resume.path, not the path on this machine, so the user's home
		// stays out of the line.
		fix := "Check that HOME of the runtime is writable"
		if leadOf(rs.Prefix) == "/" {
			fix = "Check that " + pathShown(path.Dir(want.Path)) + " is writable"
		}
		return failed(fix, fmt.Sprintf("the write to %s failed: %s", want.Path, accesskey.ShownError(withoutPath(err)).Error()))
	}
	launch.Args = slices.Concat(launch.Args[:at], args, launch.Args[at:])
	return launch, resumeOutcome{state: event.ResumeRestored}, &restored{sessionID: want.SessionID, rel: rel, args: args, after: len(launch.Args) - at - len(args)}, nil
}

// writeUnwalled writes b as the transcript at rel below base, without a wall: it makes each
// missing directory of rel, mode 0700, and replaces the file, mode 0600, through any
// symbolic link above the file ([runfile.Replace]).
func writeUnwalled(base, rel string, b []byte) error {
	p := filepath.Join(base, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return runfile.Replace(p, b, 0o600)
}

// withoutPath is err of a file operation without the path in its text, the error of the
// system call alone.
func withoutPath(err error) error {
	var pe *fs.PathError
	var le *os.LinkError
	switch {
	case errors.As(err, &pe):
		return pe.Err
	case errors.As(err, &le):
		return le.Err
	}
	return err
}

// resumedArgs is base, a launch's arguments before the n settings arguments of
// [configArgs] go in front of them, with added inserted at at, a place in the
// arguments with the settings arguments; in front of base when at lies among those.
func resumedArgs(base []string, n, at int, added []string) []string {
	i := min(max(at-n, 0), len(base))
	return slices.Concat(base[:i], added, base[i:])
}

// restored is the transcript a session restored: sessionID is resume.session_id; rel
// is resume.path relative to the runtime's home, such as
// .claude/projects/<slug of the paused run>/<session id>.jsonl, or to / for an absolute
// one, the file the resumed runtime appends to; args are the arguments the session added
// to the launch, and after the count of the launch's arguments that follow them, 0 when
// args are last.
type restored struct {
	sessionID string
	rel       string
	args      []string
	after     int
}

// resumeAt is where the resume arguments go in args, a launch's arguments: right after
// the first one equal to after, or at the end when after is empty or no argument
// equals it.
func resumeAt(args []string, after string) int {
	if after != "" {
		if i := slices.Index(args, after); i >= 0 {
			return i + 1
		}
	}
	return len(args)
}

// resumePlace is where the resume arguments of r go in args, a launch's arguments,
// and true. For resume.place before_last, that is right before the first -- after
// the first argument equal to r.After, or else right before the last argument, the
// prompt: false when no argument follows one equal to r.After, or none equals it.
// Otherwise it is [resumeAt].
func resumePlace(args []string, r runtimes.Resume) (int, bool) {
	if r.Place != runtimes.PlaceBeforeLast {
		return resumeAt(args, r.After), true
	}
	i := slices.Index(args, r.After)
	if i < 0 || i == len(args)-1 {
		return 0, false
	}
	if j := slices.Index(args[i+1:], "--"); j >= 0 {
		return i + 1 + j, true
	}
	return len(args) - 1, true
}

// fetchFix is the fix of a resume whose read of the transcript of run runID failed.
func fetchFix(runID string) string {
	return "Check that Qory Apiary has the transcript of run " + runID
}

// resumeOutcome is what a session's resume came to, the data of its
// dev.qory.session.resume: state, one of event.ResumeRestored, ResumeNotRestored and
// ResumeNotAsked, and with not_restored the fix and the cause of the two lines of a
// failed resume ([resumeFailed]). The zero outcome, of a later session of a run whose
// earlier session tried, writes no event.
type resumeOutcome struct {
	state, fix, cause string
}

// notRestored is the outcome of a failed resume with fix and cause.
func notRestored(fix, cause string) resumeOutcome {
	return resumeOutcome{state: event.ResumeNotRestored, fix: fix, cause: cause}
}

// line is the two lines of a failed resume the session writes on stderr; empty for an
// outcome other than not_restored.
func (o resumeOutcome) line() string {
	if o.state != event.ResumeNotRestored {
		return ""
	}
	return resumeFailed(o.fix, o.cause)
}

// maxResumeText is the most bytes of fix and of cause in dev.qory.session.resume.
const maxResumeText = 2048

// resumeData is the data of the dev.qory.session.resume of session n with outcome o:
// fix and cause go through neutral and the run's masker, as the stderr line does, and
// are cut to [maxResumeText] bytes at the end of a character.
func (r *Run) resumeData(n int, o resumeOutcome, neutral func(string) string) map[string]any {
	data := map[string]any{"session": n, "state": o.state}
	if o.state == event.ResumeNotRestored {
		data["fix"], _ = cutString(r.masker.Replace(neutral(o.fix)), maxResumeText)
		data["cause"], _ = cutString(r.masker.Replace(neutral(o.cause)), maxResumeText)
	}
	return data
}

// resumeFailedFirst is the first line of a resume that failed.
const resumeFailedFirst = "This run starts without its earlier conversation, which could not be restored."

// resumeFailed is the two lines of a resume that failed: [resumeFailedFirst], then fix,
// the change that lets it resume, a colon and cause.
func resumeFailed(fix, cause string) string {
	return resumeFailedFirst + "\n" + resumeFailedFix(fix, cause)
}

// resumeFailedFix is the second line of [resumeFailed].
func resumeFailedFix(fix, cause string) string {
	return fix + ": " + cause
}

// fetchTranscript reads the transcript of the paused run over the gateway's link. An
// answer other than 200, an empty transcript or one over [maxResumeTranscript] is an
// error, whose text starts with what happened.
func (r *Run) fetchTranscript(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, resumeWait)
	defer cancel()
	b, err := r.link.Transcript(ctx, r.disc.Run.URL, r.id, maxResumeTranscript)
	var ref *accesskey.Refusal
	var se *server.StatusError
	switch {
	case errors.As(err, &ref):
		return nil, fmt.Errorf("the gateway returned %d %s to the transcript request", ref.Status, accesskey.ShownValue(ref.Code, false))
	case errors.As(err, &se):
		return nil, fmt.Errorf("the gateway returned %d to the transcript request", se.Status)
	case err != nil:
		return nil, accesskey.ShownError(err)
	case len(b) == 0:
		return nil, errors.New("the gateway returned an empty transcript")
	}
	return b, nil
}
