package session

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/session/runtimes"
)

// TranscriptChunk is the most bytes of the masked transcript one
// dev.qory.session.transcript contains: 32 KiB before the base64 encoding.
const TranscriptChunk = 32 << 10

// userHome is the home of the user the session runs as; a test sets another.
var userHome = os.UserHomeDir

// transcriptPoll is how often the session reads what the runtime appended to its
// transcript while the runtime runs, unless the join's spec sets another interval.
const transcriptPoll = time.Second

// transcript sends the file in which a runtime with resume writes its session, as
// dev.qory.session.transcript events: whole lines as the runtime appends them, each
// masked whole, cut into chunks of at most [TranscriptChunk] bytes. Each read is of the
// bytes appended since the last one; the bytes after the last newline wait for the
// rest of their line. A line over [maxTranscriptLine] bytes, and a file over
// [maxTranscript] bytes, stop the transcript with one line. home is the
// directory on this machine that stands for ~, the runtime's home, or / for a
// resume.Prefix that is absolute. The file's path comes
// from the first hook input that contains resume.PathFrom, when the descriptor sets
// one, and until then from resume.Path with the runtime's session id and the slug of
// its working directory. A resume.Path with a * is a pattern: each read searches for
// the file until one matches ([findMatches]), and more than one writes one line and
// sends nothing. The session reads no path outside resume.Prefix or with a .. segment.
// Without a wall it reaches resume.Prefix under the home through any symbolic link, and
// reads no path with a symbolic link among the names below resume.Prefix.
//
// Behind a wall, root is the session's transcript directory, which the wall binds at
// resume.Prefix inside, or the path on this machine of the writable mount whose place
// holds an absolute resume.Prefix, with under the names from root down to
// resume.Prefix; home is empty. The file's path is resume.Path below resume.Prefix
// alone, whatever a hook input contains, the session id of [sessionIDShape] and no
// other id of the run or of a transcript there in all but case ([transcript.clashes]),
// and the file is read as [readBeneath] reads it. A session id of another shape or
// that matches another in all but case, or a file the session does not read, writes
// one line, and nothing more is sent. Its methods may be called from any goroutine.
type transcript struct {
	resume runtimes.Resume
	home   string
	root   string
	under  string
	// slug is the runtime's working directory with every character other than an
	// ASCII letter or digit replaced by -.
	slug string
	// mask replaces the run's secrets and a hidden harness's text in one line.
	mask func(string) string
	// send writes one dev.qory.session.transcript's data, without session; line writes
	// one dev.qory.run.log line of the session on stderr.
	send func(data map[string]any)
	line func(string)
	// claim, behind a wall, records a session id the transcript's path has, with that
	// path, and returns the path of the run's transcript whose id equals it in all but
	// case ([Run.claimID]); nil in tests that build a transcript alone.
	claim func(id, shown string) string

	mu sync.Mutex
	// sessionID is the runtime's session id; rel is the file's path relative to home,
	// without its lead ([leadOf]), fromHook true once a hook input set it. pattern is the path of a resume.path with
	// a *, which each read searches for until one file matches, while rel is empty;
	// nil otherwise.
	sessionID string
	rel       string
	fromHook  bool
	pattern   *pathPattern
	// restored is true for the session that restored a paused run's transcript: rel is
	// the restored file's, whatever a hook input or the working directory shows, and
	// warned is true once a hook input had the path of another file.
	restored bool
	warned   bool
	// read is the bytes of the file read so far; partial is the part of them after the
	// last newline, not sent yet, at most [maxTranscriptLine] bytes; sent is the masked bytes sent: the next chunk's offset.
	// seen is true once a read found the file. ended is true once the file became
	// shorter than read, or once finish ran: nothing more is sent.
	read    int64
	partial []byte
	sent    int64
	seen    bool
	ended   bool
	// bases is the module's baseline of a runtime with result: exit, nil before
	// [transcript.baseline]; baseFailed is the line of a baseline that failed, empty
	// otherwise.
	bases      runtimes.Baseline
	baseFailed string
	// hooks, when not nil, gets each open of a file of [launchFiles], each read of its
	// first bytes and each fstatat of a search; a test counts them or changes the file
	// there. Nil outside tests.
	hooks *fileHooks
	// progress, when not nil, is called on each read that finds the file grown, and on
	// each read that finds another transcript of the session grown ([transcript.watch]).
	// It is set before start. sizes is the size of each file the last watch found, nil
	// before the first; only the goroutine of start reads and writes it.
	// subagentsBefore is the state of each file a resume.subagent_path without
	// {session_id} matched before the launch, nil for none or when that search failed;
	// it is set before start.
	progress        func()
	sizes           map[string]int64
	subagentsBefore map[string]runtimes.FileState
	// quiet, when not nil, reports whether half of the inactivity limit passed with no
	// progress; it is set with progress. uncapped is true once a watch listed more than
	// [maxFindEntries] entries, and watchWrote once a watch wrote its line; only the
	// goroutine of start reads and writes them.
	quiet      func() bool
	uncapped   bool
	watchWrote bool
	// sessionFiles, when not nil, reads the session files of the launch's agents on
	// each tick too. It is set before start.
	sessionFiles *sessionFiles
}

// maxTranscriptLine is the longest line of a transcript the session sends, 8 MiB: the
// most it keeps in memory of a line whose newline the runtime has not written yet.
const maxTranscriptLine = 8 << 20

// newTranscript returns the transcript of a runtime with resume rs whose home on this
// machine is home and whose working directory is cwd.
func newTranscript(rs runtimes.Resume, home, cwd string, mask func(string) string, send func(map[string]any), line func(string)) *transcript {
	return &transcript{resume: rs, home: home, slug: cwdSlug(cwd), mask: mask, send: send, line: line}
}

// newWalledTranscript returns the transcript of a walled runtime with resume rs whose
// transcript lies below the directory root on this machine, at the names under and then
// below resume.prefix, and whose working directory inside is cwd.
func newWalledTranscript(rs runtimes.Resume, root, under, cwd string, mask func(string) string, send func(map[string]any), line func(string)) *transcript {
	return &transcript{resume: rs, root: root, under: under, slug: cwdSlug(cwd), mask: mask, send: send, line: line}
}

// leadOf is how a transcript's path under resume.prefix starts: / for an absolute
// prefix, and ~/, the runtime's home, otherwise.
func leadOf(prefix string) string {
	if strings.HasPrefix(prefix, "/") {
		return "/"
	}
	return "~/"
}

// lead is [leadOf] of the transcript's resume.prefix.
func (t *transcript) lead() string { return leadOf(t.resume.Prefix) }

// prefix is resume.prefix without its lead: the place of rel's first names.
func (t *transcript) prefix() string { return strings.TrimPrefix(t.resume.Prefix, t.lead()) }

// shownPath is the file's path as dev.qory.session.transcript has it, the lead and rel.
func (t *transcript) shownPath() string { return t.lead() + t.rel }

// resumeArgsKept is the error of a session whose wall binds no transcript directory and
// whose launch does not have the resume arguments the session added where it added
// them: fix, then cause, then the guard, which only a defect in Forager reaches.
func resumeArgsKept(fix, cause string) string {
	return fix + ", then continue the paused run again: " + cause + ". The session cannot take the resume arguments off the launch, because the launch has other arguments where they were added, which only a defect in Forager causes"
}

// noResume is the line of a transcript that a continuation cannot resume from: fix, the
// change that lets it, then what follows, then cause.
func noResume(fix, cause string) string {
	return fix + ". A continuation of this run starts the runtime without a resume: " + cause
}

// restore fixes the file to the restored transcript rel, resume.path without its lead,
// and the session id to id: the resumed runtime appends to that file, under the
// paused run's slug, so the session sends the whole file from offset 0, the restored
// lines first. A path the session does not read leaves the transcript with no path.
func (t *transcript) restore(id, rel string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(id) > maxSessionID || (t.root != "" && !safeSessionID(id)) {
		return
	}
	t.sessionID, t.restored, t.fromHook = id, true, true
	t.setPath(rel)
}

// sameRestored checks p, the path of resume.PathFrom of a hook input, against the
// restored file: a file of another name writes one line, once, and the session goes on
// reading the restored one. Only the name, <session id>.jsonl, is compared: Claude Code
// 2.1.316 resumed in another working directory sends the path under that directory's
// slug and appends to the restored file all the same. Call it with mu locked.
func (t *transcript) sameRestored(p string) {
	if path.Base(p) == path.Base(t.rel) || t.warned || t.rel == "" {
		return
	}
	t.warned = true
	t.line(fmt.Sprintf("Check that the runtime resumes from %s. The session reads the restored transcript there, and %s of the hook input is %q", t.shownPath(), t.resume.PathFrom, accesskey.ShownValue(p[:min(len(p), 256)], false)))
}

// walledID takes id as the session id of a walled runtime, once: an id of
// [sessionIDShape] that matches no other in all but case ([transcript.clashes]) sets
// the path, resume.path with id and the slug, below the transcript directory, or its
// pattern when resume.path has a *; another id writes one line, and nothing is sent.
// Call it with mu locked.
func (t *transcript) walledID(id string) {
	if t.sessionID != "" || t.ended {
		return
	}
	if !safeSessionID(id) {
		t.ended = true
		// The agent chooses the id: the line has at most its first 64 bytes, quoted, so
		// no newline in it starts another line.
		t.line(noResume(fmt.Sprintf("Use a runtime whose session ids are 1 to %d letters, digits, - or _, starting with a letter or digit", maxSessionID), fmt.Sprintf("the runtime's session id %q has another shape, so the session reads no transcript", accesskey.ShownName(id[:min(len(id), 64)], false))))
		return
	}
	below := strings.TrimPrefix(t.resume.Path, t.resume.Prefix)
	if t.clashes(id, below) {
		t.ended = true
		return
	}
	t.sessionID = id
	if strings.Contains(below, "*") {
		t.pattern = newPathPattern(below, id, t.slug, false)
		return
	}
	t.setPath(t.prefix() + strings.NewReplacer("{session_id}", id, "{cwd_slug}", t.slug).Replace(below))
}

// clashes reports whether id, a session id of [sessionIDShape], equals in all but case
// another session id of the run ([Run.claimID]) or the id of a file below
// resume.prefix that below, resume.path under the prefix, matches ([caseClash]), and
// then writes one line. A search that fails writes one line too, and also reports
// true: the session cannot tell. Call it with mu locked.
func (t *transcript) clashes(id, below string) bool {
	other := ""
	if t.claim != nil {
		other = t.claim(id, t.resume.Prefix+newPathPattern(below, id, t.slug, false).shown)
	}
	if other == "" {
		rel, err := caseClash(t.root, t.under, below, id, t.slug, false)
		shown := t.resume.Prefix + foldedPattern(below, id, t.slug, false).shown
		switch {
		case errors.Is(err, errTooManyEntries):
			t.line(tooManyEntries(t.resume.Prefix, shown))
			return true
		case err != nil:
			t.line(noResume("Make the runtime's transcript directories readable to the session", fmt.Sprintf("the search for %s in all but case failed, so the session reads no transcript: %s", shown, accesskey.ShownError(err).Error())))
			return true
		case rel != "":
			other = t.resume.Prefix + rel
		}
	}
	if other == "" {
		return false
	}
	t.line(fmt.Sprintf("%s. Id %q matches transcript %q in all but case.", caseClashFix, accesskey.ShownName(id, false), shownClash(other)))
	return true
}

// cwdSlug is dir with every character other than an ASCII letter or digit replaced by
// -: /workspace becomes -workspace.
func cwdSlug(dir string) string {
	b := []byte(dir)
	for i, c := range b {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9') {
			b[i] = '-'
		}
	}
	return string(b)
}

// record reads a record of the runtime: a hook input's resume.PathFrom, which sets the
// file's path, and its session_id; and dev.qory.runtime.started's session_id, which
// sets the path from resume.Path while no hook input set it.
func (t *transcript) record(rec runtimes.Record) {
	if rec.Source != runtimes.SourceHooks {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if p, ok := t.resume.PathIn(rec.Record); ok && t.restored {
		t.sameRestored(p)
		return
	}
	if t.root != "" {
		if id, ok := t.resume.SessionIDIn(rec.Record); ok {
			t.walledID(id)
		}
		return
	}
	if id, ok := t.resume.SessionIDIn(rec.Record); ok && t.sessionID == "" && len(id) <= maxSessionID {
		t.sessionID = id
	}
	p, ok := t.resume.PathIn(rec.Record)
	if !ok || t.fromHook {
		return
	}
	t.fromHook = true
	rel, ok := strings.CutPrefix(p, strings.TrimSuffix(t.home, "/")+"/")
	if !ok {
		rel = ""
	}
	if !t.setPath(rel) {
		t.line(noResume("Keep the runtime's transcript below "+t.resume.Prefix, fmt.Sprintf("the session reads no transcript outside %s, and %s of the hook input is %s", t.resume.Prefix, t.resume.PathFrom, p)))
	}
}

// started reads the runtime's session id from its dev.qory.runtime.started.
func (t *transcript) started(sessionID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.root != "" {
		t.walledID(sessionID)
		return
	}
	if t.sessionID == "" && len(sessionID) <= maxSessionID {
		t.sessionID = sessionID
	}
	if t.rel == "" && t.pattern == nil && !t.fromHook && t.sessionID != "" {
		if strings.Contains(t.resume.Path, "*") {
			t.pattern = newPathPattern(strings.TrimPrefix(t.resume.Path, t.resume.Prefix), t.sessionID, t.slug, false)
			return
		}
		p := strings.NewReplacer("{session_id}", t.sessionID, "{cwd_slug}", t.slug).Replace(t.resume.Path)
		if !t.setPath(strings.TrimPrefix(p, t.lead())) {
			t.line(noResume("Keep the runtime's transcript below "+t.resume.Prefix, fmt.Sprintf("the session reads no transcript outside %s, and the transcript's path is %s", t.resume.Prefix, p)))
		}
	}
}

// setPath sets the file's path relative to home, without its lead, and reports whether rel is one the
// session reads: under the prefix, with no empty, . or .. segment. Otherwise the file
// has no path. A path that changes starts the file's chunks at offset 0 again. Either
// way the search of a pattern ends.
func (t *transcript) setPath(rel string) bool {
	t.pattern = nil
	prefix := t.prefix()
	ok := strings.HasPrefix(rel, prefix) && len(rel) > len(prefix) && !dotted(rel) && len(rel) <= maxTranscriptPath
	if !ok {
		rel = ""
	}
	if rel != t.rel {
		t.rel, t.read, t.sent, t.partial = rel, 0, 0, nil
	}
	return ok
}

// maxSessionID is the longest session id dev.qory.session.transcript's session_id
// contains.
const maxSessionID = runtimes.MaxSessionID

// maxTranscriptPath is the longest path relative to the home that
// dev.qory.session.transcript's path, ~/ or / and this path, can contain.
const maxTranscriptPath = 1024 - len("~/")

// dotted reports whether p has an empty, . or .. segment.
func dotted(p string) bool {
	for s := range strings.SplitSeq(p, "/") {
		if s == "" || s == "." || s == ".." {
			return true
		}
	}
	return false
}

// start reads the file every interval in a goroutine until end runs. end returns once
// that goroutine has returned, so no read of the file follows it; a second call of end
// does nothing.
func (t *transcript) start(interval time.Duration) (end func()) {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		t.run(stop, interval)
	}()
	return sync.OnceFunc(func() {
		close(stop)
		<-done
	})
}

// run reads the file every interval until stop is closed.
func (t *transcript) run(stop <-chan struct{}, interval time.Duration) {
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			t.poll(false)
			t.sessionFiles.read()
			if t.progress != nil {
				t.watch()
			}
		}
	}
}

// finish reads the file once more to its end, and sends nothing after it. Behind a
// wall, a file no read found writes one line: no transcript was sent.
func (t *transcript) finish() {
	t.poll(true)
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case t.root == "" || t.ended || t.seen:
	case t.rel != "":
		t.line(noResume("Check that the runtime writes its transcript at "+t.shownPath(), "the file does not exist, so the session sent no transcript"))
	case t.pattern != nil:
		t.line(noResume("Check that the runtime writes its transcript at "+t.resume.Prefix+t.pattern.shown, "no file matches, so the session sent no transcript"))
	}
	t.ended = true
}

// poll reads what the runtime appended since the last read, and sends the whole lines
// of it, with what an earlier read held of the first; with final, the rest of the file
// too.
func (t *transcript) poll(final bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended || t.sessionID == "" {
		return
	}
	if t.rel == "" && t.pattern != nil {
		t.find()
	}
	if t.ended || t.rel == "" {
		return
	}
	var b []byte
	var size int64
	var err error
	if t.root != "" {
		b, size, err = readBeneath(t.root, path.Join(t.under, strings.TrimPrefix(t.rel, t.prefix())), t.read)
	} else {
		b, size, err = readUnlinked(filepath.Join(t.home, t.prefix()), strings.TrimPrefix(t.rel, t.prefix()), t.read)
	}
	var refused *beneathRefused
	if errors.As(err, &refused) {
		t.ended = true
		t.line(noResume(refused.fix, fmt.Sprintf("the session reads no transcript at %s: %s", t.shownPath(), refused.why)))
		return
	}
	if err != nil {
		return
	}
	t.seen = true
	if size < t.read {
		t.ended = true
		t.line(noResume("Let the runtime only append to its transcript", fmt.Sprintf("the transcript %s became shorter than the %d bytes read", t.shownPath(), t.read)))
		return
	}
	if len(b) == 0 && !final {
		return
	}
	if len(b) > 0 && t.progress != nil {
		t.progress()
	}
	t.read += int64(len(b))
	data := b
	if len(t.partial) > 0 {
		data = append(t.partial, b...)
	}
	t.partial = nil
	if !final {
		end := bytes.LastIndexByte(data, '\n') + 1
		data, t.partial = data[:end], bytes.Clone(data[end:])
	}
	var masked []byte
	long := len(t.partial) > maxTranscriptLine
	for l := range bytes.SplitAfterSeq(data, []byte("\n")) {
		if len(l) > maxTranscriptLine {
			long = true
			break
		}
		masked = append(masked, t.mask(string(l))...)
	}
	for len(masked) > 0 {
		n := min(len(masked), TranscriptChunk)
		t.send(map[string]any{"session_id": t.sessionID, "path": t.shownPath(), "offset": t.sent, "bytes": base64.StdEncoding.EncodeToString(masked[:n])})
		t.sent += int64(n)
		masked = masked[n:]
	}
	if long {
		t.ended, t.partial = true, nil
		t.line(noResume(fmt.Sprintf("Keep each line of the transcript at most %d bytes (8 MiB)", maxTranscriptLine), fmt.Sprintf("a line of the transcript %s is longer, so the session sends no more of it", t.shownPath())))
	}
}

// find searches for the file of the pattern, the part of resume.path below
// resume.prefix: behind a wall below the transcript directory, or below the names from
// the mount's path down to resume.prefix, with no symbolic link as its name or among
// those names, listing at most [maxFindEntries] entries; without one below
// resume.prefix under the home, reached through any symbolic link, listing every
// entry. One file that matches sets the path, and more than one writes one line and
// ends the transcript. A search that fails, or finds none, is tried again at the next
// read. Call it with mu locked.
func (t *transcript) find() {
	prefix := t.prefix()
	base, start, limit, follow := t.home, prefix, 0, true
	if t.root != "" {
		base, start, limit, follow = t.root, t.under, maxFindEntries, false
	}
	shown := t.resume.Prefix + t.pattern.shown
	found, err := findMatches(base, start, t.pattern, limit, follow)
	switch {
	case errors.Is(err, errTooManyEntries):
		t.ended = true
		t.line(tooManyEntries(t.resume.Prefix, shown))
		return
	case err != nil, len(found) == 0:
		return
	case len(found) > 1:
		t.ended = true
		t.line(noResume("Keep one transcript of the runtime's session at "+shown, "more than one file matches it, so the session reads none of them"))
		return
	}
	// The agent chooses the names a * matches, and the path goes out in each
	// dev.qory.session.transcript as it is, after ~/ or /: a path with a secret, with a
	// character that is not printable or that is no UTF-8 ends the transcript, and the
	// line does not contain the path.
	rel := prefix + found[0]
	if !sendablePath(t.lead()+rel, t.mask) {
		t.ended = true
		t.line(noResume("Keep the run's secrets and characters that are not printable out of the names of the transcript's path, in UTF-8", fmt.Sprintf("the path of the file that matches %s contains a secret or a character that is not printable, or is not valid UTF-8, so the session reads no transcript", shown)))
		return
	}
	if !t.setPath(rel) {
		t.line(noResume(fmt.Sprintf("Keep the transcript's path below %s at most %d bytes", t.resume.Prefix, maxTranscriptPath), fmt.Sprintf("the path of the file that matches %s is longer", shown)))
	}
}

// tooManyEntries is the line of a search for shown, a path below prefix as a line
// shows it, that listed more than [maxFindEntries] entries.
func tooManyEntries(prefix, shown string) string {
	return noResume(tooManyEntriesFix(prefix), fmt.Sprintf("the search for %s listed more, so the session reads no transcript", shown))
}

// tooManyEntriesFix is the fix of a search below prefix that listed more than
// [maxFindEntries] entries.
func tooManyEntriesFix(prefix string) string {
	return fmt.Sprintf("Keep at most %d entries in the directories below %s that the transcript's pattern reaches", maxFindEntries, prefix)
}

// sendablePath reports whether p, a transcript's path as dev.qory.session.transcript
// contains it, goes out as it is: it is UTF-8, every character is printable
// ([unicode.IsPrint]), so no control character such as a newline or ESC, and mask,
// the run's masking of a line, leaves it unchanged.
func sendablePath(p string, mask func(string) string) bool {
	return utf8.ValidString(p) && !strings.ContainsFunc(p, func(r rune) bool { return !unicode.IsPrint(r) }) && mask(p) == p
}

// errLinked is the error of a path to the transcript through a symbolic link or to no
// regular file.
var errLinked = errors.New("the transcript's path is a symbolic link or no regular file")

// readUnlinked reads the file at rel below base from offset on, and returns its bytes
// and the file's size. A run with no wall reads with base the directory of
// resume.prefix under the home, so a symbolic link in the home's path or among the
// names of resume.prefix is followed ([openDirFollowing]). Each directory of rel below
// base opens with [openDirAt], and the file with O_NOFOLLOW and O_NONBLOCK, each by a
// descriptor of the directory above it: a symbolic link among the names below base is
// [errLinked], and a FIFO at base, at a directory or at the file fails the open at once
// instead of waiting for a writer. The open file that is no regular file is
// [errLinked], and one over [maxTranscript] bytes is [errTooLarge], as behind a wall.
func readUnlinked(base, rel string, offset int64) ([]byte, int64, error) {
	fd, err := openUnlinkedFile(base, rel)
	if err != nil {
		return nil, 0, err
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() {
		return nil, 0, errLinked
	}
	if fi.Size() > maxTranscript {
		return nil, 0, errTooLarge
	}
	if fi.Size() < offset {
		return nil, fi.Size(), nil
	}
	b, err := io.ReadAll(io.NewSectionReader(f, offset, fi.Size()-offset))
	return b, fi.Size(), err
}

// openUnlinkedFile opens the file at rel below base for [readUnlinked], and returns
// its descriptor: base through any symbolic link, each directory of rel with
// [openDirAt], and the file with O_NOFOLLOW and O_NONBLOCK. A symbolic link among the
// names below base is [errLinked].
func openUnlinkedFile(base, rel string) (int, error) {
	dirFD, err := openDirFollowing(base)
	if err != nil {
		return -1, err
	}
	names := strings.Split(rel, "/")
	for _, name := range names[:len(names)-1] {
		next, err := openDirAt(dirFD, name)
		unix.Close(dirFD)
		switch {
		case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
			return -1, errLinked
		case err != nil:
			return -1, err
		}
		dirFD = next
	}
	fd, err := unix.Openat(dirFD, names[len(names)-1], unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	unix.Close(dirFD)
	switch {
	case errors.Is(err, unix.ELOOP):
		return -1, errLinked
	case err != nil:
		return -1, err
	}
	return fd, nil
}

// sessionTranscript is the transcript of session n's runtime, whose resume is rs, nil
// for a runtime without resume. A run with no wall reads it under the runtime's home,
// HOME of env, the launch's environment, or the home of the user the session runs as
// when env has none, and the runtime's working directory dir; an absolute
// resume.prefix, a resolved resume.home_var's among them, is read at its path, whatever
// the home. A run with no wall whose home_var has no usable value, rs.unset, sends none
// and writes one line. Behind a wall, root is where the session reads the
// transcript ([transcriptRoot]), and dir the working directory inside. A walled session
// with no transcript directory, root's dir empty, sends none. For the session that
// restored a paused run's transcript, restore, it reads the restored file
// ([transcript.restore]).
func (r *Run) sessionTranscript(rs *sessionResume, n int, walled bool, root transcriptRoot, env []string, dir string, masker *mask.Masker, hidden *mask.Harness, restore *restored) *transcript {
	tr := r.newSessionTranscript(rs, n, walled, root, env, dir, masker, hidden)
	if tr != nil && restore != nil {
		tr.restore(restore.sessionID, restore.rel)
	}
	return tr
}

// newSessionTranscript is the transcript of [Run.sessionTranscript] before a restore.
func (r *Run) newSessionTranscript(s *sessionResume, n int, walled bool, root transcriptRoot, env []string, dir string, masker *mask.Masker, hidden *mask.Harness) *transcript {
	if s == nil {
		return nil
	}
	rs := s.Resume
	line := func(l string) { r.writeLog("stderr", n, 0, []byte(l+"\n")) }
	mask := func(l string) string { return hidden.Replace(masker.Replace(l)) }
	send := func(data map[string]any) {
		data["session"] = n
		r.write(event.SessionTranscript, data)
	}
	if walled {
		if root.dir == "" {
			return nil
		}
		t := newWalledTranscript(rs, root.dir, root.under, dir, mask, send, line)
		t.claim = r.claimID
		return t
	}
	if u := s.unset; u != nil {
		line(noResume(u.Fix, u.Cause))
		return nil
	}
	if leadOf(rs.Prefix) == "/" {
		return newTranscript(rs, "/", dir, mask, send, line)
	}
	home := launchHome(env)
	if home == "" {
		line(noResume("Set HOME for the runtime", "the runtime has no home, so the session finds no transcript"))
		return nil
	}
	return newTranscript(rs, home, dir, mask, send, line)
}

// claimedID is a session id that a walled session of the run put in a transcript's
// path, and that path as a line shows it.
type claimedID struct{ id, shown string }

// claimID records id, a session id of [sessionIDShape] that a walled session puts in
// the transcript's path shown, and returns the path of the run's transcript whose id
// equals id in all but case, empty for none. On a case-insensitive folder both ids
// name one file. The first path of an id stays.
func (r *Run) claimID(id, shown string) string {
	r.idsMu.Lock()
	defer r.idsMu.Unlock()
	key := strings.ToLower(id)
	if c, ok := r.walledIDs[key]; ok {
		if c.id != id {
			return c.shown
		}
		return ""
	}
	if r.walledIDs == nil {
		r.walledIDs = map[string]claimedID{}
	}
	r.walledIDs[key] = claimedID{id, shown}
	return ""
}

// launchHome is the runtime's home without a wall: the last HOME of env, the launch's
// environment, or the user's home when that is empty; empty when neither has one. The
// session reads a transcript below it, and restores one there.
func launchHome(env []string) string {
	home, _ := lookupEnv(env, "HOME")
	if home == "" {
		home, _ = userHome()
	}
	return home
}

// pathPattern is the part of a resume.path below resume.prefix with {session_id} and
// {cwd_slug} replaced: one expression for each name, in which a * of resume.path
// matches any characters other than / inside that name. A name it matches is never .
// or ...
type pathPattern struct {
	// names has one expression for each name, nil for one that matches nothing.
	names []*regexp.Regexp
	// literals has, for each name, the one name it matches when it has no * and no
	// {cwd_slug} that matches any slug, which a search opens without listing its
	// directory; empty otherwise, and for a name that matches nothing.
	literals []string
	// shown is the path with each value replaced, a * left as it is, and {cwd_slug}
	// too when it matches any slug, for a line.
	shown string
}

// slugPattern is the expression of {cwd_slug} that matches any slug, the shape of
// [cwdSlug]'s result.
const slugPattern = `[A-Za-z0-9-]{1,255}`

// newPathPattern is the pattern of tmpl, the part of a resume.path below
// resume.prefix, with {session_id} replaced by id and {cwd_slug} by slug. With
// anySlug, {cwd_slug} matches any slug instead. A replaced value is literal, a * in it
// included; a value with a / in it matches no name. A name whose expression does not
// compile, which only text that is no UTF-8 causes, matches nothing.
func newPathPattern(tmpl, id, slug string, anySlug bool) *pathPattern {
	return pathPatternOf(tmpl, id, slug, anySlug, false)
}

// foldedPattern is [newPathPattern] whose names with {session_id} match regardless of
// case and are never literal, so that a search lists their directory: on a
// case-insensitive folder an open of id's name would open a file whose name differs
// only in case.
func foldedPattern(tmpl, id, slug string, anySlug bool) *pathPattern {
	return pathPatternOf(tmpl, id, slug, anySlug, true)
}

// pathPatternOf is [newPathPattern], or [foldedPattern] with fold.
func pathPatternOf(tmpl, id, slug string, anySlug, fold bool) *pathPattern {
	shownSlug := slug
	if anySlug {
		shownSlug = "{cwd_slug}"
	}
	p := &pathPattern{shown: strings.NewReplacer("{session_id}", id, "{cwd_slug}", shownSlug).Replace(tmpl)}
	for name := range strings.SplitSeq(tmpl, "/") {
		var b strings.Builder
		folded := fold && strings.Contains(name, "{session_id}")
		if folded {
			b.WriteString("(?i)")
		}
		b.WriteString("^")
		literal := !folded && !strings.Contains(name, "*") && !(anySlug && strings.Contains(name, "{cwd_slug}"))
		value := strings.NewReplacer("{session_id}", id, "{cwd_slug}", slug).Replace(name)
		for name != "" {
			switch {
			case strings.HasPrefix(name, "*"):
				b.WriteString("[^/]*")
				name = name[1:]
			case strings.HasPrefix(name, "{session_id}"):
				b.WriteString(regexp.QuoteMeta(id))
				name = name[len("{session_id}"):]
			case strings.HasPrefix(name, "{cwd_slug}"):
				if anySlug {
					b.WriteString(slugPattern)
				} else {
					b.WriteString(regexp.QuoteMeta(slug))
				}
				name = name[len("{cwd_slug}"):]
			default:
				b.WriteString(regexp.QuoteMeta(name[:1]))
				name = name[1:]
			}
		}
		b.WriteString("$")
		// A failed compile returns nil, which matches nothing.
		re, _ := regexp.Compile(b.String())
		p.names = append(p.names, re)
		if !literal || re == nil || value == "." || value == ".." || strings.ContainsAny(value, "/\x00") {
			value = ""
		}
		p.literals = append(p.literals, value)
	}
	return p
}

// matchName reports whether name, one name of a path, matches the i-th name of p.
func (p *pathPattern) matchName(i int, name string) bool {
	return name != "." && name != ".." && name != "" && p.names[i] != nil && p.names[i].MatchString(name)
}

// matches reports whether rel, a path of names separated by /, matches p name by name.
func (p *pathPattern) matches(rel string) bool {
	names := strings.Split(rel, "/")
	if len(names) != len(p.names) {
		return false
	}
	for i, n := range names {
		if !p.matchName(i, n) {
			return false
		}
	}
	return true
}

// findBatch is how many entries of a directory [findMatches] reads at a time: it
// bounds the memory of one read, not the entries read.
const findBatch = 256

// maxFindEntries is the most directory entries one search of a pattern behind a wall
// lists, 10000: a search runs at each read until the file is found, and the agent can
// make entries in the transcript directory. A walled search that lists more ends the
// transcript with one line. A search for the transcript without a wall lists every
// entry. The inactivity limit's watch lists at most this many until one watch lists
// more ([transcript.watch]).
const maxFindEntries = runtimes.MaxEntries

// errTooManyEntries is the error of a search that listed more than [maxFindEntries]
// entries.
var errTooManyEntries = runtimes.ErrTooManyEntries

// findMatches returns the paths below start, relative to start, whose names match p,
// at most two, in the order the directories list them. start is a path below base,
// empty for base itself. With follow, base and start open as one path through any
// symbolic link, as a run with no wall reads under the home; without it, base and each
// name of start open with O_NOFOLLOW ([openDirAt]), so neither base's last name nor a
// name of start is a symbolic link. Each directory below them opens with a
// descriptor, with O_NOFOLLOW, O_DIRECTORY and O_NONBLOCK ([openDirAt]): no directory
// the search follows is a symbolic link, and a FIFO swapped in for a directory fails
// the open at once instead of waiting for a writer. A directory a * matches is
// followed only when its entry is a directory, and skipped when its open fails because
// it is gone, is no directory any more or cannot be read; the last name matches an
// entry of any type, which the read of the file then checks. A start that does not
// exist matches nothing. With limit above 0, more than limit entries listed is
// [errTooManyEntries]; with 0, the search lists every entry.
func findMatches(base, start string, p *pathPattern, limit int, follow bool) ([]string, error) {
	return findUpTo(base, start, p, limit, follow, 0)
}

// findUpTo is [findMatches] that ends the search once it found stop paths, 2 when
// stop is 0.
func findUpTo(base, start string, p *pathPattern, limit int, follow bool, stop int) ([]string, error) {
	s := &search{pattern: p, limit: limit, stop: stop}
	err := s.run(base, start, follow)
	return s.found, err
}

// run is the search of [findMatches] below start, below base.
func (s *search) run(base, start string, follow bool) error {
	var fd int
	var err error
	if follow {
		fd, err = openDirFollowing(filepath.Join(base, start))
	} else {
		fd, err = openUnlinked(base, start)
	}
	switch {
	case errors.Is(err, unix.ENOENT):
		return nil
	case err != nil:
		return err
	}
	return s.below(fd, "", 0)
}

// openUnlinked opens start below base, base's last name and each name of start with
// [openDirAt]: a symbolic link or no directory among them is [errLinked].
func openUnlinked(base, start string) (int, error) {
	fd, err := openDirAt(unix.AT_FDCWD, base)
	if err != nil {
		return -1, err
	}
	return openNames(fd, start)
}

// openNames opens start below the directory fd, which it closes, each name with
// [openDirAt]: a symbolic link or no directory among them is [errLinked].
func openNames(fd int, start string) (int, error) {
	for s := range strings.SplitSeq(start, "/") {
		if s == "" {
			continue
		}
		next, err := openDirAt(fd, s)
		unix.Close(fd)
		switch {
		case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
			return -1, errLinked
		case err != nil:
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

// openDirFollowing opens the directory at dir through any symbolic link, with
// O_DIRECTORY and O_NONBLOCK, so that a FIFO fails at once, then makes the descriptor
// blocking again for its reads.
func openDirFollowing(dir string) (int, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// openDirAt opens the directory name below the directory dirFD, or the path name
// with unix.AT_FDCWD, with O_NOFOLLOW, O_DIRECTORY and O_NONBLOCK, so that a symbolic
// link or a FIFO fails at once, then makes the descriptor blocking again for its
// reads.
func openDirAt(dirFD int, name string) (int, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

// search is one search of a pattern: the paths found, and the entries listed, at
// most limit when limit is above 0.
type search struct {
	pattern *pathPattern
	found   []string
	listed  int
	limit   int
	// stop is how many paths end the search, 2 when it is 0.
	stop int
	// states, when not nil, gets the [runtimes.FileState] of each path found, by fstatat
	// without following a symbolic link; a path whose fstatat fails has none, and
	// statErr gets the first such error other than ENOENT, the error of a file removed
	// between the listing of its directory and the fstatat.
	states  map[string]runtimes.FileState
	statErr error
	// beforeStat, when not nil, gets each path found just before its fstatat; a test
	// removes the file there. Nil outside tests.
	beforeStat func(rel string)
	// beforeOpen, when not nil, gets the name of each directory below just before its
	// open; a test changes the entry there. Nil outside tests.
	beforeOpen func(dirFD int, name string)
}

// literal is [search.below] for a name of the pattern that matches one name alone, lit:
// it opens or reads lit without listing the directory fd, and lists no entry. lit is
// never empty, . or .., and has no / or NUL ([newPathPattern]).
func (s *search) literal(fd int, rel string, i int, lit string, last bool) error {
	at := path.Join(rel, lit)
	if last {
		if s.beforeStat != nil {
			s.beforeStat(at)
		}
		var st unix.Stat_t
		err := unix.Fstatat(fd, lit, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		s.found = append(s.found, at)
		switch {
		case s.states == nil:
		case err == nil:
			s.states[at] = stateOf(&st)
		default:
			s.statErr = cmp.Or(s.statErr, err)
		}
		return nil
	}
	if s.beforeOpen != nil {
		s.beforeOpen(fd, lit)
	}
	next, err := openDirAt(fd, lit)
	switch {
	case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.EACCES):
		return nil
	case err != nil:
		return err
	}
	return s.below(next, at, i+1)
}

// below adds to found the paths below the directory fd, which it closes, relative to
// the start of the search with rel the path of the directory, whose names from the
// i-th on match the pattern, until found has s.stop paths, two when s.stop is 0.
func (s *search) below(fd int, rel string, i int) error {
	f := os.NewFile(uintptr(fd), "")
	defer f.Close()
	last := i == len(s.pattern.names)-1
	stop := cmp.Or(s.stop, 2)
	if lit := s.pattern.literals[i]; lit != "" {
		return s.literal(fd, rel, i, lit, last)
	}
	for {
		entries, err := f.ReadDir(findBatch)
		for _, e := range entries {
			if s.listed++; s.limit > 0 && s.listed > s.limit {
				return errTooManyEntries
			}
			if !s.pattern.matchName(i, e.Name()) {
				continue
			}
			at := path.Join(rel, e.Name())
			if last {
				s.found = append(s.found, at)
				if s.states != nil {
					if s.beforeStat != nil {
						s.beforeStat(at)
					}
					var st unix.Stat_t
					switch err := unix.Fstatat(fd, e.Name(), &st, unix.AT_SYMLINK_NOFOLLOW); {
					case err == nil:
						s.states[at] = stateOf(&st)
					case !errors.Is(err, unix.ENOENT):
						s.statErr = cmp.Or(s.statErr, err)
					}
				}
			} else if e.Type().IsDir() {
				if s.beforeOpen != nil {
					s.beforeOpen(fd, e.Name())
				}
				next, err := openDirAt(fd, e.Name())
				switch {
				case errors.Is(err, unix.ENOENT), errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.EACCES):
					continue
				case err != nil:
					return err
				}
				if err := s.below(next, at, i+1); err != nil {
					return err
				}
			}
			if len(s.found) >= stop {
				return nil
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
