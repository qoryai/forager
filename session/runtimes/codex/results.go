package codex

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/session/runtimes"
)

// maxRollouts is the most rollout files the session reads in full at the end of one
// launch of Codex, 256: the launch's thread and its child agents that changed during
// the launch.
const maxRollouts = 256

// maxRolloutBytes is the most bytes of rollouts the session reads in full at the end
// of one launch of Codex, 256 MiB together; each file is at most
// [runtimes.MaxFileSize] bytes.
const maxRolloutBytes = 4 * runtimes.MaxFileSize

// maxRolloutHead is the most bytes of each other rollout the session reads to learn
// its thread and parent from the first line, 64 KiB. Codex 0.167.2 writes the base
// instructions in that line, after the ids and the source: 21802 bytes in the
// fixture's launch 1.
const maxRolloutHead = 64 << 10

// The fixes of the lines of a launch of Codex whose result has no usage: the first
// line of each, at most 100 characters with the period. The numbers are those of
// [runtimes.MaxEntries], [maxRollouts], [maxRolloutBytes], [runtimes.MaxFileSize] and
// [MaxDepth].
const (
	fixRolloutEntries   = "Keep at most 10000 entries in the folders of Codex's rollouts"
	fixRolloutFolders   = "Check the folders of Codex's rollouts"
	fixRolloutCount     = "Keep at most 256 rollouts of the launch's thread and its child agents"
	fixRolloutBytes     = "Keep the rollouts of the launch's thread and its child agents at most 256 MiB together"
	fixRolloutLinked    = "Keep each rollout of the launch a regular file, with no symbolic link on its path"
	fixRolloutHardLinks = "Remove the other hard links to each rollout of the launch"
	fixRolloutSize      = "Keep each rollout of the launch at most 64 MiB"
	fixRolloutRead      = "Check the rollouts of the launch"
	fixThreadOne        = "Keep one rollout of the launch's thread"
	fixThreadShape      = "Check the rollout of the launch's thread"
	fixThreadMissing    = "Check that Codex writes the rollout of the launch's thread"
	fixRolloutDepth     = "Keep child agents at most 16 levels below the launch's thread"
	fixRolloutCounts    = "Check the token counts in the rollouts of the launch"
	fixRolloutMeta      = "Check the first line of each rollout that changed during the launch"
	fixRolloutSwapped   = "Leave the rollouts of the launch in place once Codex exits"
	fixRolloutBaseline  = "Check the permissions of Codex's rollouts and of their folders"
	fixNoTranscript     = "Fix the transcript line before this one, then start a new session"
)

// noUsage is the line of a launch of Codex whose result has no usage: the fix on the
// first line, the cause on the second.
func noUsage(fix, cause string) string {
	return fix + ".\nThe session wrote no usage in the launch's dev.qory.runtime.result: " + cause
}

// clampedUsage is the line of a launch of Codex with a count of its usage below 0.
const clampedUsage = "No action needed.\nA count of the launch's usage from Codex's rollouts was below 0, and the session wrote 0 in dev.qory.runtime.result"

// noTranscriptUsage is the line of a launch of Codex for which the session reads no
// transcript, and so no rollout. With Codex's descriptor, each cause of no transcript
// writes a line with its fix at the session's start, before this one.
var noTranscriptUsage = noUsage(fixNoTranscript, "the session reads no transcript for this launch, so it reads no rollout below resume.prefix")

// results is Codex's [runtimes.Results]: the usage of a launch from its rollouts, the
// files that resume.path matches below resume.prefix, one per thread.
type results struct{}

// Baseline records the state of every rollout below resume.prefix, its device, inode
// and length, before the launch starts and after a restore, with no read of a file.
func (results) Baseline(f runtimes.Files) (runtimes.Baseline, string) {
	_, states, err := f.Search()
	if line := searchLine(f, err, "before"); line != "" {
		return nil, line
	}
	return states, ""
}

// searchLine is the line of a [runtimes.Files] search that failed, empty for one that
// did not; when is "before" or "after" the launch. A fstatat that failed adds a line
// only before the launch, which would leave a file with no baseline; after the launch,
// a file with no state counts as one that changed.
func searchLine(f runtimes.Files, err error, when string) string {
	var stat *runtimes.StatError
	switch {
	case errors.Is(err, runtimes.ErrTooManyEntries):
		return noUsage(fixRolloutEntries, fmt.Sprintf("the search %s the launch listed more than %d entries below %s", when, runtimes.MaxEntries, f.Prefix()))
	case errors.As(err, &stat):
		if when != "before" {
			return ""
		}
		_, shown := f.Match("")
		return noUsage(fixRolloutBaseline, fmt.Sprintf("the fstatat of a rollout at %s before the launch failed: %s", shown, accesskey.ShownError(stat.Err).Error()))
	case err != nil:
		return noUsage(fixRolloutFolders, fmt.Sprintf("the search %s the launch below %s failed: %s", when, f.Prefix(), accesskey.ShownError(err).Error()))
	}
	return ""
}

// before is the count of bytes that the rollout at rel below resume.prefix, in the
// state st now, had before the launch: the length of its baseline, if its device and
// inode are the same and it is not shorter. A file the baseline does not have, one
// replaced since, and one shorter than its baseline, have 0: Codex 0.167.2 only appends
// to a rollout, so the totals of such a file are the launch's.
func before(base runtimes.Baseline, rel string, st runtimes.FileState) int64 {
	b, ok := base[rel]
	if !ok || b.Dev != st.Dev || b.Ino != st.Ino || st.Size < b.Size {
		return 0
	}
	return b.Size
}

// unchanged reports whether the rollout at rel below resume.prefix is in the state st
// of its baseline: the same device, inode and length.
func unchanged(base runtimes.Baseline, rel string, st runtimes.FileState) bool {
	b, ok := base[rel]
	return ok && b == st
}

// headRead is what the session reads of the first bytes of a rollout: when ok, the
// [Meta] of its session_meta and the file's state at that read; otherwise unread, the
// line for a file that the session could not read so, empty for a file that is gone.
type headRead struct {
	meta   Meta
	st     runtimes.FileState
	ok     bool
	unread string
}

// rolloutMeta reads the [headRead] of the rollout at rel below resume.prefix, from at
// most its first [maxRolloutHead] bytes, as its fstat has them. Its unread line is for
// a file with a symbolic link on its path, one that is no regular file, one whose open
// or read failed, and one whose first line is no session_meta with ids of at most
// [runtimes.MaxSessionID] bytes. It reads a file with a second hard link too, to learn
// its ids: behind a wall, a child agent's that changed then gets the line of
// [checkLine] and no usage, and the session reads no other such file in full. For a
// file whose first line is longer than those bytes and has no id and source in them
// ([ErrMetaCut]), it returns the line instead; shown is the file's place in it.
func rolloutMeta(f runtimes.Files, rel, shown string) (headRead, string) {
	file, err := f.Open(rel)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return headRead{}, ""
	case err != nil:
		return headRead{unread: openLine(err, shown)}, ""
	}
	defer file.Close()
	// Of the checks, only the first, of a regular file, applies to a read of the
	// first bytes.
	if errors.Is(file.Check(), runtimes.ErrNotRegular) {
		return headRead{unread: noUsage(fixRolloutLinked, "a rollout of the launch at "+shown+" is no regular file")}, ""
	}
	st := file.State()
	head, err := file.Head(maxRolloutHead)
	if err != nil {
		return headRead{unread: noUsage(fixRolloutRead, "a read of a rollout at "+shown+" failed: "+accesskey.ShownError(err).Error())}, ""
	}
	m, err := ParseMeta(head)
	switch {
	case errors.Is(err, ErrMetaCut) && st.Size > maxRolloutHead:
		return headRead{}, noUsage(fixRolloutMeta, fmt.Sprintf("the first %d bytes (64 KiB) of a rollout at %s end before the id and source of its session_meta", maxRolloutHead, shown))
	case err != nil:
		return headRead{unread: noUsage(fixRolloutMeta, "the first line of a rollout at "+shown+" is no session_meta with an id")}, ""
	case len(m.ThreadID) > runtimes.MaxSessionID || len(m.ParentID) > runtimes.MaxSessionID:
		return headRead{unread: noUsage(fixRolloutMeta, fmt.Sprintf("the session_meta of a rollout at %s has an id longer than %d bytes", shown, runtimes.MaxSessionID))}, ""
	}
	return headRead{meta: m, st: st, ok: true}, ""
}

// checkLine is the line for a rollout of the launch at shown that the session does not
// read in full, by the error of [runtimes.File]'s Check, empty for one it reads: one
// that is no regular file, one with a second hard link behind a wall, and one over
// [runtimes.MaxFileSize] bytes.
func checkLine(err error, shown string) string {
	var links *runtimes.LinksError
	switch {
	case errors.Is(err, runtimes.ErrNotRegular):
		return noUsage(fixRolloutLinked, "a rollout of the launch at "+shown+" is no regular file")
	case errors.As(err, &links):
		return noUsage(fixRolloutHardLinks, fmt.Sprintf("a rollout of the launch at %s has %d hard links, and the session reads a file with one", shown, links.Links))
	case errors.Is(err, runtimes.ErrTooLarge):
		return noUsage(fixRolloutSize, fmt.Sprintf("a rollout of the launch at %s is over %d bytes (64 MiB)", shown, runtimes.MaxFileSize))
	}
	return ""
}

// openLine is the line for a rollout of the launch at shown whose open failed with
// err, other than for a file that does not exist.
func openLine(err error, shown string) string {
	if errors.Is(err, runtimes.ErrLinked) {
		return noUsage(fixRolloutLinked, "a rollout of the launch at "+shown+" has a symbolic link on its path")
	}
	return noUsage(fixRolloutRead, "the open of a rollout at "+shown+" failed: "+accesskey.ShownError(err).Error())
}

// fullRollout is a rollout the session reads in full: its path below resume.prefix,
// the open file, its state, and the [Meta] of its first bytes, empty for the thread's.
type fullRollout struct {
	rel  string
	f    runtimes.File
	st   runtimes.FileState
	meta Meta
}

// unreadRollout is a file that changed since the baseline and whose first bytes the
// session could not read for its ids: its path below resume.prefix and the line of
// [headRead].
type unreadRollout struct {
	rel, line string
}

// unreadChild is the line of the first file of unread whose name resume.path matches
// with the id of a thread that a spawn in rollouts started ([Rollout]'s Spawned): a
// child agent of the launch's thread or of one of its child agents that the session
// could not read. It takes the ids in the order of rollouts and of their lines, each
// once, and for one id the first file of unread. It is empty when no file of unread is
// such a file: a file of another thread counts for nothing. An id longer than
// [runtimes.MaxSessionID] bytes matches no file. Its work is linear in the count of ids
// and of files ([runtimes.Files]'s ByID).
func unreadChild(f runtimes.Files, unread []unreadRollout, rollouts []Rollout) string {
	if len(unread) == 0 {
		return ""
	}
	spawned := map[string]bool{}
	var ids []string
	for _, r := range rollouts {
		for _, id := range r.Spawned {
			if id == "" || len(id) > runtimes.MaxSessionID || spawned[id] {
				continue
			}
			spawned[id] = true
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	rels := make([]string, len(unread))
	for i, u := range unread {
		rels[i] = u.rel
	}
	byID := f.ByID(rels, spawned)
	for _, id := range ids {
		if files := byID[id]; len(files) > 0 {
			return unread[files[0]].line
		}
	}
	return ""
}

// Usage reads the rollouts of the Codex launch whose thread is id, after the launch's
// end, and returns the launch's usage as dev.qory.runtime.result's usage has it, nil
// when it is unknown. The baseline base has the state of each rollout before the
// launch.
//
// The thread's rollout is the one file below resume.prefix that resume.path matches
// with id. Of each other file that resume.path matches with any id and that changed
// since the baseline, the session reads at most the first [maxRolloutHead] bytes, for
// the thread and parent of its session_meta ([rolloutMeta]). A file it does not read
// so is a child agent's when a line of a spawn in the rollouts it reads in full has the
// id that resume.path matches in its name ([Rollout]'s Spawned, [unreadChild]), and
// counts for nothing otherwise. The session takes no id from a child agent's rollout
// that did not change, so it finds no such file of a child agent whose parent is a
// child agent whose rollout did not change during the launch. A file that did not
// change adds nothing, and the session reads its first bytes only to link a file that
// changed to the thread: when no file it read has the id of that file's parent, it
// reads each file that did not change and that resume.path matches with that id
// ([linkRollouts]). The thread's child agents, at any depth, are the files whose parent
// is the thread or one of them ([Descendants]). The session reads in full the thread's
// rollout and each child agent's that changed, at most [maxRollouts] files and
// [maxRolloutBytes] bytes together, with the same rules as the transcript's reads. The
// usage is, over the thread and its child agents, the last total less the last total
// in the bytes the file had before the launch ([before], [SumUsage]). A file that is
// gone by its read counts for nothing. For the thread's rollout or a child agent's that
// the session does not read, a child agent's that another file replaced or whose ids
// changed between the read of its first bytes and its read in full, a file whose first
// line has no ids in its first bytes, more files or bytes than the caps, a failed
// search, a rollout of the thread of another shape, or a count above 2^53, it returns
// one line and no usage; for a count below 0, one line, and the count is 0. With no
// Files, it returns the line of a launch with no transcript. The lines contain no name
// a * of resume.path matched.
func (results) Usage(f runtimes.Files, base runtimes.Baseline, id string) (map[string]any, string) {
	if f == nil {
		return nil, noTranscriptUsage
	}
	isThread, shownThread := f.Match(id)
	_, shownEvery := f.Match("")
	found, states, err := f.Search()
	if line := searchLine(f, err, "after"); line != "" {
		return nil, line
	}
	threadRel := ""
	var rels, unchangedRels []string
	var metas []Meta
	var heads []runtimes.FileState
	var unread []unreadRollout
	for _, rel := range found {
		if isThread(rel) {
			if threadRel != "" {
				return nil, noUsage(fixThreadOne, "more than one file matches "+shownThread)
			}
			threadRel = rel
			continue
		}
		if st, ok := states[rel]; ok && unchanged(base, rel, st) {
			unchangedRels = append(unchangedRels, rel)
			continue
		}
		h, line := rolloutMeta(f, rel, shownEvery)
		switch {
		case line != "":
			return nil, line
		case h.ok:
			rels, metas, heads = append(rels, rel), append(metas, h.meta), append(heads, h.st)
		case h.unread != "":
			unread = append(unread, unreadRollout{rel: rel, line: h.unread})
		}
	}
	missing := noUsage(fixThreadMissing, "no file matches "+shownThread)
	if threadRel == "" {
		return nil, missing
	}
	changed := len(rels)
	rels, metas, line := linkRollouts(f, id, unchangedRels, rels, metas, shownEvery)
	if line != "" {
		return nil, line
	}
	below, err := Descendants(id, metas)
	if err != nil {
		return nil, noUsage(fixRolloutDepth, err.Error())
	}

	// The files to read in full stay open until the end, so that each read is of the
	// file its state is of. A child agent's file that did not change adds nothing.
	var full []fullRollout
	defer func() {
		for _, r := range full {
			r.f.Close()
		}
	}()
	reads := []int{-1}
	for _, i := range below {
		if i < changed {
			reads = append(reads, i)
		}
	}
	var size int64
	for _, i := range reads {
		rel, shown, meta := threadRel, shownThread, Meta{}
		if i >= 0 {
			rel, shown, meta = rels[i], shownEvery, metas[i]
		}
		file, err := f.Open(rel)
		switch {
		case errors.Is(err, fs.ErrNotExist) && i < 0:
			return nil, missing
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return nil, openLine(err, shown)
		}
		state := file.State()
		if i >= 0 && (state.Dev != heads[i].Dev || state.Ino != heads[i].Ino) {
			file.Close()
			return nil, swappedLine(shown)
		}
		if i >= 0 && unchanged(base, rel, state) {
			file.Close()
			continue
		}
		full = append(full, fullRollout{rel: rel, f: file, st: state, meta: meta})
		if line := checkLine(file.Check(), shown); line != "" {
			return nil, line
		}
		if len(full) > maxRollouts {
			return nil, noUsage(fixRolloutCount, fmt.Sprintf("more than %d of them changed during the launch, at %s", maxRollouts, shownEvery))
		}
		if size += state.Size; size > maxRolloutBytes {
			return nil, noUsage(fixRolloutBytes, fmt.Sprintf("those that changed during the launch, at %s, are larger", shownEvery))
		}
	}

	var rollouts []Rollout
	for i, r := range full {
		shown := shownEvery
		if i == 0 {
			shown = shownThread
		}
		b, err := r.f.ReadAll()
		if err != nil {
			return nil, noUsage(fixRolloutRead, "a read of a rollout at "+shown+" failed: "+accesskey.ShownError(err).Error())
		}
		ro, err := ParseRollout(b, before(base, r.rel, r.st))
		switch {
		case errors.Is(err, ErrCount):
			return nil, noUsage(fixRolloutCounts, err.Error()+", at "+shown)
		case err != nil && i == 0:
			return nil, noUsage(fixThreadShape, "the file at "+shown+": "+err.Error())
		case i == 0 && ro.ThreadID != id:
			return nil, noUsage(fixThreadShape, "the session_meta of the file at "+shown+" has the id of another thread")
		case i > 0 && (err != nil || ro.Meta != r.meta):
			// The file changed between the read of its first bytes and this read.
			return nil, swappedLine(shown)
		}
		rollouts = append(rollouts, ro)
	}
	if line := unreadChild(f, unread, rollouts); line != "" {
		return nil, line
	}
	u, counted, clamped, err := SumUsage(rollouts)
	line = ""
	switch {
	case errors.Is(err, ErrCount):
		return nil, noUsage(fixRolloutCounts, err.Error()+", at "+shownEvery)
	case !counted:
		return nil, ""
	case clamped:
		line = clampedUsage
	}
	return map[string]any{"input": u.Input, "output": u.Output, "cache_read": u.CacheRead, "cache_write": u.CacheWrite}, line
}

// swappedLine is the line for a child agent's rollout at shown that changed between
// the read of its first bytes and its read in full: another file at its path, or
// another session_meta.
func swappedLine(shown string) string {
	return noUsage(fixRolloutSwapped, "a rollout of a child agent at "+shown+" changed between the session's reads of it")
}

// linkRollouts adds to rels and metas, the files that changed since the baseline and
// their [Meta]s, the files of unchangedRels that link them to the thread id. For each
// parent id that is neither id nor a thread of metas, it reads the first bytes of each
// file of unchangedRels that resume.path matches with that id, and adds the file when its
// session_meta has that id; then it does the same for the parents of the files it
// added. It looks up each id once. It returns the line of [rolloutMeta] instead, for a
// file whose first line has no ids in its first bytes; shown is the place of the files
// in it.
func linkRollouts(f runtimes.Files, id string, unchangedRels, rels []string, metas []Meta, shown string) ([]string, []Meta, string) {
	known := map[string]bool{id: true}
	for _, m := range metas {
		known[m.ThreadID] = true
	}
	looked := map[string]bool{}
	for i := 0; i < len(metas); i++ {
		parent := metas[i].ParentID
		if parent == "" || known[parent] || looked[parent] {
			continue
		}
		looked[parent] = true
		var named func(rel string) bool
		for _, rel := range unchangedRels {
			if !strings.Contains(path.Base(rel), parent) {
				continue
			}
			if named == nil {
				named, _ = f.Match(parent)
			}
			if !named(rel) {
				continue
			}
			h, line := rolloutMeta(f, rel, shown)
			if line != "" {
				return nil, nil, line
			}
			if h.ok && h.meta.ThreadID == parent {
				known[parent] = true
				rels, metas = append(rels, rel), append(metas, h.meta)
			}
		}
	}
	return rels, metas, ""
}
