package session

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/session/runtimes"
)

// maxWatchDepth is how many directories below its start [sizesBelow] goes down: 8.
// A subagent's transcript of Claude Code lies 4 below a walled session's transcript
// directory, as Codex's rollouts do.
const maxWatchDepth = 8

// watch calls progress when a transcript of the session grew since the last watch: a
// file that is longer, or a new one that is not empty. The first watch only measures.
// After it, a watch measures only once half of the inactivity limit passed with no
// progress (quiet), and compares with the last measure, so growth between two watches
// still counts. Behind a wall it measures every regular file below the session's
// transcript directory ([sizesBelow]). Without a wall it measures the main transcript
// and the files that resume.subagent_path matches ([transcript.files]).
//
// A measure lists at most [maxFindEntries] entries. One that lists more reports the
// fix, to remove old transcripts, and the watches from then on list every entry. A
// measure that fails counts as progress, so a session is never stopped because its
// transcripts could not be measured, and reports the fix, to make them readable. Each
// is reported once, the fix on the first line and the path on the second.
func (t *transcript) watch() {
	if t.sizes != nil && t.quiet != nil && !t.quiet() {
		return
	}
	t.mu.Lock()
	root, under, id, rel := t.root, t.under, t.sessionID, t.rel
	t.mu.Unlock()
	limit := maxFindEntries
	if t.uncapped {
		limit = 0
	}
	sizes, err := t.measure(root, under, id, rel, limit)
	if errors.Is(err, errTooManyEntries) {
		t.uncapped = true
		t.watchLine(fmt.Sprintf("Remove old transcripts of the runtime: over %d entries slow the inactivity check.\nThey are in the directories below %s.", maxFindEntries, t.resume.Prefix))
		sizes, err = t.measure(root, under, id, rel, 0)
	}
	if err != nil {
		t.watchLine(fmt.Sprintf("Make the runtime's transcript directories readable to the session.\nWhile %s cannot be read, the inactivity limit does not stop the runtime: %s", t.resume.Prefix, accesskey.ShownError(err).Error()))
		t.progress()
		return
	}
	grew := false
	if t.sizes != nil {
		for p, size := range sizes {
			if size > t.sizes[p] {
				grew = true
				break
			}
		}
	}
	t.sizes = sizes
	if grew {
		t.progress()
	}
}

// watchLine writes line once for the session: the first line of the watch's lines.
func (t *transcript) watchLine(line string) {
	if !t.watchWrote {
		t.watchWrote = true
		t.line(line)
	}
}

// measure is one measure of [transcript.watch], listing at most limit entries, every
// entry for 0.
func (t *transcript) measure(root, under, id, rel string, limit int) (map[string]int64, error) {
	if root != "" {
		return sizesBelow(root, under, limit)
	}
	return t.files(id, rel, limit)
}

// files returns the size of the main transcript, by rel, its path below the home, and
// of each file below resume.prefix that resume.subagent_path matches, by its path below
// the prefix. With
// {session_id} in subagent_path, id is its value, and {cwd_slug} matches any slug, as
// a resumed session's transcript may lie under the paused run's; with no id yet, or
// one not of [sessionIDShape], it matches nothing. Without {session_id}, subagent_path may match other sessions'
// files: a file that [transcript.subagentBaseline] found before the launch is left
// out. It searches as [transcript.find] does without a wall.
func (t *transcript) files(id, rel string, limit int) (map[string]int64, error) {
	sizes := map[string]int64{}
	if rel != "" {
		// The main transcript is measured whatever the reads of it came to: a session
		// whose reads ended still counts its growth.
		fd, err := openUnlinkedFile(t.home, rel)
		switch {
		case err == nil:
			var st unix.Stat_t
			err = unix.Fstat(fd, &st)
			unix.Close(fd)
			if err != nil {
				return nil, err
			}
			sizes[rel] = st.Size
		case !errors.Is(err, unix.ENOENT):
			return nil, err
		}
	}
	tmpl := t.resume.SubagentPath
	if tmpl == "" {
		return sizes, nil
	}
	bySession := strings.Contains(tmpl, "{session_id}")
	if bySession && !safeSessionID(id) {
		return sizes, nil
	}
	states, err := t.searchBelow(newPathPattern(strings.TrimPrefix(tmpl, t.resume.Prefix), id, t.slug, bySession), limit)
	if err != nil {
		return nil, err
	}
	for p, st := range states {
		if b, ok := t.subagentsBefore[p]; ok && b.Dev == st.Dev && b.Ino == st.Ino {
			continue
		}
		sizes[p] = st.Size
	}
	return sizes, nil
}

// subagentBaseline records the files that a resume.subagent_path without {session_id}
// matches before the launch starts, which [transcript.files] leaves out. A baseline
// that fails, or lists more than [maxFindEntries] entries, leaves out no file. Call it
// before start, without a wall.
func (t *transcript) subagentBaseline() {
	if t.root != "" || t.resume.SubagentPath == "" || strings.Contains(t.resume.SubagentPath, "{session_id}") {
		return
	}
	p := newPathPattern(strings.TrimPrefix(t.resume.SubagentPath, t.resume.Prefix), "", t.slug, false)
	if states, err := t.searchBelow(p, maxFindEntries); err == nil {
		t.subagentsBefore = states
	}
}

// searchBelow returns the [runtimes.FileState] of each file below resume.prefix that p
// matches, listing at most limit entries, every entry for 0, with the search of
// [launchFiles.Search] ([transcript.searchStates]). The watch calls it without a wall.
func (t *transcript) searchBelow(p *pathPattern, limit int) (map[string]runtimes.FileState, error) {
	s, err := t.searchStates(p, limit)
	if err != nil {
		return nil, err
	}
	return s.states, nil
}

// sizesBelow returns the size of each regular file below start, below base, by its
// path relative to start, at most [maxWatchDepth] directories down, listing at most
// limit entries, every entry for 0. It opens base and each name of start with
// [openDirAt], as [transcript.find] does behind a wall, and each directory below too,
// so it follows no symbolic link. A start that does not exist has no files. More than
// limit entries is [errTooManyEntries].
func sizesBelow(base, start string, limit int) (map[string]int64, error) {
	fd, err := openUnlinked(base, start)
	sizes := map[string]int64{}
	switch {
	case errors.Is(err, unix.ENOENT):
		return sizes, nil
	case err != nil:
		return nil, err
	}
	w := &sizeWalk{sizes: sizes, limit: limit}
	return sizes, w.in(fd, "", 0)
}

// sizeWalk is one walk of [sizesBelow].
type sizeWalk struct {
	sizes  map[string]int64
	listed int
	limit  int
}

// in adds to sizes the size of each regular file below the directory fd, which it
// closes, with rel the directory's path and depth its depth below the start.
func (w *sizeWalk) in(fd int, rel string, depth int) error {
	f := os.NewFile(uintptr(fd), "")
	defer f.Close()
	for {
		entries, err := f.ReadDir(findBatch)
		for _, e := range entries {
			if w.listed++; w.limit > 0 && w.listed > w.limit {
				return errTooManyEntries
			}
			at := path.Join(rel, e.Name())
			switch {
			case e.Type().IsRegular():
				var st unix.Stat_t
				if unix.Fstatat(fd, e.Name(), &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
					w.sizes[at] = st.Size
				}
			case e.IsDir() && depth < maxWatchDepth:
				next, err := openDirAt(fd, e.Name())
				if err != nil {
					continue
				}
				if err := w.in(next, at, depth+1); err != nil {
					return err
				}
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
