package session

import (
	"errors"
	"io"
	"math"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

// maxWatchDepth is how many directories below its start [sizesBelow] goes down: 8.
// A subagent's transcript of Claude Code lies 4 below a walled session's transcript
// directory, as Codex's rollouts do.
const maxWatchDepth = 8

// watch calls progress when another transcript of the session grew since the last
// watch: a file that is longer, or a new one that is not empty. The first watch only
// measures. Behind a wall it measures every regular file below the session's
// transcript directory, which no other session writes to: the main transcript, each
// subagent's, and each child agent's. Without a wall it measures the files that
// resume.subagent_path matches ([transcript.subagentFiles]). A watch that fails, or
// that lists more than [maxFindEntries] entries, changes nothing.
func (t *transcript) watch() {
	t.mu.Lock()
	root, under, id := t.root, t.under, t.sessionID
	t.mu.Unlock()
	var sizes map[string]int64
	var err error
	if root != "" {
		sizes, err = sizesBelow(root, under, false)
	} else {
		sizes, err = t.subagentFiles(id)
	}
	if err != nil || sizes == nil {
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

// subagentFiles returns the size of each file below resume.prefix that
// resume.subagent_path matches, with id as {session_id}, by its path below the prefix.
// It searches as [transcript.find] does without a wall. A subagent_path without
// {session_id} may match other sessions' files: a file that [transcript.subagentBaseline]
// found before the launch is left out. It returns nil with no subagent_path, with
// {session_id} and no id yet, and without {session_id} when the baseline failed.
func (t *transcript) subagentFiles(id string) (map[string]int64, error) {
	tmpl := t.resume.SubagentPath
	shared := !strings.Contains(tmpl, "{session_id}")
	if tmpl == "" || !shared && id == "" || shared && t.subagentsBefore == nil {
		return nil, nil
	}
	states, err := t.searchSubagents(id)
	if err != nil {
		return nil, err
	}
	sizes := map[string]int64{}
	for rel, st := range states {
		if b, ok := t.subagentsBefore[rel]; ok && b.dev == st.dev && b.ino == st.ino {
			continue
		}
		sizes[rel] = st.size
	}
	return sizes, nil
}

// subagentBaseline records the files that a resume.subagent_path without {session_id}
// matches before the launch starts, which [transcript.subagentFiles] leaves out. Call it
// before start, without a wall.
func (t *transcript) subagentBaseline() {
	if t.root != "" || t.resume.SubagentPath == "" || strings.Contains(t.resume.SubagentPath, "{session_id}") {
		return
	}
	if states, err := t.searchSubagents(""); err == nil {
		t.subagentsBefore = states
	}
}

// searchSubagents returns the [rolloutState] of each file below resume.prefix that
// resume.subagent_path matches, with id as {session_id}, listing at most
// [maxFindEntries] entries.
func (t *transcript) searchSubagents(id string) (map[string]rolloutState, error) {
	p := newPathPattern(strings.TrimPrefix(t.resume.SubagentPath, t.resume.Prefix), id, t.slug, false)
	s := &search{pattern: p, limit: maxFindEntries, stop: math.MaxInt, states: map[string]rolloutState{}}
	if err := s.run(t.home, t.prefix(), true); err != nil {
		return nil, err
	}
	return s.states, nil
}

// sizesBelow returns the size of each regular file below start, below base, by its
// path relative to start, at most [maxWatchDepth] directories down. It opens base and
// start as [transcript.find] does, with follow for a run with no wall, and each
// directory below with [openDirAt], so it follows no symbolic link there. A start that
// does not exist has no files. More than [maxFindEntries] entries is
// [errTooManyEntries].
func sizesBelow(base, start string, follow bool) (map[string]int64, error) {
	var fd int
	var err error
	if follow {
		if fd, err = openDirFollowing(base); err == nil {
			fd, err = openNames(fd, start)
		}
	} else {
		fd, err = openUnlinked(base, start)
	}
	sizes := map[string]int64{}
	switch {
	case errors.Is(err, unix.ENOENT):
		return sizes, nil
	case err != nil:
		return nil, err
	}
	listed := 0
	return sizes, sizesIn(fd, "", 0, sizes, &listed)
}

// sizesIn adds to sizes the size of each regular file below the directory fd, which
// it closes, with rel the directory's path and depth its depth below the start.
func sizesIn(fd int, rel string, depth int, sizes map[string]int64, listed *int) error {
	f := os.NewFile(uintptr(fd), "")
	defer f.Close()
	for {
		entries, err := f.ReadDir(findBatch)
		for _, e := range entries {
			if *listed++; *listed > maxFindEntries {
				return errTooManyEntries
			}
			at := path.Join(rel, e.Name())
			switch {
			case e.Type().IsRegular():
				var st unix.Stat_t
				if unix.Fstatat(fd, e.Name(), &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
					sizes[at] = st.Size
				}
			case e.IsDir() && depth < maxWatchDepth:
				next, err := openDirAt(fd, e.Name())
				if err != nil {
					continue
				}
				if err := sizesIn(next, at, depth+1, sizes, listed); err != nil {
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
