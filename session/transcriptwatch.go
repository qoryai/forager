package session

import (
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// maxWatchDepth is how many directories below its start [sizesBelow] goes down: 8.
// A subagent's transcript of Claude Code lies 2 below the folder named after the main
// transcript, and 4 below a walled session's transcript directory, as Codex's rollouts
// do.
const maxWatchDepth = 8

// watch calls progress when another transcript of the session grew since the last
// watch: a regular file that is longer, or a new one that is not empty. The first
// watch only measures. Behind a wall it measures every regular file below the
// session's transcript directory, which no other session writes to: the main
// transcript, each subagent's, and each child agent's rollout. Without a wall it
// measures the files below the folder with the main transcript's path without its
// extension, where Claude Code writes each subagent's transcript, as
// <session_id>/subagents/agent-<id>.jsonl. The names of that folder contain the session
// id, so no other session's files are measured there. A watch that fails, or that
// lists more than [maxFindEntries] entries, changes nothing.
func (t *transcript) watch() {
	t.mu.Lock()
	base, start, follow := t.root, t.under, false
	if t.root == "" {
		rel := strings.TrimPrefix(t.rel, t.prefix())
		base, start, follow = filepath.Join(t.home, t.prefix()), strings.TrimSuffix(rel, path.Ext(rel)), true
		if t.rel == "" || start == "" {
			t.mu.Unlock()
			return
		}
	}
	t.mu.Unlock()
	sizes, err := sizesBelow(base, start, follow)
	if err != nil {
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
