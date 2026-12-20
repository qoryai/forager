package session

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/mask"
	"github.com/qoryai/forager/session/runtimes"
)

// typeRuntimeResult is the event the session writes at the end of each launch of a
// runtime with result: exit, which prints no result line.
const typeRuntimeResult = "dev.qory.runtime.result"

// stateOf is the [runtimes.FileState] of st.
func stateOf(st *unix.Stat_t) runtimes.FileState {
	return runtimes.FileState{Dev: uint64(st.Dev), Ino: st.Ino, Size: st.Size}
}

// resumePattern is the pattern of the part of resume.path below resume.prefix with the
// session id id; with id empty, with any id.
func (t *transcript) resumePattern(id string) *pathPattern {
	below := strings.TrimPrefix(t.resume.Path, t.resume.Prefix)
	if id == "" {
		return newPathPattern(strings.ReplaceAll(below, "{session_id}", "*"), "", t.slug, false)
	}
	return newPathPattern(below, id, t.slug, false)
}

// searchStates searches below resume.prefix for the files p matches, as
// [transcript.find] does: behind a wall it follows no symbolic link below the
// transcript directory. It lists at most limit entries, every entry for 0, and records
// the [runtimes.FileState] of each file it finds, by fstatat.
func (t *transcript) searchStates(p *pathPattern, limit int) (*search, error) {
	base, start, follow := t.home, t.prefix(), true
	if t.root != "" {
		base, start, follow = t.root, t.under, false
	}
	s := &search{pattern: p, limit: limit, stop: math.MaxInt, states: map[string]runtimes.FileState{}}
	if t.hooks != nil {
		s.beforeStat = t.hooks.beforeStat
	}
	return s, s.run(base, start, follow)
}

// baseline records the module's [runtimes.Baseline] before the launch starts and after
// a restore. A baseline that failed keeps its line for [transcript.usage].
func (t *transcript) baseline(rs runtimes.Results) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.root == "" && t.home == "" {
		return
	}
	t.bases, t.baseFailed = rs.Baseline(launchFiles{t})
}

// usage is the module's usage of the launch whose session id is id, after the launch's
// end and [transcript.finish], nil when it is unknown. It writes the line of a baseline
// that failed in place of the usage, and the module's line. A session id that is
// empty, longer than [maxSessionID] bytes, or no UUID in lower case behind a wall gets
// no usage and no line.
func (t *transcript) usage(rs runtimes.Results, id string) map[string]any {
	t.mu.Lock()
	defer t.mu.Unlock()
	if id == "" || len(id) > maxSessionID || (t.root != "" && !walledSessionID.MatchString(id)) || (t.root == "" && t.home == "") {
		return nil
	}
	if t.baseFailed != "" {
		t.line(t.baseFailed)
		return nil
	}
	u, line := rs.Usage(launchFiles{t}, t.bases, id)
	if line != "" {
		t.line(line)
	}
	return u
}

// launchFiles is the [runtimes.Files] of the transcript t, whose lock its caller holds.
type launchFiles struct{ t *transcript }

// Prefix is resume.prefix.
func (f launchFiles) Prefix() string { return f.t.resume.Prefix }

// Match is [transcript.resumePattern]'s check of a path, and its path for a line.
func (f launchFiles) Match(id string) (func(rel string) bool, string) {
	p := f.t.resumePattern(id)
	return p.matches, f.t.resume.Prefix + p.shown
}

// Search lists the files resume.path matches with any id ([transcript.searchStates]):
// behind a wall at most [maxFindEntries] entries, without one every entry.
func (f launchFiles) Search() ([]string, map[string]runtimes.FileState, error) {
	limit := 0
	if f.t.root != "" {
		limit = maxFindEntries
	}
	s, err := f.t.searchStates(f.t.resumePattern(""), limit)
	switch {
	case errors.Is(err, errTooManyEntries):
		return nil, nil, runtimes.ErrTooManyEntries
	case err != nil:
		return nil, nil, err
	case s.statErr != nil:
		return s.found, s.states, &runtimes.StatError{Err: s.statErr}
	}
	return s.found, s.states, nil
}

// ByID looks up the paths of rels by the ids of ids. Each path of rels matches
// resume.path with any id, so the one name to check is the name at the place of the
// first {session_id} of resume.path: the id is a part of that name, after text that
// matches what resume.path has before {session_id} in the name, and before text that
// matches what follows it. The parts it looks up have the lengths of ids, and where
// that text is literal, such as .jsonl in rollout-*-{session_id}.jsonl, a part starts
// or ends at one place. The work for one path is so at most the count of lengths of
// ids when one side is literal, and that times the length of the name otherwise. When
// resume.path has {session_id} more than once, the pattern of the id checks each part
// that a lookup finds.
func (f launchFiles) ByID(rels []string, ids map[string]bool) map[string][]int {
	t := f.t
	below := strings.TrimPrefix(t.resume.Path, t.resume.Prefix)
	tmpl := strings.Split(below, "/")
	at := slices.IndexFunc(tmpl, func(n string) bool { return strings.Contains(n, "{session_id}") })
	if at < 0 {
		return nil
	}
	once := strings.Count(below, "{session_id}") == 1
	beforeTmpl, afterTmpl, _ := strings.Cut(tmpl[at], "{session_id}")
	before, after := newPathPattern(beforeTmpl, "", t.slug, false).names[0], newPathPattern(afterTmpl, "", t.slug, false).names[0]
	// literal is the text of part with {cwd_slug} replaced, and true, when part has no
	// * and resume.path has one {session_id}.
	literal := func(part string) (string, bool) {
		return strings.ReplaceAll(part, "{cwd_slug}", t.slug), once && !strings.Contains(part, "*")
	}
	beforeLit, beforeIsLit := literal(beforeTmpl)
	afterLit, afterIsLit := literal(afterTmpl)
	lengths := map[int]bool{}
	for id := range ids {
		lengths[len(id)] = true
	}
	sorted := slices.Sorted(maps.Keys(lengths))
	named := map[string]*pathPattern{}
	byID := map[string][]int{}
	for k, rel := range rels {
		names := strings.Split(rel, "/")
		if len(names) != len(tmpl) {
			continue
		}
		name := names[at]
		// add adds path k to the id name[i:j] when the text around it matches.
		add := func(i, j int) {
			id := name[i:j]
			if l := byID[id]; !ids[id] || (len(l) > 0 && l[len(l)-1] == k) {
				return
			}
			if once && (!beforeIsLit && (before == nil || !before.MatchString(name[:i])) ||
				!afterIsLit && (after == nil || !after.MatchString(name[j:]))) {
				return
			}
			if !once {
				if named[id] == nil {
					named[id] = t.resumePattern(id)
				}
				if !named[id].matches(rel) {
					return
				}
			}
			byID[id] = append(byID[id], k)
		}
		first, last := 0, len(name)
		if beforeIsLit {
			if !strings.HasPrefix(name, beforeLit) {
				continue
			}
			first, last = len(beforeLit), len(beforeLit)
		}
		end := -1
		if afterIsLit {
			if !strings.HasSuffix(name, afterLit) {
				continue
			}
			end = len(name) - len(afterLit)
		}
		for _, n := range sorted {
			if end >= 0 {
				if i := end - n; i >= first && i <= last {
					add(i, end)
				}
				continue
			}
			for i := first; i <= last && i+n <= len(name); i++ {
				add(i, i+n)
			}
		}
	}
	return byID
}

// Open opens the file at rel below resume.prefix as the transcript's reads open theirs,
// without waiting for a writer: behind a wall with [openBeneath], without one with
// [openUnlinkedFile].
func (f launchFiles) Open(rel string) (runtimes.File, error) {
	t := f.t
	var fd int
	var err error
	if t.root != "" {
		var names []string
		if names, err = belowNames(path.Join(t.under, rel)); err != nil {
			return nil, runtimes.ErrLinked
		}
		fd, err = openBeneath(t.root, names)
		if err != nil {
			err = beneathError(err)
		}
	} else {
		fd, err = openUnlinkedFile(filepath.Join(t.home, t.prefix()), rel)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, unix.ENOENT):
		return nil, fs.ErrNotExist
	case errors.Is(err, errBeneathLinked), errors.Is(err, errLinked):
		return nil, runtimes.ErrLinked
	case err != nil:
		return nil, err
	}
	// The file has no name: an error of a read would contain it, and rel may contain
	// a name a * of resume.path matched.
	file := os.NewFile(uintptr(fd), "")
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		file.Close()
		return nil, err
	}
	if t.hooks != nil && t.hooks.opened != nil {
		t.hooks.opened(rel, file)
	}
	return &launchFile{f: file, st: st, rel: rel, walled: t.root != "", hooks: t.hooks}, nil
}

// launchFile is a [runtimes.File] that [launchFiles.Open] opened: the file, its fstat,
// its path below resume.prefix, and whether it is behind a wall.
type launchFile struct {
	f      *os.File
	st     unix.Stat_t
	rel    string
	walled bool
	hooks  *fileHooks
}

// State is the file's state at its open.
func (f *launchFile) State() runtimes.FileState { return stateOf(&f.st) }

// Check is nil for a file the session reads as it reads the transcript: a regular
// file, with one hard link behind a wall, of at most [runtimes.MaxFileSize] bytes.
func (f *launchFile) Check() error {
	switch {
	case f.st.Mode&unix.S_IFMT != unix.S_IFREG:
		return runtimes.ErrNotRegular
	case f.walled && f.st.Nlink > 1:
		return &runtimes.LinksError{Links: uint64(f.st.Nlink)}
	case f.st.Size > runtimes.MaxFileSize:
		return runtimes.ErrTooLarge
	}
	return nil
}

// Head reads at most the first n bytes, of the length the open's fstat has.
func (f *launchFile) Head(n int64) ([]byte, error) {
	b, err := io.ReadAll(io.NewSectionReader(f.f, 0, min(f.st.Size, n)))
	if f.hooks != nil && f.hooks.head != nil {
		f.hooks.head(f.rel, len(b))
	}
	return b, pathless(err)
}

// ReadAll reads the bytes up to the length the open's fstat has.
func (f *launchFile) ReadAll() ([]byte, error) {
	b, err := io.ReadAll(io.NewSectionReader(f.f, 0, f.st.Size))
	return b, pathless(err)
}

// Close closes the file.
func (f *launchFile) Close() error { return f.f.Close() }

// fileHooks are the calls a test gets from the reads of [launchFiles]: opened after
// each open and fstat, head with the bytes of each [launchFile.Head], and beforeStat
// with each path a search finds, before its fstatat.
type fileHooks struct {
	opened     func(rel string, f *os.File)
	head       func(rel string, n int)
	beforeStat func(rel string)
}

// pathless is err with the path of an [fs.PathError] in it taken out: the operation
// and its cause.
func pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s: %w", pe.Op, pe.Err)
	}
	return err
}

// exitResult is the data of the dev.qory.runtime.result of a launch of a runtime with
// result: exit whose session id is id, before the session's number: success with
// is_error false for a session that ended succeeded; error_during_execution with
// is_error false for one paused, with model_key_limit or model_key_switch;
// error_during_execution with is_error true for every other end, a timeout and an
// interrupt among them. usage is [transcript.usage]'s, absent when nil. It has no
// turns, duration or cost.
func exitResult(id, state string, usage map[string]any) map[string]any {
	data := map[string]any{"session_id": id, "outcome": "error_during_execution", "is_error": true}
	switch state {
	case event.StateSucceeded:
		data["outcome"], data["is_error"] = "success", false
	case event.StatePaused:
		data["is_error"] = false
	}
	if usage != nil {
		data["usage"] = usage
	}
	return data
}

// writeExitResult writes the dev.qory.runtime.result of session n's launch
// ([exitResult]), its strings masked as the runtime's other events are.
func (r *Run) writeExitResult(n int, id, state string, usage map[string]any, masker *mask.Masker, hidden *mask.Harness, text func(string) string) {
	masked := maskedRecord(texts{secrets: masker, harness: hidden}, exitResult(id, state, usage))
	r.write(typeRuntimeResult, withSession(neutralRecord(typeRuntimeResult, masked, text), n))
}
