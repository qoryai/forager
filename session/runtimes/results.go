package runtimes

import (
	"errors"
	"fmt"
)

// WritesResult is implemented by a runtime whose descriptor can have result: exit, for
// a runtime that prints no result line: the session writes the
// dev.qory.runtime.result of each launch at its end, from the session's state. It is
// optional and checked by type assertion, so [Runtime] keeps its methods: the session
// writes no result for a runtime without it.
type WritesResult interface {
	// WritesResult reports whether the descriptor has result: exit, with the module's
	// [Results], nil when the module has none: the result then has no usage.
	WritesResult() (Results, bool)
}

// Results reads the usage of a launch of a runtime with result: exit from the files
// the runtime writes below its resume.prefix, through the [Files] the session passes.
// The session holds the transcript's lock during each call.
type Results interface {
	// Baseline records what Usage needs of the files before the launch starts, and
	// again after a restore. The string is a line for a baseline that failed, empty
	// otherwise: the session writes it at the launch's end in place of the usage.
	Baseline(Files) (Baseline, string)
	// Usage is the launch's usage, after its end, as dev.qory.runtime.result's usage
	// has it, nil when it is unknown; thread is the launch's session id from its
	// dev.qory.runtime.started, and b the Baseline's. The string is a line the session
	// writes on stderr, empty for none: why the usage is nil, or a note on a usage it
	// returns. The Files is nil when the session reads no transcript for the launch.
	Usage(f Files, b Baseline, thread string) (map[string]any, string)
}

// Baseline is the state of each file below resume.prefix by its path below it, as
// [Files.Search] returns it.
type Baseline map[string]FileState

// FileState is a file's device, inode and length in bytes, by its fstat or fstatat.
type FileState struct {
	Dev, Ino uint64
	Size     int64
}

// Files reads the files of a launch below the runtime's resume.prefix, for [Results].
// The session searches and opens them as it reads the transcript: behind a wall it
// follows no symbolic link below the transcript directory and lists at most
// [MaxEntries] entries a search; without one it reads no path with a symbolic link
// among the names below resume.prefix.
type Files interface {
	// Prefix is the descriptor's resume.prefix, for a line.
	Prefix() string
	// Match returns whether resume.path, with {session_id} replaced by id, matches a
	// path below resume.prefix, and that path as a line shows it: from resume.prefix,
	// with each * of resume.path left as it is. With id empty, {session_id} matches
	// any id and shows as *.
	Match(id string) (matches func(rel string) bool, shown string)
	// Search returns the path below resume.prefix of every file that resume.path
	// matches with any id, with no cap on their count, and the state of each by an
	// fstatat that follows no symbolic link. A file whose fstatat fails with ENOENT,
	// one removed after the listing of its directory, has no state. The error is
	// [ErrTooManyEntries], or the error of a search that failed; or a *[StatError]
	// for another fstatat that failed, with the paths and states found.
	Search() ([]string, map[string]FileState, error)
	// ByID maps each id of ids to the indexes in rels, in order, of the paths whose
	// name resume.path matches with that id. Each path of rels is one that Search
	// found. Its work is linear in the count of ids and of paths.
	ByID(rels []string, ids map[string]bool) map[string][]int
	// Open opens the file at rel below resume.prefix without waiting for a writer.
	// A file that does not exist is fs.ErrNotExist, and a symbolic link on its path
	// is [ErrLinked].
	Open(rel string) (File, error)
}

// File is a file [Files] opened. Its errors contain no path.
type File interface {
	// State is the file's state at its open.
	State() FileState
	// Check is nil for a file a module may read in full; for any other it is
	// [ErrNotRegular] for one that is no regular file, then a *[LinksError] for one
	// with a second hard link behind a wall, then [ErrTooLarge] for one over
	// [MaxFileSize] bytes.
	Check() error
	// Head reads at most the file's first n bytes, of the length State has.
	Head(n int64) ([]byte, error)
	// ReadAll reads the file's bytes up to the length State has.
	ReadAll() ([]byte, error)
	Close() error
}

// MaxEntries is the most directory entries one search of [Files] lists behind a wall,
// 10000.
const MaxEntries = 10000

// MaxFileSize is the largest file a module may read in full, 64 MiB: the largest
// transcript a continuation restores.
const MaxFileSize = 64 << 20

// MaxSessionID is the longest session id the session takes from a runtime, 128 bytes.
const MaxSessionID = 128

// The errors of [Files] and [File].
var (
	ErrTooManyEntries = fmt.Errorf("the search listed more than %d entries", MaxEntries)
	ErrLinked         = errors.New("a symbolic link on its path")
	ErrNotRegular     = errors.New("no regular file")
	ErrTooLarge       = fmt.Errorf("over %d bytes", MaxFileSize)
)

// LinksError is the error of a file with Links hard links behind a wall.
type LinksError struct{ Links uint64 }

func (e *LinksError) Error() string { return fmt.Sprintf("%d hard links", e.Links) }

// StatError is the error of a search whose fstatat of a file it found failed with Err.
type StatError struct{ Err error }

func (e *StatError) Error() string { return "fstatat: " + e.Err.Error() }

func (e *StatError) Unwrap() error { return e.Err }
