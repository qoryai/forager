package session

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestBytesUpToStopsAtTheLimit pins the count of a step's writable places: the sizes
// of the regular files below each place, a writable file too, added to the layer's
// bytes, and a count that stops once it passes the limit.
func TestBytesUpToStopsAtTheLimit(t *testing.T) {
	dir := t.TempDir()
	for name, size := range map[string]int{"a": 100, "sub/b": 200, "sub/deeper/c": 300} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(t.TempDir(), "out.log")
	if err := os.WriteFile(file, make([]byte, 50), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if got, unreadable := bytesUpTo(ctx, []string{dir, file}, 1000, 1<<20); got != 1650 || unreadable != "" {
		t.Errorf("the whole count %d, unreadable %q; want 1650", got, unreadable)
	}
	if got, _ := bytesUpTo(ctx, []string{dir, file}, 0, 150); got <= 150 || got >= 600 {
		t.Errorf("the count past a limit of 150 is %d: it went on past the first file over it", got)
	}
	gone := []string{filepath.Join(dir, "missing"), filepath.Join(dir, "a", "x")}
	if got, unreadable := bytesUpTo(ctx, gone, 7, 1<<20); got != 7 || unreadable != "" {
		t.Errorf("a missing place and a name below a file count %d, unreadable %q", got-7, unreadable)
	}
}

// TestBytesUpToReportsAnUnreadableFolder pins a folder the step made unreadable: the
// walk stops at it and reports its path, since its bytes cannot be counted.
func TestBytesUpToReportsAnUnreadableFolder(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a folder of mode 0000")
	}
	dir := t.TempDir()
	hidden := filepath.Join(dir, "hidden")
	if err := os.Mkdir(hidden, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hidden, "big"), make([]byte, 100), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hidden, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(hidden, 0o755) })
	if _, unreadable := bytesUpTo(context.Background(), []string{dir}, 0, 1<<20); unreadable != hidden {
		t.Errorf("unreadable %q, want %q", unreadable, hidden)
	}
}

// TestFreeBytesReadsTheFileSystem pins freeBytes on this machine: a number above 0 for
// an existing folder, and an error for a missing one.
func TestFreeBytesReadsTheFileSystem(t *testing.T) {
	if n, err := freeBytes(t.TempDir()); err != nil || n <= 0 {
		t.Errorf("freeBytes: %d, %v", n, err)
	}
	if _, err := freeBytes(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("freeBytes of a missing folder returned no error")
	}
}

// TestWritablePlacesCountsEachByteOnce pins the places the disk cap counts: the
// writable places the caller lists, by their resolved paths, with none inside another,
// and no read-only place or place of Forager's.
func TestWritablePlacesCountsEachByteOnce(t *testing.T) {
	got := writablePlaces([]bindSource{
		{Path: "/work/clone", Resolved: "/data/clone", Writable: true},
		{Path: "/work/clone/checks", Resolved: "/data/clone/checks", Writable: true},
		{Path: "/work/clone-b", Resolved: "/data/clone-b", Writable: true},
		{Path: "/work/out", Writable: true},
		{Path: "/work/locked", Resolved: "/data/locked"},
		{Path: "/run/forager", Writable: true, Kind: "run"},
	})
	if want := []string{"/data/clone", "/data/clone-b", "/work/out"}; !slices.Equal(got, want) {
		t.Errorf("writablePlaces %q, want %q", got, want)
	}
}
