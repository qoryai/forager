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
	if got := bytesUpTo(ctx, []string{dir, file}, 1000, 1<<20); got != 1650 {
		t.Errorf("the whole count %d, want 1650", got)
	}
	if got := bytesUpTo(ctx, []string{dir, file}, 0, 150); got <= 150 || got >= 600 {
		t.Errorf("the count past a limit of 150 is %d: it went on past the first file over it", got)
	}
	if got := bytesUpTo(ctx, []string{filepath.Join(dir, "missing")}, 7, 1<<20); got != 7 {
		t.Errorf("a missing place counts %d", got-7)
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
