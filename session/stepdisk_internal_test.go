package session

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qoryai/forager/wall"
)

// writeFile writes size bytes of a pattern that no file system stores as a hole, and
// returns the disk space the file takes as [fileUsage] reads it.
func writeFile(t *testing.T, p string, size int) int64 {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, size)
	for i := range b {
		b[i] = byte(i%251 + 1)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	n, _, _ := fileUsage(info)
	return n
}

// TestBytesUpToStopsAtTheLimit pins the count of a step's writable places: the disk
// space of the regular files below each place, a writable file too, added to the
// layer's bytes, and a count that stops once it passes the limit. A name that is gone
// counts 0.
func TestBytesUpToStopsAtTheLimit(t *testing.T) {
	dir := t.TempDir()
	var want int64
	for _, name := range []string{"a", "sub/b", "sub/deeper/c"} {
		want += writeFile(t, filepath.Join(dir, name), 64<<10)
	}
	file := filepath.Join(t.TempDir(), "out.log")
	want += writeFile(t, file, 8<<10)
	ctx := context.Background()
	if got := bytesUpTo(ctx, []string{dir, file}, 1000, 1<<30); got != 1000+want {
		t.Errorf("the whole count %d, want %d", got, 1000+want)
	}
	if got := bytesUpTo(ctx, []string{dir, file}, 0, 1); got <= 1 || got >= want {
		t.Errorf("the count past a limit of 1 is %d: it went on past the first file over it", got)
	}
	if got := bytesUpTo(ctx, []string{filepath.Join(dir, "missing"), filepath.Join(dir, "a", "x")}, 7, 1<<30); got != 7 {
		t.Errorf("a missing place and a name below a file count %d", got-7)
	}
}

// TestBytesUpToCountsTheDiskSpaceOnce pins what a file counts: a sparse file counts the
// blocks it has, not its length, and a file with two names counts once.
func TestBytesUpToCountsTheDiskSpaceOnce(t *testing.T) {
	dir := t.TempDir()
	sparse := filepath.Join(dir, "sparse")
	f, err := os.Create(sparse)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 30); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if got := bytesUpTo(context.Background(), []string{dir}, 0, 1<<40); got >= 1<<20 {
		t.Errorf("a sparse file of 1 GiB counts %d", got)
	}
	os.Remove(sparse)
	one := writeFile(t, filepath.Join(dir, "data"), 64<<10)
	if err := os.Link(filepath.Join(dir, "data"), filepath.Join(dir, "same")); err != nil {
		t.Fatal(err)
	}
	if got := bytesUpTo(context.Background(), []string{dir}, 0, 1<<40); got != one {
		t.Errorf("a file with two names counts %d, want %d", got, one)
	}
}

// TestBytesUpToCountsAnUnreadableFolderAsNothing pins a folder that Forager cannot read,
// as one that the containers' user made with mode 0700: it counts 0 and the walk goes
// on to the next file.
func TestBytesUpToCountsAnUnreadableFolderAsNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a folder of mode 0000")
	}
	dir := t.TempDir()
	hidden := filepath.Join(dir, "hidden")
	writeFile(t, filepath.Join(hidden, "big"), 64<<10)
	want := writeFile(t, filepath.Join(dir, "z"), 8<<10)
	if err := os.Chmod(hidden, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(hidden, 0o755) })
	if got := bytesUpTo(context.Background(), []string{dir}, 0, 1<<30); got != want {
		t.Errorf("the count %d, want %d", got, want)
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

// sizeStepper is a step wrapper whose StepSize returns layer.
type sizeStepper struct {
	wall.StepWrapper
	layer atomic.Int64
}

func (s *sizeStepper) StepSize(context.Context) (int64, error) { return s.layer.Load(), nil }

func (s *sizeStepper) StepDataDir() string { return "" }

// TestTheDiskWatchCountsTheStepsGrowth pins the watch's cap on what the step adds:
// with the places' files in the baseline, a layer of exactly the cap does not stop the
// step, and one byte more does.
func TestTheDiskWatchCountsTheStepsGrowth(t *testing.T) {
	defer func(d time.Duration) { stepSizeEvery = d }(stepSizeEvery)
	stepSizeEvery = 5 * time.Millisecond
	defer func(f func(string) (int64, error)) { freeSpace = f }(freeSpace)
	freeSpace = func(string) (int64, error) { return 100 << 30, nil }
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "clone"), 64<<10)
	places := []string{dir}
	baseline := stepBaseline(context.Background(), places)
	for _, c := range []struct {
		layer int64
		stops bool
	}{{stepDiskCap, false}, {stepDiskCap + 1, true}} {
		ctx, cancel := context.WithCancel(context.Background())
		s := &sizeStepper{}
		s.layer.Store(c.layer)
		low, done := watchStepDisk(ctx, s, places, baseline)
		select {
		case isLow := <-low:
			if !c.stops || isLow {
				t.Errorf("a layer of %d stopped the step, low %v", c.layer, isLow)
			}
		case <-time.After(200 * time.Millisecond):
			if c.stops {
				t.Errorf("a layer of %d did not stop the step", c.layer)
			}
		}
		cancel()
		<-done
	}
}

// blockedStepper is a step wrapper whose StepSize blocks until its context ends, as a
// size pass that a walk of millions of files holds up.
type blockedStepper struct{ wall.StepWrapper }

func (blockedStepper) StepSize(ctx context.Context) (int64, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}

func (blockedStepper) StepDataDir() string { return "" }

// TestTheFreeSpaceFloorDoesNotWaitForTheWalk pins the floor in a loop apart from the
// size pass: while the size pass blocks, free space under the floor still stops the
// step, and the size pass ends with it.
func TestTheFreeSpaceFloorDoesNotWaitForTheWalk(t *testing.T) {
	defer func(d time.Duration) { stepSizeEvery = d }(stepSizeEvery)
	stepSizeEvery = 5 * time.Millisecond
	defer func(f func(string) (int64, error)) { freeSpace = f }(freeSpace)
	var free atomic.Int64
	free.Store(100 << 30)
	freeSpace = func(string) (int64, error) { return free.Load(), nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	low, done := watchStepDisk(ctx, blockedStepper{}, []string{t.TempDir()}, 0)
	time.Sleep(50 * time.Millisecond)
	free.Store(stepFreeFloor - 1)
	select {
	case isLow := <-low:
		if !isLow {
			t.Error("the watch stopped for the cap, not the floor")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the floor waited for the blocked size pass")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the size pass did not end with the floor's stop")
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
