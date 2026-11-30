package session

import (
	"context"
	"fmt"
	"io/fs"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/qoryai/forager/wall"
)

// stepDiskCap is the most bytes a step may add to its writable places and its
// container's writable layer together: past it, [Run.RunStep] stops the step. The bytes
// in the places before the step starts do not count.
const stepDiskCap int64 = 10 << 30

// stepDiskShown is stepDiskCap as the step's error writes it.
const stepDiskShown = "10 GiB"

// stepSizeEvery is how often RunStep adds up a running step's bytes.
var stepSizeEvery = 2 * time.Second

// writablePlaces are the paths on this machine of the step's writable places, as
// resolved, each once and none inside another, so no byte is counted twice.
func writablePlaces(sources []bindSource) []string {
	var paths []string
	for _, b := range sources {
		if !b.Writable || b.readOnly || b.Kind != "" {
			continue
		}
		p := b.Resolved
		if p == "" {
			p = b.Path
		}
		paths = append(paths, filepath.Clean(p))
	}
	slices.Sort(paths)
	var out []string
	for _, p := range paths {
		// A folder sorts before the paths below it.
		if !slices.ContainsFunc(out, func(k string) bool { return p == k || isUnder(k, p) }) {
			out = append(out, p)
		}
	}
	return out
}

// isUnder reports whether p lies below dir; both are clean.
func isUnder(dir, p string) bool {
	return strings.HasPrefix(p, strings.TrimSuffix(dir, string(filepath.Separator))+string(filepath.Separator))
}

// bytesUpTo adds the disk space that the regular files in paths take to from, and stops
// counting once the total passes limit or ctx ends, so a walk of a large tree ends
// early. A file counts its blocks on the disk, so a sparse file counts only its written
// blocks, and a file with several names counts once ([fileUsage]). A name that cannot be read counts
// 0: one that is gone, and a folder that the containers' user can read and Forager
// cannot, such as a folder of mode 0700 when the wall runs the containers as another
// uid. The free-space floor, stepFreeFloor, stops a step that hides bytes that way.
func bytesUpTo(ctx context.Context, paths []string, from, limit int64) int64 {
	total := from
	seen := map[fileID]bool{}
	for _, root := range paths {
		if total > limit || ctx.Err() != nil {
			break
		}
		filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				if info, err := d.Info(); err == nil {
					size, id, linked := fileUsage(info)
					if !linked || !seen[id] {
						total += size
					}
					if linked {
						seen[id] = true
					}
				}
			}
			if total > limit || ctx.Err() != nil {
				return fs.SkipAll
			}
			return nil
		})
	}
	return total
}

// stepFreeFloor is the least free space a step may leave on the file system of each of
// its writable places: below it, [Run.RunStep] stops the step. It also stops a step that
// fills the disk where no count of files sees it: through files it deleted but keeps
// open, or in folders that Forager cannot read.
const stepFreeFloor int64 = 1 << 30

// stepFreeShown is stepFreeFloor as the step's error writes it.
const stepFreeShown = "1 GiB"

// freeSpace is the bytes free to this process on the file system of path.
var freeSpace = freeBytes

// stepDiskError is the error and log line of a step that the disk watch stopped after
// took, whose files stay in dir: for low free space when low, else for the bytes the
// step added.
func stepDiskError(low bool, took time.Duration, dir string) error {
	cause := fmt.Sprintf("Make the step write less: it wrote more than %s.", stepDiskShown)
	if low {
		cause = fmt.Sprintf("Free disk space on the machine, or make the step write less: under %s was left.", stepFreeShown)
	}
	return fmt.Errorf("%s\nThe step was stopped after %d s; its files stay in %s.", cause, int(took/time.Second), pathShown(dir))
}

// stepBaseline is the disk space that the files in places take before the step starts,
// which the cap of the step's growth starts from.
func stepBaseline(ctx context.Context, places []string) int64 {
	return bytesUpTo(ctx, places, 0, math.MaxInt64)
}

// watchStepDisk checks the step every stepSizeEvery until ctx ends, in two loops that
// never wait for each other: the free space on the file system of each of places and of
// the engine's folder of writable layers ([wall.StepWrapper.StepDataDir]), and
// the container's writable layer that stepper reports added to the files in places,
// less baseline. A walk of millions of files can take long, and the free space is read
// meanwhile, so a step that fills the disk through a file it deleted but keeps open is
// stopped on time. It sends on the returned channel once, and stops both loops, once
// free space drops under stepFreeFloor, true, or the step added more than stepDiskCap,
// false. A free space or a size that cannot be read is not counted, as before the
// container starts. The caller ends ctx and waits for done before it removes the
// container.
func watchStepDisk(ctx context.Context, stepper wall.StepWrapper, places []string, baseline int64) (low <-chan bool, done <-chan struct{}) {
	o, d := make(chan bool, 1), make(chan struct{})
	ctx, cancel := context.WithCancel(ctx)
	stop := func(low bool) {
		select {
		case o <- low:
		default:
		}
		cancel()
	}
	every := func(check func() bool) func() {
		return func() {
			t := time.NewTicker(stepSizeEvery)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				if check() {
					return
				}
			}
		}
	}
	floors := places
	if dir := stepper.StepDataDir(); dir != "" {
		floors = append(slices.Clone(places), dir)
	}
	floor := every(func() bool {
		for _, p := range floors {
			if free, err := freeSpace(p); err == nil && free < stepFreeFloor {
				stop(true)
				return true
			}
		}
		return false
	})
	size := every(func() bool {
		layer, err := stepper.StepSize(ctx)
		if err != nil {
			layer = 0
		}
		if bytesUpTo(ctx, places, layer, baseline+stepDiskCap)-baseline > stepDiskCap && ctx.Err() == nil {
			stop(false)
			return true
		}
		return false
	})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); floor() }()
	go func() { defer wg.Done(); size() }()
	go func() {
		wg.Wait()
		cancel()
		close(d)
	}()
	return o, d
}
