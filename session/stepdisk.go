package session

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/qoryai/forager/wall"
)

// stepDiskCap is the most bytes a step may have in its writable places and its
// container's writable layer together: past it, [Run.RunStep] stops the step.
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

// bytesUpTo adds the sizes of the regular files in paths to from, and stops counting
// once the total passes limit or ctx ends, so a walk of a large tree ends early. A name
// that is gone, or no longer a folder, is not counted: the step may remove or replace it
// while the walk runs. Any other error, such as a folder the step made unreadable, stops
// the walk and is unreadable, the path that could not be read: its bytes cannot be
// counted, so the caller stops the step.
func bytesUpTo(ctx context.Context, paths []string, from, limit int64) (total int64, unreadable string) {
	total = from
	for _, root := range paths {
		if total > limit || unreadable != "" || ctx.Err() != nil {
			break
		}
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				var info fs.FileInfo
				if info, err = d.Info(); err == nil {
					total += info.Size()
				}
			}
			if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				unreadable = p
				return fs.SkipAll
			}
			if total > limit || ctx.Err() != nil {
				return fs.SkipAll
			}
			return nil
		})
	}
	return total, unreadable
}

// stepFreeFloor is the least free space a step may leave on the file system of each of
// its writable places: below it, [Run.RunStep] stops the step. It also stops a step that
// fills the disk through files it deleted but keeps open, which no walk counts.
const stepFreeFloor int64 = 1 << 30

// stepFreeShown is stepFreeFloor as the step's error writes it.
const stepFreeShown = "1 GiB"

// freeSpace is the bytes free to this process on the file system of path.
var freeSpace = freeBytes

// diskStop is why the disk watch stopped a step: unreadable, a path whose bytes could
// not be counted; low, free space under stepFreeFloor; else the bytes passed stepDiskCap.
type diskStop struct {
	unreadable string
	low        bool
}

// stepDiskError is the error and log line of a step that the disk watch stopped for why
// after took, whose files stay in dir.
func stepDiskError(why diskStop, took time.Duration, dir string) error {
	var cause string
	switch {
	case why.unreadable != "":
		cause = fmt.Sprintf("Make the step write less, and keep its folders readable: it made %s unreadable.", pathShown(why.unreadable))
	case why.low:
		cause = fmt.Sprintf("Free disk space on the machine, or make the step write less: under %s was left.", stepFreeShown)
	default:
		cause = fmt.Sprintf("Make the step write less: it wrote more than %s.", stepDiskShown)
	}
	return fmt.Errorf("%s\nThe step was stopped after %d s; its files stay in %s.", cause, int(took/time.Second), pathShown(dir))
}

// watchStepDisk checks the step every stepSizeEvery until ctx ends: the free space on
// the file system of each of places, then the container's writable layer that stepper
// reports added to the files in places. It sends why on the returned channel, and stops,
// once free space drops under stepFreeFloor, a path cannot be read, or the total passes
// stepDiskCap. A free space or a size that cannot be read is not counted, as before the
// container starts. The caller ends ctx and waits for done before it removes the
// container.
func watchStepDisk(ctx context.Context, stepper wall.StepWrapper, places []string) (stop <-chan diskStop, done <-chan struct{}) {
	o, d := make(chan diskStop, 1), make(chan struct{})
	go func() {
		defer close(d)
		t := time.NewTicker(stepSizeEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			for _, p := range places {
				if free, err := freeSpace(p); err == nil && free < stepFreeFloor {
					o <- diskStop{low: true}
					return
				}
			}
			layer, err := stepper.StepSize(ctx)
			if err != nil {
				layer = 0
			}
			total, unreadable := bytesUpTo(ctx, places, layer, stepDiskCap)
			if unreadable != "" || total > stepDiskCap {
				o <- diskStop{unreadable: unreadable}
				return
			}
		}
	}()
	return o, d
}
