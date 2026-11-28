package session

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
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

// stepDiskError is the error and log line of a step that the disk cap stopped after
// took, whose files stay in dir.
func stepDiskError(took time.Duration, dir string) error {
	return fmt.Errorf("Make the step write less: it wrote more than %s.\nThe step was stopped after %d s; its files stay in %s.",
		stepDiskShown, int(took/time.Second), pathShown(dir))
}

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
// once the total passes limit or ctx ends, so a walk of a large tree ends early. A file
// or folder that cannot be read is not counted: the step may remove it while the walk
// runs.
func bytesUpTo(ctx context.Context, paths []string, from, limit int64) int64 {
	total := from
	for _, root := range paths {
		if total > limit || ctx.Err() != nil {
			break
		}
		filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.Type().IsRegular() {
				if info, err := d.Info(); err == nil {
					total += info.Size()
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

// watchStepDisk adds up the step's bytes every stepSizeEvery, the container's writable
// layer that stepper reports and the files in places, until ctx ends. It closes the
// returned channel once the total passes stepDiskCap, and stops then. A size the wall
// cannot read counts as 0, as before the container starts. The caller ends ctx and
// waits for done before it removes the container.
func watchStepDisk(ctx context.Context, stepper wall.StepWrapper, places []string) (over, done <-chan struct{}) {
	o, d := make(chan struct{}), make(chan struct{})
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
			layer, err := stepper.StepSize(ctx)
			if err != nil {
				layer = 0
			}
			if bytesUpTo(ctx, places, layer, stepDiskCap) > stepDiskCap {
				close(o)
				return
			}
		}
	}()
	return o, d
}
