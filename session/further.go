package session

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/qoryai/forager/accesskey"
)

// furtherSetup is a setup with a name, [SetupSpec.Name]: a setup container that starts
// after a join, beside the first setup, on a network of its own. The run keeps it after
// its removal, so its name is used once per run and its folder stays its own.
type furtherSetup struct {
	// dir is the bind of its working folder.
	dir bindSource
	// up is its container from the call of StartSetup until RemoveSetup removes it, nil
	// otherwise.
	up setupContainer
	// failed is the number of its step that failed, 0 for none: no join names it then.
	failed int
}

// setupNameShape is the shape of [SetupSpec.Name]: 1 to 32 of a-z, 0-9 and -.
var setupNameShape = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// SetupTimeoutError is the error of [Run.Setup] when the setup ran past
// SetupSpec.Timeout: Name is the setup's name, empty for the first, and Step the number
// of the step that ran at the limit, which ended cancelled with the reason timeout. The
// setup container was removed after it, with its wall step; an error of that removal is
// joined to this one.
type SetupTimeoutError struct {
	Name    string
	Step    int
	Timeout time.Duration
}

// Error is the fix first: Give the setup more than 5m0s, or make its commands faster: ...
func (e *SetupTimeoutError) Error() string {
	setup := "the setup"
	if e.Name != "" {
		setup += " " + e.Name
	}
	return fmt.Sprintf("Give %s more than %s, or make its commands faster: step %d still ran at the limit.", setup, e.Timeout, e.Step)
}

// errSetupTimeout is the cause of the context of a setup that ran past its time limit.
var errSetupTimeout = errors.New("the setup ran past its time limit")

// checkFurther refuses a further setup, spec with a Name, before anything is written.
// The caller holds r.joining.
func (r *Run) checkFurther(spec SetupSpec) error {
	name := spec.Name
	switch {
	case !setupNameShape.MatchString(name) || strings.HasPrefix(name, "qory-"):
		return fmt.Errorf("Name the setup with 1 to 32 of a-z, 0-9 and -, not starting with qory-: %s is not such a name.", accesskey.ShownName(name, true))
	case r.further[name] != nil:
		return fmt.Errorf("Give the setup another name: the setup %s ran in this run already.", name)
	case r.numbered == 0:
		return fmt.Errorf("Join the run before the setup %s: a setup with a name starts after a join.", name)
	case spec.Unprivileged:
		return fmt.Errorf("Start the setup %s without Unprivileged: a join names it, and no session joins beside an unprivileged setup.", name)
	}
	return nil
}

// furtherUp is the name of a further setup whose container runs, "" for none.
func (r *Run) furtherUp() string {
	for _, name := range slices.Sorted(maps.Keys(r.further)) {
		if r.further[name].up != nil {
			return name
		}
	}
	return ""
}

// overlapping reports whether a and b are the same place or one lies inside the other, as
// they resolve.
func overlapping(a, b bindSource) bool {
	in, _ := holds(a.at, b.at)
	out, _ := holds(b.at, a.at)
	return in || out
}

// checkFurtherPlaces checks sources, the places that a join or a setup binds, against the
// run's further setups and the places the run wrote. starts is the name of the further
// setup that starts, joins the name that a join names in SessionSpec.SetupName, "" for
// none. A further setup's folder overlaps no place in r.wrote and no other further
// setup's folder. A join with a name works in that setup's folder, dir, and binds
// nothing else that overlaps a place in r.wrote or any further setup's folder. Any other
// join or setup binds no further setup's folder.
func (r *Run) checkFurtherPlaces(sources []bindSource, starts, joins, dir string) error {
	var own *bindSource
	if joins != "" {
		f := r.further[joins]
		at, err := split(dir, 0)
		if err != nil {
			return fmt.Errorf("cannot resolve the workspace %s: %w", pathShown(dir), accesskey.ShownError(err))
		}
		if _, same := holds(f.dir.at, at); !same {
			return fmt.Errorf("Set SessionSpec.Dir to %s, the folder of the setup %s: a join that names a setup works in its folder.", pathShown(f.dir.Path), joins)
		}
		own = &f.dir
	}
	for _, s := range sources {
		if s.Kind != "" {
			continue
		}
		if own != nil {
			if _, same := holds(own.at, s.at); same {
				continue
			}
		}
		if starts != "" || joins != "" {
			for _, w := range r.wrote {
				if overlapping(s, w) {
					if starts != "" {
						return fmt.Errorf("Start the setup %s in a folder that no session, setup or step of this run wrote: %s overlaps %s.", starts, pathShown(s.Path), pathShown(w.Path))
					}
					return fmt.Errorf("Leave %s out of the join that names the setup %s: a session, setup or step of this run wrote %s.", pathShown(s.Path), joins, pathShown(w.Path))
				}
			}
		}
		for _, name := range slices.Sorted(maps.Keys(r.further)) {
			if f := r.further[name]; overlapping(s, f.dir) {
				return fmt.Errorf("Leave %s out: it overlaps %s, the folder of the setup %s, which only a join that names that setup binds.", pathShown(s.Path), pathShown(f.dir.Path), name)
			}
		}
	}
	return nil
}

// addWrote adds to r.wrote each place of sources that the run's containers bound
// writable, apart from a further setup's folder, which the run keeps in r.further.
func (r *Run) addWrote(sources []bindSource) {
	for _, s := range sources {
		if s.Kind != "" || !s.Writable || s.readOnly {
			continue
		}
		further := false
		for _, f := range r.further {
			if _, same := holds(f.dir.at, s.at); same {
				further = true
			}
		}
		if !further {
			r.wrote = append(r.wrote, s)
		}
	}
}
