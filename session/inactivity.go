package session

import (
	"sync"
	"sync/atomic"
	"time"
)

// idle is the timer of SessionSpec.Inactivity: it calls fire once no progress was
// seen for limit. progress is one atomic store, so the transcript's reads, the
// runtime's output and the run socket call it as often as they see progress. The
// timer reads the time of the last progress when it falls, and starts again for the
// rest of the limit when progress came since. A nil *idle is no limit.
type idle struct {
	limit time.Duration
	now   func() time.Time
	start time.Time
	// last is the time of the last progress, as nanoseconds since start.
	last atomic.Int64

	mu    sync.Mutex
	timer *time.Timer
	fire  func()
	done  bool
}

// newIdle returns the timer of limit, nil for 0, not started yet; now is the clock,
// time.Now outside tests.
func newIdle(limit time.Duration, now func() time.Time) *idle {
	if limit <= 0 {
		return nil
	}
	return &idle{limit: limit, now: now, start: now()}
}

// progress sets the time of the last progress to now. It may be called from any
// goroutine, before arm and after stop.
func (w *idle) progress() {
	if w == nil {
		return
	}
	w.last.Store(int64(w.now().Sub(w.start)))
}

// quiet reports whether half of the limit passed since the last progress. It may be
// called from any goroutine.
func (w *idle) quiet() bool {
	return w.now().Sub(w.start)-time.Duration(w.last.Load()) >= w.limit/2
}

// progressFunc is progress, nil for no limit.
func (w *idle) progressFunc() func() {
	if w == nil {
		return nil
	}
	return w.progress
}

// arm counts the limit from now on, and calls fire once, from the timer's goroutine,
// when it passes with no progress.
func (w *idle) arm(fire func()) {
	if w == nil {
		return
	}
	w.progress()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.fire = fire
	w.timer = time.AfterFunc(w.limit, w.check)
}

// check calls fire when the limit passed since the last progress, and otherwise
// starts the timer again for the rest of the limit.
func (w *idle) check() {
	w.mu.Lock()
	if w.done {
		w.mu.Unlock()
		return
	}
	quiet := w.now().Sub(w.start) - time.Duration(w.last.Load())
	if quiet < w.limit {
		w.timer.Reset(w.limit - quiet)
		w.mu.Unlock()
		return
	}
	w.done = true
	fire := w.fire
	w.mu.Unlock()
	fire()
}

// stop ends the timer: fire is not called after stop returns, unless check already
// decided to call it.
func (w *idle) stop() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.done = true
	if w.timer != nil {
		w.timer.Stop()
	}
}
