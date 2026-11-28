package session

import (
	"sync/atomic"
	"testing"
	"time"
)

// TestIdleFiresAfterTheLimitWithNoProgress pins the timer of the inactivity limit on a
// clock of the test's: progress moves the end of the limit, and the timer fires once,
// when the limit passed since the last progress.
func TestIdleFiresAfterTheLimitWithNoProgress(t *testing.T) {
	now := time.Unix(1000, 0)
	w := newIdle(time.Hour, func() time.Time { return now })
	var fired atomic.Int32
	w.arm(func() { fired.Add(1) })
	defer w.stop()

	now = now.Add(30 * time.Minute)
	w.progress()
	now = now.Add(40 * time.Minute)
	w.check()
	if fired.Load() != 0 {
		t.Fatal("the timer fired 40 minutes after progress, within the limit of an hour")
	}
	now = now.Add(20 * time.Minute)
	w.check()
	if fired.Load() != 1 {
		t.Fatalf("the timer fired %d times an hour after the last progress, want 1", fired.Load())
	}
	now = now.Add(2 * time.Hour)
	w.check()
	if fired.Load() != 1 {
		t.Errorf("the timer fired %d times, want 1", fired.Load())
	}
}

// TestIdleStopped pins a stopped timer: it does not fire, also when its time falls.
func TestIdleStopped(t *testing.T) {
	now := time.Unix(1000, 0)
	w := newIdle(time.Minute, func() time.Time { return now })
	var fired atomic.Int32
	w.arm(func() { fired.Add(1) })
	w.stop()
	now = now.Add(time.Hour)
	w.check()
	if fired.Load() != 0 {
		t.Error("a stopped timer fired")
	}
}

// TestIdleZeroIsNoLimit pins a limit of 0: no timer, and its methods do nothing.
func TestIdleZeroIsNoLimit(t *testing.T) {
	w := newIdle(0, time.Now)
	if w != nil {
		t.Fatalf("newIdle(0) = %v, want nil", w)
	}
	w.progress()
	w.arm(func() { t.Error("a limit of 0 fired") })
	w.stop()
}
