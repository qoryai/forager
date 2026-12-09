package gateway

import (
	"cmp"
	"slices"
	"sync"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway/internal/proxy"
	"github.com/qoryai/forager/gateway/internal/routine"
	"github.com/qoryai/forager/gateway/internal/run"
)

// egressLog numbers a run's dev.qory.run.egress, of the run's proxy, its stack proxy and
// its push proxy, and one dev.qory.run.egress_ended for each connected one: its end
// once, and at the run's end a cut for each still open ([egressLog.cutOpen]).
//
// A record is numbered on the goroutine that observes it. An end is queued, and one
// goroutine at a time numbers the queue, so the answer to the session does not wait for
// the record. An end is queued only after its record was numbered, and cutOpen waits
// for the queue, so every connected record has its end after it and before
// dev.qory.run.exited.
type egressLog struct {
	emit   func(typ string, data map[string]any)
	report func(string)
	mu     sync.Mutex
	// open are the flows of the connected records that have not ended, each with its
	// place in the order the records were numbered.
	open map[*proxy.Flow]uint64
	next uint64
	// queue are the data of the ends to number, in order; writing is set while a
	// goroutine numbers them, and idle is signalled when it stops.
	queue   []map[string]any
	writing bool
	idle    sync.Cond
	// closed is set by cutOpen: a connected record numbered after it is cut at once.
	closed bool
}

// newEgressLog is an egressLog that numbers with emit; report gets a panic of the
// goroutine that numbers the ends.
func newEgressLog(emit func(typ string, data map[string]any), report func(string)) *egressLog {
	l := &egressLog{emit: emit, report: report, open: map[*proxy.Flow]uint64{}}
	l.idle.L = &l.mu
	return l
}

// observe numbers the dev.qory.run.egress of d, with data. A connected one with a flow
// is open until its end, or, once cutOpen ran, is cut at once.
func (l *egressLog) observe(d proxy.Decision, data map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.emit(event.RunEgress, data)
	if d.Outcome != proxy.Connected || d.Flow == nil {
		return
	}
	if l.closed {
		l.emit(event.RunEgressEnded, run.EgressEnded(d.Flow, proxy.FlowCut))
		return
	}
	l.open[d.Flow] = l.next
	l.next++
}

// ended queues the end of f in state, with its counts and time taken first, when f is
// open. The end of a flow that is not open, one whose record was not connected or that
// cutOpen ended, is dropped.
func (l *egressLog) ended(f *proxy.Flow, state string) {
	data := run.EgressEnded(f, state)
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.open[f]; !ok {
		return
	}
	delete(l.open, f)
	l.queue = append(l.queue, data)
	if !l.writing {
		l.writing = true
		routine.Go(l.report, l.write)
	}
}

// write numbers the queued ends until the queue is empty. A panic stops it with the
// queue dropped, and lets cutOpen go on.
func (l *egressLog) write() {
	stopped := false
	defer func() {
		if !stopped {
			l.mu.Lock()
			l.queue, l.writing = nil, false
			l.idle.Broadcast()
			l.mu.Unlock()
		}
	}()
	for {
		l.mu.Lock()
		q := l.queue
		l.queue = nil
		if len(q) == 0 {
			l.writing, stopped = false, true
			l.idle.Broadcast()
			l.mu.Unlock()
			return
		}
		l.mu.Unlock()
		for _, data := range q {
			l.emit(event.RunEgressEnded, data)
		}
	}
}

// cutOpen waits until the queued ends are numbered, then numbers a cut for each flow
// still open, with its bytes so far, in the order their records were numbered. A nil
// log has none.
func (l *egressLog) cutOpen() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for l.writing {
		l.idle.Wait()
	}
	open := make([]*proxy.Flow, 0, len(l.open))
	for f := range l.open {
		open = append(open, f)
	}
	slices.SortFunc(open, func(a, b *proxy.Flow) int { return cmp.Compare(l.open[a], l.open[b]) })
	for _, f := range open {
		l.emit(event.RunEgressEnded, run.EgressEnded(f, proxy.FlowCut))
	}
	clear(l.open)
}
