package gateway

import (
	"slices"
	"sync"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway/internal/proxy"
	"github.com/qoryai/forager/gateway/internal/run"
)

// egressLog numbers a run's dev.qory.run.egress, of the run's proxy, its stack proxy and
// its push proxy, and one dev.qory.run.egress_ended for each connected one: its end
// once, and at the run's end a cut for each still open ([egressLog.cutOpen]). Its lock
// orders a connection's record against its end and against the run's end, so every
// connected record has its end after it and before dev.qory.run.exited.
type egressLog struct {
	emit func(typ string, data map[string]any)
	mu   sync.Mutex
	// open are the flows of the connected records that have not ended, in the order
	// they were numbered.
	open []*proxy.Flow
	// closed is set by cutOpen: a connected record numbered after it is cut at once.
	closed bool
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
	l.open = append(l.open, d.Flow)
}

// ended numbers the end of f in state, when f is open. The end of a flow that is not
// open, one whose record was not connected or that cutOpen ended, is dropped.
func (l *egressLog) ended(f *proxy.Flow, state string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := slices.Index(l.open, f)
	if i < 0 {
		return
	}
	l.open = slices.Delete(l.open, i, i+1)
	l.emit(event.RunEgressEnded, run.EgressEnded(f, state))
}

// cutOpen numbers a cut for each flow still open, with its bytes so far, in the order
// their records were numbered. A nil log has none.
func (l *egressLog) cutOpen() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for _, f := range l.open {
		l.emit(event.RunEgressEnded, run.EgressEnded(f, proxy.FlowCut))
	}
	l.open = nil
}
