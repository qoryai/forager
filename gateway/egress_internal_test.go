package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qoryai/forager/contracts"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/gateway/internal/proxy"
	"github.com/qoryai/forager/gateway/internal/stream"
)

// egressEmitted is an egressLog whose emits are kept as "egress <request id> <outcome>"
// and "ended <request id> <state>", and a func that returns them.
func egressEmitted() (*egressLog, func() []string) {
	var mu sync.Mutex
	var out []string
	l := newEgressLog(func(typ string, data map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		if typ == event.RunEgress {
			out = append(out, fmt.Sprint("egress ", data["request_id"], " ", data["outcome"]))
			return
		}
		out = append(out, fmt.Sprint("ended ", data["request_id"], " ", data["state"]))
	}, nil)
	return l, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(out)
	}
}

// flowDecision is a decision with the request id id and the outcome, with a flow.
func flowDecision(id, outcome string) proxy.Decision {
	return proxy.Decision{RequestID: id, Outcome: outcome, Flow: &proxy.Flow{RequestID: id}}
}

// TestTheEgressLogEndsEachConnectedRecordOnce pins egressLog: a connected record is
// open until its end, which is numbered once; a refused or dial_failed record, and a
// record with no flow, gets no end; cutOpen numbers one cut per record still open, in
// order; after it, a connected record is cut at once and an end is dropped.
func TestTheEgressLogEndsEachConnectedRecordOnce(t *testing.T) {
	l, out := egressEmitted()
	ds := []proxy.Decision{flowDecision("1", proxy.Connected), flowDecision("2", proxy.Connected), flowDecision("3", proxy.Refused), flowDecision("4", proxy.DialFailed), flowDecision("5", proxy.Connected)}
	for _, d := range ds {
		l.observe(d, map[string]any{"request_id": d.RequestID, "outcome": d.Outcome})
	}
	l.observe(proxy.Decision{RequestID: "6", Outcome: proxy.Connected}, map[string]any{"request_id": "6", "outcome": proxy.Connected})
	l.ended(ds[1].Flow, proxy.FlowClosed)
	l.ended(ds[1].Flow, proxy.FlowCut)
	l.ended(ds[2].Flow, proxy.FlowCut)
	l.ended(ds[3].Flow, proxy.FlowCut)
	l.cutOpen()
	l.cutOpen()
	l.ended(ds[0].Flow, proxy.FlowClosed)
	late := flowDecision("7", proxy.Connected)
	l.observe(late, map[string]any{"request_id": "7", "outcome": proxy.Connected})
	l.ended(late.Flow, proxy.FlowClosed)
	want := []string{
		"egress 1 connected", "egress 2 connected", "egress 3 refused", "egress 4 dial_failed", "egress 5 connected", "egress 6 connected",
		"ended 2 closed",
		"ended 1 cut", "ended 5 cut",
		"egress 7 connected", "ended 7 cut",
	}
	if got := out(); !slices.Equal(got, want) {
		t.Errorf("the log numbered\n %q\nwant\n %q", got, want)
	}
	var none *egressLog
	none.cutOpen()
}

// TestAnEndDoesNotWaitForItsRecord pins the queue of egressLog: ended returns while the
// end's record is still being numbered, and cutOpen waits for it, so the end comes
// before the cuts.
func TestAnEndDoesNotWaitForItsRecord(t *testing.T) {
	var mu sync.Mutex
	var out []string
	release := make(chan struct{})
	l := newEgressLog(func(typ string, data map[string]any) {
		if typ == event.RunEgressEnded && data["state"] == proxy.FlowClosed {
			<-release
		}
		mu.Lock()
		defer mu.Unlock()
		out = append(out, fmt.Sprint(typ, " ", data["request_id"], " ", data["state"]))
	}, nil)
	ds := []proxy.Decision{flowDecision("1", proxy.Connected), flowDecision("2", proxy.Connected)}
	for _, d := range ds {
		l.observe(d, map[string]any{"request_id": d.RequestID})
	}
	l.ended(ds[0].Flow, proxy.FlowClosed)
	cut := make(chan struct{})
	go func() {
		l.cutOpen()
		close(cut)
	}()
	select {
	case <-cut:
		t.Fatal("cutOpen returned before the queued end was numbered")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-cut
	want := []string{event.RunEgress + " 1 <nil>", event.RunEgress + " 2 <nil>", event.RunEgressEnded + " 1 closed", event.RunEgressEnded + " 2 cut"}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(out, want) {
		t.Errorf("the log numbered %q; want %q", out, want)
	}
}

// TestTheRunsEndCutsAnOpenConnection pins linkRun.end on a run whose proxy hands over
// no end of a connection: the end numbers the connection's cut, with its request id,
// after its egress and before the gateway's run.exited, and the cut passes the
// contract's schema.
func TestTheRunsEndCutsAnOpenConnection(t *testing.T) {
	dir := t.TempDir()
	g := &Gateway{cfg: Config{Dir: dir}, report: func(string) {}, stream: stream.New(stream.Config{Dir: dir}), base: context.Background(), runs: map[string]*linkRun{}}
	runID := event.NewRunID()
	st, err := g.stream.Open(runID)
	if err != nil {
		t.Fatal(err)
	}
	started := event.Event{SpecVersion: "1.0", ID: event.NewID(), Source: event.Source(runID), Type: event.RunStarted, Subject: runID,
		DataSchema: event.DataSchema(event.RunStarted), Data: map[string]any{"opened_by": "run", "forager_version": "test"}}
	if _, err := st.Accept([]event.Event{started}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	lr := &linkRun{g: g, id: runID, st: st, ctx: ctx, cancel: cancel, opened: true, seen: map[string]bool{}, done: make(chan struct{})}
	lr.egress = newEgressLog(func(typ string, data map[string]any) { lr.st.Emit(typ, data) }, nil)
	id := strings.Repeat("ab", 16)
	d := flowDecision(id, proxy.Connected)
	lr.egress.observe(d, map[string]any{"host": "a.example", "port": 443, "method": "CONNECT", "decision": "allowed", "mode": "enforce", "rule": "a.example", "outcome": "connected", "request_id": id})
	lr.end(batchRefused)
	<-lr.done
	b, err := os.ReadFile(filepath.Join(st.Dir(), "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	schema, err := contracts.Compile("events/run.egress_ended.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var ev struct {
			Type string          `json:"type"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Type == event.RunEgressEnded {
			var data map[string]any
			json.Unmarshal(ev.Data, &data)
			got = append(got, fmt.Sprint(ev.Type, " ", data["request_id"] == id, " ", data["state"]))
			doc, _ := contracts.Decode("data.json", ev.Data)
			if err := schema.Validate(doc); err != nil {
				t.Errorf("the cut %s: %v", ev.Data, err)
			}
			continue
		}
		got = append(got, ev.Type)
	}
	want := []string{event.RunStarted, event.RunEgress, event.RunEgressEnded + " true cut", event.RunExited}
	if !slices.Equal(got, want) {
		t.Errorf("the record %q; want %q", got, want)
	}
}

// TestASuspendCutsAnOpenConnection pins linkRun.suspend on a run with a connection
// open: the suspend numbers its cut, after its egress, and no run.exited.
func TestASuspendCutsAnOpenConnection(t *testing.T) {
	dir := t.TempDir()
	g := &Gateway{cfg: Config{Dir: dir}, report: func(string) {}, stream: stream.New(stream.Config{Dir: dir}), base: context.Background(), runs: map[string]*linkRun{}}
	runID := event.NewRunID()
	st, err := g.stream.Open(runID)
	if err != nil {
		t.Fatal(err)
	}
	started := event.Event{SpecVersion: "1.0", ID: event.NewID(), Source: event.Source(runID), Type: event.RunStarted, Subject: runID,
		DataSchema: event.DataSchema(event.RunStarted), Data: map[string]any{"opened_by": "run", "forager_version": "test"}}
	if _, err := st.Accept([]event.Event{started}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	lr := &linkRun{g: g, id: runID, st: st, ctx: ctx, cancel: cancel, opened: true, seen: map[string]bool{}, done: make(chan struct{})}
	lr.egress = newEgressLog(func(typ string, data map[string]any) { lr.st.Emit(typ, data) }, nil)
	id := strings.Repeat("cd", 16)
	lr.egress.observe(flowDecision(id, proxy.Connected), map[string]any{"request_id": id})
	lr.suspend()
	<-lr.done
	b, err := os.ReadFile(filepath.Join(st.Dir(), "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var ev struct {
			Type string         `json:"type"`
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprint(ev.Type, " ", ev.Data["request_id"] == id, " ", ev.Data["state"]))
	}
	want := []string{event.RunStarted + " false <nil>", event.RunEgress + " true <nil>", event.RunEgressEnded + " true cut"}
	if !slices.Equal(got, want) {
		t.Errorf("the record %q; want %q", got, want)
	}
}

// TestTheEndStatesAreTheContracts pins the proxy's end states to the state enum of
// run.egress_ended.
func TestTheEndStatesAreTheContracts(t *testing.T) {
	doc, err := contracts.Document("events/run.egress_ended.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	state := doc.(map[string]any)["properties"].(map[string]any)["state"].(map[string]any)
	if got, want := fmt.Sprint(state["enum"]), fmt.Sprint([]string{proxy.FlowClosed, proxy.FlowCut}); got != want {
		t.Errorf("the schema's enum is %s; the constants are %s", got, want)
	}
}
