package stream

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/sink"
)

// Three of the lines Resend reports, which package gateway exports as its own: those of
// a record not sent since its run never opened, and that of torn lines.
const (
	// ResendTorn is reported when lines of the record hold bytes that are no whole
	// event: a format of their count and the record's path.
	ResendTorn = "%d lines of %s are not whole events and are not sent"
	// ResendNoServer is reported when NoServer is set.
	ResendNoServer = "the run had no server; nothing is sent"
	// ResendNotOpened is reported when NotOpened is set and NoServer is not.
	ResendNotOpened = "the run never opened at the server; nothing is sent"
)

// ResendConfig is what sending one run's record again is given.
type ResendConfig struct {
	// Dir is the run's record directory; its name is the run id.
	Dir string
	// Sink, when not nil, opens the control-plane sink that posts the record, spooling
	// under the directory it is given: the caller has fetched the server's
	// configuration document first, as a run does. Nil completes the record and sends
	// nothing.
	Sink func(dir string) Sink
	// Wants is the server's filter, the configuration document's events; nil wants
	// every type.
	Wants func(typ string) bool
	// Report receives one line per thing worth telling the user; nil means nothing is.
	Report func(string)
	// Now is the clock of the run.exited Resend may add; nil means time.Now.
	Now func() time.Time
}

// ResendResult is what sending again came to.
type ResendResult struct {
	RunID string
	// Closed says the record had run.started and no run.exited and got one, with the
	// reason gateway_lost: the gateway was lost before the run's exit was recorded.
	Closed bool
	// Stopped says the server said stop, a signed 410: during the run, so nothing was
	// sent, or during this resend, which sent nothing more and marked the record
	// stopped. The events stay in the record directory.
	Stopped bool
	// Sent is how many events the server accepted now, and Undelivered how many it
	// still has not. Those are all still in the record's events.jsonl, and whatever was
	// spooled is under the record directory's undelivered/; a stop during this resend
	// spools nothing.
	Sent        int
	Undelivered int
	// NotOpened says the record is sent to a server, at which the run never opened, so
	// nothing of it is sent, and the record is left as it is: neither the record nor
	// delivered.log marks an accepted registration; or NoServer. With no Sink it is
	// never set.
	NotOpened bool
	// NoServer says the record is sent to a server, neither the record nor
	// delivered.log marks an accepted registration, and the record holds run.started:
	// the run had no server, so it never opened at the one it is sent to. NotOpened is
	// set too.
	NoServer bool
	// Torn is how many lines of the record hold bytes that are no whole event: a write
	// the gateway did not finish. They are skipped and stay in the file, but for a last
	// line that holds no whole event, which is cut off when run.exited follows it.
	Torn int
}

// Resend completes and delivers the record of one run whose gateway is gone, as the
// session's resend does today. A record still held, by an open run or by the run's
// session, is [ErrRunning], and is left as it is. A record with run.started and no
// run.exited gets one, numbered on from the higher of its highest whole event's sequence
// and the highest sequence delivered.log names, with the reason gateway_lost
// and state failed, and exit_code -1. Then every event the server wants that no accepted batch
// contained is posted, in order and in the run's own batches, until the server accepts
// it or the context ends. A server that said stop during the run is sent nothing. A
// line of the record that holds bytes that are no whole event, a write the gateway did
// not finish, is skipped, and every event after it is read on (see [record]). Sent to
// a server, a record with no mark of an accepted registration, no
// dev.qory.run.registered and no delivered.log, is of a run that never opened there: it
// is NotOpened, left as it is, and sent nothing, and NoServer as well when it holds
// run.started, of a run that had no server. A record that holds no event is NotOpened
// when there is no delivered.log, and an error otherwise. With no Sink, nothing is
// NotOpened: every record is completed, as any other, and one that holds no event is
// left as it is. dev.qory.run.registered is never sent.
func Resend(ctx context.Context, cfg ResendConfig) (*ResendResult, error) {
	// The record directory's path, which the caller passed, is in the text of a file's error:
	// the phrase stands in for one that contains qak_, qrk_, qecr_, qecn_, qecp_, qecg_,
	// qeci_, qecd_ or qecm_ in any case.
	res, err := resend(ctx, cfg)
	return res, accesskey.ShownError(err)
}

// resend is [Resend], its errors as they are made.
func resend(ctx context.Context, cfg ResendConfig) (*ResendResult, error) {
	if cfg.Report == nil {
		cfg.Report = func(string) {}
	}
	if cfg.Wants == nil {
		cfg.Wants = func(string) bool { return true }
	}
	runID := filepath.Base(cfg.Dir)
	if err := checkRunID(runID); err != nil {
		return nil, err
	}
	file := filepath.Join(cfg.Dir, sink.EventsFile)
	if _, err := os.Stat(file); err != nil {
		return nil, err
	}
	unlock, err := lock(cfg.Dir, lockFile)
	if err != nil {
		return nil, err
	}
	defer unlock()
	unlockSession, err := lock(cfg.Dir, sessionLockFile)
	if err != nil {
		return nil, err
	}
	defer unlockSession()
	res := &ResendResult{RunID: runID}
	rec, err := record(file)
	if err != nil {
		return nil, err
	}
	if res.Torn = rec.torn; res.Torn > 0 {
		cfg.Report(fmt.Sprintf(ResendTorn, res.Torn, accesskey.ShownValue(file, false)))
	}
	if res.NotOpened, res.NoServer, err = notOpened(cfg.Dir, rec); err != nil {
		return nil, err
	}
	if cfg.Sink == nil {
		// Nothing is sent, and every run is completed as any other: whether it opened at
		// a server matters only to one it is sent to.
		res.NotOpened, res.NoServer = false, false
	}
	if res.NotOpened {
		if res.NoServer {
			cfg.Report(ResendNoServer)
		} else {
			cfg.Report(ResendNotOpened)
		}
		return res, nil
	}
	if len(rec.lines) == 0 {
		if cfg.Sink == nil {
			// Nothing to complete, and nothing is sent.
			return res, nil
		}
		return nil, fmt.Errorf("%s holds no event", accesskey.ShownValue(file, false))
	}
	accepted, stopped, err := sink.Delivered(cfg.Dir)
	if err != nil {
		return nil, err
	}
	if res.Closed, err = closeRecord(file, runID, rec, highest(accepted), cfg.Now); err != nil {
		return nil, err
	}
	if res.Closed {
		// The run ended for good: no gateway reopens it, and the files kept to reopen
		// it, its CA key and run request among them, go from the disk.
		if err := RemoveKept(cfg.Dir); err != nil {
			return nil, err
		}
	}
	lines := rec.lines
	if cfg.Sink == nil {
		return res, nil
	}
	if stopped {
		cfg.Report("the server said stop during the run; nothing is sent")
		res.Stopped = true
		return res, nil
	}
	// What was spooled is in the events file as well, so it is sent from there; what
	// the server does not take now may be spooled again.
	if err := os.RemoveAll(filepath.Join(cfg.Dir, sink.UndeliveredDir)); err != nil {
		return nil, err
	}
	var owed []recorded
	for _, l := range lines {
		if l.Type != event.RunRegistered && cfg.Wants(l.Type) && !accepted[l.Sequence] {
			owed = append(owed, l)
		}
	}
	posts := cfg.Sink(cfg.Dir)
	for _, l := range owed {
		if !posts.Resend(ctx, l.line, l.Sequence) {
			break
		}
	}
	posts.Close(ctx)
	res.Stopped = posts.Stopped()
	res.Undelivered = len(owed)
	if after, _, err := sink.Delivered(cfg.Dir); err == nil {
		for _, l := range owed {
			if after[l.Sequence] {
				res.Sent++
			}
		}
		res.Undelivered = len(owed) - res.Sent
	}
	return res, nil
}

// recorded is one event of events.jsonl and what Resend and [Stream.Reopen] read of it.
type recorded struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Sequence string `json:"sequence"`
	Time     string `json:"time"`
	// Data is the event's data, of which Resend reads the session number of a
	// dev.qory.session.started or dev.qory.session.exited ([recorded.session]), and
	// which Reopen passes on.
	Data json.RawMessage `json:"data"`
	line []byte
	seq  uint64
}

// session is the session number of the event's data, 0 for none.
func (l recorded) session() int {
	var data struct {
		Session int `json:"session"`
	}
	json.Unmarshal(l.Data, &data)
	return data.Session
}

// recordFile is what Resend reads of events.jsonl.
type recordFile struct {
	// lines are the whole events, in the file's order, each numbered after the one
	// before it: the sequence's order.
	lines []recorded
	// torn is how many lines hold bytes that are no whole event.
	torn int
	// size is the file's length, and whole its length up to and with its last newline:
	// past it is a last line the gateway did not finish, when there is one.
	size, whole int64
	// tailKept says that last line holds a whole event, which is kept.
	tailKept bool
}

// record reads the events file, and writes nothing. A whole event is a JSON object with
// a type and a sequence, a decimal number above the sequence of the whole event before
// it. The gateway numbers a run's events one after the other and writes each, a line,
// in that order, so a whole line of the record holds the next sequence, or a later one
// when a write before it left nothing at all. A write the gateway did not finish, on a
// full disk, leaves part of a line, which is no event and holds the next sequence; the
// next write the gateway finished goes on in the same line and ends it. So a line that
// is not one whole event holds at most two: the object that ends the line, which the
// gateway wrote whole, and, when the write before lost its newline alone, the whole of
// what comes before that object. Never an object inside bytes that are not a whole
// event, which may hold anything a session sent: part of an event is never a whole
// JSON object. The object that ends the line is kept when it decodes as one whole event
// from where it starts to the end of the line. What comes before it is kept when, from
// the line's first byte, it decodes as exactly one whole event, numbered above the one
// before it and below the object that ends the line; the line then lost no event, and
// does not count as torn. Otherwise the bytes before the object are part of an event,
// which took a sequence, so the object is kept only when its sequence is at least two
// above the one before it. A last line with no newline is kept only when the whole of
// it is one whole event, its newline alone lost. A blank line is skipped; every other
// line that is not kept, or holds bytes that are no whole event, counts as torn.
func record(file string) (*recordFile, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	rec := &recordFile{size: int64(len(b)), whole: int64(len(b))}
	var prev uint64
	for off := 0; off < len(b); {
		end := bytes.IndexByte(b[off:], '\n')
		last := end < 0
		if last {
			end = len(b)
			rec.whole = int64(off)
		} else {
			end += off
		}
		kept, torn := readLine(b[off:end], last, prev)
		if len(kept) > 0 {
			rec.lines = append(rec.lines, kept...)
			prev = kept[len(kept)-1].seq
		}
		if torn {
			rec.torn++
		}
		if last {
			rec.tailKept = len(kept) > 0
		}
		off = end + 1
	}
	return rec, nil
}

// readLine reads one line of the record, after the whole event of the sequence prev, as
// [record] says: the whole events it holds, one or two, and whether it holds bytes that
// are none. final says the line has no newline.
func readLine(line []byte, final bool, prev uint64) (kept []recorded, torn bool) {
	if len(bytes.TrimSpace(line)) == 0 {
		return nil, false
	}
	if l, ok := whole(line); ok {
		if l.seq <= prev {
			return nil, true
		}
		return []recorded{l}, false
	}
	if final {
		return nil, true
	}
	start := lastObject(line)
	if start <= 0 {
		return nil, true
	}
	last, ok := whole(line[start:])
	if !ok {
		return nil, true
	}
	// A write that lost its newline alone: the whole event before, then the next.
	if first, ok := whole(bytes.TrimSpace(line[:start])); ok && first.seq > prev && first.seq < last.seq {
		return []recorded{first, last}, false
	}
	if last.seq < prev+2 {
		return nil, true
	}
	return []recorded{last}, true
}

// lastObject is where the JSON object that ends the line starts, or -1: it reads back
// from the line's last '}', minding strings, to the '{' that opens it, each byte once.
// It does not check the JSON; [whole] does.
func lastObject(line []byte) int {
	i := len(bytes.TrimRight(line, " \t\r")) - 1
	if i < 0 || line[i] != '}' {
		return -1
	}
	depth, inString := 0, false
	for ; i >= 0; i-- {
		c := line[i]
		if inString {
			if c == '"' && !escaped(line, i) {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '}', ']':
			depth++
		case '{', '[':
			if depth--; depth == 0 {
				if c == '{' {
					return i
				}
				return -1
			}
		}
	}
	return -1
}

// escaped says the quote at i is escaped: an odd number of backslashes before it.
func escaped(line []byte, i int) bool {
	n := 0
	for j := i - 1; j >= 0 && line[j] == '\\'; j-- {
		n++
	}
	return n%2 == 1
}

// whole reads b as one whole event: a JSON object with a type and a sequence.
func whole(b []byte) (recorded, bool) {
	var l recorded
	if json.Unmarshal(b, &l) != nil || l.Type == "" {
		return recorded{}, false
	}
	seq, err := strconv.ParseUint(l.Sequence, 10, 64)
	if err != nil {
		return recorded{}, false
	}
	l.seq, l.line = seq, b
	return l, true
}

// notOpened reports whether the record is of a run that never opened at a server, and
// whether that is since it had none. Two marks say the server accepted the run's
// registration: the gateway writes dev.qory.run.registered to the record once it has,
// and only then the sink creates delivered.log, whose first line marks the
// registration. So either says the run opened: delivered.log even with no whole
// run.registered in the record, its line torn on a full disk, and run.registered even
// with no delivered.log, the gateway stopping before the sink made it. With neither, a
// record with run.started is of a run that had no server, since a run with one starts
// only once its registration is accepted, and one without of a run that never opened:
// its registration refused, or a run with no server refused before it started.
func notOpened(dir string, rec *recordFile) (never, noServer bool, err error) {
	_, err = os.Stat(filepath.Join(dir, sink.DeliveredFile))
	if err == nil {
		return false, false, nil
	}
	if !os.IsNotExist(err) {
		return false, false, err
	}
	is := func(typ string) bool {
		return slices.ContainsFunc(rec.lines, func(l recorded) bool { return l.Type == typ })
	}
	if is(event.RunRegistered) {
		return false, false, nil
	}
	return true, is(event.RunStarted), nil
}

// highest is the highest of the sequences the server accepted, 0 for none. A line of
// delivered.log cut short holds a sequence lower than the one it was to hold.
func highest(accepted map[string]bool) uint64 {
	var top uint64
	for s := range accepted {
		if n, err := strconv.ParseUint(s, 10, 64); err == nil && n > top {
			top = n
		}
	}
	return top
}

// closeRecord appends run.exited to the record of a started run that has none, after
// the dev.qory.session.exited of a session whose dev.qory.session.started has none,
// both with gateway_lost and exit_code -1, numbered
// on from the highest sequence of its whole events or of delivered, the highest the
// server accepted, and reports whether it did: an event whose line in the record the
// gateway did not finish may have reached the server whole. Its duration runs from
// run.started to the record's highest event. A last line the gateway did not finish
// is made a line first, so run.exited starts a line: one that contains a whole event
// gets its newline, and one that contains none is cut off the file, being no event.
// Nothing else of the file is changed.
func closeRecord(file, runID string, rec *recordFile, delivered uint64, now func() time.Time) (bool, error) {
	var started time.Time
	begun := false
	last := rec.lines[0]
	// The session started and not exited, by its number, and when it started.
	open := map[int]time.Time{}
	for _, l := range rec.lines {
		switch l.Type {
		case event.RunExited:
			return false, nil
		case event.RunStarted:
			begun = true
			started, _ = time.Parse(time.RFC3339Nano, l.Time)
		case event.SessionStarted:
			open[l.session()], _ = time.Parse(time.RFC3339Nano, l.Time)
		case event.SessionExited:
			delete(open, l.session())
		}
		if l.seq > last.seq {
			last = l
		}
	}
	if !begun {
		// A run whose registration the server refused, or one refused after it, never
		// started, and has no exit to record.
		return false, nil
	}
	end, endErr := time.Parse(time.RFC3339Nano, last.Time)
	ran := func(from time.Time) int64 {
		if endErr == nil && !from.IsZero() && end.After(from) {
			return end.Sub(from).Milliseconds()
		}
		return 0
	}
	emit := event.NewEmitterAfter(runID, max(last.seq, delivered), now)
	var evs []*event.Event
	for _, n := range slices.Sorted(maps.Keys(open)) {
		// No exit status was recorded.
		evs = append(evs, emit.Make(event.SessionExited, map[string]any{"session": n, "state": "failed", "reason": event.ReasonGatewayLost, "duration_ms": ran(open[n]), "exit_code": -1}))
	}
	evs = append(evs, emit.Make(event.RunExited, map[string]any{"state": "failed", "reason": event.ReasonGatewayLost, "duration_ms": ran(started), "exit_code": -1}))
	var write []byte
	lines := make([][]byte, len(evs))
	for i, ev := range evs {
		line, err := ev.JSON()
		if err != nil {
			return false, err
		}
		lines[i] = line
		write = append(append(write, line...), '\n')
	}
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	first, err := mendTail(f, rec)
	if err != nil {
		return false, err
	}
	if _, err := f.Write(append(first, write...)); err != nil {
		return false, err
	}
	for i, ev := range evs {
		rec.lines = append(rec.lines, recorded{ID: ev.ID, Type: ev.Type, Sequence: ev.Sequence, Time: ev.Time, line: lines[i]})
	}
	return true, f.Sync()
}

// mendTail makes a last line of the record that the gateway did not finish a line, so
// the next write starts a line: one that contains a whole event gets its newline, which
// mendTail returns for the caller to write first, and one that contains none is cut
// off the file, being no event. Nothing else of the file is changed. f is the record,
// open for append.
func mendTail(f *os.File, rec *recordFile) ([]byte, error) {
	if rec.size <= rec.whole {
		return nil, nil
	}
	if rec.tailKept {
		return []byte{'\n'}, nil
	}
	return nil, f.Truncate(rec.whole)
}
