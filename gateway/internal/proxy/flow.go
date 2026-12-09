package proxy

import (
	"io"
	"net/http"
	"sync/atomic"
	"time"
)

// The states of the end of a [Flow], the state of dev.qory.run.egress_ended.
const (
	// FlowClosed is the state of a connection that closed, or of a request whose
	// answer to the session ended.
	FlowClosed = "closed"
	// FlowCut is the state of any other end: the transport or a copy failed, or the
	// proxy closed the connection, at its Close or at a reload.
	FlowCut = "cut"
)

// Flow is one connection or request the proxy reads, from the read of its CONNECT or
// its request: the bytes it carries, counted from the session's side. Its [Decision]
// has it. A flow whose decision was handed over [Connected] gets one end, which
// [Proxy.ObserveEnds] hands over; any other gets none.
type Flow struct {
	// RequestID is the request id of the flow's decision.
	RequestID string
	start     time.Time
	// sent counts the bytes the session sent toward the host, received those that came
	// back to the session; each is read while the flow is open.
	sent, received atomic.Int64
	// failed is set when the host or the tool was not reached after the dial: the
	// answer to the session is the proxy's 502, and the flow ends cut.
	failed atomic.Bool
	// connected is set once the flow's decision is handed over connected.
	connected atomic.Bool
	// took is the flow's time, once ended is set at its end.
	took  atomic.Int64
	ended atomic.Bool
}

// newFlow is the flow of the decision with the id requestID, read at start.
func newFlow(requestID string, start time.Time) *Flow {
	return &Flow{RequestID: requestID, start: start}
}

// Sent is the bytes the session sent toward the host so far: the bytes after a
// tunnel's CONNECT, or a request's body.
func (f *Flow) Sent() int64 { return f.sent.Load() }

// Received is the bytes that came back to the session so far: the bytes a tunnel
// relayed, or the body of the answer as the session got it.
func (f *Flow) Received() int64 { return f.received.Load() }

// Elapsed is the time from the proxy's read of the flow's CONNECT or request to its
// end, or to now while it is open.
func (f *Flow) Elapsed() time.Duration {
	if f.ended.Load() {
		return time.Duration(f.took.Load())
	}
	return time.Since(f.start)
}

// ObserveEnds hands the end of every flow whose decision was handed over [Connected]
// to observe, once, after that decision, with its state, [FlowClosed] or [FlowCut], on
// the goroutine that served the flow, before the answer's last bytes go out: observe
// should not wait. The flow's counts and [Flow.Elapsed] no longer change.
func (p *Proxy) ObserveEnds(observe func(*Flow, string)) { p.ends.Store(&observe) }

// end hands over the end of f in state, when f's decision was handed over connected
// and someone observes ends.
func (p *Proxy) end(f *Flow, state string) {
	if observe := p.ends.Load(); observe != nil && f != nil && f.connected.Load() {
		f.took.Store(int64(time.Since(f.start)))
		f.ended.Store(true)
		(*observe)(f, state)
	}
}

// serveFlow serves r with h, with what the session sends in r's body and what it
// receives through w counted in f, and hands over f's end: closed when h returns, cut
// when it panics, as the reverse proxy does when a copy fails, or when f failed.
func (p *Proxy) serveFlow(f *Flow, w http.ResponseWriter, r *http.Request, h func(http.ResponseWriter, *http.Request)) {
	state := FlowCut
	defer func() { p.end(f, state) }()
	r.Body = f.body(r.Body)
	h(f.writer(w), r)
	if !f.failed.Load() {
		state = FlowClosed
	}
}

// writer is w with each byte written counted as received.
func (f *Flow) writer(w http.ResponseWriter) http.ResponseWriter {
	return &flowWriter{ResponseWriter: w, f: f}
}

// flowWriter is the writer of a flow's answer: each byte written counts as received.
type flowWriter struct {
	http.ResponseWriter
	f *Flow
}

// Write writes the answer on and counts what was written.
func (w *flowWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.f.received.Add(int64(n))
	return n, err
}

// ReadFrom copies src through the writer under w, as that writer copies, so its
// flushes stay as they were, and counts what it read.
func (w *flowWriter) ReadFrom(src io.Reader) (int64, error) {
	return io.Copy(w.ResponseWriter, reading{r: src, n: &w.f.received})
}

// reading is a reader whose reads add to n.
type reading struct {
	r io.Reader
	n *atomic.Int64
}

// Read reads on and counts what was read.
func (r reading) Read(b []byte) (int, error) {
	n, err := r.r.Read(b)
	r.n.Add(int64(n))
	return n, err
}

// Unwrap is the writer under w, so a [http.ResponseController] flushes, sets deadlines
// and hijacks through it.
func (w *flowWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// body is b with each byte read counted as sent: nil and [http.NoBody] stay as they
// are, since a request with either has no body.
func (f *Flow) body(b io.ReadCloser) io.ReadCloser {
	if b == nil || b == http.NoBody {
		return b
	}
	return &flowBody{ReadCloser: b, n: &f.sent}
}

// flowBody is a request body whose reads add to n.
type flowBody struct {
	io.ReadCloser
	n *atomic.Int64
}

// Read reads the body and counts what was read.
func (b *flowBody) Read(p []byte) (int, error) {
	return reading{r: b.ReadCloser, n: b.n}.Read(p)
}

// counting is a writer whose writes add to n: one direction of a tunnel.
type counting struct {
	w io.Writer
	n *atomic.Int64
}

// Write writes on and counts what was written.
func (c counting) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	c.n.Add(int64(n))
	return n, err
}

// switched is the host's end of a connection that switched protocols, as the reverse
// proxy reads and writes it: what it reads counts as received, what it writes as sent.
type switched struct {
	io.ReadWriteCloser
	f *Flow
}

// Read reads from the host and counts what was read.
func (s *switched) Read(b []byte) (int, error) {
	n, err := s.ReadWriteCloser.Read(b)
	s.f.received.Add(int64(n))
	return n, err
}

// Write writes to the host and counts what was written.
func (s *switched) Write(b []byte) (int, error) {
	n, err := s.ReadWriteCloser.Write(b)
	s.f.sent.Add(int64(n))
	return n, err
}

// countSwitch counts the bytes of resp's connection once it switched protocols, which
// pass outside the answer's writer, in the flow of resp's request.
func countSwitch(resp *http.Response) {
	if resp.StatusCode != http.StatusSwitchingProtocols {
		return
	}
	p, ok := resp.Request.Context().Value(pendingKey{}).(*pending)
	if !ok || p.d.Flow == nil {
		return
	}
	if rwc, ok := resp.Body.(io.ReadWriteCloser); ok {
		resp.Body = &switched{ReadWriteCloser: rwc, f: p.d.Flow}
	}
}
