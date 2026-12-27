package session

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// errRefused is a dial's error while no gateway listens.
var errRefused = errors.New("connection refused")

// runAPIDials is a run's dial in a synctest bubble, where every wait takes no real time:
// its first dials fail with one of fails each, and each later one opens a connection to a
// proxy that answers 200 to one request.
type runAPIDials struct {
	fails []func(context.Context) error
	// n is how many dials were made, and requests how many requests the proxy read.
	n, requests int
}

// refusedDial is a dial that fails at once.
func refusedDial(context.Context) error { return errRefused }

// noReplyDial is a dial that gets no reply until its context ends.
func noReplyDial(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

// always is a dial that fails n times with fail.
func always(n int, fail func(context.Context) error) []func(context.Context) error {
	fails := make([]func(context.Context) error, n)
	for i := range fails {
		fails[i] = fail
	}
	return fails
}

func (d *runAPIDials) dial(ctx context.Context) (net.Conn, error) {
	d.n++
	if d.n <= len(d.fails) {
		return nil, d.fails[d.n-1](ctx)
	}
	c, proxy := net.Pipe()
	go func() {
		defer proxy.Close()
		req, err := http.ReadRequest(bufio.NewReader(proxy))
		if err != nil {
			return
		}
		io.Copy(io.Discard, req.Body)
		d.requests++
		io.WriteString(proxy, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}()
	return c, nil
}

// runAPIRun is a run with what [Run.runAPIClient] reads, behind a separate gateway or on
// one machine.
func runAPIRun(separate bool) *Run {
	r := &Run{}
	if separate {
		r.remote = &RemoteGateway{}
	}
	r.closing, r.markClosed = context.WithCancelCause(context.Background())
	r.ending, r.markEnding = context.WithCancel(r.closing)
	return r
}

// postRunAPI sends a POST with r's client over d, and returns how long it took and its
// error.
func postRunAPI(ctx context.Context, t *testing.T, r *Run, d *runAPIDials) (time.Duration, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://run-api.qory.invalid/v1/runs/r/artifacts", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp, err := r.runAPIClient(d.dial).Do(req)
	if err == nil {
		resp.Body.Close()
	}
	return time.Since(start), err
}

// TestRunAPIWaitsForAGatewayThatGivesNoReply pins the hold after a try that gets no
// reply: the next try, after dialWait and the first wait, sends the request once.
func TestRunAPIWaitsForAGatewayThatGivesNoReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &runAPIDials{fails: always(1, noReplyDial)}
		took, err := postRunAPI(t.Context(), t, runAPIRun(true), d)
		if err != nil {
			t.Fatal(err)
		}
		if want := dialWait + holdFirstWait; took != want || d.n != 2 || d.requests != 1 {
			t.Errorf("%d dials and %d requests in %v; want 2 and 1 in %v", d.n, d.requests, took, want)
		}
	})
}

// TestRunAPIsWaitEnds pins what ends the wait for a separate gateway: the cancel of the
// request, during a dial and between two, the start of Close, the gateway's close of the
// run, and the hold's end. The request fails at that moment, nothing is dialled after it,
// and nothing is sent.
func TestRunAPIsWaitEnds(t *testing.T) {
	const at = 5 * time.Second
	for _, c := range []struct {
		name string
		fail func(context.Context) error
		// end ends the wait at the time at; nil leaves it to the hold's end.
		end  func(r *Run, cancel context.CancelFunc)
		took time.Duration
		want error
	}{
		{"a cancel between two dials", refusedDial, func(_ *Run, cancel context.CancelFunc) { cancel() }, at, context.Canceled},
		{"a cancel during a dial", noReplyDial, func(_ *Run, cancel context.CancelFunc) { cancel() }, at, context.Canceled},
		{"the start of Close", refusedDial, func(r *Run, _ context.CancelFunc) { r.markEnding() }, at, errRunAPIClosed},
		{"the gateway's close of the run", noReplyDial, func(r *Run, _ context.CancelFunc) { r.markClosed(errRunClosed) }, at, errRunAPIClosed},
		{"the hold's end", refusedDial, nil, gatewayHold, errRefused},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := runAPIRun(true)
				d := &runAPIDials{fails: always(1000, c.fail)}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if c.end != nil {
					time.AfterFunc(at, func() { c.end(r, cancel) })
				}
				took, err := postRunAPI(ctx, t, r, d)
				if !errors.Is(err, c.want) || took != c.took {
					t.Errorf("%v after %v; want %v after %v", err, took, c.want, c.took)
				}
				synctest.Wait()
				dials := d.n
				// Any dial from here on opens.
				d.fails = nil
				time.Sleep(2 * gatewayHold)
				if d.n != dials || d.requests != 0 {
					t.Errorf("%d dials after the end and %d requests sent; want none", d.n-dials, d.requests)
				}
			})
		})
	}
}

// TestRunAPIOnOneMachineDialsOnce pins the client of a run whose gateway runs on the
// session's machine: a failed dial fails the request at once.
func TestRunAPIOnOneMachineDialsOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &runAPIDials{fails: always(1, refusedDial)}
		if took, err := postRunAPI(t.Context(), t, runAPIRun(false), d); !errors.Is(err, errRefused) || took != 0 || d.n != 1 {
			t.Errorf("%v after %d dials in %v; want %v after 1 in 0s", err, d.n, took, errRefused)
		}
	})
}
