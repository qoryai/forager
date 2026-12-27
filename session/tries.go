package session

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/qoryai/forager/server"
)

// tries sends a request with send, again after a try for which send returns true, until
// ctx or window ends; the last try's error is the result. pause waits before the try
// after the i-th and returns the index of the wait it ended with, and false when the
// window ends first.
func tries(ctx, window context.Context, pause func(window context.Context, i int) (int, bool), send func() (again bool, err error)) error {
	for i := 0; ; i++ {
		again, err := send()
		if err == nil || !again || ctx.Err() != nil {
			return err
		}
		var ok bool
		if i, ok = pause(window, i); !ok {
			return err
		}
	}
}

// pauseTry waits the i-th of joinWaits; it returns i, and false when the window ends
// first.
func pauseTry(window context.Context, i int) (int, bool) {
	t := time.NewTimer(joinWait(i))
	defer t.Stop()
	select {
	case <-t.C:
		return i, true
	case <-window.Done():
		return i, false
	}
}

// discover fetches the link's discovery. Behind a separate gateway, which may be
// restarting, it sends the request again while the gateway is away, a try with no
// answer ([noAnswer]) or a 503 with no code, for up to joinWindow, with joinWaits
// between the tries. Every other failure ends the tries, such as a certificate or a
// gateway key that does not match, or a TLS alert. On the local link the gateway runs
// in qory's process, so the request is sent once.
func (r *Run) discover(ctx context.Context) (*server.LinkDiscovery, error) {
	window, cancel := context.WithTimeout(ctx, joinWindow)
	defer cancel()
	var disc *server.LinkDiscovery
	err := tries(ctx, window, pauseTry, func() (bool, error) {
		var err error
		disc, err = r.link.Discover(ctx)
		return r.remote != nil && (noAnswer(err) || restarting(err)), err
	})
	return disc, err
}

// noAnswer reports whether err is a request that got no answer from the other side: a
// host name that does not resolve, a connection refused, reset or closed, or a timeout.
// Each is read from the error's type. A certificate that does not verify and a TLS
// alert of the other side, which net reports as a "remote error", are none of them.
func noAnswer(err error) bool {
	var op *net.OpError
	var timeout net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &op) && op.Op != "remote error" ||
		errors.As(err, &timeout) && timeout.Timeout()
}

// restarting reports whether err is a 503 with no code, which a separate gateway
// returns while it stops.
func restarting(err error) bool {
	var status *server.StatusError
	return errors.As(err, &status) && status.Status == http.StatusServiceUnavailable && status.Code == ""
}
