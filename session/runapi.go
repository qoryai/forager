package session

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/qoryai/forager/link"
)

// errRunAPIClosed is the error of [Run.RunAPI] and of its client's requests once the run
// is closed.
var errRunAPIClosed = errors.New("Open another run to reach the run API: this run is closed.")

// errNoRunAPI is the error of [Run.RunAPI] for a run without Qory Apiary.
var errNoRunAPI = errors.New("Open the run through a gateway linked to Qory Apiary to reach the run API: this run was opened without Qory Apiary, so it has no QORY_RUN_API.")

// RunAPI returns a client for the run's host work and the base URL of the run API,
// http://run-api.qory.invalid/v1/runs/<run id>, the value of QORY_RUN_API. Send requests
// to the five paths under it, with the client and no credential: the gateway signs each
// with its access key, and contracts/forager/v1/README.md §The run API lists the paths,
// the answers and the limits.
//
// The client works in this process alone: it has no port and no password. It sends each
// request to the run API with the number of the run's last session that the gateway
// accepted, 0 before the first, which the gateway passes on to Qory Apiary. It dials the
// run's proxy on each request, on one machine with the run's proxy secret and behind a
// separate gateway with the run key, and follows no redirect. Call it at any time from
// [Open] to [Run.Close], from any goroutine, while a [Run.Join] runs too.
//
// While a separate gateway cannot be reached, a request waits for it for up to 120
// seconds with nothing sent, then fails with the last dial's error. The end of the
// request's context ends the wait.
//
// An error means the run is closed or runs without Qory Apiary. A request of the client
// fails once the run is closed.
func (r *Run) RunAPI() (*http.Client, string, error) {
	if r.runAPIClosed() {
		return nil, "", errRunAPIClosed
	}
	if r.answer.RunAPI == "" {
		return nil, "", errNoRunAPI
	}
	return r.runAPIClient(r.dialProxy), r.answer.RunAPI, nil
}

// runAPIClient is [Run.RunAPI]'s client, which reaches the run's proxy with dial.
func (r *Run) runAPIClient(dial func(context.Context) (net.Conn, error)) *http.Client {
	// The proxy's URL is never dialled: DialContext opens every connection to the run's
	// proxy.
	proxy := &url.URL{Scheme: "http", Host: "run-proxy"}
	return &http.Client{
		Transport: stampedTransport{base: &http.Transport{
			Proxy: func(*http.Request) (*url.URL, error) { return proxy, nil },
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return r.dialRunAPI(ctx.Value(requestContext{}).(context.Context), dial)
			},
			DisableKeepAlives: true,
		}, session: func() int { return int(r.accepted.Load()) }},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// dialRunAPI opens the connection of a request whose context is ctx, with dial: held
// for [gatewayHold] behind a separate gateway, one try on one machine. It stops at once
// when ctx or the run ends.
func (r *Run) dialRunAPI(ctx context.Context, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	if r.runAPIClosed() {
		return nil, errRunAPIClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(r.ending, cancel)()
	var hold time.Duration
	if r.remote != nil {
		hold = gatewayHold
	}
	up, _, err := dialHeld(ctx, hold, dial)
	if r.runAPIClosed() {
		if err == nil {
			up.Close()
		}
		return nil, errRunAPIClosed
	}
	return up, err
}

// requestContext is the key of a request's context among that context's values.
// net/http keeps the values of the context it dials with and drops its cancel, so the
// dial reads the request's cancel here.
type requestContext struct{}

// stampedTransport sends each request with base, without any link.QorySessionHeader of
// the caller's, and with one of session's number on a request to link.RunAPIHost, read
// as the request goes out. It sets each request's [requestContext].
type stampedTransport struct {
	base    http.RoundTripper
	session func() int
}

// RoundTrip sends a copy of req with the session set, and leaves req as it is.
func (t stampedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	req = req.Clone(context.WithValue(ctx, requestContext{}, ctx))
	req.Header.Del(link.QorySessionHeader)
	if strings.EqualFold(req.URL.Hostname(), link.RunAPIHost) {
		req.Header.Set(link.QorySessionHeader, strconv.Itoa(t.session()))
	}
	return t.base.RoundTrip(req)
}

// runAPIClosed reports whether [Run.Close] began, or the gateway closed the run.
func (r *Run) runAPIClosed() bool { return r.ending.Err() != nil }
