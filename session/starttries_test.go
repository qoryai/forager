package session_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qoryai/forager/event"
	"github.com/qoryai/forager/internal/linktest"
	refusals "github.com/qoryai/forager/refusal"
	"github.com/qoryai/forager/server"
	"github.com/qoryai/forager/session"
)

// inTurn returns the replies in order, then the last one.
func inTurn[T any](n *atomic.Int32, replies ...T) T {
	return replies[min(int(n.Add(1)), len(replies))-1]
}

// TestARunStartsOnceTheGatewayAnswersItsDiscovery pins a separate gateway away as a run
// starts: after a discovery with no answer and a 503 with no code, the session sends it
// again and the run starts.
func TestARunStartsOnceTheGatewayAnswersItsDiscovery(t *testing.T) {
	t.Cleanup(session.SetJoinRetry(5*time.Second, 10*time.Millisecond))
	sp, g, _ := remoteSpec(t, 0)
	var n atomic.Int32
	g.OnDiscovery(func() linktest.Reply {
		return inTurn(&n, linktest.Reply{Drop: true}, linktest.Reply{Status: 503}, linktest.Reply{})
	})
	if _, closed, err := runClosed(context.Background(), sp); err != nil || closed.State != event.StateSucceeded {
		t.Fatalf("the run: %+v, %v", closed, err)
	}
	if got := n.Load(); got != 3 {
		t.Errorf("%d discoveries, want 3", got)
	}
}

// TestADiscoveryIsNotSentAgainAfterARefusal pins what ends a discovery at once: any
// answer but a 503 with no code, and, on the local link, no answer too.
func TestADiscoveryIsNotSentAgainAfterARefusal(t *testing.T) {
	t.Cleanup(session.SetJoinRetry(5*time.Second, 10*time.Millisecond))
	for name, c := range map[string]struct {
		reply linktest.Reply
		local bool
	}{
		"a 400 with a code":           {reply: linktest.Reply{Status: 400, Body: linktest.Refusal("run_key_invalid", "gateway")}},
		"a 404":                       {reply: linktest.Reply{Status: 404}},
		"an answer under another key": {reply: linktest.Reply{Status: 503, Signing: linktest.SignedUnnamed}},
		"a document that is no JSON":  {reply: linktest.Reply{Status: 200, Body: []byte("x")}},
		"no answer on the local link": {reply: linktest.Reply{Drop: true}, local: true},
	} {
		sp, g, _ := remoteSpec(t, 0)
		if c.local {
			sp, g = specGateway(t)
		}
		var n atomic.Int32
		g.OnDiscovery(func() linktest.Reply { return inTurn(&n, c.reply) })
		if _, err := session.Open(context.Background(), opened(sp)); err == nil {
			t.Errorf("%s: the run opened", name)
		}
		if got := n.Load(); got != 1 {
			t.Errorf("%s: %d discoveries, want 1", name, got)
		}
	}
}

// TestACertificateOfAnotherAuthorityEndsTheDiscovery pins a gateway whose certificate
// the session does not trust, or that does not have the pinned key: the run does not
// start, with no wait for another try.
func TestACertificateOfAnotherAuthorityEndsTheDiscovery(t *testing.T) {
	t.Cleanup(session.SetJoinRetry(time.Minute, 20*time.Second))
	for name, trust := range map[string]func(g *linktest.Fake) server.RemoteTLS{
		"another authority": func(*linktest.Fake) server.RemoteTLS { return server.RemoteTLS{} },
		"another pin": func(g *linktest.Fake) server.RemoteTLS {
			return server.RemoteTLS{CAFile: g.CAFile(), CertificateSHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
		},
	} {
		sp, g, _ := remoteSpec(t, 0)
		sp.Gateway = session.RemoteGateway{RunKey: g.RunKey(t, event.NewRunID()), TLS: trust(g)}
		begin := time.Now()
		if _, err := session.Open(context.Background(), opened(sp)); err == nil {
			t.Errorf("%s: the run opened", name)
		}
		if took := time.Since(begin); took > 15*time.Second {
			t.Errorf("%s: the open took %v", name, took)
		}
	}
}

// TestATLSAlertEndsTheDiscovery pins a separate gateway that ends the TLS handshake with
// an alert: the run does not start, after one handshake.
func TestATLSAlertEndsTheDiscovery(t *testing.T) {
	t.Cleanup(session.SetJoinRetry(5*time.Second, 10*time.Millisecond))
	var n atomic.Int32
	alerting := httptest.NewUnstartedServer(http.NotFoundHandler())
	alerting.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		n.Add(1)
		return nil, errors.New("no configuration")
	}}
	alerting.StartTLS()
	defer alerting.Close()
	sp, g, _ := remoteSpec(t, 0)
	sp.Gateway = remoteGateway(g, g.RunKeyAt(t, event.NewRunID(), alerting.URL))
	if _, err := session.Open(context.Background(), opened(sp)); err == nil || !strings.Contains(err.Error(), "remote error: tls: internal error") {
		t.Errorf("the open: %v, want the alert", err)
	}
	if got := n.Load(); got != 1 {
		t.Errorf("%d handshakes, want 1", got)
	}
}

// TestADiscoveryEndsWithItsWindow pins a separate gateway away for longer than the
// window: the run does not start, with the last try's error.
func TestADiscoveryEndsWithItsWindow(t *testing.T) {
	t.Cleanup(session.SetJoinRetry(300*time.Millisecond, 20*time.Millisecond))
	sp, g, _ := remoteSpec(t, 0)
	var n atomic.Int32
	g.OnDiscovery(func() linktest.Reply { return inTurn(&n, linktest.Reply{Drop: true}) })
	_, err := session.Open(context.Background(), opened(sp))
	if want := "the link's discovery " + g.URL() + "/qory-link/configuration: EOF"; err == nil || err.Error() != want {
		t.Errorf("the open: %v, want %s", err, want)
	}
	if got := n.Load(); got < 2 {
		t.Errorf("%d discoveries, want 2 or more", got)
	}
}

// awayRegistry is a registry that answers each request with the next of statuses, the
// last one repeated: 0 closes the connection, and 200 answers as [anyManifest].
func awayRegistry(n *atomic.Int32, statuses ...int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch s := inTurn(n, statuses...); s {
		case 0:
			panic(http.ErrAbortHandler)
		case http.StatusOK:
			anyManifest(w, r)
		default:
			w.WriteHeader(s)
		}
	}
}

// fetchFrom opens a run whose image is at the registry reg, with the run's proxy as
// connect sets it, or tunnelling to reg when nil, and fetches the image.
func fetchFrom(t *testing.T, reg *testRegistry, connect linktest.Connect) (*pullingWall, error) {
	t.Helper()
	defer session.SetManifestRoots(session.SetManifestRoots(reg.ca))
	sp, g := specGateway(t, "FAKE_EXIT=0")
	if connect == nil {
		connect = func(string) string { return reg.addr() }
	}
	g.OnConnect(connect)
	byReference(g)
	w := &pullingWall{}
	sp.Wall, sp.Image, sp.ImagesAllow = w, "example.com/agent:1", []string{"registry.example/"}
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	fetched := r.FetchImage(ctx)
	if _, err := r.Close(ctx, session.Outcome{State: event.StateSucceeded}); err != nil {
		t.Fatal(err)
	}
	return w, fetched
}

// TestAnImageIsFetchedOnceItsRegistryAnswers pins a registry away as the image step
// checks the run's image: after a CONNECT the run's proxy returned 502 to, a connection
// closed with no answer, a 503 and a 429, the check is made again and the wall pulls
// the image.
func TestAnImageIsFetchedOnceItsRegistryAnswers(t *testing.T) {
	t.Cleanup(session.SetJoinRetry(5*time.Second, 10*time.Millisecond))
	var n, connects atomic.Int32
	reg := startRegistry(awayRegistry(&n, 0, 503, 429, 200))
	defer reg.Close()
	closed := closedPort(t)
	w, err := fetchFrom(t, reg, func(string) string { return inTurn(&connects, closed, reg.addr()) })
	if err != nil || len(w.pulls) != 1 {
		t.Fatalf("the fetch: %v, pulled %+v", err, w.pulls)
	}
	if got := n.Load(); got != 4 {
		t.Errorf("%d requests at the registry, want 4", got)
	}
}

// TestARefusedImageIsCheckedOnce pins the answers of a registry that end the check at
// once: a 401 with no challenge, a 403 and a 404.
func TestARefusedImageIsCheckedOnce(t *testing.T) {
	t.Cleanup(session.SetJoinRetry(5*time.Second, 10*time.Millisecond))
	for status, code := range map[int]string{401: refusals.ImageAccessDenied, 403: refusals.ImageAccessDenied, 404: refusals.ImageMissing} {
		var n atomic.Int32
		reg := startRegistry(awayRegistry(&n, status))
		w, err := fetchFrom(t, reg, nil)
		reg.Close()
		var ref *session.Refusal
		if !errors.As(err, &ref) || ref.Code != code || !slices.Equal(ref.Names, []string{pinned}) || len(w.pulls) != 0 {
			t.Errorf("%d: %v, want %s", status, err, code)
		}
		if got := n.Load(); got != 1 {
			t.Errorf("%d: %d requests at the registry, want 1", status, got)
		}
	}
}

// TestAnImageCheckEndsWithItsWindow pins a registry away for longer than the window: the
// image step fails with the last try's error.
func TestAnImageCheckEndsWithItsWindow(t *testing.T) {
	t.Cleanup(session.SetJoinRetry(500*time.Millisecond, 20*time.Millisecond))
	var n atomic.Int32
	reg := startRegistry(awayRegistry(&n, 503))
	defer reg.Close()
	w, err := fetchFrom(t, reg, nil)
	if want := "Check the registry at registry.example: it answered 503 to the check of the image " + pinned + "."; err == nil || err.Error() != want || len(w.pulls) != 0 {
		t.Errorf("the fetch: %v, want %s", err, want)
	}
	if got := n.Load(); got < 2 {
		t.Errorf("%d requests at the registry, want 2 or more", got)
	}
}

// TestAnImageCheckEndsWithItsRun pins a run the gateway ends while its image's registry
// is away: the image step ends cancelled well before the window, whether the check
// waits for its next try or a try waits for its answer, and the error says the run was
// closed.
func TestAnImageCheckEndsWithItsRun(t *testing.T) {
	for name, answer := range map[string]http.HandlerFunc{
		"between two tries": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) },
		"during a try":      func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Cleanup(session.SetJoinRetry(time.Minute, 20*time.Second))
			reg := startRegistry(answer)
			defer reg.Close()
			defer session.SetManifestRoots(session.SetManifestRoots(reg.ca))
			sp, g := specGateway(t, "FAKE_EXIT=0")
			g.OnConnect(func(string) string { return reg.addr() })
			byReference(g)
			w := &pullingWall{}
			sp.Wall, sp.Image, sp.ImagesAllow = w, "example.com/agent:1", []string{"registry.example/"}
			ctx := context.Background()
			r, err := session.Open(ctx, opened(sp))
			if err != nil {
				t.Fatal(err)
			}
			g.OnBatch(func([]map[string]any) linktest.Reply {
				return linktest.Reply{Status: 410, Body: linktest.Refusal("run_cancelled", "apiary")}
			})
			begin := time.Now()
			err = r.FetchImage(ctx)
			if took := time.Since(begin); err == nil || err.Error() != "the run was closed" || took > 15*time.Second || len(w.pulls) != 0 {
				t.Errorf("the fetch: %v after %v, want the run closed", err, took)
			}
			closed, err := r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1})
			if err != nil {
				t.Fatal(err)
			}
			if got := stepOrder(events(t, &session.Result{Dir: closed.Dir})); !slices.Contains(got, "step 1 cancelled -1") {
				t.Errorf("the steps %q, want the image step cancelled", got)
			}
		})
	}
}

// TestThePullsTokenIsRequestedAgain pins the request for the token of the engine's
// pull: after a connection closed with no answer, a 503 and a 429 of the realm it is
// sent again and the pull gets the token; a 401 and a 403 end it at once.
func TestThePullsTokenIsRequestedAgain(t *testing.T) {
	t.Cleanup(session.SetJoinRetry(5*time.Second, 10*time.Millisecond))
	if n, err := pullToken(t, 0, 503, 429); err != nil || n != 4 {
		t.Errorf("away, then back: %v after %d requests, want the token after 4", err, n)
	}
	for _, status := range []int{401, 403} {
		var ref *session.Refusal
		if n, err := pullToken(t, status); !errors.As(err, &ref) || ref.Code != refusals.ImageAccessDenied || n != 1 {
			t.Errorf("%d: %v after %d requests, want %s after 1", status, err, n, refusals.ImageAccessDenied)
		}
	}
}

// pullToken fetches a run's image from a registry that asks for a token, with a wall
// whose pull requests its token once: the realm gives the check its token, then answers
// with statuses in turn, then gives a token. It returns the number of requests for the
// pull's token.
func pullToken(t *testing.T, statuses ...int) (int, error) {
	t.Helper()
	reg := &scripted{status: 401, withToken: 200, challenge: bearer, later: statuses}
	registry := startRegistry(reg)
	defer registry.Close()
	defer session.SetManifestRoots(session.SetManifestRoots(registry.ca))
	sp, g := specGateway(t, "FAKE_EXIT=0")
	g.OnConnect(func(string) string { return registry.addr() })
	byReference(g)
	w := &pullingWall{}
	w.during = func(ctx context.Context) error {
		token, err := w.tokens[0](ctx)
		if err == nil && token != registryToken {
			t.Errorf("the pull's token %q, want %q", token, registryToken)
		}
		return err
	}
	sp.Wall, sp.Image, sp.ImagesAllow = w, "example.com/agent:1", []string{"registry.example/"}
	sp.EngineProxy = &session.EngineProxy{Addr: freeLoopback(t), Password: enginePassword}
	ctx := context.Background()
	r, err := session.Open(ctx, opened(sp))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx, session.Outcome{State: event.StateFailed, ExitCode: -1})
	err = r.FetchImage(ctx)
	reg.mu.Lock()
	defer reg.mu.Unlock()
	return len(reg.realm) - 1, err
}
