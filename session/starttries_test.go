package session_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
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
	for name, tls := range map[string]func(g *linktest.Fake) server.RemoteTLS{
		"another authority": func(*linktest.Fake) server.RemoteTLS { return server.RemoteTLS{} },
		"another pin": func(g *linktest.Fake) server.RemoteTLS {
			return server.RemoteTLS{CAFile: g.CAFile(), CertificateSHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
		},
	} {
		sp, g, _ := remoteSpec(t, 0)
		sp.Gateway = session.RemoteGateway{RunKey: g.RunKey(t, event.NewRunID()), TLS: tls(g)}
		begin := time.Now()
		if _, err := session.Open(context.Background(), opened(sp)); err == nil {
			t.Errorf("%s: the run opened", name)
		}
		if took := time.Since(begin); took > 15*time.Second {
			t.Errorf("%s: the open took %v", name, took)
		}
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
