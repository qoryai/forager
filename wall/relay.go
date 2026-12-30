package wall

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/link"
)

// RelayTokenEnv is the variable of the relay's environment that holds the run's proxy
// token. With it set the relay opens every connection it forwards with the proxy's
// preamble, which is how the proxy knows the run's relay from anything else that
// reaches its address.
const RelayTokenEnv = "QORY_RELAY_TOKEN"

// RelayInsideEnv is the variable of the relay's environment that names the subnets of
// the enclosure's network, written as CIDR and separated by commas. The relay listens on
// its one address in each and on no other address, and takes a connection only from an
// address in those subnets, so only the enclosure's network reaches its ports and gets
// its connections opened with the preamble.
const RelayInsideEnv = "QORY_RELAY_INSIDE"

// RelayPeerEnv is the variable of the relay's environment that, set to 1, has the relay
// write [link.RelayPeerLine] with the address each connection came from right after the
// proxy's preamble. The run's forwarder reads it for a run with a route to its caller,
// so it serves that route only to the agent's container, by its address on the
// enclosure's network. The relay refuses to start with it set and no token.
const RelayPeerEnv = "QORY_RELAY_PEER"

// RelayReady is the line the relay prints once every port listens. An adapter waits
// for it before it starts the agent.
const RelayReady = "relay: listening"

// Relay is the program that runs in the relay, the one peer an enclosure may reach: it
// listens on a port for each forward, written port=host:port, and copies every
// connection to that forward's target, fixed when it starts. It listens on its address
// in each subnet [RelayInsideEnv] names and on no other, closes a connection from an
// address in none of those subnets before it dials anything, and refuses to start when
// the variable names none, or a subnet that holds no address of this machine's or
// several.
// It reads nothing, decides nothing and takes no instruction from whoever connects; the
// policy stays in the gateway. It prints [RelayReady] to ready once every port listens
// and returns when the context ends.
//
// The caller's binary runs it in a hidden mode, so the relay needs no image of its own:
// the adapter mounts that binary into a container and starts it there.
//
// With "cpu-files" as its one argument it forwards nothing: it prints what the wall reads
// of the machine's CPUs to ready and returns. The wall runs it in the relay for a
// container with a CPU limit.
func Relay(ctx context.Context, forwards []string, ready io.Writer) error {
	if len(forwards) == 1 && forwards[0] == cpuFilesArg {
		return writeCPUFiles(ready)
	}
	if len(forwards) == 0 {
		return errors.New("relay: no forwards; want port=host:port")
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return fmt.Errorf("relay: %w", err)
	}
	inside, subnets, err := insideAddrs(os.Getenv(RelayInsideEnv), local)
	if err != nil {
		return err
	}
	preamble := ""
	if token := os.Getenv(RelayTokenEnv); token != "" {
		preamble = link.RelayLine(token)
	}
	peer := os.Getenv(RelayPeerEnv) == "1"
	if peer && preamble == "" {
		return fmt.Errorf("relay: %s needs %s: the peer line follows the proxy's preamble", RelayPeerEnv, RelayTokenEnv)
	}
	var lc net.ListenConfig
	var wg sync.WaitGroup
	var listeners []net.Listener
	defer func() {
		for _, ln := range listeners {
			ln.Close()
		}
		wg.Wait()
	}()
	for _, f := range forwards {
		port, target, err := parseForward(f)
		if err != nil {
			return err
		}
		for _, ip := range inside {
			ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
			if err != nil {
				return fmt.Errorf("relay: %w", err)
			}
			listeners = append(listeners, ln)
			wg.Add(1)
			go func() {
				defer wg.Done()
				serve(ctx, ln, target, preamble, peer, subnets)
			}()
		}
	}
	fmt.Fprintln(ready, RelayReady)
	<-ctx.Done()
	return nil
}

// insideAddrs are the addresses among local that lie in the subnets, written as CIDR and
// separated by commas: one for each subnet, in order, and the subnets, parsed. A subnet
// that holds none or several is an error, since the relay never listens on an address it
// cannot tell is the enclosure's.
func insideAddrs(subnets string, local []net.Addr) ([]net.IP, []*net.IPNet, error) {
	if subnets == "" {
		return nil, nil, fmt.Errorf("relay: %s names no subnet of the enclosure's network", RelayInsideEnv)
	}
	var out []net.IP
	var nets []*net.IPNet
	for _, s := range strings.Split(subnets, ",") {
		_, subnet, err := net.ParseCIDR(s)
		if err != nil {
			return nil, nil, fmt.Errorf("relay: %s in %s is not a subnet", accesskey.ShownValue(s, true), RelayInsideEnv)
		}
		var in []net.IP
		for _, a := range local {
			if n, ok := a.(*net.IPNet); ok && subnet.Contains(n.IP) {
				in = append(in, n.IP)
			}
		}
		if len(in) != 1 {
			return nil, nil, fmt.Errorf("relay: %d addresses of this machine's lie in %s; want one", len(in), subnet)
		}
		out = append(out, in[0])
		nets = append(nets, subnet)
	}
	return out, nets, nil
}

// inSubnets reports whether the connection's remote address lies in one of the subnets.
func inSubnets(c net.Conn, subnets []*net.IPNet) bool {
	a, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return false
	}
	for _, s := range subnets {
		if s.Contains(a.IP) {
			return true
		}
	}
	return false
}

// remoteAddr is the address a connection came from, an IPv4 address unmapped; the
// zero address for a connection that is not TCP, which [inSubnets] closes first.
func remoteAddr(c net.Conn) netip.Addr {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return a.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}

// parseForward reads port=host:port.
func parseForward(f string) (int, string, error) {
	p, target, ok := strings.Cut(f, "=")
	port, err := strconv.Atoi(p)
	if !ok || err != nil || port < 1 || port > 65535 {
		return 0, "", fmt.Errorf("relay: forward %s is not port=host:port", accesskey.ShownValue(f, true))
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		return 0, "", fmt.Errorf("relay: forward %s is not port=host:port", accesskey.ShownValue(f, true))
	}
	return port, target, nil
}

// dialWait is how long the target has to accept a connection.
const dialWait = 10 * time.Second

// serve accepts until the listener closes and copies each connection from an address in
// the subnets to the target, after the preamble when there is one and, with peer, the
// line with the connection's address, [link.RelayPeerLine]. A connection from any other
// address is closed before anything is dialled.
func serve(ctx context.Context, ln net.Listener, target, preamble string, peer bool, subnets []*net.IPNet) {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		client, err := ln.Accept()
		if err != nil {
			// A closed listener is the end; anything else, too many open files say, is a
			// moment to wait out, because a relay that stops accepting is an agent cut
			// off for the rest of the run.
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		if !inSubnets(client, subnets) {
			client.Close()
			continue
		}
		opening := preamble
		if peer {
			opening += link.RelayPeerLine(remoteAddr(client))
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := net.Dialer{Timeout: dialWait}
			upstream, err := d.DialContext(ctx, "tcp", target)
			if err != nil {
				client.Close()
				return
			}
			stop := context.AfterFunc(ctx, func() { client.Close(); upstream.Close() })
			defer stop()
			if _, err := io.WriteString(upstream, opening); err != nil {
				client.Close()
				upstream.Close()
				return
			}
			pipe(client, upstream)
		}()
	}
}

// pipe copies both ways, passes a half close on, and closes both ends when both
// directions are done.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	one := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}
	go one(a, b)
	go one(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}
