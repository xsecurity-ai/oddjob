package agent

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/xsecurity-ai/oddjob/ghost/internal/client"
	"github.com/xsecurity-ai/oddjob/ghost/internal/config"
	"github.com/xsecurity-ai/oddjob/ghost/internal/identity"
	"github.com/xsecurity-ai/oddjob/ghost/internal/socksrelay"
)

// The tunnel manager, against a real websocket server.
//
// These exist because the client half of the proxy was written, unit
// tested to the byte -- and never called. Every test below goes through
// socksrelay.DialPath to an httptest server, so "the agent opens the
// tunnel" is asserted by the server seeing a connection, not by a fake
// transport agreeing with itself.

type nopSigner struct{}

func (nopSigner) Sign(string, string, []byte) map[string]string {
	return map[string]string{}
}

// tunnelServer accepts tunnels on socksrelay.TunnelPath and hands each
// to `use` on its own goroutine. `conns` receives every connection as
// it is accepted; `ended` receives once per connection when its read
// side fails -- which is what the agent hanging up looks like.
type tunnelServer struct {
	*httptest.Server
	conns chan *websocket.Conn
	ended chan struct{}
	mu    sync.Mutex
	hits  int
}

func newTunnelServer(t *testing.T, use func(n int, c *websocket.Conn)) *tunnelServer {
	t.Helper()
	ts := &tunnelServer{conns: make(chan *websocket.Conn, 16),
		ended: make(chan struct{}, 16)}
	ts.Server = httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != socksrelay.TunnelPath {
				http.NotFound(w, r)
				return
			}
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			ts.mu.Lock()
			ts.hits++
			n := ts.hits
			ts.mu.Unlock()
			ts.conns <- c
			use(n, c)
		}))
	t.Cleanup(ts.Close)
	return ts
}

func (ts *tunnelServer) count() int {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.hits
}

// holdOpen reads until the agent goes away, then reports it.
func (ts *tunnelServer) holdOpen(c *websocket.Conn) {
	for {
		if _, _, err := c.Read(context.Background()); err != nil {
			ts.ended <- struct{}{}
			return
		}
	}
}

func testTunnel(ts *tunnelServer) *proxyTunnel {
	p := newProxyTunnel(func(ctx context.Context) (tunnelConn, error) {
		return socksrelay.DialPath(ctx, ts.URL, socksrelay.TunnelPath, nopSigner{}, false)
	})
	// Fast, so the reconnect test does not take a minute. The real
	// schedule is socksrelay.Backoff's and is tested there.
	p.backoff = func(int) time.Duration { return 20 * time.Millisecond }
	return p
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProxyTunnelDialsWhenOnAndClosesWhenOff(t *testing.T) {
	var ts *tunnelServer
	ts = newTunnelServer(t, func(_ int, c *websocket.Conn) { ts.holdOpen(c) })
	p := testTunnel(ts)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	p.Set(ctx, true)
	select {
	case <-ts.conns:
	case <-time.After(3 * time.Second):
		t.Fatal("switched on, but the agent never dialled the tunnel")
	}
	waitFor(t, "Connected()", p.Connected)

	// The same answer on the next beat must not dial a second tunnel.
	p.Set(ctx, true)
	time.Sleep(100 * time.Millisecond)
	if n := ts.count(); n != 1 {
		t.Fatalf("a repeated 'on' dialled again: %d tunnels", n)
	}

	p.Set(ctx, false)
	select {
	case <-ts.ended:
	case <-time.After(3 * time.Second):
		t.Fatal("switched off, but the server still holds the tunnel")
	}
	if p.Connected() {
		t.Fatal("Connected() still true after switching off")
	}
	time.Sleep(100 * time.Millisecond)
	if n := ts.count(); n != 1 {
		t.Fatalf("redialled after being switched off: %d tunnels", n)
	}
}

func TestProxyTunnelReconnectsAfterADrop(t *testing.T) {
	var ts *tunnelServer
	ts = newTunnelServer(t, func(n int, c *websocket.Conn) {
		if n == 1 {
			// What a server restart looks like from the agent.
			_ = c.Close(websocket.StatusGoingAway, "restarting")
			return
		}
		ts.holdOpen(c)
	})
	p := testTunnel(ts)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { p.Set(ctx, false); cancel() }()

	p.Set(ctx, true)
	waitFor(t, "a second tunnel after the first was dropped",
		func() bool { return ts.count() >= 2 })
	waitFor(t, "Connected() after the redial", p.Connected)
}

func TestProxyTunnelStopsOnShutdown(t *testing.T) {
	var ts *tunnelServer
	ts = newTunnelServer(t, func(_ int, c *websocket.Conn) { ts.holdOpen(c) })
	p := testTunnel(ts)
	ctx, cancel := context.WithCancel(context.Background())
	p.Set(ctx, true)
	<-ts.conns
	// The agent's own context ending -- SIGTERM -- with nobody
	// switching anything off.
	cancel()
	select {
	case <-ts.ended:
	case <-time.After(3 * time.Second):
		t.Fatal("the tunnel outlived the agent's context")
	}
}

// A stream end to end: the server OPENs to a target, the agent dials
// it and relays bytes both ways. This is the path every proxied
// browser request takes, and it had never run outside an in-memory
// pipe.
func TestProxyTunnelCarriesAStream(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = echo.Close() }()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	addr, ok := echo.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("not a TCP address: %v", echo.Addr())
	}
	port := addr.Port

	got := make(chan string, 1)
	ts := newTunnelServer(t, func(_ int, c *websocket.Conn) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		send := func(raw []byte, err error) {
			if err == nil {
				err = c.Write(ctx, websocket.MessageBinary, raw)
			}
			if err != nil {
				got <- "send: " + err.Error()
			}
		}
		read := func() socksrelay.Frame {
			_, raw, err := c.Read(ctx)
			if err != nil {
				return socksrelay.Frame{}
			}
			f, _ := socksrelay.Decode(raw)
			return f
		}
		send(socksrelay.EncodeOpen(9, "127.0.0.1", port))
		if f := read(); f.Kind != socksrelay.OPENED || f.Stream != 9 {
			got <- "no OPENED"
			return
		}
		send(socksrelay.Encode(socksrelay.DATA, 9, []byte("ping")))
		f := read()
		got <- string(f.Payload)
	})
	p := testTunnel(ts)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { p.Set(ctx, false); cancel() }()
	p.Set(ctx, true)

	select {
	case s := <-got:
		if s != "ping" {
			t.Fatalf("relayed %q, want the echo of %q", s, "ping")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no bytes came back through the tunnel")
	}
}

// The agent's own switch. Oddjob saying "on" to an agent started
// without --proxy must dial nothing: that is the whole reason the flag
// exists.
func TestAdoptProxyNeedsTheAgentsOwnSwitch(t *testing.T) {
	var ts *tunnelServer
	ts = newTunnelServer(t, func(_ int, c *websocket.Conn) { ts.holdOpen(c) })
	a := &Agent{cfg: &config.Config{Server: ts.URL, Proxy: false}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for i := 0; i < 3; i++ {
		a.adoptProxy(ctx, true)
	}
	time.Sleep(200 * time.Millisecond)
	if n := ts.count(); n != 0 {
		t.Fatalf("dialled %d tunnel(s) without --proxy", n)
	}
	if a.proxy != nil {
		t.Fatal("allocated a tunnel manager without --proxy")
	}
}

// With --proxy but no enrolled identity there is nothing to sign the
// upgrade with. It must decline, not panic on a nil signer -- a nil
// *Identity in a Signer interface is not a nil interface.
func TestAdoptProxyWithoutIdentityDoesNotDial(t *testing.T) {
	var ts *tunnelServer
	ts = newTunnelServer(t, func(_ int, c *websocket.Conn) { ts.holdOpen(c) })
	a := &Agent{cfg: &config.Config{Server: ts.URL, Proxy: true}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.adoptProxy(ctx, true)
	time.Sleep(200 * time.Millisecond)
	if n := ts.count(); n != 0 {
		t.Fatalf("dialled %d tunnel(s) with no identity", n)
	}
}

func TestJitterStaysInRange(t *testing.T) {
	for i := 0; i < 200; i++ {
		d := jitter(8 * time.Second)
		if d < 4*time.Second || d >= 8*time.Second {
			t.Fatalf("jitter(8s) = %s, want [4s, 8s)", d)
		}
	}
}

// The wiring. Every test above drives the manager directly; this one
// goes through onHeartbeat, which is what the loop calls with the
// server's answer. The tunnel client shipped once already with no
// caller at all, and deleting the call from onHeartbeat has to fail
// something.
func TestOnHeartbeatOpensAndClosesTheTunnel(t *testing.T) {
	var ts *tunnelServer
	ts = newTunnelServer(t, func(_ int, c *websocket.Conn) { ts.holdOpen(c) })
	priv, _, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	_, serverPub, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.FromParts(priv, serverPub)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: &config.Config{Server: ts.URL, Proxy: true},
		id: id, cap_: 1, running: map[int]string{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	a.onHeartbeat(ctx, &client.HeartbeatResp{ProxyEnabled: true})
	select {
	case <-ts.conns:
	case <-time.After(3 * time.Second):
		t.Fatal("proxy_enabled on the heartbeat, but no tunnel was dialled")
	}

	a.onHeartbeat(ctx, &client.HeartbeatResp{ProxyEnabled: false})
	select {
	case <-ts.ended:
	case <-time.After(3 * time.Second):
		t.Fatal("proxy_enabled went false, but the tunnel stayed up")
	}
}
