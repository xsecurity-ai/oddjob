package agent

import (
	"context"
	"log"
	"math/rand"
	"sync"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/socksrelay"
)

// The SOCKS proxy tunnel, from this side.
//
// socksrelay has had the codec, the relay and the dial since the proxy
// shipped. What it never had was a caller: nothing in the agent opened
// the tunnel, so the server's half -- switch, grants, listener, the
// websocket waiting at /api/ghosts/proxy/tunnel -- answered every
// stream with "connection to proxy closed" and `proxy_connected` was
// false for ever. This is that caller.
//
// # Two switches, both required
//
// Oddjob's `proxy_enabled` arrives on every heartbeat; this agent's
// own `--proxy` / GHOST_PROXY is set by whoever deployed it. The
// tunnel is up only while both are on. The second switch is the
// design socksrelay.Dial describes ("a decision made in Oddjob AND
// carried by the agent's own flag"): without it, one PATCH from a
// compromised or mistaken server would make every agent in the fleet
// a route into the network it sits on. Off by default, like the
// server's.
//
// # Where scope is enforced
//
// NOT here, and deliberately. The server rules on every destination
// -- credential, then agent, then `scopegate` on the host the browser
// asked for (backend/app/proxyauth.py) -- before an OPEN is ever
// framed, and refusals are recorded there. This agent holds no scope
// list to consult; a second, partial check here would only be a
// place for the two to disagree. What this side guarantees is the
// other half: it dials nothing except what an authenticated OPEN on
// a tunnel it opened itself, to the server it enrolled with, names.

// tunnelConn is a live tunnel: the relay's transport, plus a way to
// hang it up. Satisfied by *socksrelay.WS; an interface so the manager
// can be driven by a test server without an enrolled identity.
type tunnelConn interface {
	socksrelay.Transport
	Close()
}

// targetDialTimeout is how long one proxied connect may take here.
// Under the server's own 20s wait for OPENED (proxyhub.DIAL_TIMEOUT)
// so a target that does not answer is reported as FAILED, with its
// reason, rather than as the server giving up on us.
const targetDialTimeout = 15 * time.Second

// proxyTunnel holds the tunnel open while it is switched on, and
// redials when it drops.
type proxyTunnel struct {
	dial    func(ctx context.Context) (tunnelConn, error)
	target  socksrelay.Dialer
	backoff func(attempt int) time.Duration
	// stable is how long a tunnel must have stayed up for its loss to
	// count as a fresh failure rather than the next in a run. A server
	// that accepts and immediately hangs up would otherwise be redialled
	// every second for ever.
	stable time.Duration

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
	up     bool
}

func newProxyTunnel(dial func(ctx context.Context) (tunnelConn, error)) *proxyTunnel {
	return &proxyTunnel{
		dial:    dial,
		target:  socksrelay.NetDialer(targetDialTimeout),
		backoff: socksrelay.Backoff,
		stable:  30 * time.Second,
	}
}

// Set switches the tunnel on or off. Idempotent: called on every
// heartbeat with the same answer, it does nothing.
//
// Off is synchronous. It returns once the tunnel is closed and every
// stream through it with it, so "switched off" means no socket into
// the client's estate is still open on our account -- not that one
// will be shortly.
func (p *proxyTunnel) Set(parent context.Context, on bool) {
	p.mu.Lock()
	running := p.cancel != nil
	switch {
	case on && !running:
		ctx, cancel := context.WithCancel(parent)
		p.cancel, p.done = cancel, make(chan struct{})
		done := p.done
		p.mu.Unlock()
		log.Printf("proxy: switched on — opening the tunnel to Oddjob")
		go p.run(ctx, done)
		return
	case !on && running:
		cancel, done := p.cancel, p.done
		p.cancel, p.done = nil, nil
		p.mu.Unlock()
		cancel()
		// Bounded: a teardown that hangs must not stall the heartbeat
		// loop that called it. Cancelling the context aborts the read
		// the relay is blocked in, so in practice this is immediate.
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			log.Printf("proxy: tunnel still closing after 5s; carrying on")
		}
		log.Printf("proxy: switched off — tunnel closed")
		return
	}
	p.mu.Unlock()
}

// Connected reports whether the tunnel is up right now.
func (p *proxyTunnel) Connected() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.up
}

func (p *proxyTunnel) setUp(v bool) {
	p.mu.Lock()
	p.up = v
	p.mu.Unlock()
}

// run dials, relays until the tunnel ends, and dials again, until ctx
// is cancelled.
//
// Logged on transitions only. A server refusing the tunnel for an
// hour is one line, not one per attempt -- the same reason
// notePressure keys on state rather than on the sentence.
func (p *proxyTunnel) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	attempt := 0
	lastErr := ""
	for ctx.Err() == nil {
		t, err := p.dial(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if msg := err.Error(); msg != lastErr {
				log.Printf("proxy: tunnel not up: %v (retrying)", err)
				lastErr = msg
			}
			if !sleepCtx(ctx, jitter(p.backoff(attempt))) {
				return
			}
			attempt++
			continue
		}
		lastErr = ""
		p.setUp(true)
		log.Printf("proxy: tunnel up")
		began := time.Now()
		// Relay.Run closes every target connection before it returns,
		// so a dropped tunnel leaves nothing open in the estate.
		rerr := socksrelay.New(t, p.target).Run(ctx)
		t.Close()
		p.setUp(false)
		if ctx.Err() != nil {
			return
		}
		log.Printf("proxy: tunnel down: %v", rerr)
		if time.Since(began) >= p.stable {
			attempt = 0
		}
		if !sleepCtx(ctx, jitter(p.backoff(attempt))) {
			return
		}
		attempt++
	}
}

// jitter spreads a wait over [d/2, d). socksrelay.Backoff says it is
// jittered so a fleet that lost its tunnels together -- a server
// restart -- does not redial in lockstep; the jitter has to be put on
// somewhere, and this is where the wait is taken.
func jitter(d time.Duration) time.Duration {
	if d <= 1 {
		return d
	}
	half := d / 2
	return half + time.Duration(rand.Int63n(int64(d-half))) //nolint:gosec // G404: spreading reconnects, not a secret
}

// sleepCtx waits d or until ctx ends. False means ctx ended.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
