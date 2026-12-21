// Package welcome serves the Ghost's decoy page.
//
// A Ghost serves a single, 100%-static "Welcome to Oddjob" page — no
// JavaScript, no other route — on a port Oddjob chooses (9443 by
// default). Its only purpose is to be recognised: when the cloud hands
// this Ghost a public address that a client's DNS record still points
// at, Oddjob fetches this page over that name, and a body of "Welcome to
// Oddjob" proves the name is answering from our infrastructure — a
// subdomain takeover, caught the moment the address was reassigned.
//
// The Server is reconfigured from every register, so an operator turning
// the page off, or moving its port, takes effect on the next reconnect
// without the Ghost restarting. Apply is idempotent: the common case —
// the same config as last time — rebinds nothing.
package welcome

import (
	"context"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Marker is the whole of the proof: the one string Oddjob fetches this
// page to find. It must stay in step with the server's `decoy.MARKER`
// (backend/app/decoy.py) — if one changes and the other does not, a live
// takeover reads as clean.
const Marker = "Welcome to Oddjob"

// Body is the entire page. Static HTML, no script — a decoy that executed
// anything would be a liability on infrastructure pointed at by someone
// else's name.
const Body = "<!doctype html><html><head><title>Oddjob</title></head>" +
	"<body>" + Marker + "</body></html>\n"

// Server owns at most one listening decoy at a time. The zero value is
// ready to use; call Apply to (re)configure it and Stop to shut it down.
type Server struct {
	mu   sync.Mutex
	port int          // the port currently served, 0 when nothing is
	srv  *http.Server // the live server, nil when nothing is
}

func handler() http.Handler {
	mux := http.NewServeMux()
	// Every path answers the same page. A takeover probe may land on
	// "/" or on whatever path the client's record implies, and a decoy
	// that 404'd anywhere would fail to prove a real takeover.
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(Body))
	})
	return mux
}

// Apply makes the running decoy match (enabled, port): starting it,
// stopping it, or moving it to a new port as needed. Idempotent — asked
// for the port it already serves, it does nothing. A bind that fails
// (the port is taken, or privileged and unavailable) is logged and left:
// the Ghost's real work does not depend on the decoy, so a decoy that
// cannot bind must not take the agent down with it.
func (s *Server) Apply(enabled bool, port int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !enabled || port <= 0 {
		s.stopLocked()
		return
	}
	if s.srv != nil && s.port == port {
		return // already serving exactly this
	}
	s.stopLocked()

	addr := net.JoinHostPort("0.0.0.0", strconv.Itoa(port))
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		log.Printf("welcome page: cannot listen on %s (%v) — decoy not "+
			"serving; a takeover of this address cannot be proved until "+
			"this is resolved", addr, err)
		return
	}
	srv := &http.Server{
		Handler:           handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	s.srv = srv
	s.port = port
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("welcome page on :%d stopped: %v", port, err)
		}
	}()
	log.Printf("welcome page serving on :%d", port)
}

// Stop shuts the decoy down, if one is running. Safe to call when none
// is. Used on agent shutdown.
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *Server) stopLocked() {
	if s.srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.srv.Shutdown(ctx)
	s.srv = nil
	s.port = 0
}
