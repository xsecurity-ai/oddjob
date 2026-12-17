package shell

// A live browser, relayed to the server as an ordinary stream.
//
// # Why it rides the shell tunnel
//
// Because that tunnel already exists, is already opened by an administrator as a
// deliberate act, and already multiplexes many streams with ids the GHOST
// allocates. A second websocket for a second feature would be a second
// authentication path and a connection that is either always open for a feature
// nobody is using or has to be opened specially anyway.
//
// # What the stream carries, in both directions
//
// Lines of JSON:
//
//	server -> ghost   {"a":"start","url":<origin>}   which application
//	                  {"a":"rfb_open"}                a viewer is attached
//	                  {"a":"rfb","data":<base64>}     viewer -> browser
//	                  {"a":"finish"}                   flush, say what the
//	                                                   page was
//	                  {"a":"stop"}                     end the session
//
//	ghost -> server   {"t":"desktop_ready"}           first, always
//	                  {"t":"rfb","data":<base64>}     browser -> viewer
//	                  {"t":"trace","event":{...}}     one recorded thing
//	                  {"t":"trace_end","facts":{...},"cookies":[...]}
//	                  {"t":"error","detail":"..."}    what would not start
//
// # The ordering that matters, and where it is enforced
//
// ONE goroutine produces every outbound line, into ONE channel (`desktop.Session.Trace`).
// That is what makes `desktop_ready`, the trace, the RFB frames and the final
// `trace_end` arrive in the order they happened, with nothing able to overwrite
// anything else. RFB is NOT forwarded until the session has been opened by
// `rfb_open`, and `desktop.Session` separately holds viewer bytes until the same
// moment: a handshake written into a stream nobody has bound is lost, and RFB is
// order-sensitive.
//
// # What it is NOT
//
// Not a listener and not a shell. It binds no port, has no PTY and no session row
// here. It is one sandboxed Chromium on a private display, one stream, and it
// ends when the server sends `stop` or the job leaves the heartbeat set -- both
// of which close the browser, the display and the trace.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"sync"

	"github.com/xsecurity-ai/oddjob/ghost/internal/desktop"
	"github.com/xsecurity-ai/oddjob/ghost/internal/identity"
	"github.com/xsecurity-ai/oddjob/ghost/internal/socksrelay"
)

// recorderConn is what the relay pumps. A var so the open/relay/close lifecycle
// can be exercised without Xvfb or Chromium.
type recorderConn interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Close() error
}

// spawnBrowser starts the live browser for one job.
//
// `desktop.Session` puts `desktop_ready` on the session's own line feed before
// it returns, so the viewer's first message is first by construction rather than
// by the relay remembering to send it.
var spawnBrowser = func(ctx context.Context, spec BrowserSpec) (recorderConn, error) {
	sess, err := desktop.Start(ctx, desktop.Options{
		Browser:         spec.Browser,
		Prefix:          spec.Prefix,
		Width:           spec.Width,
		Height:          spec.Height,
		AllowInvalidTLS: spec.AllowInvalidTLS,
	}, spec.Origin)
	if err != nil {
		return nil, err
	}
	return newLiveConn(sess), nil
}

// BrowserSpec is one recording the server asked this Ghost to open.
//
// `Browser`, `Prefix` and the size are the GHOST's own settings, copied in by the
// agent and `json:"-"`: nothing in a heartbeat may choose which binary runs, or
// how it is wrapped.
type BrowserSpec struct {
	Stream int    `json:"stream"`
	Origin string `json:"origin"`
	//: The job nonce binds encrypted browser DATA to this recording.
	Nonce   string `json:"nonce"`
	AgentID int    `json:"-"`
	Key     []byte `json:"-"`
	//: AllowInvalidTLS is the plan's word about the application's
	//: certificate, and it applies to THIS recording only.
	AllowInvalidTLS bool `json:"allow_invalid_tls,omitempty"`

	Browser string   `json:"-"`
	Prefix  []string `json:"-"`
	Width   int      `json:"-"`
	Height  int      `json:"-"`
}

// liveBrowser is one running recorder.
type liveBrowser struct {
	spec BrowserSpec
	//: The stream's id on the mux, once announced.
	stream uint32
	cancel context.CancelFunc
	//: The browser's connection. Closing it is what ends the session.
	closeConn func() error
}

// ReconcileBrowser opens the browser a recording asked for, if it is not open
// already.
func (m *Manager) ReconcileBrowser(ctx context.Context, want []BrowserSpec) {
	wanted := map[int]BrowserSpec{}
	for _, s := range want {
		if s.Stream <= 0 || s.Origin == "" || s.Nonce == "" || s.AgentID <= 0 || len(s.Key) != 32 {
			// Checked again here because a Ghost driving a browser at
			// whatever a compromised server named is the failure this
			// path exists to avoid.
			continue
		}
		wanted[s.Stream] = s
	}

	m.mu.Lock()
	var stop []*liveBrowser
	for stream, b := range m.browsers {
		if _, ok := wanted[stream]; !ok {
			stop = append(stop, b)
			delete(m.browsers, stream)
		}
	}
	m.mu.Unlock()
	for _, b := range stop {
		log.Printf("shell: closing the browser on stream %d", b.spec.Stream)
		b.cancel()
		if b.closeConn != nil {
			_ = b.closeConn()
		}
	}

	for stream, spec := range wanted {
		m.mu.Lock()
		_, already := m.browserAttempts[stream]
		m.mu.Unlock()
		if already {
			continue
		}
		m.openBrowser(ctx, spec)
	}
}

// openBrowser starts the browser and relays it. Never fails the beat: a browser
// that will not start is reported on the stream.
func (m *Manager) openBrowser(ctx context.Context, spec BrowserSpec) {
	mux, err := m.tunnel(ctx)
	if err != nil {
		log.Printf("shell: browser on stream %d: no tunnel home: %v", spec.Stream, err)
		return
	}
	bctx, cancel := context.WithCancel(ctx)
	// Reserve the job before navigation. Even a failed or disconnected browser
	// must not revisit the application while this job is still desired.
	m.mu.Lock()
	if _, exists := m.browserAttempts[spec.Stream]; exists {
		m.mu.Unlock()
		cancel()
		return
	}
	m.browserAttempts[spec.Stream] = struct{}{}
	job := &liveBrowser{spec: spec, cancel: cancel}
	m.browsers[spec.Stream] = job
	m.mu.Unlock()
	conn, err := spawnBrowser(bctx, spec)
	if err != nil {
		cancel()
		line, _ := json.Marshal(map[string]any{"t": "error", "detail": err.Error()})
		m.announceAndSay(ctx, mux, spec, append(line, '\n'))
		m.mu.Lock()
		delete(m.browsers, spec.Stream)
		m.mu.Unlock()
		log.Printf("shell: browser on stream %d failed to start", spec.Stream)
		return
	}
	id := mux.add(&recorderSink{c: conn, spec: spec})
	if err := m.send(ctx, mux, socksrelay.BROWSER, id,
		socksrelay.BrowserPayload(spec.Stream)); err != nil {
		log.Printf("shell: browser on stream %d: could not announce: %v", spec.Stream, err)
		mux.drop(ctx, id)
		cancel()
		return
	}
	m.mu.Lock()
	if m.browsers[spec.Stream] != job {
		m.mu.Unlock()
		mux.drop(ctx, id)
		cancel()
		return
	}
	job.stream, job.closeConn = id, conn.Close
	m.mu.Unlock()
	log.Printf("shell: browser open for stream %d on stream %d", spec.Stream, id)
	go pumpBrowser(ctx, mux, id, spec, conn, cancel, m)
}

// announceAndSay is the refusal path: bind the stream, say why on it, end it.
func (m *Manager) announceAndSay(ctx context.Context, mux *Mux, spec BrowserSpec, line []byte) {
	id := mux.add(oneShot{line: line})
	if err := m.send(ctx, mux, socksrelay.BROWSER, id,
		socksrelay.BrowserPayload(spec.Stream)); err != nil {
		mux.drop(ctx, id)
		return
	}
	go func() {
		if envelope, err := identity.Seal(spec.Key, line, spec.binding("res", 0)); err == nil {
			_ = m.send(ctx, mux, socksrelay.DATA, id, []byte(envelope))
		}
		mux.drop(ctx, id)
	}()
}

// liveConn adapts a desktop.Session to the relay's connection.
//
// Read is the session's single ordered feed, line by line: trace, RFB once
// opened, and `trace_end` last. Write interprets the server's commands.
type liveConn struct {
	s     *desktop.Session
	mu    sync.Mutex
	carry []byte // bytes of the current line not yet handed to a Read
	buf   []byte // a command line still being assembled
}

func newLiveConn(s *desktop.Session) *liveConn { return &liveConn{s: s} }

// Read returns whole lines: one JSON message per read, never a fragment.
func (c *liveConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.carry) > 0 {
		n := copy(p, c.carry)
		c.carry = c.carry[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	select {
	case <-c.s.Done():
		return 0, fmt.Errorf("the session ended")
	case line, ok := <-c.s.Trace():
		if !ok {
			return 0, fmt.Errorf("the session ended")
		}
		c.mu.Lock()
		c.carry = append(line, '\n')
		n := copy(p, c.carry)
		c.carry = c.carry[n:]
		c.mu.Unlock()
		return n, nil
	}
}

// Write interprets one chunk of the server's commands.
func (c *liveConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.buf)+len(p) > 256<<10 {
		c.mu.Unlock()
		return 0, fmt.Errorf("oversized browser command")
	}
	c.buf = append(c.buf, p...)
	var lines [][]byte
	for {
		i := -1
		for j := range c.buf {
			if c.buf[j] == '\n' {
				i = j
				break
			}
		}
		if i < 0 {
			break
		}
		line := append([]byte(nil), c.buf[:i]...)
		c.buf = c.buf[i+1:]
		if len(line) > 0 {
			lines = append(lines, line)
		}
	}
	c.mu.Unlock()
	for _, line := range lines {
		if !c.command(line) {
			// `stop`: the session ends here, and `pumpBrowser` closes the
			// browser on the way out.
			c.s.Close()
			return len(p), nil
		}
	}
	return len(p), nil
}

// command interprets one line. False means the session is over.
func (c *liveConn) command(line []byte) bool {
	var cmd struct {
		A    string `json:"a"`
		Data string `json:"data"`
	}
	if json.Unmarshal(line, &cmd) != nil {
		return true
	}
	switch cmd.A {
	case "rfb_open":
		if err := c.s.Open(); err != nil {
			c.s.SayError(err.Error())
		}
	case "rfb":
		raw, err := base64.StdEncoding.DecodeString(cmd.Data)
		if err != nil {
			return true
		}
		if err := c.s.ToV(raw); err != nil {
			c.s.SayError(err.Error())
		}
	case "finish":
		go c.s.Finish()
	case "stop":
		return false
	}
	return true
}

func (c *liveConn) Close() error {
	c.s.Close()
	return nil
}

// pumpBrowser relays the browser's lines home until it ends.
func pumpBrowser(ctx context.Context, mux *Mux, id uint32, spec BrowserSpec,
	conn recorderConn, cancel context.CancelFunc, m *Manager) {
	defer func() {
		mux.drop(ctx, id)
		cancel()
		_ = conn.Close()
		m.mu.Lock()
		if job := m.browsers[spec.Stream]; job != nil && job.stream == id {
			delete(m.browsers, spec.Stream)
		}
		m.mu.Unlock()
	}()
	buf := make([]byte, 64*1024)
	sequence := 0
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			envelope, e := identity.Seal(spec.Key, buf[:n], spec.binding("res", sequence))
			if e != nil {
				return
			}
			sequence++
			if sendErr := m.send(ctx, mux, socksrelay.DATA, id, []byte(envelope)); sendErr != nil {
				// The relay is gone, but the BROWSER is not: a tunnel that
				// redialled would reopen this recording from scratch.
				// Closing is the honest answer.
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (spec BrowserSpec) binding(direction string, sequence int) []byte {
	return identity.ChannelBinding(direction, spec.AgentID, "BROWSER",
		fmt.Sprintf("/record/%d", spec.Stream), fmt.Sprint(sequence), spec.Nonce)
}

// recorderSink adapts the relay's sink to the connection.
type recorderSink struct {
	c        recorderConn
	spec     BrowserSpec
	sequence int
}

func (r *recorderSink) write(b []byte) error {
	plain, err := identity.Unseal(r.spec.Key, string(b), r.spec.binding("req", r.sequence))
	if err != nil {
		return err
	}
	r.sequence++
	_, err = r.c.Write(plain)
	return err
}
func (r *recorderSink) close() error { return r.c.Close() }

// oneShot is a sink that has one line to say.
type oneShot struct{ line []byte }

func (o oneShot) write(b []byte) error { return nil }
func (o oneShot) close() error         { return nil }
