//go:build linux

package desktop

// A live browser session: display, jailed Chromium, RFB endpoint, trace.
//
// # The order that matters
//
//  1. Xvfb, private cookie, no TCP listener.
//  2. The sandbox probe, through the SAME prefix the browser will use.
//  3. Chromium, in the jail, with `about:blank`.
//  4. The trace, the observer and the same-origin gate.
//  5. Navigate to the application -- AFTER them, so the first load is recorded
//     and gated like every other.
//  6. The RFB endpoint, on a socketpair.
//  7. `desktop_ready`, and only then any RFB byte FROM the server.
//
// # Outbound lines go through ONE channel
//
// `Trace()` is what the relay reads. Trace events, RFB frames and the final
// `trace_end` all arrive on it, in the order they happened, from a single
// goroutine. RFB frames are held until `Open` (which the relay calls on
// `rfb_open`), because a greeting written into a stream nobody has bound is a
// greeting lost, and RFB is order-sensitive.
//
// # Every per-job directory is made uniquely, and removed on every path
//
// `os.MkdirTemp` rather than a name built from a pid and a job id: a predictable
// name in a shared /tmp can be pre-created as a symlink by anyone on the host,
// and the jail would then bind whatever it pointed at.

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/xsecurity-ai/oddjob/ghost/internal/livedriver"
)

// Session is one live browser.
type Session struct {
	origin string
	mark   string

	mu        sync.Mutex
	d         *display
	v         *vnc
	b         *browser
	closed    bool
	ready     bool
	proxyDone func()
	greeting  []byte

	done        chan struct{}
	cleanupDone chan struct{}
	// feed is the single ordered stream the relay reads.
	feed *orderedFeed
	// line is the channel one goroutine fills from the feed, in order.
	line chan []byte
	// busyBodies is how many response bodies are being fetched: `finish`
	// waits (bounded) for them rather than racing them.
	busyBodies int

	tracer     *tracer
	finishOnce sync.Once

	stateMu     sync.Mutex
	tab         context.Context
	cancelAll   context.CancelFunc
	cancelTrace func()
}

// Start brings a session up.
//
// `emit` is not used by this package's own tests, which read `Trace()`. It
// exists so a caller can be handed lines as they happen rather than pulling.
func Start(parent context.Context, o Options, origin string) (s *Session, err error) {

	key := livedriver.OriginKey(origin)
	if key == "" {
		return nil, fmt.Errorf("a live browser needs a valid http(s) origin")
	}
	if o.Browser == "" {
		o.Browser = findBrowser()
	}
	j, err := NewJail(o.Browser)
	if err != nil {
		return nil, err
	}
	if o.Prefix == nil {
		o.Prefix = defaultPrefixIfAvailable(parent)
	}
	ctx, cancel := context.WithCancel(parent)
	mark, err := os.MkdirTemp("", "oddjob-live-")
	if err != nil {
		cancel()
		return nil, err
	}
	// 0700 from the start: the cookie and the profile live here.
	if err := os.Chmod(mark, 0o700); err != nil { //nolint:gosec // G302: a private directory needs owner execute permission to be traversable.
		_ = os.RemoveAll(mark)
		cancel()
		return nil, err
	}
	// The feed's numbering starts at 2, and 1 is `desktop_ready`. It is
	// reserved before the browser exists, so a trace line produced during
	// startup cannot take its place.
	s = &Session{origin: key, mark: mark, done: make(chan struct{}), cleanupDone: make(chan struct{}),
		feed:      newOrderedFeed(),
		line:      make(chan []byte, 64),
		cancelAll: cancel}

	if s.d, err = startDisplay(ctx, o, mark); err != nil {
		s.Close()
		return nil, err
	}
	// BEFORE the browser: a host that cannot sandbox must not have started
	// one, even for a moment.
	if err := Probe(ctx, o.Prefix); err != nil {
		s.Close()
		return nil, err
	}
	if err := prepareMark(s.d, mark); err != nil {
		s.Close()
		return nil, err
	}
	proxy, done, err := scopedProxyFor(ctx, key)
	if err != nil {
		s.Close()
		return nil, err
	}
	s.mu.Lock()
	s.proxyDone = done
	s.mu.Unlock()
	if s.b, err = startBrowser(ctx, o, j, s.d, mark, proxy, o.AllowInvalidTLS); err != nil {
		s.Close()
		return nil, err
	}
	port, _ := devToolsPort(mark)
	if port == "" {
		return nil, s.withError(fmt.Errorf("the sandboxed browser wrote no DevTools port file"))
	}
	if err := s.attachTrace(ctx, port); err != nil {
		return nil, s.withError(err)
	}
	// Verify the desktop endpoint before making the first application request.
	if s.v, err = startVNC(ctx, s.d); err != nil {
		return nil, s.withError(err)
	}
	if err := s.readGreeting(); err != nil {
		return nil, s.withError(err)
	}
	if err := navigateTo(s.tab, origin); err != nil {
		return nil, s.withError(fmt.Errorf("could not open %s: %w", safeEventURL(origin), err))
	}
	go func() {
		select {
		case <-ctx.Done():
		case <-s.b.done:
		}
		s.Close()
	}()
	go s.pumpFeed()
	go s.snapshotLoop(ctx, s.tracer)
	return s, nil
}

// withError tears the session down and returns the error, so every failure
// after `s` exists has one cleanup path.
func (s *Session) withError(err error) error {
	s.Close()
	return err
}

// prepareMark creates what the jail binds and links the X socket in.
//
// The X socket lives in /tmp/.X11-unix, which the jail does not mount at all:
// the SINGLE socket is linked in under the display's own number, so `DISPLAY=:N`
// inside the jail means the display it means outside.
func prepareMark(d *display, mark string) error {
	for _, sub := range []string{"home", "home/.config", "home/.cache", "home/profile", "x"} {
		if err := os.MkdirAll(filepath.Join(mark, sub), 0o700); err != nil {
			return err
		}
	}
	return copyFile(d.Xauth, filepath.Join(mark, "Xauthority"))
}

// Trace returns the ordered outbound protocol lines.
func (s *Session) Trace() <-chan []byte { return s.line }

func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) deliver(v map[string]any) {
	if !s.feed.append(v) {
		s.cancelAll()
	}
}

// Open starts forwarding RFB only after the viewer is attached.
func (s *Session) Open() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("the desktop has closed")
	}
	if !s.ready {
		s.ready = true
		go s.pumpRFB()
	}
	return nil
}

func (s *Session) ToV(p []byte) error {
	s.mu.Lock()
	ready := s.ready && !s.closed
	s.mu.Unlock()
	if !ready {
		return fmt.Errorf("the RFB viewer is not attached")
	}
	_ = s.v.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := s.v.conn.Write(p)
	return err
}

// Close tears everything down in the reverse order it started. Idempotent.
func (s *Session) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.cleanupDone
		return
	}
	s.closed = true
	defer close(s.cleanupDone)
	close(s.done)
	v, b, d, done, cancel := s.v, s.b, s.d, s.proxyDone, s.cancelAll
	cancelTrace := s.cancelTrace
	s.mu.Unlock()

	if cancelTrace != nil {
		cancelTrace()
	}
	if cancel != nil {
		cancel()
	}
	if b != nil {
		b.stop()
	}
	if v != nil {
		v.stop()
	}
	if d != nil {
		d.stop()
	}
	if done != nil {
		done()
	}
	if s.mark != "" {
		_ = os.RemoveAll(s.mark)
	}

}

func (s *Session) readGreeting() error {
	_ = s.v.conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	greeting := make([]byte, 12)
	_, err := io.ReadFull(s.v.conn, greeting)
	_ = s.v.conn.SetReadDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("x11vnc did not open the private desktop: %w", err)
	}
	if !bytes.HasPrefix(greeting, []byte("RFB ")) || greeting[11] != '\n' {
		return fmt.Errorf("x11vnc did not send a valid RFB greeting")
	}
	s.greeting = greeting
	return nil
}

// pumpRFB reads the display and forwards frames once the viewer may see them.
func (s *Session) pumpRFB() {
	defer s.Close()
	s.deliver(map[string]any{"t": "rfb", "data": base64.StdEncoding.EncodeToString(s.greeting)})
	buf := make([]byte, 24*1024)
	for {
		n, err := s.v.conn.Read(buf)
		if n > 0 {
			s.deliver(map[string]any{"t": "rfb", "data": base64.StdEncoding.EncodeToString(buf[:n])})
		}
		if err != nil {
			return
		}
	}
}
