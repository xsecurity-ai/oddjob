//go:build linux

package desktop

// An RFB viewer, enough of one to be a person.
//
// # Why this is in the package
//
// The claim worth testing is not "the trace sees a navigation" -- a load event
// proves that on its own. It is that a CLICK and a KEYSTROKE, delivered the way a
// viewer delivers them, arrive in the browser as its own trusted input and are
// recorded with their values in order. The shortest honest path is a real RFB
// client speaking to the real endpoint, which is what this file is.
//
// What it implements is the part of RFC 6143 a viewer needs: the version
// handshake, None security, a framebuffer request, and `PointerEvent` /
// `KeyEvent` messages. Everything else (encodings, copy-rect, cursor shapes) it
// ignores, which is why it never reads a frame.

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"time"
)

// viewer is an RFB connection to the session.
type viewer struct {
	w, r io.ReadWriter
}

// connectViewer performs the RFB handshake.
func connectViewer(ctx context.Context, conn io.ReadWriter) (*viewer, error) {
	v := &viewer{w: conn, r: conn}
	deadline, ok := ctx.Deadline()
	_ = deadline
	_ = ok

	// 1. The server speaks first: "RFB 003.008\n".
	buf := make([]byte, 12)
	if _, err := io.ReadFull(v.r, buf); err != nil {
		return nil, fmt.Errorf("no RFB greeting: %w", err)
	}
	if string(buf[:4]) != "RFB " || buf[11] != '\n' {
		return nil, fmt.Errorf("not an RFB greeting: %q", buf)
	}
	// 2. Our version. 3.8, whatever the server offered, because the server
	// MUST accept a lower one.
	if _, err := v.w.Write([]byte("RFB 003.008\n")); err != nil {
		return nil, err
	}
	// 3. Security types: a count, then the numbers.
	n := make([]byte, 1)
	if _, err := io.ReadFull(v.r, n); err != nil {
		return nil, err
	}
	if n[0] == 0 {
		reason := make([]byte, 4)
		_, _ = io.ReadFull(v.r, reason)
		return nil, fmt.Errorf("the server refused every security type")
	}
	types := make([]byte, int(n[0]))
	if _, err := io.ReadFull(v.r, types); err != nil {
		return nil, err
	}
	none := false
	for _, t := range types {
		if t == 1 {
			none = true
		}
	}
	if !none {
		return nil, fmt.Errorf("the server offers no None security type: %v", types)
	}
	if _, err := v.w.Write([]byte{1}); err != nil {
		return nil, err
	}
	// 4. SecurityResult. With None, some servers skip it; 3.8 sends it.
	res := make([]byte, 4)
	if _, err := io.ReadFull(v.r, res); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(res) != 0 {
		return nil, fmt.Errorf("the server rejected None security")
	}
	// 5. ClientInit: shared.
	if _, err := v.w.Write([]byte{1}); err != nil {
		return nil, err
	}
	// 6. ServerInit: width, height, pixel format, name length, name.
	hdr := make([]byte, 24)
	if _, err := io.ReadFull(v.r, hdr); err != nil {
		return nil, err
	}
	nameLen := binary.BigEndian.Uint32(hdr[20:24])
	if nameLen > 0 && nameLen < 1<<16 {
		_, _ = io.ReadFull(v.r, make([]byte, nameLen))
	}
	// 7. One framebuffer request, so the server starts sending updates. We
	// never read them; a real viewer would.
	fb := framebufferUpdateRequest()
	copy(fb[6:10], hdr[:4])
	if _, err := v.w.Write(fb); err != nil {
		return nil, err
	}
	return v, nil
}

func framebufferUpdateRequest() []byte {
	return []byte{3, 0, 0, 0, 0, 0, 0, 0, 0, 0}
}

// pointer sends a PointerEvent: move, or press/release at a point.
//
// `mask` is the RFB button mask: 1 is the left button.
func (v *viewer) pointer(x, y uint16, mask byte) error {
	msg := make([]byte, 6)
	msg[0] = 5 // PointerEvent
	binary.BigEndian.PutUint16(msg[2:4], x)
	binary.BigEndian.PutUint16(msg[4:6], y)
	msg[1] = mask
	_, err := v.w.Write(msg)
	return err
}

// click is a move, a press and a release at one point, spaced like a person.
func (v *viewer) click(x, y uint16) error {
	if err := v.pointer(x, y, 0); err != nil {
		return err
	}
	time.Sleep(60 * time.Millisecond)
	if err := v.pointer(x, y, 1); err != nil {
		return err
	}
	time.Sleep(40 * time.Millisecond)
	return v.pointer(x, y, 0)
}

// key sends one keysym, down and up.
//
// Keysyms are X11's (see `<X11/keysymdef.h>`): printable ASCII is the character
// itself, and the named keys are in `namedKeysym`.
func (v *viewer) key(keysym uint32) error {
	if err := v.keyState(keysym, true); err != nil {
		return err
	}
	if err := v.keyState(keysym, false); err != nil {
		return err
	}
	time.Sleep(15 * time.Millisecond)
	return nil
}

func (v *viewer) keyState(keysym uint32, down bool) error {
	msg := make([]byte, 8)
	msg[0] = 4
	if down {
		msg[1] = 1
	}
	binary.BigEndian.PutUint32(msg[4:], keysym)
	_, err := v.w.Write(msg)
	return err
}

// typeString sends a string a character at a time.
func (v *viewer) typeString(s string) error {
	for _, r := range s {
		if err := v.key(uint32(r)); err != nil { //nolint:gosec // G115: range over a string produces only non-negative Unicode code points.
			return err
		}
	}
	return nil
}
