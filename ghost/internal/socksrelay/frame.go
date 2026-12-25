// Package socksrelay carries proxied TCP streams for Oddjob.
//
// The server hands this agent a destination over a WebSocket it is
// already holding open; the agent dials it and relays bytes. One
// socket, many streams, because a browser opens six connections to
// load one page and a socket each would be six dials through NAT.
//
// The Ghost dials OUT to hold the tunnel open. That is the only
// direction that works -- an agent sits behind NAT with nothing
// exposed, which is why the whole agent model is poll-and-callback
// rather than the server reaching in. See internal/callin, which is
// deliberately unable to do anything like this.
//
// # The frame
//
//	byte 0      type
//	bytes 1..4  stream id, uint32 big-endian
//	bytes 5..   payload
//
// Fixed five-byte header, so a reader never has to parse to know how
// much to skip. Big-endian to match every other length on this wire.
//
// This file is the codec and nothing else: no sockets, no dialling.
// The Python half is backend/app/proxytunnel.py and the vectors in
// frame_test.go are ITS vectors, copied verbatim. A codec two
// languages implement from one paragraph of prose is a codec that
// disagrees in production.
package socksrelay

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// Header is the fixed prefix on every frame.
const Header = 5

// Frame types. OPEN travels server->agent; OPENED and FAILED come
// back; DATA and CLOSE go either way.
//
// ARRIVED is the one that goes only agent->server, and it is what
// makes a shell tunnel different from a proxy one. A proxy stream
// starts because the server asked for a destination; a shell stream
// starts because something connected to a port the agent is
// listening on, which the server could not have asked for and does
// not learn any other way. Payload is the peer address as the agent
// saw it -- provenance, and the only thing distinguishing two
// callbacks on one port.
const (
	OPEN    = 0x01
	OPENED  = 0x02
	FAILED  = 0x03
	DATA    = 0x04
	CLOSE   = 0x05
	ARRIVED = 0x06
	// HOSTSHELL also goes only agent->server, like ARRIVED, and for
	// the same reason the stream id is the agent's to pick: it is a
	// login-shell PTY on THIS box that the operator asked for, opened
	// here and announced with the stream it landed on. The payload is
	// the pending session's id (uint32) the server must bind, then an
	// optional reason -- empty when the shell is up, a sentence when
	// the ghost refused it (host shells off, or the PTY would not
	// spawn) so the operator is told rather than left waiting.
	HOSTSHELL = 0x07
	// BROWSER is a third agent->server announcement, and its payload is
	// the server's JOB/FILE descriptor encoded by the server -- the
	// agent does not invent it. See `app/livedrive.py`: a recorder's
	// stream id is allocated by the SERVER (the other way round from a
	// host shell), because the thing on this end is a browser the
	// server asked for rather than a process that arrived on its own.
	//
	// Carrying it as its own frame type rather than reusing HOSTSHELL
	// keeps the two decodings apart: a make-up-the-id mixup between a
	// PTY and a browser would put one operator's keystrokes into
	// another operator's page.
	BROWSER = 0x08
	// RESIZE is server->agent only, on a HOSTSHELL stream. Rows and columns
	// are uint16 network order. It goes to TIOCSWINSZ, never to the slave's
	// input. Ghosts before it drop the tunnel on an unknown kind, so the
	// server sends it only to ones new enough (shellhub.RESIZE_SINCE).
	RESIZE = 0x09
)

// MaxPayload caps one frame's payload. Not a protocol limit -- it
// bounds how much a single misbehaving stream can make this agent
// allocate before anything has been read.
const MaxPayload = 1 << 20

// ErrFrame means the bytes are not a frame this understands. The
// caller drops the whole TUNNEL, not the frame: a multiplexer that
// has lost framing cannot know where the next frame starts, and
// carrying on would feed one stream's bytes to another.
var ErrFrame = errors.New("malformed tunnel frame")

// Frame is one decoded message.
type Frame struct {
	Kind    byte
	Stream  uint32
	Payload []byte
}

func known(kind byte) bool {
	switch kind {
	case OPEN, OPENED, FAILED, DATA, CLOSE, ARRIVED, HOSTSHELL, BROWSER, RESIZE:
		return true
	}
	return false
}

// Encode builds a frame.
func Encode(kind byte, stream uint32, payload []byte) ([]byte, error) {
	if !known(kind) {
		return nil, fmt.Errorf("%w: unknown type %d", ErrFrame, kind)
	}
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("%w: payload over the cap", ErrFrame)
	}
	out := make([]byte, Header+len(payload))
	out[0] = kind
	binary.BigEndian.PutUint32(out[1:5], stream)
	copy(out[Header:], payload)
	return out, nil
}

// Decode reads one frame.
func Decode(raw []byte) (Frame, error) {
	if len(raw) < Header {
		return Frame{}, fmt.Errorf("%w: shorter than its header", ErrFrame)
	}
	kind := raw[0]
	if !known(kind) {
		return Frame{}, fmt.Errorf("%w: unknown type %d", ErrFrame, kind)
	}
	if len(raw)-Header > MaxPayload {
		return Frame{}, fmt.Errorf("%w: payload over the cap", ErrFrame)
	}
	// Copied, not aliased. The caller's buffer is a read buffer that
	// will be reused for the next frame, and a DATA payload outlives
	// this call by going onto a channel.
	payload := make([]byte, len(raw)-Header)
	copy(payload, raw[Header:])
	return Frame{Kind: kind, Stream: binary.BigEndian.Uint32(raw[1:5]),
		Payload: payload}, nil
}

// EncodeOpen builds an OPEN, carrying the destination as a NAME where
// it is one. This agent resolves it, because it is where the estate
// is and split-horizon DNS inside one is the normal case.
func EncodeOpen(stream uint32, host string, port int) ([]byte, error) {
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("%w: port out of range", ErrFrame)
	}
	if len(host) > 253 {
		return nil, fmt.Errorf("%w: host too long", ErrFrame)
	}
	payload := make([]byte, 2+len(host))
	binary.BigEndian.PutUint16(payload[:2], uint16(port))
	copy(payload[2:], host)
	return Encode(OPEN, stream, payload)
}

// EncodeResize changes a HOSTSHELL PTY to rows x cols. In that order --
// the same order as a Unix winsize -- so it never depends on UI naming.
func EncodeResize(stream uint32, rows, cols uint16) ([]byte, error) {
	if rows == 0 || cols == 0 {
		return nil, fmt.Errorf("%w: terminal size must be positive", ErrFrame)
	}
	payload := make([]byte, 4)
	binary.BigEndian.PutUint16(payload[0:2], rows)
	binary.BigEndian.PutUint16(payload[2:4], cols)
	return Encode(RESIZE, stream, payload)
}

// DecodeResize reads exactly four bytes; missing or trailing data is
// ignored by its caller rather than fed to the terminal as DATA.
func DecodeResize(f Frame) (rows, cols uint16, err error) {
	if f.Kind != RESIZE {
		return 0, 0, fmt.Errorf("%w: not a RESIZE", ErrFrame)
	}
	if len(f.Payload) != 4 {
		return 0, 0, fmt.Errorf("%w: RESIZE must be four bytes", ErrFrame)
	}
	rows, cols = binary.BigEndian.Uint16(f.Payload[0:2]),
		binary.BigEndian.Uint16(f.Payload[2:4])
	if rows == 0 || cols == 0 {
		return 0, 0, fmt.Errorf("%w: terminal size must be positive", ErrFrame)
	}
	return rows, cols, nil
}

// HostShellPayload is a HOSTSHELL frame's body: the session id to bind
// (uint32), then an optional reason. The whole frame is built from it
// by EncodeHostShell, and the Mux sends it the same way it sends any
// payload, so there is one place the layout is written.
func HostShellPayload(sessionID int, reason string) []byte {
	b := make([]byte, 4+len(reason))
	//nolint:gosec // G115: sessionID is a ShellSession row id from the server — a small positive int; EncodeHostShell range-checks it before this is ever called with an untrusted value
	binary.BigEndian.PutUint32(b[:4], uint32(sessionID))
	copy(b[4:], reason)
	return b
}

// EncodeHostShell announces a login-shell PTY that opened for a
// pending session, or refuses one. An empty reason means it is up and
// this stream carries it; a reason means it is not, and says why.
func EncodeHostShell(stream uint32, sessionID int, reason string) ([]byte, error) {
	if sessionID < 0 || sessionID > int(^uint32(0)) {
		return nil, fmt.Errorf("%w: session id out of range", ErrFrame)
	}
	return Encode(HOSTSHELL, stream, HostShellPayload(sessionID, reason))
}

// DecodeHostShell reads the session id and reason out of a HOSTSHELL.
func DecodeHostShell(f Frame) (int, string, error) {
	if f.Kind != HOSTSHELL {
		return 0, "", fmt.Errorf("%w: not a HOSTSHELL", ErrFrame)
	}
	if len(f.Payload) < 4 {
		return 0, "", fmt.Errorf("%w: HOSTSHELL truncated", ErrFrame)
	}
	reason := string(f.Payload[4:])
	if !utf8.ValidString(reason) {
		return 0, "", fmt.Errorf("%w: HOSTSHELL reason is not utf-8", ErrFrame)
	}
	return int(binary.BigEndian.Uint32(f.Payload[:4])), reason, nil
}

// DecodeOpen reads the destination out of an OPEN.
func DecodeOpen(f Frame) (string, int, error) {
	if f.Kind != OPEN {
		return "", 0, fmt.Errorf("%w: not an OPEN", ErrFrame)
	}
	if len(f.Payload) < 3 {
		return "", 0, fmt.Errorf("%w: OPEN truncated", ErrFrame)
	}
	port := int(binary.BigEndian.Uint16(f.Payload[:2]))
	host := string(f.Payload[2:])
	if !utf8.ValidString(host) {
		return "", 0, fmt.Errorf("%w: OPEN host is not utf-8", ErrFrame)
	}
	if port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("%w: port out of range", ErrFrame)
	}
	return host, port, nil
}

// BrowserPayload is a BROWSER frame's body: the JOB/FILE descriptor the
// server allocated, as a string it understands, followed by nothing.
//
// Kept as an opaque payload rather than a typed struct here on purpose:
// the vocabulary is the server's (see `app/livedrive.py`), this end only
// needs to not lose it.
func BrowserPayload(ref int) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(ref)) //nolint:gosec // server-issued small positive id
	return b
}

// DecodeBrowser reads the job/file id out of a BROWSER frame.
func DecodeBrowser(f Frame) (int, error) {
	if f.Kind != BROWSER {
		return 0, fmt.Errorf("%w: not a BROWSER", ErrFrame)
	}
	if len(f.Payload) < 4 {
		return 0, fmt.Errorf("%w: BROWSER truncated", ErrFrame)
	}
	return int(binary.BigEndian.Uint32(f.Payload[:4])), nil
}
