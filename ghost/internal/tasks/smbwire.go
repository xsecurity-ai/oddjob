package tasks

// The part of SMB 2 that smb_shares needs, written from [MS-SMB2],
// [MS-NLMP] and [MS-SRVS]: negotiate, one null session, tree connect,
// open an existing object, list a directory, and one RPC call.
//
// Written here because no permissively licensed Go library does a null
// session in a tagged release: go-smb2 v1.1.0 (BSD-2-Clause) refuses an
// empty user name, and its next version brings Kerberos and QUIC with it.
//
// Every length and offset below comes from the peer, so each is checked
// against what was received before it is used.

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"unicode/utf16"
)

var le = binary.LittleEndian

const (
	smbNegotiate, smbSessionSetup, smbTreeConnect = 0, 1, 3
	smbTreeDisconnect, smbCreate, smbClose        = 4, 5, 6
	smbRead, smbIoctl, smbQueryDirectory          = 8, 11, 14

	smbMaxReply = 1 << 20
	smbMaxRPC   = 1 << 20
	smbChunk    = 64 << 10
)

// ntStatus is a server's refusal or failure.
type ntStatus uint32

// len16 and len32 are lengths of what this client builds itself, none near
// the limit; an absurd name from a server is cut and then simply not found.
func len16(n int) uint16 {
	return uint16(min(max(n, 0), 0xffff)) // #nosec G115 -- clamped on this line
}

func len32(n int) uint32 {
	return uint32(min(max(n, 0), 0x7fffffff)) // #nosec G115 -- clamped on this line
}

const (
	stOK             ntStatus = 0
	stPending        ntStatus = 0x103
	stBufferOverflow ntStatus = 0x80000005
	stNoMoreFiles    ntStatus = 0x80000006
	stMoreProcessing ntStatus = 0xC0000016
)

func (s ntStatus) Error() string { return fmt.Sprintf("the server answered 0x%08X", uint32(s)) }

// refusal is "you may not", as distinct from "that did not work".
func (s ntStatus) refusal() bool {
	switch s {
	case 0xC0000022, // access denied
		0xC000006D, // logon failure
		0xC000006E, // account restriction
		0xC0000072, // account disabled
		0xC000015B, // logon type not granted
		0xC0000064, // no such user
		0xC00000CA: // network access denied
		return true
	}
	return false
}

var errShort = errors.New("the server's answer is malformed")

type smbConn struct {
	conn    net.Conn
	msgID   uint64
	session uint64
	tree    uint32
	dialect uint16
	signing bool
	guest   bool
}

func (c *smbConn) dialectName() string {
	return fmt.Sprintf("%d.%d.%d", c.dialect>>8, c.dialect>>4&0xF, c.dialect&0xF)
}

// call sends one request and returns its status and whole reply, header
// included: offsets in a reply count from the header.
func (c *smbConn) call(cmd uint16, body []byte) (ntStatus, []byte, error) {
	h := make([]byte, 4+64, 4+64+len(body))
	copy(h[4:], "\xfeSMB")
	le.PutUint16(h[8:], 64)
	if cmd != smbNegotiate {
		le.PutUint16(h[10:], 1) // CreditCharge
	}
	le.PutUint16(h[16:], cmd)
	le.PutUint16(h[18:], 8) // credits asked for
	id := c.msgID
	le.PutUint64(h[28:], id)
	le.PutUint32(h[40:], c.tree)
	le.PutUint64(h[44:], c.session)
	c.msgID++
	h = append(h, body...)
	binary.BigEndian.PutUint32(h, len32(len(h)-4))
	if _, err := c.conn.Write(h); err != nil {
		return 0, nil, err
	}
	for range 20 {
		var n [4]byte
		if _, err := io.ReadFull(c.conn, n[:]); err != nil {
			return 0, nil, err
		}
		size := binary.BigEndian.Uint32(n[:])
		if n[0] != 0 || size < 64 || size > smbMaxReply {
			return 0, nil, errShort
		}
		r := make([]byte, size)
		if _, err := io.ReadFull(c.conn, r); err != nil {
			return 0, nil, err
		}
		if string(r[:4]) != "\xfeSMB" {
			return 0, nil, errShort
		}
		st := ntStatus(le.Uint32(r[8:]))
		if st == stPending || le.Uint64(r[24:]) != id {
			continue
		}
		c.session = le.Uint64(r[40:])
		if cmd == smbTreeConnect && st == stOK {
			c.tree = le.Uint32(r[36:])
		}
		return st, r, nil
	}
	return 0, nil, errors.New("the server sent no answer to a request")
}

// part is r[off:off+n], or nothing when the server claims more than it sent.
func part(r []byte, off, n uint32) ([]byte, error) {
	if uint64(off)+uint64(n) > uint64(len(r)) {
		return nil, errShort
	}
	return r[off : off+n], nil
}

func (c *smbConn) negotiate() error {
	b := make([]byte, 36)
	le.PutUint16(b, 36)
	le.PutUint16(b[2:], 4)
	le.PutUint16(b[4:], 1) // signing enabled, not required
	_, _ = rand.Read(b[12:28])
	// Not 3.1.1: it adds a hash chain and contexts that a null session,
	// which can neither sign nor encrypt, gets nothing from.
	for _, d := range []uint16{0x0202, 0x0210, 0x0300, 0x0302} {
		b = le.AppendUint16(b, d)
	}
	st, r, err := c.call(smbNegotiate, b)
	if err != nil {
		return err
	}
	if st != stOK {
		return st
	}
	if len(r) < 64+64 {
		return errShort
	}
	c.signing = le.Uint16(r[66:])&2 != 0
	c.dialect = le.Uint16(r[68:])
	return nil
}

// der is one ASN.1 value.
func der(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

const ntlmFlags = 0x1 | 0x4 | 0x200 | 0x8000 | 0x80000 // unicode, target, NTLM, always sign, extended security

func (c *smbConn) sessionSetup(token []byte) (ntStatus, []byte, error) {
	b := make([]byte, 24)
	le.PutUint16(b, 25)
	b[3] = 1
	le.PutUint16(b[12:], 64+24)
	le.PutUint16(b[14:], len16(len(token)))
	return c.call(smbSessionSetup, append(b, token...))
}

func (c *smbConn) nullSession() error {
	hello := make([]byte, 32)
	copy(hello, "NTLMSSP\x00")
	le.PutUint32(hello[8:], 1)
	le.PutUint32(hello[12:], ntlmFlags)
	ntlmOID := []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
	spnegoOID := []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	st, _, err := c.sessionSetup(der(0x60, spnegoOID, der(0xa0, der(0x30,
		der(0xa0, der(0x30, ntlmOID)), der(0xa2, der(0x04, hello))))))
	if err != nil {
		return err
	}
	if st != stMoreProcessing {
		if st == stOK {
			return errShort
		}
		return st
	}
	// The challenge is not needed: with no password there is no answer to
	// compute. [MS-NLMP] 3.2.5.1.2: an empty NT response and one zero byte
	// for the LM response are what an anonymous client sends.
	auth := make([]byte, 65)
	copy(auth, "NTLMSSP\x00")
	le.PutUint32(auth[8:], 3)
	for i := 12; i < 60; i += 8 {
		le.PutUint32(auth[i+4:], 64)
	}
	le.PutUint16(auth[12:], 1)
	le.PutUint16(auth[14:], 1)
	le.PutUint32(auth[60:], ntlmFlags|0x800)
	st, r, err := c.sessionSetup(der(0xa1, der(0x30, der(0xa2, der(0x04, auth)))))
	if err != nil {
		return err
	}
	if st != stOK {
		return st
	}
	if len(r) < 64+4 {
		return errShort
	}
	flags := le.Uint16(r[66:])
	c.guest = flags&1 != 0
	if flags&4 != 0 {
		return errors.New("the server encrypts every session, which one without a password cannot do")
	}
	return nil
}

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = le.AppendUint16(b, u)
	}
	return b
}

func fromUTF16(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = le.Uint16(b[2*i:])
	}
	for len(u) > 0 && u[len(u)-1] == 0 {
		u = u[:len(u)-1]
	}
	// Control characters have no place in a name and would travel into
	// a report.
	r := utf16.Decode(u)
	for i, c := range r {
		if c < 0x20 || c == 0x7f {
			r[i] = '?'
		}
	}
	return string(r)
}

func (c *smbConn) connectTree(host, share string) (leave func(), err error) {
	path := utf16le(`\\` + host + `\` + share)
	b := make([]byte, 8)
	le.PutUint16(b, 9)
	le.PutUint16(b[4:], 64+8)
	le.PutUint16(b[6:], len16(len(path)))
	c.tree = 0
	st, r, err := c.call(smbTreeConnect, append(b, path...))
	if err != nil {
		return nil, err
	}
	if st != stOK {
		return nil, st
	}
	leave = func() {
		_, _, _ = c.call(smbTreeDisconnect, []byte{4, 0, 0, 0})
		c.tree = 0
	}
	if len(r) >= 64+8 && le.Uint32(r[68:])&0x8000 != 0 {
		leave()
		return nil, errors.New("this share requires encryption, which a session without a password cannot do")
	}
	return leave, nil
}

// open opens something that already exists. The disposition is fixed to
// "open", so nothing can be created or replaced through it.
func (c *smbConn) open(name string, access, options uint32) ([]byte, error) {
	n := utf16le(name)
	b := make([]byte, 56)
	le.PutUint16(b, 57)
	le.PutUint32(b[4:], 2) // impersonation
	le.PutUint32(b[24:], access)
	le.PutUint32(b[32:], 7) // share read, write and delete: hold nobody up
	le.PutUint32(b[36:], 1) // FILE_OPEN
	le.PutUint32(b[40:], options)
	le.PutUint16(b[44:], 64+56)
	le.PutUint16(b[46:], len16(len(n)))
	if len(n) == 0 {
		n = []byte{0}
	}
	st, r, err := c.call(smbCreate, append(b, n...))
	if err != nil {
		return nil, err
	}
	if st != stOK {
		return nil, st
	}
	return part(r, 64+64, 16)
}

func (c *smbConn) closeFile(id []byte) {
	b := make([]byte, 24)
	le.PutUint16(b, 24)
	copy(b[8:], id)
	_, _, _ = c.call(smbClose, b)
}

type rawShare struct {
	name, comment string
	kind          uint32
}

func (s rawShare) kindName() string {
	switch s.kind & 0xFFFF {
	case 0:
		return "disk"
	case 1:
		return "printer"
	case 3:
		return "pipe"
	}
	return "other"
}

func rpc(kind byte, body []byte) []byte {
	h := make([]byte, 16, 16+len(body))
	h[0], h[2], h[3], h[4] = 5, kind, 3, 0x10
	le.PutUint16(h[8:], len16(16+len(body)))
	le.PutUint32(h[12:], 1)
	return append(h, body...)
}

// transact writes to a pipe and reads one whole RPC answer back, joining
// its fragments.
func (c *smbConn) transact(id, in []byte, want byte) ([]byte, error) {
	b := make([]byte, 56)
	le.PutUint16(b, 57)
	le.PutUint32(b[4:], 0x0011C017) // FSCTL_PIPE_TRANSCEIVE
	copy(b[8:], id)
	le.PutUint32(b[24:], 64+56)
	le.PutUint32(b[28:], len32(len(in)))
	le.PutUint32(b[44:], smbChunk)
	le.PutUint32(b[48:], 1)
	st, r, err := c.call(smbIoctl, append(b, in...))
	if err != nil {
		return nil, err
	}
	if st != stOK && st != stBufferOverflow {
		return nil, st
	}
	if len(r) < 64+48 {
		return nil, errShort
	}
	got, err := part(r, le.Uint32(r[64+32:]), le.Uint32(r[64+36:]))
	if err != nil {
		return nil, err
	}
	buf := append([]byte(nil), got...)
	need := func(n int) error {
		for len(buf) < n {
			if n > smbMaxRPC {
				return errShort
			}
			more, err := c.readPipe(id)
			if err != nil {
				return err
			}
			if len(more) == 0 {
				return errShort
			}
			buf = append(buf, more...)
		}
		return nil
	}
	var stub []byte
	for len(stub) < smbMaxRPC {
		if err := need(16); err != nil {
			return nil, err
		}
		size := int(le.Uint16(buf[8:]))
		if size < 24 {
			return nil, errShort
		}
		if err := need(size); err != nil {
			return nil, err
		}
		if buf[2] == 3 { // fault
			if size >= 28 && le.Uint32(buf[24:]) == 5 {
				return nil, ntStatus(0xC0000022)
			}
			return nil, errors.New("the server refused the call for the share list")
		}
		if buf[2] != want {
			return nil, errShort
		}
		stub = append(stub, buf[24:size]...)
		last := buf[3]&2 != 0
		buf = buf[size:]
		if last {
			return stub, nil
		}
	}
	return nil, errors.New("the share list is too long")
}

func (c *smbConn) readPipe(id []byte) ([]byte, error) {
	b := make([]byte, 49)
	le.PutUint16(b, 49)
	le.PutUint32(b[4:], smbChunk)
	copy(b[16:], id)
	st, r, err := c.call(smbRead, b)
	if err != nil {
		return nil, err
	}
	if st != stOK && st != stBufferOverflow {
		return nil, st
	}
	if len(r) < 64+16 {
		return nil, errShort
	}
	return part(r, uint32(r[66]), le.Uint32(r[68:]))
}

func (c *smbConn) listShares(host string) ([]rawShare, error) {
	leave, err := c.connectTree(host, "IPC$")
	if err != nil {
		return nil, err
	}
	defer leave()
	// Read and write on the pipe: an RPC call is written to it.
	id, err := c.open("srvsvc", 0x0012019F, 0)
	if err != nil {
		return nil, err
	}
	defer c.closeFile(id)

	bind := []byte{0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0,
		0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88, 3, 0, 0, 0,
		0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0}
	if _, err := c.transact(id, rpc(11, bind), 12); err != nil {
		return nil, err
	}
	// NetrShareEnum, level 1: names, types and comments.
	name := append(utf16le(`\\`+host), 0, 0)
	var s []byte
	for _, v := range []uint32{0x20000, len32(len(name) / 2), 0, len32(len(name) / 2)} {
		s = le.AppendUint32(s, v)
	}
	s = append(s, name...)
	for len(s)%4 != 0 {
		s = append(s, 0)
	}
	for _, v := range []uint32{1, 1, 0x20004, 0, 0, 0xFFFFFFFF, 0} {
		s = le.AppendUint32(s, v)
	}
	req := le.AppendUint32(nil, len32(len(s)))
	req = append(req, 0, 0, 15, 0) // context 0, operation 15
	stub, err := c.transact(id, rpc(0, append(req, s...)), 2)
	if err != nil {
		return nil, err
	}
	return parseShareEnum(stub)
}

// ndr reads the answer's fields; it stops at the end instead of past it.
type ndr struct {
	b   []byte
	off int
	bad bool
}

func (n *ndr) u32() uint32 {
	n.off = (n.off + 3) &^ 3
	if n.off+4 > len(n.b) {
		n.bad = true
		return 0
	}
	v := le.Uint32(n.b[n.off:])
	n.off += 4
	return v
}

func (n *ndr) text() string {
	n.u32()
	skip, size := n.u32(), n.u32()
	if n.bad || skip != 0 || int64(size)*2 > int64(len(n.b)-n.off) {
		n.bad = true
		return ""
	}
	s := fromUTF16(n.b[n.off : n.off+int(size)*2])
	n.off += int(size) * 2
	return s
}

func parseShareEnum(stub []byte) ([]rawShare, error) {
	if len(stub) < 4 {
		return nil, errShort
	}
	// The call's own result is the last field.
	switch code := le.Uint32(stub[len(stub)-4:]); code {
	case 0, 234:
	case 5:
		return nil, ntStatus(0xC0000022)
	default:
		return nil, fmt.Errorf("the server answered error %d", code)
	}
	n := &ndr{b: stub}
	n.u32()
	n.u32()
	if n.u32() == 0 {
		return nil, nil
	}
	count := n.u32()
	if n.u32() == 0 || count == 0 {
		return nil, nil
	}
	n.u32()
	if n.bad || uint64(count)*12 > uint64(len(stub)) {
		return nil, errShort
	}
	type refs struct{ name, kind, comment uint32 }
	all := make([]refs, count)
	for i := range all {
		all[i] = refs{n.u32(), n.u32(), n.u32()}
	}
	out := make([]rawShare, 0, count)
	for _, r := range all {
		s := rawShare{kind: r.kind}
		if r.name != 0 {
			s.name = n.text()
		}
		if r.comment != 0 {
			s.comment = n.text()
		}
		if n.bad {
			return nil, errShort
		}
		out = append(out, s)
	}
	return out, nil
}

// topLevel lists the names at the root of a share.
func (c *smbConn) topLevel(host, share string) (names []string, more bool, err error) {
	leave, err := c.connectTree(host, share)
	if err != nil {
		return nil, false, err
	}
	defer leave()
	// List and read attributes; a directory, and only a directory.
	id, err := c.open("", 0x00100081, 1)
	if err != nil {
		return nil, false, err
	}
	defer c.closeFile(id)
	names = []string{}
	for range 4 {
		b := make([]byte, 32)
		le.PutUint16(b, 33)
		b[2] = 1 // FileDirectoryInformation
		copy(b[8:], id)
		le.PutUint16(b[24:], 64+32)
		le.PutUint16(b[26:], 2)
		le.PutUint32(b[28:], smbChunk)
		st, r, err := c.call(smbQueryDirectory, append(b, '*', 0))
		if err != nil {
			return nil, false, err
		}
		if st == stNoMoreFiles {
			return names, false, nil
		}
		if st != stOK {
			return nil, false, st
		}
		if len(r) < 64+8 {
			return nil, false, errShort
		}
		list, err := part(r, uint32(le.Uint16(r[66:])), le.Uint32(r[68:]))
		if err != nil {
			return nil, false, err
		}
		for len(list) >= 64 {
			raw, err := part(list, 64, le.Uint32(list[60:]))
			if err != nil {
				return nil, false, err
			}
			if n := fromUTF16(raw); n != "." && n != ".." {
				if len(names) >= smbMaxNames {
					return names, true, nil
				}
				if le.Uint32(list[56:])&0x10 != 0 {
					n += "/"
				}
				names = append(names, trunc(n, 200))
			}
			next := le.Uint32(list)
			if next == 0 {
				break
			}
			if uint64(next) > uint64(len(list)) {
				return nil, false, errShort
			}
			list = list[next:]
		}
	}
	return names, true, nil
}
