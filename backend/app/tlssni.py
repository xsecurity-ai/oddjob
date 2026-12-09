"""The server name a TLS client asked for, read off the wire.

An HTTPS connection through the Ghost proxy is ciphertext this server
has no key for (see `proxycapture`), so its contents are not captured.
One thing in it is not encrypted: the ClientHello's `server_name`
extension (SNI), which the client sends in the clear so the far end
can pick a certificate. It says which virtual host was REALLY asked
for, and that can differ from the host the CONNECT named -- the one
the scope gate ruled on. Recording it costs a peek at the first
record and decrypts nothing.

# What this deliberately does not do

It never holds the stream up. The relay forwards every chunk the
moment it is read; `Sniffer` keeps a COPY of the first record's bytes
beside it, at most one TLS record (16 KiB and a header), and drops the
copy once it has an answer.

It gives up quietly rather than guessing. A ClientHello split across
two TLS records (legal, rare, and what some middleboxes produce), a
truncated one, or something that is not TLS at all all come out as
"no SNI seen" -- `None` -- which is a fact about what this parser
could read, not a claim that the client sent none.

Encrypted ClientHello (ECH) hides the real name inside an encrypted
extension and puts a public "outer" name in SNI. What is recorded
then is the outer name, because that is all that crosses the wire.
"""
from __future__ import annotations

import re

#: TLS record content type for a handshake, and the handshake type of
#: a ClientHello.
HANDSHAKE = 0x16
CLIENT_HELLO = 0x01
#: The server_name extension, and its host_name entry type (RFC 6066).
EXT_SERVER_NAME = 0x0000
NAME_TYPE_HOST = 0x00

#: The largest plaintext fragment a TLS record may carry (RFC 8446
#: 5.1). A ClientHello is plaintext, so its record cannot be larger;
#: one that claims to be is not something to buffer for.
MAX_FRAGMENT = 1 << 14
RECORD_HEADER = 5

#: What a stored name may look like. SNI is client-controlled; it is
#: the operator's own browser, but the column is shown in the UI and
#: compared against scope, so anything that is not a plausible DNS
#: name is dropped rather than stored and rendered.
_NAME = re.compile(r"^[a-z0-9_*](?:[a-z0-9_.*-]{0,251}[a-z0-9_*])?$")


def _u16(b: bytes, i: int) -> int:
    if i + 2 > len(b):
        raise ValueError("short")
    return (b[i] << 8) | b[i + 1]


def _u24(b: bytes, i: int) -> int:
    if i + 3 > len(b):
        raise ValueError("short")
    return (b[i] << 16) | (b[i + 1] << 8) | b[i + 2]


def _clean(raw: bytes) -> str | None:
    try:
        name = raw.decode("ascii").strip().lower().rstrip(".")
    except UnicodeDecodeError:
        return None
    if not name or len(name) > 253 or not _NAME.match(name):
        return None
    return name


def server_name(record: bytes) -> str | None:
    """-> the SNI host name in one complete TLS record, or None.

    `record` starts at the record header. None for anything that is
    not a whole, single-record ClientHello carrying a host_name.
    """
    try:
        if len(record) < RECORD_HEADER or record[0] != HANDSHAKE:
            return None
        rlen = _u16(record, 3)
        frag = record[RECORD_HEADER:RECORD_HEADER + rlen]
        if len(frag) < rlen or len(frag) < 4 or frag[0] != CLIENT_HELLO:
            return None
        hlen = _u24(frag, 1)
        if 4 + hlen > len(frag):
            # The hello continues in a second record. Reassembling it
            # would mean holding more of the stream; give up instead.
            return None
        body = frag[4:4 + hlen]
        i = 2 + 32                              # client_version, random
        if i >= len(body):
            return None
        i += 1 + body[i]                        # session_id
        i += 2 + _u16(body, i)                  # cipher_suites
        if i >= len(body):
            return None
        i += 1 + body[i]                        # compression_methods
        if i == len(body):
            return None                         # no extensions at all
        end = i + 2 + _u16(body, i)
        if end > len(body):
            return None
        i += 2
        while i + 4 <= end:
            etype, elen = _u16(body, i), _u16(body, i + 2)
            i += 4
            if i + elen > end:
                return None
            if etype == EXT_SERVER_NAME:
                ext = body[i:i + elen]
                j, lend = 2, 2 + _u16(ext, 0)
                while j + 3 <= min(lend, len(ext)):
                    ntype, nlen = ext[j], _u16(ext, j + 1)
                    j += 3
                    if j + nlen > len(ext):
                        return None
                    if ntype == NAME_TYPE_HOST:
                        return _clean(ext[j:j + nlen])
                    j += nlen
                return None
            i += elen
        return None
    except (ValueError, IndexError):
        return None


class Sniffer:
    """Watches the client's first bytes for a ClientHello's SNI.

    Fed every chunk the relay reads from the client, AFTER (or
    beside) forwarding it -- this only ever looks at a copy. It stops
    looking at the first answer: a name, "this is not TLS", or "this
    hello is not one this parser reads". `done` turns true then and
    every later call returns immediately, so a long-lived connection
    pays for this on its first record only.
    """

    __slots__ = ("_buf", "done", "sni")

    def __init__(self) -> None:
        self._buf = bytearray()
        self.done = False
        self.sni: str | None = None

    def feed(self, data: bytes) -> None:
        if self.done or not data:
            return
        if not self._buf and data[0] != HANDSHAKE:
            # Not TLS -- plain HTTP, SSH, anything. Nothing to find.
            self._finish(None)
            return
        room = RECORD_HEADER + MAX_FRAGMENT - len(self._buf)
        self._buf += data[:room]
        if len(self._buf) < RECORD_HEADER:
            return                              # header split; wait
        rlen = (self._buf[3] << 8) | self._buf[4]
        if rlen > MAX_FRAGMENT:
            self._finish(None)
            return
        if len(self._buf) < RECORD_HEADER + rlen:
            # The record continues in the next read. TCP splits a
            # post-quantum ClientHello (~1.8 KB) as a matter of
            # course, so waiting for the rest of ONE record is the
            # difference between seeing modern browsers and not.
            return
        self._finish(server_name(bytes(self._buf[:RECORD_HEADER + rlen])))

    def _finish(self, sni: str | None) -> None:
        self.sni = sni
        self.done = True
        self._buf = bytearray()
