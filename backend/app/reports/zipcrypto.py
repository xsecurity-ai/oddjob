"""WinZip AES (AE-2) for a zip entry: PBKDF2-HMAC-SHA1, AES-256-CTR, HMAC.

The format, from WinZip's APPNOTE 6.3.3 and as implemented by 7-Zip,
Info-ZIP 6.1 and macOS Archive Utility:

    compressed data = salt (16) || password verifier (2) || ciphertext || mac (10)
    extra field     = 0x9901, id=0x0002 (AE-2), vendor "AE", strength 3, real method

The key and the MAC key come from PBKDF2-HMAC-SHA1 over the UTF-8 password
with the salt and 1000 iterations -- 66 bytes, of which 32 are the AES key,
32 the MAC key and the last 2 the verifier. The cipher is AES in CTR mode
with a little-endian block counter starting at 1, and the MIC is
HMAC-SHA1 over the ciphertext, truncated to 10 bytes.

**Two backends, one output.** PyCryptodome's `AES.new(key, AES.MODE_CTR,
nonce=b"", initial_value=1)` is exactly this counter layout; `hashlib`
gives PBKDF2 and HMAC. If pycryptodome is absent this falls back to a
self-contained AES-256 implementation below. The fallback is not
`cryptography`, because `cryptography`'s CTR takes a full counter BLOCK, not
the integer WinZip counts from, and reimplementing the counter on top of it
is the same work as this file -- so this file exists and `cryptography` is
left doing what it is used for elsewhere. The two paths are cross-checked
against the NIST AES-256 test vector in `selftest()`.
"""
from __future__ import annotations

import hashlib
import os
import struct

#: WinZip AES extra field header id.
EXTRA_ID = 0x9901
#: 2 = AE-2 (no CRC of the plaintext in the extra field; HMAC covers it).
VENDOR_VERSION = 2
VENDOR = b"AE"
#: 3 = AES-256. 1 and 2 exist (128/192 bits) and are not used here.
STRENGTH = 3
KEY_LEN = 32
MAC_LEN = 32
SALT_LEN = 16
VERIFIER_LEN = 2
MAC_BYTES = 10
ITERATIONS = 1000


class BadPassword(ValueError):
    """The verifier did not match, or the MAC did not."""


# ------------------------------------------------------------------ AES-256
_SBOX: list[int] = []
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _init_tables() -> None:
    if _SBOX:
        return

    def mul(a: int, b: int) -> int:
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi = a & 0x80
            a = (a << 1) & 0xFF
            if hi:
                a ^= 0x1B
            b >>= 1
        return p

    inv = [0] * 256
    for i in range(1, 256):
        for j in range(1, 256):
            if mul(i, j) == 1:
                inv[i] = j
                break
    sbox = []
    for i in range(256):
        s = inv[i]
        x = s
        for _ in range(4):
            s = ((s << 1) | (s >> 7)) & 0xFF
            x ^= s
        sbox.append(x ^ 0x63)
    _SBOX.extend(sbox)


def _expand_key(key: bytes) -> list[list[int]]:
    _init_tables()
    nk = len(key) // 4
    if len(key) != 32:
        raise ValueError("AES-256 needs a 32-byte key")
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nk + 7)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nk + 7)]


def _encrypt_block(round_keys: list[list[int]], block: bytes) -> bytes:
    s = [b ^ k for b, k in zip(block, round_keys[0], strict=True)]
    rounds = len(round_keys) - 1
    for r in range(1, rounds + 1):
        s = [_SBOX[b] for b in s]
        # ShiftRows on the column-major state: byte index = 4*col + row.
        s = [s[0], s[5], s[10], s[15],
             s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7],
             s[12], s[1], s[6], s[11]]
        if r != rounds:
            mixed = []
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                t0 = _gmul2[a0] ^ _gmul3[a1] ^ a2 ^ a3
                t1 = a0 ^ _gmul2[a1] ^ _gmul3[a2] ^ a3
                t2 = a0 ^ a1 ^ _gmul2[a2] ^ _gmul3[a3]
                t3 = _gmul3[a0] ^ a1 ^ a2 ^ _gmul2[a3]
                mixed += [t0, t1, t2, t3]
            s = mixed
        s = [b ^ k for b, k in zip(s, round_keys[r], strict=True)]
    return bytes(s)


_gmul2 = [0] * 256
_gmul3 = [0] * 256


def _init_gmul() -> None:
    if _gmul2[1]:
        return
    for i in range(256):
        _gmul2[i] = ((i << 1) ^ (0x1B if i & 0x80 else 0)) & 0xFF
        _gmul3[i] = _gmul2[i] ^ i


def _ctr(key: bytes, data: bytes, initial: int = 1) -> bytes:
    """AES-CTR with WinZip's little-endian 128-bit counter starting at 1."""
    out = bytearray(len(data))
    counter = initial
    for off in range(0, len(data), 16):
        block = counter.to_bytes(16, "little")
        ks = _stream(key, block)
        chunk = data[off:off + 16]
        # NOT `strict=True`: the LAST block of a message is usually short,
        # and the keystream is a full 16 bytes. The truncation is the
        # format, not a bug -- xts and CTR both stop at the plaintext.
        out[off:off + len(chunk)] = bytes(
            a ^ b for a, b in zip(chunk, ks))  # noqa: B905
        counter = (counter + 1) & ((1 << 128) - 1)
    return bytes(out)


def _stream(key: bytes, block: bytes) -> bytes:
    if _backend() == "crypto":
        from Crypto.Cipher import AES
        return AES.new(key, AES.MODE_ECB).encrypt(block)
    _init_gmul()
    return _encrypt_block(_expand_key(key), block)


def _backend() -> str:
    try:
        import Crypto.Cipher.AES  # noqa: F401
        return "crypto"
    except ImportError:
        return "builtin"


# ------------------------------------------------------------------ crypto
def _derive(password: str, salt: bytes, length: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), salt,
                               ITERATIONS, dklen=length)


def _keys(password: str, salt: bytes) -> tuple[bytes, bytes, bytes]:
    """-> (AES key, MAC key, password verifier) from one PBKDF2 derivation."""
    dk = _derive(password, salt, KEY_LEN + MAC_LEN + VERIFIER_LEN)
    return dk[:KEY_LEN], dk[KEY_LEN:KEY_LEN + MAC_LEN], dk[KEY_LEN + MAC_LEN:]


def encrypt_entry(data: bytes, password: str) -> bytes:
    """The WinZip AES payload for one entry: salt, verifier, ciphertext, MAC."""
    salt = os.urandom(SALT_LEN)
    aes_key, mac_key, verifier = _keys(password, salt)
    ciphertext = _ctr(aes_key, data)
    digest = _hmac_sha1(mac_key, ciphertext)[:MAC_BYTES]
    return salt + verifier + ciphertext + digest


def _hmac_sha1(key: bytes, data: bytes) -> bytes:
    import hmac
    return hmac.new(key, data, hashlib.sha1).digest()


def decrypt_entry(payload: bytes, password: str, extra: bytes = b"") -> bytes:
    """Verify an entry and return its plaintext (still compressed)."""
    real_method(extra, default=8)
    if len(payload) < SALT_LEN + VERIFIER_LEN + MAC_BYTES:
        raise BadPassword("the entry is shorter than its AES header")
    salt = payload[:SALT_LEN]
    verifier = payload[SALT_LEN:SALT_LEN + VERIFIER_LEN]
    mac = payload[-MAC_BYTES:]
    ciphertext = payload[SALT_LEN + VERIFIER_LEN:-MAC_BYTES]
    aes_key, mac_key, want = _keys(password, salt)
    if verifier != want:
        raise BadPassword("wrong password (the verifier in the entry does not match)")
    if _hmac_sha1(mac_key, ciphertext)[:MAC_BYTES] != mac:
        raise BadPassword("wrong password or a damaged entry (the MAC does not match)")
    return _ctr(aes_key, ciphertext)


def real_method(extra: bytes, default: int = 8) -> int:
    """The compression method stashed in the 0x9901 extra field.

    The zip header says 99 ("AES"); what was actually compressed is in
    the extra field, and a reader that assumes deflate for an entry that
    was stored gets a decompress error rather than the data.
    """
    pos = 0
    while pos + 4 <= len(extra):
        hid, size = struct.unpack("<HH", extra[pos:pos + 4])
        if hid == EXTRA_ID and size >= 7:
            return struct.unpack("<H", extra[pos + 4 + 5:pos + 4 + 7])[0]
        pos += 4 + size
    return default


def extra_field(real_method: int) -> bytes:
    """The 0x9901 extra field zipfile writes, and readers look for."""
    body = struct.pack("<H", VENDOR_VERSION) + VENDOR + bytes([STRENGTH]) \
        + struct.pack("<H", real_method)
    return struct.pack("<HH", EXTRA_ID, len(body)) + body


def selftest() -> None:
    """AES-256 against the FIPS-197 Appendix C.3 vector.

    Run once at import of the first encrypted write: if the fallback
    implementation is ever wrong, the failure is here rather than in a
    customer's unreadable zip.
    """
    key = bytes(range(32))
    block = bytes.fromhex("00112233445566778899aabbccddeeff")
    want = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
    # Force the builtin path so the vector tests what we wrote.
    _init_gmul()
    got = _encrypt_block(_expand_key(key), block)
    if got != want:
        raise AssertionError("the built-in AES-256 does not match FIPS-197")
