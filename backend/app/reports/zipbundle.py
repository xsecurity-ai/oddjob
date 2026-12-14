"""Writing a report pack as a zip, optionally under a password.

Two shapes, one interface:

* **Plain** (`write_zip`): a streaming zip via `stream-zip`, which yields
  the archive from an iterator of entries so its size never has to be known
  up front. `stream-zip` does the central-directory bookkeeping, and that
  bookkeeping is exactly where a hand-rolled writer goes wrong -- offsets
  computed before entries are written, an entry count that disagrees with
  the directory, a ZIP64 record nobody asked for.

* **Encrypted** (`write_encrypted_zip`): WinZip AES-256, the method every
  mainstream unzip implements. **Written by hand, deliberately.** `zipfile`
  cannot encrypt at all, and even to WRITE an AES entry it would have to be
  handed the 0x9901 extra field, told the data is already encrypted, and
  lied to about the compression method -- three ways to get it subtly
  wrong. The format is small (local header, data, central record, end
  record) and `zipcrypto.py` explains the AES half. This path holds the
  archive in memory, because the encrypted sizes must precede the local
  header they appear in.

**The password is never persisted.** It arrives in a POST body, is used,
and goes out of scope. It is not logged, not stored, not put in a file
name and not in the archive comment.
"""
from __future__ import annotations

import io
import math
import struct
import time
import zlib
from dataclasses import dataclass
from datetime import datetime

from . import zipcrypto


@dataclass
class Entry:
    path: str
    data: bytes
    mtime: float | None = None


def check_path(path: str) -> str:
    """A relative path with no traversal. Applied on the way OUT too.

    A row whose path was somehow written as `../x` must not produce an
    archive that unpacks outside the directory somebody chose.
    """
    p = (path or "").replace("\\", "/").strip()
    parts = p.split("/")
    if not p or p.startswith("/") or any(s in ("", ".", "..") for s in parts):
        raise ValueError(f"{path!r} is not a safe path inside the bundle")
    return p


# ------------------------------------------------------------------ plain
def write_zip(entries: list[Entry]) -> bytes:
    """The plain archive, in memory.

    In memory rather than streamed straight into the response because the
    caller sets Content-Length up front, and the download menu offers a
    progress bar; a report pack is megabytes, not gigabytes.
    """
    from stream_zip import ZIP_AUTO, stream_zip

    stamp = datetime.now()
    buf = io.BytesIO()
    # stream-zip 0.0.8x takes `(name, datetime, mode, Method, chunks)` and
    # its methods are CALLED to fix a compression level before the entry
    # is written -- `ZIP_DEFLATED`, which earlier versions had, is gone.
    # ZIP_AUTO`(size)` picks 32/64-bit per entry from the real size, so a
    # screenshot and a citation file in one archive are both correct.
    for chunk in stream_zip(
            [(check_path(e.path),
              (datetime.fromtimestamp(e.mtime) if e.mtime is not None else stamp),
              0o600, ZIP_AUTO(len(e.data)), [e.data]) for e in entries]):
        buf.write(chunk)
    return buf.getvalue()


# -------------------------------------------------------------- encrypted
#: "Version needed to extract". For an AE-2 zip this is 51 (AES-256 is in
#: the 5.1 definition; 50 is AES-128/192 and is NOT accepted for AES-256 by
#: 7-Zip or Info-ZIP). Info-ZIP's unzip additionally maintains its own
#: "compat" ceiling from its compile flags, so an ancient build may still
#: say "need PK compat. v5.1"; current builds, 7-Zip, WinZip, macOS Archive
#: Utility and Windows Explorer all read it. `read_encrypted` below is the
#: reader the suite uses, so the file's correctness does not depend on
#: which unzip happens to be installed where the tests run.
_VERSION = 51
#: The same number in the "version made by" low byte, with 3 (Unix) in the
#: high byte so the external attributes are read as a Unix mode.
_VERSION_MADE = (3 << 8) | 51

_LOCAL = "<IHHHHHIIIHH"
_CENTRAL = "<IHHHHHHIIIHHHHHII"


def _dos_time(ts: float) -> tuple[int, int]:
    lt = time.localtime(ts)
    year = min(max(lt.tm_year, 1980), 2107)
    dostime = (lt.tm_hour << 11) | (lt.tm_min << 5) | (lt.tm_sec // 2)
    dosdate = ((year - 1980) << 9) | (lt.tm_mon << 5) | lt.tm_mday
    return dostime, dosdate


def write_encrypted_zip(entries: list[Entry], password: str) -> bytes:
    """A WinZip-AES-256 zip, AE-2, deflate inside the encryption."""
    zipcrypto.selftest()
    now = time.time()
    out = bytearray()
    central: list[bytes] = []
    for e in entries:
        path = check_path(e.path)
        name = path.encode("utf-8")
        crc = zlib.crc32(e.data) & 0xFFFFFFFF
        deflated = zlib.compress(e.data, 9)
        payload = zipcrypto.encrypt_entry(deflated, password)
        extra = zipcrypto.extra_field(zipfile_deflated())
        dostime, dosdate = _dos_time(e.mtime if e.mtime is not None else now)
        offset = len(out)
        # AE-2 keeps the real CRC in the local/central record; the HMAC in
        # the payload is what authenticates the plaintext, so a wrong
        # password fails on the verifier long before the CRC is consulted.
        out += struct.pack(
            _LOCAL, 0x04034B50, _VERSION, 0x0001, zipfile_stored(),
            dostime, dosdate, crc, len(payload), len(e.data), len(name),
            len(extra))
        out += name + extra + payload
        central.append(struct.pack(
            _CENTRAL, 0x02014B50, _VERSION_MADE, _VERSION, 0x0001,
            zipfile_stored(), dostime, dosdate, crc, len(payload), len(e.data),
            len(name), len(extra), 0, 0, 0, 0o100600 << 16, offset)
            + name + extra)
    cd_offset = len(out)
    for rec in central:
        out += rec
    cd_size = len(out) - cd_offset
    count = len(central)
    out += struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, count, count,
                       cd_size, cd_offset, 0)
    if len(entries) >= 0xFFFF or cd_offset > 0xFFFFFFFF:
        # Refused rather than written wrong: a pack this large needs ZIP64
        # records in three places and this writer does not emit them.
        raise ValueError("this archive needs ZIP64, which the encrypted writer "
                         "does not produce")
    return bytes(out)


def zipfile_stored() -> int:
    """The method recorded in the header for AES entries: 99 (WinZip AES)."""
    return 99


def zipfile_deflated() -> int:
    """The REAL method, kept in the 0x9901 extra field: deflate (8)."""
    return 8


# ------------------------------------------------------------------- read
def read_encrypted(blob: bytes, password: str) -> dict[str, bytes]:
    """Extract an archive written above -> path -> plain bytes.

    A small reader rather than `zipfile`, because `zipfile` refuses method
    99 outright. Used by the suite that proves a password-protected
    download opens with the right password and fails with the wrong one;
    the product never reads a zip back.
    """
    out: dict[str, bytes] = {}
    pos = 0
    n = len(blob)
    while pos + 4 <= n:
        (sig,) = struct.unpack("<I", blob[pos:pos + 4])
        if sig != 0x04034B50:
            break
        (flag, method, _t, _d, _crc, csize, usize, namelen,
         extralen) = struct.unpack("<HHHHIIIHH", blob[pos + 6:pos + 30])
        name = blob[pos + 30:pos + 30 + namelen].decode("utf-8")
        extra = blob[pos + 30 + namelen:pos + 30 + namelen + extralen]
        dstart = pos + 30 + namelen + extralen
        payload = blob[dstart:dstart + csize]
        if not flag & 0x0001:
            out[name] = zlib.decompress(payload) if method == 8 else payload
        else:
            if extra[:4] != struct.pack("<HH", zipcrypto.EXTRA_ID, 7):
                raise zipcrypto.BadPassword(
                    f"{name} is encrypted with something other than WinZip AES")
            raw = zipcrypto.decrypt_entry(
                payload, password, extra=extra)
            out[name] = zlib.decompress(raw) \
                if zipcrypto.real_method(extra) == 8 else raw
        pos = dstart + csize
    if not out:
        raise zipcrypto.BadPassword("the archive holds no readable entries")
    return out


def encrypted_size_hint(entries: list[Entry]) -> int:
    """Roughly what an encrypted archive will weigh, for a byte budget."""
    return sum(len(e.data) + math.ceil(len(e.data) / 500) + 40 for e in entries)
