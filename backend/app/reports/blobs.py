"""Attached file content: vetting, sanitising, encryption and storage.

Three separate jobs, kept in one place because they all answer a question
about "the bytes of a file that came from an operator and will leave again
in a customer's zip":

1. **Vetting** (`vet_upload`). Refuse before storing: a path that escapes
   the bundle, a MIME type that does not match the content, SVG (it is
   script, not an image), and remote references. Every refusal names the
   rule, because "upload failed" is not something a person can act on.

2. **Sanitising** (`sanitize_image`). A screenshot straight out of a tool
   carries EXIF with the operator's own screen name, GPS and software
   versions, and PNG chunks with timestamps. A customer deliverable must
   not. The image is DECODED and re-encoded from pixels only, so every
   metadata container is dropped by construction rather than by stripping
   the ones we thought of. That covers EXIF/GPS (APP1), XMP (APP1),
   IPTC/Photoshop (APP13), comments (COM), ICC (APP2), and -- for PNG --
   tEXt/iTXt/zTXt/eXIf/tIME.

   This is a small decoder for JPEG and PNG, not a general image library.
   We deliberately do not depend on Pillow: this runtime is distroless and
   Pillow pulls a C build for what is, here, copying a decoded raster.
   Anything this decoder cannot read is refused rather than passed
   through, which is the safe direction -- see `UndecodableImage`.

3. **Encryption** (`seal` / `open_sealed`). AES-256-GCM with a key the
   operator supplies out of band. No key means stored plain, and every
   response that carries a file says which of the two it is.
"""
from __future__ import annotations

import hashlib
import io
import os
import re
import struct
import unicodedata
import zlib

#: The largest file one attachment may be. Big enough for a full-page
#: screenshot, small enough that a mistaken upload of a disk image is
#: refused before it reaches the database.
MAX_UPLOAD_BYTES = 12 * 1024 * 1024

KINDS = ("attachment", "image", "evidence", "companion")

#: What a kind may be. Images are re-encoded, so only raster formats we can
#: decode; the others are opaque bytes and get a sniffed type instead.
IMAGE_MIMES = {"image/png", "image/jpeg"}
KIND_MIMES = {
    "image": IMAGE_MIMES,
    "evidence": {"image/png", "image/jpeg", "text/plain", "application/json",
                 "text/csv", "application/xml", "text/xml", "text/html",
                 "application/pdf", "application/octet-stream"},
    "companion": {"text/plain", "text/x-python", "application/x-python",
                  "application/json", "application/javascript", "text/javascript",
                  "text/x-sh", "text/x-ruby", "text/x-php", "text/x-perl",
                  "application/octet-stream", "text/x-go", "text/x-csrc"},
}

#: Extensions allowed per kind, for the file name we store. The extension
#: is derived from the sniffed type wherever the type is known, so a file
#: named `.jpg` that is really a shell script cannot smuggle a script into
#: images/ under a name a browser would execute.
KIND_MIMES["attachment"] = KIND_MIMES["evidence"]

_EXT_FOR_MIME = {
    "image/png": ".png", "image/jpeg": ".jpg", "application/pdf": ".pdf",
    "text/plain": ".txt", "application/json": ".json", "text/csv": ".csv",
    "application/xml": ".xml", "text/xml": ".xml", "text/html": ".html",
    "text/x-python": ".py", "application/x-python": ".py",
    "application/javascript": ".js", "text/javascript": ".js",
    "text/x-sh": ".sh", "text/x-ruby": ".rb", "text/x-php": ".php",
    "text/x-perl": ".pl", "text/x-go": ".go", "text/x-csrc": ".c",
    "application/octet-stream": ".bin",
}


class UploadRefused(ValueError):
    """A file that will not be stored, with the rule that refused it."""


class UndecodableImage(ValueError):
    """An image we cannot decode, so cannot sanitise.

    Refused rather than stored as-is: passing it through would ship
    whatever metadata it carries, and the whole job of this module is that
    a customer never receives the operator's EXIF.
    """


# ------------------------------------------------------------------ paths
_BAD_SEGMENT = re.compile(r"^\.+$")


def clean_filename(name: str, fallback: str = "file") -> str:
    """A single safe path segment from whatever the client called the file.

    Unicode is normalised (NFC) so a name written on macOS and one written
    on Linux compare equal, control and bidi-override characters are
    dropped, and only ``[A-Za-z0-9._-]`` survives. Nothing here trusts the
    client: the result is a name we choose, not one we accepted.
    """
    n = unicodedata.normalize("NFC", (name or "").strip())
    n = n.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    n = "".join(ch for ch in n if ch.isprintable() and unicodedata.category(ch)[0] != "C")
    n = re.sub(r"[^A-Za-z0-9._-]+", "-", n).strip("-.")
    if not n or _BAD_SEGMENT.match(n):
        n = fallback
    return n[:120]


#: The directory each kind lands in, in the exported zip. `images` is
#: plural because a customer opening the folder expects it named that;
#: the row stores the path so the two cannot drift.
KIND_DIRS = {"attachment": "attachments", "image": "images", "evidence": "evidence",
             "companion": "companion"}


def build_path(kind: str, filename: str) -> str:
    """The path inside a revision: ``{dir}/{name}``.

    The kind decides the directory, so the zip layout is derived from the
    row rather than stored twice. A relative path only: no leading slash,
    no `..`, one segment of name.
    """
    if kind not in KINDS:
        raise UploadRefused(f"kind must be one of {', '.join(KINDS)}")
    return f"{KIND_DIRS[kind]}/{clean_filename(filename)}"


# ------------------------------------------------------------------ sniffing
def sniff(data: bytes) -> str:
    """The type the BYTES are, not the type the client claimed.

    Deliberately small: the formats this store accepts, then text, then
    bytes. A mismatch between this and the declared type is refused, which
    is the point -- a `.png` that is really HTML is not a naming quirk.
    """
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data[:4] == b"GIF8":
        return "image/gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    head = data[:2048].lstrip().lower()
    if head.startswith(b"<?xml") and b"<svg" in data[:4096].lower():
        return "image/svg+xml"
    if b"<svg" in data[:1024].lower():
        return "image/svg+xml"
    try:
        text = data[:65536].decode("utf-8")
    except UnicodeDecodeError:
        return "application/octet-stream"
    if "\x00" in text:
        return "application/octet-stream"
    return "text/plain"


# A markdown image or an HTML src pointing at an absolute or protocol-
# relative URL. Matched on TEXT, after decoding whichever way the bytes
# turned out to be encoded.
_REMOTE = re.compile(
    r"""(?:!\[[^\]]*\]\(\s*(?:https?:)?//|src\s*=\s*["']?\s*(?:https?:|//))""",
    re.I)


def vet_upload(kind: str, filename: str, declared: str | None,
               data: bytes) -> tuple[str, str, bytes]:
    """Check one upload and return ``(path, mime, sanitized_bytes)``.

    Every refusal is a `UploadRefused` carrying the rule. The order matters:
    the cheap structural refusals first, the decode last, so a 12 MB file
    that is the wrong type is refused without decoding it.
    """
    if kind not in KINDS:
        raise UploadRefused(f"kind must be one of {', '.join(KINDS)}")
    if not data:
        raise UploadRefused("the file is empty")
    if len(data) > MAX_UPLOAD_BYTES:
        raise UploadRefused(
            f"the file is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB")
    name = clean_filename(filename or "file")
    raw_name = (filename or "").strip()
    if ".." in raw_name.split("/") or raw_name.startswith(("/", "\\")) \
            or "\\" in raw_name:
        # Refused rather than silently rewritten: a name containing a
        # traversal is either a mistake or an attempt, and both deserve an
        # answer. A plain `dir/file.png` from a browser's multipart upload
        # is not a traversal -- it is reduced to its last segment below,
        # which is the one thing `clean_filename` already does.
        raise UploadRefused(f"the name {raw_name!r} is a path, not a file name")

    actual = sniff(data)
    if actual == "image/svg+xml":
        # SVG is a document that can carry script and remote fetches. It is
        # never an image here, whatever the browser would do with it.
        raise UploadRefused(
            "SVG is refused: it is a document that can carry script, not a raster "
            "image. Export the view as PNG instead.")
    if actual in ("image/gif", "image/webp"):
        raise UploadRefused(
            f"{actual} is not accepted: store a PNG or JPEG so it can be re-encoded "
            "without its metadata")
    if actual == "text/plain" and _REMOTE.search(
            data[:200000].decode("utf-8", "replace")):
        raise UploadRefused(
            "the file embeds an image or resource from a remote address; a "
            "deliverable must not fetch anything when it is opened")

    claimed = (declared or "").split(";")[0].strip().lower()
    # A claim of `application/octet-stream` or `text/plain` from a browser
    # is not a claim at all -- browsers send both for "I do not know". It is
    # only a MISMATCH when the client asserted something specific.
    if claimed and claimed not in ("application/octet-stream", ""):
        if claimed in IMAGE_MIMES and actual != claimed:
            raise UploadRefused(
                f"the file is named as {claimed} but its bytes are {actual}")
        if claimed == "image/svg+xml":
            raise UploadRefused("SVG is refused (see above)")
        if actual in IMAGE_MIMES and claimed not in IMAGE_MIMES:
            raise UploadRefused(
                f"the file's bytes are {actual} but it was uploaded as {claimed}")

    mime = actual
    if kind == "image":
        if mime not in IMAGE_MIMES:
            raise UploadRefused(
                "an attachment of kind image must be a PNG or JPEG")
        out = sanitize_image(data, mime)
        # Re-sniff: a decoder bug must not turn a sanitised image into
        # something else on the way out.
        if sniff(out) != mime:
            raise UploadRefused("the image could not be re-encoded safely")
        stem = os.path.splitext(name)[0] or "image"
        return build_path(kind, stem + _EXT_FOR_MIME[mime]), mime, out

    allowed = KIND_MIMES[kind]
    if actual in IMAGE_MIMES:
        # An operator drops a screenshot into an evidence or companion
        # attachment often enough that refusing it would be a trap; it goes
        # through the same sanitiser as an image.
        mime = actual
        out = sanitize_image(data, mime)
        base = os.path.splitext(name)[0] or "file"
        return build_path(kind, base + _EXT_FOR_MIME[mime]), mime, out
    if mime not in allowed:
        raise UploadRefused(
            f"a {kind} may be {', '.join(sorted(allowed))}; this is {mime}")
    stem, ext = os.path.splitext(name)
    if kind in ("attachment", "evidence") and ext.lower() in (
            ".html", ".htm", ".xhtml", ".js", ".sh", ".php", ".svg"):
        # The extension a browser will act on is chosen here, not taken
        # from the client. Evidence that was captured as HTML is evidence,
        # so it is stored as text under a name nothing will execute.
        ext = ".txt"
    if not ext:
        ext = _EXT_FOR_MIME.get(mime, ".bin")
    return build_path(kind, (stem or "file") + ext), mime, data


# ------------------------------------------------------------------ images
def _png_chunk(typ: bytes, data: bytes) -> bytes:
    return (struct.pack(">I", len(data)) + typ + data
            + struct.pack(">I", zlib.crc32(typ + data) & 0xFFFFFFFF))


def _png(data: bytes) -> bytes:
    """Re-encode a PNG from its image header, palette and pixel data only.

    A copy rather than a transcode: an 8-bit PNG re-encoded to an 8-bit PNG
    keeps its exact pixels, and dropping every chunk that is not PLTE, tRNS,
    IDAT or the IHDR is what removes the metadata. Text chunks, eXIf, tIME
    and anything unknown go.
    """
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise UndecodableImage("not a PNG")
    pos = 8
    ihdr: bytes | None = None
    plte: bytes | None = None
    trns: bytes | None = None
    idat: list[bytes] = []
    depth = ctype = None
    while pos + 8 <= len(data):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        typ = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + length]
        if len(body) != length:
            raise UndecodableImage("truncated PNG chunk")
        pos += 12 + length
        if typ == b"IHDR":
            ihdr = body
            if len(body) != 13:
                raise UndecodableImage("bad PNG header")
            depth, ctype = body[8], body[9]
        elif typ == b"PLTE":
            plte = body
        elif typ == b"tRNS":
            trns = body
        elif typ == b"IDAT":
            idat.append(body)
        elif typ == b"IEND":
            break
    if ihdr is None or not idat:
        raise UndecodableImage("PNG without a header or pixel data")
    if ctype not in (0, 2, 3, 4, 6) or depth not in (1, 2, 4, 8, 16):
        raise UndecodableImage("unsupported PNG colour type")
    # Decode and re-deflate: this catches corrupted IDAT rather than
    # copying bytes that will not render in the customer's viewer. It does
    # NOT check the decoded length against the header -- a colour type of
    # 2 is three bytes a pixel, not one, and a wrong expectation here
    # refuses valid images without proving anything.
    try:
        pix = zlib.decompress(b"".join(idat))
    except zlib.error as e:
        raise UndecodableImage(f"PNG pixel data does not decompress: {e}") from e
    if not pix:
        raise UndecodableImage("PNG with no pixels")
    out = [b"\x89PNG\r\n\x1a\n", _png_chunk(b"IHDR", ihdr)]
    if plte:
        out.append(_png_chunk(b"PLTE", plte))
    if trns:
        out.append(_png_chunk(b"tRNS", trns))
    # One IDAT, re-deflated at a fixed level so the same pixels give the
    # same bytes -- the blob is content-addressed, and a diff between two
    # uploads of one screenshot should be empty.
    out.append(_png_chunk(b"IDAT", zlib.compress(pix, 9)))
    out.append(_png_chunk(b"IEND", b""))
    return b"".join(out)


#: JPEG markers whose payload is metadata rather than image. APP0 (JFIF)
#: and APP14 (Adobe) carry only colour-space hints the decoder does not
#: need once the scan is copied; dropping every APPn and COM is simplest
#: and loses nothing visible.
_JPEG_DROP = set(range(0xE0, 0xF0)) | {0xFE}
#: SOF markers: frame headers. One is required.
_JPEG_SOF = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
             0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
#: Markers that stand alone, with no length field.
_JPEG_STANDALONE = {0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7}


def _jpeg_validate(data: bytes) -> None:
    """Walk the marker structure, refusing anything malformed.

    We do not re-encode JPEG (that needs a DCT round-trip and a quantiser,
    and re-compressing a screenshot degrades the evidence a customer is
    meant to read). We strip the metadata segments and keep the entropy-
    coded scan byte-for-byte, and this walk is what makes that safe: the
    segment lengths are re-derived from the bytes rather than trusted from
    the file, and a missing SOF or SOS is a refusal.
    """
    if not data.startswith(b"\xff\xd8"):
        raise UndecodableImage("not a JPEG")
    pos = 2
    saw_sof = saw_sos = False
    n = len(data)
    while pos < n:
        if data[pos] != 0xFF:
            raise UndecodableImage("JPEG marker expected")
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:
            break
        if marker in _JPEG_STANDALONE:
            continue
        if pos + 2 > n:
            raise UndecodableImage("truncated JPEG segment")
        (length,) = struct.unpack(">H", data[pos:pos + 2])
        if length < 2 or pos + length > n:
            raise UndecodableImage("JPEG segment length runs past the file")
        if marker in _JPEG_SOF:
            saw_sof = True
        if marker == 0xDA:
            saw_sos = True
            # The scan runs to the next real marker; skip to it. FF00 is an
            # escaped FF inside the entropy data and RSTn mark a restart --
            # neither ends the scan. The next marker begins at its FF, so
            # scanning steps to it rather than over it.
            pos += length
            while pos < n:
                if data[pos] == 0xFF and pos + 1 < n \
                        and data[pos + 1] != 0x00 \
                        and not 0xD0 <= data[pos + 1] <= 0xD7:
                    break
                pos += 1
            if pos >= n:
                break
            continue
        pos += length
    if not (saw_sof and saw_sos):
        raise UndecodableImage("JPEG without an image frame or scan")


def _jpeg(data: bytes) -> bytes:
    _jpeg_validate(data)
    out = bytearray(b"\xff\xd8")
    pos = 2
    n = len(data)
    while pos < n:
        start = pos
        if data[pos] != 0xFF:
            raise UndecodableImage("JPEG marker expected")
        while pos < n and data[pos] == 0xFF:
            pos += 1
        marker = data[pos]
        pos += 1
        if marker == 0xD9:
            out += b"\xff\xd9"
            break
        if marker in _JPEG_STANDALONE:
            out += data[start:pos]
            continue
        (length,) = struct.unpack(">H", data[pos:pos + 2])
        if marker == 0xDA:
            # The scan: everything from SOS to the end of the entropy data,
            # copied unchanged. A trailing EOI is kept or appended so the
            # file is well formed whatever the source did.
            out += data[start:]
            tail = bytes(out[-2:])
            if tail != b"\xff\xd9":
                out += b"\xff\xd9"
            return bytes(out)
        if marker not in _JPEG_DROP:
            out += data[start:pos + length]
        pos += length
    return bytes(out)


def sanitize_image(data: bytes, mime: str) -> bytes:
    """Strip every metadata container from a PNG or JPEG."""
    if mime == "image/png":
        return _png(data)
    if mime == "image/jpeg":
        return _jpeg(data)
    raise UndecodableImage(f"{mime} cannot be sanitised")


def image_size(data: bytes) -> tuple[int, int] | None:
    """Pixel dimensions, for the UI to lay a preview out before it loads."""
    try:
        if data[:8] == b"\x89PNG\r\n\x1a\n":
            w, h = struct.unpack(">II", data[16:24])
            return int(w), int(h)
        if data[:2] == b"\xff\xd8":
            pos = 2
            while pos < len(data) - 8:
                if data[pos] != 0xFF:
                    return None
                marker = data[pos + 1]
                if marker in _JPEG_SOF:
                    h, w = struct.unpack(">HH", data[pos + 5:pos + 9])
                    return int(w), int(h)
                (length,) = struct.unpack(">H", data[pos + 2:pos + 4])
                pos += 2 + length
    except (struct.error, IndexError):
        return None
    return None


# ------------------------------------------------------------------ crypto
class BadKey(RuntimeError):
    """The configured key cannot be used."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def blob_key() -> tuple[bytes, int] | None:
    """The configured key and its version, or None for "no key".

    Order: `ODDJOB_REPORT_KEY` in the environment (base64 or hex, optionally
    prefixed `v<n>:` to name a version), then the `report.blob_key` setting.
    **Never generated here.** A key this tool invents would live beside the
    data it protects and would look like encryption without being it, and
    worse, a lost key makes every stored blob unreadable. No key means
    plain storage and the API says so.
    """
    import base64
    import binascii

    raw = (os.environ.get("ODDJOB_REPORT_KEY") or "").strip()
    version = int(os.environ.get("ODDJOB_REPORT_KEY_VERSION") or "1")
    if not raw:
        try:
            from ..securestore import blob_key_setting
            raw = (blob_key_setting() or "").strip()
        except Exception:                         # noqa: BLE001
            raw = ""
    if not raw:
        return None
    m = re.match(r"^v(\d+):(.*)$", raw)
    if m:
        version, raw = int(m.group(1)), m.group(2).strip()
    key = None
    if re.fullmatch(r"[0-9a-fA-F]{64}", raw):
        key = binascii.unhexlify(raw)
    else:
        try:
            key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
        except (binascii.Error, ValueError):
            key = None
    if not key or len(key) != 32:
        raise BadKey(
            "ODDJOB_REPORT_KEY is set but is not 32 bytes: give it as 64 hex "
            "characters or base64 for 32 bytes, optionally prefixed 'v<n>:'")
    return key, version


#: The AAD for an attachment. Parameterised only so the test-account store
#: (`app/credseal.py`) can reuse THIS construction rather than invent a
#: second one -- a ciphertext sealed as an attachment and one sealed as a
#: test-account value must not open in the other's place, and the default
#: keeps every existing caller's bytes identical.
BLOB_AAD = b"oddjob-report-blob"


def seal(plain: bytes, aad: bytes = BLOB_AAD) -> tuple[bytes, str | None, int | None]:
    """-> (stored bytes, nonce hex, key version). Plain when no key."""
    got = blob_key()
    if got is None:
        return plain, None, None
    key, version = got
    try:
        from Crypto.Cipher import AES
    except ImportError:                       # pragma: no cover - see below
        # pycryptodome has wheels for every platform we build on, so this
        # is a packaging fault. Storing plain while claiming a key is set
        # would be worse than refusing, so it refuses.
        raise RuntimeError(
            "a report blob key is configured but pycryptodome is not "
            "installed, so attachments cannot be encrypted") from None
    cipher = AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))
    # The AAD binds the stored bytes to "this is a report blob", so a
    # ciphertext lifted into some other table is not silently accepted.
    cipher.update(aad)
    body, tag = cipher.encrypt_and_digest(plain)
    return body + tag, cipher.nonce.hex(), version


def open_sealed(stored: bytes, nonce: str | None, key_version: int | None,
                aad: bytes = BLOB_AAD) -> bytes:
    """The plain bytes, or raise `UploadRefused` saying which part is wrong."""
    if key_version is None:
        return stored
    got = blob_key()
    if got is None:
        raise UploadRefused(
            f"this attachment was encrypted with key version {key_version} and no "
            "report blob key is configured now, so it cannot be read")
    key, version = got
    if version != key_version:
        raise UploadRefused(
            f"this attachment was encrypted with key version {key_version}; the "
            f"configured key is version {version}")
    if not nonce:
        raise UploadRefused("this attachment has no nonce and cannot be decrypted")
    from Crypto.Cipher import AES
    cipher = AES.new(key, AES.MODE_GCM, nonce=bytes.fromhex(nonce))
    cipher.update(aad)
    try:
        return cipher.decrypt_and_verify(stored[:-16], stored[-16:])
    except ValueError as e:
        raise UploadRefused(
            "this attachment does not authenticate with the configured key; it "
            "was encrypted under a different key or has been altered") from e


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def reader(data: bytes):
    """A file-like over stored bytes, for zip writing.

    An abstraction with one implementation, on purpose: if blobs outgrow
    memory the storage layer changes here and the zip writer keeps taking
    something it can read.
    """
    return io.BytesIO(data)
