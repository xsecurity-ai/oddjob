"""Compare the same endpoint captured under two identities, to surface
authorization boundaries the server did not enforce.

The question an IDOR/BOLA test asks is simple and the table already holds
the evidence for it: two people (or an authenticated user and an anonymous
one) hit the same endpoints, and their stored exchanges sit in
`web_addresses` keyed by `exchange_hash`. Line those exchanges up by
endpoint and three things can be true of a pair:

* **same** — the two identities got the *same* response. The server
  returned the same object regardless of who asked, which is the whole
  signature of a broken object-level authorization: it ignored the
  caller. This is the bucket a tester goes to first.
* **different** — the responses differ materially. Usually the healthy
  case: each identity sees its own data.
* **gated** — one identity was served (2xx) and the other was turned away
  (401/403, or redirected to a login). The boundary held for that pair.

What makes "same" trustworthy is the normalization in front of it. Two
responses that differ only in a CSRF nonce, a `Date`, a session cookie or
a rendered timestamp are the *same* answer for this purpose, and comparing
them raw would hide a real match behind noise. So responses are decoded
(gzip/deflate) and their volatile tokens masked before they are compared —
the same spirit as `weburl.stable_response`, which strips volatile headers
so an identical replay does not look new.

This module is pure: it holds no session and touches no database, so the
bucketing can be asserted directly. The router hands it rows and renders
what it returns.

**Clean-room.** Inspired by a capability study of ARTEX (AGPL-3.0); no
ARTEX code was read or copied. Built from Oddjob's own primitives.
"""
from __future__ import annotations

import gzip
import re
import zlib
from dataclasses import dataclass, field

from .weburl import stable_response

#: Placeholder a masked volatile token collapses to. A single control
#: character so it cannot itself appear in a decoded HTTP body (those are
#: filtered out on the way in — see `weburl.has_control`) and therefore
#: cannot be forged by content to force or break a match.
_MASK = "\x01"


# --------------------------------------------------------------- decoding

def split_head_body(text: str) -> tuple[str, str]:
    """`(head, body)` from a stored response. Blank line in either form.

    A response capped mid-headers by RESP_CAP has no blank line at all;
    then everything is head and the body is empty, which is the honest
    reading — there is no body to compare.
    """
    head, sep, body = (text or "").partition("\r\n\r\n")
    if not sep:
        head, sep, body = (text or "").partition("\n\n")
    return (head, body) if sep else (text or "", "")


def _header(head: str, name: str) -> str:
    """The first value of a header in a raw head block, lowercased, or ""."""
    want = name.lower()
    for line in head.splitlines()[1:]:
        if line[:1] in (" ", "\t"):
            continue
        k, _, v = line.partition(":")
        if k.strip().lower() == want:
            return v.strip().lower()
    return ""


def decode_body(head: str, body: str) -> str:
    """Decode a `Content-Encoding`d body, best effort.

    The stored body is text: an importer decoded the captured bytes as
    UTF-8 (lossily for a compressed body). When the response says it was
    gzip or deflate, the bytes are recovered via latin-1 — which is the
    one codec that round-trips 0x00–0xFF unchanged — and decompressed. A
    body that does not decompress (already decoded upstream, or lossily
    stored) is returned untouched rather than discarded: half a guess is
    worse than the text we have.
    """
    enc = _header(head, "content-encoding")
    if not enc or enc == "identity":
        return body
    raw = body.encode("latin-1", "ignore")
    try:
        if "gzip" in enc or "x-gzip" in enc:
            return gzip.decompress(raw).decode("utf-8", "replace")
        if "deflate" in enc:
            try:
                return zlib.decompress(raw).decode("utf-8", "replace")
            except zlib.error:
                # Raw DEFLATE with no zlib header — what a lot of servers
                # actually send under `Content-Encoding: deflate`.
                return zlib.decompress(raw, -zlib.MAX_WBITS).decode(
                    "utf-8", "replace")
    except (OSError, zlib.error, EOFError):
        return body
    return body


# ---------------------------------------------------------------- masking
#
# Each pattern names a thing that changes between two otherwise identical
# responses with nothing about the answer having changed. Masking is
# applied to BOTH sides identically, so the only effect it can have is to
# make two bodies that differ *solely* in these tokens compare equal —
# which is exactly the intent: a page that differs between two identities
# only by its CSRF nonce is the same page, and that sameness is the
# finding. Patterns are kept conservative so real per-identity content
# (names, account numbers, balances) is not masked away into a false
# match.

_VOLATILE = re.compile(
    "|".join((
        # RFC 4122 UUID (session ids, request ids, object handles that
        # rotate).
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
        r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        # ISO-8601 timestamp, with or without the T and zone.
        r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?",
        # A JWT: three base64url segments. Masked whole.
        r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        # A long hex blob — a token, an ETag, a digest. 24+ so a short
        # per-user hex id is left alone.
        r"\b[0-9a-f]{24,}\b",
        # Epoch seconds/milliseconds and other 13+ digit runs. 13 so an
        # ordinary account or order number (shorter) survives and only a
        # clock-shaped number is masked.
        r"\b\d{13,}\b",
    )),
    re.I,
)

#: A named token carried as `name=value`, `name: value` or `name="value"`
#: in script or JSON — CSRF fields and nonces. The value is masked, the
#: name kept, so "the token moved" does not read as "the page changed".
_NAMED_TOKEN = re.compile(
    r"""(?P<key>(?:csrf|xsrf|_csrf|authenticity_token|
             __requestverificationtoken|nonce|state|
             request[_-]?id|trace[_-]?id)
         ["']?\s*[:=]\s*["']?)
        (?P<val>[A-Za-z0-9._~+/\-]{8,}={0,2})""",
    re.I | re.X,
)

#: A hidden form input holding a token — the classic anti-CSRF field. Its
#: `value` is masked wherever it sits relative to `name`.
_HIDDEN_TOKEN = re.compile(
    r"""(<input\b[^>]*?
          name\s*=\s*["'][^"']*(?:csrf|token|nonce|state)[^"']*["']
          [^>]*?value\s*=\s*["'])
        (?P<val>[^"']+)
        (["'])""",
    re.I | re.X,
)

#: A CSP (or inline) nonce: `nonce-...` / `nonce="..."`.
_NONCE = re.compile(r"""(nonce[-=]["']?)(?P<val>[A-Za-z0-9+/_\-]{8,}={0,2})""",
                    re.I)


def mask_volatile(text: str) -> str:
    """Collapse volatile tokens to a fixed placeholder.

    Idempotent and order-independent: the named/hidden/nonce passes mask
    a value and keep its surrounding key, then the generic pass sweeps any
    bare token left over. Applied identically to both responses, so it can
    only ever *merge* two near-identical bodies, never split one.
    """
    if not text:
        return text
    text = _HIDDEN_TOKEN.sub(lambda m: m.group(1) + _MASK + m.group(3), text)
    text = _NAMED_TOKEN.sub(lambda m: m.group("key") + _MASK, text)
    text = _NONCE.sub(lambda m: m.group(1) + _MASK, text)
    return _VOLATILE.sub(_MASK, text)


def normalize_body(response: str | None) -> str:
    """The comparable form of a response body: decoded, then masked.

    Headers are not part of this — they are compared, when they are, by
    `stable_response`, which already knows which ones are volatile. The
    body is where the *object* lives, and an authorization bypass is the
    server handing the same object to two callers.
    """
    if not response:
        return ""
    head, body = split_head_body(response)
    return mask_volatile(decode_body(head, body))


def normalize_headers(response: str | None) -> str:
    """Response head with volatile headers removed — `stable_response`'s
    head half, offered for callers that want to compare headers too."""
    if not response:
        return ""
    return split_head_body(stable_response(response) or "")[0]


# -------------------------------------------------------------- bucketing

def is_denied(status: int | None) -> bool:
    """The server turned this identity away: unauthorized, forbidden, or
    redirected (to a login, in practice). A redirect is the quiet form of
    a gate and belongs with the loud ones."""
    return status is not None and (status in (401, 403) or 300 <= status < 400)


def is_served(status: int | None) -> bool:
    """The server returned content: a 2xx."""
    return status is not None and 200 <= status < 300


@dataclass
class Capture:
    """One identity's representative exchange for an endpoint."""
    web_id: int
    method: str
    url: str
    path: str
    status: int | None
    response: str | None


@dataclass
class DiffPair:
    """How one endpoint compared across the two identities."""
    method: str
    url: str
    path: str
    status_a: int | None
    status_b: int | None
    web_id_a: int
    web_id_b: int
    bucket: str            # same | different | gated
    note: str


@dataclass
class DiffResult:
    same: list[DiffPair] = field(default_factory=list)
    different: list[DiffPair] = field(default_factory=list)
    gated: list[DiffPair] = field(default_factory=list)
    compared: int = 0
    only_a: int = 0
    only_b: int = 0


def classify(a: Capture, b: Capture) -> DiffPair | None:
    """Bucket one endpoint's pair of captures, or None to drop it.

    Dropped: both identities denied (a boundary that held for both, no
    object exposed), and both non-2xx with no content to compare (two
    error pages are not evidence of anything).
    """
    da, db = is_denied(a.status), is_denied(b.status)
    if da != db:
        served, blocked = (a, b) if db else (b, a)
        return _pair(a, b, "gated",
                     f"served {served.status} for one identity, "
                     f"{blocked.status} for the other — the boundary held")
    if da and db:
        return None
    sa, sb = is_served(a.status), is_served(b.status)
    if not (sa or sb):
        return None
    if normalize_body(a.response) == normalize_body(b.response):
        return _pair(a, b, "same",
                     "identical response under both identities after "
                     "normalization — the server did not vary on who asked "
                     "(possible broken object-level authorization)")
    return _pair(a, b, "different",
                 "responses differ between identities — each sees its own")


def _pair(a: Capture, b: Capture, bucket: str, note: str) -> DiffPair:
    return DiffPair(method=a.method or b.method, url=a.url or b.url,
                    path=a.path or b.path, status_a=a.status, status_b=b.status,
                    web_id_a=a.web_id, web_id_b=b.web_id, bucket=bucket, note=note)


def diff(by_endpoint_a: dict, by_endpoint_b: dict) -> DiffResult:
    """Compare two identities' captures, keyed by endpoint.

    `by_endpoint_*` map an endpoint key (method, url_hash) to a single
    representative `Capture`. Only endpoints BOTH identities hit are
    comparable; the counts report how many were unique to each so a tester
    knows the overlap the buckets were drawn from.
    """
    res = DiffResult()
    shared = by_endpoint_a.keys() & by_endpoint_b.keys()
    res.only_a = len(by_endpoint_a.keys() - shared)
    res.only_b = len(by_endpoint_b.keys() - shared)
    for key in shared:
        pair = classify(by_endpoint_a[key], by_endpoint_b[key])
        if pair is None:
            continue
        res.compared += 1
        getattr(res, pair.bucket).append(pair)
    # Stable, useful order: by path within each bucket.
    for bucket in (res.same, res.different, res.gated):
        bucket.sort(key=lambda p: (p.path, p.method))
    return res
