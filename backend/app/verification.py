"""Formal finding verification: proof strength, status, verbatim quotes.

A finding (`Vuln`) carries three independent judgements, and this module
owns the third:

  `triage`               what a PERSON concluded (true/false positive)
  `poc_state`            whether a RUNNABLE proof script exists
  `verification_status`  whether the finding is actually SUPPORTED by a
                         bound proof/response and the verbatim evidence
                         quotes an operator says prove it

The rule the whole model rests on: a finding is `verified` only when a
bound proof or captured response exists AND every evidence quote appears
VERBATIM in that bound evidence, with the response decoded (gzip/deflate)
first -- a quote that is only present once the body is inflated is still
present. Everything here is additive: a finding with no quotes and no
binding stays `unverified`, which is the default and the correct answer
for every finding that predates this.

Nothing here sends traffic or reads a credential; it reads rows the
finding already binds to -- the proofs (`Poc.vuln_id`) and the captured
asset it came out of (`Vuln.asset_id`).
"""
from __future__ import annotations

import gzip
import zlib
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import (
    POE_LEVELS,
    FindingEvidenceQuote,
    Poc,
    Vuln,
    WebAssetFile,
)

#: A short, titled label per POE level, shown beside the status as the
#: finding's "proof strength". One map so the UI and a report agree on
#: the words.
POE_LABEL = {
    "none": "None",
    "theoretical": "Theoretical",
    "observed": "Observed",
    "reproduced": "Reproduced",
}


def strength_label(poe_level: str) -> str:
    """The proof-strength label shown next to the verification status."""
    return POE_LABEL.get(poe_level, poe_level)


# --------------------------------------------------------------- decode
def _binary_ish(raw: bytes) -> bool:
    """A body that carries bytes a text response never would.

    Raw DEFLATE has no header to recognise, so the only safe trigger
    for trying to inflate it is a body that is plainly not text: a
    control byte below TAB, or a high byte (>= 0x80). A compressed
    stream is full of both within a few bytes; a plain ASCII HTML/JSON
    response has neither. Scanned with a short-circuiting `any`, capped
    so a megabyte of ASCII is not walked in full.

    A legitimate non-ASCII text response (UTF-8 accents) also trips
    this, which is harmless: the raw-deflate attempt that follows then
    raises on it and the original text is returned unchanged.
    """
    return any(b >= 0x80 or b < 9 or b in (11, 12) for b in raw[:8192])


def _zlib_header(raw: bytes) -> bool:
    """A zlib (RFC 1950) wrapper: CMF/FLG whose product is a multiple of
    31, with deflate as the method. Plain text almost never satisfies
    both, which is what keeps this from inflating an ordinary body."""
    return (len(raw) >= 2 and (raw[0] & 0x0F) == 8
            and ((raw[0] << 8) | raw[1]) % 31 == 0)


def decode_body(text: str) -> str:
    """Decode a captured response body, inflating gzip/deflate.

    Bodies are stored as text (surrogate-escaped bytes). A compressed
    one round-trips back to its bytes and is inflated; a plain one is
    returned unchanged. The verbatim-quote check runs on the result, so
    a quote that lives inside a `Content-Encoding: gzip` response is
    found rather than missed.

    Deliberately conservative: gzip is taken only on its magic, zlib
    only on a valid wrapper, and raw deflate only when the body is
    clearly not text. A plain text response must never be mangled into
    garbage here -- that would turn a present quote absent.
    """
    if not text:
        return ""
    try:
        raw = text.encode("utf-8", "surrogateescape")
    except Exception:                                # noqa: BLE001
        return text
    if raw[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(raw).decode("utf-8", "replace")
        except Exception:                            # noqa: BLE001
            return text
    if _zlib_header(raw):
        try:
            return zlib.decompress(raw).decode("utf-8", "replace")
        except Exception:                            # noqa: BLE001
            pass
    if _binary_ish(raw):
        try:
            return zlib.decompress(raw, -zlib.MAX_WBITS).decode(
                "utf-8", "replace")
        except Exception:                            # noqa: BLE001
            return text
    return text


# ----------------------------------------------------------- evidence
@dataclass
class QuoteCheck:
    """One evidence quote and whether it was found verbatim."""
    id: int
    quote: str
    present: bool


@dataclass
class VerificationReport:
    """What a verification of one finding found.

    `supported` is the computed answer to "could this be `verified`",
    independent of the stored `status`: the two disagreeing is exactly
    the stale-`verified` case the UI needs to surface.
    """
    status: str
    poe_level: str
    strength: str
    supported: bool
    has_binding: bool
    #: Which kinds of bound evidence were found: "proof", "response".
    sources: list[str] = field(default_factory=list)
    quotes: list[QuoteCheck] = field(default_factory=list)
    why: str = ""


async def bound_evidence(session: AsyncSession,
                         vuln: Vuln) -> tuple[str, list[str]]:
    """The decoded text of everything this finding is BOUND to.

    Two real bindings, no prose-parsing:

      proof     every `Poc` with `vuln_id == vuln.id` -- its template
                and the verdict a run wrote. The thing that proves it.
      response  the captured asset the finding came out of
                (`Vuln.asset_id`), every stored file body, decoded.

    Returns the concatenated text and the labels of the sources that
    contributed, so the report can say WHAT supported the finding and
    not merely that something did.
    """
    parts: list[str] = []
    sources: list[str] = []

    pocs = (await session.execute(
        select(Poc).where(Poc.vuln_id == vuln.id))).scalars().all()
    proof_text = "\n".join(
        t for p in pocs
        for t in (p.template, p.verdict) if t and t.strip())
    if proof_text.strip():
        parts.append(proof_text)
        sources.append("proof")

    if vuln.asset_id is not None:
        files = (await session.execute(
            select(WebAssetFile).where(
                WebAssetFile.asset_id == vuln.asset_id,
                WebAssetFile.body.is_not(None)))).scalars().all()
        resp = "\n".join(
            decode_body(f.body or "") for f in files if (f.body or "").strip())
        if resp.strip():
            parts.append(resp)
            sources.append("response")

    return "\n".join(parts), sources


async def evaluate(session: AsyncSession, vuln: Vuln, *,
                   quotes: list[FindingEvidenceQuote] | None = None,
                   persist: bool = False) -> VerificationReport:
    """Check this finding's evidence quotes against its bound evidence.

    `supported` is true only when there is a binding AND at least one
    quote AND every quote is present verbatim -- the model's whole
    rule in one place. With `persist`, each quote's `present`/`checked_at`
    and the finding's `verified_at` are written (the caller commits).
    """
    text, sources = await bound_evidence(session, vuln)
    if quotes is None:
        quotes = (await session.execute(
            select(FindingEvidenceQuote).where(
                FindingEvidenceQuote.vuln_id == vuln.id)
            .order_by(FindingEvidenceQuote.id))).scalars().all()

    checks = [QuoteCheck(id=q.id, quote=q.quote, present=(q.quote in text))
              for q in quotes]
    has_binding = bool(sources)
    all_present = bool(checks) and all(c.present for c in checks)
    supported = has_binding and all_present

    if persist:
        now = datetime.now(UTC)
        by_id = {c.id: c for c in checks}
        for q in quotes:
            q.present = by_id[q.id].present
            q.checked_at = now
        vuln.verified_at = now

    if not quotes:
        why = ("no evidence quotes: add the exact strings that must appear "
               "in the bound proof or response for this to be verified")
    elif not has_binding:
        why = ("no bound proof or captured response: a quote cannot be "
               "checked against nothing")
    elif supported:
        why = (f"every quote appears verbatim in the bound "
               f"{' and '.join(sources)}")
    else:
        missing = sum(1 for c in checks if not c.present)
        why = (f"{missing} of {len(checks)} quote(s) are not present "
               f"verbatim in the bound {' and '.join(sources)}")

    return VerificationReport(
        status=vuln.verification_status, poe_level=vuln.poe_level,
        strength=strength_label(vuln.poe_level), supported=supported,
        has_binding=has_binding, sources=sources, quotes=checks, why=why)


def is_valid_poe(level: str) -> bool:
    return level in POE_LEVELS
