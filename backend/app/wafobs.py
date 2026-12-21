"""Reading WAF observations back: what each row is made of now, and whose
evidence it rests on.

Three things here are DERIVED on every read and never stored, because each
is a statement about rows this table does not own:

  provenance     whether the exchange a record cites still exists. Storing
                 it would be a copy that one delete of a `WebAddress`
                 could make false, in a code path that has never heard of
                 this table.
  capture        a summary of that exchange, for the project that may see
                 it. See `wafattrib` for WHO that is and why membership is
                 not how it is decided.
  suggestion     the installation's own second opinion, when the cited
                 response carries a recognised bot-filter refusal. It is
                 shown and never adopted: `Target.observed_waf` and every
                 record's `product` are the operator's words.

Nothing here reads a request, a response or a header out to the caller.
`app.blocked` looks at the body to decide, and the answer leaves as a
product name; the packet view is where the bytes are read.
"""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import blocked, trafficcrypto
from .models import Target, TargetShare, WebAddress
from .schemas import WafCaptureOut, WafObservationOut
from .wafattrib import CAPTURE_STATES, CITABLE, WITHHELD_TEXT, Facts, attribute

__all__ = ["CAPTURE_STATES", "CITABLE", "Capture", "captures", "present",
           "attribute", "Facts", "state_of", "WITHHELD_TEXT"]

#: How much of a captured response `blocked.blocked_by` gets to see. It
#: lowercases the body and scans for markers, all of which appear in the
#: first few KB of a block page; feeding it a 2 MB body to find one would
#: be the expensive half of the feature for none of the answer.
_BODY_PEEK = 65536

#: Above this, a stored response is not even offered to the matcher. A
#: legitimate origin document runs to megabytes; every product's refusal
#: page in `blocked.BODY_MARKS` is a small synthetic. Bounded so the
#: suggestion cannot cost a 2 MB scan per row.
_MAX_SUGGEST_BODY = 512 * 1024

#: What the suggestion says. The record is not changed by it: see
#: `_suggest`.
_SUGGESTION_TEXT = ("A recognised bot-filter refusal is in the captured "
                    "response. Suggested, not recorded: the product field "
                    "is the operator's to set.")


@dataclass(frozen=True)
class Capture:
    """A cited exchange, and the durable facts about its origin."""
    id: int
    url: str
    method: str | None
    status_code: int | None
    target_id: int
    response: str | None
    facts: Facts


def provenance_of(cap: Capture | None, project_id: int | None) -> str:
    """-> one of `CAPTURE_STATES`, for the reading project. See `wafattrib`."""
    if cap is None:
        return "unattributed"
    return attribute(cap.facts, project_id)


def visible_capture(cap: Capture | None, state: str) -> Capture | None:
    """The capture if this project may see it, else None.

    A capture that is not attributable to this project is not shown AT
    ALL -- not its URL, not its status, and nothing derived from its
    response.
    """
    if cap is None:
        return None
    return cap if state in ("own", "shared") else None


def attribution_label(state: str) -> str | None:
    return WITHHELD_TEXT.get(state)


async def captures(session: AsyncSession, ids: set[int]) -> dict[int, Capture]:
    """The exchanges behind `ids`, with the facts that decide attribution.

    Bounded statements for a whole page, never one per row. An id that
    does not exist does not come back, which is how a deleted capture is
    recognised.
    """
    ids = {i for i in ids if i is not None}
    if not ids:
        return {}
    rows = (await session.execute(
        select(WebAddress.id, WebAddress.url, WebAddress.method,
               WebAddress.status_code, WebAddress.target_id,
               WebAddress.response, WebAddress.captured_project_id,
               # The sealed body and how, so a response encrypted at rest can
               # be read for the WAF-product hint (`app/trafficcrypto.py`).
               # All NULL with no key set -- same data as before.
               WebAddress.response_enc, WebAddress.enc_alg, WebAddress.enc_key_id)
        .where(WebAddress.id.in_(ids)))).all()
    target_ids = {r.target_id for r in rows}
    holders, shared = await _facts(session, target_ids)
    out: dict[int, Capture] = {}
    for r in rows:
        # The durable fact is the exchange's OWN row: which project, if
        # any, captured this exchange. Never a URL, a name or membership.
        durable = (frozenset({r.captured_project_id})
                   if r.captured_project_id is not None else frozenset())
        try:
            body = trafficcrypto.reveal_columns(
                r.response, r.response_enc, r.enc_alg, r.enc_key_id)
        except trafficcrypto.WebBodyDecryptError:
            # Sealed under a key this instance no longer holds: no body to
            # suggest a product from, rather than failing the whole page.
            body = None
        out[r.id] = Capture(
            id=r.id, url=r.url, method=r.method, status_code=r.status_code,
            target_id=r.target_id, response=body,
            facts=Facts(durable=durable,
                        shared=shared.get(r.target_id, False),
                        holder=holders.get(r.target_id, -1)))
    return out


async def _facts(session: AsyncSession, target_ids: set[int]) -> (
        tuple[dict[int, int], dict[int, bool]]):
    """-> ({target: holder}, {target: shared}).

    The durable capture attribution is read per exchange, straight from
    `WebAddress.captured_project_id` in `captures` above -- it is a column
    on the exchange itself, set only by a writer that captured through a
    known project (`app/proxycapture.py`). It is NOT read from
    `target_origins`: that table is target DISCOVERY and is surfaced across
    every sharing project, so a capture filed there would leak. It is NOT
    read from `WebAddress.sources`, a username, a URL or target membership
    -- each can be right for the wrong project, see `app/wafattrib.py`.

    What is left to fetch is the TARGET-level shape the fallback rule uses:
    the holding project, and whether the target is shared.
    """
    if not target_ids:
        return {}, {}
    holders = dict((await session.execute(
        select(Target.id, Target.project_id)
        .where(Target.id.in_(target_ids)))).all())
    shares = {x for (x,) in (await session.execute(
        select(TargetShare.target_id)
        .where(TargetShare.target_id.in_(target_ids)))).all()}
    return holders, {t: t in shares for t in target_ids}


def present(row, project_id: int | None, cap: Capture | None) -> WafObservationOut:
    """One record as this project reads it.

    The record's own visibility was decided by the route. What is decided
    here is whether the CAPTURE may be shown, and a capture that may not
    produces no capture, no suggestion and no status -- the suggestion is
    derived from the response, so showing it would leak what the response
    says.
    """
    state = provenance_of(cap, project_id)
    shown = visible_capture(cap, state)
    #: Only a record that still CITES an exchange can have something
    #: withheld. A record that never cited one is `unattributed` by the
    #: bare rule, but there is nothing to withhold and the message would
    #: falsely claim "the exchange this record cites" -- and, being a
    #: sentence about a response, it would read as though a response was
    #: in play. Gated on `web_address_id` so the withheld note appears
    #: exactly where `capture_provenance` does.
    cited = row.web_address_id is not None
    out = WafObservationOut(
        id=row.id, target_id=row.target_id, project_code="",
        endpoint=row.endpoint, product=row.product,
        observed_result=row.observed_result, source=row.source,
        observed_at=row.observed_at, recorded_at=row.created_at,
        recorded_by=row.recorded_by, note=row.note,
        web_address_id=row.web_address_id,
        provenance=_provenance(row, cap),
        capture_provenance=_capture_state(row, cap, state),
        capture_withheld=attribution_label(state) if cited else None,
    )
    if shown is not None:
        out.capture = WafCaptureOut(
            id=shown.id, url=shown.url, method=shown.method or None,
            status_code=shown.status_code)
        _suggest(out, row, shown)
    return out


def _capture_state(row, cap: Capture | None, state: str) -> str | None:
    """The wire's `capture_provenance`, or None when nothing is cited."""
    if row.web_address_id is None:
        return None
    return state


def _provenance(row, cap: Capture | None) -> str:
    if cap is not None:
        return "capture"
    if row.source == "saved_capture":
        # It named an exchange and the exchange is gone. Said out loud
        # rather than quietly downgraded: the row is now only as good as
        # whoever wrote it, and a reader is entitled to know that.
        return "capture_deleted"
    return "recorded"


def state_of(row, cap: Capture | None, project_id: int | None) -> str:
    """The attribution state for one stored row, for the write path."""
    return provenance_of(cap, project_id)


def _headers_of(response: str) -> dict[str, str]:
    """The header block at the top of a captured response, as a dict.

    `WebAddress.response` holds the response as the source gave it --
    status line, headers, blank line, body (see
    `importers/burphistory.py`) -- so the headers are here and are not a
    separate column. Only the first block is read and only the first 64 of
    it: a response with no blank line (a truncated capture) has no body,
    and the cap is so a pathological capture cannot make this the slow
    part. The values are what `blocked.blocked_by` compares, and nothing
    is returned to a caller.
    """
    out: dict[str, str] = {}
    for line in response.splitlines()[:64]:
        if not line.strip():
            break
        name, sep, value = line.partition(":")
        if not sep:
            continue                      # the status line, or junk
        out[name.strip()] = value.strip()[:200]
    return out


def _suggest(out: WafObservationOut, row, cap: Capture) -> None:
    """Attach the tentative product, if the response names one.

    Never fills `product`, which is the operator's field, and never sets
    `observed_result`: a recognised refusal says a filter decided, not
    whether the request reached the application -- the distinction
    `app.blocked` exists to keep.
    """
    if not cap.response or len(cap.response) > _MAX_SUGGEST_BODY:
        return
    who = blocked.blocked_by(cap.status_code, _headers_of(cap.response),
                             cap.response[:_BODY_PEEK])
    if not who:
        return
    if (row.product or "").strip().lower() == who.lower():
        # Already written down by the operator.
        return
    out.suggested_product = who
    out.suggestion = _SUGGESTION_TEXT
