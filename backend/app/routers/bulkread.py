"""Many records of one kind in one request.

`POST /api/bulk/read` answers what a caller would otherwise loop over the
one-record routes for. It is read like `taskbulk.py`'s pages: sizes first, so
that no text is fetched that will not fit, then the rows, which are written to
JSON in a thread.

A credential's value is never in the answer, for any role.
"""
from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import bulkops, logbook, pocscript, redact, trafficcrypto, webheaders
from ..bulkrecords import KINDS, Kind, KindName, RecordFilter, usable
from ..db import get_session, release
from ..models import (
    ROLE_ORDER,
    Credential,
    KnownSoftware,
    LogbookEntry,
    Poc,
    Project,
    ProjectScope,
    Report,
    ReportRevision,
    Service,
    Target,
    User,
    Vuln,
    WebAddress,
)
from ..schemas import ScopeEntryOut
from ..security import get_current_user, require_project
from ..targetshare import share_codes
from . import credentials, findings, services, targets, web
from . import logbook as logbook_routes

router = APIRouter(prefix="/api/bulk", tags=["bulk"])
log = logging.getLogger("oddjob.bulkread")

#: The most of a request or response read for its headers.
_HEAD = 64 * 1024
#: What a row weighs before its long texts.
_ROW = 800


class BulkReadIn(BaseModel):
    """Which records, and how much of each. Without `ids` or `where`: all of
    them. With both, an id that does not meet `where` is reported missing."""
    model_config = {"extra": "forbid"}

    kind: KindName
    ids: list[int] | None = Field(None, max_length=bulkops.MAX_IDS)
    where: RecordFilter | None = None
    cursor: str | None = None
    limit: int = Field(500, ge=1, le=bulkops.MAX_PAGE)
    #: The most of one long text. A row names what was cut in `cut`.
    max_chars: int = Field(bulkops.ROW_BYTES, ge=1, le=bulkops.MAX_ROW_BYTES)
    #: The page ends early rather than pass this.
    max_bytes: int = Field(bulkops.PAGE_BYTES, ge=1024, le=bulkops.MAX_PAGE_BYTES)
    #: `web` only: each exchange's headers, with credential values withheld.
    headers: bool = False


class BulkReadError(BaseModel):
    id: int
    error: str


class BulkReadOut(BaseModel):
    kind: str
    items: list[dict]
    #: Ids that name nothing on this project. One on another project is here
    #: too, without a sign that it exists.
    missing: list[int] = []
    errors: list[BulkReadError] = []
    #: Pass `next_cursor` back as `cursor`, with the same body, while true.
    has_more: bool
    next_cursor: str | None = None
    #: The page ended at `max_bytes`, before `limit`. Nothing was dropped.
    truncated: bool = False


class _Ask:
    """What a reader needs beside the ids."""

    def __init__(self, session: AsyncSession, pr: Project, user: User, role: str,
                 body: BulkReadIn) -> None:
        self.session, self.pr, self.user = session, pr, user
        self.role, self.body = role, body
        self.operator = ROLE_ORDER[role] >= ROLE_ORDER["user"]

    async def all(self, stmt: Any) -> list[Any]:
        return list((await self.session.execute(stmt)).all())


#: A row to send, or a function that builds it in the thread.
Built = BaseModel | dict | Callable[[], dict]
Page = dict[int, Built]


async def _targets(ask: _Ask, ids: list[int]) -> Page:
    stmt, *_ = targets._counts_query()
    rows = [targets._out(r) for r in await ask.all(stmt.where(Target.id.in_(ids)))]
    shared = await share_codes(ask.session, ids)
    for t in rows:
        t.shared_projects = shared.get(t.id, [])
        if t.shared_projects:
            t.project_code = ask.pr.code
    return {t.id: t for t in rows}


async def _services(ask: _Ask, ids: list[int]) -> Page:
    return {r[0].id: services._out(r)
            for r in await ask.all(services._base().where(Service.id.in_(ids)))}


async def _vulns(ask: _Ask, ids: list[int]) -> Page:
    rows = await ask.all(findings._base(Vuln).where(Vuln.id.in_(ids)))
    return {v.id: v for v in await findings._with_lifecycle(ask.session, rows)}


async def _pocs(ask: _Ask, ids: list[int]) -> Page:
    out: Page = {}
    for row in await ask.all(findings._base(Poc).where(Poc.id.in_(ids))):
        poc = row[0]
        item = findings._poc_out(row).model_dump(mode="json") | {
            "template": poc.template, "target_url": poc.target_url, "verdict": poc.verdict,
            "validated_at": poc.validated_at and poc.validated_at.isoformat(),
            "approved": pocscript.approved(poc),
            "proof_sensitive": bool(poc.verdict or poc.target_url)}
        out[poc.id] = item if ask.operator else redact.proof(item)
    return out


async def _credentials(ask: _Ask, ids: list[int]) -> Page:
    rows = (await ask.session.execute(
        select(Credential).where(Credential.id.in_(ids)))).scalars()
    return {c.id: credentials._out(c, ask.pr.code, False).model_dump(
        mode="json", exclude={"secret"}) for c in rows}


async def _web(ask: _Ask, ids: list[int]) -> Page:
    rows = [web._out(r) for r in await ask.all(
        web._base().options(*web._light()).where(WebAddress.id.in_(ids)))]
    if not ask.body.headers:
        return {r.id: r for r in rows}
    w = WebAddress
    heads = {r.id: r for r in await ask.all(select(
        w.id, func.substr(w.request, 1, _HEAD).label("request"),
        func.substr(w.response, 1, _HEAD).label("response"),
        (func.coalesce(func.length(w.response), 0) > _HEAD).label("more"),
        w.request_enc, w.response_enc, w.enc_alg, w.enc_key_id, w.truncated,
    ).where(w.id.in_(ids)))}

    def build(row: Any) -> Callable[[], dict]:
        def one() -> dict:
            head = SimpleNamespace(**heads[row.id]._mapping)
            return row.model_dump(mode="json") | webheaders.exchange_headers(
                trafficcrypto.reveal(head, "request"),
                trafficcrypto.reveal(head, "response"), bool(head.truncated or head.more))
        return one
    return {r.id: build(r) for r in rows if r.id in heads}


async def _reports(ask: _Ask, ids: list[int]) -> Page:
    """The current revision's text. Review, sharing and files are in the list."""
    r, v = Report, ReportRevision
    rows = await ask.all(
        select(r.id, r.number, r.title, r.revision, r.archived_at, r.created_at, r.updated_at,
               v.severity, v.author, func.length(v.markdown).label("characters"),
               # One more than is sent, so that a cut is seen.
               func.substr(v.markdown, 1, ask.body.max_chars + 1).label("markdown"))
        .outerjoin(v, (v.report_id == r.id) & (v.revision == r.revision)).where(r.id.in_(ids)))
    return {row.id: dict(row._mapping) | {"project_code": ask.pr.code} for row in rows}


async def _logbook(ask: _Ask, ids: list[int]) -> Page:
    rows = await ask.all(KINDS["logbook"].rows(LogbookEntry, Target.host)
                         .where(LogbookEntry.id.in_(ids)))
    codes = await logbook.project_codes(ask.session, [e.project_id for e, _ in rows])
    return {e.id: logbook.out(e, host=host, project=codes.get(e.project_id),
                        can_edit=logbook_routes._may_edit(e, ask.user, ask.role))
            for e, host in rows}


async def _software(ask: _Ask, ids: list[int]) -> Page:
    s = KnownSoftware

    def build(r: Any) -> Callable[[], dict]:
        return lambda: {"id": r.id, "project_code": ask.pr.code, "name": r.name,
                        "revision": r.revision, "created_at": r.created_at,
                        "updated_at": r.updated_at, "dossier": json.loads(r.document)}
    return {r.id: build(r) for r in await ask.all(
        select(s.id, s.name, s.revision, s.created_at, s.updated_at, s.document)
        .where(s.id.in_(ids)))}


async def _scope(ask: _Ask, ids: list[int]) -> Page:
    rows = (await ask.session.execute(
        select(ProjectScope).where(ProjectScope.id.in_(ids)))).scalars()
    return {e.id: ScopeEntryOut.model_validate(e) for e in rows}


#: kind -> (reader, the long texts that make up most of a row).
_READ: dict[str, tuple[Callable[[_Ask, list[int]], Awaitable[Page]], tuple]] = {
    "targets": (_targets, (Target.notes, Target.waf_notes)),
    "services": (_services, (Service.banner, Service.scripts)),
    "vulns": (_vulns, (Vuln.description, Vuln.remediation, Vuln.triage_note)),
    "pocs": (_pocs, (Poc.template, Poc.notes, Poc.verdict)),
    "credentials": (_credentials, (Credential.notes,)),
    "web": (_web, (WebAddress.notes,)),
    "reports": (_reports, ()),
    "logbook": (_logbook, (LogbookEntry.detail,)),
    "software": (_software, ()),
    "scope": (_scope, (ProjectScope.notes,)),
}


def _weight(body: BulkReadIn) -> Any:
    """What a row would weigh, without reading its text."""
    def size(column: Any) -> Any:
        return func.coalesce(func.octet_length(column), 0)

    weight: Any = func.coalesce(_ROW, 0)
    for column in _READ[body.kind][1]:
        weight = weight + func.least(size(column), body.max_chars)
    if body.kind == "software":
        # A document is whole or not at all.
        weight = weight + size(KnownSoftware.document)
    elif body.kind == "reports":
        weight = weight + func.least(func.coalesce(
            select(func.octet_length(ReportRevision.markdown)).where(
                ReportRevision.report_id == Report.id,
                ReportRevision.revision == Report.revision).scalar_subquery(), 0),
            body.max_chars)
    elif body.kind == "web" and body.headers:
        # A sealed exchange can only be opened whole.
        weight = (weight + 4000 + size(WebAddress.request_enc)
                  + size(WebAddress.response_enc))
    return weight


def _shorten(row: dict, max_chars: int) -> dict:
    cut = [k for k, v in row.items() if isinstance(v, str) and len(v) > max_chars]
    for k in cut:
        row[k] = row[k][:max_chars]
    return row | {"cut": cut} if cut else row


def _render(rows: list[tuple[int, Built]], max_chars: int) -> tuple[dict[int, bytes], list[dict]]:
    out: dict[int, bytes] = {}
    errors = []
    for rid, built in rows:
        try:
            row = (built.model_dump(mode="json") if isinstance(built, BaseModel)
                   else built() if callable(built) else built)
            out[rid] = json.dumps(_shorten(row, max_chars), separators=(",", ":"),
                                  default=lambda v: v.isoformat()).encode()
        except trafficcrypto.WebBodyDecryptError as e:
            errors.append({"id": rid, "error": e.reason})
        except Exception:                                            # noqa: BLE001
            # One bad row must not cost the caller the others.
            log.exception("bulk read: a row could not be read")
            errors.append({"id": rid, "error": "this record could not be read"})
    return out, errors


def _after(body: BulkReadIn) -> int:
    if not body.cursor:
        return 0
    kind, _, last = body.cursor.partition(":")
    if kind != body.kind or not last.isdigit() or int(last) > bulkops.MAX_ID:
        raise HTTPException(422, "that cursor is not one this call gave for this kind")
    return int(last)


async def read_page(session: AsyncSession, user: User, pr: Project, role: str,
                    body: BulkReadIn) -> tuple[list[bytes], dict]:
    kind: Kind = KINDS[body.kind]
    model = kind.model
    after = _after(body)
    where = [*kind.within([pr.id]), *kind.matching(body.kind, body.where), model.id > after]
    asked: list[int] = []
    if body.ids is not None:
        asked = sorted({i for i in body.ids if i > after or (i <= 0 and not after)})
        where.append(model.id.in_(usable(asked)))
    else:
        where += kind.listed(pr.id)
    ask = _Ask(session, pr, user, role, body)
    found = await ask.all(
        kind.rows(model.id, _weight(body).label("weight")).where(*where)
        .order_by(model.id).limit(body.limit + 1))
    more = len(found) > body.limit
    chosen: list[int] = []
    errors: list[dict] = []
    passed: set[int] = set()
    heavy, cut = 0, False
    for rid, weight in found[:body.limit]:
        if weight > body.max_bytes:
            errors.append({"id": rid, "error": f"{weight} bytes, more than max_bytes: "
                                               "read it on its own"})
        elif chosen and heavy + weight > body.max_bytes:
            more = cut = True
            break
        else:
            chosen.append(rid)
            heavy += weight
        passed.add(rid)
    built = await _READ[body.kind][0](ask, chosen) if chosen else {}
    # What is left needs no database, and a slow reader must not hold one.
    await release(session)
    blobs, failed = await asyncio.to_thread(
        _render, [(i, built[i]) for i in chosen if i in built], body.max_chars)
    last = max(passed, default=None)
    # Every id is answered for once: on the page whose range it falls in.
    gone = {i for i in chosen if i not in built}
    missing = sorted({i for i in asked if (not more or last is None or i <= last)
                      and i not in passed} | (gone if body.ids is not None else set()))
    return list(blobs.values()), {
        "missing": missing, "errors": errors + failed, "has_more": more,
        "next_cursor": f"{body.kind}:{last}" if more else None, "truncated": cut}


@router.post("/read", response_model=BulkReadOut)
async def bulk_read(body: BulkReadIn, request: Request,
                    pr: Project = Depends(require_project("readonly")),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Many records of one kind, by `ids`, by `where`, or every one, in id order.

    Use this instead of reading records one at a time. A page ends at `limit`
    rows or `max_bytes`, whichever is first; `next_cursor` continues it. A long
    text is cut at `max_chars` and named in the row's `cut`. A credential's
    value is never returned; `secret_set` says there is one.

    A POST because a list of ids does not fit in a URL. It changes nothing.
    Answers 429 with Retry-After when too many bulk reads run at once.
    """
    with bulkops.reads.hold(user.id):
        blobs, rest = await read_page(session, user, pr, request.state.role, body)
    return Response(b'{"kind":' + json.dumps(body.kind).encode() + b',"items":['
                    + b",".join(blobs) + b"]," + json.dumps(rest).encode()[1:],
                    media_type="application/json")
