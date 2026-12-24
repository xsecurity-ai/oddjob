"""Table exports as PDF, and CSV or PDF by email.

The rows are the ones on the caller's screen, so this renders and sends what
it is given. What it decides itself is who may send, and whether the address
belongs to someone on the project: a warning the page alone enforced would
not be one.
"""
from __future__ import annotations

import asyncio
import csv
import io
import re
from datetime import UTC, datetime
from itertools import groupby
from typing import Annotated, Literal
from xml.sax.saxutils import escape

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.responses import JSONResponse

from .. import audit
from ..db import get_session
from ..mailer import MailNotConfigured, send_mail
from ..models import ROLE_ORDER, Group, Project, ProjectACL, User, user_groups
from ..security import (
    SITE_ADMIN_GROUP,
    effective_role,
    get_current_user,
    is_site_admin_member,
    visible_project_ids,
)
from .auth import _EMAIL
from .settings import load_all

router = APIRouter(prefix="/api/exports", tags=["exports"])

MAX_ROWS = 50_000
MAX_PDF_ROWS = 5_000
MAX_BODY_BYTES = 32 * 1024 * 1024
#: What mail servers commonly refuse above.
MAX_ATTACHMENT_BYTES = 20 * 1024 * 1024
MAX_COLUMNS = 40
Cell = Annotated[str, StringConstraints(max_length=20_000)]
MIME = {"csv": "text/csv", "pdf": "application/pdf"}


class Table(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    columns: list[Cell] = Field(min_length=1, max_length=MAX_COLUMNS)
    rows: list[Annotated[list[Cell], Field(max_length=MAX_COLUMNS)]] = Field(max_length=MAX_ROWS)


class EmailExport(Table):
    format: Literal["csv", "pdf"]
    to: str = Field(min_length=3, max_length=255)
    project: str | None = None
    #: A log that belongs to no project (the audit trail, proxy attempts that
    #: resolved to nothing): only site admins are on the inside of it.
    site_wide: bool = False
    confirm_external: bool = False


def filename(title: str, ext: str) -> str:
    return (re.sub(r"[^A-Za-z0-9._-]+", "-", title).strip("-.") or "table") + "." + ext


def to_csv(t: Table) -> bytes:
    def safe(v: str) -> str:
        # A cell starting with one of these is a formula to a spreadsheet.
        return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v

    out = io.StringIO()
    w = csv.writer(out, quoting=csv.QUOTE_ALL)
    for row in [t.columns, *t.rows]:
        w.writerow([safe(v) for v in row])
    return out.getvalue().encode("utf-8")


class BodyCap:
    """Refuse an oversized export before it is read. The row, column and cell
    limits each hold while their product is far more than the process has."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if (scope["type"] == "http" and scope["method"] == "POST"
                and scope["path"].startswith("/api/exports/")):
            headers = dict(scope["headers"])
            size = headers.get(b"content-length", b"")
            # Without a declared length there is nothing to hold it to.
            if b"transfer-encoding" in headers or not size.isdigit():
                return await JSONResponse(
                    {"detail": "send a Content-Length"}, 411)(scope, receive, send)
            if int(size) > MAX_BODY_BYTES:
                return await JSONResponse(
                    {"detail": "too much to export at once; filter the table"},
                    413)(scope, receive, send)
        await self.app(scope, receive, send)


def _markup(v: str) -> str:
    """Helvetica stops at Western European: switch font for what it lacks.
    The CID fonts are the reader's own, so nothing is embedded."""
    def font(c: str) -> str | None:
        if "\u1100" <= c <= "\u11ff" or "\u3130" <= c <= "\u318f" or "\uac00" <= c <= "\ud7af":
            return "HYSMyeongJo-Medium"
        try:
            c.encode("cp1252")
        except UnicodeEncodeError:
            return "STSong-Light"
        return None

    out = []
    for name, chars in groupby(v, font):
        text = escape("".join(chars))
        out.append(f'<font name="{name}">{text}</font>' if name else text)
    return "".join(out)


def to_pdf(t: Table) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.cidfonts import UnicodeCIDFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate, TableStyle
    from reportlab.platypus import Table as PdfTable

    if len(t.rows) > MAX_PDF_ROWS:
        raise HTTPException(413, f"a PDF holds up to {MAX_PDF_ROWS} rows; "
                                 "filter the table or export CSV")
    for name in ("STSong-Light", "HYSMyeongJo-Medium"):
        pdfmetrics.registerFont(UnicodeCIDFont(name))
    n = len(t.columns)
    cell = ParagraphStyle("cell", fontName="Helvetica", fontSize=7, leading=8.5)
    head = ParagraphStyle("head", parent=cell, fontName="Helvetica-Bold")
    # A row cannot split across pages, so no cell may outgrow one.
    clip = max(60, 2400 // n)

    def p(v: str, style=cell):
        # Line breaks would add height the clip does not count.
        v = " ".join(v.split())
        v = v if len(v) <= clip else v[:clip] + "…"
        return Paragraph(_markup(v), style)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), title=t.title,
                            leftMargin=24, rightMargin=24, topMargin=24, bottomMargin=24)
    width = (landscape(A4)[0] - 48) / n
    body = [[p(c, head) for c in t.columns]]
    body += [[p(v) for v in (row + [""] * n)[:n]] for row in t.rows]
    table = PdfTable(body, colWidths=[width] * n, repeatRows=1)
    table.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 2),
    ]))
    heading = ParagraphStyle("h", fontName="Helvetica-Bold", fontSize=12, spaceAfter=8)
    stamp = f"{t.title} · {len(t.rows)} rows · {datetime.now(UTC):%Y-%m-%d %H:%M} UTC"
    doc.build([Paragraph(escape(stamp), heading), table])
    return buf.getvalue()


async def _render(t: Table, fmt: str) -> bytes:
    return await asyncio.to_thread(to_pdf if fmt == "pdf" else to_csv, t)


async def _scope(session: AsyncSession, user: User, code: str | None) -> list[Project]:
    """The projects the rows can come from, as far as the caller can see."""
    if code:
        pr = (await session.execute(select(Project).where(
            Project.code == code.upper()))).scalar_one_or_none()
        if pr is None or await effective_role(session, user, pr.id) is None:
            raise HTTPException(404, f"no project {code!r}")
        return [pr]
    ids = await visible_project_ids(session, user)
    stmt = select(Project)
    if ids is not None:
        stmt = stmt.where(Project.id.in_(ids))
    return list((await session.execute(stmt)).scalars().all())


async def _members(session: AsyncSession, projects: list[Project]) -> list[User]:
    """Active accounts with an address and a role on every one of `projects`."""
    admins = select(user_groups.c.user_id).join(
        Group, Group.id == user_groups.c.group_id).where(Group.name == SITE_ADMIN_GROUP)
    stmt = select(User).where(User.is_active.is_(True), User.email.is_not(None), User.email != "")
    if not projects:
        stmt = stmt.where(User.id.in_(admins))
    for pr in projects:
        direct = select(ProjectACL.user_id).where(
            ProjectACL.project_id == pr.id, ProjectACL.user_id.is_not(None))
        grouped = select(user_groups.c.user_id).join(
            ProjectACL, ProjectACL.group_id == user_groups.c.group_id).where(
            ProjectACL.project_id == pr.id)
        stmt = stmt.where(or_(User.id.in_(direct), User.id.in_(grouped), User.id.in_(admins)))
    return list((await session.execute(stmt.order_by(func.lower(User.email)))).scalars().unique())


@router.get("/recipients")
async def recipients(project: str | None = None, site_wide: bool = False,
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    if site_wide and not await is_site_admin_member(session, user.id):
        raise HTTPException(403, "site admin required")
    members = await _members(
        session, [] if site_wide else await _scope(session, user, project))
    return {"items": [{"email": u.email, "name": u.full_name or u.username} for u in members]}


@router.post("/pdf")
async def export_pdf(table: Table, _: User = Depends(get_current_user)):
    return Response(await _render(table, "pdf"), media_type=MIME["pdf"], headers={
        "Content-Disposition": f'attachment; filename="{filename(table.title, "pdf")}"'})


@router.post("/email")
async def export_email(body: EmailExport, request: Request,
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    admin = await is_site_admin_member(session, user.id)
    if body.site_wide and not admin:
        raise HTTPException(403, "site admin required")
    projects = [] if body.site_wide else await _scope(session, user, body.project)
    # Sending puts data in somebody else's inbox through this server's relay:
    # more than reading, so readonly does not carry it.
    if not admin:
        roles = [await effective_role(session, user, p.id) for p in projects]
        if not roles or any(ROLE_ORDER[r] < ROLE_ORDER["user"] for r in roles):
            raise HTTPException(403, "user access is required to email an export")
    to = body.to.strip()
    # One plain address: a comma here would quietly add recipients.
    if not _EMAIL.match(to) or any(c in to for c in ',;<>"\\'):
        raise HTTPException(422, "not an email address")
    external = to.lower() not in {u.email.lower() for u in await _members(session, projects)}
    if external and not body.confirm_external:
        raise HTTPException(409, "external recipient")
    name = filename(body.title, body.format)
    data = await _render(body, body.format)
    if len(data) > MAX_ATTACHMENT_BYTES:
        raise HTTPException(413, "the file is too large to email; filter the table")
    code = projects[0].code if body.project and projects else None
    cfg = await load_all(session)
    sender = user.full_name or user.username
    try:
        await send_mail(cfg, to, f"Oddjob export: {body.title}",
                        f"{sender} sent you the attached export from Oddjob.\n\n"
                        f"{body.title}: {len(body.rows)} rows"
                        + (f", project {code}" if code else "") + ".\n",
                        attachments=[(name, MIME[body.format], data)])
    except MailNotConfigured as e:
        raise HTTPException(503, "email is not configured on this server") from e
    except Exception as e:                       # noqa: BLE001
        raise HTTPException(502, f"the mail server refused it: {type(e).__name__}") from e
    await audit.record(session, "api", "export.email", user=user, project_code=code,
                       ip=request.client.host if request.client else None,
                       detail=f"{name} ({len(body.rows)} rows) to {to}"
                              + (" (not a project member)" if external else ""),
                       commit=True)
    return {"sent": True, "to": to, "external": external}
