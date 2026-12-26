"""The report store: authored Markdown, versioned rules, files, and export.

A report here is written by a person, under a pack's rules, and read by a
customer. That single sentence decides almost every endpoint below:

* **A save never overwrites.** `PUT /{id}` carries `expected_revision` and
  answers 409 when it does not match. Two operators on one draft is the
  normal case, not the exception, and a silent last-writer-wins is how an
  afternoon of editing disappears.
* **Every version is kept.** A save appends a `report_revisions` row; the
  revision list, the diff and restore all read those rows.
* **The rules are pinned, not referenced.** A report stores the pack
  revision it was written under. Upgrading to a newer pack revision is an
  explicit call (`POST /{id}/upgrade`), so an issued report cannot silently
  change what it claims to follow.
* **Signoff and sharing are derived independently.** Decisions are
  append-only events against a revision, not mutable report flags.
* **Nothing leaves with an error in it.** Share and download both run the
  linter and refuse on any `error` finding. A report is not a debug aid; an
  internal hostname in one is a disclosure with a delivery date.

Roles, all through `require_project`:

    readonly   read a report, its revisions, its files; download it
    user       create, save, attach, restore; review and share interactively
    admin      manage project packs, archive, unarchive

Site admins bypass ACLs everywhere else in the app and do here too. Global
packs are the exception: they need the site-admins group, because changing
one applies to every engagement.

Legacy. The retired generator's rows are still in `reports` and are still
listed -- in the Archive tab, and through `GET /legacy` -- but nothing here
writes them. `GET /legacy/{id}/download` serves a stored PDF or DOCX and
says plainly when none was kept. See app/reports/legacy.py.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field, StrictBool
from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from .. import (
    audit,
    reports_skill,  # noqa: F401  (the guide route below uses it)
)
from ..db import get_session
from ..events import broker
from ..models import (
    Project,
    Report,
    ReportBlob,
    ReportEvent,
    ReportFile,
    ReportPack,
    ReportPackRevision,
    ReportRevision,
    ReportRevisionTarget,
    Target,
    User,
)
from ..reports import blobs, legacy, lint, packs, pdf, zipbundle
from ..security import effective_role, get_current_user, require_project
from ..targetshare import in_project
from . import reports_packs  # noqa: F401  (its router is mounted below)

router = APIRouter(prefix="/api/reports", tags=["reports"])
router.include_router(reports_packs.router)

#: How long one report's markdown may be. Well past any real finding and
#: short of the point where a mistake makes every list query slow: the body
#: is never loaded by a list, but it is loaded by a save and by a download.
MAX_MARKDOWN = 512 * 1024
MAX_TITLE = 300
Severity = Literal["critical", "high", "medium", "low", "info"]
TargetId = Annotated[int, Field(strict=True, ge=1, le=2_147_483_647)]

#: The channel the UI listens on. One SSE kind for the whole feature: a
#: report, a pack or an attachment changing are all "reports changed".
SSE_KIND = "reports"


# ------------------------------------------------------------------ output
class FileOut(BaseModel):
    id: int
    path: str
    kind: str
    mime: str
    size: int
    caption: str | None = None
    sha256: str
    #: "encrypted" or "plain". Said on every file, because "the blobs are
    #: encrypted" is a claim an operator will rely on and this is the only
    #: honest way to make it: per file, from the row.
    storage: str


class AttachedFileOut(FileOut):
    revision: int


class RevisionOut(BaseModel):
    id: int
    revision: int
    title: str
    sha256: str
    pack_revision_id: int | None = None
    pack_name: str | None = None
    author: str | None = None
    source: str
    change_note: str | None = None
    created_at: datetime
    files: list[FileOut] = []


class EventOut(BaseModel):
    id: int
    kind: str
    revision: int | None = None
    actor: str | None = None
    recipient: str | None = None
    channel: str | None = None
    at: datetime
    detail: str | None = None


class ReportTargetOut(BaseModel):
    id: int | None
    label: str


class ReportOut(BaseModel):
    id: int
    project_code: str
    title: str
    number: int | None = None
    position: int | None = None
    severity: Severity | None = None
    targets: list[ReportTargetOut] = []
    revision: int
    #: "" | "shared" | "changed" -- see `share_state`. Never a stored column.
    share_state: str
    shared_with_customer: bool = False
    approved: bool = False
    review_state: Literal["pending", "approved", "revoked"] = "pending"
    reviewed_by: str | None = None
    reviewed_at: datetime | None = None
    pack_revision_id: int | None = None
    pack_name: str | None = None
    author: str | None = None
    created_by: str | None = None
    created_at: datetime
    updated_at: datetime
    archived_at: datetime | None = None
    files: int = 0
    characters: int = 0
    #: The last lint result, so the table can say "2 errors" without the
    #: browser running the linter over 40 documents to find out.
    lint_errors: int = 0
    lint_warnings: int = 0
    lint_checked_at: datetime | None = None
    last_shared_at: datetime | None = None
    legacy: bool = False


class ReportDetail(ReportOut):
    markdown: str
    lint: dict
    files_detail: list[FileOut] = []


class CreateReport(BaseModel):
    title: str = Field(min_length=1, max_length=MAX_TITLE)
    #: A pack revision id, as the packs tab and the starter list hand out.
    #: Required: a report with no rules is a report nobody can check.
    pack_revision_id: int | None = None
    markdown: str = ""
    severity: Severity | None = None
    target_ids: list[TargetId] = Field(min_length=1, max_length=100)


class SaveReport(BaseModel):
    #: The revision the caller last saw. Absent means "I do not know what I
    #: am overwriting", which is refused rather than guessed.
    expected_revision: int
    title: str | None = Field(None, max_length=MAX_TITLE)
    markdown: str | None = None
    change_note: str | None = Field(None, max_length=2000)
    severity: Severity | None = None
    target_ids: list[TargetId] | None = Field(None, min_length=1, max_length=100)


class MoveReport(BaseModel):
    position: int = Field(ge=1, le=2_147_483_647)


class ReviewReport(BaseModel):
    expected_revision: int = Field(ge=1)
    approved: StrictBool


class ShareReport(BaseModel):
    recipient: str | None = Field(None, min_length=1, max_length=200)
    channel: str = Field("email", max_length=40)
    note: str | None = Field(None, max_length=2000)
    expected_revision: int | None = Field(None, ge=1)
    shared: StrictBool = True


class AttachmentIn(BaseModel):
    revision: int
    caption: str | None = Field(None, max_length=500)


class DownloadIn(BaseModel):
    #: Optional AES-256. Used for this request and dropped; never stored,
    #: never logged. Sent in the body so it is not in a URL that ends up in
    #: an access log or a browser history.
    password: str | None = None


# ---------------------------------------------------------------- helpers
def _name(user: User | None) -> str | None:
    if user is None:
        return None
    return user.full_name or user.username


def _blob_storage(b: ReportBlob) -> str:
    return "encrypted" if b.key_version is not None else "plain"


def _file_out(f: ReportFile, b: ReportBlob) -> FileOut:
    return FileOut(id=f.id, path=f.path, kind=f.kind, mime=b.mime, size=b.size,
                   caption=f.caption, sha256=b.sha256, storage=_blob_storage(b))


async def _origin(session: AsyncSession) -> list[str]:
    """This deployment's own base URL and extra origins.

    Linted against by name, so a draft pasted with a link to our own tool
    is an error even when the address is public and the generic
    private-address rules would not fire.
    """
    from .settings import load_all
    cfg = await load_all(session)
    out = []
    for key in ("site.base_url", "site.extra_origins"):
        v = cfg.get(key)
        if isinstance(v, str) and v.strip():
            out += [x.strip() for x in v.replace(",", " ").split() if x.strip()]
    return out


async def _lint_report(session: AsyncSession, report: Report,
                       markdown: str, title: str,
                       files: list[tuple[str, str | None]],
                       required: list[str]) -> dict:
    """The whole lint, as the API reports it."""
    origins = await _origin(session)

    def run() -> dict:
        findings = lint.lint_markdown(
            markdown, paths=[p for p, _ in files], internal_origins=origins)
        findings += lint.lint_sections(markdown, required)
        findings += lint.lint_files(files)
        findings += lint.lint_markdown(title, internal_origins=origins)
        return lint.summarize(findings)

    # Off the event loop: a large draft must not stall everybody else.
    return await asyncio.to_thread(run)


async def _current_revision(session: AsyncSession, report: Report) -> ReportRevision | None:
    if report.revision <= 0:
        return None
    return (await session.execute(
        select(ReportRevision)
        .where(ReportRevision.report_id == report.id,
               ReportRevision.revision == report.revision))).scalar_one_or_none()


async def _copy_files(session: AsyncSession, source_id: int, target_id: int,
                      *, exclude_id: int | None = None) -> None:
    stmt = select(ReportFile).where(ReportFile.revision_id == source_id)
    if exclude_id is not None:
        stmt = stmt.where(ReportFile.id != exclude_id)
    for f in (await session.execute(stmt)).scalars():
        session.add(ReportFile(revision_id=target_id, blob_id=f.blob_id,
                               path=f.path, kind=f.kind, caption=f.caption,
                               position=f.position, created_at=f.created_at))


async def _allocate_number(session: AsyncSession, project: Project) -> int:
    # Serialize only creation within one project. The counter survives deletion.
    # Agent tools can carry a detached project from the conversation session.
    current = (await session.execute(select(Project).where(Project.id == project.id)
               .with_for_update().execution_options(populate_existing=True))).scalar_one()
    number = current.next_report_number
    current.next_report_number = number + 1
    return number


async def _target_labels(session: AsyncSession, project_id: int,
                         ids: list[int]) -> list[tuple[int, str]]:
    ids = list(dict.fromkeys(ids))
    rows = dict((await session.execute(select(Target.id, Target.host).where(
        Target.id.in_(ids), in_project(project_id)))).all())
    if len(rows) != len(ids):
        raise HTTPException(404, "one or more targets were not found in this project")
    return [(i, rows[i]) for i in ids]


async def _targets_for(session: AsyncSession, revision_id: int) -> list[ReportTargetOut]:
    rows = (await session.execute(select(ReportRevisionTarget).where(
        ReportRevisionTarget.revision_id == revision_id).order_by(ReportRevisionTarget.id)
    )).scalars().all()
    return [ReportTargetOut(id=row.target_id, label=row.label) for row in rows]


def _add_targets(session: AsyncSession, revision_id: int,
                 targets: list[tuple[int | None, str]]) -> None:
    session.add_all([ReportRevisionTarget(revision_id=revision_id, target_id=i, label=label)
                     for i, label in targets])


async def _copy_targets(session: AsyncSession, source: int, dest: int) -> None:
    _add_targets(session, dest, [(r.id, r.label) for r in await _targets_for(session, source)])


async def _revise_snapshot(session: AsyncSession, report: Report, current: ReportRevision,
                           user: User, note: str, *, exclude_id: int | None = None
                           ) -> ReportRevision:
    """Append the same text with the report's pin and a copy of its files."""
    report.revision += 1
    revision = ReportRevision(
        report_id=report.id, revision=report.revision, title=current.title,
        markdown=current.markdown, sha256=current.sha256,
        severity=current.severity,
        pack_revision_id=report.pack_revision_id, author=_name(user),
        source="edit", change_note=note)
    session.add(revision)
    await session.flush()
    await _copy_files(session, current.id, revision.id, exclude_id=exclude_id)
    await _copy_targets(session, current.id, revision.id)
    await session.flush()
    return revision


async def _files_for(session: AsyncSession, revision_ids: list[int]) -> dict[int, list[ReportFile]]:
    if not revision_ids:
        return {}
    rows = (await session.execute(
        select(ReportFile, ReportBlob)
        .join(ReportBlob, ReportBlob.id == ReportFile.blob_id)
        .where(ReportFile.revision_id.in_(revision_ids))
        .order_by(ReportFile.position, ReportFile.id))).all()
    out: dict[int, list[ReportFile]] = {}
    for f, b in rows:
        out.setdefault(f.revision_id, []).append((f, b))   # type: ignore[arg-type]
    return out


async def _decision_events(session: AsyncSession, reports: list[Report]
                           ) -> dict[int, dict[tuple[int, str], ReportEvent]]:
    """Newest event per revision and kind, fetched together for a list page."""
    if not reports:
        return {}
    heads = {r.id: r.revision for r in reports}
    rows = (await session.execute(
        select(ReportEvent)
        .where(ReportEvent.report_id.in_(heads), ReportEvent.revision.is_not(None),
               ReportEvent.kind.in_(("share", "unshare", "approve", "revoke")))
        .distinct(ReportEvent.report_id, ReportEvent.revision, ReportEvent.kind)
        .order_by(ReportEvent.report_id, ReportEvent.revision, ReportEvent.kind,
                  ReportEvent.at.desc(), ReportEvent.id.desc()))).scalars().all()
    newest: dict[int, dict[tuple[int, str], ReportEvent]] = {}
    for e in rows:
        if e.revision is not None and e.revision <= heads[e.report_id]:
            newest.setdefault(e.report_id, {})[e.revision, e.kind] = e
    return newest


def _latest(first: ReportEvent | None, second: ReportEvent | None) -> ReportEvent | None:
    return max((e for e in (first, second) if e is not None),
               key=lambda e: (e.at, e.id), default=None)


def share_state(report: Report, decision: ReportEvent | None) -> str:
    """Not marked shared / current revision shared / older revision shared."""
    if decision is None or decision.kind != "share":
        return ""
    if decision.revision != report.revision:
        return "changed"
    return "shared"


async def _pack_names(session: AsyncSession, revision_ids: list[int]) -> dict[int, str]:
    ids = [r for r in revision_ids if r]
    if not ids:
        return {}
    rows = (await session.execute(
        select(ReportPackRevision.id, ReportPack.name)
        .join(ReportPack, ReportPack.id == ReportPackRevision.pack_id)
        .where(ReportPackRevision.id.in_(ids)))).all()
    return dict(rows)


async def _out(session: AsyncSession, report: Report, code: str,
               user: User | None, decisions: dict[tuple[int, str], ReportEvent] | None = None,
               pack_name: str | None = None) -> ReportOut:
    rev = (await session.execute(select(
        ReportRevision.id, ReportRevision.author, ReportRevision.severity,
        func.length(ReportRevision.markdown).label("characters")).where(
        ReportRevision.report_id == report.id, ReportRevision.revision == report.revision)
    )).one_or_none() if report.revision else None
    file_count = await session.scalar(select(func.count(ReportFile.id)).where(
        ReportFile.revision_id == rev.id)) if rev else 0
    names = {}
    if report.pack_revision_id and pack_name is None:
        names = await _pack_names(session, [report.pack_revision_id])
        pack_name = names.get(report.pack_revision_id)
    if decisions is None:
        decisions = (await _decision_events(session, [report])).get(report.id, {})
    last_share = active_share = None
    for (revision, kind), event in decisions.items():
        if kind == "share":
            last_share = _latest(last_share, event)
            if _latest(event, decisions.get((revision, "unshare"))) is event:
                active_share = _latest(active_share, event)
    sharing = share_state(report, active_share)
    review = _latest(decisions.get((report.revision, "approve")),
                     decisions.get((report.revision, "revoke")))
    approved = review is not None and review.kind == "approve"
    summary = _lint_cache(report)
    author = None
    if rev is not None:
        author = rev.author
    return ReportOut(
        id=report.id, project_code=code, title=report.title,
        number=report.number, position=report.position, severity=rev.severity if rev else None,
        targets=await _targets_for(session, rev.id) if rev else [],
        revision=report.revision, share_state=sharing,
        shared_with_customer=sharing == "shared",
        last_shared_at=last_share.at if last_share else None,
        approved=approved,
        review_state="approved" if approved else "revoked" if review else "pending",
        reviewed_by=review.actor if review else None,
        reviewed_at=review.at if review else None,
        pack_revision_id=report.pack_revision_id, pack_name=pack_name,
        author=author, created_by=_name(user),
        created_at=report.created_at, updated_at=report.updated_at,
        archived_at=report.archived_at, files=file_count or 0,
        characters=rev.characters if rev else 0,
        lint_errors=int(summary.get("errors", 0)),
        lint_warnings=int(summary.get("warnings", 0)),
        lint_checked_at=_lint_when(report),
    )


def _lint_cache(report: Report) -> dict:
    """The stored summary of the last lint of the CURRENT revision.

    Kept on `reports.summary` -- the retired generator's column, which the
    new store reuses for exactly this and sets nowhere else. It is a cache
    of a pure function over rows that never change, so a stale value can
    only be one computed for a different revision, which is why the
    revision number travels in it.
    """
    if not report.summary:
        return {}
    try:
        d = json.loads(report.summary)
    except ValueError:
        return {}
    if not isinstance(d, dict) or d.get("revision") != report.revision:
        return {}
    return d


def _lint_when(report: Report) -> datetime | None:
    d = _lint_cache(report)
    v = d.get("checked_at")
    if not v:
        return None
    try:
        return datetime.fromisoformat(v)
    except ValueError:
        return None


def _store_lint(report: Report, summary: dict) -> None:
    report.summary = json.dumps({
        "revision": report.revision, "errors": summary.get("errors", 0),
        "warnings": summary.get("warnings", 0),
        "ok": summary.get("ok", True),
        "checked_at": datetime.now(UTC).isoformat(),
    })


async def _required_sections(session: AsyncSession,
                             pack_revision_id: int | None) -> list[str]:
    if not pack_revision_id:
        return []
    row = await session.get(ReportPackRevision, pack_revision_id)
    if row is None or not isinstance(row.manifest, dict):
        return []
    return [str(s) for s in (row.manifest.get("required_sections") or [])]


async def _file_texts(session: AsyncSession, revision_id: int | None):
    """(path, text-or-None) for linting, plus the full rows for the response."""
    if revision_id is None:
        return [], []
    rows = (await session.execute(
        select(ReportFile, ReportBlob)
        .join(ReportBlob, ReportBlob.id == ReportFile.blob_id)
        .where(ReportFile.revision_id == revision_id)
        .order_by(ReportFile.position, ReportFile.id))).all()
    texts, full = [], []
    for f, b in rows:
        text = None
        if b.key_version is None and not b.mime.startswith(("image/", "application/pdf")) \
                and b.size <= 256 * 1024:
            text = b.ciphertext.decode("utf-8", "replace")
        texts.append((f.path, text))
        full.append((f, b))
    return texts, full


async def _lint_snapshot(session: AsyncSession, report: Report, rev: ReportRevision) -> dict:
    files_text, _ = await _file_texts(session, rev.id)
    return await _lint_report(session, report, rev.markdown, rev.title, files_text,
                              await _required_sections(session, rev.pack_revision_id))


async def _event(session: AsyncSession, report: Report, kind: str,
                 user: User | None, *, revision: int | None = None,
                 actor: str | None = None, recipient: str | None = None,
                 channel: str | None = None, detail: str | None = None) -> None:
    session.add(ReportEvent(
        report_id=report.id, kind=kind,
        revision=revision if revision is not None else report.revision,
        actor=actor or _name(user), recipient=recipient, channel=channel,
        at=datetime.now(UTC), detail=detail))


async def _audit(session: AsyncSession, user: User, action: str, report: Report,
                 code: str, detail: str | None = None) -> None:
    """One line in the site audit trail for a mutation. Joins the commit."""
    await audit.record(session, "reports", action, user=user, project_code=code,
                       detail=detail or f"report {report.id}")


async def _publish(action: str, code: str | None, report_id: int | None = None) -> None:
    await broker.publish(SSE_KIND, action=action, id=report_id, project=code)


async def _interactive_user(request: Request,
                            user: User = Depends(get_current_user)) -> User:
    """Use the credential authenticated by get_current_user, not its owner."""
    if getattr(request.state, "api_key_name", None) is not None:
        raise HTTPException(403, "an interactive session is required")
    return user


async def _project_for_report(session: AsyncSession, user: User, role: str,
                              report_id: int, *, lock: bool = False) -> tuple[Report, Project]:
    """Resolve a report by id and assert the caller's role on ITS project.

    Routes addressed by report id rather than by `?project=` need this: the
    ACL lives on the project, and a report id is guessable, so without it a
    readonly member of one engagement could read another's.
    """
    report = await session.get(Report, report_id)
    if report is None:
        raise HTTPException(404, "no such report")
    project = await session.get(Project, report.project_id)
    if project is None:
        raise HTTPException(404, "no such report")
    got = await effective_role(session, user, project.id)
    if got is None:
        raise HTTPException(404, "no such report")
    from ..models import ROLE_ORDER
    if ROLE_ORDER[got] < ROLE_ORDER[role]:
        raise HTTPException(403, f"{role} required on {project.code}; you have {got}")
    if lock:
        # Read the revision again after serializing writers so a stale save
        # returns 409 rather than racing the unique revision constraint.
        await session.refresh(report, with_for_update=True)
    return report, project


def _legacy_guard(report: Report) -> None:
    """A generated row cannot be edited by the store -- say so plainly."""
    if legacy.is_legacy(report):
        raise HTTPException(
            409, "this is a report from the retired generator. It is kept for "
                 "reference and cannot be edited; author a new report instead.")


def _slug_of(title: str) -> str:
    return packs.slug(title)


def _zip_name(project: Project, report: Report) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", report.title or "report").strip("-")
    stem = stem[:80] or "report"
    return f"{project.code}-{stem}-r{report.revision}.zip"


async def _zip_entries(session: AsyncSession, report: Report,
                       revision: ReportRevision) -> list[zipbundle.Entry]:
    """report.md, images/, evidence/, companion/ -- the whole deliverable."""
    head = revision.markdown
    if not head.startswith("# "):
        head = f"# {revision.title}\n\n{head}"
    entries = [zipbundle.Entry("report.md", head.encode("utf-8"),
                               revision.created_at.timestamp())]
    rows = (await session.execute(
        select(ReportFile, ReportBlob)
        .join(ReportBlob, ReportBlob.id == ReportFile.blob_id)
        .where(ReportFile.revision_id == revision.id)
        .order_by(ReportFile.kind, ReportFile.position, ReportFile.id))).all()
    for f, b in rows:
        try:
            data = blobs.open_sealed(b.ciphertext, b.nonce, b.key_version)
        except blobs.UploadRefused as e:
            # One unreadable attachment must not cost the customer the whole
            # pack; but it must not vanish silently either. A file saying
            # why travels in its place.
            data = (f"Attachment unavailable: {e}\n").encode()
        entries.append(zipbundle.Entry(f.path, data, f.created_at.timestamp()))
    return entries



@router.get("/guide")
async def guide(_: User = Depends(get_current_user)):
    """The authoring skill, in full.

    The same text the agent is given, served here so an operator can read
    the rules their report is being held to. It is a document, not a
    configuration: a project's own rules live in its pack.
    """
    return {"skill": "oddjob-reports", "instructions": reports_skill.read()}


@router.get("/blob-storage")
async def blob_storage(_: User = Depends(get_current_user)):
    """Whether attachments are encrypted at rest, and with what.

    Answered from the live key rather than from a setting somebody once
    typed: if `ODDJOB_REPORT_KEY` is set the blobs are AES-256-GCM, and if
    it is not they are stored plain. An operator who believes screenshots
    are encrypted when they are not is the problem this endpoint exists to
    prevent.
    """
    try:
        got = blobs.blob_key()
    except RuntimeError as e:
        return {"encrypted": False, "configured": False, "error": str(e)}
    return {
        "encrypted": got is not None,
        "configured": got is not None,
        "key_version": got[1] if got else None,
        "max_upload_bytes": blobs.MAX_UPLOAD_BYTES,
        "note": ("attachments are stored AES-256-GCM encrypted with the configured "
                 "blob key" if got else
                 "no blob key is configured, so attachments are stored PLAIN in the "
                 "database. Set ODDJOB_REPORT_KEY (32 bytes, hex or base64) or the "
                 "report.blob_key setting, and existing files stay readable only "
                 "under the key that sealed them."),
    }


# ============================================================ reports: list
@router.get("", response_model=list[ReportOut])
async def list_reports(archived: bool = Query(False),
                       pr: Project = Depends(require_project("readonly")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """The reports table, or the archive, but never both under one query.

    Nothing here loads a report's markdown. The list is a table of titles,
    dates and counts; a report body can be half a megabyte and loading forty
    of them to show forty titles is how a page stops answering.
    """
    stmt = select(Report).where(Report.project_id == pr.id)
    stmt = (stmt.where(Report.archived_at.is_not(None)) if archived
            else stmt.where(Report.archived_at.is_(None)))
    # A generated row has no revisions. It belongs to the archive whatever
    # its `archived_at` says, because the whole thing is history.
    reports = (await session.execute(stmt.order_by(Report.position, Report.id))).scalars().all()
    authored = [r for r in reports if not legacy.is_legacy(r)]
    decisions = await _decision_events(session, authored)
    pack_names = await _pack_names(session, [r.pack_revision_id for r in authored
                                             if r.pack_revision_id])
    creators = {u.id: u for u in (await session.execute(select(User).where(
        User.id.in_([r.created_by for r in authored if r.created_by])))).scalars()}
    out = []
    for r in authored:
        out.append(await _out(session, r, pr.code, creators.get(r.created_by),
                              decisions.get(r.id, {}), pack_names.get(r.pack_revision_id or 0)))
    return out


@router.post("", response_model=ReportDetail, status_code=201)
async def create_report(body: CreateReport,
                        pr: Project = Depends(require_project("user")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Start a report, pinned to a pack revision.

    The pack is required in practice: `pack_revision_id` may be omitted only
    when the project has exactly one pack, so the common case is one call and
    the ambiguous case is refused rather than guessed.
    """
    title = body.title.strip()
    if not title:
        raise HTTPException(422, "a report needs a title")
    if body.markdown and len(body.markdown) > MAX_MARKDOWN:
        raise HTTPException(413, f"the draft is larger than {MAX_MARKDOWN // 1024} KB")
    pack_revision_id = body.pack_revision_id
    if pack_revision_id is None:
        pack_revision_id = await _default_pack_revision(session, pr.id)
        if pack_revision_id is None:
            raise HTTPException(
                422, "choose a report type: this project has none to default to, "
                     "so clone a starter in Report types first")
    pack_rev = await _project_pack_revision(session, pr.id, pack_revision_id)
    targets = await _target_labels(session, pr.id, body.target_ids)
    report = await _insert_report(
        session, pr, user, title=title, markdown=body.markdown or "",
        severity=body.severity, pack_rev=pack_rev, targets=targets)
    await session.commit()
    await session.refresh(report)
    await _publish("create", pr.code, report.id)
    return await _detail(session, report, pr, user)


async def _insert_report(session: AsyncSession, pr: Project, user: User, *, title: str,
                         markdown: str, severity: str | None, pack_rev: ReportPackRevision,
                         targets: list[tuple[int, str]]) -> Report:
    """Add one authored report and its first revision. The caller commits."""
    number = await _allocate_number(session, pr)
    report = Report(project_id=pr.id, title=title, slug=_slug_of(title),
                    revision=0, pack_revision_id=pack_rev.id, created_by=user.id,
                    number=number, position=number)
    session.add(report)
    await session.flush()
    revision = ReportRevision(
        report_id=report.id, revision=1, title=title, markdown=markdown,
        severity=severity, sha256=hashlib.sha256(markdown.encode()).hexdigest(),
        pack_revision_id=pack_rev.id, author=_name(user), source="create",
        change_note="created")
    session.add(revision)
    report.revision = 1
    await session.flush()
    _add_targets(session, revision.id, targets)
    await _event(session, report, "create", user, revision=1)
    required = [str(s) for s in (pack_rev.manifest.get("required_sections") or [])]
    summary = await _lint_report(session, report, markdown, title, [], required)
    _store_lint(report, summary)
    await _audit(session, user, "report.create", report, pr.code,
                 f"{title!r} under pack revision {pack_rev.id}")
    return report


async def _default_pack_revision(session: AsyncSession, project_id: int) -> int | None:
    """The newest revision of the project's newest usable pack, if unique."""
    rows = (await session.execute(
        select(ReportPack).where(ReportPack.project_id == project_id,
                                 ReportPack.archived_at.is_(None))
        .order_by(ReportPack.builtin.desc(), ReportPack.id))).scalars().all()
    if len(rows) != 1:
        return None
    rev = (await session.execute(
        select(ReportPackRevision.id)
        .where(ReportPackRevision.pack_id == rows[0].id)
        .order_by(ReportPackRevision.revision.desc()).limit(1))).scalar_one_or_none()
    return rev


async def _project_pack_revision(session: AsyncSession, project_id: int,
                                 pack_revision_id: int) -> ReportPackRevision:
    """A pack revision the project may use: its own, or a built-in starter.

    A GLOBAL pack (project_id NULL) is site-admin territory: it is shared by
    every engagement, so a project may WRITE under a global starter but may
    not edit it. Only the built-in starters are global, and only admins can
    create others, so "global" here means "a starter" in practice.
    """
    rev = await session.get(ReportPackRevision, pack_revision_id)
    if rev is None:
        raise HTTPException(404, "no such report type revision")
    pack = await session.get(ReportPack, rev.pack_id, with_for_update=True)
    if pack is None or pack.archived_at is not None:
        raise HTTPException(404, "no such report type revision")
    if pack.project_id is not None and pack.project_id != project_id:
        raise HTTPException(404, "no such report type revision")
    if pack.project_id is None and not pack.builtin:
        raise HTTPException(404, "no such report type revision")
    return rev


async def _detail(session: AsyncSession, report: Report, pr: Project,
                  user: User) -> ReportDetail:
    rev = await _current_revision(session, report)
    markdown = rev.markdown if rev else ""
    files_text, files_full = await _file_texts(session, rev.id if rev else None)
    required = await _required_sections(session, report.pack_revision_id)
    summary = await _lint_report(session, report, markdown, report.title, files_text,
                                 required)
    pack_names = await _pack_names(session, [report.pack_revision_id or 0])
    creator = await session.get(User, report.created_by) if report.created_by else None
    out = await _out(session, report, pr.code, creator,
                     pack_name=pack_names.get(report.pack_revision_id or 0))
    return ReportDetail(
        **out.model_dump(), markdown=markdown, lint=summary,
        files_detail=[_file_out(f, b) for f, b in files_full])


# ============================================================ reports: read
@router.get("/activity", response_model=list[EventOut])
async def project_activity(limit: int = Query(60, ge=1, le=500),
                           pr: Project = Depends(require_project("readonly")),
                           session: AsyncSession = Depends(get_session)):
    """Recent events across the engagement's reports, for the Overview tab."""
    rows = (await session.execute(
        select(ReportEvent, Report.title)
        .join(Report, Report.id == ReportEvent.report_id)
        .where(Report.project_id == pr.id)
        .order_by(ReportEvent.at.desc(), ReportEvent.id.desc())
        .limit(limit))).all()
    return [EventOut(id=e.id, kind=e.kind, revision=e.revision, actor=e.actor,
                     recipient=e.recipient, channel=e.channel, at=e.at,
                     detail=e.detail) for e, _t in rows]


@router.get("/legacy", response_model=list[dict])
async def list_legacy(pr: Project = Depends(require_project("readonly")),
                      session: AsyncSession = Depends(get_session)):
    """Reports the retired generator produced, read-only.

    Kept because they are deliverables somebody sent. They cannot be
    edited, and a missing render cannot be rebuilt -- see app/reports/legacy.py.
    """
    return await legacy.list_legacy(session, pr.id)


@router.get("/legacy/{report_id}/download")
async def legacy_download(report_id: int, format: str = Query("pdf"),
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    report, pr = await _project_for_report(session, user, "readonly", report_id)
    fmt = (format or "pdf").lower()
    if fmt not in legacy.MEDIA_TYPE:
        raise HTTPException(422, "format must be pdf or docx")
    data = await legacy.rendered(session, report.id, fmt)
    if data is None:
        raise HTTPException(409, legacy.NO_RENDER)
    await _event(session, report, "download", user, detail=f"legacy {fmt}")
    await session.commit()
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", report.title or "report").strip("-")
    return Response(content=data, media_type=legacy.MEDIA_TYPE[fmt],
                    headers={"Content-Disposition":
                             f'attachment; filename="{stem}-{report.id}.{fmt}"'})


@router.get("/{report_id}", response_model=ReportDetail)
async def read_report(report_id: int,
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    report, pr = await _project_for_report(session, user, "readonly", report_id)
    if legacy.is_legacy(report) and report.revision == 0:
        # A generated row read through this route is empty by construction
        # -- tell the caller where its content actually is.
        raise HTTPException(
            409, "this is a report from the retired generator; read it with "
                 "/api/reports/legacy and download a stored PDF or DOCX from "
                 "/api/reports/legacy/{id}/download")
    return await _detail(session, report, pr, user)


@router.put("/{report_id}", response_model=ReportDetail)
async def save_report(report_id: int, body: SaveReport,
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Append a new revision. Refuses a save built on a stale one (409).

    The editor carries an expected revision; writers serialize only for
    the duration of the save request.
    """
    report, pr = await _project_for_report(session, user, "user", report_id, lock=True)
    _legacy_guard(report)
    if body.expected_revision != report.revision:
        raise HTTPException(409, {
            "error": "this report has changed since you opened it",
            "expected_revision": body.expected_revision,
            "current_revision": report.revision,
            "hint": "reload the report to see the newest revision, or restore "
                    "the one you were editing from the history",
        })
    current = await _current_revision(session, report)
    if current is None:
        raise HTTPException(409, "this report has no revision to extend")
    title = report.title if body.title is None else body.title.strip()
    if not title:
        raise HTTPException(422, "a report needs a title")
    markdown = current.markdown if body.markdown is None else body.markdown
    if len(markdown) > MAX_MARKDOWN:
        raise HTTPException(413, f"the document is larger than {MAX_MARKDOWN // 1024} KB")
    # A tool can catch a rejected edit and reuse its session. Validate all supplied
    # targets before adding a revision or changing the report in that session.
    targets = (await _target_labels(session, pr.id, body.target_ids)
               if body.target_ids is not None else None)
    n = report.revision + 1
    revision = ReportRevision(
        report_id=report.id, revision=n, title=title, markdown=markdown,
        severity=body.severity if "severity" in body.model_fields_set else current.severity,
        sha256=hashlib.sha256(markdown.encode()).hexdigest(),
        pack_revision_id=report.pack_revision_id, author=_name(user),
        source="edit", change_note=(body.change_note or "").strip() or None)
    session.add(revision)
    report.revision = n
    report.title = title
    await session.flush()
    # Attachments follow the document. A screenshot added before this save
    # must still be in the zip after it, so each file row is COPIED onto the
    # new revision -- they share the blob, so this costs one row each.
    await _copy_files(session, current.id, revision.id)
    if targets is None:
        await _copy_targets(session, current.id, revision.id)
    else:
        _add_targets(session, revision.id, targets)
    await session.flush()
    files_text, _ = await _file_texts(session, revision.id)
    summary = await _lint_report(session, report, markdown, title, files_text,
                                 await _required_sections(session, report.pack_revision_id))
    _store_lint(report, summary)
    await _event(session, report, "edit", user, revision=n,
                 detail=body.change_note or None)
    await _audit(session, user, "report.save", report, pr.code,
                 f"revision {n}")
    await session.commit()
    await session.refresh(report)
    await _publish("edit", pr.code, report.id)
    return await _detail(session, report, pr, user)


@router.post("/{report_id}/move", response_model=ReportOut)
async def move_report(report_id: int, body: MoveReport,
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Reorder working reports without modifying a reviewed deliverable."""
    report, pr = await _project_for_report(session, user, "user", report_id)
    _legacy_guard(report)
    await session.refresh(pr, attribute_names=["next_report_number"], with_for_update=True)
    rows = (await session.execute(select(Report).where(
        Report.project_id == pr.id, Report.archived_at.is_(None), Report.revision > 0)
        .order_by(Report.position, Report.id).with_for_update())).scalars().all()
    if report not in rows:
        raise HTTPException(409, "archived reports cannot be reordered")
    rows.remove(report)
    rows.insert(min(body.position - 1, len(rows)), report)
    for i, item in enumerate(rows, 1):
        item.position = i
    await _audit(session, user, "report.move", report, pr.code)
    await session.commit()
    await _publish("move", pr.code, report.id)
    creator = await session.get(User, report.created_by) if report.created_by else None
    return await _out(session, report, pr.code, creator)


@router.get("/{report_id}/revisions", response_model=list[RevisionOut])
async def list_revisions(report_id: int,
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Metadata for every revision, newest first. Never the bodies.

    Forty revisions of a half-megabyte document is twenty megabytes; the
    diff endpoint loads the two it needs.
    """
    report, _pr = await _project_for_report(session, user, "readonly", report_id)
    rows = (await session.execute(
        select(ReportRevision).where(ReportRevision.report_id == report.id)
        .order_by(ReportRevision.revision.desc()))).scalars().all()
    names = await _pack_names(session, [r.pack_revision_id or 0 for r in rows])
    files = await _files_for(session, [r.id for r in rows])
    out = []
    for r in rows:
        out.append(RevisionOut(
            id=r.id, revision=r.revision, title=r.title, sha256=r.sha256,
            pack_revision_id=r.pack_revision_id,
            pack_name=names.get(r.pack_revision_id or 0), author=r.author,
            source=r.source, change_note=r.change_note, created_at=r.created_at,
            files=[_file_out(f, b) for f, b in files.get(r.id, [])]))
    return out


@router.get("/{report_id}/revisions/{revision}")
async def read_snapshot(report_id: int, revision: int,
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    report, _pr = await _project_for_report(session, user, "readonly", report_id)
    row = (await session.execute(
        select(ReportRevision).where(ReportRevision.report_id == report.id,
                                     ReportRevision.revision == revision))).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "no such revision")
    files_text, files_full = await _file_texts(session, row.id)
    return {"revision": row.revision, "title": row.title, "markdown": row.markdown,
            "severity": row.severity, "targets": await _targets_for(session, row.id),
            "sha256": row.sha256, "author": row.author, "source": row.source,
            "change_note": row.change_note, "created_at": row.created_at,
            "pack_revision_id": row.pack_revision_id,
            "files": [_file_out(f, b) for f, b in files_full]}


@router.post("/{report_id}/restore", response_model=ReportDetail)
async def restore_revision(report_id: int, revision: int = Query(...),
                           expected_revision: int = Query(...),
                           user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    """Make an old revision the new one. Never a rewind.

    A restore APPENDS. Moving the head back would make every later revision
    unreachable and turn "what did we send them in March" into a question
    with no answer.
    """
    report, pr = await _project_for_report(session, user, "user", report_id, lock=True)
    _legacy_guard(report)
    if expected_revision != report.revision:
        raise HTTPException(409, {
            "error": "this report has changed since you opened it",
            "expected_revision": expected_revision,
            "current_revision": report.revision})
    src = (await session.execute(
        select(ReportRevision).where(ReportRevision.report_id == report.id,
                                     ReportRevision.revision == revision))).scalar_one_or_none()
    if src is None:
        raise HTTPException(404, "no such revision")
    n = report.revision + 1
    new = ReportRevision(
        report_id=report.id, revision=n, title=src.title, markdown=src.markdown,
        severity=src.severity,
        sha256=src.sha256, pack_revision_id=report.pack_revision_id,
        author=_name(user), source="restore",
        change_note=f"restored revision {revision}")
    session.add(new)
    report.revision = n
    report.title = src.title
    await session.flush()
    await _copy_files(session, src.id, new.id)
    await _copy_targets(session, src.id, new.id)
    await session.flush()
    files_text, _ = await _file_texts(session, new.id)
    summary = await _lint_report(session, report, new.markdown, new.title, files_text,
                                 await _required_sections(session, report.pack_revision_id))
    _store_lint(report, summary)
    await _event(session, report, "restore", user, revision=n,
                 detail=f"restored revision {revision}")
    await _audit(session, user, "report.restore", report, pr.code,
                 f"restored revision {revision} as {n}")
    await session.commit()
    await session.refresh(report)
    await _publish("restore", pr.code, report.id)
    return await _detail(session, report, pr, user)



# ================================================= reports: files, sharing
@router.post("/{report_id}/files", response_model=AttachedFileOut, status_code=201)
async def attach_file(report_id: int,
                      file: UploadFile = File(...),
                      kind: str = Form("attachment"),
                      caption: str | None = Form(None),
                      expected_revision: int = Form(...),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Append a revision including the new attachment.

    `expected_revision` is the same guard the save endpoint uses: two people
    uploading into a draft that moved is the same lost-update problem, and an
    attachment silently landing on a revision nobody is looking at is worse
    than a refusal because nothing shows it happened.

    The bytes are vetted and sanitised by `blobs.vet_upload` before they
    reach a row, and content addressing means attaching the same screenshot
    twice stores it once.
    """
    report, pr = await _project_for_report(session, user, "user", report_id, lock=True)
    _legacy_guard(report)
    if expected_revision != report.revision:
        raise HTTPException(409, {
            "error": "this report has changed since you opened it",
            "expected_revision": expected_revision,
            "current_revision": report.revision})
    current = await _current_revision(session, report)
    if current is None:
        raise HTTPException(409, "this report has no revision to attach to")
    data = await file.read(blobs.MAX_UPLOAD_BYTES + 1)
    try:
        path, mime, clean = blobs.vet_upload(kind, file.filename or "file",
                                             file.content_type, data)
    except blobs.UploadRefused as e:
        raise HTTPException(422, str(e)) from e
    except blobs.UndecodableImage as e:
        raise HTTPException(422, f"the image could not be sanitised: {e}") from e
    blob = await _blob_for(session, mime, clean)
    rows = (await session.execute(select(ReportFile.path, ReportFile.position)
            .where(ReportFile.revision_id == current.id))).all()
    paths = {p for p, _ in rows}
    if path in paths:
        stem, ext = path.rsplit(".", 1)
        base = f"{stem}-{blob.sha256[:8]}"
        path = f"{base}.{ext}"
        suffix = 2
        while path in paths:
            path = f"{base}-{suffix}.{ext}"
            suffix += 1
    revision = await _revise_snapshot(session, report, current, user, f"attached {path}")
    position = max((p for _, p in rows), default=-1) + 1
    row = ReportFile(revision_id=revision.id, blob_id=blob.id, path=path,
                     kind=kind, caption=(caption or "").strip() or None,
                     position=position, created_at=datetime.now(UTC))
    session.add(row)
    await session.flush()
    _store_lint(report, await _lint_snapshot(session, report, revision))
    await _event(session, report, "attach", user, detail=path)
    await _audit(session, user, "report.attach", report, pr.code,
                 f"{path} ({len(data)} bytes)")
    await session.commit()
    await _publish("attach", pr.code, report.id)
    return AttachedFileOut(**_file_out(row, blob).model_dump(), revision=revision.revision)


async def _blob_for(session: AsyncSession, mime: str, data: bytes) -> ReportBlob:
    """Store once per distinct plaintext, under the configured key."""
    sha = blobs.digest(data)
    existing = (await session.execute(
        select(ReportBlob).where(ReportBlob.sha256 == sha))).scalar_one_or_none()
    if existing is not None:
        return existing
    stored, nonce, version = blobs.seal(data)
    await session.execute(insert(ReportBlob).values(
        sha256=sha, mime=mime, size=len(data), ciphertext=stored,
        nonce=nonce, key_version=version, created_at=datetime.now(UTC),
    ).on_conflict_do_nothing(index_elements=[ReportBlob.sha256]))
    return (await session.execute(
        select(ReportBlob).where(ReportBlob.sha256 == sha))).scalar_one()


@router.delete("/{report_id}/files/{file_id}", status_code=204)
async def detach_file(report_id: int, file_id: int,
                      expected_revision: int = Query(...),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    report, pr = await _project_for_report(session, user, "user", report_id, lock=True)
    _legacy_guard(report)
    if expected_revision != report.revision:
        raise HTTPException(409, {"error": "this report has changed since you opened it",
                                  "current_revision": report.revision})
    row = await session.get(ReportFile, file_id)
    current = await _current_revision(session, report)
    if row is None or current is None or row.revision_id != current.id:
        raise HTTPException(404, "no such attachment on the current revision")
    path = row.path
    # The prior revision, its file row, and its blob remain readable.
    revision = await _revise_snapshot(session, report, current, user,
                                      f"removed {path}", exclude_id=row.id)
    _store_lint(report, await _lint_snapshot(session, report, revision))
    await _event(session, report, "edit", user, detail=f"removed {path}")
    await _audit(session, user, "report.detach", report, pr.code, path)
    await session.commit()
    await _publish("detach", pr.code, report.id)


@router.get("/{report_id}/files/{file_id}")
async def read_file(report_id: int, file_id: int,
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """One attachment's bytes.

    Served as an ATTACHMENT with a no-sniff header, never inline: a stored
    file is somebody's upload, and rendering one inline is how a report
    viewer becomes an XSS vector. The preview in the UI uses an object URL
    built from this same response.
    """
    report, _pr = await _project_for_report(session, user, "readonly", report_id)
    row = await session.get(ReportFile, file_id)
    if row is None:
        raise HTTPException(404, "no such attachment")
    rev = await session.get(ReportRevision, row.revision_id)
    if rev is None or rev.report_id != report.id:
        raise HTTPException(404, "no such attachment")
    blob = await session.get(ReportBlob, row.blob_id)
    if blob is None:
        raise HTTPException(404, "no such attachment")
    try:
        data = blobs.open_sealed(blob.ciphertext, blob.nonce, blob.key_version)
    except blobs.UploadRefused as e:
        raise HTTPException(409, str(e)) from e
    name = row.path.rsplit("/", 1)[-1]
    return Response(content=data, media_type=blob.mime, headers={
        "Content-Disposition": f'attachment; filename="{name}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, max-age=60",
    })


@router.post("/{report_id}/lint")
async def lint_report(report_id: int,
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Run the linter on the current revision and store the summary."""
    report, pr = await _project_for_report(session, user, "readonly", report_id)
    current = await _current_revision(session, report)
    markdown = current.markdown if current else ""
    files_text, _ = await _file_texts(session, current.id if current else None)
    summary = await _lint_report(session, report, markdown, report.title, files_text,
                                 await _required_sections(session, report.pack_revision_id))
    # Only a caller who may edit the report may change what the TABLE says
    # about it; a readonly reader gets the same answer without the write.
    from ..models import ROLE_ORDER
    if ROLE_ORDER[await effective_role(session, user, pr.id)] >= ROLE_ORDER["user"]:
        _store_lint(report, summary)
        await session.commit()
        await _publish("lint", pr.code, report.id)
    return summary


def _expect_revision(report: Report, expected_revision: int) -> None:
    if expected_revision != report.revision:
        raise HTTPException(409, {
            "error": "this report has changed since you opened it",
            "expected_revision": expected_revision,
            "current_revision": report.revision,
        })


async def _record_decision(session: AsyncSession, report: Report, pr: Project,
                           user: User, kind: str, *, recipient: str | None = None,
                           channel: str | None = None, note: str | None = None) -> ReportOut:
    await _event(session, report, kind, user, recipient=recipient, channel=channel,
                 detail=note)
    audit_detail = f"report {report.id} revision {report.revision}"
    if recipient:
        audit_detail += f" to {recipient!r} via {channel}"
    await _audit(session, user, f"report.{kind}", report, pr.code, audit_detail)
    # Build the response while still holding the lock: it describes this
    # decision, even if another writer is already waiting to change the head.
    await session.flush()
    creator = await session.get(User, report.created_by) if report.created_by else None
    out = await _out(session, report, pr.code, creator)
    await session.commit()
    await _publish(kind, pr.code, report.id)
    return out


@router.post("/{report_id}/review", response_model=ReportOut)
async def review_report(report_id: int, body: ReviewReport,
                         user: User = Depends(_interactive_user),
                         session: AsyncSession = Depends(get_session)):
    """Approve this revision, or revoke its approval, independently of sharing."""
    report, pr = await _project_for_report(session, user, "user", report_id, lock=True)
    _legacy_guard(report)
    _expect_revision(report, body.expected_revision)
    if await _current_revision(session, report) is None:
        raise HTTPException(409, "this report has nothing to review")
    return await _record_decision(session, report, pr, user,
                                  "approve" if body.approved else "revoke")


async def request_review(session: AsyncSession, user: User, report_id: int) -> ReportOut:
    """Note that this revision is ready for a reviewer. Approves nothing."""
    report, pr = await _project_for_report(session, user, "user", report_id, lock=True)
    _legacy_guard(report)
    if await _current_revision(session, report) is None:
        raise HTTPException(409, "this report has nothing to review")
    return await _record_decision(session, report, pr, user, "review_requested")


@router.post("/{report_id}/share", response_model=ReportOut)
async def share_report(report_id: int, body: ShareReport,
                        user: User = Depends(_interactive_user),
                        session: AsyncSession = Depends(get_session)):
    """Mark this revision shared with the customer, or undo that record.

    Nothing is sent or recalled; undo appends an event, leaving prior
    shares visible in activity. The existing lint gate applies only to
    marking shared, not to undoing a record.
    """
    report, pr = await _project_for_report(session, user, "user", report_id, lock=True)
    _legacy_guard(report)
    recipient = (body.recipient or "").strip() or None
    if body.expected_revision is not None:
        _expect_revision(report, body.expected_revision)
    elif not (recipient and body.shared and "shared" not in body.model_fields_set):
        # Older clients sent a recipient and omitted both expected_revision
        # and the toggle. Such calls still record against the locked head.
        raise HTTPException(422, "expected_revision is required")
    current = await _current_revision(session, report)
    if current is None:
        raise HTTPException(409, "this report has nothing to share")
    if not body.shared:
        return await _record_decision(session, report, pr, user, "unshare", note=body.note)

    summary = await _lint_snapshot(session, report, current)
    if not summary["ok"]:
        raise HTTPException(409, {
            "error": "this report has lint errors; fix them before it is shared",
            "lint": summary})
    _store_lint(report, summary)
    # A bare toggle records no channel; don't claim email if none was given.
    channel = ((body.channel.strip() or "email")
               if recipient or "channel" in body.model_fields_set else None)
    return await _record_decision(session, report, pr, user, "share",
                                  recipient=recipient, channel=channel, note=body.note)


@router.get("/{report_id}/activity", response_model=list[EventOut])
async def report_activity(report_id: int,
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    report, _pr = await _project_for_report(session, user, "readonly", report_id)
    rows = (await session.execute(
        select(ReportEvent).where(ReportEvent.report_id == report.id)
        .order_by(ReportEvent.at.desc(), ReportEvent.id.desc()))).scalars().all()
    return [EventOut(id=e.id, kind=e.kind, revision=e.revision, actor=e.actor,
                     recipient=e.recipient, channel=e.channel, at=e.at,
                     detail=e.detail) for e in rows]


@router.post("/{report_id}/archive", response_model=ReportOut)
async def archive_report(report_id: int,
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Take a report out of the working list. Admin-only.

    Archiving is not deleting: the row, its revisions, its files and its
    event history all stay, and the Archive tab reads them. A customer's
    copy is out there either way; destroying the record of what was sent
    would only make the question unanswerable.
    """
    report, pr = await _project_for_report(session, user, "admin", report_id, lock=True)
    _legacy_guard(report)
    if report.archived_at is None:
        report.archived_at = datetime.now(UTC)
        await _event(session, report, "archive", user)
        await _audit(session, user, "report.archive", report, pr.code)
        await session.commit()
        await session.refresh(report)
        await _publish("archive", pr.code, report.id)
    return await _out(session, report, pr.code, user)


@router.post("/{report_id}/unarchive", response_model=ReportOut)
async def unarchive_report(report_id: int,
                           user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    report, pr = await _project_for_report(session, user, "admin", report_id, lock=True)
    _legacy_guard(report)
    if report.archived_at is not None:
        report.archived_at = None
        await _event(session, report, "edit", user, detail="unarchived")
        await _audit(session, user, "report.unarchive", report, pr.code)
        await session.commit()
        await session.refresh(report)
        await _publish("unarchive", pr.code, report.id)
    return await _out(session, report, pr.code, user)


@router.delete("/{report_id}", status_code=204)
async def delete_report(report_id: int,
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Delete an archived report for good: revisions, files and history.

    Archived first, so that a report in use is not one request from gone. A
    report of the retired generator cannot be archived and goes directly.
    """
    report, pr = await _project_for_report(session, user, "admin", report_id, lock=True)
    if report.archived_at is None and not legacy.is_legacy(report):
        raise HTTPException(409, "archive this report first; only an archived "
                                 "report can be deleted")
    held = (await session.execute(
        select(ReportFile.blob_id).join(
            ReportRevision, ReportRevision.id == ReportFile.revision_id)
        .where(ReportRevision.report_id == report.id).distinct())).scalars().all()
    await _audit(session, user, "report.delete", report, pr.code,
                 f"report {report.id} {report.title!r}, {report.revision} revision(s)")
    await session.delete(report)
    await session.flush()
    # A file's bytes are shared by everything that attached the same ones.
    await session.execute(delete(ReportBlob).where(
        ReportBlob.id.in_(held),
        ~select(ReportFile.id).where(ReportFile.blob_id == ReportBlob.id).exists())
        .execution_options(synchronize_session=False))
    await session.commit()
    await _publish("delete", pr.code, report_id)


@router.post("/{report_id}/upgrade", response_model=ReportDetail)
async def upgrade_pack(report_id: int, pack_revision_id: int = Query(...),
                       expected_revision: int = Query(...),
                       note: str | None = Query(None, max_length=2000),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Move a report onto a newer pack revision. Explicit, and it appends.

    The report's TEXT is carried over unchanged -- this changes the rules it
    is judged against, not what somebody wrote. Anything the new pack
    requires shows up as a missing-section warning on the next lint, which
    is exactly the list of what to update.
    """
    report, pr = await _project_for_report(session, user, "user", report_id, lock=True)
    _legacy_guard(report)
    if expected_revision != report.revision:
        raise HTTPException(409, {"error": "this report has changed since you opened it",
                                  "current_revision": report.revision})
    target = await _project_pack_revision(session, pr.id, pack_revision_id)
    current = await _current_revision(session, report)
    if current is None:
        raise HTTPException(409, "this report has no revision to move")
    report.pack_revision_id = target.id
    revision = await _revise_snapshot(session, report, current, user,
                                      note or f"pack upgraded to revision {target.revision}")
    _store_lint(report, await _lint_snapshot(session, report, revision))
    await _event(session, report, "edit", user,
                 detail=f"pack revision set to {target.id}")
    await _audit(session, user, "report.upgrade_pack", report, pr.code,
                 f"pack revision {target.id}")
    await session.commit()
    await session.refresh(report)
    await _publish("edit", pr.code, report.id)
    return await _detail(session, report, pr, user)


# =================================================== reports: zip download
async def export_pdf(session: AsyncSession, user: User, report_id: int,
                     revision: int | None = None, *, to: str = "") -> tuple[str, bytes]:
    """-> (file name, PDF) of one revision, recorded as a download.

    The one way a PDF leaves: the page's button and Slack (`to`) both refuse a
    revision with lint errors here.
    """
    report, pr = await _project_for_report(session, user, "readonly", report_id)
    _legacy_guard(report)
    rev = await _revision_for_download(session, report, revision)
    await _guard_clean(session, report, rev)
    labels = [t.label for t in await _targets_for(session, rev.id)]
    # Target labels are part of this export, so run the same disclosure checks.
    origins = await _origin(session)
    label_lint = lint.summarize(await asyncio.to_thread(
        lint.lint_markdown, "\n".join(labels), internal_origins=origins))
    if label_lint.get("errors"):
        raise HTTPException(409, {"error": "target labels contain disclosure lint errors",
                                  "lint": label_lint})
    names = await _pack_names(session, [rev.pack_revision_id] if rev.pack_revision_id else [])
    identity = f"{pr.code}-{report.number:03d}" if report.number else pr.code
    data = pdf.render(rev.title, rev.markdown, identity=identity, severity=rev.severity,
                      targets=labels, type_name=names.get(rev.pack_revision_id),
                      revision=rev.revision)
    note = f"pdf, {to}" if to else "pdf"
    await _event(session, report, "download", user, revision=rev.revision, detail=note)
    await _audit(session, user, "report.download", report, pr.code,
                 f"revision {rev.revision}, {note}")
    name = f"{_slug_of(identity)}-r{rev.revision}.pdf"
    await session.commit()
    return name, data


@router.get("/{report_id}/pdf")
async def download_pdf(report_id: int, revision: int | None = Query(None),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    name, data = await export_pdf(session, user, report_id, revision)
    return Response(content=data, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/{report_id}/download")
async def download(report_id: int, revision: int | None = Query(None),
                    attachments_only: bool = Query(False),
                   user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    """The plain zip: report.md, images/, evidence/, companion/.

    Refused when the lint has errors. Rendering a deliverable with an
    internal hostname in it and handing it over is the failure this whole
    feature exists to prevent, and a download is where it would leave.
    """
    report, pr = await _project_for_report(session, user, "readonly", report_id)
    _legacy_guard(report)
    rev = await _revision_for_download(session, report, revision)
    await _guard_clean(session, report, rev)
    entries = await _zip_entries(session, report, rev)
    if attachments_only:
        entries = entries[1:]  # The first entry is report.md, not an attachment.
        if not entries:
            raise HTTPException(404, "this revision has no attachments")
    filename = _zip_name(pr, report)
    if attachments_only:
        filename = f"{_slug_of(pr.code)}-{report.number}-r{rev.revision}-attachments.zip"
    data = zipbundle.write_zip(entries)
    await _event(session, report, "download", user, revision=rev.revision,
                  detail="attachments zip" if attachments_only else "zip")
    await _audit(session, user, "report.download", report, pr.code,
                 f"revision {rev.revision}")
    await session.commit()
    return Response(content=data, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Report-Storage": _storage_header(entries),
    })


@router.post("/{report_id}/download")
async def download_encrypted(report_id: int, body: DownloadIn,
                             revision: int | None = Query(None),
                             user: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)):
    """The same zip under an AES-256 password, given in the body.

    POST rather than a query parameter: a password in a URL reaches access
    logs, proxy logs and browser history, and none of those were asked to
    hold it. It is used for this response and never stored.
    """
    report, pr = await _project_for_report(session, user, "readonly", report_id)
    _legacy_guard(report)
    if not (body.password or "").strip():
        raise HTTPException(422, "a password is required for an encrypted download")
    if len(body.password) < 8:
        raise HTTPException(422, "use at least 8 characters; this password is the "
                                 "only thing between the archive and a customer's data")
    rev = await _revision_for_download(session, report, revision)
    await _guard_clean(session, report, rev)
    entries = await _zip_entries(session, report, rev)
    data = zipbundle.write_encrypted_zip(entries, body.password)
    await _event(session, report, "download", user, revision=rev.revision,
                 detail="zip, encrypted")
    await _audit(session, user, "report.download", report, pr.code,
                 f"revision {rev.revision}, encrypted")
    await session.commit()
    name = _zip_name(pr, report).replace(".zip", "-encrypted.zip")
    return Response(content=data, media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="{name}"',
        "X-Report-Storage": _storage_header(entries),
    })


def _storage_header(entries: list[zipbundle.Entry]) -> str:
    """Whether the archive's contents were ever encrypted at rest.

    Not the zip's password -- the blob key. They are different questions and
    an operator needs the answer to this one: "were these screenshots
    stored encrypted, or plain in the database?".
    """
    try:
        return "encrypted" if blobs.blob_key() else "plain"
    except RuntimeError:
        return "misconfigured"


async def _revision_for_download(session: AsyncSession, report: Report,
                                 revision: int | None) -> ReportRevision:
    if revision is None:
        rev = await _current_revision(session, report)
    else:
        rev = (await session.execute(
            select(ReportRevision).where(ReportRevision.report_id == report.id,
                                         ReportRevision.revision == revision))).scalar_one_or_none()
    if rev is None:
        raise HTTPException(404, "no such revision to download")
    return rev


async def _guard_clean(session: AsyncSession, report: Report,
                       rev: ReportRevision) -> None:
    summary = await _lint_snapshot(session, report, rev)
    if not summary["ok"]:
        raise HTTPException(409, {
            "error": "this revision has lint errors and will not be exported",
            "lint": summary})
