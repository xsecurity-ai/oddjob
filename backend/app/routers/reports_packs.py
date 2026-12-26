"""Report packs over HTTP: list, clone, edit, delete, history, import/export.

Mounted under `/api/reports/packs` by the reports router, so every path here
is relative and every role check goes through the pack's OWN scope -- a
project pack needs `user` (or `admin` to manage) on that project, and a
global pack needs the site-admins group, because changing one changes every
engagement's starter.

**Versions, not edits.** A pack's content lives in `report_pack_revisions`
and is immutable. `PUT .../revisions` appends; nothing updates a revision in
place, because reports pin them and the pin is the promise.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit
from ..db import get_session
from ..events import broker
from ..models import (
    Project,
    Report,
    ReportPack,
    ReportPackRevision,
    ReportRevision,
    User,
)
from ..reports import lint, packs
from ..security import effective_role, get_current_user, is_site_admin_member, visible_project_ids

router = APIRouter(prefix="/packs", tags=["reports"])


class PackRevisionOut(BaseModel):
    id: int
    revision: int
    sha256: str
    note: str | None = None
    author: str | None = None
    created_at: datetime
    manifest: dict


class PackOut(BaseModel):
    id: int
    slug: str
    name: str
    builtin: bool
    project_code: str | None = None
    archived_at: datetime | None = None
    latest_revision_id: int | None = None
    latest_revision: int | None = None
    #: How many reports are pinned to this pack, any revision of it.
    usage: int = 0
    created_at: datetime
    updated_at: datetime


class PackDocIn(BaseModel):
    path: str = Field(min_length=1, max_length=200)
    text: str = ""


class PackBody(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    manifest: dict = {}
    documents: list[PackDocIn] = []
    note: str | None = Field(None, max_length=2000)
    expected_revision: int | None = Field(None, ge=1)


class CloneBody(BaseModel):
    name: str | None = Field(None, max_length=200)
    #: Where the clone goes: a project code, or None for a global pack
    #: (site admins only).
    project: str | None = None


class PackDetail(PackOut):
    manifest: dict = {}
    documents: list[PackDocIn] = []
    lint: dict = {}


# ------------------------------------------------------- scope and access
async def _pack(session: AsyncSession, pack_id: int, *, lock: bool = False) -> ReportPack:
    row = await session.get(ReportPack, pack_id, with_for_update=lock, populate_existing=lock)
    if row is None:
        raise HTTPException(404, "no such report type")
    return row


def _docs_list(rev: ReportPackRevision) -> list[PackDocIn]:
    docs = rev.documents if isinstance(rev.documents, dict) else {}
    return [PackDocIn(path=p, text=str(t)) for p, t in sorted(docs.items())]


async def _latest(session: AsyncSession, pack_id: int) -> ReportPackRevision | None:
    return (await session.execute(
        select(ReportPackRevision).where(ReportPackRevision.pack_id == pack_id)
        .order_by(ReportPackRevision.revision.desc()).limit(1))).scalar_one_or_none()


def _pins(model: type[Report] | type[ReportRevision], pack_id: int):
    return (select(model.id).select_from(model)
            .join(ReportPackRevision, ReportPackRevision.id == model.pack_revision_id)
            .where(ReportPackRevision.pack_id == pack_id))


async def _pack_out(session: AsyncSession, pack: ReportPack,
                    project_code: str | None) -> PackOut:
    rev = await _latest(session, pack.id)
    usage = int((await session.execute(
        select(func.count()).select_from(_pins(Report, pack.id).subquery()))).scalar_one())
    return PackOut(
        id=pack.id, slug=pack.slug, name=pack.name, builtin=pack.builtin,
        project_code=project_code, archived_at=pack.archived_at,
        latest_revision_id=rev.id if rev else None,
        latest_revision=rev.revision if rev else None, usage=usage,
        created_at=pack.created_at, updated_at=pack.updated_at)


async def _may_manage(session: AsyncSession, user: User, pack: ReportPack) -> bool:
    """Who may change this pack.

    The starter (a global, builtin pack) is read-only through the API: a
    report says it followed the starter, and an edited starter would make
    that false for every report already written. A global pack that is not
    builtin is site-admin managed -- it is shared by every engagement, so a
    project lead is not an authority over it.
    """
    if pack.project_id is None:
        if pack.builtin:
            return False
        return await is_site_admin_member(session, user.id)
    role = await effective_role(session, user, pack.project_id)
    from ..models import ROLE_ORDER
    return role is not None and ROLE_ORDER.get(role, -1) >= ROLE_ORDER["user"]


async def _may_use(session: AsyncSession, user: User, pack: ReportPack) -> bool:
    """Who may read and clone this pack.

    A builtin is readable by anyone signed in: it is documentation. A
    project's own pack is readable by that project's members. Any other
    global pack is site-admin only -- it may carry an engagement's rules.
    """
    if pack.project_id is None:
        return pack.builtin or await is_site_admin_member(session, user.id)
    return await effective_role(session, user, pack.project_id) is not None


def _manifest_and_docs(body: PackBody) -> tuple[packs.PackManifest, list[packs.PackDoc]]:
    manifest = packs.PackManifest.from_json(body.manifest)
    docs = [packs.PackDoc(path=d.path, text=d.text) for d in body.documents]
    try:
        packs.validate(manifest, docs)
    except packs.PackError as e:
        raise HTTPException(422, str(e)) from e
    return manifest, docs


async def _append_revision(session: AsyncSession, pack: ReportPack,
                            manifest: packs.PackManifest, docs: list[packs.PackDoc],
                            user: User, note: str | None,
                            expected: int | None = None) -> ReportPackRevision:
    pack = await _pack(session, pack.id, lock=True)
    if pack.archived_at is not None:
        raise HTTPException(409, "this report type is archived")
    latest = await _latest(session, pack.id)
    if expected is not None and (latest is None or latest.revision != expected):
        raise HTTPException(409, "this report type has changed; reload before saving")
    n = (latest.revision + 1) if latest else 1
    rev = ReportPackRevision(
        pack_id=pack.id, revision=n,
        manifest=json.loads(packs.manifest_json(manifest)),
        documents={d.path: d.text for d in docs},
        sha256=packs.pack_digest(manifest, docs), note=note,
        author=user.full_name or user.username,
        created_at=datetime.now(UTC))
    session.add(rev)
    pack.updated_at = datetime.now(UTC)
    await session.flush()
    return rev


# ------------------------------------------------------------------ list
@router.get("", response_model=list[PackOut])
async def list_packs(project: str | None = Query(None),
                     include_archived: bool = Query(False),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """The packs available to an engagement, plus the starters.

    With `project`, that project's packs and the built-in starters. Without,
    every pack the caller may see, which for a site admin is all of them.
    """
    admin = await is_site_admin_member(session, user.id)
    pr = None
    if project:
        pr = (await session.execute(select(Project).where(
            Project.code == project.upper().replace(" ", "-")))).scalar_one_or_none()
        if pr is None:
            raise HTTPException(404, f"no project {project!r}")
        if await effective_role(session, user, pr.id) is None and not admin:
            raise HTTPException(404, f"no project {project!r}")
    stmt = select(ReportPack)
    if not include_archived:
        stmt = stmt.where(ReportPack.archived_at.is_(None))
    rows = (await session.execute(stmt.order_by(ReportPack.name))).scalars().all()
    codes = {p.id: p.code for p in (await session.execute(select(Project))).scalars()}
    out = []
    for pack in rows:
        if pr is not None:
            if pack.project_id is None:
                if not pack.builtin and not admin:
                    continue
            elif pack.project_id != pr.id:
                continue
        elif not await _may_use(session, user, pack):
            continue
        out.append(await _pack_out(session, pack, codes.get(pack.project_id)))
    return out


@router.get("/starters", response_model=list[dict])
async def list_starters(_: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """The shipped packs, with the revision id to clone.

    Read from the database rather than from STARTER_PACKS: what a project
    clones must be exactly what a report can pin, and those are rows.
    """
    out = []
    for starter in packs.STARTER_PACKS:
        pack = (await session.execute(select(ReportPack).where(
            ReportPack.project_id.is_(None), ReportPack.slug == starter.id,
            ReportPack.builtin.is_(True)))).scalar_one_or_none()
        if pack is None:
            out.append({"slug": starter.id, "name": starter.name,
                        "seeded": False, "latest_revision_id": None,
                        "summary": starter.manifest.summary})
            continue
        rev = await _latest(session, pack.id)
        out.append({
            "id": pack.id, "slug": pack.slug, "name": pack.name, "seeded": True,
            "latest_revision_id": rev.id if rev else None,
            "latest_revision": rev.revision if rev else None,
            "summary": (rev.manifest or {}).get("summary") if rev else
                       starter.manifest.summary,
            "required_sections": (rev.manifest or {}).get("required_sections") if rev else [],
        })
    return out


# ------------------------------------------------------------------ clone
@router.post("", response_model=PackDetail, status_code=201)
async def create_pack(body: PackBody, project: str = Query(...),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Create an empty or populated project type without importing a manifest."""
    pr = (await session.execute(select(Project).where(
        Project.code == project.upper().replace(" ", "-")))).scalar_one_or_none()
    role = await effective_role(session, user, pr.id) if pr else None
    if role is None:
        raise HTTPException(404, "no such project")
    if role not in ("user", "admin"):
        raise HTTPException(403, "write access is required")
    name = body.name.strip()
    if not name:
        raise HTTPException(422, "a report type needs a name")
    manifest, docs = _manifest_and_docs(body)
    pack = ReportPack(project_id=pr.id, slug=packs.slug(name), name=name,
                      builtin=False, created_by=user.id)
    session.add(pack)
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(409, "a report type with that name already exists") from exc
    await _append_revision(session, pack, manifest, docs, user, body.note)
    await audit.record(session, "reports", "pack.create", user=user,
                       project_code=pr.code, detail=name)
    await session.commit()
    await broker.publish("reports", action="pack-create", project=pr.code)
    return await read_pack(pack.id, revision=None, user=user, session=session)


@router.post("/{pack_id}/clone", response_model=PackOut, status_code=201)
async def clone_pack(pack_id: int, body: CloneBody,
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Copy a pack's newest revision into a project (or to global, for admins).

    Cloning copies a REVISION, so the clone starts at revision 1 with the
    source's content -- there is no shared state between them afterwards.
    """
    src = await _pack(session, pack_id)
    if not await _may_use(session, user, src):
        raise HTTPException(404, "no such report type")
    name = (body.name or f"{src.name} (clone)").strip()[:200]
    pr = None
    if body.project:
        pr = (await session.execute(select(Project).where(
            Project.code == body.project.upper().replace(" ", "-")))).scalar_one_or_none()
        if pr is None:
            raise HTTPException(404, f"no project {body.project!r}")
        role = await effective_role(session, user, pr.id)
        if role is None:
            raise HTTPException(404, f"no project {body.project!r}")
        if role not in ("user", "admin"):
            raise HTTPException(403, "write access to the report type's project is required")
    elif not await is_site_admin_member(session, user.id):
        raise HTTPException(
            422, "say which project this report type is for; a global report type "
                 "changes every engagement and needs a site admin")
    src_rev = await _latest(session, src.id)
    if src_rev is None:
        raise HTTPException(409, "the source report type has no revision to clone")
    slug = packs.slug(name)
    taken = (await session.execute(select(ReportPack).where(
        ReportPack.slug == slug,
        ReportPack.project_id.is_(None) if pr is None
        else ReportPack.project_id == pr.id))).scalar_one_or_none()
    if taken is not None:
        # Says which, rather than 500ing on the unique index.
        raise HTTPException(409, f"a report type called {name!r} already exists "
                                 f"{'in ' + pr.code if pr else 'globally'}")
    pack = ReportPack(project_id=pr.id if pr else None, slug=slug, name=name,
                      builtin=False, created_by=user.id)
    session.add(pack)
    await session.flush()
    docs = [packs.PackDoc(path=p, text=str(t))
            for p, t in sorted((src_rev.documents or {}).items())]
    manifest = packs.PackManifest.from_json(src_rev.manifest)
    await _append_revision(session, pack, manifest, docs, user,
                           f"cloned from {src.name} revision {src_rev.revision}")
    await audit.record(session, "reports", "pack.clone", user=user,
                       project_code=pr.code if pr else None,
                       detail=f"{name!r} from pack {src.id} revision {src_rev.revision}")
    await session.commit()
    await session.refresh(pack)
    await broker.publish("reports", action="pack-clone", project=pr.code if pr else None)
    return await _pack_out(session, pack, pr.code if pr else None)


# ------------------------------------------------------------------- read
@router.get("/{pack_id}", response_model=PackDetail)
async def read_pack(pack_id: int, revision: int | None = Query(None),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    pack = await _pack(session, pack_id)
    if not await _may_use(session, user, pack):
        raise HTTPException(404, "no such report type")
    if revision is None:
        rev = await _latest(session, pack.id)
    else:
        rev = (await session.execute(select(ReportPackRevision).where(
            ReportPackRevision.pack_id == pack.id,
            ReportPackRevision.revision == revision))).scalar_one_or_none()
    if rev is None:
        raise HTTPException(404, "no such report type revision")
    codes = {p.id: p.code for p in (await session.execute(select(Project))).scalars()}
    out = await _pack_out(session, pack, codes.get(pack.project_id))
    docs = _docs_list(rev)
    findings = await asyncio.to_thread(lint.lint_pack_docs, {d.path: d.text for d in docs})
    return PackDetail(
        **out.model_dump(), manifest=rev.manifest, documents=docs,
        lint={**lint.summarize(findings), "revision": rev.revision,
              "sha256": rev.sha256})


@router.get("/{pack_id}/history", response_model=list[PackRevisionOut])
async def pack_history(pack_id: int,
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    pack = await _pack(session, pack_id)
    if not await _may_use(session, user, pack):
        raise HTTPException(404, "no such report type")
    rows = (await session.execute(
        select(ReportPackRevision).where(ReportPackRevision.pack_id == pack.id)
        .order_by(ReportPackRevision.revision.desc()))).scalars().all()
    return [PackRevisionOut(id=r.id, revision=r.revision, sha256=r.sha256,
                            note=r.note, author=r.author, created_at=r.created_at,
                            manifest=r.manifest) for r in rows]


@router.get("/{pack_id}/usage", response_model=list[dict])
async def pack_usage(pack_id: int,
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Which reports are pinned to this pack, and which revision each holds.

    The question a pack author asks before editing: "if I change this, what
    does it affect?" -- and the answer, because of the pin, is "nothing
    until each report is upgraded".
    """
    pack = await _pack(session, pack_id)
    if not await _may_use(session, user, pack):
        raise HTTPException(404, "no such report type")
    stmt = (select(Report, ReportPackRevision.revision)
            .join(ReportPackRevision, ReportPackRevision.id == Report.pack_revision_id)
            .where(ReportPackRevision.pack_id == pack.id)
            .order_by(Report.updated_at.desc()))
    visible = await visible_project_ids(session, user)
    if visible is not None:
        stmt = stmt.where(Report.project_id.in_(visible))
    rows = (await session.execute(stmt)).all()
    latest = await _latest(session, pack.id)
    return [{"report_id": r.id, "title": r.title, "project_id": r.project_id,
             "pack_revision": rev_no, "latest": latest.revision if latest else None,
             "behind": latest is not None and rev_no < latest.revision}
            for r, rev_no in rows]


# ------------------------------------------------------------------- edit
@router.post("/{pack_id}/revisions", response_model=PackDetail, status_code=201)
async def append_pack_revision(pack_id: int, body: PackBody,
                               user: User = Depends(get_current_user),
                               session: AsyncSession = Depends(get_session)):
    """Append a new pack revision. Never edits one in place."""
    pack = await _pack(session, pack_id)
    if not await _may_manage(session, user, pack):
        if pack.project_id is None and pack.builtin:
            raise HTTPException(
                403, "the built-in report types are read-only. Clone one into a "
                     "project to change it.")
        raise HTTPException(403, "admin on the report type's project is required")
    manifest, docs = _manifest_and_docs(body)
    if body.expected_revision is None:
        raise HTTPException(422, "expected_revision is required when editing a report type")
    rev = await _append_revision(session, pack, manifest, docs, user, body.note,
                                 expected=body.expected_revision)
    project_code = None
    if pack.project_id:
        pr = await session.get(Project, pack.project_id)
        project_code = pr.code if pr else None
    await audit.record(session, "reports", "pack.revise", user=user,
                       project_code=project_code,
                       detail=f"{pack.name!r} revision {rev.revision}")
    await session.commit()
    await broker.publish("reports", action="pack-revise", project=project_code)
    return await read_pack(pack.id, revision=None, user=user, session=session)


@router.post("/{pack_id}/archive", response_model=PackOut)
async def archive_pack(pack_id: int,
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Archive a pack. Refused while reports are still pinned to it.

    The pin means archiving would not change any report -- but it would take
    the rules away from a reader who wants to see what a report followed,
    so the honest order is: upgrade the reports, then archive the pack.
    """
    pack = await _pack(session, pack_id)
    if not await _may_manage(session, user, pack):
        raise HTTPException(403, "this report type is read-only for you")
    pack = await _pack(session, pack.id, lock=True)
    pack.archived_at = datetime.now(UTC)
    await audit.record(session, "reports", "pack.archive", user=user, detail=pack.name)
    await session.commit()
    await session.refresh(pack)
    return await _pack_out(session, pack, None)


_DELETE_PINNED = (
    "This report type cannot be deleted: a current or historical report revision "
    "still uses it. Archived reports count too."
)


@router.delete("/{pack_id}", status_code=204, response_class=Response)
async def delete_pack(pack_id: int,
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Permanently delete an unused, non-built-in pack and all its revisions."""
    pack = await _pack(session, pack_id)
    if not await _may_use(session, user, pack):
        raise HTTPException(404, "no such report type")
    if pack.builtin or not await _may_manage(session, user, pack):
        raise HTTPException(403, "this report type is read-only for you")

    # Creation, upgrades, and pack revisions take the same parent lock.
    # Check both kinds of pins only after acquiring it, including archives.
    pack = await _pack(session, pack_id, lock=True)
    if await session.scalar(select(_pins(Report, pack.id).exists()
                                   | _pins(ReportRevision, pack.id).exists())):
        raise HTTPException(409, _DELETE_PINNED)

    project = await session.get(Project, pack.project_id) if pack.project_id is not None else None
    project_code = project.code if project else None
    await session.delete(pack)
    try:
        await session.flush()
    except IntegrityError as exc:
        # The database also protects pins from writers outside the HTTP
        # routes, including any that arrived after the existence check.
        if getattr(exc.orig, "sqlstate", None) != "23503":  # foreign_key_violation
            raise
        await session.rollback()
        raise HTTPException(409, _DELETE_PINNED) from exc
    await audit.record(session, "reports", "pack.delete", user=user,
                       project_code=project_code, detail=f"{pack.name!r} (pack {pack.id})")
    await session.commit()
    await broker.publish("reports", action="pack-delete", project=project_code)
    return Response(status_code=204)


# ------------------------------------------------------------ import/export
@router.get("/{pack_id}/export")
async def export_pack(pack_id: int, revision: int | None = Query(None),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """One pack revision as a directory zip: pack.json plus its documents.

    A zip OF DIRECTORIES, not a bundle format: unpack it and you have a
    readable tree you can edit, diff and put in git, and zipping the
    directory again imports it. That round trip is the test.
    """
    from ..reports import zipbundle
    pack = await _pack(session, pack_id)
    if not await _may_use(session, user, pack):
        raise HTTPException(404, "no such report type")
    if revision is None:
        rev = await _latest(session, pack.id)
    else:
        rev = (await session.execute(select(ReportPackRevision).where(
            ReportPackRevision.pack_id == pack.id,
            ReportPackRevision.revision == revision))).scalar_one_or_none()
    if rev is None:
        raise HTTPException(404, "no such report type revision")
    manifest = {
        "name": pack.name, "slug": pack.slug, "revision": rev.revision,
        "sha256": rev.sha256, "manifest": rev.manifest,
    }
    entries = [zipbundle.Entry("pack.json",
                               json.dumps(manifest, indent=2, sort_keys=True).encode())]
    for path, text in sorted((rev.documents or {}).items()):
        entries.append(zipbundle.Entry(path, str(text).encode("utf-8")))
    data = zipbundle.write_zip(entries)
    return Response(content=data, media_type="application/zip", headers={
        "Content-Disposition":
            f'attachment; filename="{pack.slug}-r{rev.revision}.zip"'})


@router.post("/import", response_model=PackOut, status_code=201)
async def import_pack(project: str | None = Query(None),
                      replace: bool = Query(False),
                      body: dict | None = None,
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Create a pack from the JSON `pack.json` an export carried.

    Deliberately JSON-in rather than accepting the zip: the extraction of a
    zip is the one place a traversal bug lives, and the client already has
    the file. `pack.json` plus the documents, as text, is exactly what an
    export writes -- including `sha256`, which is checked, so an edited
    export is reported rather than silently imported.
    """
    if not body:
        raise HTTPException(422, "post the pack.json contents as the body")
    name = str(body.get("name") or "Imported report type")[:200]
    manifest = packs.PackManifest.from_json(body.get("manifest"))
    raw_docs = body.get("documents")
    docs_raw: dict[str, str] = {}
    if isinstance(raw_docs, dict):
        docs_raw = {str(k): str(v) for k, v in raw_docs.items()}
    elif isinstance(raw_docs, list):
        for d in raw_docs:
            if isinstance(d, dict) and d.get("path"):
                docs_raw[str(d["path"])] = str(d.get("text") or "")
    docs = [packs.PackDoc(path=p, text=t) for p, t in docs_raw.items()]
    try:
        packs.validate(manifest, docs)
    except packs.PackError as e:
        raise HTTPException(422, str(e)) from e
    stated = str(body.get("sha256") or "")
    if stated:
        actual = packs.pack_digest(manifest, docs)
        if actual != stated:
            raise HTTPException(422, {
                "error": "this export does not match its own sha256; it was edited "
                         "or damaged after export",
                "stated": stated, "actual": actual})
    pr = None
    if project:
        pr = (await session.execute(select(Project).where(
            Project.code == project.upper().replace(" ", "-")))).scalar_one_or_none()
        role = await effective_role(session, user, pr.id) if pr else None
        if role is None:
            raise HTTPException(404, f"no project {project!r}")
        if role not in ("user", "admin"):
            raise HTTPException(403, "write access to the report type's project is required")
    elif not await is_site_admin_member(session, user.id):
        raise HTTPException(422, "say which project this report type is for")
    slug = packs.slug(str(body.get("slug") or name))
    existing = (await session.execute(select(ReportPack).where(
        ReportPack.slug == slug,
        ReportPack.project_id.is_(None) if pr is None
        else ReportPack.project_id == pr.id))).scalar_one_or_none()
    note = "imported"
    if existing is not None:
        if not replace:
            raise HTTPException(409, f"a report type with slug {slug!r} already exists; "
                                     "pass replace=true to add a revision to it")
        if not await _may_manage(session, user, existing):
            raise HTTPException(403, "this report type is read-only for you")
        pack = existing
        note = "imported, replacing"
    else:
        pack = ReportPack(project_id=pr.id if pr else None, slug=slug, name=name,
                          builtin=False, created_by=user.id)
        session.add(pack)
        await session.flush()
    rev = await _append_revision(session, pack, manifest, docs, user, note)
    await audit.record(session, "reports", "pack.import", user=user,
                       project_code=pr.code if pr else None,
                       detail=f"{name!r} revision {rev.revision}")
    await session.commit()
    await session.refresh(pack)
    await broker.publish("reports", action="pack-import", project=pr.code if pr else None)
    return await _pack_out(session, pack, pr.code if pr else None)


def _pack_seed_digest(pack: packs.Pack) -> str:
    return hashlib.sha256(packs.pack_digest(pack.manifest, pack.docs).encode()).hexdigest()
