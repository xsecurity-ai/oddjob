"""Project-scoped software dossiers, inventory intake, and agent handoffs."""
from __future__ import annotations

import contextlib
import time
from pathlib import Path
from typing import Annotated, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, dossiercache, fingerprints, softwareclean
from ..cooperate import Slicer
from ..db import get_session
from ..events import broker
from ..models import ROLE_ORDER, KnownSoftware, Project, User, utcnow
from ..security import (
    effective_role,
    get_current_user,
    require_person,
    require_project,
    require_site_admin,
    visible_project_ids,
)
from ..software import (
    README_GUIDANCE,
    Deployment,
    Documentation,
    Dossier,
    InventoryConflict,
    ResearchArtifact,
    SoftwareIntelWrite,
    SoftwareRegistration,
    SoftwareWrite,
    intel_summary,
    name_key,
)
from ..software import import_inventory as merge_inventory
from ..software import revalidate as revalidate_dossier

router = APIRouter(prefix="/api/software", tags=["software"])


async def _out(row: KnownSoftware, code: str):
    # Parsed in a worker thread (#540): one large dossier is a stall on its own.
    return {"id": row.id, "project_code": code, "revision": row.revision,
                "created_at": row.created_at, "updated_at": row.updated_at,
                "dossier": await dossiercache.parse_document(row.document)}


async def _get(s: AsyncSession, user: User, sid: int, write: bool = False):
    row = await s.get(KnownSoftware, sid)
    role = await effective_role(s, user, row.project_id) if row else None
    if not row or not role:
        raise HTTPException(404, "software record not found")
    if write and ROLE_ORDER[role] < ROLE_ORDER["user"]:
        raise HTTPException(403, "user access required to edit software")
    return row, (await s.get(Project, row.project_id)).code


async def _commit(s: AsyncSession):
    try:
        await s.commit()
    except IntegrityError as e:
        await s.rollback()
        raise HTTPException(409, "This software name already exists; refresh the catalog.") from e


async def _visible_rows(session: AsyncSession, user: User, project: str | None):
    """-> (id, revision, updated_at, project code) of every visible dossier,
    in catalog order. Not the documents: `dossiercache.summaries` fetches
    only the ones it has not already parsed (#540)."""
    vis = await visible_project_ids(session, user)
    stmt = select(KnownSoftware.id, KnownSoftware.revision, KnownSoftware.updated_at,
                  Project.code).join(Project)
    if vis is not None:
        stmt = stmt.where(KnownSoftware.project_id.in_(vis))
    if project:
        pr = (await session.execute(select(Project).where(
            Project.code == project.upper()))).scalar_one_or_none()
        if not pr or (vis is not None and pr.id not in vis):
            raise HTTPException(404, "project not found")
        stmt = stmt.where(KnownSoftware.project_id == pr.id)
    return await session.execute(stmt.order_by(KnownSoftware.name, KnownSoftware.id))


#: list_deployments rebuilt the whole project's flattened deployment list on
#: EVERY page request -- loading and JSON-parsing every KnownSoftware.document
#: each time -- then sliced out one page. The inventory view pages through the
#: lot, so a large project parsed all of its dossiers once per page:
#: O(pages x all deployments). A project with ~17k deployments sat on a loading
#: state while ~18 pages each re-did the whole scan. A short TTL collapses the
#: repeats while keeping the list fresh within the window; a software write
#: clears it at once (invalidate_deployments). Keyed by the caller's VISIBILITY
#: and the search string so one user's page cannot be served from another whose
#: visible_project_ids differ, nor a search from a different one. Single-worker
#: async, so a bare dict is coherent -- there is no await between reading the
#: entry and slicing it, and a concurrent miss just rebuilds once more, which is
#: what happened on every call before. See webtargets._disc_cache for the twin.
#: Since #540 a miss no longer parses on the loop: both lists read each
#: dossier's summary from `dossiercache`, shared between them and every search
#: string, and parsed in a worker thread only when its revision moved. This TTL
#: cache still saves the per-page re-filter and the listing query.
_DEPLOYMENTS_TTL = 30.0
_deployments_cache: dict[tuple, tuple[float, list[dict]]] = {}
#: The catalog list (list_software) has exactly the same cost as the deployments
#: list -- both go through _visible_rows, which loads and JSON-parses every
#: KnownSoftware.document -- and the inventory view polls the two together. On
#: prod this query was ~1.6s and >1% of all DB time, uncached, while its twin
#: was already cached (#488). Same key shape and the same coherence reasoning.
_catalog_cache: dict[tuple, tuple[float, list[dict]]] = {}


def invalidate_deployments() -> None:
    """Drop the cached catalog and deployment lists after a software write.

    The TTL bounds staleness on its own; this is so an operator who has just
    imported or edited an inventory sees it on the next load rather than waiting
    out the window. The key is visibility-based rather than per-project, so this
    clears the whole cache -- software writes are rare next to inventory reads,
    and a rebuilt entry is one scan. Both views are cleared together: a write
    changes what each would show, and they are rebuilt from the same rows."""
    _deployments_cache.clear()
    _catalog_cache.clear()


@router.get("")
async def list_software(project: str | None = None,
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    # Cache the built catalog across repeated polls, keyed by the caller's
    # visibility and project, exactly as list_deployments does. An invalid or
    # invisible project never reaches a cached entry: the build that would have
    # created the key raises 404 in _visible_rows first, so a miss re-runs it
    # and raises as before. Single-worker async: no await between the get and
    # the slice, so a bare dict is coherent.
    vis = await visible_project_ids(session, user)
    key = ("ALL" if vis is None else frozenset(vis), (project or "").upper())
    hit = _catalog_cache.get(key)
    if hit is not None and hit[0] > time.monotonic():
        return {"items": hit[1], "total": len(hit[1])}
    # Each dossier's catalog fields come from the shared parse cache, parsed
    # in a worker thread on a miss (#540); this loop only assembles.
    rows = (await _visible_rows(session, user, project)).all()
    parsed = await dossiercache.summaries(session, [(r[0], r[1], r[2]) for r in rows])
    items = [{"id": rid, "project_code": code, **parsed[rid].catalog, "updated_at": upd}
             for rid, _rev, upd, code in rows if rid in parsed]
    _catalog_cache[key] = (time.monotonic() + _DEPLOYMENTS_TTL, items)
    return {"items": items, "total": len(items)}


@router.get("/deployments")
async def list_deployments(project: str | None = None,
                           search: str = "", limit: int = Query(10000, ge=1, le=10000),
                           offset: int = Query(0, ge=0),
                           user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    """Software deployments and stable IDs; search software or endpoint, then read row Intel."""
    # Cache the built list across the pages of one inventory load. The key is
    # the caller's visibility plus the search, so a hit is only ever served to a
    # caller who would have built the same list. An invalid or invisible project
    # never reaches a cached entry: it would have raised 404 in _visible_rows on
    # the build that would have created the key, so there is none to hit, and the
    # miss path raises it as before.
    vis = await visible_project_ids(session, user)
    key = ("ALL" if vis is None else frozenset(vis),
           (project or "").upper(), search.casefold())
    hit = _deployments_cache.get(key)
    if hit is not None and hit[0] > time.monotonic():
        items = hit[1]
    else:
        # Parsing is the shared cache's job, off the loop (#540); a new search
        # string only re-filters the kept rows. The filter itself still runs
        # on the loop over every deployment, so it ticks a Slicer per dossier.
        rows = (await _visible_rows(session, user, project)).all()
        parsed = await dossiercache.summaries(session, [(r[0], r[1], r[2]) for r in rows])
        needle = search.casefold()
        slicer = Slicer()
        items = []
        for rid, _rev, _upd, code in rows:
            await slicer.tick()
            summary = parsed.get(rid)
            if summary is None:
                continue  # deleted between the listing and the read
            for label, base in summary.deployments:
                if needle and needle not in label:
                    continue
                items.append({**base, "project_code": code})
        _deployments_cache[key] = (time.monotonic() + _DEPLOYMENTS_TTL, items)
    # Slice only -- never mutate the cached list. A slice is a fresh list and the
    # dicts inside are read-only to the response serializer.
    page = items[offset:offset + limit]
    return {"items": page, "total": len(items), "returned": len(page),
            "next_offset": offset + len(page) if offset + len(page) < len(items) else None}


def _shown_version(item: dict) -> str:
    """The version a row is grouped under: established, else reported."""
    for v in (item.get("version"), item.get("reported_version")):
        if v and v not in ("Unknown", "Not established"):
            return v
    return "Unknown"


@router.get("/versions")
async def software_versions(project: str | None = None,
                            user: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    """One row per engagement, product and version, with its page count."""
    listed = await list_deployments(project=project, search="", limit=10**9, offset=0,
                                    user=user, session=session)
    rows = (await _visible_rows(session, user, project)).all()
    parsed = await dossiercache.summaries(session, [(r[0], r[1], r[2]) for r in rows])
    vendors = {rid: p.catalog.get("vendor") or "" for rid, p in parsed.items()}
    groups: dict[tuple, dict] = {}
    slicer = Slicer()
    for i in listed["items"]:
        await slicer.tick()
        key = (i["project_code"], i["software_id"], _shown_version(i))
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"id": f"{key[1]}:{key[2]}", "project_code": key[0],
                               "software_id": key[1], "software": i["software"],
                               "version": key[2], "pages": 0,
                               "vendor": vendors.get(key[1], "")}
        g["pages"] += 1
    return {"items": list(groups.values()), "total": len(groups)}


@router.get("/versions/pages")
async def software_version_pages(software_id: int, version: str, search: str = "",
                                 limit: int = Query(100, ge=1, le=1000),
                                 offset: int = Query(0, ge=0),
                                 user: User = Depends(get_current_user),
                                 session: AsyncSession = Depends(get_session)):
    """The pages (targets) behind one product-and-version row."""
    row, code = await _get(session, user, software_id)
    parsed = await dossiercache.summaries(session, [(row.id, row.revision, row.updated_at)])
    needle = search.casefold()
    items = [{**base, "project_code": code}
             for _label, base in (parsed[row.id].deployments if row.id in parsed else ())
             if _shown_version(base) == version and needle in base["target"].casefold()]
    items.sort(key=lambda i: i["target"])
    return {"items": items[offset:offset + limit], "total": len(items)}


@router.get("/exposure")
async def software_exposure(project: str = Query(...),
                            min_priority: int = Query(0, ge=0, le=100),
                            include_noise: bool = Query(False),
                            search: str = Query("", max_length=200),
                            limit: int = Query(500, ge=1, le=5000),
                            offset: Annotated[int, Query(ge=0)] = 0,
                            pr: Project = Depends(require_project("readonly")),
                            session: AsyncSession = Depends(get_session)):
    """Software grouped by product+version across the project, ranked.

    Each row: hosts/endpoints running it, version confidence, CVEs whose
    NVD range contains the version (KEV, CVSS, EPSS, Exploit-DB), a 0-100
    priority with its reasons, and a ready nuclei_confirm task to queue via
    POST /api/ghosts/tasks. Version-less generic labels are hidden unless
    include_noise. Read-only; sends nothing to any target.

    The ranking is cached per project and the filters select from it
    (#538): `computed_at` is when it was read, `cached` whether this call
    reused it, and it is never older than `max_staleness_s`. `stale` means
    scanner writes have landed since and a background rebuild is catching
    up, at most one per `rebuild_interval_s` (#545). See
    `softwareexposure._base` for what invalidates it.
    """
    from ..softwareexposure import exposure
    out = await exposure(session, pr.id, include_noise=include_noise,
                         min_priority=min_priority, search=search)
    out["items"] = out["items"][offset:offset + limit]
    out["returned"] = len(out["items"])
    out["project_code"] = pr.code
    return out


@router.post("", status_code=201)
async def create_software(body: Dossier, project: str = Query(...),
                          pr: Project = Depends(require_project("user")),
                          session: AsyncSession = Depends(get_session)):
    for deployment in body.deployments:
        deployment.documentation = Documentation()
    row = KnownSoftware(project_id=pr.id, name=body.name, name_key=name_key(body.name),
                        document=await dossiercache.dump(body))
    session.add(row)
    await _commit(session)
    invalidate_deployments()
    await broker.publish("software", action="create", project=pr.code)
    return await _out(row, pr.code)


@router.post("/import-inventory")
async def import_inventory(project: str = Query(...),
                            pr: Project = Depends(require_project("user")),
                            session: AsyncSession = Depends(get_session)):
    try:
        # The button is the explicit full import: every stored exchange,
        # not just the ones changed since the last refresh (#520).
        result = await merge_inventory(session, pr.id, full=True)
    except InventoryConflict as e:
        raise HTTPException(409, str(e)) from e
    if result["observations"] or result.get("removed"):
        invalidate_deployments()
        await broker.publish("software", action="import", project=pr.code)
    return result


@router.get("/fingerprints")
async def list_fingerprint_rules(user: User = Depends(get_current_user)):
    """Oddjob's own fingerprint rules, as shipped in app/fingerprints/rules.yaml."""
    rules = fingerprints.catalog()
    return {"revision": fingerprints.REVISION, "total": len(rules), "rules": rules,
            "source": "backend/app/fingerprints/rules.yaml",
            "guidance": "A match is an observation of a stored response, never a verified "
                        "version. Rules run automatically over new exchanges; "
                        "POST /api/software/fingerprints/run previews or applies them."}


@router.post("/fingerprints/run")
async def run_fingerprint_rules(project: str = Query(...),
                                dry_run: bool = Query(True),
                                limit: int = Query(2000, ge=1, le=20000),
                                pr: Project = Depends(require_project("readonly")),
                                user: User = Depends(get_current_user),
                                session: AsyncSession = Depends(get_session)):
    """Evaluate the rules over this project's stored web exchanges.

    dry_run (the default) reads up to `limit` exchanges, every one whatever
    was evaluated before, and returns the matches without writing. With
    dry_run=false, exchanges not yet evaluated against the current rules
    are labelled and Known Software is refreshed from them; `more` says
    whether rows remain for another call (the background refresh also
    finishes them).
    """
    if not dry_run:
        role = await effective_role(session, user, pr.id)
        if ROLE_ORDER[role] < ROLE_ORDER["user"]:
            raise HTTPException(403, f"user required on {pr.code} to apply fingerprints; "
                                     "use dry_run=true to preview")
    from .. import softwarework
    result = await softwarework.run_fingerprints(session, pr.id, dry_run=dry_run, limit=limit)
    if dry_run:
        return result
    if result["labels_changed"]:
        await broker.publish("web", action="fingerprint", project=pr.code)
    try:
        result["inventory"] = await merge_inventory(session, pr.id)
    except InventoryConflict as e:
        # The labels are written either way; the next refresh merges them.
        result["inventory"] = {"error": e.reason, "status": 409}
    inv = result["inventory"] or {}
    if inv.get("observations") or inv.get("removed"):
        invalidate_deployments()
        await broker.publish("software", action="import", project=pr.code)
    return result


@router.get("/guide")
async def software_guide(user: User = Depends(get_current_user)):
    """Load the shipped Known Software skill before working with row Intel."""
    path = Path(__file__).resolve().parents[2] / "skills/oddjob-software/SKILL.md"
    try:
        text = path.read_text()
    except OSError:
        # Said plainly rather than a 500: this is a packaging fault (the
        # file is shipped data the image has to carry), not a bad call.
        raise HTTPException(
            503, "the Known Software skill is not in this build "
            "(backend/skills/oddjob-software/SKILL.md is missing)") from None
    return {"skill": "oddjob-software", "instructions": text,
            "nuclei_execution_available": False}


def _deployment(doc: Dossier, deployment_id: str):
    deployment = next((d for d in doc.deployments if d.id == deployment_id), None)
    if deployment is None:
        raise HTTPException(404, "software deployment not found")
    return deployment


@router.post("/register")
async def register_software(body: SoftwareRegistration,
                            project: str = Query(...),
                            pr: Project = Depends(require_project("user")),
                            session: AsyncSession = Depends(get_session)):
    """Register one product on one endpoint without claiming a version or issuing a probe."""
    row = await session.scalar(select(KnownSoftware).where(
        KnownSoftware.project_id == pr.id, KnownSoftware.name_key == name_key(body.name)))
    if row:
        doc = await dossiercache.parse_document(row.document)
        deployment = next((d for d in doc.deployments if d.endpoint == body.endpoint), None)
        if deployment:
            return intel_summary(row.id, pr.code, row.revision, doc, deployment)
    else:
        doc = Dossier(name=body.name)
    deployment = Deployment(id="dep-" + uuid4().hex, endpoint=body.endpoint)
    doc.deployments.append(deployment)
    if row:
        result = await session.execute(update(KnownSoftware).where(
            KnownSoftware.id == row.id, KnownSoftware.revision == row.revision).values(
                document=await dossiercache.dump(doc), revision=row.revision + 1,
                updated_at=utcnow()))
        if result.rowcount != 1:
            raise HTTPException(409, "Software changed; retry registration.")
    else:
        row = KnownSoftware(project_id=pr.id, name=doc.name, name_key=name_key(doc.name),
                            document=await dossiercache.dump(doc))
        session.add(row)
    await _commit(session)
    await session.refresh(row)
    invalidate_deployments()
    await broker.publish("software", action="register", project=pr.code)
    return intel_summary(row.id, pr.code, row.revision, doc, deployment)


@router.get("/{software_id}/intel")
async def get_software_intel(software_id: int, deployment_id: str,
                             user: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)):
    """Read README.md, assessment and artifact indexes; fetch detailed content on demand."""
    row, code = await _get(session, user, software_id)
    doc = await dossiercache.parse_document(row.document)
    return intel_summary(row.id, code, row.revision, doc, _deployment(doc, deployment_id))


@router.get("/{software_id}/artifacts/{kind}/{artifact_id}")
async def read_software_artifact(software_id: int, deployment_id: str,
                                 kind: Literal["file", "template", "evidence", "run"],
                                 artifact_id: str,
                                 user: User = Depends(get_current_user),
                                 session: AsyncSession = Depends(get_session)):
    """Read one file, template, observation, or run indexed by get_software_intel."""
    row, code = await _get(session, user, software_id)
    doc = await dossiercache.parse_document(row.document)
    deployment = _deployment(doc, deployment_id)
    intel = deployment.intelligence
    if kind == "evidence":
        entries = [e for e in doc.evidence if e.id in deployment.evidence_ids]
    elif kind == "run":
        entries = intel.runs
    else:
        entries = intel.artifacts if kind == "file" else intel.templates
    item = next((a for a in entries if a.id == artifact_id), None)
    if item is None:
        raise HTTPException(404, "software artifact not found")
    return {"software_id": row.id, "project_code": code, "revision": row.revision,
            "deployment_id": deployment_id, "kind": kind, "artifact": item.model_dump(mode="json")}


@router.patch("/{software_id}/intel")
async def update_software_intel(software_id: int, body: SoftwareIntelWrite,
                                user: User = Depends(get_current_user),
                                session: AsyncSession = Depends(get_session)):
    """Change one file, link, template, agent confidence, or documentation record.

    File writes upsert by filename. Links upsert by id. Template revisions are appended;
    use a new id for a changed revision. This operation never modifies scanner runs or version.
    Documentation records the authenticated author and time. On 409, reread before editing again.
    """
    row, code = await _get(session, user, software_id, write=True)
    if row.revision != body.revision:
        raise HTTPException(409, "Software changed; reread Intel and retry your intended change.")
    doc = await dossiercache.parse_document(row.document)
    deployment = _deployment(doc, body.deployment_id)
    intel, change = deployment.intelligence, body.change
    if change.kind == "file":
        existing = next((a for a in intel.artifacts if a.filename == change.filename), None)
        artifact = ResearchArtifact(
            id=existing.id if existing else "file-" + uuid4().hex,
            filename=change.filename, content=change.content, description=change.description,
            added_by=user.username)
        intel.artifacts = [artifact if a.id == artifact.id else a for a in intel.artifacts]
        if not existing:
            intel.artifacts.append(artifact)
    elif change.kind == "link":
        intel.related_links = [link for link in intel.related_links if link.id != change.link.id]
        intel.related_links.append(change.link)
    elif change.kind == "template":
        if any(t.id == change.template.id for t in intel.templates):
            raise HTTPException(409, "Template id exists; attach a new revision with a new id.")
        intel.templates.append(change.template.model_copy(update={
            "submitted_by": user.username, "submitted_at": utcnow()}))
    elif change.kind == "confidence":
        deployment.confidence = change.confidence
        deployment.reasoning = change.reasoning
        deployment.assessed_by = user.username
        deployment.assessed_at = utcnow()
    elif change.kind == "documentation":
        deployment.documentation = Documentation(
            status=change.status, notes=change.notes, updated_by=user.username, updated_at=utcnow())
    # Revalidate collection bounds and cross-references before writing.
    from pydantic import ValidationError
    try:
        # In a worker thread, as the import does (#511, #540).
        doc, document = await revalidate_dossier(doc)
    except ValidationError as e:
        raise HTTPException(422, str(e)) from e
    result = await session.execute(update(KnownSoftware).where(
        KnownSoftware.id == row.id, KnownSoftware.revision == body.revision).values(
            document=document, revision=body.revision + 1, updated_at=utcnow()))
    if result.rowcount != 1:
        raise HTTPException(409, "Software changed; reread Intel and retry your intended change.")
    await _commit(session)
    invalidate_deployments()
    await broker.publish("software", action="update", project=code)
    return intel_summary(row.id, code, body.revision + 1, doc,
                         _deployment(doc, body.deployment_id))


@router.get("/{software_id}")
async def get_software(software_id: int, user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    return await _out(*(await _get(session, user, software_id)))


@router.put("/{software_id}")
async def update_software(software_id: int, body: SoftwareWrite,
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    row, code = await _get(session, user, software_id, write=True)
    # Documentation has its own revision-checked edit with authenticated provenance.
    # Older clients replacing a dossier may not send the field at all.
    current = await dossiercache.parse_document(row.document)
    documentation = {d.id: d.documentation for d in current.deployments}
    for deployment in body.dossier.deployments:
        deployment.documentation = documentation.get(deployment.id) or Documentation()
    try:
        result = await session.execute(update(KnownSoftware).where(
            KnownSoftware.id == row.id, KnownSoftware.revision == body.revision).values(
                name=body.dossier.name, name_key=name_key(body.dossier.name),
                document=await dossiercache.dump(body.dossier), revision=body.revision + 1,
                updated_at=utcnow()))
    except IntegrityError as e:
        await session.rollback()
        raise HTTPException(409, "This software name already exists in this project.") from e
    if result.rowcount != 1:
        raise HTTPException(409, "This dossier has changed. Close the editor and review it again.")
    await _commit(session)
    await session.refresh(row)
    invalidate_deployments()
    await broker.publish("software", action="update", project=code)
    return await _out(row, code)


# ------------------------------------------- file names stored as products (#13)
class CleanupIn(BaseModel):
    #: The project's code again: this removes rows, and the preview says which.
    confirm: str
    #: Continue a run that ended with `done` false.
    run: str | None = Field(None, pattern="^[0-9a-f]{32}$")


@contextlib.contextmanager
def _alone(what: str):
    try:
        with softwareclean.alone(what):
            yield
    except softwareclean.Busy as e:
        raise HTTPException(409, str(e)) from e


@router.get("/cleanup/preview")
async def cleanup_preview(project: str = Query(...),
                          _: User = Depends(require_site_admin),
                          session: AsyncSession = Depends(get_session)):
    """What a cleanup would remove or move in one project, with examples.
    Changes nothing. Refused while another preview or cleanup is running."""
    pr = (await session.execute(select(Project.id, Project.code).where(
        Project.code == project.upper()))).first()
    if pr is None:
        raise HTTPException(404, f"no project {project!r}")
    with _alone("preview"):
        return {"projects": [{"project": pr.code,
                              **await softwareclean.preview(session, pr.id)}]}


@router.post("/cleanup")
async def cleanup(body: CleanupIn, project: str = Query(...),
                  pr: Project = Depends(require_project("admin")),
                  _: User = Depends(require_site_admin),
                  user: User = Depends(require_person),
                  session: AsyncSession = Depends(get_session)):
    """Remove what the preview counts, for up to half a minute.

    What is removed is kept: export the run, or restore it. When `done` is
    false there is more; call again with the same `run`."""
    if body.confirm.strip().upper() != pr.code:
        raise HTTPException(422, f"confirm must be {pr.code}")
    if body.run and pr.id not in await softwareclean.projects_of(session, body.run):
        raise HTTPException(404, "no such cleanup in this project")
    pid, code = pr.id, pr.code
    with _alone("cleanup"):
        out = await softwareclean.clean(session, pid, by=user.username, run=body.run)
    await audit.record(session, "ui", "software.cleanup", user=user, commit=True,
                       project_code=code, detail=(
                           f"run {out['run']}: {out['asset_names']} asset name(s), "
                           f"{out['deployments']} deployment(s) ({out['moved']} moved to "
                           f"the product they name), {out['software']} "
                           f"product(s){'' if out['done'] else '; not finished'}"))
    invalidate_deployments()
    await broker.publish("software", action="import", project=code)
    return out


@router.get("/cleanup/runs")
async def cleanup_runs(project: str = Query(...),
                       pr: Project = Depends(require_project("admin")),
                       _: User = Depends(require_site_admin),
                       session: AsyncSession = Depends(get_session)):
    """Past cleanups, including what an inventory import removed by itself."""
    return await softwareclean.runs(session, pr.id)


@router.get("/cleanup/runs/{run}/export")
async def cleanup_export(run: str, _: User = Depends(require_site_admin),
                         session: AsyncSession = Depends(get_session)):
    """Everything a run removed, as JSON lines."""
    if not await softwareclean.projects_of(session, run):
        raise HTTPException(404, "no such cleanup")
    return StreamingResponse(
        softwareclean.export(run), media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="software-cleanup.ndjson"'})


@router.post("/cleanup/runs/{run}/restore")
async def cleanup_restore(run: str, _: User = Depends(require_site_admin),
                          user: User = Depends(require_person),
                          session: AsyncSession = Depends(get_session)):
    """Put back what a run removed and nothing has replaced since."""
    pids = await softwareclean.projects_of(session, run)
    if not pids:
        raise HTTPException(404, "no such cleanup")
    codes = (await session.execute(select(Project.code).where(
        Project.id.in_(pids)))).scalars().all()
    with _alone("restore"):
        out = await softwareclean.restore(session, run)
    await audit.record(session, "ui", "software.cleanup.restore", user=user, commit=True,
                       project_code=codes[0], detail=(
                           f"run {run[:32]}: {out['asset_names']} asset name(s), "
                           f"{out['deployments']} deployment(s)"))
    invalidate_deployments()
    for code in codes:
        await broker.publish("software", action="import", project=code)
    return out


@router.delete("/{software_id}", status_code=204)
async def delete_software(software_id: int, revision: int = Query(..., ge=1),
                          user: User = Depends(get_current_user),
                          session: AsyncSession = Depends(get_session)):
    row, code = await _get(session, user, software_id, write=True)
    result = await session.execute(delete(KnownSoftware).where(
        KnownSoftware.id == row.id, KnownSoftware.revision == revision))
    if result.rowcount != 1:
        raise HTTPException(409, "This dossier has changed; refresh before deleting.")
    await session.commit()
    invalidate_deployments()
    await broker.publish("software", action="delete", project=code)


@router.get("/{software_id}/handoff")
async def software_handoff(software_id: int, user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    row, code = await _get(session, user, software_id)
    return {"schema_version": 1, "target_type": "software", "software": await _out(row, code),
                "generated_at": utcnow(),
            "guidance": "Version is derived from a matched Nuclei template run. Confidence is "
                        "written independently by the research agent, with its reasoning and "
                        "author on the deployment. Keep deployment claims separate. "
                        "Read previous attempts and conflicting evidence. " + README_GUIDANCE +
                        " This handoff does not dispatch a task."}
