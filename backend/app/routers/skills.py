"""The skill catalogue: browse, load, and (site admins) manage.

A skill is instructions the agent follows, so writing one reaches every
engagement: every change here is site-admin only. Reading needs a sign-in.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import roe, skillindex, skills, skillstore
from ..db import get_session
from ..models import Agent, Project, SkillCall, SkillEntry, User
from ..security import get_current_user, require_project, require_site_admin

router = APIRouter(prefix="/api/skills", tags=["skills"])

#: Product guides also served by their own routes and tools, so a visibility
#: switch here would not keep anyone from reading them.
GUIDES = ("oddjob-reports", "oddjob-software")
#: Ghost task kinds that cannot be built from a host alone.
NEEDS_INPUT = {"replay": "needs the request to send: queue it from a captured exchange",
               "browse": "needs the page and the steps: use browse_page"}


class SkillFiles(BaseModel):
    files: dict[str, str] = Field(max_length=skillstore.MAX_FILES)


class Visibility(BaseModel):
    for_agent: bool
    for_mcp: bool


def _shipped() -> set[str]:
    return {s.slug for s in skills.load_all()}


@router.get("")
async def list_skills(q: str = "", via: str = "",
                      _: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """One row per skill, no bodies. `q` filters; `via=mcp` or `via=agent`
    keeps only what that caller may load."""
    entries = await skillstore.entries(session)
    shipped = _shipped()
    found = skillindex.search(await skillstore.catalogue(session, via or None), q)
    keywords = {s.slug: s.keywords for s in found}
    rows = skillindex.index(found)
    for r in rows:
        if via not in skillstore.VIA:
            # For the page's own filter. A model gets short rows and searches here.
            r["keywords"] = keywords[r["slug"]]
        e = entries.get(r["slug"])
        r["custom"] = r["slug"] not in shipped
        r["for_agent"] = e.for_agent if e else True
        r["for_mcp"] = e.for_mcp if e else True
    return {"items": rows, "total": len(rows)}


@router.get("/stats")
async def stats(limit: int = Query(20, ge=1, le=200),
                _: User = Depends(require_site_admin),
                session: AsyncSession = Depends(get_session)):
    """What has been loaded, how often, and what was asked for and missing."""
    rows = (await session.execute(
        select(SkillCall.slug, SkillCall.found, func.count(), func.max(SkillCall.at))
        .group_by(SkillCall.slug, SkillCall.found))).all()
    calls = {slug: (n, at) for slug, found, n, at in rows if found}
    missed = {slug: n for slug, found, n, _at in rows if not found}
    recent = (await session.execute(
        select(SkillCall, Project.code)
        .outerjoin(Project, Project.id == SkillCall.project_id)
        .order_by(SkillCall.id.desc()).limit(limit))).all()
    known = [s.slug for s in await skillstore.catalogue(session)]
    return {
        "skills": len(known),
        "calls": sum(n for n, _at in calls.values()),
        "unused": [s for s in known if s not in calls],
        "ranking": [{"slug": s, "calls": n, "last": at} for s, (n, at) in
                    sorted(calls.items(), key=lambda kv: (-kv[1][0], kv[0]))],
        "missed": [{"slug": s, "calls": n} for s, n in
                   sorted(missed.items(), key=lambda kv: (-kv[1], kv[0]))[:50]],
        "recent": [{"slug": c.slug, "via": c.via, "found": c.found, "at": c.at,
                    "project": code} for c, code in recent],
    }


@router.post("/upload", status_code=201)
async def upload(slug: str, overwrite: bool = False, file: UploadFile = File(...),
                 _: User = Depends(require_site_admin),
                 session: AsyncSession = Depends(get_session)):
    """Install a skill from a .zip holding a SKILL.md."""
    data = await file.read(skillstore.MAX_ZIP + 1)
    try:
        files = skillstore.unzip(data)
    except skills.SkillRejected as e:
        raise HTTPException(422, str(e)) from e
    return await _save(session, slug, files, overwrite=overwrite)


async def _save(session: AsyncSession, slug: str, files: dict, *, overwrite: bool):
    try:
        skillstore.check_files(slug, files)
    except skills.SkillRejected as e:
        raise HTTPException(422, str(e)) from e
    if slug in _shipped() or slug in ("stats", "upload"):
        raise HTTPException(409, f"{slug!r} is a built-in name")
    e = await session.get(SkillEntry, slug)
    if e is None:
        e = SkillEntry(slug=slug)
        session.add(e)
    elif e.files and not overwrite:
        raise HTTPException(409, f"a skill named {slug!r} already exists")
    e.files = files
    await session.commit()
    return {"slug": slug, "files": sorted(files)}


@router.get("/{slug}")
async def read_skill(slug: str, file: str = "", via: str = "",
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """One skill in full. `file` returns one of its other files instead."""
    s = skillindex.pick(await skillstore.catalogue(session, via or None), slug)
    if via == "mcp":
        await skillstore.record(slug, via, found=s is not None)
    if s is None:
        raise HTTPException(404, f"no skill {slug!r}")
    files = await skillstore.files_of(session, slug) or {}
    if file:
        if file not in files:
            raise HTTPException(404, f"no file {file!r} in {slug!r}")
        return {"slug": slug, "file": file, "content": files[file]}
    return {"slug": s.slug, "name": s.name, "category": s.category,
            "description": s.description, "keywords": s.keywords,
            "roe_tier": s.roe_tier, "triggers": s.triggers,
            "ghost_tasks": s.ghost_tasks, "instructions": s.body,
            "files": sorted(files), "custom": slug not in _shipped()}


@router.put("/{slug}")
async def write_skill(slug: str, body: SkillFiles, create: bool = False,
                      _: User = Depends(require_site_admin),
                      session: AsyncSession = Depends(get_session)):
    """Create or replace a custom skill's files."""
    return await _save(session, slug, body.files, overwrite=not create)


class Run(BaseModel):
    host: str = Field(min_length=1, max_length=253)
    #: "" lets routing pick a ghost, "all" is every ghost online, else names.
    ghosts: str = Field("", max_length=2000)
    #: The go for an `active` skill. `operator-go` cannot be released here.
    confirm: bool = False


def _targets(kind: str, host: str) -> list[str]:
    """A browser only opens URLs; a bare host is tried both ways."""
    if kind == "screenshot" and "://" not in host:
        return [f"https://{host}", f"http://{host}"]
    return [host]


async def run_skill(session: AsyncSession, pr: Project, user: User, slug: str,
                    body: Run, via: str) -> dict:
    """Queue a skill's Ghost tasks for one host at the top priority band.

    Scope, rules of engagement and the skill's tier apply as for a campaign;
    every task goes through the same chokepoint as `task_ghost`.
    """
    from ..agent import gate as approvals
    from ..taskqueue import PRIORITY_CRITICAL
    from .agents import TaskIn, _eligible_agents, create_pooled_task, create_task

    s = skillindex.pick(await skillstore.catalogue(session, via), slug)
    if via in skillstore.VIA:
        await skillstore.record(slug, via, found=s is not None, project_id=pr.id)
    if s is None:
        raise HTTPException(404, f"no skill {slug!r}")
    if not s.ghost_tasks:
        raise HTTPException(422, f"{slug!r} lists no ghost tasks: read it and "
                                 "work it by hand")
    gate = roe.skill_gate(s.roe_tier)
    if gate == "operator":
        raise HTTPException(403, f"{slug!r} is operator-run: draft it for a person")
    if gate == "confirm" and not body.confirm:
        return {"slug": slug, "queued": 0, "tasks": [], "needs_confirm": True,
                "note": f"{s.roe_tier} skill: it would queue "
                        f"{', '.join(s.ghost_tasks)} on {body.host}. Ask the "
                        "operator, then pass confirm."}

    chosen: list[Agent | None] = [None]
    if body.ghosts.strip():
        if body.ghosts.strip().lower() == "all":
            # The routing's own idea of present: a busy ghost counts.
            chosen = list(await _eligible_agents(session, pr.id))
        else:
            mine = (await session.execute(
                select(Agent).where(Agent.project_id == pr.id)
                .order_by(Agent.id))).scalars().all()
            names = {n.strip() for n in body.ghosts.split(",") if n.strip()}
            chosen = [a for a in mine if a.name in names and a.status != "disabled"]
            if missing := names - {a.name for a in chosen}:
                raise HTTPException(404, f"no ghost: {', '.join(sorted(missing))}")
        if not chosen:
            raise HTTPException(409, "no ghost is online on this project")

    # Ids and names first: a refused task rolls the session back.
    where = [(a.id, a.name) if a else (None, None) for a in chosen]
    pid = pr.id
    queued, errors = [], []
    for agent_id, name in where:
        for kind in s.ghost_tasks:
            if kind in NEEDS_INPUT:
                errors.append({"kind": kind, "ghost": name,
                               "error": f"{kind} {NEEDS_INPUT[kind]}"})
                continue
            try:
                task = TaskIn(kind=kind, args={"targets": _targets(kind, body.host)},
                              priority=PRIORITY_CRITICAL)
                # A rule on tasking holds here too, or a skill is a way round it.
                # The ghost is named as `task_ghost` names it, so a rule
                # about one ghost holds here too.
                decision = await approvals.decide(
                    "task_ghost", {"kind": kind, "targets": [body.host],
                                   **({"agent": name} if name else {})})
                if decision is not None and not decision.allow:
                    errors.append({"kind": kind, "ghost": name, "error": decision.reason,
                                   "approval_id": decision.approval_id})
                    continue
                project = await session.get(Project, pid)
                out = await (create_pooled_task(task, pr=project, user=user,
                                                session=session)
                             if agent_id is None else
                             create_task(agent_id, task, pr=project, user=user,
                                         session=session))
            except (HTTPException, ValueError) as e:
                await session.rollback()
                await session.refresh(user)
                errors.append({"kind": kind, "ghost": name,
                               "error": str(getattr(e, "detail", e))})
                continue
            queued.append({"task_id": out.id, "kind": kind, "ghost": name,
                           **({"warning": out.warning} if out.warning else {})})
    return {"slug": slug, "queued": len(queued), "tasks": queued, "errors": errors,
            "warnings": sorted({q["warning"] for q in queued if "warning" in q}),
            "note": "queued ahead of normal work; results import when a ghost "
                    "reports back"}


@router.post("/{slug}/run")
async def run_route(slug: str, body: Run, via: str = "agent",
                    pr: Project = Depends(require_project("user")),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Run a skill on this project's ghosts."""
    # "ui" is a person pressing Run: visibility is about what models load.
    return await run_skill(session, pr, user, slug, body,
                           via if via in (*skillstore.VIA, "ui") else "agent")


@router.put("/{slug}/visibility")
async def set_visibility(slug: str, body: Visibility,
                         _: User = Depends(require_site_admin),
                         session: AsyncSession = Depends(get_session)):
    """Who may load it: the built-in agent, MCP clients, both or neither."""
    if slug in GUIDES:
        raise HTTPException(409, f"{slug!r} is a product guide every caller can read")
    if skillindex.pick(await skillstore.catalogue(session), slug) is None:
        raise HTTPException(404, f"no skill {slug!r}")
    e = await session.get(SkillEntry, slug)
    if e is None:
        e = SkillEntry(slug=slug)
        session.add(e)
    e.for_agent, e.for_mcp = body.for_agent, body.for_mcp
    await session.commit()
    return {"slug": slug, **body.model_dump()}


class Changes(BaseModel):
    #: {path: new text, or null to delete the file}
    changes: dict[str, str | None] = Field(min_length=1, max_length=skillstore.MAX_FILES)


@router.patch("/{slug}/files")
async def edit_files(slug: str, body: Changes,
                     _: User = Depends(require_site_admin),
                     session: AsyncSession = Depends(get_session)):
    """Change some files of a custom skill, leaving the others as they are now.
    The row is locked, so two people editing different files both keep theirs."""
    e = await session.get(SkillEntry, slug, with_for_update=True)
    if slug in _shipped() or e is None or not e.files:
        raise HTTPException(404, f"no custom skill {slug!r}")
    files = dict(e.files)
    for path, text in body.changes.items():
        if text is None:
            files.pop(path, None)
        else:
            files[path] = text
    return await _save(session, slug, files, overwrite=True)


@router.delete("/{slug}", status_code=204)
async def delete_skill(slug: str, _: User = Depends(require_site_admin),
                       session: AsyncSession = Depends(get_session)):
    e = await session.get(SkillEntry, slug)
    if slug in _shipped() or e is None or not e.files:
        raise HTTPException(404, f"no custom skill {slug!r}")
    await session.delete(e)
    await session.commit()
