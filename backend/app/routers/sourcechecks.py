"""AI source checks: what they look for, what a run would cost, and what one
found. The work is in repos/review.py.

A run starts only when a signed-in person has seen its estimate. The
exception is the standing order, and that needs an earlier run a person
started. An API key or a model can ask for an estimate and read results.
"""
from __future__ import annotations

import asyncio
import json
import re
from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, targetshare
from ..db import get_session
from ..models import (
    Project,
    Repository,
    RepositoryCheck,
    RepositoryReview,
    RepositoryReviewCandidate,
    RepositoryReviewUnit,
    Target,
    User,
    Vuln,
)
from ..repos import review, service
from ..repos.checks import MAX_TEXT, BadCheck, Check, catalog, parse, prompts, source
from ..security import get_current_user, require_project
from .repositories import Audience, _load, _person

router = APIRouter(prefix="/api/source-checks", tags=["repositories"])


# ------------------------------------------------------------------ checks
def _row(c: Check, r: RepositoryCheck | None) -> dict:
    return {"slug": c.slug, "name": c.name, "description": c.description,
            "category": c.category, "noise": c.noise, "references": c.references,
            "built_in": c.built_in, "state": r.state if r else "on",
            "created_by": r.created_by if r else None,
            "reviewed_by": r.reviewed_by if r else None}


async def _rows(session: AsyncSession, pr: Project) -> dict[str, RepositoryCheck]:
    return {r.slug: r for r in (await session.execute(select(RepositoryCheck).where(
        RepositoryCheck.project_id == pr.id))).scalars()}


@router.get("")
async def list_checks(pr: Project = Depends(require_project("readonly")),
                      session: AsyncSession = Depends(get_session)):
    """Every check this project could run, built in and its own."""
    mine = await _rows(session, pr)
    out = [_row(c, mine.get(c.slug)) for c in catalog().values()]
    for r in mine.values():
        if r.definition is None:
            continue
        try:
            out.append(_row(parse(r.definition), r))
        except BadCheck as e:
            out.append({"slug": r.slug, "name": r.slug, "description": e.reason,
                        "category": "custom", "noise": "normal", "references": [],
                        "built_in": False, "state": "off", "created_by": r.created_by,
                        "reviewed_by": r.reviewed_by})
    s = source()
    return {"items": out, "source": {"upstream": s["upstream"], "commit": s["commit"],
                                     "license": s["license"]}}


async def _mine(session: AsyncSession, pr: Project, slug: str) -> RepositoryCheck | None:
    return (await session.execute(select(RepositoryCheck).where(
        RepositoryCheck.project_id == pr.id, RepositoryCheck.slug == slug)
        .with_for_update())).scalar_one_or_none()


@router.get("/check/{slug}")
async def get_check(slug: str, pr: Project = Depends(require_project("readonly")),
                    session: AsyncSession = Depends(get_session)):
    r = await _mine(session, pr, slug)
    if r is not None and r.definition is not None:
        return {"slug": slug, "definition": r.definition, "built_in": False, "state": r.state}
    if slug not in catalog():
        raise HTTPException(404, "no such check")
    return {"slug": slug, "definition": catalog()[slug].text, "built_in": True,
            "state": r.state if r else "on"}


class CheckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    definition: str = Field(max_length=MAX_TEXT)


class StateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    state: Literal["on", "off"]


def _parse(text: str) -> Check:
    try:
        c = parse(text)
    except BadCheck as e:
        raise HTTPException(422, str(e)) from e
    if c.slug in catalog():
        raise HTTPException(409, f"{c.slug} is a built-in check; choose another slug")
    return c


@router.post("", status_code=201)
async def add_check(body: CheckIn, request: Request,
                    pr: Project = Depends(require_project("admin")),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Add a check of this project's own, or save one that was edited. Saving
    is the review: it is on afterwards, and says whose decision that was."""
    _person(request, "adding or editing a source check")
    c = _parse(body.definition)
    r = await _mine(session, pr, c.slug)
    if r is None:
        r = RepositoryCheck(project_id=pr.id, slug=c.slug, created_by=user.username)
        session.add(r)
    r.definition, r.state, r.reviewed_by = body.definition, "on", user.username
    await audit.record(session, audit.current_actor(), "source_check.save", user=user,
                       project_code=pr.code, detail=c.slug)
    try:
        await session.commit()
    except IntegrityError as e:
        raise HTTPException(409, "somebody else just added that check") from e
    return _row(c, r)


@router.put("/check/{slug}")
async def set_state(slug: str, body: StateIn, request: Request,
                    pr: Project = Depends(require_project("admin")),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Switch one check on or off for this project."""
    r = await _mine(session, pr, slug)
    if r is None:
        if slug not in catalog():
            raise HTTPException(404, "no such check")
        r = RepositoryCheck(project_id=pr.id, slug=slug, created_by=user.username)
        session.add(r)
    if body.state == "on" and r.state == "draft":
        _person(request, "switching on a drafted check")
        r.reviewed_by = user.username
    r.state = body.state
    await audit.record(session, audit.current_actor(), "source_check.state", user=user,
                       project_code=pr.code, detail=f"{slug} {body.state}")
    await session.commit()
    return {"slug": slug, "state": r.state}


@router.delete("/check/{slug}", status_code=204)
async def delete_check(slug: str, pr: Project = Depends(require_project("admin")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Delete one of this project's own. Its findings stay."""
    got = await session.execute(delete(RepositoryCheck).where(
        RepositoryCheck.project_id == pr.id, RepositoryCheck.slug == slug,
        RepositoryCheck.definition.is_not(None)))
    if not got.rowcount:
        raise HTTPException(404, "this project has no check of its own with that name")
    await audit.record(session, audit.current_actor(), "source_check.delete", user=user,
                       project_code=pr.code, detail=slug)
    await session.commit()


class DraftIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    vuln_id: int


def _names(pr: Project, repo: Repository | None, v: Vuln, hosts: list[str]) -> list[str]:
    """Words that would say whose code a check came from."""
    raw = [pr.code, pr.name, pr.client, *(hosts or ())]
    if repo is not None:
        raw += [repo.owner, repo.name]
    for h in hosts:
        raw += [x for x in h.split(".")[:-1] if x not in ("www", "api", "app", "dev", "test")]
    raw += [x for x in re.split(r"[/.]", v.file_path or "")[:-1]
            if x.lower() not in ("src", "app", "lib", "main", "server", "index", "java",
                                 "test", "api", "routes", "models", "views", "utils", "org")]
    return sorted({x.strip() for x in raw if x and len(x.strip()) >= 4},
                  key=len, reverse=True)


@router.post("/draft", status_code=201)
async def draft_check(body: DraftIn, pr: Project = Depends(require_project("admin")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Have the model draft a check from a finding, for a person to review.

    Names, hosts, addresses and paths are taken out of what is sent, and a
    draft that still has one is refused. It never runs until somebody saves
    it, and belongs to this project only.
    """
    from ..agent.cvssworker import _known_secrets, _mask
    from ..agent.llmcontent import add_call
    from ..agent.untrusted import frame
    v = await session.get(Vuln, body.vuln_id)
    if v is None or pr.id not in await targetshare.projects_of(session, v.target_id):
        raise HTTPException(404, "finding not found")
    known = await _known_secrets(session, v.target_id)
    if known is None:
        raise HTTPException(409, "a stored credential could not be decrypted, so it cannot be "
                                 "kept out of what the model reads")
    repo = await session.get(Repository, v.repository_id) if v.repository_id else None
    target = await session.get(Target, v.target_id)
    hosts = [target.host] if target.kind == "host" else []
    names = _names(pr, repo, v, hosts)

    def clean(text: str) -> str:
        text = _mask(text, known, hosts)
        for n in names:
            text = re.sub(re.escape(n), "[name]", text, flags=re.IGNORECASE)
        return text
    material = json.dumps({"title": clean(v.title), "severity": v.severity,
                           "description": clean((v.description or "")[:8000]),
                           "kind_of_file": (v.file_path or "").rpartition(".")[2][:10]})
    try:
        chain = await review._models(session, pr)
    except review.Paused as e:
        raise HTTPException(409, str(e)) from e
    pid, uid, vid = pr.id, user.username, v.id
    await session.commit()
    said, text = await review.plain(chain, prompts.DRAFT, frame(material), project_id=pid)
    for c in said.calls:
        await add_call(session, c)
    await session.commit()
    if said.error:
        raise HTTPException(502, f"no draft: {said.error}")
    m = re.search(r"^---\n.*?\n---\n.*", text.strip().removeprefix("```").strip(), re.S | re.M)
    text = (m.group(0) if m else "").removesuffix("```").strip() + "\n"
    if any(re.search(re.escape(n), text, re.IGNORECASE) for n in (*names, *hosts)):
        raise HTTPException(502, "the draft still named something from this engagement, so it "
                                 "was not kept. Try again, or write one by hand.")
    try:
        c = _parse(text)
    except HTTPException as e:
        raise HTTPException(502, "the model did not write a usable check "
                                 f"({e.detail}). Try again, or write one by hand.") from e
    if await _mine(session, pr, c.slug):
        raise HTTPException(409, f"this project already has a check named {c.slug}")
    session.add(RepositoryCheck(project_id=pid, slug=c.slug, definition=text, state="draft",
                                from_vuln_id=vid, created_by=uid))
    await audit.record(session, audit.current_actor(), "source_check.draft", user=user,
                       project_code=pr.code, detail=f"{c.slug} from finding {vid}")
    await session.commit()
    return {"slug": c.slug, "definition": text, "state": "draft"}


# -------------------------------------------------------------------- runs
class RunOut(BaseModel):
    id: int
    repository_id: int
    commit: str | None
    status: str
    detail: str | None
    changed_only: bool
    fresh: bool
    passes: int
    token_cap: int
    tokens_used: int
    estimate: dict
    coverage: dict | None
    model: str | None
    requested_by: str | None
    confirmed_by: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    conversations_done: int = 0
    conversations: int = 0


def _out(r: RepositoryReview, done: int = 0, total: int = 0) -> RunOut:
    cover = json.loads(r.coverage) if r.coverage and r.finished_at else None
    return RunOut(**{k: getattr(r, k) for k in RunOut.model_fields if k not in (
        "estimate", "coverage", "conversations_done", "conversations")},
        estimate=json.loads(r.estimate or "{}"), coverage=cover,
        conversations_done=done, conversations=total)


async def _counts(session: AsyncSession, ids: list[int]) -> dict[int, tuple[int, int]]:
    U = RepositoryReviewUnit
    return {i: (d, n) for i, d, n in (await session.execute(select(
        U.review_id, func.count().filter(U.status.not_in(("queued", "running"))), func.count())
        .where(U.review_id.in_(ids or [0])).group_by(U.review_id))).all()}


@router.get("/runs")
async def list_runs(repository_id: int, user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    repo, _ = await _load(session, user, repository_id)
    rows = (await session.execute(select(RepositoryReview).where(
        RepositoryReview.repository_id == repo.id)
        .order_by(RepositoryReview.id.desc()).limit(50))).scalars().all()
    n = await _counts(session, [r.id for r in rows])
    return [_out(r, *n.get(r.id, (0, 0))) for r in rows]


class RunIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repository_id: int
    passes: int = Field(1, ge=1, le=review.MAX_PASSES)
    token_cap: int | None = Field(None, ge=10_000, le=1_000_000_000)
    #: Read again what an earlier run read and which has not changed.
    fresh: bool = False


@router.post("/runs", status_code=202)
async def estimate_run(body: RunIn, user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Work out what a run would read and cost. Asks no model anything."""
    repo, pr = await _load(session, user, body.repository_id, "user")
    if why := (await service.source_refusal(session, "agent", pr)
               or await service.refusal(session, pr, repo)):
        raise HTTPException(403, why)
    if not repo.snapshot:
        raise HTTPException(409, "pull this repository first")
    old = await review.live(session, repo.id)
    if old is not None:
        if old.status != "estimated":
            raise HTTPException(409, "a run of this repository has not finished")
        old.status, old.detail = "stopped", "replaced by a new estimate"
        old.finished_at = datetime.now(UTC)
    r = await review.request(session, repo, by=user.username, passes=body.passes,
                             cap=body.token_cap, fresh=body.fresh)
    await session.commit()
    review.worker.wake()
    await service.changed(pr.code)
    return _out(r)


async def _run(session: AsyncSession, user: User, run_id: int, minimum: str = "readonly"
               ) -> tuple[RepositoryReview, Repository, Project]:
    r = await session.get(RepositoryReview, run_id)
    if r is None:
        raise HTTPException(404, "run not found")
    repo, pr = await _load(session, user, r.repository_id, minimum)
    return r, repo, pr


@router.get("/runs/{run_id}")
async def get_run(run_id: int, audience: Audience = "person",
                  user: User = Depends(get_current_user),
                  session: AsyncSession = Depends(get_session)):
    """One run: progress, what it left out and why, and what it reported."""
    r, _repo, pr = await _run(session, user, run_id, "user")
    if why := await service.source_refusal(session, audience, pr):
        raise HTTPException(403, why)      # what it reported quotes the source
    C, U = RepositoryReviewCandidate, RepositoryReviewUnit
    cand = (await session.execute(select(C).where(C.review_id == r.id)
                                  .order_by(C.id))).scalars().all()
    again = (await session.execute(select(U.vuln_id, U.status, U.detail).where(
        U.review_id == r.id, U.kind == "recheck"))).all()
    done, total = (await _counts(session, [r.id])).get(r.id, (0, 0))
    known = catalog()
    return {**_out(r, done, total).model_dump(),
            "skipped": [{"slug": k, "name": known[k].name if k in known else k, "why": v}
                        for k, v in sorted(json.loads(r.skipped or "{}").items())],
            "reported": [{
                "id": c.id, "title": c.title, "file_path": c.path, "line_number": c.line,
                "quote": c.quote, "explanation": c.detail,
                "severity": review.severity_of(c.cvss_vector, c.severity),
                "cvss_vector": c.cvss_vector, "checks": json.loads(c.slugs),
                "passes": json.loads(c.passes), "verdict": c.verdict, "reason": c.reason,
                "fix": c.fix, "vuln_id": c.vuln_id} for c in cand],
            "rechecked": [{"vuln_id": v, "status": st, "detail": d} for v, st, d in again]}


class StartIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    #: The number of tokens on the screen the person agreed to.
    confirm_tokens: int


@router.post("/runs/{run_id}/start")
async def start_run(run_id: int, body: StartIn, request: Request,
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Start an estimated run, or continue a paused one."""
    _person(request, "starting a source check run")
    r, repo, pr = await _run(session, user, run_id, "user")
    if r.status not in ("estimated", "paused"):
        raise HTTPException(409, f"this run is {r.status}")
    if why := (await service.source_refusal(session, "agent", pr)
               or await service.refusal(session, pr, repo)):
        raise HTTPException(403, why)
    need = json.loads(r.estimate or "{}").get("tokens", 0)
    if body.confirm_tokens != need:
        raise HTTPException(409, "the estimate changed; look at it again")
    await review.begin(session, r, user.username)
    await review.announce(session, "source_check.start", r, user, pr.code,
                          f"repository {repo.id}, about {need} tokens, limit {r.token_cap}")
    await session.commit()
    review.worker.wake()
    await service.changed(pr.code)
    return _out(r)


@router.post("/runs/{run_id}/stop")
async def stop_run(run_id: int, user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    """Stop it. What it has already filed stays."""
    r, _repo, pr = await _run(session, user, run_id, "user")
    if r.status in ("done", "stopped", "failed"):
        raise HTTPException(409, f"this run is already {r.status}")
    await review.Worker._stop(session, r, f"stopped by {user.username}")
    await review.announce(session, "source_check.stop", r, user, pr.code, "stopped")
    await session.commit()
    await service.changed(pr.code)
    return _out(r)


@router.post("/runs/{run_id}/file/{candidate_id}", status_code=201)
async def file_candidate(run_id: int, candidate_id: int, request: Request,
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Make a finding of something the second reading did not confirm."""
    _person(request, "filing an unconfirmed report")
    r, repo, pr = await _run(session, user, run_id, "user")
    c = await session.get(RepositoryReviewCandidate, candidate_id)
    if c is None or c.review_id != r.id:
        raise HTTPException(404, "not part of this run")
    if c.vuln_id:
        raise HTTPException(409, "it is already a finding")
    from ..agent.cvssworker import _known_secrets
    code = review.Code(repo, await _known_secrets(session, repo.target_id) or [])
    if repo.commit != r.commit or await asyncio.to_thread(code.problem, c.path, c.line, c.quote):
        raise HTTPException(409, "the code has changed since; run the checks again")
    v = await review.file_it(session, repo, c)
    await review.announce(session, "source_check.file", r, user, pr.code, f"finding {v.id}")
    vid = v.id
    await session.commit()
    await review.publish(pr.code)
    return {"vuln_id": vid}
