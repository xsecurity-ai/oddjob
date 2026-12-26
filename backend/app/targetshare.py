"""Which targets belong to a project, now that one can belong to several.

A target is a member of the project that holds it (`Target.project_id`)
and of every project in `target_shares` for it. **Every** question of
the form "the targets of project P" must be asked through `in_project`
or `in_projects` -- never `Target.project_id == P`. The two agree for
an unshared target and disagree for a shared one, and the disagreement
is invisible until a shared host is missing from one side's list, its
findings are missing from one side's report, or a Ghost result for it
creates a duplicate row.

`backend/tests/sharetest.py` greps for the bare comparison so it cannot
creep back in unnoticed.
"""
from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import ColumnElement, and_, delete, func, or_, select, union_all
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Target, TargetShare


def _shared_into(pid) -> ColumnElement[bool]:
    return Target.id.in_(
        select(TargetShare.target_id).where(TargetShare.project_id == pid))


def in_project(pid) -> ColumnElement[bool]:
    """Target is a member of project `pid`: holds it, or has it shared in.

    `pid` may be an int or a column expression (a correlated
    `Project.id`), which is why it is not typed narrower.
    """
    return or_(Target.project_id == pid, _shared_into(pid))


def in_projects(ids: Iterable[int]) -> ColumnElement[bool]:
    """Member of any of `ids`. An empty list matches nothing, honestly."""
    ids = list(ids)
    return or_(Target.project_id.in_(ids),
               Target.id.in_(select(TargetShare.target_id)
                             .where(TargetShare.project_id.in_(ids))))


async def shared_count(session: AsyncSession, pid: int) -> int:
    """How many of the project's targets another project also has, whether
    this one holds them or has them shared in."""
    return (await session.execute(
        select(func.count(func.distinct(TargetShare.target_id)))
        .join(Target, Target.id == TargetShare.target_id)
        .where(or_(TargetShare.project_id == pid,
                   Target.project_id == pid)))).scalar_one()


def membership():
    """(target_id, pid): one row per project a target belongs to.

    For per-project counts -- the projects list groups by this instead
    of `Target.project_id`, or a shared host would be counted only
    where it happens to be held.
    """
    return union_all(
        select(Target.id.label("target_id"), Target.project_id.label("pid")),
        select(TargetShare.target_id.label("target_id"),
               TargetShare.project_id.label("pid")),
    ).subquery("target_membership")


async def projects_of(session: AsyncSession, target_id: int) -> list[int]:
    """Every project the target belongs to, holder first."""
    holder = (await session.execute(
        select(Target.project_id).where(Target.id == target_id))).scalar_one()
    rest = (await session.execute(
        select(TargetShare.project_id).where(
            TargetShare.target_id == target_id)
        .order_by(TargetShare.id))).scalars().all()
    return [holder, *[p for p in rest if p != holder]]


async def is_member(session: AsyncSession, target: Target, pid: int) -> bool:
    """Python-side twin of `in_project`, for a row already in hand."""
    if target.project_id == pid:
        return True
    return (await session.execute(
        select(TargetShare.id).where(and_(TargetShare.target_id == target.id,
                                          TargetShare.project_id == pid))
    )).first() is not None


async def leave(session: AsyncSession, target: Target, pid: int) -> str:
    """Take the target out of project `pid` without destroying it.

    -> "unshared"  it was shared into `pid`; the link is gone.
    -> "handed"    `pid` held it; the oldest other member now holds it.
    -> "sole"      `pid` is its only project; the caller decides whether
                   that means deleting it. Nothing is changed.

    Symmetric on purpose: once shared, neither side is the "real" one,
    so the holding project leaving must not take the host away from the
    project that stays.
    """
    if target.project_id != pid:
        await session.execute(delete(TargetShare).where(
            TargetShare.target_id == target.id,
            TargetShare.project_id == pid))
        return "unshared"
    heir = (await session.execute(
        select(TargetShare).where(TargetShare.target_id == target.id)
        .order_by(TargetShare.id).limit(1))).scalars().first()
    if heir is None:
        return "sole"
    target.project_id = heir.project_id
    await session.delete(heir)
    await session.flush()
    return "handed"


async def visible_to(session: AsyncSession, target: Target,
                     vis: Iterable[int] | None) -> bool:
    """Whether a caller who can read projects `vis` can read this target.

    `vis` None is a site admin: everything. Otherwise ANY project the
    target belongs to will do -- a shared host is readable from either
    side, which is the point of sharing it.
    """
    if vis is None:
        return True
    allowed = set(vis)
    if target.project_id in allowed:
        return True
    return any(p in allowed for p in await projects_of(session, target.id))


async def best_role(session: AsyncSession, user, target: Target) -> str | None:
    """The caller's strongest role on any project the target belongs to."""
    from .models import ROLE_ORDER
    from .security import effective_role
    best = None
    for pid in await projects_of(session, target.id):
        r = await effective_role(session, user, pid)
        if r is not None and (best is None or ROLE_ORDER[r] > ROLE_ORDER[best]):
            best = r
    return best


async def share_codes(session: AsyncSession,
                      target_ids: Iterable[int]) -> dict[int, list[str]]:
    """{target_id: [project codes, holder first]} for SHARED targets only.

    One query for a page of rows. A target missing from the result is in
    one project, which is the ordinary case and needs no label.
    """
    from .models import Project
    ids = list(target_ids)
    if not ids:
        return {}
    rows = (await session.execute(
        select(TargetShare.target_id, Project.code)
        .join(Project, Project.id == TargetShare.project_id)
        .where(TargetShare.target_id.in_(ids))
        .order_by(TargetShare.id))).all()
    if not rows:
        return {}
    shared = {tid for tid, _ in rows}
    holders = dict((await session.execute(
        select(Target.id, Project.code)
        .join(Project, Project.id == Target.project_id)
        .where(Target.id.in_(shared)))).all())
    out: dict[int, list[str]] = {tid: [holders[tid]] for tid in shared}
    for tid, code in rows:
        if code not in out[tid]:
            out[tid].append(code)
    return out
