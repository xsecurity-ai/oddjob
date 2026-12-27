"""What the built-in AI did to a target, written to that target by the code.

A model told to log its work may not. These entries do not depend on it:
a task it queued, what came of that task, a proof it could not write, and
how a mission ended. All go through `logbook.record_auto`, keyed, so each
is one entry however often it is delivered.
"""
from __future__ import annotations

import contextlib
import contextvars
import json
import logging
from collections.abc import Iterator

from sqlalchemy import delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import logbook, redact
from ..models import (
    AgentMission,
    AgentTask,
    ExplorationNode,
    LogbookEntry,
    Poc,
    Target,
    Vuln,
    WebAddress,
)
from ..scopegate import as_host, task_hosts
from ..targetshare import in_project
from ..tasking import NOT_TESTED

log = logging.getLogger("oddjob.writeback")

#: These usually write their own entry when their result arrives, and that
#: one replaces ours. A run that failed writes none, so ours stays.
_OWN_ENTRY = frozenset({"poc", "replay", "browse", "browser_replay", "secret_validate"})
#: A sweep is not worth an entry on every one of hundreds of hosts.
MAX_HOSTS = 20

_ACTOR: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "oddjob_ai_actor", default=None)


@contextlib.contextmanager
def acting(actor: str | None) -> Iterator[None]:
    """Tasks queued inside were queued by the model, for `actor`."""
    token = _ACTOR.set(actor)
    try:
        yield
    finally:
        _ACTOR.reset(token)


async def queued(session: AsyncSession, project_id: int, task: AgentTask) -> None:
    """Note on each host that the model queued this. Caller commits."""
    from .. import dossier

    actor = _ACTOR.get()
    if actor is None:
        return
    try:
        args = json.loads(task.args or "{}")
        hosts = [(as_host(h) or h).lower() for h in task_hosts(args)]
        ids = [t.id for t in await dossier.resolve(
            session, hosts, in_project(project_id), limit=MAX_HOSTS)]
        # Some kinds name a row rather than a host.
        for key, model in (("poc_id", Poc), ("vuln_id", Vuln), ("web_id", WebAddress)):
            if str(args.get(key) or "").isdigit():
                ids += (await session.execute(
                    select(model.target_id)
                    .join(Target, Target.id == model.target_id)
                    .where(model.id == int(args[key]), in_project(project_id))
                    )).scalars().all()
        for tid in list(dict.fromkeys(ids))[:MAX_HOSTS]:
            await logbook.record_auto(
                session, target_id=tid, project_id=project_id,
                key=f"ai-task:{task.id}:{tid}", source="assistant", actor=actor,
                action=f"{task.kind} queued by the assistant (task {task.id})",
                outcome="info", technique=task.kind[:logbook.TECHNIQUE_MAX],
                detail="Queued; no result yet.", task_id=task.id)
    except Exception:                                    # noqa: BLE001
        log.warning("queued task %s not logged", task.id, exc_info=True)


async def _said(session: AsyncSession, target_id: int, value: object, n: int) -> str:
    """Free text made fit for a host's shared log book."""
    from .. import dossier

    target = await session.get(Target, target_id)
    if target is None:
        return ""
    return (await dossier.cleaner(session, target)).free(value, n)


async def finished(session: AsyncSession, task_id: int) -> None:
    """Turn the "queued" entries of a task into what came of it. Commits."""
    try:
        t = (await session.execute(
            select(AgentTask).where(AgentTask.id == task_id)
            .execution_options(populate_existing=True))).scalar_one_or_none()
        if t is None or t.status not in (
                "done", "failed", "cancelled", NOT_TESTED):
            return
        rows = (await session.execute(select(LogbookEntry).where(
            LogbookEntry.auto_key.like(f"ai-task:{t.id}:%")))).scalars().all()
        if not rows:
            return
        if t.kind in _OWN_ENTRY:
            own = set((await session.execute(select(LogbookEntry.target_id).where(
                LogbookEntry.task_id == t.id,
                or_(LogbookEntry.auto_key.is_(None),
                    LogbookEntry.auto_key.not_like("ai-task:%"))))).scalars())
            for e in [e for e in rows if e.target_id in own]:
                await session.execute(delete(ExplorationNode).where(
                    ExplorationNode.logbook_id == e.id))
                await session.delete(e)
                rows = [r for r in rows if r is not e]
        hidden = redact.sensitive(t.kind, t.args)
        said = (t.error if t.status != "done" else t.summary) or "no summary given"
        # A scan that did not finish is a fact about the tool, not the host.
        outcome = ("inconclusive" if t.status in ("failed", NOT_TESTED)
                   else "info")
        detail = {"done": "Ran. ", "failed": "Did not complete, so it says "
                  "nothing about the host. ",
                  NOT_TESTED: "Ran, but the site gives no answer that can be "
                  "judged. ",
                  "cancelled": "Cancelled before it finished. "}[t.status]
        action = f"{t.kind} {t.status.replace('_', ' ')}, queued by the assistant (task {t.id})"
        for e in rows:
            text = redact.MASK if hidden else await _said(session, e.target_id, said, 2000)
            await _rewrite(session, e, action=action, outcome=outcome,
                           detail=detail + text)
        await session.commit()
    except Exception:                                    # noqa: BLE001
        await session.rollback()
        log.warning("result of task %s not logged", task_id, exc_info=True)


async def no_proof(session: AsyncSession, *, target_id: int, project_id: int,
                   vuln_id: int, reason: str) -> None:
    """The model could not write a check for a finding. Caller commits."""
    await logbook.record_auto(
        session, target_id=target_id, project_id=project_id,
        key=f"poc-draft:{vuln_id}", source="assistant", actor="assistant(proof)",
        action=f"proof drafting for finding #{vuln_id}: none could be written",
        outcome="inconclusive", technique="poc",
        detail="Nothing was sent to the host. "
               + await _said(session, target_id, reason, 1000),
        vuln_id=vuln_id)


async def mission_touched(session: AsyncSession, m: AgentMission,
                          target_ids: list[int]) -> None:
    """Note a mission on each host its tools pointed at. Caller commits."""
    try:
        for tid in target_ids[:MAX_HOSTS]:
            await logbook.record_auto(
                session, target_id=tid, project_id=m.project_id,
                key=f"mission:{m.id}:{tid}", source="assistant",
                actor=f"mission {m.id}",
                action=f"mission {m.id} worked on this host", outcome="info",
                technique="mission",
                detail=f"Goal: {await _said(session, tid, m.goal, 500)}")
    except Exception:                                    # noqa: BLE001
        log.warning("mission %s not noted on its targets", m.id, exc_info=True)


async def mission_ended(session: AsyncSession, m: AgentMission) -> None:
    """Leave how a mission ended on the hosts it worked. Caller commits."""
    from .. import dossier
    try:
        named = [t.id for t in await dossier.mentioned(
            session, m.goal, [m.project_id], limit=MAX_HOSTS)]
        tasked = (await session.execute(
            select(LogbookEntry.target_id)
            .join(AgentTask, AgentTask.id == LogbookEntry.task_id)
            .where(AgentTask.mission_id == m.id,
                   LogbookEntry.auto_key.like("ai-task:%"))
            .distinct().limit(MAX_HOSTS))).scalars().all()
        await mission_touched(session, m, list(dict.fromkeys([*named, *tasked])))
        action = f"mission {m.id} ended: {m.status}"
        rows = (await session.execute(select(LogbookEntry).where(
            LogbookEntry.auto_key.like(f"mission:{m.id}:%")))).scalars().all()
        for e in rows:
            goal = await _said(session, e.target_id, m.goal, 500)
            said = await _said(session, e.target_id, m.report or m.reason or "", 4000)
            await _rewrite(session, e, action=action, outcome="info",
                           detail=f"Goal: {goal}\n\n{said}")
    except Exception:                                    # noqa: BLE001
        log.warning("mission %s not logged on its targets", m.id, exc_info=True)


async def _rewrite(session: AsyncSession, e: LogbookEntry, *, action: str,
                   outcome: str, detail: str) -> None:
    """Update an automatic entry and the graph node that mirrors it."""
    await logbook.update(session, e, {"action": action, "outcome": outcome,
                                      "detail": detail}, actor=e.actor)
    await session.execute(
        update(ExplorationNode).where(ExplorationNode.logbook_id == e.id,
                                      ExplorationNode.node_type == "fact")
        .values(title=action, outcome=outcome))
