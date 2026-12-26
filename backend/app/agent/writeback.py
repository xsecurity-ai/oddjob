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

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import logbook, redact
from ..models import AgentMission, AgentTask, ExplorationNode, LogbookEntry, Target
from ..scopegate import as_host, task_hosts
from ..targetshare import in_project

log = logging.getLogger("oddjob.writeback")

#: These write their own entry when their result arrives.
_OWN_ENTRY = frozenset({"poc", "replay", "browser_replay", "secret_validate"})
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
    actor = _ACTOR.get()
    if actor is None or task.kind in _OWN_ENTRY:
        return
    try:
        args = json.loads(task.args or "{}")
        hosts = {(as_host(h) or h).lower() for h in task_hosts(args)}
        if not hosts:
            return
        ids = (await session.execute(
            select(Target.id).where(in_project(project_id), Target.host.in_(hosts))
            .order_by(Target.id).limit(MAX_HOSTS))).scalars().all()
        for tid in ids:
            await logbook.record_auto(
                session, target_id=tid, project_id=project_id,
                key=f"ai-task:{task.id}:{tid}", source="assistant", actor=actor,
                action=f"{task.kind} queued by the assistant (task {task.id})",
                outcome="info", technique=task.kind[:logbook.TECHNIQUE_MAX],
                detail="Queued; no result yet.", task_id=task.id)
    except Exception:                                    # noqa: BLE001
        log.warning("queued task %s not logged", task.id, exc_info=True)


async def finished(session: AsyncSession, task_id: int) -> None:
    """Turn the "queued" entries of a task into what came of it. Commits."""
    try:
        t = (await session.execute(
            select(AgentTask).where(AgentTask.id == task_id)
            .execution_options(populate_existing=True))).scalar_one_or_none()
        if t is None or t.status not in ("done", "failed", "cancelled"):
            return
        rows = (await session.execute(select(LogbookEntry).where(
            LogbookEntry.auto_key.like(f"ai-task:{t.id}:%")))).scalars().all()
        if not rows:
            return
        hidden = redact.sensitive(t.kind, t.args)
        said = (t.error if t.status != "done" else t.summary) or "no summary given"
        said = redact.MASK if hidden else redact.text(said)[:2000]
        # A scan that did not finish is a fact about the tool, not the host.
        outcome = "inconclusive" if t.status == "failed" else "info"
        detail = {"done": "Ran. ", "failed": "Did not complete, so it says "
                  "nothing about the host. ",
                  "cancelled": "Cancelled before it finished. "}[t.status] + said
        action = f"{t.kind} {t.status}, queued by the assistant (task {t.id})"
        for e in rows:
            await _rewrite(session, e, action=action, outcome=outcome, detail=detail)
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
        detail=f"Nothing was sent to the host. {redact.text(reason)[:1000]}",
        vuln_id=vuln_id)


async def mission_touched(session: AsyncSession, m: AgentMission,
                          target_ids: list[int],
                          secrets: list[str] | None = None) -> None:
    """Note a mission on each host its tools pointed at. Caller commits."""
    for tid in target_ids[:MAX_HOSTS]:
        await logbook.record_auto(
            session, target_id=tid, project_id=m.project_id,
            key=f"mission:{m.id}:{tid}", source="assistant", actor=f"mission {m.id}",
            action=f"mission {m.id} worked on this host", outcome="info",
            technique="mission",
            detail=f"Goal: {redact.text(m.goal, secrets or [])[:500]}")


async def mission_ended(session: AsyncSession, m: AgentMission,
                        secrets: list[str] | None = None) -> None:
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
        await mission_touched(session, m, list(dict.fromkeys([*named, *tasked])),
                              secrets)
        said = redact.text(m.report or m.reason or "", secrets or [])
        action = f"mission {m.id} ended: {m.status}"
        detail = f"Goal: {redact.text(m.goal, secrets or [])[:500]}\n\n{said[:4000]}"
        rows = (await session.execute(select(LogbookEntry).where(
            LogbookEntry.auto_key.like(f"mission:{m.id}:%")))).scalars().all()
        for e in rows:
            await _rewrite(session, e, action=action, outcome="info", detail=detail)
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
