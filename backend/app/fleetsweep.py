"""Settle work whose Ghost will never report it.

`agents.reap_lost` runs on another Ghost's heartbeat, and passes over a
disabled Ghost. That leaves two kinds of task `running` for ever: one held by
a Ghost that was disabled without closing its work, and one in a project where
no Ghost beats any more. Both are found here, on a clock.

Nothing queued is touched: a task waiting for a disabled Ghost is a person's
request, shown on the health page with a way to cancel or unpin it.
"""
from __future__ import annotations

import asyncio
import logging
import os
from datetime import UTC, datetime

from sqlalchemy import and_, or_, select

from . import workers
from .db import SessionLocal
from .events import broker
from .models import Agent, AgentTask, Project

log = logging.getLogger("oddjob.fleetsweep")

EVERY = 60
WARMUP = 45


async def sweep(now: datetime | None = None) -> dict[str, int]:
    """One pass. -> how many tasks were closed and how many put back."""
    from .routers import agents as fleet

    now = now or datetime.now(UTC)
    out = {"closed": 0, "requeued": 0}
    in_flight = AgentTask.status.in_(("claimed", "running"))
    changed: set[int] = set()

    async with SessionLocal() as s:
        ids = (await s.execute(
            select(AgentTask.agent_id).distinct()
            .join(Agent, Agent.id == AgentTask.agent_id)
            .where(in_flight, Agent.status == "disabled"))).scalars().all()
    for aid in ids:
        async with SessionLocal() as s:
            a = await s.get(Agent, aid)
            if a is None or a.status != "disabled":
                continue
            # Closed, not requeued: nothing on the row says whether a person
            # stopped this Ghost, and running a scan twice needs a reason.
            done = await fleet.release_held(
                s, a, f"{a.name} is disabled and was still down as running "
                      "this", requeue=False, now=now)
            await s.commit()
            out["closed"] += done["closed"]
            if done["closed"]:
                changed.add(a.project_id)

    # The ordinary lost-Ghost rules, for projects with nobody left to beat.
    async with SessionLocal() as s:
        pids = (await s.execute(
            select(AgentTask.project_id).distinct()
            .outerjoin(Agent, Agent.id == AgentTask.agent_id)
            .where(in_flight, or_(
                AgentTask.agent_id.is_(None),
                and_(Agent.status != "disabled",
                     Agent.last_seen < now - fleet.LOST_AFTER))))).scalars().all()
    for pid in pids:
        if not fleet._reap_due(pid):
            continue
        async with SessionLocal() as s:
            freed = await fleet.reap_lost(s, pid)
            await s.commit()
        out["requeued"] += freed
        if freed:
            changed.add(pid)

    if changed:
        async with SessionLocal() as s:
            codes = (await s.execute(select(Project.code).where(
                Project.id.in_(changed)))).scalars().all()
        for code in codes:
            await broker.publish("agents", action="task", project=code)
    return out


class Worker:
    def __init__(self) -> None:
        self.task: asyncio.Task | None = None

    async def _loop(self) -> None:
        await asyncio.sleep(WARMUP)
        while True:
            try:
                r = await sweep()
                said = "nothing abandoned"
                if r["closed"] or r["requeued"]:
                    said = (f"closed {r['closed']} and requeued "
                            f"{r['requeued']} abandoned task(s)")
                    log.warning("%s", said)
                workers.report("fleet_sweep", said)
            except asyncio.CancelledError:
                raise
            except Exception as e:               # noqa: BLE001
                log.exception("fleet sweep failed")
                workers.report("fleet_sweep", error=type(e).__name__)
            await asyncio.sleep(EVERY)

    def start(self) -> None:
        if os.environ.get("ODDJOB_FLEET_SWEEP", "1") == "0":
            return
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self.task and not self.task.done():
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass


worker = Worker()
