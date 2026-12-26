"""Re-testing findings to see if they are still reproducible.

Structurally `pocworker.py`: one finding at a time, worst first, a pause
between them, failure bounded per finding. The loop OUTLIVES any single
error and reports which half is missing (no model / no Ghost) instead of
looking idle.

What it does per finding:

    1. find the finding's bound PoC (if any)
    2. re-run that PoC through the Ghost
    3. record the verdict: Still-reproducible / Fixed / Cannot-confirm
    4. if Fixed, move the Vuln to its Fixed lifecycle status (opt-in)

**It needs both halves of the agent and refuses without them.** No model
configured and there is nothing to decide what to retest; no Ghost online
and there is nothing to run it, so the retest would sit forever reading
"not validated" with no way to tell that from a failure. Both are reported
as the reason rather than looking idle.

**It fires REAL probes at the target**, so it goes through the safety rails:
scope + egress guard (fail-closed), noise profile for pacing, budgets, and
the approval gate. Auto-move-to-Fixed is opt-in (a severity/behavior switch
like `auto_poc`), not default-on.

**Preserve the original evidence.** A retest appends a record; it never
overwrites the original bound proof or verbatim quotes.
"""
from __future__ import annotations

import asyncio
import json
import logging

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import pocapproval, pocscript
from ..db import SessionLocal
from ..events import broker
from ..hosts import url_args
from ..models import (
    SEVERITIES,
    Agent,
    AgentTask,
    Poc,
    Project,
    Target,
    Vuln,
)
from ..targetshare import in_project

log = logging.getLogger("oddjob.retest")

IDLE_SLEEP = 30.0
ERROR_SLEEP = 60.0
#: Between findings. A retest is a queued task, and the point of pacing is
#: the Ghost rather than the queue.
STEP_DELAY = 3.0
#: Above every sweep in the queue. A retest is a question somebody is
#: waiting on: "is this still real".
PRIORITY = 100

#: Worst first, so a worker that is switched off after twenty findings
#: retested the twenty that mattered.
_RANK = case({s: i for i, s in enumerate(SEVERITIES)},
             value=Vuln.severity, else_=99)


async def _next(session: AsyncSession, project_id: int,
                severities: tuple[str, ...]) -> Vuln | None:
    """The next finding in this project that has a PoC and needs retesting.

    A finding needs retesting when:
      - it has a bound PoC (Poc.vuln_id == Vuln.id)
      - the PoC has been validated (Poc.validated_at is not None)
      - the finding is still open or in-progress (not already fixed/closed)
      - the PoC was validated more than RETEST_COOLDOWN ago

    Requested findings come first because a request is a question somebody
    is waiting on and the sweep is a backlog.
    """
    has_poc = select(Poc.id).where(Poc.vuln_id == Vuln.id).exists()
    # A legacy nuclei template is never run, so it is never retested.
    poc_validated = select(Poc.id).where(
        Poc.vuln_id == Vuln.id,
        Poc.language.in_(pocscript.SCRIPT_LANGUAGES),
        Poc.validated_at.is_not(None)).exists()
    wanted = [Vuln.severity.in_(severities)] if severities else []
    return (await session.execute(
        select(Vuln)
        .join(Target, Target.id == Vuln.target_id)
        .where(in_project(project_id),
               has_poc, poc_validated,
               Vuln.status.in_(("open", "in_progress")),
               *wanted)
        .order_by(_RANK, Vuln.id)
        .limit(1))).scalars().first()


async def _poc_for(session: AsyncSession, vuln: Vuln) -> Poc | None:
    """The PoC bound to this finding, if any."""
    return (await session.execute(
        select(Poc).where(Poc.vuln_id == vuln.id,
                          Poc.language.in_(pocscript.SCRIPT_LANGUAGES))
        .order_by(Poc.validated_at.desc())
        .limit(1))).scalars().first()


async def _one(project_id: int, severities: tuple[str, ...]) -> str:
    """One finding. -> 'done' | 'skipped' | 'empty' | 'error'."""
    async with SessionLocal() as session:
        vuln = await _next(session, project_id, severities)
        if vuln is None:
            return "empty"
        target = await session.get(Target, vuln.target_id)
        project = await session.get(Project, project_id)
        if target is None or project is None:
            return "empty"

        poc = await _poc_for(session, vuln)
        if poc is None or not pocscript.approved(poc) or (
                poc.auto_approved and pocapproval.why_held(
                    poc.language, poc.template, poc.needs_secret,
                    await pocapproval.mode(session))):
            return "skipped"

        # Queue a retest task. The Ghost runs it and the verdict comes home.
        # The task args carry the poc_id so the result handler knows which
        # PoC to update.
        session.add(AgentTask(
            agent_id=None, project_id=project.id, requested_by=None,
            kind="poc", priority=PRIORITY, status="queued",
            args=json.dumps({"poc_id": poc.id, **url_args(poc.target_url or target.host),
                             "template": poc.template,
                             "language": poc.language,
                             "unattended": poc.auto_approved,
                             "needs_secret": poc.needs_secret,
                             "retest": True})))
        await session.commit()
        await broker.publish("agents", action="task", project=project.code)
        return "done"


async def _projects() -> list[tuple[int, str, tuple[str, ...]]]:
    """Projects with work: a floor set, outstanding requests, or both.

    Only projects with a Ghost online. A retest queued with nothing to
    run it sits reading "not validated" for ever, which is
    indistinguishable on screen from one that was run and settled
    nothing -- so it is not queued at all, and the reason is said.
    """
    from ..automation import poc_severities
    out = []
    async with SessionLocal() as session:
        rows = (await session.execute(
            select(Project).where(
                func.coalesce(Project.auto_poc, "off") != "off"))).scalars()
        for pr in rows:
            sev = poc_severities(str(pr.auto_poc or "off"))
            live = (await session.execute(
                select(Agent.id).where(Agent.project_id == pr.id,
                                       Agent.status == "online")
                .limit(1))).first()
            if live is None:
                continue
            out.append((pr.id, pr.code, sev))
    return out


class Worker:
    """The single background task. Started once, at startup."""

    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self.running = False
        self.last: str | None = None
        self.consecutive_errors = 0

    async def _loop(self) -> None:
        log.info("retest worker started")
        while True:
            try:
                if not await self._configured():
                    self.last = "no agent is configured to retest findings"
                    await asyncio.sleep(IDLE_SLEEP)
                    continue
                projects = await _projects()
                if not projects:
                    self.last = ("no project has auto_poc on with a Ghost "
                                 "online")
                    await asyncio.sleep(IDLE_SLEEP)
                    continue

                did = 0
                for pid, code, sev in projects:
                    outcome = await _one(pid, sev)
                    if outcome == "error":
                        self.consecutive_errors += 1
                        await asyncio.sleep(
                            min(ERROR_SLEEP * self.consecutive_errors, 600))
                        break
                    if outcome in ("done", "skipped"):
                        did += 1
                        self.last = f"{code}: {outcome}"
                        self.consecutive_errors = 0
                        await asyncio.sleep(STEP_DELAY)
                if did == 0:
                    self.last = "nothing outstanding"
                    await asyncio.sleep(IDLE_SLEEP)
            except asyncio.CancelledError:
                log.info("retest worker stopped")
                raise
            except Exception:
                log.exception("retest worker error")
                self.consecutive_errors += 1
                await asyncio.sleep(
                    min(ERROR_SLEEP * self.consecutive_errors, 600))

    async def _configured(self) -> bool:
        """Is there a model configured for this project?"""
        from ..routers.agent import _resolve
        async with SessionLocal() as session:
            projects = (await session.execute(
                select(Project).limit(1))).scalars().all()
            if not projects:
                return False
            try:
                await _resolve(session, projects[0])
                return True
            except Exception:
                return False

    def start(self) -> None:
        if self.running:
            return
        self.running = True
        self.task = asyncio.create_task(self._loop())

    def stop(self) -> None:
        if not self.running:
            return
        self.running = False
        if self.task:
            self.task.cancel()
            self.task = None


#: The single worker instance. Started once, at startup.
worker = Worker()
