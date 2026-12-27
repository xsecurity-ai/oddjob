"""Automatic verification of secret findings (issue #541).

Verification existed (`app/secretvalidate.py`, the Ghost's allow-listed,
GET-only, host-pinned validators), but only when somebody asked: at crawl
time behind `Project.validate_secrets`, or one finding at a time from the
UI. So nearly every secret sat at "not validated", and a key that WAS
confirmed live still needed a person to mark it a true positive.

This worker checks every secret finding whose kind has a validator, once,
with nobody asking: new findings as they arrive (it is woken by the
`vulns` events every import already publishes) and the existing backlog
(the same query, newest first, so the backlog never starves fresh work).

**Not gated on `validate_secrets`.** At the repository owner's decision,
automatic verification of a stored finding runs in every project; the
switch keeps gating the crawl-time path and the manual route. The
engagement's dates and technique ceiling still apply (`roe.refusal`),
because those are about whether the engagement is running at all.

**Shape, and why** -- the same as `assetwork.AssetWorker` and
`agent.pocworker.Worker`:

* **Nothing here touches the network.** The worker only writes rows: it
  marks findings no validator can check (`skipped`, nothing sent) and
  queues a `secret_validate` task. The provider call happens on a Ghost,
  and the verdict comes back through the ordinary result route
  (`secretvalidate.apply_result`), which records Live, what was
  contacted and when, an audit entry, and -- for a live key -- triage
  true positive in the validator's name, never over a person's.
* **Serial and paced.** At most ONE automatic check outstanding per
  project (queued, claimed or running), and at least `STEP_DELAY`
  between two queued for the same project. A Ghost runs tasks in
  parallel, so without this a backlog of hundreds would fan out against
  the issuers at once -- the thing #444 said never to do.
* **Short transactions, bounded work.** Each project is one short
  session that commits and closes; a tick reads at most `SCAN_BATCH`
  candidates and marks at most `SCAN_BATCH` per project, and yields to
  the event loop between projects. Production is single-worker uvicorn:
  a tick that walked the whole table in one go would freeze every
  request, and one that held a transaction open would pin vacuum.
* **Only with a Ghost online.** A check queued with nothing to run it
  reads "validating" for ever. It is not queued, and `last` says why.
* **It outlives any error**, because a crashed background task fails
  silently and for ever.

`ODDJOB_SECRET_AUTOVERIFY=0` leaves the loop unstarted -- for the test
harness, whose suites assert untouched validation states, and as an
operator's off switch if a provider starts rate-limiting the egress.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time

from sqlalchemy import func, select

from . import holding, roe, secretdetector, secretvalidate
from .db import SessionLocal
from .events import broker
from .models import Agent, AgentTask, FindingSecret, Project, Target, Vuln

log = logging.getLogger("oddjob.secretautoverify")

#: Seconds between two automatic checks queued for one project. A check
#: is one GET to one issuer; this keeps a backlog of hundreds at a pace
#: no issuer reads as an attack, and a Ghost slot free for real work.
STEP_DELAY = float(os.environ.get("ODDJOB_SECRET_AUTOVERIFY_STEP", "15"))
#: Sleep when nothing is outstanding (cut short by a `vulns` event).
IDLE_SLEEP = 60.0
ERROR_SLEEP = 30.0
#: Candidates read per project per tick. Bounded so a tick is a few
#: milliseconds of work whatever the backlog.
SCAN_BATCH = 50
#: Automatic checks one project may have outstanding at once.
MAX_OUTSTANDING = 1

_LIVE_STATES = ("queued", "claimed", "running")
#: How the automatic pass's tasks are told apart: the basis is in the
#: args, written by `secretvalidate.queue_auto` and nothing else.
_AUTO_ARGS = f'%"basis": "{secretvalidate.BASIS_AUTO}"%'


def enabled() -> bool:
    return os.environ.get("ODDJOB_SECRET_AUTOVERIFY", "1") not in ("0", "false", "no")


async def _projects_with_backlog() -> list[int]:
    """Projects holding a secret finding nobody has checked. One query."""
    async with SessionLocal() as s:
        rows = (await s.execute(
            select(Target.project_id).distinct()
            .join(Vuln, Vuln.target_id == Target.id)
            .join(FindingSecret, FindingSecret.vuln_id == Vuln.id)
            .where(FindingSecret.validation_status.is_(None)))).scalars().all()
    return sorted(int(p) for p in rows)


async def project_tick(pid: int, last_queued: dict[int, float],
                       now: float | None = None) -> dict:
    """One bounded step for one project. -> what it did.

    {"marked": n, "queued": task id | None, "why": reason | None}
    """
    now = time.monotonic() if now is None else now
    out: dict = {"marked": 0, "queued": None, "why": None}
    async with SessionLocal() as s:
        pr = await s.get(Project, pid)
        if pr is None:
            out["why"] = "no such project"
            return out
        from .agent import missionctx
        held = await missionctx.hold(s, pid)
        rows = (await s.execute(
            select(FindingSecret, Vuln, Target)
            .join(Vuln, Vuln.id == FindingSecret.vuln_id)
            .join(Target, Target.id == Vuln.target_id)
            # The HOLDER, not a project the host is shared into: a
            # validation task must be in the finding's own engagement
            # (secretvalidate._finding refuses anything else).
            .where(Target.project_id == pid,  # holder only
                   FindingSecret.validation_status.is_(None),
                   # Sending a credential to its issuer is not something a
                   # mission's own finding or discovery sets off.
                   Vuln.mission_id.is_(None),
                   Target.id.not_in(held.target_ids))
            # Newest first: a finding that just arrived is checked before
            # the backlog, so "on create" means within a step, not after
            # the whole history.
            .order_by(FindingSecret.id.desc())
            .limit(SCAN_BATCH)
            # A candidate's credential is checked: that check is how
            # it gets validated.
            .execution_options(**holding.SEE))).all()
        todo = []
        for sec, v, tg in rows:
            if secretdetector.validation_rule(sec.detector) is None:
                secretvalidate.mark_no_validator(sec)
                out["marked"] += 1
            else:
                todo.append((sec, v, tg))
        if todo:
            out["why"] = await _why_not_queue(s, pr, last_queued, now)
            if out["why"] is None:
                sec, v, tg = todo[0]
                tid = await secretvalidate.queue_auto(
                    s, vuln=v, target=tg, project=pr, sec=sec)
                if tid is not None:
                    out["queued"] = tid
                    last_queued[pid] = now
        await s.commit()
    if out["marked"] or out["queued"]:
        await broker.publish("vulns", action="update", project=pr.code)
    if out["queued"]:
        await broker.publish("agents", action="task", project=pr.code)
    return out


async def _why_not_queue(s, pr: Project, last_queued: dict[int, float],
                         now: float) -> str | None:
    why = roe.refusal(pr, secretvalidate.KIND)
    if why is not None:
        return f"refused by the engagement: {why}"
    if now - last_queued.get(pr.id, -1e9) < STEP_DELAY:
        return "paced"
    outstanding = (await s.execute(
        select(func.count()).select_from(AgentTask).where(
            AgentTask.project_id == pr.id,
            AgentTask.kind == secretvalidate.KIND,
            AgentTask.status.in_(_LIVE_STATES),
            AgentTask.args.like(_AUTO_ARGS)))).scalar_one()
    if outstanding >= MAX_OUTSTANDING:
        return "a check is already outstanding"
    online = (await s.execute(
        select(Agent.id).where(Agent.project_id == pr.id,
                               Agent.status == "online").limit(1))).first()
    if online is None:
        return "no Ghost online to run the check"
    return None


class Worker:
    """The single background task. Started once, at startup."""

    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self.listener: asyncio.Task | None = None
        self.wake = asyncio.Event()
        self.last: str | None = None
        self.last_queued: dict[int, float] = {}
        self.consecutive_errors = 0

    async def tick(self) -> bool:
        """One pass over the projects with work. -> True if it did any."""
        did = False
        notes = []
        for pid in await _projects_with_backlog():
            r = await project_tick(pid, self.last_queued)
            did = did or bool(r["marked"] or r["queued"])
            if r["why"] and r["why"] != "paced":
                notes.append(f"project {pid}: {r['why']}")
            # Time-sliced: let requests in between projects.
            await asyncio.sleep(0)
        self.last = "; ".join(notes) or ("working" if did else
                                         "nothing outstanding")
        return did

    async def _listen(self) -> None:
        sub = await broker.subscribe(None)
        try:
            while True:
                try:
                    ev = json.loads(await sub.queue.get())
                except ValueError:
                    continue
                if ev.get("kind") == "vulns":
                    self.wake.set()
        finally:
            await broker.unsubscribe(sub)

    async def _loop(self) -> None:
        log.info("secret auto-verify worker started")
        # After the readiness window: a restart answers requests first.
        await asyncio.sleep(90)
        while True:
            try:
                did = await self.tick()
                self.consecutive_errors = 0
                self.wake.clear()
                try:
                    await asyncio.wait_for(
                        self.wake.wait(), STEP_DELAY if did else IDLE_SLEEP)
                except TimeoutError:
                    pass
                # A burst of import events is one wake, not a spin.
                await asyncio.sleep(2)
            except asyncio.CancelledError:
                log.info("secret auto-verify worker stopped")
                raise
            except Exception:                       # noqa: BLE001
                self.consecutive_errors += 1
                log.exception("secret auto-verify iteration failed")
                await asyncio.sleep(min(ERROR_SLEEP * self.consecutive_errors, 600))

    def start(self) -> None:
        if not enabled():
            self.last = "switched off (ODDJOB_SECRET_AUTOVERIFY=0)"
            return
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self._loop())
            self.listener = asyncio.create_task(self._listen())

    async def stop(self) -> None:
        for t in (self.task, self.listener):
            if t is not None:
                t.cancel()


worker = Worker()
