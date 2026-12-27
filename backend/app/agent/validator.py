"""Validating a candidate finding before it is published.

`app/holding.py` decides what is held. This is what gets it out again,
and every candidate does get out:

    reproduced (exit 0)            published, `validated`, with the proof
    positively disproved, by a     `false_positive`: not published, kept
    script a person approved       as the suppression record
    disproved by one nobody read   published, `could_not_validate`, for a
                                   person to decide: a model wrote the
                                   script, after reading text the target
                                   controls
    anything else                  published, `could_not_validate`, with
                                   the reason

A **positive disproof** is all of: the script exited 1, it printed a
`DISPROVED:` line, and the model, shown the output, agrees. An error, a
timeout, a host that did not answer, a model that refused or could not be
reached, a script that exited 1 without saying why -- none of those is one.

**Nothing waits for ever.** A candidate is published as
`could_not_validate` when there has been no script-capable Ghost for
`GHOST_GRACE`, when its run has not finished within `RUN_TIMEOUT`, when the
model failed `MAX_ATTEMPTS` times, or at `DEADLINE` whatever the cause.
With no model at all it is published as `not_validated`.

**Secrets never go to the model.** A finding that carries a credential is
decided by the allow-listed validators (app/secretvalidate.py): accepted
by the issuer is validated; rejected, unknown or no validator is
`could_not_validate`. A rejected key is NOT a false positive -- it was in
the asset, which is the finding (see `secretvalidate.auto_triage`).

**Paced.** One model call per step, worst severity first, at most
`MAX_IN_FLIGHT` runs per project, within the task token budget. An import
can deliver thousands.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
from datetime import UTC, datetime, timedelta

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import holding, lineage, pocapproval, pocscript, roe, secretdetector, secretvalidate, slack
from ..db import SessionLocal
from ..events import broker
from ..hosts import url_args
from ..models import (
    SEVERITIES,
    AgentTask,
    Approval,
    FindingSecret,
    Poc,
    Project,
    Target,
    Vuln,
)
from ..scopegate import index_for
from ..timeline import record
from . import untrusted
from .llmcontent import add_call
from .pocbuild import JUDGE, Rejected, judgement, parse

log = logging.getLogger("oddjob.validator")

IDLE_SLEEP = 15.0
ERROR_SLEEP = 60.0
#: Between two model calls.
STEP_DELAY = float(os.environ.get("ODDJOB_VALIDATION_STEP", "3"))
MAX_IN_FLIGHT = 2
MAX_ATTEMPTS = 3
#: Rows moved without a model call per project per cycle.
BATCH = 100
GHOST_GRACE = timedelta(minutes=15)
RUN_TIMEOUT = timedelta(minutes=30)
DEADLINE = timedelta(
    hours=float(os.environ.get("ODDJOB_VALIDATION_DEADLINE_HOURS", "24")))
#: Scanners whose findings are credentials even when no value was stored.
SECRET_SCANNERS = ("trufflehog",)
#: What reaches Slack on publication, as an import would have.
ANNOUNCE_AT = ("critical", "high")
ANNOUNCE_CAP = 5

_RANK = case({s: i for i, s in enumerate(SEVERITIES)},
             value=Vuln.severity, else_=99)


def _aware(d: datetime | None) -> datetime | None:
    return d.replace(tzinfo=UTC) if d and d.tzinfo is None else d


async def publish(session: AsyncSession, v: Vuln, state: str,
                  reason: str | None = None, evidence: str | None = None,
                  actor: str = "validator") -> None:
    """Make a held finding a vulnerability entry. Caller commits."""
    if v.validation_state == holding.AWAITING:
        await pocapproval.close(session, v.validation_poc_id,
                                "the finding was published without it")
    v.validation_state = state
    v.validation_reason = reason[:4000] if reason else None
    if evidence:
        v.validation_evidence = evidence[:8000]
    v.validation_finished_at = datetime.now(UTC)
    v.validation_task_id = None
    for poc in (await session.execute(
            select(Poc).where(Poc.vuln_id == v.id, Poc.held.is_(True))
            .execution_options(**holding.SEE))).scalars():
        poc.held = False
    target = await session.get(Target, v.target_id)
    project = await session.get(Project, target.project_id) if target else None
    if project is not None and project.auto_triage:
        v.ai_triage_queued_at = datetime.now(UTC)
    await session.flush()
    if target is None or project is None:
        return
    words = state.replace("_", " ")
    await record(session, target.id, "vuln",
                 f"{v.severity.upper()}: {v.title} ({words})"[:400],
                 detail=reason, actor=actor, source="validator")
    await lineage.emit_finding(session, project.id, vuln_id=v.id,
                               title=v.title, target_id=target.id,
                               source="assistant", actor=actor)


async def suppress(session: AsyncSession, v: Vuln, reason: str,
                   evidence: str) -> None:
    """Disproved: never a vulnerability entry, and remembered."""
    v.validation_state = holding.FALSE_POSITIVE
    v.validation_reason = reason[:4000]
    v.validation_evidence = evidence[:8000]
    v.validation_finished_at = datetime.now(UTC)
    v.validation_task_id = None
    v.triage = "false_positive"
    v.triage_note = reason[:4000]
    v.triage_by = f"{secretvalidate.VALIDATOR_TRIAGE_PREFIX}proof"
    v.triage_at = datetime.now(UTC)
    target = await session.get(Target, v.target_id)
    if target is not None:
        await record(session, target.id, "vuln",
                     f"not filed, disproved: {v.title}"[:400],
                     detail=reason, actor="validator", source="validator")
    await session.flush()


class _Publisher:
    """Publishes, and afterwards announces what an import would have."""

    def __init__(self) -> None:
        self.ids: list[int] = []
        self.changed = False

    async def publish(self, session, v, state, reason=None, evidence=None):
        await publish(session, v, state, reason, evidence)
        self.ids.append(v.id)
        self.changed = True

    async def announce(self, pid: int) -> None:
        if not self.ids:
            return
        async with SessionLocal() as session:
            project = await session.get(Project, pid)
            rows = (await session.execute(
                select(Vuln, Target.host).join(Target, Target.id == Vuln.target_id)
                .where(Vuln.id.in_(self.ids), Vuln.severity.in_(ANNOUNCE_AT))
                .order_by(_RANK, Vuln.id).limit(ANNOUNCE_CAP))).all()
            for v, host in rows:
                await slack.announce_finding(
                    session, project, severity=v.severity, host=host,
                    title=v.title, port=v.port, protocol=v.protocol,
                    detail=v.description, vuln_id=v.id)


def _secretish(v: Vuln, sec: FindingSecret | None) -> bool:
    return sec is not None or (v.scanner or "") in SECRET_SCANNERS


async def _secret_step(session: AsyncSession, project: Project, v: Vuln,
                       sec: FindingSecret | None, target: Target,
                       out: _Publisher) -> None:
    """Decide a credential finding from the validators, never the model."""
    if sec is None:
        await out.publish(session, v, holding.COULD_NOT,
                          "a secret scanner's finding with no stored value to "
                          "check")
        return
    status = sec.validation_status
    if status == "valid":
        await out.publish(session, v, holding.VALIDATED,
                          evidence=sec.validation_message
                          or f"accepted by the issuer ({sec.validator})")
        return
    if status == "invalid":
        await out.publish(
            session, v, holding.COULD_NOT,
            "the issuer rejected the credential: revoked, expired, or not a "
            "real key. It was still found where this says.",
            sec.validation_message)
        return
    if status in ("undetermined", "skipped"):
        await out.publish(session, v, holding.COULD_NOT,
                          sec.validation_message or f"the check was {status}")
        return
    if status is None:
        if secretdetector.validation_rule(sec.detector) is None:
            secretvalidate.mark_no_validator(sec)
            await out.publish(session, v, holding.COULD_NOT,
                              sec.validation_message)
            return
        why = roe.refusal(project, secretvalidate.KIND)
        if why:
            await out.publish(session, v, holding.COULD_NOT,
                              f"refused by the engagement: {why}")
            return
        if v.mission_id is None:
            await secretvalidate.queue_auto(session, vuln=v, target=target,
                                            project=project, sec=sec)
        else:
            await out.publish(session, v, holding.COULD_NOT,
                              "a mission's finding: its credential is not sent "
                              "anywhere unattended")
    # `pending`: the check is on a Ghost. The deadline bounds the wait.


def _run_report(task: AgentTask) -> dict:
    try:
        return (json.loads(task.output or "") or {}).get("poc") or {}
    except (ValueError, TypeError, AttributeError):
        return {}


async def _judge(pid: int, vid: int) -> str:
    """A run said DISPROVED. Ask the model whether the output really does."""
    from .pocworker import _ask, _brief, _with_model
    async with SessionLocal() as session:
        v = await session.get(Vuln, vid, execution_options=holding.SEE)
        if v is None or v.validation_state != holding.VALIDATING:
            return "skipped"
        project = await session.get(Project, pid)
        target = await session.get(Target, v.target_id)
        task = await session.get(AgentTask, v.validation_task_id)
        poc = await session.get(Poc, v.validation_poc_id,
                                execution_options=holding.SEE)
        report = _run_report(task)
        output = str(report.get("output") or "")[-6000:]
        script = (poc.template if poc else "") or ""
        b = await _brief(session, v, project, target.host, None)
        b = await _with_model(session, project, b)
    body = "\n\n".join([
        f"The finding, {b.severity} on {b.host}:\n"
        + untrusted.frame(f"{b.title}\n\n{(b.description or '')[:4000]}"),
        "The script:\n" + untrusted.frame(script[:8000]),
        "Its output:\n" + untrusted.frame(output),
    ])
    try:
        reply, call = await _ask(b, system=JUDGE, body=body, work="validation")
    except Exception as e:                       # noqa: BLE001
        await _model_failed(pid, vid, e, evidence=output)
        return "error"
    false, why = judgement(reply)
    out = _Publisher()
    async with SessionLocal() as session:
        await add_call(session, call)
        v = await session.get(Vuln, vid, execution_options=holding.SEE)
        if v is not None and v.validation_state == holding.VALIDATING:
            poc = await session.get(Poc, v.validation_poc_id or 0,
                                    execution_options=holding.SEE)
            unread = poc is None or poc.auto_approved
            if false and unread:
                # Nobody has read the script. A model wrote it after reading
                # text the target controls: enough to doubt a finding, not to
                # take it off the list, whatever its severity.
                await out.publish(
                    session, v, holding.COULD_NOT,
                    "a proof nobody approved says this is not real; a person "
                    "decides: " + (why or "disproved by the proof"), output)
            elif false:
                await suppress(session, v, why or "disproved by the proof", output)
                out.changed = True
            else:
                await out.publish(
                    session, v, holding.COULD_NOT,
                    "the proof claimed to disprove it, but the output does not "
                    "show that: " + (why or "no clear verdict"), output)
        await session.commit()
    await out.announce(pid)
    return "done"


async def _model_failed(pid: int, vid: int, error: Exception,
                        evidence: str | None = None) -> None:
    log.warning("validation of vuln %s: model failed: %s", vid, error)
    out = _Publisher()
    async with SessionLocal() as session:
        v = await session.get(Vuln, vid, execution_options=holding.SEE)
        if v is None or v.validation_state not in (holding.CANDIDATE,
                                                   holding.VALIDATING):
            return
        v.validation_attempts += 1
        if v.validation_attempts >= MAX_ATTEMPTS:
            await out.publish(
                session, v, holding.COULD_NOT,
                f"the model failed {v.validation_attempts} times: "
                f"{type(error).__name__}", evidence)
        await session.commit()
    await out.announce(pid)


async def _build_and_run(pid: int, vid: int) -> str:
    """Write the proof for one candidate and queue it on a Ghost."""
    from .pocworker import _ask, _brief, _store, _url_for, _with_model
    async with SessionLocal() as session:
        v = await session.get(Vuln, vid, execution_options=holding.SEE)
        if v is None or v.validation_state != holding.CANDIDATE:
            return "skipped"
        project = await session.get(Project, pid)
        target = await session.get(Target, v.target_id)
        b = await _brief(session, v, project, target.host, None)
        why = roe.refusal(project, "poc")
        if why:
            why = f"refused by the engagement: {why}"
        elif v.mission_id is not None:
            why = "a mission's finding is not tested unattended"
        else:
            dest = url_args(_url_for(b, b.host))["url"]
            host = dest.split("://", 1)[-1].split("/", 1)[0]
            host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
            verdict = (await index_for(session, pid)).check(host.strip("[]"))
            if not verdict.allowed:
                why = "the host is not in scope, so nothing was run against it"
        if why:
            out = _Publisher()
            await out.publish(session, v, holding.COULD_NOT, why)
            await session.commit()
            await out.announce(pid)
            return "done"
        b = await _with_model(session, project, b)
    try:
        raw, call = await _ask(b)
    except Exception as e:                       # noqa: BLE001
        await _model_failed(pid, vid, e)
        return "error"
    out = _Publisher()
    async with SessionLocal() as session:
        await add_call(session, call)
        v = await session.get(Vuln, vid, execution_options=holding.SEE)
        if v is None or v.validation_state != holding.CANDIDATE:
            await session.commit()
            return "skipped"
        try:
            language, script = parse(raw)
        except Rejected as e:
            # A model refusing, or saying it cannot, is never a disproof.
            session.add(Poc(
                target_id=v.target_id, vuln_id=v.id,
                title=f"Proof: {v.title}"[:500], status="unconfirmed",
                verdict=f"no proof was written — {e}"[:4000], held=True))
            await session.flush()
            await out.publish(session, v, holding.COULD_NOT,
                              f"no proof could be written: {e}")
        else:
            poc, task = await _store(session, b, language, script, held=True)
            if task is None and not await pocapproval.pending(session, poc.id):
                await out.publish(session, v, holding.COULD_NOT, poc.verdict)
            elif task is None:
                v.validation_state = holding.AWAITING
                v.validation_reason = poc.verdict
                v.validation_poc_id = poc.id
            else:
                v.validation_state = holding.VALIDATING
                v.validation_task_id = task.id
                v.validation_poc_id = poc.id
        await session.commit()
    await broker.publish("agents", action="task", project=b.project_code)
    await out.announce(pid)
    return "done"


async def _settle_runs(session: AsyncSession, pid: int, ghost: bool,
                       out: _Publisher, now: datetime) -> tuple[int, int | None]:
    """Move finished runs on. -> (still in flight, one awaiting judgement)."""
    flying, to_judge = 0, None
    rows = (await session.execute(
        select(Vuln).join(Target, Target.id == Vuln.target_id)
        .where(Target.project_id == pid,  # holder only
               Vuln.validation_state == holding.VALIDATING)
        .order_by(Vuln.id).limit(BATCH)
        .execution_options(**holding.SEE))).scalars().all()
    for v in rows:
        task = (await session.get(AgentTask, v.validation_task_id)
                if v.validation_task_id else None)
        if task is None:
            await out.publish(session, v, holding.COULD_NOT,
                              "the validation run was removed")
            continue
        if task.status in ("failed", "cancelled"):
            await out.publish(session, v, holding.COULD_NOT,
                              f"the validation run was {task.status}: "
                              f"{task.error or 'no reason recorded'}")
            continue
        if task.status != "done":
            age = now - (_aware(task.created_at) or now)
            # A script a person approved runs on any Ghost, so only an
            # unattended one needs a Ghost that can cage it.
            stuck = (not ghost and age > GHOST_GRACE
                     and '"unattended": true' in (task.args or ""))
            if age > RUN_TIMEOUT or stuck:
                if task.status == "queued":
                    task.status = "cancelled"
                    task.finished_at = now
                await out.publish(
                    session, v, holding.COULD_NOT,
                    "no script-capable Ghost finished the proof in time")
            else:
                flying += 1
            continue
        report = _run_report(task)
        code = report.get("exit_code")
        output = str(report.get("output") or "")
        if code == 0:
            await out.publish(session, v, holding.VALIDATED,
                              evidence=output or "the proof exited 0")
        elif code == 1 and any(line.startswith(pocscript.DISPROOF)
                               for line in output.splitlines()):
            to_judge = to_judge or v.id
            flying += 1
        elif code == 1:
            await out.publish(
                session, v, holding.COULD_NOT,
                "the proof did not reproduce it, and showed no positive "
                "disproof", output)
        else:
            await out.publish(
                session, v, holding.COULD_NOT,
                f"could not test: {report.get('why') or 'no result'}", output)
    return flying, to_judge


async def project_cycle(pid: int, now: datetime | None = None) -> dict:
    """One bounded step for one project. -> what it did."""
    now = now or datetime.now(UTC)
    result = {"published": 0, "model_step": None, "why": None}
    out = _Publisher()
    build = judge = None
    async with SessionLocal() as session:
        project = await session.get(Project, pid)
        if project is None:
            return result
        model = await session.run_sync(holding.model_ready, project)
        ghost = (await session.execute(holding.ghost_query(pid))).first() is not None
        flying, judge = await _settle_runs(session, pid, ghost, out, now)
        await pocapproval.release_waiting(session, pid, out)
        await pocapproval.expire(session, pid, out, now)

        mine = (select(Vuln).join(Target, Target.id == Vuln.target_id)
                .where(Target.project_id == pid,  # holder only
                       Vuln.validation_state == holding.CANDIDATE)
                .execution_options(**holding.SEE))
        age = func.coalesce(Vuln.validation_queued_at, Vuln.created_at)

        # -- what can be settled with no model call ----------------------
        if not model:
            for v in (await session.execute(mine.limit(BATCH))).scalars():
                await out.publish(session, v, holding.NOT_VALIDATED,
                                  "no model is configured any more")
        else:
            for v in (await session.execute(
                    mine.where(age < now - DEADLINE).limit(BATCH))).scalars():
                await out.publish(session, v, holding.COULD_NOT,
                                  "time budget: not reached within "
                                  f"{DEADLINE.total_seconds() / 3600:g} hours")
            if not ghost:
                result["why"] = "no script-capable Ghost is online"
                for v in (await session.execute(
                        mine.where(age < now - GHOST_GRACE).limit(BATCH))).scalars():
                    await out.publish(session, v, holding.COULD_NOT,
                                      "no script-capable Ghost has been online "
                                      "for this project")
            secrets = select(FindingSecret.vuln_id)
            rows = (await session.execute(
                mine.where((Vuln.id.in_(secrets))
                           | Vuln.scanner.in_(SECRET_SCANNERS))
                .order_by(_RANK, Vuln.id).limit(BATCH))).scalars().all()
            for v in rows:
                if v.validation_state != holding.CANDIDATE:
                    continue
                sec = (await session.execute(select(FindingSecret).where(
                    FindingSecret.vuln_id == v.id).limit(1))).scalars().first()
                target = await session.get(Target, v.target_id)
                await _secret_step(session, project, v, sec, target, out)

            # -- and one that needs the model ----------------------------
            if ghost and judge is None and flying < MAX_IN_FLIGHT:
                if await _budget_ok(session, pid):
                    build = (await session.execute(
                        mine.where(Vuln.id.not_in(secrets),
                                   func.coalesce(Vuln.scanner, "")
                                   .not_in(SECRET_SCANNERS))
                        .with_only_columns(Vuln.id)
                        .order_by(_RANK, Vuln.validation_attempts, Vuln.id)
                        .limit(1))).scalar()
                else:
                    result["why"] = "the model token budget is used up"
        await session.commit()
        code = project.code

    result["published"] = len(out.ids)
    await out.announce(pid)
    if judge is not None and model:
        result["model_step"] = await _judge(pid, judge)
    elif build is not None:
        result["model_step"] = await _build_and_run(pid, build)
    if out.changed or result["model_step"] == "done":
        await broker.publish("vulns", action="update", project=code)
        await broker.publish("validation", action="update", project=code)
    return result


async def _budget_ok(session: AsyncSession, pid: int) -> bool:
    from ..routers.settings import load_all
    from .planner import _budget_ok as planner_budget
    return await planner_budget(session, await load_all(session), pid,
                                max_steps=1)


async def _projects() -> list[int]:
    async with SessionLocal() as session:
        rows = (await session.execute(
            select(Target.project_id).distinct()
            .join(Vuln, Vuln.target_id == Target.id)
            .where(Vuln.validation_state.in_((holding.CANDIDATE,
                                              holding.VALIDATING,
                                              holding.AWAITING)))
            .execution_options(**holding.SEE))).scalars().all()
        # A proof for an already published finding waits and expires too.
        asked = (await session.execute(
            select(Approval.project_id).distinct().where(
                Approval.tool_name == pocapproval.TOOL,
                Approval.status == "pending"))).scalars().all()
    return sorted({int(p) for p in [*rows, *asked] if p is not None})


class Worker:
    """The single background task. Started once, at startup."""

    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self.last: str | None = None
        self.errors = 0

    async def cycle(self) -> bool:
        did, notes = False, []
        for pid in await _projects():
            r = await project_cycle(pid)
            did = did or bool(r["published"] or r["model_step"])
            if r["why"]:
                notes.append(f"project {pid}: {r['why']}")
            await asyncio.sleep(0)
        self.last = "; ".join(notes) or ("working" if did else
                                         "nothing outstanding")
        return did

    async def _loop(self) -> None:
        log.info("finding validator started")
        while True:
            try:
                did = await self.cycle()
                self.errors = 0
                await asyncio.sleep(STEP_DELAY if did else IDLE_SLEEP)
            except asyncio.CancelledError:
                raise
            except Exception:                       # noqa: BLE001
                self.errors += 1
                log.exception("finding validator iteration failed")
                await asyncio.sleep(min(ERROR_SLEEP * self.errors, 600))

    def start(self) -> None:
        if os.environ.get("ODDJOB_VALIDATION_WORKER", "1") == "0":
            self.last = "switched off"
            return
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self.task is not None:
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.task


worker = Worker()
