"""Which proof scripts run by themselves, and how the rest wait for a person.

A script the server's model wrote runs on its own only when
`app/pocsafety.py` can see that it just reads. Everything else is put in
Waiting Approvals (an `Approval` row with no thread, so neither a thread's
turbo switch nor a project's automatic approval of agentic sessions can
release it) and runs only when a signed-in person approves that exact text.
Nobody deciding is an answer too: after `agent.poc_approval_days` the finding
is published as "could not validate: needs approval".

There is no "run everything automatically" setting.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from . import holding, loginguess, pocsafety, pocscript
from .events import broker
from .models import AgentTask, Approval, Poc, Target, Vuln

TOOL = "run_poc_script"
MODE_KEY = "agent.poc_approval"
READ_ONLY, ALL = "read_only", "all"
#: The shipped default. `ALL` here makes every script wait.
DEFAULT_MODE = READ_ONLY
DAYS_KEY = "agent.poc_approval_days"
DEFAULT_DAYS = 7


async def _settings(session: AsyncSession) -> dict:
    from .routers.settings import load_all
    return await load_all(session)


async def mode(session: AsyncSession) -> str:
    value = (await _settings(session)).get(MODE_KEY)
    # Anything unrecognised is the stricter of the two.
    return value if value in (READ_ONLY, ALL) else ALL


async def days(session: AsyncSession) -> int:
    value = (await _settings(session)).get(DAYS_KEY)
    return max(1, int(value)) if value else DEFAULT_DAYS


def why_held(language: str, script: str, needs_secret: bool,
             current: str) -> str | None:
    """Why a person has to approve this script, or None to run it now."""
    if needs_secret:
        return "it presents a stored credential"
    if loginguess.in_script(script):
        return "it may try a login"
    why = pocsafety.why_not(language, script)
    if why:
        return why
    if current != READ_ONLY:
        return "this site requires approval for every script"
    return None


def key(poc: Poc) -> str:
    return pocscript.sha256(f"poc:{poc.id}:{pocscript.sha256(poc.template)}")


def run_task(poc: Poc, project_id: int, port: int | None, *,
             unattended: bool, priority: str) -> AgentTask:
    """The Ghost task that runs a proof. Unassigned: routing picks."""
    args = {"poc_id": poc.id, "url": poc.target_url, "template": poc.template,
            "language": poc.language, "unattended": unattended,
            "needs_secret": poc.needs_secret}
    if port:
        args["port"] = port
    return AgentTask(agent_id=None, project_id=project_id, requested_by=None,
                     kind="poc", priority=priority, status="queued",
                     args=json.dumps(args))


async def hold(session: AsyncSession, poc: Poc, project_id: int, host: str,
               title: str, reason: str) -> Approval:
    row = Approval(
        project_id=project_id, session_id=None, tool_name=TOOL, poc_id=poc.id,
        subject=(f"{TOOL} Run a {poc.language} proof against {host} for "
                 f"\"{title[:200]}\". Held because {reason}."),
        command=poc.template, subject_key=key(poc), status="pending",
        note=reason[:2000])
    session.add(row)
    await session.flush()
    return row


async def pending(session: AsyncSession, poc_id: int) -> list[Approval]:
    return list((await session.execute(select(Approval).where(
        Approval.tool_name == TOOL, Approval.poc_id == poc_id,
        Approval.status == "pending"))).scalars())


async def close(session: AsyncSession, poc_id: int | None, why: str) -> None:
    """Withdraw what is waiting for this proof: the question is moot."""
    if poc_id is None:
        return
    await session.execute(
        update(Approval).where(Approval.tool_name == TOOL,
                               Approval.poc_id == poc_id,
                               Approval.status == "pending")
        .values(status="denied", decided_by="system", note=why,
                decided_at=datetime.now(UTC))
        .execution_options(synchronize_session=False))


async def _finding(session: AsyncSession, poc: Poc) -> Vuln | None:
    if poc.vuln_id is None:
        return None
    return await session.get(Vuln, poc.vuln_id,
                             execution_options=holding.SEE)


async def release(session: AsyncSession, poc: Poc) -> AgentTask:
    """A person has approved `poc`'s current text: queue the run. The caller
    has set the approval on the proof, and commits."""
    from .agent.pocworker import PRIORITY
    target = await session.get(Target, poc.target_id)
    v = await _finding(session, poc)
    task = run_task(poc, target.project_id, v.port if v else None,
                    unattended=False, priority=PRIORITY)
    session.add(task)
    await session.flush()
    poc.verdict = "approved, waiting for a Ghost to run it"
    if v is not None and v.validation_state == holding.AWAITING:
        v.validation_state = holding.VALIDATING
        v.validation_reason = None
        v.validation_task_id = task.id
        v.validation_poc_id = poc.id
    return task


async def decided(session: AsyncSession, a: Approval, want: str,
                  user) -> None:
    """`a` has just been settled by a person. Act on it; the caller commits."""
    from .agent import validator
    poc = await session.get(Poc, a.poc_id, execution_options=holding.SEE)
    if poc is None:
        return
    if want == "approve":
        poc.approved_sha256 = pocscript.sha256(poc.template)
        poc.approved_by_id = user.id
        poc.approved_at = datetime.now(UTC)
        poc.auto_approved = False
        await release(session, poc)
        return
    poc.verdict = f"{user.username} declined to run it"
    v = await _finding(session, poc)
    if v is not None and v.validation_state == holding.AWAITING:
        await validator.publish(
            session, v, holding.COULD_NOT,
            f"needs approval: {user.username} declined to run the proof")


def stale(poc: Poc, a: Approval) -> bool:
    """Has the script changed since it was put in the queue?"""
    return a.subject_key != key(poc)


async def expire(session: AsyncSession, pid: int, out, now: datetime) -> None:
    """Nothing waits for ever. `out` is the validator's publisher."""
    after = await days(session)
    rows = (await session.execute(
        select(Approval).where(
            Approval.tool_name == TOOL, Approval.project_id == pid,
            Approval.status == "pending",
            Approval.created_at < now - timedelta(days=after))
        .limit(200))).scalars().all()
    for a in rows:
        a.status, a.decided_by, a.decided_at = "denied", "system", now
        a.note = f"nobody decided within {after} days"
    waiting = (await session.execute(
        select(Vuln).join(Target, Target.id == Vuln.target_id)
        .where(Target.project_id == pid,  # holder only
               Vuln.validation_state == holding.AWAITING)
        .limit(200).execution_options(**holding.SEE))).scalars().all()
    await session.flush()
    for v in waiting:
        asked = [] if v.validation_poc_id is None else list((await session.execute(
            select(Approval.status).where(
                Approval.tool_name == TOOL,
                Approval.poc_id == v.validation_poc_id))).scalars())
        if "pending" in asked:
            continue
        await out.publish(
            session, v, holding.COULD_NOT,
            f"needs approval: nobody approved the proof within {after} days"
            if asked else
            "needs approval: the proof that was waiting has been removed")


async def announce(project_code: str) -> None:
    await broker.publish("approvals", action="update", project=project_code)
