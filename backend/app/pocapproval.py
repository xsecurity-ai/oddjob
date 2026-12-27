"""Which proof scripts run by themselves, and how the rest wait for a person.

A script the server's model wrote runs on its own only when
`app/pocsafety.py` can see that it just reads. Everything else is put in
Waiting Approvals (an `Approval` row with no thread, so a thread's turbo
switch cannot release it) and runs only when a signed-in person approves that
exact text. Nobody deciding is an answer too: after `agent.poc_approval_days`
the finding is published as "could not validate: needs approval".

A project with agentic testing and its auto-approve both on asks nobody: every
script runs, whatever `agent.poc_approval` says, recorded as approved
automatically. It still runs as one nobody has read: caged to the finding's
host and port, and unable to dismiss a finding. A script that may guess a
login is not run at all there.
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


LOGIN = "it may try a login"


def why_held(language: str, script: str, needs_secret: bool,
             current: str) -> str | None:
    """Why a person has to approve this script, or None to run it now."""
    if needs_secret:
        return "it presents a stored credential"
    if loginguess.in_script(script):
        return LOGIN
    why = pocsafety.why_not(language, script)
    if why:
        return why
    if current != READ_ONLY:
        return "this site requires approval for every script"
    return None


async def ruling(session: AsyncSession, poc: Poc, project_id: int
                 ) -> tuple[str | None, int | None]:
    """-> (why it may not run now, who auto-approved it).

    (None, None) runs because it only reads; (None, user) because the project
    auto-approves agentic testing."""
    from .agent.sessions import auto_approver
    why = why_held(poc.language, poc.template or "", poc.needs_secret,
                   await mode(session))
    if why is None:
        return None, None
    who = await auto_approver(session, project_id, poc.target_id)
    if who is None:
        return why, None
    if loginguess.in_script(poc.template or ""):
        return LOGIN, who
    return None, who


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


async def auto_approved(session: AsyncSession, poc: Poc, project_id: int,
                        host: str, title: str, user_id: int) -> None:
    """Approve `poc` for the project's switch, on the record."""
    now = datetime.now(UTC)
    pocscript.auto_approve(poc, waived=True)
    row = await hold(session, poc, project_id, host, title,
                     why_held(poc.language, poc.template, poc.needs_secret,
                              await mode(session)) or "it was waiting")
    row.status, row.decided_by, row.decided_by_user_id = "approved", "auto", user_id
    row.decided_at = row.ran_at = now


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


async def release(session: AsyncSession, poc: Poc, *,
                  unattended: bool = False) -> AgentTask:
    """`poc`'s current text has been approved: queue the run. The caller has
    set the approval on the proof, and commits."""
    from .agent.pocworker import PRIORITY
    target = await session.get(Target, poc.target_id)
    v = await _finding(session, poc)
    task = run_task(poc, target.project_id, v.port if v else None,
                    unattended=unattended, priority=PRIORITY)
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


async def release_waiting(session: AsyncSession, pid: int, out) -> None:
    """Settle what was already waiting when the project's auto-approve was
    switched on. `out` is the validator's publisher."""
    rows = (await session.execute(
        select(Approval).where(
            Approval.tool_name == TOOL, Approval.project_id == pid,
            Approval.status == "pending")
        .order_by(Approval.id).limit(50))).scalars().all()
    for a in rows:
        poc = await session.get(Poc, a.poc_id, execution_options=holding.SEE)
        if poc is None or stale(poc, a):
            continue
        why, who = await ruling(session, poc, pid)
        if who is None:
            continue
        a.decided_by, a.decided_by_user_id = "auto", who
        a.decided_at = datetime.now(UTC)
        if why is None:
            a.status, a.ran_at = "approved", a.decided_at
            pocscript.auto_approve(poc, waived=True)
            await release(session, poc, unattended=True)
            continue
        a.status = "denied"
        poc.verdict = f"not run: {why}"
        v = await _finding(session, poc)
        if v is not None and v.validation_state == holding.AWAITING:
            await session.flush()
            await out.publish(session, v, holding.COULD_NOT, poc.verdict)
    await session.flush()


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
