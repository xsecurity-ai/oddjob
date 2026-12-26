"""Missions: the project agent working a goal with nobody typing.

One background worker, one mission at a time, one turn of the ordinary
agent loop per pass, written into an ordinary thread. Between turns it
waits for the Ghost tasks the mission queued and for any approval the gate
is holding.

A mission can do less than a chat, never more. It runs as the person who
started it, under `agent.allow_writes` and their role as they are now; the
approval gate applies with turbo off; it never passes `confirm`; its write
tools are a named list; and missionctx limits what it may queue. Scope, the
rules of engagement and the noise governor apply where they always do.
"""
from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select, update

from ..db import SessionLocal, release
from ..dossier import preload
from ..models import (
    ROLE_ORDER,
    AgentMission,
    AgentSession,
    AgentTask,
    AgentTurn,
    Approval,
    Project,
    User,
)
from ..security import effective_role
from . import gate, missionctx, missionscrub, writeback
from .accounting import llm_call_from_reply, usage_totals
from .budget import fit as budget_fit
from .llmcontent import add_call
from .providers import anthropic_chat, openai_chat
from .taskbudget import Budget as TaskBudget
from .tools import Tool, build, run

log = logging.getLogger("oddjob.missions")

#: The write tools a mission may use. A list of what is allowed, so a tool
#: added later is not handed to unattended runs by default. Left out on
#: purpose: `add_secret_finding` (a stored secret is checked against its
#: issuer automatically), and `add_service` and `register_software` (a
#: product or version the model asserts chooses what gets fired at a host).
WRITE_TOOLS = frozenset({
    "task_ghost", "run_skill", "record_fact", "add_note", "add_finding",
    "add_logbook_entry", "add_exploration_step", "add_waf_observation",
    "mark_login_page", "tag_items", "run_fingerprints",
})
#: The read tools, also by name. Not here: anything handing back captured
#: traffic, raw task arguments (they carry stored logins), credential or
#: account records, raw intel files or other projects.
READ_TOOLS = frozenset({
    "project_overview", "list_ghost", "list_targets", "get_host",
    "get_waf_observations", "get_finding", "list_findings", "list_pocs",
    "list_actions", "list_services", "port_summary", "list_web_addresses",
    "list_web_urls", "list_ports", "list_scope", "scan_coverage", "whoami",
    "explore", "scope_violations", "domain_roots", "domain_candidates",
    "ghost_routing", "ghost_task_kinds", "ghost_task_status", "feed_status",
    "get_cve", "service_leads", "exploit_leads", "search_exploits",
    "rank_targets", "plan_campaign", "find_by_technology", "list_skills",
    "get_skill", "read_facts", "list_tags", "tagged_items", "host_timeline",
    "project_timeline", "list_logbook", "logbook_check", "list_fingerprint_rules",
    "software_exposure", "software_guide", "list_known_software",
    "get_software_intel", "web_research", "target_dossier",
})

LEASE = timedelta(minutes=2)
HEARTBEAT = 30
#: How often a waiting or paused mission is looked at again.
RECHECK = timedelta(seconds=15)
IDLE_SLEEP = 3
ERROR_SLEEP = 30
MAX_ERRORS = 3

MISSION_ON = """

## You are running a mission

Nobody is reading along or will answer a question. Work toward the goal in
small steps with the tools. Queued Ghost tasks run while you are away: once
you have queued what you need, say what you are waiting for and end your
turn; you will be called again when they finish. When the goal is met, or
nothing more can be done within your limits, call `mission_complete` with a
short report. Never guess, spray or try default passwords. If something is
held for approval or refused, do not work around it."""


def _now() -> datetime:
    return datetime.now(UTC)


def finish(m: AgentMission, status: str, reason: str) -> None:
    m.status, m.reason = status, reason
    m.finished_at = _now()


async def cancel_queued(session, mission_id: int) -> None:
    """Work nothing has picked up yet does not outlive its mission."""
    await session.execute(
        update(AgentTask)
        .where(AgentTask.mission_id == mission_id, AgentTask.status == "queued")
        .values(status="cancelled", finished_at=_now(),
                error="the mission that queued this ended")
        .execution_options(synchronize_session=False))


async def cancel_ended(session) -> None:
    """Work requeued for a mission that has since ended (a retry, a lost
    Ghost) is closed. `_claim` already refuses to hand it out."""
    await session.execute(
        update(AgentTask)
        .where(AgentTask.status == "queued", AgentTask.mission_id.is_not(None),
               ~missionctx.not_orphaned())
        .values(status="cancelled", finished_at=_now(),
                error="the mission that queued this ended")
        .execution_options(synchronize_session=False))


async def outstanding_many(session, mission_ids: list[int]) -> dict[int, int]:
    """Tasks still to finish or import, per mission; none is left out."""
    return dict((await session.execute(
        select(AgentTask.mission_id, func.count(AgentTask.id)).where(
            AgentTask.mission_id.in_(mission_ids),
            or_(AgentTask.status.in_(("queued", "claimed", "running")),
                AgentTask.import_state == "pending"))
        .group_by(AgentTask.mission_id))).all())


async def outstanding(session, mission_id: int) -> int:
    return (await outstanding_many(session, [mission_id])).get(mission_id, 0)


async def _news(session, m: AgentMission) -> str:
    """What happened since the last turn, for the next one to read."""
    since = m.last_turn_at
    lines = []
    if m.in_turn:
        lines.append("Your previous turn was cut short and not saved. Check "
                     "what it already did before doing it again.")
    if since is not None:
        done = (await session.execute(
            select(AgentTask).where(AgentTask.mission_id == m.id,
                                    AgentTask.finished_at > since)
            .order_by(AgentTask.id).limit(50))).scalars().all()
        lines += [f"Task {t.id} ({t.kind}) {t.status}"
                  + (f": {t.error[:200]}" if t.error else "") for t in done]
        decided = (await session.execute(
            select(Approval).where(Approval.session_id == m.session_id,
                                   Approval.decided_at > since,
                                   Approval.decided_by == "human")
            .order_by(Approval.id))).scalars().all()
        lines += [f"Approval {a.id} {a.status}: {a.subject[:300]}. "
                  + ("You may make exactly that call."
                     if a.status == "approved" else "Do not retry it.")
                  for a in decided]
    return "\n".join(lines)


async def _claim(token: str) -> int | None:
    async with SessionLocal() as s:
        now = _now()
        m = (await s.execute(
            select(AgentMission).where(
                AgentMission.status.in_(missionctx.ACTIVE),
                AgentMission.next_run_at <= now,
                or_(AgentMission.lease_until.is_(None),
                    AgentMission.lease_until < now))
            .order_by(AgentMission.next_run_at, AgentMission.id).limit(1)
            .with_for_update(skip_locked=True))).scalars().first()
        if m is None:
            return None
        m.lease_owner, m.lease_until = token, now + LEASE
        await s.commit()
        return m.id


async def _heartbeat(mission_id: int, token: str) -> None:
    while True:
        await asyncio.sleep(HEARTBEAT)
        try:
            async with SessionLocal() as s:
                await s.execute(
                    update(AgentMission)
                    .where(AgentMission.id == mission_id,
                           AgentMission.lease_owner == token)
                    .values(lease_until=_now() + LEASE))
                await s.commit()
        except Exception:                                   # noqa: BLE001
            log.warning("mission %s: heartbeat failed", mission_id,
                        exc_info=True)


async def _locked(session, mission_id: int, token: str) -> AgentMission | None:
    """The row, locked, if this worker still holds it."""
    m = (await session.execute(
        select(AgentMission).where(AgentMission.id == mission_id)
        .with_for_update()
        .execution_options(populate_existing=True))).scalars().first()
    return m if m is not None and m.lease_owner == token else None


async def _turn(mission_id: int, token: str) -> None:
    """One turn, or the decision not to take one."""
    from ..routers.agent import (
        GHOST_ON,
        SYSTEM,
        WRITES_OFF,
        WRITES_ON,
        _agent_writes,
        _resolve_with_failover,
        _today,
        shareable,
        thread_messages,
    )

    async with SessionLocal() as s:
        m = await _locked(s, mission_id, token)
        if m is None or m.status not in missionctx.ACTIVE:
            return
        pr = await s.get(Project, m.project_id)
        user = await s.get(User, m.owner_id) if m.owner_id else None
        sess = await s.get(AgentSession, m.session_id)
        role = (await effective_role(s, user, pr.id)
                if user is not None and user.is_active else None)

        over = None
        if ROLE_ORDER.get(role or "", -1) < ROLE_ORDER["user"]:
            over = ("stopped", "whoever started it no longer has the user role")
        elif sess.closed:
            over = ("stopped", "its chat was closed")
        elif _now() >= m.deadline:
            over = ("exhausted", "the time budget ran out")
        elif m.turns_used >= m.max_turns:
            over = ("exhausted", "the turn budget ran out")
        elif m.tokens_used >= m.max_tokens:
            over = ("exhausted", "the token budget ran out")
        if over:
            finish(m, *over)
            await writeback.mission_ended(s, m)
            await cancel_queued(s, m.id)
            await s.commit()
            return
        if held := await missionctx.held(s, sess.id):
            m.status, m.reason = "paused", held
            m.next_run_at = _now() + RECHECK
            await s.commit()
            return
        if n := await outstanding(s, m.id):
            m.status, m.reason = "waiting", f"waiting for {n} Ghost task(s)"
            m.next_run_at = _now() + RECHECK
            await s.commit()
            return

        chain = await _resolve_with_failover(s, pr)
        provider, ptoken, model, _src, base_url, cfg = chain[0]
        if not (base_url if provider == "local" else ptoken):
            finish(m, "failed", "no model is configured for this project")
            await writeback.mission_ended(s, m)
            await s.commit()
            return
        steps = max(1, min(int(cfg.get("agent.max_steps") or 12), 50))
        budget = TaskBudget.from_config(cfg, hard_step_cap=steps)
        if budget.active:
            verdict = budget.assess(await usage_totals(s, project_id=pr.id))
            if not verdict.may_start:
                finish(m, "exhausted", verdict.reason)
                await writeback.mission_ended(s, m)
                await cancel_queued(s, m.id)
                await s.commit()
                return
            steps = verdict.step_ceiling

        allow = _agent_writes(bool(cfg.get("agent.allow_writes", False)), pr, role)
        secrets = await missionscrub.stored(s, pr.id)
        news = missionscrub.scrub(await _news(s, m), secrets)
        # The goal every time: an old turn can be trimmed to fit the context.
        prompt = f"Mission goal:\n{m.goal}"
        if m.last_turn_at is not None:
            prompt += "\n\nContinue the mission.\n" + (news or "Nothing new has arrived.")
        elif news:
            prompt += "\n\n" + news
        # The hosts the goal and the finished tasks name, so the turn starts
        # from their record. Not stored in the thread: it is rebuilt each time.
        named = [m.goal, news]
        if m.last_turn_at is not None:
            named += (await s.execute(
                select(AgentTask.args).where(AgentTask.mission_id == m.id,
                                             AgentTask.finished_at > m.last_turn_at)
                .order_by(AgentTask.id).limit(20))).scalars().all()
        supplied: set[int] = set()
        records = missionscrub.scrub(await preload(
            s, " ".join(x or "" for x in named), [pr.id], supplied), secrets)
        prompt += (f"\n\n(Turn {m.turns_used + 1} of {m.max_turns}; "
                   f"{max(0, m.max_tokens - m.tokens_used)} tokens left.)")
        await s.refresh(sess, ["turns"])
        messages = thread_messages(t.content for t in sess.turns)
        messages.append({"role": "user", "content": prompt})

        m.status, m.reason = "running", None
        m.in_turn = True
        m.turns_used += 1
        thread, project_id, owner_id = sess.id, pr.id, user.id
        await s.commit()

    done: dict[str, str] = {}
    touched: set[int] = set()
    turn = missionctx.Turn(mission_id, token, thread)
    halted: str | None = None
    calls = 0

    async def mission_complete(summary: str = "") -> dict:
        done["report"] = (summary or "").strip()[:20000] or "No report given."
        return {"ok": True, "note": "mission recorded as complete; end your turn"}

    async with SessionLocal() as ts:
        pr = await ts.get(Project, project_id)
        user = await ts.get(User, owner_id)
        role = await effective_role(ts, user, project_id)
        tools = [t for t in build(ts, pr, user, allow, role=role,
                                  supplied=supplied, touched=touched)
                 if t.name in (WRITE_TOOLS if t.writes else READ_TOOLS)]
        tools.append(Tool(
            "mission_complete", "End the mission, with a short report.",
            {"type": "object", "properties": {"summary": {"type": "string"}},
             "required": ["summary"]}, mission_complete, writes=False))

        system = SYSTEM.format(
            code=pr.code, client=f" for {pr.client}" if pr.client else "",
            today=_today(),
            reach=GHOST_ON if any(t.name == "task_ghost" for t in tools) else "",
            writes=WRITES_ON if allow else WRITES_OFF) + MISSION_ON + records
        messages, _shed = budget_fit(
            messages, int(cfg.get("agent.context_tokens") or 0), system,
            recall_tool="read_facts")

        async def _reload():
            await ts.refresh(user)
            await ts.refresh(pr)

        async def runner(tool, args):
            nonlocal halted, calls
            if halted is None and "report" in done:
                halted = "the mission is complete"
            if halted is None:
                async with SessionLocal() as s:
                    halted = await missionctx.halted(s, turn)
            if halted:
                return json.dumps({"error": f"Not run: {halted}. End your turn."})
            if "confirm" in (args or {}):
                args = {**args, "confirm": False}
            calls += tool.name != "mission_complete"
            try:
                return await run(tool, args,
                                 scrub=lambda body: missionscrub.scrub(body, secrets))
            finally:
                await release(ts, reload=_reload)

        await release(ts, reload=_reload)
        reply = None
        error = ""
        started = _now()
        gate_ctx = gate.GateContext(project_id=project_id, session_id=thread,
                                    turbo=False)
        for provider, ptoken, model, _src, base_url, _cfg in chain:
            try:
                with gate.active(gate_ctx), missionctx.active(turn):
                    if provider == "anthropic":
                        reply = await anthropic_chat(ptoken, model, system,
                                                     messages, tools, runner, steps)
                    else:
                        reply = await openai_chat(ptoken, model, system, messages,
                                                  tools, runner, steps,
                                                  base_url=base_url)
                break
            except Exception as e:                          # noqa: BLE001
                # The type only: a provider error can quote what was sent.
                error = type(e).__name__
                log.warning("mission %s: model request failed: %s",
                            mission_id, error)
                if calls:
                    break      # another model would repeat what ran

    async with SessionLocal() as s:
        m = await _locked(s, mission_id, token)
        if m is None:
            return
        live = m.status in missionctx.ACTIVE
        # Kept on the hosts themselves, so a later turn's end can find them.
        await writeback.mission_touched(s, m, sorted(touched))
        if reply is None:
            m.errors += 1
            if live:
                m.reason = f"model request failed ({error})"
                m.next_run_at = _now() + timedelta(seconds=ERROR_SLEEP * m.errors)
                if m.errors >= MAX_ERRORS:
                    finish(m, "failed", m.reason)
                    await cancel_queued(s, m.id)
            else:
                await cancel_queued(s, m.id)
            if m.status not in missionctx.ACTIVE:
                await writeback.mission_ended(s, m)
            await s.commit()
            return

        sess = await s.get(AgentSession, thread)
        text, history, _live, stored = shareable(reply, messages, threaded=True)
        call = llm_call_from_reply(
            reply, provider=provider, model=model, project_id=project_id,
            session_id=thread, user_id=owner_id, started_at=started,
            finished_at=_now(), kind="mission")
        await add_call(s, call)
        seq = (await s.execute(
            select(func.coalesce(func.max(AgentTurn.seq), -1))
            .where(AgentTurn.session_id == thread))).scalar_one() + 1
        s.add(AgentTurn(
            session_id=thread, seq=seq, role="user", author_id=owner_id,
            content=json.dumps({"role": "user", "content": prompt}),
            text=prompt[:20000]))
        tail = history[len(messages):] if history else []
        s.add(AgentTurn(
            session_id=thread, seq=seq + 1, role="assistant",
            content=json.dumps(tail or {"role": "assistant", "content": text}),
            text=text, steps=json.dumps(stored)))
        sess.last_at = _now()

        m.tokens_used += call.total_tokens
        m.errors, m.in_turn, m.last_turn_at = 0, False, started
        if not live:
            await cancel_queued(s, m.id)      # stopped while the turn ran
            await writeback.mission_ended(s, m)
        elif "report" in done:
            m.report = done["report"]
            finish(m, "done", "the agent reported the goal complete")
            await writeback.mission_ended(s, m)
            await cancel_queued(s, m.id)
        else:
            m.next_run_at = _now()
            if held := await missionctx.held(s, thread):
                m.status, m.reason, m.idle = "paused", held, 0
            elif n := await outstanding(s, m.id):
                m.status, m.idle = "waiting", 0
                m.reason = f"waiting for {n} Ghost task(s)"
            else:
                m.idle = 0 if calls else m.idle + 1
                if m.idle >= 2:
                    finish(m, "stopped", "two turns in a row did nothing and "
                                         "left nothing to wait for")
            if m.status not in missionctx.ACTIVE:
                await writeback.mission_ended(s, m)
        await s.commit()


async def run_one() -> bool:
    """Look at the mission that is most due. False when none is."""
    token = str(uuid.uuid4())
    mission_id = await _claim(token)
    if mission_id is None:
        async with SessionLocal() as s:
            await cancel_ended(s)
            await s.commit()
        return False
    beat = asyncio.create_task(_heartbeat(mission_id, token))
    try:
        await _turn(mission_id, token)
    except Exception:
        # Put it off rather than spin on it; `in_turn` records a cut turn.
        log.exception("mission %s: turn failed", mission_id)
        async with SessionLocal() as s:
            m = await _locked(s, mission_id, token)
            if m is not None and m.status in missionctx.ACTIVE:
                m.errors += 1
                m.next_run_at = _now() + timedelta(seconds=ERROR_SLEEP * m.errors)
                if m.errors >= MAX_ERRORS:
                    finish(m, "failed", "the mission kept failing; see the server log")
                    await writeback.mission_ended(s, m)
                    await cancel_queued(s, m.id)
                await s.commit()
    finally:
        beat.cancel()
        # A cancelled worker (shutdown) leaves the lease to expire instead.
        if not asyncio.current_task().cancelling():
            async with SessionLocal() as s:
                await s.execute(
                    update(AgentMission)
                    .where(AgentMission.id == mission_id,
                           AgentMission.lease_owner == token)
                    .values(lease_owner=None, lease_until=None))
                await s.commit()
    return True


class Worker:
    """The single background task. Started once, at startup."""

    def __init__(self) -> None:
        self.task: asyncio.Task | None = None

    async def _loop(self) -> None:
        log.info("mission worker started")
        while True:
            try:
                await asyncio.sleep(1 if await run_one() else IDLE_SLEEP)
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("mission worker iteration failed")
                await asyncio.sleep(ERROR_SLEEP)

    def start(self) -> None:
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self._loop())


worker = Worker()
