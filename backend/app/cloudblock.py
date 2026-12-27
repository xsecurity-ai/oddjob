"""What Oddjob does when a Ghost reports it is being blocked.

A Ghost reports a block from its OWN baseline: it watched a host answer
normally and then start refusing it (see `ghost/internal/blockwatch`). That
report is trusted here to do three things, in order of how fast they help:

  1. Requeue the work. The task the target just shut this Ghost out of goes
     back in the pool, and the `GhostBlock` row written here keeps the
     dispatcher from handing it straight back to the same Ghost — which is
     "try another ghost" expressed as an exclusion, not a special case.

  2. Cycle the address, if this is a Ghost Oddjob provisioned. A fresh
     Elastic IP on the same instance (see `cloudaws.cycle_ip`) may walk it
     straight back through a WAF that was blocking the old one. Done in the
     background, because it is seconds of AWS calls and a heartbeat must not
     wait on them.

  3. Remember it. The `GhostBlock` row is the operator's view of which of
     their egress addresses a target has learned — the signal to move the
     whole fleet rather than keep cycling one host.

A `cleared` report is the reverse: the host answers again, so lift the block.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Agent, AgentTask, CloudAccount, GhostBlock
from .scopegate import as_host, task_hosts

log = logging.getLogger("oddjob.cloudblock")

#: Strong references: the event loop keeps only weak ones, so a task nobody
#: holds can be collected before it finishes.
_CYCLES: set[asyncio.Task] = set()

#: A block the Ghost has not reaffirmed for this long goes stale: the
#: dispatcher stops excluding the Ghost from the host, on the theory that a
#: bad afternoon is not a permanent verdict and the cheapest way to learn the
#: block has lifted is to let the Ghost try again.
BLOCK_COOLDOWN = timedelta(minutes=30)

#: Do not cycle a Ghost's IP more than once in this window. A target that
#: blocks on sight will block the new address too, and a Ghost cycling every
#: few seconds would bill the account for remaps that buy nothing. Past this,
#: the operator should move the fleet, and the block history says so.
CYCLE_DEBOUNCE = timedelta(minutes=3)


async def active_blocks(session: AsyncSession, agent_id: int) -> set[str]:
    """Hosts this Ghost is currently excluded from: an open block, reaffirmed
    within the cooldown. Read on dispatch to steer work away from a Ghost the
    target is refusing."""
    cutoff = datetime.now(UTC) - BLOCK_COOLDOWN
    rows = (await session.execute(
        select(GhostBlock.host).where(
            GhostBlock.agent_id == agent_id,
            GhostBlock.cleared_at.is_(None),
            GhostBlock.last_seen >= cutoff))).scalars().all()
    return set(rows)


async def ingest(session: AsyncSession, agent: Agent,
                 reports: list) -> dict:
    """Record a Ghost's block reports and act on them. Returns a small summary
    for the heartbeat's log line. Does NOT commit — the heartbeat handler owns
    the transaction and commits once at the end of the beat."""
    now = datetime.now(UTC)
    opened = 0
    cleared = 0
    requeued = 0
    cycle = False
    for r in reports or []:
        host = (getattr(r, "host", "") or "").strip().lower()
        if not host:
            continue
        existing = (await session.execute(
            select(GhostBlock).where(GhostBlock.agent_id == agent.id,
                                     GhostBlock.host == host))).scalar_one_or_none()
        if getattr(r, "cleared", False):
            if existing is not None and existing.cleared_at is None:
                existing.cleared_at = now
                existing.last_seen = now
                cleared += 1
            continue

        waf = getattr(r, "waf", None)
        status = getattr(r, "status", None)
        evidence = (getattr(r, "evidence", None) or "")[:500] or None
        if existing is None:
            session.add(GhostBlock(
                agent_id=agent.id, project_id=agent.project_id, host=host,
                waf=waf, status=status, evidence=evidence, hits=1,
                first_seen=now, last_seen=now))
            opened += 1
        elif existing.cleared_at is not None:
            # A block that had cleared is back. Reopen it as a fresh episode
            # rather than extend the old one: the gap is itself information.
            existing.cleared_at = None
            existing.first_seen = now
            existing.last_seen = now
            existing.hits = 1
            existing.waf = waf
            existing.status = status
            existing.evidence = evidence
            opened += 1
        else:
            existing.hits = (existing.hits or 0) + 1
            existing.last_seen = now
            if waf:
                existing.waf = waf
            if status is not None:
                existing.status = status
            if evidence:
                existing.evidence = evidence

        requeued += await _requeue_on_host(session, agent, host, waf)
        cycle = True

    if cycle and agent.cloud_instance_id and agent.cloud_account_id:
        _maybe_cycle(agent)

    return {"opened": opened, "cleared": cleared, "requeued": requeued,
            "cycling": cycle and bool(agent.cloud_instance_id)}


async def _requeue_on_host(session: AsyncSession, agent: Agent, host: str,
                           waf: str | None) -> int:
    """Put this Ghost's work against `host` back in the pool for another Ghost.

    Only this agent's tasks, only the ones actually aimed at the blocked host,
    and only the kinds that gain from a retry elsewhere. A task that has
    already been retried to its limit is left where it is: requeuing it again
    would just bounce it around a fleet a WAF is beating, and the limit is how
    that stops."""
    from .routers.agents import MAX_RETRIES, NO_REQUEUE_KINDS

    rows = (await session.execute(
        select(AgentTask).where(
            AgentTask.agent_id == agent.id,
            AgentTask.status.in_(("queued", "claimed", "running"))))).scalars().all()
    n = 0
    for t in rows:
        if t.kind in NO_REQUEUE_KINDS:
            continue
        if (t.attempts or 0) > MAX_RETRIES:
            continue
        import json
        try:
            args = json.loads(t.args) if t.args else {}
        except ValueError:
            args = {}
        # Reduced to bare hosts: a task may name `https://h/login` or
        # `h:8443`, and a block is reported against the name alone.
        hosts = {as_host(h).lower()
                 for h in task_hosts(args if isinstance(args, dict) else {})}
        if host not in hosts:
            continue
        t.status = "queued"
        t.agent_id = None
        t.claimed_at = t.started_at = None
        t.attempts = (t.attempts or 0) + 1
        t.error = (f"requeued: {agent.name} is being blocked"
                   + (f" by {waf}" if waf else "")
                   + f" on {host} — trying another ghost")
        n += 1
    return n


def _maybe_cycle(agent: Agent) -> None:
    """Fire a background IP cycle, unless one happened very recently."""
    from .cloudaws import cycle_due

    # Debounced on the last cycle, and backed off on failing ones exactly
    # as scheduled rotation is: a full quota does not empty because a
    # target keeps blocking.
    if not cycle_due(agent, CYCLE_DEBOUNCE, datetime.now(UTC)):
        return
    task = asyncio.create_task(_cycle_background(agent.id, agent.cloud_account_id))
    _CYCLES.add(task)
    task.add_done_callback(_CYCLES.discard)


async def _cycle_background(agent_id: int, account_id: int | None) -> None:
    """Cycle one Ghost's IP on its own session, off the heartbeat path.

    A background task outlives the request that started it, so it cannot use
    that request's session — it opens its own, does the AWS work, and commits.
    Every failure is swallowed to a log line: there is no caller to raise to,
    and a Ghost that could not be cycled is still a Ghost, now carrying a
    `cloud_state` of `error` for the operator to see."""
    from . import cloudaws
    from .db import SessionLocal
    from .events import broker
    from .models import Project

    if account_id is None:
        return
    try:
        async with SessionLocal() as session:
            agent = await session.get(Agent, agent_id)
            account = await session.get(CloudAccount, account_id)
            if agent is None or account is None:
                return
            try:
                ip = await cloudaws.cycle_ip(session, agent, account)
                log.info("cycled %s to %s after a block", agent.name, ip)
            except cloudaws.CloudError as e:
                log.warning("could not cycle %s: %s", agent.name, e)
            pr = await session.get(Project, agent.project_id)
            try:
                await broker.publish("agents", action="update",
                                     project=pr.code if pr else None)
            except Exception:       # noqa: BLE001 — a dead broker must not raise here
                pass
    except Exception as e:          # noqa: BLE001
        log.warning("ip cycle background task failed for agent %d: %s",
                    agent_id, e)
