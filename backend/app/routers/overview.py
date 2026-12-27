"""One screen of everything a person may see: counts, what is running, and
where on the map it is happening.

Read only, and filtered to the caller's projects the way `/api/stats` is.
Locations come from the local GeoIP databases; no address leaves the server.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends
from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import geoip, redact
from ..db import get_session
from ..models import (
    DISMISSED_TRIAGE,
    SEVERITIES,
    Agent,
    AgentTask,
    Event,
    LlmCall,
    Project,
    Target,
    TargetAddress,
    TargetShare,
    User,
    Vuln,
    target_address_links,
)
from ..scopegate import as_host, task_hosts
from ..security import get_current_user, visible_project_ids
from ..targetshare import in_projects
from .meta import stats

router = APIRouter(prefix="/api/overview", tags=["overview"])

RUNNING = ("claimed", "running")
#: The findings this screen counts: confirmed, or still to be looked at.
STANDING = ("true_positive", "needs_investigating")
#: Time series: bucket -> (how far back, step).
BUCKETS = {"day": (timedelta(days=30), timedelta(days=1)),
           "hour": (timedelta(hours=48), timedelta(hours=1)),
           "minute": (timedelta(hours=3), timedelta(minutes=1))}
#: How long a finished task stays on the map.
FADE = timedelta(minutes=30)
MAX_ARCS = 200
MAX_POINTS = 1500
MAX_HOSTS_PER_TASK = 20


def _hosts(args: str | None) -> list[str]:
    try:
        shown = redact.origins(redact.args(json.loads(args or "{}")))
        return task_hosts(shown)[:MAX_HOSTS_PER_TASK]
    except (ValueError, TypeError, AttributeError):
        return []


@router.get("")
async def overview(project: str | None = None,
                   user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    vis = await visible_project_ids(session, user)
    if project:
        pid = await session.scalar(
            select(Project.id).where(Project.code == project.upper()))
        # A code the caller cannot see narrows to nothing, never to everything.
        vis = [pid] if pid and (vis is None or pid in vis) else []
    now = datetime.now(UTC)

    def mine(stmt, column):
        return stmt if vis is None else stmt.where(column.in_(vis))

    def on_targets(stmt):
        return stmt if vis is None else stmt.where(in_projects(vis))

    totals = await stats(None, user, session) if not project else None
    if project:
        totals = await stats(project, user, session) if vis else None

    triage = dict((await session.execute(on_targets(
        select(Vuln.triage, func.count()).join(Target, Target.id == Vuln.target_id)
    ).group_by(Vuln.triage))).all())
    tasks = dict((await session.execute(mine(
        select(AgentTask.status, func.count()), AgentTask.project_id
    ).group_by(AgentTask.status))).all())
    findings = (await session.execute(on_targets(
        select(Vuln.id, Vuln.title, Vuln.severity, Target.host, Vuln.created_at)
        .join(Target, Target.id == Vuln.target_id))
        .where(Vuln.severity.in_(("critical", "high", "medium")),
               Vuln.triage.in_(STANDING))
        .order_by(Vuln.id.desc()).limit(25))).all()
    # The worst still standing, whenever it was found.
    top = (await session.execute(on_targets(
        select(Vuln.id, Vuln.title, Vuln.severity, Target.host, Vuln.created_at)
        .join(Target, Target.id == Vuln.target_id))
        .where(Vuln.triage.in_(STANDING))
        .order_by(case({s: i for i, s in enumerate(SEVERITIES)}, value=Vuln.severity,
                       else_=len(SEVERITIES)), Vuln.id.desc())
        .limit(10))).all()
    standing = dict((await session.execute(on_targets(
        select(Vuln.severity, func.count()).join(Target, Target.id == Vuln.target_id)
    ).where(Vuln.triage.in_(STANDING)).group_by(Vuln.severity))).all())
    confirmed = dict((await session.execute(on_targets(
        select(Vuln.severity, func.count()).join(Target, Target.id == Vuln.target_id)
    ).where(Vuln.triage == "true_positive").group_by(Vuln.severity))).all())
    # Hosts with something confirmed, worst first.
    worst = [func.count().filter(Vuln.severity == s) for s in ("critical", "high", "medium")]
    ranked = (await session.execute(on_targets(
        # By name: two projects may each hold the same host.
        select(Target.host, *worst).join(Vuln, Vuln.target_id == Target.id))
        .where(Vuln.triage == "true_positive")
        .group_by(Target.host)
        .order_by(*[w.desc() for w in worst], Target.host).limit(5))).all()
    events = (await session.execute(on_targets(
        select(Event.at, Event.kind, Event.summary, Event.actor, Target.host)
        .join(Target, Target.id == Event.target_id))
        .order_by(Event.at.desc()).limit(40))).all()

    day = func.date_trunc("day", LlmCall.started_at)
    usage = (await session.execute(mine(
        select(day, func.sum(LlmCall.prompt_tokens), func.sum(LlmCall.completion_tokens),
               func.sum(LlmCall.cache_read_tokens), func.count()), LlmCall.project_id)
        .where(LlmCall.started_at >= now - timedelta(days=30))
        .group_by(day).order_by(day))).all()

    agents = (await session.execute(
        mine(select(Agent), Agent.project_id))).scalars().all()
    live = (await session.execute(mine(
        select(AgentTask.id, AgentTask.kind, AgentTask.status, AgentTask.agent_id,
               AgentTask.args, AgentTask.project_id, AgentTask.finished_at,
               AgentTask.started_at), AgentTask.project_id)
        .where(or_(AgentTask.status.in_(RUNNING),
                   AgentTask.finished_at >= now - FADE))
        .order_by(AgentTask.status.in_(RUNNING).desc(), AgentTask.id.desc())
        .limit(MAX_ARCS))).all()

    # Every located address in view, for the dots; then the ones live tasks name.
    located = (await session.execute(on_targets(
        select(Target.id, Target.project_id, Target.host, Target.hacked,
               TargetAddress.id, TargetAddress.address,
               TargetAddress.geo_latitude, TargetAddress.geo_longitude,
               TargetAddress.geo_country, TargetAddress.geo_accuracy_km)
        .join(target_address_links, target_address_links.c.target_id == Target.id)
        .join(TargetAddress, TargetAddress.id == target_address_links.c.address_id)
        .where(TargetAddress.geo_latitude.is_not(None))).limit(20000))).all()
    # A shared target is found from every project it belongs to.
    shares: dict[int, list[int]] = {}
    for tid, pid in (await session.execute(
            select(TargetShare.target_id, TargetShare.project_id)
            .where(TargetShare.target_id.in_({r[0] for r in located})))).all():
        shares.setdefault(tid, []).append(pid)
    #: (project, hostname or address) -> where it is
    where: dict[tuple[int, str], tuple[float, float]] = {}
    # Something has been found: a finding nobody dismissed, or marked hacked.
    with_findings = set((await session.execute(
        select(Vuln.target_id).where(
            Vuln.target_id.in_({r[0] for r in located}),
            Vuln.triage.not_in(DISMISSED_TRIAGE)))).scalars())
    reached: set[tuple[int, str]] = set()
    points: dict[tuple[float, float], dict] = {}
    counted: set[int] = set()
    for tid, pid, host, hacked, aid, address, lat, lon, country, off in located:
        found = bool(hacked) or tid in with_findings
        for member in (pid, *shares.get(tid, ())):
            for name in (host, address):
                where.setdefault((member, name.lower()), (lat, lon))
                if found:
                    reached.add((member, name.lower()))
        key = (round(lat, 1), round(lon, 1))
        if key not in points and len(points) >= MAX_POINTS:
            continue
        p = points.setdefault(key, {"lat": key[0], "lon": key[1], "country": country,
                                    "hosts": [], "count": 0, "found": False,
                                    "accuracy_km": None})
        if off:
            # The least certain of them, and never closer than the rounding above.
            p["accuracy_km"] = max(p["accuracy_km"] or 8, off)
        if aid not in counted:          # one address may carry many names
            counted.add(aid)
            p["count"] += 1
        p["found"] = p["found"] or found
        if len(p["hosts"]) < 8 and host not in p["hosts"]:
            p["hosts"].append(host)

    spots = await geoip.locate_many({a.outbound_ip for a in agents if a.outbound_ip})
    ghosts = []
    for a in agents:
        at = spots.get(a.outbound_ip or "")
        seen = a.last_seen if not a.last_seen or a.last_seen.tzinfo else \
            a.last_seen.replace(tzinfo=UTC)
        ghosts.append({
            "id": a.id, "name": a.name,
            "online": bool(seen and now - seen < timedelta(minutes=10)
                           and a.status != "disabled"),
            "lat": at.latitude if at else None, "lon": at.longitude if at else None,
            "country": at.country if at else None})
    # Asked apart from the arcs, which stop at a limit.
    working = set((await session.execute(mine(
        select(AgentTask.agent_id), AgentTask.project_id)
        .where(AgentTask.status.in_(RUNNING)).distinct())).scalars())
    for g in ghosts:
        g["busy"] = g["id"] in working
    by_id = {g["id"]: g for g in ghosts}

    arcs, running = [], []
    for t in live:
        hosts = _hosts(t.args)
        if t.status in RUNNING and len(running) < 50:
            running.append({"id": t.id, "kind": t.kind, "status": t.status,
                            "subject": ", ".join(hosts[:3]), "started_at": t.started_at,
                            "ghost": by_id.get(t.agent_id, {}).get("name")})
        src = by_id.get(t.agent_id)
        if not src or src["lat"] is None:
            continue
        for host in hosts:
            name = (t.project_id, as_host(host).lower())
            to = where.get(name)
            if to and len(arcs) < MAX_ARCS:
                arcs.append({"from": [src["lat"], src["lon"]], "to": list(to),
                             "kind": t.kind, "host": host, "ghost": src["name"],
                             "found": name in reached,
                             "live": t.status in RUNNING})

    return {
        "totals": totals, "triage": triage, "tasks": tasks,
        "standing": standing, "confirmed": confirmed,
        "confirmed_hosts": [dict(zip(("host", "critical", "high", "medium"), r, strict=True))
                            for r in ranked],
        "findings": [dict(zip(("id", "title", "severity", "host", "at"), r, strict=True))
                     for r in findings],
        "top": [dict(zip(("id", "title", "severity", "host", "at"), r, strict=True))
                for r in top],
        "events": [{"at": at, "kind": kind, "summary": redact.replayed(summary),
                    "actor": actor, "host": host}
                   for at, kind, summary, actor, host in events],
        "usage": [{"day": d.date() if d else None, "prompt": int(p or 0),
                   "completion": int(c or 0), "cache_read": int(r or 0), "calls": n}
                  for d, p, c, r, n in usage],
        "ghosts": ghosts, "running": running,
        "map": {"points": list(points.values()), "arcs": arcs},
    }


@router.get("/usage")
async def usage_series(bucket: Literal["day", "hour", "minute"] = "day",
                       project: str | None = None,
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    """Model tokens over time, every step present so a quiet one reads as zero."""
    vis = await visible_project_ids(session, user)
    if project:
        pid = await session.scalar(
            select(Project.id).where(Project.code == project.upper()))
        vis = [pid] if pid and (vis is None or pid in vis) else []
    span, step = BUCKETS[bucket]
    now = datetime.now(UTC)
    # Cut in UTC, whatever zone the database session is in.
    at = func.date_trunc(bucket, LlmCall.started_at, "UTC")
    stmt = (select(at, func.sum(LlmCall.prompt_tokens), func.sum(LlmCall.completion_tokens),
                   func.sum(LlmCall.cache_read_tokens), func.count())
            .where(LlmCall.started_at >= now - span).group_by(at))
    if vis is not None:
        stmt = stmt.where(LlmCall.project_id.in_(vis))
    found = {d.astimezone(UTC): rest for d, *rest in (await session.execute(stmt)).all()}
    start = (now - span).replace(second=0, microsecond=0)
    if bucket != "minute":
        start = start.replace(minute=0)
    if bucket == "day":
        start = start.replace(hour=0)
    rows = []
    while start <= now:
        p, c, r, n = found.get(start, (0, 0, 0, 0))
        rows.append({"at": start, "prompt": int(p or 0), "completion": int(c or 0),
                     "cache_read": int(r or 0), "calls": n})
        start += step
    return rows
