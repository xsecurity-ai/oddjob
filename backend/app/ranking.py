"""Which targets are worth going after first, and why.

The ONE copy of the ranking rule. Two callers read it:

  * the in-process agent tool `rank_targets` (app/agent/tools.py), which
    passes whatever scope it is bound to -- one project, or every
    project the user may read;
  * `GET /api/targets/rank` (app/routers/targets.py), which passes one
    project the caller holds a role on, and which the MCP server's
    `rank_targets` wraps.

It lived inside the agent until an MCP caller, asked to "start on the
highest-value web boxes" of a 1,987-target project, had no way to ask the
question at all: the rule had no HTTP endpoint, and writing its weights a
second time in a second process would have produced the copy nobody
updates. So the rule moved here and both doors call it.

Ranked, not scored into a verdict: every row carries `why`, so an operator
can disagree with the order. A host at the top because of one critical
finding is a different proposition from one there because it exposes
fifteen versioned services, and collapsing both into "87" hides exactly
the thing being decided.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Service, Target, Vuln, WebAddress
from .webtargets import web_service_clause

#: Points per finding, by severity.
SEVERITY_WEIGHT = {"critical": 100, "high": 40, "medium": 10, "low": 2, "info": 0}
#: Already compromised: a foothold, ranked high and said plainly.
FOOTHOLD = 60
#: Remote-access and database ports -- the services that hand over a
#: box or its data when they are weak.
REMOTE_PORTS = frozenset({21, 22, 23, 445, 3389, 5985, 1433, 3306, 5432,
                          6379, 27017})
REMOTE_WEIGHT = 8
#: A product AND a version is what exploit matching needs.
VERSIONED_WEIGHT = 3
#: Each open web service is attack surface in its own right.
WEB_SERVICE_WEIGHT = 4
#: One point per distinct URL captured, capped: a crawler that followed a
#: calendar to 40,000 pages has not found 40,000 times the surface.
WEB_URL_WEIGHT = 1
WEB_URL_CAP = 20

KINDS = ("all", "web")

CAVEAT = ("Ordered by what this engagement has RECORDED. A host nothing has "
          "scanned scores low because it is unknown, not because it is safe.")


async def rank(session: AsyncSession, where: ColumnElement[bool], *,
               kind: str = "all") -> dict[str, Any]:
    """Rank every target matching `where`, highest first.

    `where` is the caller's scope predicate over `Target` and is the only
    thing that bounds what is read; it is never optional, because a
    missing one ranks every client's hosts together.

    `kind="web"` keeps only targets with web surface -- an open web
    service (the same `web_service_clause` the Web view uses) or a
    captured URL. It filters; it does not re-weight. The score is the
    same number either way, so the two views never disagree about which
    of two web hosts is first.

    Returns every ranked row; the caller pages.
    """
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")

    rows = (await session.execute(select(Target).where(where))).scalars().all()
    if not rows:
        return {"targets": [], "ranked_of": 0, "kind": kind, "caveat": CAVEAT,
                "note": "this engagement has no targets yet"}

    # Aggregated in the database, not by loading ORM rows: a large
    # estate is ~70,000 services, and all the rule needs from a service
    # is its port and whether it is versioned.
    ids = select(Target.id).where(where).scalar_subquery()

    sev: dict[int, dict[str, int]] = {}
    # Grouped on the raw column and normalised here: a `coalesce(...,
    # 'info')` in both SELECT and GROUP BY binds 'info' twice, and
    # Postgres will not match $1 to $2.
    for tid, s, n in await session.execute(
            select(Vuln.target_id, Vuln.severity, func.count())
            .where(Vuln.target_id.in_(ids))
            .group_by(Vuln.target_id, Vuln.severity)):
        k = (s or "info").lower()
        per = sev.setdefault(tid, {})
        per[k] = per.get(k, 0) + int(n)

    svc: dict[int, list[tuple[int, str, bool]]] = {}
    for tid, port, proto, product, version in await session.execute(
            select(Service.target_id, Service.port, Service.protocol,
                   Service.product, Service.version)
            .where(Service.target_id.in_(ids))):
        svc.setdefault(tid, []).append((port, proto, bool(product and version)))

    web_svc = dict((await session.execute(
        select(Service.target_id, func.count())
        .where(Service.target_id.in_(ids), Service.state == "open",
               web_service_clause())
        .group_by(Service.target_id))).all())
    # Distinct URLs, not rows: a row is one captured exchange, and the
    # same endpoint probed ten ways is one URL of surface.
    web_urls = dict((await session.execute(
        select(WebAddress.target_id, func.count(func.distinct(WebAddress.url_hash)))
        .where(WebAddress.target_id.in_(ids))
        .group_by(WebAddress.target_id))).all())

    out = []
    for t in rows:
        ss = svc.get(t.id, [])
        ws, wu = int(web_svc.get(t.id, 0)), int(web_urls.get(t.id, 0))
        if kind == "web" and not (ws or wu):
            continue
        score, why = 0, []
        counts = sev.get(t.id, {})
        for s, n in sorted(counts.items()):
            w = SEVERITY_WEIGHT.get(s, 0)
            score += w * n
            if w:
                why.append(f"{n} {s} finding{'' if n == 1 else 's'}")
        if t.hacked:
            score += FOOTHOLD
            why.append("already compromised — this is a foothold, not a target")
        remote = sorted({(p, pr) for p, pr, _ in ss if p in REMOTE_PORTS})
        if remote:
            score += REMOTE_WEIGHT * len(remote)
            why.append("remote-access or database ports: "
                       + ", ".join(f"{p}/{pr}" for p, pr in remote[:6]))
        versioned = sum(1 for *_, v in ss if v)
        if versioned:
            score += VERSIONED_WEIGHT * versioned
            why.append(f"{versioned} service(s) with an identified "
                       f"version, which is what exploit matching needs")
        if ws or wu:
            score += WEB_SERVICE_WEIGHT * ws + WEB_URL_WEIGHT * min(wu, WEB_URL_CAP)
            why.append(f"web surface: {ws} open web service(s), "
                       f"{wu} distinct URL(s) captured")
        if ss and not versioned:
            why.append("ports open but unversioned — a -sV pass would "
                       "say more than this ranking can")
        if not ss:
            why.append("nothing scanned here yet, so this ranking knows "
                       "almost nothing about it")
        out.append({"host": t.host, "ip": t.ip_address, "kind": t.kind,
                    "score": score, "compromised": bool(t.hacked),
                    "open_ports": len(ss), "findings": sum(counts.values()),
                    "findings_by_severity": counts,
                    "web_services": ws, "web_urls": wu, "why": why})
    out.sort(key=lambda r: (-r["score"], r["host"]))
    res: dict[str, Any] = {"targets": out, "ranked_of": len(out), "kind": kind,
                           "caveat": CAVEAT}
    if kind == "web" and not out:
        res["note"] = ("no target has an open web service or a captured URL "
                       "yet — nothing to rank as web, which is a gap in what "
                       "has been scanned, not an absence of web servers")
    return res
