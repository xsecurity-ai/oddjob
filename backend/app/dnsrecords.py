"""DNS records at a target's name, from `nslookup` results.

The Ghost asks for every record type (ghost/internal/recon/dnsall.go)
and reports them as `records`. Older Ghosts report only the fields Go's
resolver could fill (a, aaaa, cname, mx, ns, txt, ptr); those are stored
too, so a target has what is known about its DNS either way.

Upserted, never replaced: a record missing from one answer is not proof
it was removed (one resolver may have failed), so each row keeps
`first_seen`/`last_seen` and the reader judges staleness.
"""
from __future__ import annotations

import hashlib
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .lookups import parse_records
from .models import DnsRecord, Target
from .targetshare import in_project

_LEGACY = (("a", "A"), ("aaaa", "AAAA"), ("mx", "MX"), ("ns", "NS"),
           ("txt", "TXT"), ("ptr", "PTR"))


def _sha(v: str) -> str:
    return hashlib.sha256(v.encode("utf-8")).hexdigest()


def records_of(rec: dict) -> list[tuple[str, str, str, int | None]]:
    """One lookup result -> [(type, owner name, value, ttl)]."""
    q = str(rec.get("query") or "").strip().lower().rstrip(".")
    out: list[tuple[str, str, str, int | None]] = []
    for r in rec.get("records") or []:
        if isinstance(r, dict) and r.get("type") and r.get("value") is not None:
            out.append((str(r["type"]).upper()[:12],
                        str(r.get("name") or q).lower().rstrip(".")[:255],
                        str(r["value"]), r.get("ttl") if isinstance(r.get("ttl"), int) else None))
    if not out:
        for key, rtype in _LEGACY:
            for v in rec.get(key) or []:
                out.append((rtype, q, str(v), None))
        if rec.get("cname"):
            out.append(("CNAME", q, str(rec["cname"]), None))
    return out


async def store(session: AsyncSession, project_id: int, output: str | None) -> int:
    """Record what an nslookup task answered. -> rows added or refreshed."""
    now = datetime.now(UTC)
    n = 0
    for rec in parse_records(output):
        q = str(rec.get("query") or "").strip().lower().rstrip(".")
        recs = records_of(rec)
        if not q or not recs:
            continue
        t = (await session.execute(
            select(Target).where(in_project(project_id), Target.host == q)
        )).scalars().first()
        if t is None:
            continue
        have = {(r.rtype, r.name, r.value_sha): r for r in (await session.execute(
            select(DnsRecord).where(DnsRecord.target_id == t.id))).scalars()}
        for rtype, name, value, ttl in recs:
            key = (rtype, name, _sha(value))
            row = have.get(key)
            if row is None:
                row = DnsRecord(target_id=t.id, rtype=rtype, name=name, value=value,
                                value_sha=key[2], ttl=ttl, first_seen=now, last_seen=now)
                session.add(row)
                have[key] = row
            else:
                row.last_seen = now
                if ttl is not None:
                    row.ttl = ttl
            n += 1
    return n


async def for_target(session: AsyncSession, target_id: int) -> list[DnsRecord]:
    return list((await session.execute(
        select(DnsRecord).where(DnsRecord.target_id == target_id)
        .order_by(DnsRecord.name, DnsRecord.rtype, DnsRecord.value))).scalars())
