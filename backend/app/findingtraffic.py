"""The exchanges that show a finding: which ones, and what each is for.

A link holds no text of a request or response, so whatever protects, seals or
deletes an exchange does so for its findings too. Both ends are on one target,
checked on every write and again on every read, because a finding or an
exchange can move.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel
from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from .models import FindingTraffic, Vuln, WebAddress

MAX = 20
Role = Literal["proof", "control", "related"]


class Refused(ValueError):
    """Why these cannot be linked, for whoever asked."""


class Exchange(BaseModel):
    web_id: int
    role: str
    method: str
    url: str
    status_code: int | None = None


async def link(session: AsyncSession, v: Vuln, web_ids: list[int],
               role: Role = "proof") -> int:
    """Link these, or give those already linked this role. All or none.
    -> how many are new. Caller commits."""
    ids = list(dict.fromkeys(web_ids))
    if not ids:
        return 0
    if len(ids) > MAX:
        raise Refused(f"a finding links at most {MAX} exchanges")
    # Held until commit, so two writers cannot pass the limit together.
    await session.execute(select(Vuln.id).where(Vuln.id == v.id).with_for_update())
    there = set((await session.execute(select(WebAddress.id).where(
        WebAddress.id.in_(ids), WebAddress.target_id == v.target_id))).scalars())
    if missing := [i for i in ids if i not in there]:
        raise Refused("no such exchange on the finding's host: "
                      + ", ".join(map(str, missing)))
    have = set((await session.execute(select(FindingTraffic.web_address_id).where(
        FindingTraffic.vuln_id == v.id))).scalars())
    if len(have | there) > MAX:
        raise Refused(f"a finding links at most {MAX} exchanges; it has {len(have)}")
    stmt = insert(FindingTraffic).values(
        [{"vuln_id": v.id, "web_address_id": i, "role": role} for i in ids])
    await session.execute(stmt.on_conflict_do_update(
        constraint="uq_finding_traffic", set_={"role": stmt.excluded.role}))
    return len(there - have)


async def unlink(session: AsyncSession, vuln_id: int, web_id: int) -> bool:
    """Caller commits."""
    return (await session.execute(delete(FindingTraffic).where(
        FindingTraffic.vuln_id == vuln_id,
        FindingTraffic.web_address_id == web_id))).rowcount > 0


async def of(session: AsyncSession, vuln_ids: list[int]) -> dict[int, list[Exchange]]:
    """Finding -> its exchanges, proof first."""
    rows = (await session.execute(
        select(FindingTraffic.vuln_id, FindingTraffic.role, WebAddress.id,
               WebAddress.method, WebAddress.url, WebAddress.status_code)
        .join(Vuln, Vuln.id == FindingTraffic.vuln_id)
        .join(WebAddress, WebAddress.id == FindingTraffic.web_address_id)
        .where(FindingTraffic.vuln_id.in_(vuln_ids),
               WebAddress.target_id == Vuln.target_id)
        .order_by(FindingTraffic.id))).all()
    out: dict[int, list[Exchange]] = defaultdict(list)
    order = ("proof", "control", "related")
    for vid, role, wid, method, url, status in sorted(rows, key=lambda r: order.index(r[1])):
        out[vid].append(Exchange(web_id=wid, role=role, method=method, url=url,
                                 status_code=status))
    return out


async def replaced(session: AsyncSession, now: dict[int, int]) -> None:
    """These exchanges are about to go as duplicates: {old id: the one kept}.
    Caller commits."""
    rows = (await session.execute(select(
        FindingTraffic.id, FindingTraffic.vuln_id, FindingTraffic.web_address_id).where(
            FindingTraffic.web_address_id.in_(list(now))))).all() if now else []
    for link_id, vuln_id, old in rows:
        taken = select(FindingTraffic.id).where(
            FindingTraffic.vuln_id == vuln_id, FindingTraffic.web_address_id == now[old])
        if await session.scalar(taken) is None:
            await session.execute(update(FindingTraffic).where(
                FindingTraffic.id == link_id).values(web_address_id=now[old]))


def line(e: Exchange) -> str:
    """One exchange in a report: no query, login or id, any of which could be
    a secret or mean nothing to the reader."""
    u = urlsplit(e.url)
    where = f"{u.scheme}://{u.netloc.rpartition('@')[2]}{u.path}".replace("`", "%60")
    answer = f"answered {e.status_code}" if e.status_code else "no answer recorded"
    return f"- {e.role.capitalize()}: `{e.method or 'GET'} {where}`, {answer}"
