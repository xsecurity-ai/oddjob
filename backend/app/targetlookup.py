"""Finding a target by the name a caller has for it (#46).

An address is not always a target's name for long. An import records
`2001:db8::10` as its own target; then a reverse lookup gives that row a
name, or folds it into the target that already has the name, and the
address lives on only in that target's `ip_addresses`. The path that
worked a minute ago answered a bare 404, as if the import had never
happened. So an address nobody is named for resolves to the one target
holding it, and when several hold it the answer says which.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .addresses import normalise_address
from .hosts import canonical_ip, normalise_host
from .models import Target, TargetAddress, target_address_links

#: Names listed in a "held by" answer. A CDN edge can serve hundreds.
_NAMED = 5


async def holders(session: AsyncSession, within, raw: str) -> list[Target]:
    """The targets `within` (a SQL condition) that carry this address."""
    addr = normalise_address(raw)
    if addr is None:
        return []
    return list((await session.execute(
        select(Target)
        .join(target_address_links, target_address_links.c.target_id == Target.id)
        .join(TargetAddress, TargetAddress.id == target_address_links.c.address_id)
        .where(within, TargetAddress.address == addr)
        .order_by(Target.host).limit(_NAMED + 1))).scalars().unique())


async def lookup(session: AsyncSession, within, raw: str, *,
                 follow: bool = True) -> tuple[Target | None, str]:
    """-> (the target, "") or (None, why it was not that simple).

    `follow=False` is for what changes or removes the target itself:
    deleting "the target 192.0.2.10" must not delete the named host that
    happens to answer there.
    """
    host = normalise_host(raw)
    t = (await session.execute(
        select(Target).where(within, Target.host == host))).scalar_one_or_none()
    if t is not None or canonical_ip(host) is None:
        return t, ""
    held = await holders(session, within, host)
    if not held:
        return None, ""
    if follow and len(held) == 1:
        return held[0], ""
    names = ", ".join(h.host for h in held[:_NAMED])
    more = " and others" if len(held) > _NAMED else ""
    return None, f"{host} is an address of {names}{more}; use that name"


def missing(raw: str, code: str, why: str = "") -> str:
    """The 404 for a target that is not there, with where its address went."""
    return f"no target {raw!r} in project {code}" + (f": {why}" if why else "")
