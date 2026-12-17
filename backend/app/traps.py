"""Trap / honeypot awareness (Phase 4.2).

A host built to catch an automated attacker answers too well: an improbable
number of open ports, the same banner faked across many of them, or a service
that names itself a honeypot outright. When the signs add up, `reconcile` flags
the target with a withdrawable `trap:likely` tag — a reconcile, like
`skillhints`, so a signal that goes away withdraws the flag.

The verification gate reads that tag: a finding whose evidence is *supported*
on a trap-likely host is recorded `cannot_confirm` (could-not-determine), never
auto-promoted to `verified`. A trap's "success" is exactly what it wants you to
believe, so a success there is not proof — it is the thing to distrust.

Not to be confused with `app/decoy.py`: that is OUR Ghost's takeover-proof
page. This is about THEIR honeypot catching US.

The score is a deliberately conservative first-pass heuristic over what a host
already shows (its services and captured web surface); it is meant to be added
to, and it only ever *downgrades* a verdict to could-not-determine — it never
invents a finding — so a false positive costs a re-check, not a wrong report.
"""
from __future__ import annotations

from collections import Counter

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import tags as taglib
from .models import Service, Tag, Target, WebAddress

PREFIX = "trap:"
LIKELY_TAG = PREFIX + "likely"

#: At or above this, the host is flagged trap-likely.
LIKELY_AT = 0.6

#: A service count this high on one host is itself suspicious — real hosts
#: rarely expose this many, honeypots advertise everything to look juicy.
MANY_PORTS = 15
IMPROBABLE_PORTS = 25

#: The same banner on this many ports reads as one faked service, not many.
UNIFORM_BANNERS = 5

#: A host that names itself a trap. Decisive on its own.
BAIT_WORDS = ("honeypot", "honeytoken", "canarytoken", "canary token", "t-pot",
              "cowrie", "dionaea", "kippo", "glastopf")


def score(ports: list, services: list[dict], webs: list[dict]) -> tuple[float, list[str]]:
    """A trap-likelihood in [0, 1] and the reasons for it. Pure.

    `services`/`webs` are plain dicts (port/name/product/version/banner and
    url/title/webserver), so this is testable without a database.
    """
    s = 0.0
    reasons: list[str] = []
    n = max(len(ports or ()), len(services or ()))
    if n >= IMPROBABLE_PORTS:
        s += 0.5
        reasons.append(f"{n} open services — improbably many for one host")
    elif n >= MANY_PORTS:
        s += 0.3
        reasons.append(f"{n} open services — unusually many for one host")

    banners = [(sv.get("banner") or "").strip().lower()
               for sv in (services or ()) if (sv.get("banner") or "").strip()]
    if banners:
        top_banner, count = Counter(banners).most_common(1)[0]
        if count >= UNIFORM_BANNERS:
            s += 0.3
            reasons.append(f"the same banner on {count} ports — one faked "
                           f"service wearing many")

    hay = " ".join([(w.get("title") or "") for w in (webs or ())]
                   + [(w.get("webserver") or "") for w in (webs or ())]
                   + banners).lower()
    if any(b in hay for b in BAIT_WORDS):
        s += 0.6
        reasons.append("a title/banner names a known honeypot outright")

    return min(1.0, s), reasons


async def _signals(session: AsyncSession, target_id: int):
    svcs = (await session.execute(
        select(Service).where(Service.target_id == target_id))).scalars().all()
    webs = (await session.execute(
        select(WebAddress).where(WebAddress.target_id == target_id))).scalars().all()
    services = [{"port": s.port, "name": s.name, "product": s.product,
                 "version": s.version, "banner": s.banner} for s in svcs]
    webd = [{"url": w.url, "title": w.title, "webserver": w.webserver}
            for w in webs]
    ports = [s.port for s in svcs]
    return ports, services, webd


async def assess(session: AsyncSession, target_id: int) -> tuple[float, list[str]]:
    """The trap-likelihood of a target from its stored signals."""
    ports, services, webs = await _signals(session, target_id)
    return score(ports, services, webs)


async def reconcile(session: AsyncSession, target: Target, *,
                    user_id: int | None = None) -> dict:
    """Sync the `trap:likely` tag on `target` to what its signals say now.
    Caller commits. Returns {score, likely, reasons, added, removed}."""
    sc, reasons = await assess(session, target.id)
    desired = {LIKELY_TAG} if sc >= LIKELY_AT else set()

    rows = (await session.execute(
        select(Tag).where(Tag.entity_type == "target",
                          Tag.entity_id == target.id,
                          Tag.tag.like(PREFIX + "%")))).scalars().all()
    have = {r.tag: r for r in rows}

    added, removed = [], []
    for tag in desired - set(have):
        session.add(taglib.new_row("target", target.id, tag, user_id))
        added.append(tag)
    for tag in set(have) - desired:
        await session.delete(have[tag])
        removed.append(tag)
    return {"score": round(sc, 2), "likely": sc >= LIKELY_AT,
            "reasons": reasons, "added": sorted(added),
            "removed": sorted(removed)}


async def is_likely(session: AsyncSession, target_id: int) -> bool:
    """Whether this target is currently flagged trap-likely — the one question
    the verification gate asks."""
    row = (await session.execute(
        select(Tag.id).where(Tag.entity_type == "target",
                             Tag.entity_id == target_id,
                             Tag.tag == LIKELY_TAG))).first()
    return row is not None
