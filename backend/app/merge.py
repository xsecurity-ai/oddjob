"""Combining two targets that turned out to be one host.

This happens constantly on an engagement. An address gets scanned, a
name gets scanned, and only later does a reverse lookup show they were
always the same machine. Until now the importer refused the rename and
said "do that deliberately" — which was correct, and left nowhere to
do it deliberately.

Merging is the most destructive operation in this application. It moves
services, findings, proof-of-concepts, web exchanges, implants and a
timeline from one row to another and then deletes the row. Two
principles follow:

**Nothing is discarded silently.** Where two records genuinely cannot
coexist — the same port on both sides, the same captured exchange —
the outcome is reported and the losing record's content is folded into
the survivor rather than dropped. The one exception is an exact
duplicate, where `exchange_hash` says the two rows are byte-identical;
keeping two copies of the same request is not preserving anything.

**It is previewable.** `plan()` answers "what would this do" without
touching anything, and the UI shows that before asking. An operator
approving a merge should be approving a specific list of consequences,
not a verb.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from sqlalchemy import Integer, any_, bindparam, event, func, select, text, update
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from . import audit, findingtraffic
from . import tags as tags_mod
from .addresses import attach, normalise_address
from .intel.access import IntelError
from .intel.paths import address, check_relative
from .intel.store import MAX_BODY, README, TYPED, replace_links, snapshot
from .models import (
    AgentSession,
    Event,
    Implant,
    IntelFile,
    IntelLink,
    LogbookEntry,
    Poc,
    Service,
    Target,
    TargetOrigin,
    TargetShare,
    Vuln,
    WebAddress,
    WebResponseHeader,
    utcnow,
)
from .targetshare import projects_of


@dataclass
class Plan:
    """What a merge would do. Produced without writing anything."""
    source: str
    destination: str
    #: The name the survivor ended up carrying, when it is not the one
    #: it had. Set by `merge`, never by `plan` -- the plan describes
    #: what moves, and which name is kept is the operator's choice
    #: made alongside it rather than a consequence of it.
    renamed_to: str | None = None
    #: Rows that simply move.
    services_moved: int = 0
    vulns_moved: int = 0
    pocs_moved: int = 0
    web_moved: int = 0
    implants_moved: int = 0
    events_moved: int = 0
    #: All source intel files, including tombstones. Stable IDs allow clients
    #: to keep following these after the old target goes away.
    intel_files_moved: int = 0
    intel_moves: list[dict] = field(default_factory=list)
    intel_conflicts: list[dict] = field(default_factory=list)
    #: Ports present on both. Their records are combined, not dropped,
    #: but an operator should see that it is happening.
    service_conflicts: list[str] = field(default_factory=list)
    implant_conflicts: list[str] = field(default_factory=list)
    #: Exchanges byte-identical to one the destination already holds.
    #: The only thing a merge actually removes.
    web_duplicates: int = 0
    #: Addresses the destination does not have and would gain. Not a
    #: "field filled": with addresses many-to-many there is no slot to
    #: fill or to lose, so a merge is a union and nothing about the
    #: source's addresses is ever dropped or overwritten.
    addresses_gained: list[str] = field(default_factory=list)
    #: Scalar fields the destination would gain, as "field: value".
    fields_filled: list[str] = field(default_factory=list)
    #: Fields set on both and differing. The destination's is kept and
    #: the source's is written to the timeline, because "the OS was
    #: recorded as something else before we merged" is a fact about the
    #: engagement.
    fields_differing: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


#: Scalars worth carrying over. `host` is not here: which name survives
#: is the whole point of the operation and is chosen by the caller.
#:
#: Addresses are not here either, and no longer could be. They are not
#: a scalar to keep or discard — the destination takes the union, which
#: is the single most useful thing the many-to-many model buys a merge:
#: folding `203.0.113.9` into `web01.acme.example` used to mean choosing
#: between the address the row was named for and the address the name
#: already had, and now means the host has both. See `_addresses`.
CARRY = ("os", "os_accuracy", "mac_address", "mac_vendor",
         "provider", "notes", "tags")


def alt_names(t: Target) -> set[str]:
    """The alternate names recorded against a row, lowercased.

    Tolerant of the column holding something other than a list: it is
    free-form JSON written by several importers, and a merge is the
    wrong place to start failing over a malformed one.
    """
    try:
        v = json.loads(t.hostnames or "[]")
    except (TypeError, ValueError):
        return set()
    return {str(x).strip().lower() for x in v if x} if isinstance(v, list) else set()


def _source_addresses(src: Target) -> list[str]:
    """Every address the source row stands for, including its own name.

    An address-named target is the case this matters for. `198.51.100.10`
    as a `host` may carry nothing in `addresses` at all — the row IS the
    address — so folding it into `web01.acme.example` without this would
    delete the only record that the name was ever seen there, and with
    it the scope link that the gate reads back out of the inventory.
    """
    out = list(src.ip_addresses)
    if normalise_address(src.host) and src.host not in out:
        out.append(src.host)
    return out


def _gained(src: Target, dst: Target) -> list[str]:
    have = set(dst.ip_addresses)
    return [a for a in _source_addresses(src) if a not in have]


async def _svc_key(session: AsyncSession, target_id: int) -> dict[tuple, Service]:
    rows = (await session.execute(
        select(Service).where(Service.target_id == target_id))).scalars().all()
    return {(s.port, s.protocol): s for s in rows}


class _IntelPaths:
    """Track both leaf and directory occupancy for exact and prefix conflicts."""

    def __init__(self):
        self.files: set[str] = set()
        self.dirs: set[str] = set()

    @staticmethod
    def ancestors(path: str):
        while "/" in path:
            path = path.rsplit("/", 1)[0]
            yield path

    def add(self, path: str) -> None:
        self.files.add(path)
        self.dirs.update(self.ancestors(path))

    def conflicts(self, path: str) -> bool:
        return (path in self.files or path in self.dirs
                or any(p == README or p in self.files for p in self.ancestors(path)))


async def _plan_intel(session: AsyncSession, src: Target, dst: Target, p: Plan) -> None:
    rows = (await session.execute(select(
        IntelFile.id, IntelFile.target_id, IntelFile.path, IntelFile.deleted_at
    ).where(IntelFile.target_id.in_((src.id, dst.id))).order_by(
        IntelFile.deleted_at.is_not(None), IntelFile.path, IntelFile.id))).all()
    used = _IntelPaths()
    live_paths = _IntelPaths()
    for _, tid, path, deleted_at in rows:
        if tid == dst.id:
            used.add(path)
            if deleted_at is None:
                live_paths.add(path)
    moves = {}
    conflicts = []
    # Reserve all unconflicted live paths before assigning archive names.
    # Tombstones don't displace any live page but get non-colliding paths too.
    for fid, tid, path, deleted_at in rows:
        if tid != src.id:
            continue
        occupied = used if deleted_at is not None else live_paths
        if occupied.conflicts(path) or (deleted_at is not None and path == README):
            conflicts.append((fid, path, deleted_at))
        else:
            used.add(path)
            if deleted_at is None:
                live_paths.add(path)
            moves[fid] = (path, path, deleted_at)

    # A valid extensionless file can occupy either component of the archive
    # directory. Pick a free ancestor before trying file-level fallback names.
    root = "merged"
    counter = 0
    while root in used.files:
        counter += 1
        root = f"merged-{counter}"
    folder = f"{root}/{src.id}"
    counter = 0
    while folder in used.files:
        counter += 1
        folder = f"{root}/{src.id}-{counter}"

    for fid, path, deleted_at in conflicts:
        new = f"{folder}/{path}"
        name = path.rsplit("/", 1)[-1]
        extension = "." + name.rsplit(".", 1)[-1] if "." in name else ""
        if len(extension) > 32:
            extension = ""
        try:
            check_relative(new, file=True)
        except IntelError:
            new = f"{folder}/file-{fid}{extension}"
        counter = 0
        while used.conflicts(new):
            counter += 1
            new = f"{folder}/file-{fid}-{counter}{extension}"
        used.add(new)
        moves[fid] = (path, new, deleted_at)

    for fid, (before, after, deleted_at) in sorted(moves.items()):
        item = {"file_id": fid, "path": address(src.id, before),
                "destination": address(dst.id, after), "deleted": deleted_at is not None}
        p.intel_moves.append(item)
        if before != after:
            p.intel_conflicts.append(item)
    p.intel_files_moved = len(moves)
    if p.intel_conflicts:
        p.warnings.append(f"Review target intel under {folder}/ after merging.")


async def _merge_intel(session: AsyncSession, src: Target, dst: Target, actor: str,
                       plan: Plan, duplicate_web: dict[int, int]) -> None:
    moves = {item["file_id"]: item["destination"].removeprefix(address(dst.id))
             for item in plan.intel_moves}
    if not moves:
        return
    rows = (await session.scalars(select(IntelFile).where(
        IntelFile.target_id == src.id).execution_options(populate_existing=True))).all()
    link_groups: dict[int, set[tuple[str, int]]] = {}
    if duplicate_web:
        duplicate_ids = bindparam("duplicate_ids", list(duplicate_web), type_=ARRAY(Integer))
        file_ids = select(IntelLink.file_id).where(
            IntelLink.kind == "web", IntelLink.ref_id == any_(duplicate_ids)
        ).distinct().subquery()
        for fid, kind, ref in (await session.execute(select(
            IntelLink.file_id, IntelLink.kind, IntelLink.ref_id
        ).join(file_ids, IntelLink.file_id == file_ids.c.file_id).join(
            IntelFile, IntelFile.id == IntelLink.file_id
        ).where(IntelFile.target_id == src.id))).all():
            link_groups.setdefault(fid, set()).add((kind, ref))

    def remap(match):
        kind, ref = match.groups()
        if kind == "web" and len(ref) <= 10 and int(ref) in duplicate_web:
            return f"web:{duplicate_web[int(ref)]}"
        return match[0]

    now = utcnow()
    for row in rows:
        row.target_id = dst.id
        row.path = moves[row.id]
        row.revision += 1
        row.updated_at, row.updated_by, row.source = now, actor, "merge"
        if duplicate_web:
            rewritten = TYPED.sub(remap, row.body)
            oversized = len(rewritten.encode("utf-8")) > MAX_BODY
            if not oversized:
                row.body = rewritten
            if row.id in link_groups:
                refs = {(kind, duplicate_web.get(ref, ref)) if kind == "web" else (kind, ref)
                        for kind, ref in link_groups[row.id]
                        if not (oversized and kind == "web" and ref in duplicate_web)}
                await replace_links(session, row.id, refs)
            if oversized:
                plan.warnings.append(
                    f"Intel file {row.id} needs manual review of deduplicated references.")
        snapshot(session, row, "merge", f"Merged from target {src.id}")
        await audit.record(session, "merge", "intel.merge", username=actor,
                           detail=f"target_id={dst.id} source_target_id={src.id} "
                                  f"file_id={row.id} revision={row.revision}")
    await session.flush()


async def plan(session: AsyncSession, src: Target, dst: Target) -> Plan:
    """What merging `src` into `dst` would do. Writes nothing."""
    p = Plan(source=src.host, destination=dst.host)

    if src.id == dst.id:
        p.warnings.append("a target cannot be merged into itself")
        return p
    # Never across engagements: moving findings between them puts one
    # client's data in another client's report. With sharing, "the same
    # engagement" means the same SET of engagements -- merging a host
    # shared with B into one that is not would take B's findings out of
    # B's sight, and the reverse would push A-only findings into B.
    src_in = set(await projects_of(session, src.id))
    dst_in = set(await projects_of(session, dst.id))
    if src_in != dst_in:
        p.warnings.append(
            "these targets are in different engagements"
            if not (src_in & dst_in) else
            "these targets are shared with different engagements; share "
            "or unshare one so both belong to the same projects, then merge")
        return p
    if src.kind != dst.kind:
        # Not refused — a mobile app and a host are different things,
        # but the operator may know better than the labels do.
        p.warnings.append(
            f"different kinds: {src.kind} and {dst.kind}. Check this is "
            f"really one asset before merging.")

    await _plan_intel(session, src, dst, p)

    dst_svcs = await _svc_key(session, dst.id)
    for port, proto in await _svc_key(session, src.id):
        if (port, proto) in dst_svcs:
            p.service_conflicts.append(f"{port}/{proto}")
        else:
            p.services_moved += 1

    async def count(model, *where):
        return int((await session.execute(
            select(func.count()).select_from(model).where(*where))).scalar_one())

    p.vulns_moved = await count(Vuln, Vuln.target_id == src.id)
    p.pocs_moved = await count(Poc, Poc.target_id == src.id)
    p.events_moved = await count(Event, Event.target_id == src.id)

    # Counted in SQL rather than by pulling both sides into Python.
    #
    # This used to build a set of every `exchange_hash` the
    # DESTINATION holds and then walk the source's hashes against it.
    # That is one 64-character string per captured exchange, and a
    # busy host carries 12,339 of them on this estate while the table
    # as a whole holds 202,416 -- so the cost of asking "what would
    # this merge do" grew with how much had been captured, which is
    # exactly backwards for a question asked before deciding whether
    # to do anything at all.
    #
    # `exchange_hash` is NOT NULL and unique per target, so there is
    # no three-valued logic to be careful about here and no
    # possibility of a hash appearing twice on one side. The previous
    # version was also subtly wrong about that: `None in dst_hashes`
    # is true when both sides hold a null, which would have counted a
    # row as a duplicate of one it has nothing in common with.
    src_web = await count(WebAddress, WebAddress.target_id == src.id)
    p.web_duplicates = await count(
        WebAddress, WebAddress.target_id == src.id,
        WebAddress.exchange_hash.in_(
            select(WebAddress.exchange_hash)
            .where(WebAddress.target_id == dst.id)))
    p.web_moved = src_web - p.web_duplicates

    dst_imp = {(i.framework, i.implant_id) for i in (await session.execute(
        select(Implant).where(Implant.target_id == dst.id))).scalars()}
    for i in (await session.execute(
            select(Implant).where(Implant.target_id == src.id))).scalars():
        if (i.framework, i.implant_id) in dst_imp:
            p.implant_conflicts.append(f"{i.framework}:{i.implant_id}")
        else:
            p.implants_moved += 1

    p.addresses_gained = _gained(src, dst)

    for f in CARRY:
        a, b = getattr(src, f, None), getattr(dst, f, None)
        if a in (None, "") :
            continue
        if b in (None, ""):
            p.fields_filled.append(f"{f}: {a}")
        elif str(a) != str(b):
            p.fields_differing.append(f"{f}: {a} (keeping {b})")

    if src.hacked and not dst.hacked:
        p.fields_filled.append("hacked: yes")
    if src.alive is not None and dst.alive is None:
        p.fields_filled.append(f"alive: {src.alive}")
    return p


#: The warnings `plan` issues when it REFUSES a merge, as opposed to
#: the ones that only advise. Matched by prefix, here and nowhere else.
REFUSALS = ("a target cannot", "these targets are")


def refused(p: Plan) -> bool:
    """Whether `p` is a refusal: nothing was (or would be) moved."""
    return any(w.startswith(REFUSALS) for w in p.warnings)


class Busy(Exception):
    """A row this merge needs is locked by another transaction right now.

    Raised only by `merge(..., wait=False)`. Nothing was written: the
    merge ran in a savepoint and that savepoint was rolled back. The
    caller is automatic and the decision that led here is re-derived
    next time, so the right response is to leave it for then.
    """


#: How long an automatic merge waits on any one lock once it holds both
#: target rows -- for the web rows, services and findings it moves.
#: Short, because the caller can always come back later; a person
#: clicking Merge is the only caller for whom waiting is the point.
AUTO_LOCK_TIMEOUT = "2s"


def _lock_not_available(e: BaseException) -> bool:
    """Postgres SQLSTATE 55P03 -- NOWAIT refused or lock_timeout fired."""
    for x in (e, getattr(e, "orig", None),
              getattr(getattr(e, "orig", None), "__cause__", None)):
        if x is not None and "55P03" in (getattr(x, "pgcode", None),
                                         getattr(x, "sqlstate", None)):
            return True
    return False


async def merge(session: AsyncSession, src: Target, dst: Target,
                actor: str, keep_name: str | None = None, *,
                wait: bool = True) -> Plan:
    """Fold `src` into `dst` and delete it. Caller commits.

    Returns the same Plan shape, now describing what was actually done.

    `keep_name` is which of the two names the surviving row carries.
    It must be one of them -- anything else is ignored in favour of
    the destination's, because a merge is not a rename to a third
    name nobody has authorised. Both names are kept either way: the
    one not carried becomes an alternate name on the survivor, so
    choosing a name moves it rather than losing it.

    `wait=False` is for AUTOMATIC callers (the lookup apply loop and the
    certificate-naming standing order). The row locks below conflict
    with every transaction that has inserted a service, web exchange or
    timeline entry under either target -- a foreign-key insert takes
    KEY SHARE on the parent row, and FOR UPDATE waits for it -- so on a
    live estate a merge could queue behind a ghost's entire import.
    Production measured the lock statement here at 12 s on average, run
    2.5 times a minute by nobody clicking anything (#495). An automatic
    merge has nobody waiting on it, so it does not wait: it takes the
    target rows NOWAIT, bounds every later lock with a short
    `lock_timeout`, runs in a savepoint, and raises `Busy` -- having
    written nothing -- if any of that would have blocked.
    """
    if src.id == dst.id:
        return await plan(session, src, dst)
    if wait:
        return await _merge(session, src, dst, actor, keep_name, nowait=False)

    # The engagement guard, checked once BEFORE locking as well as (in
    # `_merge`) after. A merge this would refuse is refused for as long
    # as the shares stay as they are, and an automatic caller re-derives
    # the same decision on every pass -- taking two row locks each time
    # only to refuse would be the contention above for no work at all.
    # The authoritative check is still the locked one; this one can only
    # say no sooner, never yes.
    if set(await projects_of(session, src.id)) != set(await projects_of(session, dst.id)):
        return await plan(session, src, dst)

    pg = (await session.connection()).dialect.name == "postgresql"
    prev = None
    try:
        async with session.begin_nested():
            if pg:
                # LOCAL to the transaction, so it is undone by the
                # savepoint rollback if the merge fails; put back by hand
                # below if it succeeds, so the rest of the caller's
                # transaction keeps whatever it had before.
                prev = (await session.execute(text("SHOW lock_timeout"))).scalar()
                await session.execute(text(
                    f"SET LOCAL lock_timeout = '{AUTO_LOCK_TIMEOUT}'"))
            p = await _merge(session, src, dst, actor, keep_name, nowait=True)
        if pg:
            await session.execute(text("SELECT set_config('lock_timeout', :v, true)"),
                                  {"v": prev})
        return p
    except DBAPIError as e:
        if _lock_not_available(e):
            raise Busy(f"{src.host} or {dst.host} is locked by another "
                       f"transaction; merge left for the next pass") from e
        raise


async def _merge(session: AsyncSession, src: Target, dst: Target,
                 actor: str, keep_name: str | None, *, nowait: bool) -> Plan:
    # Share checks and namespace planning must follow acquisition of the same
    # target-row locks used by intel writes. Order locks for concurrent merges.
    ids = sorted((src.id, dst.id))
    locked = (await session.scalars(select(Target.id).where(
        Target.id.in_(ids)).order_by(Target.id)
        .with_for_update(nowait=nowait))).all()
    if list(locked) != ids:
        return Plan(source=src.host, destination=dst.host,
                    warnings=["these targets are no longer both available; reload before merging"])
    # A concurrent unshare deletes the membership row, not necessarily a
    # target row. Lock these too before rechecking the member sets.
    await session.execute(select(TargetShare.id).where(TargetShare.target_id.in_(ids))
                          .order_by(TargetShare.id).with_for_update(nowait=nowait))
    p = await plan(session, src, dst)
    from .trash import busy
    if await busy(session, ids):
        p.warnings.append("these targets are not both available: one is on its way "
                          "to or from the trash")
    if refused(p):
        return p

    dst_svcs = await _svc_key(session, dst.id)
    for (port, proto), s in (await _svc_key(session, src.id)).items():
        keep = dst_svcs.get((port, proto))
        if keep is None:
            s.target_id = dst.id
            continue
        # Both sides saw this port. Fill the gaps in the survivor from
        # the loser rather than keeping whichever row happened to be
        # scanned second — a banner captured once is evidence.
        for f in ("name", "product", "version", "extrainfo", "state",
                  "banner", "scripts", "notes", "tunnel", "method",
                  "confidence", "cpe", "reason"):
            a, b = getattr(s, f, None), getattr(keep, f, None)
            if a not in (None, "") and b in (None, ""):
                setattr(keep, f, a)
        # Web rows hanging off the losing service follow the survivor,
        # or they would point at a service that is about to vanish.
        await session.execute(
            update(WebAddress).where(WebAddress.service_id == s.id)
            .values(service_id=keep.id))
        # And its tags, which would otherwise go with it on the cascade.
        await tags_mod.move(session, "service", s.id, keep.id)
        await session.delete(s)

    # Exact duplicates go; everything else moves. `exchange_hash` is
    # the whole request and response, so two rows sharing one are the
    # same capture and keeping both preserves nothing.
    dst_hashes = dict((await session.execute(
        select(WebAddress.exchange_hash, WebAddress.id)
        .where(WebAddress.target_id == dst.id))).all())
    duplicate_web, dropped = {}, []
    for w in (await session.execute(
            select(WebAddress).where(WebAddress.target_id == src.id))).scalars():
        if w.exchange_hash in dst_hashes:
            duplicate_web[w.id] = dst_hashes[w.exchange_hash]
            dropped.append(w)
        else:
            w.target_id = dst.id
    # A finding shown by a duplicate is shown by the one that stays.
    await findingtraffic.replaced(session, duplicate_web)
    for w in dropped:
        await session.delete(w)
    # The planners' origin index (`webtargets.discoverable`) learns of new
    # exchanges by id, and a moved exchange keeps its id -- so tell it the
    # survivor's history changed, or the origins it just inherited would
    # stay invisible to probing and crawling. AFTER the commit, not now: a
    # refresh in between would re-read the survivor while the move is still
    # invisible to it, call it loaded, and never look again.
    from .webtargets import forget_targets
    dst_id = dst.id
    event.listen(session.sync_session, "after_commit",
                 lambda _s: forget_targets((dst_id,)), once=True)
    # The derived header index (app/webheaders.py) carries the target
    # too, so the estate search scopes in one hop. Move it with the
    # exchanges, or the merged-away target's cascade deletes the headers
    # of exchanges that survived and are marked indexed -- searches would
    # silently miss them while reporting no backlog. A duplicate's own
    # header rows go with it on the exchange's cascade.
    await session.execute(
        update(WebResponseHeader).where(WebResponseHeader.target_id == src.id)
        .values(target_id=dst.id))

    dst_imp = {(i.framework, i.implant_id) for i in (await session.execute(
        select(Implant).where(Implant.target_id == dst.id))).scalars()}
    for i in (await session.execute(
            select(Implant).where(Implant.target_id == src.id))).scalars():
        if (i.framework, i.implant_id) in dst_imp:
            await session.delete(i)
        else:
            i.target_id = dst.id

    # Where each side was discovered follows the survivor. Nothing
    # else in the system records it -- the bundle that named a bucket
    # is the only account of why that row exists at all -- so letting
    # the cascade take it would discard precisely the thing this
    # module promises not to. Not counted in the plan because nothing
    # is lost to report: the survivor ends up with every distinct
    # place either row was found in.
    places = {h for (h,) in (await session.execute(
        select(TargetOrigin.origin_hash)
        .where(TargetOrigin.target_id == dst.id))).all()}
    for o in (await session.execute(select(TargetOrigin).where(
            TargetOrigin.target_id == src.id))).scalars():
        if o.origin_hash in places:
            # Both were found in the same file. The survivor already
            # says so, and the unique key will not hold two.
            await session.delete(o)
        else:
            places.add(o.origin_hash)
            o.target_id = dst.id

    # No uniqueness on these, so they move wholesale. Two findings with
    # the same title become two findings on one host, which is visible
    # and fixable; dropping one would not be.
    #
    # AgentSession is here for the same reason: a target's agent session
    # is the record of the operation against that machine, and the
    # machine is the survivor. It is not deleted by the cascade below
    # because it has already moved. If the survivor had its own, it now
    # has two; the older stays the one its window opens, and the other
    # is still listed (`/api/agent/sessions?targets=true`).
    # The log book too: what was tried against the machine is about the
    # machine. `auto_key` is globally unique, so two automatic entries
    # can never collide on the way across.
    for model in (Vuln, Poc, Event, AgentSession, LogbookEntry):
        await session.execute(
            update(model).where(model.target_id == src.id)
            .values(target_id=dst.id))

    from .trash import moved
    await moved(session, src.id, dst.id)

    await _merge_intel(session, src, dst, actor, p, duplicate_web)

    # The union, not a choice. The source row is about to go, and an
    # address it carried is an observed fact about this machine that
    # nothing else records. `_source_addresses` is why the source's own
    # name is in here when that name was an address.
    gained = _source_addresses(src)
    src.addresses.clear()
    await session.flush()
    await attach(session, dst, gained)

    for f in CARRY:
        a, b = getattr(src, f, None), getattr(dst, f, None)
        if a not in (None, "") and b in (None, ""):
            setattr(dst, f, a)
    if src.hacked:
        dst.hacked = True
    if dst.alive is None and src.alive is not None:
        dst.alive = src.alive

    # Both names survive, whichever one the row carries.
    #
    # A merge used to drop the source's name outright unless it
    # happened to be an address. It is a name the estate really
    # answered to and the survivor is the only row left that can
    # record it, so it joins the DNS and TLS names in `hostnames`.
    # That matters more now the operator can choose which name the
    # row carries: without it, choosing would be the difference
    # between renaming a host and losing one.
    chosen = (keep_name or "").strip().lower()
    if chosen not in (src.host.lower(), dst.host.lower()):
        chosen = dst.host.lower()
    names = alt_names(dst) | alt_names(src)
    names |= {src.host.strip().lower(), dst.host.strip().lower()}
    names.discard(chosen)
    names.discard("")
    dst.hostnames = json.dumps(sorted(names))

    # The row goes first and the rename follows it.
    #
    # (project_id, host) is unique, and the name being adopted is the
    # one still held by the row being deleted -- so renaming before
    # the DELETE reaches the database violates the constraint. Not a
    # scope decision: both names are already targets of this project
    # and were cleared when they were created.
    await tags_mod.move(session, "target", src.id, dst.id)
    await session.delete(src)
    await session.flush()
    if chosen != dst.host.strip().lower():
        p.renamed_to = chosen
        dst.host = chosen
    return p


def describe(p: Plan) -> str:
    """One line for the timeline, and the detail underneath it."""
    bits = []
    for n, what in ((p.services_moved, "service"), (p.vulns_moved, "finding"),
                    (p.pocs_moved, "PoC"), (p.web_moved, "web exchange"),
                    (p.implants_moved, "implant"), (p.events_moved, "event"),
                    (p.intel_files_moved, "intel file")):
        if n:
            bits.append(f"{n} {what}{'' if n == 1 else 's'}")
    moved = ", ".join(bits) or "nothing"
    out = [f"merged {p.source} into {p.destination}: {moved} moved"]
    # Named on the FIRST line, not buried in the detail. A merge that
    # arrives automatically — which an address-named row learning its
    # name now does — must not be able to absorb an accumulated set of
    # findings and summarise as "merged". Whoever reads this timeline in
    # three weeks is asking "where did these come from", and the answer
    # has to be the first thing they see.
    if p.vulns_moved or p.pocs_moved:
        out[0] += (f" — {p.source} was carrying "
                   + " and ".join(
                       f"{n} {w}{'' if n == 1 else 's'}"
                       for n, w in ((p.vulns_moved, "finding"),
                                    (p.pocs_moved, "PoC")) if n))
    # On the first line too. The row a reader is looking at is no
    # longer called what the merge entry says it is called, and
    # leaving them to work that out from two names in one sentence is
    # how a timeline stops being an account of what happened.
    if p.renamed_to:
        out[0] += (f", and {p.destination} now goes by {p.renamed_to} — "
                   f"{p.destination} is kept as an alternate name")
    if p.addresses_gained:
        out.append("addresses added: " + ", ".join(p.addresses_gained))
    if p.service_conflicts:
        out.append("ports seen on both, records combined: "
                   + ", ".join(p.service_conflicts))
    if p.implant_conflicts:
        out.append("implants already present: " + ", ".join(p.implant_conflicts))
    if p.web_duplicates:
        out.append(f"{p.web_duplicates} identical web exchange(s) dropped as "
                   f"duplicates of ones already held")
    if p.intel_conflicts:
        out.append(f"{len(p.intel_conflicts)} intel files relocated for curation")
    if p.fields_filled:
        out.append("filled in: " + "; ".join(p.fields_filled))
    if p.fields_differing:
        # Kept, because what a host was previously recorded as is a
        # fact about the engagement even once it is superseded.
        out.append("differed, destination kept: " + "; ".join(p.fields_differing))
    return "\n".join(out)
