"""The trash: deleted targets, findings and reports, until they are purged.

**A deleted record leaves its tables.** Its rows, and every row that a delete
cascades to, are written to `trash_rows` as the database's own JSON and then
deleted. Nothing that reads targets, findings or reports has to remember to
leave deleted ones out, because they are not there. A `deleted_at` column would
have needed a filter in every list, count, export, report, scope check and
model prompt, and one forgotten filter shows deleted client data.

**What goes is read off the schema**: `ON DELETE CASCADE` keys are followed, and
rows a delete would only unlink (`ON DELETE SET NULL`) stay and have the link
remembered. A new table with such a key is covered with no change here. Two
cases the keys do not describe are listed below, `MIRRORS` and `COPIES`.

**Rows come back with their ids.** Sequences never go backwards, so an id in the
trash is never given out again.

**Big targets go in pieces**, by the worker at the end of this file: a couple of
thousand rows a transaction, so that no lock and no transaction is long. The
item's `state` says what is under way, which is what makes a restart safe.

Only this file reads or writes `trash_items` and `trash_rows`, and it never
hands out a row's data (`tests/trashtest.py` holds the tree to both).
"""
from __future__ import annotations

import asyncio
import contextvars
import json
import logging
import os
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import cache
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException
from sqlalchemy import and_, bindparam, event, func, insert, or_, select, text, update
from sqlalchemy import delete as sql_delete
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import set_committed_value

from . import audit, holding, workers
from .db import SessionLocal
from .events import broker
from .models import (
    TRASH_KINDS,
    AgentTask,
    Base,
    Event,
    Project,
    Report,
    Setting,
    Target,
    TargetAddress,
    TrashItem,
    TrashRow,
    User,
    Vuln,
    target_address_links,
)
from .targetshare import in_project
from .timeline import record
from .triagecounts import FALSE_POSITIVE

log = logging.getLogger("oddjob.trash")
_PG = postgresql.dialect()

SETTING = "trash.retention_days"
DEFAULT_DAYS = 30
MAX_DAYS = 365

#: Rows one transaction moves, restores or purges.
CHUNK = 2000
#: A target with more rows than this is moved or restored by the worker.
INLINE_ROWS = 10_000
#: Items one purge batch claims.
BATCH = 100
#: How often what is due is looked for.
EVERY = timedelta(hours=1)
WARMUP = 60

#: Findings one pass over the false positives takes in a transaction.
DISMISS = 500
#: `Vuln.triage_by` on the row that keeps a trashed false positive from being
#: filed again. See `dismissed_again`.
REMEMBERED = "trash"

MODELS = {"target": Target, "finding": Vuln, "report": Report}
#: Rows that repeat another row's text without a key to it: (table, column, of).
#: The exploration graph keeps a finding's title after the finding is deleted.
MIRRORS = (("exploration_nodes", "vuln_id", "vulns"),
           ("exploration_nodes", "logbook_id", "target_logbook"))
#: Rows shared by several owners: (owner, column, table, what makes it unique).
#: Each owner's item keeps a copy, and the row goes when no live owner is left.
COPIES = (("report_files", "blob_id", "report_blobs", ("sha256",)),
          ("target_address_links", "address_id", "target_addresses",
           ("project_id", "address")))
#: The state a request leaves an item in for the worker to finish.
WORKING = ("moving", "discarding", "restoring", "purging")

#: How a delete came in, when it was not a person at the UI: (via, detail).
#: Set by code in this process; no caller can name its own channel.
CHANNEL: contextvars.ContextVar[tuple[str, str | None] | None] = contextvars.ContextVar(
    "oddjob_trash_channel", default=None)


class Conflict(Exception):
    """Why something cannot be restored as it is. `merge`: into what it could."""

    def __init__(self, why: str, merge: str | None = None) -> None:
        self.reason = why
        super().__init__(why)
        self.merge = merge


# ----------------------------------------------------------------- the schema
@dataclass(frozen=True)
class Key:
    """A reference from `table.column` to a row of `to`."""
    table: str
    column: str
    to: str
    #: cascade | unlink | hold
    rule: str
    nullable: bool


def _pk(table: str) -> str:
    return next(iter(Base.metadata.tables[table].primary_key.columns)).name


@cache
def _keys() -> tuple[Key, ...]:
    out = [Key(t, c, to, "cascade", True) for t, c, to in MIRRORS]
    for t in Base.metadata.tables.values():
        for fk in t.foreign_keys:
            rule = {"CASCADE": "cascade", "SET NULL": "unlink"}.get(
                (fk.ondelete or "").upper(), "hold")
            out.append(Key(t.name, fk.parent.name, fk.column.table.name, rule,
                           bool(fk.parent.nullable)))
    return tuple(out)


@cache
def tables(root: str) -> tuple[str, ...]:
    """Every table a delete of a `root` row can reach, parents first."""
    reach, queue = {root}, [root]
    while queue:
        at = queue.pop()
        for k in _keys():
            if k.to == at and k.rule == "cascade" and k.table not in reach:
                reach.add(k.table)
                queue.append(k.table)
    inside = [k for k in _keys() if k.table in reach and k.to in reach and k.table != k.to]
    order: list[str] = []
    left = set(reach)

    def ready(t: str, soft: bool) -> bool:
        return not any(k.table == t and k.to in left
                       and (soft or k.rule == "cascade") for k in inside)

    while left:
        # Whatever nothing still waits for; failing that, the few tables that
        # point at each other, whose optional links are put back afterwards.
        free = ([t for t in sorted(left) if ready(t, True)]
                or [t for t in sorted(left, key=lambda t: (t != root, t))
                    if ready(t, False)][:1])
        if not free:
            raise RuntimeError(f"tables cascade to each other: {sorted(left)}")
        order += free
        left.difference_update(free)
    return tuple(order)


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


# ------------------------------------------------------------------ retention
@dataclass(frozen=True)
class Retention:
    """How long a project's deleted records are kept. 0 keeps nothing."""
    days: int
    site_days: int
    #: None: the project follows the site.
    project_days: int | None

    @property
    def says(self) -> str:
        return says(self.days)


def says(days: int) -> str:
    if not days:
        return "is deleted permanently: this project keeps no trash"
    return f"goes to the trash and can be restored for {days} day{'' if days == 1 else 's'}"


def valid_days(value: Any) -> int | None:
    """A number of days, or None when it is not one this accepts."""
    try:
        days = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return days if 0 <= days <= MAX_DAYS else None


async def _site_days(session: AsyncSession) -> int | None:
    """The site's setting. None when what is stored cannot be read."""
    row = (await session.execute(
        select(Setting.value).where(Setting.key == SETTING))).scalar_one_or_none()
    return DEFAULT_DAYS if row in (None, "") else valid_days(row)


async def site_days(session: AsyncSession) -> int:
    days = await _site_days(session)
    return DEFAULT_DAYS if days is None else days


async def retention(session: AsyncSession, project_id: int) -> Retention:
    own = (await session.execute(select(Project.trash_retention_days).where(
        Project.id == project_id))).scalar_one_or_none()
    site = await site_days(session)
    return Retention(site if own is None else own, site, own)


async def impact(session: AsyncSession, days: int, *, project_id: int | None = None) -> dict:
    """What keeping things for `days` would do to what is in the trash now:
    how many items go at the next purge, and how many go sooner than today.

    For one project, or for every project that follows the site."""
    now = datetime.now(UTC)
    q = select(func.count(), func.min(TrashItem.deleted_at)).where(
        TrashItem.state.in_(("trashed", "moving")))
    if project_id is not None:
        q = q.where(TrashItem.project_id == project_id)
        was = (await retention(session, project_id)).days
    else:
        q = q.join(Project, Project.id == TrashItem.project_id).where(
            Project.trash_retention_days.is_(None))
        was = await site_days(session)
    held, oldest = (await session.execute(q)).one()
    due = (await session.execute(q.where(
        TrashItem.deleted_at <= now - timedelta(days=days)))).one()[0]
    at = worker.next_purge()
    first = None if oldest is None else max(at, oldest + timedelta(days=days))
    return {"days": days, "current_days": was, "lowers": days < was,
            "in_trash": held, "removed_at_next_purge": due,
            "purged_sooner": held if days < was else 0,
            "next_purge_at": at, "first_purge_at": first}


def warn(im: dict) -> str:
    """The sentence somebody has to agree to before retention goes down."""
    n, held = im["removed_at_next_purge"], im["in_trash"]
    when = im["next_purge_at"].strftime("%Y-%m-%d %H:%M UTC")
    text_ = (f"This removes {n} of {held} item{'' if held == 1 else 's'} in the trash for "
             f"good at the next "
             f"purge, by {when}.") if held else "The trash is empty, so nothing is removed now."
    if held > n:
        text_ += f" The other {held - n} go sooner than they would have."
    if not im["days"]:
        text_ += " From now on, deleting is permanent at once."
    return text_


# -------------------------------------------------------- choosing the rows
async def _select(session: AsyncSession, table: str, roots: dict[int, int]) -> dict[str, int]:
    """Fill `trash_sel` with these rows and everything that goes with them.

    `roots` is {primary key: item id}. -> {table: rows}, parents first.
    """
    await session.execute(text(
        "CREATE TEMP TABLE IF NOT EXISTS trash_sel (item_id bigint, tbl text, "
        "pk bigint, PRIMARY KEY (tbl, pk)) ON COMMIT DELETE ROWS"))
    await session.execute(text("DELETE FROM pg_temp.trash_sel"))
    await session.execute(
        text("INSERT INTO pg_temp.trash_sel SELECT i, CAST(:t AS text), p "
             "FROM unnest(CAST(:items AS bigint[]), CAST(:pks AS bigint[])) AS u(i, p)"),
        {"t": table, "items": list(roots.values()), "pks": list(roots)})
    found = {table: len(roots)}
    for name in tables(table)[1:]:
        for k in _keys():
            if k.table != name or k.rule != "cascade" or not found.get(k.to):
                continue
            n = (await session.execute(text(
                f"INSERT INTO pg_temp.trash_sel "                   # noqa: S608
                f"SELECT min(s.item_id), CAST(:child AS text), c.{_q(_pk(name))} FROM {_q(name)} c "
                f"JOIN pg_temp.trash_sel s ON s.tbl = :parent AND s.pk = c.{_q(k.column)} "
                f"GROUP BY 3 ON CONFLICT DO NOTHING"),
                {"child": name, "parent": k.to})).rowcount
            if n:
                found[name] = found.get(name, 0) + n
        if found.get(name, 0) > 500:
            await session.execute(text("ANALYZE pg_temp.trash_sel"))
    return {t: found[t] for t in tables(table) if found.get(t)}


async def _take(session: AsyncSession, table: str, roots: dict[int, int],
                keep: bool) -> dict[int, dict[str, int]]:
    """Move these rows, and all that goes with them, out of their tables: into
    the trash, or nowhere. -> {item: {table: rows}}. The caller commits."""
    found = await _select(session, table, roots)
    if keep:
        for name in found:
            await session.execute(text(
                f"INSERT INTO trash_rows (item_id, tbl, pk, data) "  # noqa: S608
                f"SELECT s.item_id, CAST(:t AS text), s.pk, row_to_json(c) "
                f"FROM pg_temp.trash_sel s JOIN {_q(name)} c ON c.{_q(_pk(name))} = s.pk "
                "WHERE s.tbl = :t"), {"t": name})
        for k in _keys():
            if k.rule != "unlink" or not found.get(k.to):
                continue
            await session.execute(text(
                f"INSERT INTO trash_rows (item_id, tbl, pk, data) "  # noqa: S608
                f"SELECT s.item_id, CAST(:link AS text), c.{_q(_pk(k.table))}, "
                f"json_build_object('v', s.pk) FROM {_q(k.table)} c "
                f"JOIN pg_temp.trash_sel s ON s.tbl = :parent AND s.pk = c.{_q(k.column)} "
                f"WHERE NOT EXISTS (SELECT 1 FROM pg_temp.trash_sel x "
                f"WHERE x.tbl = :child AND x.pk = c.{_q(_pk(k.table))})"),
                {"link": f"~{k.table}.{k.column}", "parent": k.to, "child": k.table})
    shared: list[tuple[str, str, str, list[int]]] = []
    for owner, column, name, _ in COPIES:
        if not found.get(owner):
            continue
        ids = (await session.execute(text(
            f"SELECT DISTINCT o.{_q(column)} FROM {_q(owner)} o "    # noqa: S608
            f"JOIN pg_temp.trash_sel s ON s.tbl = :owner AND s.pk = o.{_q(_pk(owner))}"),
            {"owner": owner})).scalars().all()
        shared.append((owner, column, name, ids))
        if keep:
            await session.execute(text(
                f"INSERT INTO trash_rows (item_id, tbl, pk, data) "  # noqa: S608
                f"SELECT u.item_id, CAST(:t AS text), c.id, row_to_json(c) FROM "
                f"(SELECT DISTINCT s.item_id, o.{_q(column)} AS ref FROM {_q(owner)} o "
                f"JOIN pg_temp.trash_sel s ON s.tbl = :owner AND s.pk = o.{_q(_pk(owner))}) u "
                f"JOIN {_q(name)} c ON c.id = u.ref"), {"t": name, "owner": owner})
    for name in reversed(found):
        await session.execute(text(
            f"DELETE FROM {_q(name)} c USING pg_temp.trash_sel s "   # noqa: S608
            f"WHERE s.tbl = :t AND s.pk = c.{_q(_pk(name))}"), {"t": name})
    for owner, column, name, ids in shared:
        await session.execute(text(
            f"DELETE FROM {_q(name)} c WHERE c.id = ANY(:ids) AND NOT EXISTS "  # noqa: S608
            f"(SELECT 1 FROM {_q(owner)} o WHERE o.{_q(column)} = c.id)"), {"ids": ids})
    counts: dict[int, dict[str, int]] = defaultdict(dict)
    for item, tbl, n in (await session.execute(text(
            "SELECT item_id, tbl, count(*) FROM pg_temp.trash_sel GROUP BY 1, 2"))).all():
        counts[item][tbl] = n
    return counts


async def _children(session: AsyncSession, target_ids: list[int]) -> dict[int, dict[str, int]]:
    """{target: {table: rows directly on it}}."""
    out: dict[int, dict[str, int]] = defaultdict(dict)
    for k in _keys():
        if k.to != "targets" or k.rule != "cascade":
            continue
        for tid, n in (await session.execute(text(
                f"SELECT {_q(k.column)}, count(*) FROM {_q(k.table)} "  # noqa: S608
                f"WHERE {_q(k.column)} = ANY(:ids) GROUP BY 1"),
                {"ids": target_ids})).all():
            out[tid][k.table] = n
    return out


async def _sizes(session: AsyncSession, ids: list[int]) -> None:
    await session.execute(text(
        "UPDATE trash_items i SET size_bytes = x.n FROM (SELECT item_id, "
        "sum(pg_column_size(data)) AS n FROM trash_rows WHERE item_id = ANY(:ids) "
        "GROUP BY 1) x WHERE i.id = x.item_id"), {"ids": ids})


# ------------------------------------------------------------------- deleting
def channel(request: Any = None) -> tuple[str, str | None]:
    """How this delete reached us."""
    if (said := CHANNEL.get()) is not None:
        return said
    key = getattr(getattr(request, "state", None), "api_key_name", None)
    return ("api_key", key) if key else ("person", None)


@dataclass
class Deleted:
    """What a delete did, for the answer and the notice."""
    days: int
    items: list[int]
    #: Some of it is still being moved, by the worker.
    moving: bool = False

    def out(self) -> dict:
        until = datetime.now(UTC) + timedelta(days=self.days) if self.items else None
        return {"trash_ids": self.items, "retention_days": self.days,
                "permanent": not self.days, "moving": self.moving,
                "restorable_until": until.isoformat() if until else None}


async def delete(session: AsyncSession, kind: str, roots: dict[int, int], *,
                 user: User | None, via: tuple[str, str | None],
                 reason: str | None = None) -> dict[int, Deleted]:
    """Delete these records. The caller commits, then calls `worker.wake()`.

    `roots` is {record id: project id}. -> {project id: what happened to its
    records}. The caller has checked who may, and that no other project has them.
    """
    table, model = TRASH_KINDS[kind], MODELS[kind]
    # No autoflush surprises: these rows are about to be changed behind the ORM.
    await session.flush()
    rows = (await session.execute(
        select(model).where(model.id.in_(roots)).order_by(model.id)
        .with_for_update().execution_options(populate_existing=True))).scalars().all()
    hosts: dict[int, str] = {}
    if kind == "finding":
        hosts = dict((await session.execute(select(Target.id, Target.host).where(
            Target.id.in_({v.target_id for v in rows})))).all())
    held = {pid: await retention(session, pid) for pid in set(roots.values())}
    out = {pid: Deleted(r.days, []) for pid, r in held.items()}
    # A big one is listed until the worker is through with it.
    for it in (await session.execute(select(TrashItem).where(
            TrashItem.kind == kind, TrashItem.root_id.in_([r.id for r in rows])))).scalars():
        if it.state == "restoring":
            raise HTTPException(409, f"{it.name} is still being restored from the trash")
        out[it.project_id].moving = True
        if it.state == "moving":
            out[it.project_id].items.append(it.id)
        rows = [r for r in rows if r.id != it.root_id]
    kids = await _children(session, [t.id for t in rows]) if kind == "target" else {}
    small: dict[bool, dict[int, int]] = {True: {}, False: {}}
    made: dict[int, TrashItem] = {}
    clean = (reason or "").replace("\x00", "").strip()[:1000] or None
    for r in rows:
        pid = roots[r.id]
        days = held[pid].days
        big = sum(kids.get(r.id, {}).values()) > INLINE_ROWS
        if kind == "target":
            await _stop_tasks(session, pid, r)
        if days or big:
            it = TrashItem(
                project_id=pid, kind=kind, root_id=r.id,
                name=r.host if kind == "target" else r.title,
                parent_id=r.target_id if kind == "finding" else None,
                parent_name=hosts.get(r.target_id) if kind == "finding" else None,
                deleted_at=datetime.now(UTC),
                deleted_by_id=user.id if user else None,
                deleted_by=user.username if user else None,
                via=via[0], via_detail=(via[1] or "")[:200] or None, reason=clean,
                state=("trashed" if not big else "moving" if days else "discarding"),
                counts=kids.get(r.id, {}) if big else {})
            session.add(it)
            made[r.id] = it
        out[pid].moving |= big
        if not big:
            small[bool(days)][r.id] = 0
    await session.flush()
    for r in rows:
        pid = roots[r.id]
        if (it := made.get(r.id)) is not None and it.state != "discarding":
            out[pid].items.append(it.id)
    for keep, group in small.items():
        ids = {k: made[k].id if keep else 0 for k in group}
        for at in range(0, len(ids), 500):
            part = dict(list(ids.items())[at:at + 500])
            counts = await _take(session, table, part, keep)
            if keep:
                for it in (made[k] for k in part):
                    it.counts = counts.get(it.id, {})
    await session.flush()
    await _sizes(session, [i for d in out.values() for i in d.items])
    codes = dict((await session.execute(select(Project.id, Project.code).where(
        Project.id.in_(held)))).all())
    for pid, d in out.items():
        names = [f"{getattr(r, 'host', None) or r.title!r} ({r.id})"
                 for r in rows if roots[r.id] == pid]
        if names:
            await audit.record(
                session, _source(via), f"trash.{'put' if d.days else 'skip'}", user=user,
                project_code=codes[pid],
                detail=(f"deleted {len(names)} {kind}(s) by {_said(via)}: "
                        + (f"in the trash for {d.days} day(s)" if d.days
                           else "permanently, no retention")
                        + (f". Reason: {clean}" if clean else "")
                        + "\n" + "\n".join(names[:50])))
    for r in rows:
        session.expunge(r)
    return out


async def busy(session: AsyncSession, target_ids: list[int]) -> bool:
    """Whether the worker is moving one of these, so nothing else may."""
    return (await session.execute(select(TrashItem.id).where(
        TrashItem.kind == "target", TrashItem.root_id.in_(target_ids),
        TrashItem.state != "trashed").limit(1))).first() is not None


def _source(via: tuple[str, str | None]) -> str:
    return {"chat": "agent", "session": "agent", "mcp": "mcp",
            "api_key": "api", "rule": "backend"}.get(via[0], "ui")


def _said(via: tuple[str, str | None]) -> str:
    return {"person": "a person", "chat": "the assistant in chat",
            "session": "an agentic session", "mcp": "MCP key",
            "api_key": "API key",
            "rule": "the false-positive rule"}[via[0]] + (f" {via[1]}" if via[1] else "")


def _host_of(value: str) -> str:
    """The host a task argument names, whether or not it is a URL."""
    raw = str(value).strip()
    try:
        host = urlsplit(raw if "//" in raw else f"//{raw}").hostname
    except ValueError:
        host = None
    return (host or raw).rstrip(".").lower()


async def _stop_tasks(session: AsyncSession, pid: int, t: Target) -> None:
    """Take a deleted target out of the Ghosts' work.

    A task for it alone is cancelled, running or not. One that waits for several
    hosts loses this one; one already running on several cannot. A domain
    enumeration is about the zone, not this host, and stays.
    """
    from .routers.agents import _IN_FLIGHT, _cancel_one

    shared = select(target_address_links.c.address_id).where(
        target_address_links.c.target_id != t.id)
    own = (await session.execute(
        select(TargetAddress.address)
        .join(target_address_links, target_address_links.c.address_id == TargetAddress.id)
        .where(target_address_links.c.target_id == t.id,
               TargetAddress.id.not_in(shared)))).scalars().all()
    names = {t.host.lower(), *(a.lower() for a in own)}
    tasks = (await session.execute(select(AgentTask).where(
        AgentTask.project_id == pid, AgentTask.status.in_(("queued", *_IN_FLIGHT)),
        or_(*(AgentTask.args.icontains(n, autoescape=True) for n in names))))).scalars().all()
    now = datetime.now(UTC)
    for task in tasks:
        try:
            args = json.loads(task.args or "{}")
        except ValueError:
            continue
        one = [args[k] for k in ("url", "dest_url", "host") if isinstance(args.get(k), str)]
        many = {k: v for k in ("targets", "urls") if isinstance(v := args.get(k), list) and v}
        keep = {k: [x for x in v if _host_of(x) not in names] for k, v in many.items()}
        if any(_host_of(x) in names for x in one) or (many and not any(keep.values())):
            await _cancel_one(session, task, now)
        elif keep != many and task.status == "queued":
            task.args = json.dumps({**args, **keep})


# ------------------------------------------------------------------ restoring
async def _check(session: AsyncSession, it: TrashItem, merge: bool) -> Target | None:
    """The live target to merge into, or None. Raises what stands in the way."""
    if it.state in ("moving", "restoring"):
        raise Conflict(f"{it.name} is still being "
                       f"{'moved to' if it.state == 'moving' else 'restored from'} the trash")
    if it.state != "trashed":
        raise Conflict(f"{it.name} is being deleted permanently")
    if it.kind == "target":
        dst = (await session.execute(
            select(Target).where(in_project(it.project_id),
                                 func.lower(Target.host) == it.name.lower())
            .limit(1).with_for_update())).scalar_one_or_none()
        if dst is not None and not merge:
            raise Conflict(
                f"{it.name} is in this project again, as target {dst.id}. Restore with "
                "merge to fold what was deleted into it, or delete that one first.",
                merge=dst.host)
        return dst
    if it.kind == "finding":
        t = await session.get(Target, it.parent_id)
        if t is None or not (await session.execute(select(Target.id).where(
                Target.id == t.id, in_project(it.project_id)))).first():
            waiting = (await session.execute(select(TrashItem.id).where(
                TrashItem.kind == "target", TrashItem.root_id == it.parent_id,
                TrashItem.project_id == it.project_id))).first()
            raise Conflict(
                f"its host {it.parent_name} is in the trash too; restore that first"
                if waiting else f"its host {it.parent_name} is no longer in this project")
        ext, title, port, proto = (await session.execute(text(
            "SELECT data->>'external_id', data->>'title', (data->>'port')::int, "
            "data->>'protocol' FROM trash_rows WHERE item_id = :i AND tbl = 'vulns'"),
            {"i": it.id})).one()
        same = (Vuln.external_id == ext if ext else and_(
            Vuln.title == title, Vuln.port.is_not_distinct_from(port),
            Vuln.protocol.is_not_distinct_from(proto)))
        # What a later scan left so as not to file it again has done its job.
        await session.execute(sql_delete(Vuln).where(
            Vuln.target_id == t.id, same, Vuln.triage_by == REMEMBERED,
            Vuln.validation_state == holding.FALSE_POSITIVE)
            .execution_options(synchronize_session=False))
        again = (await session.execute(select(Vuln.id).where(
            Vuln.target_id == t.id, same).limit(1))).scalar_one_or_none()
        if again is not None:
            raise Conflict(f"{t.host} has this finding again, as {again}. Findings are not "
                           "merged: delete that one first to bring this one back.")
    return None


async def _insert_rows(session: AsyncSession, it: TrashItem, table: str, *,
                       limit: int | None = None, host: str | None = None,
                       was_on: int | None = None) -> bool:
    """Put one table's rows back. False when there are none left.

    A row whose required parent is gone cannot return, and an optional link to
    something gone is left empty. Links to a table that comes later are kept as
    link rows and set at the end.
    """
    scope = "SELECT id FROM trash_rows WHERE item_id = :i AND tbl = :t"
    scope += f" ORDER BY pk LIMIT {int(limit)}" if limit else ""
    p: dict[str, Any] = {"i": it.id, "t": table}
    ids = (await session.execute(text(scope), p)).scalars().all()
    if not ids:
        return False
    p = {"ids": ids}
    held = set((await session.execute(text(
        "SELECT json_object_keys(data) FROM trash_rows WHERE id = :id"),
        {"id": ids[0]})).scalars())
    live = [c.name for c in Base.metadata.tables[table].columns if c.name in held]
    order = tables(TRASH_KINDS[it.kind])
    at = order.index(table) if table in order else -1
    keys = {k.column: k for k in _keys()
            if k.table == table and (table, k.column, k.to) not in MIRRORS}
    copied = {c: (name, unique) for o, c, name, unique in COPIES if o == table}
    exprs, where = {}, ["true"]
    for c in live:
        expr = f"r.{_q(c)}"
        k = keys.get(c)
        if c in copied:
            name, unique = copied[c]
            kinds = {u: Base.metadata.tables[name].c[u].type.compile(_PG) for u in unique}
            match = " AND ".join(
                f"b.{_q(u)} = CAST(d.data->>'{u}' AS {kinds[u]})" for u in unique)
            expr = (f"(SELECT b.id FROM trash_rows d JOIN {_q(name)} b ON {match} "
                    f"WHERE d.item_id = {int(it.id)} AND d.tbl = '{name}' "
                    f"AND d.pk = r.{_q(c)})")
            where.append(f"{expr} IS NOT NULL")
        elif k is not None:
            if k.to == "targets" and it.kind == "finding":
                # Its host may have been merged into another since.
                expr = (f"CASE WHEN {expr} = {int(was_on)} THEN {int(it.parent_id)} "
                        f"ELSE {expr} END")
            later = k.to in order and order.index(k.to) >= at >= 0
            there = f"EXISTS (SELECT 1 FROM {_q(k.to)} p WHERE p.{_q(_pk(k.to))} = {expr})"
            if later and k.nullable:
                await session.execute(text(
                    "INSERT INTO trash_rows (item_id, tbl, pk, data) SELECT item_id, "
                    "CAST(:link AS text), pk, json_build_object('v', "
                    "(data->>CAST(:c AS text))::bigint) FROM trash_rows "
                    "WHERE id = ANY(:ids) AND data->>CAST(:c AS text) IS NOT NULL"),
                    {"link": f"~{table}.{c}", "c": c, "ids": ids})
                expr = "NULL"
            elif not k.nullable:
                where.append(there)
            elif k.rule == "cascade":
                where.append(f"({expr} IS NULL OR {there})")
            else:
                expr = f"CASE WHEN {there} THEN {expr} END"
        if host is not None and table == "targets" and c == "host":
            p["host"] = host
            expr = "CAST(:host AS varchar)"
        exprs[c] = expr
    # The record itself must go in or fail; for the rest, a row that is there
    # again already is counted as not restored.
    skip = "" if table == TRASH_KINDS[it.kind] else " ON CONFLICT DO NOTHING"
    n = (await session.execute(text(
        f"INSERT INTO {_q(table)} ({', '.join(map(_q, exprs))}) "    # noqa: S608
        f"SELECT {', '.join(exprs.values())} FROM trash_rows t "
        f"CROSS JOIN LATERAL json_populate_record(NULL::{_q(table)}, t.data) r "
        f"WHERE t.id = ANY(:ids) AND {' AND '.join(where)} ORDER BY t.pk{skip}"), p)).rowcount
    if n < len(ids) and table not in {name for _, _, name, _ in COPIES}:
        it.lost = {**it.lost, table: it.lost.get(table, 0) + len(ids) - n}
    if table not in {name for _, _, name, _ in COPIES}:
        await session.execute(text("DELETE FROM trash_rows WHERE id = ANY(:ids)"), {"ids": ids})
    return True


async def _relink(session: AsyncSession, it: TrashItem) -> None:
    """Set the remembered links, where both ends are there and it is still free."""
    names = (await session.execute(select(TrashRow.tbl).where(
        TrashRow.item_id == it.id, TrashRow.tbl.startswith("~")).distinct())).scalars().all()
    known = {f"~{k.table}.{k.column}": k for k in _keys()}
    for name in names:
        if (k := known.get(name)) is None:
            continue
        await session.execute(text(
            f"UPDATE {_q(k.table)} c SET {_q(k.column)} = (t.data->>'v')::bigint "  # noqa: S608
            f"FROM trash_rows t WHERE t.item_id = :i AND t.tbl = :n "
            f"AND c.{_q(_pk(k.table))} = t.pk AND c.{_q(k.column)} IS NULL "
            f"AND EXISTS (SELECT 1 FROM {_q(k.to)} p WHERE p.{_q(_pk(k.to))} "
            f"= (t.data->>'v')::bigint)"), {"i": it.id, "n": name})


async def _finish(session: AsyncSession, it: TrashItem, actor: str,
                  user: User | None, via: tuple[str, str | None]) -> dict:
    """The last step of a restore. The caller commits, then `announce`s."""
    await _relink(session, it)
    cleared = None
    if it.kind == "finding":
        # Bringing it back says it was not a false positive after all. With the
        # verdict left on it, the next pass would take it away again.
        cleared = await session.execute(update(Vuln).where(
            Vuln.id == it.root_id, Vuln.triage == FALSE_POSITIVE)
            .values(triage="needs_investigating", triage_note=None,
                    triage_by=user.username if user else actor,
                    triage_at=datetime.now(UTC))
            .execution_options(synchronize_session=False))
    code = (await session.execute(select(Project.code).where(
        Project.id == it.project_id))).scalar_one()
    lost = {k: v for k, v in it.lost.items() if v}
    on = it.root_id if it.kind == "target" else it.parent_id
    if on is not None:
        await record(session, on, "status" if it.kind == "target" else "vuln",
                     ("restored" if it.kind == "target" else f"finding restored: {it.name}")
                     + " from the trash"
                     + (", and its false-positive verdict cleared"
                        if cleared is not None and cleared.rowcount else ""),
                     detail=_lost_line(lost), actor=user or actor)
    await audit.record(session, _source(via), "trash.restore", user=user,
                       username=None if user else actor, project_code=code,
                       detail=f"restored {it.kind} {it.name!r} ({it.root_id})"
                              + (f". {_lost_line(lost)}" if lost else ""))
    out = {"id": it.id, "kind": it.kind, "record_id": it.root_id, "name": it.name,
           "project": code, "target_id": on, "not_restored": lost, "state": "restored"}
    await session.delete(it)
    return out


def _lost_line(lost: dict) -> str | None:
    if not lost:
        return None
    return "Not restored, because what they belonged to is gone: " + ", ".join(
        f"{n} {t.replace('_', ' ')}" for t, n in sorted(lost.items()))


async def restore(session: AsyncSession, item_id: int, *, user: User,
                  via: tuple[str, str | None], merge: bool = False) -> dict:
    """Bring one item back. The caller commits, `announce`s and wakes the worker.

    Raises `Conflict`, having changed nothing the caller should keep.
    """
    it = (await session.execute(select(TrashItem).where(TrashItem.id == item_id)
                                .with_for_update())).scalar_one_or_none()
    if it is None:
        raise Conflict("it is not in the trash any more")
    dst = await _check(session, it, merge)
    root = TRASH_KINDS[it.kind]
    try:
        # A savepoint, so that a clash leaves the item as it was.
        async with session.begin_nested():
            if dst is not None:
                return await _merge_back(session, it, dst, user, via)
            if sum(it.counts.values()) > INLINE_ROWS:
                await _insert_rows(session, it, root)
                it.state, it.error = "restoring", None
                it.note = user.username
                code = (await session.execute(select(Project.code).where(
                    Project.id == it.project_id))).scalar_one()
                await audit.record(session, _source(via), "trash.restore.start", user=user,
                                   project_code=code,
                                   detail=f"restoring target {it.name!r} ({it.root_id}), "
                                          f"asked for by {_said(via)}")
                return {"id": it.id, "kind": it.kind, "record_id": it.root_id,
                        "name": it.name, "target_id": it.target_id,
                        "not_restored": {}, "state": "restoring"}
            await _insert_all(session, it)
            return await _finish(session, it, user.username, user, via)
    except IntegrityError as e:
        raise Conflict(f"{it.name} clashes with something recorded since it was "
                       "deleted") from e


def _restore_order(kind: str) -> list[str]:
    """Every table to put back: shared rows before whoever points at them."""
    order = tables(TRASH_KINDS[kind])
    return [*(name for owner, _, name, _ in COPIES if owner in order), *order]


async def _insert_all(session: AsyncSession, it: TrashItem, host: str | None = None) -> None:
    was_on = (await session.execute(text(
        "SELECT (data->>'target_id')::int FROM trash_rows WHERE item_id = :i "
        "AND tbl = 'vulns' AND pk = :p"), {"i": it.id, "p": it.root_id})).scalar_one() \
        if it.kind == "finding" else None
    for table in _restore_order(it.kind):
        await _insert_rows(session, it, table, host=host, was_on=was_on)


async def _merge_back(session: AsyncSession, it: TrashItem, dst: Target, user: User,
                      via: tuple[str, str | None]) -> dict:
    """Put a deleted target back beside the one that took its name, and fold it in."""
    from . import merge as merge_mod
    await _insert_all(session, it, host=f"trash-{it.id}.invalid")
    await _relink(session, it)
    src = (await session.execute(select(Target).where(Target.id == it.root_id)
                                 .execution_options(populate_existing=True))).scalar_one()
    # The name it really had, for the merge to read; never written.
    set_committed_value(src, "host", it.name)
    done = await merge_mod.merge(session, src, dst, actor=user.username)
    if merge_mod.refused(done):
        raise Conflict(f"cannot merge into {dst.host}: {done.warnings[0]}")
    said = merge_mod.describe(done)
    await record(session, dst.id, "status", "a deleted copy was restored from the trash "
                 "and merged in", detail=said, actor=user)
    code = (await session.execute(select(Project.code).where(
        Project.id == it.project_id))).scalar_one()
    await audit.record(session, _source(via), "trash.restore", user=user,
                       project_code=code, detail=f"restored target {it.name!r} by merging it "
                                                 f"into {dst.id}: {said}")
    out = {"id": it.id, "kind": "target", "record_id": dst.id, "name": it.name,
           "project": code, "target_id": dst.id, "not_restored": dict(it.lost),
           "state": "merged"}
    await moved(session, it.root_id, dst.id)
    await session.delete(it)
    return out


async def moved(session: AsyncSession, src_id: int, dst_id: int) -> None:
    """A target was merged into another: its findings in the trash follow it."""
    await session.execute(update(TrashItem).where(
        TrashItem.kind == "finding", TrashItem.parent_id == src_id)
        .values(parent_id=dst_id).execution_options(synchronize_session=False))


async def announce(project_id: int, code: str, kind: str, target_id: int | None = None,
                   *, restored: bool = False) -> None:
    """After the commit: tell the browsers, and drop caches that read by id.

    Several caches read only rows newer than the last they saw, and a restored
    row has its old id."""
    if restored:
        from .software import forget_observations
        from .softwareexposure import forget_exposure
        from .softwarework import forget_sweep
        from .webtargets import forget_targets, invalidate_discoverable
        if target_id is not None:
            forget_targets((target_id,))
        for forget in (invalidate_discoverable, forget_observations, forget_exposure,
                       forget_sweep):
            forget(project_id)
    channels = {"target": ("targets", "services", "vulns", "web"),
                "finding": ("vulns", "targets"), "report": ("reports",)}[kind]
    for ch in (*channels, "trash"):
        await broker.publish(ch, action="restore" if restored else "delete", project=code)


# ------------------------------------------------------------------- reading
async def listing(session: AsyncSession, project_id: int, *, q: str | None = None,
                  kind: str | None = None, sort: str = "deleted_at", desc: bool = True,
                  limit: int = 100, offset: int = 0) -> dict:
    """What is in a project's trash, and what is happening to it."""
    keep = await retention(session, project_id)
    where = [TrashItem.project_id == project_id, TrashItem.state.not_in(("purging", "discarding"))]
    if kind:
        where.append(TrashItem.kind == kind)
    if q and q.strip():
        where.append(or_(*(c.icontains(q.strip(), autoescape=True) for c in (
            TrashItem.name, TrashItem.parent_name, TrashItem.deleted_by, TrashItem.reason))))
    col = {"name": func.lower(TrashItem.name), "kind": TrashItem.kind,
           "deleted_by": TrashItem.deleted_by, "size_bytes": TrashItem.size_bytes,
           }.get(sort, TrashItem.deleted_at)
    total, size = (await session.execute(select(
        func.count(), func.coalesce(func.sum(TrashItem.size_bytes), 0)).where(*where))).one()
    rows = (await session.execute(
        select(TrashItem).where(*where)
        .order_by(col.desc() if desc else col.asc(), TrashItem.id.desc())
        .limit(limit).offset(offset))).scalars().all()
    names = {it.name.lower() for it in rows if it.kind == "target"}
    again = dict((await session.execute(select(func.lower(Target.host), Target.id).where(
        in_project(project_id), func.lower(Target.host).in_(names)))).all()) if names else {}
    nxt = worker.next_purge()
    return {
        "total": total, "size_bytes": int(size), "retention_days": keep.days,
        "follows_site": keep.project_days is None, "next_purge_at": nxt,
        "items": [{
            "id": it.id, "kind": it.kind, "record_id": it.root_id, "name": it.name,
            "host": it.name if it.kind == "target" else it.parent_name,
            "state": it.state, "deleted_at": it.deleted_at, "deleted_by": it.deleted_by,
            "via": it.via, "via_detail": it.via_detail, "reason": it.reason,
            "purge_at": (nxt if it.closed_out else
                         max(nxt, it.deleted_at + timedelta(days=keep.days))),
            "closed_out": it.closed_out, "size_bytes": it.size_bytes, "contents": it.counts,
            "found_again": again.get(it.name.lower()) if it.kind == "target" else None,
            "error": it.error} for it in rows]}


async def mine(session: AsyncSession, project_id: int, ids: list[int] | None) -> list[TrashItem]:
    q = select(TrashItem).where(TrashItem.project_id == project_id)
    if ids is not None:
        q = q.where(TrashItem.id.in_(ids))
    return list((await session.execute(q.order_by(TrashItem.id))).scalars())


async def held(session: AsyncSession, project_id: int) -> int:
    return (await session.execute(select(func.count()).select_from(TrashItem).where(
        TrashItem.project_id == project_id, TrashItem.state != "purging"))).scalar_one()


# ------------------------------------------------------------------- purging
async def condemn(session: AsyncSession, project_id: int, ids: list[int] | None,
                  why: str) -> int:
    """Mark items to be deleted permanently now. The caller commits and wakes
    the worker. What is still being moved or restored is left alone."""
    q = update(TrashItem).where(TrashItem.project_id == project_id,
                                TrashItem.state == "trashed")
    if ids is not None:
        q = q.where(TrashItem.id.in_(ids))
    return (await session.execute(q.values(state="purging", note=why[:300])
            .execution_options(synchronize_session=False))).rowcount


async def close_out(session: AsyncSession, project_id: int, closed: bool) -> None:
    """The project was closed, or opened again before the purge came round."""
    await session.execute(update(TrashItem).where(TrashItem.project_id == project_id)
                          .values(closed_out=closed)
                          .execution_options(synchronize_session=False))


async def _claim_due() -> int:
    """Mark one batch of what is due, decided by the database's clock and the
    retention in force at this moment. -> how many."""
    async with SessionLocal() as s:
        site = await _site_days(s)
        if site is None:
            log.error("%s cannot be read; only projects with their own are purged", SETTING)
        own = Project.trash_retention_days
        days = func.coalesce(own, site) if site is not None else own
        due = TrashItem.deleted_at + func.make_interval(0, 0, 0, days) <= func.now()
        rows = (await s.execute(
            select(TrashItem, Project.code, days)
            .join(Project, Project.id == TrashItem.project_id)
            .where(TrashItem.state == "trashed",
                   or_(TrashItem.closed_out.is_(True), and_(days.is_not(None), due)))
            .order_by(TrashItem.deleted_at).limit(BATCH)
            .with_for_update(of=TrashItem, skip_locked=True))).all()
        if not rows:
            return 0
        for it, _, d in rows:
            it.state = "purging"
            it.note = ("the project was closed out" if it.closed_out
                               else f"kept for {d} day(s)")
        await audit.record(
            s, "backend", "trash.purge.batch",
            detail=f"{len(rows)} item(s) past their retention: " + ", ".join(
                f"{code}/{it.kind} {it.root_id}" for it, code, _ in rows))
        await s.commit()
        return len(rows)


async def _purge_one(item_id: int) -> None:
    """Delete one marked item for good, a bounded piece at a time."""
    while True:
        async with SessionLocal() as s:
            n = (await s.execute(text(
                "DELETE FROM trash_rows WHERE id IN (SELECT id FROM trash_rows "
                "WHERE item_id = :i LIMIT :n)"), {"i": item_id, "n": CHUNK})).rowcount
            if n < CHUNK:
                it = (await s.execute(select(TrashItem).where(
                    TrashItem.id == item_id, TrashItem.state == "purging")
                    .with_for_update())).scalar_one_or_none()
                if it is None:
                    await s.commit()
                    return
                code = (await s.execute(select(Project.code).where(
                    Project.id == it.project_id))).scalar_one()
                await audit.record(
                    s, "backend", "trash.purge", project_code=code,
                    detail=f"deleted {it.kind} {it.name!r} ({it.root_id}) for good, with "
                           f"{sum(it.counts.values())} row(s): {it.note}. It was "
                           f"deleted {it.deleted_at:%Y-%m-%d %H:%M} UTC by "
                           f"{it.deleted_by or 'nobody on record'}")
                await s.delete(it)
                await s.commit()
                await broker.publish("trash", action="purge", project=code)
                return
            await s.commit()
        await asyncio.sleep(0)


# ------------------------------------------------------- the big ones, in pieces
async def _move_one(item_id: int) -> None:
    """Finish deleting a target too big for one transaction."""
    async with SessionLocal() as s:
        it = await s.get(TrashItem, item_id)
        if it is None or it.state not in ("moving", "discarding"):
            return
        keep, tid, pid = it.state == "moving", it.root_id, it.project_id
        # Heaviest first, so that what points at the rest is already gone.
        kids = sorted((await _children(s, [tid])).get(tid, {}).items(), key=lambda kv: -kv[1])
        counts = {"targets": 1}
        await s.commit()
    column = {k.table: k.column for k in _keys() if k.to == "targets" and k.rule == "cascade"}
    seen: dict[str, int] = defaultdict(int)
    for table, n in kids:
        while n > CHUNK:
            async with SessionLocal() as s:
                ids = (await s.execute(text(
                    f"SELECT {_q(_pk(table))} FROM {_q(table)} "      # noqa: S608
                    f"WHERE {_q(column[table])} = :t LIMIT :n"),
                    {"t": tid, "n": CHUNK})).scalars().all()
                for c in (await _take(s, table, dict.fromkeys(ids, item_id), keep)).values():
                    for name, m in c.items():
                        seen[name] += m
                await s.commit()
            if len(ids) < CHUNK:
                break
            await asyncio.sleep(0)
    async with SessionLocal() as s:
        it = (await s.execute(select(TrashItem).where(TrashItem.id == item_id)
                              .with_for_update())).scalar_one()
        t = (await s.execute(select(Target).where(Target.id == tid)
                             .with_for_update())).scalar_one_or_none()
        code = (await s.execute(select(Project.code).where(Project.id == pid))).scalar_one()
        if t is not None:
            # Again: something may have queued work for it since.
            await _stop_tasks(s, pid, t)
            await s.flush()
            for name, m in (await _take(s, "targets", {tid: item_id}, keep))[item_id].items():
                seen[name] += m
        if keep:
            it.state, it.error = "trashed", None
            # Counted from what is held: a restart loses the running count.
            it.counts = dict((await s.execute(
                select(TrashRow.tbl, func.count()).where(
                    TrashRow.item_id == item_id, ~TrashRow.tbl.startswith("~"),
                    TrashRow.tbl.not_in([c[2] for c in COPIES]))
                .group_by(TrashRow.tbl))).all()) or counts
            await s.flush()
            await _sizes(s, [item_id])
        else:
            await audit.record(s, "backend", "trash.purge", project_code=code,
                               detail=f"deleted target {it.name!r} ({tid}) for good, with "
                                      f"{sum(seen.values())} row(s): no retention")
            await s.delete(it)
        await s.commit()
    await announce(pid, code, "target", tid)


async def _restore_one(item_id: int) -> None:
    """Finish restoring a target too big for one transaction."""
    async with SessionLocal() as s:
        it = await s.get(TrashItem, item_id)
        if it is None or it.state != "restoring":
            return
        pid, kind, tid = it.project_id, it.kind, it.root_id
    for table in _restore_order(kind):
        more = True
        while more:
            async with SessionLocal() as s:
                it = await s.get(TrashItem, item_id)
                copied = table in {c[2] for c in COPIES}
                more = await _insert_rows(s, it, table, limit=None if copied else CHUNK)
                await s.commit()
            if copied:
                break
            await asyncio.sleep(0)
    async with SessionLocal() as s:
        it = (await s.execute(select(TrashItem).where(TrashItem.id == item_id)
                              .with_for_update())).scalar_one()
        user = (await s.execute(select(User).where(
            User.username == it.note))).scalar_one_or_none()
        out = await _finish(s, it, it.note or "oddjob", user, ("person", None))
        await s.commit()
    await announce(pid, out["project"], kind, tid, restored=True)


async def false_positives() -> int:
    """Move findings marked false positive to the trash. -> how many.

    The triage routes do it as the verdict is given. This is for every other
    way to one (a proof, a bulk edit) and for those from before the rule.

    Left where they are: a project that keeps no trash, because that would
    destroy them; a closed project, whose trash is emptied; and code that has
    changed since the verdict, which is waiting to be read again.
    """
    n = 0
    while True:
        async with SessionLocal() as s:
            days = func.coalesce(Project.trash_retention_days, await site_days(s))
            rows = (await s.execute(
                select(Vuln.id, Project.id, Project.code)
                .join(Target, Target.id == Vuln.target_id)
                .join(Project, Project.id == Target.project_id)
                .where(Vuln.triage == FALSE_POSITIVE, Vuln.recheck_commit.is_(None),
                       days > 0, Project.status.in_(("active", "paused")),
                       # Its host is on its way to the trash and takes it along.
                       Target.id.not_in(select(TrashItem.root_id).where(
                           TrashItem.kind == "target", TrashItem.state != "trashed")))
                .order_by(Vuln.id).limit(DISMISS)
                .with_for_update(of=Vuln, skip_locked=True))).all()
            if not rows:
                return n
            await delete(s, "finding", {vid: pid for vid, pid, _ in rows}, user=None,
                         via=("rule", None), reason="marked false positive")
            await s.commit()
        for pid, code in {(pid, code) for _, pid, code in rows}:
            await announce(pid, code, "finding")
        n += len(rows)


async def work(due: bool = True) -> dict[str, int]:
    """Everything that is waiting: moves, restores, then (`due`) what is due.

    One item's failure is written on it and the rest go on."""
    done = {"moved": 0, "restored": 0, "purged": 0, "failed": 0, "dismissed": 0}
    try:
        done["dismissed"] = await false_positives()
    except Exception:                                # noqa: BLE001
        log.exception("moving false positives to the trash failed")
        done["failed"] += 1
    steps = {"moving": (_move_one, "moved"), "discarding": (_move_one, "moved"),
             "restoring": (_restore_one, "restored"), "purging": (_purge_one, "purged")}
    failed: set[int] = set()
    while True:
        async with SessionLocal() as s:
            waiting = (await s.execute(
                select(TrashItem.id, TrashItem.state).where(
                    TrashItem.state.in_(WORKING), TrashItem.id.not_in(failed))
                .order_by(TrashItem.id).limit(BATCH))).all()
        if not waiting:
            if not due or not await _claim_due():
                return done
            continue
        for item_id, state in waiting:
            step, what = steps[state]
            try:
                await step(item_id)
                done[what] += 1
            except Exception as e:                   # noqa: BLE001
                log.exception("trash item %s: %s failed", item_id, state)
                failed.add(item_id)
                done["failed"] += 1
                async with SessionLocal() as s:
                    await s.execute(update(TrashItem).where(TrashItem.id == item_id)
                                    .values(error=f"{state} failed: {type(e).__name__}; "
                                                  "it is tried again every hour"))
                    await s.commit()


class Worker:
    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self._wake: asyncio.Event | None = None
        self._next: datetime | None = None

    def next_purge(self) -> datetime:
        """When what is due goes. Nothing brings it forward but a restart."""
        return self._next or datetime.now(UTC) + EVERY

    def wake(self) -> None:
        """Something is waiting to be moved, restored or deleted. What is only
        due waits for its hour, as somebody was told it would."""
        if self._wake is not None:
            self._wake.set()

    async def _loop(self) -> None:
        self._next = datetime.now(UTC) + timedelta(seconds=WARMUP)
        while True:
            left = (self._next - datetime.now(UTC)).total_seconds()
            try:
                await asyncio.wait_for(self._wake.wait(), max(left, 0.01))
            except TimeoutError:
                pass
            self._wake.clear()
            due = datetime.now(UTC) >= self._next
            try:
                done = await work(due)
                said = ", ".join(f"{k} {n}" for k, n in done.items() if n) or "nothing due"
                workers.report("trash", said, error=(
                    f"{done['failed']} item(s) failed" if done["failed"] else None))
            except asyncio.CancelledError:
                raise
            except Exception as e:                   # noqa: BLE001
                log.exception("trash pass failed")
                workers.report("trash", error=type(e).__name__)
            if due:
                self._next = datetime.now(UTC) + EVERY

    def start(self) -> None:
        if os.environ.get("ODDJOB_TRASH_WORKER", "1") == "0":
            return
        if self.task is None or self.task.done():
            self._wake = asyncio.Event()
            self.task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self.task and not self.task.done():
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass


worker = Worker()


# -------------------------------------------------------------- found again
def dismissed_again(session: Session, fresh: list[Vuln]) -> list[Vuln]:
    """Which of these new findings are in the trash as false positives.

    For `holding`, which keeps such a finding hidden instead of publishing it:
    a scan that sees the same thing again is no reason to ask a person twice.
    """
    on = {v.target_id for v in fresh if v.target_id}
    if not on:
        return []
    gone = session.connection().execute(text(
        "SELECT i.parent_id, r.data->>'external_id', r.data->>'title', "
        "(r.data->>'port')::int, r.data->>'protocol' "
        "FROM trash_items i JOIN trash_rows r ON r.item_id = i.id AND r.tbl = 'vulns' "
        "WHERE i.kind = 'finding' AND i.state = 'trashed' AND i.parent_id IN :on "
        "AND r.data->>'triage' = :fp AND (i.name IN :titles "
        "OR r.data->>'external_id' IN :exts)")
        .bindparams(*(bindparam(k, expanding=True) for k in ("on", "titles", "exts"))),
        {"on": sorted(on), "fp": FALSE_POSITIVE,
         "titles": sorted({v.title for v in fresh if v.title}) or [""],
         "exts": sorted({v.external_id for v in fresh if v.external_id}) or [""]}).all()
    # The same question `_check` asks: by its key, or failing that by what it says.
    keyed = {(tid, ext) for tid, ext, *_ in gone if ext}
    said = {(tid, *rest) for tid, ext, *rest in gone if not ext}
    return [v for v in fresh if (
        (v.target_id, v.external_id) in keyed if v.external_id
        else (v.target_id, v.title, v.port, v.protocol) in said)]


@event.listens_for(Session, "after_flush")
def _found_again(session: Session, _ctx: Any) -> None:
    """A new target with the name of a deleted one says so on its timeline.

    The deleted one stays where it is. A scan that finds the host again records
    a new target under the ordinary scope and import rules; hooked here because
    a dozen places create targets."""
    new = [t for t in session.new if isinstance(t, Target)]
    if not new:
        return
    c = session.connection()
    names = {t.host.lower() for t in new}
    gone = {(pid, name.lower()): (at, by) for pid, name, at, by in c.execute(
        select(TrashItem.project_id, TrashItem.name, TrashItem.deleted_at,
               TrashItem.deleted_by)
        .where(TrashItem.kind == "target", TrashItem.state != "purging",
               TrashItem.project_id.in_({t.project_id for t in new}),
               func.lower(TrashItem.name).in_(names)))}
    said = [{"target_id": t.id, "kind": "discovered", "at": datetime.now(UTC),
             "summary": f"recorded again: a target with this name was deleted on "
                        f"{hit[0]:%Y-%m-%d} by {hit[1] or 'somebody'} and is in the trash",
             "actor": "oddjob", "source": "trash"}
            for t in new if (hit := gone.get((t.project_id, t.host.lower())))]
    if said:
        c.execute(insert(Event), said)
