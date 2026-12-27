"""Clearing out what was stored as a product and is not one (#13).

New ones are refused where they arrive (`assetnames`, `software.split_products`,
`softwarenorm.real_name`). This is for what is already stored: names on web
assets that are a bundler's hash, an ID or a fragment of script, the Known
Software rows that rest on nothing else, lists stored as one product, and
scanner labels, whose deployments move to the product they mean.

A site admin reads `preview` first; it changes nothing. `clean` removes in
short transactions, each of which also stores what it removed, so a run can be
exported and put back. Anything a person touched, and anything another source
also reported, is left alone: see `software.false_products`.
"""
from __future__ import annotations

import contextlib
import json
import time
from collections.abc import Iterator
from uuid import uuid4

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from . import software
from .assetnames import looks_like_product_name
from .assetversions import established
from .cooperate import Slicer
from .models import KnownSoftware, SoftwareCleanup, WebAsset, utcnow

#: Asset names per transaction.
BATCH = 500
SAMPLES = 15
#: The basis of a deployment put back. Not the importer's own wording, which
#: is what marks a row as nobody's and lets the next import remove it again.
RESTORED = "Restored after a cleanup · unverified"


async def _bad_names(session: AsyncSession, project_id: int):
    """(id, name, url) of every asset whose name cannot be a product's."""
    slicer = Slicer()
    async for aid, name, url, source in await session.stream(
            select(WebAsset.id, WebAsset.name, WebAsset.url, WebAsset.version_source)
            .where(WebAsset.project_id == project_id, WebAsset.name.is_not(None))
            .order_by(WebAsset.id).execution_options(yield_per=2000)):
        await slicer.tick()
        if not established(source) and not looks_like_product_name(name, url) \
                and not _placeholder(name):
            yield aid, name, url


def _placeholder(name: str) -> bool:
    """`all`, `vendor`: no product either, but `library_identity` reads the
    path beside one, so the name stays and nothing is made of it."""
    from .assetwork import is_placeholder_name
    return bool(name.strip()) and is_placeholder_name(name)


class Busy(Exception):
    """A preview, cleanup or restore is under way."""


_running: str | None = None


@contextlib.contextmanager
def alone(what: str) -> Iterator[None]:
    """One at a time in this process, which is the only one: each reads most of
    a project's software."""
    global _running
    if _running:
        raise Busy(f"a software {_running} is running; try again when it is done")
    _running = what
    try:
        yield
    finally:
        _running = None


async def preview(session: AsyncSession, project_id: int) -> dict:
    """What a cleanup would remove, counted, with examples. Writes nothing."""
    names = 0
    named = await session.scalar(select(func.count()).select_from(WebAsset).where(
        WebAsset.project_id == project_id, WebAsset.name.is_not(None)))
    out: dict = {"now": {"asset_names": int(named or 0)},
                 "samples": {"asset_names": [], "software": []}}
    seen: set[str] = set()
    async for _aid, name, url in _bad_names(session, project_id):
        names += 1
        if len(seen) < SAMPLES and name not in seen:
            seen.add(name)
            out["samples"]["asset_names"].append({"name": name, "url": url[:300]})
    removed = {"software": 0, "deployments": 0}
    moved = {"software": 0, "deployments": 0}
    counted: dict[int, int] = {}
    async for f in software.false_products(session, project_id, every=True, counted=counted):
        count = moved if f.move_to else removed
        count["deployments"] += len(f.drop)
        count["software"] += f.left is None
        if len(out["samples"]["software"]) < SAMPLES:
            doc = json.loads(f.document)
            out["samples"]["software"].append({
                "name": doc.get("name"), "deployments": len(f.drop),
                "removed_entirely": f.left is None, "moves_to": f.move_to,
                "endpoint": f.drop[0].endpoint[:300]})
    out["now"].update(software=len(counted), deployments=sum(counted.values()))
    out["would_remove"] = {"asset_names": names, **removed}
    # To the product that a scanner's label means.
    out["would_move"] = moved
    return out


def keep(session: AsyncSession, project_id: int, run: str, by: str,
         f: software.FalseProduct, moved: dict | None = None) -> None:
    """Record what `f` takes away, in the caller's transaction."""
    data = {"name": json.loads(f.document).get("name"),
            "document": json.loads(f.document) if f.left is None else None,
            "deployments": [d.model_dump(mode="json") for d in f.drop],
            "evidence": [e.model_dump(mode="json") for e in f.evidence]}
    if moved:
        data["moved"] = moved
    session.add(SoftwareCleanup(project_id=project_id, run=run, kind="software",
                                count=len(f.drop), data=json.dumps(data), created_by=by[:128]))


async def clean(session: AsyncSession, project_id: int, *, by: str,
                run: str | None = None, seconds: float = 30.0) -> dict:
    """Remove what `preview` counts, for about `seconds`, a batch a commit.

    `done` is False when time ran out: call again with the same `run`."""
    run, end = run or uuid4().hex, time.monotonic() + seconds
    out = {"run": run, "asset_names": 0, "software": 0, "deployments": 0,
           "moved": 0, "no_room": 0, "done": False}
    # Software first: a deployment is judged on its own evidence either way,
    # and a run that stops here leaves nothing named by a file.
    async for f in software.false_products(session, project_id, every=True):
        moved, asked = None, len(f.drop)
        if f.move_to:
            f, moved = await software.move_label(session, project_id, f)
            out["no_room"] += asked - (len(f.drop) if f else 0)
        if f is None or not await software.remove_false_product(session, f):
            # Changed since it was read: what was moved goes back with it.
            await session.rollback()
        else:
            keep(session, project_id, run, by, f, moved)
            out["deployments"] += len(f.drop)
            out["software"] += f.left is None
            out["moved"] += len(moved["deployments"]) if moved else 0
            await session.commit()
        if time.monotonic() > end:
            return out
    todo = [(aid, name) async for aid, name, _u in _bad_names(session, project_id)]
    for i in range(0, len(todo), BATCH):
        was = dict(todo[i:i + BATCH])
        # A row renamed since it was read is no longer the one judged.
        cleared = [[aid, name] for aid, name in (await session.execute(
            select(WebAsset.id, WebAsset.name).where(WebAsset.id.in_(was))
            .order_by(WebAsset.id).with_for_update())).all() if was[aid] == name]
        if cleared:
            await session.execute(update(WebAsset).where(
                WebAsset.id.in_([aid for aid, _n in cleared])).values(name=None))
            session.add(SoftwareCleanup(
                project_id=project_id, run=run, kind="names", count=len(cleared),
                data=json.dumps(cleared), created_by=by[:128]))
            out["asset_names"] += len(cleared)
        await session.commit()
        if time.monotonic() > end and i + BATCH < len(todo):
            return out
    out["done"] = True
    return out


async def runs(session: AsyncSession, project_id: int | None = None) -> list[dict]:
    """Every run, newest first, with what it removed and whether it is back."""
    c = SoftwareCleanup
    q = select(c.run, c.project_id, func.min(c.created_at), func.min(c.created_by),
               func.coalesce(func.sum(c.count).filter(c.kind == "names"), 0),
               func.coalesce(func.sum(c.count).filter(c.kind == "software"), 0),
               func.count().filter(c.restored_at.is_(None))).group_by(c.run, c.project_id)
    if project_id is not None:
        q = q.where(c.project_id == project_id)
    return [{"run": r[0], "project_id": r[1], "at": r[2], "by": r[3],
             "asset_names": int(r[4]), "deployments": int(r[5]), "restored": r[6] == 0}
            for r in (await session.execute(q.order_by(func.min(c.created_at).desc())
                                            .limit(500))).all()]


async def projects_of(session: AsyncSession, run: str) -> list[int]:
    return list((await session.execute(select(SoftwareCleanup.project_id).where(
        SoftwareCleanup.run == run).distinct())).scalars())


async def export(run: str):
    """The run as JSON lines, a row at a time. On its own sessions: it is sent
    after the request's one has been closed."""
    from .db import SessionLocal
    at = 0
    while True:
        async with SessionLocal() as session:
            row = (await session.execute(select(SoftwareCleanup).where(
                SoftwareCleanup.run == run, SoftwareCleanup.id > at)
                .order_by(SoftwareCleanup.id).limit(1))).scalar_one_or_none()
        if row is None:
            return
        at = row.id
        yield json.dumps({"kind": row.kind, "project_id": row.project_id,
                          "removed_at": row.created_at.isoformat(),
                          "removed": json.loads(row.data)}) + "\n"


async def restore(session: AsyncSession, run: str) -> dict[str, int]:
    """Put a run back, a stored row a transaction. What has been recorded
    since stays: a name is set only where there is none, and a deployment is
    added only where the dossier has none with its ID."""
    out = {"asset_names": 0, "deployments": 0}
    for rid in (await session.execute(select(SoftwareCleanup.id).where(
            SoftwareCleanup.run == run, SoftwareCleanup.restored_at.is_(None))
            .order_by(SoftwareCleanup.id))).scalars().all():
        row = await session.get(SoftwareCleanup, rid, with_for_update=True)
        if row is None or row.restored_at is not None:
            await session.rollback()
            continue
        data = json.loads(row.data)
        if row.kind == "names":
            names: dict[str, list[int]] = {}
            for aid, name in data:
                names.setdefault(name, []).append(aid)
            for name, ids in names.items():
                out["asset_names"] += (await session.execute(update(WebAsset).where(
                    WebAsset.id.in_(ids), WebAsset.project_id == row.project_id,
                    WebAsset.name.is_(None)).values(name=name))).rowcount
        else:
            out["deployments"] += await _restore_software(session, row.project_id, data)
        row.restored_at = utcnow()
        await session.commit()
    return out


async def _restore_software(session: AsyncSession, project_id: int, data: dict) -> int:
    key = software.name_key(data["name"])
    row = (await session.execute(select(KnownSoftware).where(
        KnownSoftware.project_id == project_id, KnownSoftware.name_key == key)
        .with_for_update())).scalar_one_or_none()
    doc = (await software.parse_dossier(row.document) if row is not None
           else software.Dossier(name=data["name"]))
    have = {d.id for d in doc.deployments}
    back = [software.Deployment.model_validate({**d, "basis": RESTORED})
            for d in data["deployments"] if d["id"] not in have]
    doc.deployments += back
    known = {e.id for e in doc.evidence}
    doc.evidence += [software.Evidence.model_validate(e) for e in data["evidence"]
                     if e["id"] not in known]
    doc, document = await software.revalidate(doc)
    if row is None:
        session.add(KnownSoftware(project_id=project_id, name=doc.name, name_key=key,
                                  document=document))
    else:
        row.document, row.revision = document, row.revision + 1
    await session.flush()
    if data.get("moved"):
        await _take_back(session, project_id, data["moved"])
    return len(back)


async def _take_back(session: AsyncSession, project_id: int, moved: dict) -> None:
    """Off the product they were moved to, unless something was added since."""
    row = (await session.execute(select(KnownSoftware).where(
        KnownSoftware.project_id == project_id,
        KnownSoftware.name_key == software.name_key(moved["to"]))
        .with_for_update())).scalar_one_or_none()
    if row is None:
        return
    doc = await software.parse_dossier(row.document)
    ids, evidence = set(moved["deployments"]), set(moved["evidence"])
    doc.deployments = [d for d in doc.deployments if not (
        d.id in ids and set(d.evidence_ids) <= evidence and software._untouched(d))]
    used = {i for x in (*doc.deployments, *doc.attempts, *doc.fingerprints)
            for i in x.evidence_ids}
    doc.evidence = [e for e in doc.evidence if e.id in used or e.id not in evidence]
    if software._is_empty(doc):
        await session.delete(row)
    else:
        _doc, row.document = await software.revalidate(doc)
        row.revision += 1
    await session.flush()
