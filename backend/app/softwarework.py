"""Keeping Known Software current: fingerprint stored exchanges, then import.

Two jobs, run in that order for one project at a time:

1. **Fingerprint.** Oddjob's own rules (`app/fingerprints`) are evaluated
   over the project's web exchanges that have not been read against the
   current rules, or that changed since they were. A match is written
   onto the exchange as a technology label (`Product:version`, which the
   web view already shows) with the rule id, tier, extracted facts and
   matched snippets under `extra["fingerprints"]`, which is what Known
   Software quotes as evidence.

2. **Import.** `software.import_inventory`, the same function the Import
   inventory button calls, merges every stored observation into the
   dossiers. Revision-checked; a conflict with somebody's concurrent edit
   is retried once and otherwise left for the next refresh. It never
   fails the import or task that caused it, because it never runs inside
   one.

**Why a debounced listener rather than a call in every import path.**
Observations arrive through a dozen writers -- file imports, streamed
proxy histories committed a chunk at a time, Ghost task results, the
bulk API, the proxy capture, hand edits -- and every one of them already
announces itself on the event broker so the UI can refresh. Listening
there covers all of them, including writers not yet written, and keeps
a slow dossier merge out of the request that delivered the data. The
debounce matters: a 2.5 GB history arrives as hundreds of chunk commits
and one refresh after the burst is the useful number, not hundreds.

The proxy capture is the exception: it writes from a relay task and
publishes nothing, so it calls `worker.touch` itself.

`ODDJOB_SOFTWARE_REFRESH` is the quiet period in seconds (default 20);
`0` switches the automatic refresh off. The API and MCP tools work
either way.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time

from sqlalchemy import bindparam, or_, select, update

from . import fingerprints, skillhints, trafficcrypto, traps, webheaders
from .cooperate import Slicer
from .db import SessionLocal
from .events import broker
from .loginforms import looks_like_login
from .models import Project, Target, WebAddress, utcnow
from .software import InventoryConflict, import_inventory
from .targetshare import in_project

log = logging.getLogger("oddjob.software")

#: Rows read per batch. Each carries a response of up to 2 MB.
BATCH = 100
#: Batches one refresh works through before yielding to other projects.
#: The rest are picked up by the next refresh, which is queued at once.
BATCHES_PER_REFRESH = 50
#: Matches returned in one API answer.
REPORT_CAP = 200


def _refresh_quiet() -> float:
    try:
        return max(0.0, float(os.environ.get("ODDJOB_SOFTWARE_REFRESH", "20")))
    except ValueError:
        return 20.0


def _loads(raw):
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return None


def _empty_or(raw):
    """Parsed JSON, with an empty list or object read as absent."""
    return _loads(raw) or None


def plan(tech_raw: str | None, extra_raw: str | None,
         matches: list[fingerprints.Match]) -> tuple[str | None, str | None]:
    """-> (tech, extra) as they should be stored after this evaluation.

    Idempotent by construction: labels a previous evaluation ADDED are
    taken back out first and the current matches put in, so the same
    rules over the same response always store the same thing, and a
    rule that stops matching takes its label with it. A label some
    other tool reported is never removed -- `label_added` records which
    ones were ours.
    """
    tech = _loads(tech_raw)
    tech = list(tech) if isinstance(tech, list) else []
    extra = _loads(extra_raw)
    extra = extra if isinstance(extra, dict) else {}
    old = extra.get("fingerprints")
    ours = {m.get("label") for m in (old.get("matches") or [])
            if isinstance(m, dict) and m.get("label_added")} if isinstance(old, dict) else set()
    tech = [t for t in tech if t not in ours]
    out = []
    for m in matches:
        d = m.as_dict()
        d["label_added"] = d["label"] not in tech
        if d["label_added"]:
            tech.append(d["label"])
        out.append(d)
    if out:
        extra["fingerprints"] = {"rules": fingerprints.REVISION, "matches": out}
    else:
        extra.pop("fingerprints", None)
    # Keep the stored text byte-for-byte when nothing changed, so an
    # unchanged row compares equal and is counted as unchanged.
    return _keep(tech_raw, tech), _keep(extra_raw, extra)


def _keep(raw: str | None, value) -> str | None:
    if _empty_or(raw) == (value or None):
        return raw
    return json.dumps(value) if value else None


def _due():
    """Rows the current rules have not read, or that changed since --
    or whose response headers have not been indexed (`app/webheaders.py`).

    The header index rides on this sweep because the sweep already reads
    each response once, already pages by id, and is already paced per
    project. That makes the backfill of every exchange stored before the
    index existed this loop's ordinary batching, rather than a migration
    reading gigabytes of TOAST in one statement. A row due ONLY for its
    headers skips rule evaluation (see `run_fingerprints`), so the
    backfill costs a parse of the head, not a fingerprint run.
    """
    return or_(WebAddress.fingerprint_rev.is_distinct_from(fingerprints.REVISION),
               WebAddress.fingerprinted_at.is_(None),
               WebAddress.updated_at > WebAddress.fingerprinted_at,
               WebAddress.headers_indexed_at.is_(None),
               WebAddress.updated_at > WebAddress.headers_indexed_at)


_T = WebAddress.__table__
#: One statement, many rows. `updated_at` is set to the value READ, for
#: two reasons. The WHERE on it is the concurrency guard: a row some
#: import rewrote between our read and this write no longer matches,
#: is skipped, and is evaluated again next time. And setting it stops
#: the column's onupdate from stamping now(): a derived label is not a
#: new observation, and Known Software keys evidence on the exchange's
#: observation time, so moving it would re-import every observation on
#: the row as if it were new.
_WRITE = (update(_T)
          .where(_T.c.id == bindparam("b_id"), _T.c.updated_at == bindparam("b_seen"))
          .values(tech=bindparam("b_tech"), extra=bindparam("b_extra"),
                  has_login=bindparam("b_login"),
                  fingerprint_rev=bindparam("b_rev"),
                  fingerprinted_at=bindparam("b_at"),
                  headers_indexed_at=bindparam("b_hat"),
                  updated_at=bindparam("b_seen")))


async def run_fingerprints(session, project_id: int, *, dry_run: bool = True,
                           limit: int = 2000) -> dict:
    """Evaluate the rules over a project's stored exchanges.

    dry_run: read up to `limit` exchanges (all of them, whatever was
    evaluated before), write nothing, report what matches.
    Otherwise: read up to `limit` exchanges that are due, write labels
    and evidence, mark them evaluated, commit.
    """
    evaluated = matched = changed = headers_indexed = 0
    report: list[dict] = []
    #: Targets whose labels changed this sweep — the skill-hint reconcile
    #: in `refresh` fires only on these, so a fingerprint appearing OR
    #: disappearing re-evaluates its host's `skill:` tags (app/skillhints.py).
    touched: set[int] = set()
    last_id = 0

    def rows_after(n: int, lock: bool = True):
        q = (select(WebAddress.id, WebAddress.url, WebAddress.title, WebAddress.response,
                    WebAddress.tech, WebAddress.extra, WebAddress.updated_at,
                    # The sealed body and how, so a response encrypted at rest
                    # is fingerprinted too (`app/trafficcrypto.py`). All NULL
                    # with no key set -- same data, same work, as before.
                    WebAddress.response_enc, WebAddress.enc_alg,
                    WebAddress.enc_key_id, WebAddress.target_id,
                    WebAddress.has_login, WebAddress.fingerprint_rev,
                    WebAddress.fingerprinted_at, WebAddress.headers_indexed_at,
                    WebAddress.truncated)
             .join(Target, Target.id == WebAddress.target_id)
             .where(in_project(project_id), WebAddress.id > last_id)
             .order_by(WebAddress.id).limit(n))
        if dry_run:
            return q
        # Lock the batch's exchanges until this batch commits. Two sweeps
        # of one project (the background refresh and a manual run) would
        # otherwise both delete-then-insert the same exchange's header
        # rows and leave two copies; and an import rewriting an exchange
        # between our read and our header write would have its newer head
        # replaced by our older one -- the `_WRITE` timestamp guard only
        # protects the row's own columns, not the header table. SKIP
        # LOCKED: a row another sweep holds is its job, not a wait. An
        # import touching a locked row waits for one batch (100 rows),
        # which is the cost of the index never disagreeing with the row.
        q = q.where(_due())
        return q.with_for_update(of=WebAddress, skip_locked=True) if lock else q

    # A row due for its rules runs every fingerprint over a response of up
    # to 2 MB, and a batch is a hundred of them: sliced so one batch cannot
    # hold the event loop for its whole length (issue #511).
    slicer = Slicer()
    while evaluated < limit:
        size = min(BATCH, limit - evaluated)
        rows = (await session.execute(rows_after(size))).all()
        now = utcnow()
        writes = []
        #: Exchanges whose header rows are replaced this batch, and the rows.
        hdr_ids: list[int] = []
        hdr_rows: list[dict] = []
        for (wid, url, title, response, tech, extra, seen,
             response_enc, enc_alg, enc_key_id, tgt_id,
             login, fp_rev, fp_at, hdr_at, cut) in rows:
            await slicer.tick()
            last_id = wid
            evaluated += 1
            try:
                response = trafficcrypto.reveal_columns(
                    response, response_enc, enc_alg, enc_key_id)
            except trafficcrypto.WebBodyDecryptError:
                # Sealed under a key this instance no longer holds: fingerprint
                # from metadata only, rather than failing the sweep.
                response = None
            # Which of the two jobs this row is actually due for. A dry run
            # evaluates everything and writes nothing, as it always has.
            fp_due = dry_run or (fp_rev != fingerprints.REVISION or fp_at is None
                                 or seen > fp_at)
            hdr_due = not dry_run and (hdr_at is None or seen > hdr_at)
            if hdr_due:
                # A response sealed under a lost key reads as None and is
                # marked indexed with no rows: it cannot be read, and
                # leaving it due would re-read it on every pass for ever.
                # With no header rows it is outside the search's "absent"
                # universe, so it is never reported as missing a header.
                hdr_ids.append(wid)
                hdr_rows.extend(webheaders.index_rows(wid, tgt_id, response,
                                                      bool(cut)))
                headers_indexed += 1
            if not fp_due:
                # Due only for its headers: carry the labels as they are.
                writes.append({"b_id": wid, "b_seen": seen, "b_tech": tech,
                               "b_extra": extra, "b_login": login,
                               "b_rev": fp_rev, "b_at": fp_at,
                               "b_hat": now if hdr_due else hdr_at})
                continue
            found = fingerprints.evaluate(fingerprints.exchange(url, title, response))
            if found:
                matched += 1
                for m in found:
                    if len(report) < REPORT_CAP:
                        report.append({"web_id": wid, "url": url, **m.as_dict()})
            if dry_run:
                continue
            new_tech, new_extra = plan(tech, extra, found)
            if new_tech != tech or new_extra != extra:
                changed += 1
                touched.add(tgt_id)
            # Re-derive the login-form flag from the same response, so
            # this one sweep keeps the "Login Forms" view current over
            # every stored exchange — katana, httpx, imports and agent
            # captures alike. A REVISION bump brings every existing row
            # back through here, which is how the flag is backfilled.
            writes.append({"b_id": wid, "b_seen": seen, "b_tech": new_tech,
                           "b_extra": new_extra,
                           "b_login": looks_like_login(response),
                           "b_rev": fingerprints.REVISION, "b_at": now,
                           "b_hat": now if hdr_due else hdr_at})
        if hdr_ids:
            await webheaders.reindex(session, hdr_ids, hdr_rows)
        if writes:
            await session.execute(_WRITE, writes)
        if writes or hdr_ids:
            await session.commit()
        if len(rows) < size:
            break
    # Stopped at the limit: say whether anything is left, rather than
    # letting a capped answer read as a complete one.
    more = evaluated >= limit and bool(
        (await session.execute(rows_after(1, lock=False).with_only_columns(WebAddress.id))).first())
    return {"rules_revision": fingerprints.REVISION, "dry_run": dry_run,
            "evaluated": evaluated, "matched_exchanges": matched,
            "labels_changed": changed, "more": more,
            "headers_indexed": headers_indexed,
            "touched_targets": sorted(touched),
            "matches": report, "matches_truncated": len(report) >= REPORT_CAP}


async def refresh(project_id: int, inventory: bool = True) -> dict | None:
    """Fingerprint what is due, then import inventory. Never raises.

    `inventory=False` is the worker's own continuation of a capped pass
    (`fp["more"]`): nothing new has arrived since the last refresh, so
    the inventory import -- a pass over EVERY stored observation in the
    project -- runs only if this batch actually changed a label. Running
    it unconditionally is what turned the header-index backfill (#501:
    ~1.4M existing exchanges, 5,000 a refresh) into a whole-project
    import every ~25 s that found nothing new and held the event loop
    5-28 s each time (issue #511).

    -> a summary, or None when there was nothing to do or it failed.
    """
    try:
        async with SessionLocal() as s:
            pr = await s.get(Project, project_id)
            if pr is None:
                return None
            code = pr.code
            fp = await run_fingerprints(s, project_id, dry_run=False,
                                        limit=BATCH * BATCHES_PER_REFRESH)
            if fp["labels_changed"]:
                await broker.publish("web", action="fingerprint", project=code)
            # Auto-trigger: a host whose fingerprint changed re-evaluates its
            # `skill:` hint tags, so a technique that now applies surfaces and
            # one that no longer does is withdrawn (app/skillhints.py).
            for tid in fp.get("touched_targets", ()):
                t = await s.get(Target, tid)
                if t is not None:
                    await skillhints.reconcile(s, t)
                    # And its trap-likelihood: a host whose signals now look
                    # like a honeypot is flagged so the verification gate can
                    # distrust a "success" on it (app/traps.py).
                    await traps.reconcile(s, t)
            if fp["touched_targets"]:
                await s.commit()
            inv = None
            for attempt in ((1, 2) if inventory or fp["labels_changed"] else ()):
                try:
                    inv = await import_inventory(s, project_id)
                    break
                except InventoryConflict as e:
                    # Somebody edited a dossier mid-merge. Their edit wins;
                    # one retry reads it, and if that loses too the next
                    # refresh will.
                    if attempt == 2:
                        log.info("software refresh for %s skipped: %s", code, e)
            if inv and inv["observations"]:
                await broker.publish("software", action="import", project=code)
            if fp["more"]:
                # A continuation, not new data: see `inventory` above.
                worker.touch(project_id, inventory=False)
            return {"project": code, "fingerprints": fp, "inventory": inv}
    except asyncio.CancelledError:
        raise
    except Exception:                                   # noqa: BLE001
        # Losing a refresh costs freshness; the next event retries it.
        log.exception("software refresh failed for project %s", project_id)
        return None


# ------------------------------------------------------------- the worker
#: Event kinds that can carry new observations. `targets`, `vulns` and
#: `credentials` cannot: a nuclei technology match arrives as `services`
#: and `web`, which every import publishes beside them.
KINDS = frozenset({"web", "services", "bulk"})


class SoftwareRefresh:
    def __init__(self) -> None:
        #: project id or code -> (first event, latest event), monotonic.
        self._dirty: dict[int | str, tuple[float, float]] = {}
        #: project id or code -> whether the next refresh must import the
        #: inventory. True for anything an event or a caller announced;
        #: False only for the worker's own continuation of a capped pass.
        self._import: dict[int | str, bool] = {}
        self._task: asyncio.Task | None = None
        self.quiet = _refresh_quiet()

    def touch(self, project: int | str, inventory: bool = True) -> None:
        if self.quiet <= 0:
            return
        # Sticky: a continuation never cancels an import new data asked for.
        self._import[project] = self._import.get(project, False) or inventory
        now = time.monotonic()
        first = self._dirty.get(project, (now, now))[0]
        self._dirty[project] = (first, now)

    async def _listen(self) -> None:
        sub = await broker.subscribe(None)
        try:
            while True:
                try:
                    ev = json.loads(await sub.queue.get())
                except ValueError:
                    continue
                # Our own label writes publish `web`/fingerprint; reacting
                # to them would be a refresh chasing its own tail.
                if ev.get("kind") in KINDS and ev.get("project") \
                        and ev.get("action") != "fingerprint":
                    self.touch(ev["project"])
        finally:
            await broker.unsubscribe(sub)

    async def _due(self) -> list[int | str]:
        now = time.monotonic()
        # Quiet for `quiet` seconds, or dirty for six times that: a
        # history streaming in for an hour still gets a refresh every few
        # minutes rather than only at the end.
        return [k for k, (first, last) in self._dirty.items()
                if now - last >= self.quiet or now - first >= self.quiet * 6]

    async def _run(self) -> None:
        # A backlog sweep once, after the readiness window: exchanges
        # imported before this existed, or while it was off, have never
        # been read by the rules.
        await asyncio.sleep(min(60.0, self.quiet * 3))
        try:
            async with SessionLocal() as s:
                for (pid,) in (await s.execute(select(Project.id).where(
                        Project.status != "archived"))).all():
                    self.touch(pid)
        except Exception:                                # noqa: BLE001
            log.exception("software refresh: could not list projects")
        while True:
            await asyncio.sleep(min(2.0, self.quiet))
            for key in await self._due():
                self._dirty.pop(key, None)
                inventory = self._import.pop(key, True)
                pid = key
                if isinstance(key, str):
                    async with SessionLocal() as s:
                        pid = await s.scalar(select(Project.id).where(Project.code == key))
                if pid is not None:
                    await refresh(pid, inventory=inventory)

    async def _main(self) -> None:
        listener = asyncio.create_task(self._listen())
        try:
            while True:
                try:
                    await self._run()
                except asyncio.CancelledError:
                    raise
                except Exception:                        # noqa: BLE001
                    log.exception("software refresh loop failed; restarting")
                    await asyncio.sleep(30)
        finally:
            listener.cancel()

    def start(self) -> None:
        self.quiet = _refresh_quiet()
        if self.quiet <= 0:
            return
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._main())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
            self._task = None


worker = SoftwareRefresh()
