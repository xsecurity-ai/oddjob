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

from sqlalchemy import bindparam, or_, select, true, update

from . import fingerprints, skillhints, trafficcrypto, traps, webheaders
from .cooperate import Slicer
from .db import SessionLocal
from .events import broker
from .loginforms import looks_like_login
from .models import FP_DUE_ROWS, Project, Setting, Target, WebAddress, utcnow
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

    This is the whole definition, and the oracle the two cheaper halves
    below must add up to: `_stale_rules()` OR `FP_DUE_ROWS`.
    """
    return or_(_stale_rules(), FP_DUE_ROWS)


def _stale_rules():
    """Read by an older revision of the rules (or never read at all)."""
    return WebAddress.fingerprint_rev.is_distinct_from(fingerprints.REVISION)


# --------------------------------------------- what is due, cheaply (#527)
#
# `_due()` is a five-way OR, two arms compare columns of the same row and
# one compares against a parameter, so no index could serve it: once the
# sweep had caught up, every call walked the project's whole primary key
# (~1.4M exchanges, ~1.4 s inside Postgres) to find nothing. It is split in
# two, by what each half is a fact ABOUT:
#
#   the row      never fingerprinted, never header-indexed, or re-captured
#                since either: `FP_DUE_ROWS`, served by the partial index
#                `ix_web_addresses_fp_due`, which holds only the rows still
#                owed. Postgres keeps it exact; nothing here maintains it.
#
#   the rules    a new `fingerprints.REVISION` makes EVERY row due at once.
#                That is a fact about the project, so it is recorded per
#                project: the revision a complete pass reached is persisted
#                (a `Setting`, as `slack` keeps its per-project watermark),
#                and only a revision that differs starts a cursor walk with
#                the full `_due()` -- once, not per call.
#
# One more way a row can become owed for its rules without the row
# changing: its TARGET joins the project (shared in, or moved over) from a
# project whose own walk has not finished. Those targets are walked by
# target id, which is bounded by their rows. A target that joined while the
# server was down is not seen as new -- the accepted gap: its rows are
# stale only if its old project never finished a walk, and that project's
# own sweep still owes them.

#: More targets new to a project than this at once -> walk the project.
_NEW_TARGETS_IN = 500


def _rules_key(project_id: int) -> str:
    return f"fingerprint_rules_done:{project_id}"


class _SweepState:
    """Where one project's sweep stands against the rules, in this process."""
    __slots__ = ("done_rev", "cursor", "targets", "new", "new_cursor")

    def __init__(self, done_rev: str | None) -> None:
        #: The revision a complete pass last read every row at. Compared
        #: with `fingerprints.REVISION` on every use rather than cached as
        #: a flag, so a revision that changes under a running process (a
        #: test; a future rule reload) starts a walk too.
        self.done_rev = done_rev
        #: The rules walk's position (highest id read), while not done.
        self.cursor = 0
        #: The project's targets as of the last sweep; None before the first.
        self.targets: set[int] | None = None
        #: Targets that joined since, not yet walked; and that walk's position.
        self.new: set[int] = set()
        self.new_cursor = 0

    @property
    def rules_done(self) -> bool:
        return self.done_rev == fingerprints.REVISION


_state: dict[int, _SweepState] = {}


def forget_sweep(project_id: int | None = None) -> None:
    """Drop the in-process sweep state (tests; a restored database)."""
    if project_id is None:
        _state.clear()
    else:
        _state.pop(project_id, None)


async def _sweep_state(session, project_id: int) -> _SweepState:
    st = _state.get(project_id)
    if st is None:
        row = await session.get(Setting, _rules_key(project_id))
        st = _state[project_id] = _SweepState(row.value if row is not None else None)
    targets = set((await session.execute(
        select(Target.id).where(in_project(project_id)))).scalars().all())
    if st.targets is not None:
        st.new |= targets - st.targets
        st.new &= targets
        if len(st.new) > _NEW_TARGETS_IN:
            # A large share: walking the project is cheaper than an IN list
            # of thousands, and keeps far below asyncpg's parameter limit.
            await _set_rules_done(session, project_id, st, False)
    st.targets = targets
    if not st.rules_done:
        # The project walk covers every target, new ones included.
        st.new.clear()
        st.new_cursor = 0
    return st


async def _set_rules_done(session, project_id: int, st: _SweepState,
                          done: bool) -> None:
    st.done_rev = fingerprints.REVISION if done else None
    st.cursor = 0
    row = await session.get(Setting, _rules_key(project_id))
    value = fingerprints.REVISION if done else ""
    if row is None:
        session.add(Setting(key=_rules_key(project_id), value=value))
    else:
        row.value = value
    await session.commit()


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

    "Due" is `_due()`, found in up to three passes, so that once caught up
    a call reads the rows that are owed and not the project (#527):

      1. the rules walk, only while this project has not completed a pass
         at the current `fingerprints.REVISION`: the full `_due()` from a
         cursor kept between calls;
      2. targets new to the project since the last call: the full `_due()`
         over their rows;
      3. always: `FP_DUE_ROWS`, through its partial index -- the ids of
         the project's owed rows first (up to what is left of `limit`),
         then each batch of them claimed and re-checked.
    """
    evaluated = matched = changed = headers_indexed = 0
    report: list[dict] = []
    #: Targets whose labels changed this sweep — the skill-hint reconcile
    #: in `refresh` fires only on these, so a fingerprint appearing OR
    #: disappearing re-evaluates its host's `skill:` tags (app/skillhints.py).
    touched: set[int] = set()

    def rows_after(where, after: int, n: int | None, lock: bool = True):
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
             .where(*where, WebAddress.id > after)
             .order_by(WebAddress.id).limit(n))
        if dry_run or not lock:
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
        return q.with_for_update(of=WebAddress, skip_locked=True)

    # A row due for its rules runs every fingerprint over a response of up
    # to 2 MB, and a batch is a hundred of them: sliced so one batch cannot
    # hold the event loop for its whole length (issue #511).
    slicer = Slicer()

    async def process(rows) -> None:
        nonlocal evaluated, matched, changed, headers_indexed
        now = utcnow()
        writes = []
        #: Exchanges whose header rows are replaced this batch, and the rows.
        hdr_ids: list[int] = []
        hdr_rows: list[dict] = []
        for (wid, url, title, response, tech, extra, seen,
             response_enc, enc_alg, enc_key_id, tgt_id,
             login, fp_rev, fp_at, hdr_at, cut) in rows:
            await slicer.tick()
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

    async def walk(where, after: int) -> tuple[int, bool]:
        """Page through `where` by id from `after` -> (last id, reached the end)."""
        while evaluated < limit:
            size = min(BATCH, limit - evaluated)
            rows = (await session.execute(rows_after(where, after, size))).all()
            if rows:
                after = rows[-1][0]
            await process(rows)
            if len(rows) < size:
                return after, True
        return after, False

    project = in_project(project_id)
    if dry_run:
        last, _ = await walk((project,), 0)
        # Stopped at the limit: say whether anything is left, rather than
        # letting a capped answer read as a complete one.
        more = evaluated >= limit and bool((await session.execute(
            rows_after((project,), last, 1).with_only_columns(WebAddress.id))).first())
    else:
        st = await _sweep_state(session, project_id)
        if not st.rules_done:
            if st.done_rev is not None:
                # A walk is starting. Withdraw the recorded revision FIRST:
                # rows this walk writes are on the new revision, and if the
                # code is rolled back to the recorded one before the walk
                # finishes, those rows must be walked again rather than
                # trusted as done.
                await _set_rules_done(session, project_id, st, False)
            st.cursor, end = await walk((project, _due()), st.cursor)
            if end:
                # Reached the end. A row the walk passed while another
                # transaction held it (SKIP LOCKED) is behind the cursor;
                # one unlocked look over the project -- once per revision,
                # not per call -- says whether any is still on old rules.
                stale = (await session.execute(
                    select(WebAddress.id).join(Target, Target.id == WebAddress.target_id)
                    .where(project, _stale_rules())
                    .order_by(WebAddress.id).limit(1))).scalar_one_or_none()
                if stale is None:
                    await _set_rules_done(session, project_id, st, True)
                else:
                    st.cursor = stale - 1
        if st.rules_done and st.new and evaluated < limit:
            st.new_cursor, end = await walk(
                (WebAddress.target_id.in_(sorted(st.new)), _due()), st.new_cursor)
            if end:
                st.new.clear()
                st.new_cursor = 0
        # Stopped at the limit: say whether anything is left, rather than
        # letting a capped answer read as a complete one. Before the third
        # pass has run that is not known, so it is "maybe" -- one more call.
        more = evaluated >= limit
        if evaluated < limit:
            # The owed rows' ids, from the partial index, in no particular
            # order: driven from the project's targets into an index led by
            # `target_id`, so the read is this project's owed rows and
            # nothing else -- not the project's exchanges, and not another
            # project's backlog. Unlocked: the claim below locks.
            #
            # LATERAL, per target, on purpose. As a plain join the planner
            # cannot estimate a column-to-column OR (it guesses a third of
            # the table) and hash-joins a seq scan; given statistics on the
            # expression it reads the WHOLE partial index instead, i.e.
            # every other project's backlog. One index probe per target is
            # the only shape that reads this project's owed rows alone.
            want = limit - evaluated
            owed = (select(WebAddress.id)
                    .where(WebAddress.target_id == Target.id, FP_DUE_ROWS)
                    .limit(want).lateral("owed"))
            ids = sorted((await session.execute(
                select(owed.c.id).select_from(Target).join(owed, true())
                .where(project).limit(want))).scalars().all())
            for i in range(0, len(ids), BATCH):
                chunk = ids[i:i + BATCH]
                # Claimed with the predicate re-checked: a row another sweep
                # finished since the id read is no longer owed, and one it
                # still holds is skipped, exactly as the walk skips it.
                await process((await session.execute(rows_after(
                    (project, FP_DUE_ROWS, WebAddress.id.in_(chunk)),
                    0, None))).all())
            more = len(ids) >= want
        # A walk still owed is more work, whatever this call managed.
        more = more or not st.rules_done or bool(st.new)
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
            touched = fp.get("touched_targets", ())
            hints = await skillhints.hint_index(s) if touched else []
            for tid in touched:
                t = await s.get(Target, tid)
                if t is not None:
                    await skillhints.reconcile(s, t, index=hints)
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
            if inv and (inv["observations"] or inv.get("removed")):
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
