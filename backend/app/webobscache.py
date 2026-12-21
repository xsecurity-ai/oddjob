"""The exposure ranking's web pass, read incrementally (issue #555).

`softwareexposure._rank` needs every software observation the project's
detection-bearing exchanges make. It used to get them from
`software.observations`, which reads and parses every such exchange --
including its whole `extra` JSON -- on every pass: ~146k rows a pass on a
large engagement, the most expensive statement on the box. #545 made scanner
writes trigger a background rebuild once a minute per project, and #543's
version-match worker adds another per changed project every five minutes, so
that was about one full read a minute on a project whose Ghosts write
continuously, nearly all of it rows that had not changed.

This module keeps those rows parsed, per project, the same way
`dossiercache` keeps dossiers:

  * **Read only what changed.** Each pass reads the ids of the project's
    exchanges that changed since the last one -- `software.WEB_CHANGED`
    past a settled floor, a range read of `ix_web_addresses_changed` -- and
    fetches and re-parses only those that carry a detection and whose
    stamp is not the one already held (entries are keyed by id and stamped,
    as `dossiercache`'s are by revision). A changed row
    that no longer carries one is dropped. The floor is settled exactly as
    `software._web_plan` settles the import's (`webtargets.fence` /
    `settle`): a read's clock becomes the floor only once every transaction
    running during it has ended, so a slow writer committing an old
    timestamp late is still read.
  * **Moves and shares.** The project's target ids are kept with the
    entry. A target gone from the project (moved, unshared, merged away,
    deleted) drops its rows; a target new to it (shared in, moved in) has
    its whole detection-bearing history read.
  * **Deletes, and anything else no timestamp records.** The project's
    live detection-bearing set is counted -- `count(*)` and `sum(id)`, an
    index-only read of `ix_web_addresses_detects` that never touches
    `extra` -- and compared with what is held. On a difference the live ids
    are listed (still index-only) and reconciled: rows held but gone are
    dropped, rows present but not held are read. So a deleted exchange, or
    a row moved by a write that did not move its timestamp, cannot linger.
  * **Parse in a worker thread**, a batch at a time, as `dossiercache`
    does and for the same reason: the database reads stay on the loop (an
    `AsyncSession` is not thread-safe), the JSON and URL parsing -- and the
    product/version normalisation the ranking would otherwise redo per
    observation per pass -- happen off it, and only fresh tuples come back.
  * **Bounded.** What is kept per exchange is what `_collect` reads, not the
    `Observation`: no `detail` text, no `extra`. At most `CACHE_ROWS`
    exchanges are held across projects (`ODDJOB_WEBOBS_CACHE_ROWS`; see
    its comment for what one costs), least recently read project evicted
    first; a project larger than that on its own is read in full each
    pass rather than thrash -- and says so, once, in a WARNING and in
    `stats()`, because that is the project this module exists for (#563).
    `forget()` drops all of it.
  * **A full read every `REBUILD_S`**, as the import keeps one: a backstop
    for an edit made out of band that the checks above cannot see.

`observations()` itself is unchanged in what it yields, and is still what
the Known Software import and the parity tests read: the answer from here is
the answer from there, row for row and in the same (id) order
(`tests/webobscachetest.py`).

Single-worker uvicorn, one event loop. Passes for one project are
serialised by a per-project lock, so two never interleave their edits to
one entry.
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
import weakref
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from . import softwarenorm as norm
from .models import Target, WebAddress
from .software import WEB_CHANGED, WEB_DETECTS, WEB_ROW, web_row_observations
from .targetshare import in_project
from .webtargets import fence, settle

log = logging.getLogger(__name__)

#: Exchanges held across every project, by default. MEASURED, not
#: estimated (#563): tracemalloc around `parse_rows` building held entries
#: from synthetic production-shaped rows -- a ~110-character URL per
#: exchange, 2.3 observations each (a mix of httpx tech labels, fingerprint
#: matches and nuclei detections), the shared `_norms` memo already warm,
#: and the `rows` dict slot included -- retains **~734 bytes per exchange**
#: on CPython 3.14, flat from 100k to 400k rows. The bulk is per-row
#: strings that cannot be shared: the URL, its host, and each
#: observation's `source` ("... web exchange <id>"); the row and observation
#: tuples are the rest, and normalised products are shared. (Measured with
#: the dataclasses rows were before #565; the atom tuples are smaller.) So:
#:
#:     400k rows (the old cap)  ~0.29 GB
#:     1M rows                  ~0.73 GB
#:     1.25M rows (this cap)    ~0.92 GB
#:
#: The old 400k cap was sized on a guess of "a few hundred bytes" and sat
#: below the one project the incremental pass was built for (~840k
#: detection-bearing exchanges), which was therefore never cached and read
#: in full -- ~26 s -- on every rebuild. 1.25M holds a ~1M-row project with
#: room for the smaller ones beside it while staying under ~1 GB; a bigger
#: estate raises it with `ODDJOB_WEBOBS_CACHE_ROWS` (budget ~0.75 KB a row).
DEFAULT_CACHE_ROWS = 1_250_000
#: Measured bytes per held exchange (above): what the over-budget warning
#: uses to say what raising the budget would cost.
BYTES_PER_ROW = 734
ENV_CACHE_ROWS = "ODDJOB_WEBOBS_CACHE_ROWS"


def _configured_rows() -> int:
    """`ODDJOB_WEBOBS_CACHE_ROWS`, or the default. A value that is not a
    positive integer is refused with a warning rather than silently turned
    into "cache nothing" or "cache everything"."""
    raw = os.environ.get(ENV_CACHE_ROWS, "").strip().replace("_", "")
    if not raw:
        return DEFAULT_CACHE_ROWS
    try:
        n = int(raw)
    except ValueError:
        n = 0
    if n <= 0:
        log.warning("%s=%r is not a positive integer; using the default %d",
                    ENV_CACHE_ROWS, raw, DEFAULT_CACHE_ROWS)
        return DEFAULT_CACHE_ROWS
    return n


CACHE_ROWS = _configured_rows()


def configure() -> int:
    """Re-read `ODDJOB_WEBOBS_CACHE_ROWS` (tests; the server reads it once
    at import). Trims what is held to the new budget and forgets which
    projects have been warned about, since the budget they exceeded moved."""
    global CACHE_ROWS
    CACHE_ROWS = _configured_rows()
    _over.clear()
    _warned.clear()
    _trim()
    return CACHE_ROWS
#: Exchanges fetched and parsed per worker-thread call: bounds how many raw
#: `extra` blobs are in memory at once on a cold read.
BATCH = 2000
#: The full-read backstop, seconds.
REBUILD_S = 6 * 3600.0
#: How far each incremental read reaches back before its floor, and how a
#: read that cannot settle is bounded -- the import's numbers, for the
#: import's reasons (`software._CLOCK_SKEW` and neighbours).
_CLOCK_SKEW = timedelta(minutes=2)
_STUCK_S = 10.0
_INFLIGHT_MAX = timedelta(minutes=30)
#: More targets new to the project than this at once -> a full read.
_NEW_TARGETS_IN = 500

#: For tests and measurement: exchanges fetched with their `extra` (i.e.
#: parsed), and passes run, full or not, since import.
fetched = 0
passes = 0
full_passes = 0
#: Passes that had to list the live ids to reconcile (a delete, an unstamped
#: move): for the tests, which assert a warm pass does not.
reconciles = 0


# ------------------------------------------------- what is held, and why so
#
# A held exchange is a PLAIN TUPLE of atoms -- str, int, None, datetime --
# and its observations a plain tuple of plain tuples of atoms, the
# normalised product looked up by its memo key (`norm_of`). Not dataclasses,
# not NamedTuples (#565).
#
# Why: a full (gen 2) collection walks every object the collector tracks,
# and CPython stops tracking an EXACT tuple whose items are all untracked
# the first time a collection sees it. A frozen dataclass, a NamedTuple, a
# list or a dict stays tracked for ever. Held as `Row`/`WebObs` dataclasses,
# each exchange was ~4.5 tracked objects; at the ~840k-exchange project
# #563 made this cache hold, production's full collections grew to ~3 s
# each, every couple of minutes, set off by whichever thread allocated
# next (usually a dossier parse). As atom tuples an exchange is NONE once
# it has survived one collection: measured with `tests/gcheapbench.py` (the
# numbers are in the PR for #565). Keep it that way -- one non-atomic item
# in a row (a list, an object, a `Normalized`) makes every row tracked again.

#: Fields of a held exchange (a tuple), by position.
R_STAMP, R_TARGET, R_URL, R_HOST, R_PORT, R_OBSERVED, R_OBS = range(7)
#: Fields of one observation in `row[R_OBS]` (a tuple), by position: the
#: label, its kind and source, and the reported version and kind hint its
#: normalised product is computed from (`norm_of`).
O_NAME, O_KIND, O_SOURCE, O_VERSION, O_HINT = range(5)


@dataclass
class _Entry:
    #: Exchange id -> held exchange (an atom tuple; see `R_*`).
    rows: dict[int, tuple] = field(default_factory=dict)
    targets: set[int] = field(default_factory=set)
    #: monotonic time of the last full read.
    built: float = 0.0
    #: Every change with `WEB_CHANGED <= mark - _CLOCK_SKEW` has been read.
    mark: datetime | None = None
    pending: list = field(default_factory=list)


_cache: OrderedDict[int, _Entry] = OrderedDict()
_locks: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
#: Normalisation memo, shared by every row: the same few thousand labels
#: recur across an estate, and one `Normalized` per distinct label is the
#: difference between this cache being tens and hundreds of MB. Rows hold
#: the key, not the object (`norm_of`).
_norms: dict[tuple, norm.Normalized] = {}
_NORMS_MAX = 100_000
#: Projects whose last pass held more exchanges than the whole budget, and
#: how many: they are read in full every pass. Surfaced by `stats()` (and so
#: by the exposure response and site health) because a project silently
#: falling back to full reads is how #563 went unseen.
_over: dict[int, int] = {}
#: Projects already warned about in this process: the warning is once per
#: project, not once per pass (a pass a minute would bury the log).
_warned: set[int] = set()


def forget(project_id: int | None = None) -> None:
    """Drop one project's parsed exchanges (or all); its next pass is full."""
    if project_id is None:
        _cache.clear()
        _norms.clear()
        _over.clear()
    else:
        _cache.pop(project_id, None)
        _over.pop(project_id, None)


def stats(project_id: int | None = None) -> dict:
    """What the cache holds against its budget, for diagnostics. With a
    project, that project's own figures as well."""
    out = {"budget_rows": CACHE_ROWS, "held_rows": sum(len(e.rows) for e in _cache.values()),
           "projects_held": len(_cache), "over_budget_projects": len(_over)}
    if project_id is not None:
        out.update(held=held(project_id), over_budget=project_id in _over,
                   rows=_over.get(project_id, held(project_id)))
    return out


def held(project_id: int) -> int:
    """How many exchanges are held for a project (tests, measurement)."""
    ent = _cache.get(project_id)
    return len(ent.rows) if ent is not None else 0


def _lock(project_id: int) -> asyncio.Lock:
    per_loop = _locks.setdefault(asyncio.get_running_loop(), {})
    lock = per_loop.get(project_id)
    if lock is None:
        lock = per_loop[project_id] = asyncio.Lock()
    return lock


def _normalized(name: str, version: str | None, hint: str | None) -> norm.Normalized:
    # Exactly the call `_collect`'s `take` makes for a web observation:
    # `cpes` is the Observation's empty list (identify/normalize read it as
    # `cpes or []`, so None is the same) and there is no banner. Pure, so
    # memoising it changes nothing but the cost.
    key = (name, version, hint)
    hit = _norms.get(key)
    if hit is None:
        if len(_norms) >= _NORMS_MAX:
            _norms.clear()
        hit = _norms[key] = norm.normalize(name, version, None, None, hint)
    return hit


def norm_of(obs: tuple) -> norm.Normalized:
    """The normalised product and version of one held observation: a memo
    lookup, warm from the parse. The row holds the memo's KEY, not the
    `Normalized` (an object would keep the row tracked; see "what is held"
    above), so clearing the memo can never leave a row pointing at the
    wrong product -- the next lookup recomputes the same answer."""
    return _normalized(obs[O_NAME], obs[O_VERSION], obs[O_HINT])


def parse_rows(rows: list[tuple]) -> list[tuple[int, tuple]]:
    """(stamp, *`software.WEB_ROW`) tuples -> (id, held exchange) pairs, the
    exchange an atom tuple (`R_*`). Pure CPU, no I/O: runs in the worker
    thread. Every observation is `web_row_observations`' own, so this
    cannot disagree with `software.observations`."""
    out = []
    for stamp, target_id, wid, url, raw, sources, observed, extra in rows:
        obs = web_row_observations(wid, url, raw, sources, observed, extra)
        host, port = (obs[0].host, obs[0].port) if obs else ("", None)
        held = []
        for o in obs:
            hint = "family" if "release family" in (o.detail or "") else None
            _normalized(o.name, o.version, hint)        # warm the memo, off the loop
            held.append((o.name, o.kind, o.source, o.version, hint))
        out.append((wid, (stamp, target_id, url, host, port, observed, tuple(held))))
    return out


async def _fetch(session: AsyncSession, project_id: int, ent: _Entry, ids: list[int]) -> None:
    """Read, parse and hold these exchanges; drop any that no longer carry
    a detection in this project (deleted or changed since they were listed)."""
    global fetched
    ids = sorted(ids)
    for i in range(0, len(ids), BATCH):
        chunk = ids[i:i + BATCH]
        # Each row is read WITH its own stamp, so what is held is always
        # labelled with the version it was parsed from.
        got = (await session.execute(select(WEB_CHANGED, *WEB_ROW).join(
            Target, Target.id == WebAddress.target_id).where(
            WebAddress.id.in_(chunk), WEB_DETECTS, in_project(project_id)))).all()
        parsed = await asyncio.to_thread(parse_rows, [tuple(r) for r in got])
        fetched += len(parsed)
        seen = set()
        for wid, row in parsed:
            ent.rows[wid] = row
            seen.add(wid)
        for wid in chunk:
            if wid not in seen:
                ent.rows.pop(wid, None)


def _live_query(project_id: int):
    return select(WebAddress.id).join(Target, Target.id == WebAddress.target_id).where(
        in_project(project_id), WEB_DETECTS)


async def rows(session: AsyncSession, project_id: int) -> list[tuple]:
    """Every detection-bearing exchange of the project, parsed, in id order:
    the web pass of `software.observations`, from the cache. Each is an atom
    tuple (`R_*`; observations `O_*`, products via `norm_of`)."""
    async with _lock(project_id):
        return await _pass(session, project_id)


async def _pass(session: AsyncSession, project_id: int) -> list[tuple]:
    global passes, full_passes, reconciles
    passes += 1
    now = time.monotonic()
    # (clock, xmin) is its own statement BEFORE the reads, as in
    # `software._web_plan`; the fence is taken after them.
    clock, xmin = (await session.execute(select(
        func.statement_timestamp(),
        text("pg_snapshot_xmin(pg_current_snapshot())::text::bigint")))).one()
    targets = set((await session.execute(
        select(Target.id).where(in_project(project_id)))).scalars().all())
    # Taken OUT of the cache for the pass and put back only once it has
    # finished: a pass that fails half-way (its targets already updated,
    # half its rows fetched) must not be the next pass's starting point.
    # The next one is full instead.
    ent = _cache.pop(project_id, None)
    new = targets - ent.targets if ent is not None else targets
    floor = None
    if ent is not None and now - ent.built <= REBUILD_S and len(new) <= _NEW_TARGETS_IN:
        floor = ent.mark
        if ent.pending and (floor is None or now - ent.pending[0][2] > _STUCK_S):
            # Unsettled (straight after a full read, or a long transaction
            # holding xmin back): bound the re-read by age instead.
            aged = clock - _INFLIGHT_MAX
            floor = aged if floor is None else max(floor, aged)
    want: set[int] = set()
    if floor is None:
        # Full: list every live id (index-only) and read them all.
        full_passes += 1
        ent = _Entry(built=now)
        want = set((await session.execute(_live_query(project_id))).scalars().all())
        live = None
    else:
        gone = ent.targets - targets
        if gone:
            for wid in [w for w, r in ent.rows.items() if r[R_TARGET] in gone]:
                del ent.rows[wid]
        changed = WEB_CHANGED > floor - _CLOCK_SKEW  # noqa: SIM300
        # Ids, the flag and the stamp only. A changed row that lost its
        # detection is dropped without its `extra` ever being read, and one
        # whose stamp is the one already held is not re-read at all: the
        # floor reaches `_CLOCK_SKEW` back, so without this every pass would
        # re-fetch the last two minutes of writes.
        for wid, has, stamp in (await session.execute(
                select(WebAddress.id, WebAddress.has_detection, WEB_CHANGED)
                .join(Target, Target.id == WebAddress.target_id)
                .where(in_project(project_id),
                       or_(changed, WebAddress.target_id.in_(sorted(new))) if new
                       else changed))).all():
            if has:
                cur = ent.rows.get(wid)
                if cur is None or cur[R_STAMP] != stamp:
                    want.add(wid)
            else:
                ent.rows.pop(wid, None)
        sub = _live_query(project_id).subquery()
        live = (await session.execute(select(
            func.count(), func.coalesce(func.sum(sub.c.id), 0)))).one()
    ent.targets = targets
    await _fetch(session, project_id, ent, list(want))
    if live is not None and (len(ent.rows), sum(ent.rows)) != (live[0], int(live[1])):
        # Something no timestamp records: a delete, a row moved without
        # being stamped. Reconcile against the live ids.
        reconciles += 1
        ids = set((await session.execute(_live_query(project_id))).scalars().all())
        for wid in [w for w in ent.rows if w not in ids]:
            del ent.rows[wid]
        await _fetch(session, project_id, ent, [w for w in ids if w not in ent.rows])
    xmax = await fence(session)
    ent.mark, ent.pending = settle(ent.mark, ent.pending, (clock, xmax, now), xmin)
    out = [ent.rows[w] for w in sorted(ent.rows)]
    _store(project_id, ent)
    return out


def _store(project_id: int, ent: _Entry) -> None:
    _cache.pop(project_id, None)
    n = len(ent.rows)
    if n > CACHE_ROWS:
        # Larger than the whole budget: read in full each pass rather than
        # evict everything else and still not fit. Correct, but it is the
        # expensive path the cache exists to avoid, so it is not silent.
        _over[project_id] = n
        if project_id not in _warned:
            _warned.add(project_id)
            log.warning(
                "webobscache: project %d has %d detection-bearing web exchanges, more than "
                "the whole cache budget of %d (%s); its exposure web pass is read in full "
                "on every rebuild. Holding it would take about %d MB: raise %s above %d "
                "to cache it.", project_id, n, CACHE_ROWS, ENV_CACHE_ROWS,
                n * BYTES_PER_ROW // 1_000_000, ENV_CACHE_ROWS, n)
        return
    _over.pop(project_id, None)
    _cache[project_id] = ent
    _trim()


def _trim() -> None:
    """Evict least recently read projects until the budget holds; one
    project alone over it is dropped too (it is counted in `_over` by the
    next pass that reads it)."""
    while sum(len(e.rows) for e in _cache.values()) > CACHE_ROWS and _cache:
        if len(_cache) == 1:
            _cache.clear()
            break
        _cache.popitem(last=False)
