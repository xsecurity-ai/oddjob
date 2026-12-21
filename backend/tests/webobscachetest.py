"""The exposure web pass is incremental, and gives the full read's answer (#555).

`softwareexposure._rank` used to read every detection-bearing exchange of
the project -- with its whole `extra` JSON -- on every rebuild, and select
them with two LIKE scans of `extra`. Now the rows are kept parsed per
project (`app/webobscache.py`) and selected by the trigger-maintained
`has_detection` column. This suite asserts what makes that safe:

  predicate   `has_detection` equals `models.WEB_DETECTS_SQL` on every row,
              after every kind of write (insert, update of `tech`, update of
              `extra` without `updated_at`, a write of the flag itself, an
              update that sets neither), so the Known Software import --
              which now filters on the column -- reads exactly the rows it
              read before;
  parity      the ranking from the cache equals the ranking from a full read
              (`web_cache=False`), field for field, after adds, edits, a
              row losing its detection, deletes, target moves between
              projects, shares in and out, a merge-style move that stamps
              nothing, and through the version-match path (`fresh=True`);
  bounded     a warm pass with no web changes fetches zero `extra` blobs and
              reads (almost) no `web_addresses` tuples; a pass after N
              changes fetches N; the LRU and size bounds hold.
  budget      (#563) the per-row cost `BYTES_PER_ROW` claims is what the
              parse path retains; the default holds a ~1M-row project in
              about 1 GB; `ODDJOB_WEBOBS_CACHE_ROWS`, scaled down, caches a
              project over the old 400k cap with a 0-fetch warm rebuild; a
              project over budget is still served correctly, warns once, and
              is reported by `stats()` and the exposure response.

`WEBOBS_MEASURE=1` with `WEBOBS_ROWS` runs only the before/after measurement
(rows and bytes read per warm rebuild, wall time, max loop hold).
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import gc  # noqa: E402
import json  # noqa: E402
import logging  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402

from _pg import emptied_engine  # noqa: E402
from sqlalchemy import or_, text  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker  # noqa: E402

from app import software as sw  # noqa: E402
from app import softwareexposure as sx  # noqa: E402
from app import vulnfeed  # noqa: E402
from app import webobscache as wc  # noqa: E402
from app.models import WEB_DETECTS_SQL, WebAddress  # noqa: E402

ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label} {extra}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


ACME, FALCON = 1, 2
TARGETS = 60
MEASURE = os.environ.get("WEBOBS_MEASURE") == "1"
ROWS = int(os.environ.get("WEBOBS_ROWS", "100000" if MEASURE else "6000"))
#: One exchange in this many carries a detection (5%).
EVERY = 20

INSERT = text(
    "INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash, scheme,"
    " path, crawled, created_at, updated_at, method, truncated, has_login, sources,"
    " status_code, tech, extra)"
    " VALUES (:t, :u, md5(:u) || md5(:u), md5(:u || random()::text) || md5(:u),"
    " 'https', '/', false, now(), now(), 'GET', false, false, 'httpx', 200, :tech, :extra)"
    " RETURNING id")


def fp_extra(product, version, family=False):
    """`extra` as the fingerprint sweep writes it (`softwarework.plan`)."""
    return json.dumps({"favicon": "acme", "fingerprints": {"rules": "r", "matches": [{
        "rule": "acme-rule", "tier": "strong", "product": product,
        "version": version, "version_kind": "family" if family else "exact",
        "label": f"{product}:{version}", "label_added": True,
        "evidence": [{"field": "body", "matcher": "acme", "snippet": "acme"}]}]}})


def nuclei_extra(product, version):
    return json.dumps({"nuclei": {"tech-detect:acme": {
        "template": "tech-detect", "name": "acme", "product": product, "version": version,
        "matched_at": "https://h1.acme.example/"}}})


async def build(mk):
    """ACME holds TARGETS targets; FALCON 20 more. Every exchange has a ~1.5 KB
    `extra` (as httpx rows do) so a LIKE scan of it costs what it does in
    production; one in EVERY carries a tech label, a fingerprint (some a
    release family) or a nuclei detection."""
    pad = "x" * 1500
    async with mk() as s:
        await s.execute(text(
            "INSERT INTO projects (id, name, code, status, slack_delivery,"
            " created_at, updated_at) VALUES"
            " (1, 'ACME', 'ACME', 'active', 'off', now(), now()),"
            " (2, 'FALCON', 'FALCON', 'active', 'off', now(), now())"))
        await s.execute(text(
            "INSERT INTO targets (id, project_id, host, kind, hacked, created_at, updated_at)"
            " SELECT i, CASE WHEN i <= CAST(:n AS int) THEN 1 ELSE 2 END,"
            " 'h' || i || '.acme.example', 'host', false,"
            " now() - interval '2 days', now() - interval '2 days'"
            " FROM generate_series(1, CAST(:n AS int) + 20) i"), {"n": TARGETS})
        await s.execute(text("SELECT setval(pg_get_serial_sequence('targets', 'id'),"
                             " CAST(:n AS int) + 20)"), {"n": TARGETS})
        await s.execute(text("SELECT setval(pg_get_serial_sequence('projects', 'id'), 2)"))
        await s.execute(text(
            "INSERT INTO services (target_id, port, protocol, state, name, product, version,"
            " method, created_at, updated_at)"
            " SELECT i, 443, 'tcp', 'open', 'https', 'Apache httpd', '2.4.' || (40 + i % 12),"
            " 'probed', now() - interval '2 days', now() - interval '2 days'"
            " FROM generate_series(1, CAST(:n AS int) + 20) i"), {"n": TARGETS})
        await s.execute(text("""
            INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash,
              scheme, path, crawled, created_at, updated_at, method, truncated,
              has_login, sources, status_code, tech, extra)
            SELECT t, 'https://h' || t || '.acme.example/p/' || i,
              md5(i::text) || md5('u' || i), md5('x' || i) || md5('y' || i),
              'https', '/p/' || i, false,
              now() - interval '2 days' + (i % 7) * interval '1 second',
              now() - interval '2 days', 'GET', false, false, 'httpx', 200,
              CASE WHEN i % CAST(:e AS int) = 0 AND i % 3 = 0
                   THEN '["prod' || (i % 40) || '\\:1.' || (i % 4) || '", "Label ' || (i % 9) || '"]'
                   END,
              CASE WHEN i % CAST(:e AS int) = 0 AND i % 3 = 1
                   THEN '{"pad": "' || :pad || '", "fingerprints": {"rules": "r", "matches":'
                        || ' [{"rule": "acme-rule", "tier": "strong", "product": "fp' || (i % 30)
                        || '", "version": "2.' || (i % 3) || '", "version_kind": "'
                        || CASE WHEN i % 2 = 0 THEN 'family' ELSE 'exact' END
                        || '", "label": "fp' || (i % 30) || '\\:2.' || (i % 3)
                        || '", "label_added": true}]}}'
                   WHEN i % CAST(:e AS int) = 0 AND i % 3 = 2
                   THEN '{"pad": "' || :pad || '", "nuclei": {"tech-detect\\:x": {'
                        || '"template": "tech-detect", "product": "nuc' || (i % 25)
                        || '", "version": "3.' || (i % 5) || '"}}}'
                   ELSE '{"favicon": "acme", "pad": "' || :pad || '"}'
                   END
            FROM (SELECT i, 1 + i % (CAST(:n AS int) + 20) AS t
                  FROM generate_series(1, CAST(:a AS int)) i) g
        """), {"a": ROWS, "n": TARGETS, "e": EVERY, "pad": pad})
        await s.commit()
    async with mk() as s:
        await sw.import_inventory(s, ACME, full=True)
    await vacuum(mk)


async def vacuum(mk):
    """VACUUM ANALYZE, so counts of the detection set are index-only."""
    async with mk.kw["bind"].connect() as conn:
        conn = await conn.execution_options(isolation_level="AUTOCOMMIT")
        await conn.exec_driver_sql("VACUUM ANALYZE web_addresses")


async def sql(mk, stmt, params=None):
    async with mk() as s:
        r = await s.execute(text(stmt), params or {})
        await s.commit()
        return r


async def add(mk, target, url, tech=None, extra=None):
    async with mk() as s:
        wid = (await s.execute(INSERT, {"t": target, "u": url, "tech": tech,
                                        "extra": extra})).scalar_one()
        await s.commit()
    return wid


async def counted(s, coro):
    """-> (result, tuples this transaction read from web_addresses)."""
    q = text("SELECT coalesce(seq_tup_read, 0) + coalesce(idx_tup_fetch, 0)"
             " FROM pg_stat_xact_user_tables WHERE relname = 'web_addresses'")
    await s.execute(text("SET LOCAL max_parallel_workers_per_gather = 0"))
    before = (await s.execute(q)).scalar_one()
    got = await coro
    after = (await s.execute(q)).scalar_one()
    return got, after - before


async def rank(mk, pid, web_cache):
    async with mk() as s:
        return await sx._rank(s, pid, web_cache=web_cache)


async def predicate_agrees(mk) -> int:
    """Rows whose stored flag disagrees with WEB_DETECTS_SQL. Must be 0."""
    async with mk() as s:
        return (await s.execute(text(
            "SELECT count(*) FROM web_addresses WHERE has_detection IS DISTINCT FROM"
            f" coalesce(({WEB_DETECTS_SQL}), false)"))).scalar_one()


async def parity(mk, label, *, fetched=None, full=False, reconcile=False,
                 pids=(ACME, FALCON)):
    """The cached ranking == the full read's, for each project; and the
    pass fetched what it should have, reconciling only when it had to."""
    for pid in pids:
        f0, p0, r0 = wc.fetched, wc.full_passes, wc.reconciles
        cached = await rank(mk, pid, True)
        got, fulls, recs = wc.fetched - f0, wc.full_passes - p0, wc.reconciles - r0
        whole = await rank(mk, pid, False)
        name = "ACME" if pid == ACME else "FALCON"
        check(f"{label} [{name}]: cached ranking == full read", cached == whole,
              f"{len(cached)} groups")
        if pid == pids[0]:
            if fetched is not None:
                check(f"{label}: the pass fetched {fetched} exchange(s)", got == fetched,
                      f"fetched {got}")
            check(f"{label}: the pass was {'full' if full else 'incremental'}",
                  fulls == (1 if full else 0), f"{fulls} full")
            if reconcile is not None:
                check(f"{label}: {'reconciled' if reconcile else 'no reconcile'}"
                      " against the live ids", recs == (1 if reconcile else 0),
                      f"{recs} reconciles")
    n = await predicate_agrees(mk)
    check(f"{label}: has_detection == WEB_DETECTS_SQL on every row", n == 0, f"{n} differ")


def keys(items):
    return {g["key"] for g in items}


async def predicate_section(mk):
    print("--- predicate: the trigger keeps has_detection == WEB_DETECTS_SQL ---")
    check("after a bulk SQL insert", await predicate_agrees(mk) == 0)
    async with mk() as s:
        n, total = (await s.execute(text(
            "SELECT count(*) FILTER (WHERE has_detection), count(*) FROM web_addresses"
        ))).one()
    check("about one exchange in EVERY carries a detection", 0 < n < total // 10,
          f"{n} of {total}")
    wid = await add(mk, 3, "https://h3.acme.example/pred")
    for label, stmt in (
            ("tech set", "UPDATE web_addresses SET tech = '[\"A:1\"]' WHERE id = :w"),
            ("tech cleared", "UPDATE web_addresses SET tech = NULL WHERE id = :w"),
            ("extra gains fingerprints, updated_at untouched",
             "UPDATE web_addresses SET extra = '{\"fingerprints\": {}}',"
             " fingerprinted_at = now() WHERE id = :w"),
            ("extra loses them", "UPDATE web_addresses SET extra = '{\"a\": 1}' WHERE id = :w"),
            ("extra gains nuclei", "UPDATE web_addresses SET extra = '{\"nuclei\": {}}' WHERE id = :w"),
            ("a writer sets the flag wrongly",
             "UPDATE web_addresses SET has_detection = false WHERE id = :w"),
            ("an update setting neither column",
             "UPDATE web_addresses SET scanned_at = now() WHERE id = :w"),
            ("extra set NULL", "UPDATE web_addresses SET extra = NULL WHERE id = :w")):
        await sql(mk, stmt, {"w": wid})
        check(f"{label}", await predicate_agrees(mk) == 0)
    async with mk() as s:
        got = (await s.execute(text("SELECT has_detection FROM web_addresses WHERE id = :w"),
                               {"w": wid})).scalar_one()
    check("...and it ends false for a row with nothing", got is False)
    await sql(mk, "DELETE FROM web_addresses WHERE id = :w", {"w": wid})

    # An ORM insert, as the importers make one: no code sets the flag.
    async with mk() as s:
        row = WebAddress(target_id=4, url="https://h4.acme.example/orm",
                         url_hash="o" * 64, exchange_hash="p" * 64, scheme="https",
                         path="/orm", method="GET", tech='["Ormserver:1.0"]')
        s.add(row)
        await s.commit()
        wid = row.id
    async with mk() as s:
        got = (await s.execute(text("SELECT has_detection FROM web_addresses WHERE id = :w"),
                               {"w": wid})).scalar_one()
    check("an ORM insert with a tech label is flagged", got is True)
    await sql(mk, "DELETE FROM web_addresses WHERE id = :w", {"w": wid})

    async with mk() as s:
        plan = "\n".join(r[0] for r in (await s.execute(text(
            "EXPLAIN SELECT count(*) FROM web_addresses WHERE target_id = 3 AND has_detection"
        ))).all())
    check("a project's detection set is read through ix_web_addresses_detects",
          "ix_web_addresses_detects" in plan, plan.splitlines()[0])


async def parity_section(mk):
    print("--- parity: incremental == full, through every kind of change ---")
    wc.forget()
    await parity(mk, "cold", full=True)
    await parity(mk, "warm, nothing changed", fetched=0)

    ids = []
    for i in range(7):
        ids.append(await add(mk, 2 + i, f"https://h{2 + i}.acme.example/new/{i}",
                             tech=f'["Newprod{i}:4.{i}"]'))
    for i in range(5):
        await add(mk, 2 + i, f"https://h{2 + i}.acme.example/plain/{i}",
                  extra='{"favicon": "plain"}')
    await parity(mk, "7 detection-bearing + 5 plain exchanges added", fetched=7)

    await sql(mk, "UPDATE web_addresses SET tech = '[\"Editedprod:9.9\"]', updated_at = now()"
                  " WHERE id = :w", {"w": ids[0]})
    await parity(mk, "an exchange's tech label edited", fetched=1)

    await sql(mk, "UPDATE web_addresses SET extra = :e, fingerprinted_at = now()"
                  " WHERE id = :w", {"e": fp_extra("Omegaportal", "3.3", family=True),
                                     "w": ids[1]})
    await parity(mk, "a fingerprint written without moving updated_at", fetched=1)

    await sql(mk, "UPDATE web_addresses SET extra = :e, updated_at = now() WHERE id = :w",
              {"e": nuclei_extra("Nucprod", "7.1"), "w": ids[2]})
    await parity(mk, "a nuclei detection added", fetched=1)

    await sql(mk, "UPDATE web_addresses SET tech = NULL, extra = NULL, updated_at = now()"
              " WHERE id = :w", {"w": ids[3]})
    before = wc.held(ACME)
    await parity(mk, "an exchange LOSES its detection", fetched=0)
    check("...and is no longer held", wc.held(ACME) == before - 1)

    await sql(mk, "DELETE FROM web_addresses WHERE id = :w", {"w": ids[4]})
    await parity(mk, "an exchange deleted (no timestamp moves)", fetched=0, reconcile=True)

    # A target moved ACME -> FALCON, and back.
    await sql(mk, "UPDATE targets SET project_id = 2 WHERE id = 5")
    await parity(mk, "a target moved to another project", reconcile=None)
    await sql(mk, "UPDATE targets SET project_id = 1 WHERE id = 5")
    await parity(mk, "...and moved back", reconcile=None)

    # FALCON's target 70 shared into ACME, then out again.
    await sql(mk, "INSERT INTO target_shares (target_id, project_id, created_at, updated_at)"
                  " VALUES (70, 1, now(), now())")
    await parity(mk, "a target shared in", reconcile=None)
    await sql(mk, "DELETE FROM target_shares WHERE target_id = 70")
    await parity(mk, "a target shared out", reconcile=None)

    # A move between two targets of one project that stamps nothing --
    # the shape of a bulk SQL merge. Only the reconcile can see it.
    await sql(mk, "UPDATE web_addresses SET target_id = 7 WHERE id = :w", {"w": ids[5]})
    await sql(mk, "DELETE FROM targets WHERE id = 8")  # cascades its exchanges
    await parity(mk, "a target deleted, its exchanges with it; a row moved unstamped",
                 reconcile=None)

    # Through the exposure cache's own rebuild and the version-match path.
    async with mk() as s:
        feeds = await vulnfeed.status(s)
        base, _hit, _stale = await sx._base(s, ACME, feeds)
    await add(mk, 9, "https://h9.acme.example/vm", tech='["Vmprod:2.0"]')
    f0 = wc.fetched
    async with mk() as s:
        base, _hit, stale = await sx._base(s, ACME, feeds, fresh=True)
    whole = await rank(mk, ACME, False)
    check("version-match (fresh=True) after a write: its ranking == full read",
          not stale and base.items == whole and any(k.endswith("vmprod@2.0") for k in keys(base.items)),
          f"fetched {wc.fetched - f0}")
    check("...and its rebuild fetched only the new exchange", wc.fetched - f0 == 1)

    # The backstop: a full read every REBUILD_S.
    # monotonic() counts from boot, so a CI runner up for under REBUILD_S
    # would not see 0.0 as old: put it just past the backstop instead.
    wc._cache[ACME].built = time.monotonic() - wc.REBUILD_S - 1
    await parity(mk, "past the full-read backstop", full=True, pids=(ACME,))


async def bounded_section(mk):
    print("--- bounded: a warm pass reads no extra; the LRU holds ---")
    wc.forget()
    await rank(mk, ACME, True)
    await vacuum(mk)
    async with mk() as s:
        f0 = wc.fetched
        _, tuples = await counted(s, sx._rank(s, ACME))
        await s.commit()
    check("a warm rebuild with no web changes fetches zero extra blobs", wc.fetched == f0)
    check("...and reads almost no web_addresses tuples", tuples < 50, f"{tuples} tuples")
    async with mk() as s:
        _, full_tuples = await counted(s, sx._rank(s, ACME, web_cache=False))
        await s.commit()
    check("(the full read, for comparison, reads every detection-bearing one)",
          full_tuples > ROWS // EVERY // 2, f"{full_tuples} tuples")

    wc.forget()
    acme = wc.held(ACME) or 10**9
    budget(acme)
    await rank(mk, ACME, True)
    acme = wc.held(ACME)
    budget(acme + 1)
    await rank(mk, FALCON, True)
    check("the least recently read project is evicted past CACHE_ROWS",
          list(wc._cache) == [FALCON], str(list(wc._cache)))
    budget(1)
    wc.forget()
    await rank(mk, ACME, True)
    check("a project larger than CACHE_ROWS is not held (read in full, as before)",
          ACME not in wc._cache)
    budget(None)
    wc.forget()


def budget(rows):
    """Set the cache budget through its real knob, `ODDJOB_WEBOBS_CACHE_ROWS`
    (None = unset, the default), and have the module re-read it."""
    if rows is None:
        os.environ.pop(wc.ENV_CACHE_ROWS, None)
    else:
        os.environ[wc.ENV_CACHE_ROWS] = str(rows)
    return wc.configure()


class Captured(logging.Handler):
    def __init__(self):
        super().__init__(logging.WARNING)
        self.records = []

    def emit(self, record):
        self.records.append(record)


def bytes_per_row(n=20_000) -> float:
    """Retained bytes per held exchange, through the real parse path, on
    production-shaped synthetic rows: what `wc.BYTES_PER_ROW` claims."""
    import tracemalloc
    from datetime import UTC, datetime, timedelta
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    raw = []
    for i in range(n):
        url = (f"https://app{i % 3000}.sub{i % 17}.acme.example/api/v2/resource/"
               f"{10_000_000 + i}/items?page={i % 40}&sort=name")
        k = i % 3
        tech = (json.dumps(["nginx:1.24.0", f"Bootstrap:5.{i % 4}", "jQuery:3.6.0", "HSTS"])
                if k == 0 else json.dumps([f"fp{i % 30}:2.{i % 3}", "HSTS"]) if k == 1 else None)
        extra = (fp_extra(f"fp{i % 30}", f"2.{i % 3}") if k == 1
                 else nuclei_extra(f"nuc{i % 25}", f"3.{i % 5}") if k == 2 else None)
        raw.append((t0 + timedelta(seconds=i), 1 + i % 3000, 10_000_000 + i, url, tech,
                    "httpx", t0 + timedelta(seconds=i, microseconds=1), extra))
    wc.parse_rows(raw[:2000])          # the shared normalisation memo, warm
    gc.collect()
    tracemalloc.start()
    try:
        s0 = tracemalloc.take_snapshot()
        held = {}
        for i in range(0, n, wc.BATCH):
            held.update(wc.parse_rows(raw[i:i + wc.BATCH]))
        gc.collect()
        s1 = tracemalloc.take_snapshot()
    finally:
        tracemalloc.stop()
    return sum(d.size_diff for d in s1.compare_to(s0, "filename")) / len(held)


async def budget_section(mk):
    """#563: the budget is measured, configurable, big enough for the
    project the incremental pass was built for, and loud when exceeded."""
    print("--- budget: measured, configurable, and not silent when exceeded ---")
    per = bytes_per_row()
    check("a held exchange costs about what BYTES_PER_ROW says (measured)",
          per <= wc.BYTES_PER_ROW * 1.5, f"{per:.0f} B vs {wc.BYTES_PER_ROW} B claimed")
    check("the default holds a ~1M-row project for about 1 GB or less",
          wc.DEFAULT_CACHE_ROWS >= 1_000_000
          and wc.DEFAULT_CACHE_ROWS * wc.BYTES_PER_ROW <= 1_000_000_000,
          f"{wc.DEFAULT_CACHE_ROWS} rows ~{wc.DEFAULT_CACHE_ROWS * wc.BYTES_PER_ROW / 1e9:.2f} GB")
    # #565: a full collection walks every TRACKED object, and at production's
    # ~840k held exchanges the dataclass rows (~4.5 tracked objects each)
    # made every full collection ~3 s. Held rows are now tuples of atoms,
    # which CPython stops tracking after one collection. One list, object
    # or `Normalized` slipped into a row would make every row tracked again.
    import json as _json
    from datetime import UTC, datetime
    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    held = dict(wc.parse_rows([
        (t0, 1, 1, "https://a.acme.example/", _json.dumps(["nginx:1.24.0", "HSTS"]),
         "httpx", t0, fp_extra("Acme Portal", "2.1", family=True)),
        (t0, 2, 2, "https://b.acme.example/", None, "httpx", t0,
         nuclei_extra("Acme Server", "3.0"))]))
    gc.collect()
    gc.collect()
    tracked = [r for r in held.values() if gc.is_tracked(r)] + [
        o for r in held.values() for o in r[wc.R_OBS] if gc.is_tracked(o)]
    check("held exchanges are untracked by the collector after a collection (#565)",
          not tracked and sum(len(r[wc.R_OBS]) for r in held.values()) >= 3, tracked[:2])
    check("...and still name the same normalised product",
          [wc.norm_of(o).product.key for o in held[2][wc.R_OBS]]
          == [wc._normalized("Acme Server", "3.0", None).product.key])
    check("unset knob -> the default", budget(None) == wc.DEFAULT_CACHE_ROWS)
    check("a knob that is not a positive integer -> the default",
          budget("lots") == wc.DEFAULT_CACHE_ROWS and budget(0) == wc.DEFAULT_CACHE_ROWS)

    # Scale production down to this database: ACME plays the largest project
    # (~840k detection-bearing exchanges), so the old 400k cap and the new
    # default shrink by the same factor.
    wc.forget()
    budget(10**9)
    await rank(mk, ACME, True)
    acme = wc.held(ACME)
    old = acme * 400_000 // 840_000
    new = -(-acme * wc.DEFAULT_CACHE_ROWS // 840_000)
    check("(scaled: ACME is over the old cap and under the new default)",
          old < acme <= new, f"old {old} < {acme} <= new {new}")

    budget(new)
    wc.forget()
    await rank(mk, ACME, True)
    check("a project over the old cap but under the new budget is cached",
          wc.held(ACME) == acme and ACME in wc._cache, f"held {wc.held(ACME)}")
    async with mk() as s:
        f0 = wc.fetched
        _, tuples = await counted(s, sx._rank(s, ACME))
        await s.commit()
    check("...and its warm rebuild fetches 0 extra blobs", wc.fetched == f0,
          f"fetched {wc.fetched - f0}")
    check("...and reads (almost) no web_addresses tuples", tuples < 50, f"{tuples} tuples")
    check("...and is not reported over budget", not wc.stats(ACME)["over_budget"])

    budget(old)
    wc.forget()
    cap = Captured()
    wc.log.addHandler(cap)
    try:
        for i in range(3):
            await parity(mk, f"over budget, pass {i + 1}", full=True, pids=(ACME,))
    finally:
        wc.log.removeHandler(cap)
    warned = [r for r in cap.records if r.levelno == logging.WARNING]
    check("an over-budget project is not held", ACME not in wc._cache)
    check("...and warns exactly once over three passes", len(warned) == 1,
          f"{len(warned)} warnings")
    msg = warned[0].getMessage() if warned else ""
    check("...naming its rows, the budget and the knob",
          f" {acme} " in msg and str(old) in msg and wc.ENV_CACHE_ROWS in msg, msg)
    st = wc.stats(ACME)
    check("...and stats() says so", st["over_budget"] and st["rows"] == acme
          and st["over_budget_projects"] == 1 and st["budget_rows"] == old, str(st))
    async with mk() as s:
        got = await sx.exposure(s, ACME)
        await s.commit()
    check("...as does the exposure response", got["web_cache"]["over_budget"]
          and got["web_cache"]["rows"] == acme, str(got["web_cache"]))
    budget(None)
    wc.forget()


class Lag:
    """The longest single stretch the loop could not run a 10 ms timer."""

    def __init__(self):
        self.max = 0.0

    async def run(self):
        loop = asyncio.get_running_loop()
        while True:
            t = loop.time()
            await asyncio.sleep(0.01)
            self.max = max(self.max, loop.time() - t - 0.01)


OLD_DETECTS = or_(WebAddress.tech.is_not(None),
                  WebAddress.extra.contains('"fingerprints"'),
                  WebAddress.extra.contains('"nuclei"'))


async def measured(mk, label, coro_fn):
    gc.collect()
    lag = Lag()
    ticker = asyncio.get_running_loop().create_task(lag.run())
    await asyncio.sleep(0.02)
    f0 = wc.fetched
    async with mk() as s:
        t = time.perf_counter()
        _, tuples = await counted(s, coro_fn(s))
        wall = (time.perf_counter() - t) * 1000
        await s.commit()
    ticker.cancel()
    print(f"  INFO  {label}: {tuples} web_addresses tuples read, wall {wall:.0f} ms,"
          f" max loop hold {lag.max * 1000:.0f} ms, extra blobs parsed {wc.fetched - f0}")
    return tuples, wall, lag.max


async def measure_section(mk):
    print(f"--- measurement: {ROWS} exchanges, 1 in {EVERY} detection-bearing ---")
    async with mk() as s:
        n, nbytes, scanned = (await s.execute(text(
            "SELECT count(*) FILTER (WHERE w.has_detection),"
            " coalesce(sum(octet_length(w.extra)) FILTER (WHERE w.has_detection), 0),"
            " coalesce(sum(octet_length(w.extra)), 0)"
            " FROM web_addresses w JOIN targets t ON t.id = w.target_id"
            " WHERE t.project_id = 1"))).one()
    print(f"  INFO  ACME: {n} detection-bearing exchanges, {nbytes} bytes of their extra;"
          f" {scanned} bytes of extra across all its exchanges (what the LIKE scan read)")
    # BEFORE: the old predicate (two LIKE scans of extra), full read, every pass.
    sw.WEB_DETECTS = OLD_DETECTS
    try:
        await measured(mk, "before (LIKE predicate, full read every pass)",
                       lambda s: sx._rank(s, ACME, web_cache=False))
    finally:
        sw.WEB_DETECTS = WebAddress.has_detection
    await measured(mk, "after, full read (column predicate, no cache)",
                   lambda s: sx._rank(s, ACME, web_cache=False))
    wc.forget()
    await measured(mk, "after, cold cache (first pass)", lambda s: sx._rank(s, ACME))
    await vacuum(mk)
    await measured(mk, "after, warm rebuild, no web changes", lambda s: sx._rank(s, ACME))
    for i in range(100):
        await add(mk, 1 + i % TARGETS, f"https://h{1 + i % TARGETS}.acme.example/m/{i}",
                  tech=f'["Mprod{i}:1.{i}"]')
    await measured(mk, "after, warm rebuild after 100 new detection rows",
                   lambda s: sx._rank(s, ACME))


async def main():
    eng = await emptied_engine()
    mk = async_sessionmaker(eng, expire_on_commit=False)
    sx.session_factory = mk
    sx.forget_exposure()
    sw.forget_observations()
    await build(mk)
    if MEASURE:
        await measure_section(mk)
    else:
        await predicate_section(mk)
        await parity_section(mk)
        await bounded_section(mk)
        await budget_section(mk)
    await sx.settle()
    await eng.dispose()
    sx.forget_exposure()
    sw.forget_observations()


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
