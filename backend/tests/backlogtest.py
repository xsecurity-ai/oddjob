"""The asset worker's backlog counts: same numbers, bounded cost (#529).

`assetwork.pending()` counts three backlogs -- assets not fetched, asset
files not scanned, 2xx pages not read. The page count went through an
index built for the sweep's ORDER BY id LIMIT 100 claim, so a COUNT
visited the heap for every owed row: ~1.1 s a call on a deep queue in
production. It is now an index-only count over partial indexes whose
predicates are exactly the counts' WHERE, and the worker -- which only
needs yes/no -- asks `owed()` (EXISTS) instead of counting.

Asserted here, on the suite's own Postgres:

  parity        on fixtures covering every edge of each predicate, the
                counts equal an independent reference and the previous
                implementation's query (plus, deliberately, sealed
                bodies: the old count missed `response_enc`, so a fully
                encrypted project reported 0 pages owed and the worker
                never swept them)
  owed          agrees with `pending` on every backlog, both ways
  bounded       on a 20,000-page backlog, `pending()` reads ZERO heap
                tuples of web_addresses per pg_stat_xact_user_tables,
                where the old query read every owed row -- and stays at
                zero under a forced generic plan, which is what the
                literal bounds in PAGE_BACKLOG_SQL are for
  agreement     ASSET_UNFETCHED_SQL names exactly FETCHABLE_KINDS

No cache is involved, so there is no staleness to assert: a sweep
endpoint reports what is left straight after doing the work.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import hashlib  # noqa: E402
import re  # noqa: E402
import time  # noqa: E402

from _pg import connect, emptied_engine, sync_url  # noqa: E402
from sqlalchemy import func, select, text  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import NullPool  # noqa: E402

from app import assetfetch, assetwork  # noqa: E402
from app.models import (  # noqa: E402
    ASSET_UNFETCHED_SQL,
    PAGE_BACKLOG_SQL,
    Project,
    Target,
    TargetShare,
    WebAddress,
    WebAsset,
    WebAssetFile,
)
from app.targetshare import in_project  # noqa: E402

ok = fail = 0


def check(label, cond, got=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label} {got}")
    else:
        fail += 1
        print(f"  FAIL  {label} {got}")


async def old_pending(s, pid):
    """The pre-#529 implementation, verbatim, as the parity reference."""
    a = (await s.execute(select(func.count()).select_from(WebAsset).where(
        WebAsset.project_id == pid, WebAsset.fetched_at.is_(None),
        WebAsset.kind.in_(tuple(assetfetch.FETCHABLE_KINDS))))).scalar_one()
    b = (await s.execute(select(func.count()).select_from(WebAssetFile).where(
        WebAssetFile.project_id == pid,
        WebAssetFile.scanned_at.is_(None)))).scalar_one()
    c = (await s.execute(
        select(func.count()).select_from(WebAddress)
        .join(Target, Target.id == WebAddress.target_id)
        .where(in_project(pid), WebAddress.scanned_at.is_(None),
               WebAddress.status_code >= 200, WebAddress.status_code < 300,
               WebAddress.response.is_not(None)))).scalar_one()
    return {"unfetched": a, "unscanned": b, "unscanned_pages": c}


def page(tid, n, status=200, body="<html>ok</html>", sealed=None,
         scanned=False):
    url = f"https://t{tid}.acme.example/p{n}"
    return WebAddress(
        target_id=tid, url=url,
        url_hash=hashlib.sha256(url.encode()).hexdigest(),
        exchange_hash=hashlib.sha256(f"{tid}{url}{n}".encode()).hexdigest(),
        status_code=status, response=body, response_enc=sealed,
        scanned_at=assetfetch.now() if scanned else None)


print("--- ASSET_UNFETCHED_SQL names exactly the fetchable kinds ---")
kinds = set(re.findall(r"'([a-z]+)'", ASSET_UNFETCHED_SQL))
check("the SQL literal and FETCHABLE_KINDS agree",
      kinds == set(assetfetch.FETCHABLE_KINDS),
      f"{sorted(kinds)} vs {sorted(assetfetch.FETCHABLE_KINDS)}")


async def parity():
    print("\n--- parity with the previous counts, on every predicate edge ---")
    eng = await emptied_engine()
    mk = async_sessionmaker(eng, expire_on_commit=False)
    async with mk() as s:
        s.add_all([Project(code="ACME", name="ACME"),
                   Project(code="FALCON", name="FALCON")])
        await s.flush()
        # ACME holds 1 and 2; FALCON holds 3 and shares it into ACME.
        s.add_all([Target(project_id=1, host="a.acme.example", kind="host"),
                   Target(project_id=1, host="b.acme.example", kind="host"),
                   Target(project_id=2, host="c.acme.example", kind="host")])
        await s.flush()
        s.add(TargetShare(target_id=3, project_id=1))
        rows = [
            page(1, 1), page(1, 2, status=299), page(2, 3, status=201),
            page(3, 4),                       # shared in: counts for both
            page(1, 5, status=300), page(1, 6, status=199),
            page(1, 7, status=404), page(1, 8, status=None),
            page(1, 9, scanned=True), page(1, 10, body=None),
        ]
        s.add_all(rows)
        # Assets: one of each kind, fetched and not; ACME's and FALCON's.
        n = 0
        for pid in (1, 2):
            for kind in ("script", "stylesheet", "other", "image", "font"):
                for fetched in (False, True):
                    n += 1
                    s.add(WebAsset(
                        project_id=pid, kind=kind,
                        url=f"https://cdn.acme.example/{n}",
                        fetched_at=assetfetch.now() if fetched else None))
        await s.flush()
        for aid, pid in (await s.execute(
                select(WebAsset.id, WebAsset.project_id))).all():
            for i, scanned in enumerate((False, True, False)):
                s.add(WebAssetFile(
                    asset_id=aid, project_id=pid, origin="raw",
                    path=f"f{aid}-{i}.js",
                    scanned_at=assetfetch.now() if scanned else None))
        await s.commit()

        for pid, want in ((1, {"unfetched": 3, "unscanned": 20,
                               "unscanned_pages": 4}),
                          (2, {"unfetched": 3, "unscanned": 20,
                               "unscanned_pages": 1})):
            got = await assetwork.pending(s, pid)
            was = await old_pending(s, pid)
            check(f"project {pid}: the counts are the reference numbers",
                  got == want, f"{got} vs {want}")
            check(f"project {pid}: and the same as the previous query",
                  got == was, f"{got} vs {was}")
            todo = await assetwork.owed(s, pid)
            check(f"project {pid}: owed() agrees with pending()",
                  todo == {k: bool(v) for k, v in got.items()}, todo)

        # A body sealed at rest (`response_enc`, plaintext NULL) is owed:
        # `scan_pages` reads it. The old count did not see it.
        s.add(page(1, 11, body=None, sealed="v1:sealed-placeholder"))
        await s.commit()
        got = await assetwork.pending(s, 1)
        was = await old_pending(s, 1)
        check("a sealed body is counted as owed, as scan_pages treats it",
              got["unscanned_pages"] == 5, got)
        check("...which the previous count missed", was["unscanned_pages"] == 4,
              was)

        # Nothing owed anywhere -> owed() says so for each, not just "some".
        s.add(Project(code="EMPTY", name="EMPTY"))
        await s.commit()
        check("an empty project is owed nothing, per backlog",
              await assetwork.owed(s, 3) == {
                  "unfetched": False, "unscanned": False,
                  "unscanned_pages": False})
        check("...and counts zero", await assetwork.pending(s, 3) == {
            "unfetched": 0, "unscanned": 0, "unscanned_pages": 0})
    await eng.dispose()


BACKLOG = 20_000

HEAP = text(
    "SELECT coalesce(sum(seq_tup_read), 0) + coalesce(sum(idx_tup_fetch), 0) "
    "FROM pg_stat_xact_user_tables WHERE relname = 'web_addresses'")


async def measured(fn, pid, generic=False):
    """(result, heap tuples of web_addresses read) for one call.

    A FRESH backend per measurement: since Postgres 15 the xact stats view
    also shows counts a backend has not flushed yet from earlier
    transactions, so a pooled connection would report someone else's
    reads. Parallel workers are switched off because their reads are
    not attributed to the leader's xact stats, which would make the old
    query look cheap.
    """
    eng = create_async_engine(
        "postgresql+asyncpg://" + sync_url().split("://", 1)[1],
        poolclass=NullPool)
    try:
        async with async_sessionmaker(eng)() as s:
            await s.execute(text("SET max_parallel_workers_per_gather = 0"))
            if generic:
                await s.execute(text("SET plan_cache_mode = force_generic_plan"))
            out = await fn(s, pid)
            return out, int((await s.execute(HEAP)).scalar_one())
    finally:
        await eng.dispose()


async def bounded():
    print(f"\n--- a {BACKLOG:,}-page backlog: counted without the heap ---")
    eng = await emptied_engine()
    async with eng.begin() as c:
        await c.execute(text(
            "INSERT INTO projects (code, name, status, slack_delivery,"
            " created_at, updated_at) VALUES ('ACME', 'ACME', 'active',"
            " 'off', now(), now())"))
        await c.execute(text(
            "INSERT INTO targets (project_id, host, kind, hacked,"
            " created_at, updated_at) SELECT 1, 'h' || g || '.acme.example',"
            " 'host', false, now(), now() FROM generate_series(1, 50) g"))
        # Shaped like captured exchanges: a body past the TOAST threshold
        # (out of line) and a ~1.7 KB request kept inline, so the heap is
        # wide -- ~4 rows a page -- as production's is. With a narrow heap
        # a sequential scan is honestly the cheaper plan and the test
        # would be measuring a table nobody has. Hex digests rather than
        # `repeat()` so pglz cannot compress the request back to nothing.
        # Plus a tail of 404s, never read and never counted.
        await c.execute(text(
            "INSERT INTO web_addresses (target_id, url, scheme, path, crawled,"
            " created_at, updated_at, url_hash, exchange_hash, status_code,"
            " request, response) SELECT 1 + g % 50,"
            " 'https://h' || (1 + g % 50) || '.acme.example/p' || g, 'https',"
            " '/p' || g, false, now(), now(), md5('u' || g), md5('e' || g),"
            " CASE WHEN g > :n THEN 404 ELSE 200 END,"
            " (SELECT string_agg(md5(g::text || x::text), '')"
            "  FROM generate_series(1, 55) x),"
            " (SELECT string_agg(md5(x::text || g::text), '')"
            "  FROM generate_series(1, 100) x)"
            " FROM generate_series(1, :n + 5000) g"), {"n": BACKLOG})
    await eng.dispose()
    # The visibility map is what lets an index-only scan skip the heap.
    # Production has autovacuum for this; a just-loaded table has not been
    # vacuumed. One VACUUM straight after the load sometimes leaves every
    # page not-all-visible (a horizon still covering the loading
    # transaction), so repeat until it takes -- and say so if it never
    # does, rather than blame the index for what the VM did.
    with connect() as con:
        for _ in range(30):
            con.execute("VACUUM (ANALYZE) web_addresses")
            vis, pages = con.execute(
                "SELECT relallvisible, relpages FROM pg_class"
                " WHERE relname = 'web_addresses'").fetchone()
            if vis >= pages:
                break
            time.sleep(1)
    check("setup: VACUUM marked the loaded heap all-visible",
          vis >= pages, f"{vis}/{pages} pages")

    was, old_reads = await measured(old_pending, 1)
    got, new_reads = await measured(assetwork.pending, 1)
    check("the large backlog is counted exactly, same as before",
          got["unscanned_pages"] == BACKLOG == was["unscanned_pages"],
          f"{got['unscanned_pages']} vs {was['unscanned_pages']}")
    check("the measurement sees heap reads: the old query read every owed row",
          old_reads >= BACKLOG, f"{old_reads:,} tuples")
    check("pending() reads no heap tuples of web_addresses",
          new_reads == 0, f"{new_reads:,} tuples")
    # asyncpg prepares statements; after five runs Postgres may switch to
    # a generic plan, which cannot use a partial index whose predicate it
    # can only prove for particular parameter values. The bounds are
    # literals so that it can always prove it.
    g, gen_reads = await measured(assetwork.pending, 1, generic=True)
    check("...and none under a forced generic plan either",
          gen_reads == 0 and g == got, f"{gen_reads:,} tuples")
    todo, owed_reads = await measured(assetwork.owed, 1)
    check("owed() answers from the index too",
          todo["unscanned_pages"] is True and owed_reads == 0,
          f"{owed_reads:,} tuples")

    with connect() as con:
        plan = "\n".join(r[0] for r in con.execute(
            "EXPLAIN SELECT count(*) FROM web_addresses WHERE "
            + PAGE_BACKLOG_SQL
            + " AND target_id IN (SELECT id FROM targets"
            " WHERE project_id = 1)").fetchall())
    check("the plan is an index-only scan of the backlog index",
          "Index Only Scan using ix_web_addresses_page_backlog" in plan, plan)


asyncio.run(parity())
asyncio.run(bounded())

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
