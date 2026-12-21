"""The fingerprint / header-index sweep finds its work without walking the project (#527).

`softwarework.run_fingerprints` asked for "the next rows that need work"
with a five-way OR no index could serve, so once it had caught up every
call walked the project's whole primary key to return nothing. It now finds
the row-local half through the partial index `ix_web_addresses_fp_due` and
tracks the rules-revision half per project.

Asserted, not trusted:

  parity     every row the old predicate (`softwarework._due()`) selects is
             processed, and nothing is left due afterwards: a new row, a
             re-captured row, a row never header-indexed, rows on an old
             rules revision, and the rows of a target shared in from a
             project that was never swept.

  once       a rules REVISION bump re-reads every row of the project
             exactly once, then the sweep is bounded again.

  bounded    after catch-up, a sweep reads a number of `web_addresses`
             tuples set by what is due, not by how many exchanges the
             project holds (`pg_stat_user_tables`, counted around the call).

  claiming   FOR UPDATE SKIP LOCKED still holds: a row another transaction
             holds is skipped without waiting and done once released --
             including on the rules walk, which must not declare itself
             complete past a row it skipped.

Runs on the suite's own Postgres (`_pg.emptied_engine`), with a synthetic
ACME estate generated in SQL. `FPSWEEP_ROWS` scales it for a measurement.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402

from _pg import connect, emptied_engine  # noqa: E402
from sqlalchemy import select, text, true  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402

from app import fingerprints  # noqa: E402
from app import softwarework as swk  # noqa: E402
from app.models import Setting, Target, WebAddress  # noqa: E402
from app.targetshare import in_project  # noqa: E402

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
ACME_TARGETS = 200
ACME_ROWS = int(os.environ.get("FPSWEEP_ROWS", "40000"))
FALCON_ROWS = 2000
#: Tuples a caught-up sweep may read: the due rows plus the index's slack.
BOUND = 200

RESPONSE = ("HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n"
            "X-Acme: 1\r\n\r\n<html><title>ACME</title>hello</html>")


async def build(mk):
    """ACME: caught-up exchanges plus a scatter of every kind of due row.

    FALCON is never swept: its rows are all due, and one of its targets is
    shared into ACME later with that history.
    """
    async with mk() as s:
        await s.execute(text(
            "INSERT INTO projects (id, name, code, status, slack_delivery,"
            " created_at, updated_at) VALUES"
            " (1, 'ACME', 'ACME', 'active', 'off', now(), now()),"
            " (2, 'FALCON', 'FALCON', 'active', 'off', now(), now())"))
        await s.execute(text(
            "INSERT INTO targets (id, project_id, host, kind, hacked,"
            " created_at, updated_at)"
            " SELECT i, CASE WHEN i <= CAST(:n AS int) THEN 1 ELSE 2 END,"
            " 'h' || i || '.acme.example', 'host', false, now(), now()"
            " FROM generate_series(1, CAST(:n AS int) + 20) i"), {"n": ACME_TARGETS})
        await s.execute(text(
            "SELECT setval(pg_get_serial_sequence('targets', 'id'), CAST(:n AS int) + 20)"),
            {"n": ACME_TARGETS})
        await s.execute(text("SELECT setval(pg_get_serial_sequence('projects', 'id'), 2)"))
        # Caught up: read by the current rules and header-indexed after the
        # last capture. Then a few of each due shape, by id residue.
        await s.execute(text("""
            INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash,
              scheme, path, crawled, created_at, updated_at, method, truncated,
              has_login, sources, status_code, response,
              fingerprint_rev, fingerprinted_at, headers_indexed_at)
            SELECT t, 'https://h' || t || '.acme.example/p/' || i,
              md5(i::text) || md5('u' || i), md5('x' || i) || md5('y' || i),
              'https', '/p/' || i, false, now() - interval '2 days',
              now() - interval '2 days', 'GET', false, false, 'httpx', 200, :resp,
              CASE WHEN i % 2003 = 0 THEN 'oldrules00000000' ELSE :rev END,
              CASE WHEN i % 1999 = 0 THEN NULL ELSE now() - interval '1 day' END,
              CASE WHEN i % 1997 = 0 THEN NULL ELSE now() - interval '1 day' END
            FROM (SELECT i, CASE WHEN i <= CAST(:a AS int) THEN 1 + i % CAST(:n AS int)
                                 ELSE CAST(:n AS int) + 1 + i % 20 END AS t
                  FROM generate_series(1, CAST(:a AS int) + CAST(:f AS int)) i) g
        """), {"a": ACME_ROWS, "f": FALCON_ROWS, "n": ACME_TARGETS,
               "resp": RESPONSE, "rev": fingerprints.REVISION})
        # Re-captured after it was read: updated_at past both stamps.
        await s.execute(text(
            "UPDATE web_addresses SET updated_at = now() - interval '1 hour'"
            " WHERE id % 1993 = 0 AND id <= :a"), {"a": ACME_ROWS})
        # FALCON was never swept at all.
        await s.execute(text(
            "UPDATE web_addresses SET fingerprint_rev = NULL, fingerprinted_at = NULL,"
            " headers_indexed_at = NULL WHERE id > :a"), {"a": ACME_ROWS})
        await s.commit()
    async with mk() as s:
        await s.execute(text("ANALYZE"))
        await s.commit()


# ------------------------------------------------------------ measuring

_READ = text("SELECT coalesce(seq_tup_read, 0) + coalesce(idx_tup_fetch, 0)"
             " FROM pg_stat_user_tables WHERE relname = 'web_addresses'")


async def _tuples(mk) -> int:
    """Cumulative tuples read from web_addresses by every backend.

    The cumulative view, not `pg_stat_xact_user_tables` as `planscantest`
    uses: the sweep COMMITS each batch, and the per-transaction view starts
    again at every commit. Forced flush + cleared snapshot make it exact;
    nothing else reads the table while the suite measures.
    """
    async with mk() as s:
        await s.execute(text("SELECT pg_stat_force_next_flush()"))
        await s.commit()
    async with mk() as s:
        await s.execute(text("SELECT pg_stat_clear_snapshot()"))
        return int((await s.execute(_READ)).scalar_one())


async def counted(mk, fn):
    """-> (fn's result, tuples read from web_addresses, ms)."""
    before = await _tuples(mk)
    t0 = time.perf_counter()
    got = await fn()
    ms = (time.perf_counter() - t0) * 1000
    return got, await _tuples(mk) - before, ms


async def sweep(mk, pid=ACME, limit=5000):
    async with mk() as s:
        return await swk.run_fingerprints(s, pid, dry_run=False, limit=limit)


async def drain(mk, pid=ACME, limit=5000):
    """Sweep until `more` is False -> (total evaluated, calls)."""
    total = calls = 0
    while True:
        r = await sweep(mk, pid, limit)
        total += r["evaluated"]
        calls += 1
        # A cap scaled to the estate, so a sweep that never says "done"
        # fails the suite instead of hanging it.
        if not r["more"] or calls > (ACME_ROWS + FALCON_ROWS) // limit + 50:
            return total, calls


async def due_ids(mk, pid=ACME) -> set[int]:
    """The oracle: what the old single predicate selects, by full scan."""
    async with mk() as s:
        return set((await s.execute(
            select(WebAddress.id).join(Target, Target.id == WebAddress.target_id)
            .where(in_project(pid), swk._due()))).scalars().all())


async def old_query(mk, pid=ACME):
    """The statement before #527, verbatim in shape: one batch, from id 0."""
    async with mk() as s:
        rows = (await s.execute(
            select(WebAddress.id).join(Target, Target.id == WebAddress.target_id)
            .where(in_project(pid), WebAddress.id > 0, swk._due())
            .order_by(WebAddress.id).limit(swk.BATCH)
            .with_for_update(of=WebAddress, skip_locked=True))).all()
        await s.rollback()
        return rows


async def stamps(mk, ids) -> dict[int, tuple]:
    async with mk() as s:
        return {r[0]: tuple(r[1:]) for r in (await s.execute(
            select(WebAddress.id, WebAddress.fingerprint_rev, WebAddress.fingerprinted_at,
                   WebAddress.headers_indexed_at).where(WebAddress.id.in_(sorted(ids))))).all()}


# ------------------------------------------------------------ sections

async def catch_up(mk, acme_rows):
    print("\n== catch-up: every due row processed, then nothing due")
    owed = await due_ids(mk)
    check("the seed has rows due for every reason", len(owed) >= 60, f"{len(owed)} due")
    seen_before = await stamps(mk, owed)
    (total, calls), n, ms = await counted(mk, lambda: drain(mk))
    check("first pass evaluated exactly the due rows", total == len(owed),
          f"{total} evaluated, {len(owed)} due, {calls} calls")
    after = await stamps(mk, owed)
    check("...every one was re-stamped",
          all(after[i] != seen_before[i] and after[i][0] == fingerprints.REVISION
              and after[i][1] is not None and after[i][2] is not None for i in owed))
    check("...and nothing is due afterwards", not await due_ids(mk))
    async with mk() as s:
        rec = await s.get(Setting, swk._rules_key(ACME))
    check("the completed revision is recorded for the project",
          rec is not None and rec.value == fingerprints.REVISION)
    print(f"  INFO  catch-up: {n} tuples, {ms:.0f} ms over {calls} calls")


async def steady(mk, acme_rows):
    print("\n== steady state: bounded")
    rows, n_old, ms_old = await counted(mk, lambda: old_query(mk))
    check("(the old statement, caught up, walks the whole project to find nothing)",
          not rows and n_old >= acme_rows, f"{n_old} tuples, {acme_rows} rows")
    r, n, ms = await counted(mk, lambda: sweep(mk))
    check("a caught-up sweep has nothing to do", r["evaluated"] == 0 and not r["more"], str(r["evaluated"]))
    check("...and reads a bounded number of tuples", n <= BOUND,
          f"{n} tuples of {acme_rows} rows, {ms:.0f} ms")
    print(f"  INFO  steady sweep: {n} tuples, {ms:.0f} ms"
          f" (old statement, one call: {n_old} tuples, {ms_old:.0f} ms)")
    # A process restart: the recorded revision means no walk.
    swk.forget_sweep()
    r, n, ms = await counted(mk, lambda: sweep(mk))
    check("after a restart the recorded revision is trusted -- no walk",
          r["evaluated"] == 0 and n <= BOUND, f"{n} tuples, {ms:.0f} ms")
    async with mk() as s:
        owed = (select(WebAddress.id)
                .where(WebAddress.target_id == Target.id, swk.FP_DUE_ROWS)
                .limit(5000).lateral("owed"))
        q = select(owed.c.id).select_from(Target).join(owed, true()) \
            .where(in_project(ACME)).limit(5000)
        plan = "\n".join(x[0] for x in (await s.execute(
            text("EXPLAIN (ANALYZE, BUFFERS) " + str(q.compile(
                compile_kwargs={"literal_binds": True}))))).all())
    check("the partial index is what the planner reaches for",
          "ix_web_addresses_fp_due" in plan, plan.splitlines()[0])


async def changes(mk, acme_rows):
    print("\n== a new row, a re-captured row, a row never header-indexed")
    async with mk() as s:
        new_id = (await s.execute(text(
            "INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash, scheme,"
            " path, crawled, created_at, updated_at, method, truncated, has_login,"
            " sources, status_code, response) VALUES (3, 'https://h3.acme.example/new',"
            " md5('new') || md5('new'), md5('nx') || md5('ny'), 'https', '/new', false,"
            " now(), now(), 'GET', false, false, 'httpx', 200, :r) RETURNING id"),
            {"r": RESPONSE})).scalar_one()
        upd = (await s.execute(text(
            "UPDATE web_addresses SET updated_at = fingerprinted_at + interval '1 second'"
            " WHERE id = 1000 RETURNING id"))).scalar_one()
        hdr = (await s.execute(text(
            "UPDATE web_addresses SET headers_indexed_at = NULL WHERE id = 2000"
            " RETURNING id"))).scalar_one()
        await s.commit()
    want = {new_id, upd, hdr}
    check("the oracle agrees these three are due", await due_ids(mk) == want)
    r, n, ms = await counted(mk, lambda: sweep(mk))
    check("the sweep evaluated exactly those three", r["evaluated"] == 3, str(r["evaluated"]))
    check("...nothing is due afterwards", not await due_ids(mk))
    check("...reading tuples bounded by them, not the project", n <= BOUND,
          f"{n} tuples of {acme_rows}, {ms:.0f} ms")
    async with mk() as s:
        hdrs = (await s.execute(text(
            "SELECT count(*) FROM web_response_headers WHERE web_address_id = :i"),
            {"i": hdr})).scalar_one()
    check("...and the header-only row was header-indexed", hdrs > 0, str(hdrs))


async def revision_bump(mk, acme_rows):
    print("\n== a rules REVISION bump re-reads everything once")
    old = fingerprints.REVISION
    fingerprints.REVISION = "acmebump00000001"
    try:
        async with mk() as s:
            everything = (await s.execute(text(
                "SELECT count(*) FROM web_addresses w JOIN targets t ON t.id = w.target_id"
                " WHERE t.project_id = 1"))).scalar_one()
        (total, calls), n, ms = await counted(mk, lambda: drain(mk, limit=5000))
        check("every exchange of the project was evaluated exactly once",
              total == everything, f"{total} evaluated of {everything}, {calls} calls")
        check("...none is left on the old revision", not await due_ids(mk))
        print(f"  INFO  revision walk: {n} tuples, {ms:.0f} ms over {calls} calls")
        r, n, ms = await counted(mk, lambda: sweep(mk))
        check("...after which the sweep is bounded again",
              r["evaluated"] == 0 and n <= BOUND, f"{n} tuples, {ms:.0f} ms")
        async with mk() as s:
            rec = await s.get(Setting, swk._rules_key(ACME))
        check("...and the new revision is recorded", rec.value == "acmebump00000001")
    finally:
        fingerprints.REVISION = old
    # Back on the real revision: that is a bump too, and drains once more.
    await drain(mk)


async def rollback_mid_walk(mk):
    print("\n== a revision rolled back before its walk finished")
    old = fingerprints.REVISION
    fingerprints.REVISION = "acmebump00000003"
    try:
        r = await sweep(mk, limit=1000)
        check("a partial walk on the new revision", r["evaluated"] == 1000 and r["more"])
    finally:
        fingerprints.REVISION = old
    check("rows it wrote are owed again under the old revision", len(await due_ids(mk)) == 1000)
    swk.forget_sweep()                      # a restart, as a rollback is
    await drain(mk)
    check("...and the old revision's walk re-reads them", not await due_ids(mk))


async def skip_locked(mk, acme_rows):
    print("\n== SKIP LOCKED claiming")
    async with mk() as s:
        await s.execute(text(
            "UPDATE web_addresses SET fingerprinted_at = NULL WHERE id IN (500, 501)"))
        await s.commit()
    con = connect(autocommit=False)
    try:
        con.execute("SELECT id FROM web_addresses WHERE id = 500 FOR UPDATE")
        t0 = time.perf_counter()
        r = await sweep(mk)
        waited = time.perf_counter() - t0
        check("a row another transaction holds is skipped, not waited on",
              r["evaluated"] == 1 and waited < 5, f"{r['evaluated']} evaluated, {waited:.1f}s")
        check("...the other one was done", await due_ids(mk) == {500})
    finally:
        con.rollback()
        con.close()
    r = await sweep(mk)
    check("...and the held one is done once released",
          r["evaluated"] == 1 and not await due_ids(mk))

    # The rules walk passes a held row; it must not call itself complete.
    old = fingerprints.REVISION
    fingerprints.REVISION = "acmebump00000002"
    con = connect(autocommit=False)
    try:
        con.execute("SELECT id FROM web_addresses WHERE id = 7 FOR UPDATE")
        # One call: it walks to the end, finds the held row still on the old
        # rules, and parks the cursor before it rather than finishing.
        r = await sweep(mk, limit=acme_rows + 10_000)
        check("...and says there is more", r["more"])
        check("a rules walk that skipped a held row is not recorded complete",
              not swk._state[ACME].rules_done)
    finally:
        con.rollback()
        con.close()
    try:
        total, _ = await drain(mk)
        check("...once released the row is read and the walk completes",
              total == 1 and swk._state[ACME].rules_done and not await due_ids(mk),
              f"{total} evaluated")
    finally:
        fingerprints.REVISION = old
    await drain(mk)


async def shared_in(mk):
    print("\n== a target shared in from a project never swept")
    await sweep(mk)                         # ACME's target set as of now
    tid = ACME_TARGETS + 5
    async with mk() as s:
        # Rows that are clean but on an old revision -- due ONLY for their
        # rules, so the partial index cannot see them.
        await s.execute(text(
            "UPDATE web_addresses SET fingerprint_rev = 'oldrules00000000',"
            " fingerprinted_at = updated_at + interval '1 minute',"
            " headers_indexed_at = updated_at + interval '1 minute'"
            " WHERE target_id = :t"), {"t": tid})
        await s.execute(text(
            "INSERT INTO target_shares (target_id, project_id, created_at, updated_at)"
            " VALUES (:t, 1, now(), now())"), {"t": tid})
        await s.commit()
    owed = await due_ids(mk)
    check("the shared target's rows are due for ACME", len(owed) > 0, f"{len(owed)}")
    r, n, ms = await counted(mk, lambda: sweep(mk))
    check("the next sweep reads them", r["evaluated"] == len(owed),
          f"{r['evaluated']} of {len(owed)}")
    check("...nothing is due afterwards", not await due_ids(mk))
    check("...reading that target, not the project", n <= len(owed) + BOUND,
          f"{n} tuples, {ms:.0f} ms")


async def other_project_untouched(mk):
    print("\n== FALCON is not ACME's work")
    left = await due_ids(mk, FALCON)
    check("FALCON's own rows are still due (ACME never claims them)", len(left) > 0,
          f"{len(left)}")
    total, _ = await drain(mk, FALCON)
    check("...and FALCON's own sweep does them", total == len(left)
          and not await due_ids(mk, FALCON), f"{total} of {len(left)}")


async def main():
    eng = await emptied_engine()
    url = eng.url
    await eng.dispose()
    # Serial plans, so the counted reads are this backend's and exact.
    eng = create_async_engine(url, connect_args={
        "server_settings": {"max_parallel_workers_per_gather": "0"}})
    mk = async_sessionmaker(eng, expire_on_commit=False)
    swk.forget_sweep()
    await build(mk)
    async with mk() as s:
        acme_rows = (await s.execute(text(
            "SELECT count(*) FROM web_addresses w JOIN targets t"
            " ON t.id = w.target_id WHERE t.project_id = 1"))).scalar_one()
    await catch_up(mk, acme_rows)
    await steady(mk, acme_rows)
    await changes(mk, acme_rows)
    await revision_bump(mk, acme_rows)
    await rollback_mid_walk(mk)
    await skip_locked(mk, acme_rows)
    await shared_in(mk)
    await other_project_untouched(mk)
    await eng.dispose()
    swk.forget_sweep()


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
