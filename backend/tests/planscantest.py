"""The planners stop re-reading every web exchange of a project (#516).

`webtargets.discoverable` and `webtargets.crawl_seeds` back the
standing-orders snapshot and every Ghost's /probe-pending poll. Both used
to read EVERY `web_addresses` row of the project each time -- ~1.4M rows,
seconds of database time, several times a minute -- to arrive at a few
thousand origins and a few thousand seeds that had barely changed.

Two properties, each asserted rather than trusted:

  parity     the answers are exactly what the old full reads gave --
             including after the awkward cases an incremental index can
             get wrong: a transaction that commits an OLDER id after a
             newer one was read, a target shared in with its history, a
             rename, a delete, a merge moving exchanges, a table reset.

  bounded    after the first read, a refresh touches only the rows added
             since, and `crawl_seeds` only content discovery's rows -- so
             the cost of a cycle no longer grows with the exchange count.
             Measured with `pg_stat_xact_user_tables`, the tuples THIS
             transaction read from `web_addresses`, not with a clock.

Runs on the suite's own Postgres (`_pg.emptied_engine`), with a synthetic
ACME estate generated in SQL.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402

from _pg import emptied_engine  # noqa: E402
from sqlalchemy import and_, func, or_, select, text  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker  # noqa: E402

from app import webtargets as wt  # noqa: E402
from app.models import Service, Target, TargetShare, WebAddress  # noqa: E402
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
ACME_TARGETS = 400
ACME_ROWS = 60_000
FALCON_ROWS = 15_000

# One exchange, in SQL. `:t` target, `:u` url, `:src` sources.
INSERT = text(
    "INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash, scheme,"
    " path, crawled, created_at, updated_at, method, truncated, has_login, sources,"
    " status_code, response)"
    " VALUES (:t, :u, md5(:u) || md5(:u), md5(:u || random()::text) || md5(:u),"
    " 'https', '/', false, now(), now(), 'GET', false, false, :src, :st, :resp)")


def row(t, u, src="katana", st=200, resp="<html></html>"):
    return {"t": t, "u": u, "src": src, "st": st, "resp": resp}


async def build(mk):
    """A synthetic estate: two projects, a few hundred targets, tens of
    thousands of exchanges each with a spread of authorities, and a
    sprinkling of content-discovery rows of every status the seeds care
    about. Generated in SQL so the suite stays quick."""
    async with mk() as s:
        await s.execute(text(
            "INSERT INTO projects (id, name, code, status, slack_delivery,"
            " created_at, updated_at) VALUES"
            " (1, 'ACME', 'ACME', 'active', 'off', now(), now()),"
            " (2, 'FALCON', 'FALCON', 'active', 'off', now(), now())"))
        await s.execute(text(
            "INSERT INTO targets (id, project_id, host, kind, hacked, created_at,"
            " updated_at) SELECT i, CASE WHEN i <= CAST(:n AS int) THEN 1 ELSE 2 END,"
            " 'h' || i || '.acme.example', 'host', false, now(), now()"
            " FROM generate_series(1, CAST(:n AS int) + 100) i"), {"n": ACME_TARGETS})
        await s.execute(text(
            "SELECT setval(pg_get_serial_sequence('targets', 'id'),"
            " CAST(:n AS int) + 100)"),
            {"n": ACME_TARGETS})
        await s.execute(text(
            "SELECT setval(pg_get_serial_sequence('projects', 'id'), 2)"))
        # Open web services on a slice of the targets: the derived half.
        await s.execute(text(
            "INSERT INTO services (target_id, port, protocol, state, name,"
            " created_at, updated_at) SELECT i, 443, 'tcp', 'open', 'https',"
            " now(), now() FROM generate_series(1, CAST(:n AS int) + 100, 3) i"),
            {"n": ACME_TARGETS})
        # Exchanges. Authorities vary on purpose: the default port spelled
        # out (`:443`, one origin but a different prefix), 8443, and a
        # few shared names recorded under two targets.
        # (`\\:` because a bare `:8443` inside text() is a bind parameter.)
        # Created two days ago, as an estate's history is: a read that
        # cannot settle bounds its re-read by age (`_INFLIGHT_MAX`), and
        # rows all created this second would make that bound the table.
        await s.execute(text("""
            INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash,
              scheme, path, crawled, created_at, updated_at, method, truncated,
              has_login, sources, status_code, content_type, response)
            SELECT t,
              CASE WHEN i % 97 = 0 THEN 'https://shared' || (i % 5) || '.acme.example/'
                   ELSE 'https://h' || t || '.acme.example'
                        || CASE WHEN i % 7 = 0 THEN '\\:8443'
                                WHEN i % 13 = 0 THEN '\\:443' ELSE '' END END
                || '/p/' || i || CASE WHEN i % 11 = 0 THEN '.png' ELSE '' END,
              md5(i::text) || md5('u' || i), md5('x' || i) || md5('y' || i),
              'https', '/p/' || i, false, now() - interval '2 days', now(),
              'GET', false, false,
              CASE WHEN i % 31 = 0 THEN 'gobuster'
                   WHEN i % 31 = 1 THEN 'httpx,gobuster'
                   ELSE 'katana' END,
              CASE WHEN i % 31 IN (0, 1) THEN (ARRAY[200, 401, 403, 404])[1 + (i / 31) % 4]
                   ELSE 200 END,
              CASE WHEN i % 29 = 0 THEN 'image/png' ELSE 'text/html' END,
              CASE WHEN i % 31 IN (0, 1) AND (i / 31) % 2 = 1 THEN NULL
                   ELSE '<html>' || i || '</html>' END
            FROM (SELECT i, CASE WHEN i <= CAST(:a AS int) THEN 1 + i % CAST(:n AS int)
                                 ELSE CAST(:n AS int) + 1 + i % 100 END AS t
                  FROM generate_series(1, CAST(:a AS int) + CAST(:f AS int)) i) g
        """), {"a": ACME_ROWS, "f": FALCON_ROWS, "n": ACME_TARGETS})
        await s.commit()
    async with mk() as s:
        await s.execute(text("ANALYZE"))
        await s.commit()


# ------------------------------------------------------------ references
#
# The OLD functions, verbatim in what they asked the database: a full
# read of the project's exchanges every time. Kept here as the oracle the
# new code must agree with, so a later change to either side is caught.

async def old_discoverable(s, pid):
    out: dict[str, list[str]] = {}

    def add(origin, host):
        seen = out.setdefault(origin, [])
        if host and host not in seen:
            seen.append(host)

    for host, port, name, tunnel in (await s.execute(
            select(Target.host, Service.port, Service.name, Service.tunnel)
            .join(Service, Service.target_id == Target.id)
            .where(in_project(pid), Service.state == "open",
                   wt.web_service_clause()))).all():
        if host and (u := wt.derive_url(host, int(port), name, tunnel)) \
                and (o := wt.origin_of(u)):
            add(o, host)
    prefix = func.substring(WebAddress.url, "^[^/]*//[^/]*")
    for url, host in (await s.execute(
            select(prefix, Target.host)
            .join(Target, Target.id == WebAddress.target_id)
            .where(in_project(pid)).distinct()
            .order_by(prefix, Target.host))).all():
        if url and (o := wt.origin_of(url)):
            add(o, host)
    return out


async def old_seed_rows(s, pid):
    """crawl_seeds' query as it was: the ILIKE a bound parameter."""
    return (await s.execute(
        select(WebAddress.url)
        .join(Target, Target.id == WebAddress.target_id)
        .where(in_project(pid),
               WebAddress.sources.ilike("%gobuster%"),
               or_(WebAddress.status_code.in_(wt.CRAWLABLE_STATUS),
                   and_(WebAddress.status_code.in_(wt.PACKET_STATUS),
                        WebAddress.response_enc.is_(None),
                        or_(WebAddress.response.is_(None),
                            WebAddress.response == ""))),
               or_(WebAddress.content_type.is_(None),
                   and_(*(~WebAddress.content_type.ilike(f"{t}%")
                          for t in wt.NOT_CRAWLABLE_TYPES)))))).scalars().all()


# Membership is asked as set algebra (`{x} <= set(got)`), not `x in got`:
# the answers are exact keys, and a literal URL on the left of `in` reads
# to static analysis like a substring check on a URL.


def norm(m):
    """Hosts as a set: the new code orders them by Python's string order
    where the old one used the database collation (see `discoverable`)."""
    return {o: sorted(h) for o, h in m.items()}


async def counted(s, coro):
    """-> (result, tuples this transaction read from web_addresses).

    `pg_stat_xact_user_tables` is this backend's own, current-transaction
    view, so it is exact and needs no flush. Parallel workers report their
    reads elsewhere, so the session is kept serial for an honest count."""
    q = text("SELECT coalesce(seq_tup_read, 0) + coalesce(idx_tup_fetch, 0)"
             " FROM pg_stat_xact_user_tables WHERE relname = 'web_addresses'")
    await s.execute(text("SET LOCAL max_parallel_workers_per_gather = 0"))
    before = (await s.execute(q)).scalar_one()
    got = await coro
    after = (await s.execute(q)).scalar_one()
    return got, after - before


async def fresh(mk, pid=ACME):
    """A refresh of the map (the index kept), counted, then the oracle."""
    async with mk() as s:
        wt.invalidate_discoverable(pid)
        got, n = await counted(s, wt.discoverable(s, pid))
        await s.commit()
    async with mk() as s:
        want = await old_discoverable(s, pid)
    return got, n, want


async def main():
    eng = await emptied_engine()
    mk = async_sessionmaker(eng, expire_on_commit=False)
    wt.invalidate_discoverable()
    await build(mk)
    async with mk() as s:
        acme_rows = (await s.execute(text(
            "SELECT count(*) FROM web_addresses w JOIN targets t"
            " ON t.id = w.target_id WHERE t.project_id = 1"))).scalar_one()
        gob_rows = (await s.execute(text(
            "SELECT count(*) FROM web_addresses"
            " WHERE sources ILIKE '%gobuster%'"))).scalar_one()

    print("--- the first read is the full read, and agrees with the old one ---")
    got, n, want = await fresh(mk)
    check("the same origins and hosts as the old full read",
          norm(got) == norm(want), f"{len(got)} vs {len(want)} origins")
    check("an explicit :443 collapses onto its origin",
          {"https://h13.acme.example/"} <= set(got)
          and not any(o.endswith(":443/") for o in got))
    check("a name recorded under several targets keeps every host",
          len(got.get("https://shared0.acme.example/", [])) > 1,
          got.get("https://shared0.acme.example/", [])[:3])
    check("the first read reads the project (sanity: the counter counts)",
          n >= acme_rows, f"{n} tuples, {acme_rows} rows")

    print("--- after it, a refresh reads only what is new ---")
    for step in range(3):
        async with mk() as w:
            for j in range(100):
                await w.execute(INSERT, row(1 + j % ACME_TARGETS,
                                            f"https://n{step}-{j}.acme.example/a"))
            await w.commit()
        got, n, want = await fresh(mk)
        check(f"refresh {step}: parity with the full read",
              norm(got) == norm(want), f"{len(got)} origins")
        # 100 new rows; a refresh may re-read the rows of the previous one
        # until it settles, so a few hundred at most -- against 60,000.
        check(f"refresh {step}: tuples read are bounded by what is new",
              n <= 400, f"{n} tuples of {acme_rows}")

    print("--- a transaction commits an OLDER id after a newer one was read ---")
    async with mk() as slow, mk() as w:
        await slow.execute(INSERT, row(5, "https://late.acme.example:9000/x"))
        await slow.flush()
        for j in range(20):
            await w.execute(INSERT, row(6, f"https://after{j}.acme.example/"))
        await w.commit()
        got, _, _ = await fresh(mk)
        check("not visible while it is uncommitted",
              not {"https://late.acme.example:9000/"} & set(got))
        # The hard case for the watermark: a FIRST read made while that
        # transaction is open cannot settle, so its watermark is still 0.
        # Without the age bound the next refresh would re-read the whole
        # project; with it, only rows created in the last `_INFLIGHT_MAX`.
        wt._rec.pop(ACME, None)
        got, n, _ = await fresh(mk)
        check("(a first read again, so the watermark starts from nothing)",
              n >= acme_rows, f"{n} tuples")
        got, n, _ = await fresh(mk)
        # Bounded by what was CREATED recently -- the ~320 rows this test
        # has inserted, walked once to find the age floor and once to
        # read them -- not by the 60,000 the project holds.
        check("an open transaction does not make the next refresh re-read the table",
              n <= 1000, f"{n} tuples of {acme_rows}")
        await slow.commit()
    got, n, want = await fresh(mk)
    check("seen once it commits, though newer ids were read before it",
          {"https://late.acme.example:9000/"} <= set(got), f"{n} tuples")
    check("and parity holds", norm(got) == norm(want))

    print("--- membership and names come from the targets, not the index ---")
    async with mk() as s:
        s.add(TargetShare(project_id=ACME, target_id=ACME_TARGETS + 7))
        await s.execute(text("UPDATE targets SET host = 'renamed.acme.example'"
                             " WHERE id = 9"))
        await s.execute(text("DELETE FROM targets WHERE id = 10"))
        await s.commit()
    got, n, want = await fresh(mk)
    check("a target shared in brings its whole history, rename and delete hold",
          norm(got) == norm(want), f"{n} tuples")
    check("...the shared target's own origin is there",
          {f"https://h{ACME_TARGETS + 7}.acme.example/"} <= set(got))
    check("...the old name of the renamed target is not",
          not {"h9.acme.example"} & {h for hs in got.values() for h in hs})

    print("--- a merge moves exchanges without new ids ---")
    async with mk() as s:
        await s.execute(text("UPDATE web_addresses SET target_id = 12"
                             " WHERE target_id = 11"))
        await s.execute(text("DELETE FROM targets WHERE id = 11"))
        await s.commit()
    got, _, want = await fresh(mk)
    hosts = set(got.get("https://h11.acme.example/", []))
    check("without being told, the survivor does not yet carry the moved origin"
          " (why merge.py calls forget_targets)", not {"h12.acme.example"} & hosts,
          hosts)
    wt.forget_targets([12])
    got, n, want = await fresh(mk)
    check("forget_targets: the survivor is re-read and parity holds",
          norm(got) == norm(want), f"{n} tuples")

    # And the real thing: `merge.merge` registers the forget for after its
    # caller's commit, so a refresh during the merge cannot mark the
    # survivor read while the move is still invisible.
    from app.merge import merge
    async with mk() as s:
        src = await s.get(Target, 13)
        dst = await s.get(Target, 14)
        await merge(s, src, dst, "planscantest")
        await s.commit()
    got, n, want = await fresh(mk)
    check("a real merge: the survivor carries the moved origin, parity holds",
          {"h14.acme.example"} <= set(got.get("https://h13.acme.example/", []))
          and norm(got) == norm(want), f"{n} tuples")

    print("--- a reset table is noticed, not trusted ---")
    async with mk() as s:
        await s.execute(text("DELETE FROM web_addresses"))
        await s.execute(text(
            "SELECT setval(pg_get_serial_sequence('web_addresses', 'id'), 1, false)"))
        for j in range(30):
            await s.execute(INSERT, row(20 + j, f"https://reset{j}.acme.example/"))
        await s.commit()
    got, _, want = await fresh(mk)
    check("after a sequence reset the index starts again, parity holds",
          norm(got) == norm(want) and {"https://reset3.acme.example/"} <= set(got),
          f"{len(got)} origins")

    # Rebuild the estate for the seeds half: the reset above emptied it.
    await eng.dispose()
    eng = await emptied_engine()
    mk = async_sessionmaker(eng, expire_on_commit=False)
    wt.invalidate_discoverable()
    await build(mk)

    print("--- crawl_seeds reads only content discovery's rows ---")
    async with mk() as s:
        got, n = await counted(s, wt.crawl_seeds(s, ACME))
        await s.commit()
    async with mk() as s:
        want = wt.group_seeds(await old_seed_rows(s, ACME), set())
    check("the same seeds as the old query", got == want,
          f"{len(got)} origins, {sum(map(len, got.values()))} seeds")
    check("there is something to compare",
          sum(map(len, got.values())) > 50)
    # The partial index holds every project's gobuster rows; a few tuples
    # over that are the catalogue's own bookkeeping, not exchanges.
    check("tuples read are content discovery's rows, not the project's",
          n <= gob_rows + 20, f"{n} tuples; {gob_rows} gobuster rows of {acme_rows}")
    async with mk() as s:
        plan = "\n".join(r[0] for r in (await s.execute(text(
            "EXPLAIN SELECT url FROM web_addresses JOIN targets"
            " ON targets.id = web_addresses.target_id"
            " WHERE targets.project_id = 1 AND web_addresses."
            + "sources ILIKE '%gobuster%'"))).all())
    check("the partial index is what the planner reaches for",
          "ix_web_addresses_gobuster" in plan, plan.splitlines()[0])

    await eng.dispose()
    wt.invalidate_discoverable()


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
