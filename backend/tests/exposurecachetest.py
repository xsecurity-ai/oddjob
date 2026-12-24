"""The software exposure ranking is cached per project, and never silently stale (#538).

`GET /api/software/exposure` re-ran the whole rollup on every request: every
detection-bearing exchange in the project read and parsed, every product's
CVEs matched, and only then `search` / `min_priority` / `include_noise` /
`limit` applied. On a large engagement that was ~146k rows per call. The
ranked base is now cached per project (`softwareexposure._base`); this
suite asserts the properties that make that safe:

  parity        the cached answer is exactly the uncached one, for every
                combination of the four filters;
  invalidation  each change the issue lists -- a new exchange with a tech
                label, a fingerprint written WITHOUT moving `updated_at`, a
                service product/version change, a dossier added or edited,
                a target shared in or out, a feed sync, a named web asset --
                is seen on the very next read; a change the ranking cannot
                see (a plain exchange, another project's row) is not a miss;
                the TTL and the LRU bound hold;
  bounded       a repeat read with nothing changed does not run the full web
                pass: counted in `web_addresses` tuples with
                `pg_stat_xact_user_tables`, as `inventoryscantest` does;
  single flight concurrent misses for one project run one full pass.

Runs on the suite's own Postgres (`_pg.emptied_engine`), with a synthetic ACME
estate generated in SQL. `EXPCACHE_ROWS` scales it for a measurement.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import gc  # noqa: E402
import itertools  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402
from datetime import timedelta  # noqa: E402

from _pg import emptied_engine  # noqa: E402
from sqlalchemy import select, text  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker  # noqa: E402

from app import dossiercache  # noqa: E402
from app import software as sw  # noqa: E402
from app import softwareexposure as sx  # noqa: E402
from app.models import KnownSoftware, Project  # noqa: E402
from app.routers.software import software_exposure  # noqa: E402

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
ACME_TARGETS = 300
ROWS = int(os.environ.get("EXPCACHE_ROWS", "30000"))
#: The long synthetic dossier set for the loop-hold check (#545).
DOSSIERS = int(os.environ.get("EXPCACHE_DOSSIERS", "300"))
DEPLOYMENTS_EACH = 60

INSERT = text(
    "INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash, scheme,"
    " path, crawled, created_at, updated_at, method, truncated, has_login, sources,"
    " status_code, tech, extra)"
    " VALUES (:t, :u, md5(:u) || md5(:u), md5(:u || random()::text) || md5(:u),"
    " 'https', '/', false, :at, :at, 'GET', false, false, 'httpx', 200, :tech, :extra)")


def fp_extra(product, version):
    """`extra` as the fingerprint sweep writes it (`softwarework.plan`)."""
    return json.dumps({"fingerprints": {"rules": "r", "matches": [{
        "rule": "acme-rule", "tier": "strong", "product": product,
        "version": version, "label": f"{product}:{version}", "label_added": True,
        "evidence": [{"field": "body", "matcher": "acme", "snippet": "acme"}]}]}})


W = "cpe:2.3:a:{}:{}:*:*:*:*:*:*:*:*"


async def build(mk):
    """ACME holds 300 targets and the exchanges; FALCON holds 100 more.

    Every tenth exchange carries a technology label, every 37th a
    fingerprint detection, the rest nothing the ranking reads. Services
    give Apache httpd and OpenSSH a version and CVEs to match, so the
    ranking has priorities to filter on. History is two days old.
    """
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
            " FROM generate_series(1, CAST(:n AS int) + 100) i"), {"n": ACME_TARGETS})
        await s.execute(text("SELECT setval(pg_get_serial_sequence('targets', 'id'),"
                             " CAST(:n AS int) + 100)"), {"n": ACME_TARGETS})
        await s.execute(text("SELECT setval(pg_get_serial_sequence('projects', 'id'), 2)"))
        await s.execute(text(
            "INSERT INTO services (target_id, port, protocol, state, name, product, version,"
            " method, created_at, updated_at)"
            " SELECT i, CASE WHEN i % 3 = 0 THEN 22 ELSE 443 END, 'tcp', 'open',"
            " CASE WHEN i % 3 = 0 THEN 'ssh' ELSE 'https' END,"
            " CASE WHEN i % 3 = 0 THEN 'OpenSSH' WHEN i % 3 = 1 THEN 'Apache httpd'"
            "      ELSE 'nginx' END,"
            " CASE WHEN i % 3 = 0 THEN '7.4' WHEN i % 3 = 1 THEN '2.4.' || (40 + i % 12)"
            "      ELSE NULL END, 'probed', now() - interval '2 days', now() - interval '2 days'"
            " FROM generate_series(1, CAST(:n AS int) + 100) i"), {"n": ACME_TARGETS})
        # (`\\:` because a bare `:1` inside text() is a bind parameter.)
        await s.execute(text("""
            INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash,
              scheme, path, crawled, created_at, updated_at, method, truncated,
              has_login, sources, status_code, tech, extra)
            SELECT t, 'https://h' || t || '.acme.example/p/' || i,
              md5(i::text) || md5('u' || i), md5('x' || i) || md5('y' || i),
              'https', '/p/' || i, false, now() - interval '2 days',
              now() - interval '2 days', 'GET', false, false, 'httpx', 200,
              CASE WHEN i % 10 = 0
                   THEN '["prod' || (i % 300) || '\\:1.' || (i % 4) || '", "Label ' || (i % 50) || '"]'
                   END,
              CASE WHEN i % 37 = 0
                   THEN '{"fingerprints": {"rules": "r", "matches": [{"rule": "acme-rule",'
                        || ' "tier": "strong", "product": "fp' || (i % 120) || '",'
                        || ' "version": "2.' || (i % 3) || '", "label": "fp' || (i % 120)
                        || '\\:2.' || (i % 3) || '", "label_added": true}]}}'
                   WHEN i % 41 = 0 THEN '{"favicon": "acme"}'
                   END
            FROM (SELECT i, 1 + i % CAST(:n AS int) AS t FROM generate_series(1, CAST(:a AS int)) i) g
        """), {"a": ROWS, "n": ACME_TARGETS})
        for cid, vendor, product, cvss, rng, kev in (
                ("CVE-2099-2001", "apache", "http_server", 9.8, {"ee": "2.4.50"}, True),
                ("CVE-2099-2002", "apache", "http_server", 7.5, {"si": "2.4.45", "ee": "2.4.52"},
                 False),
                ("CVE-2099-2003", "openbsd", "openssh", 5.3, {"ee": "7.5"}, False)):
            await s.execute(text(
                "INSERT INTO cve_records (id, cvss_score, cpes, cpe_ranges, products, kev,"
                " summary) VALUES (:id, :cvss, :cpes, :ranges, :products, :kev, 'Test')"),
                {"id": cid, "cvss": cvss, "cpes": json.dumps([W.format(vendor, product)]),
                 "ranges": json.dumps([{"c": W.format(vendor, product), "v": True, **rng}]),
                 "products": f"{vendor} {product}".replace("_", " "), "kev": kev})
        await s.commit()
    # Dossiers, as the import makes them, so rows link back to Intel.
    async with mk() as s:
        await sw.import_inventory(s, ACME, full=True)
    async with mk() as s:
        await s.execute(text("ANALYZE"))
        await s.commit()


async def counted(s, coro):
    """-> (result, tuples this transaction read from web_addresses, ms)."""
    q = text("SELECT coalesce(seq_tup_read, 0) + coalesce(idx_tup_fetch, 0)"
             " FROM pg_stat_xact_user_tables WHERE relname = 'web_addresses'")
    await s.execute(text("SET LOCAL max_parallel_workers_per_gather = 0"))
    before = (await s.execute(q)).scalar_one()
    t0 = time.perf_counter()
    got = await coro
    ms = (time.perf_counter() - t0) * 1000
    after = (await s.execute(q)).scalar_one()
    return got, after - before, ms


async def read(mk, pid=ACME, **kw):
    async with mk() as s:
        return await sx.exposure(s, pid, **kw)


async def read_counted(mk, pid=ACME):
    async with mk() as s:
        got, n, ms = await counted(s, sx.exposure(s, pid, include_noise=True))
        await s.commit()
    return got, n, ms


def body(out):
    """The answer minus the fields that say how it was served."""
    return {k: v for k, v in out.items() if k not in ("cached", "computed_at")}


def keys(out):
    return {i["key"] for i in out["items"]}


async def parity_section(mk):
    print("--- parity: cached == uncached, every filter combination ---")
    async with mk() as s:
        pr = await s.get(Project, ACME)
    searches = ("", "apache", "h7.acme", "prod1", "nothing-matches-this")
    priorities = (0, 5, 45, 100)
    noise = (False, True)
    limits = (1, 3, 500)
    combos = list(itertools.product(searches, priorities, noise, limits))
    bad = []
    hits = 0
    for search, pri, inc, lim in combos:
        kw = {"project": "ACME", "min_priority": pri, "include_noise": inc,
              "search": search, "limit": lim}
        sx.forget_exposure()
        async with mk() as s:
            cold = await software_exposure(**kw, pr=pr, session=s)
        async with mk() as s:
            warm = await software_exposure(**kw, pr=pr, session=s)
        hits += warm["cached"]
        if cold["cached"] or body(cold) != body(warm):
            bad.append(kw)
    check(f"{len(combos)} filter combinations: the cached answer is the uncached one",
          not bad, bad[:3])
    check("...and the second read of each was served from cache", hits == len(combos),
          f"{hits}/{len(combos)}")
    full = await read(mk, include_noise=True)
    check("the estate ranks something with a priority, so the filters are tested",
          any(i["priority"] >= 45 for i in full["items"])
          and any(i["noise"] for i in full["items"]) and len(full["items"]) > 50,
          f"{len(full['items'])} groups")
    check("the response says when the ranking was read and how stale it may be",
          full["computed_at"] and full["max_staleness_s"] == sx.CACHE_TTL_S)


async def bounded_section(mk):
    print("--- bounded: a repeat read does not run the full web pass ---")
    sx.forget_exposure()
    before = sx.computes
    cold, n_cold, ms_cold = await read_counted(mk)
    warm, n_warm, ms_warm = await read_counted(mk)
    check("the first read runs the full pass", not cold["cached"]
          and sx.computes == before + 1 and n_cold >= ROWS // 10,
          f"{n_cold} web tuples")
    check("the second read is served from cache and reads (almost) no exchanges",
          warm["cached"] and sx.computes == before + 1 and n_warm < 50,
          f"{n_warm} web tuples")
    check("...with the same answer", body(cold) == body(warm))
    print(f"  INFO  {ROWS} exchanges: first read {ms_cold:.0f} ms ({n_cold} web tuples),"
          f" cached read {ms_warm:.0f} ms ({n_warm} web tuples)")
    async with mk() as s:
        plan = "\n".join(r[0] for r in (await s.execute(text(
            "EXPLAIN SELECT id FROM web_addresses"
            " WHERE GREATEST(updated_at, fingerprinted_at) > now() - interval '2 minutes'"
        ))).all())
    check("the change probe is an index range read", "ix_web_addresses_changed" in plan,
          plan.splitlines()[0])


async def change(mk, sql, params=None):
    async with mk() as s:
        for stmt in ([sql] if isinstance(sql, str) else sql):
            await s.execute(text(stmt), params or {})
        await s.commit()


async def invalidation_section(mk):
    print("--- invalidation: each change is on the next read ---")
    # With no skew margin, a hit before each change proves the miss after it
    # is THAT change, not the margin. The margin itself is tested below.
    skew = sx._SKEW
    sx._SKEW = timedelta(0)
    interval = sx.REBUILD_INTERVAL_S
    sx.REBUILD_INTERVAL_S = 0.0

    async def warm():
        await read(mk)
        await sx.settle()  # a stale first read's background rebuild lands
        out = await read(mk, include_noise=True)
        return out["cached"], out

    async def case(label, do, seen):
        hit, before = await warm()
        await do()
        after = await read(mk, include_noise=True)
        check(f"{label}: seen on the next read", hit and not after["cached"]
              and not after["stale"] and seen(before, after),
              f"warm hit={hit} cached={after['cached']}")

    async def scase(label, do, seen):
        # A scanner write (#545): the next read is served the held ranking
        # at once, marked stale, and starts one background rebuild (the
        # interval is 0 in this section); once that lands, the change is in.
        hit, before = await warm()
        await do()
        n = sx.computes
        stale = await read(mk, include_noise=True)
        await sx.settle()
        after = await read(mk, include_noise=True)
        check(f"{label}: served stale at once, then seen after one background rebuild",
              hit and stale["cached"] and stale["stale"] and not after["stale"]
              and sx.computes == n + 1 and seen(before, after),
              f"warm hit={hit} stale={stale['stale']} passes={sx.computes - n}")

    await scase("a new exchange with a tech label",
               lambda: _insert(mk, 3, "https://h3.acme.example/zeta",
                               tech='["Zetaserver:9.1"]'),
               lambda b, a: not any("zetaserver" in k for k in keys(b))
               and any("zetaserver" in k for k in keys(a)))

    await scase("a fingerprint written WITHOUT moving updated_at",
               lambda: change(mk, "UPDATE web_addresses SET extra = :e,"
                                  " fingerprinted_at = now() WHERE id = 1",
                              {"e": fp_extra("omegaportal", "3.3")}),
               lambda b, a: not any("omegaportal" in k for k in keys(b))
               and any("omegaportal" in k for k in keys(a)))

    await scase("a service's version change",
               lambda: change(mk, "UPDATE services SET version = '2.4.99',"
                                  " updated_at = now() WHERE target_id = 1 AND port = 443"),
               lambda b, a: not any(k.endswith("@2.4.99") for k in keys(b))
               and any(k.endswith("@2.4.99") for k in keys(a)))

    await scase("a service's product change",
               lambda: change(mk, "UPDATE services SET product = 'Kappa Gateway',"
                                  " version = '1.0', updated_at = now()"
                                  " WHERE target_id = 4 AND port = 443"),
               lambda b, a: any("kappa" in k for k in keys(a))
               and not any("kappa" in k for k in keys(b)))

    async def new_dossier():
        doc = sw.Dossier(name="Gamma Console", deployments=[sw.Deployment(
            id="dep-gamma", endpoint="h5.acme.example:9443/tcp")])
        async with mk() as s:
            s.add(KnownSoftware(project_id=ACME, name=doc.name,
                                name_key=sw.name_key(doc.name),
                                document=doc.model_dump_json()))
            await s.commit()
    await case("a dossier registered", new_dossier,
               lambda b, a: any("gamma" in k for k in keys(a))
               and not any("gamma" in k for k in keys(b)))

    await case("a dossier edited (revision moves)",
               lambda: change(mk, "UPDATE known_software SET revision = revision + 1"
                                  " WHERE name = 'Gamma Console'"),
               lambda b, a: True)

    # FALCON's target 350 runs a product nothing in ACME does.
    await change(mk, "UPDATE services SET product = 'Delta Server', version = '5.0',"
                     " updated_at = now() - interval '1 day' WHERE target_id = 350")
    await case("a target shared in",
               lambda: change(mk, "INSERT INTO target_shares (target_id, project_id,"
                                  " created_at, updated_at) VALUES (350, 1, now(), now())"),
               lambda b, a: not any("delta" in k for k in keys(b))
               and any("delta" in k for k in keys(a)))
    await case("a target shared out again",
               lambda: change(mk, "DELETE FROM target_shares WHERE target_id = 350"),
               lambda b, a: any("delta" in k for k in keys(b))
               and not any("delta" in k for k in keys(a)))

    await case("a target renamed",
               lambda: change(mk, "UPDATE targets SET host = 'renamed.acme.example'"
                                  " WHERE id = 2"),
               lambda b, a: any("renamed.acme.example" in i["hosts"] for i in a["items"]))

    await case("a CVE feed sync",
               lambda: change(mk, "INSERT INTO feed_state (source, last_success_at, records,"
                                  " running) VALUES ('nvd', now(), 3, false)"
                                  " ON CONFLICT (source) DO UPDATE"
                                  " SET last_success_at = now()"),
               lambda b, a: a["feeds"]["feeds"]["nvd"]["synced"] is not None)

    await scase("a named web asset",
               lambda: change(mk, "INSERT INTO web_assets (project_id, url, kind, name, version,"
                                  " created_at, updated_at) VALUES (1,"
                                  " 'https://h6.acme.example/js/iota-4.2.0.js', 'script', 'iotajs', '4.2.0',"
                                  " now(), now())"),
               lambda b, a: any("iotajs" in k for k in keys(a)))

    print("--- ...and what the ranking cannot see is not a miss ---")
    for label, do in (
            ("a plain exchange with no detection",
             lambda: _insert(mk, 7, "https://h7.acme.example/plain")),
            ("another project's detection-bearing exchange",
             lambda: _insert(mk, 360, "https://h360.acme.example/x", tech='["Other:1.0"]')),
            ("a service with no product",
             lambda: change(mk, "INSERT INTO services (target_id, port, protocol, state,"
                                " created_at, updated_at) VALUES (8, 8081, 'tcp', 'open',"
                                " now(), now())"))):
        hit, _ = await warm()
        await do()
        after = await read(mk, include_noise=True)
        check(f"{label}: still a hit", hit and after["cached"] and not after["stale"])

    print("--- the bounds: TTL, skew margin, LRU ---")
    hit, _ = await warm()
    sx._cache[ACME].expires = 0
    after = await read(mk)
    check("an entry past its TTL is rebuilt, whatever the checks say",
          hit and not after["cached"])

    sx._SKEW = skew
    # Let every write above fall out of the margin, then a row a slow writer
    # stamped BEFORE the entry's clock but committed after it.
    await asyncio.sleep(skew.total_seconds() + 0.5)
    hit, out = await warm()
    async with mk() as s:
        clock = (await s.execute(text("SELECT statement_timestamp()"))).scalar_one()
    await _insert(mk, 9, "https://h9.acme.example/late", tech='["Lateserver:2.0"]',
                  at=clock - timedelta(seconds=skew.total_seconds() - 2))
    after = await read(mk, include_noise=True)
    stale = after["stale"]
    await sx.settle()
    after = await read(mk, include_noise=True)
    check("a row stamped inside the skew margin before the entry, committed after, is seen",
          hit and stale and any("lateserver" in k for k in keys(after)))
    sx.REBUILD_INTERVAL_S = interval

    # No background rebuild may land in the middle of this: one started by
    # the reads above (the late row stays inside the skew margin, so they
    # can read stale) would re-insert ACME after FALCON evicted it.
    await sx.settle()
    interval = sx.REBUILD_INTERVAL_S
    sx.REBUILD_INTERVAL_S = 1e9
    limit = sx.CACHE_PROJECTS
    sx.CACHE_PROJECTS = 1
    await read(mk, ACME)
    await read(mk, FALCON)
    await sx.settle()
    sx.REBUILD_INTERVAL_S = interval
    check("at most CACHE_PROJECTS projects are held, least recently read evicted",
          list(sx._cache) == [FALCON])
    sx.CACHE_PROJECTS = limit


async def _insert(mk, target, url, tech=None, extra=None, at=None):
    async with mk() as s:
        if at is None:
            at = (await s.execute(text("SELECT statement_timestamp()"))).scalar_one()
        await s.execute(INSERT, {"t": target, "u": url, "tech": tech, "extra": extra,
                                 "at": at})
        await s.commit()


async def concurrency_section(mk):
    print("--- single flight: concurrent misses compute once ---")
    sx.forget_exposure()
    before = sx.computes
    outs = await asyncio.gather(*[read(mk, include_noise=True) for _ in range(6)])
    check("six concurrent cold reads ran one full pass", sx.computes == before + 1,
          f"{sx.computes - before} passes")
    check("...and all six got the same answer",
          all(body(o) == body(outs[0]) for o in outs))
    check("...one computed it, the others shared it",
          sum(not o["cached"] for o in outs) == 1)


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


async def swr_section(mk):
    print("--- stale while revalidating: scans writing do not force a pass per read ---")
    await sx.settle()
    sx.forget_exposure()
    t = time.perf_counter()
    first = await read(mk, include_noise=True)
    cold_ms = (time.perf_counter() - t) * 1000
    check("the first build for a project is inline", not first["cached"] and not first["stale"])
    interval = sx.REBUILD_INTERVAL_S
    sx.REBUILD_INTERVAL_S = 1.0
    window = 3.5
    n = sx.computes
    stale_ms = []
    end = time.monotonic() + window
    i = 0
    while time.monotonic() < end:
        i += 1
        # A Ghost writing detection-bearing exchanges continuously.
        await _insert(mk, 1 + i % 50, f"https://h{i}.acme.example/swr/{i}",
                      tech=f'["Swrprod{i}:1.{i}"]')
        t = time.perf_counter()
        out = await read(mk, include_noise=True)
        if out["stale"]:
            stale_ms.append((time.perf_counter() - t) * 1000)
        await asyncio.sleep(0.05)
    await sx.settle()
    passes = sx.computes - n
    check(f"{i} reads under continuous writes over {window}s ran at most one pass per"
          f" {sx.REBUILD_INTERVAL_S:.0f}s interval", 1 <= passes <= int(window) + 1,
          f"{passes} passes")
    # Not a timing ratio: a stale read 103 ms against a 276 ms pass failed
    # `max < pass / 3` on a loaded CI runner. What matters is that a stale
    # read never WAITS on a pass, so prove that structurally: hold the
    # project's rebuild lock -- what an inline or background pass holds for
    # its whole length -- and the stale read must still come back.
    print(f"  INFO  stale read max {max(stale_ms or [0]):.0f} ms vs pass {cold_ms:.0f} ms")
    await _insert(mk, 2, "https://h2.acme.example/swr/held", tech='["Swrheld:1.0"]')
    async with sx._lock(ACME):
        try:
            held = await asyncio.wait_for(read(mk, include_noise=True), 30)
        except TimeoutError:
            held = None
    check("stale reads return without waiting for a pass (rebuild lock held throughout)",
          stale_ms and held is not None and held["stale"] and held["cached"],
          "timed out waiting on the lock" if held is None else f"stale={held['stale']}")
    await sx.settle()
    latest = await read(mk, include_noise=True)
    check("the answer catches up: a write from early in the window is in the ranking",
          any("swrprod1@" in k for k in keys(latest)))
    check("computed_at is the served pass's own clock",
          latest["computed_at"] >= first["computed_at"])
    sx.REBUILD_INTERVAL_S = interval

    print("--- a large dossier set does not hold the loop during a rebuild ---")
    docs = []
    for p in range(DOSSIERS):
        docs.append(sw.Dossier(name=f"Bulk Product {p}", deployments=[sw.Deployment(
            id=f"D-{k}", endpoint=f"https://h{1 + (p * 31 + k) % ACME_TARGETS}.acme.example:{8000 + k}/")
            for k in range(DEPLOYMENTS_EACH)]))
    async with mk() as s:
        for d in docs:
            s.add(KnownSoftware(project_id=ACME, name=d.name, name_key=sw.name_key(d.name),
                                document=d.model_dump_json()))
        await s.commit()
    # Measure the code, not this harness's heap: everything the sections
    # above left behind (tens of thousands of rows of parity answers) would
    # otherwise make each full GC pass a 50-100 ms pause of its own, which
    # no slicing can split. `freeze` moves it out of the collector's reach
    # for the measurement only.
    gc.collect()
    gc.freeze()
    for label in ("cold (every dossier parsed)", "rebuild (dossiers already parsed)"):
        sx.forget_exposure()
        if label.startswith("cold"):
            dossiercache.forget()
        lag = Lag()
        ticker = asyncio.get_running_loop().create_task(lag.run())
        await asyncio.sleep(0.02)
        t = time.perf_counter()
        out = await read(mk, include_noise=True)
        wall = (time.perf_counter() - t) * 1000
        await asyncio.sleep(0.02)
        ticker.cancel()
        check(f"{DOSSIERS} dossiers x {DEPLOYMENTS_EACH} deployments, {label}:"
              f" no stretch holds the loop past 100 ms", lag.max < 0.1,
              f"max hold {lag.max * 1000:.0f} ms, pass {wall:.0f} ms")
    gc.unfreeze()
    check("...and every bulk dossier is ranked",
          sum(1 for i in out["items"] if i["product"].startswith("Bulk Product")) == DOSSIERS)


async def main():
    eng = await emptied_engine()
    mk = async_sessionmaker(eng, expire_on_commit=False)
    sx.session_factory = mk  # background rebuilds use the suite's database
    sx.forget_exposure()
    sw.forget_observations()
    await build(mk)
    if os.environ.get("EXPCACHE_MEASURE") == "1":
        # Measurement only, for a large EXPCACHE_ROWS: parity runs ~160
        # cold passes, which at a million exchanges is the better part of
        # an hour and proves nothing the default size does not.
        await bounded_section(mk)
    else:
        await parity_section(mk)
        await bounded_section(mk)
        await concurrency_section(mk)
        await invalidation_section(mk)
        await swr_section(mk)
    async with mk() as s:
        assert (await s.scalar(select(Project.code).where(Project.id == ACME))) == "ACME"
    await eng.dispose()
    sx.forget_exposure()
    sw.forget_observations()


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
