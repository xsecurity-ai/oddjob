"""known_hosts and the Known Software import stop re-reading every exchange (#520).

After #517 the planners' reads were incremental, and two project-wide
`web_addresses` reads were left: `roots.known_hosts` (a DISTINCT over every
exchange's authority, asked by the standing-orders cycle and the domain
views) and the software observations read behind `import_inventory` (every
exchange carrying a technology label or a detection, each refresh). On a
large engagement each was ~1.2-1.5 s inside Postgres, dozens of times every
15 minutes.

Two properties, each asserted rather than trusted:

  parity     the answers are exactly what the old full reads gave: the same
             host set (including URLs with `?`/`#` straight after the
             authority, and malformed netlocs), and the same dossier
             evidence -- after the cases an incremental read can get wrong:
             a fingerprint label written without moving `updated_at`, a
             re-import changing an old row, a slow transaction committing an
             OLD timestamp after a newer read, a target shared in with its
             history, and a dossier somebody deleted.

  bounded    after warm-up, a call reads a number of `web_addresses` tuples
             set by what changed, not by how many exchanges the project
             holds. Measured with `pg_stat_xact_user_tables`, as
             `planscantest` does.

Runs on the suite's own Postgres (`_pg.emptied_engine`), with a synthetic
ACME estate generated in SQL. `INVSCAN_ROWS` scales it for a measurement.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

from _pg import emptied_engine  # noqa: E402
from sqlalchemy import func, select, text  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker  # noqa: E402

from app import software as sw  # noqa: E402
from app import webtargets as wt  # noqa: E402
from app.hosts import dns_subject  # noqa: E402
from app.models import KnownSoftware, Target, TargetShare, WebAddress  # noqa: E402
from app.roots import known_hosts, names_in  # noqa: E402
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
ACME_ROWS = int(os.environ.get("INVSCAN_ROWS", "60000"))
FALCON_ROWS = 10_000

# One exchange, in SQL. Timestamps are parameters so a test can stamp one in
# the past, as a slow writer would.
INSERT = text(
    "INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash, scheme,"
    " path, crawled, created_at, updated_at, method, truncated, has_login, sources,"
    " status_code, tech, extra)"
    " VALUES (:t, :u, md5(:u) || md5(:u), md5(:u || random()::text) || md5(:u),"
    " 'https', '/', false, now() - make_interval(secs => :ago),"
    " now() - make_interval(secs => :ago), 'GET', false, false, 'httpx', 200,"
    " :tech, :extra)")


def row(t, u, tech=None, extra=None, ago=0):
    return {"t": t, "u": u, "tech": tech, "extra": extra, "ago": ago}


def fp_extra(product, version):
    """`extra` as the fingerprint sweep writes it (`softwarework.plan`)."""
    return json.dumps({"fingerprints": {"rules": "r", "matches": [{
        "rule": "acme-rule", "tier": "strong", "product": product,
        "version": version, "label": f"{product}:{version}", "label_added": True,
        "evidence": [{"field": "body", "matcher": "acme", "snippet": "acme"}]}]}})


async def build(mk):
    """Two projects, a few hundred targets, tens of thousands of exchanges.

    Every tenth exchange carries a technology label and every 37th a
    fingerprint detection -- the rows the observations read selects. URL
    shapes vary on purpose for known_hosts: an explicit port, a `?` or `#`
    straight after the authority, upper case, userinfo, an IPv6 literal, a
    malformed (unclosed) one, and a URL with no `//` at all. History is two
    days old, as an estate's is: an unsettled read bounds its re-read by
    age, and rows all stamped this second would make that bound the table.
    """
    async with mk() as s:
        await s.execute(text(
            "INSERT INTO projects (id, name, code, status, slack_delivery,"
            " created_at, updated_at) VALUES"
            " (1, 'ACME', 'ACME', 'active', 'off', now(), now()),"
            " (2, 'FALCON', 'FALCON', 'active', 'off', now(), now())"))
        # Targets, with alternate names and an nmap SAN blob on some, so the
        # targets half of known_hosts has something to say too.
        await s.execute(text(
            "INSERT INTO targets (id, project_id, host, kind, hacked, hostnames,"
            " extra, created_at, updated_at)"
            " SELECT i, CASE WHEN i <= CAST(:n AS int) THEN 1 ELSE 2 END,"
            " 'h' || i || '.acme.example', CASE WHEN i % 50 = 0 THEN 'cloud'"
            " ELSE 'host' END,"
            " false,"
            " CASE WHEN i % 9 = 0 THEN '[\"alt' || i || '.acme.example\"]' END,"
            " CASE WHEN i % 17 = 0 THEN '{\"hostscripts\": {\"ssl-cert\":"
            " \"Subject Alternative Name: DNS:san' || i || '.acme.example\"}}' END,"
            " now(), now() FROM generate_series(1, CAST(:n AS int) + 100) i"),
            {"n": ACME_TARGETS})
        await s.execute(text(
            "SELECT setval(pg_get_serial_sequence('targets', 'id'),"
            " CAST(:n AS int) + 100)"), {"n": ACME_TARGETS})
        await s.execute(text(
            "SELECT setval(pg_get_serial_sequence('projects', 'id'), 2)"))
        # (`\\:` because a bare `:8443` inside text() is a bind parameter.)
        await s.execute(text("""
            INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash,
              scheme, path, crawled, created_at, updated_at, method, truncated,
              has_login, sources, status_code, tech, extra)
            SELECT t,
              CASE WHEN i % 997 = 0 THEN 'http://[2001:db8::' || (i % 7) || '?x=/p/' || i
                   WHEN i % 991 = 0 THEN 'mailto:ops' || i || '@acme.example'
                   WHEN i % 89 = 0 THEN 'https://Q' || (i % 13) || '.acme.example?id=' || i || '/x'
                   WHEN i % 83 = 0 THEN 'https://f' || (i % 11) || '.acme.example#frag/' || i
                   WHEN i % 79 = 0 THEN 'https://user@u' || (i % 5) || '.acme.example\\:8443?q=' || i
                   WHEN i % 73 = 0 THEN 'http://[2001:db8::' || (i % 9) || ']\\:8080/p/' || i
                   ELSE 'https://h' || t || '.acme.example'
                        || CASE WHEN i % 7 = 0 THEN '\\:8443' ELSE '' END
                        || '/p/' || i END,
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
# `known_hosts` as it was before #520, verbatim in what it asked the
# database: the targets' names, and a DISTINCT over every exchange's
# authority. Kept here as the oracle the new code must agree with.

async def old_known_hosts(session, project_id):
    out: set[str] = set()
    rows = (await session.execute(
        select(Target.host, Target.hostnames, Target.extra, Target.kind)
        .where(in_project(project_id)))).all()
    for host, names_json, extra_json, kind in rows:
        if host and dns_subject(kind):
            out.add(host.lower())
        for blob, key in ((names_json, None), (extra_json, "hostscripts")):
            if not blob:
                continue
            try:
                data = json.loads(blob)
            except (TypeError, ValueError):
                continue
            if isinstance(data, list):
                out.update(str(x).lower() for x in data if x)
            elif isinstance(data, dict) and key:
                for script_out in data.get(key, {}).values() if isinstance(
                        data.get(key), dict) else []:
                    out.update(names_in(str(script_out)))
        if extra_json:
            try:
                ex = json.loads(extra_json)
            except (TypeError, ValueError):
                ex = {}
            if isinstance(ex, dict):
                for v in ex.values():
                    if isinstance(v, dict):
                        for vv in v.values():
                            if isinstance(vv, str):
                                out.update(names_in(vv))
    prefix = func.substring(WebAddress.url, "^[^/]*//[^/?#]*")
    urls = (await session.execute(
        select(prefix).join(Target, Target.id == WebAddress.target_id)
        .where(in_project(project_id)).distinct())).scalars().all()
    for u in urls:
        if not u:
            continue
        try:
            h = (urlsplit(u).hostname or "").lower()
        except ValueError:
            continue
        if h:
            out.add(h)
    return sorted(x for x in out if x and "." in x)


async def counted(s, coro):
    """-> (result, tuples this transaction read from web_addresses, ms).

    `pg_stat_xact_user_tables` is this backend's own, current-transaction
    view, so it is exact and needs no flush. Parallel workers report their
    reads elsewhere, so the session is kept serial for an honest count."""
    q = text("SELECT coalesce(seq_tup_read, 0) + coalesce(idx_tup_fetch, 0)"
             " FROM pg_stat_xact_user_tables WHERE relname = 'web_addresses'")
    await s.execute(text("SET LOCAL max_parallel_workers_per_gather = 0"))
    before = (await s.execute(q)).scalar_one()
    t0 = time.perf_counter()
    got = await coro
    ms = (time.perf_counter() - t0) * 1000
    after = (await s.execute(q)).scalar_one()
    return got, after - before, ms


async def evidence(mk, pid=ACME):
    """{product name key: {evidence id}} -- what the dossiers hold."""
    async with mk() as s:
        out = {}
        for key, doc in (await s.execute(
                select(KnownSoftware.name_key, KnownSoftware.document)
                .where(KnownSoftware.project_id == pid))).all():
            out[key] = {e["id"] for e in json.loads(doc).get("evidence", [])}
        return out


async def imported(mk, full=False, pid=ACME):
    """One import, counted. The import commits, which would end the
    transaction `counted` measures, so its commits are made flushes for the
    length of the call and the one real commit comes after."""
    async with mk() as s:
        real = s.commit
        s.commit = s.flush
        try:
            got, n, ms = await counted(s, sw.import_inventory(s, pid, full=full))
        finally:
            s.commit = real
        await s.commit()
    return got, n, ms


async def nothing_left(mk, label):
    """Parity, the strong form: a FULL read -- the old function -- finds
    nothing the incremental imports have not already merged. A full read is
    then the explicit path, so the next incremental starts over from it."""
    got, _, _ = await imported(mk, full=True)
    check(f"{label}: a full read finds nothing the incremental ones missed",
          got["observations"] == 0, got)


async def hosts_section(mk, acme_rows):
    print("--- known_hosts: the first call is a full read, and agrees ---")
    async with mk() as s:
        want, n_old, ms_old = await counted(s, old_known_hosts(s, ACME))
    async with mk() as s:
        got, n, ms = await counted(s, known_hosts(s, ACME))
        await s.commit()
    check("the same host set as the old query", got == want,
          f"{len(got)} vs {len(want)} hosts")
    check("there is something to compare", len(got) > ACME_TARGETS)
    check("a `?` straight after the authority still yields the host",
          {"q3.acme.example"} <= set(got))
    check("a `#` straight after the authority still yields the host",
          {"f4.acme.example"} <= set(got))
    check("userinfo and an explicit port are not part of the host",
          {"u2.acme.example"} <= set(got))
    # The one prefix where the two regexes differ AND urlsplit raises: an
    # unclosed `[` followed by `?`. Both spellings must raise, or one side
    # would contribute a host the other skips.
    for url in ("http://[2001:db8::3?x=/p/1", "https://h.acme.example?a=[/b",
                "https://h.acme.example#[x/y", "https://[2001:db8::1]?q=]/z"):
        both = []
        for pfx in (url.split("/", 3)[0] + "//" + url.split("/", 3)[2],
                    url.split("/", 3)[0] + "//"
                    + url.split("/", 3)[2].split("?")[0].split("#")[0]):
            try:
                both.append(urlsplit(pfx).hostname)
            except ValueError:
                both.append(ValueError)
        check(f"both prefix spellings agree on {url!r}", both[0] == both[1], both)
    check("the first read reads the project (sanity: the counter counts)",
          n >= acme_rows, f"{n} tuples, {acme_rows} rows")
    print(f"  INFO  old known_hosts: {n_old} tuples, {ms_old:.0f} ms;"
          f" first (full) read: {n} tuples, {ms:.0f} ms")

    print("--- known_hosts: after warm-up a call reads only what is new ---")
    worst = 0
    for step in range(3):
        async with mk() as w:
            for j in range(100):
                await w.execute(INSERT, row(1 + j % ACME_TARGETS,
                                            f"https://n{step}-{j}.acme.example?z=1/a"))
            await w.commit()
        async with mk() as s:
            got, n, ms = await counted(s, known_hosts(s, ACME))
            await s.commit()
        async with mk() as s:
            want = await old_known_hosts(s, ACME)
        check(f"call {step}: parity with the old query", got == want,
              f"{len(got)} hosts")
        check(f"call {step}: new hosts behind a `?` are found",
              {f"n{step}-5.acme.example"} <= set(got))
        check(f"call {step}: tuples read are bounded by what is new",
              n <= 400, f"{n} tuples of {acme_rows}, {ms:.0f} ms")
        worst = max(worst, n)
    async with mk() as s:
        _, n, ms = await counted(s, known_hosts(s, ACME))
        await s.commit()
    print(f"  INFO  warm known_hosts with nothing new: {n} tuples, {ms:.0f} ms"
          f" (old: {n_old} tuples, {ms_old:.0f} ms)")

    print("--- known_hosts: a target shared in brings its history ---")
    async with mk() as s:
        s.add(TargetShare(project_id=ACME, target_id=ACME_TARGETS + 7))
        await s.commit()
    async with mk() as s:
        got = await known_hosts(s, ACME)
        await s.commit()
    async with mk() as s:
        want = await old_known_hosts(s, ACME)
    check("parity after a share", got == want and
          {f"h{ACME_TARGETS + 7}.acme.example"} <= set(got))
    async with mk() as s:
        await s.execute(text("DELETE FROM target_shares"))
        await s.commit()
    async with mk() as s:
        got = await known_hosts(s, ACME)
        await s.commit()
    async with mk() as s:
        want = await old_known_hosts(s, ACME)
    check("parity after the share is withdrawn", got == want)


async def software_section(mk, acme_rows):
    print("--- import_inventory: the first import is the full read ---")
    got, n, ms_full = await imported(mk)
    check("the first import merges what is there", got["observations"] > 500, got)
    check("the first import reads the project's labelled rows (sanity)",
          n >= acme_rows // 10, f"{n} tuples")
    print(f"  INFO  full observations read: {n} tuples, {ms_full:.0f} ms")
    await nothing_left(mk, "after the first import")

    print("--- after warm-up an import reads only what changed ---")
    # Two empty refreshes: the first after a full read cannot have settled
    # (it reads back `_OBS_INFLIGHT_MAX`), the second has.
    for _ in range(2):
        got, n, ms = await imported(mk)
    check("a refresh with nothing new merges nothing", got["observations"] == 0, got)
    # What it does re-read is the last `_CLOCK_SKEW` of churn: the few
    # hundred rows the known_hosts section just wrote. Not the 60,000.
    check("...and reads only recent churn", n <= 1000, f"{n} tuples, {ms:.0f} ms")
    print(f"  INFO  warm observations read, nothing new: {n} tuples, {ms:.0f} ms"
          f" (full: {ms_full:.0f} ms)")

    async with mk() as w:
        for j in range(100):
            await w.execute(INSERT, row(1 + j % ACME_TARGETS,
                                        f"https://new{j}.acme.example/",
                                        tech=json.dumps([f"newprod{j % 7}:3.{j}"])))
        await w.commit()
    got, n, ms = await imported(mk)
    check("new labelled exchanges are merged", got["observations"] == 100, got)
    check("tuples read are bounded by what changed", n <= 1000,
          f"{n} tuples of {acme_rows}, {ms:.0f} ms")

    print("--- a fingerprint label written without moving updated_at ---")
    # As `softwarework._WRITE` does: `updated_at` set to what it was,
    # `fingerprinted_at` stamped now.
    async with mk() as w:
        await w.execute(text(
            "UPDATE web_addresses SET extra = :x, fingerprinted_at = now(),"
            " updated_at = updated_at WHERE id IN (SELECT id FROM web_addresses"
            " WHERE target_id = 3 AND tech IS NULL AND extra IS NULL"
            " ORDER BY id LIMIT 5)"), {"x": fp_extra("acme-sweep", "9.1")})
        await w.commit()
    got, n, _ = await imported(mk)
    check("the sweep's label is merged", got["observations"] == 5, got)
    check("...bounded", n <= 1000, f"{n} tuples")

    print("--- a re-import changing an old exchange ---")
    async with mk() as w:
        await w.execute(text(
            "UPDATE web_addresses SET tech = '[\"reimported:4.2\"]',"
            " updated_at = now() WHERE id IN (SELECT id FROM web_addresses"
            " WHERE target_id = 4 ORDER BY id LIMIT 3)"))
        await w.commit()
    got, _, _ = await imported(mk)
    check("the changed old rows are merged", got["observations"] == 3, got)
    await nothing_left(mk, "after inserts, a sweep and a re-import")
    for _ in range(2):
        await imported(mk)

    print("--- a slow transaction commits an OLD timestamp after newer reads ---")
    # The settle is what is under test, so the clock-skew margin -- which on
    # its own would hide a transaction shorter than it -- is taken away.
    skew = sw._CLOCK_SKEW
    sw._CLOCK_SKEW = sw.timedelta(0)
    try:
        async with mk() as slow:
            # Stamped when it starts, as an import's rows are, and committed
            # after three imports have read past that moment. A mark set to
            # "the last read's time" would put this row behind it for ever.
            await slow.execute(INSERT, row(5, "https://late.acme.example/x",
                                           tech='["latecomer:1.0"]'))
            await slow.flush()
            for _ in range(3):
                await asyncio.sleep(0.05)
                got, _, _ = await imported(mk)
            check("not visible while it is uncommitted", got["observations"] == 0, got)
            await slow.commit()
        got, _, _ = await imported(mk)
        check("merged once it commits, though newer reads came before it",
              got["observations"] == 1, got)
    finally:
        sw._CLOCK_SKEW = skew

    print("--- a target shared in with its history ---")
    async with mk() as s:
        s.add(TargetShare(project_id=ACME, target_id=ACME_TARGETS + 11))
        await s.commit()
    async with mk() as s:
        shared = (await s.execute(text(
            "SELECT count(*) FROM web_addresses WHERE target_id = :t"
            " AND tech IS NOT NULL"), {"t": ACME_TARGETS + 11})).scalar_one()
    got, n, _ = await imported(mk)
    check("the shared target's old exchanges are merged",
          got["observations"] > 0 and shared > 0, f"{got}, {shared} labelled rows")
    check("...reading that target, not the project", n <= 2000, f"{n} tuples")
    await nothing_left(mk, "after a share")

    print("--- a dossier somebody deleted forces the full read ---")
    async with mk() as s:
        await s.execute(text(
            "DELETE FROM known_software WHERE project_id = 1 AND id ="
            " (SELECT min(id) FROM known_software WHERE project_id = 1)"))
        await s.commit()
    got, n, _ = await imported(mk)
    check("its evidence comes back, as a full read would bring it",
          got["created"] == 1 and got["observations"] > 0, got)
    check("...because that read WAS full", n >= acme_rows // 10, f"{n} tuples")

    print("--- the whole sequence equals one full import from nothing ---")
    have = await evidence(mk)
    async with mk() as s:
        await s.execute(text("DELETE FROM known_software"))
        await s.commit()
    sw.forget_observations()
    await imported(mk, full=True)
    want = await evidence(mk)
    check("the same products, each with the same evidence",
          have == want, f"{len(have)} vs {len(want)} products,"
          f" {sum(map(len, have.values()))} vs {sum(map(len, want.values()))} evidence")

    async with mk() as s:
        plan = "\n".join(r[0] for r in (await s.execute(text(
            "EXPLAIN SELECT id FROM web_addresses"
            " WHERE GREATEST(updated_at, fingerprinted_at) > now() - interval '5 minutes'"
            ))).all())
    check("the expression index is what the planner reaches for",
          "ix_web_addresses_changed" in plan, plan.splitlines()[0])


async def main():
    eng = await emptied_engine()
    mk = async_sessionmaker(eng, expire_on_commit=False)
    wt.invalidate_discoverable()
    sw.forget_observations()
    await build(mk)
    async with mk() as s:
        acme_rows = (await s.execute(text(
            "SELECT count(*) FROM web_addresses w JOIN targets t"
            " ON t.id = w.target_id WHERE t.project_id = 1"))).scalar_one()
    await hosts_section(mk, acme_rows)
    await software_section(mk, acme_rows)
    await eng.dispose()
    wt.invalidate_discoverable()
    sw.forget_observations()


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
