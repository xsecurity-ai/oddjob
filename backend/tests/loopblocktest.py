"""The background passes that held the event loop (issue #511), held to a
bound on a large synthetic estate.

Production saw the single uvicorn worker's loop blocked ~28 s at a time,
about once a minute. Measured against a synthetic project of the same
shape (tens of thousands of targets, ~1.5M exchanges), two periodic
passes did it:

  * the Known Software refresh re-ran the WHOLE-project inventory import
    after every 5,000-row batch of the response-header backfill (#501),
    finding nothing new each time, in one unbroken pass (~5 s a time);
  * the standing-orders cycle planned the estate on the loop: ~700,000
    scope questions in `plan` and again in `gaps`, an ORM load of every
    target, a urlsplit of every exchange (~5 s for `plan` alone).

This suite seeds a smaller estate of the same shape (sized so CI stays
quick but the old code blocks for well over the bound) and asserts, with
a lag ticker running beside each pass, that no single stretch holds the
loop past MAX_BLOCK_S -- plus the behaviour each fix rests on: a backfill
continuation does not re-import, a real event still does, and the
credential lookup no longer overflows asyncpg's 32,767-parameter limit on
a project with more targets than that.

No HTTP: it drives the app's own functions against the suite's database.
The server runtests starts is up but idle (standing orders and the
software refresh are both off for this suite; see SUITE_ENV).
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parent))
import asyncio  # noqa: E402
import time  # noqa: E402

from _pg import connect  # noqa: E402

from app.fingerprints import REVISION  # noqa: E402

ok = fail = 0

#: The longest one stretch of a pass may hold the loop. The old code held
#: it for several seconds at this size; the fixed code for ~0.1-0.3 s on a
#: laptop. A full second leaves a slow CI runner plenty of room while
#: still failing loudly on a regression back to one unbroken pass.
MAX_BLOCK_S = 1.0

#: Above asyncpg's 32,767 bind-parameter limit, so the credential lookup
#: that used to put every host in one `IN (...)` is exercised past it.
N_TARGETS = 33_000
#: Exchanges per target carrying a technology label (what the inventory
#: import reads).
WEB_PER_TARGET = 4


def check(label, condition, extra=""):
    global ok, fail
    if condition:
        ok += 1
        print(f"  PASS  {label}" + (f"  {extra}" if extra != "" else ""), flush=True)
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}", flush=True)


# --------------------------------------------------------------- seeding
# Plain SQL with generate_series: building 130,000 rows through the ORM
# would take longer than everything the suite then measures.
with connect() as con:
    pid = con.execute(
        "INSERT INTO projects (code, name, status, slack_delivery, created_at,"
        " updated_at, kitchen_sink, auto_amass, auto_resolve_ips,"
        " auto_reverse_dns, auto_nmap, auto_web, auto_nuclei, auto_vhost,"
        " auto_httpx) VALUES ('LOOPBLK', 'LOOPBLK', 'active', 'off', now(),"
        " now(), true, true, true, true, 'full', 'both', 'both', true, true)"
        " RETURNING id").fetchone()[0]
    con.execute(
        "INSERT INTO project_scope (project_id, kind, value, included,"
        " created_at, updated_at, include_subdomains) VALUES"
        " (%s, 'wildcard', '*.acme.example', true, now(), now(), true)", (pid,))
    # A live, unpaused Ghost: without one the cycle stops before planning.
    con.execute(
        "INSERT INTO agents (project_id, name, callback_key_hash, status,"
        " created_at, updated_at) VALUES (%s, 'edge-lb', 'x', 'online',"
        " now(), now())", (pid,))
    con.execute(
        "INSERT INTO targets (project_id, host, hacked, created_at, updated_at)"
        " SELECT %s, 'h' || g || '.s' || (g %% 97) || '.acme.example', false,"
        " now(), now() FROM generate_series(1, %s) g", (pid, N_TARGETS))
    con.execute(
        "INSERT INTO services (target_id, port, protocol, state, name,"
        " created_at, updated_at) SELECT t.id, 443, 'tcp', 'open', 'https',"
        " now(), now() FROM targets t WHERE t.project_id = %s", (pid,))
    con.execute(
        "INSERT INTO web_addresses (target_id, url, scheme, port, path,"
        " status_code, content_type, sources, crawled, tech, created_at,"
        " updated_at, url_hash, exchange_hash, fingerprint_rev,"
        " fingerprinted_at)"
        " SELECT t.id, 'https://' || t.host || '/p' || k, 'https', 443,"
        " '/p' || k, 200, 'text/html',"
        " CASE WHEN k = 1 THEN 'gobuster' ELSE 'katana' END, false,"
        " '[\"nginx:1.25.' || (t.id %% 7) || '\", \"jQuery:3.6.0\"]', now(),"
        " now(), md5('u' || t.id || '/' || k), md5('e' || t.id || '/' || k),"
        # Already read by the current rules and due only for the header
        # index -- the shape production was in during the #501 backfill.
        " %s, now() FROM targets t, generate_series(1, %s) k"
        " WHERE t.project_id = %s",
        (REVISION, WEB_PER_TARGET, pid))
    # Task history for `tasked_subjects` to parse.
    con.execute(
        "INSERT INTO agent_tasks (project_id, kind, args, status, created_at,"
        " updated_at, claimed_at) SELECT %s, 'httpx',"
        " json_build_object('targets', json_build_array(t.host))::text,"
        " 'done', now(), now(), now() FROM targets t WHERE t.project_id = %s",
        (pid, pid))
    con.execute("ANALYZE")
print(f"seeded project {pid}: {N_TARGETS} targets, "
      f"{N_TARGETS * WEB_PER_TARGET} exchanges", flush=True)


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


async def bounded(label, make):
    """Run `make()` beside a lag ticker -> (result, max block, wall)."""
    lag = Lag()
    ticker = asyncio.get_running_loop().create_task(lag.run())
    await asyncio.sleep(0.02)
    t = time.monotonic()
    try:
        result = await make()
    finally:
        await asyncio.sleep(0.02)
        ticker.cancel()
    wall = time.monotonic() - t
    check(f"{label}: no stretch holds the loop past {MAX_BLOCK_S}s",
          lag.max < MAX_BLOCK_S, f"max block {lag.max:.2f}s, wall {wall:.1f}s")
    return result


class Parses:
    """Counts `Dossier.model_validate_json` calls, from any thread, by
    wrapping the classmethod -- so the same count means the same thing
    whatever path inside the app does the parsing."""

    def __enter__(self):
        from app.software import Dossier
        self.n = 0
        real = Dossier.model_validate_json      # inherited from BaseModel

        def counting(cls, *a, **kw):
            self.n += 1
            return real(*a, **kw)

        Dossier.model_validate_json = classmethod(counting)
        return self

    def __exit__(self, *_):
        from app.software import Dossier
        del Dossier.model_validate_json         # the inherited one again


async def saturated_dossiers(imp):
    """Saturated dossiers under a software refresh (#565).

    The first import above leaves `jQuery` and `nginx` each at the
    10,000-entry evidence cap (every exchange names both). Production
    logged 1-2 s stalls with the loop idle and a worker thread inside
    `Dossier.model_validate_json`: every refresh whose new exchanges named
    a saturated product parsed its whole document in a thread -- to learn
    that the dossier was full and nothing could be added -- and several
    such parses at once starve the loop of the GIL. Now an unchanged
    dossier's evidence ids are kept by `(id, revision)` and a refresh that
    cannot change it parses nothing, and dossier parses run one at a time.
    """
    from sqlalchemy import select

    from app import software
    from app.db import SessionLocal
    from app.dossiercache import parse_document
    from app.models import KnownSoftware
    from app.software import _OBSERVATION_LIST_CAP, Dossier

    print("\n-- saturated dossiers under a refresh (#565) --")
    async with SessionLocal() as s:
        sat = {r.name: r.document for r in (await s.execute(select(
            KnownSoftware.name, KnownSoftware.document).where(
                KnownSoftware.project_id == pid))).all()}
    sizes = {n: len(Dossier.model_validate_json(d).evidence) for n, d in sat.items()}
    check("the estate leaves products saturated at the evidence cap",
          sum(v >= _OBSERVATION_LIST_CAP for v in sizes.values()) >= 2, sizes)

    def new_exchanges(tag, tech, n=40):
        # New exchanges on existing targets, as a crawl adds them: an
        # incremental refresh reads exactly these.
        with connect() as con:
            con.execute(
                "INSERT INTO web_addresses (target_id, url, scheme, port, path,"
                " status_code, content_type, sources, crawled, tech, created_at,"
                " updated_at, url_hash, exchange_hash, fingerprint_rev,"
                " fingerprinted_at)"
                " SELECT t.id, 'https://' || t.host || '/" + tag + "', 'https', 443,"
                " '/" + tag + "', 200, 'text/html', 'katana', false, %s, now(),"
                " now(), md5('u" + tag + "' || t.id), md5('e" + tag + "' || t.id),"
                " %s, now() FROM targets t WHERE t.project_id = %s"
                " ORDER BY t.id LIMIT %s", (tech, REVISION, pid, n))

    forget = getattr(software, "forget_dossier_index", lambda: None)

    # A refresh whose new exchanges name only saturated products. Cold: the
    # kept ids are gone (a restart), so each is parsed once...
    forget()
    new_exchanges("sat1", '["nginx:1.25.9", "jQuery:3.7.1"]')
    with Parses() as p:
        r = await bounded("refresh naming saturated products (cold)", imp)
    check("...adds nothing to a full dossier", r["observations"] == 0, r)
    cold = p.n
    # ...and warm, the steady state of a running server: none is.
    new_exchanges("sat2", '["nginx:1.25.9", "jQuery:3.7.1"]')
    with Parses() as p:
        r = await bounded("refresh naming saturated products (warm)", imp)
    check("...adds nothing to a full dossier", r["observations"] == 0, r)
    check("a saturated dossier is not re-parsed by a refresh that cannot change it",
          p.n == 0, f"parses cold {cold}, warm {p.n}")

    # Several imports at once, cold, plus the single-dossier read the UI
    # makes: the convoy shape. Each import sees its own full read.
    forget()

    async def many():
        async def full():
            async with SessionLocal() as s:
                return await software.import_inventory(s, pid, full=True)
        return await asyncio.gather(full(), full(), full(),
                                    *[parse_document(d) for d in sat.values()])

    await bounded("three full imports and the dossier reads at once (cold)", many)

    # A product NOT at the cap still takes new observations through a kept
    # index: an observation it has not seen must parse and add, not skip.
    new_exchanges("var1", '["Varnish:7.1"]', n=5)
    first = await imp()
    check("a new product is created", first["created"] == 1, first)
    new_exchanges("var2", '["Varnish:7.1"]', n=7)
    with Parses() as p:
        r = await imp()
    check("a kept index does not hide a new observation of an unsaturated product",
          r["observations"] == 7 and r["updated"] == 1 and p.n == 1, (r, p.n))
    with Parses() as p:
        r = await imp()
    check("...and once merged, nothing new parses nothing",
          r["observations"] == 0 and p.n == 0, (r, p.n))
    async with SessionLocal() as s:
        doc = Dossier.model_validate_json(await s.scalar(select(KnownSoftware.document).where(
            KnownSoftware.project_id == pid, KnownSoftware.name == "Varnish")))
    check("the merged dossier holds all twelve observations",
          len(doc.evidence) == 12 and len(doc.deployments) == 12,
          (len(doc.evidence), len(doc.deployments)))

    # An edit that lands DURING an import. The import judged its skipped
    # observations against the revision it listed; an operator removing
    # evidence in the meantime must not be taken as the import's own
    # state, or the removed observation is never re-read (the incremental
    # web pass only reads what changed). The next refresh is full instead,
    # and puts it back.
    removed = doc.evidence[-1].id
    edited = doc.model_copy(deep=True)
    edited.evidence = [e for e in edited.evidence if e.id != removed]
    for dep in edited.deployments:
        dep.evidence_ids = [i for i in dep.evidence_ids if i != removed]
    edited.deployments = [dep for dep in edited.deployments if dep.evidence_ids]
    real_inventory = software.inventory

    async def edit_midway(session, project_id, **kw):
        first = True
        async for item in real_inventory(session, project_id, **kw):
            if first:
                first = False
                with connect() as con:
                    con.execute(
                        "UPDATE known_software SET document = %s, revision = revision + 1"
                        " WHERE project_id = %s AND name = 'Varnish'",
                        (edited.model_dump_json(), pid))
            yield item

    # The refresh itself names only a saturated product, and re-reads the
    # Varnish exchanges inside its clock-skew window: all known, so it
    # writes nothing and no revision check of its own would catch the edit.
    new_exchanges("var3", '["nginx:1.25.9"]', n=1)
    software.inventory = edit_midway
    try:
        r = await imp()
    finally:
        software.inventory = real_inventory
    check("an import that raced an edit records a state that forces a full read",
          software._web_seen[pid].sig == frozenset({(-1, -1)}), r)
    r = await imp()
    async with SessionLocal() as s:
        doc = Dossier.model_validate_json(await s.scalar(select(KnownSoftware.document).where(
            KnownSoftware.project_id == pid, KnownSoftware.name == "Varnish")))
    check("...and the next refresh puts back the observation the edit removed",
          removed in {e.id for e in doc.evidence}, r)

    # The same for a dossier this import CREATED, edited by someone else
    # between the import's commit and its read-back: revision 2 must not be
    # taken as the import's own state either.
    new_exchanges("squid1", '["Squid:6.1"]', n=2)
    async with SessionLocal() as s:
        real_commit = s.commit

        async def commit_then_edit():
            await real_commit()
            with connect() as con:
                con.execute("UPDATE known_software SET revision = revision + 1"
                            " WHERE project_id = %s AND name = 'Squid'", (pid,))

        s.commit = commit_then_edit
        r = await software.import_inventory(s, pid)
    check("an import whose created dossier was edited before its read-back forces a full read",
          r["created"] == 1 and software._web_seen[pid].sig == frozenset({(-1, -1)}), r)
    await imp()
    # ...and one deleted and re-created under the same name in that window:
    # revision 1 again, but not the row this import wrote.
    new_exchanges("hap1", '["HAProxy:2.8"]', n=2)
    async with SessionLocal() as s:
        real_commit = s.commit

        async def commit_then_recreate():
            await real_commit()
            with connect() as con:
                row = con.execute(
                    "DELETE FROM known_software WHERE project_id = %s AND name = 'HAProxy'"
                    " RETURNING name_key", (pid,)).fetchone()
                con.execute(
                    "INSERT INTO known_software (project_id, name, name_key, document,"
                    " revision, created_at, updated_at) VALUES (%s, 'HAProxy', %s, %s, 1,"
                    " now(), now())", (pid, row[0], Dossier(name="HAProxy").model_dump_json()))

        s.commit = commit_then_recreate
        r = await software.import_inventory(s, pid)
    check("...and one deleted and re-created under its name before the read-back too",
          r["created"] == 1 and software._web_seen[pid].sig == frozenset({(-1, -1)}), r)
    await imp()

    # A cancelled caller cannot stop its worker thread, so the permit must
    # stay taken until the thread finishes; otherwise the next parse starts
    # beside it, which is the overlap `dossier_cpu` exists to prevent.
    t0 = time.monotonic()
    slow = asyncio.get_running_loop().create_task(software.dossier_cpu(time.sleep, 0.3))
    await asyncio.sleep(0.05)
    slow.cancel()
    await software.dossier_cpu(time.sleep, 0)
    await asyncio.gather(slow, return_exceptions=True)
    check("a cancelled dossier parse holds the permit until its thread ends",
          time.monotonic() - t0 >= 0.29, f"{time.monotonic() - t0:.2f}s")

    # No change to what a dossier is: a saturated one round-trips exactly,
    # and NUL is refused however a record is built.
    big = Dossier.model_validate_json(sat["jQuery"])
    check("a saturated dossier round-trips through its stored JSON unchanged",
          Dossier.model_validate_json(big.model_dump_json()) == big)
    bad = big.model_dump(mode="json")
    bad["evidence"][-1]["detail"] = "nul\x00here"
    import json as _json

    from pydantic import ValidationError
    for how, build in (
            ("parsing a document", lambda: Dossier.model_validate_json(_json.dumps(bad))),
            ("validating a dict", lambda: Dossier.model_validate(bad)),
            ("constructing a record", lambda: software.Evidence(
                id="e1", title="t", detail="nul\x00here"))):
        try:
            build()
            refused = False
        except ValidationError:
            refused = True
        check(f"NUL is refused when {how}", refused)


async def main():
    from app import softwarework
    from app.automation import Worker
    from app.credauth import auth_args_for_hosts
    from app.db import SessionLocal, engine
    from app.models import Credential, Target
    from app.software import import_inventory
    from app.webtargets import invalidate_discoverable

    # ---- the Known Software import ---------------------------------
    print("\n-- the inventory import over every stored observation --")

    async def imp():
        async with SessionLocal() as s:
            return await import_inventory(s, pid)

    first = await bounded("first import (creates the dossiers)", imp)
    check("...and it actually imported", first["observations"] > 0, first)
    again = await bounded("steady-state import (nothing new)", imp)
    check("...which finds nothing new", again["observations"] == 0, again)

    await saturated_dossiers(imp)

    # ---- the refresh no longer re-imports on a backfill continuation --
    print("\n-- a backfill continuation does not re-import the inventory --")
    calls = []
    real = softwarework.import_inventory

    async def counting(session, project_id):
        calls.append(project_id)
        return await real(session, project_id)

    softwarework.import_inventory = counting
    try:
        r = await softwarework.refresh(pid, inventory=False)
        check("continuation with no label changed: no import",
              r is not None and calls == [] and r["inventory"] is None, r and r["inventory"])
        r = await softwarework.refresh(pid)
        check("a refresh for new data still imports", calls == [pid], calls)
    finally:
        softwarework.import_inventory = real

    w = softwarework.SoftwareRefresh()
    w.quiet = 1.0
    w.touch(pid)
    w.touch(pid, inventory=False)
    check("a continuation never cancels an import new data asked for",
          w._import[pid] is True)
    w.touch("OTHER", inventory=False)
    check("a bare continuation asks for no import", w._import["OTHER"] is False)

    # ---- credentials past asyncpg's parameter limit -----------------
    print("\n-- credential lookup over more hosts than one IN list holds --")
    async with SessionLocal() as s:
        from sqlalchemy import select
        hosts = list((await s.execute(
            select(Target.host).where(Target.project_id == pid))).scalars())
        check("the estate is past the 32,767-parameter limit",
              len(hosts) > 32767, len(hosts))
        got = await auth_args_for_hosts(s, pid, hosts)
        check("no credentials: an empty answer, not an error", got == {}, got)
        s.add(Credential(project_id=pid, host=hosts[5], username="svc",
                         secret="pw-for-test", kind="password",
                         validated="none"))
        await s.commit()
        got = await auth_args_for_hosts(s, pid, hosts)
        check("a credential naming one host attaches to that host only",
              list(got) == [hosts[5].lower()], list(got)[:3])

    # ---- suspected CVEs for every web origin (#559) ----------------
    # The standing orders' confirmation planner asked "which of these hosts
    # run a versioned product" with `Target.host IN (<every host serving a
    # web origin>)`: one bind parameter per host, so on this estate the
    # statement overflowed asyncpg's 32,767-parameter limit and failed the
    # cycle, and below the limit SQLAlchemy built tens of thousands of
    # bind names on the loop for every cycle -- the
    # `_literal_execute_expanding_parameter` frames production's stall
    # watchdog caught inside `Worker._loop`. It is now `= ANY(:hosts)`
    # with ONE array parameter, whatever the size of the estate.
    print("\n-- suspected CVEs over more hosts than one IN list holds --")
    from sqlalchemy import event

    from app.vulnfeed import suspected_cves
    from app.webtargets import discoverable
    with connect() as con:
        # A version on a slice of the estate, so the query has rows to
        # return as well as a big list to filter by.
        con.execute(
            "UPDATE services SET product = 'nginx', version = '1.25.' ||"
            " (target_id %% 7) WHERE target_id IN (SELECT id FROM targets"
            " WHERE project_id = %s AND id %% 50 = 0)", (pid,))
    seen_params: list[int] = []

    def _count(_conn, _cursor, statement, parameters, _context, _many):
        # The suspected-CVE read only: it is the one that filters services
        # by product AND version through the targets' host names.
        if "services.version" in statement and "targets.host" in statement:
            seen_params.append(len(parameters or ()))

    event.listen(engine.sync_engine, "before_cursor_execute", _count)
    try:
        async with SessionLocal() as s:
            origins = await discoverable(s, pid)
            n_hosts = len({h for hs in origins.values() for h in hs})
            check("the web origins name more hosts than one IN list holds",
                  n_hosts > 32767, n_hosts)

            async def sus():
                return await suspected_cves(s, pid, origins)

            got = await bounded("suspected_cves over every origin", sus)
            check("...answers instead of overflowing the parameter limit",
                  isinstance(got, dict), type(got).__name__)
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", _count)
    check("the host filter is sent as a handful of parameters, not one per host",
          bool(seen_params) and max(seen_params) < 10, seen_params)

    # ---- the standing-orders cycle ----------------------------------
    print("\n-- the standing-orders cycle over the whole estate --")
    invalidate_discoverable()
    w = Worker()
    await bounded("a full kitchen-sink cycle (plan + gap report)", w._cycle)
    check("...which planned and reported", bool(w.last), w.last)

    await engine.dispose()


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
