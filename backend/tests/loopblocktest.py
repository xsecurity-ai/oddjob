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
