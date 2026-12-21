"""Nothing holds a `targets` row lock across slow work (#495).

Production spent two thirds of its database time on two single-row
statements against `targets` by primary key:

    UPDATE targets SET ... WHERE targets.id = $3            3.7 s average
    SELECT targets.id ... ORDER BY targets.id FOR UPDATE   12   s average

Both do microseconds of work. They were WAITING:

* An import set host-level columns (`extra`, `hostnames`, `alive`, ...)
  on the first host it read, the next autoflush issued the UPDATE, and
  the row then stayed locked until the import committed -- after every
  service, finding, web exchange and screenshot in the file. A second
  import, a merge or an intel write on that host queued behind it.

* The automatic merges (a lookup result naming an address-named row,
  and the standing order that names rows from their certificates) took
  FOR UPDATE on both targets. FOR UPDATE conflicts with the KEY SHARE
  lock every foreign-key INSERT takes on its parent, so the merge
  queued behind any import still inserting children under either row.

What is asserted here, against a real Postgres because the locks are
the whole point:

1. Mid-import, after the host has been read and its children flushed,
   another transaction can UPDATE that target row at once. Before the
   fix this timed out: the import already held the row.
2. The owed writes still land, at the end.
3. An automatic merge facing a busy row gives up at once, writes
   nothing, and succeeds on a later pass once the row is free.
4. A merge the engagement guard refuses is refused without locking
   anything, and is not reported as having happened.
5. An intel write's lock does not wait behind an import's child
   inserts.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import time
import urllib.error
import urllib.request

import psycopg
from _pg import connect

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "LOCK", "name": "Row locks"}, token=admin)
call("/api/projects", "POST", {"code": "LOCK2", "name": "Row locks, other"}, token=admin)

from sqlalchemy import select, text  # noqa: E402

from app import merge as merge_mod  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.intel.access import Access  # noqa: E402
from app.models import Project, Target, TargetShare  # noqa: E402
from app.routers import enumerate as enum_mod  # noqa: E402
from app.routers import scans  # noqa: E402


def nmap(host: str, uptime: int, ports=(22, 443)) -> str:
    # `uptime` differs per run, as it does from a real nmap, so `extra`
    # changes and the import owes the target row an UPDATE.
    ps = "".join(
        f'<port protocol="tcp" portid="{p}"><state state="open" reason="syn-ack"/>'
        f'<service name="svc{p}"/></port>' for p in ports)
    return f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV -oX - {host}" start="1760000000" version="7.94">
<host><status state="up" reason="echo-reply"/>
<address addr="{host}" addrtype="ipv4"/>
<ports>{ps}</ports>
<uptime seconds="{uptime}" lastboot="x"/>
</host>
<runstats><finished time="1760000030"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
"""


def row_lock_free(tid: int, *, how: str = "update", ms: int = 300) -> tuple[bool, str]:
    """Can another transaction take `tid`'s row right now? -> (free, why).

    `update` is what a second import's touch does (FOR NO KEY UPDATE);
    bounded by lock_timeout so a held row reads as "no" rather than
    hanging the suite.
    """
    with connect(autocommit=False) as con:
        try:
            con.execute(f"SET LOCAL lock_timeout = '{ms}ms'")
            if how == "update":
                con.execute("UPDATE targets SET notes = notes WHERE id = %s", (tid,))
            con.rollback()
            return True, ""
        except psycopg.errors.LockNotAvailable as e:
            con.rollback()
            return False, str(e).splitlines()[0]


async def target_id(code: str, host: str) -> int | None:
    async with SessionLocal() as s:
        return (await s.execute(
            select(Target.id).join(Project, Project.id == Target.project_id)
            .where(Project.code == code, Target.host == host))).scalar_one_or_none()


async def project(s, code: str) -> Project:
    return (await s.execute(select(Project).where(Project.code == code))).scalar_one()


# ------------------------------------------------- 1, 2: the import touch
async def import_case():
    print("== an import does not hold its target's row while it imports ==")
    host = "192.0.2.10"
    async with SessionLocal() as s:
        pr = await project(s, "LOCK")
        await scans._run(s, pr, nmap(host, 100), "nmap", "test", mode="open")
    tid = await target_id("LOCK", host)
    check("the first import created the target", tid is not None, str(tid))

    seen: dict = {}
    real = scans.lifecycle.record_sweep

    async def probe(session, project_id, t_id, *a, **kw):
        # Called by `ingest` after the host was read, its services
        # written and the session flushed -- the point at which the old
        # code had already issued `UPDATE targets` and was holding it.
        if t_id == tid and "free" not in seen:
            await session.flush()
            seen["free"], seen["why"] = row_lock_free(tid)
        return await real(session, project_id, t_id, *a, **kw)

    scans.lifecycle.record_sweep = probe
    try:
        async with SessionLocal() as s:
            pr = await project(s, "LOCK")
            await scans._run(s, pr, nmap(host, 200, ports=(22, 443, 8443)),
                             "nmap", "test", mode="open")
    finally:
        scans.lifecycle.record_sweep = real
    check("the probe ran mid-import", "free" in seen)
    check("mid-import, another transaction can UPDATE the target at once",
          seen.get("free") is True, seen.get("why", ""))

    async with SessionLocal() as s:
        t = await s.get(Target, tid)
        extra = json.loads(t.extra or "{}")
        check("the owed write landed at the end (extra.uptime from the second run)",
              (extra.get("uptime") or {}).get("seconds") == 200, str(extra.get("uptime")))
        check("alive was written too", t.alive is True, str(t.alive))
        stamp = t.updated_at

    # Same values again: nothing owed, so no UPDATE and no new tuple.
    async with SessionLocal() as s:
        pr = await project(s, "LOCK")
        await scans._run(s, pr, nmap(host, 200, ports=(22, 443, 8443)),
                         "nmap", "test", mode="open")
    async with SessionLocal() as s:
        t = await s.get(Target, tid)
        check("an import that changes nothing on the host does not touch its row",
              t.updated_at == stamp, f"{stamp} -> {t.updated_at}")


# --------------------------------------------------- 3, 4: automatic merge
async def merge_case():
    print("== an automatic merge does not queue behind a busy row ==")
    for h in ("192.0.2.20", "web.acme.example"):
        st, _ = call("/api/targets?project=LOCK", "POST", {"host": h}, token=admin)
        check(f"created {h}", st == 201, str(st))
    src_id = await target_id("LOCK", "192.0.2.20")
    dst_id = await target_id("LOCK", "web.acme.example")

    # Another transaction is mid-import under the destination: it has
    # inserted a child row, which holds KEY SHARE on the target.
    holder = connect(autocommit=False)
    holder.execute("SELECT id FROM targets WHERE id = %s FOR KEY SHARE", (dst_id,))
    try:
        async with SessionLocal() as s:
            pr = await project(s, "LOCK")
            t = await s.get(Target, src_id)
            t0 = time.monotonic()
            # Bounded: before #495 this call waited for the holder for
            # ever, and the holder is released only after it returns.
            try:
                outcome = await asyncio.wait_for(enum_mod._take_name(
                    s, pr, None, t, "web.acme.example", "test"), 10)
            except TimeoutError:
                outcome = "blocked behind the holder for 10s"
            took = time.monotonic() - t0
            await s.commit()
        check("the merge gave up instead of waiting", outcome == "busy", outcome)
        check("and gave up promptly", took < 1.5, f"{took:.2f}s")
    finally:
        holder.rollback()
        holder.close()
    check("nothing was merged while the row was busy",
          await target_id("LOCK", "192.0.2.20") == src_id)

    async with SessionLocal() as s:
        pr = await project(s, "LOCK")
        t = await s.get(Target, src_id)
        outcome = await enum_mod._take_name(s, pr, None, t, "web.acme.example", "test")
        await s.commit()
    check("once the row is free, the next pass merges", outcome == "merged", outcome)
    check("the address-named row is gone", await target_id("LOCK", "192.0.2.20") is None)

    # The lock_timeout set for the merge must not outlive it.
    async with SessionLocal() as s:
        pr = await project(s, "LOCK")
        for h in ("192.0.2.21", "app.acme.example"):
            s.add(Target(project_id=pr.id, host=h))
        await s.commit()
    async with SessionLocal() as s:
        pr = await project(s, "LOCK")
        t = (await s.execute(select(Target).where(
            Target.project_id == pr.id, Target.host == "192.0.2.21"))).scalar_one()
        await enum_mod._take_name(s, pr, None, t, "app.acme.example", "test")
        lt = (await s.execute(text("SHOW lock_timeout"))).scalar()
        await s.commit()
    check("the merge's short lock_timeout is reset after it", lt == "0", lt)

    print("== a refused merge is refused without locks, and not recorded ==")
    async with SessionLocal() as s:
        pr = await project(s, "LOCK")
        other = await project(s, "LOCK2")
        a = Target(project_id=pr.id, host="192.0.2.30")
        b = Target(project_id=pr.id, host="db.acme.example")
        s.add_all([a, b])
        await s.flush()
        # Shared with a second engagement, so folding the address into
        # it would take findings across engagements: the guard refuses.
        s.add(TargetShare(target_id=b.id, project_id=other.id))
        await s.commit()
        a_id, b_id = a.id, b.id
    holder = connect(autocommit=False)
    holder.execute("SELECT id FROM targets WHERE id = %s FOR KEY SHARE", (b_id,))
    try:
        async with SessionLocal() as s:
            pr = await project(s, "LOCK")
            t = await s.get(Target, a_id)
            try:
                outcome = await asyncio.wait_for(enum_mod._take_name(
                    s, pr, None, t, "db.acme.example", "test"), 10)
            except TimeoutError:
                outcome = "blocked behind the holder for 10s"
            await s.commit()
        check("the guard still refuses a cross-engagement merge", outcome == "refused", outcome)
    finally:
        holder.rollback()
        holder.close()
    check("both rows survive the refusal",
          await target_id("LOCK", "192.0.2.30") == a_id
          and await target_id("LOCK", "db.acme.example") == b_id)
    st, ev = call("/api/targets/LOCK/db.acme.example/timeline", token=admin)
    txt = json.dumps(ev or "")
    check("no 'folded in automatically' entry for a merge that never happened",
          "folded in automatically" not in txt, str(st))

    # The person-facing merge still waits and still refuses the same way.
    async with SessionLocal() as s:
        a = await s.get(Target, a_id)
        b = await s.get(Target, b_id)
        p = await merge_mod.merge(s, a, b, actor="test")
        await s.rollback()
    check("merge(wait=True) refuses across engagements too", merge_mod.refused(p),
          str(p.warnings))


# --------------------------------------------------------------- 5: intel
async def intel_case():
    print("== an intel write's lock does not wait on an import's child inserts ==")
    tid = await target_id("LOCK", "192.0.2.10")
    holder = connect(autocommit=False)
    holder.execute("SELECT id FROM targets WHERE id = %s FOR KEY SHARE", (tid,))
    try:
        async with SessionLocal() as s:
            await s.execute(text("SET LOCAL lock_timeout = '300ms'"))
            acc = Access(user=None, project=None, role=None, scope_ids=None,
                         source="test", actor="test")
            try:
                await acc.target(s, tid, lock=True)
                got = "locked"
            except Exception as e:                   # noqa: BLE001
                got = f"{type(e).__name__}: {e}"[:200]
            await s.rollback()
        check("intel's row lock is taken despite a concurrent child insert",
              got == "locked", got)
    finally:
        holder.rollback()
        holder.close()


async def main():
    await import_case()
    await merge_case()
    await intel_case()


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
