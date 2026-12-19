"""Two transactions creating one address row at the same moment.

`addresses._row` is find-or-create: SELECT the project's row for an
address, INSERT it if there is none. Two transactions doing that for the
same address both see nothing, both INSERT, and the second blocks on
`uq_target_address_project_addr` until the first commits -- then raises.
That happened in production under kitchen sink: two Ghost results for
sibling names behind one address, and the loser's `submit_result`
answered 500 with its whole session poisoned, so the task's result was
lost over a row that by then existed.

Driven for real, against Postgres, with two sessions and the ordering
pinned rather than hoped for:

    A  attaches the address and flushes  (row inserted, NOT committed)
    B  attaches the same address         (SELECT sees nothing; INSERT
                                          blocks on A's index entry)
    A  commits                           (B's INSERT now raises)
    B  must recover A's row, link it, and commit cleanly

The project and its two targets come in over HTTP so they are exactly
what the app makes; the race itself is in-process, because the race is
between two transactions and that is what this drives.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1; print(f"  PASS  {label} {extra}")
    else:
        fail += 1; print(f"  FAIL  {label} {extra}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
st, _ = call("/api/projects", "POST",
             {"code": "ADDRRACE", "name": "Address race",
              "scope": ["a.acme.example", "b.acme.example", "203.0.113.0/24"]},
             token=admin)
check("project created with two host targets", st == 201, str(st))

from sqlalchemy import func, select  # noqa: E402

from app import addresses  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import Project, Target, TargetAddress, target_address_links  # noqa: E402

ADDR = "203.0.113.7"


def insert_blocked(timeout: float) -> bool:
    """-> True once some backend is waiting on a lock in an INSERT into
    target_addresses; False if that never happens within `timeout`."""
    import time

    from _pg import connect
    deadline = time.monotonic() + timeout
    with connect() as con:
        while time.monotonic() < deadline:
            n = con.execute(
                "SELECT count(*) FROM pg_stat_activity "
                "WHERE datname = current_database() "
                "AND wait_event_type = 'Lock' "
                "AND query ILIKE 'INSERT INTO target_addresses%'").fetchone()[0]
            if n:
                return True
            time.sleep(0.05)
    return False


async def target(s, host):
    pid = (await s.execute(select(Project.id).where(
        Project.code == "ADDRRACE"))).scalar_one()
    return (await s.execute(select(Target).where(
        Target.project_id == pid, Target.host == host))).scalar_one()


async def race():
    print("== two transactions, one new address ==")
    async with SessionLocal() as a, SessionLocal() as b:
        ta = await target(a, "a.acme.example")
        tb = await target(b, "b.acme.example")

        added_a, _ = await addresses.attach(a, ta, [ADDR])
        await a.flush()
        check("A inserted the row, uncommitted", added_a == [ADDR], str(added_a))

        # B starts while A's row is invisible to it: its SELECT misses
        # and its INSERT waits on A's index entry.
        task = asyncio.create_task(addresses.attach(b, tb, [ADDR]))
        # "Not done yet" would not prove B reached the INSERT: a slow
        # start would let A commit first, B's SELECT would then find the
        # row, and this would pass against the unfixed code too. So ask
        # Postgres: wait until it reports an INSERT into target_addresses
        # blocked on a lock, and only then let A commit.
        blocked = await asyncio.to_thread(insert_blocked, 15.0)
        check("Postgres reports B's INSERT blocked behind A's", blocked)
        check("B has not finished while blocked", not task.done())

        await a.commit()
        try:
            added_b, invalid_b = await asyncio.wait_for(task, 30)
            raised = None
        except Exception as e:          # the bug: IntegrityError
            added_b, invalid_b, raised = [], [], e
        check("B did not raise on the unique constraint", raised is None,
              repr(raised)[:200])
        check("B reports the address as newly attached to ITS target",
              added_b == [ADDR], str(added_b))
        check("nothing came back invalid", invalid_b == [], str(invalid_b))
        try:
            await b.commit()
            committed = True
        except Exception as e:
            committed = False
            print("    commit:", repr(e)[:200])
        check("B's session is still usable and commits", committed)

    print("== one row, shared by both targets ==")
    async with SessionLocal() as s:
        pid = (await s.execute(select(Project.id).where(
            Project.code == "ADDRRACE"))).scalar_one()
        rows = (await s.execute(select(TargetAddress).where(
            TargetAddress.project_id == pid,
            TargetAddress.address == ADDR))).scalars().all()
        check("exactly one address row", len(rows) == 1, str(len(rows)))
        links = int((await s.execute(
            select(func.count()).select_from(target_address_links)
            .where(target_address_links.c.address_id == rows[0].id))).scalar_one()) \
            if rows else 0
        check("both targets link to it", links == 2, str(links))
        hosts = {t.host for t in await addresses.targets_sharing(s, pid, ADDR)}
        check("co-tenancy finds both targets",
              hosts == {"a.acme.example", "b.acme.example"}, str(hosts))

    print("== the ordinary path is unchanged ==")
    async with SessionLocal() as s:
        ta = await target(s, "a.acme.example")
        again, _ = await addresses.attach(s, ta, [ADDR, "203.0.113.8"])
        await s.commit()
        check("re-attaching is idempotent; a new address is still created",
              again == ["203.0.113.8"], str(again))


asyncio.run(race())
print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
