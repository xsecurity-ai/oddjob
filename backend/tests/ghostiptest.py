"""The egress-IP history of a Ghost: an interval log, written once.

Two properties matter and nothing else does:

  * **One open row per Ghost.** The address a Ghost sends from now is the
    single row with `released_at` NULL. A rotation closes it and opens the
    next; it must never leave two open, or "the live address" has two
    answers.
  * **Written from the real rotation, not more often.** A reconnect that
    reports an unchanged address writes nothing -- the same guard the
    `ghost.ip` audit line uses -- or the table fills with a row every few
    seconds and the history it is supposed to keep is buried in noise.

Part 1 drives `record_rotation` directly, where those properties are
decided. Part 2 walks the real register path an agent uses, to prove the
helper is actually wired into it and a rotation reported over HTTP lands.

All addresses are from the reserved documentation ranges (RFC 5737).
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


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None, key=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
    if key: r.add_header("X-Ghost-Key", key)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "GIP", "name": "Ghost IP history"},
     token=admin)


# =====================================================================
# Part 1 — record_rotation, the one writer
# =====================================================================
print("\n--- an interval log: one open row per Ghost ---")

from sqlalchemy import select  # noqa: E402

from app import ghostip  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import Agent, GhostIpHistory, Project  # noqa: E402


async def rows_for(s, agent_id):
    return (await s.execute(
        select(GhostIpHistory)
        .where(GhostIpHistory.agent_id == agent_id)
        .order_by(GhostIpHistory.allocated_at, GhostIpHistory.id))
    ).scalars().all()


def open_rows(rows):
    return [r for r in rows if r.released_at is None]


async def unit():
    async with SessionLocal() as s:
        pr = (await s.execute(
            select(Project).where(Project.code == "GIP"))).scalar_one()
        a = Agent(project_id=pr.id, name="giph-unit", status="online",
                  callback_key_hash="x" * 64)
        s.add(a)
        await s.commit()

        # First address ever seen: one open row, named, scoped, no release.
        await ghostip.record_rotation(s, a, "203.0.113.10", source="test")
        await s.commit()
        rows = await rows_for(s, a.id)
        check("the first address opens exactly one row", len(rows) == 1, len(rows))
        check("...with the address as reported", rows[0].ip == "203.0.113.10",
              rows[0].ip)
        check("...open (released_at NULL)", rows[0].released_at is None)
        check("...carrying the project scope", rows[0].project_id == pr.id)
        check("...and a snapshot of the Ghost's name",
              rows[0].ghost_name == "giph-unit", rows[0].ghost_name)
        check("...and the source", rows[0].source == "test", rows[0].source)

        # A rotation: the old address is closed, the new one opened.
        await ghostip.record_rotation(s, a, "203.0.113.11")
        await s.commit()
        rows = await rows_for(s, a.id)
        check("a rotation adds a second row", len(rows) == 2, len(rows))
        check("...the first address is now released",
              rows[0].ip == "203.0.113.10" and rows[0].released_at is not None,
              rows[0].released_at)
        check("...the new address is the only open one",
              [r.ip for r in open_rows(rows)] == ["203.0.113.11"],
              [r.ip for r in open_rows(rows)])

        # The runaway guard: the SAME address reported again is a no-op,
        # not a third row. This is the property that keeps a reconnect
        # every few seconds from burying the history.
        await ghostip.record_rotation(s, a, "203.0.113.11")
        await s.commit()
        rows = await rows_for(s, a.id)
        check("re-reporting the live address writes nothing", len(rows) == 2,
              len(rows))
        check("...and does not re-stamp the open row's allocation",
              len(open_rows(rows)) == 1)

        # A cleared address is "could not determine", not a rotation to
        # nothing -- it must not close the live row.
        await ghostip.record_rotation(s, a, None)
        await ghostip.record_rotation(s, a, "")
        await s.commit()
        rows = await rows_for(s, a.id)
        check("a blank address is ignored, the live row stays open",
              len(rows) == 2 and len(open_rows(rows)) == 1,
              (len(rows), len(open_rows(rows))))

        # The read side the export uses: oldest first, open row last.
        hist = await ghostip.history_for_project(s, pr.id)
        mine = [r for r in hist if r.agent_id == a.id]
        check("history_for_project returns both, oldest first",
              [r.ip for r in mine] == ["203.0.113.10", "203.0.113.11"],
              [r.ip for r in mine])

        # Self-heal: if two rows are somehow open at once (an earlier bug,
        # a half-applied write), the next rotation closes BOTH stale ones
        # rather than adding a third open row.
        s.add(GhostIpHistory(
            agent_id=a.id, project_id=pr.id, ghost_name=a.name,
            ip="203.0.113.99", source=None,
            allocated_at=rows[-1].allocated_at, released_at=None))
        await s.commit()
        rows = await rows_for(s, a.id)
        check("(precondition) two rows are open", len(open_rows(rows)) == 2,
              len(open_rows(rows)))
        await ghostip.record_rotation(s, a, "203.0.113.12")
        await s.commit()
        rows = await rows_for(s, a.id)
        check("a rotation heals a double-open to a single open row",
              len(open_rows(rows)) == 1
              and open_rows(rows)[0].ip == "203.0.113.12",
              [r.ip for r in open_rows(rows)])


asyncio.run(unit())


# =====================================================================
# Part 2 — the real register path writes it
# =====================================================================
print("\n--- a rotation reported over the register API lands ---")

st, en = call("/api/ghosts?project=GIP", "POST",
              {"name": "giph-reg"}, token=admin)
check("enroll accepted", st == 201, f"status={st} {str(en)[:140]}")
KEY = (en or {}).get("callback_key")
AID = ((en or {}).get("agent") or {}).get("id")

base = {"platform": "linux", "arch": "amd64", "version": "test",
        "hostname": "droplet", "privileged": True, "tools": {"nmap": "7.94"}}

st, _ = call("/api/ghosts/register", "POST",
             {**base, "outbound_ip": "198.51.100.20",
              "outbound_ip_source": "test"}, key=KEY)
check("register with an egress address works", st == 200, st)


async def after_register():
    async with SessionLocal() as s:
        return await rows_for(s, AID)


rows = asyncio.run(after_register())
check("the register path opened one history row",
      len(rows) == 1 and rows[0].ip == "198.51.100.20"
      and rows[0].released_at is None, [(r.ip, r.released_at) for r in rows])

# A reconnect with the unchanged address writes nothing -- register runs
# on every heartbeat-reconnect and the table must not grow by one each time.
call("/api/ghosts/register", "POST",
     {**base, "outbound_ip": "198.51.100.20", "outbound_ip_source": "test"},
     key=KEY)
rows = asyncio.run(after_register())
check("an unchanged address on re-register adds no row", len(rows) == 1,
      len(rows))

# A real rotation over the API: old closed, new open.
call("/api/ghosts/register", "POST",
     {**base, "outbound_ip": "198.51.100.21", "outbound_ip_source": "test"},
     key=KEY)
rows = asyncio.run(after_register())
check("a rotation over the API closes the old address and opens the new",
      len(rows) == 2
      and rows[0].ip == "198.51.100.20" and rows[0].released_at is not None
      and open_rows(rows) and open_rows(rows)[0].ip == "198.51.100.21",
      [(r.ip, r.released_at is not None) for r in rows])


print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
