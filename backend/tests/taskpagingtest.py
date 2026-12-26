"""Paging, date windows and counts over more tasks than one page can hold.

The task list used to stop at the newest 5,000, with no way to reach older
ones, so a 24-hour and a 72-hour report read the same rows. This seeds more
than that, with many tasks sharing a timestamp, and walks all of it through
the HTTP routes, the MCP tools and the in-process agent tools.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from _pg import connect

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {str(extra)[:300]}")


def call(path, method="GET", body=None, token=None):
    """(status, body, headers)."""
    r = urllib.request.Request(BASE + path, method=method)
    if body is not None:
        r.data = json.dumps(body).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=120) as x:
            raw = x.read()
            return x.status, (json.loads(raw) if raw else None), x.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:300], e.headers


def get(path, **params):
    q = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
    return call(f"{path}?{q}", token=admin)


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
key = call("/api/auth/keys?name=mcp", "POST", token=admin)[1]["key"]
for code in ("PAGE", "OTHER"):
    call("/api/projects", "POST", {"code": code, "name": code, "client": "ACME"},
         token=admin)

# 6,000 tasks on PAGE: created in blocks of 1,000 that share one instant, one
# block a day from 1 January. Every third one finished a day after it was
# made. 7 more on another engagement, which must never appear.
TOTAL = 6000
SEED = """
INSERT INTO agent_tasks (project_id, kind, args, status, created_at, updated_at,
                         finished_at)
SELECT p.id, CASE WHEN g %% 2 = 0 THEN 'nmap' ELSE 'httpx' END,
       '{"targets": ["web.acme.example"]}',
       CASE WHEN g %% 3 = 0 THEN 'done' ELSE 'queued' END,
       timestamptz '2026-01-01T00:00:00Z' + ((g - 1) / 1000) * interval '1 day',
       now(),
       CASE WHEN g %% 3 = 0 THEN
         timestamptz '2026-01-02T00:00:00Z' + ((g - 1) / 1000) * interval '1 day' END
FROM generate_series(1, %s) g, projects p WHERE p.code = %s ORDER BY g
"""
with connect() as con:
    con.execute(SEED, (TOTAL, "PAGE"))
    con.execute(SEED, (7, "OTHER"))
    ids = [r[0] for r in con.execute(
        "SELECT t.id FROM agent_tasks t JOIN projects p ON p.id = t.project_id "
        "WHERE p.code = 'PAGE' ORDER BY t.id")]


def insert_one():
    with connect() as con:
        con.execute(SEED, (1, "PAGE"))


def walk(between=None, **params):
    seen, cursor, pages = [], None, 0
    while True:
        st, page, _ = get("/api/ghosts/tasks/page", project="PAGE", cursor=cursor, **params)
        assert st == 200, (st, page)
        seen += [t["id"] for t in page["items"]]
        pages += 1
        assert page["has_more"] == (page["next_cursor"] is not None)
        cursor = page["next_cursor"]
        if not cursor:
            return seen, pages
        if between:
            between()


print("== the bare list says when it was cut short ==")
st, rows, h = get("/api/ghosts/tasks", project="PAGE", limit=5000)
check("still a list of the newest 5,000", st == 200 and [r["id"] for r in rows] == ids[::-1][:5000], st)
check("...with X-Has-More", h.get("X-Has-More") == "true" and h.get("X-Next-Cursor"), dict(h))
st, older, h2 = get("/api/ghosts/tasks", project="PAGE", limit=5000,
                    cursor=h.get("X-Next-Cursor"))
check("the header cursor reaches the rest", [r["id"] for r in older] == ids[::-1][5000:], len(older))
check("...and says it is the end",
      h2.get("X-Has-More") == "false" and not h2.get("X-Next-Cursor"), dict(h2))
st, rows, _ = get("/api/ghosts/tasks", project="PAGE", offset=5990)
check("offset still works", [r["id"] for r in rows] == ids[::-1][5990:], st)
st, rows, h = get("/api/ghosts/tasks", project="PAGE", per_state=10)
check("per_state still works and says there is more",
      len(rows) == 20 and h.get("X-Has-More") == "true", (len(rows), dict(h)))

print("\n== keyset paging ==")
seen, pages = walk(limit=700)
check("every task once, newest first, across ties", seen == ids[::-1], (len(seen), pages))
seen, _ = walk(limit=997, order="asc")
check("and oldest first", seen == ids, len(seen))
before = list(ids)
seen, pages = walk(between=insert_one, limit=1000)
check("tasks queued between pages neither shift nor repeat a page",
      seen == before[::-1] and pages == 6, (len(seen), len(set(seen)), pages))
with connect() as con:
    con.execute("DELETE FROM agent_tasks WHERE id > %s", (before[-1],))

st, page, _ = get("/api/ghosts/tasks/page", project="PAGE", limit=10)
check("total counts every match", page["total"] == TOTAL, page["total"])
check("a cursor nobody issued is refused",
      get("/api/ghosts/tasks/page", project="PAGE", cursor="nope")[0] == 422)
check("so is one used with the other order",
      get("/api/ghosts/tasks/page", project="PAGE", cursor=page["next_cursor"],
          order="asc")[0] == 422)

print("\n== date windows ==")
day2 = {"since": "2026-01-02T00:00:00Z", "until": "2026-01-03T00:00:00Z"}
seen, _ = walk(limit=300, **day2)
check("since is inclusive and until exclusive", seen == ids[1000:2000][::-1], len(seen))
seen, _ = walk(limit=5000, since="2026-01-01T19:00:00-05:00", until="2026-01-03T01:00:00+01:00")
check("offsets are honored", seen == ids[1000:2000][::-1], len(seen))
done = [i for n, i in enumerate(ids, 1) if n % 3 == 0]
seen, _ = walk(limit=300, time_field="finished", **day2)
check("time_field=finished windows on the finish time",
      seen == [i for n, i in enumerate(ids[:1000], 1) if n % 3 == 0][::-1], len(seen))
seen, _ = walk(limit=900, kind="nmap", state="complete", **day2)
check("combined with kind and state",
      seen == [i for n, i in enumerate(ids, 1)
               if 1000 < n <= 2000 and n % 6 == 0][::-1], len(seen))
check("a window on started excludes tasks that never started",
      walk(time_field="started", since="2000-01-01T00:00:00Z")[0] == [])
for bad in ("2026-01-02T00:00:00", "yesterday"):
    check(f"{bad!r} is refused",
          get("/api/ghosts/tasks/page", project="PAGE", since=bad)[0] == 422)
check("a ghost filter nobody matches is empty",
      get("/api/ghosts/tasks/page", project="PAGE", agent_id=999999)[1]["total"] == 0)

print("\n== counts ==")
st, s, _ = get("/api/ghosts/tasks/summary", project="PAGE")
check("total and by state", s["total"] == TOTAL
      and s["by_state"] == {"complete": len(done), "awaiting": TOTAL - len(done)}, s)
check("by status and kind", s["by_status"] == {"done": len(done), "queued": TOTAL - len(done)}
      and s["by_kind"] == {"nmap": 3000, "httpx": 3000}, s)
st, s, _ = get("/api/ghosts/tasks/summary", project="PAGE", **day2)
check("a window's counts", s["total"] == 1000 and s["by_kind"] == {"nmap": 500, "httpx": 500}, s)
check("the old counts route is unchanged",
      get("/api/ghosts/tasks/counts", project="PAGE")[1]["complete"] == len(done))

print("\n== MCP ==")
os.environ["ODDJOB_URL"] = BASE
os.environ["ODDJOB_API_KEY"] = key
import oddjob_mcp as M  # noqa: E402

first = asyncio.run(M.list_ghost_tasks("PAGE", limit=5000))
rest = asyncio.run(M.list_ghost_tasks("PAGE", limit=5000, cursor=first["next_cursor"]))
check("list_ghost_tasks reaches past 5,000",
      [t["id"] for t in first["items"] + rest["items"]] == ids[::-1]
      and first["has_more"] and first["truncated"] and not rest["has_more"]
      and first["total"] == TOTAL, (first["total"], rest.get("returned")))
w = asyncio.run(M.list_ghost_tasks("PAGE", **day2))
check("...takes a window", w["total"] == 1000 and w["returned"] == 100, w["total"])
s = asyncio.run(M.ghost_task_summary("PAGE", **day2))
check("ghost_task_summary counts it", s["total"] == 1000, s)
one = asyncio.run(M.ghost_task_status("PAGE", ids[0]))
check("ghost_task_status finds the oldest task", one.get("id") == ids[0], one)
p = asyncio.run(M.project_timeline("PAGE", kinds="scan", limit=300, **day2))
# Finished on 2 January: the first day's block.
check("project_timeline takes a window and says there is more",
      p["total"] == 333 and p["has_more"] and p["next_offset"] == 300, p.get("total"))
p2 = asyncio.run(M.project_timeline("PAGE", kinds="scan", limit=300, offset=300, **day2))
check("...and the next offset ends it",
      p2["returned"] == 33 and not p2["has_more"] and p2["next_offset"] is None, p2)

print("\n== the log book takes a window and an offset ==")
call("/api/targets?project=PAGE", "POST", {"host": "web.acme.example"}, token=admin)
for n in range(3):
    call("/api/targets/PAGE/web.acme.example/logbook", "POST",
         {"action": f"probe {n}", "outcome": "info"}, token=admin)
for host in (None, "web.acme.example"):
    lb = asyncio.run(M.list_logbook("PAGE", host=host, limit=2))
    nxt = asyncio.run(M.list_logbook("PAGE", host=host, limit=2, offset=lb["next_offset"]))
    check(f"offset reaches the rest ({host or 'engagement'})",
          lb["has_more"] and nxt["returned"] == 1 and not nxt["has_more"], (lb, nxt))
    empty = asyncio.run(M.list_logbook("PAGE", host=host, until="2000-01-01T00:00:00Z"))
    late = asyncio.run(M.list_logbook("PAGE", host=host, since="2000-01-01T00:00:00Z"))
    check("...and since/until apply", empty["total"] == 0 and late["total"] == 3,
          (empty, late))
t = asyncio.run(M.list_targets("PAGE", offset=1))
check("list_targets takes an offset", t["returned"] == 0 and not t["has_more"], t)

print("\n== the agent's tools ==")
from sqlalchemy import select  # noqa: E402

from app.agent.tools import build  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import Project, User  # noqa: E402


async def agent():
    async with SessionLocal() as session:
        pr = (await session.execute(select(Project).where(Project.code == "PAGE"))).scalar_one()
        u = (await session.execute(select(User).where(User.username == "root"))).scalar_one()
        t = {x.name: x for x in build(session, pr, u, False, role="admin")}
        a = await t["list_ghost_tasks"].fn(limit=5000)
        b = await t["list_ghost_tasks"].fn(limit=5000, cursor=a["next_cursor"])
        check("the agent pages the same way",
              [x["id"] for x in a["tasks"] + b["tasks"]] == ids[::-1]
              and a["has_more"] and not b["has_more"], (a.get("total"), len(b["tasks"])))
        c = await t["ghost_task_summary"].fn(**day2)
        check("...and counts", c["total"] == 1000, c)
        e = await t["list_ghost_tasks"].fn(since="yesterday")
        check("...and is told a bad time is bad", "error" in e, e)


asyncio.run(agent())

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
