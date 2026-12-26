"""Reading many Ghost tasks at once, and counting why they failed.

One bulk row has to say what the one-task routes say, leave out what they
leave out, and account for every id asked about. A walk has to reach every
task while others are queued and retried. The example collector is run as a
person would run it.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import subprocess
import tempfile
import urllib.error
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
    r = urllib.request.Request(BASE + path, method=method)
    if body is not None:
        r.data = json.dumps(body).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=120) as x:
            raw = x.read()
            return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:600].decode()


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
key = call("/api/auth/keys?name=mcp", "POST", token=admin)[1]["key"]
for code in ("BULK", "OTHER"):
    call("/api/projects", "POST", {"code": code, "name": code, "client": "ACME"}, token=admin)


def person(name, role=None):
    call("/api/users", "POST", {"username": name, "password": f"{name}-password-1",
                               "email": f"{name}@acme.example"}, token=admin)
    if role:
        call("/api/projects/BULK/acl", "POST", {"username": name, "role": role}, token=admin)
    return call("/api/auth/login", "POST",
                {"username": name, "password": f"{name}-password-1"})[1]["access_token"]


viewer, member, stranger = person("viewer", "readonly"), person("member", "user"), person("nobody")
# The server adds a suffix to a Ghost's name, so read it back.
_made = call("/api/ghosts?project=BULK", "POST", {"name": "scan-10"}, token=admin)[1]["agent"]
GHOST, NAME = _made["id"], _made["name"]


def bulk(token=None, project="BULK", **body):
    return call(f"/api/ghosts/tasks/detail?project={project}", "POST", body, token=token or admin)


def failures(token=None, **params):
    q = "&".join(f"{k}={v}" for k, v in {"project": "BULK", **params}.items())
    return call(f"/api/ghosts/tasks/failures?{q}", token=token or admin)


# 2,400 tasks on BULK, one a minute: a third done, a third failed, a third
# waiting. The failures are the same three faults on different hosts.
TOTAL = 2400
SEED = """
INSERT INTO agent_tasks (project_id, agent_id, kind, args, status, attempts, error, summary,
                         output, exit_code, created_at, updated_at, finished_at)
SELECT p.id, CASE WHEN g %% 3 = 2 THEN NULL ELSE %(ghost)s::int END,
       CASE WHEN g %% 2 = 0 THEN 'nmap' ELSE 'httpx' END,
       json_build_object('targets', json_build_array('h' || g || '.acme.example'))::text,
       (ARRAY['done', 'failed', 'queued'])[g %% 3 + 1],
       CASE WHEN g %% 3 = 1 THEN 3 ELSE 0 END,
       CASE WHEN g %% 3 <> 1 THEN NULL
            WHEN g %% 5 = 0 THEN 'dial tcp 192.0.2.' || g %% 250 || ':443: connection refused'
                                 || ' [not retryable; restart it by hand to try again]'
            WHEN g %% 5 = 1 THEN 'nmap timed out after ' || g || 's on h' || g || '.acme.example'
            ELSE 'the agent was killed on ' || %(name)s || ' at 2026-01-01T00:00:' || lpad((g %% 60)::text, 2, '0') || 'Z'
       END,
       'summary ' || g, repeat('x', g), 0,
       timestamptz '2026-01-01T00:00:00Z' + g * interval '1 minute',
       timestamptz '2026-01-02T00:00:00Z' + g * interval '1 minute',
       CASE WHEN g %% 3 <> 2 THEN timestamptz '2026-01-02T00:00:00Z' + g * interval '1 minute' END
FROM generate_series(1, %(n)s) g, projects p WHERE p.code = %(code)s ORDER BY g
RETURNING id
"""
INSERT = """
INSERT INTO agent_tasks (project_id, agent_id, kind, args, status, attempts, error, summary, output,
                         import_result, created_at, updated_at, finished_at)
SELECT id, %(agent)s, %(kind)s, %(args)s, %(status)s, 1, %(error)s, %(summary)s, %(output)s,
       %(imp)s, now(), now(), now() FROM projects WHERE code = 'BULK' RETURNING id
"""


def insert(**kw):
    row = {"agent": GHOST, "kind": "nmap", "args": '{"targets": ["web.acme.example"]}',
           "status": "done", "error": None, "summary": None, "output": None, "imp": None, **kw}
    with connect() as con:
        return con.execute(INSERT, row).fetchone()[0]


def sql(text, *args):
    with connect() as con:
        cur = con.execute(text, args)
        return cur.fetchall() if cur.description else None


with connect() as con:
    ids = sorted(r[0] for r in con.execute(SEED, {"ghost": GHOST, "name": NAME, "n": TOTAL, "code": "BULK"}))
    theirs = sorted(r[0] for r in con.execute(SEED, {"ghost": None, "name": NAME, "n": 6, "code": "OTHER"}))
failed = [i for n, i in enumerate(ids, 1) if n % 3 == 1]


def walk(between=None, **body):
    seen, missing, pages, cursor = [], [], 0, None
    while True:
        st, page = bulk(cursor=cursor, **body)
        assert st == 200, (st, page)
        seen += [t["id"] for t in page["items"]]
        missing += page["missing"]
        pages += 1
        assert page["has_more"] == (page["next_cursor"] is not None), page["next_cursor"]
        cursor = page["next_cursor"]
        if not cursor:
            return seen, missing, pages
        if between:
            between(seen)


print("== by filter ==")
st, page = bulk(state="failed", limit=1000)
check("every failed task on one page", st == 200 and
      [t["id"] for t in page["items"]] == failed[::-1] and not page["has_more"],
      (st, len(page.get("items", [])) if st == 200 else page))
row = page["items"][0]
check("the answer has the shape every bulk route has",
      set(page) == {"items", "missing", "errors", "has_more", "next_cursor", "truncated"}, set(page))
check("output is left out and its size given",
      "output" not in row and row["output_size"] > 0, row)
check("a row says what the attempt was", row["attempts"] == 3 and row["updated_at"]
      and row["finished_at"] and row["agent_name"] == NAME, row)
seen, _, pages = walk(state="failed", limit=150)
check("a walk by cursor reaches them all once", seen == failed[::-1] and pages == 6, (len(seen), pages))
check("oldest first too", walk(state="failed", limit=333, order="asc")[0] == failed)
window = {"since": "2026-01-02T01:00:00Z", "until": "2026-01-02T02:00:00Z",
          "time_field": "finished"}
check("a window on the finish time", walk(state="failed", **window)[0]
      == [i for n, i in enumerate(ids, 1) if 60 <= n < 120 and n % 3 == 1][::-1])
check("combined with kind", walk(state="failed", kind="nmap")[0]
      == [i for n, i in enumerate(ids, 1) if n % 6 == 4][::-1])

print("\n== one row is what the one-task routes say ==")
for tid in (ids[0], ids[2]):
    one = call(f"/api/ghosts/tasks/{tid}?project=BULK", token=admin)[1]
    per = call(f"/api/ghosts/{GHOST}/tasks?project=BULK&task_id={tid}", token=admin)[1][0]
    b = bulk(ids=[tid])[1]["items"][0]
    differ = [k for k in b if k in one and k != "output" and one[k] != b[k]] + \
             [k for k in b if k in per and k != "priority" and per[k] != b[k]]
    check("the same values", not differ, {k: (b[k], one.get(k), per.get(k)) for k in differ})
held = insert(imp=json.dumps({"needs_decision": True, "unknown_hosts": [{"host": "new.acme.example"}]}))
b = bulk(ids=[held])[1]["items"][0]
check("a held import asks for a decision and names the hosts",
      b["needs_decision"] and b["unknown_hosts"] == ["new.acme.example"]
      and b["import_result"]["needs_decision"], b)
pool = bulk(ids=[ids[1]])[1]["items"][0]
check("a task in the pool says it has no detail",
      pool["detail_available"] is False and "pool" in pool["note"]
      and pool["import_result"] is None, pool)
back = insert(agent=None, status="queued", error="attempt 1 on scan-10 failed, requeued: x",
              summary="old", output="old", imp='{"created": 3}')
b = bulk(ids=[back], include_output=True)[1]["items"][0]
check("one that went back does not report its last run as this one's",
      b["detail_available"] is False and "went" not in b["note"] and "earlier run" in b["note"]
      and b["import_result"] is None and b["summary"] is None and b["output_size"] == 0
      and not b["output"] and b["attempts"] == 1 and "requeued" in b["notes"], b)
broken = insert(args="{not json", imp="[1]")
b = bulk(ids=[broken, held])[1]
check("stored text that does not parse costs nobody else their row",
      len(b["items"]) == 2 and "error" in b["items"][0]["import_result"], b)

print("\n== by id ==")
st, page = bulk(ids=[failed[0], theirs[0], 0, -1, 2**40, failed[1], failed[0]])
check("found ones once each, the rest named as missing",
      [t["id"] for t in page["items"]] == [failed[1], failed[0]]
      and sorted(page["missing"]) == sorted([theirs[0], 0, -1, 2**40]), page["missing"])
check("another project's task looks like one that never existed",
      bulk(ids=[theirs[0]])[1] == {**bulk(ids=[2**31 - 1])[1], "missing": [theirs[0]]})
gaps = [ids[-1] + 5000 + n for n in range(40)]
some = ids[::7]
seen, missing, pages = walk(ids=some + gaps + theirs, limit=100)
check("over several pages every id is accounted for once",
      seen == some[::-1] and sorted(missing) == sorted(gaps + theirs) and pages > 3,
      (len(seen), len(missing), pages))
seen, missing, _ = walk(ids=some + gaps, limit=100, order="asc")
check("in the other order as well", seen == some and missing == gaps, (len(seen), missing[:3]))
check("no ids is no tasks", bulk(ids=[])[1]["items"] == [])

print("\n== how much of each ==")
st, page = bulk(ids=[failed[0]], fields=["notes"])
check("only the fields asked for, and what identifies a row",
      set(page["items"][0]) == {"notes", "id", "kind", "state", "attempts", "finished_at",
                                "updated_at", "sensitive"}, page)
big = insert(output="\u00e9" * 3000)
b = bulk(ids=[big], include_output=True, output_bytes=1001)[1]["items"][0]
check("output is cut at the bytes asked for, on a whole character, and says so",
      b["output"] == "\u00e9" * 500 and b["output_truncated"] and b["output_size"] == 6000,
      (len(b["output"]), b["output_size"]))
b = bulk(ids=[big], include_output=True)[1]["items"][0]
check("...and not when it all fits", b["output"] == "\u00e9" * 3000 and not b["output_truncated"])
q = {"state": "failed", "include_output": True, "output_bytes": 5000, "max_bytes": 40_000}
st, page = bulk(**q)
size = len(json.dumps(page["items"], separators=(",", ":")))
check("a page ends at max_bytes and says so", page["truncated"] and page["has_more"]
      and len(page["items"]) > 1 and size < 42_000, (len(page["items"]), size))
check("...with nothing dropped", walk(**q)[0] == failed[::-1])
check("a row over the limit still comes, alone",
      len(bulk(ids=[big, held], include_output=True, max_bytes=1024)[1]["items"]) == 1)

print("\n== refusals ==")
for label, body, want in (
        ("ids with a filter", {"ids": [1], "state": "failed"}, "not both"),
        ("an unknown field", {"fields": ["stderr"]}, "no such field"),
        ("too many ids", {"ids": list(range(5001))}, "5000"),
        ("too large a page", {"limit": 1001}, "1000"),
        ("an unknown state", {"state": "lost"}, "no task state"),
        ("a time without a zone", {"since": "2026-01-02T00:00:00"}, "timezone"),
        ("a cursor nobody issued", {"cursor": "nope"}, "cursor"),
        ("a misspelled filter", {"kinds": "nmap"}, "kinds")):
    st, r = bulk(**body)
    check(label, st == 422 and want in str(r), (st, r))

print("\n== who may read ==")
check("no key, no answer", call("/api/ghosts/tasks/detail?project=BULK", "POST", {})[0] in (401, 403))
for path, method, body in (("bulk", "POST", {}), ("failures", "GET", None)):
    check(f"someone with no role is told there is no such project ({path})",
          call(f"/api/ghosts/tasks/{path}?project=BULK", method, body, token=stranger)[0] == 404)
for who, token in (("a read-only user", viewer), ("a member", member)):
    check(f"{who} reads", len(bulk(token, state="failed")[1]["items"]) == 500)
MARK = "synthetic-token-4411"
secret = insert(kind="katana", status="failed", error=f"401 for {MARK}", summary=MARK, output=MARK,
                imp=json.dumps({"error": MARK}),
                args=json.dumps({"targets": ["app.acme.example"],
                                 "headers": [f"Authorization: Bearer {MARK}"]}))
st, page = bulk(viewer, ids=[secret], include_output=True)
check("a read-only user is not told what a signed-in task said",
      page["items"][0]["sensitive"] and MARK not in json.dumps(page), page)
b = bulk(member, ids=[secret], include_output=True)[1]["items"][0]
check("a member is, but not the header that was sent",
      b["output"] == MARK and MARK not in json.dumps(b["args"]), b)
st, r = failures(viewer)
check("nor by the failure summary", st == 200 and MARK not in json.dumps(r)
      and any(g["sensitive"] and g["reason"] == "[withheld]" for g in r["groups"]), r)
receipt = {"state": "not_authenticated", "reused": False, "fresh": True, "account_id": 3,
           "facts": {"status": 401, "note": MARK}}
replay = insert(kind="browser_replay", args=json.dumps({"account_id": 3, "url":
                f"https://app.acme.example/?t={MARK}"}), output=json.dumps(receipt), error=MARK,
                status="failed")
for who, token in (("a member", member), ("a read-only user", viewer)):
    st, page = bulk(token, ids=[replay], include_output=True)
    check(f"{who} gets a sign-in check's receipt and nothing else of it",
          page["items"][0]["browser_result"]["facts"] == {"status": 401, "reason": "http_denied"}
          and MARK not in json.dumps(page), page)
sql("DELETE FROM agent_tasks WHERE id = ANY(%s)", [secret, replay, held, back, broken, big])

print("\n== why they failed ==")
st, r = failures()
check("every failure is counted", r["total"] == len(failed)
      and sum(g["count"] for g in r["groups"]) == len(failed), r.get("total"))
check("the same fault on many hosts is one row for each kind",
      len(r["groups"]) == 6 and {g["reason"] for g in r["groups"]} == {
          "dial tcp <address>: connection refused",
          "nmap timed out after <n>s on <host>",
          "the agent was killed on <ghost> at <time>"}, [g["reason"] for g in r["groups"]])
check("under a fixed word", set(r["by_category"]) ==
      {"connection failed", "timed out", "ghost stopped"}
      and sum(r["by_category"].values()) == len(failed), r["by_category"])
g = r["groups"][0]
got = bulk(ids=g["example_ids"])[1]["items"]
check("its examples are failures of that kind", len(got) == 5
      and all(t["state"] == "failed" and t["kind"] == g["kind"] for t in got), g)
st, r = failures(limit=2, examples=1)
check("what is past the limit is counted, not hidden", len(r["groups"]) == 2
      and r["other_groups"] == 4
      and r["other_tasks"] + sum(g["count"] for g in r["groups"]) == len(failed), r)
st, r = failures(**window)
check("over a window", r["total"] == 20, r["total"])
check("by kind", failures(kind="nmap")[1]["by_kind"] == {"nmap": 400})
check("a reason keeps nothing that names a host",
      not any("acme" in g["reason"] or "192.0" in g["reason"] for g in r["groups"]), r["groups"])
sql("UPDATE agent_tasks SET error = NULL WHERE id = %s", failed[0])
check("no reason is a reason", failures()[1]["by_category"].get("no reason given") == 1)

print("\n== while the queue moves ==")


def churn(seen):
    """Between pages: one more task fails, and one already read is restarted."""
    insert(status="failed", error="new")
    call(f"/api/ghosts/tasks/{seen[-1]}/retry?project=BULK", "POST", {}, token=admin)


before = bulk(ids=[failed[-1]])[1]["items"][0]
seen, _, pages = walk(churn, state="failed", limit=200)
check("a walk neither repeats nor misses a task",
      len(seen) == len(set(seen)) and seen == failed[::-1], (len(seen), pages))
moved = [i for i in seen if bulk(ids=[i], fields=[])[1]["items"][0]["state"] == "awaiting"][:3]
now = bulk(ids=[moved[0]])[1]["items"][0]
check("a restarted task shows it: attempts at 0, a later updated_at, no old result",
      now["attempts"] == 0 and now["updated_at"] > before["updated_at"]
      and not now["detail_available"], now)
listed = call(f"/api/ghosts/tasks/page?project=BULK&task_id={moved[0]}", token=admin)[1]["items"][0]
check("the list carries updated_at too, to compare with",
      listed["updated_at"] == now["updated_at"], listed)

print("\n== how many at once ==")
from fastapi import HTTPException  # noqa: E402

from app.bulkops import Slots  # noqa: E402

slots = Slots(total=3, each=2)
with slots.hold(1), slots.hold(1):
    try:
        with slots.hold(1):
            check("a third for one user is refused", False)
    except HTTPException as e:
        check("a third for one user is refused, with when to come back",
              e.status_code == 429 and e.headers == {"Retry-After": "1"}, e)
    with slots.hold(2):
        try:
            with slots.hold(3):
                check("a fourth in all is refused", False)
        except HTTPException as e:
            check("a fourth in all is refused", e.status_code == 429)
with slots.hold(1), slots.hold(3):
    check("a slot is given back", True)

print("\n== a failure's reason ==")
from app import taskfailures as tf  # noqa: E402

for said, want, word in (
        ("GET https://web.acme.example:8443/a?b=c: context deadline exceeded",
         "GET <url> context deadline exceeded", "timed out"),
        ("open /usr/share/lists/common.txt: no such file or directory",
         "open <path>: no such file or directory", "tool missing"),
        ("lookup web.acme.example: no such host [3 attempts; restart it by hand to try again]",
         "lookup <host>: no such host", "name did not resolve"),
        ("2001:db8::1 unreachable", "<address> unreachable", "connection failed"),
        ("exit status 1", "exit status <n>", "tool reported an error"),
        ("something else", "something else", "other"), ("", "no reason given", "no reason given")):
    check(repr(want), tf.reason(said) == want and tf.category(said) == word,
          (tf.reason(said), tf.category(said)))
names = tf.ghost_names(["scan-1", "scan-10", "a"])
check("a Ghost's name is matched whole", tf.reason("died on scan-10", names) == "died on <ghost>")

print("\n== MCP ==")
os.environ["ODDJOB_URL"] = BASE
os.environ["ODDJOB_API_KEY"] = key
import oddjob_mcp as M  # noqa: E402

run = asyncio.run
b = run(M.get_ghost_tasks("BULK", ids=[ids[0], theirs[0]]))
check("get_ghost_tasks returns rows and names the rest",
      [t["id"] for t in b["items"]] == [ids[0]] and b["missing"] == [theirs[0]], b)
one = run(M.ghost_task_status("BULK", ids[0]))
check("ghost_task_status is the same row", {**b["items"][0], "browser_result": None}
      == {**one, "browser_result": None}, one)
cursor, seen = None, []
while True:
    b = run(M.get_ghost_tasks("BULK", status="done", limit=300, cursor=cursor, fields=[]))
    seen += [t["id"] for t in b["items"]]
    if not (cursor := b["next_cursor"]):
        break
check("it pages by filter", seen == [i for n, i in enumerate(ids, 1) if n % 3 == 0][::-1], len(seen))
s = run(M.ghost_failure_summary("BULK"))
check("ghost_failure_summary keeps reasons and examples for a model",
      s["total"] and s["groups"][0]["example_ids"] and "<" in s["groups"][0]["reason"], s)
secret = insert(kind="katana", status="failed", error=f"timed out with {MARK}", output=MARK,
                args=json.dumps({"targets": ["app.acme.example"], "headers": ["X-Key: " + MARK]}))
b = run(M.get_ghost_tasks("BULK", ids=[secret], include_output=True))
s = run(M.ghost_failure_summary("BULK", kind="katana"))
check("a model is not shown what a signed-in task said, and still gets its category",
      MARK not in json.dumps([b, s]) and s["groups"][0]["category"] == "timed out"
      and s["groups"][0]["example_ids"] == [secret] and b["items"][0]["updated_at"][:2] == "20",
      (b, s))

print("\n== the agent's tools ==")
from sqlalchemy import select  # noqa: E402

from app.agent.tools import build  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import Project, User  # noqa: E402


async def agent():
    async with SessionLocal() as session:
        pr = (await session.execute(select(Project).where(Project.code == "BULK"))).scalar_one()
        u = (await session.execute(select(User).where(User.username == "root"))).scalar_one()
        t = {x.name: x for x in build(session, pr, u, False, role="admin")}
        a = await t["get_ghost_tasks"].fn(ids=[ids[0], secret, theirs[0]], include_output=True)
        check("the agent reads in bulk, with the same withheld",
              [x["id"] for x in a["items"]] == [secret, ids[0]] and a["missing"] == [theirs[0]]
              and MARK not in json.dumps(a), a)
        f = await t["ghost_failure_summary"].fn()
        check("...and counts failures", f["total"] == s["total"] or f["total"] > 1, f["total"])
        e = await t["get_ghost_tasks"].fn(ids=[1], state="failed")
        check("...and is told what is wrong", "not both" in e.get("error", ""), e)


run(agent())

print("\n== the example collector ==")
script = _pathlib.Path(__file__).resolve().parents[2] / "scripts" / "collect_tasks.py"
sql("UPDATE agent_tasks SET finished_at = now() - interval '1 hour' WHERE status = 'failed'")
want = {r[0] for r in sql("SELECT t.id FROM agent_tasks t JOIN projects p ON p.id = t.project_id "
                          "WHERE p.code = 'BULK' AND t.status = 'failed'")}
with tempfile.TemporaryDirectory() as tmp:
    out = _pathlib.Path(tmp) / "failed.jsonl"

    def collect(*more):
        return subprocess.run([_sys.executable, str(script), "BULK", "--out", str(out),
                               "--limit", "100", *more], capture_output=True, text=True,
                              env={**os.environ, "ODDJOB_URL": BASE, "ODDJOB_API_KEY": key})

    r = collect()
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    check("it saves every failed task once", r.returncode == 0 and len(rows) == len(want)
          and {x["id"] for x in rows} == want, (r.stderr[-300:], len(rows), len(want)))
    check("...and does not print the key", key not in r.stdout + r.stderr)
    # As if stopped after the third page, with half a line of the fourth.
    state = json.loads((out.parent / "failed.jsonl.state").read_text())
    lines = out.read_bytes().splitlines(keepends=True)
    third = asyncio.run(M.get_ghost_tasks("BULK", limit=300, fields=[], **state["query"]))
    keep = b"".join(lines[:300])
    out.write_bytes(keep + b'{"id": 1')
    (out.parent / "failed.jsonl.state").write_text(json.dumps(
        {**state, "cursor": third["next_cursor"], "bytes": len(keep), "saved": 300, "done": False}))
    gone = json.loads(lines[0])["id"]
    call(f"/api/ghosts/tasks/{gone}/retry?project=BULK", "POST", {}, token=admin)
    r = collect()
    rows = [json.loads(x) for x in out.read_text().splitlines()]
    check("it continues where it stopped", r.returncode == 0 and len(rows) == len(want)
          and {x["id"] for x in rows} == want, (r.stderr[-300:], len(rows)))
    moved = [json.loads(x) for x in (out.parent / "failed.jsonl.changed").read_text().splitlines()]
    check("...and names the task that was restarted after it was read",
          [m["id"] for m in moved] == [gone] and moved[0]["now"][0] == "awaiting", moved)
    check("a different question does not continue the old one",
          collect("--state", "all").returncode != 0)

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
