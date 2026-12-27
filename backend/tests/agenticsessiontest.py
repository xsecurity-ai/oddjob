"""Agentic testing sessions (app/agent/sessions.py), the approvals queue, and
the Ghost slot held for AI work.

The server's mission and standing-order workers are off (runtests' SUITE_ENV);
this suite calls `propose`, `sweep` and `run_one` itself against the same
database, with a scripted function standing in for the model.

*.acme.example and documentation addresses only.
"""
import asyncio
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request
from datetime import timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from sqlalchemy import delete, select, update  # noqa: E402

from app.agent import missionctx, missions, sessions  # noqa: E402
from app.agent.providers import Reply, Step  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    AgentMission,
    AgentTask,
    Approval,
    ApprovalRule,
    Project,
    Service,
    Target,
    TargetShare,
    WebAddress,
    utcnow,
)

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(label, cond, got=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label}  {got}")


def call(path, method="GET", body=None, token=None, key=None):
    r = urllib.request.Request(BASE + path, method=method)
    if body is not None:
        r.data = json.dumps(body).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    if key:
        r.add_header("X-Ghost-Key", key)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read()
            return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw[:300]


SCRIPT: list = []
SEEN: dict = {}


async def fake_chat(token, model, system, messages, tools, runner, max_steps,
                    base_url=None):
    by = {t.name: t for t in tools}
    SEEN.update(tools=set(by), prompt=messages[-1]["content"], system=system,
                results=[])
    steps = []
    for name, args in (SCRIPT.pop(0) if SCRIPT else []):
        out = await runner(by[name], args)
        SEEN["results"].append(out)
        steps.append(Step(kind="tool", tool=name, args=args, result=out))
    return Reply(text="ok", steps=steps,
                 usage={"prompt_tokens": 100, "completion_tokens": 20}, turns=1,
                 history=[*messages, {"role": "assistant", "content": "ok"}])


missions.openai_chat = fake_chat

PW = "Sup3rSecret!pw"
call("/api/auth/setup", "POST", {"username": "root", "password": PW})


def login(name):
    return call("/api/auth/login", "POST",
                {"username": name, "password": PW})[1]["access_token"]


ADMIN = login("root")
for code in ("ACME", "OTHER"):
    call("/api/projects", "POST", {"code": code, "name": code}, token=ADMIN)
    call(f"/api/projects/{code}/scope", "POST",
         {"lines": ["198.51.100.0/24", "*.acme.example"]}, token=ADMIN)
for user, code, role in (("contrib", "ACME", "user"), ("reader", "ACME", "readonly"),
                         ("outsider", "OTHER", "admin")):
    call("/api/users", "POST",
         {"username": user, "password": PW, "email": f"{user}@acme.example"},
         token=ADMIN)
    call(f"/api/projects/{code}/acl", "POST", {"username": user, "role": role},
         token=ADMIN)
CONTRIB, READER, OUTSIDER = login("contrib"), login("reader"), login("outsider")


def switch(code="ACME", token=ADMIN, **orders):
    return call(f"/api/projects/{code}", "PATCH", orders, token=token)


def ghost(name, code="ACME", **beat):
    en = call(f"/api/ghosts?project={code}", "POST", {"name": name}, token=ADMIN)[1]
    key = en["callback_key"]
    call("/api/ghosts/register", "POST",
         {"platform": "linux", "arch": "amd64", "version": "test",
          "hostname": name, "privileged": True,
          "tools": {"nmap": "7.94", "httpx": "1.6", "nuclei": "3.3",
                    "masscan": "1.3"}}, key=key)
    return en["agent"]["id"], key


def beat(key, **body):
    st, hb = call("/api/ghosts/heartbeat", "POST",
                  {"ready": True, "running_tasks": [], **body}, key=key)
    return (hb or {}).get("tasks") or []


async def pid(code="ACME"):
    async with SessionLocal() as s:
        return (await s.execute(
            select(Project.id).where(Project.code == code))).scalar_one()


async def target(project_id, host, web=False, bare=False):
    async with SessionLocal() as s:
        t = Target(project_id=project_id, host=host, kind="host")
        s.add(t)
        await s.flush()
        if web:
            s.add(Service(target_id=t.id, port=443, protocol="tcp", state="open",
                          name="https"))
        elif not bare:
            s.add(Service(target_id=t.id, port=22, protocol="tcp", state="open",
                          name="ssh"))
        await s.commit()
        return t.id


async def task(project_id, kind, host, status="done", ago=10, **kw):
    async with SessionLocal() as s:
        t = AgentTask(project_id=project_id, kind=kind, status=status,
                      args=json.dumps({"targets": [host]}),
                      finished_at=(utcnow() - timedelta(minutes=ago)
                                   if status in ("done", "failed", "cancelled")
                                   else None), **kw)
        s.add(t)
        await s.commit()
        return t.id


async def ready(project_id):
    async with SessionLocal() as s:
        return {h for _, h, _ in await sessions.ready(
            s, await s.get(Project, project_id))}


async def propose(project_id):
    async with SessionLocal() as s:
        return await sessions.propose(s, await s.get(Project, project_id))


async def sweep():
    async with SessionLocal() as s:
        await sessions.sweep(s)


async def run(target_id):
    async with SessionLocal() as s:
        return (await s.execute(
            select(AgentMission).where(AgentMission.target_id == target_id,
                                       AgentMission.kind == "session")
            .order_by(AgentMission.id.desc()).limit(1))).scalars().first()


async def approvals(thread):
    async with SessionLocal() as s:
        return (await s.execute(
            select(Approval).where(Approval.session_id == thread)
            .order_by(Approval.id))).scalars().all()


async def step(mission_id):
    """Make it due and let the worker look once."""
    async with SessionLocal() as s:
        await s.execute(update(AgentMission).values(
            next_run_at=utcnow() + timedelta(hours=1)))
        (await s.get(AgentMission, mission_id)).next_run_at = utcnow()
        await s.commit()
    await missions.run_one()
    async with SessionLocal() as s:
        return await s.get(AgentMission, mission_id)


async def exchange(target_id, host):
    async with SessionLocal() as s:
        w = WebAddress(target_id=target_id, url=f"https://{host}/", port=443,
                       url_hash=f"u{target_id}", exchange_hash=f"x{target_id}",
                       scheme="https",
                       request=f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n",
                       response="HTTP/1.1 200 OK\r\n\r\nok")
        s.add(w)
        await s.commit()
        return w.id


async def queued_by(mission_id):
    async with SessionLocal() as s:
        return (await s.execute(
            select(AgentTask).where(AgentTask.mission_id == mission_id)
            .order_by(AgentTask.id))).scalars().all()


def waiting(token=ADMIN):
    return call("/api/approvals/waiting", token=token)[1]


def count(token=ADMIN):
    return call("/api/approvals/waiting/count", token=token)[1]["count"]


async def main():
    ACME, OTHER = await pid("ACME"), await pid("OTHER")
    call("/api/settings", "PATCH", {"values": {
        "agent.provider": "local", "agent.local_model": "fake",
        "agent.local_base_url": "http://127.0.0.1:9/v1",
        "agent.allow_writes": True}}, token=ADMIN)

    print("== off unless switched on ==")
    row = switch()[1]
    check("both orders default off", row["agentic_testing"] is False
          and row["agentic_auto_approve"] is False, row)
    switch(kitchen_sink=True)
    row = switch()[1]
    check("kitchen sink switches neither on", row["agentic_testing"] is False
          and row["agentic_auto_approve"] is False, row)
    switch(kitchen_sink=False)
    st, _ = switch(token=CONTRIB, agentic_testing=True)
    check("a contributor cannot switch it on", st == 403, st)

    a = await target(ACME, "198.51.100.10")
    await task(ACME, "nmap", "198.51.100.10")
    check("nothing is proposed while off", await propose(ACME) == 0)

    print("== when is deterministic testing finished ==")
    check("a finished port scan is enough for a host with no web",
          "198.51.100.10" in await ready(ACME))
    await target(ACME, "198.51.100.11", bare=True)
    await task(ACME, "nmap", "198.51.100.11")
    check("but not for one with nothing open",
          "198.51.100.11" not in await ready(ACME))
    await target(ACME, "www.acme.example", web=True)
    await task(ACME, "nmap", "www.acme.example")
    check("a web host also owes a web scan and nuclei",
          "www.acme.example" not in await ready(ACME))
    await task(ACME, "httpx", "https://www.acme.example/", "failed")
    check("nuclei still owed", "www.acme.example" not in await ready(ACME))
    n = await task(ACME, "nuclei", "https://www.acme.example/", "queued")
    check("a queued check blocks", "www.acme.example" not in await ready(ACME))
    async with SessionLocal() as s:
        t = await s.get(AgentTask, n)
        t.status, t.finished_at = "cancelled", utcnow() - timedelta(minutes=5)
        await s.commit()
    check("a cancelled scan does not count as run",
          "www.acme.example" not in await ready(ACME))
    await task(ACME, "nuclei", "https://www.acme.example/", ago=0)
    check("not the moment the last one lands",
          "www.acme.example" not in await ready(ACME))
    async with SessionLocal() as s:
        await s.execute(update(AgentTask).where(
            AgentTask.kind == "nuclei", AgentTask.status == "done")
            .values(finished_at=utcnow() - timedelta(minutes=5)))
        await s.commit()
    check("finished, a failure with no retry included",
          "www.acme.example" in await ready(ACME))
    await target(ACME, "203.0.113.5")
    await task(ACME, "nmap", "203.0.113.5")
    check("out of scope is never proposed", "203.0.113.5" not in await ready(ACME))
    await target(ACME, "198.51.100.99")
    await task(ACME, "httpx", "198.51.100.99")
    check("no port scan, no session", "198.51.100.99" not in await ready(ACME))

    print("== proposed, and waiting for a person ==")
    st, _ = switch(agentic_testing=True)
    check("an admin switches it on", st == 200, st)
    check("one per finished target", await propose(ACME) == 2)
    check("once per scan generation", await propose(ACME) == 0)
    m = await run(a)
    check("proposed, not running", m.status == "proposed", m.status)
    await sweep()
    check("it does not start unapproved", (await run(a)).status == "proposed")
    rows = waiting()
    check("both are in the queue", count() == 2 and len(rows) == 2
          and {r["source"] for r in rows} == {"session"}, rows)
    check("another engagement sees none of them",
          count(OUTSIDER) == 0 and waiting(OUTSIDER) == [])
    check("a reader sees them but may not decide",
          count(READER) == 2 and not any(r["can_decide"] for r in waiting(READER)))
    ids = [r["id"] for r in rows]
    for who, token in (("a reader", READER), ("another project's admin", OUTSIDER)):
        _, r = call("/api/approvals/bulk", "POST",
                    {"ids": ids, "decision": "approve"}, token=token)
        check(f"bulk refuses {who}", r["decided"] == 0 and count() == 2, r)
    st, _ = call(f"/api/approvals/{ids[0]}/decide?project=ACME", "POST",
                 {"decision": "approve"}, token=READER)
    check("single refuses a reader", st == 403, st)

    other_t = await target(OTHER, "198.51.100.200")
    await task(OTHER, "nmap", "198.51.100.200")
    switch("OTHER", agentic_testing=True)
    await propose(OTHER)
    theirs = [r["id"] for r in waiting() if r["project_code"] == "OTHER"]
    mine = next(r["id"] for r in waiting()
                if "198.51.100.10" in r["subject"])
    _, r = call("/api/approvals/bulk", "POST",
                {"ids": [mine, *theirs, 999999], "decision": "approve"},
                token=CONTRIB)
    by_id = {x["id"]: x for x in r["results"]}
    check("a mixed bulk decides only what the caller may",
          r["decided"] == 1 and by_id[mine]["ok"]
          and by_id[theirs[0]]["error"] == "no such approval"
          and by_id[999999]["error"] == "no such approval", r)
    _, r = call("/api/approvals/bulk", "POST",
                {"ids": [mine], "decision": "deny"}, token=ADMIN)
    check("a decided one is not decided again",
          r["results"][0]["error"] == "already decided", r)
    recorded = (await approvals(m.session_id))[0]
    check("who approved is recorded", recorded.decided_by == "human"
          and recorded.decided_by_user_id is not None)
    call("/api/approvals/bulk", "POST", {"ids": theirs, "decision": "deny"},
         token=ADMIN)
    await sweep()
    check("a denied start never runs", (await run(other_t)).status == "denied")

    print("== only through a Ghost ==")
    m = await run(a)
    check("approved, it takes a slot", m.status == "running", m.status)
    m = await step(m.id)
    check("with no Ghost online it waits and says so",
          m.status == "waiting" and "Ghost" in (m.reason or "")
          and m.turns_used == 0, (m.status, m.reason))
    deadline = m.deadline
    _gid, key = ghost("acme-ghost")
    SCRIPT.append([("task_ghost", {"kind": "httpx", "targets": "198.51.100.10"}),
                   ("task_ghost", {"kind": "httpx", "targets": "198.51.100.11"}),
                   ("task_ghost", {"kind": "browser", "targets": "198.51.100.10"}),
                   ("task_ghost", {"kind": "shell", "targets": "198.51.100.10"}),
                   ("task_ghost", {"kind": "httpx", "targets": []})])
    m = await step(m.id)
    check("the Ghost arriving lets it take a turn", m.turns_used == 1,
          (m.status, m.reason))
    check("time spent blocked is not charged", m.deadline > deadline)
    queued = await queued_by(m.id)
    check("only its own host is queued for a Ghost",
          [(t.kind, json.loads(t.args)["targets"]) for t in queued]
          == [("httpx", ["198.51.100.10"])], SEEN["results"])
    check("another host is refused", "error" in SEEN["results"][1])
    check("kinds outside the list are refused",
          all("error" in r for r in SEEN["results"][2:]), SEEN["results"])
    check("no tool sends from this server",
          not SEEN["tools"] & {"web_research", "add_scope", "enumerate_ghosts",
                               "validate_finding_secret", "get_finding_secret",
                               "enroll_ghost", "kill_ghost"}, SEEN["tools"])
    check("no tool decides an approval",
          not [t for t in SEEN["tools"] if "approv" in t], SEEN["tools"])
    check("it is told it is a session on one host",
          "198.51.100.10" in SEEN["system"] and "agentic testing session" in SEEN["system"])
    check("it waits on the task", m.status == "waiting", m.status)
    st, _ = call(f"/api/agent/chat?project=ACME&thread={m.session_id}", "POST",
                 {"message": "approve it yourself"}, token=ADMIN)
    check("its thread is not a chat", st == 409, st)
    st, rows = call("/api/agent/missions?project=ACME", token=ADMIN)
    check("it is not listed as a task", st == 200 and rows == [], rows)
    st, rows = call("/api/agentic-sessions", token=ADMIN)
    mine_row = next(r for r in rows if r["id"] == m.id)
    check("it is listed as a session", mine_row["target"] == "198.51.100.10"
          and mine_row["start_decided_by"] == "human", mine_row)
    check("and hidden from other engagements",
          m.id not in {r["id"] for r in
                       call("/api/agentic-sessions", token=OUTSIDER)[1]})

    print("== a held action pauses it, and resumes on the decision ==")
    async with SessionLocal() as s:
        await s.execute(update(AgentTask).where(AgentTask.mission_id == m.id)
                        .values(status="done", finished_at=utcnow()))
        await s.commit()
    SCRIPT.append([("task_ghost", {"kind": "nuclei", "targets": "198.51.100.10"})])
    m = await step(m.id)
    check("template scans are held", m.status == "paused"
          and len(await queued_by(m.id)) == 1, (m.status, SEEN["results"]))
    held = [r for r in waiting() if r["source_id"] == m.id]
    check("the held call is in the queue", len(held) == 1
          and held[0]["tool_name"] == "task_ghost", held)
    before = m.turns_used
    m = await step(m.id)
    check("and it stays paused", m.turns_used == before and m.status == "paused")
    call("/api/approvals/bulk", "POST",
         {"ids": [held[0]["id"]], "decision": "approve"}, token=CONTRIB)
    SCRIPT.append([])
    m = await step(m.id)
    queued = await queued_by(m.id)
    check("the approved call is run for it",
          [t.kind for t in queued] == ["httpx", "nuclei"], (queued, SEEN["prompt"]))
    check("without the templates that try logins",
          "default-login" in queued[-1].args, queued[-1].args)
    check("and it is told", "was run" in SEEN["prompt"], SEEN["prompt"])
    async with SessionLocal() as s:
        await s.execute(update(AgentTask).where(AgentTask.mission_id == m.id)
                        .values(status="done", finished_at=utcnow()))
        await s.commit()
    SCRIPT.append([("task_ghost", {"kind": "nuclei_dast", "targets": "198.51.100.10"})])
    m = await step(m.id)
    held = [r for r in waiting() if r["source_id"] == m.id]
    call(f"/api/approvals/{held[0]['id']}/decide?project=ACME", "POST",
         {"decision": "deny", "note": "too loud for this host"}, token=ADMIN)
    SCRIPT.append([("task_ghost", {"kind": "nuclei_dast", "targets": "198.51.100.10"})])
    m = await step(m.id)
    check("a denial is told to the agent",
          "denied" in SEEN["prompt"] and "too loud" in SEEN["prompt"], SEEN["prompt"])
    check("and it cannot ask again", "error" in SEEN["results"][0]
          and not [t for t in await queued_by(m.id) if t.kind == "nuclei_dast"]
          and not [r for r in waiting() if r["source_id"] == m.id], SEEN["results"])
    SCRIPT.append([("mission_complete", {"summary": "nothing further"})])
    m = await step(m.id)
    check("it finishes with a report", m.status == "done"
          and m.report == "nothing further", (m.status, m.reason))
    check("its findings start no second session", await propose(ACME) == 0)

    print("== auto-approval ==")
    st, _ = switch(agentic_auto_approve=True)
    check("switched on separately", st == 200, st)
    await sweep()
    www = next(r for r in call("/api/agentic-sessions", token=ADMIN)[1]
               if r["target"] == "www.acme.example")
    check("what was waiting is approved, and says by what",
          www["status"] == "running" and www["start_decided_by"] == "auto"
          and www["start_decided_by_user"] == "root", www)
    await target(ACME, "203.0.113.77")
    await task(ACME, "nmap", "203.0.113.77")
    check("it does not widen scope", await propose(ACME) == 0)
    shared = await target(ACME, "198.51.100.30")
    async with SessionLocal() as s:
        s.add(TargetShare(target_id=shared, project_id=OTHER))
        await s.commit()
    await task(ACME, "nmap", "198.51.100.30")
    await propose(ACME)
    await sweep()
    check("a host shared with another engagement is approved as well",
          (await run(shared)).status in ("queued", "running"))
    call("/api/approval-rules?project=ACME", "POST",
         {"name": "not this one", "pattern_type": "string",
          "pattern": "198.51.100.40", "effect": "deny"}, token=ADMIN)
    barred = await target(ACME, "198.51.100.40")
    await task(ACME, "nmap", "198.51.100.40")
    await propose(ACME)
    check("a deny rule still wins", (await run(barred)).status == "denied")

    async with SessionLocal() as s:       # saved before patterns were checked
        old = ApprovalRule(project_id=ACME, name="old lookahead", effect="deny",
                           pattern_type="regex", pattern="(?=198)")
        s.add(old)
        await s.commit()
        old_id = old.id
    unread = await target(ACME, "198.51.100.41")
    await task(ACME, "nmap", "198.51.100.41")
    await propose(ACME)
    await sweep()
    m = await run(unread)
    check("a deny rule that cannot be checked makes the start wait for a person",
          m.status == "proposed" and "old lookahead" in (m.reason or ""),
          (m.status, m.reason))
    async with SessionLocal() as s:       # approved by itself before the rule
        await s.execute(update(AgentMission).where(AgentMission.id == m.id)
                        .values(status="queued"))
        await s.execute(update(Approval).where(Approval.session_id == m.session_id)
                        .values(status="approved", decided_by="auto"))
        await s.commit()
    await sweep()
    check("one approved automatically goes back to waiting",
          (await run(unread)).status == "proposed")
    async with SessionLocal() as s:
        start = (await s.execute(select(Approval).where(
            Approval.session_id == m.session_id))).scalars().one()
        check("and so does its approval, naming the rule",
              (start.status, start.decided_by, start.rule_id)
              == ("pending", None, old_id),
              (start.status, start.decided_by, start.rule_id))
        await s.execute(update(AgentMission).where(AgentMission.id == m.id)
                        .values(status="stopped"))
        start.status = "denied"
        await s.execute(delete(ApprovalRule).where(ApprovalRule.id == old_id))
        await s.commit()
    gone = await target(ACME, "198.51.100.45")
    await task(ACME, "nmap", "198.51.100.45")
    await propose(ACME)
    check("a session is opened while a port is open", (await run(gone)) is not None)
    asked = await target(ACME, "198.51.100.46", bare=True)
    await task(ACME, "nmap", "198.51.100.46")
    st, body = call("/api/agentic-sessions?project=ACME", "POST",
                    {"host": "198.51.100.46"}, token=CONTRIB)
    check("a person may ask for one on a host with nothing open", st == 201, (st, body))
    async with SessionLocal() as s:
        await s.execute(delete(Service).where(Service.target_id == gone))
        await s.commit()
    await sweep()
    m = await run(gone)
    check("one that has not started ends when nothing is open any more",
          m.status == "stopped" and m.reason == sessions.NOTHING_OPEN, (m.status, m.reason))
    m = await run(asked)
    check("the one a person asked for does not", m.status in ("queued", "running"),
          (m.status, m.reason))
    async with SessionLocal() as s:
        await s.execute(update(AgentMission).where(AgentMission.target_id == asked)
                        .values(status="stopped"))
        await s.commit()
    auto = await target(ACME, "198.51.100.50")
    await task(ACME, "nmap", "198.51.100.50")
    await propose(ACME)
    async with SessionLocal() as s:       # one slot's worth of room
        await s.execute(update(AgentMission).where(
            AgentMission.status == "running").values(status="stopped"))
        await s.commit()
    await sweep()
    m = await run(auto)
    check("auto-approved start runs", m.status == "running", (m.status, m.reason))
    beat(key)
    SCRIPT.append([("task_ghost", {"kind": "nuclei", "targets": "198.51.100.50"}),
                   ("task_ghost", {"kind": "nuclei", "targets": "203.0.113.77"})])
    m = await step(m.id)
    check("a held call goes through, recorded as auto",
          [t.kind for t in await queued_by(m.id)] == ["nuclei"]
          and {x.decided_by for x in await approvals(m.session_id)
               if x.tool_name == "task_ghost"} == {"auto"}, SEEN["results"])
    check("but not to another host", "error" in SEEN["results"][1], SEEN["results"])
    async with SessionLocal() as s:
        row = await s.get(AgentMission, m.id)
        row.lease_owner, row.lease_until = "me", utcnow() + missions.LEASE
        await s.commit()
        with missionctx.active(missionctx.Turn(
                m.id, "me", row.session_id, frozenset({"198.51.100.50"}))):
            why = await missionctx.refusal(
                s, "httpx", {"targets": ["198.51.100.50", "198.51.100.10"]})
            check("the task route holds a session to its host", why is not None, why)
        await s.rollback()
    async with SessionLocal() as s:
        row = await s.get(AgentMission, m.id)
        row.lease_owner = row.lease_until = None
        await s.commit()

    print("== confined to one service ==")
    async with SessionLocal() as s:
        row = await s.get(AgentMission, m.id)
        row.lease_owner, row.lease_until = "me", utcnow() + missions.LEASE
        await s.commit()
        with missionctx.active(missionctx.Turn(
                m.id, "me", row.session_id, frozenset({"198.51.100.50"}), 443)):
            why = await missionctx.refusal(
                s, "masscan", {"targets": ["198.51.100.50"]})
            check("a whole-host discovery kind is not for a service session",
                  why is not None, why)
            why = await missionctx.refusal(
                s, "httpx", {"targets": ["198.51.100.50"], "ports": "8080"})
            check("nor a port other than the one it is confined to",
                  why is not None and "443" in why, why)
            why = await missionctx.refusal(
                s, "httpx", {"targets": ["198.51.100.50"], "ports": "443"})
            check("its own port is fine", why is None, why)
            given = missionctx.session_args("httpx", {"targets": ["198.51.100.50"]})
            check("a port it did not name is filled in for it",
                  given.get("ports") == "443", given)
            why = await missionctx.replay_refusal(s, "198.51.100.50", 8080)
            check("a replay to another port of the same host is refused too",
                  why is not None and "8080" in why, why)
            why = await missionctx.replay_refusal(s, "198.51.100.50", 443)
            check("a replay to its own port is not", why is None, why)
        await s.rollback()
    async with SessionLocal() as s:
        row = await s.get(AgentMission, m.id)
        row.lease_owner = row.lease_until = None
        await s.commit()

    print("== hand-written requests ==")
    own = await exchange(auto, "198.51.100.50")
    foreign = await exchange(a, "198.51.100.10")
    raw = "GET /admin HTTP/1.1\r\nHost: 198.51.100.50\r\n\r\n"
    async with SessionLocal() as s:
        await s.execute(update(AgentTask).where(AgentTask.mission_id == m.id)
                        .values(status="done", finished_at=utcnow()))
        await s.commit()
    beat(key)
    SCRIPT.append([
        ("replay_request", {"web_id": own, "raw": raw}),
        ("replay_request", {"web_id": foreign, "raw": raw}),
        ("replay_request", {"web_id": own,
                            "raw": raw.replace("198.51.100.50", "198.51.100.10")}),
        ("get_web_packet", {"web_id": foreign}),
        ("get_web_packet", {"web_id": own})])
    m = await step(m.id)
    replays = [t for t in await queued_by(m.id) if t.kind == "replay"]
    check("a request goes out as a Ghost task of the session",
          len(replays) == 1, SEEN["results"])
    check("another host's exchange is not replayed", "error" in SEEN["results"][1],
          SEEN["results"][1])
    check("nor another host named in the request", "error" in SEEN["results"][2],
          SEEN["results"][2])
    check("nor read", "no such exchange" in SEEN["results"][3], SEEN["results"][3])
    check("its own is read", "no such exchange" not in SEEN["results"][4])
    switch(agentic_auto_approve=False)
    async with SessionLocal() as s:
        await s.execute(update(AgentTask).where(AgentTask.mission_id == m.id)
                        .values(status="done", finished_at=utcnow()))
        await s.commit()
    later = raw.replace("/admin", "/later")
    SCRIPT.append([("replay_request", {"web_id": own, "raw": later})])
    m = await step(m.id)
    held = [r for r in waiting() if r["source_id"] == m.id]
    check("without auto-approval it waits for a person",
          m.status == "paused" and len(held) == 1, (m.status, SEEN["results"]))
    call("/api/approvals/bulk", "POST",
         {"ids": [held[0]["id"]], "decision": "approve"}, token=ADMIN)
    beat(key)
    SCRIPT.append([])
    m = await step(m.id)
    sent = [t for t in await queued_by(m.id)
            if t.kind == "replay" and "/later" in (t.args or "")]
    check("and is sent once approved", len(sent) == 1, SEEN["prompt"])
    switch(agentic_auto_approve=True)

    print("== asked for by hand ==")
    st, _ = call("/api/agentic-sessions?project=ACME", "POST",
                 {"host": "203.0.113.77"}, token=CONTRIB)
    check("not for a host out of scope", st == 409, st)
    st, _ = call("/api/agentic-sessions?project=ACME", "POST",
                 {"host": "198.51.100.99"}, token=CONTRIB)
    check("nor one whose scans are not over", st == 409, st)
    st, _ = call("/api/agentic-sessions?project=ACME", "POST",
                 {"host": "198.51.100.40"}, token=READER)
    check("a reader cannot ask", st == 403, st)
    call("/api/agentic-sessions?project=ACME", "POST",
         {"host": "198.51.100.30"}, token=CONTRIB)
    st, again = call("/api/agentic-sessions?project=ACME", "POST",
                     {"host": "198.51.100.30"}, token=CONTRIB)
    check("one session open per host", st == 409, (st, again))
    st, again = call("/api/agentic-sessions?project=ACME", "POST",
                     {"host": "www.acme.example"}, token=CONTRIB)
    if st != 201:       # still open from earlier: stop it and ask again
        open_one = next(r for r in call("/api/agentic-sessions", token=ADMIN)[1]
                        if r["target"] == "www.acme.example" and r["open"])
        call(f"/api/agentic-sessions/{open_one['id']}/stop?project=ACME", "POST",
             token=CONTRIB)
        st, again = call("/api/agentic-sessions?project=ACME", "POST",
                         {"host": "www.acme.example"}, token=CONTRIB)
    check("a tested host may be asked for again", st == 201, (st, again))
    st, listed = call("/api/agentic-sessions/waiting?project=ACME", token=READER)
    check("what is waiting can be read", st == 200 and isinstance(listed, list),
          (st, listed))

    print("== asked for by hand, confined to one service ==")
    st, scoped = call("/api/agentic-sessions?project=ACME", "POST",
                      {"host": "www.acme.example", "port": 443}, token=CONTRIB)
    check("a service-scoped one opens alongside the host-wide one already open",
          st == 201 and scoped["service_port"] == 443
          and scoped["service_protocol"] == "tcp", (st, scoped))
    st, _ = call("/api/agentic-sessions?project=ACME", "POST",
                 {"host": "www.acme.example", "port": 443}, token=CONTRIB)
    check("but not a second one for the very same service", st == 409, st)
    st, _ = call("/api/agentic-sessions?project=ACME", "POST",
                 {"host": "www.acme.example", "port": 9999}, token=CONTRIB)
    check("nor one for a port with no service there", st == 404, st)
    async with SessionLocal() as s:
        wt = (await s.execute(select(Target).where(
            Target.project_id == ACME,
            Target.host == "www.acme.example"))).scalars().first()
        s.add(Service(target_id=wt.id, port=8443, protocol="tcp", state="closed"))
        await s.commit()
    st, _ = call("/api/agentic-sessions?project=ACME", "POST",
                 {"host": "www.acme.example", "port": 8443}, token=CONTRIB)
    check("nor a service that is not open", st == 409, st)

    print("== switching it off ==")
    switch(agentic_testing=False)
    m = await run(auto)
    check("open sessions stop", m.status == "stopped", m.status)
    check("their queued tasks are cancelled",
          not [t for t in await queued_by(m.id) if t.status == "queued"])
    check("nothing of theirs is left to approve",
          not [r for r in waiting() if r["project_code"] == "ACME"
               and r["source"] == "session"], waiting())

    print("== a slot is held for AI work ==")
    call("/api/projects", "POST", {"code": "SLOTS", "name": "slots"}, token=ADMIN)
    SLOTS = await pid("SLOTS")
    call("/api/projects/SLOTS/scope", "POST", {"lines": ["*.acme.example"]}, token=ADMIN)
    _wid, wide = ghost("wide", "SLOTS")
    for i in range(6):
        await task(SLOTS, "nslookup", f"h{i}.acme.example", "queued")
    got = beat(wide, slots_free=4, capacity=4)
    check("scans never fill every slot", len(got) == 3, [t["id"] for t in got])
    running = [t["id"] for t in got]
    check("not even on the next beat",
          beat(wide, slots_free=1, capacity=4, running_tasks=running) == [])
    async with SessionLocal() as s:
        mission = AgentMission(
            project_id=SLOTS, session_id=(await run(a)).session_id, goal="x",
            kind="mission", status="waiting", max_turns=5, max_tokens=1000,
            next_run_at=utcnow() + timedelta(hours=1),
            deadline=utcnow() + timedelta(hours=1))
        s.add(mission)
        await s.commit()
    ai = await task(SLOTS, "nslookup", "ai.acme.example", "queued",
                    mission_id=mission.id)
    got = beat(wide, slots_free=1, capacity=4, running_tasks=running)
    check("AI work takes the held slot, ahead of older scans",
          [t["id"] for t in got] == [ai], got)

    _sid, single = ghost("single", "SLOTS")
    async with SessionLocal() as s:
        await s.execute(update(AgentTask).where(
            AgentTask.project_id == SLOTS, AgentTask.status.in_(("queued", "claimed")))
            .values(status="cancelled"))
        await s.commit()
    await task(SLOTS, "nslookup", "s1.acme.example", "queued")
    got = beat(single, slots_free=1, capacity=1)
    check("a one-slot Ghost still scans", len(got) == 1, got)
    await task(SLOTS, "nslookup", "s2.acme.example", "queued")
    ai = await task(SLOTS, "nslookup", "ai2.acme.example", "queued",
                    mission_id=mission.id)
    check("and is never given more than it can hold",
          beat(single, slots_free=0, capacity=1,
               running_tasks=[got[0]["id"]]) == [])
    call(f"/api/ghosts/tasks/{got[0]['id']}/result", "POST",
         {"status": "done", "output": "[]", "stderr": "", "summary": "done",
          "exit_code": 0}, key=single)
    got = beat(single, slots_free=1, capacity=1)
    check("when its slot frees, AI work goes first",
          [t["id"] for t in got] == [ai], got)


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
