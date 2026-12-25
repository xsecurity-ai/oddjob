"""Missions: the agent working a goal unattended (app/agent/missions.py).

The server's mission worker is left off (`ODDJOB_MISSION_WORKER=0` in
runtests' SUITE_ENV) and this suite drives `run_one()` against the same
database, with a scripted function standing in for the model. Missions are
started and stopped over HTTP; the tools, gate, scope check and task routes
the script reaches are the real ones.

*.acme.example and documentation addresses only.
"""
import asyncio
import json
import os
import pathlib
import sys
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from sqlalchemy import select  # noqa: E402

from app.agent import missionctx, missions  # noqa: E402
from app.agent.providers import Reply, Step  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import AgentMission, AgentTask, utcnow  # noqa: E402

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


def call(path, method="GET", body=None, token=None):
    r = urllib.request.Request(BASE + path, method=method)
    if body is not None:
        r.data = json.dumps(body).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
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


#: One entry per expected turn: a list of (tool, args).
SCRIPT: list = []
#: What the last turn was offered and told.
SEEN: dict = {}


async def fake_chat(token, model, system, messages, tools, runner, max_steps,
                    base_url=None):
    by = {t.name: t for t in tools}
    SEEN.update(tools=set(by), prompt=messages[-1]["content"], system=system,
                results=[])
    steps = []
    for name, args in (SCRIPT.pop(0) if SCRIPT else []):
        if name == "!stop":
            call(f"/api/agent/missions/{args}/stop?project=ACME", "POST", token=ADMIN)
            continue
        out = await runner(by[name], args)
        SEEN["results"].append(out)
        steps.append(Step(kind="tool", tool=name, args=args, result=out))
    return Reply(text="ok", steps=steps,
                 usage={"prompt_tokens": 100, "completion_tokens": 20}, turns=1,
                 history=[*messages, {"role": "assistant", "content": "ok"}])


missions.openai_chat = fake_chat


ADMIN = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": "ACME", "name": "Missions"}, token=ADMIN)
call("/api/projects/ACME/scope", "POST", {"lines": ["198.51.100.0/24"]}, token=ADMIN)


def start(goal="map the estate", **kw):
    return call("/api/agent/missions?project=ACME", "POST",
                {"goal": goal, **kw}, token=ADMIN)


def get(mid):
    rows = call("/api/agent/missions?project=ACME", token=ADMIN)[1]
    return next(m for m in rows if m["id"] == mid)


async def step(mid):
    """Make the mission due and let the worker look at it once."""
    async with SessionLocal() as s:
        m = await s.get(AgentMission, mid)
        m.next_run_at = utcnow()
        await s.commit()
    await missions.run_one()
    return get(mid)


async def tasks(mid):
    async with SessionLocal() as s:
        return (await s.execute(
            select(AgentTask).where(AgentTask.mission_id == mid)
            .order_by(AgentTask.id))).scalars().all()


async def main():
    print("== starting ==")
    st, _ = start()
    check("refused with no model configured", st == 422, st)
    call("/api/settings", "PATCH", {"values": {
        "agent.provider": "local", "agent.local_model": "fake",
        "agent.local_base_url": "http://127.0.0.1:9/v1",
        "agent.allow_writes": True}}, token=ADMIN)
    check("nothing runs until one is started", not await missions.run_one())
    st, m = start()
    check("a mission starts", st == 201 and m["status"] == "running", (st, m))
    st, _ = start("another")
    check("one live mission per project", st == 409, st)
    mid, thread = m["id"], m["thread"]
    st, _ = call(f"/api/agent/chat?project=ACME&thread={thread}", "POST",
                 {"message": "hi"}, token=ADMIN)
    check("nobody else writes its thread", st == 409, st)

    print("== a turn that queues a task, then waits ==")
    SCRIPT.append([("task_ghost", {"kind": "nmap", "targets": "198.51.100.7"}),
                   ("task_ghost", {"kind": "nuclei", "targets": "198.51.100.7"}),
                   ("task_ghost", {"kind": "nmap", "targets": "198.51.100.8",
                                   "args": {"scripts": "none"}}),
                   ("task_ghost", {"kind": "nmap", "targets": "203.0.113.9"})])
    m = await step(mid)
    queued = await tasks(mid)
    check("the scan is queued and tagged", [t.kind for t in queued] == ["nmap"],
          [(t.kind, t.args) for t in queued] + SEEN["results"])
    check("a payload kind is refused", "may not queue" in SEEN["results"][1])
    check("free-form arguments are refused", "may only give" in SEEN["results"][2])
    check("out of scope stays out", "error" in SEEN["results"][3])
    check("it waits on the task", m["status"] == "waiting" and m["waiting_on"] == 1, m)
    check("tokens are counted", m["tokens_used"] == 120, m["tokens_used"])
    check("no credential, replay, sweep or scope tool",
          not SEEN["tools"] & {"get_finding_secret", "replay_request", "add_scope",
                               "enumerate_ghosts", "confirm_campaign", "enroll_ghost",
                               "validate_finding_secret"}, SEEN["tools"])
    check("it may say it is done", "mission_complete" in SEEN["tools"])
    before = m["turns_used"]
    m = await step(mid)
    check("no turn while the task is out", m["turns_used"] == before, m)

    print("== the task finishes, and it carries on ==")
    async with SessionLocal() as s:
        t = await s.get(AgentTask, queued[0].id)
        t.status, t.finished_at = "done", utcnow()
        await s.commit()
    call("/api/approval-rules?project=ACME", "POST",
         {"name": "hold notes", "pattern_type": "string",
          "pattern": "record_fact", "effect": "require"}, token=ADMIN)
    SCRIPT.append([("record_fact", {"subject": "a.acme.example", "body": "one"}),
                   ("task_ghost", {"kind": "nmap", "targets": "198.51.100.9"})])
    m = await step(mid)
    check("told what finished", f"Task {queued[0].id} (nmap) done" in SEEN["prompt"],
          SEEN["prompt"])

    print("== a held action pauses it ==")
    check("paused", m["status"] == "paused" and "approval" in m["reason"], m)
    check("nothing else ran after the hold",
          "Not run" in SEEN["results"][1] and len(await tasks(mid)) == 1, SEEN["results"])
    before = m["turns_used"]
    m = await step(mid)
    check("stays paused until decided", m["turns_used"] == before and
          m["status"] == "paused", m)
    pending = call("/api/approvals?project=ACME&status=pending", token=ADMIN)[1]
    call(f"/api/approvals/{pending[0]['id']}/decide?project=ACME", "POST",
         {"decision": "deny"}, token=ADMIN)
    SCRIPT.append([("mission_complete", {"summary": "one host, one scan"})])
    m = await step(mid)
    check("told it was denied", "Do not retry" in SEEN["prompt"], SEEN["prompt"])
    check("done with its report",
          m["status"] == "done" and m["report"] == "one host, one scan", m)
    check("finished missions are left alone", not await missions.run_one())
    st, s_ = call(f"/api/agent/session?project=ACME&thread={thread}", token=ADMIN)
    check("the turns are in an ordinary thread", st == 200 and len(s_["turns"]) == 6,
          (st, len((s_ or {}).get("turns", []))))

    print("== stop ==")
    st, m = start()
    mid = m["id"]
    SCRIPT.append([("task_ghost", {"kind": "nmap", "targets": "198.51.100.10"}),
                   ("!stop", mid),
                   ("task_ghost", {"kind": "nmap", "targets": "198.51.100.11"})])
    m = await step(mid)
    check("stopped mid-turn stays stopped", m["status"] == "stopped", m)
    got = await tasks(mid)
    check("nothing more ran, and the queued task is cancelled",
          [t.status for t in got] == ["cancelled"], [t.status for t in got])

    print("== budgets and restarts ==")
    st, m = start(max_turns=1)
    mid = m["id"]
    SCRIPT.append([("add_note", {})])
    await step(mid)
    m = await step(mid)
    check("the turn budget ends it", m["status"] == "exhausted", m)

    st, m = start()
    mid = m["id"]
    async with SessionLocal() as s:
        row = await s.get(AgentMission, mid)
        row.lease_owner, row.lease_until = "elsewhere", utcnow() + missions.LEASE
        await s.commit()
    check("a leased mission is not run twice", not await missions.run_one())
    async with SessionLocal() as s:
        row = await s.get(AgentMission, mid)
        row.lease_until, row.in_turn, row.turns_used = utcnow(), True, 1
        await s.commit()
    await step(mid)
    check("a cut turn is picked up and said so, goal included",
          "cut short" in SEEN["prompt"] and "map the estate" in SEEN["prompt"],
          SEEN["prompt"])
    m = await step(mid)
    check("two idle turns end it", m["status"] == "stopped", m)

    st, m = start()
    call("/api/settings", "PATCH", {"values": {"agent.allow_writes": False}},
         token=ADMIN)
    SCRIPT.append([("mission_complete", {"summary": "read only"})])
    await step(m["id"])
    check("writes off means no write tools",
          not SEEN["tools"] & missions.WRITE_TOOLS, SEEN["tools"])

    check("outside a mission nothing is narrowed",
          missionctx.refusal("nuclei", {"x": 1}) is None)


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
