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
from datetime import datetime, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from sqlalchemy import delete, select  # noqa: E402

from app import versionmatch  # noqa: E402
from app.agent import missionctx, missions, missionscrub  # noqa: E402
from app.agent.pocworker import _next  # noqa: E402
from app.agent.providers import Reply, Step  # noqa: E402
from app.agent.tools import Tool, run  # noqa: E402
from app.credauth import auth_args_for_host  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentJob,
    AgentMission,
    AgentSession,
    AgentTask,
    Approval,
    LlmCall,
    Poc,
    Project,
    Target,
    TargetShare,
    User,
    VersionMatch,
    Vuln,
    utcnow,
)
from app.routers.agents import _claim, _next_up, _requeue_rest  # noqa: E402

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
        if name == "!steal":
            async with SessionLocal() as s:
                (await s.get(AgentMission, args)).lease_owner = "another-worker"
                await s.commit()
            continue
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


_st, _en = call("/api/ghosts?project=ACME", "POST", {"name": "acme-ghost"}, token=ADMIN)
agent_id = _en["agent"]["id"]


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
    async with SessionLocal() as s:
        v_project = (await s.execute(
            select(Project.id).where(Project.code == "ACME"))).scalar_one()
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
    mid, thread = m["id"], m["thread"]
    check("queued until its first turn, with its place", m["state"] == "queued"
          and m["queue_place"] == 1, (m["state"], m["queue_place"]))
    st, two = start("another")
    check("a second one queues behind it, in a thread of its own", st == 201
          and two["state"] == "queued" and two["queue_place"] == 2
          and two["thread"] != thread, (st, two))
    async with SessionLocal() as s:
        (await s.get(AgentMission, mid)).next_run_at = utcnow() + timedelta(hours=1)
        await s.commit()
    SCRIPT.append([("record_fact", {"subject": "b.acme.example", "body": "from two"}),
                   ("task_ghost", {"kind": "masscan", "targets": "198.51.100.5"})])
    two = await step(two["id"])
    first = get(mid)
    check("it takes its turn while the first is open", two["turns_used"] == 1
          and two["status"] == "waiting", two)
    check("and nothing of it is charged to the first", first["turns_used"] == 0
          and first["tokens_used"] == 0 and first["waiting_on"] == 0
          and not await tasks(mid), first)
    call(f"/api/agent/missions/{two['id']}/stop?project=ACME", "POST", token=ADMIN)
    check("stopping one leaves the other", get(mid)["active"]
          and not get(two["id"])["active"]
          and [t.status for t in await tasks(two["id"])] == ["cancelled"])
    st, _ = call(f"/api/agent/chat?project=ACME&thread={thread}", "POST",
                 {"message": "hi"}, token=ADMIN)
    check("nobody else writes its thread", st == 409, st)

    check("by default: 500 turns, 4 hours, no token limit",
          (m["max_turns"], m["max_tokens"]) == (500, 0)
          and round((datetime.fromisoformat(m["deadline"])
                     - datetime.fromisoformat(m["created_at"])).total_seconds() / 60) == 240, m)

    print("== a turn that queues a task, then waits ==")
    SCRIPT.append([("task_ghost", {"kind": "masscan", "targets": "198.51.100.7"}),
                   ("task_ghost", {"kind": "nuclei", "targets": "198.51.100.7"}),
                   ("task_ghost", {"kind": "masscan", "targets": "198.51.100.8",
                                   "args": {"rate": 100000}}),
                   ("task_ghost", {"kind": "masscan", "targets": "203.0.113.9"}),
                   ("task_ghost", {"kind": "nmap", "targets": "198.51.100.7"}),
                   ("task_ghost", {"kind": "nuclei_tech", "targets": "198.51.100.7"})])
    m = await step(mid)
    queued = await tasks(mid)
    check("the scan is queued and tagged", [t.kind for t in queued] == ["masscan"],
          [(t.kind, t.args) for t in queued] + SEEN["results"])
    check("a payload kind is refused", "may not queue" in SEEN["results"][1])
    check("free-form arguments are refused", "may only give" in SEEN["results"][2])
    check("out of scope stays out", "error" in SEEN["results"][3])
    check("kinds whose defaults try logins are refused",
          all("may not queue" in r for r in SEEN["results"][4:6]), SEEN["results"])
    check("it waits on the task", m["status"] == "waiting" and m["waiting_on"] == 1, m)
    check("tokens are counted", m["tokens_used"] == 120, m["tokens_used"])
    check("no credential, replay, sweep or scope tool",
          not SEEN["tools"] & {"get_finding_secret", "replay_request", "browse_page", "add_scope",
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
                   ("task_ghost", {"kind": "masscan", "targets": "198.51.100.9"})])
    m = await step(mid)
    check("told what finished", f"Task {queued[0].id} (masscan) done" in SEEN["prompt"],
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
    check("the goal is in every prompt", "map the estate" in SEEN["prompt"])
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
    SCRIPT.append([("task_ghost", {"kind": "masscan", "targets": "198.51.100.10"}),
                   ("!stop", mid),
                   ("task_ghost", {"kind": "masscan", "targets": "198.51.100.11"})])
    m = await step(mid)
    check("stopped mid-turn stays stopped", m["status"] == "stopped", m)
    got = await tasks(mid)
    check("nothing more ran, and the queued task is cancelled",
          [t.status for t in got] == ["cancelled"], [t.status for t in got])

    print("== a requeued task of an ended mission ==")
    async with SessionLocal() as s:
        t = await s.get(AgentTask, got[0].id)
        t.status = "queued"           # as a retry or a lost Ghost leaves it
        await s.commit()
        handed = await _claim(s, agent_id, t, utcnow())
        await s.rollback()
    check("is not handed to a Ghost", handed is False, handed)
    await missions.run_one()
    check("and is closed", [t.status for t in await tasks(mid)] == ["cancelled"])
    async with SessionLocal() as s:
        t = await s.get(AgentTask, got[0].id)
        # Only nmap is ever split, so make this one look like a long one.
        t.kind, t.args = "nmap", json.dumps(
            {"targets": [f"198.51.100.{n}" for n in range(20, 24)]})
        await _requeue_rest(s, t, set(), utcnow(), "time limit")
        await s.commit()
    check("a timeout's replacements keep the mission",
          len(await tasks(mid)) > 1, [t.status for t in await tasks(mid)])
    await missions.run_one()
    check("and are closed with it",
          not [t for t in await tasks(mid) if t.status == "queued"])

    print("== nothing runs after completion or a lost lease ==")
    st, m = start()
    mid = m["id"]
    SCRIPT.append([("task_ghost", {"kind": "masscan", "targets": "198.51.100.12"}),
                   ("mission_complete", {"summary": "enough"}),
                   ("task_ghost", {"kind": "masscan", "targets": "198.51.100.13"})])
    m = await step(mid)
    check("no tool after mission_complete", "Not run" in SEEN["results"][2],
          SEEN["results"])
    check("completing cancels what was still queued",
          m["status"] == "done" and
          [t.status for t in await tasks(mid)] == ["cancelled"],
          [t.status for t in await tasks(mid)])
    st, m = start()
    mid = m["id"]
    SCRIPT.append([("!steal", mid),
                   ("task_ghost", {"kind": "masscan", "targets": "198.51.100.14"})])
    await step(mid)
    check("no tool once another worker holds it",
          "no longer holds" in SEEN["results"][0] and not await tasks(mid),
          SEEN["results"])
    async with SessionLocal() as s:
        row = await s.get(AgentMission, mid)
        row.lease_owner, row.lease_until = "me", utcnow() + missions.LEASE
        await s.commit()
        turn = missionctx.Turn(mid, "me", row.session_id)
        with missionctx.active(turn):
            check("the task route allows the holder",
                  await missionctx.refusal(s, "masscan", {"targets": []}) is None)
            s.add(Approval(project_id=row.project_id, session_id=row.session_id,
                           tool_name="task_ghost", subject="x", subject_key="x",
                           status="pending"))
            await s.flush()
            check("and nothing once a hold exists, mid-skill included",
                  "approval" in (await missionctx.refusal(
                      s, "masscan", {"targets": []}) or ""))
        await s.rollback()
    call(f"/api/agent/missions/{mid}/stop?project=ACME", "POST", token=ADMIN)
    async with SessionLocal() as s:
        row = await s.get(AgentMission, mid)
        row.lease_owner = row.lease_until = None
        await s.commit()

    print("== no route to a login ==")
    st, m = start()
    mid = m["id"]
    async with SessionLocal() as s:
        row = await s.get(AgentMission, mid)
        row.lease_owner, row.lease_until = "me", utcnow() + missions.LEASE
        await s.commit()
        with missionctx.active(missionctx.Turn(mid, "me", row.session_id)):
            for bad in ("http://root:guess@198.51.100.7/", "root@198.51.100.7",
                        "http://198.51.100.7/login?user=a&password=b",
                        "https://198.51.100.7/admin", "ftp://198.51.100.7",
                        "--script=ftp-brute"):
                why = await missionctx.refusal(s, "vhost", {"targets": [bad]})
                check(f"target refused: {bad}", why is not None)
            for good in ("198.51.100.7", "198.51.100.0/28", "a.acme.example:8443",
                         "https://a.acme.example/", "[2001:db8::1]:443", "2001:db8::1"):
                why = await missionctx.refusal(s, "httpx", {"targets": [good]})
                check(f"target accepted: {good}", why is None, why)
            check("ports stay numbers", await missionctx.refusal(
                s, "portscan", {"targets": [], "ports": "80 --script x"}))
        await s.rollback()

    st_, _ = call("/api/targets?project=ACME", "POST", {"host": "198.51.100.30"},
                  token=ADMIN)
    check("a target to work on", st_ == 201, st_)
    st_, _ = call("/api/credentials?project=ACME", "POST",
                  {"host": "198.51.100.30", "username": "tester",
                   "secret": "synthetic-only", "kind": "password"}, token=ADMIN)
    check("a credential is on file for the host", st_ == 201, st_)
    async with SessionLocal() as s:
        check("which a person's task would carry",
              bool(await auth_args_for_host(s, v_project, "198.51.100.30")))
    async with SessionLocal() as s:
        row = await s.get(AgentMission, mid)
        row.lease_owner = row.lease_until = None
        await s.commit()
    SCRIPT.append([("task_ghost", {"kind": "httpx", "targets": "198.51.100.30"}),
                   ("add_finding", {"host": "198.51.100.30", "title": "mission made",
                                    "severity": "critical"})])
    await step(mid)
    queued = await tasks(mid)
    check("a mission's task carries no stored credential",
          len(queued) == 1 and set(json.loads(queued[0].args)) == {"targets"},
          [t.args for t in queued])
    check("no secret or software tools",
          not SEEN["tools"] & {"add_secret_finding", "add_service",
                               "register_software"}, SEEN["tools"])
    async with SessionLocal() as s:
        v = (await s.execute(select(Vuln).where(Vuln.title == "mission made"))).scalar_one()
        check("its finding is marked", v.mission_id == mid, v.mission_id)
        check("and is not proved unasked",
              await _next(s, v_project, ("critical",)) is None)
        v.poc_requested_at = utcnow()
        await s.flush()
        check("until a person asks",
              (await _next(s, v_project, ("critical",))) is not None)
        await s.rollback()
    call(f"/api/agent/missions/{mid}/stop?project=ACME", "POST", token=ADMIN)

    print("== what it reads, what it leaves behind, when it stops ==")
    st, m = start()
    mid = m["id"]
    SCRIPT.append([("task_ghost", {"kind": "testssl", "targets": "198.51.100.30"}),
                   ("get_host", {"host": "198.51.100.30"})])
    await step(mid)
    check("no raw task, traffic or account reads",
          not SEEN["tools"] & {"ghost_queue", "list_ghost_tasks", "get_web_packet",
                               "list_credentials", "list_test_accounts",
                               "intel_read", "search_web_headers"}, SEEN["tools"])
    check("every listed read exists", SEEN["tools"] >= missions.READ_TOOLS,
          missions.READ_TOOLS - SEEN["tools"])
    async with SessionLocal() as s:
        hidden = await missionscrub.stored(s, v_project)
    text = missionscrub.scrub(
        'a synthetic-only b\\r\\nAuthorization: Basic Zm9vOmJhcg== '
        '\\r\\n"cookies": "sid=abc123"\\r\\nhttp://u:p@a.acme.example/ port 443', hidden)
    check("credentials are masked",
          not any(x in text for x in ("synthetic-only", "Zm9vOmJhcg", "abc123", "u:p@"))
          and "port 443" in text, text)
    jar = json.dumps({"evidence": "Set-Cookie: sid=\"quoted-synthetic-9\"",
                      "log": "Authorization:\tBearer escaped-synthetic-9",
                      "jar": {"name": "sid", "value": "stored-synthetic-9"}})
    text = missionscrub.scrub(jar, missionscrub.redact.ordered(
        missionscrub.redact.forms("sid=stored-synthetic-9", kind="cookie")))
    check("escaped, quoted and username-less cookie values are masked",
          "synthetic-9" not in text, text)

    queued = (await tasks(mid))[0]
    async with SessionLocal() as s:
        row = await s.get(AgentMission, mid)
        # Out of time before it went to sleep on this task.
        row.deadline = utcnow() - timedelta(minutes=30)
        await s.commit()
    async with SessionLocal() as s:
        t = await s.get(AgentTask, queued.id)
        check("past the deadline its queued work is not handed out",
              await _claim(s, agent_id, t, utcnow()) is False)
        window = (await s.execute(
            _next_up(AgentTask.project_id == t.project_id))).scalars().all()
        check("nor does it take a place in the dispatch window",
              queued.id not in [w.id for w in window], [w.id for w in window])
        await s.rollback()
    async with SessionLocal() as s:
        with missionctx.filing(mid):
            tid = (await s.execute(select(Target.id).where(
                Target.host == "198.51.100.30"))).scalar_one()
            s.add(Vuln(target_id=tid, title="from a scan", severity="critical"))
            await s.flush()
        v = (await s.execute(select(Vuln).where(Vuln.title == "from a scan"))).scalar_one()
        check("a finding from its scan is marked", v.mission_id == mid, v.mission_id)
        await s.rollback()

    async with SessionLocal() as s:
        row = await s.get(AgentMission, mid)
        row.lease_owner, row.lease_until = "me", utcnow() + missions.LEASE
        await s.commit()
    call(f"/api/agent/missions/{mid}/stop?project=ACME", "POST", token=ADMIN)
    check("stopped mid-turn still holds its chat",
          get(mid)["writing"] is True and get(mid)["active"] is False, get(mid))
    async with SessionLocal() as s:
        row = await s.get(AgentMission, mid)
        row.lease_owner = row.lease_until = None
        await s.commit()
    check("and lets it go after", get(mid)["writing"] is False)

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
        row.tokens_used = 50_000_000
        await s.commit()
        check("no token limit never asks for the last turn",
              missions.last_turn(row) is None)
    SCRIPT.append([("list_targets", {})])
    m = await step(mid)
    check("and never ends it", m["active"] and "tokens left" not in SEEN["prompt"],
          (m, SEEN["prompt"][-300:]))
    async with SessionLocal() as s:
        (await s.get(AgentMission, mid)).idle = 0
        await s.commit()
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

    async with SessionLocal() as s:
        check("outside a mission nothing is narrowed",
              await missionctx.refusal(s, "nuclei", {"x": 1}) is None)

    await automation_holds()
    await framed_results_are_masked()
    await the_tasks_page()


async def automation_holds():
    print("== what a mission finds or scans sets nothing off ==")
    st, m = start()
    mid = m["id"]
    scanned, found, url = "198.51.100.60", "198.51.100.61", "http://198.51.100.60:80"
    async with SessionLocal() as s:
        pid = (await s.execute(select(Project.id).where(
            Project.code == "ACME"))).scalar_one()
        old = Target(project_id=pid, host=scanned)
        s.add(old)
        await s.flush()         # the mark is taken at flush time
        with missionctx.filing(mid):
            new = Target(project_id=pid, host=found)
            s.add(new)
            await s.flush()
        s.add(AgentTask(project_id=pid, kind="httpx", status="done", mission_id=mid,
                        args=json.dumps({"targets": [scanned]})))
        v = Vuln(target_id=old.id, title="old version", severity="high", status="open")
        s.add(v)
        await s.flush()
        s.add(VersionMatch(vuln_id=v.id, cve_id="CVE-2000-0001", product_key="x",
                           product="x", version="1", endpoint=url, confirm_target=url))
        (await s.get(Agent, agent_id)).status = "online"
        await s.commit()
        new_id, old_id = new.id, old.id
        check("a host a mission found is marked", new.mission_id == mid, new.mission_id)
        check("one it only scanned is not", old.mission_id is None, old.mission_id)

    async with SessionLocal() as s:
        h = await missionctx.hold(s, pid)
        check("found: no automation at all",
              h.blocks("nmap", found) and h.blocks("nuclei_confirm", found))
        check("scanned: discovery goes on, follow-ups wait",
              not h.blocks("nmap", scanned) and h.blocks("nuclei_confirm", url)
              and h.blocks("secret_validate", scanned))
        check("limited queries leave both out", {new_id, old_id} <= h.target_ids)
        got = await versionmatch.queue_confirms(s, pid)
        queued = (await s.execute(select(AgentTask).where(
            AgentTask.kind == "nuclei_confirm"))).scalars().all()
        check("its observations queue no confirmation",
              got["queued_tasks"] == 0 and not queued, got)

    async with SessionLocal() as s:
        uid = (await s.execute(select(User.id).where(User.username == "root"))).scalar_one()
        s.add(AgentTask(project_id=pid, kind="nmap", status="done", requested_by=uid,
                        args=json.dumps({"targets": [scanned, found]})))
        await s.commit()
        h = await missionctx.hold(s, pid)
        check("a person's task releases both",
              not h.blocks("nuclei_confirm", url) and not h.blocks("nmap", found))
        got = await versionmatch.queue_confirms(s, pid)
        check("and then the confirmation is queued", got["queued_tasks"] == 1, got)
    call(f"/api/agent/missions/{mid}/stop?project=ACME", "POST", token=ADMIN)


async def its_agents(m, pid, other, reader):
    print("== who works on a task ==")
    mid = m["id"]
    base = f"/api/agent/missions/{mid}"
    async with SessionLocal() as s:       # as one from before there was a queue
        await s.execute(delete(AgentJob).where(AgentJob.mission_id == mid))
        await s.commit()
    st, alone = call(f"{base}/agents?project=ACME", token=reader)
    listed = call("/api/agent/missions/all?project=ACME&scope=project", token=reader)[1]
    row = next(x for x in listed if x["id"] == mid)
    check("it is in the one list, as a task across the project", row["scope"] == "Project"
          and row["kind"] == "mission" and row["open"] and row["started_by"] == "person"
          and row["passes"] == 1 and row["project_code"] == "ACME", row)
    check("and not among those on a target", mid not in {x["id"] for x in call(
        "/api/agent/missions/all?project=ACME&scope=target", token=reader)[1]})
    check("a reader sees the orchestrator before it has a job",
          st == 200 and [(a["role"], a["job_id"], a["thread"], a["status"])
                         for a in alone] == [("orchestrator", None, m["thread"], "queued")],
          (st, alone))
    async with SessionLocal() as s:
        lead = AgentJob(project_id=pid, kind="mission", title="look around",
                        mission_id=mid, status="running", queued_at=utcnow())
        s.add(lead)
        await s.flush()
        threads = [AgentSession(project_id=pid, title=t) for t in ("plan", "probe")]
        s.add_all(threads)
        await s.flush()
        late = utcnow() + timedelta(hours=1)
        runs = [AgentMission(project_id=pid, session_id=t.id, goal=t.title, kind="minion",
                             status="waiting", reason="waiting for 1 Ghost task(s)",
                             max_turns=5, max_tokens=1000, turns_used=n, deadline=late,
                             next_run_at=late)
                for n, t in enumerate(threads, 1)]
        s.add_all(runs)
        await s.flush()
        kids = [AgentJob(project_id=pid, kind="mission", title=f"{role} job", role=role,
                         parent_id=lead.id, mission_id=run.id, status="sleeping",
                         queued_at=utcnow())
                for role, run in zip(("planner", "scout"), runs, strict=True)]
        stray = AgentJob(project_id=other, kind="mission", title="not this project's",
                         parent_id=lead.id, status="queued", queued_at=utcnow())
        s.add_all([*kids, stray])
        await s.flush()
        for thread, model, job in ((m["thread"], "one", lead), (m["thread"], "two", lead),
                                   (threads[1].id, "one", kids[1])):
            s.add(LlmCall(project_id=pid, session_id=thread, job_id=job.id, kind="mission",
                          provider="local", model=model, prompt_tokens=10,
                          cache_read_tokens=5, cache_write_tokens=1, completion_tokens=2))
            await s.flush()
        host = (await s.execute(select(Target).where(
            Target.project_id == pid, Target.host == "198.51.100.90"))).scalar_one()
        with missionctx.filing(runs[1].id):
            bad = [Vuln(target_id=host.id, title=f"a {sev} one", severity=sev, status="open")
                   for sev in ("critical", "high", "high")]
            s.add_all(bad)
            await s.flush()
        poc = Poc(target_id=host.id, vuln_id=bad[0].id, title="proof")
        s.add(poc)
        await s.flush()
        s.add(Poc(target_id=host.id, vuln_id=bad[0].id, title="again",
                  retest_of_id=poc.id, retest_verdict="fixed", retested_at=utcnow()))
        s.add(AgentTask(project_id=pid, kind="nuclei_tech", status="done",
                        mission_id=runs[1].id, job_id=kids[1].id, finished_at=utcnow(),
                        args=json.dumps({"targets": ["198.51.100.95"],
                                         "password": "synthetic-pw"})))
        s.add(Approval(project_id=pid, session_id=threads[1].id, tool_name="run_skill",
                       subject="run_skill {}", subject_key="k" * 64, status="denied",
                       decided_by="auto", decided_at=utcnow()))
        await s.commit()
        job_ids = [lead.id, *(k.id for k in kids)]
        minion_thread = threads[1].id
    st, agents = call(f"{base}/agents?project=ACME", token=reader)
    check("then its planner and minions, whatever role those were given, and no other project's job",
          [(a["job_id"], a["role"]) for a in agents]
          == list(zip(job_ids, ("orchestrator", "planner", "minion"), strict=True)), agents)
    check("each with its thread, turns and tokens",
          (agents[2]["thread"], agents[2]["turns"], agents[2]["tokens_in"],
           agents[2]["tokens_cached"], agents[2]["tokens_out"]) == (minion_thread, 2, 11, 5, 2)
          and (agents[0]["tokens_in"], agents[0]["tokens_out"]) == (22, 4), agents)
    d = get(mid)
    check("critical and high are counted, its minions' too",
          (d["findings"], d["critical"], d["high"], d["scanned"]) == (4, 1, 2, 2), d)
    check("its minions are not tasks of their own",
          {r.id for r in runs}.isdisjoint(
              x["id"] for x in call("/api/agent/missions?project=ACME", token=ADMIN)[1]))
    _, hosts = call(f"{base}/targets?project=ACME", token=reader)
    by = {h["host"]: h for h in hosts}
    check("its targets say what was run on them",
          by["198.51.100.90"]["findings"] == 4 and by["198.51.100.90"]["added"]
          and by["198.51.100.90"]["done"] == ["httpx"]
          and by["198.51.100.95"]["done"] == ["nuclei_tech"]
          and by["198.51.100.92"]["waiting"] == 1, hosts)
    _, again = call(f"{base}/retests?project=ACME", token=reader)
    check("its retests", [(x["finding"], x["verdict"]) for x in again]
          == [("a critical one", "fixed")], again)
    _, ev = call(f"{base}/events?project=ACME", token=reader)
    said = [e["text"] for e in ev["items"]]
    check("its oversight log has states, model changes, approvals and tasks",
          "model changed from local (one) to local (two)" in said
          and "run_skill denied automatically" in said
          and any("(nuclei_tech) done" in x for x in said)
          and any(x.startswith("waiting for ") for x in said), said)
    check("in order, and without arguments",
          (at := [datetime.fromisoformat(e["at"]) for e in ev["items"]]) == sorted(at)
          and "synthetic-pw" not in json.dumps([ev, hosts]), ev)
    call(f"/api/jobs/{job_ids[0]}/pause", "POST", {}, token=ADMIN)
    call(f"/api/jobs/{job_ids[0]}/resume", "POST", {}, token=ADMIN)
    _, ev = call(f"{base}/events?project=ACME", token=reader)
    check("and what a person did to it",
          {"root paused it", "root resumed it"} <= {e["text"] for e in ev["items"]},
          ev["items"][-4:])
    outside = call("/api/auth/login", "POST",
                   {"username": "outsider", "password": "outsider-password-1"})[1]
    for part in ("agents", "targets", "retests", "events"):
        st, _ = call(f"{base}/{part}?project=OTHER", token=ADMIN)
        st2, _ = call(f"{base}/{part}?project=ACME", token=outside["access_token"])
        check(f"{part}: not from another project, nor to a stranger",
              (st, st2) == (404, 404) or (st == 404 and st2 == 403), (st, st2))
    async with SessionLocal() as s:
        for r in runs:
            (await s.get(AgentMission, r.id)).status = "stopped"
        await s.commit()


async def the_tasks_page():
    print("== what the Tasks page reads ==")
    call("/api/projects", "POST", {"code": "OTHER", "name": "Other"}, token=ADMIN)
    call("/api/users", "POST", {"username": "reader",
                                "password": "reader-password-1"}, token=ADMIN)
    call("/api/users", "POST", {"username": "outsider",
                                "password": "outsider-password-1"}, token=ADMIN)
    st, r = call("/api/auth/login", "POST",
                 {"username": "reader", "password": "reader-password-1"})
    reader = r["access_token"]
    st, _ = call("/api/projects/ACME/acl", "POST",
                 {"username": "reader", "role": "readonly"}, token=ADMIN)
    check("a read-only member", st == 201, st)
    st, m = start("look around")
    mid = m["id"]
    async with SessionLocal() as s:
        pid = (await s.execute(select(Project.id).where(
            Project.code == "ACME"))).scalar_one()
        other = (await s.execute(select(Project.id).where(
            Project.code == "OTHER"))).scalar_one()
        with missionctx.filing(mid):
            host = Target(project_id=pid, host="198.51.100.90")
            away = Target(project_id=other, host="198.51.100.91")
            s.add_all([host, away])
            await s.flush()
            s.add(Vuln(target_id=host.id, title="seen on the page",
                       severity="low", status="open"))
            s.add(Vuln(target_id=away.id, title="not this project's",
                       severity="low", status="open"))
            await s.flush()
        s.add(AgentTask(
            project_id=pid, kind="httpx", status="done", mission_id=mid,
            args=json.dumps({"targets": ["198.51.100.90",
                                         "http://u:synthetic-pw@198.51.100.90/"],
                             "password": "synthetic-pw"})))
        await s.commit()
    path = f"/api/agent/missions/{mid}?project=ACME"
    st, d = call(path, token=reader)
    check("a reader opens a mission", st == 200 and d["goal"] == "look around", (st, d))
    check("its task names only bare targets",
          [t["targets"] for t in d["tasks"]] == [["198.51.100.90"]], d["tasks"])
    check("no argument or login comes with it", "synthetic-pw" not in json.dumps(d), d)
    check("its findings and hosts are this project's",
          [f["title"] for f in d["finding_list"]] == ["seen on the page"]
          and d["found_hosts"] == ["198.51.100.90"], d)
    check("and counted", (d["scanned"], d["findings"]) == (1, 1), d)
    async with SessionLocal() as s:
        s.add_all([AgentTask(project_id=pid, kind="httpx", status=state,
                             mission_id=mid,
                             args=json.dumps({"targets": [host_]}))
                   for state, host_ in (("done", "https://198.51.100.90/"),
                                        ("done", "198.51.100.90:443"),
                                        ("queued", "198.51.100.92"),
                                        ("cancelled", "198.51.100.93"))])
        await s.commit()
    listed = get(mid)
    check("work no ghost picked up is not counted as scanned",
          (listed["scanned"], listed["findings"], listed["waiting_on"]) == (1, 1, 1),
          listed)
    st, _ = call(f"/api/agent/missions/{mid}?project=OTHER", token=ADMIN)
    check("not reachable from another project", st == 404, st)
    st, _ = call(f"/api/agent/missions/{mid}/stop?project=ACME", "POST", token=reader)
    check("a reader cannot stop it", st == 403, st)
    await its_agents(m, pid, other, reader)
    call(f"/api/agent/missions/{mid}/stop?project=ACME", "POST", token=ADMIN)

    print("== what to know before starting one ==")
    warn = "/api/agent/missions/warnings?project=ACME"
    st, w = call(warn, token=reader)
    check("the defaults that act alone are named",
          st == 200 and w["shared_targets"] == 0
          and {"version confirmation", "secret checking"} <= set(w["automation"])
          and "port scanning" not in w["automation"], w)
    async with SessionLocal() as s:
        pr = await s.get(Project, pid)
        pr.auto_version_confirm = pr.validate_secrets = False
        pr.auto_nmap, pr.auto_poc = "off", "off"
        await s.commit()
    check("nothing on, nothing to warn of",
          call(warn, token=ADMIN)[1] == {"automation": [], "shared_targets": 0})
    async with SessionLocal() as s:
        (await s.get(Project, pid)).auto_nmap = "tcp"
        mine = (await s.execute(select(Target.id).where(
            Target.project_id == pid, Target.host == "198.51.100.90"))).scalar_one()
        theirs = (await s.execute(select(Target.id).where(
            Target.project_id == other))).scalar_one()
        s.add_all([TargetShare(target_id=mine, project_id=other),
                   TargetShare(target_id=theirs, project_id=pid)])
        await s.commit()
    w = call(warn, token=ADMIN)[1]
    async with SessionLocal() as s:
        pr = await s.get(Project, pid)
        pr.auto_nmap, pr.kitchen_sink = "off", True
        await s.commit()
    sink = call(warn, token=ADMIN)[1]["automation"]
    check("the kitchen sink counts as automation",
          {"port scanning", "web crawling", "nuclei scanning"} <= set(sink)
          and "automatic proofs" not in sink, sink)
    async with SessionLocal() as s:
        pr = await s.get(Project, pid)
        pr.auto_nmap, pr.kitchen_sink = "tcp", False
        await s.commit()
    check("standing orders and shares in both directions",
          w == {"automation": ["port scanning"], "shared_targets": 2}, w)


async def framed_results_are_masked():
    print("== results are masked before they are framed ==")

    async def evidence():
        return {"evidence": [{"name": "Authorization",
                              "value": "Bearer synthetic-framed-token"}],
                "rest": "x" * 70000}

    tool = Tool("evidence", "", {"type": "object", "properties": {}}, evidence,
                writes=False)
    out = await run(tool, {}, scrub=lambda body: missionscrub.scrub(body, []))
    check("field names are honoured on a long, framed result",
          out.startswith("[UNTRUSTED_DATA") and "synthetic-framed-token" not in out,
          out[:400])


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
