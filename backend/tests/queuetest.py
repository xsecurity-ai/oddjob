"""The queue for AI work (app/jobs.py): limits, slots, sleep and wake, target
leases, goals, pause, steer and stop, and the named model connections.

The server's mission and standing-order workers are off; this suite calls
`run_one` itself, with a scripted function standing in for the model.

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

from app import jobs, llmroute  # noqa: E402
from app.agent import missions  # noqa: E402
from app.agent.providers import Reply, Step  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentJob,
    AgentMission,
    AgentTask,
    Approval,
    JobGoal,
    LlmCall,
    Project,
    Target,
    TargetLease,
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


async def target(project_id, host):
    async with SessionLocal() as s:
        t = Target(project_id=project_id, host=host, kind="host")
        s.add(t)
        await s.commit()
        return t.id


async def step(mid):
    async with SessionLocal() as s:
        (await s.get(AgentMission, mid)).next_run_at = utcnow()
        await s.commit()
    await missions.run_one()
    async with SessionLocal() as s:
        return await s.get(AgentMission, mid)


async def job(mid):
    async with SessionLocal() as s:
        return (await s.execute(select(AgentJob).where(AgentJob.mission_id == mid)
                                .order_by(AgentJob.id.desc()).limit(1))).scalar_one()


async def tasks(mid):
    async with SessionLocal() as s:
        return (await s.execute(select(AgentTask).where(AgentTask.mission_id == mid)
                                .order_by(AgentTask.id))).scalars().all()


async def finish(task_id):
    async with SessionLocal() as s:
        t = await s.get(AgentTask, task_id)
        t.status, t.finished_at = "done", utcnow()
        await s.commit()


def settings(**values):
    return call("/api/settings", "PATCH",
                {"values": {k.replace("__", "."): v for k, v in values.items()}},
                token=ADMIN)


def start(goal="map the estate", code="ACME"):
    return call(f"/api/agent/missions?project={code}", "POST", {"goal": goal},
                token=ADMIN)[1]


def queue(token=ADMIN, **q):
    qs = "&".join(f"{k}={v}" for k, v in q.items())
    return call(f"/api/jobs?{qs}", token=token)[1]


def act(jid, what, body=None, **kw):
    return call(f"/api/jobs/{jid}/{what}", "POST", body or {},
                **({"token": ADMIN} | kw))


async def background(project_id, title="x", **kw):
    async with SessionLocal() as s:
        j = jobs.new(project_id, kw.pop("kind", "proof"), title, **kw)
        s.add(j)
        await s.commit()
        return j.id


async def admit(job_id):
    from app.routers.settings import load_all
    async with SessionLocal() as s:
        j = await s.get(AgentJob, job_id)
        try:
            await jobs.admit(s, j, await load_all(s))
        except jobs.NotYet as e:
            await s.rollback()
            return e.reason
        await s.commit()
        return None


async def clear():
    async with SessionLocal() as s:
        await s.execute(delete(AgentJob).where(AgentJob.mission_id.is_(None)))
        await s.commit()


async def main():
    ACME, OTHER = await pid("ACME"), await pid("OTHER")
    settings(agent__provider="local", agent__local_model="fake",
             agent__local_base_url="http://127.0.0.1:9/v1", agent__allow_writes=True)
    gid, gkey = ghost("acme-ghost")
    beat(gkey)
    await target(ACME, "198.51.100.7")

    print("== one job per task, asleep while a Ghost works ==")
    m = start()
    mid = m["id"]
    SCRIPT.append([("set_goal", {"title": "know the open ports"}),
                   ("task_ghost", {"kind": "masscan", "targets": "198.51.100.7"})])
    row = await step(mid)
    j = await job(mid)
    queued = await tasks(mid)
    check("the task is the job's, on its Ghost",
          [(t.job_id, t.agent_id) for t in queued] == [(j.id, gid)],
          [(t.job_id, t.agent_id) for t in queued] + SEEN["results"])
    check("it sleeps, holding no slot", row.status == "waiting" and j.status == "sleeping"
          and j.lease_until is None and "Ghost task" in (j.wait_reason or ""),
          (j.status, j.wait_reason))
    async with SessionLocal() as s:
        leases = (await s.execute(select(TargetLease))).scalars().all()
        calls = (await s.execute(select(LlmCall).where(LlmCall.job_id == j.id))
                 ).scalars().all()
    check("it holds the target", [x.job_id for x in leases] == [j.id], leases)
    check("the call is on the job, with its connection",
          j.tokens == 120 and [c.connection for c in calls] == ["site"],
          (j.tokens, [c.connection for c in calls]))
    d = call(f"/api/jobs/{j.id}", token=ADMIN)[1]
    check("its goal and lease are shown",
          d["goals"][0]["title"] == "know the open ports"
          and d["leases"][0]["target"] == "198.51.100.7" and d["ghost"].startswith("acme-ghost"), d)

    print("== two jobs do not test one target ==")
    async with SessionLocal() as s:
        tid = (await s.execute(select(Target.id).where(
            Target.host == "198.51.100.7"))).scalar_one()
    second = await background(ACME, kind="proof", target_id=tid)
    why = await admit(second)
    check("the second waits for the lease", why and f"job {j.id}" in why, why)
    async with SessionLocal() as s:
        await s.execute(update(TargetLease).values(expires_at=utcnow()))
        await s.commit()
    check("an expired lease frees itself", await admit(second) is None)
    await clear()

    print("== wakes once, and is told why ==")
    before = row.turns_used
    row = await step(mid)
    check("no model call while asleep", row.turns_used == before)
    await finish(queued[0].id)
    goals = call(f"/api/jobs/{j.id}", token=ADMIN)[1]["goals"]
    SCRIPT.append([("goal_met", {"goal_id": goals[0]["id"], "evidence": ""}),
                   ("goal_met", {"goal_id": goals[0]["id"], "evidence": "scan done"}),
                   ("sleep", {"minutes": 30, "reason": "the service to restart"})])
    async with SessionLocal() as s:
        (await s.get(AgentMission, mid)).next_run_at = utcnow()
        await s.commit()
    both = await asyncio.gather(missions.run_one(), missions.run_one())
    async with SessionLocal() as s:
        row = await s.get(AgentMission, mid)
        g = (await s.execute(select(JobGoal))).scalars().one()
    check("two wakes, one turn", sorted(both) == [False, True]
          and row.turns_used == before + 1, (both, row.turns_used))
    check("told which finished", f"Task {queued[0].id} (masscan) done" in SEEN["prompt"]
          and "know the open ports" in SEEN["prompt"], SEEN["prompt"])
    check("a goal needs evidence to be met", "error" in SEEN["results"][0]
          and g.status == "met" and g.evidence == "scan done", SEEN["results"])
    j = await job(mid)
    check("it sleeps until a set time", j.status == "sleeping" and j.wake_at
          and "the service to restart" in j.wait_reason and row.blocked_since,
          (j.status, j.wait_reason))
    async with SessionLocal() as s:
        r = await s.get(AgentMission, mid)
        r.blocked_since = utcnow() - timedelta(minutes=30)
        r.deadline = utcnow() - timedelta(minutes=10)
        await s.commit()
    SCRIPT.append([("task_ghost", {"kind": "masscan", "targets": "198.51.100.8"})])
    row = await step(mid)
    check("time asleep is not charged", row.status == "waiting"
          and row.deadline > utcnow(), (row.status, row.reason, row.deadline))

    print("== steer, pause, resume ==")
    j = await job(mid)
    check("a person steers", act(j.id, "steer", {"note": "look at TLS"})[0] == 200)
    check("and pauses", act(j.id, "pause")[1]["status"] == "paused")
    turns = row.turns_used
    for t in await tasks(mid):
        if t.status == "queued":
            await finish(t.id)
    row = await step(mid)
    check("paused takes no turn", row.turns_used == turns
          and (await job(mid)).status == "paused", row.turns_used)
    check("resume", act(j.id, "resume")[1]["status"] == "queued")
    SCRIPT.append([("task_ghost", {"kind": "masscan", "targets": "198.51.100.9"})])
    row = await step(mid)
    check("the note reaches the next turn once", "look at TLS" in SEEN["prompt"]
          and (await job(mid)).steer is None, SEEN["prompt"])

    print("== only a person ==")
    j = await job(mid)
    key = call("/api/auth/keys?name=k", "POST", token=ADMIN)[1]["key"]
    for what in ("pause", "cancel", "steer", "retry", "resume"):
        st, _ = act(j.id, what, {"note": "x"}, token=key)
        check(f"an API key cannot {what}", st == 403, st)
    check("readonly cannot stop it", act(j.id, "cancel", token=READER)[0] == 403)
    check("another project does not see it",
          call(f"/api/jobs/{j.id}", token=OUTSIDER)[0] == 404
          and not queue(token=OUTSIDER)["items"])
    d = call(f"/api/jobs/{j.id}", token=READER)[1]
    check("readonly reads no brief or evidence", d["brief"] is None
          and d["goals"][0]["evidence"] is None, d)
    st, _ = call(
        "/api/settings", "PATCH", {"values": {"agent.max_parallel_jobs": 50}}, token=key)
    check("an API key cannot raise the site limit", st == 403, st)
    st, _ = call("/api/projects/ACME", "PATCH", {"agent_max_jobs": 9}, token=key)
    check("nor a project's", st == 403, st)

    print("== stop cancels its queued work ==")
    st, d = act(j.id, "cancel")
    last = (await tasks(mid))[-1]
    async with SessionLocal() as s:
        row = await s.get(AgentMission, mid)
        held = (await s.execute(select(TargetLease))).scalars().all()
    check("cancelled, tasks and lease with it", st == 200 and d["status"] == "cancelled"
          and row.status == "stopped" and last.status == "cancelled" and not held,
          (st, d, row.status, last.status, held))
    st, d = act(j.id, "retry")
    check("a person retries it", st == 200 and d["status"] == "queued", (st, d))
    act(j.id, "cancel")

    print("== the queue's limits ==")
    await clear()
    ids = [await background(ACME, f"p{i}") for i in range(7)]
    got = [await admit(i) for i in ids]
    check("background takes all but the chat's slot",
          [x is None for x in got] == [True] * 5 + [False] * 2, got)
    chat = await background(ACME, "q", kind="chat")
    check("the last is for chat", await admit(chat) is None)
    check("and there is no seventh",
          await admit(await background(ACME, "q2", kind="chat")) is not None)
    q = queue()
    check("the queue counts them", q["running"] == 6 and q["max_parallel"] == 6
          and q["counts"]["running"] == 6, q["counts"])
    await clear()
    a, b = await asyncio.gather(*[background(ACME, "r1"), background(ACME, "r2")])
    settings(agent__max_parallel_jobs=2)
    got = await asyncio.gather(admit(a), admit(b))
    check("admitting at once cannot overshoot",
          sorted(x is None for x in got) == [False, True], got)
    settings(agent__max_parallel_jobs=6)
    await clear()
    call("/api/projects/ACME", "PATCH", {"agent_max_jobs": 1}, token=ADMIN)
    a, b = await background(ACME, "r1"), await background(ACME, "r2")
    o = await background(OTHER, "r3")
    got = [await admit(a), await admit(b), await admit(o)]
    check("a project's own limit holds it, not the others",
          got[0] is None and got[1] and got[2] is None, got)
    await clear()
    call("/api/projects/ACME", "PATCH",
         {"agent_max_jobs": None, "agent_token_limit": 100}, token=ADMIN)
    why = await admit(await background(ACME, "r4"))
    check("a used-up token limit starts nothing", why and "token limit" in why, why)
    call("/api/projects/ACME", "PATCH", {"agent_token_limit": None}, token=ADMIN)
    async with SessionLocal() as s:
        x = jobs.new(ACME, "proof", "stale")
        x.status, x.lease_until = "running", utcnow()
        s.add(x)
        await s.commit()
        await jobs.expire(s)
        await s.commit()
        await s.refresh(x)
    check("work nobody is running is not left running", x.status == "failed", x.status)

    print("== a wait that runs out is a denial ==")
    call("/api/approval-rules?project=ACME", "POST",
         {"name": "hold notes", "pattern_type": "string", "pattern": "record_fact",
          "effect": "require"}, token=ADMIN)
    mid = start("hold")["id"]
    SCRIPT.append([("record_fact", {"subject": "a.acme.example", "body": "one"})])
    row = await step(mid)
    j = await job(mid)
    check("waiting approval, no slot", j.status == "waiting_approval"
          and j.lease_until is None, (j.status, row.status, row.reason))
    async with SessionLocal() as s:
        (await s.get(AgentMission, mid)).blocked_since = utcnow() - missions.WAIT_LIMIT
        await s.commit()
    SCRIPT.append([("mission_complete", {"summary": "gave up"})])
    row = await step(mid)
    async with SessionLocal() as s:
        ap = (await s.execute(select(Approval).order_by(Approval.id.desc()).limit(1))
              ).scalar_one()
    check("denied by the system, never approved",
          ap.status == "denied" and ap.decided_by == "system", (ap.status, ap.decided_by))
    check("and woken saying so", "wait limit passed" in SEEN["prompt"], SEEN["prompt"])

    print("== a Ghost that goes away ==")
    mid = start("again")["id"]
    SCRIPT.append([("task_ghost", {"kind": "masscan", "targets": "198.51.100.7"})])
    await step(mid)
    async with SessionLocal() as s:
        (await s.get(Agent, gid)).status = "disabled"
        await s.commit()
        await jobs.reconcile(s)
    t = (await tasks(mid))[-1]
    check("its queued work goes back to any Ghost", t.agent_id is None
          and (await job(mid)).agent_id is None, t.agent_id)

    print("== named connections ==")
    st, _ = call("/api/llm-connections", "POST",
                 {"name": "second", "provider": "local", "model": "m2",
                  "base_url": "http://127.0.0.1:9/v1", "token": "synthetic-token-1"},
                 token=key)
    check("an API key cannot add one", st == 403, st)
    st, c = call("/api/llm-connections", "POST",
                 {"name": "second", "provider": "local", "model": "m2",
                  "base_url": "http://127.0.0.1:9/v1", "token": "synthetic-token-1",
                  "price_in": 1.0, "price_out": 2.0}, token=ADMIN)
    check("an admin adds one; the token stays in", st == 201 and c["token_set"]
          and "synthetic-token-1" not in json.dumps(c), c)
    seen = call("/api/llm-connections", token=READER)[1]
    check("others see names only", seen[0]["name"] == "second"
          and seen[0]["base_url"] is None and seen[0]["token_set"] is False, seen)

    async def chain(code):
        from app.routers.agent import _resolve_with_failover
        async with SessionLocal() as s:
            pr = (await s.execute(select(Project).where(Project.code == code))).scalar_one()
            return [llmroute.name_of(e[3]) for e in await _resolve_with_failover(s, pr)]

    first = await chain("ACME")
    check("both take turns, with failover", len(first) == 2 and "second" in first, first)
    async with SessionLocal() as s:
        s.add(LlmCall(project_id=ACME, connection=first[0], provider="local",
                      model="m", kind="chat"))
        await s.commit()
    check("least recently used goes first", await chain("ACME") == first[::-1],
          await chain("ACME"))
    st, _ = call("/api/projects/ACME", "PATCH", {"llm_connection_id": c["id"]},
                 token=ADMIN)
    check("a project pins one, and only it", st == 200 and await chain("ACME") == ["second"],
          (st, await chain("ACME")))
    check("one somebody is pinned to is not deleted",
          call(f"/api/llm-connections/{c['id']}", "DELETE", token=ADMIN)[0] == 409)
    call(f"/api/llm-connections/{c['id']}", "PATCH", {"enabled": False}, token=ADMIN)
    from app.routers.agent import _resolve
    async with SessionLocal() as s:
        entry = await _resolve(s, await s.get(Project, ACME))
    check("switched off, nothing else takes its place", not entry[1] and not entry[4],
          entry[:4])
    call(f"/api/llm-connections/{c['id']}", "PATCH",
         {"base_url": "http://127.0.0.2:9/v1", "enabled": True}, token=ADMIN)
    check("a moved server drops the token",
          call("/api/llm-connections", token=ADMIN)[1][0]["token_set"] is False)
    call("/api/projects/ACME", "PATCH", {"llm_connection_id": None}, token=ADMIN)
    call("/api/projects/OTHER", "PATCH", {"llm_connection_id": None}, token=ADMIN)
    async with SessionLocal() as s:
        pr = await s.get(Project, OTHER)
        pr.agent_provider, pr.agent_local_base_url = "local", "http://127.0.0.1:9/v1"
        pr.agent_model = "own"
        await s.commit()
    check("a project with its own model is left on it", len(await chain("OTHER")) == 1,
          await chain("OTHER"))

    settings(agent__provider="local")
    call("/api/llm-connections", "POST",
         {"name": "third party", "provider": "anthropic", "model": "m3",
          "token": "synthetic-token-2"}, token=ADMIN)
    check("a site on a local model sends nothing to a third party unasked",
          "third party" not in await chain("ACME"), await chain("ACME"))

    print("== work follows the IPv6 routing ==")
    await clear()
    beat(gkey)
    jid = await background(ACME)
    async with jobs.running(jid, gid), SessionLocal() as s:
        v4, v6 = (AgentTask(project_id=ACME, kind="httpx",
                            args=json.dumps({"targets": [host]}))
                  for host in ("198.51.100.7", "2001:db8::7"))
        s.add_all([v4, v6])
        await s.commit()
        check("a job's task goes to its Ghost", v4.agent_id == gid, v4.agent_id)
        check("but not one only on IPv6, to a Ghost without it",
              v6.agent_id is None and v6.job_id == jid, (v6.agent_id, v6.job_id))

    print(f"\n{ok} passed, {fail} failed")
    sys.exit(1 if fail else 0)


if __name__ == "__main__":
    asyncio.run(main())
