"""The campaign orchestrator's DRY-RUN planner (/api/campaign/plan).

The roadmap's 3.2 test: a dry-run produces a plan — hosts, tasks, and the
scope/RoE refusals, each named — and queues NOTHING without confirmation.

A host with an HTTPS service matches three shipped skills; with the project's
ceiling set to read-only, the plan should show a recon-tier task auto-eligible
(`queue`), an active-tier task held for the confirm (`confirm`), and a
state-changing task refused by scope (`refused`) — and create no AgentTask at
all.
"""
import asyncio
import os

import httpx
from sqlalchemy import func, select

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0
client = httpx.Client(base_url=BASE, timeout=30)


def check(label, condition, extra=""):
    global ok, fail
    if condition:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(path, method="GET", body=None, token=None):
    client.cookies.clear()
    return client.request(method, path, json=body,
                          headers={"Authorization": f"Bearer {token}"} if token else {})


PW = "orchestrator-test-password"
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": PW}).json()["access_token"]
code = call("/api/projects", "POST", {"name": "Campaign", "code": "CAMP"},
            admin).json()["project"]["code"]
shared_code = call("/api/projects", "POST", {"name": "Shared view", "code": "SHARED"},
                   admin).json()["project"]["code"]


async def setup():
    """A host with an HTTPS service, and a read-only ceiling, via the ORM."""
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from app import scope
    from app.db import SessionLocal
    from app.models import Project, ProjectScope, Service, Target, TargetShare
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == code))).scalar_one()
        shared = (await s.execute(select(Project).where(Project.code == shared_code))).scalar_one()
        pr.max_impact = "read_only"
        t = Target(project_id=pr.id, host="box.acme.example", kind="host")
        s.add(t)
        await s.flush()
        s.add(Service(target_id=t.id, port=443, name="https",
                      protocol="tcp", state="open"))
        s.add(TargetShare(target_id=t.id, project_id=shared.id))
        # In scope, so create_pooled_task accepts a queue at dispatch.
        e = scope.classify("box.acme.example")
        s.add(ProjectScope(project_id=pr.id, kind=e.kind, value=e.value,
                           included=e.included,
                           include_subdomains=e.include_subdomains))
        await s.commit()
        return pr.id


async def agent_task_count(project_id):
    from app.db import SessionLocal
    from app.models import AgentTask
    async with SessionLocal() as s:
        return (await s.execute(select(func.count()).select_from(AgentTask)
                                .where(AgentTask.project_id == project_id))).scalar()


async def add_more_targets(n):
    """More in-scope HTTPS hosts, so fan-out has something to partition."""
    from app import scope
    from app.db import SessionLocal
    from app.models import Project, ProjectScope, Service, Target
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(Project.code == code))).scalar_one()
        for i in range(2, 2 + n):
            host = f"box{i}.acme.example"
            t = Target(project_id=pr.id, host=host, kind="host")
            s.add(t)
            await s.flush()
            s.add(Service(target_id=t.id, port=443, name="https",
                          protocol="tcp", state="open"))
            e = scope.classify(host)
            s.add(ProjectScope(project_id=pr.id, kind=e.kind, value=e.value,
                               included=e.included,
                               include_subdomains=e.include_subdomains))
        await s.commit()


async def campaign_fact_count(project_id):
    from app.db import SessionLocal
    from app.models import Fact
    async with SessionLocal() as s:
        return (await s.execute(
            select(func.count()).select_from(Fact)
            .where(Fact.project_id == project_id,
                   Fact.kind == "intent",
                   Fact.subject.like("campaign:%")))).scalar()


pid = asyncio.run(setup())
before = asyncio.run(agent_task_count(pid))

print("== the dry-run plan names the host, its skills and their tasks ==")
r = call(f"/api/campaign/plan?project={code}", token=admin)
check("plan returned", r.status_code == 200, (r.status_code, r.text[:200]))
plan = r.json()
check("it is a dry run", plan.get("dry_run") is True, plan.get("dry_run"))
check("it reports zero queued", plan.get("queued") == 0, plan.get("queued"))

hosts = {t["host"]: t for t in plan.get("targets", [])}
check("the HTTPS host is in the plan", "box.acme.example" in hosts, list(hosts))
host = hosts.get("box.acme.example", {})
skills = {s["slug"]: s for s in host.get("skills", [])}
check("weak-tls matched (a recon skill)", "weak-tls" in skills, list(skills))
check("exposed-admin-panel matched (an active skill)",
      "exposed-admin-panel" in skills, list(skills))


def task(slug, kind):
    for t in skills.get(slug, {}).get("tasks", []):
        if t["kind"] == kind:
            return t
    return None


print("\n== each task carries a decision; scope-refusals are named ==")
tls = task("weak-tls", "testssl")
check("a recon-tier task is auto-eligible (queue)",
      tls and tls["decision"] == "queue", tls)
httpx_t = task("exposed-admin-panel", "httpx")
check("an active-tier task is held for the confirm (confirm)",
      httpx_t and httpx_t["decision"] == "confirm", httpx_t)
shot = task("exposed-admin-panel", "screenshot")
check("a state-changing task is refused under a read-only ceiling (refused)",
      shot and shot["decision"] == "refused", shot)
check("the refusal names the reason",
      shot and "read-only" in (shot.get("reason") or "").lower(), shot)
check("totals add up", plan["totals"]["queue"] >= 1
      and plan["totals"]["confirm"] >= 1 and plan["totals"]["refused"] >= 1,
      plan.get("totals"))

print("\n== it QUEUED NOTHING ==")
after = asyncio.run(agent_task_count(pid))
check("no AgentTask was created", after == before, (before, after))

print("\n== execute without confirm queues nothing ==")
before_run = asyncio.run(agent_task_count(pid))
r = call(f"/api/campaign/run?project={code}&confirm=false", "POST", token=admin)
check("run returned", r.status_code == 200, (r.status_code, r.text[:200]))
run = r.json()
check("not executed without confirm", run.get("executed") is False, run.get("executed"))
check("confirm=false queued nothing",
      asyncio.run(agent_task_count(pid)) == before_run)

print("\n== execute WITH confirm queues only the auto-eligible task ==")
r = call(f"/api/campaign/run?project={code}&confirm=true", "POST", token=admin)
check("confirmed run returned", r.status_code == 200, (r.status_code, r.text[:300]))
run = r.json()
check("executed", run.get("executed") is True, run)
check("queued exactly the one recon-tier task", run.get("queued") == 1,
      (run.get("queued"), run.get("errors")))
qk = [t["kind"] for t in run.get("tasks", [])]
check("the queued task is testssl (weak-tls, recon)", qk == ["testssl"], qk)
check("an AgentTask row was actually created",
      asyncio.run(agent_task_count(pid)) == before_run + 1)
held = {t["kind"] for t in run.get("held", [])}
check("the active/refused tasks were held, not queued",
      {"httpx", "screenshot"} <= held, held)
check("the queue was recorded to the fact-graph",
      asyncio.run(campaign_fact_count(pid)) >= 1)

print("\n== confirm with no approvals lists the confirm-tier tasks, queues 0 ==")
before_conf = asyncio.run(agent_task_count(pid))
r = call(f"/api/campaign/confirm?project={code}", "POST", {"approvals": []},
         token=admin)
check("confirm returned", r.status_code == 200, (r.status_code, r.text[:300]))
conf = r.json()
check("it queued nothing without approvals", conf.get("queued") == 0, conf)
avail = {(a["host"], a["skill"], a["kind"]) for a in conf.get("available", [])}
check("the held active-tier httpx task is offered to approve",
      ("box.acme.example", "exposed-admin-panel", "httpx") in avail, avail)
check("no AgentTask was created by the empty confirm",
      asyncio.run(agent_task_count(pid)) == before_conf)

print("\n== approving the confirm-tier task queues exactly it ==")
r = call(f"/api/campaign/confirm?project={code}", "POST",
         {"approvals": [{"host": "box.acme.example",
                         "skill": "exposed-admin-panel", "kind": "httpx"}]},
         token=admin)
check("confirmed-approve returned", r.status_code == 200,
      (r.status_code, r.text[:300]))
conf = r.json()
check("queued exactly the one approved confirm-tier task",
      conf.get("queued") == 1, (conf.get("queued"), conf.get("errors")))
ck = [t["kind"] for t in conf.get("tasks", [])]
check("the queued task is the active-tier httpx", ck == ["httpx"], ck)
check("an AgentTask row was actually created by the confirm",
      asyncio.run(agent_task_count(pid)) == before_conf + 1)
check("the confirm was recorded to the fact-graph",
      asyncio.run(campaign_fact_count(pid)) >= 2)

print("\n== a confirm CANNOT queue a refused or auto-eligible task ==")
before_rej = asyncio.run(agent_task_count(pid))
r = call(f"/api/campaign/confirm?project={code}", "POST",
         {"approvals": [
             {"host": "box.acme.example", "skill": "exposed-admin-panel",
              "kind": "screenshot"},               # refused (read-only ceiling)
             {"host": "box.acme.example", "skill": "weak-tls",
              "kind": "testssl"}]},                 # queue-tier, not confirm
         token=admin)
conf = r.json()
check("neither non-confirm approval was queued", conf.get("queued") == 0, conf)
rej = {(x["kind"], x["decision"]) for x in conf.get("rejected", [])}
check("the refused screenshot approval was rejected as refused",
      ("screenshot", "refused") in rej, rej)
check("the auto-eligible testssl approval was rejected as queue",
      ("testssl", "queue") in rej, rej)
check("no AgentTask was created by the rejected approvals",
      asyncio.run(agent_task_count(pid)) == before_rej)

print("\n== an approval that matches no current task is reported, not queued ==")
r = call(f"/api/campaign/confirm?project={code}", "POST",
         {"approvals": [{"host": "ghost.acme.example",
                         "skill": "exposed-admin-panel", "kind": "httpx"}]},
         token=admin)
conf = r.json()
check("the unknown triple is unmatched, nothing queued",
      conf.get("queued") == 0 and len(conf.get("unmatched", [])) == 1, conf)

print("\n== confirm needs the user role; anonymous is refused ==")
check("anonymous is refused (confirm)",
      call(f"/api/campaign/confirm?project={code}", "POST",
           {"approvals": []}).status_code == 401)

print("\n== fan-out splits the plan into DISJOINT host shards ==")
asyncio.run(add_more_targets(6))        # 7 HTTPS hosts in scope now
r = call(f"/api/campaign/fanout?project={code}", token=admin)
check("fanout returned", r.status_code == 200, (r.status_code, r.text[:200]))
fo = r.json()
check("capped at MAX_WORKERS (7 hosts -> 5 workers)", fo.get("workers") == 5,
      fo.get("workers"))
check("one shard per worker", len(fo.get("shards", [])) == 5,
      len(fo.get("shards", [])))
allhosts = [h for sh in fo["shards"] for h in sh["hosts"]]
check("every planned host is placed", len(allhosts) == 7, len(allhosts))
check("no host appears in two shards", len(allhosts) == len(set(allhosts)),
      sorted(allhosts))
check("the connection budget is DIVIDED (64/5 = 12)",
      fo.get("connections_per_worker") == 12, fo.get("connections_per_worker"))
check("each shard carries that per-worker budget",
      all(sh["connection_budget"] == 12 for sh in fo["shards"]))
check("the total in flight stays under the ceiling",
      fo["connections_per_worker"] * fo["workers"] <= 64)

print("\n== a worker request can only ask for fewer ==")
r = call(f"/api/campaign/fanout?project={code}&workers=2", token=admin)
fo2 = r.json()
check("requesting 2 workers yields 2 shards", fo2.get("workers") == 2,
      fo2.get("workers"))
allhosts2 = [h for sh in fo2["shards"] for h in sh["hosts"]]
check("still disjoint and complete at 2 workers",
      len(allhosts2) == 7 and len(set(allhosts2)) == 7, sorted(allhosts2))

print("\n== scope + access ==")
check("anonymous is refused (plan)",
      call(f"/api/campaign/plan?project={code}").status_code == 401)
shared_plan = call(f"/api/campaign/plan?project={shared_code}", token=admin)
check("a shared target is ranked but does not expand the plan's holding-project scope",
      shared_plan.status_code == 200 and shared_plan.json().get("considered") == 1
      and shared_plan.json().get("targets") == [] and shared_plan.json().get("queued") == 0)
check("anonymous is refused (run)",
      call(f"/api/campaign/run?project={code}&confirm=true", "POST").status_code == 401)
check("anonymous is refused (fanout)",
      call(f"/api/campaign/fanout?project={code}").status_code == 401)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
