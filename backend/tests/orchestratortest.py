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
    from app.db import SessionLocal
    from app.models import Project, Service, Target, TargetShare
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
        await s.commit()
        return pr.id


async def agent_task_count(project_id):
    from app.db import SessionLocal
    from app.models import AgentTask
    async with SessionLocal() as s:
        return (await s.execute(select(func.count()).select_from(AgentTask)
                                .where(AgentTask.project_id == project_id))).scalar()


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

print("\n== scope + access ==")
check("anonymous is refused",
      call(f"/api/campaign/plan?project={code}").status_code == 401)
shared_plan = call(f"/api/campaign/plan?project={shared_code}", token=admin)
check("a shared target is ranked but does not expand the plan's holding-project scope",
      shared_plan.status_code == 200 and shared_plan.json().get("considered") == 1
      and shared_plan.json().get("targets") == [] and shared_plan.json().get("queued") == 0)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
