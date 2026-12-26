"""Many reports from one selection (`/api/reports/bulk`).

  * blank selectors mean everything; findings, severities and targets narrow it
  * false positive and verified benign findings never match
  * preview and creation agree, and preview creates nothing
  * above ten, creation needs the exact count; a stale count is refused
  * the permissions are those of creating one report
  * a large batch runs in the background while the app keeps answering
  * drafting calls the model once per report and stops at the token budget
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid

from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

import oddjob_mcp as mcp
from app.agent import providers
from app.agent.accounting import usage_totals
from app.agent.tools import build as build_tools
from app.db import SessionLocal
from app.main import app
from app.models import Project, Report, Target, User, Vuln

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8019")
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(path, method="GET", body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(BASE + path, method=method, headers=headers,
                               data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read()
            return x.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw[:300]


setup = call("/api/auth/setup", "POST", {"username": "root", "password": "root-password-1",
                                         "email": "root@acme.example"})[1]
admin = (setup or {}).get("access_token") or call(
    "/api/auth/login", "POST",
    {"username": "root", "password": "root-password-1"})[1]["access_token"]

RUN = uuid.uuid4().hex[:6].upper()
P, OTHER = f"BULK{RUN}", f"OTHER{RUN}"
for code in (P, OTHER):
    call("/api/projects", "POST", {"code": code, "name": code, "client": "ACME"}, admin)
for name, role in (("writer", "user"), ("reader", "readonly")):
    call("/api/users", "POST", {"username": f"{name}{RUN}", "password": f"{name}-pass-12"}, admin)
    call(f"/api/projects/{P}/acl", "POST", {"username": f"{name}{RUN}", "role": role}, admin)
writer, reader = (call("/api/auth/login", "POST", {
    "username": f"{n}{RUN}", "password": f"{n}-pass-12"})[1]["access_token"]
    for n in ("writer", "reader"))

starters = {s["slug"]: s for s in call("/api/reports/packs/starters", token=admin)[1]}
packs = {}
for slug in ("individual-finding", "daily-status"):
    st, cloned = call(f"/api/reports/packs/{starters[slug]['id']}/clone", "POST",
                      {"name": f"{slug} {RUN}", "project": P}, admin)
    packs[slug] = cloned["latest_revision_id"]
finding_pack, status_pack = packs["individual-finding"], packs["daily-status"]

hosts = {}
for code, host in ((P, "one.acme.example"), (P, "two.acme.example"), (OTHER, "out.acme.example")):
    hosts[host] = call(f"/api/targets?project={code}", "POST", {"host": host}, admin)[1]["id"]
one, two, outside = (hosts[h] for h in (
    "one.acme.example", "two.acme.example", "out.acme.example"))


async def plant(target_id, rows):
    async with SessionLocal() as s:
        made = [Vuln(target_id=target_id, **r) for r in rows]
        s.add_all(made)
        await s.commit()
        return [v.id for v in made]


ids = asyncio.run(plant(one, [
    {"title": "Alpha", "severity": "high", "description": "# Heading\nStored description.",
     "remediation": "Apply the fix."},
    {"title": "Beta", "severity": "low"},
    {"title": "Dismissed", "severity": "high", "triage": "false_positive"},
    {"title": "Benign", "severity": "high", "triage": "verified_benign"},
])) + asyncio.run(plant(two, [{"title": "Gamma", "severity": "high"}]))
alpha, beta, dismissed, benign, gamma = ids
foreign = asyncio.run(plant(outside, [{"title": "Foreign", "severity": "high"}]))[0]


def preview(token=writer, project=P, **body):
    return call(f"/api/reports/bulk/preview?project={project}", "POST",
                {"pack_revision_id": finding_pack, **body}, token)


def create(token=writer, **body):
    return call(f"/api/reports/bulk?project={P}", "POST",
                {"pack_revision_id": finding_pack, **body}, token)


def reports():
    return call(f"/api/reports?project={P}", token=admin)[1]


def wait(job, token=writer):
    for _ in range(600):
        st, job = call(f"/api/reports/bulk/{job['job_id']}", token=token)
        if job["status"] != "running":
            return job
        time.sleep(0.1)
    return job


print("== what matches ==")
st, got = preview()
check("blank selectors match every finding but the dismissed ones",
      st == 200 and (got["count"], got["findings"], got["targets"]) == (3, 3, 2), got)
check("false positive and verified benign are counted as excluded",
      got["excluded_dismissed"] == 2, got)
check("a finding type defaults to one report per finding", got["group_by"] == "finding")
check("the breakdown is by severity", got["by_severity"] == {"high": 2, "low": 1}, got)
check("ten or fewer needs no confirmation", got["confirm_required"] is False)
check("severity narrows", preview(severities=["high"])[1]["count"] == 2)
check("targets narrow", preview(target_ids=[two])[1]["count"] == 1)
check("findings narrow, and a dismissed one picked by hand still never matches",
      preview(finding_ids=[alpha, dismissed])[1]["count"] == 1)
check("selectors combine", preview(finding_ids=[alpha, beta], severities=["low"])[1]["count"] == 1)
check("one per target", preview(group_by="target")[1]["count"] == 2)
check("another type defaults to one report for everything",
      preview(pack_revision_id=status_pack)[1]["group_by"] == "all")
check("a finding from another project is refused", preview(finding_ids=[foreign])[0] == 404)
check("a target from another project is refused", preview(target_ids=[outside])[0] == 404)
check("markdown and drafting together are refused",
      preview(draft=True, markdown="x")[0] == 422)
check("a preview creates nothing", reports() == [])

print("== permissions ==")
check("a reader cannot preview", preview(token=reader)[0] == 403)
check("a reader cannot create", create(token=reader)[0] == 403)
check("a non-member cannot create", preview(token=writer, project=OTHER)[0] in (403, 404))

print("== creating a few ==")
st, job = create(severities=["high"])
check("two reports exist on return", st == 201 and job["status"] == "done"
      and len(job["report_ids"]) == 2, job)
first = call(f"/api/reports/{job['report_ids'][0]}", token=writer)[1]
check("each carries its finding's title, severity and target",
      (first["title"], first["severity"], [t["label"] for t in first["targets"]])
      == ("Alpha", "high", ["one.acme.example"]), first)
check("it is filled in from the finding under the type's sections",
      "## Description" in first["markdown"] and "Stored description." in first["markdown"]
      and "Apply the fix." in first["markdown"] and "Not yet written." in first["markdown"],
      first["markdown"])
check("stored text cannot add headings", "\\# Heading" in first["markdown"], first["markdown"])
check("nothing was created for the dismissed findings",
      {r["title"] for r in reports()} == {"Alpha", "Gamma"})
st, job = create(finding_ids=[beta], title="Quarterly", markdown="## Mine\n\nText.")
one_report = call(f"/api/reports/{job['report_ids'][0]}", token=writer)[1]
check("a single match keeps the given title and authored text",
      (one_report["title"], one_report["markdown"]) == ("Quarterly", "## Mine\n\nText."))
st, job = create(pack_revision_id=status_pack, title="Status")
combined = call(f"/api/reports/{job['report_ids'][0]}", token=writer)[1]
check("one combined report links every matching target",
      len(job["report_ids"]) == 1 and len(combined["targets"]) == 2
      and combined["severity"] == "high" and "Dismissed" not in combined["markdown"], combined)
check("no match is refused", create(severities=["critical"])[0] == 422)
check("a wrong count is refused even under the threshold",
      create(severities=["high"], confirm_count=5)[0] == 409)

print("== more than ten ==")
before = len(reports())
asyncio.run(plant(two, [{"title": f"Many {n:02}", "severity": "medium"} for n in range(11)]))
st, got = preview(severities=["medium"])
check("eleven asks for confirmation", got["count"] == 11 and got["confirm_required"], got)
st, refused = create(severities=["medium"])
check("creating without the count is refused",
      st == 409 and refused["detail"]["count"] == 11, refused)
check("a wrong count is refused", create(severities=["medium"], confirm_count=12)[0] == 409)
asyncio.run(plant(two, [{"title": "Late arrival", "severity": "medium"}]))
st, refused = create(severities=["medium"], confirm_count=11)
check("a count that changed since the preview is refused",
      st == 409 and refused["detail"]["count"] == 12, refused)
check("and nothing was made", len(reports()) == before)
st, job = create(severities=["medium"], confirm_count=12)
check("the confirmed batch is accepted to run in the background", st == 202, job)
job = wait(job)
check("and makes exactly that many",
      job["status"] == "done" and len(job["report_ids"]) == 12
      and len(reports()) == before + 12, job)
check("numbers are unique", len({r["number"] for r in reports()}) == len(reports()))
check("a reader may follow progress",
      call(f"/api/reports/bulk/{job['job_id']}", token=reader)[0] == 200)
check("an unknown batch is 404", call("/api/reports/bulk/nope", token=writer)[0] == 404)

print("== a large batch does not stop the app ==")
asyncio.run(plant(one, [{"title": f"Load {n:03}", "severity": "info",
                         "description": "words " * 500} for n in range(200)]))
st, job = create(severities=["info"], confirm_count=200)
check("accepted", st == 202, job)
st2, busy = create(severities=["info"], confirm_count=200)
check("a second batch for the project is refused while one runs",
      st2 == 409 and "already" in json.dumps(busy), busy)
slowest, polls = 0.0, 0
while True:
    started = time.monotonic()
    state = call(f"/api/reports/bulk/{job['job_id']}", token=writer)[1]
    slowest, polls = max(slowest, time.monotonic() - started), polls + 1
    if state["status"] != "running":
        break
    time.sleep(0.05)
print(f"        {len(state['report_ids'])} reports, {polls} polls, slowest {slowest:.2f}s")
check("the app answered while the batch ran", polls > 1 and slowest < 2.0, slowest)
check("all were made", len(state["report_ids"]) == 200, state)
asyncio.run(plant(one, [{"title": f"Bulk {n}", "severity": "critical"} for n in range(501)]))
st, over = create(severities=["critical"], confirm_count=501)
check("one batch is capped", st == 422 and "501" in json.dumps(over), over)

print("== MCP ==")
_, key = call(f"/api/auth/keys?name=bulk-{RUN}", "POST", token=admin)


async def _mcp():
    mcp._req_base_var.set(BASE)
    mcp._req_key_var.set(key["key"])
    got = await mcp.report_bulk_preview(P, finding_pack, severities=["low"])
    check("MCP previews", got.get("count") == 1, got)
    refused = await mcp.report_bulk_create(P, finding_pack, severities=["medium"])
    check("MCP cannot create many without the count", refused.get("error") == "HTTP 409", refused)
    made = await mcp.report_bulk_create(P, finding_pack, severities=["low"])
    check("MCP creates", made.get("status") == "done" and len(made["report_ids"]) == 1, made)
    seen = await mcp.report_bulk_status(made["job_id"])
    check("MCP follows a batch", seen.get("total") == 1, seen)


asyncio.run(_mcp())

print("== drafting, the assistant and the budget ==")


async def _drafting():
    calls = []

    async def model(token, model_name, system, messages, tools, runner, max_steps):
        calls.append(json.loads(messages[0]["content"]))
        return providers.Reply("## Summary\n\nThe recorded issue is open.", turns=1,
                               usage={"input_tokens": 600, "output_tokens": 400})

    providers.anthropic_chat = model
    async with SessionLocal() as s:
        project = await s.scalar(select(Project).where(Project.code == P))
        project.agent_provider = "anthropic"
        project.agent_anthropic_token = "fake-token"
        project.agent_model = "fake-model"
        await s.commit()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test",
                           headers={"Authorization": f"Bearer {writer}"}) as client:
        async def draft(**body):
            r = await client.post(f"/api/reports/bulk?project={P}", json={
                "pack_revision_id": finding_pack, "draft": True, **body})
            if r.status_code != 202:
                return r.status_code, r.json()
            for _ in range(600):
                job = (await client.get(f"/api/reports/bulk/{r.json()['job_id']}")).json()
                if job["status"] != "running":
                    return 202, job
                await asyncio.sleep(0.05)
            return 202, job

        st, job = await draft(severities=["high"])
        check("each report is drafted by one model call",
              st == 202 and job["status"] == "done" and len(job["report_ids"]) == 2
              and [c["findings"][0]["title"] for c in calls] == ["Alpha", "Gamma"], job)

        async with SessionLocal() as s:
            project = await s.scalar(select(Project).where(Project.code == P))
            spent = (await usage_totals(s, project_id=project.id))["total_tokens"]
        st, _ = call("/api/settings", "PATCH",
                     {"values": {"agent.task_token_budget": spent + 1500}}, admin)
        check("a budget is set", st == 200, st)
        calls.clear()
        st, job = await draft(severities=["medium"], confirm_count=12)
        check("a spent budget stops the batch and keeps what was made",
              st == 202 and job["status"] == "stopped" and "budget" in job["stopped_reason"]
              and len(job["report_ids"]) == 2 and len(calls) == 2, job)
        calls.clear()
        st, refused = await draft(severities=["high"])
        check("a spent budget refuses a new batch before any call",
              st == 409 and "budget" in json.dumps(refused) and not calls, refused)

    async with SessionLocal() as s:
        project = await s.scalar(select(Project).where(Project.code == P))
        user = await s.scalar(select(User).where(User.username == f"writer{RUN}".lower()))
        tools = {t.name: t for t in build_tools(s, project, user, allow_writes=True, role="user")}
        before = await s.scalar(select(func.count(Report.id)))
        got = await tools["report_bulk_preview"].fn(pack_revision_id=finding_pack,
                                                    severities=["low"])
        check("the assistant previews", got.get("count") == 1, got)
        got = await tools["report_bulk_create"].fn(pack_revision_id=finding_pack,
                                                   severities=["medium"])
        check("the assistant cannot create many without the count",
              got.get("status") == 409, got)
        got = await tools["report_bulk_create"].fn(pack_revision_id=finding_pack,
                                                   severities=["low"])
        check("the assistant creates",
              got.get("status") == "done" and len(got["report_ids"]) == 1, got)
        check("...and its session still works",
              await s.scalar(select(func.count(Report.id))) == before + 1
              and (await s.scalar(select(func.count(Target.id)))) == 3)
        read_only = {t.name for t in build_tools(s, project, user, True, "readonly")}
        check("a readonly assistant cannot create",
              "report_bulk_create" not in read_only)


asyncio.run(_drafting())

print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
