#!/usr/bin/env python3
"""The list tools page with offset / has_more / next_offset, on both surfaces,
and a project named to one is applied or refused, never ignored.

*.acme.example only.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os

import httpx
from sqlalchemy import select

import oddjob_mcp as M
from app import models as m
from app.agent.tools import build
from app.agent.tools import run as run_tool
from app.agent.untrusted import unframe
from app.db import SessionLocal

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8012")
PW = "paging-test-password-1"
N = 5
ok = fail = 0
client = httpx.Client(base_url=BASE, timeout=60)
LOOP = asyncio.new_event_loop()


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label}  {str(extra)[:400]}")


def call(path, method="GET", body=None, token=None):
    client.cookies.clear()
    r = client.request(method, path, json=body,
                       headers={"Authorization": f"Bearer {token}"} if token else {})
    return r.status_code, r.json() if r.content else None


ROOT = call("/api/auth/setup", "POST", {"username": "root", "password": PW})[1]["access_token"]
for code in ("PAGEA", "PAGEB"):
    call("/api/projects", "POST", {"name": code, "code": code}, ROOT)
call("/api/users", "POST", {"username": "viewer", "password": PW}, ROOT)
call("/api/projects/PAGEA/acl", "POST", {"username": "viewer", "role": "readonly"}, ROOT)
VIEWER = call("/api/auth/login", "POST", {"username": "viewer", "password": PW})[1]["access_token"]
KEYS = {n: call(f"/api/auth/keys?name={n}", "POST", token=t)[1]["key"]
        for n, t in (("root", ROOT), ("viewer", VIEWER))}
os.environ["ODDJOB_URL"] = BASE


async def seed():
    async with SessionLocal() as s:
        pids = dict((await s.execute(select(m.Project.code, m.Project.id))).all())
        root = await s.scalar(select(m.User.id).where(m.User.username == "root"))
        for code in ("PAGEA", "PAGEB"):
            pid = pids[code]
            own = {"project_id": pid}
            t = m.Target(host=f"{code.lower()}.acme.example", **own)
            ghost = m.Agent(name=f"g-{code}", callback_key_hash="x", **own)
            s.add_all([t, ghost])
            await s.flush()
            on = {"target_id": t.id}
            for i in range(N):
                h = f"{pid}{i}".zfill(64)
                svc = m.Service(port=8000 + i, **on)
                chats = [m.AgentSession(title=f"t{i}", **own) for _ in range(2)]
                s.add_all([svc, *chats, m.Target(host=f"h{i}.{t.host}", **own)])
                await s.flush()
                s.add_all([
                    m.Action(kind="grab_banner", service_id=svc.id, status="done"),
                    m.Vuln(title=f"F{i}", severity="low", **on),
                    m.Poc(title=f"P{i}", **on),
                    m.Event(kind="note", summary=f"n{i}", **on),
                    m.LogbookEntry(action="tried", outcome="failed", **on, **own),
                    m.WebAddress(url=f"https://{t.host}/{i}", url_hash=h, exchange_hash=h, **on),
                    m.Credential(host=t.host, username=f"u{i}", **own),
                    m.ProjectScope(kind="fqdn", value=f"s{i}.acme.example", included=True, **own),
                    m.TestAccount(label=f"a{i}", origin=f"https://{t.host}", **own),
                    m.BrowserJob(kind="record", state="done", origin=f"https://{t.host}", **own),
                    m.Approval(session_id=chats[0].id, tool_name="t", subject="s",
                               status="pending", subject_key=h, **own),
                    m.AgentTask(agent_id=ghost.id, kind="nmap", status="queued", args="{}", **own),
                    *[m.AgentMission(kind=k, session_id=c.id, owner_id=root, goal="g", max_turns=1, max_tokens=1,
                                     deadline=m.utcnow(), next_run_at=m.utcnow(),
                                     status="done", **own)
                      for k, c in zip(("mission", "session"), chats, strict=True)]])
        await s.commit()
        return pids


PIDS = LOOP.run_until_complete(seed())


def mcp(name, who="root", **args):
    os.environ["ODDJOB_API_KEY"] = KEYS[who]
    fn = getattr(M, name)
    return LOOP.run_until_complete(getattr(fn, "fn", fn)(**args))


def agent(name, **args):
    async def go():
        async with SessionLocal() as s:
            root = await s.scalar(select(m.User).where(m.User.username == "root"))
            pr = await s.get(m.Project, PIDS["PAGEA"])
            tools = {t.name: t for t in build(s, pr, root, False, role="admin")}
            return json.loads(unframe(await run_tool(tools[name], args)))
    return LOOP.run_until_complete(go())


def walk(label, fetch, rows="items", least=N):
    """Every row once, two at a time, ending where it says it does."""
    whole = fetch(limit=100)
    seen, offset = [], 0
    for _ in range(20):
        page = fetch(limit=2, offset=offset)
        if not isinstance(page, dict) or "has_more" not in page:
            check(label, False, page)
            return
        seen += page[rows]
        if not page["has_more"]:
            break
        offset = page["next_offset"]
    want = whole.get(rows, [])
    check(label, len(want) >= least and [str(r) for r in seen] == [str(r) for r in want]
          and page["next_offset"] is None and whole["has_more"] is False
          and page["returned"] <= 2, (len(seen), len(want), page))


print("== MCP ==")
for tool in ("list_actions", "list_test_accounts", "list_test_recordings",
             "list_agentic_sessions", "list_waiting_approvals", "list_missions"):
    walk(tool, lambda t=tool, **kw: mcp(t, project="PAGEA", **kw),
         "missions" if tool == "list_missions" else "items")

print("\n== the agent ==")
for tool, rows, args in (
        ("list_targets", "items", {}), ("list_findings", "items", {}),
        ("list_pocs", "items", {}), ("list_actions", "items", {}),
        ("list_services", "items", {}), ("list_web_addresses", "items", {}),
        ("list_scope", "items", {}), ("list_ports", "items", {}),
        ("list_web_urls", "items", {}), ("list_credentials", "items", {}),
        ("list_test_accounts", "items", {}), ("list_test_recordings", "recordings", {}),
        ("list_logbook", "items", {}), ("project_timeline", "items", {}),
        ("host_timeline", "entries", {"host": "pagea.acme.example"}),
        ("ghost_queue", "queued", {}), ("list_missions", "items", {}),
        ("list_agentic_sessions", "items", {}), ("list_waiting_approvals", "items", {})):
    walk(tool, lambda t=tool, a=args, **kw: agent(t, **a, **kw), rows)
for tool in ("list_web_assets", "scan_coverage", "list_collateral"):
    out = agent(tool, limit=2, offset=0)
    check(f"{tool}, empty", out.get("has_more") is False and out.get("next_offset") is None, out)

print("\n== a project is applied or refused ==")
both = mcp("list_actions")
check("no project: every one you can see", both["total"] == 2 * N, both)
one = mcp("list_actions", project="pagea")
check("a project limits the actions", one["total"] == N and {
    (r["project_code"], r["host"]) for r in one["items"]} == {("PAGEA", "pagea.acme.example")}, one)
check("every field it asks for comes back", all(
    r["id"] and r["kind"] == "grab_banner" and r["status"] == "done" and r["port"]
    and r["created_at"] for r in one["items"]), one)
check("the agent's holds its own project's only",
      {r["host"] for r in agent("list_actions")["items"]} == {"pagea.acme.example"})
for tool in ("list_agentic_sessions", "list_waiting_approvals"):
    check(f"{tool}: a project limits it",
          mcp(tool)["total"] == 2 * N and mcp(tool, project="PAGEA")["total"] == N)
for tool in ("list_actions", "list_agentic_sessions", "list_waiting_approvals"):
    for who, code in (("root", "NOSUCH"), ("viewer", "NOSUCH"), ("viewer", "PAGEB")):
        out = mcp(tool, who, project=code)
        check(f"{tool}: {who} naming {code} is refused", M._failed(out) and "404" in str(out), out)

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
