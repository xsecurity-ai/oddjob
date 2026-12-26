"""Tool call counts, switching a tool off, the agents list, and reading AI
threads as tools do. The MCP calls are what the MCP server sends."""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os

import httpx

os.environ.setdefault("ODDJOB_DB_NULLPOOL", "1")
import oddjob_mcp
from app import toolstats
from app.agent import gate, roster
from app.agent.tools import Tool, build, run
from app.db import SessionLocal
from app.models import AgentMission, AgentSession, AgentTurn, LlmCall, Project, User, utcnow

BASE = os.environ["ODDJOB_TEST_BASE"]
ok = fail = 0
web = httpx.Client(base_url=BASE, timeout=60)


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(path, method="GET", body=None, token=None, **headers):
    web.cookies.clear()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return web.request(method, path, json=body, headers=headers)


PW = "tool-stats-test-password"
ADMIN = call("/api/auth/setup", "POST", {"username": "root", "password": PW}).json()["access_token"]
for code in ("TSA", "TSB"):
    call("/api/projects", "POST", {"code": code, "name": code}, ADMIN)
call("/api/users", "POST", {"username": "plain", "password": PW}, ADMIN)
call("/api/projects/TSA/acl", "POST", {"username": "plain", "role": "user"}, ADMIN)
PLAIN = call("/api/auth/login", "POST", {"username": "plain", "password": PW}).json()["access_token"]
KEY = call("/api/auth/keys?name=laptop", "POST", token=PLAIN).json()["key"]


def tool(name, token=ADMIN):
    return next(t for t in call("/api/tools", token=token).json()["items"] if t["name"] == name)


print("== MCP calls are counted once each ==")
os.environ["ODDJOB_URL"], os.environ["ODDJOB_API_KEY"] = BASE, KEY


async def over_mcp(name, args):
    """As an MCP client does: through the registered wrapper."""
    return str(await oddjob_mcp.mcp.call_tool(name, args))


asyncio.run(over_mcp("list_projects", {}))
asyncio.run(over_mcp("list_targets", {"project": "TSA"}))
asyncio.run(over_mcp("list_targets", {"project": "TSA"}))
asyncio.run(over_mcp("add_target", {"project": "TSA", "host": "www.acme.example"}))
check("two calls of a read", tool("list_targets")["calls"]["by"] == {"mcp": 2},
      tool("list_targets")["calls"])
check("a write asks first, and is still one call", tool("add_target")["calls"]["total"] == 1,
      tool("add_target")["calls"])
check("a tool nobody called says none", tool("get_cve")["calls"]["total"] == 0)
check("only a site admin sees counts", tool("list_targets", PLAIN)["calls"] is None)
call("/api/projects", token=PLAIN, **{toolstats.HEADER: "list_targets", toolstats.FIRST: "1"})
check("the header counts for an API key only", tool("list_targets")["calls"]["total"] == 2)
call("/api/projects", token=KEY, **{toolstats.HEADER: "made_up", toolstats.FIRST: "1"})
check("an unknown name is ignored", call("/api/projects", token=KEY).status_code == 200)

print("== a tool can be switched off ==")
r = call("/api/tools/list_targets", "PATCH", {"enabled": False}, PLAIN)
check("not by a user", r.status_code == 403, r.status_code)
r = call("/api/tools/list_targets", "PATCH", {"enabled": False}, KEY)
check("not by an API key", r.status_code == 403, r.status_code)
r = call("/api/tools/list_targets", "PATCH", {"enabled": False}, ADMIN)
check("by a site admin", r.status_code == 200 and r.json()["enabled"] is False, r.text)
check("it stays on the page, marked", tool("list_targets")["enabled"] is False)
check("MCP is told why", "switched the tool list_targets off" in asyncio.run(
    over_mcp("list_targets", {"project": "TSA"})))
check("...and the page still works", call("/api/targets?project=TSA", token=PLAIN).status_code == 200)
shared = "list_contacts"
call(f"/api/tools/{shared}", "PATCH", {"enabled": False}, ADMIN)
out = call("/api/tools/run", "POST", {"tool": shared, "project": "TSA", "args": {}}, KEY).json()
check("a shared tool is refused without the header too", "off" in out.get("error", ""), out)
call("/api/tools/delete_findings", "PATCH", {"enabled": False}, ADMIN)
out = call("/api/tools/gate", "POST", {"tool": "delete_findings", "project": "TSA"}, KEY).json()
check("the gate refuses it", out["allow"] is False and "off" in out["error"], out)
r = call("/api/tools/delete_findings", "PATCH", {"enabled": True}, ADMIN).json()
check("back on, with its approval setting untouched",
      r["enabled"] and r["require_approval"] == r["approval_default"], r)
r = call("/api/tools/list_targets", "PATCH", {"require_approval": True}, ADMIN)
check("a read has no approval switch", r.status_code == 404, r.status_code)
log = call("/audit/json?action=tool.enabled", token=ADMIN).text
check("switching is audited", "list_targets" in log, log[:200])


async def in_process():
    async with SessionLocal() as s:
        await toolstats.refresh(s)
        pr = (await s.execute(Project.__table__.select().where(Project.code == "TSA"))).first()
        project, person = await s.get(Project, pr.id), await s.get(User, 1)
        names = {t.name for t in build(s, project, person, True, role="admin")}
        check("the agent is not offered it", "list_targets" not in names and "get_host" in names)

        async def good():
            return {"items": []}

        async def bad():
            return {"error": "no"}

        with gate.active(gate.GateContext(project_id=None, session_id=None, agent="mission")):
            await run(Tool("get_host", "", {}, good), {})
            await run(Tool("get_host", "", {}, bad), {})
            said = await run(Tool("list_targets", "", {}, good), {})
        check("one built before the switch is refused", "switched the tool" in said, said)
        await toolstats.flush(s)
        await toolstats.flush(s)

        for n, kind in ((1, "mission"), (2, "session")):
            th = AgentSession(project_id=pr.id, title=f"Run {n}")
            s.add(th)
            await s.flush()
            s.add(AgentMission(project_id=pr.id, session_id=th.id, owner_id=1, goal="g",
                               kind=kind, status="done", deadline=utcnow(), next_run_at=utcnow(),
                               max_turns=1, max_tokens=1))
            s.add(LlmCall(project_id=pr.id, session_id=th.id, kind="mission",
                          provider="local", model="m", total_tokens=100 * n))
            s.add(AgentTurn(session_id=th.id, seq=1, role="assistant", content="{}",
                            text=f"Looked at the export route, run {n}",
                            steps=json.dumps([{"tool": "get_host"}])))
            s.add(AgentTurn(session_id=th.id, seq=2, role="assistant", content="{}",
                            text="x" * 30_000 + " needle " + "y" * 30_000))
        s.add(LlmCall(kind="something_new", provider="local", model="m", total_tokens=5))
        await s.commit()
        return th.id


thread = asyncio.run(in_process())
got = tool("get_host")["calls"]
check("the agent's calls are counted, failures apart",
      got["by"] == {"mission": 2} and got["failed"] == 1, got)

print("== the agents ==")
rows = {a["key"]: a for a in call("/api/tools/agents", token=ADMIN).json()["items"]}
check("each is listed", {a.key for a in roster.AGENTS} <= set(rows), sorted(rows))
check("without a model none is on, and it says why",
      not rows["assistant"]["enabled"] and "no site model" in rows["assistant"]["why_off"],
      rows["assistant"])
check("runs and sessions are told apart", (rows["mission"]["usage"]["tokens"],
      rows["session"]["usage"]["tokens"]) == (100, 200), rows["session"])
check("a kind nobody listed is still counted", rows["other"]["usage"]["tokens"] == 5)
call("/api/settings", "PATCH", {"values": {
    "agent.provider": "local", "agent.local_base_url": "http://127.0.0.1:9/v1",
    "agent.local_model": "big", "agent.model.poc": "small", "agent.auto_cvss": False}}, ADMIN)
rows = {a["key"]: a for a in call("/api/tools/agents", token=PLAIN).json()["items"]}
check("each shows its own model", (rows["assistant"]["model"], rows["poc"]["model"])
      == ("big", "small"), rows["poc"])
check("one switched off says so", rows["cvss"]["why_off"] == "switched off", rows["cvss"])
check("Slack is off until switched on", not rows["slack"]["enabled"])
check("a user sees no usage", rows["mission"]["usage"] is None)
check("a session has fewer tools than the assistant",
      0 < rows["session"]["tools"] < rows["mission"]["tools"] < rows["assistant"]["tools"],
      {k: v["tools"] for k, v in rows.items()})
check("which agents may use a tool", "session" in tool("task_ghost")["agents"]
      and tool("delete_users")["agents"] == ["assistant", "slack"], tool("delete_users")["agents"])

before = rows["session"]["skills"]
slug = call("/api/skills", token=ADMIN).json()["items"][0]["slug"]
call(f"/api/skills/{slug}/visibility", "PUT", {"for_agent": False, "for_mcp": True}, ADMIN)
rows = {a["key"]: a for a in call("/api/tools/agents", token=PLAIN).json()["items"]}
check("skills are those it can load", (rows["session"]["skills"], rows["cvss"]["skills"])
      == (before - 1, 0), rows["session"]["skills"])

print("== reading AI threads ==")
r = call(f"/api/agent/transcript?project=TSA&thread={thread}", token=PLAIN).json()
check("one thread, in order", [i["seq"] for i in r["items"]] == [1, 2]
      and r["items"][0]["run"] == "agentic session", r["items"][0])
check("a long message is cut and says so", r["items"][1]["cut"]
      and len(r["items"][1]["text"]) == 6000)
r = call("/api/agent/transcript?project=TSA&q=NEEDLE&limit=1", token=PLAIN).json()
check("a search shows the match, a page at a time",
      "needle" in r["items"][0]["text"] and r["next_start"] == 1, r["next_start"])
r = call("/api/agent/transcript?project=TSB", token=PLAIN)
check("not another engagement's", r.status_code == 404, r.status_code)
r = call(f"/api/agent/transcript?project=TSB&thread={thread}", token=ADMIN)
check("nor by naming its thread", r.status_code == 404, r.status_code)
out = call("/api/tools/run", "POST", {"tool": "read_ai_threads", "project": "TSA",
                                      "args": {"q": "export route"}}, KEY).json()
check("the tool answers", len(out.get("items", [])) == 2, out)

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
