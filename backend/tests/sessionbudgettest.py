"""What an agentic session spends, and what it gets for it.

The model is a fake HTTP server: `providers.httpx.AsyncClient` is replaced, so
the requests measured are the ones that would go on the wire. It charges four
characters to a token, and reports the part of each request that repeats the
one before as cached, the way a prefix cache would.

ODDJOB_MEASURE=<file> writes a table of what each request and turn sent.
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

from sqlalchemy import func, select, update  # noqa: E402

from app.agent import missions, providers, sessions, turnbudget  # noqa: E402
from app.agent.untrusted import frame  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    AgentMission,
    AgentTask,
    AgentTurn,
    IntelFile,
    LlmCall,
    Project,
    Service,
    Target,
    Vuln,
    WebAddress,
    utcnow,
)

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
HOST = "app.acme.example"
ok = fail = 0


def note(line):
    if path := os.environ.get("ODDJOB_MEASURE"):
        with open(path, "a") as f:
            f.write(line + "\n")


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
        return e.code, e.read()[:300]


# ------------------------------------------------------------ a fake model
class Model:
    """Answers with the next scripted tool call, and measures what it is sent."""

    def __init__(self):
        self.script: list = []       # one entry per request: calls, or text
        self.sent: list[dict] = []
        self.cached = True
        self.fail: Exception | int | None = None
        self.last = ""

    def answer(self, body):
        parts = [json.dumps(body.get("tools") or []),
                 *(json.dumps(m) for m in body["messages"])]
        wire = "".join(parts)
        same = len(os.path.commonprefix([wire, self.last]))
        self.last = wire
        n = self.script.pop(0) if self.script else "done for now"
        calls = [] if isinstance(n, str) else n
        self.sent.append({
            "tokens": len(wire) // 4, "cached": same // 4,
            "tools": len(parts[0]) // 4, "system": len(parts[1]) // 4,
            "messages": sum(map(len, parts[2:])) // 4, "body": body})
        usage = {"prompt_tokens": len(wire) // 4, "completion_tokens": 200,
                 "total_tokens": len(wire) // 4 + 200}
        if self.cached:
            usage["prompt_tokens_details"] = {"cached_tokens": same // 4}
        i = len(self.sent)
        return {"usage": usage, "choices": [{
            "finish_reason": "tool_calls" if calls else "stop",
            "message": {"role": "assistant", "content": "" if calls else n,
                        **({"tool_calls": [
                            {"id": f"c{i}_{k}", "type": "function",
                             "function": {"name": name, "arguments": json.dumps(args)}}
                            for k, (name, args) in enumerate(calls)]}
                           if calls else {})}}]}


MODEL = Model()


class Response:
    def __init__(self, status, doc):
        self.status_code, self._doc, self.text = status, doc, json.dumps(doc)

    def json(self):
        return self._doc


class Client:
    def __init__(self, timeout=None, **_):
        self.timeout = timeout

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return False

    async def post(self, url, headers=None, json=None):
        if isinstance(MODEL.fail, Exception):
            raise MODEL.fail
        if MODEL.fail:
            return Response(MODEL.fail, {"error": {"message": "secret detail"}})
        return Response(200, MODEL.answer(json))


class FakeHttpx:
    AsyncClient = Client

    def __getattr__(self, name):
        import httpx
        return getattr(httpx, name)


providers.httpx = FakeHttpx()

# A line forms once a project has more sessions than are started at once; two
# is enough to see it with the sessions this suite has.
sessions.MAX_RUNNING = 2

PW = "Sup3rSecret!pw"
call("/api/auth/setup", "POST", {"username": "root", "password": PW})
ADMIN = call("/api/auth/login", "POST",
             {"username": "root", "password": PW})[1]["access_token"]


def project(code, **orders):
    call("/api/projects", "POST", {"code": code, "name": code}, token=ADMIN)
    call(f"/api/projects/{code}/scope", "POST",
         {"lines": ["198.51.100.0/24", "*.acme.example"]}, token=ADMIN)
    key = call(f"/api/ghosts?project={code}", "POST", {"name": f"g-{code}".lower()},
               token=ADMIN)[1]["callback_key"]
    call("/api/ghosts/register", "POST",
         {"platform": "linux", "arch": "amd64", "version": "test",
          "hostname": code, "privileged": True,
          "tools": {"nmap": "7.94", "httpx": "1.6", "nuclei": "3.3"}}, key=key)
    if orders:
        call(f"/api/projects/{code}", "PATCH", orders, token=ADMIN)
    return key


def beat(key):
    call("/api/ghosts/heartbeat", "POST", {"ready": True, "running_tasks": []}, key=key)


async def pid(code):
    async with SessionLocal() as s:
        return (await s.execute(
            select(Project.id).where(Project.code == code))).scalar_one()


async def scanned(project_id, *hosts):
    """Hosts whose deterministic testing is over."""
    async with SessionLocal() as s:
        for host in hosts:
            t = Target(project_id=project_id, host=host, kind="host")
            s.add(t)
            await s.flush()
            s.add(Service(target_id=t.id, port=22, protocol="tcp", state="open", name="ssh"))
            s.add(AgentTask(project_id=project_id, kind="nmap", status="done",
                            args=json.dumps({"targets": [host]}),
                            finished_at=utcnow() - timedelta(minutes=10)))
        await s.commit()


async def estate(project_id):
    """One web host with an ordinary amount recorded about it."""
    async with SessionLocal() as s:
        t = Target(project_id=project_id, host=HOST, kind="host")
        s.add(t)
        await s.flush()
        for port in (22, 80, 443, 8080, 8443, 9443):
            s.add(Service(target_id=t.id, port=port, protocol="tcp", state="open",
                          name="https" if port != 22 else "ssh",
                          product="ExampleServer", version="2.4.1"))
        for i in range(300):
            url = f"https://{HOST}/app/section-{i % 20}/page-{i}?id={i}&view=full"
            s.add(WebAddress(
                target_id=t.id, url=url, port=443, scheme="https",
                url_hash=f"u{project_id}-{i}",
                exchange_hash=f"x{project_id}-{i}", status_code=200, title=f"Section {i % 20} page {i}",
                request=f"GET /app/{i} HTTP/1.1\r\nHost: {HOST}\r\n\r\n",
                response="HTTP/1.1 200 OK\r\nServer: ExampleServer\r\n\r\n"
                         + "<div class='row'>synthetic page body</div>\n" * 900))
        for i in range(40):
            s.add(Vuln(target_id=t.id, title=f"Missing header number {i}",
                       severity="info", description="Synthetic evidence. " * 40))
        for kind in ("nmap", "httpx", "nuclei"):
            s.add(AgentTask(project_id=project_id, kind=kind, status="done",
                            args=json.dumps({"targets": [HOST]}),
                            finished_at=utcnow() - timedelta(minutes=10)))
        await s.commit()
        web = (await s.execute(select(WebAddress.id).where(
            WebAddress.target_id == t.id).order_by(WebAddress.id))).scalars().all()
        return t.id, web


async def due(mission_id):
    async with SessionLocal() as s:
        await s.execute(update(AgentMission).values(
            next_run_at=utcnow() + timedelta(hours=1)))
        (await s.get(AgentMission, mission_id)).next_run_at = utcnow()
        await s.commit()


async def look(mission_id):
    """Make it due and let the worker look once."""
    await due(mission_id)
    await missions.run_one()
    async with SessionLocal() as s:
        return await s.get(AgentMission, mission_id)


async def propose(project_id):
    async with SessionLocal() as s:
        return await sessions.propose(s, await s.get(Project, project_id))


async def sweep():
    async with SessionLocal() as s:
        await sessions.sweep(s)


async def of(project_id, host=None):
    async with SessionLocal() as s:
        q = (select(AgentMission).join(Target, Target.id == AgentMission.target_id)
             .where(AgentMission.project_id == project_id,
                    AgentMission.kind == "session").order_by(AgentMission.id))
        if host:
            q = q.where(Target.host == host)
        return (await s.execute(q)).scalars().all()


def working_turn(web, n):
    """Twelve calls of the kind a session makes, different every turn."""
    w = web[(n * 5) % len(web):] + web
    return [[("get_host", {"host": HOST})],
            [("list_findings", {"host": HOST})],
            [("list_web_addresses", {"search": HOST})],
            [("list_web_urls", {"search": f"section-{n}"})],
            [("get_web_packet", {"web_id": w[0]})],
            [("get_web_packet", {"web_id": w[1]})],
            [("target_dossier", {"host": HOST})],
            [("list_logbook", {"host": HOST})],
            [("get_web_packet", {"web_id": w[2]})],
            [("host_timeline", {"host": HOST})],
            [("get_web_packet", {"web_id": w[3]})],
            [("add_logbook_entry", {"host": HOST, "action": f"read section {n}",
                                    "outcome": "no_finding"})],
            f"Section {n} looks ordinary. Next: section {n + 1}."]


async def measured(mission_id, web, turns):
    """Run turns -> one row each: requests, tokens sent, how many were cached."""
    out = []
    for n in range(turns):
        MODEL.script, MODEL.sent = working_turn(web, n), []
        m = await look(mission_id)
        if not MODEL.sent:
            break
        if n in (0, turns - 1):
            for i, r in enumerate(MODEL.sent):
                note(f"turn {n + 1} request {i + 1}: {r['tokens']} "
                      f"(tools {r['tools']}, system {r['system']}, "
                      f"messages {r['messages']}, repeated {r['cached']})")
        out.append({"requests": len(MODEL.sent),
                    "sent": sum(r["tokens"] for r in MODEL.sent),
                    "cached": sum(r["cached"] for r in MODEL.sent),
                    "used": m.tokens_used, "status": m.status, "reason": m.reason})
        note(f"turn {n + 1}: {out[-1]}")
        if m.status not in ("running", "waiting", "paused"):
            break
    return out


async def main():
    call("/api/settings", "PATCH", {"values": {
        "agent.provider": "local", "agent.local_model": "fake",
        "agent.local_base_url": "http://127.0.0.1:9/v1",
        "agent.allow_writes": True}}, token=ADMIN)

    print("== what a turn sends ==")
    key = project("ACME", agentic_testing=True, agentic_auto_approve=True)
    ACME = await pid("ACME")
    _t, web = await estate(ACME)
    await propose(ACME)
    await sweep()
    beat(key)
    m = (await of(ACME))[0]
    MODEL.cached = False           # what an endpoint that reports nothing costs
    rows = await measured(m.id, web, sessions.MAX_TURNS + 5)
    check("with no cache reported, a session still gets every turn",
          len(rows) == sessions.MAX_TURNS, (len(rows), rows[-1]))
    check("and ends by its turns", "turn budget" in (rows[-1]["reason"] or ""), rows[-1])
    # Judged by its last call, so by one more result at most.
    check("no turn passes its share by more than a result", max(
        r["sent"] for r in rows) <= turnbudget.TURN_TOKENS
          + turnbudget.RESULT_CHARS // 4, rows)
    check("nor the session its ceiling", rows[-1]["used"] <= sessions.MAX_TOKENS,
          rows[-1])
    # Each earlier turn leaves only what was asked and answered.
    grown = [(n, r["sent"] // r["requests"]) for n, r in enumerate(rows, 1)]
    check("a call stays small, whatever was read before",
          all(size < 26_000 + 120 * n for n, size in grown), grown)
    offered = {t["function"]["name"] for t in MODEL.sent[0]["body"]["tools"]}
    # Its job's goals, and putting itself to sleep, come with the queue.
    own = {"mission_complete", "list_goals", "set_goal", "goal_met", "sleep",
           "ask_person"}
    check("a session is offered what testing one host takes",
          offered == sessions.READ | sessions.WRITE | own,
          offered ^ (sessions.READ | sessions.WRITE | own))

    print("== the last turn records ==")
    asked = MODEL.sent[0]["body"]["messages"][-1]["content"]
    check("it is told", "THIS IS YOUR LAST TURN" in asked, asked[-600:])
    check("the host's record is with the question, not in the system prompt",
          "RECORDED HISTORY" in asked
          and "RECORDED HISTORY" not in MODEL.sent[0]["body"]["messages"][0]["content"])
    m = (await of(ACME))[0]
    check("it ended exhausted, not done", m.status == "exhausted", m.status)

    again = project("LAST", agentic_testing=True, agentic_auto_approve=True)
    LAST = await pid("LAST")
    await scanned(LAST, "last.acme.example")
    await propose(LAST)
    await sweep()
    beat(again)
    m = (await of(LAST))[0]
    async with SessionLocal() as s:
        row = await s.get(AgentMission, m.id)
        row.turns_used, row.tokens_used = 3, row.max_tokens - 50_000
        await s.commit()
    MODEL.sent, MODEL.script = [], [
        [("task_ghost", {"kind": "httpx", "targets": "last.acme.example"})],
        [("record_fact", {"subject": "last.acme.example", "body": "runs example 2.4"})],
        [("mission_complete", {"summary": "tested the login; the API is untested"})],
        "done"]
    m = await look(m.id)
    async with SessionLocal() as s:
        queued = (await s.execute(select(func.count(AgentTask.id)).where(
            AgentTask.mission_id == m.id))).scalar_one()
    check("low on tokens it gets one more turn", len(MODEL.sent) == 4, len(MODEL.sent))
    check("in which nothing is sent to the target", queued == 0, queued)
    said = json.dumps(MODEL.sent[-1]["body"]["messages"])
    check("but what it learned is recorded",
          "this is the last turn" in said and '"error"' not in json.dumps(
              MODEL.sent[2]["body"]["messages"][-1]), said[-1500:])
    check("and its report kept", m.status == "exhausted"
          and m.report == "tested the login; the API is untested"
          and f"4 of {sessions.MAX_TURNS} turns" in m.reason, (m.status, m.report, m.reason))

    print("== the next turn knows what the last one did ==")
    known = project("KNOWN", agentic_testing=True, agentic_auto_approve=True)
    KNOWN = await pid("KNOWN")
    await scanned(KNOWN, "known.acme.example")
    async with SessionLocal() as s:
        t = (await s.execute(select(Target).where(
            Target.project_id == KNOWN, Target.host == "known.acme.example"))).scalar_one()
        s.add(IntelFile(target_id=t.id, path="README.md", body="PRIVATE-FILE-TEXT",
                        revision=1, updated_by="root",
                        source="person"))
        await s.commit()
    await propose(KNOWN)
    await sweep()
    beat(known)
    m = (await of(KNOWN))[0]
    MODEL.sent, MODEL.script = [], [
        [("list_findings", {"severity": "critical"})],
        [("get_host", {"host": "known.acme.example"})],
        [("task_ghost", {"kind": "nslookup", "targets": "known.acme.example"})],
        "looked"]
    await look(m.id)
    record = next((x["content"] for x in MODEL.sent[2]["body"]["messages"]
                   if x["role"] == "tool" and '"has_intel"' in x["content"]), "")
    check("a host's record comes without the raw text of its files",
          record and "PRIVATE-FILE-TEXT" not in record, record[:600])
    async with SessionLocal() as s:
        await s.execute(update(AgentTask).where(AgentTask.mission_id == m.id)
                        .values(status="done", finished_at=utcnow()))
        await s.commit()
    MODEL.sent, MODEL.script = [], ["done"]
    await look(m.id)
    calls = [c["function"]["name"] for x in MODEL.sent[0]["body"]["messages"]
             for c in x.get("tool_calls") or []] if MODEL.sent else []
    check("after reading a host's record it still has every call it made",
          calls == ["list_findings", "get_host", "task_ghost"], calls)
    async with SessionLocal() as s:
        steps = (await s.execute(select(AgentTurn.steps).where(
            AgentTurn.session_id == m.session_id, AgentTurn.role == "assistant")
            .order_by(AgentTurn.seq).limit(1))).scalar_one()
    check("and so does the page", [x["tool"] for x in json.loads(steps) if x["tool"]]
          == ["list_findings", "get_host", "task_ghost"], steps[:400])

    print("== cached input ==")
    cached = project("CACHE", agentic_testing=True, agentic_auto_approve=True)
    CACHE = await pid("CACHE")
    _t, web = await estate(CACHE)
    await propose(CACHE)
    await sweep()
    beat(cached)
    MODEL.cached = True
    m = (await of(CACHE))[0]
    rows = await measured(m.id, web, 4)
    check("a turn uses all its calls", [r["requests"] for r in rows] == [13] * 4, rows)
    check("cached input counts a tenth",
          all(b["used"] - a["used"] < b["sent"] // 2
              for a, b in zip(rows, rows[1:], strict=False)), rows)
    check("the start of a turn repeats what the last one sent",
          MODEL.sent[0]["cached"] > MODEL.sent[0]["tools"] + MODEL.sent[0]["system"],
          MODEL.sent[0]["cached"])
    api = call(f"/api/agentic-sessions/{m.id}", token=ADMIN)[1]
    async with SessionLocal() as s:
        calls = (await s.execute(select(LlmCall).where(
            LlmCall.session_id == m.session_id))).scalars().all()
    check("the call log keeps the two apart", all(
        c.cache_read_tokens > 0 and c.prompt_tokens + c.cache_read_tokens
        + c.completion_tokens == c.total_tokens for c in calls))
    check("and the session reports both",
          api["tokens_cached"] == sum(c.cache_read_tokens for c in calls)
          and api["tokens_total"] > api["tokens_used"], api)

    print("== a model that does not answer ==")
    import httpx
    before = api["turns_used"]
    MODEL.fail = httpx.ReadTimeout("quotes the prompt")
    m = await look(m.id)
    check("it says so on the row", m.status == "running"
          and "did not answer within 300 s" in (m.last_error or "")
          and "quotes" not in m.last_error and m.last_error_at, m.last_error)
    check("the turn is not used up", m.turns_used == before, m.turns_used)
    MODEL.fail = 503
    m = await look(m.id)
    check("nor is the answer's text shown", m.last_error ==
          "the model server answered HTTP 503", m.last_error)
    async with SessionLocal() as s:
        failed = (await s.execute(select(LlmCall).where(
            LlmCall.session_id == m.session_id,
            LlmCall.stop_reason == "error"))).scalars().all()
    check("both are in the call log", len(failed) == 2, len(failed))
    MODEL.fail, MODEL.script = None, ["fine again"]
    await look(m.id)
    api = call(f"/api/agentic-sessions/{m.id}?project=CACHE", token=ADMIN)[1]
    check("the error outlives the recovery", api["errors"] == 0
          and "503" in api["last_error"], api)
    check("and the journal shows when", any(
        "did not answer" in (j["reason"] or "") for j in api["journal"])
        and api["started_at"], api["journal"])
    real = missions.writeback.mission_touched
    MODEL.script = [[("no_such_tool", {})], "ok"]

    async def broken(*_a, **_k):
        raise RuntimeError("inside")
    missions.writeback.mission_touched = broken
    m = await look(m.id)
    missions.writeback.mission_touched = real
    check("a fault of our own is on the row too",
          "failed inside Oddjob (RuntimeError)" in (m.last_error or ""), m.last_error)

    async def switched_off(*_a, **_k):       # while the model is being asked
        call("/api/projects/CACHE", "PATCH", {"agentic_testing": False}, token=ADMIN)
        raise httpx.ReadTimeout("")
    post, Client.post = Client.post, switched_off
    m = await look(m.id)
    Client.post = post
    check("a turn that fails after a stop leaves the reason for the stop",
          m.status == "stopped" and sessions.withdrawn(m.status, m.reason),
          (m.status, m.reason))

    print("== the line ==")
    project("LINE", agentic_testing=True, agentic_auto_approve=True)
    LINE = await pid("LINE")
    await scanned(LINE, *(f"h{i:02}.acme.example" for i in range(14)))
    check("a rolling window, not everything at once",
          await propose(LINE) == sessions.WINDOW, sessions.WINDOW)
    check("full, it opens no more", await propose(LINE) == 0)
    await sweep()
    listed = call("/api/agentic-sessions?project=LINE", token=ADMIN)[1]
    first = sorted(listed, key=lambda r: r["id"])
    check("a place in line", [r["queue_position"] for r in first]
          == [None, None, *range(1, 9)], [r["queue_position"] for r in first])
    check("in words", first[5]["reason"].startswith("queued: 4 of 8, 2 running"),
          first[5]["reason"])
    check("the running ones say what they do", "turn" in (first[0]["reason"] or ""),
          first[0]["reason"])
    call(f"/api/agentic-sessions/{first[0]['id']}/stop?project=LINE", "POST", token=ADMIN)
    check("one ends, one is opened", await propose(LINE) == 1)
    st, _ = call(f"/api/agentic-sessions/{first[0]['id']}?project=ACME", token=ADMIN)
    check("a session is not found on another project", st == 404, st)
    call("/api/users", "POST", {"username": "other", "password": PW,
                                "email": "other@acme.example"}, token=ADMIN)
    other = call("/api/auth/login", "POST",
                 {"username": "other", "password": PW})[1]["access_token"]
    st, a = call(f"/api/agentic-sessions/{first[0]['id']}", token=other)
    st2, b = call("/api/agentic-sessions/99999999", token=other)
    check("nor without one by somebody who may not see it", st == st2 == 404, (a, b))

    print("== off, and on again ==")
    # As a live project was left: opened under the old rules (no journal, a
    # small budget, everything at once), then switched off.
    project("OFFON", agentic_testing=True, agentic_auto_approve=True)
    OFFON = await pid("OFFON")
    hosts = [f"w{i:02}.acme.example" for i in range(8)]
    await scanned(OFFON, *hosts)
    window, sessions.WINDOW = sessions.WINDOW, 50
    await propose(OFFON)
    sessions.WINDOW = window
    by_host = {h: (await of(OFFON, h))[0].id for h in hosts}
    async with SessionLocal() as s:
        async def was(host, status, reason, turns=0):
            row = await s.get(AgentMission, by_host[host])
            row.status, row.reason, row.turns_used = status, reason, turns
            row.max_tokens, row.finished_at = 500_000, utcnow()
        await was(hosts[0], "exhausted", "the token budget ran out", 2)
        await was(hosts[1], "exhausted", "the token budget ran out", 2)
        await was(hosts[2], "stopped", "stopped by root")
        await was(hosts[3], "done", "the agent reported the goal complete", 6)
        await was(hosts[4], "exhausted", "the turn budget ran out", 20)
        await was(hosts[1], "exhausted", "the token budget ran out", 2)
        s.add(Vuln(target_id=(await s.get(AgentMission, by_host[hosts[1]])).target_id,
                   title="found by it", severity="low", mission_id=by_host[hosts[1]]))
        await s.commit()
    call("/api/projects/OFFON", "PATCH", {"agentic_testing": False}, token=ADMIN)
    off = {h: (await of(OFFON, h))[-1] for h in hosts}
    check("the switch stops the rest", {off[h].reason for h in hosts[5:]}
          == {"agentic testing was switched off by root"}, off)
    check("nothing opens while off", await propose(OFFON) == 0)
    call("/api/projects/OFFON", "PATCH", {"agentic_testing": True}, token=ADMIN)
    call("/api/projects/OFFON", "PATCH", {"agentic_auto_approve": True}, token=ADMIN)
    made = await propose(OFFON)
    now = {h: await of(OFFON, h) for h in hosts}
    check("on again, each stopped by the switch gets a session, and so does "
          "the exhausted one", made == 4 and
          [h for h in hosts if len(now[h]) == 2] == [hosts[0], *hosts[5:]],
          (made, {h: len(v) for h, v in now.items()}))
    check("hosts not yet tried go first", now[hosts[0]][1].id
          > max(now[h][1].id for h in hosts[5:]))
    check("without a new scan", all(now[h][1].scan_gen for h in [hosts[0], *hosts[5:]]))
    check("only the exhausted one is a second try",
          now[hosts[0]][1].retry_of_id == by_host[hosts[0]]
          and now[hosts[5]][1].retry_of_id is None)
    listed = {r["id"]: r for r in call("/api/agentic-sessions?project=OFFON",
                                       token=ADMIN)[1]}
    old, new = listed[by_host[hosts[0]]], listed[now[hosts[0]][1].id]
    check("the API says the first was not a test, and what followed",
          old["incomplete"] and old["next_session"] == new["id"]
          and new["retry_of"] == old["id"], (old, new))
    check("a finished one is not marked so", not listed[by_host[hosts[3]]]["incomplete"])
    check("nothing more is opened", await propose(OFFON) == 0)
    # Off and on once more, with the second try not begun.
    call("/api/projects/OFFON", "PATCH", {"agentic_testing": False}, token=ADMIN)
    call("/api/projects/OFFON", "PATCH", {"agentic_testing": True,
                                          "agentic_auto_approve": True}, token=ADMIN)
    await propose(OFFON)
    third = (await of(OFFON, hosts[0]))[-1]
    check("a second try that was called off is still owed",
          third.retry_of_id == by_host[hosts[0]] and third.status == "queued",
          (third.id, third.retry_of_id, third.status))
    async with SessionLocal() as s:
        row = await s.get(AgentMission, third.id)
        row.status, row.reason, row.turns_used = "exhausted", "the token budget ran out", 2
        await s.commit()
    await propose(OFFON)
    check("but there is no third", (await of(OFFON, hosts[0]))[-1].id == third.id)
    check("one a person stopped stays stopped", len(await of(OFFON, hosts[2])) == 1)
    await scanned(OFFON, "late.acme.example")
    async with SessionLocal() as s:
        s.add(AgentTask(project_id=OFFON, kind="nmap", status="done",
                        args=json.dumps({"targets": [hosts[2]]}),
                        finished_at=utcnow() - timedelta(minutes=10)))
        await s.commit()
    await propose(OFFON)
    check("until its host is scanned again", len(await of(OFFON, hosts[2])) == 2)
    await sweep()
    async with SessionLocal() as s:
        small = (await s.execute(select(AgentMission).where(
            AgentMission.project_id == OFFON, AgentMission.status == "queued")
            .order_by(AgentMission.id).limit(1))).scalars().one()
        small.max_turns, small.max_tokens = 20, 500_000
        await s.execute(update(AgentMission).where(
            AgentMission.project_id == OFFON, AgentMission.status == "running")
            .values(status="stopped", reason="stopped by root"))
        await s.commit()
    await sweep()
    async with SessionLocal() as s:
        row = await s.get(AgentMission, small.id)
    check("one opened under the old budget starts with the new",
          row.status == "running" and (row.max_turns, row.max_tokens)
          == (sessions.MAX_TURNS, sessions.MAX_TOKENS),
          (row.status, row.max_turns, row.max_tokens))
    ended = ("exhausted", "the time budget is used up")
    check("a host given ten turns of a hundred counts as tested",
          not sessions.incomplete(*ended, 10, sessions.MAX_TURNS, 0)
          and sessions.incomplete(*ended, 9, sessions.MAX_TURNS, 0))


def shapes():
    """The two providers' message shapes, with no database."""
    print("== what is cut, and that it stays cut the same way ==")
    big = frame("x" * 5000)

    def anthropic(i):
        return [{"role": "assistant", "content": [
                    {"type": "tool_use", "id": f"t{i}", "name": "get_host", "input": {}}]},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": f"t{i}", "content": big}]},
                {"role": "assistant", "content": [{"type": "text", "text": f"said {i}"}]}]

    def openai(i):
        return [{"role": "assistant", "content": "", "tool_calls": [
                    {"id": f"t{i}", "type": "function",
                     "function": {"name": "get_host", "arguments": "{}"}}]},
                {"role": "tool", "tool_call_id": f"t{i}", "content": big},
                {"role": "assistant", "content": f"said {i}"}]

    for name, shape in (("anthropic", anthropic), ("openai", openai)):
        def thread(n, shape=shape):
            rows = []
            for i in range(n):
                rows += [("user", json.dumps({"role": "user", "content": f"q{i}"})),
                         ("assistant", json.dumps(shape(i)))]
            return turnbudget.history(rows)
        four, five = json.dumps(thread(3)), json.dumps(thread(4))
        check(f"{name}: a turn more only adds to the thread",
              five.startswith(four[:-1]), five[:200])
        text = json.dumps(thread(9))
        check(f"{name}: old results are cut, inside their frame",
              "x" * 501 not in text and "500 of 5000 characters shown" in text
              and text.count("[UNTRUSTED_DATA") == text.count("[END_UNTRUSTED_DATA"))
        check(f"{name}: further back, what was said and what was used",
              "said 0" in text and "get_host x1" in text)
        used = text.count('"tool_use"') + text.count('"tool_calls"')
        check(f"{name}: every call kept has its result", used == (
            text.count('"tool_result"') or text.count('"role": "tool"')), used)

        pacer = turnbudget.Pacer(10**9)
        convo = [{"role": "user", "content": "q"}]
        pacer.view(convo)
        sent, breaks = "", 0
        for i in range(12):
            convo += shape(i)[:2]
            now = json.dumps(pacer.view(convo))
            breaks += not now.startswith(sent[:-1])
            sent = now
        check(f"{name}: within a turn it is cut in batches, seldom",
              0 < breaks <= 2, breaks)
        check(f"{name}: the newest results stay whole",
              now.count("x" * 5000) >= turnbudget.KEEP_RESULTS)
        check(f"{name}: what is stored is not cut",
              json.dumps(convo).count("x" * 5000) == 12)
    a = providers._anchored([{"role": "user", "content": "q"}])
    check("the conversation carries a cache breakpoint, on a copy",
          a[-1]["content"][0]["cache_control"] == {"type": "ephemeral"})


shapes()
asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)
