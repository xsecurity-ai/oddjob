"""What the usage log shows about a call, and what it must not.

Drives the real provider loop against a stand-in model server, records
through `add_call` as every caller does, and reads back over HTTP: the
credentials never stored, the caps, who may read, that the call log itself
carries none of the text, and retention.

All hosts and codes here are reserved placeholders (ACME, acme.example).
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

import asyncio
import json
import os
import re
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from _pg import connect

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
APP = _pathlib.Path(__file__).resolve().parents[1] / "app"
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {str(extra)[:600]}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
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
        except Exception:
            return e.code, raw[:300]


# Invented values, assembled so no scanner reads them as real.
STORED = "Stored" + "-Cred-" + "Zx81q"
PROVIDER = "sk-ant-api03-" + "Q" * 40
RELEASED = "released-" + "value-" + "77aa"
ENROLL = "enrol-" + "m4n5b6v7c8x9"
HEADER = "Bear3r-" + "cookiejar-991"
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
TRACE = "trace-form-value-" + "4421"

REPLIES: list[dict] = []


class Model(BaseHTTPRequestHandler):
    def do_POST(self):                                        # noqa: N802
        self.rfile.read(int(self.headers["Content-Length"]))
        body = json.dumps({"choices": [{"message": REPLIES.pop(0),
                                        "finish_reason": "stop"}],
                           "usage": {"prompt_tokens": 5, "completion_tokens": 2,
                                     "total_tokens": 7}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 0), Model)
threading.Thread(target=server.serve_forever, daemon=True).start()
URL = f"http://127.0.0.1:{server.server_address[1]}/v1"


def asks(*calls):
    return {"role": "assistant", "content": "", "tool_calls": [
        {"id": f"c{i}", "type": "function",
         "function": {"name": n, "arguments": json.dumps(a)}}
        for i, (n, a) in enumerate(calls)]}


def says(text):
    return {"role": "assistant", "content": text}


admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})
token = admin[1]["access_token"]
for code in ("ACME", "FALCON"):
    call("/api/projects", "POST", {"code": code, "name": code}, token=token)
tokens = {}
for name, role in (("reader", "readonly"), ("worker", "user")):
    st, u = call("/api/users", "POST",
                 {"username": name, "password": f"{name}-password-1"}, token)
    assert st in (200, 201), (st, u)
    st, g = call("/api/projects/ACME/acl", "POST",
                 {"username": name, "role": role}, token)
    assert st in (200, 201, 204), (st, g)
    st, t = call("/api/auth/login", "POST",
                 {"username": name, "password": f"{name}-password-1"})
    tokens[name] = t["access_token"]

with connect() as con:
    pid = con.execute("SELECT id FROM projects WHERE code='ACME'").fetchone()[0]
    con.execute("UPDATE projects SET agent_anthropic_token=%s WHERE id=%s",
                (PROVIDER, pid))
    con.execute(
        "INSERT INTO credentials (project_id, username, secret, kind, host,"
        " validated, created_at, updated_at) VALUES"
        " (%s, 'svc', %s, 'password', 'www.acme.example', false, now(), now())",
        (pid, STORED))


from sqlalchemy import select  # noqa: E402

from app import retention  # noqa: E402
from app.agent import llmcontent  # noqa: E402
from app.agent.accounting import llm_call_from_reply  # noqa: E402
from app.agent.providers import Reply, openai_chat  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import LlmCall, Setting  # noqa: E402

RESULTS = {
    "get_finding_secret": json.dumps({"value": RELEASED}),
    "enroll_ghost": json.dumps({"enroll_token": ENROLL,
                                "run": f"ghost run --enroll {ENROLL}"}),
    "get_web_packet": json.dumps({"request": f"GET / HTTP/1.1\r\nCookie: sid={HEADER}\r\n"
                                             f"note {AWS}"}),
    "get_test_recording": json.dumps({"events": [TRACE]}),
}


class T:
    description = "d"
    schema = {"type": "object", "properties": {}}

    def __init__(self, name):
        self.name = name


async def runner(tool, _args):
    return RESULTS.get(tool.name, "{}")


async def record(replies, messages, *, system="system prompt", kind="chat",
                 project_id=None):
    REPLIES[:] = replies
    reply = await openai_chat("", "m", system, messages,
                              [T(n) for n in RESULTS], runner, 5, base_url=URL)
    async with SessionLocal() as s:
        row = llm_call_from_reply(reply, provider="local", model="m",
                                  project_id=project_id or pid, kind=kind)
        await llmcontent.add_call(s, row)
        await s.commit()
        return row.id


def read(call_id, who=None, project="ACME"):
    return call(f"/api/agent/usage/{call_id}?project={project}",
                token=who or tokens["worker"])


async def main():
    first = await record(
        [asks(("get_finding_secret", {"finding_id": 1}), ("enroll_ghost", {}),
              ("get_web_packet", {"password": STORED})),
         says(f"The value is {RELEASED}, login {STORED}, join {ENROLL}.")],
        [{"role": "user", "content": f"my key is {PROVIDER} and {STORED}"}],
        system=f"rules. stored: {STORED}")
    st, body = read(first)
    blob = json.dumps(body)
    check("the text of a call is readable by a project user",
          st == 200 and body["recorded"], (st, body))
    check("input holds the system prompt and what was sent",
          body["system"].startswith("rules.") and body["input"][0]["role"] == "user"
          and "my key is" in body["input"][0]["text"], body)
    check("output holds the tool calls, results and answer",
          [p["type"] for p in body["output"]] == ["tool_call"] * 3
          + ["tool_result"] * 3 + ["text"], body["output"])
    check("a result is named after the tool that gave it",
          body["output"][3]["name"] == "get_finding_secret", body["output"])
    for label, value in (("released credential", RELEASED),
                         ("stored credential", STORED),
                         ("provider token", PROVIDER),
                         ("token a tool returned", ENROLL),
                         ("cookie header", HEADER), ("key by shape", AWS)):
        check(f"never stored: {label}", value not in blob, blob)
    with connect() as con:
        raw = str(con.execute("SELECT system, input, output FROM llm_call_contents")
                  .fetchall())
    check("...nor in the table itself",
          not any(v in raw for v in (RELEASED, STORED, PROVIDER, ENROLL, HEADER, AWS)))

    traced = await record(
        [asks(("get_test_recording", {})),
         says(f"the form had {TRACE}")],
        [{"role": "user", "content": "look at the recording"}])
    check("nothing from a recording trace is kept, nor what was said after",
          TRACE not in json.dumps(read(traced)[1]), read(traced)[1])

    review = await record([says(f"step 1 {TRACE}")],
                          [{"role": "user", "content": TRACE}], kind="signin_review")
    check("a sign-in recording review keeps neither side",
          TRACE not in json.dumps(read(review)[1]))

    history = [{"role": "user", "content": f"old-{i} " + "x " * 9000}
               for i in range(12)]
    long = await record([says("y " * 60_000)], history)
    st, body = read(long)
    check("an over-long call is marked truncated", body["truncated"] is True)
    check("...the newest of the input is what is kept",
          body["input"][-1]["text"].startswith("old-11")
          and body["input"][0]["type"] == "note", body["input"][0])
    check("...and every section is capped",
          sum(len(p["text"]) for p in body["input"]) < llmcontent.MAX_INPUT + 500
          and len(body["output"][0]["text"]) < llmcontent.MAX_BLOCK + 200)

    # -------------------------------------------------------- who may read
    st, _ = read(first, tokens["reader"])
    check("readonly on the project may not read a call's text", st == 403, st)
    st, _ = call(f"/api/agent/usage/{first}?project=ACME")
    check("nobody unauthenticated", st == 401, st)
    st, _ = read(first, token, "FALCON")
    check("a call is not found through another project", st == 404, st)
    st, _ = read(first, tokens["worker"], "FALCON")
    check("a project the caller has no role on is a 404", st == 404, st)
    async with SessionLocal() as s:
        orphan = llm_call_from_reply(
            Reply(text="t"), provider="local", model="m", project_id=None)
        await llmcontent.add_call(s, orphan)
        await s.commit()
    with connect() as con:
        n = con.execute("SELECT count(*) FROM llm_call_contents WHERE llm_call_id=%s",
                        (orphan.id,)).fetchone()[0]
    check("a call with no project keeps no text", n == 0, n)
    st, _ = read(orphan.id, token)
    check("...and cannot be read through one", st == 404, st)

    st, rows = call("/api/agent/usage?project=ACME", token=tokens["reader"])
    listed = json.dumps(rows)
    check("the call log still lists for readonly", st == 200 and len(rows) == 4,
          (st, rows))
    check("the call log carries none of the text",
          not {"system", "input", "output", "content"} & set(rows[0])
          and "my key is" not in listed and "old-11" not in listed, rows[0])
    st, summ = call("/api/agent/usage/summary?project=ACME", token=token)
    check("the summary route is not taken for a call id",
          st == 200 and summ["total"]["calls"] == 4, (st, summ))

    with connect() as con:
        old = con.execute(
            "INSERT INTO llm_calls (project_id, kind, provider, model, created_at,"
            " updated_at) VALUES (%s,'chat','local','m',now(),now()) RETURNING id",
            (pid,)).fetchone()[0]
    st, body = read(old)
    check("an older call reads as not recorded",
          st == 200 and body["recorded"] is False and body["input"] == [], body)

    # ----------------------------------------------------------- retention
    with connect() as con:
        con.execute("UPDATE llm_call_contents SET created_at = now() - interval"
                    " '31 days' WHERE llm_call_id=%s", (first,))
    async with SessionLocal() as s:
        removed = await retention.sweep(s)
    check("text past 30 days is swept by default",
          removed.get(llmcontent.RETAIN_KEY) == 1 and read(first)[1]["recorded"] is False,
          removed)
    check("...and the usage row stays", len(call(
        "/api/agent/usage?project=ACME", token=token)[1]) == 5)
    async with SessionLocal() as s:
        s.add(Setting(key=llmcontent.RETAIN_KEY, value="0"))
        await s.commit()
    off = await record([says("hello")], [{"role": "user", "content": "hi"}])
    check("retention 0 records nothing", read(off)[1]["recorded"] is False)
    async with SessionLocal() as s:
        await retention.sweep(s)
        left = (await s.execute(select(LlmCall.id))).all()
    with connect() as con:
        n = con.execute("SELECT count(*) FROM llm_call_contents").fetchone()[0]
    check("...and removes what was there", n == 0 and len(left) == 7, (n, len(left)))


asyncio.run(main())

# Every usage row goes through add_call; a bare add would record nothing.
bare = [f"{p.name}: {line.strip()}" for p in APP.rglob("*.py")
        for line in p.read_text().splitlines()
        if re.search(r"(?<!_)\badd\((call\b|llm_call_from_reply)", line)
        and p.name != "llmcontent.py"]
check("no caller adds a usage row without its text", not bare, bare)


# The token totals (/api/overview/usage) are counts; a call's text is under
# /api/agent/usage, which nothing here may request.
check("no MCP tool serves a call's text",
      "/api/agent/usage" not in (APP.parent / "oddjob_mcp.py").read_text())

server.shutdown()
print(f"\n{'=' * 56}\n  {ok} passed, {fail} failed\n{'=' * 56}")
_sys.exit(1 if fail else 0)
