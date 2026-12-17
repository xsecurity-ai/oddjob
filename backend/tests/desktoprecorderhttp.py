"""The desktop recorder end to end: over HTTP and over MCP.

`recordertracetest.py` drives the recorder's own functions against a real
database. This suite is the other half: the routes and the hosted MCP tool
a client actually calls, against a running server.

What it establishes, in the order a person would hit it:

1. a `user` starts a SIGNUP recording and gets both socket paths;
2. the browser's trace is delivered the way the Ghost sends it (newline
   JSON, split across chunks), the operator sends `finish` and, without
   waiting, `save` -- and the recording becomes ONE account, once;
3. the trace reads back over HTTP to a `user` and is a 403 to `readonly`;
4. the MCP server's `list_test_recordings`/`get_test_recording`/
   `save_test_signin_flow` see and use the same recording, and a signup
   recording is refused by the derive tool as well;
5. a SIGNIN recording is saved and derived over MCP into a fresh-validation
   task reported `pending`, with the trace's own values sealed.

Run through `runtests.py`, which supplies the database and the server.
"""
import asyncio  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import pathlib  # noqa: E402
import sys  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402
from types import SimpleNamespace  # noqa: E402

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app import agentcrypto, credseal, livebrowser, livedrive, proxytunnel  # noqa: E402
from app.agent.tools import build  # noqa: E402
from app.agent.untrusted import unframe  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentTask,
    AuditEvent,
    BrowserJob,
    Project,
    TestAccount,
    TestAccountSecret,
    User,
)
from app.routers.accounts import browser_session, replay_plan  # noqa: E402
from app.routers.agents import ResultIn, submit_result  # noqa: E402

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
MCP_URL = BASE + "/mcp"
ORIGIN = "https://app.acme.example"
passed = 0


def check(label, cond, got=None):
    global passed
    if not cond:
        raise AssertionError(f"{label}: {got!r}")
    passed += 1
    print(f"  PASS  {label}" + (f"  {got}" if got is not None else ""), flush=True)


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
        except Exception:
            return e.code, raw[:300]


def trace_lines(otp=False):
    ev = [
        {"kind": "navigation", "ts": 1.0, "url": f"{ORIGIN}/login"},
        {"kind": "page", "ts": 1.1, "url": f"{ORIGIN}/login", "status": 200,
         "password_field": True, "selectors": ["#user", "#pass"]},
        {"kind": "input", "ts": 2.0, "url": f"{ORIGIN}/login",
         "selector": "#user", "input_type": "text", "value": "falcon"},
        {"kind": "input", "ts": 2.5, "url": f"{ORIGIN}/login",
         "selector": "#pass", "input_type": "password",
         "value": "Synthetic-Passw0rd-9"},
        {"kind": "http", "ts": 2.9, "method": "POST", "url": f"{ORIGIN}/api/login",
         "status": 200, "request_headers": {"content-type": "application/json"},
         "response_body": '{"ok":true}'},
    ]
    if otp:
        ev.append({"kind": "input", "ts": 3.0, "url": f"{ORIGIN}/login",
                   "selector": "#otp", "input_type": "text", "mfa": True,
                   "autocomplete": "one-time-code", "value": "135790"})
    ev += [
        {"kind": "click", "ts": 3.2, "url": f"{ORIGIN}/login", "selector": "#go"},
        {"kind": "page", "ts": 4.0, "url": f"{ORIGIN}/home", "status": 200,
         "password_field": False, "selectors": ["#who"]},
    ]
    lines = [{"t": "trace", "event": e} for e in ev]
    lines.append({"t": "trace_end",
                  "facts": {"origin": ORIGIN, "status": 200,
                            "final_url": f"{ORIGIN}/home",
                            "password_field": False, "session_cookie": True,
                            "positive": True},
                  "cookies": [{"name": "sid", "value": "synthetic-session"}]})
    return lines


class Socket:
    def __init__(self):
        self.frames = []

    async def send_text(self, raw):
        self.frames.append(json.loads(raw))

    def last(self, t):
        return next((f for f in reversed(self.frames) if f.get("t") == t), None)


async def drive(job_id, ghost_id, project_id, user, lines, frames):
    """Run the control loop with a sealed Ghost feed and delayed trace_end."""
    key = b"k" * 32
    rec = livebrowser.live.open(job_id, ghost_id, project_id, key=key,
                                nonce=f"n{job_id}", origin=ORIGIN)
    stream = 500 + job_id
    ws = Socket()
    requested_finish = asyncio.Event()
    incoming = asyncio.Queue()
    commands = []
    seq = 0

    def feed(events):
        nonlocal seq
        blob = b"".join(json.dumps(event).encode() + b"\n" for event in events)
        for i in range(0, len(blob), 37):
            chunk = agentcrypto.seal(key, blob[i:i + 37], rec.binding("res", seq))
            seq += 1
            rec.browser_said(chunk.encode())

    async def to_ghost(raw):
        payload = proxytunnel.decode(raw).payload.decode()
        message = json.loads(agentcrypto.unseal(key, payload, rec.binding("req", len(commands))))
        commands.append(message["a"])
        if message["a"] == "finish":
            requested_finish.set()

    async def from_ghost():
        feed([{"t": "desktop_ready"}, *lines[:-1]])
        await requested_finish.wait()
        await asyncio.sleep(0.05)  # Save is already waiting in the real control loop.
        feed(lines[-1:])

    async def receive_text():
        return json.dumps(await incoming.get())

    ws.receive_text = receive_text
    tunnel = livebrowser.live.tunnel_up(ghost_id, to_ghost)
    livebrowser.live.bind(tunnel, stream, job_id)
    try:
        async with SessionLocal() as session:
            job = await session.get(BrowserJob, job_id)
            project = await session.get(Project, project_id)
            user_row = await session.get(User, user.id)
            await session.commit()
            state = livedrive._State(job=job, project=project, user=user_row, session=session)
            if not lines:  # A closed job cannot reopen its control socket.
                await livedrive._on_frame(ws, state, frames[0])
                return ws
            ghost = asyncio.create_task(from_ghost())
            control = asyncio.create_task(livedrive._loop(ws, state))
            try:
                async with asyncio.timeout(5):
                    while not ws.last("trace"):
                        await asyncio.sleep(0.01)
                    assert set(ws.last("trace")) == {"t", "events", "dropped"}
                    for frame in frames:
                        incoming.put_nowait(frame)
                    await control
                    assert commands[-2:] == ["finish", "stop"]
            finally:
                ghost.cancel()
                control.cancel()
                await asyncio.gather(ghost, control, return_exceptions=True)
    finally:
        livebrowser.live.close(job_id)
        livebrowser.live.tunnel_down(tunnel)
    return ws


async def _account_count():
    async with SessionLocal() as s:
        return await s.scalar(__import__("sqlalchemy").select(
            __import__("sqlalchemy").func.count()).select_from(TestAccount))


def sealed_request():
    return SimpleNamespace(state=SimpleNamespace(sealed_body=True))


async def claim_validation(session, task_id, ghost_id):
    task = await session.get(AgentTask, task_id)
    task.agent_id, task.status = ghost_id, "running"
    await session.commit()
    return await session.get(Agent, ghost_id)


async def file_validation(task_id, ghost_id, state, *, final_url=ORIGIN + "/home", **observations):
    """Drive the sealed route directly as the synthetic Ghost, then report its public result."""
    facts = {"origin": ORIGIN, "final_url": final_url, "status": 200,
             "password_field": False, "session_cookie": True, "positive": True, **observations}
    cookies = [{"name": "sid", "value": "synthetic-validation-cookie", "domain": "app.acme.example", "path": "/"}]
    async with SessionLocal() as s:
        ghost = await claim_validation(s, task_id, ghost_id)
        filed = await browser_session(task_id, {"action": "file", "facts": facts, "cookies": cookies},
                                      sealed_request(), ghost, s)
        check(f"the sealed validation files {state}", filed["state"] == state
              and (filed["session_id"] is not None) == (state == "authenticated"))
        await submit_result(task_id, ResultIn(status="done", output=json.dumps({
            "state": state, "fresh": True, "facts": facts,
        })), ghost, s)


async def operator_auto_signin(token, readonly, ghost_id, project_id, user):
    prefix = "/api/credentials/accounts"
    project = "?project=DESK"

    async def save(lines):
        _, job = call(prefix + "/record" + project, "POST", {"origin": ORIGIN, "kind": "signin"}, token)
        ws = await drive(job["job"], ghost_id, project_id, user, lines,
                         [{"t": "finish"}, {"t": "save", "kind": "signin", "label": "SPA account"}])
        return ws.last("saved")

    def spa_trace(*, submit=False, ambiguous=False, mfa=False):
        lines = trace_lines()
        for line in lines[:-1]:
            event = line["event"]
            if event["kind"] != "http":
                event["url"] = ORIGIN + "/"
        user_input, password_input = lines[2]["event"], lines[3]["event"]
        user_input.update(selector='input[type="text"]', input_type="text", name="")
        password_input.update(selector='input[type="password"]', autocomplete="current-password")
        lines[1]["event"]["selectors"] = [user_input["selector"], password_input["selector"],
                                           'button[aria-label="Sign in"]', 'button[aria-label="Toggle theme"]']
        lines[5]["event"].update(tag="button", selector='button[aria-label="Sign in"]')
        if submit:
            lines[5]["event"] = {"kind": "submit", "url": ORIGIN + "/", "ts": 3.2}
        markers = ['button[aria-label="Toggle theme"]', 'button[aria-label="Account menu"]']
        if ambiguous:
            markers.append('a[aria-label="Dashboard"]')
        lines[6]["event"].update(selectors=markers, mfa=mfa)
        lines[-1]["facts"]["final_url"] = ORIGIN + "/"
        return lines

    private_trace = trace_lines()
    private_url = ORIGIN + "/login?ticket=trace-private-url"
    private_marker = '[data-label="trace-private-marker"]'
    for index in (0, 1, 2, 3, 5):
        private_trace[index]["event"]["url"] = private_url
    private_trace[6]["event"]["selectors"] = [private_marker]
    private_saved = await save(private_trace)
    private_recording = private_saved["recording_id"]
    st, captured = call(f"{prefix}/recordings/{private_recording}{project}", token=token)
    check("the private trace fixture retains the URL and selector that a refusal must not echo",
          st == 200 and captured["trace"]["events"][2]["url"] == private_url
          and private_marker in captured["trace"]["events"][6]["selectors"])
    st, _ = call(f"{prefix}/recordings/{private_recording}/review{project}", "POST", {}, readonly)
    check("readonly cannot request agent review of a saved sign-in", st == 403, st)
    for username, marker, diagnosis in (
            ({"fill": 2, "name": "account.username"},
             {"check": 6, "marker": '[data-label="request-private-marker"]'}, "marker"),
            ({"fill": 2, "name": "account.username", "if_url": ORIGIN + "/other?ticket=request-private-url"},
             {"check": 6, "marker": private_marker}, "page guard")):
        st, failure = call(f"{prefix}/recordings/{private_recording}/signin{project}", "POST", {
            "steps": [{"navigation": 0}, username, {"fill": 3, "name": "account.password"}, {"click": 5}, marker],
        }, token)
        response_text = json.dumps(failure)
        check(f"explicit derivation rejects a bad {diagnosis} without echoing captured or submitted values",
              st == 422 and diagnosis in failure["detail"].lower()
              and "-private-" not in response_text and "Synthetic-Passw0rd-9" not in response_text, st)
    async with SessionLocal() as s:
        job = await s.get(BrowserJob, private_recording)
        account = await s.get(TestAccount, private_saved["account_id"])
        check("refused explicit steps and readonly review did not stage validation",
              job.replay_task_id is None and account.candidate_task_id is None)

    native = await save(spa_trace())
    account_id = native["account_id"]
    path = f"{prefix}/recordings/{native['recording_id']}/signin{project}"
    check("native saved frame includes the recording purpose and stored counts",
          native["recording_kind"] == "signin" and native["trace_events"] == 7 and native["trace_dropped"] == 0)
    async with SessionLocal() as s:
        s.add(TestAccountSecret(account_id=account_id, name="legacy.password", sealed=b"synthetic"))
        await s.commit()
    _, accounts = call(prefix + project, token=token)
    account = next(row for row in accounts if row["id"] == account_id)
    check("a saved trace is recorded but does not enable Renew", account["recorded"] and account["has_trace"]
          and not account["repeatable"] and not account["can_renew"] and account["readiness"] == "trace_only"
          and account["validation"] == "none" and account["secrets"] == [])
    status, error = call(f"{prefix}/{account_id}/renew{project}", "POST", token=token)
    check("Renew explains that a trace needs a derived flow", status == 409 and "derive" in error["detail"])
    for body, expected in (({}, 422), ({"auto": "true"}, 422), ({"auto": True, "steps": []}, 422)):
        status, _ = call(path, "POST", body, token)
        check("auto is explicit, boolean and separate from explicit steps", status == expected)
    status, _ = call(path, "POST", {"auto": True}, readonly)
    check("readonly cannot auto-derive", status == 403)
    status, result = call(path, "POST", {"auto": True}, token)
    check("auto reuses the linked account and queues pending fresh validation", status == 200
          and result["validation"] == "pending" and result["account"]["id"] == account_id
          and result["account"]["candidate_validation"] == "pending"
          and result["account"]["candidate_task_id"] == result["task_id"]
          and result["account"]["validation"] == "none" and result["account"]["validation_task_id"] is None
          and not result["account"]["repeatable"] and not result["account"]["can_renew"], status)
    async with SessionLocal() as s:
        account = await s.get(TestAccount, account_id)
        task = await s.get(AgentTask, result["task_id"])
        candidate = credseal.open_candidate(account, task.id)
        ghost = await claim_validation(s, task.id, ghost_id)
        plan = await replay_plan(task.id, sealed_request(), ghost, s)
        steps = plan["steps"]
        check("same-URL SPA validates the observed transition without reloading it",
              [step["kind"] for step in steps] == ["goto", "fill", "fill", "click", "wait", "check"]
              and steps[0]["url"] == steps[-1]["url"] == ORIGIN + "/"
              and steps[-1]["selector"] == 'button[aria-label="Account menu"]')
        check("validation starts fresh with proposed values sealed separately from the active account",
              plan["force_fresh"] and plan["grant"] is None and account.flow is None
              and "Synthetic-Passw0rd-9" not in task.args + json.dumps(result)
              and b"Synthetic-Passw0rd-9" not in account.candidate_sealed
              and candidate["values"]["account.password"]["value"] == "Synthetic-Passw0rd-9"
              and result["account"]["secrets"] == [])
    await file_validation(result["task_id"], ghost_id, "unknown", final_url=ORIGIN + "/",
                          mfa=True, response_body="private-sentinel")
    _, accounts = call(prefix + project, token=token)
    account = next(row for row in accounts if row["id"] == account_id)
    check("indeterminate validation leaves the account without an active sign-in",
          account["validation"] == "none" and account["candidate_validation"] == "unknown"
          and not account["repeatable"] and not account["can_renew"])
    status, history = call(f"{prefix}/recordings{project}&account_id={account_id}", token=readonly)
    check("history describes MFA without including the response body", status == 200
          and "MFA" in history["items"][0]["validation_detail"] and "private-sentinel" not in json.dumps(history))
    status, error = call(f"{prefix}/{account_id}/renew{project}", "POST", token=token)
    check("normal Renew refuses until fresh validation passes", status == 409 and "no runnable" in error["detail"])
    status, retry = call(path, "POST", {"auto": True}, token)
    check("explicit Prepare and test requeues the unverified flow", status == 200 and retry["task_id"] != result["task_id"])
    await file_validation(retry["task_id"], ghost_id, "not_authenticated", status=401,
                          final_url=ORIGIN + "/", response_body="private-sentinel")
    async with SessionLocal() as s:
        logged = await s.scalar(select(AuditEvent.id).where(
            AuditEvent.action == "testaccount.flow.derive", AuditEvent.user_id == user.id,
            AuditEvent.project_code == "DESK", AuditEvent.detail.startswith("automatically derived")))
        check("explicit automatic preparation is audited", logged is not None)
        account = await s.get(TestAccount, account_id)
        legacy = (await s.scalars(select(TestAccountSecret).where(TestAccountSecret.account_id == account_id))).one()
        check("rejected staging never overwrites the active flow or existing value rows",
              account.flow is None and account.candidate_sealed is None
              and legacy.name == "legacy.password" and legacy.sealed == b"synthetic")
    status, history = call(f"{prefix}/recordings{project}&account_id={account_id}", token=readonly)
    row = history["items"][0]
    check("saved history shows a safely classified denial without task output or trace",
          status == 200 and row["validation"] == "failed" and "HTTP 401" in row["validation_detail"]
          and "private-sentinel" not in json.dumps(row) and "trace" not in row)
    status, final = call(path, "POST", {"auto": True}, token)
    check("explicit validation may also retry a definitive denial", status == 200)
    await file_validation(final["task_id"], ghost_id, "authenticated", final_url=ORIGIN + "/")
    _, accounts = call(prefix + project, token=token)
    account = next(row for row in accounts if row["id"] == account_id)
    check("sealed authentication promotes the candidate and enables Renew",
          account["validation"] == "passed" and account["validation_task_id"] == final["task_id"]
          and account["candidate_validation"] == "passed" and account["can_renew"]
          and sorted(account["secrets"]) == ["account.password", "account.username"] and account["session"])
    async with SessionLocal() as s:
        values = (await s.scalars(select(TestAccountSecret).where(TestAccountSecret.account_id == account_id))).all()
        check("promotion replaces the old values with the sealed credentials for the new active flow",
              {row.name: credseal.open_value(row) for row in values} == {
                  "account.username": "falcon", "account.password": "Synthetic-Passw0rd-9",
              })

    submit_native = await save(spa_trace(submit=True))
    status, result = call(f"{prefix}/recordings/{submit_native['recording_id']}/signin{project}",
                          "POST", {"auto": True}, token)
    check("automatic preparation accepts the observed form submit", status == 200, status)
    async with SessionLocal() as s:
        account = await s.get(TestAccount, submit_native["account_id"])
        candidate_steps = credseal.open_candidate(account, result["task_id"])["flow"]["steps"]
        check("a selectorless trusted form submission stages the Ghost's Enter step",
              account.flow is None and {"kind": "press", "selector": "Enter"} in candidate_steps)

    mislabeled = spa_trace()
    mislabeled[5]["event"]["selector"] = "#signup-go"
    destructive = spa_trace()
    destructive[5]["event"]["selector"] = "#delete"
    generic = spa_trace()
    generic[5]["event"]["selector"] = "#random-button"
    reset = spa_trace()
    reset[4]["event"]["url"] = ORIGIN + "/api/account/change-password"
    for lines, message in ((spa_trace(ambiguous=True), "marker"), (spa_trace(mfa=True), "MFA"),
                           (mislabeled, "observed action"), (destructive, "observed action"),
                           (generic, "no sign-in or submit evidence"), (reset, "recorded request")):
        refused = await save(lines)
        status, result = call(f"{prefix}/recordings/{refused['recording_id']}/signin{project}",
                              "POST", {"auto": True}, token)
        check(f"auto refusal for {message} explains the explicit fallback", status == 422
              and message in result["detail"] and "explicit trace indices" in result["detail"])
        async with SessionLocal() as s:
            account = await s.get(TestAccount, refused["account_id"])
            job = await s.get(BrowserJob, refused["recording_id"])
            secret = await s.scalar(select(TestAccountSecret.id).where(TestAccountSecret.account_id == account.id))
            check(f"{message} refusal persists no flow, values or validation task",
                  account.flow is None and account.candidate_sealed is None
                  and secret is None and job.replay_task_id is None)


async def _session(key):
    http = create_mcp_http_client(headers={"Authorization": f"Bearer {key}"})
    return streamable_http_client(MCP_URL, http_client=http), http


def _decode_tool_payload(payload):
    if isinstance(payload, str):
        payload = unframe(payload)
        try:
            return json.loads(payload)
        except json.JSONDecodeError:
            return payload
    return payload


async def _call(key, tool, args=None):
    stream_cm, http = await _session(key)
    async with http, stream_cm as (read, write), ClientSession(read, write) as s:
        await s.initialize()
        res = await s.call_tool(tool, args or {})
        is_error = bool(getattr(res, "isError", False))
        sc = getattr(res, "structuredContent", None)
        if isinstance(sc, dict):
            return _decode_tool_payload(sc.get("result", sc)), is_error
        if isinstance(sc, str):
            return _decode_tool_payload(sc), is_error
        for block in getattr(res, "content", None) or []:
            text = getattr(block, "text", None)
            if isinstance(text, str):
                return _decode_tool_payload(text), is_error
        return None, is_error


async def main():
    admin = call("/api/auth/setup", "POST",
                 {"username": "root", "password": "root-password-1"})[1]["access_token"]
    for who, pw in (("deskuser", "desk-password-1"), ("deskro", "desk-ro-password-1")):
        call("/api/users", "POST", {"username": who, "password": pw}, token=admin)
    # Members are set at creation: a `user` who records, a `readonly` who
    # may list but not read a trace.
    st, _ = call("/api/projects", "POST",
                 {"code": "DESK", "name": "Desktop recorder",
                  "scope": ["acme.example", "app.acme.example"],
                  "members": [{"username": "deskuser", "role": "user"},
                              {"username": "deskro", "role": "readonly"}]},
                 token=admin)
    check("a project with a user and a readonly member was created", st == 201, st)
    tok_user = call("/api/auth/login", "POST",
                    {"username": "deskuser",
                     "password": "desk-password-1"})[1]["access_token"]
    tok_ro = call("/api/auth/login", "POST",
                  {"username": "deskro",
                   "password": "desk-ro-password-1"})[1]["access_token"]
    st, _ = call("/api/credentials/accounts?project=DESK", token=tok_user)
    check("the member has `user` access to the project", st == 200, st)

    async with SessionLocal() as s:
        from datetime import UTC, datetime
        pr = (await s.execute(select(Project).where(Project.code == "DESK"))
              ).scalar_one()
        g = Agent(project_id=pr.id, name="DESK", callback_key_hash="desk",
                  kex_public_key="synthetic", last_seen=datetime.now(UTC))
        s.add(g)
        await s.commit()
        ghost_id, project_id = g.id, pr.id
        u_row = (await s.execute(select(User)
                                 .where(User.username == "deskuser"))).scalar_one()

    print("== a signup recording, saved once, over the real routes ==")
    st, started = call("/api/credentials/accounts/record?project=DESK", "POST",
                       {"origin": ORIGIN, "kind": "signup"},
                       token=tok_user)
    check("POST /record answers both socket paths", st == 200
          and started.get("desktop_ws_path") and started.get("ws_path"),
          (st, started))
    ws = await drive(started["job"], ghost_id, project_id, u_row,
                     trace_lines(otp=False),
                     [{"t": "finish"},
                      {"t": "save", "kind": "signup", "label": "desk signup"}])
    saved = ws.last("saved")
    check("finish then save, sent immediately, stores the recording",
          saved is not None, ws.frames[-1])
    signup_account = saved["account_id"]
    signup_recording = saved["recording_id"]
    check("...with the trace it saw", saved["has_trace"] is True)

    st, listed = call("/api/credentials/accounts/recordings?project=DESK",
                      token=tok_user)
    check("a user lists the recordings", st == 200
          and any(r["id"] == signup_recording for r in listed["items"]), st)
    st_ro, listed_ro = call("/api/credentials/accounts/recordings?project=DESK",
                            token=tok_ro)
    check("readonly may list the metadata too", st_ro == 200, st_ro)
    st, one = call(f"/api/credentials/accounts/recordings/{signup_recording}"
                   f"?project=DESK", token=tok_user)
    # 7 = the navigation, two page events, two inputs, the login POST and
    # the click. The final page is the 7th.
    check("a user reads the whole trace over HTTP", st == 200
          and len(one["trace"]["events"]) == 7,
          (st, None if not isinstance(one, dict) else len(
              (one.get("trace") or {}).get("events") or [])))
    check("...including the values the browser saw", any(
        e.get("value") == "Synthetic-Passw0rd-9" for e in one["trace"]["events"]))
    st, denied = call(f"/api/credentials/accounts/recordings/{signup_recording}"
                      f"?project=DESK", token=tok_ro)
    check("readonly cannot read the trace", st == 403, st)

    print("\n== the MCP tools see the same recording ==")
    key = call("/api/auth/keys?name=desk-mcp", "POST", token=tok_user)[1]["key"]
    rows, err = await _call(key, "list_test_recordings", {"project": "DESK"})
    check("MCP lists it as metadata", not err and any(
        r["id"] == signup_recording for r in (rows.get("items") or [])), rows)
    trace, err = await _call(key, "get_test_recording",
                             {"project": "DESK",
                              "recording_id": signup_recording})
    check("MCP reads its trace, indexed for deriving", not err
          and [e["i"] for e in trace.get("events") or []] == list(range(7)),
          err)
    out, err = await _call(key, "save_test_signin_flow", {
        "project": "DESK", "recording_id": signup_recording,
        "label": "not a signup", "steps": [
            {"navigation": 0}, {"fill": 2, "name": "login.username"},
            {"page": 6, "selector": "#who"}]})
    check("MCP refuses to bless a signup recording",
          "signup" in str(out.get("detail") or out.get("error")), out)

    print("\n== a signin recording, derived over MCP, validation pending ==")
    st, started2 = call("/api/credentials/accounts/record?project=DESK", "POST",
                        {"origin": ORIGIN, "kind": "signin"}, token=tok_user)
    ws2 = await drive(started2["job"], ghost_id, project_id, u_row,
                      trace_lines(otp=True),
                      [{"t": "finish"},
                       {"t": "save", "kind": "signin", "label": "desk signin"}])
    saved2 = ws2.last("saved")
    check("the signin recording saves", saved2 is not None and saved2["has_trace"],
          ws2.frames[-1])
    rec2 = saved2["recording_id"]
    trace2, err = await _call(key, "get_test_recording",
                              {"project": "DESK", "recording_id": rec2})
    otp = [e for e in trace2["events"] if e.get("one_time")]
    check("the trace marks the OTP input as one-time", not err and len(otp) == 1,
          err)
    otp_i = otp[0]["i"] if otp else -1
    final_page = [e["i"] for e in trace2["events"] if e["kind"] == "page"][-1]
    out, err = await _call(key, "save_test_signin_flow", {
        "project": "DESK", "recording_id": rec2, "label": "desk derived",
        "steps": [{"navigation": 0},
                  {"fill": 2, "name": "login.username"},
                  {"fill": 3, "name": "login.password"},
                  {"human": otp_i},
                  {"page": final_page, "selector": "#who"}]})
    check("a derived signin is staged", not err and out.get("task_id"), out)
    check("...and reported pending, not working", out.get("validation") == "pending")
    check("...with candidate validation separate from the active flow and values",
          out["account"]["candidate_validation"] == "pending"
          and out["account"]["candidate_task_id"] == out["task_id"]
          and out["account"]["validation"] == "none" and out["account"]["secrets"] == []
          and not out["account"]["repeatable"])
    async with SessionLocal() as s:
        account = await s.get(TestAccount, out["account"]["id"])
        candidate = credseal.open_candidate(account, out["task_id"])
        check("MCP derivation seals the recorded password and keeps OTP as a checkpoint",
              account.flow is None and b"Synthetic-Passw0rd-9" not in account.candidate_sealed
              and set(candidate["values"]) == {"login.password", "login.username"}
              and any(step["kind"] == "human" for step in candidate["flow"]["steps"]))
    check("...and no value of the trace leaks into the account reply",
          "Synthetic-Passw0rd-9" not in json.dumps(out), "ok")
    st, newrec = call(f"/api/credentials/accounts/recordings/{rec2}?project=DESK",
                      token=tok_user)
    check("the recording reports its validation task", st == 200
          and newrec["validation"] == "pending"
          and newrec["replay_task_id"] == out["task_id"], newrec["validation"])
    await file_validation(out["task_id"], ghost_id, "unknown", mfa=True)

    out, err = await _call(key, "save_test_signin_flow", {
        "project": "DESK", "recording_id": rec2, "label": "otp as fill",
        "steps": [{"navigation": 0},
                  {"fill": otp_i, "name": "login.otp"},
                  {"page": 6, "selector": "#who"}]})
    check("MCP refuses an OTP fill",
          "one-time code" in str(out.get("detail") or out.get("error")), out)

    # The refusal above rolls back the request's session before the audit
    # middleware observes the response. Wait for its asynchronous spool.
    path = f"/api/credentials/accounts/recordings/{rec2}/signin"
    query = select(AuditEvent.id).where(
        AuditEvent.source == "middleware", AuditEvent.action == "request",
        AuditEvent.method == "POST", AuditEvent.path == path,
        AuditEvent.status == 422, AuditEvent.user_id == u_row.id,
        AuditEvent.username == "deskuser")
    async with SessionLocal() as s:
        async with asyncio.timeout(5):
            while await s.scalar(query) is None:
                await asyncio.sleep(0.05)
    check("a rolled-back MCP derivation refusal is audited under the authenticated actor", True)

    cases = [
        ("unknown", {"status": 200, "mfa": True}, "mfa_required"),
        ("not_authenticated", {"status": 401, "mfa": False}, "http_denied"),
        ("unknown", {"status": 200, "error": "could not verify that the signed-in marker was private"},
         "marker_unverified"),
        ("unknown", {"error": (
            f"{ORIGIN} presented a certificate Chromium would not accept, so no page was "
            "loaded. If this application's certificate is expected and the "
            "engagement authorises it, turn on the account's "
            '"accept an invalid TLS certificate" option and replay')}, "certificate"),
        ("unknown", {"status": 600, "mfa": "yes", "error": "private-sentinel"}, "browser_error"),
    ]
    async with SessionLocal() as s:
        tasks = []
        for state, facts, _reason in cases:
            task = AgentTask(
                project_id=project_id, agent_id=ghost_id, kind="browser_replay", status="done",
                args=json.dumps({"url": ORIGIN}), output=json.dumps({
                    "state": state, "fresh": True, "reused": False,
                    "facts": {"origin": ORIGIN, "final_url": ORIGIN + "/private-sentinel",
                              "positive": False, "session_cookie": True, **facts},
                }))
            s.add(task)
            tasks.append(task)
        await s.commit()
        reader = next(tool for tool in build(s, await s.get(Project, project_id),
                                             await s.get(User, u_row.id), False, role="user")
                      if tool.name == "ghost_task_status")
        for task, (state, facts, reason) in zip(tasks, cases, strict=True):
            hosted, err = await _call(key, "ghost_task_status", {"project": "DESK", "task_id": task.id})
            projected = hosted.get("browser_result", {})
            direct = await reader.fn(task_id=task.id)
            check(f"hosted MCP and built-in task status agree on {reason}",
                  not err and projected == direct.get("browser_result")
                  and projected.get("state") == state and projected.get("fresh") is True
                  and projected.get("facts", {}).get("reason") == reason)
            safe = projected["facts"]
            check(f"{reason}: strips URL and arbitrary error text, retains typed facts",
                  "private-sentinel" not in json.dumps(safe) and "final_url" not in safe
                  and safe.get("positive") is False and safe.get("session_cookie") is True
                  and safe.get("status") == (facts.get("status") if facts.get("status", 0) < 600 else None)
                  and safe.get("mfa") == (facts["mfa"] if type(facts.get("mfa")) is bool else None))

    print("\n== signup, then the sign-in for THAT account ==")
    st, opened = call("/api/credentials/accounts/record?project=DESK", "POST",
                      {"origin": ORIGIN, "kind": "signin",
                       "account_id": signup_account, "label": "desk signup"},
                      token=tok_user)
    check("a signin recording may be opened for the signup account",
          st == 200, (st, opened))
    ws3 = await drive(opened["job"], ghost_id, project_id, u_row,
                      trace_lines(otp=False),
                      [{"t": "finish"},
                       {"t": "save", "kind": "signin",
                        "label": "desk signup"}])
    saved3 = ws3.last("saved")
    check("its save is accepted, not refused as 'already became account'",
          saved3 is not None, ws3.frames[-1])
    check("...against the SAME account id", saved3
          and saved3["account_id"] == signup_account, saved3)
    async with SessionLocal() as fresh:
        acct = await fresh.get(TestAccount, signup_account, populate_existing=True)
        check("the linked sign-in trace leaves the account a signup until validation passes",
              acct.kind == "signup" and acct.flow is None, (acct.kind, acct.flow))
        check("...its TLS setting was NOT widened by the recording",
              acct.allow_invalid_tls is False, acct.allow_invalid_tls)
        check("...and a native signup has no runnable flow to lose, so its "
              "signup history is honestly empty",
              acct.signup_flow is None, acct.signup_flow)
        check("...and it is NOT authenticated by its own trace",
              acct.state == "unrecorded" and acct.checked_at is None,
              (acct.state, acct.checked_at))
    before = await _account_count()
    st, again = call("/api/credentials/accounts/record?project=DESK", "POST",
                     {"origin": ORIGIN, "kind": "signup"}, token=tok_user)
    ws4 = await drive(again["job"], ghost_id, project_id, u_row,
                      trace_lines(otp=False),
                      [{"t": "finish"},
                       {"t": "save", "kind": "signup", "label": "desk signup 2"}])
    first = ws4.last("saved")
    after_first = await _account_count()
    ws5 = await drive(again["job"], ghost_id, project_id, u_row, [],
                      [{"t": "save", "kind": "signup", "label": "desk signup 2"}])
    dup = ws5.last("error")
    check("a second save of the same recording is a correctable 409",
          first is not None and dup is not None and dup.get("status") == 409, dup)
    check("...and creates no second account",
          after_first == before + 1 and (await _account_count()) == after_first,
          (before, after_first, await _account_count()))
    out2, err = await _call(key, "save_test_signin_flow", {
        "project": "DESK", "recording_id": signup_recording,
        "label": "from the signup recording", "steps": [
            {"navigation": 0}, {"fill": 2, "name": "login.username"},
            {"page": 6, "selector": "#who"}]})
    check("the ORIGINAL signup recording is still refused",
          "signup" in str(out2.get("detail") or out2.get("error")), out2)
    out3, err = await _call(key, "save_test_signin_flow", {
        "project": "DESK", "recording_id": opened["job"],
        "label": "desk signup", "account_id": signup_account, "steps": [
            {"navigation": 0}, {"fill": 2, "name": "login.username"},
            {"fill": 3, "name": "login.password"},
            {"page": 6, "selector": "#who"}]})
    check("the signin recording derives onto that same account",
          not err and out3.get("task_id")
          and out3["account"]["id"] == signup_account, out3)
    check("...and is reported pending, not authenticated",
          out3.get("validation") == "pending" and out3["account"]["kind"] == "signup"
          and out3["account"]["candidate_validation"] == "pending"
          and out3["account"]["validation"] == "none" and not out3["account"]["repeatable"])
    st, rec3 = call(f"/api/credentials/accounts/recordings/{opened['job']}"
                    f"?project=DESK", token=tok_user)
    check("the recording asks for its fresh replay", st == 200
          and rec3["validation"] == "pending"
          and rec3["replay_task_id"] == out3["task_id"], rec3.get("validation"))
    await file_validation(out3["task_id"], ghost_id, "authenticated")
    _, accounts = call("/api/credentials/accounts?project=DESK", token=tok_user)
    promoted = next(row for row in accounts if row["id"] == signup_account)
    check("sealed proof promotes the linked signup account to a renewable sign-in",
          promoted["kind"] == "signin" and promoted["validation"] == "passed" and promoted["can_renew"])

    pending_status, _ = call("/api/credentials/accounts/record?project=DESK", "POST",
                             {"origin": ORIGIN, "kind": "signin", "account_id": signup_account}, tok_user)
    history = f"/api/credentials/accounts/recordings?project=DESK&account_id={signup_account}&limit=1"
    status, first_page = call(history, token=tok_ro)
    check("readonly account history starts with the newest saved job and skips an unsaved job",
          pending_status == 200 and status == 200 and first_page["next_offset"] == 1
          and [item["id"] for item in first_page["items"]] == [opened["job"]])
    status, second_page = call(history + "&offset=1", token=tok_user)
    check("account history paginates to the original signup without other accounts' jobs", status == 200
          and second_page["next_offset"] is None and [item["id"] for item in second_page["items"]] == [signup_recording])
    status, _ = call(history.replace(f"account_id={signup_account}", "account_id=999999"), token=tok_user)
    check("unknown account history is refused", status == 404)
    status, _ = call(f"/api/credentials/accounts/recordings/{signup_recording}/signin?project=DESK",
                     "POST", {"auto": True}, tok_user)
    check("automatic derivation never promotes a signup recording", status == 409)

    print("\n== operator auto-derivation from saved native recordings ==")
    await operator_auto_signin(tok_user, tok_ro, ghost_id, project_id, u_row)

    print("\n== the TLS setting is per account, over HTTP ==")
    st, acct = call(f"/api/credentials/accounts/{signup_account}/tls?project=DESK", "PATCH",
                    {"allow_invalid_tls": True}, token=tok_user)
    check("a user turns verification off for one account", st == 200
          and acct["allow_invalid_tls"] is True, (st, acct))
    st, acct = call(f"/api/credentials/accounts/{signup_account}/tls?project=DESK", "PATCH",
                    {"allow_invalid_tls": False}, token=tok_user)
    check("...and back on", st == 200 and acct["allow_invalid_tls"] is False, st)
    st, _ = call(f"/api/credentials/accounts/{signup_account}/tls?project=DESK", "PATCH",
                 {"allow_invalid_tls": "yes"}, token=tok_user)
    check("a non-boolean is a 422", st == 422, st)

    livebrowser.live.close(started["job"])
    livebrowser.live.close(started2["job"])


asyncio.run(main())
print(f"\n{passed} passed, 0 failed")
