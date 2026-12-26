"""The native recorder: trace storage, derivation, TLS setting, RFB relay.

No server and no port. It drives the same functions the routes call --
`livedrive._on_browser`, `routers/accounts.start_recording`,
`save_signin_flow`, the plan and the heartbeat -- against a real database
and a synthetic Ghost, which is the only way to assert the things that
matter here: that a trace is sealed at rest, that a derivation queues a
FRESH replay with no grant, that a one-time code never becomes a fill,
that the TLS setting is per account and frozen into the plan, and that the
desktop's RFB bytes go to the viewer socket and never to the control
socket.

Everything runs on ONE event loop, like `accounttoolstest`: the engine's
pool is per-process.
"""
import asyncio
import base64
import json
import os
import pathlib
import sys
from datetime import UTC, datetime, timedelta

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
os.environ["ODDJOB_REPORT_KEY"] = "6b" * 32         # 32 bytes of test key

from fastapi import HTTPException, Response  # noqa: E402
from sqlalchemy import func, select  # noqa: E402

from app import (  # noqa: E402
    agentcrypto,
    credaccounts,
    credseal,
    credsession,
    livebrowser,
    livedrive,
    proxytunnel,
)
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentTask,
    AuditEvent,
    BrowserJob,
    Project,
    TestAccount,
    TestAccountSecret,
    TestSession,
    User,
)
from app.routers.accounts import (  # noqa: E402
    browser_session,
    delete_account,
    get_recording,
    renew_session,
    replay_plan,
    replay_step,
    save_signin_flow,
    start_recording,
)
from app.routers.agents import (  # noqa: E402
    CANCEL_ACK_GRACE,
    ResultIn,
    _desired_browsers,
    cancel_task_post,
    kill_agent,
    list_project_tasks,
    submit_result,
)

ORIGIN = "https://app.acme.example"
PRIVATE_LOGIN = f"{ORIGIN}/synthetic-private-login?ticket=synthetic-query-value"
PASSWORD = "Synthetic-Passw0rd-9"
REPLACEMENT = "Synthetic-Replacement-9"
SIGNIN_STEPS = [{"navigation": 0}, {"fill": 2, "name": "login.username"},
                {"fill": 3, "name": "login.password"}, {"click": 4},
                {"page": 5, "selector": "#who"}]
AUTH_FACTS = {"origin": ORIGIN, "status": 200, "final_url": f"{ORIGIN}/home",
              "password_field": False, "session_cookie": True, "positive": True}
COOKIE_JAR = [{"name": "sid", "value": "synthetic-fresh-session",
               "domain": "app.acme.example", "path": "/", "secure": True}]
passed = 0


def check(label, cond, got=None):
    global passed
    if not cond:
        raise AssertionError(f"{label}: {got!r}")
    passed += 1
    print(f"  PASS  {label}" + (f"  {got}" if got is not None else ""), flush=True)


class Socket:
    """A WebSocket with just what the recorder uses."""

    def __init__(self, cookies=None):
        self.frames = []
        self.cookies = cookies or {}

    async def send_text(self, raw):
        self.frames.append(json.loads(raw))

    def last(self, t=None):
        if t is None:
            return self.frames[-1] if self.frames else None
        return next((f for f in reversed(self.frames) if f.get("t") == t), None)


class Bare:
    """A stand-in for `Request` that reports the channel as sealed."""
    state = type("S", (), {"sealed_body": True})()


def trace_lines(otp=True, *, login_url=f"{ORIGIN}/login"):
    """The browser's lines, the way the Ghost emits them."""
    ev = [
        {"kind": "navigation", "ts": 1.0, "url": login_url},
        {"kind": "page", "ts": 1.1, "url": login_url, "status": 200,
         "password_field": True},
        {"kind": "input", "ts": 2.0, "url": login_url,
         "selector": "#user", "input_type": "text", "value": "falcon"},
        {"kind": "input", "ts": 2.5, "url": login_url,
         "selector": "#pass", "input_type": "password", "value": PASSWORD},
    ]
    if otp:
        ev.append({"kind": "input", "ts": 3.0, "url": login_url,
                   "selector": "#otp", "input_type": "text", "mfa": True,
                   "autocomplete": "one-time-code", "value": "135790"})
    ev += [
        {"kind": "click", "ts": 3.2, "url": login_url, "selector": "#go"},
        {"kind": "page", "ts": 4.0, "url": f"{ORIGIN}/home", "status": 200,
         "password_field": False, "selectors": ["#who"]},
    ]
    lines = [{"t": "trace", "event": e} for e in ev]
    lines.append({"t": "trace_end",
                  "facts": {"origin": ORIGIN, "status": 200,
                            "final_url": f"{ORIGIN}/home", "password_field": False,
                            "session_cookie": True, "positive": True},
                  "cookies": [{"name": "sid", "value": "synthetic-session"}]})
    return lines


async def feed(rec, msg):
    rec._route(json.dumps(msg).encode() + b"\n")


def file_body(facts=None, cookies=None):
    return {"action": "file", "facts": AUTH_FACTS if facts is None else facts,
            "cookies": COOKIE_JAR if cookies is None else cookies}


async def active_snapshot(session, account_id):
    account = await session.get(TestAccount, account_id, populate_existing=True)
    values = (await session.scalars(select(TestAccountSecret)
              .where(TestAccountSecret.account_id == account_id)
              .order_by(TestAccountSecret.name).execution_options(populate_existing=True))).all()
    sessions = (await session.scalars(select(TestSession)
                .where(TestSession.account_id == account_id)
                .order_by(TestSession.id).execution_options(populate_existing=True))).all()
    return (account.kind, account.label, account.flow, account.signup_flow, account.origins,
            account.state, account.state_detail, account.checked_at,
            [(v.name, v.sealed, v.nonce, v.key_version) for v in values],
            [(s.id, s.state, s.sealed, s.nonce, s.key_version) for s in sessions])


async def main():
    async with SessionLocal() as session:
        project = Project(code="FALCON", name="FALCON", client="ACME")
        other = Project(code="ACME", name="ACME", client="ACME")
        user = User(username="recorder", email="recorder@acme.example",
                    full_name="Recorder", password_hash="x")
        session.add_all([project, other, user])
        await session.flush()
        ghost = Agent(project_id=project.id, name="FALCON",
                      callback_key_hash="synthetic", kex_public_key="synthetic",
                      last_seen=datetime.now(UTC))
        session.add(ghost)
        await session.commit()
        pr_id, other_id, user_id, ghost_id = project.id, other.id, user.id, ghost.id
        await session.refresh(project)
        await session.refresh(user)

        async def claim(task_id):
            task = await session.get(AgentTask, task_id)
            task.agent_id, task.status = ghost_id, "running"
            await session.commit()
            return task

        async def complete(task_id, reported="authenticated", *, status="done"):
            await submit_result(task_id, ResultIn(status=status, output=json.dumps({"state": reported})),
                                ghost, session)

        async def replacement_recording(account_id):
            job = BrowserJob(project_id=pr_id, kind="record", state="done", origin=ORIGIN,
                             recording_kind="signin", account_id=account_id)
            session.add(job)
            await session.flush()
            events = [line["event"] for line in trace_lines(otp=False)[:-1]]
            events[3]["value"] = REPLACEMENT
            # Change both the proposed flow and its value so accidental promotion is observable.
            events[3]["selector"] = "#replacement-password"
            await credaccounts.save_trace(session, job, events=events, facts={}, cookies=[])
            await session.commit()
            return job

        print("== starting a recording: the contract's body ==")
        async def start(body):
            return await start_recording(body, user, project, session)

        for bad in ({"origin": ORIGIN, "allow_invalid_tls": 1},
                    {"origin": ORIGIN, "allow_invalid_tls": "false"},
                    {"origin": ORIGIN, "allow_invalid_tls": []},
                    {"origin": ORIGIN, "kind": "scan"},
                    {"origin": ORIGIN, "label": 7},
                    {"origin": ORIGIN, "label": "a\x00b"}):
            try:
                await start(bad)
            except HTTPException as e:
                check(f"{bad!r} is refused with 422", e.status_code == 422)
            else:
                raise AssertionError(f"{bad!r} was accepted")
        got = await start({"origin": ORIGIN, "kind": "signin",
                           "label": "falcon user"})
        check("a recording answers ws_path, desktop_ws_path, job and token",
              set(got) >= {"ws_path", "desktop_ws_path", "job", "token",
                           "origin", "kind", "allow_invalid_tls"}, sorted(got))
        check("...the desktop path names the job and the viewer kind",
              got["desktop_ws_path"] ==
              f"/api/credentials/desktop?project=FALCON&job={got['job']}&viewer=desktop",
              got["desktop_ws_path"])
        check("...the control path is the existing one",
              got["ws_path"] == f"/api/credentials/live?project=FALCON&job={got['job']}")
        check("verification is on by default", got["allow_invalid_tls"] is False)
        rec_off = await start({"origin": ORIGIN, "allow_invalid_tls": True})
        check("an explicit true is accepted and returned",
              rec_off["allow_invalid_tls"] is True)
        job_id, job_off = got["job"], rec_off["job"]
        job = await session.get(BrowserJob, job_id)
        check("the job row carries the kind and the TLS decision",
              job.recording_kind == "signin" and job.allow_invalid_tls is False,
              (job.recording_kind, job.allow_invalid_tls))

        print("\n== the heartbeat hands the Ghost the TLS setting ==")
        livebrowser.live.open(job_id, ghost_id, pr_id, key=b"k" * 32, nonce="n",
                              origin=ORIGIN)
        livebrowser.live.open(job_off, ghost_id, pr_id, key=b"k" * 32, nonce="n2",
                              origin=ORIGIN)
        await session.commit()
        want = await _desired_browsers(session, ghost_id)
        by = {w["stream"]: w for w in want}
        check("the open recording is in the desired set",
              job_id in by and job_off in by, sorted(by))
        check("...with allow_invalid_tls read from its own row",
              by[job_id]["allow_invalid_tls"] is False
              and by[job_off]["allow_invalid_tls"] is True, by)

        print("\n== RFB goes to the viewer queue, never the control stream ==")
        sent = []

        async def fake_send(data):
            sent.append(data)

        old_tunnel = livebrowser.live.tunnel_up(ghost_id, fake_send)
        # A BROWSER frame is what gives the relay its stream; `bind` is the
        # path `livebrowser.consume` takes in production.
        rec = livebrowser.live.get(job_id)
        check("the Ghost's BROWSER frame binds the stream to this job",
              livebrowser.live.bind(old_tunnel, 11, job_id) is rec and rec.stream == 11)
        await feed(rec, {"t": "desktop_ready"})
        await feed(rec, {"t": "rfb", "data": base64.b64encode(b"RFB 003.008\n").decode()})
        await feed(rec, {"t": "trace", "event": {"kind": "navigation", "ts": 1,
                                                 "url": f"{ORIGIN}/login"}})
        check("desktop_ready is queued for the control socket",
              json.loads(rec.inbox.get_nowait())["t"] == "desktop_ready")
        check("raw RFB is queued for the viewer",
              rec.rfb_in.get_nowait() == b"RFB 003.008\n")
        check("...and NOT for the control socket",
              json.loads(rec.inbox.get_nowait())["t"] == "trace")
        check("rfb_open is refused before any viewer is attached",
              await livebrowser.live.open_desktop(job_id) is False)
        rec.viewer = user_id
        check("with a viewer, rfb_open is written to the Ghost",
              await livebrowser.live.open_desktop(job_id) is True and sent)
        check("...as the JSON line the Ghost reads, inside a DATA frame",
              proxytunnel.decode(sent[-1]).kind == proxytunnel.DATA
              and b"rfb_open" in agentcrypto.unseal(
                  b"k" * 32, proxytunnel.decode(sent[-1]).payload.decode(),
                  rec.binding("req", rec.outgoing - 1)))
        seq_before = rec.outgoing
        await livebrowser.live.rfb_write(job_id, b"\x01\x00")
        line = json.loads(agentcrypto.unseal(
            b"k" * 32, proxytunnel.decode(sent[-1]).payload.decode(),
            rec.binding("req", rec.outgoing - 1)))
        check("a viewer's bytes are wrapped as one rfb line",
              line["a"] == "rfb"
              and base64.b64decode(line["data"]) == b"\x01\x00", line)
        check("each write takes the next sequence number",
              rec.outgoing == seq_before + 1, (seq_before, rec.outgoing))
        check("a second rfb_open does not restart the desktop",
              await livebrowser.live.open_desktop(job_id) is False)
        n_bytes = len(sent)
        retry = livebrowser.live.get(job_off)
        check("the genuine disconnect ends the attached browser",
              livebrowser.live.tunnel_down(old_tunnel) == [job_id]
              and rec.inbox.get_nowait() is None and not livebrowser.live.holds(job_id))
        check("the unbound TLS retry survives the old tunnel closing",
              livebrowser.live.get(job_off) is retry and not retry.ended and retry.stream == 0
              and any(w["stream"] == job_off for w in await _desired_browsers(session, ghost_id)))
        check("a viewer write with no tunnel says so rather than raising",
              await livebrowser.live.rfb_write(job_id, b"\x00") is False
              and len(sent) == n_bytes)

        print("\n== browser streams stay with their authenticated connection ==")
        fresh_tunnel = livebrowser.live.tunnel_up(ghost_id, fake_send)
        livebrowser.consume(fresh_tunnel, proxytunnel.decode(proxytunnel.encode_browser(11, job_off)))
        check("the TLS retry attaches on the fresh tunnel, reusing the old stream number",
              livebrowser.live.by_stream(fresh_tunnel, 11) is retry and retry.tunnel is fresh_tunnel)
        check("the ended recording cannot reattach",
              livebrowser.live.bind(fresh_tunnel, 12, job_id) is None)
        new_sent = []

        async def new_send(data):
            new_sent.append(data)

        newer_tunnel = livebrowser.live.tunnel_up(ghost_id, new_send)
        next_job = livebrowser.live.open(2**31, ghost_id, pr_id, key=b"k" * 32,
                                        nonce="new-connection", origin=ORIGIN)
        check("a superseded tunnel cannot attach a waiting job",
              livebrowser.live.bind(fresh_tunnel, 12, next_job.job_id) is None)
        check("a replacement tunnel cannot reattach a browser on the old connection",
              livebrowser.live.bind(newer_tunnel, 12, job_off) is None)
        check("overlapping tunnels may use the same stream number for different jobs",
              livebrowser.live.bind(newer_tunnel, 11, next_job.job_id) is next_job)
        chunk = agentcrypto.seal(next_job.key, b'{"t":"desktop_ready"}\n',
                                 next_job.binding("res", 0)).encode()
        data = proxytunnel.decode(proxytunnel.encode(proxytunnel.DATA, 11, chunk))
        # After the old connection closes, neither a trailing DATA nor a CLOSE
        # on its stream number belongs to the new connection.
        check("late old-tunnel teardown ends only its own attached browser",
              livebrowser.live.tunnel_down(fresh_tunnel) == [job_off] and retry.ended
              and not next_job.ended)
        stale_close = proxytunnel.decode(proxytunnel.encode(proxytunnel.CLOSE, 11))
        check("stale DATA and CLOSE do not reach the new browser",
              not livebrowser.consume(fresh_tunnel, data)
              and not livebrowser.consume(fresh_tunnel, stale_close)
              and next_job.inbox.empty())
        check("the new connection still receives sealed writes and supplies browser data",
              await livebrowser.live.write(next_job.job_id, b'{"a":"start"}\n')
              and len(sent) == n_bytes and len(new_sent) == 1
              and livebrowser.consume(newer_tunnel, data)
              and json.loads(next_job.inbox.get_nowait())["t"] == "desktop_ready")
        check("closing the new connection ends its own browser",
              livebrowser.live.tunnel_down(newer_tunnel) == [next_job.job_id]
              and next_job.ended)

        print("\n== trace_end is held in memory, and sealed only by a save ==")
        state = livedrive._State(job=job, project=project, user=user, session=session)
        ws = Socket()
        for line in trace_lines():
            await livedrive._on_browser(ws, state, line)
        await session.refresh(job)
        check("trace_end alone stores nothing on the job row",
              job.trace_sealed is None, job.trace_sealed)
        check("...the events and facts are held for the save",
              len(state.trace) == 7 and state.trace_ended is True
              and state.trace_facts.get("judged") == "authenticated",
              (len(state.trace), state.trace_facts.get("judged")))
        # This recording is the one the derivation below uses; a save
        # seals the trace atomically with the account (asserted there).
        await credaccounts.save_trace(session, job, events=state.trace,
                                      facts=state.trace_facts,
                                      cookies=state.trace_cookies)
        job.state = "done"
        await session.commit()
        await session.refresh(job)
        check("a save seals the document onto the job",
              job.trace_sealed and job.trace_events == 7, job.trace_events)
        check("...and the plaintext is not in the column",
              b"Synthetic-Passw0rd-9" not in job.trace_sealed
              and b"135790" not in job.trace_sealed)
        check("the control socket was told how many events were kept",
              ws.last("trace_end")["events"] == 7)
        from app import recordertrace
        doc = recordertrace.open_document(job)
        check("the sealed trace opens and keeps the HTTP-free events",
              [e["kind"] for e in doc["events"]].count("input") == 3)
        job_other = BrowserJob(project_id=other_id, kind="record", state="done",
                               origin=ORIGIN)
        session.add(job_other)
        await session.flush()
        job_other.trace_sealed, job_other.trace_nonce = job.trace_sealed, job.trace_nonce
        job_other.trace_key_version = job.trace_key_version
        try:
            recordertrace.open_document(job_other)
        except recordertrace.TraceError:
            check("a trace copied onto another job's row does not open", True)
        else:
            raise AssertionError("a trace opened on the wrong job")
        await session.delete(job_other)
        await session.commit()

        print("\n== a derived sign-in: stored, then proven by a fresh replay ==")
        async def derive(steps, label="ops account on the app", account=None, rid=job_id):
            return await save_signin_flow(rid, {"label": label, "steps": steps,
                                                "account_id": account},
                                          user, project, session)

        fill_otp = [{"navigation": 0}, {"fill": 2, "name": "login.username"},
                    {"fill": 4, "name": "login.otp"},
                    {"page": 6, "selector": "#who"}]
        try:
            await derive(fill_otp)
        except HTTPException as e:
            check("an OTP fill is a correctable 422", e.status_code == 422
                  and "one-time code" in e.detail, e.detail[:80])
        else:
            raise AssertionError("an OTP fill was accepted")

        good = [{"navigation": 0}, {"fill": 2, "name": "login.username"},
                {"fill": 3, "name": "login.password"}, {"human": 4},
                {"click": 5}, {"page": 6, "selector": "#who"}]
        out = await derive(good)
        check("the derivation answers a task and 'pending'",
              out["validation"] == "pending" and out["task_id"], out["validation"])
        account_id = out["account"]["id"]
        task = await session.get(AgentTask, out["task_id"])
        args = json.loads(task.args)
        check("a fresh replay is queued: browser_replay, force_fresh, no grant",
              task.kind == "browser_replay" and args.get("force_fresh") is True,
              args)
        check("...named by the recording it validates",
              args.get("recording_id") == job_id)
        check("...and args holds no value and no step",
              not any(w in task.args.lower() for w in
                      ("Synthetic-Passw0rd-9", "selector", "otp", "135790")),
              task.args)
        account = await session.get(TestAccount, account_id)
        check("the account is a signin, unvalidated, verifying certificates",
               account.kind == "signin" and account.state == "unrecorded"
               and account.allow_invalid_tls is False, account.state)
        check("the pending candidate is separate from active validation and values",
              out["account"]["validation"] == "none" and out["account"]["candidate_validation"] == "pending"
              and out["account"]["candidate_task_id"] == task.id and not out["account"]["repeatable"]
              and account.flow is None and await credaccounts.secret_names(session, account_id) == [])
        check("the proposed values are encrypted under the candidate task",
              account.candidate_sealed and PASSWORD.encode() not in account.candidate_sealed
              and credseal.open_candidate(account, task.id)["values"]["login.password"]["value"] == PASSWORD)
        # The refused OTP derivation above could not have created an
        # account: the ONLY account is the one the good flow just made.
        check("only the accepted derivation created an account",
              await session.scalar(select(func.count()).select_from(TestAccount)) == 1)

        await session.refresh(job)
        check("the recording row links its validation task",
              job.replay_task_id == task.id)
        from app.credaccounts import recording_out
        check("...and reports it as pending",
              recording_out(job, account, task)["validation"] == "pending")

        print("\n== the plan is fresh, and carries the TLS setting ==")
        await claim(task.id)
        plan = await replay_plan(task.id, Bare(), ghost, session)
        check("force_fresh reaches the Ghost in the plan",
              plan["force_fresh"] is True)
        check("...with no grant even though a session may exist",
              plan["grant"] is None)
        check("...and verification on by default",
              plan["allow_invalid_tls"] is False)
        check("the plan's steps are the derived ones",
              [s["kind"] for s in plan["steps"]] ==
              ["goto", "fill", "fill", "human", "click", "wait", "goto", "check"],
               [s["kind"] for s in plan["steps"]])
        check("a sealed step can read the staged password without an active value row",
              (await replay_step(task.id, 2, Bare(), ghost, session))["value"] == PASSWORD)
        await credaccounts.set_allow_invalid_tls(session, project, user, account,
                                                 allow_invalid_tls=True)
        await session.commit()
        plan = await replay_plan(task.id, Bare(), ghost, session)
        check("turning verification off is in the next plan",
              plan["allow_invalid_tls"] is True)
        await credaccounts.set_allow_invalid_tls(session, project, user, account,
                                                 allow_invalid_tls=False)
        await session.commit()
        check("...and turning it back on is too",
              (await replay_plan(task.id, Bare(), ghost, session))["allow_invalid_tls"] is False)
        try:
            await credaccounts.set_allow_invalid_tls(session, project, user, account,
                                                     allow_invalid_tls="yes")
        except credaccounts.Refused as e:
            check("a non-boolean TLS setting is refused", e.status == 422)
        check("the TLS change is audited",
              await session.scalar(select(func.count()).select_from(AuditEvent)
                                    .where(AuditEvent.action == "testaccount.tls")) >= 2)
        mfa = await browser_session(task.id, file_body({**AUTH_FACTS, "mfa": True}), Bare(), ghost, session)
        await complete(task.id)
        check("an MFA result cannot install the first sign-in, even if task output says authenticated",
              mfa == {"state": "unknown", "session_id": None} and account.flow is None
              and not account.candidate_sealed and await credaccounts.secret_names(session, account_id) == []
              and recording_out(job, account, task)["validation"] == "unknown")

        print("\n== a signup records its account but is never blessed as a sign-in ==")
        started = await start({"origin": ORIGIN, "kind": "signup"})
        # `start_recording` commits in this session; re-read what the save
        # will touch afterwards, the order a socket gets for free.
        await session.refresh(project)
        await session.refresh(user)
        signup_job = await session.get(BrowserJob, started["job"],
                                       populate_existing=True)
        state2 = livedrive._State(job=signup_job, project=project, user=user,
                                  session=session)
        ws2 = Socket()
        for line in trace_lines(otp=False):
            await livedrive._on_browser(ws2, state2, line)
        # A signup recording saves its trace with the account (`_save`);
        # this is the same seal, ahead of the derivation attempt below.
        await credaccounts.save_trace(session, signup_job, events=state2.trace,
                                      facts=state2.trace_facts,
                                      cookies=state2.trace_cookies)
        await session.commit()
        state2.steps = [{"kind": "goto", "url": f"{ORIGIN}/register"},
                        {"kind": "fill", "selector": "#email", "secret": "signup.email"},
                        {"kind": "fill", "selector": "#pass", "secret": "signup.password"},
                        {"kind": "check", "expect": "authenticated", "selector": "#who"}]
        state2.origins = [ORIGIN]
        state2.values = {"signup.email": {"value": "falcon@acme.example", "origin": "minted"},
                         "signup.password": {"value": "minted-synthetic", "origin": "minted"}}
        save = {"t": "save", "kind": "signup", "label": "falcon signup"}
        await livedrive._on_frame(ws2, state2, save)
        check("the signup saves and answers `saved`", ws2.last("saved") is not None,
              ws2.frames[-1])
        saved = ws2.last("saved")
        check("...with recording_id and has_trace", saved["recording_id"] == signup_job.id
              and saved["has_trace"] is True, saved)
        signup_account = await session.get(TestAccount, saved["account_id"])
        check("the account is a signup and kept its kind",
               signup_account.kind == "signup")
        await session.refresh(signup_job)
        signup_original = await active_snapshot(session, signup_account.id)
        try:
            await save_signin_flow(signup_job.id, {"steps": SIGNIN_STEPS}, user, project, session)
        except HTTPException as e:
            check("a saved signup trace is refused without staging a sign-in",
                  e.status_code == 409 and "signup" in e.detail and signup_job.replay_task_id is None
                  and signup_account.candidate_task_id is None)
        else:
            raise AssertionError("a signup trace was blessed as a sign-in")
        check("refused signup derivation leaves the original account intact",
              await active_snapshot(session, signup_account.id) == signup_original)
        ws3 = Socket()
        again = livedrive._State(job=signup_job, project=project, user=user,
                                 session=session)
        await livedrive._on_frame(ws3, again, save)
        check("saving the same signup recording again is a correctable 409",
              ws3.last("error") and ws3.last("error").get("status") == 409,
              ws3.frames[-1])
        check("...and creates no second account",
              await session.scalar(select(func.count()).select_from(TestAccount)) == 2)
        try:
            await credaccounts.request_replay(session, project, user, signup_account,
                                              agent=None, actor="recorder")
        except credaccounts.Refused as e:
            check("a signup account is never replayed", e.status == 409
                  and "once" in e.detail, e.detail[:60])

        print("\n== messages and bindings that are not the recording's ==")
        bad = livebrowser.Recording(job_id=1, agent_id=1, project_id=1,
                                    key=b"k" * 32, nonce="n")
        bad._route(json.dumps({"t": "rfb", "data": "not base64!"}).encode() + b"\n")
        check("a malformed rfb line ends the stream rather than decoding garbage",
              bad.inbox.get_nowait() is None)

        print("\n== wire framing: full lines only, no raw fallback ==")
        frame = livebrowser.Recording(job_id=2, agent_id=1, project_id=1,
                                      key=b"k" * 32, nonce="n")
        big = bytes(range(256)) * 256              # 64 KiB, the pump's read size
        line = json.dumps({"t": "rfb", "data": base64.b64encode(big).decode()},
                          separators=(",", ":")).encode() + b"\n"
        check("a 64 KiB RFB chunk is a single line over 85 KiB",
              len(line) > 85 * 1024, len(line))
        for i in range(0, len(line), 7919):        # arbitrary chunking
            frame._route(line[i:i + 7919])
        check("a split RFB frame is reassembled and decodes to the same bytes",
              frame.rfb_in.get_nowait() == big)
        two = (json.dumps({"t": "trace", "event": {"kind": "click", "ts": 1,
                                                   "url": ORIGIN, "selector": "#a"}},
                          separators=(",", ":")).encode() + b"\n"
               + json.dumps({"t": "rfb", "data": base64.b64encode(b"RFB 003.008\n").decode()},
                            separators=(",", ":")).encode() + b"\n")
        frame._route(two[:40])
        frame._route(two[40:])
        check("two lines in one chunk go to the two channels",
              b'"click"' in frame.inbox.get_nowait()
              and frame.rfb_in.get_nowait() == b"RFB 003.008\n")
        frame._route(b"RFB 003.008\n")            # a raw banner, not JSON
        check("a raw RFB banner with no JSON envelope ends the stream",
              frame.inbox.get_nowait() is None)

        print("\n== native finish, then save, as the dialog sends them ==")
        started = await start({"origin": ORIGIN, "kind": "signin"})
        nj = await session.get(BrowserJob, started["job"])
        livebrowser.live.open(nj.id, ghost_id, pr_id, key=b"k" * 32, nonce="nn",
                              origin=ORIGIN)
        nstate = livedrive._State(job=nj, project=project, user=user, session=session)
        nws = Socket()
        for line in trace_lines(otp=False, login_url=PRIVATE_LOGIN):
            await livedrive._on_browser(nws, nstate, line)
        written = []

        async def record_write(data):
            written.append(bytes(data))
        test_tunnel = livebrowser.live.tunnel_up(ghost_id, record_write)
        livebrowser.live.bind(test_tunnel, 21, nj.id)
        await livedrive._on_frame(nws, nstate, {"t": "finish"})
        check("finish does NOT end the control socket", nstate.done is False)
        check("finish tells the Ghost to close its browser",
              any(agentcrypto.unseal(b"k" * 32, proxytunnel.decode(w).payload.decode(),
                                     livebrowser.live.get(nj.id).binding("req", i))
                  == b'{"a":"finish"}\n' for i, w in enumerate(written)))
        check("finish is acknowledged with what to do next",
              nws.last("finish_ack") is not None, nws.frames[-1])
        check("finish alone seals nothing yet", nstate.trace_ended is True)
        # The dialog then sends `save` in the SAME session, immediately.
        await livedrive._on_frame(nws, nstate, {"t": "save", "kind": "signin",
                                                "label": "native account"})
        saved = nws.last("saved")
        check("save after finish stores the recording", saved is not None,
              nws.frames[-1])
        check("...with recording_id and has_trace",
              saved and saved["recording_id"] == nj.id and saved["has_trace"] is True)
        # `_save` commits in the recorder's own session; read the result
        # the way a client does, from a fresh one.
        async with SessionLocal() as fresh:
            nj = await fresh.get(BrowserJob, nj.id)
            native = await fresh.get(TestAccount, saved["account_id"])
            nj_trace = (nj.trace_sealed, nj.trace_events)
            native_flow, native_state = native.flow, native.state
            native_checked, native_tls = native.checked_at, native.allow_invalid_tls
        check("...but the trace IS on its recording",
              nj_trace[0] is not None and nj_trace[1] == 6, nj_trace[1])
        check("the recording's TLS setting reached the account",
              native_tls is False)
        native_id = saved["account_id"]
        check("the native account has no active flow until validation succeeds",
              native_flow is None, native_flow)
        check("the recorded trace is not authentication proof",
              native_state == "unrecorded" and native_checked is None, native_state)
        native = await session.get(TestAccount, native_id, populate_existing=True)
        try:
            await credaccounts.request_replay(session, project, user, native,
                                              agent=None, actor="recorder")
        except credaccounts.Refused as e:
            check("an underived account cannot be replayed", e.status == 409
                  and "no runnable sign-in flow" in e.detail, e.detail[:60])
        derived = await save_signin_flow(nj.id, {"steps": SIGNIN_STEPS}, user, project, session)
        candidate_id = derived["task_id"]
        check("explicit steps use the linked account and keep its flow inactive during validation",
              derived["account"]["id"] == native_id and derived["account"]["label"] == "native account"
              and derived["account"]["recorded"] and not derived["account"]["repeatable"]
              and derived["account"]["candidate_task_id"] == candidate_id
              and derived["account"]["candidate_validation"] == "pending")
        candidate_task = await claim(candidate_id)
        sealed_plan = await replay_plan(candidate_id, Bare(), ghost, session)
        check("validation task arguments expose only the origin, while the sealed plan retains the login URL",
              json.loads(candidate_task.args)["url"] == ORIGIN
              and "synthetic-private-login" not in candidate_task.args
              and "synthetic-query-value" not in candidate_task.args
              and sealed_plan["steps"][0]["url"] == PRIVATE_LOGIN)
        unsealed = type("Unsealed", (), {"state": type("State", (), {"sealed_body": False})()})()
        try:
            await browser_session(candidate_id, file_body(), unsealed, ghost, session)
        except HTTPException as e:
            check("the first sign-in cannot be promoted on an unsealed request", e.status_code == 403)
        else:
            raise AssertionError("an unsealed replay filed authentication proof")
        result = await browser_session(candidate_id, file_body(), Bare(), ghost, session)
        await complete(candidate_id)
        view = await credaccounts.account_view(session, native)
        check("a sealed authenticated result activates the first sign-in and its session",
              result["state"] == "authenticated" and result["session_id"] is not None
              and view["validation"] == "passed" and view["validation_task_id"] == candidate_id
              and view["candidate_validation"] == "passed" and view["repeatable"] and view["can_renew"]
              and native.candidate_sealed is None and json.loads(native.flow)["validation_task_id"] == candidate_id)
        password = (await session.scalars(select(TestAccountSecret).where(
            TestAccountSecret.account_id == native_id, TestAccountSecret.name == "login.password"))).one()
        held = await session.get(TestSession, result["session_id"])
        check("promotion installs the original sealed password and a fresh sealed cookie jar",
              PASSWORD.encode() not in password.sealed and credseal.open_value(password) == PASSWORD
              and b"synthetic-fresh-session" not in held.sealed and credseal.open_session(held) == COOKIE_JAR)

        print("\n== rejected replacement candidates preserve the working sign-in ==")
        active = await active_snapshot(session, native_id)
        replacement_job = await replacement_recording(native_id)
        parallel_job = await replacement_recording(native_id)
        stale_id = candidate_id
        for name, facts, cookies, state, verdict in (
                ("failed", {**AUTH_FACTS, "status": 401}, COOKIE_JAR, "not_authenticated", "failed"),
                ("unknown without a cookie jar", AUTH_FACTS, [], "unknown", "unknown"),
                ("MFA", {**AUTH_FACTS, "mfa": True}, COOKIE_JAR, "unknown", "unknown")):
            staged = await save_signin_flow(replacement_job.id, {"steps": SIGNIN_STEPS,
                                           "label": "replacement label"}, user, project, session)
            next_id = staged["task_id"]
            check(f"{name}: the working and proposed validations are separately visible",
                  staged["account"]["validation"] == "passed"
                  and staged["account"]["validation_task_id"] == candidate_id
                  and staged["account"]["candidate_validation"] == "pending"
                  and staged["account"]["candidate_task_id"] == next_id
                  and await active_snapshot(session, native_id) == active)
            try:
                await save_signin_flow(parallel_job.id, {"steps": SIGNIN_STEPS}, user, project, session)
            except HTTPException as e:
                check(f"{name}: overlapping prepare for another recording of the same account is refused",
                      e.status_code == 409 and parallel_job.replay_task_id is None)
            else:
                raise AssertionError("an overlapping sign-in candidate was queued")
            try:
                await browser_session(stale_id, file_body(), Bare(), ghost, session)
            except HTTPException as e:
                check(f"{name}: an old replay cannot file against the new candidate", e.status_code == 409)
            else:
                raise AssertionError("a stale replay filed against a replacement candidate")
            await claim(next_id)
            next_plan = await replay_plan(next_id, Bare(), ghost, session)
            check(f"{name}: replacement uses staged values in a fresh browser without the held session",
                  next_plan["force_fresh"] and next_plan["grant"] is None
                  and (await replay_step(next_id, 2, Bare(), ghost, session))["value"] == REPLACEMENT)
            rejected = await browser_session(next_id, file_body(facts, cookies), Bare(), ghost, session)
            try:
                await browser_session(next_id, file_body(), Bare(), ghost, session)
            except HTTPException as e:
                check(f"{name}: a decided candidate cannot file again even before completion", e.status_code == 409)
            else:
                raise AssertionError("an already decided candidate filed a second verdict")
            await complete(next_id)
            view = await credaccounts.account_view(session, native)
            check(f"{name}: rejection clears staging and leaves the active flow, values and session unchanged",
                  rejected == {"state": state, "session_id": None}
                  and view["validation"] == "passed" and view["candidate_validation"] == verdict
                  and view["candidate_task_id"] == next_id and view["can_renew"]
                  and native.candidate_sealed is None and await active_snapshot(session, native_id) == active
                  and recording_out(replacement_job, native, await credaccounts.recording_validation(
                      session, replacement_job))["validation"] == verdict)
            stale_id = next_id

        renewal = await renew_session(native_id, agent_id=ghost_id, visit_path=None,
                                      user=user, pr=project, session=session)
        renewal_id = renewal["task_id"]
        renewal_task = await claim(renewal_id)
        renewal_plan = await replay_plan(renewal_id, Bare(), ghost, session)
        renewal_audit = await session.scalar(select(AuditEvent.detail).where(
            AuditEvent.project_code == project.code, AuditEvent.action == "testaccount.renew",
            AuditEvent.detail.contains(f"replay {renewal_id} ")))
        check("renewal task arguments and audit omit the login path and query",
              json.loads(renewal_task.args)["url"] == ORIGIN
              and renewal_audit is not None
              and all(marker not in text for marker in ("synthetic-private-login", "synthetic-query-value")
                      for text in (renewal_task.args, renewal_audit))
              and renewal_plan["steps"][0]["url"] == PRIVATE_LOGIN)
        grant = await browser_session(renewal_id, {"action": "redeem", "handle": renewal_plan["grant"]},
                                      Bare(), ghost, session)
        check("renew uses the last working flow and values and can redeem its preserved session",
              not renewal_plan["force_fresh"] and grant["cookies"] == COOKIE_JAR
              and renewal_plan["steps"] == credsession.Flow.from_dict(native.flow).steps
              and (await replay_step(renewal_id, 2, Bare(), ghost, session))["value"] == PASSWORD)
        await complete(renewal_id)

        signup_signin = await replacement_recording(signup_account.id)
        staged = await save_signin_flow(signup_signin.id, {"steps": SIGNIN_STEPS}, user, project, session)
        failed_id = staged["task_id"]
        await claim(failed_id)
        await complete(failed_id, status="failed")
        view = await credaccounts.account_view(session, signup_account)
        check("a failed sign-in validation on a signup account preserves the spent signup",
              view["kind"] == "signup" and view["candidate_validation"] == "unknown"
              and not view["can_renew"] and signup_account.candidate_sealed is None
              and await active_snapshot(session, signup_account.id) == signup_original)

        print("\n== stop (or a dropped socket) stores nothing ==")
        started = await start({"origin": ORIGIN, "kind": "signup"})
        cj = await session.get(BrowserJob, started["job"])
        livebrowser.live.open(cj.id, ghost_id, pr_id, key=b"k" * 32, nonce="nc",
                              origin=ORIGIN)
        livebrowser.live.bind(test_tunnel, 22, cj.id)
        cstate = livedrive._State(job=cj, project=project, user=user, session=session)
        cws = Socket()
        for line in trace_lines(otp=False):
            await livedrive._on_browser(cws, cstate, line)
        await livedrive._on_frame(cws, cstate, {"t": "stop"})
        check("stop ends the socket with `bye`", cstate.done is True
              and cws.last("bye") is not None)
        livebrowser.live.close(cj.id)
        await livedrive._finish(cstate)
        await session.refresh(cj)
        check("a stopped recording stores no trace", cj.trace_sealed is None,
              cj.trace_sealed)
        check("...nothing else remembered it either",
              not livebrowser.live._by_job or cj.id not in livebrowser.live._by_job)
        check("...and is cancelled, not saved",
              cj.state == "cancelled" and cj.account_id is None, cj.state)

        print("\n== a save with no trace_end is refused, not stored ==")
        await session.refresh(project)
        await session.refresh(user)
        started = await start({"origin": ORIGIN, "kind": "signin"})
        await session.refresh(project)
        await session.refresh(user)
        ij = await session.get(BrowserJob, started["job"], populate_existing=True)
        livebrowser.live.open(ij.id, ghost_id, pr_id, key=b"k" * 32, nonce="ni",
                              origin=ORIGIN)
        livebrowser.live.bind(test_tunnel, 23, ij.id)
        istate = livedrive._State(job=ij, project=project, user=user,
                                  session=session)
        iws = Socket()
        # Trace events but no trace_end, and a short grace so this does not
        # wait the production 15s.
        for line in trace_lines(otp=False)[:-1]:
            await livedrive._on_browser(iws, istate, line)
        was = livedrive.TRACE_END_GRACE
        livedrive.TRACE_END_GRACE = 0.4
        try:
            istate.finishing = True
            await livedrive._on_frame(iws, istate, {"t": "save",
                                                    "label": "half a recording"})
        finally:
            livedrive.TRACE_END_GRACE = was
        err = iws.last("error")
        check("the save is refused with a correctable 409", err is not None
              and err.get("status") == 409 and "trace end" in err.get("detail", ""),
              err)
        check("...the socket stays open for a retry", istate.done is False)
        await session.refresh(ij)
        check("...and nothing was stored",
              ij.trace_sealed is None and ij.account_id is None,
              (ij.trace_sealed, ij.account_id))
        check("...no account was created for it",
              await session.scalar(select(func.count()).select_from(TestAccount)
                                   .where(TestAccount.label == "half a recording")) == 0)
        empty = livedrive._State(job=ij, project=project, user=user, session=session)
        await livedrive._on_browser(iws, empty, {"t": "trace_end", "facts": {}, "cookies": []})
        await livedrive._on_frame(iws, empty, {"t": "save", "label": "empty recording"})
        check("trace_end without events is a correctable refusal",
              iws.last("error").get("status") == 422 and not empty.done)
        check("an empty recording stores neither account nor trace",
              ij.account_id is None and ij.trace_sealed is None)
        livebrowser.live.close(ij.id)

        print("\n== listing and reading recordings ==")
        listed = await credaccounts.list_recordings(session, pr_id)
        ids = [r["id"] for r in listed["items"]]
        check("every recording is listed, newest first (nothing filtered out)",
              ids == sorted(ids, reverse=True) and set(ids) >= {job_id, job_off, signup_job.id}, ids)
        meta = next(r for r in listed["items"] if r["id"] == job_id)
        check("a listing says what it holds without the trace",
              "trace" not in meta and meta["trace_events"] == 7
              and meta["has_trace"] is True)
        await session.refresh(project)
        await session.refresh(user)
        try:
            _j, _d = await credaccounts.get_recording(session, project, job_id, actor="x")
        except credaccounts.Refused as e:
            raise AssertionError(f"a user could not read its own trace: {e.detail}") from e
        try:
            await credaccounts.get_recording(session, project, 999999, actor="x")
        except credaccounts.Refused as e:
            check("an unknown recording is a 404", e.status == 404)
        await session.commit()

        print("\n== terminal attempts erase staging without affecting the working sign-in ==")

        async def stage_cleanup_attempt():
            staged = await save_signin_flow(replacement_job.id, {"steps": SIGNIN_STEPS}, user, project, session)
            await session.refresh(native)
            check("the attempt starts with an encrypted candidate", bool(native.candidate_sealed))
            return staged["task_id"]

        async def check_terminal_attempt(label, task_id, statuses):
            async with SessionLocal() as fresh:
                stopped = await fresh.get(AgentTask, task_id)
                account = await fresh.get(TestAccount, native_id)
                check(f"{label}: the terminal task erases the candidate envelope, retaining the working sign-in",
                      stopped is not None and stopped.status in statuses
                      and account.candidate_task_id == task_id
                      and (account.candidate_sealed, account.candidate_nonce, account.candidate_key_version)
                      == (None, None, None) and await active_snapshot(fresh, native_id) == active)
                former_holder = await fresh.get(Agent, ghost_id)
                try:
                    await browser_session(task_id, file_body(), Bare(), former_holder, fresh)
                except HTTPException as e:
                    check(f"{label}: the terminal replay cannot file late proof", e.status_code in (403, 404, 409))
                else:
                    raise AssertionError(f"{label}: terminal replay filed authentication proof")

        queued_id = await stage_cleanup_attempt()
        cancelled = await cancel_task_post(queued_id, pr=project, user=user, session=session)
        check("queued cancellation never dispatched the attempt", cancelled["was"] == "queued")
        await check_terminal_attempt("queued cancellation", queued_id, {"cancelled"})

        expired_id = await stage_cleanup_attempt()
        expiring = await claim(expired_id)
        cancelled = await cancel_task_post(expired_id, pr=project, user=user, session=session)
        check("running cancellation first waits for the Ghost", cancelled["state"] == "cancelling")
        expiring.cancel_requested_at = datetime.now(UTC) - CANCEL_ACK_GRACE - timedelta(seconds=1)
        await session.commit()
        await list_project_tasks(Response(), limit=100, pr=project, user=user,
                                 session=session)
        await check_terminal_attempt("cancellation grace expiry", expired_id, {"cancelled"})

        disabled_id = await stage_cleanup_attempt()
        await claim(disabled_id)
        await kill_agent(ghost_id, pr=project, user=user, session=session)
        check("killing the Ghost disables its identity", ghost.status == "disabled")
        await check_terminal_attempt("Ghost disable", disabled_id, {"failed", "cancelled"})

        print("\n== deleting an account purges its recording ciphertext ==")
        linked_rows = (await session.scalars(select(BrowserJob).where(
            BrowserJob.account_id == native_id, BrowserJob.trace_sealed.is_not(None)))).all()
        linked_ids = [row.id for row in linked_rows]
        check("deletion fixture has multiple linked traces", set(linked_ids) >= {nj.id, replacement_job.id, parallel_job.id})
        await delete_account(native_id, user=user, pr=project, session=session)
        async with SessionLocal() as fresh:
            check("the account is gone", await fresh.get(TestAccount, native_id) is None)
            for recording_id in linked_ids:
                row = await fresh.get(BrowserJob, recording_id)
                check("deleted account's recording ciphertext and envelope are gone", row is None or
                      (row.trace_sealed, row.trace_nonce, row.trace_key_version) == (None, None, None))
                # The route rolls back on a refusal; load its dependencies again for each request.
                try:
                    await get_recording(recording_id, Response(), await fresh.get(User, user_id),
                                        await fresh.get(Project, pr_id), fresh)
                except HTTPException as e:
                    check("deleted account's recording is no longer readable", e.status_code == 404)
                else:
                    raise AssertionError("a deleted account's recording still exposed its trace")
            unrelated = await get_recording(job_id, Response(), await fresh.get(User, user_id),
                                            await fresh.get(Project, pr_id), fresh)
            check("deletion keeps an unrelated account's trace readable", unrelated["has_trace"])

        livebrowser.live.close(job_id)
        livebrowser.live.close(signup_job.id)


asyncio.run(main())
print(f"\n{passed} passed, 0 failed")
