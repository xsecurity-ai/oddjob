"""The live-browser socket: what the record dialog talks to.

A recording is not one request. The operator is looking at a page, clicking
in it, and will be asked for an MFA code part way through; there is a
browser on a Ghost and a job row saying who is driving. That is a
conversation, so this is a WebSocket -- one per recording, closed when the
job ends.

# Who does what

    the dialog  ──POST /record──▶  job row + owner token   (routers/accounts.py)
                ──WS  /api/credentials/live──▶  this file
                                                │
                                                │ the heartbeat carries
                                                │ {stream: job id, origin}
                                                ▼
                                          the Ghost opens Chromium, announces
                                          the stream on its shell tunnel
                                                │
    this file ◀── app/livebrowser.py ◀── DATA frames ◀──┘

So the browser is opened by the GHOST when the server says so, and this
socket is only ever the operator's end of it. That is why nothing here
needs a proxy stream of its own: the relay and the browser are already
established before the first page frame arrives, and the dialog's job is
to forward clicks and keystrokes and to show what comes back.

The ASGI middleware intercepts the WebSocket path before the HTTP-only
middleware stack. Like the other tunnel hubs, the relay is process-local:
the operator and the Ghost must connect to the same server process.

The initial frame is `auth` with the job owner token. The server then
sends `hello` (job, origin, kind, and the desktop socket's path),
`desktop_ready` when the Ghost's Desktop is up, `trace_end` with how many
events were kept, `finish_ack`, and finally `saved` or `bye`. The operator
sends `finish` (stop driving, keep the socket for a `save`), `stop`
(discard) or `save`.

The operator's clicks and keystrokes do NOT travel over this socket any
more: the browser is a real desktop and a person drives it through the
viewer socket (`app/desktopview.py`, raw RFB for noVNC). What the browser
OBSERVED -- navigation, clicks, inputs, HTTP, the page facts -- arrives
here as `trace` lines and is sealed with the recording at `save`. The
`nav`/`act`/`key`/`human`/`mint`/`held` frames are still accepted so an
older dialog keeps working; they record typed steps the legacy way.

A recording that is never saved leaves nothing: the browser is closed by
the Ghost when the job leaves its heartbeat set, this process drops what it
held, and a typed value that was never saved is gone with it.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from datetime import UTC, datetime
from urllib.parse import parse_qs, unquote

from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from starlette.websockets import WebSocket, WebSocketDisconnect

from . import credaccounts, credseal, credsession
from .db import SessionLocal
from .livebrowser import live
from .models import Agent, BrowserJob, Project, TestAccount, TestAccountSecret, User
from .security import COOKIE, ROLE_ORDER, decode_token, effective_role

log = logging.getLogger("oddjob.livedrive")

PATH = "/api/credentials/live"

#: How long the dialog may sit open with no browser before it is told.
#: A Ghost asks for the browser on its next heartbeat, which is normally
#: seconds; past this, "no ghost is picking this up" is the useful answer
#: rather than a dialog that looks alive.
#: How long to wait, after the FIRST page frame, for the Ghost to say the
#: browser is attached. Not a timeout on the whole thing: a recording whose
#: job had to be retargeted (the Ghost it was given went away) waits for
#: the next heartbeat of the next Ghost, and that is normal rather than an
#: error. The dialog gets a hint past this and keeps waiting.
ATTACH_GRACE = 45.0

#: How long a `save` that follows `finish` waits for the Ghost's
#: `trace_end`. An incomplete trace is never saved.
TRACE_END_GRACE = 15.0


def _now() -> datetime:
    return datetime.now(UTC)


def _frame(t: str, **kw) -> str:
    return json.dumps({"t": t, **kw}, separators=(",", ":"))


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class LiveDrive:
    """ASGI middleware that routes exactly one WebSocket path."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "websocket" or scope.get("path") != PATH:
            await self.app(scope, receive, send)
            return
        await _serve(WebSocket(scope, receive, send), scope)


async def _serve(ws: WebSocket, scope) -> None:
    """One recording, from `hello` to `bye`.

    Everything that can refuse happens before the browser is touched:
    signed in, a real user, `user` on the project, a job they own, a token
    that matches, no blob key missing. A refusal closes with 1008 and says
    why in the log as well as the frame -- the frame is rendered and the
    log is what somebody reads tomorrow.
    """
    await ws.accept()
    qs = {
        k: v[0] for k, v in parse_qs((scope.get("query_string") or b"").decode("latin-1")).items()
    }
    project_code = unquote(qs.get("project", "")).strip().upper()
    try:
        opening = await asyncio.wait_for(ws.receive_json(), timeout=10)
        token = str(opening.get("token") or "") if opening.get("t") == "auth" else ""
    except (TimeoutError, ValueError, WebSocketDisconnect, AttributeError):
        await _close(ws, "recording authentication required", 1008)
        return
    try:
        job_id = int(qs.get("job", ""))
    except (TypeError, ValueError):
        job_id = 0

    async with SessionLocal() as session:
        user = await _user(ws, session)
        if user is None:
            await _close(ws, "not signed in", 1008)
            return
        pr = await _project(session, project_code)
        if pr is None:
            await _close(ws, f"no project {project_code!r}", 1008)
            return
        role = await effective_role(session, user, pr.id)
        if role is None or ROLE_ORDER[role] < ROLE_ORDER["user"]:
            await _close(
                ws,
                f"recording a test account needs `user` on "
                f"{pr.code}; you have {role or 'no access'}",
                1008,
            )
            return
        job = await session.get(BrowserJob, job_id)
        if job is None or job.project_id != pr.id or job.closed_at is not None:
            await _close(ws, "no such recording job", 1008)
            return
        if job.requested_by != user.id:
            await _close(ws, "this recording belongs to another operator", 1008)
            return
        if not token or job.owner_token_hash != _hash(token):
            await _close(ws, "wrong owner token for this recording", 1008)
            return
        if job.account_id is not None:
            account = await session.get(TestAccount, job.account_id)
            if (
                account is None
                or account.project_id != pr.id
                or account.origin != job.origin
                or account.retired_at is not None
            ):
                await _close(ws, "this recording has no active account on this origin", 1008)
                return

        from .routers.agents import sealed_key

        ghost = await session.get(Agent, job.agent_id)
        key = await sealed_key(session, ghost) if ghost is not None else None
        if key is None or ghost.project_id != pr.id or ghost.status == "disabled":
            await _close(ws, "the assigned Ghost has no sealed project channel", 1008)
            return
        if live.holds(job.id):
            await _close(ws, "this recording is already being driven", 1008)
            return
        await session.commit()  # Release authentication reads before waiting on the Ghost.
        live.open(job.id, ghost.id, pr.id, key=key, nonce=job.owner_token_hash, origin=job.origin)
        state = _State(job=job, project=pr, user=user, session=session)
        try:
            await ws.send_text(
                _frame(
                    "hello",
                    job=job.id,
                    origin=job.origin,
                    project=pr.code,
                    kind=job.recording_kind or "signup",
                )
            )
            await _loop(ws, state)
        except WebSocketDisconnect:
            pass
        except Exception as e:  # noqa: BLE001
            log.warning("recording %d ended: %s", state.job_id, type(e).__name__)
        finally:
            await _finish(state)


class _State:
    """One socket’s recording, held in memory until an explicit save."""

    def __init__(self, *, job: BrowserJob, project: Project, user: User, session):
        self.job = job
        #: Kept here, not read off `job`, once the save drops the lock.
        self.job_id = job.id
        self.origin = job.origin
        self.recording_kind = job.recording_kind
        self.agent_id = job.agent_id
        self.account_id = job.account_id
        self.project = project
        self.user = user
        self.session = session
        self.steps: list[dict] = []
        self.origins: list[str] = []
        #: `{name: {"value":..,"origin":..}}`, sealed at save and dropped
        #: if the operator never saves.
        self.values: dict[str, dict] = {}
        self.session_facts: dict | None = None
        self.cookies: list[dict] = []
        self.saved: int | None = None
        self.done = False
        self.attached = False
        #: Set once the Ghost's Desktop announced it was up
        #: (`{"t":"desktop_ready"}`), which is what the dialog waits for
        #: before it opens the viewer socket.
        self.desktop_ready = False
        #: The trace seen so far. Kept on the STATE as well as the relay so
        #: `save` can store it even if the relay was torn down (a tunnel
        #: blip) after the events arrived.
        self.trace: list[dict] = []
        self.trace_dropped = 0
        self.trace_facts: dict = {}
        self.trace_cookies: list[dict] = []
        self.trace_ended = False
        self._trace_event = asyncio.Event()
        self.finishing = False
        self.trace_bytes = 0
        # The browser can report `needs` while a save is in progress. Both
        # use this session; its commit must never split a save transaction.
        self.lock = asyncio.Lock()


async def _loop(ws: WebSocket, st: _State) -> None:
    pump = asyncio.create_task(_pump(ws, st))
    attach = asyncio.create_task(_watch_attach(ws, st, pump))
    incoming = asyncio.create_task(ws.receive_text())
    saving = None
    try:
        while not st.done:
            waiting = {incoming}
            if saving is not None:
                waiting.add(saving)
            if not pump.done():
                waiting.add(pump)
            completed, _ = await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
            if saving in completed:
                saving.result()
                saving = None
                if st.done:
                    return
            if incoming not in completed:
                continue
            raw = incoming.result()  # Disconnect cancels an uncommitted save.
            try:
                m = json.loads(raw)
            except ValueError:
                m = None
            if not isinstance(m, dict):
                await ws.send_text(
                    _frame("error", detail="frame must be a JSON object", status=422)
                )
            elif m.get("t") == "stop":
                if saving is not None:
                    saving.cancel()
                    await asyncio.gather(saving, return_exceptions=True)
                    saving = None
                if not st.done:
                    await _on_frame(ws, st, m)
            elif saving is None and not st.done:
                if m.get("t") == "save":
                    saving = asyncio.create_task(_save(ws, st, m))
                else:
                    async with st.lock:
                        await _on_frame(ws, st, m)
            if not st.done:
                incoming = asyncio.create_task(ws.receive_text())
    finally:
        tasks = [incoming, pump, attach]
        if saving is not None:
            tasks.append(saving)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _watch_attach(ws: WebSocket, st: _State, pump: asyncio.Task) -> None:
    """Tell the dialog when the Ghost's browser is actually up.

    The job row is created by the dialog's POST and the browser by the
    Ghost's next heartbeat, so there is a gap where everything looks fine
    and nothing is happening. Past `ATTACH_GRACE` the operator is told
    which ghost to look at, rather than waiting on a page that will never
    arrive.
    """
    deadline = asyncio.get_running_loop().time() + ATTACH_GRACE
    while not st.done and not pump.done():
        if st.attached:
            await ws.send_text(_frame("attached", agent=st.agent_id))
            return
        cur = live.get(st.job_id)
        if cur is not None and cur.stream:
            st.attached = True
            await ws.send_text(_frame("attached", agent=st.agent_id))
            return
        if asyncio.get_running_loop().time() > deadline:
            # A hint, not a failure, and said once. The recording is still
            # live: the job is in the desired set and the next Ghost to
            # beat will open it. Telling the dialog this is an error would
            # end a recording that was about to start -- which is what
            # happened the first time a job was retargeted.
            await ws.send_text(
                _frame(
                    "slow",
                    detail=(
                        "no ghost has opened this browser yet. The "
                        "recording is still waiting: a ghost has to "
                        "be online with its shell tunnel connected. "
                        "Close this dialog to cancel."
                    ),
                )
            )
            return
        await asyncio.sleep(0.5)


async def _pump(ws: WebSocket, st: _State) -> None:
    """Forward what the browser says, and nothing it should not.

    The browser sends a small JSON vocabulary over the tunnel (see
    `ghost/internal/livedriver`). Each line here is either forwarded whole
    -- a screenshot and a URL, no form value -- or added to the draft. A
    frame this server does not recognise is logged and dropped rather than
    forwarded, so a newer agent cannot make the dialog render something
    nobody designed for.
    """
    # The relay is opened by THIS socket, so it exists before the browser
    # does: the Ghost only announces a stream once a heartbeat has told it
    # to, and that heartbeat may lag the dialog by a second. Opening here
    # rather than on the first frame is what makes the first frame
    # likelier to arrive than to be dropped for want of a queue.
    # The selected same-project Ghost, not the first tunnel to claim the job.
    rec = live.get(st.job_id)
    if rec is None:
        return
    pending = b""
    while not st.done:
        chunk = await rec.inbox.get()
        if chunk is None:
            st._trace_event.set()
            async with st.lock:
                if not st.done and not st.finishing:
                    await ws.send_text(_frame("bye", reason="the browser's stream ended"))
                    st.done = True
            return
        pending += chunk
        if len(pending) > 4 * 1024 * 1024:
            async with st.lock:
                if not st.done:
                    await ws.send_text(_frame("error", detail="browser frame exceeded limit"))
                    st.done = True
            return
        lines = pending.split(b"\n")
        pending = lines.pop()
        for line in lines:
            if not line.strip():
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            async with st.lock:
                if st.done:
                    return
                if await _on_browser(ws, st, msg):
                    continue
            log.info("recording %d: dropped unrecognized agent frame", st.job_id)


async def _on_browser(ws: WebSocket, st: _State, msg: dict) -> bool:
    """One line from the browser. -> whether it was handled."""
    t = msg.get("t")
    if t == "desktop_ready":
        st.desktop_ready = True
        await ws.send_text(_frame("desktop_ready", viewer="desktop"))
        return True
    if t == "trace":
        before = len(st.trace)
        await _collect_trace(st, msg)
        count = len(st.trace)
        if count > before and (count == 1 or count % 25 == 0):
            await ws.send_text(_frame("trace", events=count, dropped=st.trace_dropped))
        return True
    if t == "trace_end":
        await _collect_trace(st, msg)
        await ws.send_text(_frame("trace_end", events=len(st.trace), dropped=st.trace_dropped))
        return True
    if t == "error":
        # The Ghost refusing or failing something. Rendered to the operator
        # as the sentence it is, and NOT kept: it is a diagnosis, not a
        # step, and a flow built from it would be a flow with a made-up
        # step in it.
        await ws.send_text(
            _frame("error", detail=msg.get("detail") or "the browser reported an error")
        )
        return True
    if st.desktop_ready:
        return False
    if t == "page":
        await ws.send_text(
            _frame(
                "page",
                url=msg.get("url"),
                title=msg.get("title"),
                status=msg.get("status"),
                screenshot=msg.get("screenshot"),
            )
        )
        return True
    if t == "session":
        facts = credsession.AuthFacts.from_dict(msg.get("facts"))
        state, _ = credsession.judge(facts)
        cookies = msg.get("cookies")
        if (
            facts.origin == st.job.origin
            and state == credsession.STATE_AUTHENTICATED
            and isinstance(cookies, list)
            and 0 < len(cookies) <= 100
        ):
            st.session_facts, st.cookies = msg["facts"], cookies
        return True
    if t == "step":
        _append_step(st, msg.get("step") or {})
        await ws.send_text(_frame("draft", **await _draft(st)))
        return True
    if t == "needs":
        why = msg.get("why")
        st.job.state = "needs_human"
        note = {
            "mfa": "The application is asking for a one-time code. Type it "
            "below: it goes straight into the page and is never "
            "shown to the model.",
            "failed": "The flow did not reach a signed-in page. You can "
            "drive the page yourself and carry on, or stop and "
            "record again.",
        }.get(why, "The browser needs you.")
        st.job.note = note
        await st.session.commit()
        await ws.send_text(_frame("needs", why=why, detail=st.job.note))
        return True
    if t == "need_selector":
        # An interaction the recorder would not name. The operator is
        # told WHICH one, because a silently unrecorded click is a
        # click their replay will not make.
        await ws.send_text(
            _frame("dropped", detail=msg.get("detail") or "an interaction could not be recorded")
        )
        return True
    if t == "bye":
        st.done = True
        await ws.send_text(_frame("bye", reason=msg.get("why")))
        return True
    return False


async def _collect_trace(st: _State, msg: dict) -> None:
    from . import recordertrace

    if st.trace_ended:
        return
    if msg.get("t") == "trace":
        event = recordertrace.event(msg.get("event"), origin=st.origin)
        if event is None:
            return
        size = recordertrace.size(event) + 1
        if (
            len(st.trace) >= recordertrace.MAX_EVENTS
            or st.trace_bytes + size > recordertrace.MAX_BYTES // 2
        ):
            st.trace_dropped += 1
            return
        st.trace.append(event)
        st.trace_bytes += size
        return
    st.trace_facts = recordertrace.facts(msg.get("facts"))
    cookies = msg.get("cookies")
    if (
        isinstance(cookies, list)
        and len(cookies) <= 100
        and recordertrace.size({"cookies": cookies}) <= recordertrace.MAX_BYTES // 4
    ):
        st.trace_cookies = cookies
    st.trace_ended = True
    st._trace_event.set()


def _append_step(st: _State, step: dict) -> None:
    """Add one step the browser produced, refusing one that is not a step.

    The recorder only ever emits `credsession`'s vocabulary, and this
    checks it against the same rules a stored flow is, so a flow can never
    be built out of a step the replay would silently skip.
    """
    try:
        credsession.validate_step(step, len(st.steps) + 1)
    except credsession.FlowError:
        log.info("recording %d: invalid browser step", st.job.id)
        return
    if step.get("kind") == "goto":
        o = credsession.origin_of(str(step.get("url") or ""))
        if o and o not in st.origins:
            st.origins.append(o)
    st.steps.append(step)


async def _draft(st: _State) -> dict:
    # Drafts and page contents remain in memory until an explicit save.
    need = [n for n in _needed(st.steps) if not st.values.get(n, {}).get("value")]
    return {
        "steps": list(st.steps),
        "origins": list(st.origins),
        "need": need,
        "have": sorted(k for k, v in st.values.items() if v.get("value")),
    }


def _needed(steps: list[dict]) -> list[str]:
    out: list[str] = []
    for s in steps:
        for n in credsession.placeholders(s):
            if n not in out:
                out.append(n)
    return out


async def _on_frame(ws: WebSocket, st: _State, m: dict) -> None:
    """One frame from the operator's dialog."""
    t = m.get("t")
    if t == "stop":
        st.done = True
        await live.write(st.job_id, b'{"a":"stop"}\n')
        await ws.send_text(_frame("bye", reason="stopped"))
        return
    if t == "finish":
        if not st.finishing:
            st.finishing = True
            if not await live.write(st.job_id, b'{"a":"finish"}\n') and not st.trace_ended:
                st.finishing = False
                await ws.send_text(
                    _frame("error", detail="the browser is not connected", status=409)
                )
                return
        await ws.send_text(_frame("finish_ack"))
        return
    if t == "save":
        await _save(ws, st, m)
        return
    if st.desktop_ready:
        await ws.send_text(
            _frame("error", detail="use the desktop to drive this browser", status=422)
        )
        return
    if t in ("mint", "held"):
        name = str(m.get("name") or "")
        if not credsession.name_ok(name):
            await ws.send_text(_frame("error", detail="choose a value name first"))
            return
        if t == "mint":
            spec = {"value": credsession.mint(), "origin": credsession.ORIGIN_MINTED}
        else:
            if st.account_id is None:
                await ws.send_text(
                    _frame("error", detail="this recording has no existing account", status=409)
                )
                return
            # Retiring an account after the socket opens must revoke future
            # fills too. Hold its row lock until the Ghost is sent the value.
            account = await st.session.get(
                TestAccount, st.account_id, with_for_update=True, populate_existing=True
            )
            if (
                account is None
                or account.project_id != st.project.id
                or account.origin != st.job.origin
                or account.retired_at is not None
            ):
                await st.session.commit()
                await ws.send_text(
                    _frame(
                        "error",
                        detail="this recording has no active account on this origin",
                        status=409,
                    )
                )
                return
            row = (
                await st.session.execute(
                    select(TestAccountSecret).where(
                        TestAccountSecret.account_id == st.account_id,
                        TestAccountSecret.name == name,
                    )
                )
            ).scalar_one_or_none()
            if row is None:
                await st.session.commit()
                await ws.send_text(_frame("error", detail="no held value by that name", status=404))
                return
            try:
                spec = {"value": credseal.open_value(row), "origin": row.origin}
            except credseal.SealedStoreError as e:
                await st.session.commit()
                await ws.send_text(_frame("error", detail=str(e), status=409))
                return
        st.values[name] = spec
        action = {"a": "human", "text": spec["value"], "name": name}
        sent = await live.write(st.job_id, (json.dumps(action) + "\n").encode())
        if t == "held":
            await st.session.commit()
        if not sent:
            await ws.send_text(_frame("error", detail="the browser is not connected"))
        return
    action: dict = {}
    if t in ("act", "mark"):
        action = {"a": t, "action": m.get("action"), "x": m.get("x"), "y": m.get("y")}
    elif t == "key":
        action = {"a": "key", "keys": m.get("keys")}
    elif t == "nav":
        from urllib.parse import urlsplit

        url = str(m.get("url") or "")
        if (
            credsession.origin_of(url) != st.job.origin
            or urlsplit(url).query
            or urlsplit(url).fragment
        ):
            await ws.send_text(
                _frame(
                    "error",
                    detail="navigation must stay on the account origin and omit query or fragment",
                )
            )
            return
        action = {"a": "nav", "url": url}
    elif t == "human":
        # The one frame carrying a value the operator typed. It is
        # forwarded to the page and -- if this is a field the flow needs
        # -- kept in memory for `save`. Never echoed back.
        if not isinstance(m.get("text"), str):
            return
        if m.get("name") and credsession.name_ok(str(m["name"])):
            st.values[str(m["name"])] = {"value": m["text"], "origin": credsession.ORIGIN_SUPPLIED}
        action = {"a": "human", "text": m["text"], "name": m.get("name") or ""}
    else:
        await ws.send_text(_frame("error", detail=f"unknown frame {t!r}"))
        return
    if not await live.write(st.job.id, (json.dumps(action) + "\n").encode()):
        await ws.send_text(
            _frame(
                "error",
                status=409,
                detail="the browser is not connected -- the ghost's tunnel may "
                "have dropped. Nothing was sent.",
            )
        )


async def _save(ws: WebSocket, st: _State, m: dict) -> None:
    native = st.desktop_ready or (st.recording_kind is not None and not st.steps)
    if native and not st.trace_ended and st.finishing:
        try:
            await asyncio.wait_for(st._trace_event.wait(), TRACE_END_GRACE)
        except TimeoutError:
            pass
    async with st.lock:
        if st.done:
            return
        await _persist(ws, st, m, native=native)


async def _persist(ws: WebSocket, st: _State, m: dict, *, native: bool) -> None:
    try:
        job = await st.session.get(
            BrowserJob, st.job_id, with_for_update=True, populate_existing=True
        )
        if job is None or job.closed_at is not None or job.state == "done":
            raise credaccounts.Refused(409, "this recording has already been saved or ended")
        st.job = job
        st.project = await st.session.get(Project, job.project_id, populate_existing=True)
        st.user = await st.session.get(User, job.requested_by, populate_existing=True)
        account_id = job.account_id
        if account_id != st.account_id:
            raise credaccounts.Refused(
                409, "the account selected for this recording is no longer available"
            )
        if (
            "account_id" in m
            and credaccounts.recording_id(m["account_id"], "account_id") != account_id
        ):
            raise credaccounts.Refused(409, "the recording account was selected when it opened")
        kind = job.recording_kind or m.get("kind", "signup")
        if job.recording_kind and m.get("kind", kind) != kind:
            raise credaccounts.Refused(409, "the recording kind was selected when it opened")
        args = {
            "label": m.get("label", "") or job.note or "",
            "origin": job.origin,
            "kind": kind,
            "target_id": m.get("target_id"),
            "account_id": account_id,
            "allow_invalid_tls": bool(job.allow_invalid_tls),
        }
        if native:
            if not st.trace_ended:
                raise credaccounts.Refused(
                    409,
                    "the browser has not sent its trace end; "
                    "the incomplete recording was not saved",
                )
            if not st.trace:
                raise credaccounts.Refused(422, "the trace is empty; the recording was not saved")
            account = await credaccounts.save_native_recording(
                st.session, st.project, st.user, **args
            )
            await credaccounts.save_trace(
                st.session,
                job,
                events=st.trace,
                facts=st.trace_facts,
                cookies=st.trace_cookies,
                dropped=st.trace_dropped,
            )
        else:
            flow = {
                "steps": st.steps,
                "origins": st.origins,
                "recorded_by": credsession.RECORDED_LIVE,
            }
            account = await credaccounts.save_recording(
                st.session, st.project, st.user, flow=flow, values=st.values, **args
            )
            if st.session_facts and st.cookies:
                state, detail = credsession.judge(credsession.AuthFacts.from_dict(st.session_facts))
                await credaccounts.record_result(
                    st.session,
                    account,
                    state=state,
                    detail=detail,
                    agent_id=job.agent_id,
                    cookies=st.cookies,
                )
        job.account_id = account.id
        job.recording_kind = kind
        job.state = "done"
        job.note = f"saved as {account.label}"
        job.closed_at = _now()
        await st.session.commit()
    except (credaccounts.Refused, credseal.SealedStoreError, SQLAlchemyError) as exc:
        await st.session.rollback()
        for row in (st.job, st.project, st.user):
            await st.session.refresh(row)
        if isinstance(exc, credaccounts.Refused):
            status, detail = exc.status, exc.detail
        elif isinstance(exc, credseal.SealedStoreError):
            status, detail = 409, str(exc)
        else:
            log.warning("recording %d save failed: %s", st.job_id, type(exc).__name__)
            status, detail = 500, "the recording could not be stored; retry saving"
        await ws.send_text(_frame("error", detail=detail, status=status))
        return
    st.saved = account.id
    st.done = True
    if native:
        await live.write(st.job_id, b'{"a":"stop"}\n')
    await ws.send_text(
        _frame(
            "saved",
            recording_id=st.job_id,
            account_id=account.id,
            label=account.label,
            kind=account.kind,
            recording_kind=job.recording_kind,
            has_trace=bool(job.trace_sealed),
            trace_events=job.trace_events or 0,
            trace_dropped=job.trace_dropped or 0,
        )
    )


async def _finish(st: _State) -> None:
    """Whatever happened, the job stops claiming to be running.

    The browser itself is ended by the job leaving the heartbeat's desired
    set -- `_desired_browsers` in routers/agents.py sends only jobs that
    are open, and the Ghost closes any it is no longer asked for. So the
    row is the single place a recording ends, and nothing here has to
    survive a dropped websocket to close a browser.

    The trace is stored only by `save`, or by `trace_end` on a job the
    operator went on to save. A cancelled recording, or one whose socket
    dropped, stores NOTHING -- the dialog's promise that closing it discards
    the session is the whole reason an operator will use it for a signup
    they are unsure about.
    """
    if not st.done:
        await live.write(st.job_id, b'{"a":"stop"}\n')
    live.close(st.job_id)
    if st.saved is not None:
        return
    try:
        await st.session.rollback()
        job = await st.session.get(
            BrowserJob, st.job_id, with_for_update=True, populate_existing=True
        )
        if job is not None and job.closed_at is None:
            job.closed_at = _now()
            job.state = "cancelled"
        await st.session.commit()
    except Exception:  # noqa: BLE001
        log.info("recording %d: could not close the job row", st.job_id)


async def _close(ws: WebSocket, why: str, code: int) -> None:
    log.info("live recording refused: %s", why)
    await ws.send_text(_frame("error", detail=why))
    await ws.close(code=code)


async def _user(ws: WebSocket, session) -> User | None:
    token = ws.cookies.get(COOKIE)
    if not token:
        return None
    ident = decode_token(token)
    if not ident:
        return None
    try:
        u = await session.get(User, int(ident.get("sub")))
    except (TypeError, ValueError):
        return None
    return u if u is not None and u.is_active else None


async def _project(session, code: str) -> Project | None:
    if not code:
        return None
    return (await session.execute(select(Project).where(Project.code == code))).scalar_one_or_none()
