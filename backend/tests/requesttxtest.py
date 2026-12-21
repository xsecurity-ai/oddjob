"""No transaction is held open across a model call on a REQUEST path (#524).

#523 fixed the background workers (#522). The request and handler paths
that ask a model had the same shape: the route reads (project, ACL,
provider settings, spend), then awaits the model -- tens of seconds, and
several rounds for a chat turn with tools -- with that read transaction
still open, then writes. For the whole round-trip the connection sat
`idle in transaction`: the xmin horizon pinned so vacuum reclaimed nothing,
a pooled connection held, and since #512 the backend killed past the idle
timeout, so a slow model that DID answer failed on the next statement.

Four paths, each driven through the same function the endpoint (or the
Slack socket) calls, with a fake model that sleeps:

  * credential review    -- POST /api/accounts/recordings/{id}/review
  * web chat, one turn with a tool round between two model rounds
  * report drafting      -- POST /api/reports/draft
  * Slack chat reply     -- slackchat.handle, a tool round included

Mid-call, `pg_stat_activity` on the suite's own database must show no
backend idle in a transaction. Then the parity half: each path still
answers the same, stores the same rows (turns, usage, report, note) and
offers the same tools to the same role.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.request

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l} {e}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def call(p, m="GET", b=None, token=None):
    r = urllib.request.Request(BASE + p, method=m)
    if b is not None:
        r.data = json.dumps(b).encode()
        r.add_header("Content-Type", "application/json")
    if token: r.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read(); return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw[:300]


CODE = "RTX"
HOST = "app.acme.example"
admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]
call("/api/projects", "POST", {"code": CODE, "name": "Request tx"}, token=admin)
call(f"/api/targets?project={CODE}", "POST", {"host": HOST}, token=admin)
call(f"/api/vulns?project={CODE}", "POST",
     {"host": HOST, "title": "Log retention is inconsistent",
      "severity": "medium", "port": 443}, token=admin)
# A reader, to show the chat still offers a reader only what a reader gets.
call("/api/users", "POST", {"username": "reader", "password": "Sup3rSecret!pw",
                            "email": "reader@acme.example"}, token=admin)
call(f"/api/projects/{CODE}/acl", "POST",
     {"username": "reader", "role": "readonly"}, token=admin)
st, _ = call("/api/settings", "PATCH",
             {"values": {"agent.provider": "anthropic",
                         "agent.anthropic_token": "sk-ant-test-key",
                         "agent.allow_writes": True}}, token=admin)
check("set up: a site model token and writes-on are saved", st == 200, st)
call(f"/api/projects/{CODE}", "PATCH", {"slack_channel": "eng-rtx"},
     token=admin)

from _pg import connect  # noqa: E402
from fastapi import Response  # noqa: E402
from sqlalchemy import func, select  # noqa: E402

from app import credreview, slackchat  # noqa: E402
from app.agent import providers  # noqa: E402
from app.agent.providers import Reply, Step  # noqa: E402
from app.agent.untrusted import unframe  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    AgentTurn,
    BrowserJob,
    Event,
    LlmCall,
    Project,
    Report,
    ReportPack,
    ReportPackRevision,
    ReportRevision,
    User,
    UserSlackIdentity,
    Vuln,
)
from app.routers import accounts as accounts_router  # noqa: E402
from app.routers import agent as agent_router  # noqa: E402
from app.routers import reports_draft  # noqa: E402

#: How long each fake model round takes. Long enough that a transaction
#: held across it is unmistakable, short enough to keep the suite quick.
SLEEP = 3.0
#: When we look into a round, and how old an idle transaction must be to
#: count. A short one at the edge of a tool call is fine; one spanning a
#: round is the bug.
LOOK_AT = 1.8
OLDER_THAN = 1.0


def idle_in_tx(con) -> list[tuple]:
    """Backends on this database idle in a transaction for > OLDER_THAN s."""
    return con.execute(
        "SELECT pid, now() - xact_start, left(query, 120) "
        "FROM pg_stat_activity "
        "WHERE datname = current_database() AND pid <> pg_backend_pid() "
        "AND state = 'idle in transaction' "
        "AND state_change < now() - make_interval(secs => %s)",
        (OLDER_THAN,)).fetchall()


async def during(coro, looks=(LOOK_AT,)):
    """Run `coro`; at each offset in `looks`, list idle-in-transaction
    backends. -> (result, [leaked per look])."""
    task = asyncio.create_task(coro)
    seen, t = [], 0.0
    for at in looks:
        await asyncio.sleep(at - t)
        t = at
        with connect() as con:
            seen.append(idle_in_tx(con))
    return await task, seen


async def uses(kind: str) -> int:
    async with SessionLocal() as s:
        return (await s.execute(select(func.count()).select_from(LlmCall).where(
            LlmCall.kind == kind))).scalar_one()


async def load(username: str):
    """The project and user as the route's dependencies hand them over:
    loaded on the request's own session, which then does the route's
    reads -- the transaction the fix has to end."""
    s = SessionLocal()
    pr = (await s.execute(select(Project).where(
        Project.code == CODE))).scalar_one()
    u = (await s.execute(select(User).where(
        User.username == username))).scalar_one()
    return s, pr, u


# ------------------------------------------------------------- fake models
def one_shot(text: str, stop: str = "end_turn"):
    """A tool-free model: one sleeping round, then `text`."""
    async def chat(*_a, **_k):
        await asyncio.sleep(SLEEP)
        return Reply(text=text, steps=[Step(kind="text", text=text)],
                     stop_reason=stop, usage={"input_tokens": 7,
                                              "output_tokens": 3}, turns=1)
    return chat


ANSWER = "[1] There is one host on the engagement."
offered: list[list[str]] = []
tool_out: list[str] = []


def with_a_tool_round(answer: str = ANSWER):
    """Round one asks for a tool, the runner runs it, round two answers --
    the shape of a real tool-using turn, each round sleeping."""
    async def chat(_tok, _mdl, _system, messages, tools, runner, _steps,
                   **_k):
        names = [t.name for t in tools]
        offered.append(names)
        by = {t.name: t for t in tools}
        await asyncio.sleep(SLEEP)                        # round one
        if "add_note" in by:
            name, args = "add_note", {"host": HOST,
                                      "note": "Checked by the agent."}
        else:
            name, args = "project_overview", {}
        out = await runner(by[name], args)
        tool_out.append(out)
        await asyncio.sleep(SLEEP)                        # round two
        history = [*messages,
                   {"role": "assistant", "content": [
                       {"type": "tool_use", "id": "t1", "name": name,
                        "input": args}]},
                   {"role": "user", "content": [
                       {"type": "tool_result", "tool_use_id": "t1",
                        "content": out}]},
                   {"role": "assistant", "content": [
                       {"type": "text", "text": answer}]}]
        return Reply(text=answer, steps=[
            Step(kind="tool", tool=name, args=args, result=out),
            Step(kind="text", text=answer)],
            stop_reason="end_turn",
            usage={"input_tokens": 11, "output_tokens": 5}, turns=2,
            history=history)
    return chat


def patch_models(fake):
    # Every path's import of the provider: the chat route binds the names
    # at import, the others read the module attribute at call time.
    providers.anthropic_chat = providers.openai_chat = fake
    agent_router.anthropic_chat = agent_router.openai_chat = fake


# --------------------------------------------------- credential review
ORIGIN = "https://login.acme.example"
LOGIN = ORIGIN + "/signin"
DOC = {"kind": "signin", "origin": ORIGIN, "events": [
    {"kind": "navigation", "url": LOGIN},
    {"kind": "page", "url": LOGIN, "password_field": True,
     "selectors": ["#hdr", "#password"]},
    {"kind": "input", "url": LOGIN, "selector": "#password",
     "input_type": "password", "value": "placeholder-password"},
    {"kind": "submit", "url": LOGIN},
    {"kind": "page", "url": LOGIN, "selectors": ["#hdr", "#signout"],
     "markers": ["#hdr", "#signout"]},
]}
REFS = [{"navigation": 0}, {"fill": 2, "name": "account.password"},
        {"submit": 3}, {"check": 4, "marker_index": 1}]


async def credential_review():
    print("\n--- credential review: no transaction across the model call ---")
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(
            Project.code == CODE))).scalar_one()
        job = BrowserJob(project_id=pr.id, kind="record", state="done",
                         origin=ORIGIN, recording_kind="signin")
        s.add(job)
        await s.commit()
        job_id = job.id
    credreview.recordertrace.open_document = lambda _job: DOC
    patch_models(one_shot(json.dumps({"steps": REFS})))
    before = await uses("signin_review")

    async def route():
        s, pr, u = await load("root")
        try:
            return await accounts_router.review_signin(
                job_id, Response(), user=u, pr=pr, session=s)
        finally:
            await s.close()

    out, seen = await during(route())
    check("no backend sits idle in transaction while the model is asked",
          not seen[0], seen[0])
    check("the proposal is the same", out.get("steps") == REFS, out)
    check("and so is its summary", "Fresh replay required" in
          out.get("summary", ""), out.get("summary"))
    check("one usage row is stored for it",
          await uses("signin_review") == before + 1)


# ------------------------------------------------------------ web chat
async def chat_turn(username: str):
    s, pr, u = await load(username)
    try:
        r = await agent_router.chat(
            agent_router.ChatRequest(message="How many hosts are there?"),
            project=CODE, thread=None, pr=pr, user=u, session=s)
        return r
    finally:
        await s.close()


async def create_from_chat():
    print("\n--- all-projects chat: create without editing existing projects ---")
    code = "CHAT-CREATED"
    _, login = call("/api/auth/login", "POST",
                    {"username": "reader", "password": "Sup3rSecret!pw"})
    token = login["access_token"]

    async def model(_tok, _mdl, _system, _messages, tools, runner, _steps, **_k):
        writes = {t.name: t for t in tools if t.writes}
        check("the only cross-project write is creating an empty project",
              set(writes) == {"create_project"}, sorted(writes))
        if "create_project" in writes:
            args = {"code": code, "name": "Chat created", "client": "Acme"}
            result = json.loads(unframe(await runner(writes["create_project"], args)))
            check("creation returns the new project code",
                  result.get("project", {}).get("code") == code, result)
            duplicate = json.loads(unframe(await runner(writes["create_project"], args)))
            check("an existing code is not overwritten", duplicate.get("status") == 409,
                  duplicate)
        return Reply(text="Done", steps=[], stop_reason="end_turn", usage={}, turns=1)

    patch_models(model)
    _, status = call("/api/agent/status?project=*", token=token)
    check("status advertises creation without general writes",
          "create_project" in status["tools"] and not status["allow_writes"], status)
    s, _, u = await load("reader")
    try:
        await agent_router.chat(
            agent_router.ChatRequest(message="Create a project called Chat created"),
            project="*", thread=None, pr=None, user=u, session=s)
    finally:
        await s.close()
    st, _ = call(f"/api/projects/{code}", "PATCH", {"description": "Owned"}, token=token)
    check("a non-site-admin becomes admin of the new project", st == 200, st)

    call("/api/settings", "PATCH", {"values": {"agent.allow_writes": False}}, token=admin)
    _, status = call("/api/agent/status?project=*", token=token)
    check("writes off removes project creation", "create_project" not in status["tools"])
    call("/api/settings", "PATCH", {"values": {"agent.allow_writes": True}}, token=admin)


async def web_chat():
    print("\n--- web chat: no transaction across either model round ---")
    patch_models(with_a_tool_round())
    before = await uses("chat")
    offered.clear(); tool_out.clear()
    r, seen = await during(chat_turn("root"),
                           looks=(LOOK_AT, SLEEP + LOOK_AT))
    check("none during the first round", not seen[0], seen[0])
    check("none during the round after the tool call", not seen[1], seen[1])
    check("the answer is the model's", r.text == ANSWER, r.text)
    check("the tool's result came back into the turn",
          tool_out and HOST in tool_out[0], tool_out[:1])
    check("an admin with writes on is offered the write tool",
          offered and "add_note" in offered[0])
    async with SessionLocal() as s:
        turns = (await s.execute(select(AgentTurn).where(
            AgentTurn.session_id == r.session_id).order_by(
            AgentTurn.seq))).scalars().all()
        check("both turns are stored, question then answer",
              [t.role for t in turns] == ["user", "assistant"]
              and turns[1].text == ANSWER, [(t.role, t.text) for t in turns])
        tail = json.loads(turns[1].content)
        check("the assistant turn carries the tool round",
              isinstance(tail, list) and len(tail) == 3, tail)
        calls = (await s.execute(select(LlmCall).where(
            LlmCall.kind == "chat"))).scalars().all()
        check("one usage row, tied to the thread",
              len(calls) == before + 1
              and calls[-1].session_id == r.session_id,
              [(c.session_id) for c in calls])
    async with SessionLocal() as s:
        notes = (await s.execute(select(Event.detail).where(
            Event.kind == "note"))).scalars().all()
    check("the tool's write landed (the note is on the host's timeline)",
          "Checked by the agent." in notes, notes)

    print("\n--- web chat: a reader is offered what a reader gets ---")
    offered.clear(); tool_out.clear()
    r, seen = await during(chat_turn("reader"),
                           looks=(LOOK_AT, SLEEP + LOOK_AT))
    check("no idle transaction in either round", not seen[0] and not seen[1],
          seen)
    check("no write tool for a reader", offered and
          "add_note" not in offered[0])
    check("the read tool still ran inside the project",
          tool_out and CODE in tool_out[0], tool_out[:1])
    check("and the turn is answered", r.text == ANSWER, r.text)


# ------------------------------------------------------- report drafting
DRAFT = ("## Summary\n\nLog retention differs between systems, which limits "
         "how far back an incident can be reconstructed.")


async def report_draft():
    print("\n--- report draft: no transaction across the model call ---")
    async with SessionLocal() as s:
        pr = (await s.execute(select(Project).where(
            Project.code == CODE))).scalar_one()
        pack = ReportPack(project_id=pr.id, name="Status", slug="status")
        s.add(pack)
        await s.flush()
        rev = ReportPackRevision(
            pack_id=pack.id, revision=1, sha256="a" * 64,
            manifest={"required_sections": ["Summary"], "language": "en"},
            documents={"template.md": "## Summary\n"})
        s.add(rev)
        await s.commit()
        rev_id = rev.id
        vid, target_id = (await s.execute(select(Vuln.id, Vuln.target_id).where(
            Vuln.title == "Log retention is inconsistent"))).one()
    patch_models(one_shot(DRAFT))
    before = await uses("report_draft")

    async def route():
        s, pr, u = await load("root")
        try:
            return await reports_draft.draft_report(
                reports_draft.DraftReport(pack_revision_id=rev_id,
                                           title="Status draft",
                                           target_ids=[target_id],
                                          finding_ids=[vid]),
                pr=pr, user=u, session=s)
        finally:
            await s.close()

    out, seen = await during(route())
    check("no backend sits idle in transaction while the model is asked",
          not seen[0], seen[0])
    async with SessionLocal() as s:
        rep = await s.get(Report, out.id)
        revs = (await s.execute(select(ReportRevision).where(
            ReportRevision.report_id == out.id))).scalars().all()
        check("the report is created under the pinned type",
              rep is not None and rep.pack_revision_id == rev_id, rep)
        check("with the model's draft as revision 1",
              len(revs) == 1 and revs[0].markdown == DRAFT,
              [r.markdown for r in revs])
    check("one usage row is stored for it",
          await uses("report_draft") == before + 1)


# ---------------------------------------------------------- Slack chat
BOT = "xoxb-test-workspace"


async def slack_reply():
    print("\n--- Slack reply: no transaction across either model round ---")
    from datetime import UTC, datetime

    from app.slack import workspace_key
    async with SessionLocal() as s:
        u = (await s.execute(select(User).where(
            User.username == "root"))).scalar_one()
        s.add(UserSlackIdentity(user_id=u.id, workspace_key=workspace_key(BOT),
                                handle="root", slack_user_id="USLACKROOT",
                                confirmed_at=datetime.now(UTC)))
        await s.commit()

    async def channel_name(_tok, _ch):
        return "eng-rtx"
    slackchat.channel_name = channel_name
    patch_models(with_a_tool_round())
    before = await uses("slack")
    offered.clear(); tool_out.clear()
    cfg = {"agent.allow_writes": False, "slack.chat_write_projects": "",
           "slack.chat_follow_threads": True}
    inc = slackchat.Incoming(channel="CRTX", ts="1.0", thread_ts="1.0",
                             user="USLACKROOT",
                             text="how many hosts are there?")
    out, seen = await during(slackchat.handle(inc, BOT, "UBOT", cfg),
                             looks=(LOOK_AT, SLEEP + LOOK_AT))
    check("none during the first round", not seen[0], seen[0])
    check("none during the round after the tool call", not seen[1], seen[1])
    check("the reply is the model's answer", out and "one host" in out, out)
    check("the tool ran inside the channel's project",
          tool_out and CODE in tool_out[0], tool_out[:1])
    check("no write tool with Slack writes off",
          offered and "add_note" not in offered[0])
    check("one usage row is stored for it", await uses("slack") == before + 1)


async def aborted_tool():
    print("\n--- a tool that leaves its transaction aborted ---")
    from sqlalchemy import text

    from app.db import release
    s, pr, u = await load("root")
    try:
        try:
            await s.execute(text("SELECT 1/0"))
        except Exception:                                   # noqa: BLE001
            pass
        reloaded = []

        async def reload():
            await s.refresh(pr)
            await s.refresh(u)
            reloaded.append(True)
        await release(s, reload=reload)
        check("the aborted transaction is rolled back, not left open",
              not s.in_transaction())
        # Postgres answers COMMIT on an aborted transaction with a quiet
        # ROLLBACK, so whether `reload` ran depends on the driver; either
        # way what the caller keeps using must read with no lazy load.
        check("what the caller keeps using reads with no lazy load",
              pr.code == CODE and u.username == "root",
              f"reloaded={bool(reloaded)}")
        # A failed FLUSH is the case that needs the rollback: SQLAlchemy
        # then refuses to commit, and the rollback expires everything.
        s.add(Project(code=CODE, name="duplicate"))
        try:
            await s.flush()
        except Exception:                                   # noqa: BLE001
            pass
        reloaded.clear()
        await release(s, reload=reload)
        check("a failed flush is rolled back and the caller's objects "
              "re-read", reloaded and not s.in_transaction()
              and pr.code == CODE and u.username == "root", reloaded)
        n = (await s.execute(select(func.count()).select_from(
            Project))).scalar_one()
        check("the session is usable for the next tool", n >= 1, n)
        await release(s, discard=True)
        check("discard ends a read transaction too", not s.in_transaction())
    finally:
        await s.close()


async def main():
    await aborted_tool()
    await credential_review()
    await web_chat()
    await create_from_chat()
    await report_draft()
    await slack_reply()


asyncio.run(main())

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
