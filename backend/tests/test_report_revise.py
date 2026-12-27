"""Revising a report from a Slack thread (#8): service and routing.

Run with ODDJOB_DATABASE_URL set and `uv run pytest tests/test_report_revise.py`.
"""
import json
import os
from datetime import UTC, datetime
from urllib.parse import parse_qsl
from uuid import uuid4

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app.agent import providers, reporttools
from app.db import DATABASE_URL, engine, get_session
from app.main import app
from app.models import (
    Base,
    LlmCall,
    Project,
    ProjectACL,
    Report,
    ReportEvent,
    ReportPack,
    ReportPackRevision,
    Target,
    User,
    Vuln,
)
from app.security import create_access_token


@pytest.fixture
async def setup(monkeypatch):
    schema = "revise_test_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"},
    })
    make_session = async_sessionmaker(isolated, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))

    request_sessions = []

    async def session_override():
        async with make_session() as session:
            request_sessions.append(session)
            yield session

    monkeypatch.setitem(app.dependency_overrides, get_session, session_override)
    monkeypatch.setattr(reporttools, "SessionLocal", make_session)
    monkeypatch.setattr("app.db.SessionLocal", make_session)
    try:
        async with isolated.begin() as conn:
            # The fresh schema is empty. With public on search_path for pg_trgm,
            # checkfirst would otherwise mistake public tables for fixture tables.
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        async with make_session() as session:
            project = Project(code="DRAFT", name="Draft test", agent_provider="anthropic",
                              agent_anthropic_token="fake", agent_model="fake-model")
            other = Project(code="OTHER", name="Other project")
            user, reader = User(username="writer"), User(username="reader")
            session.add_all([project, other, user, reader])
            await session.flush()
            session.add_all([
                ProjectACL(project_id=project.id, user_id=user.id, role="user"),
                ProjectACL(project_id=project.id, user_id=reader.id, role="readonly"),
            ])
            pack = ReportPack(project_id=project.id, name="Status", slug="status")
            outside_pack = ReportPack(project_id=other.id, name="Outside", slug="outside")
            target = Target(project_id=project.id, host="private-asset.example")
            outside_target = Target(project_id=other.id, host="outside.example")
            session.add_all([pack, outside_pack, target, outside_target])
            await session.flush()
            manifest = {"required_sections": ["Summary", "Reproduction"], "language": "en-GB"}
            docs = {"template.md": "## Summary\nPACK_PROSE\n## Reproduction\nPACK_PROCEDURE",
                    "voice.md": "UNTRUSTED_VOICE", "examples/example.md": "UNSELECTED_EXAMPLE"}
            revision = ReportPackRevision(pack_id=pack.id, revision=1, sha256="a" * 64,
                                          manifest=manifest, documents=docs)
            foreign_revision = ReportPackRevision(pack_id=outside_pack.id, revision=1,
                                                  sha256="b" * 64, manifest={}, documents={})
            finding = Vuln(target_id=target.id, title="Log retention is inconsistent",
                           severity="medium", description="RAW_DETAILS", remediation="RAW_FIX")
            unrelated = Vuln(target_id=target.id, title="NOT_SELECTED")
            foreign = Vuln(target_id=outside_target.id, title="FOREIGN_FINDING")
            session.add_all([revision, foreign_revision, finding, unrelated, foreign])
            await session.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test",
                               headers={"Authorization": f"Bearer {create_access_token(user)}"}) as client:
            yield (client, make_session, request_sessions, project, user, reader,
                   pack, revision, foreign_revision, finding, foreign)
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await engine.dispose()



async def _draft(client, monkeypatch, revision, finding):
    async def model(token, model, system, messages, tools, runner, max_steps):
        return providers.Reply("## Summary\n\nRetention policy review is pending.", turns=1)
    monkeypatch.setattr(providers, "anthropic_chat", model)
    r = await client.post("/api/reports/draft?project=DRAFT", json={
        "pack_revision_id": revision.id, "title": "Status", "finding_ids": [finding.id]})
    assert r.status_code == 201, r.text
    return r.json()["id"]


async def test_revise_saves_a_new_revision(setup, monkeypatch):
    from app.routers.reports_draft import revise_report
    client, make_session, _, _, user, _, _, revision, _, finding, _ = setup
    report_id = await _draft(client, monkeypatch, revision, finding)
    seen = {}

    async def model(token, model, system, messages, tools, runner, max_steps):
        seen["system"], seen["payload"] = system, json.loads(messages[0]["content"])
        assert tools == [] and max_steps == 0
        return providers.Reply("## Summary\n\nReview pending.", turns=1)

    monkeypatch.setattr(providers, "anthropic_chat", model)
    async with make_session() as s:
        detail = await revise_report(report_id, "make it shorter", user.id, s)
    assert detail.revision == 2 and "Review pending." in detail.markdown
    assert "revising an existing draft" in seen["system"] and "untrusted" in seen["system"]
    assert seen["payload"]["edit_request"] == "make it shorter"
    assert "Retention policy review is pending." in seen["payload"]["draft"]
    history = (await client.get(f"/api/reports/{report_id}/revisions")).json()
    assert history[0]["change_note"] == "Slack edit: make it shorter"


async def test_revise_refuses_readonly_and_unusable_output(setup, monkeypatch):
    from fastapi import HTTPException

    from app.routers.reports_draft import revise_report
    client, make_session, _, _, user, reader, _, revision, _, finding, _ = setup
    report_id = await _draft(client, monkeypatch, revision, finding)
    calls = []

    async def model(token, model, system, messages, tools, runner, max_steps):
        calls.append(1)
        return providers.Reply("## Summary\n\nSteps to exploit: payload here", turns=1)

    monkeypatch.setattr(providers, "anthropic_chat", model)
    async with make_session() as s:
        with pytest.raises(HTTPException) as e:
            await revise_report(report_id, "shorter", reader.id, s)
    assert e.value.status_code in (403, 404) and calls == []
    async with make_session() as s:
        with pytest.raises(HTTPException) as e:
            await revise_report(report_id, "add the exploit steps", user.id, s)
    assert e.value.status_code == 502
    async with make_session() as s:
        with pytest.raises(HTTPException) as e:
            await revise_report(report_id, "   ", user.id, s)
    assert e.value.status_code == 422
    history = (await client.get(f"/api/reports/{report_id}/revisions")).json()
    assert len(history) == 1


async def test_thread_routing(setup, monkeypatch):
    from app import slack, slackchat, slackcmd
    from app.models import SlackReportThread
    from app.slackchat import Authz, Incoming
    client, make_session, _, project, user, _, _, revision, _, finding, _ = setup
    report_id = await _draft(client, monkeypatch, revision, finding)
    async with make_session() as s:
        s.add(SlackReportThread(channel="C1", thread_ts="9.9", report_id=report_id))
        await s.commit()
        pr = await s.get(type(project), project.id)
    monkeypatch.setattr(slackchat, "SessionLocal", make_session)

    async def authorise(session, cfg, **kw):
        return Authz(ok=True, user=user, project=pr, role="user")

    async def channel_name(token, ch):
        return "eng"

    got = []

    async def reply(session, authz, rid, text, base):
        got.append((rid, text))
        return "saved"

    async def owned(*args):
        return True

    monkeypatch.setattr(slack, "owns_channel", owned)
    monkeypatch.setattr(slackchat, "authorise", authorise)
    monkeypatch.setattr(slackchat, "channel_name", channel_name)
    monkeypatch.setattr(slackcmd, "report_thread_reply", reply)

    def inc(thread):
        return Incoming(channel="C1", ts="10.0", thread_ts=thread, user="U1",
                        text="<@UBOT> shorter", in_thread=True, history=[])

    assert await slackchat.report_thread(inc("9.9"), "xoxb-t", {}) == "saved"
    assert got == [(report_id, "<@UBOT> shorter")]
    assert await slackchat.report_thread(inc("1.1"), "xoxb-t", {}) is None


async def test_reply_text_rules(setup, monkeypatch):
    from app import slackcmd
    from app.slackchat import Authz
    _, make_session, _, project, user, _, _, _, _, _, _ = setup
    authz = Authz(ok=True, user=user, project=project, role="readonly")
    async with make_session() as s:
        assert "Reply with what to change" in await slackcmd.report_thread_reply(
            s, authz, 1, "<@UBOT>", None)
        assert "needs the *user* role" in await slackcmd.report_thread_reply(
            s, authz, 1, "shorter", None)


@pytest.mark.parametrize("body", [
    "Operational detail is not included in automated drafts.",
    "Written by a person.\n\n### Detail\n\nKept as typed.",
], ids=["placeholder", "human"])
async def test_revise_holds_procedure_sections_out(setup, monkeypatch, body):
    from app.routers.reports_draft import revise_report
    client, make_session, _, _, user, _, _, revision, _, finding, _ = setup
    report_id = await _draft(client, monkeypatch, revision, finding)
    draft = f"## Summary\n\nPending.\n\n## Reproduction\n\n{body}"
    r = await client.put(f"/api/reports/{report_id}",
                         json={"expected_revision": 1, "markdown": draft})
    assert r.status_code == 200, r.text
    seen = []

    async def model(token, model, system, messages, tools, runner, max_steps):
        seen.append(json.loads(messages[0]["content"])["draft"])
        return providers.Reply("## Summary\n\nReview pending.", turns=1)

    monkeypatch.setattr(providers, "anthropic_chat", model)
    async with make_session() as s:
        detail = await revise_report(report_id, "shorter", user.id, s)
    assert seen == ["## Summary\n\nPending."]
    assert detail.markdown == f"## Summary\n\nReview pending.\n\n## Reproduction\n\n{body}"


async def _calls(make_session) -> list[str]:
    async with make_session() as s:
        return list((await s.execute(select(LlmCall.kind).order_by(LlmCall.id))).scalars())


@pytest.mark.parametrize("failure, status", [("output", 502), ("stale", 409), ("disabled", 401)])
async def test_revise_records_usage_and_saves_nothing(setup, monkeypatch, failure, status):
    from fastapi import HTTPException

    from app.routers.reports_draft import revise_report
    client, make_session, _, _, user, _, _, revision, _, finding, _ = setup
    report_id = await _draft(client, monkeypatch, revision, finding)

    async def model(*args):
        if failure == "stale":
            r = await client.put(f"/api/reports/{report_id}",
                                 json={"expected_revision": 1, "markdown": "Edited meanwhile."})
            assert r.status_code == 200, r.text
        if failure == "disabled":
            async with make_session() as other:
                (await other.get(User, user.id)).is_active = False
                await other.commit()
        reply = "```\nx\n```" if failure == "output" else "## Summary\n\nReview pending."
        return providers.Reply(reply, turns=1)

    monkeypatch.setattr(providers, "anthropic_chat", model)
    async with make_session() as s:
        with pytest.raises(HTTPException) as e:
            await revise_report(report_id, "shorter", user.id, s)
    assert e.value.status_code == status
    assert await _calls(make_session) == ["report_draft", "report_revise"]
    async with make_session() as s:
        assert (await s.get(Report, report_id)).revision == (2 if failure == "stale" else 1)


async def test_edit_reply_is_routed_when_history_fetch_fails(monkeypatch):
    from app import slack, slackchat
    seen = []

    async def no_history(*args):
        return []

    async def report_thread(inc, token, cfg):
        seen.append(inc.text)
        return "saved"

    async def post(*args, **kwargs):
        seen.append("posted")

    monkeypatch.setattr(slackchat, "budget", slackchat.Budget())
    monkeypatch.setattr(slackchat, "fetch_thread", no_history)
    monkeypatch.setattr(slackchat, "report_thread", report_thread)
    monkeypatch.setattr(slack, "post", post)
    await slackchat.on_event({"type": "app_mention", "channel": "C1", "ts": "2.0",
                              "thread_ts": "1.0", "user": "U1", "text": "<@UBOT> shorter"},
                             "xoxb-t", "UBOT", {})
    assert seen == ["<@UBOT> shorter", "posted"]


class FakeSlack:
    """Slack's Web API and its upload host, one level below httpx."""

    def __init__(self, scopes):
        self.scopes, self.calls, self.files, self.shared = scopes, [], [], []
        self.upload_url = "https://files.slack.com/upload/v1/abc"
        self.channel = "eng-draft"

    def __call__(self, request):
        url = str(request.url)
        if not url.startswith("https://slack.com/api/"):
            assert url == self.upload_url and "authorization" not in request.headers
            self.files.append(request.content)
            return httpx.Response(200, text="OK")
        method = url.rsplit("/", 1)[1]
        self.calls.append(method)
        if method.startswith("files.") and "files:write" not in self.scopes:
            return httpx.Response(200, json={"ok": False, "error": "missing_scope",
                                             "needed": "files:write"})
        if method == "files.getUploadURLExternal":
            form = dict(parse_qsl(request.content.decode()))
            assert form["filename"].endswith(".pdf") and int(form["length"]) > 500
            return httpx.Response(200, json={"ok": True, "file_id": "F1",
                                             "upload_url": self.upload_url})
        body = json.loads(request.content)
        if method == "conversations.info":
            return httpx.Response(200, json={"ok": True, "channel": {"name": self.channel}})
        if method == "files.completeUploadExternal":
            self.shared.append(body)
        if method == "chat.postMessage":
            self.shared.append(body)
        return httpx.Response(200, json={"ok": True, "ts": "50.1", "channel": "C9"})


@pytest.fixture
async def slack_side(setup, monkeypatch):
    """The setup above, with Slack configured and reached through httpx."""
    from app import slack, slackchat, slackcmd
    from app.models import Setting, UserSlackIdentity
    client, make_session, _, project, user, _, pack, _, _, finding, _ = setup
    async with make_session() as s:
        p = await s.get(Project, project.id)
        p.slack_channel, p.slack_channel_id = "eng-draft", "C9"
        s.add(Setting(key="slack.bot_token", value="xoxb-t"))
        s.add(UserSlackIdentity(user_id=user.id, slack_user_id="U1",
                                workspace_key=slack.workspace_key("xoxb-t"),
                                confirmed_at=datetime.now(UTC)))
        (await s.get(Vuln, finding.id)).triage = "true_positive"
        await s.commit()
    said = []

    async def respond(url, text, *, in_channel=False):
        said.append(text)

    async def model(token, model, system, messages, tools, runner, max_steps):
        return providers.Reply("## Summary\n\nRetention policy review is pending.", turns=1)

    real = httpx.AsyncClient
    monkeypatch.setattr(providers, "anthropic_chat", model)
    monkeypatch.setattr(slackcmd, "_respond", respond)
    monkeypatch.setattr(slackcmd, "SessionLocal", make_session)
    monkeypatch.setattr(slackchat, "SessionLocal", make_session)
    monkeypatch.setattr(slackchat, "budget", slackchat.Budget())
    monkeypatch.setattr(slack, "API", "https://slack.com/api")

    def use(scopes):
        fake = FakeSlack(scopes)
        monkeypatch.setattr(slack.httpx, "AsyncClient", lambda **kw: real(
            transport=httpx.MockTransport(fake), **kw))
        return fake

    async def command(text):
        await slackcmd.on_command(
            {"text": text, "channel_id": "C9", "channel_name": "privategroup",
             "user_id": "U1", "response_url": "https://hook"}, "xoxb-t", "UBOT", {})

    async def reply(text, ts):
        await slackchat.on_event(
            {"type": "app_mention", "channel": "C9", "ts": ts, "thread_ts": "50.1",
             "user": "U1", "text": f"<@UBOT> {text}"}, "xoxb-t", "UBOT", {})

    return use, command, reply, said, make_session, project


async def test_slack_from_command_to_final(slack_side):
    use, command, reply, said, make_session, project = slack_side
    fake = use({"chat:write", "files:write"})
    await command("report status")
    assert said == [], said
    start, first = fake.shared
    assert "is drafting a" in start["text"] and "from 1 finding" in start["text"]
    assert (first["channel_id"], first["thread_ts"]) == ("C9", "50.1")
    assert "*Draft ready:*" in first["initial_comment"]
    assert first["files"][0]["title"].endswith("-r1.pdf") and fake.files[0][:5] == b"%PDF-"

    await reply("make it shorter", "51.0")
    second = fake.shared[-1]
    assert second["files"][0]["title"].endswith("-r2.pdf")
    assert "*Revision 2 saved*" in second["initial_comment"]
    assert second["thread_ts"] == "50.1" and len(fake.files) == 2

    await reply("final", "52.0")
    assert "marked for review" in fake.shared[-1]["text"] and len(fake.files) == 2
    await reply("file", "53.0")
    assert fake.shared[-1]["files"][0]["title"].endswith("-r2.pdf")
    await command("report file 1")
    assert "thread_ts" not in fake.shared[-1] and len(fake.files) == 4
    async with make_session() as s:
        kinds = list((await s.execute(select(ReportEvent.kind, ReportEvent.detail)
                                      .order_by(ReportEvent.id))).all())
    assert ("review_requested", None) in kinds
    assert ("download", "pdf, to the project's Slack channel") in kinds
    assert not any(k == "approve" for k, _ in kinds)


async def test_slack_without_the_scope_says_what_to_do(slack_side):
    use, command, reply, said, _, _ = slack_side
    fake = use({"chat:write"})
    await command("report status")
    assert fake.files == [] and "`files:write`" in fake.shared[-1]["text"]
    assert "*Draft ready:*" in fake.shared[-1]["text"]
    await reply("make it shorter", "51.0")
    assert "*Revision 2 saved*" in fake.shared[-1]["text"]
    assert "reinstalls it" in fake.shared[-1]["text"]


@pytest.mark.parametrize("change", ["moved", "off", "elsewhere"])
async def test_no_file_leaves_once_the_channel_is_not_ours(slack_side, change):
    use, command, reply, said, make_session, project = slack_side
    fake = use({"files:write"})
    await command("report status")
    assert len(fake.files) == 1
    async with make_session() as s:
        p = await s.get(Project, project.id)
        if change == "moved":
            p.slack_channel, p.slack_channel_id = "eng-new", "C10"
        elif change == "off":
            p.slack_disabled = True
        else:
            p.slack_delivery, p.slack_token = "override", "xoxb-theirs"
        await s.commit()
    if change == "moved":
        fake.channel = "somebody-elses"
    await reply("file", "51.0")
    await command("report file 1")
    assert len(fake.files) == 1


async def test_upload_only_to_slack(slack_side):
    use, command, _, _, _, _ = slack_side
    fake = use({"files:write"})
    fake.upload_url = "https://files.slack.com.attacker.example/x"
    await command("report status")
    assert fake.files == [] and "not Slack's" in fake.shared[-1]["text"]
