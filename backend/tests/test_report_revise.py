"""Revising a report from a Slack thread (#8): service and routing.

Run with ODDJOB_DATABASE_URL set and `uv run pytest tests/test_report_revise.py`.
"""
import json
import os
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app.agent import providers, reporttools
from app.db import DATABASE_URL, engine, get_session
from app.main import app
from app.models import Base, Project, ProjectACL, ReportPack, ReportPackRevision, Target, User, Vuln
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
    from app import slackchat, slackcmd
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
