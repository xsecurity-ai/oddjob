"""`/oddjob report` (#8 slice 1): list types, draft into a thread."""
import os
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import slack, slackchat, slackcmd
from app.db import DATABASE_URL, engine
from app.models import (
    Base,
    Project,
    ProjectACL,
    Report,
    ReportEvent,
    ReportPack,
    ReportPackRevision,
    ReportRevision,
    Setting,
    Target,
    User,
    Vuln,
)
from app.routers import reports_draft
from app.slack import Posted
from app.slackchat import Authz


@pytest.fixture
async def db(monkeypatch):
    schema = "slackreport_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"}})
    make_session = async_sessionmaker(isolated, expire_on_commit=False)
    posts, replies, drafts = [], [], []

    async def fake_post(token, channel, msg, thread_ts=None, blocks=None):
        posts.append((msg, thread_ts))
        return Posted(True, "111.1", channel, None)

    async def fake_respond(url, msg, *, in_channel=False):
        replies.append(msg)

    async def fake_draft(body, project_id, user_id, session):
        drafts.append(body)
        if body.title == "boom":
            raise HTTPException(503, "No model provider is configured for report drafting.")
        return SimpleNamespace(
            id=7, number=3, title=body.title, lint_errors=0, lint_warnings=1,
            markdown="# Title\n\n## Summary\ntext\n\n## Findings\nmore",
            lint={"findings": [{"message": "Section 'Scope' is missing"}]})

    async def fake_name(token, channel):
        return "eng-rp"

    async def no_upload(token, channel, thread, name, data, comment=""):
        return Posted(False, error=slack.NEEDS_FILES)

    monkeypatch.setattr(slackchat, "channel_name", fake_name)
    monkeypatch.setattr(slack, "upload", no_upload)
    monkeypatch.setattr(slack, "post", fake_post)
    monkeypatch.setattr(slackcmd, "_respond", fake_respond)
    monkeypatch.setattr(reports_draft, "create_draft", fake_draft)
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    try:
        async with isolated.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        async with make_session() as s:
            pr = Project(code="RP", name="Rep", slack_channel="eng-rp", slack_channel_id="C1")
            other = Project(code="NOPE", name="Other")
            s.add(Setting(key="slack.bot_token", value="xoxb-t"))
            user = User(username="writer")
            s.add_all([pr, other, user])
            await s.flush()
            starter = ReportPack(slug="pentest", name="Penetration test", builtin=True)
            own = ReportPack(slug="memo", name="Short memo", project_id=pr.id)
            foreign = ReportPack(slug="secret", name="Not yours", project_id=other.id)
            gone = ReportPack(slug="old", name="Archived", project_id=pr.id)
            s.add_all([starter, own, foreign, gone])
            await s.flush()
            from datetime import UTC, datetime
            gone.archived_at = datetime.now(UTC)
            for p in (starter, own, foreign, gone):
                s.add(ReportPackRevision(pack_id=p.id, revision=1, manifest={},
                                         documents={}, sha256="0" * 64))
            t = Target(project_id=pr.id, host="h.example")
            s.add(t)
            await s.flush()
            s.add_all([Vuln(target_id=t.id, title="A", severity="high", triage="true_positive"),
                       Vuln(target_id=t.id, title="B", severity="low", triage="false_positive"),
                       Vuln(target_id=t.id, title="C", severity="low")])
            await s.commit()
        yield make_session, pr, user, posts, replies, drafts
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await engine.dispose()


async def run(db, rest, role="user"):
    make_session, pr, user, *_ = db
    async with make_session() as s:
        await slackcmd._cmd_report(
            s, Authz(ok=True, user=user, project=pr, role=role), rest,
            "https://oddjob.example", bot_token="xoxb-t", channel_id="C1",
            user_id="U1", response_url="https://hook")


async def test_lists_only_usable_types(db):
    *_, replies, _drafts = db
    await run(db, "", role="readonly")
    out = replies[-1]
    assert "`pentest`" in out and "`memo`" in out
    assert "secret" not in out and "`old`" not in out


async def test_draft_true_positives_into_a_thread(db):
    *_, posts, _replies, drafts = db
    await run(db, "pentest")
    assert len(drafts[-1].finding_ids) == 1
    parent, reply = posts[0], posts[1]
    assert "drafting a *Penetration test* report from 1 finding" in parent[0]
    assert parent[1] is None and reply[1] == "111.1"
    assert "Sections:* Title · Summary · Findings" in reply[0]
    assert "Scope' is missing" in reply[0] and "/projects/RP/reports" in reply[0]
    # The stub's report id does not exist, so no thread link is stored and
    # the edit hint is not offered.
    assert "Reply in this thread" not in reply[0]


async def test_all_and_ids_and_title(db):
    *_, drafts = db
    await run(db, "memo all Quarterly memo")
    assert len(drafts[-1].finding_ids) == 2 and drafts[-1].title == "Quarterly memo"
    await run(db, "memo My own title")
    assert drafts[-1].title == "My own title" and len(drafts[-1].finding_ids) == 1


async def test_at_least_a_severity(db):
    *_, replies, drafts = db
    await run(db, "pentest severity&gt;=high")          # as Slack sends it
    assert len(drafts[-1].finding_ids) == 1
    await run(db, "pentest severity>=low")
    assert len(drafts[-1].finding_ids) == 2             # not the false positive
    await run(db, "pentest severity>=critical")
    assert len(drafts) == 2 and "No open findings match" in replies[-1]
    await run(db, "pentest severity>5")
    assert len(drafts) == 2 and "_Usage:_" in replies[-1]


@pytest.mark.parametrize("change", [
    {"slack_channel": "eng-moved", "slack_channel_id": "C2"},
    {"slack_delivery": "override", "slack_token": "xoxb-clients-own"},
    {"slack_disabled": True},
])
async def test_only_in_the_projects_own_channel(db, change):
    make_session, pr, _user, posts, replies, drafts = db
    async with make_session() as s:
        for key, value in change.items():
            setattr(await s.get(Project, pr.id), key, value)
        await s.commit()
    await run(db, "pentest")
    await run(db, "file 1", role="readonly")
    assert not drafts and not posts
    assert replies[0] == slackcmd.NOT_OURS


async def test_errors_and_permissions(db):
    *_, posts, replies, drafts = db
    await run(db, "pentest tp boom")
    assert "Could not draft the report: No model provider" in posts[-1][0]
    await run(db, "pentest", role="readonly")
    assert "needs the *user* role" in replies[-1]
    await run(db, "secret")
    assert "No report type `secret`" in replies[-1]
    await run(db, "pentest 1,abc")
    assert len(drafts) == 1


async def test_final_asks_for_review_and_approves_nothing(db):
    make_session, pr, user, *_ = db
    async with make_session() as s:
        s.add(ProjectACL(project_id=pr.id, user_id=user.id, role="user"))
        report = Report(project_id=pr.id, title="R", revision=1, created_by=user.id)
        s.add(report)
        await s.flush()
        s.add(ReportRevision(report_id=report.id, revision=1, title="R",
                             markdown="# R", sha256="0" * 64))
        await s.commit()
        rid = report.id
    authz = Authz(ok=True, user=user, project=pr, role="user")
    async with make_session() as s:
        said = await slackcmd.report_thread_reply(s, authz, rid, "`Final`.", None)
    assert "marked for review" in said
    async with make_session() as s:
        kinds = (await s.execute(select(ReportEvent.kind))).scalars().all()
    assert kinds == ["review_requested"]

    authz = Authz(ok=True, user=user, project=pr, role="readonly")
    async with make_session() as s:
        said = await slackcmd.report_thread_reply(s, authz, rid, "final", None)
    assert "role" in said


@pytest.mark.parametrize("pick", ["1,,2", "1,", "1, 2"])
async def test_malformed_id_list_drafts_nothing(db, pick):
    *_, replies, drafts = db
    await run(db, f"pentest {pick}")
    assert not drafts and "_Usage:_" in replies[-1]


async def test_channel_text_cannot_notify(db):
    make_session, *_, posts, _replies, _drafts = db
    async with make_session() as s:
        await s.execute(text("UPDATE report_packs SET name = '<!channel> memo' "
                             "WHERE slug = 'memo'"))
        await s.commit()
    await run(db, "memo all <!here> <@U999> <<@U998>>")
    parent, reply = posts[0][0], posts[1][0]
    assert "<!" not in parent + reply
    assert parent.count("<@") == 1 and "<@U1>" in parent  # the asker only
    assert "<@" not in reply and "<https://oddjob.example/projects/RP/reports|" in reply


async def test_result_goes_to_the_asker_when_the_thread_post_fails(db, monkeypatch):
    *_, replies, _drafts = db

    async def flaky(token, channel, msg, thread_ts=None, blocks=None):
        return Posted(thread_ts is None, "111.1", channel,
                      None if thread_ts is None else "ratelimited")

    monkeypatch.setattr(slack, "post", flaky)
    await run(db, "pentest")
    assert "Draft ready" in replies[-1] and "ratelimited" in replies[-1]
