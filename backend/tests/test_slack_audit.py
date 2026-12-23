"""`/oddjob audit` (#9): ghost IP history and project audit events.

Run with ODDJOB_DATABASE_URL set and `uv run pytest tests/test_slack_audit.py`.
"""
import csv
import io
import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import slackcmd
from app.db import DATABASE_URL, engine
from app.models import (
    AuditEvent,
    Base,
    GhostIpHistory,
    Project,
    User,
    UserSlackIdentity,
)
from app.slack import workspace_key
from app.slackchat import Authz
from app.slackcmd import _cmd_audit, parse_since


@pytest.fixture
async def db():
    schema = "slackaudit_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"}})
    make_session = async_sessionmaker(isolated, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    try:
        async with isolated.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        now = datetime.now(UTC)
        async with make_session() as s:
            born = now - timedelta(days=30)
            pr = Project(code="AUD", name="Audit", created_at=born)
            other = Project(code="ELSE", name="Else", created_at=born)
            user = User(username="auditor")
            s.add_all([pr, other, user])
            await s.flush()
            s.add_all([
                GhostIpHistory(project_id=pr.id, ghost_name="g1", ip="203.0.113.1",
                               allocated_at=now - timedelta(days=10),
                               released_at=now - timedelta(days=9)),
                GhostIpHistory(project_id=pr.id, ghost_name="g1", ip="203.0.113.2",
                               allocated_at=now - timedelta(days=9)),
                GhostIpHistory(project_id=other.id, ghost_name="x", ip="198.51.100.9",
                               allocated_at=now),
                AuditEvent(at=now - timedelta(hours=2), source="ui", action="vuln.triage",
                           username="alice", project_code="AUD", detail="#5 -> true_positive"),
                AuditEvent(at=now - timedelta(days=3), source="ui", action="ghost.enroll",
                           username="bob", project_code="AUD", detail="g1"),
                AuditEvent(at=now - timedelta(minutes=5), source="api", action="request",
                           username="alice", project_code="AUD", detail="GET /x"),
                AuditEvent(at=now, source="ui", action="vuln.triage", username="eve",
                           project_code="ELSE", detail="not yours"),
            ])
            await s.commit()
        yield make_session, pr, user
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await engine.dispose()


async def run(db, rest, role="admin"):
    make_session, pr, user = db
    async with make_session() as s:
        return await _cmd_audit(s, Authz(ok=True, user=user, project=pr, role=role), rest)


def test_parse_since():
    now = datetime(2026, 12, 22, tzinfo=UTC)
    assert parse_since("24h", now) == now - timedelta(hours=24)
    assert parse_since("7d", now) == now - timedelta(days=7)
    assert parse_since("2026-12-01", now) == datetime(2026, 12, 1, tzinfo=UTC)
    assert parse_since("vuln.triage", now) is None


async def test_ips_history_and_window(db):
    out = await run(db, "ips", role="readonly")
    assert "203.0.113.1" in out and "203.0.113.2" in out and "active" in out
    assert "198.51.100.9" not in out
    recent = await run(db, "ips 2d", role="readonly")
    assert "203.0.113.2" in recent and "203.0.113.1" not in recent


async def test_events_filters_confinement_and_admin(db):
    out = await run(db, "events")
    assert "vuln.triage" in out and "ghost.enroll" in out
    assert "GET /x" not in out and "not yours" not in out
    assert out.index("vuln.triage") < out.index("ghost.enroll")
    day = await run(db, "events 24h")
    assert "vuln.triage" in day and "ghost.enroll" not in day
    only = await run(db, "events 7d ghost")
    assert "ghost.enroll" in only and "vuln.triage" not in only
    assert "need project admin" in await run(db, "events", role="readonly")


async def test_actor_and_cap(db, monkeypatch):
    out = await run(db, "actor @alice")
    assert "alice" in out and "bob" not in out
    assert "No audit events by `nobody`" in await run(db, "actor nobody")
    monkeypatch.setattr(slackcmd, "AUDIT_MAX_ROWS", 1)
    capped = await run(db, "events")
    assert "(2, newest first)" in capped and "1 more" in capped
    assert "_Usage:_" in await run(db, "nonsense")


async def add_event(db, **kw):
    async with db[0]() as s:
        s.add(AuditEvent(source="ui", action="vuln.triage", project_code="AUD",
                         **{"at": datetime.now(UTC), "username": "alice", **kw}))
        await s.commit()


async def test_a_reused_code_does_not_inherit_history(db):
    await add_event(db, at=datetime.now(UTC) - timedelta(days=40), username="former",
                    detail="previous engagement")
    assert "previous engagement" not in await run(db, "events")
    assert "No audit events" in await run(db, "actor former")


async def test_events_are_real_csv(db):
    note = 'first, "quoted"\nsecond'
    await add_event(db, detail=note)
    out = await run(db, "events")
    rows = list(csv.reader(io.StringIO(out.split("```")[1].strip())))
    assert rows[1][4] == note


async def test_actor_accepts_a_slack_mention(db):
    async with db[0]() as s:
        alice = User(username="alice")
        s.add(alice)
        await s.flush()
        s.add(UserSlackIdentity(user_id=alice.id, workspace_key=workspace_key("xoxb-t"),
                                handle="al", slack_user_id="U7",
                                confirmed_at=datetime.now(UTC)))
        await s.commit()
    make_session, pr, user = db
    authz = Authz(ok=True, user=user, project=pr, role="admin")
    async with make_session() as s:
        for mention in ("<@U7>", "<@U7|al>", "<@U7|Al Smith>"):
            out = await _cmd_audit(s, authz, f"actor {mention} 24h", bot_token="xoxb-t")
            assert "by `alice`" in out and "#5" in out
        out = await _cmd_audit(s, authz, "actor <@U8>", bot_token="xoxb-t")
    assert "not linked" in out
