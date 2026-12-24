"""`/oddjob health` (#5): instance line, ghost states and flags.

Run with ODDJOB_DATABASE_URL set and `uv run pytest tests/test_slack_health.py`.
"""
import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import security
from app.db import DATABASE_URL, engine
from app.models import Agent, AgentTask, Base, Project, User
from app.slackchat import Authz
from app.slackcmd import _cmd_health
from app.version import VERSION


@pytest.fixture
async def db():
    schema = "slackhealth_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"}})
    make_session = async_sessionmaker(isolated, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    try:
        async with isolated.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        async with make_session() as s:
            busy, empty = Project(code="FLEET", name="Fleet"), Project(code="EMPTY", name="Empty")
            user = User(username="viewer")
            s.add_all([busy, empty, user])
            await s.flush()
            now = datetime.now(UTC)
            fresh = Agent(project_id=busy.id, name="g-fresh", callback_key_hash="x",
                          version=VERSION, last_seen=now, last_ip="198.51.100.1",
                          outbound_ip="203.0.113.5")
            lost = Agent(project_id=busy.id, name="g-lost", callback_key_hash="x",
                         version=VERSION, last_seen=now - timedelta(minutes=45))
            old = Agent(project_id=busy.id, name="g-old", callback_key_hash="x",
                        version="0.0.1", last_seen=now)
            s.add_all([fresh, lost, old])
            await s.flush()
            s.add_all([AgentTask(project_id=busy.id, agent_id=fresh.id, kind="httpx",
                                 status="running"),
                       AgentTask(project_id=busy.id, agent_id=fresh.id, kind="httpx",
                                 status="queued"),
                       AgentTask(project_id=busy.id, kind="nuclei", status="queued")])
            await s.commit()
        yield make_session, busy, empty, user
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await engine.dispose()


async def test_project_health_lists_states_and_flags(db):
    make_session, busy, _, user = db
    async with make_session() as s:
        out = await _cmd_health(s, Authz(ok=True, user=user, project=busy, role="readonly"),
                                "", "https://oddjob.example")
    assert f"`{VERSION}`" in out and "database ok" in out
    assert "*Task backlog (FLEET):* 2 queued" in out
    fresh = next(line for line in out.splitlines() if "g-fresh" in line)
    assert "online" in fresh and "1 running / 1 queued" in fresh and "203.0.113.5" in fresh
    assert ":warning:" not in fresh and "198.51.100.1" not in out
    lost = next(line for line in out.splitlines() if "g-lost" in line)
    assert "lost" in lost and "no heartbeat" in lost and "egress IP unknown" in lost
    old = next(line for line in out.splitlines() if "g-old" in line)
    assert "stale version" in old
    assert "projects/FLEET/ghosts" in out


async def test_project_with_no_ghosts(db):
    make_session, _, empty, user = db
    async with make_session() as s:
        out = await _cmd_health(s, Authz(ok=True, user=user, project=empty, role="readonly"),
                                "", None)
    assert "EMPTY* has no Ghosts enrolled" in out


async def test_all_needs_site_admin_and_bad_args_get_usage(db):
    make_session, busy, _, user = db
    authz = Authz(ok=True, user=user, project=busy, role="admin")
    async with make_session() as s:
        assert "site admins" in await _cmd_health(s, authz, "all", None)
        assert "_Usage:_" in await _cmd_health(s, authz, "everything", None)


async def test_all_lists_projects_without_ghosts(db, monkeypatch):
    make_session, busy, _, user = db

    async def yes(session, user_id):
        return True

    monkeypatch.setattr(security, "is_site_admin_member", yes)
    async with make_session() as s:
        out = await _cmd_health(s, Authz(ok=True, user=user, project=busy, role="admin"),
                                "all", None)
    assert "*EMPTY*: 0 ghost(s)" in out and "*FLEET*: 3 ghost(s)" in out


async def test_dead_database_still_reports_the_instance(db):
    _, busy, _, user = db

    class Dead:
        async def execute(self, *_a, **_k):
            raise OSError("down")

        scalar = execute

    out = await _cmd_health(Dead(), Authz(ok=True, user=user, project=busy, role="readonly"),
                            "", None)
    assert f"`{VERSION}`" in out and "unreachable (OSError)" in out
    assert "data unavailable" in out
