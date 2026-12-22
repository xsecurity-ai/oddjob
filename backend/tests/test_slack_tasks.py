"""`/oddjob tasks` (#7): summary, queue, running, failed and per-ghost views.

Run with ODDJOB_DATABASE_URL set and `uv run pytest tests/test_slack_tasks.py`.
"""
import json
import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app.db import DATABASE_URL, engine
from app.models import Agent, AgentTask, Base, Project, User
from app.slackchat import Authz
from app.slackcmd import _cmd_tasks


@pytest.fixture
async def db():
    schema = "slacktasks_" + uuid4().hex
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
            pr, other = Project(code="TQ", name="Tasks"), Project(code="OTHER", name="Other")
            user = User(username="watcher")
            s.add_all([pr, other, user])
            await s.flush()
            g = Agent(project_id=pr.id, name="g-one", callback_key_hash="x")
            s.add(g)
            await s.flush()
            now = datetime.now(UTC)
            args = json.dumps({"targets": ["a.example", "b.example"]})
            s.add_all([
                AgentTask(project_id=pr.id, kind="nmap", status="queued", args=args),
                AgentTask(project_id=pr.id, kind="httpx", status="queued", agent_id=g.id),
                AgentTask(project_id=pr.id, kind="nuclei", status="running", agent_id=g.id,
                          claimed_at=now, started_at=now - timedelta(minutes=5)),
                AgentTask(project_id=pr.id, kind="nuclei", status="failed",
                          finished_at=now - timedelta(hours=1),
                          error="first line\nscanner exited with status 2"),
                AgentTask(project_id=pr.id, kind="nmap", status="failed",
                          finished_at=now - timedelta(hours=40), error="old failure"),
                AgentTask(project_id=pr.id, kind="nmap", status="done",
                          finished_at=now - timedelta(hours=2)),
                AgentTask(project_id=other.id, kind="nmap", status="queued"),
            ])
            await s.commit()
        yield make_session, Authz(ok=True, user=user, project=pr, role="readonly")
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await engine.dispose()


async def run(db, rest):
    make_session, authz = db
    async with make_session() as s:
        return await _cmd_tasks(s, authz, rest, "https://oddjob.example")


async def test_summary(db):
    out = await run(db, "")
    assert "*Queued:* 2 · *Running:* 1" in out
    assert "1 done · 1 failed · 0 cancelled" in out
    assert "nmap 1" in out and "httpx 1" in out and "projects/TQ/ghosts" in out


async def test_queue_order_kind_filter_and_confinement(db):
    out = await run(db, "queue")
    assert "2, in dispatch order" in out and "a.example (+1)" in out
    assert "pool" in out and "g-one" in out
    nmap = await run(db, "queue nmap")
    assert "nmap" in nmap and "httpx" not in nmap
    assert "Nothing queued" in await run(db, "queue nikto")


async def test_running_failed_and_ghost(db):
    running = await run(db, "running")
    assert "Running in TQ:* 1" in running and "nuclei" in running and "g-one" in running
    failed = await run(db, "failed")
    assert "failed in TQ, last 24 h:* 1".lower() in failed.lower()
    assert "scanner exited with status 2" in failed and "old failure" not in failed
    assert "old failure" in await run(db, "failed 48")
    ghost = await run(db, "ghost g-one")
    assert "2 queued or running" in ghost
    assert "No Ghost" in await run(db, "ghost nobody")


async def test_bad_arguments_get_usage(db):
    assert "_Usage:_" in await run(db, "bogus")
    assert "_Usage:_" in await run(db, "failed abc")
    assert "_Usage:_" in await run(db, "ghost")
