"""`/oddjob tasks` (#7): summary, queue, running, failed and per-ghost views.

Run with ODDJOB_DATABASE_URL set and `uv run pytest tests/test_slack_tasks.py`.
"""
import json
import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import slackcmd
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


async def add(db, *rows):
    async with db[0]() as s:
        s.add_all(rows)
        await s.commit()


@pytest.mark.parametrize("view", ["queue", "running", "failed", "ghost g-one"])
async def test_lists_are_limited_and_skip_result_bodies(db, view, monkeypatch):
    monkeypatch.setattr(slackcmd, "TASKS_MAX_ROWS", 1)
    seen = []

    def spy(conn, cursor, statement, params, context, many):
        seen.append(statement)

    bind = db[0].kw["bind"].sync_engine
    event.listen(bind, "before_cursor_execute", spy)
    try:
        await run(db, f"{view} 48" if view == "failed" else view)
    finally:
        event.remove(bind, "before_cursor_execute", spy)
    full = [q for q in seen if "agent_tasks.args" in q]
    assert full and all("LIMIT" in q for q in full)
    for column in ("output", "summary", "import_result"):
        assert not any(f"agent_tasks.{column}" in q for q in full)


async def test_capped_views_still_report_the_total(db, monkeypatch):
    monkeypatch.setattr(slackcmd, "TASKS_MAX_ROWS", 1)
    out = await run(db, "failed 48")
    assert "last 48 h:* 2" in out and "1 more" in out
    assert "2, in dispatch order" in await run(db, "queue")


async def test_subject_of_every_argument_shape(db):
    pid = db[1].project.id
    await add(db, *(AgentTask(project_id=pid, kind=k, status="queued", args=json.dumps(a))
                    for k, a in (("amass", {"domain": "d.example"}),
                                 ("replay", {"dest_url": "https://r.example/x"}),
                                 ("replay", {"host": "h.example"}))))
    out = await run(db, "queue")
    # Whole subjects. A URL is cut to where it goes: a token can ride in a path.
    subjects = sorted(line.split(" · ")[2] for line in out.splitlines() if " · " in line)
    assert subjects == ["-", "a.example (+1)", "d.example", "h.example", "https://r.example"]


async def test_ghost_names_with_spaces_and_duplicates(db):
    pid = db[1].project.id
    twins = [Agent(project_id=pid, name="scanner  east", callback_key_hash=k)
             for k in ("a", "b")]
    await add(db, *twins)
    assert "nothing queued or running (2 Ghosts share" in await run(db, "ghost scanner  east")
    await add(db, *(AgentTask(project_id=pid, kind="httpx", status="queued", agent_id=g.id)
                    for g in twins))
    out = await run(db, "ghost scanner  east")
    assert "2 queued or running" in out
    assert all(f"ghost {g.id}" in out for g in twins)
