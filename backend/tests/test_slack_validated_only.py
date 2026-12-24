"""The validated_only Slack level (#11): announce only human-confirmed
true positives, once each; never gate inbound chat or commands."""
import asyncio
import os
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import slack
from app.db import DATABASE_URL, engine
from app.models import Base, Project, Target, User, Vuln
from app.routers import findings
from app.slack import Posted, _verbosity_allows


def test_level_table():
    lvl = "validated_only"
    assert not _verbosity_allows(lvl, "finding")
    assert not _verbosity_allows(lvl, "finding", verified=True)
    assert not _verbosity_allows(lvl, "finding", verified=True, transition=True)
    assert _verbosity_allows(lvl, "finding", triage_transition=True)
    for cat in ("membership", "ghost", "other"):
        assert not _verbosity_allows(lvl, cat)
    for other in ("debug", "default", "quality"):
        assert not _verbosity_allows(other, "finding", triage_transition=True)
    # the existing levels are unchanged
    assert _verbosity_allows("debug", "finding") and _verbosity_allows("debug", "ghost")
    assert _verbosity_allows("quality", "finding", verified=True, transition=True)
    assert not _verbosity_allows("quality", "finding")


@pytest.fixture
async def db(monkeypatch):
    schema = "slackvalid_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"}})
    make_session = async_sessionmaker(isolated, expire_on_commit=False)
    posts: list[str] = []

    async def fake_post(token, channel, msg, thread_ts=None, blocks=None):
        posts.append(msg)
        return Posted(True, "1.0", channel, None)

    async def fake_targets(session, project):
        return [("xoxb-test", "C1")]

    monkeypatch.setattr(slack, "post", fake_post)
    monkeypatch.setattr(slack, "targets_for", fake_targets)

    async def all_visible(session, user):
        return None

    async def allowed(session, user, target_id, role):
        return "VO"

    monkeypatch.setattr(findings, "visible_project_ids", all_visible)
    monkeypatch.setattr(findings, "assert_role_for_target", allowed)
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    try:
        async with isolated.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        async with make_session() as s:
            pr = Project(code="VO", name="Valid", slack_verbosity="validated_only")
            loud = Project(code="LOUD", name="Loud", slack_verbosity="debug")
            admin = User(username="triager")
            s.add_all([pr, loud, admin])
            await s.flush()
            t, t2 = Target(project_id=pr.id, host="h.example"), Target(project_id=loud.id,
                                                                       host="l.example")
            s.add_all([t, t2])
            await s.flush()
            v = Vuln(target_id=t.id, title="SQLi", severity="high")
            w = Vuln(target_id=t2.id, title="XSS", severity="medium")
            s.add_all([v, w])
            await s.commit()
            ids = (v.id, w.id)
        yield make_session, admin, ids, posts
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await engine.dispose()


async def triage(db, vid, verdict):
    make_session, admin, _ids, _posts = db
    async with make_session() as s:
        user = await s.get(User, admin.id)
        return await findings._set_triage(s, user, [vid], verdict)


async def test_announced_once_on_true_positive(db):
    _ms, _admin, (vid, _), posts = db
    await triage(db, vid, "false_positive")
    assert posts == []
    await triage(db, vid, "true_positive")
    assert len([p for p in posts if "SQLi" in p]) == 1
    n = len(posts)
    await triage(db, vid, "false_positive")
    await triage(db, vid, "true_positive")
    assert len(posts) == n, "re-triage must not announce twice"


async def test_other_levels_do_not_hear_triage(db):
    _ms, _admin, (_, wid), posts = db
    await triage(db, wid, "true_positive")
    assert posts == []


async def test_concurrent_confirmations_post_once(db, monkeypatch):
    make_session, _admin, (vid, _), posts = db

    async def slow_post(token, channel, msg, thread_ts=None, blocks=None):
        await asyncio.sleep(0.2)
        posts.append(msg)
        return Posted(True, "1.0", channel, None)

    monkeypatch.setattr(slack, "post", slow_post)
    async with make_session() as s:
        v = await s.get(Vuln, vid)
        v.triage = "true_positive"
        pid = (await s.get(Target, v.target_id)).project_id
        await s.commit()

    async def announce():
        async with make_session() as s:
            await findings._announce_confirmed(s, [(pid, vid)])

    await asyncio.gather(announce(), announce())
    assert len([p for p in posts if "SQLi" in p]) == 1


async def test_failed_post_leaves_the_finding_unannounced(db, monkeypatch):
    make_session, _admin, (vid, _), _posts = db

    async def broken(*args, **kwargs):
        raise RuntimeError("slack is down")

    monkeypatch.setattr(slack, "post", broken)
    await triage(db, vid, "true_positive")
    async with make_session() as s:
        assert (await s.get(Vuln, vid)).slack_tp_announced_at is None


async def test_bulk_triage_announces_past_200(db):
    make_session, admin, (vid, _), posts = db
    async with make_session() as s:
        target_id = (await s.get(Vuln, vid)).target_id
        rows = [Vuln(target_id=target_id, title=f"Bulk {i}", severity="low") for i in range(205)]
        s.add_all(rows)
        await s.commit()
        ids = [r.id for r in rows]
    async with make_session() as s:
        await findings._set_triage(s, await s.get(User, admin.id), ids, "true_positive")
    assert any("Bulk 204" in p for p in posts)


def test_inbound_paths_ignore_verbosity():
    """Mentions, thread replies and slash commands are not gated by the
    verbosity level: neither dispatcher consults it."""
    import inspect

    from app import slack_socket, slackchat, slackcmd
    for mod in (slack_socket, slackchat):
        assert "_verbosity" not in inspect.getsource(mod)
    src = inspect.getsource(slackcmd.on_command)
    assert "_verbosity_allows" not in src and "_verbosity_for" not in src
