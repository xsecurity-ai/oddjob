"""`/oddjob vuln` and `/oddjob vulns` post to the channel as a thread (#6).

Run with ODDJOB_DATABASE_URL set and `uv run pytest tests/test_slack_vuln_threads.py`.
"""
import os
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("needs a PostgreSQL database", allow_module_level=True)

from app import slack, slackcmd
from app.db import DATABASE_URL, engine
from app.models import (
    Base,
    Project,
    Target,
    TargetAddress,
    User,
    Vuln,
    target_address_links,
)
from app.slackchat import Authz


@pytest.fixture
async def db(monkeypatch):
    schema = "slackvuln_" + uuid4().hex
    isolated = create_async_engine(DATABASE_URL, connect_args={
        "server_settings": {"search_path": f"{schema},public"}})
    make_session = async_sessionmaker(isolated, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.execute(text(f"CREATE SCHEMA {schema}"))
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS pg_trgm"))
    posts, replies = [], []

    async def fake_post(token, channel, msg, thread_ts=None, blocks=None):
        posts.append((channel, thread_ts, msg))
        return slack.Posted(ok=True, ts=f"ts{len(posts)}")

    async def fake_respond(url, msg, *, in_channel=False):
        replies.append(msg)

    monkeypatch.setattr(slack, "post", fake_post)
    monkeypatch.setattr(slackcmd, "_respond", fake_respond)
    try:
        async with isolated.begin() as conn:
            await conn.run_sync(lambda c: Base.metadata.create_all(c, checkfirst=False))
        async with make_session() as s:
            pr, other = Project(code="VT", name="Vuln threads"), Project(code="OT", name="Other")
            user = User(username="asker")
            s.add_all([pr, other, user])
            await s.flush()
            t = Target(project_id=pr.id, host="web.example")
            foreign = Target(project_id=other.id, host="foreign.example")
            s.add_all([t, foreign])
            await s.flush()
            low = Vuln(target_id=t.id, title="Low thing", severity="low")
            crit_fp = Vuln(target_id=t.id, title="Crit FP", severity="critical",
                           triage="false_positive")
            crit_tp = Vuln(target_id=t.id, title="Crit TP", severity="critical",
                           triage="true_positive")
            hidden = Vuln(target_id=foreign.id, title="Not yours", severity="high")
            s.add_all([low, crit_fp, crit_tp, hidden])
            await s.commit()
        authz = Authz(ok=True, user=user, project=pr, role="readonly")
        yield make_session, authz, t, (low, crit_fp, crit_tp, hidden), posts, replies
    finally:
        await isolated.dispose()
        async with engine.begin() as conn:
            await conn.execute(text(f"DROP SCHEMA {schema} CASCADE"))
        await engine.dispose()


KW = {"bot_token": "xoxb-test", "channel_id": "C1", "user_id": "U1",
      "response_url": "https://hook"}


async def test_vuln_posts_to_channel(db):
    make_session, authz, _, (_, _, crit_tp, hidden), posts, replies = db
    async with make_session() as s:
        await slackcmd._cmd_vuln_thread(s, authz, str(crit_tp.id), None, **KW)
        await slackcmd._cmd_vuln_thread(s, authz, str(hidden.id), None, **KW)
    assert len(posts) == 1 and posts[0][0] == "C1" and posts[0][1] is None
    assert f"#{crit_tp.id}" in posts[0][2] and "<@U1>" in posts[0][2]
    # Another project's finding is not posted anywhere, only refused to the asker.
    assert len(replies) == 1 and "No finding" in replies[0]


async def test_vulns_threads_one_reply_per_finding_worst_first(db):
    make_session, authz, target, (low, crit_fp, crit_tp, _), posts, replies = db
    async with make_session() as s:
        await slackcmd._cmd_vulns_thread(s, authz, target.host, None, **KW)
    parent, *thread = posts
    assert parent[1] is None and "3 finding(s)" in parent[2]
    assert all(p[1] == "ts1" for p in thread)
    order = [next(v.id for v in (low, crit_fp, crit_tp) if f"*#{v.id} " in p[2]) for p in thread]
    assert order == [crit_tp.id, crit_fp.id, low.id]
    assert not replies


async def test_vulns_by_id_unknown_and_foreign_targets(db, monkeypatch):
    make_session, authz, target, _, posts, replies = db
    async with make_session() as s:
        await slackcmd._cmd_vulns_thread(s, authz, str(target.id), None, **KW)
        n = len(posts)
        await slackcmd._cmd_vulns_thread(s, authz, "foreign.example", None, **KW)
        await slackcmd._cmd_vulns_thread(s, authz, "", None, **KW)
    assert n == 4 and len(posts) == 4
    assert "No target" in replies[0] and "_Usage:_" in replies[1]


async def test_vulns_caps_the_thread(db, monkeypatch):
    make_session, authz, target, _, posts, _ = db
    monkeypatch.setattr(slackcmd, "VULNS_THREAD_PAGE", 2)
    async with make_session() as s:
        await slackcmd._cmd_vulns_thread(s, authz, target.host, "https://oj.example", **KW)
    assert len(posts) == 1 + 2 + 1 and "1 more" in posts[-1][2]


async def test_finding_text_cannot_notify(db):
    make_session, authz, target, (low, *_), posts, _ = db
    async with make_session() as s:
        row = await s.get(Vuln, low.id)
        row.title, row.description = "<!channel> t", "<!here> <@U999> <<@U998>>"
        await s.commit()
    async with make_session() as s:
        await slackcmd._cmd_vuln_thread(s, authz, str(low.id), "https://oj.example", **KW)
        await slackcmd._cmd_vulns_thread(s, authz, target.host, None, **KW)
    body = "".join(p[2] for p in posts)
    assert "<!" not in body and "<@U99" not in body
    assert "<@U1>" in posts[0][2] and "<https://oj.example/" in posts[0][2]


async def test_vulns_by_ip_resolves_linked_addresses(db):
    make_session, authz, target, _, posts, replies = db
    async with make_session() as s:
        address = TargetAddress(project_id=authz.project.id, address="192.0.2.10", version=4)
        s.add(address)
        await s.flush()
        await s.execute(target_address_links.insert().values(
            target_id=target.id, address_id=address.id))
        await s.commit()
    async with make_session() as s:
        await slackcmd._cmd_vulns_thread(s, authz, "192.0.2.10", None, **KW)
    assert "3 finding(s) on `web.example`" in posts[0][2]

    async with make_session() as s:
        twin = Target(project_id=authz.project.id, host="api.example")
        s.add(twin)
        await s.flush()
        await s.execute(target_address_links.insert().values(
            target_id=twin.id, address_id=address.id))
        await s.commit()
    posts.clear()
    async with make_session() as s:
        await slackcmd._cmd_vulns_thread(s, authz, "192.0.2.10", None, **KW)
    assert not posts and "2 targets answer" in replies[-1]
    assert "web.example" in replies[-1] and "api.example" in replies[-1]


@pytest.mark.parametrize("fails_after", [0, 2])
async def test_vulns_sends_unposted_findings_privately(db, monkeypatch, fails_after):
    make_session, authz, target, (low, crit_fp, crit_tp, _), _, replies = db
    sent = []

    async def failing(token, channel, msg, thread_ts=None, blocks=None):
        sent.append(msg)
        if len(sent) > fails_after:
            return slack.Posted(ok=False, error="not_in_channel")
        return slack.Posted(ok=True, ts="ts1")

    monkeypatch.setattr(slack, "post", failing)
    async with make_session() as s:
        await slackcmd._cmd_vulns_thread(s, authz, target.host, None, **KW)
    assert len(sent) == fails_after + 1  # stops at the first failure
    private = "".join(replies)
    assert "not_in_channel" in private and f"*#{low.id} " in private
    assert f"*#{crit_fp.id} " in private
    # What did reach the thread is not repeated.
    assert (f"*#{crit_tp.id} " in private) == (fails_after == 0)


async def test_private_fallback_fits_slack_reply_limits(db):
    *_, replies = db

    async def on():
        return False

    await slackcmd._respond_batched("https://hook", "lead", ["x" * 3600] * 20, on)
    assert 1 < len(replies) <= 5 and all(len(r) <= 30_000 for r in replies)
    assert sum(r.count("x" * 3600) for r in replies) == 20
