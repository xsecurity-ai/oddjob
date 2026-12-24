"""A project with Slack off, or with no confirmed channel, asks nobody to join."""
import os
from types import SimpleNamespace

import httpx
import pytest

if not os.environ.get("ODDJOB_TEST_BASE"):
    pytest.skip("needs the test server", allow_module_level=True)

from app import slack
from app.main import app


async def test_prompt_needs_a_channel_and_slack_on(monkeypatch):
    async def listed(token):
        return {"acme-ops": "C0001"}, ""

    monkeypatch.setattr(slack, "list_channels", listed)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport,
                                 base_url=os.environ["ODDJOB_TEST_BASE"]) as web:
        cred = {"username": "admin", "password": "correct-horse-battery-9"}
        await web.post("/api/auth/setup", json=cred)
        token = (await web.post("/api/auth/login", json=cred)).json()["access_token"]
        web.headers["Authorization"] = f"Bearer {token}"
        await web.post("/api/projects", json={"code": "QUIET", "name": "Quiet"})
        cfg = {"delivery": "override", "token": "xoxb-test", "channel": "not-there"}

        async def ask():
            return (await web.get("/api/projects/QUIET/slack/me")).json()["prompt"]

        await web.put("/api/projects/QUIET/slack", json=cfg)
        assert await ask() is False, "the channel does not exist"
        await web.put("/api/projects/QUIET/slack", json={"channel": "acme-ops"})
        assert await ask() is True
        await web.patch("/api/projects/QUIET", json={"slack_channel": "elsewhere"})
        assert await ask() is False, "a moved channel has not been seen"
        await web.put("/api/projects/QUIET/slack", json={"channel": "acme-ops"})
        assert await ask() is True
        # The rotation concerns projects the site bot posts for, only.
        await web.patch("/api/projects/QUIET", json={"slack_delivery": "override"})
        await web.put("/api/projects/QUIET/slack", json={"channel": "acme-ops"})
        kept = await ask()
        await web.patch("/api/settings", json={"values": {"slack.bot_token": "xoxb-next"}})
        assert await ask() is kept
        await web.patch("/api/projects/QUIET", json={"slack_delivery": "site"})
        await web.put("/api/projects/QUIET/slack", json={"channel": "acme-ops"})
        assert await ask() is True
        await web.patch("/api/settings", json={"values": {"slack.channel_prefix": "ops-"}})
        await web.put("/api/projects/QUIET/slack", json={"channel": "acme-ops"})
        assert await ask() is True, "a chosen channel does not move with the prefix"
        done = await web.patch("/api/settings", json={"values": {"slack.bot_token": "xoxb-other"}})
        assert done.status_code == 200, done.text
        assert await ask() is False, "another workspace has not been seen"
        out = (await web.put("/api/projects/QUIET/slack",
                             json={"disabled": True})).json()
        assert out["disabled"] is True and out["active"] is False
        assert await ask() is False
        listed_now = (await web.get("/api/projects")).json()
        rows = listed_now["items"] if isinstance(listed_now, dict) else listed_now
        assert [x["slack_active"] for x in rows if x["code"] == "QUIET"] == [False]


async def test_a_stale_instance_is_silenced(monkeypatch):
    from app.routers import settings

    async def config(session):
        return {"slack.bot_token": "xoxb-test"}

    class Stored:
        async def scalar(self, stmt):
            return True

    monkeypatch.setattr(settings, "load_all", config)
    loaded_before = SimpleNamespace(id=1, slack_disabled=False, slack_channel="c")
    assert await slack.targets_for(Stored(), loaded_before) == []


async def test_no_welcome_once_switched_off(monkeypatch):
    sent = []

    async def post(token, channel, text):
        sent.append(channel)

    class Stored:
        async def scalar(self, stmt):
            return True

    monkeypatch.setattr(slack, "post", post)

    async def targets(session, project):
        return []

    monkeypatch.setattr(slack, "targets_for", targets)
    pr = SimpleNamespace(id=1, slack_disabled=False, codename=None, code="Q")
    assert await slack.opened(Stored(), pr, "xoxb-t", "c", created=False) == []
    assert sent == []


async def test_a_moved_destination_discards_the_lookup(monkeypatch):
    class Session:
        async def execute(self, stmt):
            return SimpleNamespace(scalar_one_or_none=lambda: "stored")

        # `destinations_now` re-reads through this same session.

        async def commit(self):
            pass

    async def targets(session, project):
        return [("xoxb-new" if project == "stored" else "xoxb-old", "c")]

    async def listing(token):
        return {"c": "C1"}, ""

    monkeypatch.setattr(slack, "targets_for", targets)
    monkeypatch.setattr(slack, "list_channels", listing)
    pr = SimpleNamespace(id=1, slack_channel_id=None, slack_channel_checked_at=None)
    assert await slack.refresh_channels(Session(), [pr]) == {1: slack.CHANNEL_UNKNOWN}
    assert pr.slack_channel_id is None


async def test_the_second_workspace_is_skipped_once_switched_off(monkeypatch):
    sent = []

    async def post(token, channel, text, **kw):
        sent.append(token)
        return slack.Posted(ok=True)

    async def targets(session, project):
        return [("xoxb-a", "c"), ("xoxb-b", "c")]

    class Stored:
        def __init__(self):
            self.answers = iter([False, True])

        async def scalar(self, stmt):
            return next(self.answers)

    monkeypatch.setattr(slack, "post", post)
    monkeypatch.setattr(slack, "targets_for", targets)
    pr = SimpleNamespace(id=1, slack_disabled=False, codename=None, code="Q")
    await slack.opened(Stored(), pr, "xoxb-a", "c", created=False)
    assert sent == ["xoxb-a"]
