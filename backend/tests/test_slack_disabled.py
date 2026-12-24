"""A project with Slack off, or with no confirmed channel, asks nobody to join."""
import os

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
        out = (await web.put("/api/projects/QUIET/slack",
                             json={"disabled": True})).json()
        assert out["disabled"] is True and out["active"] is False
        assert await ask() is False
        listed_now = (await web.get("/api/projects")).json()
        rows = listed_now["items"] if isinstance(listed_now, dict) else listed_now
        assert [x["slack_active"] for x in rows if x["code"] == "QUIET"] == [False]
