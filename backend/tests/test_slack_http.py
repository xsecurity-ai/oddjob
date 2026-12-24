"""Slack over HTTPS Request URLs (#10): signature checks, mode gate, dispatch."""
import hashlib
import hmac
import json
import os
import time
from urllib.parse import urlencode

import pytest
from httpx import ASGITransport, AsyncClient

if not os.environ.get("ODDJOB_DATABASE_URL"):
    pytest.skip("app.db needs ODDJOB_DATABASE_URL", allow_module_level=True)

from app.routers import slack_http
from app.routers.slack_http import verify

SECRET = "test-signing-secret"


def sign(body: bytes, ts: int | None = None, secret: str = SECRET) -> dict:
    ts = int(time.time()) if ts is None else ts
    base = b"v0:" + str(ts).encode() + b":" + body
    sig = "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()
    return {"X-Slack-Request-Timestamp": str(ts), "X-Slack-Signature": sig}


def test_verify():
    body = b'{"a":1}'
    h = sign(body)
    ts, sig = h["X-Slack-Request-Timestamp"], h["X-Slack-Signature"]
    assert verify(SECRET, ts, sig, body)
    assert not verify(SECRET, ts, sig, body + b" ")
    assert not verify("other", ts, sig, body)
    assert not verify(SECRET, ts, sig, body, now=int(ts) + 301)
    assert not verify("", ts, sig, body)
    assert not verify(SECRET, "nope", sig, body)
    assert not verify(SECRET, ts, None, body)


class FakeWorker:
    def __init__(self):
        self.bot_user_id = "UBOT"
        self.events, self.commands = [], []

    def submit_event(self, event, token):
        self.events.append((event, token))
        return True

    def submit_command(self, payload, token):
        self.commands.append((payload, token))


@pytest.fixture
def app(monkeypatch):
    from fastapi import FastAPI
    cfg = {"slack.inbound_mode": "http", "slack.signing_secret": SECRET,
           "slack.bot_token": "xoxb-1", "slack.answer_questions": True,
           "slack.enabled": True}

    class _S:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

    async def load_all(_s):
        return cfg

    import app.routers.settings as settings_mod
    import app.slack_socket as sock
    monkeypatch.setattr(slack_http, "SessionLocal", _S)
    monkeypatch.setattr(settings_mod, "load_all", load_all)
    fake = FakeWorker()
    monkeypatch.setattr(sock, "worker", fake)
    a = FastAPI()
    a.include_router(slack_http.router)
    return a, cfg, fake


async def post(a, path, body: bytes, headers: dict):
    async with AsyncClient(transport=ASGITransport(app=a), base_url="http://t") as c:
        return await c.post(path, content=body, headers=headers)


async def test_url_verification_and_event_dispatch(app):
    a, _cfg, fake = app
    body = json.dumps({"type": "url_verification", "challenge": "abc"}).encode()
    r = await post(a, "/api/slack/events", body, sign(body))
    assert r.status_code == 200 and r.json() == {"challenge": "abc"}
    ev = {"type": "app_mention", "text": "hi", "channel": "C1", "user": "U1", "ts": "1.0"}
    body = json.dumps({"type": "event_callback", "event": ev}).encode()
    r = await post(a, "/api/slack/events", body, sign(body))
    assert r.status_code == 200 and fake.events == [(ev, "xoxb-1")]
    r = await post(a, "/api/slack/events", body, {**sign(body), "X-Slack-Retry-Num": "1"})
    # A retry may be the first delivery to arrive; on_event de-duplicates.
    assert r.status_code == 200 and len(fake.events) == 2


async def test_event_is_retryable_until_identity_is_known(app):
    a, _cfg, fake = app
    fake.bot_user_id = None
    body = json.dumps({"type": "event_callback", "event": {"type": "app_mention"}}).encode()
    r = await post(a, "/api/slack/events", body, sign(body))
    assert r.status_code == 503 and fake.events == []


async def test_oversized_body_is_refused_without_reading_it_all(app):
    a, _cfg, _fake = app
    sent = []

    async def upload():
        for _ in range(64):
            sent.append(1)
            yield b"x" * (256 * 1024)

    r = await post(a, "/api/slack/events", upload(), {})
    assert r.status_code == 413 and len(sent) < 8


@pytest.mark.parametrize("mode, credential", [
    ("http", "slack.signing_secret"), ("socket", "slack.app_token")])
async def test_status_is_mode_aware(app, mode, credential):
    from app.routers.agent import slack_status
    _a, cfg, fake = app
    fake.connected, fake.last = False, None
    cfg.update({"slack.inbound_mode": mode, "slack.signing_secret": "",
                "slack.app_token": "", credential: "set"})
    status = await slack_status(None, None)
    assert status.mode == mode and status.configured
    assert status.connected is (mode == "http")


async def test_command_dispatch(app):
    a, _cfg, fake = app
    body = urlencode({"command": "/oddjob", "text": "health", "user_id": "U1",
                      "channel_id": "C1", "response_url": "https://hook"}).encode()
    r = await post(a, "/api/slack/commands", body,
                   {**sign(body), "Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 200
    payload, token = fake.commands[0]
    assert payload["text"] == "health" and payload["channel_id"] == "C1" and token == "xoxb-1"


async def test_rejections(app):
    a, cfg, fake = app
    body = b'{"type":"event_callback","event":{}}'
    assert (await post(a, "/api/slack/events", body, sign(body, secret="wrong"))).status_code == 401
    assert (await post(a, "/api/slack/events", body,
                       sign(body, ts=int(time.time()) - 600))).status_code == 401
    assert (await post(a, "/api/slack/events", body, {})).status_code == 401
    cfg["slack.signing_secret"] = ""
    assert (await post(a, "/api/slack/events", body, sign(body))).status_code == 503
    cfg["slack.inbound_mode"] = "socket"
    assert (await post(a, "/api/slack/commands", body, sign(body))).status_code == 404
    assert fake.events == [] and fake.commands == []
