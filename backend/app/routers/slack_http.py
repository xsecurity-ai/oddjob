"""Slack over HTTPS Request URLs instead of Socket Mode (#10).

With `slack.inbound_mode = http` Slack POSTs events and slash commands to
this server, and Oddjob needs only the bot token (xoxb-) plus the app's
signing secret, which authenticates inbound requests and grants no API
access. Every request is verified (Slack's v0 HMAC-SHA256 over
`v0:<timestamp>:<raw body>`, with a five-minute replay window) before
anything is parsed, acknowledged at once, and handed to the same
dispatchers the websocket uses, so the two modes behave identically.

These routes carry no Oddjob login: Slack cannot hold one. The signature
is the authentication, and in socket mode they answer 404.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from urllib.parse import parse_qs

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, Response

from ..db import SessionLocal

router = APIRouter(prefix="/api/slack", tags=["slack"])

#: Slack's own replay window.
MAX_SKEW_SECONDS = 300
#: Slack payloads are small; anything bigger is not from Slack.
MAX_BODY = 1 << 20


def verify(secret: str, timestamp: str | None, signature: str | None,
           body: bytes, now: float | None = None) -> bool:
    """Slack request signing, v0. Constant-time compare; stale is refused."""
    if not secret or not timestamp or not signature:
        return False
    try:
        ts = int(timestamp)
    except ValueError:
        return False
    if abs((now if now is not None else time.time()) - ts) > MAX_SKEW_SECONDS:
        return False
    base = b"v0:" + timestamp.encode() + b":" + body
    want = "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, signature)


async def _verified(request: Request) -> tuple[bytes, dict]:
    """The raw body and settings, or an HTTPException. Nothing is parsed
    until the signature checks out."""
    from .settings import load_all
    async with SessionLocal() as s:
        cfg = await load_all(s)
    if str(cfg.get("slack.inbound_mode") or "socket") != "http" \
            or not cfg.get("slack.enabled", True):
        raise HTTPException(404, "not found")
    secret = str(cfg.get("slack.signing_secret") or "").strip()
    if not secret:
        raise HTTPException(503, "slack http mode has no signing secret configured")
    body = await request.body()
    if len(body) > MAX_BODY:
        raise HTTPException(413, "too large")
    if not verify(secret, request.headers.get("X-Slack-Request-Timestamp"),
                  request.headers.get("X-Slack-Signature"), body):
        raise HTTPException(401, "bad signature")
    return body, cfg


def _bot_token(cfg: dict) -> str:
    return str(cfg.get("slack.bot_token") or "").strip()


@router.post("/events")
async def events(request: Request):
    body, cfg = await _verified(request)
    try:
        payload = json.loads(body)
    except ValueError:
        raise HTTPException(400, "not json") from None
    if payload.get("type") == "url_verification":
        return JSONResponse({"challenge": payload.get("challenge", "")})
    # Slack retries when an ack is late. We ack at once, so a retry is a
    # duplicate of something already being handled.
    if request.headers.get("X-Slack-Retry-Num"):
        return Response(status_code=200)
    if payload.get("type") == "event_callback":
        from ..slack_socket import worker
        if bool(cfg.get("slack.answer_questions", False)) and worker.bot_user_id:
            worker.submit_event(payload.get("event") or {}, _bot_token(cfg))
    return Response(status_code=200)


@router.post("/commands")
async def commands(request: Request):
    body, cfg = await _verified(request)
    form = {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace")).items()}
    from ..slack_socket import worker
    worker.submit_command(form, _bot_token(cfg))
    # An empty 200 is the ack; the answer goes to the response_url.
    return Response(status_code=200)


@router.post("/interactive")
async def interactive(request: Request):
    """Buttons and other interactivity: verified and acknowledged. Nothing
    interactive is wired yet; the route exists so the Request URL can be
    set once."""
    await _verified(request)
    return Response(status_code=200)
