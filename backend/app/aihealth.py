"""Whether each configured model connection works.

A connection is one account on one server: provider, address and key. Several
models can be asked over it, so the models are listed under it.

Two sources, and the first outranks the second:

* **Real use.** `providers` reports the outcome of every chat from inside the
  request, so no caller can be forgotten. Tokens and call counts come from
  `llm_calls`.
* **A check every few minutes** that asks the server for its model list. That
  costs no tokens on any provider. It is what tells a server that is down from
  one that nothing has used lately.

Errors are kept as a short type ("rate limited (429)"). A provider's own error
text can quote the prompt, so it is never stored or shown here.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import httpx
from sqlalchemy import case, func, or_, select

from . import llmroute, servicehealth, workers
from .models import HealthSample, LlmCall, LlmConnection, LlmProfile, Project, ServiceHealth

log = logging.getLogger("oddjob.aihealth")

PREFIX = "ai:"
CHECK_EVERY = 300
WARMUP = 20
CHECK_TIMEOUT = httpx.Timeout(10.0, connect=5.0)
#: An error rate means nothing over a handful of calls.
RATE_MIN_ERRORS = 3
RATE_BAD = 0.2
#: A failure older than this is history, not the state of the connection.
RECENT = timedelta(hours=24)


def connection_id(provider: str, base_url: str | None, token: str | None) -> str:
    """Stable for one account on one server. Keyed, so a short local password
    cannot be guessed from it."""
    from .security import SECRET
    key = SECRET.encode() if isinstance(SECRET, str) else SECRET
    said = "\x1f".join((provider, (base_url or "").strip().rstrip("/"),
                        (token or "").strip()))
    return hmac.new(key, said.encode(), hashlib.sha256).hexdigest()[:12]


def http_error_kind(status: int) -> str:
    if status in (401, 403):
        return f"credentials rejected ({status})"
    if status == 404:
        return "model or address not found (404)"
    if status == 429:
        return "rate limited (429)"
    if status >= 500:
        return f"server error ({status})"
    return f"request refused ({status})"


def error_kind(e: Exception) -> str:
    if isinstance(e, httpx.TimeoutException):
        return "timed out"
    if isinstance(e, httpx.ConnectError):
        return "could not connect"
    return f"connection failed ({type(e).__name__})"


class Watch:
    """Posts for one chat, recording how the connection behaved."""

    def __init__(self, provider: str, base_url: str | None, token: str | None,
                 model: str) -> None:
        self.service = PREFIX + connection_id(provider, base_url, token)
        self.model = model
        self.noted = False

    async def post(self, client: httpx.AsyncClient, url: str, **kw: Any) -> httpx.Response:
        t0 = time.perf_counter()
        try:
            r = await client.post(url, **kw)
        except Exception as e:
            await servicehealth.note(self.service, False, self.model, error_kind(e))
            raise
        if r.status_code != 200:
            await servicehealth.note(self.service, False, self.model,
                                     http_error_kind(r.status_code))
        elif not self.noted:
            # Once a chat: a long tool loop would write a row a second.
            self.noted = True
            await servicehealth.note(self.service, True, self.model,
                                     latency_ms=(time.perf_counter() - t0) * 1000)
        return r


# --------------------------------------------------------- what is configured
@dataclass
class Connection:
    id: str
    provider: str
    base_url: str | None
    token: str
    models: set[str] = field(default_factory=set)
    #: "site", or the codes of the projects that configure it themselves.
    used_by: set[str] = field(default_factory=set)

    @property
    def endpoint(self) -> str:
        """Where it goes: never the path, a query or a user name."""
        if self.provider != "local":
            return self.provider
        u = urlsplit(self.base_url or "")
        try:
            port = f":{u.port}" if u.port else ""
        except ValueError:
            port = ""
        return f"{u.hostname or 'unknown'}{port}"


async def connections(session) -> list[Connection]:
    """Every connection the app would use, resolved by the code that uses it."""
    from .agent import modelroute
    from .routers.agent import _resolve, _resolve_with_failover

    found: dict[str, Connection] = {}

    def add(entry, who: str) -> Connection | None:
        provider, token, model, _src, base_url, _cfg = entry
        if not (base_url if provider == "local" else token):
            return None                          # nothing to connect with
        cid = connection_id(provider, base_url, token)
        c = found.setdefault(cid, Connection(cid, provider, base_url, token))
        c.models.add(model)
        c.used_by.add(who)
        return c

    site = await _resolve(session, None)
    if (c := add(site, "site")) is not None:
        for key in modelroute.TASKS:
            c.models.add(modelroute.route(site[5], key, site[2]))
    own = (await session.execute(select(Project).where(
        Project.status != "archived",
        or_(Project.agent_provider.is_not(None),
            Project.agent_anthropic_token.is_not(None),
            Project.agent_openai_token.is_not(None),
            Project.agent_local_base_url.is_not(None),
            Project.agent_local_token.is_not(None),
            Project.agent_model.is_not(None),
            Project.id.in_(select(LlmProfile.project_id)))))).scalars().all()
    for pr in own:
        for entry in await _resolve_with_failover(session, pr):
            add(entry, pr.code)
    for row in (await session.execute(select(LlmConnection).where(
            LlmConnection.enabled.is_(True)))).scalars():
        add(llmroute.entry(row, site[5]), row.name)
    return sorted(found.values(), key=lambda c: ("site" not in c.used_by, c.provider, c.id))


# ------------------------------------------------------------------ the check
@dataclass(frozen=True)
class Check:
    at: datetime
    reachable: bool
    latency_ms: float | None = None
    #: The connection is refused or absent, as a type.
    error: str | None = None


async def check(c: Connection) -> Check:
    """Ask for the model list. Spends no tokens."""
    from .agent.providers import anthropic_auth

    now = datetime.now(UTC)
    kind = "api-key"
    if c.provider == "anthropic":
        headers, kind = anthropic_auth(c.token)
        url = "https://api.anthropic.com/v1/models?limit=1"
    else:
        headers = {"authorization": f"Bearer {c.token}"} if c.token else {}
        url = ("https://api.openai.com/v1/models" if c.provider == "openai"
               else (c.base_url or "").rstrip("/") + "/models")
    t0 = time.perf_counter()
    try:
        async with (httpx.AsyncClient(timeout=CHECK_TIMEOUT) as client,
                    client.stream("GET", url, headers=headers) as r):
            status = r.status_code               # the body is not read
    except Exception as e:                       # noqa: BLE001
        return Check(now, False, error=error_kind(e))
    ms = round((time.perf_counter() - t0) * 1000, 1)
    error = None
    if status >= 500 or status in (401, 403) and kind == "api-key":
        error = http_error_kind(status)
    return Check(now, True, ms, error)


# -------------------------------------------------------------- the judgement
def judge(row: ServiceHealth | None, recent: dict, chk: Check | None,
          now: datetime) -> tuple[str, str | None, str | None]:
    """-> (state, why, what to do). No database and no network."""
    ok_at = servicehealth._aware(row.last_ok_at) if row else None
    err_at = servicehealth._aware(row.last_error_at) if row else None
    failed_last = err_at is not None and (ok_at is None or err_at > ok_at)

    if chk is not None and not chk.reachable and not (
            ok_at is not None and ok_at > chk.at):
        return ("failing", f"the server does not answer: {chk.error}",
                "Check that the model server is running and that the Oddjob "
                "server can reach its address.")
    if failed_last and now - err_at < RECENT:
        why = (row.last_error if row else None) or "failed"
        # An answered request after a refusal is the only proof of recovery.
        return ("failing", f"the last request failed: {why}", _fix(why))
    if chk is not None and chk.error and not (ok_at is not None and ok_at > chk.at):
        return "failing", f"the server answered: {chk.error}", _fix(chk.error)
    for hours, span in ((1, "hour"), (24, "day")):
        errors, total = recent.get(f"errors_{hours}h", 0), recent.get(f"requests_{hours}h", 0)
        if errors >= RATE_MIN_ERRORS and errors >= RATE_BAD * total:
            return ("attention",
                    f"{errors} of {total} requests failed in the last {span}",
                    _fix((row.last_error if row else None) or ""))
    if row is None or (ok_at is None and err_at is None):
        return "unused", "configured, and nothing has used it yet", None
    return "ok", None, None


def _fix(why: str) -> str:
    if "credentials" in why:
        return "Replace the key in Site Config, or in the project's agent settings."
    if "not found" in why:
        return "Check the model name and the server address."
    if "rate limited" in why:
        return "Wait, lower the pace of background drafting, or raise the provider's limit."
    return "Check the provider's status and the connection's settings."


async def exhausted_budgets(session, cfg: dict) -> list[str]:
    """Codes of the projects whose task budget is spent. Empty with no budget."""
    from .agent.taskbudget import Budget
    b = Budget.from_config(cfg)
    if not (b.task_tokens or b.task_turns):
        return []
    over = []
    if b.task_tokens:
        over.append(func.sum(LlmCall.total_tokens) >= b.task_tokens)
    if b.task_turns:
        over.append(func.sum(LlmCall.turns) >= b.task_turns)
    return list((await session.execute(
        select(Project.code).join(LlmCall, LlmCall.project_id == Project.id)
        .where(Project.status == "active")
        .group_by(Project.id, Project.code).having(or_(*over))
        .order_by(Project.code))).scalars())


async def report(session, now: datetime | None = None) -> dict:
    """The AI part of the health page. Two indexed reads and the last check."""
    now = now or datetime.now(UTC)
    day, hour = now - timedelta(hours=24), now - timedelta(hours=1)
    conns = await connections(session)
    names = [PREFIX + c.id for c in conns]
    rows = {r.service: r for r in (await session.execute(
        select(ServiceHealth).where(ServiceHealth.service.in_(names)))).scalars()}

    def within(col):
        return func.coalesce(func.sum(case((HealthSample.at >= hour, col), else_=0)), 0)

    recent: dict[str, dict] = {}
    for svc, ok, err, ok1, err1, ms in (await session.execute(
            select(HealthSample.service, func.sum(HealthSample.ok),
                   func.sum(HealthSample.errors), within(HealthSample.ok),
                   within(HealthSample.errors), func.avg(HealthSample.latency_ms))
            .where(HealthSample.service.in_(names), HealthSample.at >= day)
            .group_by(HealthSample.service))).all():
        recent[svc] = {
            "requests_1h": int(ok1 + err1), "errors_1h": int(err1),
            "requests_24h": int(ok + err), "errors_24h": int(err),
            "latency_ms": round(float(ms)) if ms is not None else None}

    # By provider and model, because that is what a call records.
    calls = (await session.execute(
        select(LlmCall.provider, LlmCall.model, LlmCall.kind, func.count(),
               func.coalesce(func.sum(LlmCall.total_tokens), 0),
               func.coalesce(func.sum(case((LlmCall.created_at >= hour, 1), else_=0)), 0),
               func.coalesce(func.sum(case((LlmCall.created_at >= hour,
                                            LlmCall.total_tokens), else_=0)), 0),
               func.max(LlmCall.created_at))
        .where(LlmCall.created_at >= day)
        .group_by(LlmCall.provider, LlmCall.model, LlmCall.kind))).all()

    def total(rs) -> dict:
        return {"calls_24h": sum(int(r[3]) for r in rs), "tokens_24h": sum(int(r[4]) for r in rs),
                "calls_1h": sum(int(r[5]) for r in rs), "tokens_1h": sum(int(r[6]) for r in rs)}

    out = []
    for c in conns:
        svc = PREFIX + c.id
        chk = worker.checks.get(c.id)
        state, why, fix = judge(rows.get(svc), recent.get(svc, {}), chk, now)
        mine = [r for r in calls if r[0] == c.provider and r[1] in c.models]
        row = rows.get(svc)
        out.append({
            "id": c.id, "state": state, "note": why, "fix": fix,
            "provider": c.provider, "endpoint": c.endpoint,
            "models": sorted(c.models), "used_by": sorted(c.used_by),
            "reachable": chk.reachable if chk else None,
            "checked_at": chk.at.isoformat() if chk else None,
            "check_ms": chk.latency_ms if chk else None,
            "last_ok": row.last_ok_at.isoformat() if row and row.last_ok_at else None,
            "last_error_at": row.last_error_at.isoformat() if row and row.last_error_at else None,
            "last_error": row.last_error if row else None,
            "requests_1h": 0, "errors_1h": 0, "requests_24h": 0, "errors_24h": 0,
            "latency_ms": None, **recent.get(svc, {}), **total(mine),
            # Two connections can serve one model; a call names only the model.
            "usage_shared": any(o is not c and o.provider == c.provider
                                and o.models & c.models for o in conns)})

    kinds: dict[str, list] = {}
    for r in calls:
        kinds.setdefault(r[2], []).append(r)
    states = [c["state"] for c in out]
    return {
        "state": ("off" if not out else "failing" if "failing" in states
                  else "attention" if "attention" in states or worker.over_budget
                  else "ok" if "ok" in states else "unused"),
        "note": None if out else "no model is configured",
        "connections": out,
        "by_kind": [{"kind": k, **total(rs),
                     "last_at": max(r[7] for r in rs).isoformat()}
                    for k, rs in sorted(kinds.items())],
        **total(calls),
        "budget_exhausted": worker.over_budget,
    }


class Worker:
    """Checks every connection, and trims the history the checks read."""

    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self.checks: dict[str, Check] = {}
        self.over_budget: list[str] = []

    async def tick(self) -> str:
        from .db import SessionLocal
        from .routers.settings import load_all
        async with SessionLocal() as s:
            conns = await connections(s)
            # A sum over every call, so it runs here and not on each poll.
            self.over_budget = await exhausted_budgets(s, await load_all(s))
        results = await asyncio.gather(*(check(c) for c in conns), return_exceptions=True)
        self.checks = {c.id: r for c, r in zip(conns, results, strict=True)
                       if isinstance(r, Check)}
        await servicehealth.prune_samples()
        if not conns:
            return "no model is configured"
        up = sum(1 for c in self.checks.values() if c.reachable)
        return f"{up} of {len(conns)} connection(s) answered"

    async def _loop(self) -> None:
        await asyncio.sleep(WARMUP)
        while True:
            try:
                workers.report("ai_check", await self.tick())
            except asyncio.CancelledError:
                raise
            except Exception as e:               # noqa: BLE001
                log.exception("AI connection check failed")
                workers.report("ai_check", error=type(e).__name__)
            await asyncio.sleep(CHECK_EVERY)

    def start(self) -> None:
        if os.environ.get("ODDJOB_AI_CHECK", "1") == "0":
            return
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self.task and not self.task.done():
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass


worker = Worker()
