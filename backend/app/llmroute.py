"""Which of the site's named models a piece of work runs on.

The model Site Config names ("site") is the first; `llm_connections` are the
rest. A project that says nothing about models takes them in turn, least
recently used first, and falls over to the next. A project that chose its own
(a provider, a model, a server, a key or profiles) keeps it, and a project
pinned to one connection uses that one and no other: what somebody keeps
local is never handed to a model they did not choose.
"""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import secretcrypto
from .models import LlmCall, LlmConnection, LlmProfile, Project

PREFIX = "connection:"

#: What a project sets when the choice of model is its own.
_OWN = ("agent_provider", "agent_model", "agent_local_base_url",
        "agent_anthropic_token", "agent_openai_token", "agent_local_token")


def token_of(row: LlmConnection) -> str:
    if row.token_enc:
        try:
            return secretcrypto._open(row.token_enc, row.enc_alg, row.enc_key_id)
        except secretcrypto.SecretDecryptError:
            return ""
    return row.token or ""


def set_token(row: LlmConnection, token: str) -> None:
    row.token = row.token_enc = row.enc_alg = row.enc_key_id = None
    if not token:
        return
    if secretcrypto.enabled():
        row.token_enc, row.enc_alg, row.enc_key_id = secretcrypto.seal(token)
    else:
        row.token = token


def entry(row: LlmConnection, cfg: dict) -> tuple:
    """A connection in the shape app/routers/agent.py resolves."""
    return (row.provider, token_of(row), row.model, PREFIX + row.name,
            row.base_url if row.provider == "local" else None, cfg)


def name_of(source: str) -> str:
    return source.removeprefix(PREFIX) if source.startswith(PREFIX) else source


def _usable(e: tuple) -> bool:
    provider, token, _model, _source, base_url, _cfg = e
    return bool(base_url) if provider == "local" else bool(token)


async def route(session: AsyncSession, pr: Project | None,
                configured: tuple) -> list[tuple]:
    """The chain for work on `pr`, given what Site Config and the project's
    own settings resolve to."""
    cfg = configured[5]
    if pr is not None and pr.llm_connection_id is not None:
        row = await session.get(LlmConnection, pr.llm_connection_id)
        if row is not None:
            found = entry(row, cfg)
            # Switched off: nothing runs, rather than somewhere else.
            return [found if row.enabled else (found[0], "", *found[2:4], None, cfg)]
    if pr is None or any((getattr(pr, f, None) or "").strip() for f in _OWN):
        return [configured]
    if (await session.execute(select(LlmProfile.id).where(
            LlmProfile.project_id == pr.id).limit(1))).first():
        return [configured]
    rows = (await session.execute(
        select(LlmConnection).where(LlmConnection.enabled.is_(True))
        .order_by(LlmConnection.id))).scalars().all()
    # A site on a local model keeps its data here: adding a third party's
    # connection does not send a project there. Pinning one does.
    if configured[0] == "local":
        rows = [r for r in rows if r.provider == "local"]
    if not rows:
        return [configured]
    every = [e for e in (configured, *(entry(r, cfg) for r in rows)) if _usable(e)]
    if not every:
        return [configured]
    names = [name_of(e[3]) for e in every]
    used = dict((await session.execute(
        select(LlmCall.connection, func.max(LlmCall.id))
        .where(LlmCall.connection.in_(names))
        .group_by(LlmCall.connection))).all())
    return sorted(every, key=lambda e: used.get(name_of(e[3]), 0))
