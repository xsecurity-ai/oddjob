"""The named model connections beside the one Site Config sets (app/llmroute.py).
A token goes in and never comes out."""
from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, llmroute
from ..db import get_session
from ..models import LlmConnection, Project, User
from ..security import get_current_user, require_person, require_site_admin

router = APIRouter(prefix="/api/llm-connections", tags=["agent"])

PROVIDERS = ("anthropic", "openai", "local")


class ConnectionOut(BaseModel):
    id: int
    name: str
    provider: str
    model: str
    enabled: bool
    #: Site admins only.
    base_url: str | None = None
    token_set: bool = False
    price_in: float | None = None
    price_out: float | None = None
    projects_pinned: int = 0


class ConnectionIn(BaseModel):
    name: str = Field(min_length=1, max_length=128, pattern=r"^[\w .:/()-]+$")
    provider: str
    model: str = Field(min_length=1, max_length=128)
    base_url: str | None = Field(None, max_length=500)
    token: str | None = Field(None, max_length=4000)
    enabled: bool = True
    price_in: float | None = Field(None, ge=0)
    price_out: float | None = Field(None, ge=0)


class ConnectionPatch(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=128,
                             pattern=r"^[\w .:/()-]+$")
    provider: str | None = None
    model: str | None = Field(None, min_length=1, max_length=128)
    base_url: str | None = Field(None, max_length=500)
    #: Left out: unchanged. Empty: removed.
    token: str | None = Field(None, max_length=4000)
    enabled: bool | None = None
    price_in: float | None = Field(None, ge=0)
    price_out: float | None = Field(None, ge=0)


async def _out(session: AsyncSession, row: LlmConnection, admin: bool) -> ConnectionOut:
    pinned = await session.scalar(select(func.count(Project.id)).where(
        Project.llm_connection_id == row.id))
    out = ConnectionOut(id=row.id, name=row.name, provider=row.provider,
                        model=row.model, enabled=row.enabled)
    if admin:
        out.base_url, out.price_in, out.price_out = (
            row.base_url, row.price_in, row.price_out)
        out.token_set = bool(row.token or row.token_enc)
        out.projects_pinned = pinned
    return out


def _check(provider: str, base_url: str | None) -> None:
    if provider not in PROVIDERS:
        raise HTTPException(422, f"provider is one of {', '.join(PROVIDERS)}")
    if provider == "local":
        u = urlsplit(base_url or "")
        if u.scheme not in ("http", "https") or not u.hostname or u.username:
            raise HTTPException(422, "a local connection needs an http(s) "
                                     "base_url without credentials in it")


async def _name_free(session: AsyncSession, name: str, but: int = 0) -> None:
    if name.lower() == "site" or await session.scalar(
            select(LlmConnection.id).where(
                func.lower(LlmConnection.name) == name.lower(),
                LlmConnection.id != but)):
        raise HTTPException(409, f"the name {name!r} is taken")


@router.get("", response_model=list[ConnectionOut])
async def list_connections(user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    """The named connections. Addresses, prices and whether a token is held
    are shown to site admins only."""
    rows = (await session.execute(
        select(LlmConnection).order_by(LlmConnection.id))).scalars().all()
    return [await _out(session, r, user.is_site_admin) for r in rows]


@router.post("", response_model=ConnectionOut, status_code=201,
             dependencies=[Depends(require_site_admin)])
async def add_connection(body: ConnectionIn, user: User = Depends(require_person),
                         session: AsyncSession = Depends(get_session)):
    _check(body.provider, body.base_url)
    await _name_free(session, body.name)
    row = LlmConnection(**body.model_dump(exclude={"token"}))
    llmroute.set_token(row, (body.token or "").strip())
    session.add(row)
    await audit.record(session, "ui", "llm.connection.add", user=user,
                       detail=f"connection {body.name}")
    await session.commit()
    await session.refresh(row)
    return await _out(session, row, True)


@router.patch("/{connection_id}", response_model=ConnectionOut,
              dependencies=[Depends(require_site_admin)])
async def edit_connection(connection_id: int, body: ConnectionPatch,
                          user: User = Depends(require_person),
                          session: AsyncSession = Depends(get_session)):
    row = await session.get(LlmConnection, connection_id)
    if row is None:
        raise HTTPException(404, f"no connection {connection_id}")
    sent = body.model_dump(exclude_unset=True)
    provider = sent.get("provider") or row.provider
    base_url = sent.get("base_url", row.base_url)
    _check(provider, base_url)
    # A token is for the server it was entered for, and follows it nowhere.
    moved = provider != row.provider or (base_url or "") != (row.base_url or "")
    if "name" in sent and sent["name"]:
        await _name_free(session, sent["name"], row.id)
    for key in ("name", "provider", "model", "enabled"):
        if sent.get(key) is not None:
            setattr(row, key, sent[key])
    for key in ("base_url", "price_in", "price_out"):
        if key in sent:
            setattr(row, key, sent[key])
    if "token" in sent:
        llmroute.set_token(row, (sent["token"] or "").strip())
    elif moved:
        llmroute.set_token(row, "")
    await audit.record(session, "ui", "llm.connection.edit", user=user,
                       detail=f"connection {row.name}: {', '.join(sorted(sent))}")
    await session.commit()
    await session.refresh(row)
    return await _out(session, row, True)


@router.delete("/{connection_id}", status_code=204,
               dependencies=[Depends(require_site_admin)])
async def delete_connection(connection_id: int, user: User = Depends(require_person),
                            session: AsyncSession = Depends(get_session)):
    """Delete one no project is pinned to: unpinning on delete would send a
    project's data to a model nobody chose for it."""
    row = await session.get(LlmConnection, connection_id)
    if row is None:
        raise HTTPException(404, f"no connection {connection_id}")
    if await session.scalar(select(func.count(Project.id)).where(
            Project.llm_connection_id == row.id)):
        raise HTTPException(409, "projects are pinned to it; change them first")
    await audit.record(session, "ui", "llm.connection.delete", user=user,
                       detail=f"connection {row.name}")
    await session.delete(row)
    await session.commit()
