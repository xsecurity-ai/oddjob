"""External MCP servers: which there are, what they offer, who may use them.

    GET    /api/mcp-servers?project=        servers a person can see
    POST   /api/mcp-servers                 add one (site admin, signed in)
    PATCH  /api/mcp-servers/{id}            change or switch it
    DELETE /api/mcp-servers/{id}
    POST   /api/mcp-servers/{id}/check      ask it for its tools
    PATCH  /api/mcp-servers/{id}/tools/{n}  one tool's two switches
    PUT    /api/mcp-servers/{id}/allow      let a project's data go there

All of it is a person's to decide: an API key and a tool are refused. A stored
key is never returned. See app/mcpclient.py.
"""
from __future__ import annotations

import re
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, mcpclient, secretcrypto, tooldefs, toolrun, toolstats
from ..agent import roster
from ..db import get_session
from ..models import (
    McpServer,
    Project,
    ProjectMcpServer,
    ToolCallDay,
    ToolPolicy,
    User,
    utcnow,
)
from ..security import (
    get_current_user,
    is_site_admin_member,
    require_person,
    require_project,
    visible_project_ids,
)
from .projects import resolve_project
from .toolcatalog import PolicyIn, store_policy

router = APIRouter(prefix="/api/mcp-servers", tags=["tools"])

Agent = Literal["assistant", "slack", "mission"]
#: Headers that frame the request rather than sign it in.
_NOT_AUTH = {"host", "content-length", "content-type", "transfer-encoding", "connection",
             "accept", "accept-encoding", "mcp-session-id", "mcp-protocol-version"}


async def site_admin(user: User = Depends(require_person),
                     session: AsyncSession = Depends(get_session)) -> User:
    if not await is_site_admin_member(session, user.id):
        raise HTTPException(403, "only a site admin can change MCP servers")
    return user


class _Fields(BaseModel):
    @field_validator("url", check_fields=False)
    @classmethod
    def _url(cls, v):
        return None if v is None else mcpclient.check_url(v)

    @field_validator("header", check_fields=False)
    @classmethod
    def _header(cls, v):
        if v is not None and (not re.fullmatch(r"[A-Za-z0-9-]{1,64}", v)
                              or v.lower() in _NOT_AUTH):
            raise ValueError("that is not a header a key is sent in")
        return v


class ServerIn(_Fields):
    slug: str = Field(pattern=r"^[a-z][a-z0-9]{1,19}$")
    name: str = Field(min_length=1, max_length=80)
    url: str = Field(max_length=500)
    header: str = "Authorization"
    secret: str = Field(default="", max_length=8000)
    agents: list[Agent] = ["assistant"]


class ServerPatch(_Fields):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    url: str | None = Field(default=None, max_length=500)
    header: str | None = None
    #: Left out keeps the stored key; empty removes it.
    secret: str | None = Field(default=None, max_length=8000)
    agents: list[Agent] | None = None
    enabled: bool | None = None


def _keep(row: McpServer, secret: str) -> None:
    # Not a validator: what one refuses is repeated in the answer.
    if not re.fullmatch(r"[\x20-\x7e]*", secret.strip()):
        raise HTTPException(422, "the key has characters a header cannot carry")
    secretcrypto.apply(row, secret.strip())


async def _row(session: AsyncSession, server_id: int, *, lock: bool = False) -> McpServer:
    row = await session.get(McpServer, server_id, with_for_update=lock)
    if row is None:
        raise HTTPException(404, f"no MCP server {server_id}")
    return row


@router.get("")
async def servers(project: str | None = Query(None),
                  user: User = Depends(get_current_user),
                  session: AsyncSession = Depends(get_session)):
    """Each server, whether it works, and its tools. Where it is, and how its
    key is sent, are for site admins."""
    admin = await is_site_admin_member(session, user.id)
    pid = None
    if project:
        pr = await resolve_project(session, project)
        visible = await visible_project_ids(session, user)
        if visible is not None and pr.id not in visible:
            raise HTTPException(404, f"no project {project!r}")
        pid = pr.id
    q = select(McpServer).order_by(McpServer.name, McpServer.id)
    if not admin:
        q = q.where(McpServer.enabled.is_(True))
    rows = (await session.execute(q)).scalars().all()
    allowed = set((await session.execute(select(ProjectMcpServer.server_id).where(
        ProjectMcpServer.project_id == pid))).scalars()) if pid else set()
    approval = await toolrun.policies(session)
    calls: dict[str, int] = {}
    if admin:
        await toolstats.flush(session)
        calls = dict((await session.execute(
            select(ToolCallDay.tool, func.sum(ToolCallDay.calls))
            .where(ToolCallDay.tool.startswith(tooldefs.EXTERNAL, autoescape=True),
                   ToolCallDay.day > utcnow().date() - timedelta(days=roster.DAYS))
            .group_by(ToolCallDay.tool))).all())
    items = []
    for r in rows:
        tools = [{"name": t["as"], "title": t["name"], "description": t["description"],
                  "enabled": not toolstats.is_off(t["as"]),
                  "require_approval": approval.get(t["as"], True),
                  "calls": calls.get(t["as"], 0) if admin else None}
                 for t in r.tools or []]
        item = {"id": r.id, "slug": r.slug, "name": r.name, "enabled": r.enabled,
                "agents": r.agents, "tools": tools, "tools_at": r.tools_at,
                "last_ok_at": r.last_ok_at, "last_error": r.last_error,
                "last_error_at": r.last_error_at, "latency_ms": r.latency_ms,
                "allowed": r.id in allowed if pid else None}
        if admin:
            item |= {"url": r.url, "header": r.header,
                     "has_secret": bool(r.secret or r.secret_enc)}
        items.append(item)
    return {"items": items, "can_edit": admin, "days": roster.DAYS}


@router.post("", status_code=201)
async def add_server(body: ServerIn, user: User = Depends(site_admin),
                     session: AsyncSession = Depends(get_session)):
    row = McpServer(slug=body.slug, name=body.name.strip(), url=body.url, header=body.header,
                    agents=sorted(set(body.agents)), enabled=False, created_by_id=user.id)
    _keep(row, body.secret)
    session.add(row)
    try:
        await session.flush()
    except IntegrityError:
        raise HTTPException(409, f"there is already a server called {body.slug}") from None
    await audit.record(session, "ui", "mcp.server_add", user=user,
                       detail=f"{row.slug} at {row.url}, switched off")
    await session.commit()
    return {"id": row.id, "slug": row.slug, "enabled": False}


@router.patch("/{server_id}")
async def change_server(server_id: int, body: ServerPatch, user: User = Depends(site_admin),
                        session: AsyncSession = Depends(get_session)):
    row = await _row(session, server_id, lock=True)
    said = body.model_dump(exclude_unset=True, exclude_none=True)
    moved = body.url is not None and mcpclient.origin(body.url) != mcpclient.origin(row.url)
    dropped = False
    if moved:
        # The key, the tools and each project's yes were for the other place.
        dropped = bool(row.secret or row.secret_enc) and body.secret is None
        secretcrypto.apply(row, "")
        await session.execute(delete(ProjectMcpServer).where(
            ProjectMcpServer.server_id == row.id))
        await _forget_tools(session, row)
        row.enabled = False
    for key in ("name", "url", "header", "enabled"):
        if key in said and not (moved and key == "enabled"):
            setattr(row, key, said[key])
    if body.agents is not None:
        row.agents = sorted(set(body.agents))
    if body.secret is not None:
        _keep(row, body.secret)
    if row.enabled and not row.tools:
        raise HTTPException(409, "read its tools first, so you can see what you switch on")
    await audit.record(session, "ui", "mcp.server_edit", user=user, detail=(
        f"{row.slug}: changed {', '.join(sorted(said)) or 'nothing'}"
        + (f"; now at {row.url}, switched off, no project allowed" if moved else "")
        + (f"; {'on' if row.enabled else 'off'}" if "enabled" in said else "")))
    await session.commit()
    return {"id": row.id, "enabled": row.enabled, "moved": moved, "secret_removed": dropped}


async def _forget_tools(session: AsyncSession, row: McpServer) -> None:
    names = [t["as"] for t in row.tools or []]
    await session.execute(delete(ToolPolicy).where(ToolPolicy.name.in_(names)))
    row.tools = row.tools_at = None


@router.delete("/{server_id}")
async def delete_server(server_id: int, user: User = Depends(site_admin),
                        session: AsyncSession = Depends(get_session)):
    row = await _row(session, server_id, lock=True)
    await _forget_tools(session, row)
    await audit.record(session, "ui", "mcp.server_delete", user=user, detail=row.slug)
    await session.delete(row)
    await session.commit()
    await toolstats.refresh(session)
    return {"ok": True}


@router.post("/{server_id}/check")
async def check_server(server_id: int, user: User = Depends(site_admin),
                       session: AsyncSession = Depends(get_session)):
    """Connect, and read its tools again. A new or changed one waits for a
    person, whatever was set before."""
    row = await _row(session, server_id)
    await audit.record(session, "ui", "mcp.server_check", user=user, detail=row.slug)
    out = await mcpclient.read_tools(session, row)
    await toolstats.refresh(session)
    return out


@router.patch("/{server_id}/tools/{name}")
async def change_tool(server_id: int, name: str, body: PolicyIn,
                      user: User = Depends(site_admin),
                      session: AsyncSession = Depends(get_session)):
    row = await _row(session, server_id)
    if name not in {t["as"] for t in row.tools or []}:
        raise HTTPException(404, f"{row.slug} has no tool {name!r}")
    return await store_policy(session, user, name, body)


class AllowIn(BaseModel):
    allowed: bool


@router.put("/{server_id}/allow")
async def allow_project(server_id: int, body: AllowIn,
                        pr: Project = Depends(require_project("admin")),
                        user: User = Depends(require_person),
                        session: AsyncSession = Depends(get_session)):
    """Whether this project's agents may send its data to this server."""
    row = await _row(session, server_id)
    if not row.enabled and body.allowed:
        raise HTTPException(409, "a site admin has not switched this server on")
    has = await session.get(ProjectMcpServer, (pr.id, row.id))
    if body.allowed and has is None:
        session.add(ProjectMcpServer(project_id=pr.id, server_id=row.id,
                                     allowed_by_id=user.id))
    elif not body.allowed and has is not None:
        await session.delete(has)
    await audit.record(session, "ui", "mcp.project_allow", user=user, project_code=pr.code,
                       detail=f"{row.slug} {'allowed' if body.allowed else 'no longer allowed'}")
    try:
        await session.commit()
    except IntegrityError:          # allowed twice at once
        await session.rollback()
    return {"allowed": body.allowed}
