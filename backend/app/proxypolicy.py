"""Restrictive admission controls shared by both Ghost proxy listeners."""

import ipaddress
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from .hosts import normalise_host, validate_host
from .models import Project, ProxyConnection

Rate = Annotated[int, Field(strict=True, ge=1, le=1_000_000)]


def asset_key(raw: str) -> str:
    host = normalise_host(raw)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    return str(getattr(ip, "ipv4_mapped", None) or ip)


class AssetPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    blocked: bool = False
    connections_per_minute: Rate | None = None


class ProxyPolicy(AssetPolicy):
    assets: dict[str, AssetPolicy] = Field(default_factory=dict, max_length=500)

    @field_validator("assets")
    @classmethod
    def canonical_hosts(cls, assets: dict[str, AssetPolicy]) -> dict[str, AssetPolicy]:
        out = {}
        for raw, rule in assets.items():
            name = asset_key(validate_host(raw))
            if name in out:
                raise ValueError(f"duplicate asset {name!r}")
            out[name] = rule
        return out


async def lock_project(session: AsyncSession, project_id: int) -> Project | None:
    # Same lock for configuration writes and approvals. NO KEY UPDATE
    # doesn't block unrelated inserts referencing this project via an FK.
    return (await session.execute(
        select(Project).where(Project.id == project_id)
        .with_for_update(key_share=True).execution_options(populate_existing=True)
    )).scalar_one_or_none()


async def refusal(session: AsyncSession, project: Project,
                  host: str) -> tuple[str, str] | None:
    """Called with the project locked through recording and commit."""
    if not project.ghost_proxy_policy:
        return None
    policy = project.ghost_proxy_policy
    key = asset_key(host)
    asset = policy.get("assets", {}).get(key, {})
    if policy.get("blocked"):
        return "refused_policy", "new proxy connections are blocked for this project"
    if asset.get("blocked"):
        return "refused_policy", "new proxy connections are blocked for this asset"

    pc = ProxyConnection
    recent = (select(pc.id).where(pc.project_id == project.id, pc.outcome == "allowed",
             pc.at > func.statement_timestamp() - text("interval '60 seconds'")))
    # Only the current rolling minute matters. Normalize pre-upgrade rows
    # on read until they fall out of it, without rewriting the entire log.
    if cap := asset.get("connections_per_minute"):
        old = await session.stream_scalars(recent.where(pc.asset_key.is_(None))
                                           .with_only_columns(pc.host))
        try:
            remaining = cap
            async for raw in old:
                remaining -= asset_key(raw) == key
                if not remaining:
                    break
        finally:
            await old.close()
        if not remaining or (await session.execute(
                recent.where(pc.asset_key == key).limit(1).offset(remaining - 1))).first():
            return "refused_rate", f"asset proxy connection limit ({cap} per minute) reached"
    if (cap := policy.get("connections_per_minute")) is not None and (await session.execute(
            recent.limit(1).offset(cap - 1))).first() is not None:
        return "refused_rate", f"project proxy connection limit ({cap} per minute) reached"
    return None
