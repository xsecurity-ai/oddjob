"""The target intel virtual filesystem, shared by HTTP and in-process tools."""
from __future__ import annotations

from sqlalchemy import select

from ..events import broker
from ..models import Project, Target
from ..targetshare import projects_of
from .access import Access, IntelError, access
from .read import backlinks, find, grep, ls, read, summary
from .store import backfill, change, purge

__all__ = ["Access", "IntelError", "access", "backfill", "backlinks", "change", "find",
           "grep", "ls", "publish", "purge", "read", "summary"]


async def publish(session, target_id: int, action: str = "change") -> None:
    """Only after commit; notify each member project without distributing content."""
    host = await session.scalar(select(Target.host).where(Target.id == target_id))
    if host is None:
        return
    ids = await projects_of(session, target_id)
    codes = (await session.scalars(select(Project.code).where(Project.id.in_(ids)))).all()
    for code in codes:
        await broker.publish("intel", action=action, host=host, project=code,
                             target_id=target_id)
