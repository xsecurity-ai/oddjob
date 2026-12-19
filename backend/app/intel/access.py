"""Trusted, freshly resolved scope for the target intel filesystem."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from sqlalchemy import select, true
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import ROLE_ORDER, Project, Target, User
from ..security import effective_role, visible_project_ids
from ..targetshare import in_projects


class IntelError(Exception):
    def __init__(self, status: int, code: str, message: str, **info):
        super().__init__(message)
        self.status = status
        self.detail = {"code": code, "message": message, **info}


@dataclass(frozen=True)
class Access:
    user: User
    project: Project | None
    role: str | None
    scope_ids: tuple[int, ...] | None
    source: str
    actor: str

    def targets(self):
        return true() if self.scope_ids is None else in_projects(self.scope_ids)

    async def target(self, session: AsyncSession, target_id: int, *, write: bool = False,
                     minimum: str = "user", lock: bool = False) -> Target:
        if type(target_id) is not int or not 0 < target_id <= 2_147_483_647:
            raise IntelError(422, "invalid_target_id", "expected a positive target ID")
        stmt = select(Target).where(Target.id == target_id, self.targets())
        if lock:
            # FOR NO KEY UPDATE, not FOR UPDATE. Intel writes only need to
            # serialise against each other and against `merge` (which
            # takes FOR UPDATE, and conflicts with this either way). Plain
            # FOR UPDATE also conflicts with the KEY SHARE lock every
            # foreign-key INSERT takes on its parent row, so an intel
            # write queued behind any import still inserting services or
            # web exchanges under this target (#495).
            stmt = stmt.with_for_update(of=Target, key_share=True)
        t = (await session.execute(stmt)).scalar_one_or_none()
        if t is None:
            raise IntelError(404, "not_found", "target not found")
        if write:
            if self.project is None:
                raise IntelError(403, "project_required", "writes require a project context")
            if ROLE_ORDER.get(self.role or "", -1) < ROLE_ORDER[minimum]:
                raise IntelError(403, "forbidden",
                                 f"{minimum} role required on the addressed project")
        return t


async def access(session: AsyncSession, user: User, project: Project | None = None,
                 scope_ids: Iterable[int] | None = None, *, source: str = "ui",
                 actor: str | None = None) -> Access:
    # Long-lived agent sessions must not retain group membership or a disabled
    # account from the beginning of the turn.
    await session.refresh(user, attribute_names=["groups", "is_active"])
    if not user.is_active:
        raise IntelError(403, "forbidden", "account disabled")
    visible = await visible_project_ids(session, user)
    allowed = None if visible is None else set(visible)
    if scope_ids is not None:
        scope = set(scope_ids)
        allowed = scope if allowed is None else allowed & scope
    role = None
    if project is not None:
        if allowed is not None and project.id not in allowed:
            raise IntelError(404, "not_found", "project not found")
        role = await effective_role(session, user, project.id)
        if role is None:
            raise IntelError(404, "not_found", "project not found")
        allowed = {project.id}
    return Access(user, project, role, None if allowed is None else tuple(sorted(allowed)),
                  source, actor or user.username)
