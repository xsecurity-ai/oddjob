"""Which records a bulk call means, and what the caller may do with each.

`POST /api/bulk/read` and `POST /api/bulk/patch` both choose rows here, so an
id or a filter means the same rows to a preview, a read and a write. A row the
caller may not see is never told apart from one that does not exist.

Two things need no condition here. A delete takes the row out of its table
(`trash.py`), and findings and proofs held for validation are left out of every
ORM SELECT (`holding.py`), so keep these queries on the models.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import HTTPException
from pydantic import BaseModel, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import bulkops, collateral
from .hosts import normalise_host
from .models import (
    ROLE_ORDER,
    Credential,
    KnownSoftware,
    LogbookEntry,
    Poc,
    Project,
    ProjectScope,
    Report,
    Service,
    Target,
    TargetShare,
    User,
    Vuln,
    WebAddress,
)
from .security import roles_on
from .targetshare import in_project, in_projects

KindName = Literal["targets", "services", "vulns", "pocs", "credentials", "web",
                   "reports", "logbook", "software", "scope"]


class RecordFilter(BaseModel):
    """Conditions a row must all meet. Which ones a kind takes is in `KINDS`."""
    model_config = {"extra": "forbid"}

    host: str | None = None
    host_contains: str | None = None
    title_contains: str | None = None
    severity: str | None = None
    status: str | None = None
    triage: str | None = None
    scanner: str | None = None
    external_id: str | None = None
    color: str | None = None
    alive: bool | None = None
    hacked: bool | None = None
    port: int | None = None
    state: str | None = None
    name: str | None = None
    status_code: int | None = None
    validated: str | None = None
    outcome: str | None = None
    technique: str | None = None
    included: bool | None = None
    updated_since: datetime | None = None

    @field_validator("updated_since")
    @classmethod
    def _aware(cls, v: datetime | None) -> datetime | None:
        return v.replace(tzinfo=UTC) if v is not None and v.tzinfo is None else v

    def given(self) -> dict[str, Any]:
        return self.model_dump(exclude_none=True)


def _like(column: Any, value: str) -> Any:
    return func.lower(column).contains(value.strip().lower(), autoescape=True)


@dataclass(frozen=True)
class Kind:
    model: Any
    #: What a person calls one row, in a preview.
    label: Callable[[Any], str]
    #: Filter name -> column, compared for equality.
    equal: dict[str, Any] = field(default_factory=dict)
    title: Any = None

    @property
    def on_target(self) -> bool:
        return self.model is Target or hasattr(self.model, "target_id")

    @property
    def host(self) -> Any:
        """The column that names the host, or None."""
        return Target.host if self.on_target else getattr(self.model, "host", None)

    @property
    def filters(self) -> tuple[str, ...]:
        return (*self.equal, *(("host", "host_contains") if self.host is not None else ()),
                *(("title_contains",) if self.title is not None else ()), "updated_since")

    def rows(self, *what: Any) -> Any:
        """SELECT `what` FROM this kind, joined to its target where it has one."""
        stmt = select(*what).select_from(self.model)
        if self.on_target and self.model is not Target:
            stmt = stmt.join(Target, Target.id == self.model.target_id)
        return stmt

    def within(self, projects: Iterable[int] | None) -> list[Any]:
        """Rows of these projects; None is every project."""
        if projects is None:
            return []
        ids = list(projects)
        if self.on_target:
            return [in_project(ids[0]) if len(ids) == 1 else in_projects(ids)]
        return [self.model.project_id.in_(ids)]

    def listed(self, project_id: int) -> list[Any]:
        """For a call that names no ids: what the lists of this kind leave out.

        Targets moved to Collateral Damage are not worked on, so a condition
        does not pick them up. By id they are still there."""
        return [collateral.listed(project_id)] if self.model is Target else []

    def matching(self, name: str, where: RecordFilter | None) -> list[Any]:
        given = where.given() if where else {}
        if unknown := sorted(set(given) - set(self.filters)):
            raise HTTPException(422, f"{name} cannot be filtered by {', '.join(unknown)}; "
                                     f"use {', '.join(self.filters)}")
        out = []
        for key, value in given.items():
            if key == "host":
                out.append(self.host == normalise_host(value))
            elif key == "host_contains":
                out.append(_like(self.host, value))
            elif key == "title_contains":
                out.append(_like(self.title, value))
            elif key == "updated_since":
                out.append(self.model.updated_at >= value)
            else:
                out.append(self.equal[key] == value)
        return out


KINDS: dict[str, Kind] = {
    "targets": Kind(Target, lambda t: t.host, {
        "color": Target.color, "alive": Target.alive, "hacked": Target.hacked}),
    "services": Kind(Service, lambda s: f"{s.port}/{s.protocol} {s.name or ''}".strip(), {
        "port": Service.port, "state": Service.state, "name": Service.name}),
    "vulns": Kind(Vuln, lambda v: f"[{v.severity}] {v.title}"[:160], {
        "severity": Vuln.severity, "status": Vuln.status, "triage": Vuln.triage,
        "scanner": Vuln.scanner, "external_id": Vuln.external_id, "port": Vuln.port},
        title=Vuln.title),
    "pocs": Kind(Poc, lambda p: (p.title or "")[:160], {"status": Poc.status},
                 title=Poc.title),
    "credentials": Kind(Credential, lambda c: f"{c.kind} on {c.host or 'no host'}", {
        "validated": Credential.validated, "port": Credential.port}),
    "web": Kind(WebAddress, lambda w: (w.url or "")[:160], {
        "status_code": WebAddress.status_code}, title=WebAddress.title),
    "reports": Kind(Report, lambda r: (r.title or "")[:160], title=Report.title),
    "logbook": Kind(LogbookEntry, lambda e: f"[{e.outcome}] {e.action}"[:160], {
        "outcome": LogbookEntry.outcome, "technique": LogbookEntry.technique}),
    "software": Kind(KnownSoftware, lambda s: s.name, {"name": KnownSoftware.name}),
    "scope": Kind(ProjectScope, lambda e: e.value, {"included": ProjectScope.included}),
}


def usable(ids: Iterable[int]) -> list[int]:
    """The ids PostgreSQL can hold. Any other names nothing."""
    return [i for i in ids if 0 < i <= bulkops.MAX_ID]


@dataclass(frozen=True)
class Access:
    role: str
    code: str

    def at_least(self, role: str) -> bool:
        return ROLE_ORDER[self.role] >= ROLE_ORDER[role]


async def access(session: AsyncSession, user: User, rows: Iterable[Any],
                 within: Project | None = None) -> dict[int, Access]:
    """row id -> the caller's best role on it. A row they cannot see is absent.

    `assert_role_for_target` for many rows in a few queries: a role on any
    project a shared target belongs to counts, and the strongest wins. With
    `within`, only that project counts.
    """
    rows = list(rows)
    on_target = {r.id if isinstance(r, Target) else r.target_id
                 for r in rows if isinstance(r, Target) or hasattr(r, "target_id")}
    places: dict[int, list[int]] = defaultdict(list)
    if on_target:
        for stmt in (
                select(Target.id, Target.project_id).where(Target.id.in_(on_target)),
                select(TargetShare.target_id, TargetShare.project_id)
                .where(TargetShare.target_id.in_(on_target)).order_by(TargetShare.id)):
            for tid, pid in await session.execute(stmt):
                if pid not in places[tid]:
                    places[tid].append(pid)

    def projects(r: Any) -> list[int]:
        if isinstance(r, Target):
            found = places[r.id]
        else:
            found = places[r.target_id] if hasattr(r, "target_id") else [r.project_id]
        return [p for p in found if within is None or p == within.id]

    named = {r.id: projects(r) for r in rows}
    every = {p for found in named.values() for p in found}
    roles = await roles_on(session, user, every)
    codes = {} if not every else dict((await session.execute(
        select(Project.id, Project.code).where(Project.id.in_(every)))).all())
    out = {}
    for rid, found in named.items():
        held = [p for p in found if p in roles]
        if held:
            # `max` keeps the first of equals: the project that holds it.
            best = max(held, key=lambda p: ROLE_ORDER[roles[p]])
            out[rid] = Access(roles[best], codes[best])
    return out
