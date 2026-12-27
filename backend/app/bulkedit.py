"""The same change to many records: `POST /api/bulk/patch`.

Every row is changed by the function its own edit route calls, so a bulk edit
follows the same rules and leaves the same timeline. What is added here is what
only a batch needs: who may change which rows, worked out in a few queries; a
preview; a count that has to match; and a check that a row has not moved since
the caller read it.

A preview is the change itself, rolled back. It cannot say one thing and the
real call do another.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import audit, collateral, logbook, proxypolicy, trash
from .bulkrecords import KINDS, Access, RecordFilter, access, usable
from .cooperate import Slicer
from .events import broker
from .models import ROLE_ORDER, SEVERITIES, TRIAGE_STATES, Project, User
from .schemas import (
    BulkItem,
    BulkOpResult,
    BulkPatch,
    BulkSample,
    CredentialUpdate,
    PocStatus,
    ServiceUpdate,
    TargetUpdate,
    WebAddressUpdate,
)
from .security import effective_role, visible_project_ids
from .vulnquery import TRIAGE_NOTE_MAX

#: A `where` that matches more rows than this needs the count confirmed. The
#: same number as bulk reports.
CONFIRM_ABOVE = 10
SAMPLE = 10


class BulkPatchResult(BulkOpResult):
    dry_run: bool = False
    #: How many rows `ids` or `where` names on this project.
    matched: int = 0
    results: list[BulkItem] = []
    #: The first few rows that change, by name.
    sample: list[BulkSample] = []


class _VulnFields(BaseModel):
    severity: str | None = Field(None, max_length=16)
    severity_reason: str | None = Field(None, max_length=4000)
    status: str | None = Field(None, min_length=1, max_length=32)
    triage: str | None = None
    triage_note: str | None = Field(None, max_length=TRIAGE_NOTE_MAX)
    description: str | None = Field(None, max_length=200_000)
    remediation: str | None = Field(None, max_length=200_000)


class _PocFields(BaseModel):
    status: PocStatus | None = None
    exit_code: int | None = None
    path: str | None = Field(None, max_length=1000)
    notes: str | None = Field(None, max_length=200_000)


@dataclass
class _Edit:
    """One call, as the functions that change a row see it."""
    session: AsyncSession
    user: User
    now: datetime
    #: Findings a channel may want to hear were confirmed.
    confirmed: list[int]


class Refused(Exception):
    """This row cannot take the change. The others still can."""


Apply = Callable[[_Edit, Any, dict, Access], Awaitable[bool]]


def _assign(row: Any, fields: dict) -> bool:
    changed = [k for k, v in fields.items() if getattr(row, k) != v]
    for k in changed:
        setattr(row, k, fields[k])
    return bool(changed)


async def _plain(call: _Edit, row: Any, fields: dict, may: Access) -> bool:
    return _assign(row, fields)


async def _target(call: _Edit, row: Any, fields: dict, may: Access) -> bool:
    from .routers.targets import note_changes
    before = {k: getattr(row, k) for k in fields}
    if not _assign(row, fields):
        return False
    await note_changes(call.session, row, before, fields, call.user)
    return True


async def _vuln(call: _Edit, row: Any, fields: dict, may: Access) -> bool:
    from .routers.findings import choose_severity, judge, wrote_remediation
    fields = dict(fields)
    changed = False
    reason = (fields.pop("severity_reason", None) or "").strip() or None
    note = (fields.pop("triage_note", None) or "").strip() or None
    if severity := fields.pop("severity", None):
        moved, newly = await choose_severity(call.session, row, severity, reason, call.user)
        changed |= moved or newly
    if triage := fields.pop("triage", None):
        moved, noted, tell = await judge(call.session, row, triage, note, call.user, call.now)
        changed |= moved or noted
        if tell:
            call.confirmed.append(row.id)
    if "remediation" in fields and row.remediation != fields["remediation"]:
        row.remediation = fields["remediation"]
        wrote_remediation(row)
        changed = True
    return _assign(row, fields) or changed


async def _entry(call: _Edit, row: Any, fields: dict, may: Access) -> bool:
    from .routers.logbook import _may_edit
    if not _may_edit(row, call.user, may.role):
        raise Refused("only the entry's author or an admin of the engagement can change it")
    before = {k: getattr(row, k) for k in fields}
    await logbook.update(call.session, row, fields, actor=call.user.username)
    return any(getattr(row, k) != v for k, v in before.items())


async def _scope(call: _Edit, row: Any, fields: dict, may: Access) -> bool:
    from .routers.projects import change_scope_entry
    before = {k: getattr(row, k) for k in fields}
    try:
        change_scope_entry(row, fields)
    except HTTPException as e:
        for k, v in before.items():
            setattr(row, k, v)
        raise Refused(str(e.detail)) from None
    return any(getattr(row, k) != v for k, v in before.items())


@dataclass(frozen=True)
class _Kind:
    #: Only these may be set in bulk. An allow list: without it a caller could
    #: write project_id and move rows between engagements, or host and break
    #: the join key.
    fields: frozenset[str]
    #: What checks their values: the one-record route's own model.
    schema: Callable[[], type[BaseModel]]
    apply: Apply = _plain
    role: str = "user"


def _late(path: str, name: str) -> Callable[[], type[BaseModel]]:
    """A router's model, read when it is needed: routers import this module."""
    def get() -> type[BaseModel]:
        from importlib import import_module
        return getattr(import_module(path), name)
    return get


EDITS: dict[str, _Kind] = {
    # No addresses: setting one would mean "and delete the others", which is
    # not a thing to do to a selection by accident.
    "targets": _Kind(frozenset({"alive", "hacked", "os", "notes", "tags", "color"}),
                     lambda: TargetUpdate, _target),
    "services": _Kind(frozenset({"state", "name", "product", "version", "banner", "notes"}),
                      lambda: ServiceUpdate),
    "vulns": _Kind(frozenset(_VulnFields.model_fields), lambda: _VulnFields, _vuln),
    "pocs": _Kind(frozenset(_PocFields.model_fields), lambda: _PocFields),
    "credentials": _Kind(
        frozenset({"kind", "validated", "source", "notes", "service", "port"}),
        lambda: CredentialUpdate),
    "web": _Kind(frozenset({"notes"}), lambda: WebAddressUpdate),
    "logbook": _Kind(frozenset({"outcome", "technique", "tags", "hands_on_minutes"}),
                     _late("app.routers.logbook", "LogbookIn"), _entry),
    "scope": _Kind(frozenset({"included", "include_subdomains", "country", "notes"}),
                   _late("app.routers.projects", "ScopeEntryPatch"), _scope, role="admin"),
}


def _checked(kind: str, sent: dict) -> dict:
    """The values, checked once for the batch."""
    edit = EDITS[kind]
    if unknown := sorted(set(sent) - edit.fields):
        raise HTTPException(422, f"cannot bulk-set {unknown} on {kind}; "
                                 f"allowed: {sorted(edit.fields)}")
    try:
        fields = edit.schema()(**sent).model_dump(exclude_unset=True)
        if kind == "logbook":
            fields = logbook.clean(fields, partial=True)
    except ValidationError as e:
        first = e.errors()[0]
        raise HTTPException(
            422, f"{'.'.join(str(p) for p in first['loc'])}: {first['msg']}") from None
    except logbook.LogbookError as e:
        raise HTTPException(422, str(e)) from None
    if kind == "vulns":
        for name, allowed, of in (("severity", SEVERITIES, "severity"),
                                  ("triage", TRIAGE_STATES, "triage")):
            if name in fields:
                fields[name] = (fields[name] or "").lower()
                if fields[name] not in allowed:
                    raise HTTPException(422, f"{of} is one of {', '.join(allowed)}")
        for name, needs in (("severity_reason", "severity"), ("triage_note", "triage")):
            if name in fields and needs not in fields:
                raise HTTPException(422, f"{name} needs {needs} beside it")
    columns = KINDS[kind].model.__table__.columns
    for name, value in fields.items():
        if value is None and name in columns and not columns[name].nullable:
            raise HTTPException(422, f"{name} cannot be cleared")
    return fields


async def _project(session: AsyncSession, user: User, ref: str, role: str) -> Project:
    pr = (await session.execute(select(Project).where(
        Project.code == ref.strip().upper().replace(" ", "-")))).scalar_one_or_none()
    held = await effective_role(session, user, pr.id) if pr else None
    if pr is None or held is None:
        raise HTTPException(404, f"no project {ref!r}")
    if ROLE_ORDER[held] < ROLE_ORDER[role]:
        raise HTTPException(403, f"{role} required on {pr.code}; you have {held}")
    return pr


def _where(sent: dict | None) -> RecordFilter | None:
    if sent is None:
        return None
    try:
        where = RecordFilter(**sent)
    except ValidationError as e:
        first = e.errors()[0]
        raise HTTPException(
            422, f"where.{'.'.join(str(p) for p in first['loc'])}: {first['msg']}") from None
    if not where.given():
        raise HTTPException(422, "`where` is empty: name at least one condition")
    return where


async def patch(session: AsyncSession, user: User, body: BulkPatch) -> BulkPatchResult:
    edit, kind = EDITS[body.kind], KINDS[body.kind]
    fields = _checked(body.kind, body.fields)
    where = _where(body.where)
    if (body.ids is None) == (where is None):
        raise HTTPException(422, "send `ids` or `where`, one of the two")
    if where is not None and body.project is None:
        raise HTTPException(422, "`where` needs a `project`")
    pr = await _project(session, user, body.project, edit.role) if body.project else None
    ids = list(dict.fromkeys(body.ids or ()))
    if stray := set(body.expected or ()) - set(ids) if body.ids is not None else ():
        raise HTTPException(422, f"`expected` names ids that `ids` does not: "
                                 f"{sorted(stray)[:5]}")
    if body.kind == "scope":
        # The lock its own route takes, held until the commit.
        if pr is None:
            raise HTTPException(422, "scope entries need a `project`")
        if await proxypolicy.lock_project(session, pr.id) is None:
            raise HTTPException(404, "project not found")

    seen = [pr.id] if pr else await visible_project_ids(session, user)
    chosen = [*kind.within(seen), *kind.matching(body.kind, where)]
    if where is None:
        chosen.append(kind.model.id.in_(usable(ids)))
    else:
        chosen += kind.listed(pr.id)
        matched = (await session.execute(
            kind.rows(func.count()).where(*chosen))).scalar_one()
        if matched > body.max_rows:
            raise HTTPException(422, f"this matches {matched} {body.kind}; at most "
                                     f"{body.max_rows} at once. Narrow it")
    # In id order and locked: two batches cannot wait on each other, and a row
    # cannot move between the check and the write.
    rows = list((await session.execute(
        kind.rows(kind.model).where(*chosen).order_by(kind.model.id)
        .limit(body.max_rows + 1 if where is not None else None)
        .with_for_update(of=kind.model)
        .execution_options(populate_existing=True))).scalars())
    if where is not None:
        ids = [r.id for r in rows]
        if not body.dry_run and body.confirm_count != len(rows) and (
                body.confirm_count is not None or len(rows) > CONFIRM_ABOVE):
            raise HTTPException(409, f"this matches {len(rows)} {body.kind}; send "
                                     f"confirm_count={len(rows)} to change them. "
                                     "Nothing was changed")

    found = {r.id: r for r in rows}
    held = await access(session, user, rows, pr)
    call = _Edit(session, user, datetime.now(UTC), [])
    results: list[BulkItem] = []
    sample: list[BulkSample] = []
    by_project: dict[str, list[int]] = defaultdict(list)
    tick = Slicer()
    # One flush at the end. Reading a row's own columns needs none.
    with session.no_autoflush:
        for rid in ids:
            await tick.tick()
            row, may = found.get(rid), held.get(rid)
            if row is None or may is None:
                results.append(BulkItem(id=rid, result="missing"))
                continue
            if not may.at_least(edit.role):
                results.append(BulkItem(id=rid, result="refused",
                                        error=f"{edit.role} required; you have {may.role}"))
                continue
            was = (body.expected or {}).get(rid)
            if was is not None and row.updated_at != (
                    was if was.tzinfo else was.replace(tzinfo=UTC)):
                results.append(BulkItem(
                    id=rid, result="conflict",
                    error=f"changed at {row.updated_at.isoformat()}, after you read it"))
                continue
            label = kind.label(row)
            try:
                changed = await edit.apply(call, row, fields, may)
            except (Refused, logbook.LogbookError) as e:
                results.append(BulkItem(id=rid, result="refused", error=str(e)))
                continue
            results.append(BulkItem(id=rid, result="changed" if changed else "unchanged"))
            if changed:
                by_project[may.code].append(rid)
                if len(sample) < SAMPLE:
                    sample.append(BulkSample(id=rid, label=label))
    count = Counter(r.result for r in results)
    if body.dry_run:
        await session.rollback()
    else:
        await _finish(session, user, body.kind, fields, by_project, call, pr)
    errors = [f"id {r.id}: {r.error}" for r in results if r.error][:20]
    if count["missing"]:
        errors.append(f"{count['missing']} id(s) did not exist")
    return BulkPatchResult(
        kind=body.kind, requested=len(ids), changed=count["changed"],
        skipped=len(ids) - count["changed"], errors=errors, dry_run=body.dry_run,
        matched=len(ids) - count["missing"], results=results, sample=sample)


async def _finish(session: AsyncSession, user: User, kind: str, fields: dict,
                  by_project: dict[str, list[int]], call: _Edit,
                  pr: Project | None) -> None:
    """Commit, with one audit entry a project: a batch is one decision."""
    why = fields.get("triage_note") or fields.get("severity_reason")
    # Text a person wrote may hold anything, so the entry names the field only.
    said = ", ".join(f"{k}={v}" if isinstance(v, bool) or k in _SAID else k
                     for k, v in fields.items() if k not in ("triage_note", "severity_reason"))
    for code, changed in by_project.items():
        more = f" and {len(changed) - 50} more" if len(changed) > 50 else ""
        detail = (f"bulk edit of {len(changed)} {kind} ({said}): "
                  f"{', '.join(map(str, changed[:50]))}{more}")
        await audit.record(session, "ui", f"{kind}.bulk_edit", user=user, project_code=code,
                           detail=(f"{detail} -- {why}" if why else detail)[:4000])
    # What scope now allows is tested, so its target comes back into sight.
    back = (await collateral.readmit(session, pr, user=user)
            if kind == "scope" and by_project else [])
    await session.commit()
    # A bulk edit can mark findings false positive, and those go to the trash.
    trash.worker.wake()
    if back:
        await broker.publish("targets", action="collateral", project=pr.code)
    topic = "projects" if kind == "scope" else kind
    for code, changed in sorted(by_project.items()):
        await broker.publish(topic, action="bulk_patch", count=len(changed), project=code)
    if call.confirmed:
        from .routers.findings import announce_confirmed
        await announce_confirmed(session, call.confirmed)


#: Values short and fixed enough to be worth reading in the audit log.
_SAID = frozenset({"severity", "status", "triage", "color", "state", "outcome", "validated"})
