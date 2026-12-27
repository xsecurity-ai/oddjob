"""Running the tools declared in `app/tooldefs.py`.

One path for the built-in agent and for MCP. In order, for every call:

1. the arguments are checked, and the caller's own role on the project;
2. the rows named are found IN THIS PROJECT; anything else is "not found";
3. a delete without a token returns a preview and a token, and stops;
   with one, the token has to fit this caller, project, tool and arguments,
   and the rows must look as they did when it was made;
4. the approval gate decides (`app/agent/gate.py`);
5. the tool's HTTP route is called in-process as that person, so the route's
   own permission checks, validation, events and audit all apply;
6. what was done is audited, with how it was approved.
"""
from __future__ import annotations

import contextvars
import hashlib
import json
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy import true as sa_true
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from . import audit, holding, redact, targetshare, tooldefs, trash
from .hosts import normalise_host
from .models import (
    ROLE_ORDER,
    Agent,
    ApiKey,
    Base,
    Binary,
    BrowserSession,
    Category,
    CloudAccount,
    Credential,
    Event,
    Fact,
    Group,
    IntelFile,
    KnownSoftware,
    LogbookEntry,
    Poc,
    Project,
    ProjectACL,
    ProjectContact,
    ProjectScope,
    ProjectTemplate,
    Report,
    ReportFile,
    ReportPack,
    ReportRevision,
    Service,
    Setting,
    ShellListener,
    ShellSession,
    SkillEntry,
    Takeover,
    Target,
    TargetShare,
    TargetWafObservation,
    TestAccount,
    ToolConfirmation,
    TrashItem,
    User,
    Vuln,
    WebAddress,
)
from .security import (
    SITE_ADMIN_GROUP,
    create_access_token,
    effective_role,
    is_site_admin_member,
)
from .settings_spec import PERSON_ONLY, SPEC
from .tooldefs import MAX_IDS, TOKEN, Op

SETTING_LABEL = {s["key"]: s["label"] for s in SPEC}

#: A preview is read and acted on, not kept.
TOKEN_TTL = timedelta(minutes=10)
#: While a person has yet to approve the delete it belongs to.
HELD_TTL = timedelta(days=7)

#: Set while a tool runs a route. `security.require_person` reads it: what a
#: model does through a tool is not a person at the keyboard.
IN_TOOL: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "oddjob_in_tool", default=False)


class Refused(Exception):
    """Said to the model as it is."""


@dataclass(frozen=True)
class Caller:
    user: User
    project: Project | None
    #: "agent" or "mcp".
    via: str
    #: The API key's name, for the record.
    key: str | None = None
    #: The one target this conversation is about, if it is about one.
    focus: Any = None
    #: Passed on to the route, so that it sees the same API key.
    authorization: str | None = None


@dataclass
class Ready:
    """A call that got as far as the approval gate."""
    op: Op
    args: dict
    rows: list
    preview: str | None = None
    #: Set when the call is over: a preview, or why not.
    reply: dict | None = None
    token_id: int | None = None
    target_ids: tuple[int, ...] = ()


# --------------------------------------------------------------- entities
def _on_target(model):
    return lambda pid: model.target_id.in_(
        select(Target.id).where(targetshare.in_project(pid)))


def _own(model):
    return lambda pid: model.project_id == pid


def _report_files(pid):
    return ReportFile.revision_id.in_(
        select(ReportRevision.id).join(Report, Report.id == ReportRevision.report_id)
        .where(Report.project_id == pid))


@dataclass(frozen=True)
class Entity:
    model: Any
    #: The rows of a project, as SQL. None: a site-wide record.
    within: Callable | None
    label: Callable[[Any], str]
    #: Columns that say whether the row changed. Default: all of them.
    stamp: tuple[str, ...] = ()
    key: str = "id"


def _s(v, n: int = 90) -> str:
    text = " ".join(str(v or "").split())
    return text if len(text) <= n else text[:n - 1] + "…"


ENTITIES: dict[str, Entity] = {
    "target": Entity(Target, targetshare.in_project, lambda t: t.host, key="host"),
    "service": Entity(Service, _on_target(Service),
                      lambda s: f"{s.port}/{s.protocol} {_s(s.product or s.name)}"),
    "finding": Entity(Vuln, _on_target(Vuln),
                      lambda v: f"[{v.severity}] {_s(v.title)}"),
    "poc": Entity(Poc, _on_target(Poc), lambda p: f"{_s(p.title)} ({p.status})"),
    "log book entry": Entity(LogbookEntry, _own(LogbookEntry),
                             lambda e: f"[{e.outcome}] {_s(e.action)}"),
    "timeline entry": Entity(Event, _on_target(Event), lambda e: _s(e.summary)),
    "fact": Entity(Fact, _own(Fact), lambda f: f"{_s(f.subject, 40)}: {_s(f.body)}"),
    "scope entry": Entity(ProjectScope, _own(ProjectScope),
                          lambda e: f"{'included' if e.included else 'EXCLUDED'} {e.value}"),
    "web page": Entity(WebAddress, _on_target(WebAddress),
                       lambda w: f"{w.method or 'GET'} {_s(redact.cut_urls(w.url))}"
                                 f" ({w.status_code or 'no status'})"),
    "takeover": Entity(Takeover, _own(Takeover), lambda t: t.hostname),
    "credential": Entity(Credential, _own(Credential),
                         lambda c: f"{_s(c.username) or 'no username'} on "
                                   f"{_s(c.host) or 'no host'}"),
    "test account": Entity(TestAccount, _own(TestAccount), lambda a: _s(a.label)),
    "software": Entity(KnownSoftware, _own(KnownSoftware), lambda s: _s(s.name)),
    "intel file": Entity(IntelFile, _on_target(IntelFile), lambda f: _s(f.path)),
    "report": Entity(Report, _own(Report), lambda r: f"{_s(r.title)} (revision {r.revision})"),
    "report file": Entity(ReportFile, _report_files, lambda f: _s(f.path)),
    "report type": Entity(ReportPack, _own(ReportPack), lambda p: _s(p.name)),
    "category": Entity(Category, None, lambda c: c.name),
    "engagement template": Entity(ProjectTemplate, None, lambda t: t.name),
    "contact": Entity(ProjectContact, _own(ProjectContact), lambda c: _s(c.name)),
    "browser session": Entity(BrowserSession, _own(BrowserSession),
                              lambda b: f"session {b.id} ({b.state})", stamp=("state",)),
    "listener": Entity(ShellListener, _own(ShellListener),
                       lambda r: f"{r.protocol}/{r.port} on ghost {r.agent_id}",
                       stamp=("agent_id", "protocol", "port")),
    "shell session": Entity(ShellSession, _own(ShellSession), lambda r: f"shell {r.id}"),
    "WAF observation": Entity(TargetWafObservation, _own(TargetWafObservation),
                              lambda o: _s(o.endpoint)),
    "program": Entity(Binary, _own(Binary), lambda b: _s(b.name)),
    # A ghost's row changes with every heartbeat.
    "ghost": Entity(Agent, _own(Agent), lambda a: f"{a.name} ({a.status})",
                    stamp=("name", "platform", "created_at")),
    "skill": Entity(SkillEntry, None, lambda e: e.slug, key="slug"),
    "trash item": Entity(TrashItem, _own(TrashItem), lambda i: f"{i.kind} {_s(i.name)}"),
    "project": Entity(Project, lambda pid: Project.id == pid,
                      lambda p: _s(p.name), stamp=("code", "created_at"), key="code"),
    "access grant": Entity(ProjectACL, _own(ProjectACL), lambda a: (
        f"{a.role} for {a.user.username if a.user else 'group ' + a.group.name}")),
    # Signing in changes the row, so not everything on it counts.
    "user": Entity(User, None, lambda u: _s(u.email) or "no email",
                   stamp=("id", "username", "is_active"), key="username"),
    "group": Entity(Group, None, lambda g: f"{len(g.users)} member(s)",
                    stamp=("id", "name"), key="name"),
    "API key": Entity(ApiKey, None, lambda k: f"{_s(k.name)} ({k.prefix}…)",
                      stamp=("id", "name", "revoked")),
    # The value is not said: it may be a secret.
    "site setting": Entity(Setting, None, lambda s: SETTING_LABEL.get(s.key, s.key),
                           key="key"),
    "cloud account": Entity(CloudAccount, _own(CloudAccount), lambda a: a.region,
                            stamp=("id", "region"), key="provider"),
    "site cloud account": Entity(CloudAccount, None, lambda a: a.region,
                                 stamp=("id", "region"), key="provider"),
}

#: What a reader calls the tables a delete can reach.
_TABLES = {
    "services": "services", "vulns": "findings", "pocs": "PoCs",
    "web_addresses": "web rows", "events": "timeline entries",
    "logbook_entries": "log book entries", "intel_files": "intel files",
    "finding_secrets": "finding secrets", "report_revisions": "report revisions",
    "tool_confirmations": "delete previews", "report_files": "report files",
    "report_events": "report events",
    "agent_tasks": "Ghost tasks", "test_account_secrets": "stored values",
    "test_account_sessions": "sessions", "project_categories": "projects using it",
}


async def _rows(session: AsyncSession, op: Op, args: dict, caller: Caller) -> list:
    """The rows a call names, or `Refused`. A row of another project gets the
    answer a missing one gets."""
    pid = caller.project.id if caller.project else None
    ent = ENTITIES[op.entity]
    named = args.get(op.key)
    named = named if isinstance(named, list) else [named]
    by_id = op.key == "target_id" or ent.key == "id"
    if op.entity == "target" and not by_id:
        named = [normalise_host(str(h)) for h in named]
    elif op.entity == "user":
        named = [str(n).strip().lower() for n in named]
    col = getattr(ent.model, "id" if by_id else ent.key)
    q = select(ent.model).where(col.in_(named))
    if ent.within is not None:
        if pid is None:
            raise Refused("this needs a project")
        q = q.where(ent.within(pid))
    if op.entity == "access grant":
        q = q.options(selectinload(ProjectACL.user), selectinload(ProjectACL.group))
    elif op.entity == "API key":
        q = q.where(ApiKey.user_id == caller.user.id, ApiKey.revoked.is_(False))
    elif op.entity == "site cloud account":
        q = q.where(CloudAccount.project_id.is_(None))
    found = {getattr(r, col.key): r for r in (await session.execute(q)).scalars()}
    missing = [n for n in named if n not in found]
    if missing:
        raise Refused(f"no such {op.entity} here: "
                      + ", ".join(_s(m, 60) for m in missing[:10]))
    return [found[n] for n in named]


async def _why_not(session: AsyncSession, op: Op, rows: list, caller: Caller) -> str | None:
    """What the route would refuse, said before a person is asked to approve."""
    if op.kind != "delete" and op.entity != "timeline entry":
        return None
    for r in rows:
        if op.entity == "timeline entry":
            from .routers.timeline import why_not_editable
            role = await effective_role(session, caller.user, caller.project.id)
            if why := why_not_editable(r, caller.user, role):
                return f"timeline entry {r.id}: {why}"
        elif op.entity == "report" and r.archived_at is None and not r.status:
            return f"report {r.id} is not archived; archive it first"
        elif op.entity == "report type" and r.builtin:
            return "the built-in report types cannot be deleted"
        elif op.entity == "user":
            if r.id == caller.user.id:
                return "you cannot delete the account you are signed in as"
            from .routers.auth import last_admin
            if await last_admin(session, r.id):
                return f"{r.username} is the last active site admin"
        elif op.entity == "group" and r.name == SITE_ADMIN_GROUP:
            return f"{r.name} cannot be deleted"
        elif op.entity == "skill" and not r.files:
            return f"{r.slug} is a built-in skill; hide it instead"
    return None


# -------------------------------------------------- what a delete takes along
def _edges() -> dict[str, list]:
    """table name -> the foreign keys that delete rows with one of its rows."""
    out: dict[str, list] = {}
    for table in Base.metadata.tables.values():
        for fk in table.foreign_keys:
            if (fk.ondelete or "").upper() == "CASCADE" and fk.column.table is not table:
                out.setdefault(fk.column.table.name, []).append(fk)
    return out


async def cascade(session: AsyncSession, table, where) -> dict[str, int]:
    """Exactly how many rows of each other table go with these, read off the
    schema's own ON DELETE CASCADE keys, so a new table is counted too."""
    edges = _edges()
    reach, queue = {table.name}, [table.name]
    while queue:
        for fk in edges.get(queue.pop(), ()):
            if fk.parent.table.name not in reach:
                reach.add(fk.parent.table.name)
                queue.append(fk.parent.table.name)

    def condition(name: str, path: tuple[str, ...]):
        if name == table.name:
            return where
        parts = []
        for parent in reach - {*path, name}:
            for fk in edges.get(parent, ()):
                if fk.parent.table.name != name:
                    continue
                above = condition(parent, (*path, name))
                if above is not None:
                    parts.append(fk.parent.in_(select(fk.column).where(above)))
        return or_(*parts) if parts else None

    counts = {}
    for name in sorted(reach - {table.name}):
        n = (await session.execute(
            select(func.count()).select_from(Base.metadata.tables[name])
            .where(condition(name, ())))).scalar_one()
        if n:
            counts[_TABLES.get(name, name.replace("_", " "))] = n
    return counts


async def _preview(session: AsyncSession, op: Op, rows: list,
                   caller: Caller) -> tuple[dict, str]:
    """-> (what would go, a fingerprint of it)."""
    ent = ENTITIES[op.entity]
    table = ent.model.__table__
    doomed = rows
    notes = []
    if op.entity == "target":
        shared = await targetshare.share_codes(session, [t.id for t in rows])
        doomed = [t for t in rows if t.id not in shared]
        if shared:
            notes.append(f"{len(shared)} also belong to another engagement: "
                         "only taken out of this one, nothing on them is deleted")
    elif op.entity in ("service", "finding", "poc", "web page", "timeline entry"):
        shared = await targetshare.share_codes(session, {r.target_id for r in rows})
        if shared:
            notes.append("these are on a target another engagement also has, "
                         "and go from it too")
    elif op.entity == "scope entry":
        out = [e.value for e in rows if not e.included]
        if out:
            notes.append(f"removes {len(out)} EXCLUSION(S): what they barred "
                         "becomes testable")
        if len(out) < len(rows):
            left = (await session.execute(
                select(func.count()).select_from(ProjectScope).where(
                    ProjectScope.project_id == caller.project.id,
                    ProjectScope.included.is_(True),
                    ProjectScope.id.not_in([e.id for e in rows])))).scalar_one()
            if not left:
                notes.append("no included entry would be left")
    elif op.entity == "report":
        sent = (await session.execute(
            select(Report.id).where(Report.id.in_([r.id for r in rows]),
                                    Report.emailed_to.is_not(None)))).scalars().all()
        from .models import ReportEvent
        sent = {*sent, *(await session.execute(
            select(ReportEvent.report_id).where(
                ReportEvent.report_id.in_([r.id for r in rows]),
                ReportEvent.kind == "share"))).scalars()}
        if sent:
            notes.append(f"{len(sent)} were shared with somebody; the record "
                         "of that goes too")
    if op.entity in ("target", "finding", "report") and doomed:
        keep = await trash.retention(session, caller.project.id)
        notes.append(f"each {keep.says}")
    counts: dict[str, int] = {}
    if op.entity == "project":
        if n := await trash.held(session, rows[0].id):
            notes.append(f"{n} items in its trash go too")
        held = (await session.execute(select(func.count()).select_from(Agent).where(
            Agent.project_id == rows[0].id, Agent.retired_at.is_(None)))).scalar_one()
        if held:
            notes.append(f"{held} Ghosts belong to it; any still running keep "
                         "running and can no longer connect")
        shared = (await session.execute(select(func.count()).select_from(Target).where(
            targetshare.in_project(rows[0].id),
            Target.id.in_(select(TargetShare.target_id))))).scalar_one()
        if shared:
            notes.append(f"{shared} targets shared with another engagement stay "
                         "there, though the counts include them")
    elif op.entity.endswith("cloud account"):
        running = (await session.execute(select(func.count()).select_from(Agent).where(
            Agent.cloud_account_id == rows[0].id,
            Agent.retired_at.is_(None)))).scalar_one()
        if running:
            notes.append(f"{running} Ghosts still run on it, and Oddjob could no "
                         "longer stop them")
    keeps = op.entity in ("browser session", "report file", "API key")
    if doomed and not keeps:
        pk = next(iter(table.primary_key.columns))
        counts = await cascade(
            session, table, pk.in_([getattr(r, pk.key) for r in doomed]))
    preview = {"tool": op.name, op.entity: [
        f"{getattr(r, ent.key)}: {ent.label(r)}" if ent.key != "host"
        else f"{r.id}: {ent.label(r)}" for r in rows]}
    if counts:
        preview["deleted_with_it"] = counts
    if notes:
        preview["note"] = "; ".join(notes)
    columns = ent.stamp or [c.key for c in table.columns]
    state = [[str(getattr(r, c)) for c in columns] for r in rows]
    if op.entity == "project":
        # Tasks, tokens and the approval itself come and go while a person
        # reads this. What they are losing is these.
        counts = {k: v for k, v in counts.items()
                  if k in ("targets", "findings", "credentials", "reports")}
    stamp = hashlib.sha256(json.dumps(
        [state, counts, notes], sort_keys=True).encode()).hexdigest()
    return preview, stamp


async def _held_preview(op: Op, args: dict, caller: Caller) -> tuple[dict, str]:
    """A held upload lives in the web process, not in a table."""
    from fastapi import HTTPException

    from .routers.scans import _take_held
    try:
        held = _take_held(args["upload_id"], caller.project, caller.user)
    except HTTPException as e:
        raise Refused("no such held import here") from e
    return ({"tool": op.name, "held import": [f"{_s(held.name)} ({held.size} bytes)"]},
            hashlib.sha256(args["upload_id"].encode()).hexdigest())


# ---------------------------------------------------------------- arguments
_JSON = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "object": dict}


def _check(op: Op, raw: dict) -> dict:
    """The arguments a tool takes, coerced where a model's near-miss is
    unambiguous. Nothing it does not take is passed over in silence."""
    known = {p.name: p for p in op.all_params}
    raw = {k: v for k, v in (raw or {}).items() if v is not None}
    if extra := sorted(set(raw) - set(known)):
        raise Refused(f"{op.name} has no argument {', '.join(extra)}; it takes "
                      f"{', '.join(known) or 'none'}")
    if missing := [p.name for p in op.params if p.required and p.name not in raw]:
        raise Refused(f"{op.name} needs {', '.join(missing)}")

    def one(p, kind, v):
        want = _JSON[kind]
        if kind == "integer" and isinstance(v, str) and v.strip().lstrip("-").isdigit():
            v = int(v)
        if kind == "object" and isinstance(v, str):
            try:
                v = json.loads(v)
            except ValueError:
                pass
        if not isinstance(v, want) or (want is not bool and isinstance(v, bool)):
            raise Refused(f"{p.name} must be {p.type.strip('[]')}")
        if want is int and abs(v) > 2_147_483_647:
            raise Refused(f"{p.name} is out of range")
        if isinstance(v, str) and "\x00" in v:
            raise Refused(f"{p.name} holds a NUL byte")
        return v

    out = {}
    for name, v in raw.items():
        p = known[name]
        if p.type.startswith("["):
            v = v if isinstance(v, list) else [v]
            v = [one(p, p.type[1:-1], x) for x in v]
            if p.type != "[object]":
                v = list(dict.fromkeys(v))
        else:
            v = one(p, p.type, v)
        if p.enum and v not in p.enum:
            raise Refused(f"{name} is one of {', '.join(p.enum)}")
        out[name] = v
    if (op.two_step or op.bulk) and isinstance(out.get(op.key), list):
        if not out[op.key]:
            raise Refused(f"{op.key} is empty")
        if len(out[op.key]) > MAX_IDS:
            raise Refused(f"at most {MAX_IDS} at a time; {len(out[op.key])} given")
    if op.bulk:
        if not any(p.field.startswith("fields.") and p.name in out for p in op.params):
            raise Refused(f"{op.name} needs something to change")
        if op.key not in out and not any(n.startswith("where_") for n in out):
            raise Refused(f"{op.name} needs ids, or a where_ condition")
    return out


async def _authorised(session: AsyncSession, op: Op, caller: Caller) -> None:
    if op.role == "site":
        if not await is_site_admin_member(session, caller.user.id):
            raise Refused(f"{op.name} is for site admins")
        return
    if caller.project is None:
        if op.project_bound and (op.writes or "{project}" in op.path or op.key):
            raise Refused("this needs a project")
        return
    role = await effective_role(session, caller.user, caller.project.id)
    if role is None:
        raise Refused(f"no project {caller.project.code!r}")
    if ROLE_ORDER[role] < ROLE_ORDER[op.role]:
        raise Refused(f"{op.role} required on {caller.project.code}; you have {role}")


# ------------------------------------------------------------------- tokens
def _call_hash(op: Op, args: dict) -> str:
    rest = {k: v for k, v in args.items() if k != TOKEN}
    if isinstance(rest.get(op.key), list):
        rest[op.key] = sorted(rest[op.key])
    return hashlib.sha256(
        f"{op.name}\x00{json.dumps(rest, sort_keys=True)}".encode()).hexdigest()


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


async def _mint(session: AsyncSession, op: Op, args: dict, caller: Caller,
                preview: dict, stamp: str) -> dict:
    token = secrets.token_urlsafe(12)
    await session.execute(delete(ToolConfirmation).where(
        ToolConfirmation.expires_at < _now() - timedelta(days=1)))
    session.add(ToolConfirmation(
        token_hash=_hash(token), user_id=caller.user.id,
        project_id=caller.project.id if caller.project else None,
        call_hash=_call_hash(op, args), fingerprint=stamp,
        preview=json.dumps(preview), expires_at=_now() + TOKEN_TTL))
    await session.commit()
    return {"deleted": 0, "would_delete": preview, TOKEN: token,
            "next": (f"Nothing was deleted. If this is what was asked for, call "
                     f"{op.name} again with the same arguments and this {TOKEN}, "
                     f"within {int(TOKEN_TTL.total_seconds() // 60)} minutes.")}


async def _token(session: AsyncSession, op: Op, args: dict,
                 caller: Caller) -> ToolConfirmation:
    row = (await session.execute(select(ToolConfirmation).where(
        ToolConfirmation.token_hash == _hash(args[TOKEN]),
        ToolConfirmation.user_id == caller.user.id,
        ToolConfirmation.project_id == caller.project.id if caller.project
        else ToolConfirmation.project_id.is_(None),
        ToolConfirmation.call_hash == _call_hash(op, args)))).scalar_one_or_none()
    if row is None:
        raise Refused(f"that {TOKEN} is not for this call. Call {op.name} "
                      "without one for a new preview")
    if row.used_at is not None:
        raise Refused(f"that {TOKEN} was already used")
    if row.expires_at <= _now():
        raise Refused(f"that {TOKEN} has expired. Call {op.name} without one "
                      "for a new preview")
    return row


# ------------------------------------------------------------------ the call
async def prepare(op: Op, raw: dict, caller: Caller) -> Ready:
    """Everything before the approval gate. `reply` is set when it ends here."""
    from .db import SessionLocal

    async with SessionLocal() as s:
        ready = Ready(op, {}, [])
        try:
            args = ready.args = _check(op, raw)
            await _authorised(s, op, caller)
            if caller.focus is not None and not op.in_focus:
                raise Refused(f"this conversation is about {caller.focus.host} only")
            if op.entity == "held import":
                view, stamp = await _held_preview(op, args, caller)
            elif op.name == "get_records" or (op.bulk and op.key not in args):
                _keep_to_focus(op, args, caller)
            elif op.key:
                ready.rows = await _rows(s, op, args, caller)
                ready.target_ids = tuple({
                    r.id if isinstance(r, Target) else r.target_id
                    for r in ready.rows
                    if isinstance(r, Target) or getattr(r, "target_id", None)})
                if caller.focus is not None and (
                        set(ready.target_ids) - {caller.focus.target_id}
                        or any(isinstance(r, Credential) and r.host
                               and not caller.focus.allows(r.host)
                               for r in ready.rows)):
                    raise Refused(f"this conversation is about {caller.focus.host}; "
                                  "that belongs to another host")
                if why := await _why_not(s, op, ready.rows, caller):
                    raise Refused(why)
                if op.two_step:
                    view, stamp = await _preview(s, op, ready.rows, caller)
            if op.two_step:
                if not args.get(TOKEN):
                    ready.reply = await _mint(s, op, args, caller, view, stamp)
                    return ready
                row = await _token(s, op, args, caller)
                if row.fingerprint != stamp:
                    fresh = await _mint(s, op, args, caller, view, stamp)
                    ready.reply = {"error": "this changed since it was previewed; "
                                            "nothing was deleted", **fresh}
                    return ready
                ready.token_id, ready.preview = row.id, describe(view)
        except Refused as e:
            ready.reply = {"error": str(e)}
    if op.bulk and ready.reply is None and not _dry(op, ready.args):
        await _bulk_preview(ready, caller)
    return ready


def _dry(op: Op, args: dict) -> bool:
    return op.bulk and args.get("dry_run") is True


def _keep_to_focus(op: Op, args: dict, caller: Caller) -> None:
    """A conversation about one host reads and changes rows of that host only,
    when it names them by condition or by an id nothing has looked up yet."""
    if caller.focus is None:
        return
    host = caller.focus.host
    named = args.get("where_host") or args.get("where_host_contains")
    if args.get("kind") in ("reports", "software", "scope") or not any(
            p.name.startswith("where_host") for p in op.params):
        raise Refused(f"this conversation is about {host}; name rows of that host")
    if named and not caller.focus.allows(named):
        raise Refused(f"this conversation is about {host}; that belongs to another host")
    args.pop("where_host_contains", None)
    if op.name == "update_targets":
        raise Refused(f"this conversation is about {host}; name it in ids")
    args["where_host"] = host


async def _bulk_preview(ready: Ready, caller: Caller) -> None:
    """What a bulk change would do, for the person who is asked to allow it. A
    call that would be refused ends here, before anybody is asked."""
    op, args = ready.op, ready.args
    path, query = _path(op, caller, args, None)
    # Without the count: the answer says it, and what it must be.
    body = _body(op, {k: v for k, v in args.items() if k != "confirm_count"}, caller)
    status, view = await request(caller, "POST", path, query, body | {"dry_run": True})
    if status >= 400:
        ready.reply = _error(status, view)
        return
    matched = view["matched"]
    # Always, not only above ten: an approval is for these arguments, so the
    # number has to be one of them.
    if op.key not in args and args.get("confirm_count") != matched:
        ready.reply = {"error": f"this matches {matched}; send confirm_count={matched} "
                                "to change them. Nothing was changed",
                       "matched": matched, "sample": view["sample"]}
        return
    lines = [f"Change {view['changed']} of {matched} {op.entity}(s):"]
    lines += [f"  {s['id']}: {_s(s['label'], 120)}" for s in view["sample"]]
    if view["changed"] > len(view["sample"]):
        lines.append(f"  and {view['changed'] - len(view['sample'])} more")
    ready.preview = "\n".join(lines)


def _body(op: Op, args: dict, caller: Caller) -> dict:
    """The JSON a route is sent. `fields.status` goes inside `fields`."""
    body: dict = {}
    for p in op.params:
        if p.where == "body" and p.name in args:
            group, _, name = (p.field or p.name).rpartition(".")
            (body.setdefault(group, {}) if group else body)[name] = args[p.name]
    if op.bulk:
        body["project"] = caller.project.code
    if op.name == "get_records":
        body = {"limit": 100, "max_chars": 4000} | body
    return body | {k: v for k, v in op.fixed.items() if not k.startswith("?")}


def describe(view: dict) -> str:
    """A preview in lines a person reads on the approval card."""
    out = []
    for key, value in view.items():
        if key == "tool":
            continue
        if isinstance(value, dict):
            value = ", ".join(f"{n} {what}" for what, n in value.items())
            out.append(f"Deleted with it: {value}")
        elif isinstance(value, list):
            out.append(f"Delete {len(value)} {key}{'' if len(value) == 1 else 's'}:")
            out += [f"  {v}" for v in value]
        else:
            out.append(f"Note: {value}")
    return "\n".join(out)


async def keep(ready: Ready) -> None:
    """A person has been asked: the token waits as long as they may take."""
    if ready.token_id is None:
        return
    from .db import SessionLocal
    async with SessionLocal() as s:
        await s.execute(update(ToolConfirmation).where(
            ToolConfirmation.id == ready.token_id)
            .values(expires_at=_now() + HELD_TTL))
        await s.commit()


async def _spend(ready: Ready) -> bool:
    """Use the token up. False when something else just did."""
    from .db import SessionLocal
    async with SessionLocal() as s:
        done = await s.execute(update(ToolConfirmation).where(
            ToolConfirmation.id == ready.token_id,
            ToolConfirmation.used_at.is_(None),
            ToolConfirmation.expires_at > _now()).values(used_at=_now()))
        await s.commit()
        return done.rowcount == 1


def _channel(caller: Caller) -> tuple[str, str | None]:
    """How a delete came in, for the trash to record."""
    if caller.via == "mcp":
        return "mcp", caller.key
    from .agent import gate
    ctx = gate.current()
    sid = f"#{ctx.session_id}" if ctx is not None and ctx.session_id else None
    # A run with nobody reading along is a session or a mission.
    return ("session" if ctx is not None and ctx.sticky_denials else "chat"), sid


async def request(caller: Caller, method: str, path: str,
                  query: dict | None = None, body: Any = None) -> tuple[int, Any]:
    """Call one of the app's own routes as this person. -> (status, answer)."""
    import httpx

    from .main import app

    auth = caller.authorization or f"Bearer {create_access_token(caller.user)}"
    token = IN_TOOL.set(True)
    # Whatever this writes, a model wrote: findings are held (app/holding.py).
    wrote = holding.ORIGIN.set("agent")
    came = trash.CHANNEL.set(_channel(caller))
    actor = audit.ACTOR_SOURCE.set("agent" if caller.via == "agent"
                                   else audit.ACTOR_SOURCE.get())
    try:
        async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
                base_url="http://oddjob.internal", timeout=120) as c:
            r = await c.request(method, path, params=query or None, json=body,
                                headers={"Authorization": auth})
    finally:
        trash.CHANNEL.reset(came)
        audit.ACTOR_SOURCE.reset(actor)
        holding.ORIGIN.reset(wrote)
        IN_TOOL.reset(token)
    try:
        return r.status_code, r.json() if r.content else None
    except ValueError:
        return r.status_code, r.text[:400]


def _error(status: int, answer: Any) -> dict:
    detail = answer.get("detail", answer) if isinstance(answer, dict) else answer
    return {"error": detail if isinstance(detail, str) else json.dumps(detail),
            "status": status}


#: Never handed to a model, whatever a route answers with.
_WITHHELD = ("secret", "password", "token", "api_key", "access_key_id")


def _clean(answer: Any) -> Any:
    if isinstance(answer, list):
        return [_clean(a) for a in answer]
    if isinstance(answer, dict):
        return {k: tooldefs.MASK if k in _WITHHELD and isinstance(v, str) and v
                else _clean(v) for k, v in answer.items()}
    return answer


def _path(op: Op, caller: Caller, args: dict, row: Any,
          **more: Any) -> tuple[str, dict]:
    """-> (the route's path, query it needs beside the caller's own)."""
    values = {p.name: args[p.name] for p in op.params
              if p.where == "path" and p.name in args} | more
    query: dict = {}
    if caller.project is not None:
        values["project"] = query["project"] = caller.project.code
    if row is not None and op.kind == "delete":
        values["id"] = (row if isinstance(row, str)
                        else getattr(row, ENTITIES[op.entity].key))
        if op.entity == "intel file":
            values["target_id"] = row.target_id
            query["expected"] = f"{row.id}:{row.revision}"
        elif op.entity == "software":
            query["revision"] = row.revision
        elif op.entity == "project":
            query["confirm"] = row.code
        elif op.entity.endswith("cloud account"):
            query["provider"] = row.provider
    path = op.path
    for name, value in values.items():
        path = path.replace("{" + name + "}", quote(str(value), safe=""))
    if "{" in path:
        raise Refused(f"{op.name} needs a project")
    return path, query


def _settings(answer: dict) -> dict:
    """Site Config without the form's own help text, which is most of it."""
    out = {}
    for spec in answer["spec"]:
        key = spec["key"]
        row = {"label": spec["label"]}
        if key in answer["secrets_set"]:
            row["secret_set"] = answer["secrets_set"][key]
        else:
            row["value"] = answer["values"].get(key)
        if spec.get("options"):
            row["options"] = spec["options"]
        out[key] = row
    return {"settings": out, "a_person_sets": sorted(PERSON_ONLY)}


async def _report_of(row: ReportFile) -> tuple[int, int]:
    from .db import SessionLocal
    async with SessionLocal() as s:
        return (await s.execute(
            select(Report.id, Report.revision)
            .join(ReportRevision, ReportRevision.report_id == Report.id)
            .where(ReportRevision.id == row.revision_id))).one()


async def execute(ready: Ready, caller: Caller, approval: str) -> dict:
    """Do it. `approval` says how it came to be allowed, for the record."""
    op, args = ready.op, ready.args
    if ready.token_id is not None and not await _spend(ready):
        return {"error": f"that {TOKEN} was already used"}
    try:
        if op.kind == "delete":
            out = await _delete_all(ready, caller)
        else:
            path, query = _path(op, caller, args, None)
            body = _body(op, args, caller)
            for p in op.params:
                if p.name in args and p.where == "query":
                    query[p.field or p.name] = args[p.name]
            for k, v in op.fixed.items():
                if k.startswith("?"):
                    query[k[1:]] = v
            if op.merge:
                status, now = await request(caller, "GET", path, query)
                if status >= 400:
                    return _error(status, now)
                body = {p.name: now[p.name] for p in op.params if p.where == "body"
                        and (now or {}).get(p.name) is not None} | body
            paged = op.kind == "read" and any(p.name == "offset" for p in op.params)
            if paged:
                size = max(1, min(int(args.get("limit", 100)), 200))
                query |= {"limit": size + 1, "offset": max(0, args.get("offset", 0))}
            sends = op.method in ("POST", "PUT", "PATCH")
            status, answer = await request(caller, op.method, path, query,
                                           body if sends else None)
            if status >= 400:
                out = _error(status, answer)
            elif op.name == "test_site_settings":
                # Proof of a pass, not a credential.
                out = {"ok": answer["ok"], "detail": answer["detail"],
                       "test_token": answer.get("token")}
                if not answer["ok"]:
                    out["error"] = answer["detail"]
            elif op.name == "get_site_settings":
                out = _settings(answer)
            elif op.writes:
                out = {"ok": True, "result": _clean(redact.for_model(answer))}
            else:
                out = _clean(redact.for_model(answer))
                if paged:
                    # A route that pages itself has more to say than its rows.
                    about = out if isinstance(out, dict) else {}
                    out = about.pop("items") if about else out
                    more, out = len(out) > size, out[:size]
                    end = query["offset"] + len(out)
                    out = {"items": out, "returned": len(out),
                           "total": None if more else end, **about, "has_more": more,
                           "next_offset": end if more else None}
                out = out if isinstance(out, dict) else {
                    "items": out, "total": len(out) if isinstance(out, list) else None}
    except Refused as e:
        return {"error": str(e)}
    if op.writes and not _dry(op, args):
        await _record(ready, caller, approval, out)
    return out


async def _delete_all(ready: Ready, caller: Caller) -> dict:
    op = ready.op
    rows = ready.rows or [ready.args[op.key]]
    gone, failed, kept, trashed = [], [], [], []
    for row in rows:
        more = {}
        if op.entity == "report file":
            more["report_id"], revision = await _report_of(row)
        path, query = _path(op, caller, ready.args, row, **more)
        if more:
            query["expected_revision"] = revision
        if ready.args.get("reason"):
            query["reason"] = ready.args["reason"]
        name = row if isinstance(row, str) else ENTITIES[op.entity].label(row)
        status, answer = await request(caller, "DELETE", path, query)
        if status >= 400:
            failed.append({op.entity: name, **_error(status, answer)})
        else:
            gone.append(name)
            if isinstance(answer, dict):
                trashed += answer.get("trash_ids") or []
                if answer.get("kept_elsewhere"):
                    kept.append(name)
    out: dict = {"deleted": len(gone), op.entity: gone}
    if trashed:
        out["trash_ids"] = trashed
        out["undo"] = "restore_from_trash with these trash_ids"
    if kept:
        out["only_taken_out_of_this_project"] = kept
    if failed:
        out["failed"] = failed
        if not gone:
            out["error"] = failed[0]["error"]
    return out


async def _record(ready: Ready, caller: Caller, approval: str, out: dict) -> None:
    from .db import SessionLocal
    op = ready.op
    what = ready.preview or json.dumps(
        tooldefs.mask_args(op.name, ready.args), sort_keys=True, default=str)
    result = f"failed: {_s(out['error'], 200)}" if "error" in out else (
        f"deleted {out['deleted']}" if op.kind == "delete" else "done")
    who = "assistant" if caller.via == "agent" else f"MCP key {caller.key or '?'!r}"
    async with SessionLocal() as s:
        await audit.record(
            s, caller.via, f"tool.{op.kind}", user=caller.user,
            project_code=caller.project.code if caller.project else None,
            detail=f"{op.name} by {who}: {result}. Approval: {approval}.\n{what}",
            commit=True)


async def call(op: Op, raw: dict, caller: Caller) -> dict:
    """One tool call, start to finish. The gate reads the context its caller
    set (`gate.active`); without one, as in a unit test, nothing is held."""
    from .agent import gate

    ready = await prepare(op, raw, caller)
    if ready.reply is not None:
        return ready.reply
    decision = (await gate.decide(op.name, ready.args, preview=ready.preview)
                if op.writes and not _dry(op, ready.args) else None)
    if decision is not None and not decision.allow:
        if decision.decided_by is None:
            await keep(ready)
        return {"error": decision.reason, "approval_required": True,
                "decided_by": decision.decided_by,
                "approval_id": decision.approval_id}
    how = {None: "not required", "human": f"#{decision.approval_id}, by a person"
           if decision else "", "turbo": "bypassed by auto-approve on this chat",
           "auto": "bypassed by the project's auto-approve for agentic sessions",
           "key": f"bypassed by the switch on API key {caller.key!r}"}
    return await execute(ready, caller, how[decision.decided_by if decision else None])


# ------------------------------------------------------------------ policy
async def approval_setting(session: AsyncSession, name: str) -> bool | None:
    """What a site admin set for a tool, or None for the default."""
    from .models import ToolPolicy
    row = await session.get(ToolPolicy, name)
    return row.require_approval if row else None


async def requires_approval(session: AsyncSession, name: str) -> bool:
    """The Require Approval setting of a tool, by its catalog name."""
    said = await approval_setting(session, name)
    return tooldefs.default_approval(name) if said is None else said


async def policies(session: AsyncSession) -> dict[str, bool]:
    from .models import ToolPolicy
    return dict((await session.execute(
        select(ToolPolicy.name, ToolPolicy.require_approval).where(sa_true()))).all())
