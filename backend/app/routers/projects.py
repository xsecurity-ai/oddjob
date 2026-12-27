"""Projects. Every target belongs to exactly one."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import unicodedata
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import (
    addresses,
    audit,
    categorize,
    clouds,
    collateral,
    proxypolicy,
    scopeconflicts,
    slack,
    trash,
)
from ..db import get_session
from ..events import broker
from ..models import (
    Agent,
    Credential,
    LlmConnection,
    Poc,
    Project,
    ProjectACL,
    ProjectContact,
    ProjectScope,
    ProjectSlackMember,
    Repository,
    Service,
    Target,
    TargetShare,
    User,
    UserSlackIdentity,
    Vuln,
    utcnow,
)
from ..query import apply_search, apply_sort, paginate
from ..repos import paths as repo_paths
from ..schemas import (
    AclOut,
    AgentOverride,
    CategoryOut,
    ContactIn,
    ContactOut,
    ContactPatch,
    LlmProfilesSet,
    Page,
    ProjectCreated,
    ProjectCreateFull,
    ProjectOut,
    ProjectUpdate,
    ScopeEntryOut,
)
from ..scope import classify_country, classify_many
from ..scopegate import index_for
from ..security import (
    get_current_user,
    require_person,
    require_project,
    visible_project_ids,
)
from ..slack import channel_for, normalise_channel
from ..targetshare import in_project, leave, membership
from ..timeline import record as timeline_record
from ..triagecounts import counts_toward_totals
from .settings import load_all

log = logging.getLogger("oddjob.projects")

router = APIRouter(prefix="/api/projects", tags=["projects"])


def _counts_query():
    """Per-project rollups. Grouped subqueries + LEFT JOIN, not correlated
    scalars, so the cost does not scale with target count."""
    # Grouped by MEMBERSHIP, not by `Target.project_id`: a shared host
    # counts in every engagement it belongs to, or the list would say
    # the project that only has it shared in is missing it.
    m = membership()
    t = (select(m.c.pid, func.count().label("n_targets"))
         .group_by(m.c.pid).subquery())
    s = (select(m.c.pid, func.count(Service.id).label("n_services"))
         .join(Service, Service.target_id == m.c.target_id)
         .group_by(m.c.pid).subquery())
    v = (select(m.c.pid, func.count(Vuln.id).label("n_vulns"))
         .join(Vuln, (Vuln.target_id == m.c.target_id) & counts_toward_totals())
         .group_by(m.c.pid).subquery())
    p = (select(m.c.pid, func.count(Poc.id).label("n_pocs"))
         .join(Poc, Poc.target_id == m.c.target_id)
         .group_by(m.c.pid).subquery())
    return (
        select(Project,
               func.coalesce(t.c.n_targets, 0).label("total_targets"),
               func.coalesce(s.c.n_services, 0).label("total_services"),
               func.coalesce(v.c.n_vulns, 0).label("total_vulns"),
               func.coalesce(p.c.n_pocs, 0).label("total_pocs"))
        .outerjoin(t, t.c.pid == Project.id)
        .outerjoin(s, s.c.pid == Project.id)
        .outerjoin(v, v.c.pid == Project.id)
        .outerjoin(p, p.c.pid == Project.id)
    )


#: Fields `_out` supplies itself; everything else in ProjectOut that is
#: also a column gets copied straight off the row.
#:
#: Derived rather than listed, because the list was hand-written and a
#: new column therefore defaulted to being dropped in silence —
#: `codename` was added, stored correctly, and never appeared in a
#: single response. The same mistake cost `remediation` in bulk.py.
_EXPLICIT = {"slack_token_set", "slack_active", "slack_channel_state",
             "slack_channel_checked_at", "slack_channel_error",
             "slack_delivery", "slack_private", "slack_private_effective",
             "total_targets", "total_services", "total_vulns", "total_pocs"}
_COPY = tuple(k for k in ProjectOut.model_fields
              if k not in _EXPLICIT and hasattr(Project, k))


def _out(row, cfg: dict | None = None) -> ProjectOut:
    """One project row, as the API returns it.

    Takes the whole settings dict rather than a single flag: two of the
    derived fields need site settings, and passing the dict means the
    third one does not come with another signature change.
    """
    cfg = cfg or {}
    p = row[0]
    site_private = bool(cfg.get("slack.default_private", True))
    site_token = bool(str(cfg.get("slack.bot_token") or "").strip())
    delivery = (p.slack_delivery or "site").lower()
    own = bool((p.slack_token or "").strip())
    has_token = bool(cfg.get("slack.enabled", True)) and not p.slack_disabled and (
        (delivery in ("site", "both") and site_token)
        or (delivery in ("override", "both") and own))
    # A token is half the answer. Posting to a channel nobody created
    # fails with channel_not_found, so the channel has to have been
    # seen in the workspace before this claims to be working.
    state = (slack.channel_state(p) if has_token else slack.CHANNEL_NO_TOKEN)
    return ProjectOut(
        **{k: getattr(p, k) for k in _COPY},
        slack_token_set=own,
        # Whether a notification would actually arrive. Not whether this
        # project overrides the token — a project on the site-wide bot
        # has no override and working Slack — and not whether a token
        # merely resolves, which says nothing about the destination.
        slack_active=(has_token and state == slack.CHANNEL_PRESENT),
        slack_channel_state=state,
        slack_channel_checked_at=p.slack_channel_checked_at,
        slack_channel_error=p.slack_channel_error or None,
        slack_delivery=delivery,
        slack_private=p.slack_private,
        slack_private_effective=(site_private if p.slack_private is None
                                 else bool(p.slack_private)),
        total_targets=row[1], total_services=row[2], total_vulns=row[3], total_pocs=row[4],
    )


#: A code goes in URLs, scan directory names and report filenames, so
#: it is reduced to the characters all three handle without quoting.
_CODE_BAD = re.compile(r"[^A-Z0-9-]+")


def derive_code(name: str) -> str:
    """A project code from a project name. Not guaranteed unique."""
    # Accents are folded rather than stripped: "Über" losing its first
    # letter to become BER is worse than UBER, and a client's name
    # mangled in every report filename is the sort of thing that gets
    # noticed by the client.
    folded = "".join(c for c in unicodedata.normalize("NFKD", name or "")
                     if not unicodedata.combining(c))
    v = _CODE_BAD.sub("-", folded.strip().upper().replace(" ", "-"))
    v = re.sub(r"-{2,}", "-", v).strip("-")[:56]
    # Everything was punctuation, or the name was empty. A code is
    # mandatory, so fall back to something rather than failing the
    # create over a name made of symbols.
    return v or "ENGAGEMENT"


async def _free_code(session: AsyncSession, name: str) -> str:
    """`derive_code`, made unique against what already exists.

    Two engagements for the same client in the same year is normal, so
    the collision path is the expected one and not an error case.
    """
    base = derive_code(name)
    taken = {c for (c,) in (await session.execute(
        select(Project.code).where(Project.code.like(f"{base}%")))).all()}
    if base not in taken:
        return base
    for n in range(2, 1000):
        candidate = f"{base}-{n}"
        if candidate not in taken:
            return candidate
    # 998 engagements sharing a name is not a thing that happens, but
    # returning a duplicate would violate the unique constraint and
    # fail with a 500 instead of something legible.
    raise HTTPException(
        409, f"too many engagements already named {base!r}; give an explicit code")


async def resolve_project(session: AsyncSession, ref: str) -> Project:
    """Accept a project code or a numeric id, so callers can use either."""
    ref = (ref or "").strip()
    stmt = select(Project).where(Project.code == ref.upper().replace(" ", "-"))
    pr = (await session.execute(stmt)).scalar_one_or_none()
    if pr is None and ref.isdigit():
        pr = await session.get(Project, int(ref))
    if pr is None:
        raise HTTPException(404, f"no project {ref!r}")
    return pr


async def _load_template(session: AsyncSession, ref: str | None) -> dict:
    """The validated preset for a create-from-template, or `{}`.

    None/empty ref means no template, which is the ordinary create and
    returns an empty preset that seeds nothing. A ref that names no
    template is an error, not a silent plain create -- the operator
    asked to seed from something specific. The stored body is validated
    on write; it is validated again here so a hand-edited row cannot
    reach the apply path malformed.
    """
    if not (ref or "").strip():
        return {}
    from ..engagementtemplates import validate_body
    from .templates import resolve_template
    t = await resolve_template(session, ref)
    if t is None:
        raise HTTPException(404, f"no template {ref!r}")
    try:
        return validate_body(json.loads(t.body or "{}"))
    except ValueError:
        # A corrupt stored preset seeds nothing rather than failing the
        # create outright -- the project is still worth creating.
        return {}


@router.get("", response_model=Page[ProjectOut])
async def list_projects(
    q: str | None = Query(None),
    status: str | None = Query(None),
    category: str | None = Query(
        None, description="only projects in this category (slug, name or id)"),
    sort: str | None = Query("code"),
    order: str = Query("asc", pattern="^(asc|desc)$"),
    limit: int = Query(1000, ge=0),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    stmt = _counts_query()
    vis = await visible_project_ids(session, user)
    if vis is not None:                      # None means site admin: see all
        stmt = stmt.where(Project.id.in_(vis))
    if status:
        stmt = stmt.where(Project.status == status.lower())
    if category:
        # An unknown category is an empty result, not an error: the
        # filter is a selection, and a name nobody has used yet simply
        # selects nothing.
        cat = await categorize.resolve(session, category)
        ids = await categorize.project_ids_in(session, cat.id) if cat else []
        stmt = stmt.where(Project.id.in_(ids))
    stmt = apply_search(stmt, q, [Project.code, Project.name, Project.client,
                                  Project.description, Project.status])
    stmt = apply_sort(stmt, sort, order, {
        "code": Project.code, "name": Project.name, "client": Project.client,
        "status": Project.status, "updated_at": Project.updated_at,
    })
    rows, total = await paginate(session, stmt, limit, offset)
    cfg = await load_all(session)
    return Page[ProjectOut](items=[_out(r, cfg) for r in rows], total=total,
                            limit=limit, offset=offset)


#: ABOVE `/{project}`, and it has to stay there.
#:
#: Starlette returns the FIRST route that matches, in registration
#: order. Declared after `/{project}`, this path never ran: a GET of
#: `/api/projects/clouds` matched `/{project}` with `project="clouds"`,
#: `require_project` found no project by that name, and the UI's
#: multiselect got a 404 and rendered an empty dropdown. Nothing
#: errored anywhere a person would see it -- the control just opened
#: with nothing in it.
#:
#: A static segment that collides with a path parameter has to be
#: registered first. There is a test asserting the resolution rather
#: than the declaration, because a later edit that moves this back
#: down would otherwise be silent again.
@router.get("/clouds", response_model=list[dict])
async def cloud_providers(_: User = Depends(get_current_user)):
    """The cloud providers an engagement may be authorised against.

    Served rather than hardcoded in the UI so the list has one home.
    Note what approving one does and does not mean: it puts the
    provider's domains on the in-scope list, which says this
    engagement may work inside that cloud. It does NOT widen the
    scope to every tenant there -- the gate still matches the names
    the engagement actually listed.

    And no provider zone is ever enumerated, approved or not. See
    app/clouds.py.
    """
    return clouds.listing()


@router.get("/{project}", response_model=ProjectOut)
async def get_project(project: str, pr: Project = Depends(require_project("readonly")),
                      session: AsyncSession = Depends(get_session)):
    row = (await session.execute(_counts_query().where(Project.id == pr.id))).first()
    return _out(row, await load_all(session))


@router.post("", response_model=ProjectCreated, status_code=201)
async def create_project(body: ProjectCreateFull,
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Create an engagement. ANY authenticated user may do this; the creator
    becomes its admin.

    Site admin is not required: starting a piece of work is not a privileged
    act, and funnelling every new engagement through one person is how people
    end up sharing a single account. Authority stays scoped — the creator is
    admin of THIS project and nothing else.

    A `template` seeds defaults — scope conventions, standing-order and
    noise settings, categories, a default description — that the explicit
    fields in the body OVERRIDE. A create with no template is unchanged:
    `preset` is empty and nothing below reads differently."""
    preset = await _load_template(session, body.template)
    if body.code:
        dup = (await session.execute(
            select(Project).where(Project.code == body.code))).scalar_one_or_none()
        if dup:
            raise HTTPException(409, f"project {body.code!r} already exists")
        code = body.code
    else:
        # Nobody chose one, so it comes from the name. Derived rather
        # than asked for: an engagement has one name, and the code is
        # that name in a form a URL and a directory can hold.
        code = await _free_code(session, body.codename or body.name)

    cfg = await load_all(session)
    # Selecting override/both without a token would silently post nowhere.
    delivery = body.slack_delivery
    if delivery != "site" and not body.slack_token:
        raise HTTPException(
            422, f"slack_delivery={delivery!r} needs a slack_token; "
                 f"without one only 'site' is possible")
    base = body.model_dump(exclude={"code", "scope", "scope_include_subdomains",
                                    "contacts", "members", "template",
                                    "slack_token", "slack_channel",
                                    "slack_delivery", "slack_private"})
    # Template defaults, applied UNDER the explicit body. The create form
    # does not carry the standing-order / noise columns at all (they are
    # PATCHed later), so a preset's `settings` seed the project's initial
    # values without ever colliding with something the body set. The one
    # field both can carry is `description`: the body wins, and the
    # template fills it only when the body left it blank.
    base.update(preset.get("settings", {}))
    if not (base.get("description") or "").strip() and preset.get("description"):
        base["description"] = preset["description"]
    if preset.get("target_color_legend"):
        from ..targetcolors import dump_legend
        try:
            base["target_color_legend"] = dump_legend(preset["target_color_legend"])
        except ValueError:
            pass            # a bad legend in a preset seeds no legend, never 500s
    # Named after the operation when there is one: the existing
    # channels are called after the codename, not the client code.
    channel = channel_for(body.codename or code,
                          str(cfg.get("slack.channel_prefix") or ""),
                          body.slack_channel)

    # A channel that is already there belongs to an engagement that
    # already happened, and `ensure_channel` treats `name_taken` as
    # success -- so without this, a colliding operation name quietly
    # starts posting THIS customer's findings into the PREVIOUS
    # customer's channel. Refuse before anything is written, so the
    # dialog comes back with the name still in it to be changed.
    #
    # Only asked when the channel is one we would have created. With
    # auto-create off, a channel that exists is the normal arrangement
    # -- it is how notifications reach an existing channel -- and
    # refusing it would break that entirely.
    #
    # Only a positive answer refuses. Slack being unreachable must not
    # stop an engagement from being created, for the same reason the
    # creation further down is never fatal, so an inconclusive lookup
    # lets it through.
    if channel and bool(cfg.get("slack.auto_create_channel", False)):
        probe = str(cfg.get("slack.bot_token") or "").strip()
        if delivery != "site" and body.slack_token:
            probe = body.slack_token
        if probe:
            existing, _ = await slack.list_channels(probe)
            if existing is not None and channel in existing:
                raise HTTPException(
                    409, f"slack is in use: #{channel} already exists in the "
                         f"workspace. Choose a different operation name, or "
                         f"set the channel explicitly to reuse it.")

    pr = Project(
        **base, code=code,
        slack_token=body.slack_token or None,
        slack_channel=channel,
        slack_delivery=delivery,
        slack_private=body.slack_private)
    session.add(pr)
    await session.flush()

    # Creator keeps admin, or they would immediately lose access to the thing
    # they just made.
    #
    # Deliberately NOT announced. "Engagement started" is posted into this
    # same channel moments later and the person who started it being its
    # admin is what that sentence means — a second line saying the creator
    # joined their own project is the kind of noise that teaches people the
    # membership posts are boilerplate. The ones worth reading are the
    # grants made to somebody OTHER than the person doing the granting,
    # and those are all announced. `routers/bulk.py` makes the same call
    # for the same reason when it auto-creates a project.
    session.add(ProjectACL(project_id=pr.id, user_id=user.id, role="admin"))

    # ---- scope: kinds are derived, bad lines are named not fatal -------
    entries, scope_errors = classify_many(body.scope,
                                          body.scope_include_subdomains)
    if preset.get("scope"):
        # Template scope conventions, seeded UNDER the body's own lines:
        # a value given explicitly wins over the same value from the
        # template (the table's unique (project_id, value) forbids two).
        t_entries, t_errors = classify_many(
            preset["scope"], preset.get("scope_include_subdomains", False))
        have = {e.value for e in entries}
        entries = entries + [e for e in t_entries if e.value not in have]
        scope_errors += t_errors
    new_in_scope: list[tuple[str, str]] = []
    for e in entries:
        session.add(ProjectScope(project_id=pr.id, kind=e.kind,
                                 value=e.value, included=e.included,
                                 include_subdomains=e.include_subdomains))
        if e.included and e.kind in _TARGETABLE_SCOPE_KINDS:
            new_in_scope.append((e.kind, e.value))

    for c in body.contacts:
        session.add(ProjectContact(project_id=pr.id, **c.model_dump()))

    # ---- members -------------------------------------------------------
    member_errors: list[str] = []
    wanted = {m.username.strip().lower(): m.role for m in body.members
              if m.username.strip()}
    wanted.pop(user.username, None)      # creator is already admin
    #: Announced after the commit, not here. These rows are written inside
    #: the same transaction as the project itself, and a transaction that
    #: rolls back must not leave a channel claiming somebody was added to
    #: an engagement that does not exist.
    joined: list[tuple[str, str]] = []
    if wanted:
        found = {u.username: u for u in (await session.execute(
            select(User).where(User.username.in_(wanted)))).scalars()}
        for uname, role in wanted.items():
            u = found.get(uname)
            if u is None:
                member_errors.append(f"no user {uname!r} — not added")
                continue
            session.add(ProjectACL(project_id=pr.id, user_id=u.id, role=role))
            joined.append((u.username, role))

    # A target per in-scope host named on the create form, same rule as
    # the scope endpoint: fqdn and single IPs become targets, ranges and
    # wildcards do not. Flushed first so the gate reads this scope.
    await session.flush()
    await _spawn_scope_targets(session, pr, user, new_in_scope)

    # Categories the template puts this engagement in. get-or-create by
    # name and link, in the same transaction as the project, so a
    # rollback leaves no category pointing at an engagement that never
    # committed. Empty without a template, so this is a no-op for the
    # ordinary create.
    await categorize.seed(session, pr.id, preset.get("categories", []))

    await audit.record(session, "ui", "project.create", user=user,
                       project_code=pr.code,
                       detail=f"{pr.name!r}"
                              + (f" for {pr.client}" if pr.client else "")
                              + (f", channel #{channel}" if channel else ""))
    await session.commit()
    await broker.publish("projects", action="create", project=pr.code)

    # The setting says "Create a channel per new project". Until now it
    # said only that: `ensure_channel` existed and nothing called it, so
    # the switch was a control that did nothing. A toggle that lies is
    # worse than no toggle, because you stop checking.
    #
    # After the commit, and never fatal: a project that exists without
    # its channel is recoverable; a project refused because Slack was
    # down is not.
    if bool(cfg.get("slack.auto_create_channel", False)) and pr.slack_channel:
        token = str(cfg.get("slack.bot_token") or "").strip()
        if (pr.slack_delivery or "site") != "site" and pr.slack_token:
            token = pr.slack_token
        if token:
            # The project's own setting wins, falling back to the site
            # default — the same resolution `slack_private_effective`
            # reports. This used to read the site default alone, so an
            # engagement created with slack_private=true got a public
            # channel whenever the site default was public.
            private = (bool(cfg.get("slack.default_private", True))
                       if pr.slack_private is None else bool(pr.slack_private))
            asked = sorted(await slack.targets_for(session, pr))
            made = await slack.ensure_channel(token, pr.slack_channel, private)
            # Moved while Slack answered: that id belongs to the old place.
            if (made.ok and (token, pr.slack_channel.strip()) in asked
                    and await slack.destinations_now(session, pr) == asked):
                # Creating it IS the verification -- Slack just handed over
                # the id -- so record it here exactly as the settings path
                # does. Dropping it left the row reading "never checked"
                # and, worse, left every later invite with only a NAME to
                # work with, which conversations.invite rejects.
                pr.slack_channel_id = made.channel
                pr.slack_channel_checked_at = utcnow()
                pr.slack_channel_error = None
                await session.commit()
                # Only one workspace was created in; "both" needs both seen.
                if (pr.slack_delivery or "site") == "both":
                    # An unanswered lookup would leave one workspace's id.
                    _forget_channel(pr)
                    await session.commit()
                    await slack.refresh_channels(session, [pr])
                await broker.publish("projects", action="update", project=pr.code)
                # A channel we just made is empty, so the first message
                # is the one that orients whoever is added to it: what
                # this is, who to ask, what is in scope, where to go.
                # A channel that merely already EXISTED gets the one
                # line -- it has history, and an opener posted into the
                # middle of it reads as a bot that lost its place.
                await slack.opened(session, pr, token,
                                   made.channel or pr.slack_channel,
                                   created=made.created)
            elif not made.ok:
                log.warning("could not create #%s: %s", pr.slack_channel, made.error)

    # Members named on the create form. Silent until now: three places in
    # this codebase build a ProjectACL and only two of them ever said so,
    # which meant the most common way to add somebody to an engagement —
    # listing them while creating it — produced no access-control record
    # in the channel at all.
    #
    # Last, and on purpose. It is after the commit, so nobody is announced
    # into an engagement that rolled back; and after the channel block
    # above, so the posts land in a channel that exists rather than
    # failing against one that is about to be created a line later.
    for uname, role in joined:
        await slack.announce_membership(session, pr, uname, was=None, now=role)

    row = (await session.execute(_counts_query().where(Project.id == pr.id))).first()
    scope_rows = (await session.execute(
        select(ProjectScope).where(ProjectScope.project_id == pr.id)
        .order_by(ProjectScope.kind, ProjectScope.value))).scalars().all()
    contact_rows = (await session.execute(
        select(ProjectContact).where(ProjectContact.project_id == pr.id))).scalars().all()
    acl_rows = []
    for a in (await session.execute(
            select(ProjectACL).where(ProjectACL.project_id == pr.id))).scalars():
        au = await session.get(User, a.user_id) if a.user_id else None
        acl_rows.append(AclOut(id=a.id, project_code=pr.code, role=a.role,
                               username=au.username if au else None, group=None))
    cats = await categorize.categories_for(session, pr.id)
    return ProjectCreated(
        project=_out(row, cfg),
        scope=[ScopeEntryOut.model_validate(x) for x in scope_rows],
        contacts=[ContactOut.model_validate(x) for x in contact_rows],
        members=acl_rows, scope_errors=scope_errors, member_errors=member_errors,
        categories=[CategoryOut.model_validate(c) for c in cats])


# ------------------------------------------------------- scope & contacts
@router.get("/{project}/scope", response_model=list[ScopeEntryOut])
async def list_scope(project: str, pr: Project = Depends(require_project("readonly")),
                     session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(
        select(ProjectScope).where(ProjectScope.project_id == pr.id)
        .order_by(ProjectScope.kind, ProjectScope.value))).scalars().all()
    return [ScopeEntryOut.model_validate(x) for x in rows]


class ScopeAdd(BaseModel):
    lines: list[str] = []
    #: Which list these go on. A line may still override it with a
    #: leading `!`, because that is how scope documents are pasted; this
    #: is the default for a line that says nothing.
    included: bool = True
    #: Whether the names in this batch bring their subdomains with
    #: them. Batch-level for the same reason `included` is: the kinds
    #: are derived from the lines, so there is nothing to tick per line
    #: at the moment the operator is pasting. Ignored on every kind but
    #: `fqdn` — see scope.classify().
    include_subdomains: bool = False
    #: ISO 3166-1 alpha-2 country entries, kept apart from `lines`
    #: because "jp" is indistinguishable from a hostname and guessing
    #: between the two would put a typo on the geographic allowlist.
    countries: list[str] = []
    #: Declared country for every host entry in this batch. See
    #: models.ProjectScope.country — nothing resolves this for you.
    country: str | None = None


#: Scope kinds that name one concrete host, so adding one to scope can
#: stand up a target for it. A `cidr` is a range, not a host — a /16 is
#: 65k targets nobody asked to enumerate — and a `wildcard` is a pattern,
#: not an address; both are deliberately excluded. See scope.classify.
_TARGETABLE_SCOPE_KINDS = ("fqdn", "ipv4", "ipv6")


async def _spawn_scope_targets(
        session: AsyncSession, pr: Project, user: User | None,
        wanted: list[tuple[str, str]]) -> list[str]:
    """Create a target for each newly in-scope host that has none yet.

    `wanted` is (kind, value) for entries this request added to the IN
    list. Caller flushes the scope rows first and commits after.

    Skipped, each for a reason:

      already a member   any row for the host in this project -- held
                         or shared in, retired ones included -- so a
                         host is never duplicated, nor resurrected just
                         because its scope line was pasted again.
                         Asked through `targetshare.in_project`: a
                         shared-in host is a member too, and a
                         `project_id ==` test would make a second row.
      not allowed        the gate still rules. "Out wins": an address
                         added to the in list inside an excluded range,
                         or a name under an excluded zone, is in scope
                         on paper and barred in fact, and create_target
                         would refuse it. So does this.
      a cloud provider   `bucket.s3.amazonaws.com`. The provider's zone
      name               is not a client host, and a bucket the
                         engagement owns is recorded as `kind="cloud"`
                         with its provider by `assetwork._record_cloud`,
                         which reads WHERE it was named. A bare host row
                         made here first would take that provenance
                         away. `automation.scope_hosts` drops the same
                         names for the same reason.
    """
    if not wanted:
        return []
    have = set((await session.execute(
        select(Target.host).where(in_project(pr.id)))).scalars())
    idx = await index_for(session, pr.id)
    made: list[str] = []
    for kind, value in wanted:
        if value in have or clouds.is_cloud_domain(value):
            continue
        ip = value if kind in ("ipv4", "ipv6") else None
        if not idx.check(value, ip).allowed:
            continue
        t = Target(project_id=pr.id, host=value)
        session.add(t)
        await session.flush()
        have.add(value)
        if ip:
            # The entry IS the address; record it so the host is not a
            # bare name the scanners then have to re-learn.
            await addresses.attach(session, t, [ip])
        await timeline_record(session, t.id, "discovered",
                              f"added to {pr.code} from scope", actor=user)
        made.append(value)
    return made


@router.post("/{project}/scope", response_model=ProjectCreated)
async def add_scope(project: str, body: ScopeAdd,
                    pr: Project = Depends(require_project("admin")),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Append entries, or amend the ones already here.

    A value appears once. Re-adding it is not a duplicate row, it is a
    statement about the entry that is already there, and the rule for
    what that does is the same rule the matcher follows: **out wins.**

      already in, added to out   moved to the out list
      already out, added to in   REFUSED and named back. Un-barring a
                                 host is a decision, not a side effect
                                 of pasting a scope document over the
                                 top of an earlier one. The cost of
                                 getting it wrong is a scan of a host
                                 the client said to leave alone.
      a country supplied         recorded against the entry either way
      +subdomains, entry is out  applied. It bars a whole zone instead
                                 of one name, which only ever refuses
                                 more
      +subdomains, entry is in   REFUSED and named back, same rule and
                                 the same reason as un-barring. Turning
                                 one host of an allowlist into its whole
                                 zone is a widening, and re-pasting a
                                 400-line document with the box ticked
                                 for the sake of four new names would
                                 otherwise widen the other 396 silently.
                                 The per-entry PATCH does it deliberately

    Nothing here ever turns `include_subdomains` OFF either. Narrowing a
    rule is still a change to a rule, and this endpoint appends; PATCH
    and DELETE are where an entry is edited.

    Which also means the two lists cannot both literally contain the
    same string. "Out trumps in" is about rules that OVERLAP — a range
    on one list and an address inside it on the other — and that is
    settled by the matcher, not here.
    """
    entries, errors = classify_many(body.lines, body.include_subdomains)
    tag: str | None = None
    if body.country:
        try:
            tag = classify_country(body.country)
        except ValueError as e:
            errors.append(str(e))
    if await proxypolicy.lock_project(session, pr.id) is None:
        raise HTTPException(404, "project not found")
    have = {r.value: r for r in (await session.execute(
        select(ProjectScope).where(ProjectScope.project_id == pr.id))).scalars()}
    # (kind, value) for each entry this request newly puts IN scope, so a
    # target can be stood up for it after the scope rows are written.
    new_in_scope: list[tuple[str, str]] = []

    def put(kind: str, value: str, included: bool,
            subs: bool = False) -> None:
        # A country row IS a country; tagging it with one would read as
        # "the country JP is located in JP".
        mine = tag if kind != "country" else None
        cur = have.get(value)
        if cur is None:
            cur = ProjectScope(project_id=pr.id, kind=kind, value=value,
                               included=included, country=mine,
                               include_subdomains=subs)
            session.add(cur)
            have[value] = cur
            if included and kind in _TARGETABLE_SCOPE_KINDS:
                new_in_scope.append((kind, value))
            return
        if cur.included and not included:
            cur.included = False
        elif included and not cur.included:
            errors.append(
                f"{value!r} is on the out-of-scope list; it was left there. "
                f"Remove that entry deliberately if it really is in scope.")
            return
        # Read AFTER the move above, not before: a line that pushes an
        # entry to the out list and asks for its subdomains is asking to
        # bar the zone, and that is allowed. Checking `cur.included` on
        # the way in would have refused it.
        if subs and not cur.include_subdomains:
            if cur.included:
                errors.append(
                    f"{value!r} is already in scope on its own; subdomains "
                    f"were NOT added to it. Widening an entry that is "
                    f"already enforced is a decision — turn on subdomains "
                    f"on that entry itself if that is what you mean.")
            else:
                cur.include_subdomains = True
        if mine:
            cur.country = mine

    for e in entries:
        # A line's own `!` wins; `included` is only the default for the
        # rest of the batch.
        put(e.kind, e.value, e.included and body.included,
            e.include_subdomains)
    for raw in body.countries:
        try:
            code = classify_country(raw)
        except ValueError as e:
            errors.append(str(e))
            continue
        put("country", code, body.included)
    # Flush the scope rows first so the targets are created against the
    # scope the operator just stated, then stand up a target per new
    # in-scope host. One commit covers scope and targets together.
    await session.flush()
    spawned = await _spawn_scope_targets(session, pr, user, new_in_scope)
    spawned += await collateral.readmit(session, pr, user=user)
    await session.commit()
    await broker.publish("projects", action="scope", project=pr.code)
    if spawned:
        await broker.publish("targets", action="create", project=pr.code)
    rows = (await session.execute(
        select(ProjectScope).where(ProjectScope.project_id == pr.id)
        .order_by(ProjectScope.kind, ProjectScope.value))).scalars().all()
    row = (await session.execute(_counts_query().where(Project.id == pr.id))).first()
    return ProjectCreated(project=_out(row, await load_all(session)),
                          scope=[ScopeEntryOut.model_validate(x) for x in rows],
                          contacts=[], members=[], scope_errors=errors, member_errors=[])


class ScopeEntryPatch(BaseModel):
    """What can be changed about an entry without retyping it.

    `value` is absent on purpose: editing it in place would change which
    hosts a rule covers while keeping the row's id and its creation
    date, so the audit trail would say the current rule had been in
    force all along. Delete and re-add.
    """
    included: bool | None = None
    #: Whether the zone under an FQDN entry comes with it. This is the
    #: one place it may be WIDENED, and deliberately so: it names a
    #: single entry, so it cannot be the accidental consequence of
    #: pasting a document — which is exactly what POST refuses it for.
    #: Setting it on anything but an `fqdn` is refused rather than
    #: ignored; on a named entry there is no batch to keep usable, and
    #: a silent no-op on a security control is how someone comes to
    #: believe a zone is covered.
    include_subdomains: bool | None = None
    #: "" clears it back to undetermined, which is a real state and not
    #: the same as "no country".
    country: str | None = None
    notes: str | None = None


def change_scope_entry(e: ProjectScope, data: dict) -> None:
    """Apply an edit, or raise 422. The caller holds the project's lock."""
    if "included" in data and data["included"] is not None:
        e.included = bool(data["included"])
    if data.get("include_subdomains") is not None:
        want = bool(data["include_subdomains"])
        if want and e.kind != "fqdn":
            raise HTTPException(
                422, f"{e.value!r} is a {e.kind} entry; subdomains are only "
                     f"a question about a hostname. A wildcard already "
                     f"covers them, and a range has none.")
        e.include_subdomains = want
    if "country" in data:
        raw = (data["country"] or "").strip()
        if not raw:
            e.country = None
        else:
            try:
                e.country = classify_country(raw)
            except ValueError as err:
                raise HTTPException(422, str(err)) from err
    if "notes" in data:
        e.notes = data["notes"]


@router.patch("/{project}/scope/{entry_id}", response_model=ScopeEntryOut)
async def patch_scope(project: str, entry_id: int, body: ScopeEntryPatch,
                      pr: Project = Depends(require_project("admin")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    if await proxypolicy.lock_project(session, pr.id) is None:
        raise HTTPException(404, "project not found")
    e = await session.get(ProjectScope, entry_id)
    if not e or e.project_id != pr.id:
        raise HTTPException(404, f"no scope entry {entry_id} on {pr.code}")
    change_scope_entry(e, body.model_dump(exclude_unset=True))
    back = await collateral.readmit(session, pr, user=user)
    await session.commit()
    await broker.publish("projects", action="scope", project=pr.code)
    if back:
        await broker.publish("targets", action="collateral", project=pr.code)
    return ScopeEntryOut.model_validate(e)


@router.delete("/{project}/scope/{entry_id}", status_code=204)
async def delete_scope(project: str, entry_id: int,
                       pr: Project = Depends(require_project("admin")),
                       user: User = Depends(get_current_user),
                       session: AsyncSession = Depends(get_session)):
    if await proxypolicy.lock_project(session, pr.id) is None:
        raise HTTPException(404, "project not found")
    e = await session.get(ProjectScope, entry_id)
    if not e or e.project_id != pr.id:
        raise HTTPException(404, f"no scope entry {entry_id} on {pr.code}")
    await session.delete(e)
    back = await collateral.readmit(session, pr, user=user)
    await session.commit()
    await broker.publish("projects", action="scope", project=pr.code)
    if back:
        await broker.publish("targets", action="collateral", project=pr.code)


# ------------------------------------------------- enforcing it on what exists
class ViolationOut(BaseModel):
    """One target the current lists would not allow in.

    The host and the reason, never just a count. "14 hosts violate these
    lists" is not something an operator can act on: deciding whether to
    delete a target means knowing which one it is and which rule caught
    it, and a number invites someone to click the button to find out.
    """
    id: int
    host: str
    #: The first address, and all of them. Both, because a host is
    #: refused for a specific address as often as for its name, and a
    #: violation report that showed one of four would leave the
    #: operator looking for a rule that does not match what they see.
    ip_address: str | None = None
    ip_addresses: list[str] = []
    verdict: str
    reason: str
    #: What goes with it if it is removed. Deleting a target cascades to
    #: its services, findings and PoCs, and that is not obvious from a
    #: list of hostnames.
    services: int = 0
    vulns: int = 0
    pocs: int = 0


class ApplyOut(BaseModel):
    project: str
    #: True when the project has any scope entry at all. Without one
    #: there is nothing to violate, which is different from complying.
    scope_defined: bool
    violations: list[ViolationOut]
    #: What this call actually did. "report" changes nothing.
    action: str = "report"
    removed: list[str] = []
    #: Where the removed ones are, to undo it with.
    trash_ids: list[int] = []
    detail: str = ""


async def _violations(session: AsyncSession, pr: Project) -> list[ViolationOut]:
    """Targets the project holds that its own lists would now refuse.

    Both verdicts are reported. A barred host is one nothing may touch;
    an outside-the-allowlist host is one that could not be added today
    but is not itself forbidden. They are shown apart because the right
    answer differs — the first is usually a mistake to undo, the second
    is often work done before the list was written down.
    """
    idx = await index_for(session, pr.id)
    if not idx.defined:
        return []
    rows = (await session.execute(
        select(Target).where(in_project(pr.id), collateral.listed(pr.id))
        .order_by(Target.host))).scalars().all()
    bad = [(t, idx.check(t.host, t.ip_addresses)) for t in rows]
    # A repository's own row is not a host. Whether it may be read is on the
    # repository, where somebody confirmed it (app/repos/service.py).
    source = set((await session.execute(select(Repository.target_id).where(
        Repository.project_id == pr.id,
        Repository.authorized_at.is_not(None)))).scalars())
    bad = [(t, r) for t, r in bad if not r.allowed and t.id not in source]
    if not bad:
        return []

    ids = [t.id for t, _ in bad]
    counts: dict[tuple[str, int], int] = {}
    for label, model in (("services", Service), ("vulns", Vuln), ("pocs", Poc)):
        for tid, n in (await session.execute(
                select(model.target_id, func.count())
                .where(model.target_id.in_(ids))
                .group_by(model.target_id))).all():
            counts[(label, tid)] = n
    return [ViolationOut(
        id=t.id, host=t.host, ip_address=t.ip_address,
        ip_addresses=t.ip_addresses,
        verdict=r.verdict, reason=r.reason,
        services=counts.get(("services", t.id), 0),
        vulns=counts.get(("vulns", t.id), 0),
        pocs=counts.get(("pocs", t.id), 0)) for t, r in bad]


@router.get("/{project}/scope/violations", response_model=ApplyOut)
async def scope_violations(project: str,
                           pr: Project = Depends(require_project("readonly")),
                           session: AsyncSession = Depends(get_session)):
    """Who in this project the lists would refuse. Changes nothing."""
    idx = await index_for(session, pr.id)
    rows = await _violations(session, pr)
    return ApplyOut(
        project=pr.code, scope_defined=idx.defined, violations=rows,
        detail=(f"{len(rows)} host(s) currently violate these lists"
                if rows else
                "no host in this project violates these lists"
                if idx.defined else
                "this project has no scope lists, so nothing is enforced"))


class ConflictOut(BaseModel):
    host: str
    address: str
    in_entry_id: int
    in_entry: str
    out_entry_id: int
    out_entry: str
    #: How many in-scope hosts share this address. One means the
    #: exclusion was about this host; several means it was about
    #: shared infrastructure, which points the other way.
    shared_with: int
    kind: str
    #: Which of the two entries the evidence points at removing.
    suggestion: str


class ConflictsOut(BaseModel):
    project: str
    conflicts: list[ConflictOut]
    hosts: int
    shared: int
    single: int
    detail: str


@router.get("/{project}/scope/conflicts", response_model=ConflictsOut)
async def scope_conflicts(project: str,
                          pr: Project = Depends(require_project("readonly")),
                          session: AsyncSession = Depends(get_session)):
    """Where these lists contradict themselves. Changes nothing.

    A host named in the IN list whose recorded address is named in
    the OUT list. The gate refuses it -- out wins -- so each one is
    a host the engagement believes it is testing and is not.
    """
    rows = await scopeconflicts.find(session, pr.id)
    shared = sum(1 for c in rows if c.kind == "shared")
    return ConflictsOut(
        project=pr.code,
        conflicts=[ConflictOut(**{**c.__dict__, "kind": c.kind,
                                  "suggestion": c.suggestion})
                   for c in rows],
        hosts=len({c.host for c in rows}),
        shared=shared, single=len(rows) - shared,
        detail=(f"{len(rows)} contradiction(s) across "
                f"{len({c.host for c in rows})} host(s): these are in "
                f"scope by name and out of scope by address, so the gate "
                f"refuses them"
                if rows else "these lists do not contradict themselves"))


class ResolveIn(BaseModel):
    strategy: str = Field(
        "report",
        description="report | suggested | keep_exclusions | keep_names. "
                    "report changes nothing. suggested drops the "
                    "exclusion where an address is shared by several "
                    "in-scope hosts and the name where it serves one. "
                    "keep_exclusions drops every conflicting name. "
                    "keep_names drops every conflicting address "
                    "exclusion, which makes those hosts testable.")
    #: The scope rows to delete. Required for anything but `report`,
    #: and checked against what the strategy would choose NOW --
    #: applying to "whatever the report said" invites acting on a
    #: list that moved between the reading and the clicking, which
    #: for a scope list means testing something nobody authorised.
    entry_ids: list[int] = []


@router.post("/{project}/scope/conflicts/resolve", response_model=ConflictsOut)
async def resolve_conflicts(project: str, body: ResolveIn,
                            pr: Project = Depends(require_project("admin")),
                            user: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    """Delete the scope entries that resolve these contradictions.

    **`admin`, and never automatic.** Every row deleted here changes
    what the engagement is authorised to touch. `keep_names` in
    particular makes hosts testable that the gate is currently
    refusing, which is a decision about somebody else's network.

    The caller names the rows. The strategy is recomputed here and
    anything outside it is refused, so a stale page cannot delete an
    entry that stopped being a conflict while it was being read.
    """
    rows = await scopeconflicts.find(session, pr.id)
    strategy = (body.strategy or "report").strip().lower()
    if strategy == "report":
        return await scope_conflicts(project, pr, session)

    try:
        allowed, what = scopeconflicts.entries_to_remove(rows, strategy)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    asked = set(body.entry_ids or [])
    if not asked:
        raise HTTPException(
            422, f"name the entries to delete. `{strategy}` {what}, which "
                 f"is {len(allowed)} entr(ies) right now.")
    if stale := (asked - allowed):
        raise HTTPException(
            409, f"{len(stale)} of those are not what `{strategy}` would "
                 f"remove now — the lists moved while the page was open. "
                 f"Re-read the conflicts and try again.")

    gone = (await session.execute(
        select(ProjectScope).where(ProjectScope.project_id == pr.id,
                                   ProjectScope.id.in_(asked)))).scalars().all()
    for row in gone:
        await session.delete(row)
    await session.commit()
    await audit.record(
        session, "ui", "scope.conflicts.resolve", user=user, commit=True,
        project_code=pr.code,
        detail=f"{strategy}: deleted {len(gone)} scope entr(ies)")
    await broker.publish("projects", action="scope", project=pr.code)

    left = await scopeconflicts.find(session, pr.id)
    shared = sum(1 for c in left if c.kind == "shared")
    return ConflictsOut(
        project=pr.code,
        conflicts=[ConflictOut(**{**c.__dict__, "kind": c.kind,
                                  "suggestion": c.suggestion})
                   for c in left],
        hosts=len({c.host for c in left}),
        shared=shared, single=len(left) - shared,
        detail=f"deleted {len(gone)} entr(ies); {len(left)} contradiction(s) "
               f"left")


class ApplyIn(BaseModel):
    action: str = Field(
        "report",
        description="report | remove | ignore. report changes nothing; "
                    "remove deletes the named targets and everything hanging "
                    "off them; ignore leaves them and records nothing.")
    #: Which hosts to act on. Required for `remove`: applying to
    #: "whatever the report said" invites acting on a list that moved
    #: between the reading and the clicking.
    hosts: list[str] = []


@router.post("/{project}/scope/apply", response_model=ApplyOut)
async def scope_apply(project: str, body: ApplyIn, request: Request,
                      pr: Project = Depends(require_project("admin")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Enforce the lists against what the project already holds.

    Never automatic. Adding a scope entry does not delete anything — the
    lists govern what is NEW, and a list edit that quietly destroyed
    existing evidence would make people afraid to edit the list, which
    is the worst outcome available here.

    Three actions:

    report  the default. Names every host and why.
    remove  deletes the targets named in `hosts`, and with them their
            services, findings and PoCs: into the trash, if this project
            keeps one. Named explicitly, so a list
            that changed since it was read cannot take something with it.
    ignore  leaves them alone and records NOTHING. They will be reported
            again next time, deliberately: a persisted "ignore" flag is
            a way for an out-of-scope host to become invisible, which is
            the exact failure this feature exists to prevent.
    """
    action = (body.action or "report").strip().lower()
    if action not in ("report", "remove", "ignore"):
        raise HTTPException(422, "action is report, remove or ignore")

    idx = await index_for(session, pr.id)
    rows = await _violations(session, pr)
    removed: list[str] = []
    in_trash: list[int] = []

    if action == "remove":
        wanted = {h.strip().rstrip(".").lower() for h in body.hosts if h.strip()}
        if not wanted:
            raise HTTPException(
                422, "remove needs the hosts to remove, named. Deleting "
                     "'everything currently in violation' acts on a list "
                     "nobody read.")
        offending = {v.host: v for v in rows}
        unknown = sorted(wanted - set(offending))
        if unknown:
            # Refused rather than ignored: being asked to delete a host
            # that is NOT in violation means the caller and the server
            # disagree about the state, and guessing which is right is
            # how the wrong target gets deleted.
            raise HTTPException(
                409, f"not currently in violation, so not removed: "
                     f"{', '.join(unknown)}. Re-read the violations and try "
                     f"again.")
        roots = {}
        for t in (await session.execute(
                select(Target).where(in_project(pr.id),
                                     Target.host.in_(wanted)))).scalars().all():
            removed.append(t.host)
            # Out of THIS engagement's scope is not out of every
            # engagement's: a shared host stays with the others.
            if await leave(session, t, pr.id) == "sole":
                roots[t.id] = pr.id
        done = await trash.delete(session, "target", roots, user=user,
                                  via=trash.channel(request), reason="out of scope")
        in_trash = done[pr.id].items if done else []
        await session.commit()
        trash.worker.wake()
        for ch in ("targets", "services", "vulns", "web", "trash"):
            await broker.publish(ch, action="scope-apply", project=pr.code)
        rows = await _violations(session, pr)

    detail = {
        "report": f"{len(rows)} host(s) currently violate these lists",
        "remove": (f"removed {len(removed)} host(s) and everything recorded "
                   f"against them; each {(await trash.retention(session, pr.id)).says}; "
                   f"{len(rows)} still in violation"),
        "ignore": (f"{len(rows)} host(s) left in place. Nothing was recorded, "
                   f"so they will be reported again."),
    }[action]
    return ApplyOut(project=pr.code, scope_defined=idx.defined,
                    violations=rows, action=action, removed=removed,
                    trash_ids=in_trash, detail=detail)


class ProjectConfigOut(BaseModel):
    """Everything the project configuration screen edits, in one read."""
    project: ProjectOut
    scope: list[ScopeEntryOut]
    #: Whether anything here would refuse anything. A project with an
    #: empty list enforces nothing, and saying so is better than leaving
    #: the screen to be read as "nothing is barred yet".
    scope_defined: bool
    #: True once an in-scope host entry exists: from that point the
    #: project may not acquire anything outside it.
    allowlist_active: bool


@router.get("/{project}/config", response_model=ProjectConfigOut)
async def project_config(project: str,
                         pr: Project = Depends(require_project("readonly")),
                         session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(
        select(ProjectScope).where(ProjectScope.project_id == pr.id)
        .order_by(ProjectScope.included.desc(), ProjectScope.kind,
                  ProjectScope.value))).scalars().all()
    idx = await index_for(session, pr.id)
    row = (await session.execute(_counts_query().where(Project.id == pr.id))).first()
    return ProjectConfigOut(
        project=_out(row, await load_all(session)),
        scope=[ScopeEntryOut.model_validate(x) for x in rows],
        scope_defined=idx.defined,
        allowlist_active=bool(idx.inc.has_hosts or idx.inc.countries))


@router.get("/{project}/contacts", response_model=list[ContactOut])
async def list_contacts(project: str, pr: Project = Depends(require_project("readonly")),
                        session: AsyncSession = Depends(get_session)):
    rows = (await session.execute(
        select(ProjectContact).where(ProjectContact.project_id == pr.id))).scalars().all()
    return [ContactOut.model_validate(x) for x in rows]


@router.post("/{project}/contacts", response_model=ContactOut, status_code=201)
async def add_contact(project: str, body: ContactIn,
                      pr: Project = Depends(require_project("admin")),
                      session: AsyncSession = Depends(get_session)):
    c = ProjectContact(project_id=pr.id, **body.model_dump())
    session.add(c)
    await session.commit()
    return ContactOut.model_validate(c)


@router.patch("/{project}/contacts/{contact_id}", response_model=ContactOut)
async def edit_contact(project: str, contact_id: int, body: ContactPatch,
                       pr: Project = Depends(require_project("admin")),
                       session: AsyncSession = Depends(get_session)):
    c = await session.get(ProjectContact, contact_id)
    if c is None or c.project_id != pr.id:
        raise HTTPException(404, f"no contact {contact_id} on {pr.code}")
    for k, v in body.model_dump(exclude_unset=True).items():
        if v is None and k in ("name", "primary_contact"):
            continue
        setattr(c, k, v)
    await session.commit()
    return ContactOut.model_validate(c)


@router.delete("/{project}/contacts/{contact_id}", status_code=204)
async def delete_contact(project: str, contact_id: int,
                         pr: Project = Depends(require_project("admin")),
                         session: AsyncSession = Depends(get_session)):
    c = await session.get(ProjectContact, contact_id)
    if not c or c.project_id != pr.id:
        raise HTTPException(404, f"no contact {contact_id} on {pr.code}")
    await session.delete(c)
    await session.commit()


#: The standing-order columns the automation worker acts on. A boolean is
#: ON when true; a mode column is ON when it is anything but "off".
_STANDING_ORDER_FIELDS = (
    "auto_amass", "auto_resolve_ips", "auto_reverse_dns", "auto_vhost",
    "auto_httpx", "kitchen_sink", "auto_nmap", "auto_web", "auto_nuclei",
    "agentic_testing", "agentic_auto_approve", "agentic_auto_edit",
    "auto_params", "auto_graphql", "auto_shares", "auto_xss", "auto_jwt")


def _order_on(field: str, value: object) -> bool:
    """Whether a standing-order column's value counts as switched on."""
    if field in ("auto_nmap", "auto_web", "auto_nuclei", "auto_jwt"):
        return value not in (None, "off")
    return bool(value)


@router.patch("/{project}", response_model=ProjectOut)
async def update_project(project: str, body: ProjectUpdate, request: Request,
                         pr: Project = Depends(require_project("admin")),
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    data = body.model_dump(exclude_unset=True)
    if (data.get("slack_delivery") and data["slack_delivery"] != "site"
            and not (data.get("slack_token") or pr.slack_token)):
        raise HTTPException(
            422, f"slack_delivery={data['slack_delivery']!r} needs a slack_token")
    if "slack_channel" in data:
        data["slack_channel"] = normalise_channel(data["slack_channel"])
    was = pr.status
    before = {k: getattr(pr, k, None)
              for k in ("max_impact", "engagement_starts_at",
                        "engagement_ends_at", "validate_secrets",
                        "noise_profile")}
    # The Ghost post-install hook is root-level RCE on every instance this
    # project provisions. The whole route is already admin-only
    # (require_project("admin")), so a plain `user` cannot reach here at
    # all -- but a change to it is worth recording the way a change to the
    # technique ceiling is. Captured before the write; audited after.
    hook_before = pr.ghost_post_install
    # Standing-order states before this edit, so a real off->on flip can
    # be told from a form that merely re-saved an already-on policy.
    # Captured before the setattr loop overwrites them.
    if data.get("agentic_auto_approve") is False:
        # Switching approval back on later must not bring this back with it.
        data["agentic_auto_edit"] = False
    if data.get("agentic_auto_edit") and not (
            data.get("agentic_auto_approve") or pr.agentic_auto_approve):
        raise HTTPException(422, "turn on auto-approve for agentic testing first")
    if data.get("agentic_auto_approve") or data.get("agentic_auto_edit"):
        # It releases a model's calls without asking, so no model sets it.
        await require_person(request, user)
    # Which model sees the engagement, and what its AI work may spend.
    if any(k in data and data[k] != getattr(pr, k) for k in
           ("llm_connection_id", "agent_max_jobs", "agent_token_limit",
            "agent_cost_limit", "agentic_lead")):
        await require_person(request, user)
        if (data.get("llm_connection_id") is not None
                and await session.get(LlmConnection, data["llm_connection_id"]) is None):
            raise HTTPException(422, "no such model connection")
        await audit.record(session, "ui", "project.agent_limits", user=user,
                           project_code=pr.code,
                           detail=", ".join(f"{k}={data[k]}" for k in (
                               "llm_connection_id", "agent_max_jobs",
                               "agent_token_limit", "agent_cost_limit") if k in data))
    # Closing a project empties its trash at the next purge.
    closing = (data.get("status") in ("complete", "archived")
               and was not in ("complete", "archived"))
    if closing and (n := await trash.held(session, pr.id)):
        await require_person(request, user)
        if not data.get("confirm_trash"):
            raise HTTPException(
                428, f"closing {pr.code} removes the {n} item(s) in its trash for good at "
                     f"the next purge, by {trash.worker.next_purge():%Y-%m-%d %H:%M UTC}. "
                     "Repeat with confirm_trash=true to go ahead, or restore them first.")
    data.pop("confirm_trash", None)
    if data.get("status") and data["status"] != was:
        await trash.close_out(session, pr.id, data["status"] in ("complete", "archived"))
    orders_before = {f: _order_on(f, getattr(pr, f, None))
                     for f in _STANDING_ORDER_FIELDS}
    repo_scan_before = pr.auto_repo_scan
    checks_before = pr.auto_source_checks
    # A moved destination has not been seen yet, so nobody is asked about it.
    moving = ["slack_channel", "slack_token", "slack_delivery"]
    if not data.get("slack_channel", pr.slack_channel):
        moving.append("codename")            # the channel is derived from it
    if any(k in data and (k != "slack_token" or data[k])
           and data[k] != getattr(pr, k)
           for k in moving):
        _forget_channel(pr)
    for k, v in data.items():
        # A blank Slack token means unchanged, not cleared — the UI cannot
        # show the stored value, so saving any other field would wipe it.
        if k == "slack_token" and not v:
            continue
        # An empty verbosity is the "clear back to the site default" the
        # validator kept as "": stored as NULL, which is what "inherit"
        # is. (A null here is also "inherit", so both arrive the same.)
        if k == "slack_verbosity" and not v:
            pr.slack_verbosity = None
            continue
        # Same rule, different reason. `exclude_unset` keeps an
        # explicit `null`, so a form that posts every field would
        # remove an engagement's expiry on the way past while saving
        # something else entirely. Removing the bound on an
        # authorisation has to be something somebody MEANT:
        # DELETE /projects/{code}/engagement-window does it, and
        # says who did in the audit log.
        if k in ("engagement_starts_at", "engagement_ends_at") and v is None:
            continue
        # A null is "not sent", not "forbid": the column is NOT NULL
        # and an authorisation is changed by saying which way.
        if k in ("validate_secrets", "nmap_aggressive",
                 "autonomy_fire_probes", "auto_version_confirm", "auto_triage",
                 "agentic_testing", "agentic_auto_approve", "agentic_auto_edit", "auto_params",
                 "auto_graphql", "auto_shares", "auto_xss",
                 "auto_jwt", "auto_repo_scan", "auto_source_checks",
                 "agentic_lead") and v is None:
            continue
        setattr(pr, k, v)
    if data.get("auto_triage") is False:
        # Off means off now, not after what is already queued.
        await session.execute(
            update(Vuln).where(
                Vuln.ai_triage_queued_at.is_not(None),
                Vuln.target_id.in_(select(Target.id)
                                   .where(Target.project_id == pr.id)))  # holder only
            .values(ai_triage_queued_at=None)
            .execution_options(synchronize_session=False))
    # Who switched each agentic standing order on: sessions act with those
    # rights, and automatic approvals are recorded against that person.
    for field, by, label in (
            ("agentic_testing", "agentic_by_id", "agentic testing"),
            ("agentic_auto_approve", "agentic_auto_by_id",
             "agentic auto-approval")):
        if field in data and data[field] is not None:
            on = bool(data[field])
            if on != orders_before[field]:
                setattr(pr, by, user.id if on else None)
                await audit.record(
                    session, "ui", f"project.{field}", user=user,
                    project_code=pr.code,
                    detail=f"{label} switched {'on' if on else 'off'}")
            elif on:
                setattr(pr, by, user.id)   # re-affirmed by somebody current
    if data.get("auto_repo_scan") is not None and data["auto_repo_scan"] != repo_scan_before:
        await audit.record(
            session, "ui", "project.auto_repo_scan", user=user, project_code=pr.code,
            detail=f"repository scanning switched {'on' if pr.auto_repo_scan else 'off'}")
        from ..repos.work import worker as _repo_worker
        _repo_worker.wake()
    if data.get("auto_source_checks") is not None and \
            data["auto_source_checks"] != checks_before:
        await audit.record(
            session, "ui", "project.auto_source_checks", user=user, project_code=pr.code,
            detail=f"AI source checks switched {'on' if pr.auto_source_checks else 'off'}")
    if data.get("agentic_auto_edit"):
        pr.agentic_auto_by_id = user.id      # what it releases is theirs now
    if "agentic_auto_edit" in data and pr.agentic_auto_edit != orders_before["agentic_auto_edit"]:
        await audit.record(
            session, "ui", "project.agentic_auto_edit", user=user, project_code=pr.code,
            detail="agentic sessions editing and deleting records switched "
                   + ("on" if pr.agentic_auto_edit else "off"))
    if data.get("agentic_testing") is False:
        from ..agent import sessions
        await sessions.stop_project(
            session, pr.id, f"agentic testing was switched off by {user.username}")
    # A change to what the tool is PERMITTED to do, recorded
    # separately from the row itself. "Who widened the ceiling, and
    # when" is asked after the fact, and a project whose settings
    # only show the current value cannot answer it.
    for field, label in (("max_impact", "technique ceiling"),
                         ("engagement_starts_at", "engagement start"),
                         ("engagement_ends_at", "engagement end"),
                         ("validate_secrets", "secret validation"),
                         ("noise_profile", "noise governor profile")):
        if field in data and data[field] is not None \
                and data[field] != before.get(field):
            await audit.record(
                session, "ui", f"project.{field}", user=user,
                project_code=pr.code,
                detail=f"{label}: {before.get(field) or 'unset'} "
                       f"-> {data[field] or 'unset'}")
    # Record that the RCE-on-provision hook changed, without dumping the
    # commands into the audit detail. "Who set/cleared it, and when" is the
    # question; the value itself lives on the project row and in the
    # user-data of each instance launched after.
    if "ghost_post_install" in data and data["ghost_post_install"] != hook_before:
        new_hook = (data["ghost_post_install"] or "").strip()
        await audit.record(
            session, "ui", "project.ghost_post_install", user=user,
            project_code=pr.code,
            detail=("set the Ghost post-install hook (root commands run on "
                    "every AWS Ghost's EC2 host at provision)"
                    if new_hook else "cleared the Ghost post-install hook"))
    await session.commit()
    # Only on a real transition: saving the form with the status
    # unchanged must not announce the engagement starting again.
    if "status" in data and data["status"] != was:
        label = pr.codename or pr.code
        if data["status"] == "active":
            await slack.announce(session, pr, slack.engagement_started(label))
        elif was == "active":
            await slack.announce(session, pr, slack.engagement_stopped(label))
    await broker.publish("projects", action="update", project=pr.code)
    # A standing order that just turned ON should start working its
    # backlog NOW, not on the next minute's worker cycle: poke the one
    # worker so the operator who flipped the switch sees tasks queue
    # within a moment rather than wondering whether it took. Only on a
    # real off->on transition, so re-saving a form does not kick a cycle
    # for a policy that was already running.
    if any(f in data and _order_on(f, data[f]) and not orders_before[f]
           for f in _STANDING_ORDER_FIELDS):
        from ..automation import worker as _orders_worker
        _orders_worker.wake()
    row = (await session.execute(_counts_query().where(Project.id == pr.id))).first()
    return _out(row, await load_all(session))


class GapOut(BaseModel):
    """Something a standing order was supposed to cover and has not."""
    policy: str
    what: str
    outstanding: int


@router.get("/{project}/standing-orders/gaps", response_model=list[GapOut])
async def standing_order_gaps(
        project: str, pr: Project = Depends(require_project("user")),
        _: User = Depends(get_current_user),
        session: AsyncSession = Depends(get_session)):
    """What the policies that are ON have still not done.

    The point of a switch that says "everything" is that somebody
    stops checking, so it has to be able to answer "is it actually
    done" — and the only honest answer is derived from the estate
    rather than from whether the worker ran.

    An empty list means every policy that is on has nothing
    outstanding THAT THIS PROJECT MAY TOUCH. It does NOT mean the
    estate is fully enumerated: a policy that is off has no gap by
    definition, and a subject the scope gate refuses is not a gap
    either, because no cycle will ever queue it. Counting those was
    a backlog that could not be worked off, and an operator with the
    toggle on went and ran it by hand. Which is why each entry names
    its policy and not just a number.
    """
    from ..automation import gaps, snapshot
    return [GapOut(policy=g.policy, what=g.what, outstanding=g.outstanding)
            for g in gaps(await snapshot(session, pr))]


@router.delete("/{project}/engagement-window", status_code=204)
async def clear_engagement_window(
        project: str, pr: Project = Depends(require_project("admin")),
        user: User = Depends(get_current_user),
        session: AsyncSession = Depends(get_session)):
    """Remove both engagement dates, leaving the window unbounded.

    The only way to clear them. A PATCH treats None as "leave it
    alone", like every other field there, and that is deliberate:
    removing the end date of a live engagement must be something
    somebody MEANT, not something a partial update does on the way
    past.

    Audited for the same reason. "Who took the expiry off" is a
    question that gets asked after the fact, and an unbounded
    authorisation with nothing saying who removed the bound is the
    state nobody wants to find.
    """
    had = (pr.engagement_starts_at, pr.engagement_ends_at)
    pr.engagement_starts_at = None
    pr.engagement_ends_at = None
    if any(had):
        await audit.record(
            session, "ui", "project.engagement_window.clear", user=user,
            project_code=pr.code,
            detail="cleared the engagement window; testing is no longer "
                   "bounded by date")
    await session.commit()
    await broker.publish("projects", action="update", project=pr.code)


@router.delete("/{project}/slack-token", status_code=204)
async def clear_slack_token(project: str, pr: Project = Depends(require_project("admin")),
                            session: AsyncSession = Depends(get_session)):
    """The only way to remove a stored override, since an empty PATCH is
    treated as 'unchanged'."""
    pr.slack_token = None
    # Delivery must not keep pointing at a token that no longer exists.
    if pr.slack_delivery != "site":
        pr.slack_delivery = "site"
    # The channel was verified in the workspace that token reached; it
    # says nothing about the one the site bot is in.
    _forget_channel(pr)
    await session.commit()
    await broker.publish("projects", action="update", project=pr.code)


class TargetColorsOut(BaseModel):
    #: The sixteen, in picker order: [{"key": "red", "hex": "#ef4444"}, ...]
    palette: list[dict[str, str]]
    #: This engagement's meaning for each: {"red": "Hacked", ...}
    legend: dict[str, str]


class TargetColorLegendIn(BaseModel):
    #: The whole legend. An entry with an empty label is removed.
    legend: dict[str, str]


class TargetColorApplyIn(BaseModel):
    #: Target ids to color, as the grid selects them.
    ids: list[int] = Field(min_length=1, max_length=50000)
    #: A palette key, or null / "" to clear.
    color: str | None = None


def _colors_out(pr: Project) -> TargetColorsOut:
    from ..targetcolors import PALETTE, load_legend
    return TargetColorsOut(
        palette=[{"key": k, "hex": h} for k, h in PALETTE],
        legend=load_legend(pr.target_color_legend))


@router.get("/{project}/target-colors", response_model=TargetColorsOut)
async def target_colors(pr: Project = Depends(require_project("readonly"))):
    """The color palette and what each color means on this engagement."""
    return _colors_out(pr)


@router.put("/{project}/target-colors", response_model=TargetColorsOut)
async def set_target_color_legend(body: TargetColorLegendIn,
                                  pr: Project = Depends(require_project("user")),
                                  session: AsyncSession = Depends(get_session)):
    """Replace the legend. Anyone who can work the engagement can name
    the colors: it is a working note, not configuration."""
    from ..targetcolors import dump_legend
    try:
        pr.target_color_legend = dump_legend(body.legend)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    await session.commit()
    return _colors_out(pr)


@router.post("/{project}/target-colors/apply", response_model=dict)
async def apply_target_color(body: TargetColorApplyIn,
                             pr: Project = Depends(require_project("user")),
                             session: AsyncSession = Depends(get_session)):
    """Color (or clear) many targets at once -- the grid's selection.

    Only targets in THIS project are touched, shared ones included; an
    id from another engagement is ignored rather than colored, so a
    stale selection cannot reach across projects.
    """
    from sqlalchemy import update as _update

    from ..targetcolors import clean
    try:
        color = clean(body.color)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    res = await session.execute(
        _update(Target)
        .where(Target.id.in_(body.ids), in_project(pr.id))
        .values(color=color)
        .execution_options(synchronize_session=False))
    await session.commit()
    return {"updated": int(res.rowcount or 0), "color": color}


# ------------------------------------------------------- categories
class ProjectCategoriesIn(BaseModel):
    #: The categories this engagement should be in, each an existing
    #: category's slug, name or id. The set REPLACES what was there.
    #: Unknown refs are skipped rather than created -- making a category
    #: is `POST /api/categories`, a deliberate act, not a side effect of
    #: a typo here.
    categories: list[str] = []


@router.get("/{project}/categories", response_model=list[CategoryOut])
async def list_project_categories(
        project: str, pr: Project = Depends(require_project("readonly")),
        session: AsyncSession = Depends(get_session)):
    """The categories this engagement is in."""
    cats = await categorize.categories_for(session, pr.id)
    return [CategoryOut.model_validate(c) for c in cats]


@router.put("/{project}/categories", response_model=list[CategoryOut])
async def set_project_categories_route(
        project: str, body: ProjectCategoriesIn,
        pr: Project = Depends(require_project("user")),
        user: User = Depends(get_current_user),
        session: AsyncSession = Depends(get_session)):
    """Replace which categories this engagement is in.

    Anyone who can work the engagement may categorise it: it is an
    organisational label, like a tag, not an authorisation. Categories
    are matched to existing ones; a ref that names none is skipped.
    """
    cats = await categorize.set_categories(session, pr.id, body.categories)
    out = [CategoryOut.model_validate(c) for c in cats]
    await audit.record(session, "ui", "project.categories", user=user,
                       project_code=pr.code,
                       detail=", ".join(c.name for c in cats) or "(none)")
    await session.commit()
    await broker.publish("projects", action="update", project=pr.code)
    return out


@router.get("/{project}/deletion", response_model=dict)
async def deletion_preview(pr: Project = Depends(require_project("admin")),
                           _: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    """What deleting this project would destroy.

    Counted rather than estimated, and shown before the confirmation
    is typed. An engagement is months of someone's work and the delete
    is a cascade; the number of findings about to go is the thing that
    makes an operator stop, not the word "permanent".
    """
    async def n(model, *where):
        return int((await session.execute(
            select(func.count()).select_from(model).where(*where))).scalar_one())

    # What is DESTROYED: targets this project holds that no other
    # project shares. A shared target -- held here or shared in -- stays
    # with the other engagement(s), so it is reported separately rather
    # than counted as lost.
    shared_ids = select(TargetShare.target_id)
    tids = select(Target.id).where(Target.project_id == pr.id,  # holder only
                                   Target.id.not_in(shared_ids))
    kept = await n(Target, in_project(pr.id), Target.id.not_in(tids))
    agents = await n(Agent, Agent.project_id == pr.id)
    return {
        "code": pr.code,
        "targets": await n(Target, Target.id.in_(tids)),
        "shared_kept": kept,
        "services": await n(Service, Service.target_id.in_(tids)),
        "vulns": await n(Vuln, Vuln.target_id.in_(tids)),
        "pocs": await n(Poc, Poc.target_id.in_(tids)),
        "credentials": await n(Credential, Credential.project_id == pr.id),
        "trash": await trash.held(session, pr.id),
        "agents": agents,
        #: Said separately because it is the one consequence that
        #: reaches outside this database: those agents are processes
        #: running on other people's machines, and deleting their
        #: record leaves them authenticating against nothing, forever,
        #: with nobody watching the logs they write.
        "agent_warning": (
            f"{agents} Ghost agent(s) belong to this project and will be "
            f"deleted with it. Any that are still running will keep trying "
            f"to connect and will never succeed. Kill them first if you "
            f"want them to stop cleanly." if agents else ""),
        "shared_warning": (
            f"{kept} target(s) are shared with other engagements. They are "
            f"not deleted: they leave this project and stay, with everything "
            f"recorded against them, in the others." if kept else ""),
    }


@router.delete("/{project}", status_code=204)
async def delete_project(project: str, confirm: str = Query(
                             "", description="must equal the project code"),
                         pr: Project = Depends(require_project("admin")),
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Delete the project and everything in it.

    Requires the code to be typed back. Not UI politeness — the server
    refuses without it, because this is reachable from the API and a
    scripted DELETE against the wrong code should not be able to take
    an engagement with it.

    Admin on the project, which a site admin always has.
    """
    if (confirm or "").strip() != pr.code:
        raise HTTPException(
            428, f"deleting {pr.code} destroys every target, finding, "
                 f"credential and agent in it, and cannot be undone. Repeat "
                 f"with confirm={pr.code} to proceed. "
                 f"GET /api/projects/{pr.code}/deletion lists what goes.")
    code, pname = pr.code, pr.name
    # Counted BEFORE the delete, because afterwards there is nothing to
    # count. This is the only surviving record that the engagement ever
    # existed: everything else — targets, findings, its timeline — goes
    # with it, so an entry saying merely "a project was deleted" would
    # leave nobody able to say which one or how much was in it.
    row = (await session.execute(
        _counts_query().where(Project.id == pr.id))).first()
    lost = (f"{row[1]} targets, {row[2]} services, {row[3]} findings, "
            f"{row[4]} PoCs") if row else "counts unavailable"
    # Shared targets this project HOLDS would otherwise go with it in the
    # cascade, taking another engagement's findings along. Hand each to
    # a remaining member first; share links INTO this project simply
    # cascade away with it.
    handed = 0
    for t in (await session.execute(
            select(Target).where(Target.project_id == pr.id,  # holder only
                                 Target.id.in_(select(TargetShare.target_id)))
    )).scalars().all():
        if await leave(session, t, pr.id) == "handed":
            handed += 1
    if handed:
        lost += f"; {handed} shared target(s) handed to their other project(s)"
    source = repo_paths.project_dir(pr.id)
    await session.delete(pr)
    await session.commit()
    await asyncio.to_thread(repo_paths.remove, source)
    await audit.record(session, "ui", "project.delete", user=user,
                       project_code=code,
                       detail=f"deleted {code} ({pname}) with {lost}",
                       commit=True)
    await broker.publish("projects", action="delete", project=code)


# ------------------------------------------------------- agent overrides
@router.get("/{project}/agent")
async def get_agent_override(project: str,
                             pr: Project = Depends(require_project("admin")),
                             session: AsyncSession = Depends(get_session)):
    """What this project overrides. Tokens are never returned, only whether
    one is stored and which kind it is."""
    from ..agent import token_kind
    return {
        "agent_provider": pr.agent_provider,
        "agent_model": pr.agent_model,
        "anthropic_token_set": bool(pr.agent_anthropic_token),
        "anthropic_token_kind": token_kind("anthropic", pr.agent_anthropic_token or ""),
        "openai_token_set": bool(pr.agent_openai_token),
        "local_base_url": pr.agent_local_base_url,
        "local_token_set": bool(pr.agent_local_token),
    }


@router.patch("/{project}/agent")
async def set_agent_override(project: str, body: AgentOverride,
                             pr: Project = Depends(require_project("admin")),
                             session: AsyncSession = Depends(get_session)):
    patch = body.model_dump(exclude_unset=True)
    for key in ("agent_anthropic_token", "agent_openai_token"):
        if key in patch:
            # Empty means unchanged, matching every other secret field here.
            if patch[key]:
                setattr(pr, key, patch[key].strip())
            patch.pop(key)
    for key in ("agent_provider", "agent_model"):
        if key in patch:
            setattr(pr, key, (patch[key] or None) or None)
    # Handle local-specific fields separately — they're on the Project model.
    for key in ("agent_local_base_url", "agent_local_token"):
        if key in patch:
            setattr(pr, key, (patch[key] or None) or None)
            patch.pop(key)
    await session.commit()
    return await get_agent_override(project, pr, session)


@router.delete("/{project}/agent/{which}", status_code=204)
async def clear_agent_token(project: str, which: str,
                            pr: Project = Depends(require_project("admin")),
                            session: AsyncSession = Depends(get_session)):
    """Clear one stored token, so the project falls back to the site's."""
    if which not in ("anthropic", "openai"):
        raise HTTPException(404, f"no agent token named {which!r}")
    setattr(pr, f"agent_{which}_token", None)
    await session.commit()


# ----------------------------------------------------- LLM profiles
@router.get("/{project}/agent/profiles")
async def get_llm_profiles(project: str,
                           pr: Project = Depends(require_project("admin")),
                           session: AsyncSession = Depends(get_session)):
    """The project's LLM failover chain, in priority order.

    Tokens are never returned, only whether one is stored.
    """
    from ..models import LlmProfile
    result = await session.execute(
        select(LlmProfile)
        .where(LlmProfile.project_id == pr.id)
        .order_by(LlmProfile.priority)
    )
    profiles = result.scalars().all()
    return [
        {
            "id": p.id,
            "priority": p.priority,
            "name": p.name,
            "provider": p.provider,
            "model": p.model,
            "token_set": bool(p.token),
            "base_url": p.base_url,
        }
        for p in profiles
    ]


@router.put("/{project}/agent/profiles")
async def set_llm_profiles(project: str, body: LlmProfilesSet,
                           pr: Project = Depends(require_project("admin")),
                           session: AsyncSession = Depends(get_session)):
    """Replace the project's entire failover chain.

    The list is ordered: the first profile is priority 0, the second is
    priority 1, and so on. An empty list clears all profiles, which means
    the project falls back to the single resolved configuration from
    _resolve.

    Tokens are write-only: a profile with a NULL token inherits the
    project's default token for that provider.
    """
    from ..models import LlmProfile
    # Delete all existing profiles.
    await session.execute(
        delete(LlmProfile).where(LlmProfile.project_id == pr.id)
    )
    # Insert the new chain.
    for i, profile_in in enumerate(body.profiles):
        profile = LlmProfile(
            project_id=pr.id,
            priority=i,
            name=profile_in.name,
            provider=profile_in.provider,
            model=profile_in.model,
            token=profile_in.token,
            base_url=profile_in.base_url,
        )
        session.add(profile)
    await session.commit()
    return await get_llm_profiles(project, pr, session)


# ----------------------------------------------------- slack for a project
class SlackConfigOut(BaseModel):
    """What this engagement will actually do with Slack, resolved.

    Resolved rather than raw, because three of these are not stored on
    the project and a page showing only the stored fields would be
    misleading. A project with no channel still has one — derived from
    the codename and the site prefix — and whether anything is sent at
    all depends on tokens, not on the channel.
    """
    #: True when a destination resolves AND its channel has been seen in
    #: the workspace. This is the question people actually mean by "is
    #: Slack on for this project" — a token on its own still posts into
    #: a channel_not_found.
    active: bool
    #: Slack is switched off for this engagement.
    disabled: bool = False
    #: Whether a token resolves at all, which is the half of `active`
    #: that is fixed by configuration rather than by making a channel.
    token_resolves: bool = False
    #: present | missing | unknown | no_token.
    channel_state: str = "unknown"
    channel_checked_at: datetime | None = None
    #: Where it posts, whether that was set here or derived.
    channel: str
    #: False when the name above came from the codename and the site
    #: prefix rather than being chosen. Worth showing: it is a real
    #: channel name that will be posted to either way.
    channel_is_explicit: bool
    delivery: str = Field(description="site | override | both")
    #: Whether each side has a token. Never the tokens themselves.
    site_token_set: bool
    project_token_set: bool
    private: bool
    #: Why it is off, when it is. An empty string when it is on.
    inactive_reason: str = ""


class SlackConfigIn(BaseModel):
    #: Omitted leaves it alone; empty string clears it back to derived.
    channel: str | None = None
    delivery: str | None = None
    #: Set a workspace token for this engagement. Empty string is
    #: "leave it", matching the site-settings rule; clearing is the
    #: existing DELETE route.
    token: str | None = None
    private: bool | None = None
    #: Turn Slack off (or back on) for this engagement.
    disabled: bool | None = None
    #: Create the channel in Slack if it is not there yet.
    create: bool = False


def _forget_channel(pr: Project) -> None:
    """Drop what was known about this project's channel.

    Called whenever the destination moves. Back to "unknown", never to
    "missing": nobody has looked at the new place yet, and saying it is
    not there would be inventing an answer.
    """
    pr.slack_channel_id = None
    pr.slack_channel_checked_at = None
    pr.slack_channel_error = None


async def _slack_config(session: AsyncSession, pr: Project) -> SlackConfigOut:
    cfg = await load_all(session)
    site = str(cfg.get("slack.bot_token") or "").strip()
    own = (pr.slack_token or "").strip()
    delivery = (pr.slack_delivery or "site").lower()
    explicit = (pr.slack_channel or "").strip()
    channel = explicit or (
        (str(cfg.get("slack.channel_prefix") or "eng-")
         + (pr.codename or pr.code or "").lower()).strip("-"))
    dests = await _slack_channels(session, pr)

    state = (slack.channel_state(pr) if dests else slack.CHANNEL_NO_TOKEN)
    why = ""
    if pr.slack_disabled:
        why = "Slack is turned off for this project"
    elif not dests:
        if delivery == "site" and not site:
            why = ("no site-wide bot token is configured, and this project "
                   "is set to use it")
        elif delivery == "override" and not own:
            why = ("this project is set to use its own workspace token, "
                   "and none is set")
        elif not site and not own:
            why = "no bot token anywhere"
        else:
            why = "no destination resolves"
    elif state == slack.CHANNEL_MISSING:
        # The common case this whole mechanism exists for: configured
        # correctly, posting into nothing.
        why = (f"a bot token resolves, but #{channel} does not exist in the "
               f"workspace — create it and notifications will start arriving")
    elif state == slack.CHANNEL_UNKNOWN:
        why = (pr.slack_channel_error
               or f"#{channel} has not been checked yet, so whether a "
                  f"notification would arrive is not known")
    return SlackConfigOut(
        active=bool(dests) and state == slack.CHANNEL_PRESENT,
        disabled=pr.slack_disabled,
        token_resolves=bool(dests), channel_state=state,
        channel_checked_at=pr.slack_channel_checked_at, channel=channel,
        channel_is_explicit=bool(explicit), delivery=delivery,
        site_token_set=bool(site), project_token_set=bool(own),
        private=bool(pr.slack_private if pr.slack_private is not None
                     else cfg.get("slack.default_private", False)),
        inactive_reason=why)


@router.get("/{project}/slack", response_model=SlackConfigOut)
async def read_slack_config(pr: Project = Depends(require_project("readonly")),
                            _: User = Depends(get_current_user),
                            session: AsyncSession = Depends(get_session)):
    return await _slack_config(session, pr)


@router.post("/slack/refresh", response_model=dict)
async def refresh_slack_channels(
        project: str | None = Query(
            None, description="one project code, or every visible one"),
        user: User = Depends(get_current_user),
        session: AsyncSession = Depends(get_session)):
    """Ask Slack which engagement channels actually exist.

    One listing call per distinct bot token, however many engagements
    share it, so this is cheap enough to offer as a button and far too
    expensive to do per row while rendering a list.
    """
    if project:
        pr = await resolve_project(session, project)
        vis = await visible_project_ids(session, user)
        if vis is not None and pr.id not in vis:
            raise HTTPException(404, f"no project {project!r}")
        rows = [pr]
    else:
        stmt = select(Project)
        vis = await visible_project_ids(session, user)
        if vis is not None:
            stmt = stmt.where(Project.id.in_(vis))
        rows = list((await session.execute(stmt)).scalars())

    states = await slack.refresh_channels(session, rows)
    for pr in rows:
        await broker.publish("projects", action="update", project=pr.code)
    counts: dict[str, int] = {}
    for s in states.values():
        counts[s] = counts.get(s, 0) + 1
    return {"checked": len(rows), "states": counts,
            "projects": {pr.code: states.get(pr.id, slack.CHANNEL_UNKNOWN)
                         for pr in rows}}


@router.put("/{project}/slack", response_model=SlackConfigOut)
async def write_slack_config(body: SlackConfigIn,
                             pr: Project = Depends(require_project("admin")),
                             # Was `_`; named now so the audit entry can
                             # say who moved the destination.
                             user: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)):
    """Set where this engagement posts, and optionally create it.

    Admin, because a channel name decides who can read an engagement's
    findings as they are filed.
    """
    if body.delivery is not None:
        if body.delivery not in ("site", "override", "both"):
            raise HTTPException(422, "delivery is site, override or both")
        pr.slack_delivery = body.delivery
    if body.channel is not None:
        # Normalised the same way everywhere else does it, so the name
        # stored is the name Slack will accept.
        pr.slack_channel = normalise_channel(body.channel)
    if body.token is not None and body.token.strip():
        pr.slack_token = body.token.strip()
    if body.private is not None:
        pr.slack_private = body.private
    if body.disabled is not None:
        pr.slack_disabled = body.disabled
    # Pointing somewhere new invalidates what was known about the old
    # destination. Carrying the previous channel's id forward would
    # report a channel as verified on the strength of a lookup against
    # a different name in a different workspace.
    if (body.channel is not None or body.token is not None
            or body.delivery is not None):
        _forget_channel(pr)
    await audit.record(session, "ui", "project.slack", user=user,
                       project_code=pr.code,
                       detail=f"delivery={pr.slack_delivery} "
                              f"channel=#{pr.slack_channel or '-'} "
                              f"token={'set' if pr.slack_token else 'site'}")
    await session.commit()
    await session.refresh(pr)
    # Nobody is asked to join a channel that has not been seen, so a saved
    # connection is checked here rather than waiting for a manual refresh.
    if not body.create and pr.slack_channel_id is None and not pr.slack_disabled:
        await slack.refresh_channels(session, [pr])
        await session.refresh(pr)
    # Other browsers cache who to ask about joining; tell them it changed.
    await broker.publish("projects", action="update", project=pr.code)

    out = await _slack_config(session, pr)
    if body.create:
        dests = await _slack_channels(session, pr)
        if not dests:
            raise HTTPException(
                409, f"cannot create the channel: {out.inactive_reason}")
        token = dests[0][0]
        asked = sorted(dests)
        r = await slack.ensure_channel(token, out.channel, out.private)
        # Moved while Slack answered: that id belongs to the old place.
        if (r.ok and (token, out.channel) in asked
                and await slack.destinations_now(session, pr) == asked):
            # Creating it IS the verification — Slack just told us the
            # id — so the row is marked without a second round trip.
            pr.slack_channel_id = r.channel
            pr.slack_channel_checked_at = utcnow()
            pr.slack_channel_error = None
            await session.commit()
            if len(dests) > 1:                   # "both": see the other one too
                _forget_channel(pr)              # an unanswered lookup keeps it
                await session.commit()
                await slack.refresh_channels(session, [pr])
            # The event above went out before the channel existed.
            await broker.publish("projects", action="update", project=pr.code)
            # Same rule as the create path: only a channel this call
            # actually made gets an opener.
            await slack.opened(session, pr, token,
                               r.channel or out.channel, created=r.created)
            out = await _slack_config(session, pr)
        if not r.ok:
            # Surfaced rather than swallowed: a channel that was not
            # created is one nothing will arrive in, and the settings
            # above saved regardless.
            raise HTTPException(
                502, f"settings saved, but creating #{out.channel} failed: "
                     f"{r.error}")
    return out


# ------------------------------------------------- slack membership
class SlackMeOut(BaseModel):
    """Whether to ask this person for their Slack handle, and with what."""
    slack_enabled: bool
    #: Ask now. True only when Slack is on for the project and we have
    #: neither a confirmed handle nor a recorded refusal.
    prompt: bool
    #: Their profile default, offered as the one-click answer.
    default_handle: str | None = None
    #: True when a handle is already on record for this project's
    #: workspace but they are not in this engagement's channel yet.
    #: The UI offers to add them rather than asking the question again.
    can_adopt: bool = False
    #: What they already gave for this project, if anything.
    handle: str | None = None
    confirmed: bool = False
    declined: bool = False
    channels: list[str] = []
    invite_result: str | None = None


class SlackMeIn(BaseModel):
    handle: str = Field(min_length=1, max_length=128)
    #: Also store it on the profile, so the next project can offer it.
    save_as_default: bool = False


async def _slack_member(session: AsyncSession, project_id: int,
                        user_id: int) -> ProjectSlackMember | None:
    return (await session.execute(
        select(ProjectSlackMember).where(
            ProjectSlackMember.project_id == project_id,
            ProjectSlackMember.user_id == user_id))).scalar_one_or_none()


async def _slack_channels(session: AsyncSession,
                          pr: Project) -> list[tuple[str, str]]:
    """(token, channel) for everywhere this project posts. Empty means
    Slack is not configured for it, which is how "enabled" is decided —
    a project with no destination has nothing to add anyone to."""
    try:
        return await slack.targets_for(session, pr)
    except Exception:                            # noqa: BLE001
        return []


async def _identities(session: AsyncSession, user_id: int,
                      tokens: list[str]) -> dict[str, UserSlackIdentity]:
    """This person's Slack identity in each of those workspaces."""
    keys = {slack.workspace_key(t) for t in tokens if t}
    if not keys:
        return {}
    rows = (await session.execute(
        select(UserSlackIdentity)
        .where(UserSlackIdentity.user_id == user_id,
               UserSlackIdentity.workspace_key.in_(keys)))).scalars().all()
    return {r.workspace_key: r for r in rows}


@router.get("/{project}/slack/me", response_model=SlackMeOut)
async def slack_me(pr: Project = Depends(require_project("readonly")),
                   user: User = Depends(get_current_user),
                   session: AsyncSession = Depends(get_session)):
    """Should this person be asked for their Slack handle?

    Asked on opening a project rather than only at the moment of
    joining, because Slack is often turned on for an engagement after
    people are already on it. The condition is a state, not an event:
    Slack is on, and we do not have an answer from them yet.
    """
    dests = await _slack_channels(session, pr)
    m = await _slack_member(session, pr.id, user.id)
    ids = await _identities(session, user.id, [tok for tok, _ch in dests])

    # Asked once per workspace, not once per engagement. Someone who
    # has already given their handle for the Slack this project posts
    # to has answered the question; asking again because a second
    # engagement started in the same place is how a prompt becomes
    # something people click past without reading.
    #
    # Still asked if ANY destination workspace is unanswered — a
    # project posting to both the internal Slack and a customer's has
    # two identities, and knowing one is not knowing the other.
    unanswered = [tok for tok, _ch in dests
                  if (i := ids.get(slack.workspace_key(tok))) is None
                  or (i.confirmed_at is None and i.declined_at is None)]
    known = next((i for i in ids.values() if i.confirmed_at), None)
    # Ask only about a channel known to exist: one Oddjob created, or one
    # found when the connection was saved or refreshed.
    there = bool(dests) and bool(pr.slack_channel_id)
    return SlackMeOut(
        slack_enabled=bool(dests),
        # A "no" given for THIS engagement is final for it, whatever the
        # workspace records say. Without this, anything that made the
        # workspace look unanswered again -- a rotated token is a new
        # workspace key, a project gaining its own token adds one --
        # re-asked someone who had already said no here.
        prompt=(there and bool(unanswered)
                and not (m and m.declined_at)),
        # Known here, but not yet joined to this engagement's channel.
        can_adopt=(there and not unanswered and known is not None
                   and not (m and (m.invite_result or m.declined_at))),
        default_handle=user.slack_handle,
        # What they said for this workspace, falling back to this
        # project's own older record. Shown even when not prompting, so
        # the settings page can say which handle is in use.
        handle=(m.handle if m else None) or (known.handle if known else None),
        # Per engagement, deliberately. Only `prompt` is a question
        # about the workspace; these two are "are you in THIS
        # engagement's channel", and someone who declined this one has
        # not retracted the handle they gave on another.
        confirmed=bool(m and m.confirmed_at),
        declined=bool(m and m.declined_at),
        channels=[ch for _tok, ch in dests],
        invite_result=m.invite_result if m else None)


@router.post("/{project}/slack/me", response_model=SlackMeOut)
async def slack_me_confirm(body: SlackMeIn,
                           pr: Project = Depends(require_project("readonly")),
                           user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    """Record the handle and add them to the project's channels.

    The handle is stored whatever the invite does. Failing to add
    someone to a channel is a Slack problem — they may not be in the
    workspace yet — and losing their answer because of it would mean
    asking again on every visit.
    """
    handle = body.handle.strip().lstrip("@")
    dests = await _slack_channels(session, pr)

    m = await _slack_member(session, pr.id, user.id)
    if m is None:
        m = ProjectSlackMember(project_id=pr.id, user_id=user.id)
        session.add(m)
    m.handle = handle
    m.declined_at = None
    m.confirmed_at = datetime.now(UTC)
    if body.save_as_default:
        user.slack_handle = handle

    ids = await _identities(session, user.id, [tok for tok, _ch in dests])
    results: list[str] = []
    if not dests:
        results.append("slack is not configured for this project")
    for token, channel in dests:
        key = slack.workspace_key(token)
        ident = ids.get(key)
        if ident is None:
            ident = UserSlackIdentity(user_id=user.id, workspace_key=key)
            session.add(ident)
            ids[key] = ident
        ident.handle = handle
        ident.declined_at = None
        ident.confirmed_at = datetime.now(UTC)

        # The resolved id is the expensive part — find_user has to walk
        # the member list when there is no email match — and it is the
        # same id in the same workspace whatever the engagement, so it
        # is reused across projects rather than looked up again.
        uid = ident.slack_user_id or m.slack_user_id
        if not uid:
            uid, why = await slack.find_user(token, handle, user.email)
            if not uid:
                results.append(f"{channel}: {why}")
                continue
        ident.slack_user_id = uid
        m.slack_user_id = uid
        r = await slack.invite_to_channel(token, channel, uid)
        results.append(f"{channel}: {'added' if r.ok else r.error}")

    m.invite_result = "; ".join(results)[:2000]
    await session.commit()
    return await slack_me(pr=pr, user=user, session=session)


@router.post("/{project}/slack/me/adopt", response_model=SlackMeOut)
async def slack_me_adopt(pr: Project = Depends(require_project("readonly")),
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Add me to this engagement's channels using the handle I already gave.

    The counterpart to not prompting. Someone who confirmed their
    handle for this workspace on another engagement should end up in
    this one's channel too, and without being asked a question they
    have already answered — but joining a channel is still an action,
    so it happens here rather than as a side effect of a page load.
    """
    dests = await _slack_channels(session, pr)
    ids = await _identities(session, user.id, [tok for tok, _ch in dests])
    m = await _slack_member(session, pr.id, user.id)
    if m is None:
        m = ProjectSlackMember(project_id=pr.id, user_id=user.id)
        session.add(m)

    results: list[str] = []
    for token, channel in dests:
        ident = ids.get(slack.workspace_key(token))
        if ident is None or not ident.confirmed_at or not ident.handle:
            results.append(f"{channel}: no handle on record for this workspace")
            continue
        m.handle = m.handle or ident.handle
        m.confirmed_at = m.confirmed_at or ident.confirmed_at
        uid = ident.slack_user_id
        if not uid:
            uid, why = await slack.find_user(token, ident.handle, user.email)
            if not uid:
                results.append(f"{channel}: {why}")
                continue
            ident.slack_user_id = uid
        m.slack_user_id = uid
        r = await slack.invite_to_channel(token, channel, uid)
        results.append(f"{channel}: {'added' if r.ok else r.error}")

    if results:
        m.invite_result = "; ".join(results)[:2000]
    await session.commit()
    return await slack_me(pr=pr, user=user, session=session)


@router.post("/{project}/slack/me/decline", response_model=SlackMeOut)
async def slack_me_decline(pr: Project = Depends(require_project("readonly")),
                           user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    """Stop asking, for this engagement.

    Recorded rather than simply dismissed in the browser: a prompt
    that reappears on every page load is one people learn to click
    past without reading.
    """
    m = await _slack_member(session, pr.id, user.id)
    if m is None:
        m = ProjectSlackMember(project_id=pr.id, user_id=user.id)
        session.add(m)
    m.declined_at = datetime.now(UTC)
    m.confirmed_at = None

    # Declining is recorded against the workspace as well, or the next
    # engagement in the same Slack asks again — which is the thing a
    # decline is for. Only where there is no confirmed answer already:
    # saying no on one engagement does not retract a handle given on
    # another, and must not quietly remove them from its channels.
    dests = await _slack_channels(session, pr)
    ids = await _identities(session, user.id, [tok for tok, _ch in dests])
    for token, _ch in dests:
        key = slack.workspace_key(token)
        ident = ids.get(key)
        if ident is None:
            ident = UserSlackIdentity(user_id=user.id, workspace_key=key)
            session.add(ident)
            ids[key] = ident
        if ident.confirmed_at is None:
            ident.declined_at = datetime.now(UTC)
    await session.commit()
    return await slack_me(pr=pr, user=user, session=session)
