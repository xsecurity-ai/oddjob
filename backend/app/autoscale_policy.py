"""Autoscaling policies: which one applies to a project, saving, and the view.

`fleetscale` acts on what this module resolves. The order:

1. The project's own policy.
2. The site default policy, for a project that chose to follow it, or that has
   neither a policy nor a cloud account of its own.
3. Neither: each account's own autoscale settings, sized account by account
   (`autoscale._account_tick`), exactly as before policies existed.

A project with its own account is not swept up by a new site default: its
admin set that account's autoscaling, on or off, and it stays that way.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import cloudaws, cloudsplit, fleets
from .fleets import prices
from .models import (
    Agent,
    AutoscaleCloud,
    AutoscaleLease,
    AutoscalePolicy,
    AutoscaleState,
    CloudAccount,
    Project,
)

#: The states in which a Ghost's instance is running up a bill.
LIVE_STATES = ("provisioning", "running", "cycling")
MODES = ("auto", "manual")
_KEYS = cloudaws.PROVIDER_KEYS


class PolicyError(ValueError):
    """A policy that cannot be saved. The message is for the person."""


class CloudIn(BaseModel):
    provider: str = Field(pattern="^(aws|digitalocean|gcp|azure)$")
    enabled: bool | None = None
    share: int | None = Field(default=None, ge=0, le=100, strict=True)
    #: Null clears it.
    cap: int | None = Field(default=None, ge=1, le=100)
    #: Empty or null: every region the account can launch in.
    regions: list[str] | None = None
    #: Blank or null: the account's own.
    instance_type: str | None = None


class PolicyIn(BaseModel):
    """What is left out keeps its value."""
    enabled: bool | None = None
    mode: str | None = Field(default=None, pattern="^(auto|manual)$")
    min: int | None = Field(default=None, ge=1, le=100)
    #: Null removes the fleet ceiling (the accounts' caps still apply).
    max: int | None = Field(default=None, ge=2, le=400)
    hours: float | None = Field(default=None, ge=0.25, le=168)
    recycle_stale: bool | None = None
    clouds: list[CloudIn] = Field(default_factory=list, max_length=8)

    @field_validator("clouds")
    @classmethod
    def _once(cls, v: list[CloudIn]) -> list[CloudIn]:
        if len({c.provider for c in v}) != len(v):
            raise ValueError("each cloud may be listed once")
        return v


@dataclass
class Cloud:
    """One provider as a project sees it: the account in force, and what the
    policy says about it. `enabled` is false when the policy enabled a
    different account than the one now in force."""
    provider: str
    account: CloudAccount | None
    row: AutoscaleCloud | None
    enabled: bool
    stale: bool = False

    @property
    def name(self) -> str:
        return fleets.PROVIDERS[self.provider].name

    @property
    def regions(self) -> list[str]:
        return _split(self.row.regions if self.row else None)

    @property
    def cap(self) -> int | None:
        return self.row.cap if self.row else None

    @property
    def instance_type(self) -> str | None:
        return ((self.row.instance_type if self.row else None)
                or (self.account.instance_type if self.account else None))


def _split(raw: str | None) -> list[str]:
    return [r.strip() for r in (raw or "").split(",") if r.strip()]


# ------------------------------------------------------------- which applies
async def stored(session: AsyncSession,
                 project_id: int | None) -> AutoscalePolicy | None:
    where = (AutoscalePolicy.project_id.is_(None) if project_id is None
             else AutoscalePolicy.project_id == project_id)
    return (await session.execute(
        select(AutoscalePolicy).where(where))).scalar_one_or_none()


async def _has_own_account(session: AsyncSession, project_id: int) -> bool:
    return bool(await session.scalar(select(func.count()).select_from(
        CloudAccount).where(CloudAccount.project_id == project_id)))


async def resolve(session: AsyncSession, project_id: int
                  ) -> tuple[AutoscalePolicy | None, str]:
    """-> (policy, "project" | "site"), or (None, "accounts")."""
    own = await stored(session, project_id)
    if own is not None and not own.inherit:
        return own, "project"
    site = await stored(session, None)
    if own is not None:
        # Following a default that has since been removed: its own row, off.
        return (site, "site") if site is not None else (own, "project")
    if site is not None and not await _has_own_account(session, project_id):
        return site, "site"
    return None, "accounts"


async def governed_ids(session: AsyncSession) -> set[int]:
    """Every project a policy applies to, on or off."""
    out = set((await session.execute(select(AutoscalePolicy.project_id).where(
        AutoscalePolicy.project_id.is_not(None)))).scalars())
    if await stored(session, None) is not None:
        own = select(CloudAccount.project_id).where(
            CloudAccount.project_id.is_not(None))
        out |= set((await session.execute(
            select(Project.id).where(Project.id.not_in(own)))).scalars())
    return out


async def enabled_projects(session: AsyncSession) -> list[int]:
    out = []
    for pid in sorted(await governed_ids(session)):
        policy, _ = await resolve(session, pid)
        if policy is not None and policy.enabled:
            out.append(pid)
    return out


async def rows_of(session: AsyncSession,
                  policy: AutoscalePolicy | None) -> dict[str, AutoscaleCloud]:
    if policy is None or policy.id is None:
        return {}
    rows = (await session.execute(select(AutoscaleCloud).where(
        AutoscaleCloud.policy_id == policy.id))).scalars()
    return {r.provider: r for r in rows}


async def _accounts(session: AsyncSession,
                    project_id: int | None) -> dict[str, CloudAccount]:
    """The account in force per provider: a project's own, else the site's."""
    if project_id is not None:
        return {a.provider: a for a in
                await cloudaws.effective_accounts(session, project_id)}
    return {a.provider: a for a in (await session.execute(
        select(CloudAccount).where(CloudAccount.project_id.is_(None)))).scalars()}


async def clouds_of(session: AsyncSession, project_id: int | None,
                    policy: AutoscalePolicy) -> list[Cloud]:
    """Every provider that is configured or named by the policy, in the fixed
    provider order (which is also the last tie-break everywhere)."""
    accounts = await _accounts(session, project_id)
    rows = await rows_of(session, policy)
    out = []
    for p in _KEYS:
        account, row = accounts.get(p), rows.get(p)
        if account is None and not (row and row.enabled):
            continue
        same = bool(account and row and row.account_id == account.id)
        on = bool(row and row.enabled)
        out.append(Cloud(p, account, row, on and same,
                         stale=on and not same))
    return out


# -------------------------------------------------------------------- saving
def _describe(policy: AutoscalePolicy, rows: dict[str, AutoscaleCloud]) -> str:
    on = [r for p in _KEYS if (r := rows.get(p)) and r.enabled]
    clouds = ", ".join(
        r.provider + (f" {r.share}%" if policy.mode == "manual" else "")
        + (f" cap={r.cap}" if r.cap else "")
        + (f" regions={r.regions}" if r.regions else "")
        + (f" type={r.instance_type}" if r.instance_type else "") for r in on)
    return (f"{'on' if policy.enabled else 'off'} {policy.mode} "
            f"min={policy.min_ghosts} "
            f"max={policy.max_ghosts if policy.max_ghosts is not None else 'none'} "
            f"hours={policy.hours:g} "
            f"recycle={'on' if policy.recycle_stale else 'off'} "
            f"clouds=[{clouds}]")


async def _from_accounts(session: AsyncSession, project_id: int | None
                         ) -> tuple[AutoscalePolicy, dict[str, AutoscaleCloud], int]:
    """An unsaved policy that says what the accounts' own settings say, and
    how many clouds they have on. With one it is exact. With several, which
    are sized separately today, it is the one fleet they add up to."""
    accounts = await _accounts(session, project_id)
    on = [a for p in _KEYS if (a := accounts.get(p)) and a.autoscale_enabled]
    policy = AutoscalePolicy(
        project_id=project_id, inherit=False, enabled=bool(on),
        mode="manual" if on else "auto", min_ghosts=1, max_ghosts=None,
        hours=0.25, recycle_stale=True)
    if on:
        policy.min_ghosts = min(sum(a.autoscale_min for a in on), 100)
        maxes = [a.autoscale_max for a in on]
        policy.max_ghosts = None if None in maxes else min(sum(maxes), 400)
        policy.hours = min(a.autoscale_hours for a in on)
        policy.recycle_stale = all(a.autoscale_recycle_stale for a in on)
    shares = cloudsplit.even_shares([a.provider for a in on])
    rows = {a.provider: AutoscaleCloud(
        provider=a.provider, enabled=bool(a.autoscale_enabled),
        account_id=a.id, share=shares.get(a.provider, 0), cap=None,
        regions=a.autoscale_regions, instance_type=None)
        for a in accounts.values()}
    return policy, rows, len(on)


def _copy(policy: AutoscalePolicy, rows: dict[str, AutoscaleCloud],
          project_id: int | None) -> tuple[AutoscalePolicy, dict]:
    new = AutoscalePolicy(
        project_id=project_id, inherit=False, enabled=policy.enabled,
        mode=policy.mode, min_ghosts=policy.min_ghosts,
        max_ghosts=policy.max_ghosts, hours=policy.hours,
        recycle_stale=policy.recycle_stale, server_url=policy.server_url)
    return new, {p: AutoscaleCloud(
        provider=p, enabled=r.enabled, account_id=r.account_id, share=r.share,
        cap=r.cap, regions=r.regions, instance_type=r.instance_type)
        for p, r in rows.items()}


def _apply_cloud(row: AutoscaleCloud, c: CloudIn,
                 account: CloudAccount | None) -> None:
    meta = fleets.PROVIDERS[c.provider]
    given = c.model_fields_set
    if c.enabled is not None:
        if c.enabled and account is None:
            raise PolicyError(f"no {meta.name} account is configured")
        row.enabled = c.enabled
        if c.enabled:
            row.account_id = account.id
    if c.share is not None:
        row.share = c.share
    if "cap" in given:
        row.cap = c.cap
    if "regions" in given:
        regions = [r.strip() for r in c.regions or [] if r.strip()]
        for r in regions:
            if not re.match(meta.region_re, r):
                raise PolicyError(f"{r!r} is not a {meta.name} region name")
        row.regions = ",".join(dict.fromkeys(regions)) or None
        if row.regions and len(row.regions) > 600:
            raise PolicyError("too many regions")
    if "instance_type" in given:
        it = (c.instance_type or "").strip()
        if it and not re.match(meta.instance_type_re, it):
            raise PolicyError(f"{it!r} is not a {meta.name} instance type")
        row.instance_type = it or None


async def save(session: AsyncSession, project_id: int | None, body: PolicyIn,
               *, server_url: str | None = None) -> tuple[AutoscalePolicy, str]:
    """Write a policy for a project, or the site default. The caller audits
    and commits. -> (policy, what changed). Raises PolicyError.

    Starts from what applies now, so a first save changes only what was
    asked. Never touches an account: `max_instances` stays where it is."""
    # Two saves at once must not mix their clouds.
    await session.execute(select(func.pg_advisory_xact_lock(
        0x6F6A02, project_id or 0)))
    own = await stored(session, project_id)
    if own is not None:
        await session.refresh(own)
    before = "accounts' own settings"
    if own is not None and not own.inherit:
        policy, rows = own, await rows_of(session, own)
        before = _describe(policy, rows)
    else:
        source, _ = (await resolve(session, project_id) if project_id is not None
                     else (None, ""))
        if source is not None:
            before = "site default: " + _describe(
                source, await rows_of(session, source))
            policy, rows = _copy(source, await rows_of(session, source), project_id)
        else:
            policy, rows, _n = await _from_accounts(session, project_id)
        if own is not None:                 # leaving the site default
            for f in ("enabled", "mode", "min_ghosts", "max_ghosts", "hours",
                      "recycle_stale", "server_url"):
                setattr(own, f, getattr(policy, f))
            own.inherit = False
            policy = own
            for old in (await rows_of(session, own)).values():
                await session.delete(old)
            await session.flush()
        session.add(policy)

    given = body.model_fields_set
    for f, column in (("enabled", "enabled"), ("mode", "mode"),
                      ("min", "min_ghosts"), ("hours", "hours"),
                      ("recycle_stale", "recycle_stale")):
        if getattr(body, f) is not None:
            setattr(policy, column, getattr(body, f))
    if "max" in given:
        policy.max_ghosts = body.max
    if policy.max_ghosts is not None and policy.max_ghosts <= policy.min_ghosts:
        raise PolicyError("max must be greater than min")

    accounts = await _accounts(session, project_id)
    for c in body.clouds:
        row = rows.get(c.provider)
        if row is None:
            row = rows[c.provider] = AutoscaleCloud(
                provider=c.provider, enabled=False, share=0)
        _apply_cloud(row, c, accounts.get(c.provider))
    for p, row in rows.items():
        # An account nobody approved for this is off, and is saved as off.
        account = accounts.get(p)
        if row.enabled and (account is None or row.account_id != account.id):
            row.enabled = False
        if not row.enabled:
            row.share = 0
    on = [p for p in _KEYS if p in rows and rows[p].enabled]
    if policy.enabled and not on:
        have = ", ".join(p for p in _KEYS if p in accounts)
        raise PolicyError("enable at least one cloud"
                          + (f" (configured: {have})" if have else
                             "; no cloud account is configured"))
    if policy.mode == "manual" and on:
        if len(on) == 1:
            rows[on[0]].share = 100
        total = sum(rows[p].share for p in on)
        if total != 100:
            raise PolicyError(
                "the split must add up to 100%, it is "
                f"{total}% ({', '.join(f'{p} {rows[p].share}' for p in on)})")
    if policy.enabled and server_url and not policy.server_url:
        policy.server_url = server_url

    await session.flush()
    for row in rows.values():
        row.policy_id = policy.id
        session.add(row)
    await session.flush()
    return policy, f"{before} -> {_describe(policy, rows)}"


async def follow_site(session: AsyncSession, project_id: int) -> str:
    """Drop a project's own policy in favour of the site default."""
    if await stored(session, None) is None:
        raise PolicyError("there is no site default to follow; turn "
                          "autoscaling off instead")
    own = await stored(session, project_id)
    before = "accounts' own settings"
    if own is None:
        own = AutoscalePolicy(project_id=project_id)
        session.add(own)
    else:
        before = _describe(own, await rows_of(session, own))
    own.inherit, own.enabled = True, False
    await session.flush()
    return f"{before} -> site default"


async def simple_change(session: AsyncSession, project_id: int, *,
                        enabled: bool | None = None, amin: int | None = None,
                        amax: int | None | str = "keep",
                        provider: str | None = None,
                        regions: list[str] | None = None,
                        instance_type: str = "",
                        server_url: str | None = None
                        ) -> tuple[AutoscalePolicy, str]:
    """The one-cloud controls that came before policies (the old PUT, Slack,
    the MCP tool's first arguments), applied to the policy in force. With a
    `provider`, on and off mean that cloud's part in the fleet."""
    policy, _ = await resolve(session, project_id)
    assert policy is not None
    clouds = await clouds_of(session, project_id, policy)
    on = {c.provider: c.row.share for c in clouds if c.enabled}
    body: dict = {"clouds": []}
    if amin is not None:
        body["min"] = amin
    if amax != "keep":
        body["max"] = amax
    if provider is None:
        if enabled is not None:
            body["enabled"] = enabled
    else:
        entry: dict = {"provider": provider}
        if regions is not None:
            entry["regions"] = regions
        if instance_type.strip():
            entry["instance_type"] = instance_type
        if enabled and provider not in on:
            if policy.mode == "manual" and on:
                raise PolicyError(
                    f"the split between clouds is set by hand; give {provider} a "
                    "share of it, or switch to automatic")
            entry["enabled"] = True
        if enabled:
            body["enabled"] = True
        if enabled is False and provider in on:
            entry["enabled"] = False
            rest = {p: s for p, s in on.items() if p != provider}
            if not rest:
                # The last cloud: turn the fleet's autoscaling off, and keep
                # which cloud it was for the next time it is turned on.
                del entry["enabled"]
                body["enabled"] = False
            elif policy.mode == "manual":
                if not sum(rest.values()):
                    rest = dict.fromkeys(rest, 1)
                shares = cloudsplit.largest_remainder(100, rest)
                body["clouds"] += [{"provider": p, "share": s}
                                   for p, s in shares.items()]
        body["clouds"].append(entry)
    return await save(session, project_id, PolicyIn(**body),
                      server_url=server_url)


# ---------------------------------------------------------------------- view
def loads(raw: str | None, empty):
    try:
        return json.loads(raw) if raw else empty
    except ValueError:
        return empty


async def live_counts(session: AsyncSession, account_ids: list[int]
                      ) -> dict[int, int]:
    """Ghosts running on each account, every project's."""
    if not account_ids:
        return {}
    return {a: int(n) for a, n in await session.execute(
        select(Agent.cloud_account_id, func.count()).where(
            Agent.cloud_account_id.in_(account_ids),
            Agent.cloud_state.in_(LIVE_STATES))
        .group_by(Agent.cloud_account_id))}


def static_block(c: Cloud, *, account_live: int, here: int,
                 server_url: str | None) -> str | None:
    """Why this cloud cannot launch, as far as the database knows: the
    account, its credential, and the two caps."""
    if c.account is None:
        return f"no {c.name} account is configured"
    if not fleets.usable(c.account):
        return "the account's secret must be entered again"
    if not (c.account.server_url or server_url):
        return "no server URL is set on the account"
    if account_live >= c.account.max_instances:
        return (f"the account is at its cap of {c.account.max_instances} "
                f"instances")
    if c.cap is not None and here >= c.cap:
        return f"at this cloud's own cap of {c.cap}"
    return None


def forgiven(s: dict, account: CloudAccount | None) -> bool:
    """Whether a person fixed or tested the account after its last failure."""
    at = account.failures_cleared_at if account is not None else None
    failed = s.get("failed_at")
    return bool(at and failed and datetime.fromisoformat(failed) <= at)


async def view(session: AsyncSession, project: Project | None,
               request_url: str | None = None) -> dict:
    """What the panel and the tools show: the settings in force, each cloud's
    actual and target Ghosts, why one is behind, and recent decisions. Reads
    only the database. `project` None is the site default. `request_url` is
    where a Ghost would dial if autoscaling were enabled by this request."""
    pid = project.id if project else None
    policy, source = ((await resolve(session, pid)) if pid is not None
                      else (await stored(session, None), "site"))
    separate = 0
    if policy is None:
        policy, rows, separate = await _from_accounts(session, pid)
        accounts = await _accounts(session, pid)
        clouds = [Cloud(p, accounts[p], rows[p], rows[p].enabled)
                  for p in _KEYS if p in accounts]
        source = "accounts"
    else:
        clouds = await clouds_of(session, pid, policy)

    state = await session.get(AutoscaleState, pid) if pid is not None else None
    if state is not None:
        await session.refresh(state)
    seen = loads(state.clouds if state else None, {})
    if source == "accounts" and pid is not None:
        # The per-account autoscaler reads its waits from the launches' rows.
        from .autoscale import launch_hold
        seen = {}
        for c in clouds:
            if c.enabled and c.account is not None and (
                    hold := await launch_hold(session, c.account, pid)):
                seen[c.provider] = {"retry_at": hold[0].isoformat(), "error": hold[1]}
    fleet: list[Agent] = []
    pending: dict[str, datetime] = {}
    if pid is not None:
        fleet = list((await session.execute(select(Agent).where(
            Agent.project_id == pid, Agent.cloud_account_id.is_not(None),
            Agent.cloud_state.in_(LIVE_STATES)))).scalars())
        prefix = f"launch:{pid}:"
        pending = {le.key.removeprefix(prefix): le.taken_at for le in (
            await session.execute(select(AutoscaleLease).where(
                AutoscaleLease.key.startswith(prefix, autoescape=True),
                AutoscaleLease.expires_at > datetime.now(UTC)))).scalars()}
    auto = [a for a in fleet if a.autoscaled and a.retired_at is None]
    working = [a for a in auto if a.drain_requested_at is None
               and a.cloud_state != "provisioning"]

    def count(of: list[Agent], p: str) -> int:
        return sum(1 for a in of if (a.cloud_provider or "aws") == p)

    live = await live_counts(session, [c.account.id for c in clouds if c.account])
    actual = {p: count(working, p) + (1 if p in pending else 0) for p in _KEYS}
    size = sum(actual.values())
    weights = {c.provider: c.row.share for c in clouds if c.enabled}
    manual = policy.mode == "manual"
    target = (cloudsplit.split_targets(size, weights, None, actual)
              if manual else {})
    now = datetime.now(UTC)
    out = []
    for c in clouds:
        p, s = c.provider, seen.get(c.provider) or {}
        if forgiven(s, c.account):
            s = {}
        url = policy.server_url or request_url
        blocked, waiting = None, False
        if c.enabled and pid is not None:
            blocked = static_block(
                c, account_live=live.get(c.account.id, 0) if c.account else 0,
                here=count(auto, p), server_url=url)
            retry = s.get("retry_at")
            if blocked is None and retry and datetime.fromisoformat(retry) > now:
                blocked = f"backing off after a failed launch: {s.get('error')}"
                waiting = True
            elif blocked is None:
                blocked = s.get("blocked")
        behind = None
        if manual and c.enabled and actual[p] < target.get(p, 0):
            behind = blocked or ("moves to its share as Ghosts are launched and "
                                 "replaced")
        price = prices.usd_per_hour(p, c.instance_type)
        out.append({
            "provider": p, "name": c.name,
            "scope": None if c.account is None else
            "site" if c.account.project_id is None else "project",
            "configured": c.account is not None,
            "usable": bool(c.account and fleets.usable(c.account)),
            "enabled": c.enabled,
            "note": (None if c.enabled else
                     "the account changed since this cloud was enabled; enable "
                     "it again to use it" if c.stale and c.account is not None
                     else f"no {c.name} account is configured" if c.stale
                     else "available, not enabled"),
            "share": c.row.share if c.row and c.enabled else 0,
            "cap": c.cap, "regions": c.regions,
            "region": c.account.region if c.account else None,
            "instance_type": c.instance_type,
            "own_instance_type": c.row.instance_type if c.row else None,
            "account_cap": c.account.max_instances if c.account else None,
            "account_live": live.get(c.account.id, 0) if c.account else 0,
            "actual": actual[p], "target": target.get(p) if manual else None,
            "draining": count([a for a in auto if a.drain_requested_at], p),
            "launching": p in pending,
            "by_hand": count([a for a in fleet if not a.autoscaled], p),
            "blocked": blocked, "behind": behind,
            #: Only waiting after a failure: a person may ask for a try now.
            "waiting": waiting, "retry_at": s.get("retry_at") if waiting else None,
            "usd_per_hour": price})
    site = await stored(session, None)
    on = [c for c in out if c["enabled"]]
    problem = None
    if policy.enabled and on and not policy.server_url and any(
            c.enabled and c.account and not c.account.server_url for c in clouds):
        problem = ("No server URL is set, so Ghosts cannot launch unattended. "
                   "Set one on the cloud account.")
    room = sum(c["account_cap"] or 0 for c in on)
    warning = None
    if policy.enabled and on and policy.max_ghosts and policy.max_ghosts > room:
        warning = (f"The accounts' own caps allow {room} Ghosts in all, fewer "
                   f"than the maximum of {policy.max_ghosts}. Raise a cap on "
                   f"the account if you want more.")
    return {
        #: project | site | accounts (each account's own older settings)
        "source": source, "site_default": site is not None,
        #: How many clouds are being sized separately, when more than one is.
        "separate_fleets": separate if separate > 1 else 0,
        "enabled": policy.enabled, "mode": policy.mode,
        "min": policy.min_ghosts, "max": policy.max_ghosts,
        "hours": policy.hours, "recycle_stale": policy.recycle_stale,
        "clouds": out, "size": size,
        "server_url_problem": problem, "warning": warning,
        "prices": {"as_of": prices.AS_OF, "reference": prices.REFERENCE,
                   "note": "Estimates from public list prices, not a quote."},
        "decisions": loads(state.decisions if state else None, []),
    }
