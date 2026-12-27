"""Cloud accounts and the Ghosts provisioned from them.

Everything that reaches the operator's cloud lives behind this router: set the
credentials once (admin, because a key here spends money and opens the
operator's account), then provision, cycle an address, or tear an instance
down. The secret access key is written sealed and NEVER returned — a GET says
only whether one is on file.

AWS, DigitalOcean, Google Cloud or Azure (`fleets`): every route takes
`provider`, and each scope holds at most one account per provider. Leaving it
out means AWS where a route edits an account, and "whichever is configured,
AWS first" where it uses one.

Two scopes of account. The SITE account (site admins, `/api/site/cloud`) is
used by every project that has no account of its own; a PROJECT account
(project admins, `/api/ghosts/cloud?project=`) overrides it for that one
engagement. `GET /api/ghosts/cloud/effective` says which a provision would
use, without a secret in sight. A launched Ghost keeps the row it was
launched from, so cycle and terminate never follow a later change.
"""
from __future__ import annotations

import asyncio
import json
import re
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, autoscale_policy, cloudaws, cloudcrypto, fleets
from ..db import get_session
from ..events import broker
from ..models import Agent, CloudAccount, Project, User
from ..security import (
    effective_role,
    get_current_user,
    is_person,
    require_person,
    require_project,
    require_site_admin,
)

router = APIRouter(prefix="/api/ghosts/cloud", tags=["ghosts"])
#: The site-wide account: site admins only, every route.
site_router = APIRouter(prefix="/api/site/cloud", tags=["ghosts"])


GhostMemoryLimit = Annotated[int, Field(strict=True, ge=128, le=1_048_576)]


class CloudMemoryLimitIn(BaseModel):
    ghost_memory_limit_mib: GhostMemoryLimit | None


#: The largest an account's `max_instances` may be -- and so the largest
#: autoscale Max that may be ENABLED, since enabling a Max above the cap
#: lifts the cap to it (see set_autoscale). One number, so the two bounds
#: cannot drift apart again.
MAX_INSTANCES_CAP = 100

PROVIDER_RE = "^(aws|digitalocean|gcp|azure)$"
#: The provider a route edits: AWS unless named, as before there were others.
ProviderQ = Annotated[str, Query(pattern=PROVIDER_RE)]
#: The provider a route uses: None is "whichever is configured, AWS first".
AnyProviderQ = Annotated[str | None, Query(pattern=PROVIDER_RE)]


def _pname(provider: str) -> str:
    return fleets.PROVIDERS[provider].name



class CloudAccountIn(BaseModel):
    #: AWS access key id, or Azure client (application) ID. Google Cloud's
    #: comes from the key file; DigitalOcean has none.
    access_key_id: str | None = None
    #: Write-only. Omit to leave the stored secret untouched; send a value to
    #: replace it. Never comes back out. The provider's one secret: AWS secret
    #: access key, DigitalOcean token, GCP service account key JSON, Azure
    #: client secret.
    secret_key: str | None = None
    tenant_id: str | None = None
    subscription_id: str | None = None
    gcp_project: str | None = None
    #: Omitted: the provider's default.
    region: str = "us-east-1"
    instance_type: str = "t3.small"
    ami_id: str | None = None
    subnet_id: str | None = None
    security_group_id: str | None = None
    key_name: str | None = None
    ghost_image: str = "cr0n1cx/ghost:develop"
    server_url: str | None = None
    #: Provisioned Ghosts skip TLS verification of the server (`--insecure`),
    #: for an Oddjob on a self-signed certificate.
    ghost_insecure: bool = False
    #: Run a scoped watchtower beside each provisioned Ghost so a newly
    #: published `ghost_image` rolls out on its own. On by default; these are
    #: our instances, so the docker-socket grant it needs is on our own box.
    ghost_auto_update: bool = True
    #: Give new Ghosts IPv6 as well as IPv4. May add a network to the account.
    #: Left out: the stored value stays.
    ghost_ipv6: bool = False
    ghost_memory_limit_mib: GhostMemoryLimit | None = None
    max_instances: int = Field(default=10, ge=1, le=MAX_INSTANCES_CAP)
    #: Minutes between automatic IP rotations of each running Ghost; 0
    #: turns scheduled rotation off (an on-demand cycle on a block still
    #: works). Default 10.
    rotate_minutes: int = Field(default=10, ge=0, le=1440)
    #: Autoscaling: grow and shrink the fleet to fit the work, within
    #: max_instances. Off by default.
    autoscale_enabled: bool = False
    #: Scale up when a project's remaining work would take longer than this
    #: many hours. 0.25 (fifteen minutes) to a week.
    autoscale_hours: float = Field(default=0.25, ge=0.25, le=168)
    #: Regions autoscaling may launch into, as a list. Empty means every region
    #: the account has enabled (the default). Each must be one the account can
    #: actually launch in, the same rule a manual provision's region is held to.
    autoscale_regions: list[str] = Field(default_factory=list)
    #: The autoscaled fleet kept per project: at least this many (launched even
    #: with no work, never drained below), never fewer than 1.
    autoscale_min: int = Field(default=1, ge=1, le=100)
    #: At most this many, or null for no limit of its own (max_instances and
    #: the account's Elastic-IP headroom are still the hard ceilings). Must be
    #: strictly greater than autoscale_min -- a fixed-size fleet is "autoscaling
    #: off", not min==max. The high cap is a typo guard, not a real limit; the
    #: true limit is how many Elastic IPs the chosen regions have free.
    autoscale_max: int | None = Field(default=None, ge=2, le=10000)
    #: Recycle an autoscaled Ghost once it is a minor release behind the
    #: server, replacing it with one on the current image. On by default.
    autoscale_recycle_stale: bool = True

    @model_validator(mode="after")
    def _autoscale_bounds(self) -> CloudAccountIn:
        if self.autoscale_max is not None and self.autoscale_max <= self.autoscale_min:
            raise ValueError(
                "autoscale_max must be greater than autoscale_min")
        return self


class CloudAccountOut(BaseModel):
    #: "site" for the site-wide account, "project" for a project's own.
    scope: str
    provider: str
    tenant_id: str | None = None
    subscription_id: str | None = None
    gcp_project: str | None = None
    access_key_id: str | None
    #: Whether a secret is on file AND openable under the current server key.
    #: False with an access key present means the secret must be re-entered.
    secret_set: bool
    region: str
    instance_type: str
    ami_id: str | None
    subnet_id: str | None
    security_group_id: str | None
    key_name: str | None
    ghost_image: str
    server_url: str | None
    ghost_insecure: bool
    ghost_auto_update: bool
    ghost_ipv6: bool
    ghost_memory_limit_mib: int | None
    max_instances: int
    rotate_minutes: int
    autoscale_enabled: bool
    autoscale_hours: float
    autoscale_regions: list[str]
    autoscale_min: int
    autoscale_max: int | None
    autoscale_recycle_stale: bool
    #: How many Ghosts this account currently has launched.
    live_instances: int
    #: The URL a provision made now would hand its Ghosts: `server_url` if
    #: set, else what this request says the server is (see
    #: `effective_server_url`). Shown before launch so a wrong one is seen.
    effective_server_url: str | None = None
    #: Why a provision made now would be refused over that URL, or null.
    server_url_problem: str | None = None


class EffectiveOut(BaseModel):
    """What a provision for this project would launch with, readable by
    anyone who can see the Ghosts page. No key, no secret, no key id."""
    configured: bool
    #: "project" (its own account), "site" (the fallback) or null (none).
    scope: str | None = None
    provider: str | None = None
    #: Every provider with an account in force for this project.
    providers: list[dict] = Field(default_factory=list)
    region: str | None = None
    instance_type: str | None = None
    ghost_memory_limit_mib: int | None = None
    effective_server_url: str | None = None
    server_url_problem: str | None = None
    ghost_insecure: bool = False
    max_instances: int | None = None
    #: Live instances on that account -- for the site account, across every
    #: project using it, because that is what the ceiling counts.
    live_instances: int | None = None
    #: Whether a secret is on file and openable; false means a provision
    #: would fail until an admin re-enters it.
    usable: bool = False
    #: Autoscaling as the effective account has it set -- so the Ghosts page
    #: can show the panel (and its values) for anyone who can see the page,
    #: without the admin-only account read. `autoscale_regions` empty means
    #: "all regions the account can launch in".
    autoscale_enabled: bool = False
    autoscale_min: int = 1
    autoscale_max: int | None = None
    autoscale_regions: list[str] = Field(default_factory=list)
    #: Where those four come from: "project" or "site" (a policy over every
    #: cloud, see GET autoscale-policy) or "accounts" (this account's own).
    autoscale_source: str = "accounts"


class AutoscaleIn(BaseModel):
    """The autoscaling controls from the Ghosts page -- a narrow slice of the
    account, so an operator can turn autoscaling on and set its bounds without
    the full credential form. `regions` empty means every region the account
    can launch in. `max` null is no limit of the account's own (Elastic-IP
    headroom and max_instances still cap it); when set it must exceed `min`."""
    enabled: bool = False
    min: int = Field(default=1, ge=1, le=100)
    #: While ENABLING, at most 100 -- the same bound as
    #: `CloudAccountIn.max_instances`, because a Max above the account's cap
    #: LIFTS that cap (see set_autoscale). A larger Max would store a
    #: max_instances the account form then refuses, and every later account
    #: edit -- a credential rotation included -- would 422 until someone
    #: lowered it by hand. Enforced in `_bounds`, not here, so that turning
    #: autoscaling OFF still works on an account that stored a larger Max
    #: before this bound existed: the panel resubmits the stored Max when it
    #: disables, and refusing that would leave autoscaling stuck on.
    max: int | None = Field(default=None, ge=2, le=10000)
    regions: list[str] = Field(default_factory=list)
    #: Blank leaves the stored instance type as it is.
    instance_type: str = ""

    @model_validator(mode="after")
    def _bounds(self) -> AutoscaleIn:
        if self.max is not None and self.max <= self.min:
            raise ValueError("autoscale max must be greater than min")
        if self.enabled and self.max is not None and self.max > MAX_INSTANCES_CAP:
            raise ValueError(f"autoscale max must be at most {MAX_INSTANCES_CAP} "
                             f"(the account's instance cap's own limit)")
        return self


class CloudTestIn(BaseModel):
    """Optional unsaved values to test. Any left out come from the stored
    account; with no secret here the stored (sealed) one is used."""
    access_key_id: str | None = None
    secret_key: str | None = None
    region: str | None = None
    tenant_id: str | None = None
    subscription_id: str | None = None
    gcp_project: str | None = None


class ProvisionIn(BaseModel):
    count: int = Field(ge=1, le=50)
    #: Where to launch. Omitted: the account's default region. Another
    #: region must be enabled for the account (DescribeRegions), and gets
    #: its default VPC -- the account's subnet, security group, key pair
    #: and pinned AMI are ids in its default region only.
    region: str | None = Field(default=None, pattern=r"^[a-z0-9-]+$",
                               max_length=32)


def _region_shape(provider: str, region: str) -> None:
    """422 unless `region` looks like one of this provider's, before it
    reaches a URL or a log."""
    if not re.match(fleets.PROVIDERS[provider].region_re, region):
        raise HTTPException(422, f"{region!r} is not a {_pname(provider)} "
                                 f"region name")


def effective_server_url(acct: CloudAccount, request: Request) -> tuple[str, bool]:
    """The URL provisioned Ghosts dial, and whether the operator set it.

    The account's `server_url` when there is one. Otherwise the address
    this request reached us at -- but as the CLIENT saw it, not as uvicorn
    did: behind nginx (deploy/nginx sets X-Forwarded-Proto and
    X-Forwarded-Host) `request.base_url` is `http://` because the proxy
    hop is plaintext, and Ghosts handed that dialled port 80 on a server
    that only listens on 443 and never arrived. The headers are taken at
    face value; the caller is a project admin who could set any URL they
    liked on the account anyway, and a forged one only misdirects their
    own Ghosts.
    """
    if acct.server_url:
        return acct.server_url.strip().rstrip("/"), True
    h = request.headers
    proto = (h.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
    host = (h.get("x-forwarded-host") or "").split(",")[0].strip()
    url = request.base_url
    if proto in ("http", "https"):
        url = url.replace(scheme=proto)
    if host:
        url = url.replace(netloc=host)
    return str(url).rstrip("/"), False


def server_url_problem(url: str, explicit: bool) -> str | None:
    """Why Ghosts should not be launched at this URL, or None.

    An http:// URL the operator typed is their call (a lab, a plaintext
    listener on purpose). One we GUESSED is refused: a Ghost that boots,
    dials a port nothing answers, and sits at "awaiting first contact"
    forever is worse than an error now."""
    if not explicit and url.lower().startswith("http://"):
        return (f"Ghosts would dial {url}, which is plain http:// -- this "
                "Oddjob's address as seen from this request, not one anyone "
                "chose. Set Server URL on the cloud account to the "
                "https://... address the instances can reach (or to an "
                "http:// one explicitly, if that really is what they should "
                "use).")
    return None


def _pin_autoscale_server_url(acct: CloudAccount, request: Request) -> bool:
    """Pin the URL this request resolves to onto the account so the UNATTENDED
    autoscale floor can launch. Returns whether it pinned.

    A background sweep has no request to infer the server URL from, so
    `autoscale._scale_up_one` needs `acct.server_url` set -- without it the
    floor bails with "no server_url set; cannot launch unattended" and quietly
    launches nothing, so an account reads "autoscale on" while its fleet sits
    empty forever (only a server log says why). Interactive launches never hit
    this because `effective_server_url` infers the address from THEIR request.

    So when autoscaling is being turned on and no URL was ever set, pin the one
    this (interactive) request resolves to -- the very address interactive
    launches already use -- giving the unattended floor something to dial. Only
    a URL we would actually launch at: a GUESSED http:// (no proxy headers, our
    own loopback) is left unset, so `EffectiveOut.server_url_problem` tells the
    operator to set a real one rather than the floor dialing a dead address.
    """
    if not acct.autoscale_enabled or acct.server_url:
        return False
    url, explicit = effective_server_url(acct, request)
    if server_url_problem(url, explicit) is not None:
        return False
    acct.server_url = url
    return True


def _out(acct: CloudAccount, live: int,
         request: Request | None = None) -> CloudAccountOut:
    eff = problem = None
    if request is not None:
        eff, explicit = effective_server_url(acct, request)
        problem = server_url_problem(eff, explicit)
    return CloudAccountOut(
        scope="site" if acct.project_id is None else "project",
        provider=acct.provider, access_key_id=acct.access_key_id,
        **{k: v for k, v in fleets.config_of(acct).items()
           if k in ("tenant_id", "subscription_id", "gcp_project")},
        secret_set=cloudcrypto.open_secret(acct.secret_key_sealed) is not None,
        region=acct.region, instance_type=acct.instance_type,
        ami_id=acct.ami_id, subnet_id=acct.subnet_id,
        security_group_id=acct.security_group_id, key_name=acct.key_name,
        ghost_image=acct.ghost_image, server_url=acct.server_url,
        ghost_insecure=bool(acct.ghost_insecure),
        ghost_auto_update=bool(acct.ghost_auto_update),
        ghost_ipv6=bool(acct.ghost_ipv6),
        ghost_memory_limit_mib=acct.ghost_memory_limit_mib,
        max_instances=acct.max_instances, rotate_minutes=acct.rotate_minutes,
        autoscale_enabled=bool(acct.autoscale_enabled),
        autoscale_hours=float(acct.autoscale_hours),
        autoscale_regions=[r for r in (acct.autoscale_regions or "").split(",")
                           if r],
        autoscale_min=acct.autoscale_min, autoscale_max=acct.autoscale_max,
        autoscale_recycle_stale=bool(acct.autoscale_recycle_stale),
        live_instances=live, effective_server_url=eff,
        server_url_problem=problem)


async def _get_account(session: AsyncSession, project_id: int,
                       provider: str = "aws") -> CloudAccount | None:
    return await cloudaws.project_account(session, project_id, provider)


#: Where an operator's own image, subnet and firewall may be named, and what
#: shape each takes. Checked because some end up inside a provider URL.
_OVERRIDES = {
    "digitalocean": {
        "ami_id": r"^[A-Za-z0-9._-]+$", "subnet_id": r"^[0-9a-fA-F-]{36}$",
        "key_name": r"^[A-Za-z0-9:=+/_-]+$"},
    "gcp": {
        "ami_id": r"^projects/[a-z0-9.:-]+/global/images/(family/)?[a-z0-9-]+$",
        "subnet_id": r"^projects/[a-z0-9.:-]+/regions/[a-z0-9-]+/subnetworks/"
                     r"[a-z0-9-]+$",
        "security_group_id": r"^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$"},
    "azure": {
        "ami_id": r"^(/subscriptions/[^?#]+|[\w.-]+:[\w.-]+:[\w.-]+:[\w.-]+)$",
        "subnet_id": r"^/subscriptions/[^?#]+/subnets/[^/?#]+$",
        "security_group_id": r"^/subscriptions/[^?#]+/networkSecurityGroups/[^/?#]+$"},
}


def _provider_fields(acct: CloudAccount, body: CloudAccountIn) -> dict:
    """The non-AWS half of `_apply`: validate, and return the values that
    differ from what the body says (defaults, derived identifiers). Errors
    never quote the secret."""
    meta = fleets.PROVIDERS[acct.provider]
    given = body.model_fields_set
    region = body.region if "region" in given else meta.region
    itype = body.instance_type if "instance_type" in given else meta.instance_type
    if not re.match(meta.region_re, region):
        raise HTTPException(422, f"{region!r} is not a {meta.name} region name")
    if not re.match(meta.instance_type_re, itype):
        raise HTTPException(422, f"{itype!r} is not a {meta.name} instance type")
    for r in body.autoscale_regions:
        if r.strip() and not re.match(meta.region_re, r.strip()):
            raise HTTPException(422, f"{r!r} is not a {meta.name} region name")
    allowed = _OVERRIDES[acct.provider]
    for field in ("ami_id", "subnet_id", "security_group_id", "key_name"):
        value = getattr(body, field)
        if not value:
            continue
        if field not in allowed:
            raise HTTPException(422, f"{field} is not supported for {meta.name}")
        if not re.match(allowed[field], value):
            raise HTTPException(422, f"{field} is not in the shape {meta.name} uses")

    old = fleets.config_of(acct)
    akid = (body.access_key_id or "").strip() or None
    config: dict = {}
    if acct.provider == "digitalocean":
        akid = None
    elif acct.provider == "gcp":
        config["gcp_project"] = (body.gcp_project or "").strip() or old.get("gcp_project")
        akid = acct.access_key_id
        if body.secret_key:
            try:
                key = fleets.parse_gcp_key(body.secret_key)
            except ValueError as e:
                raise HTTPException(422, str(e)) from None
            akid = key["client_email"]
            if not (body.gcp_project or "").strip():
                config["gcp_project"] = key["project_id"]
    else:
        config = {"tenant_id": (body.tenant_id or "").strip(),
                  "subscription_id": (body.subscription_id or "").strip()}
    if acct.provider != "gcp" or config.get("gcp_project"):
        try:
            fleets.check_config(acct.provider, akid, config)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None
    return {"region": region, "instance_type": itype, "access_key_id": akid,
            "config": config}


async def _refuse_move(session: AsyncSession, acct: CloudAccount,
                       body: CloudAccountIn) -> None:
    """409 if this save would point a row with live Ghosts at a different
    Google Cloud project or Azure subscription: they could no longer be
    cycled or terminated."""
    if acct.provider not in ("gcp", "azure") or acct.id is None:
        return
    old = fleets.config_of(acct)
    new = _provider_fields(acct, body)["config"]
    key = "gcp_project" if acct.provider == "gcp" else "subscription_id"
    if old.get(key) and new.get(key) != old[key] \
            and await _unterminated_count(session, acct.id):
        raise HTTPException(409, "terminate this account's Ghosts, failed ones too, "
                                 f"before changing its {key}")


def _apply(acct: CloudAccount, body: CloudAccountIn) -> None:
    """Write a PUT body onto a row, either scope. The secret is sealed on
    the way in and only replaced when a new one is sent."""
    other = None if acct.provider == "aws" else _provider_fields(acct, body)
    acct.access_key_id = body.access_key_id
    if body.secret_key:
        acct.secret_key_sealed = cloudcrypto.seal_secret(body.secret_key)
    acct.region = body.region
    acct.instance_type = body.instance_type
    acct.ami_id = body.ami_id or None
    acct.subnet_id = body.subnet_id or None
    acct.security_group_id = body.security_group_id or None
    acct.key_name = body.key_name or None
    acct.ghost_image = body.ghost_image
    acct.server_url = (body.server_url or "").strip() or None
    acct.ghost_insecure = body.ghost_insecure
    acct.ghost_auto_update = body.ghost_auto_update
    if "ghost_ipv6" in body.model_fields_set:
        acct.ghost_ipv6 = body.ghost_ipv6
    if "ghost_memory_limit_mib" in body.model_fields_set:
        acct.ghost_memory_limit_mib = body.ghost_memory_limit_mib
    acct.max_instances = body.max_instances
    acct.rotate_minutes = body.rotate_minutes
    acct.autoscale_enabled = body.autoscale_enabled
    acct.autoscale_hours = body.autoscale_hours
    regions = [r.strip() for r in body.autoscale_regions if r.strip()]
    acct.autoscale_regions = ",".join(regions) or None
    acct.autoscale_min = body.autoscale_min
    acct.autoscale_max = body.autoscale_max
    acct.autoscale_recycle_stale = body.autoscale_recycle_stale
    if other:
        acct.region = other["region"]
        acct.instance_type = other["instance_type"]
        acct.access_key_id = other["access_key_id"]
        acct.provider_config = json.dumps(other["config"]) if other["config"] else None


def _clone_account(src: CloudAccount, project_id: int) -> CloudAccount:
    """A project override seeded from `src` (the site account): the whole
    config and the SEALED secret, so autoscaling can be turned on for one
    project -- which needs an account of its own to carry the setting --
    without re-entering credentials and without touching the site account that
    other projects still share."""
    return CloudAccount(
        project_id=project_id, provider=src.provider,
        provider_config=src.provider_config,
        access_key_id=src.access_key_id, secret_key_sealed=src.secret_key_sealed,
        region=src.region, instance_type=src.instance_type,
        ami_id=src.ami_id, subnet_id=src.subnet_id,
        security_group_id=src.security_group_id, key_name=src.key_name,
        ghost_image=src.ghost_image, server_url=src.server_url,
        ghost_insecure=src.ghost_insecure,
        ghost_auto_update=src.ghost_auto_update,
        ghost_ipv6=src.ghost_ipv6,
        ghost_memory_limit_mib=src.ghost_memory_limit_mib,
        max_instances=src.max_instances, rotate_minutes=src.rotate_minutes,
        autoscale_enabled=src.autoscale_enabled,
        autoscale_hours=src.autoscale_hours,
        autoscale_regions=src.autoscale_regions,
        autoscale_min=src.autoscale_min, autoscale_max=src.autoscale_max,
        autoscale_recycle_stale=src.autoscale_recycle_stale)


async def _fleet_stats(session: AsyncSession, acct: CloudAccount) -> dict:
    """The current fleet's shape for the instance-size fit note: how many live
    Ghosts on this account, and their average cores and cpu-idle from what they
    have reported. Null averages when nothing has reported (not zero)."""
    rows = (await session.execute(
        select(Agent.capacity, Agent.cpu_idle).where(
            Agent.cloud_account_id == acct.id,
            Agent.cloud_state.in_(("running", "cycling"))))).all()
    caps = [int(c) for c, _ in rows if c and c > 0]
    idles = [float(i) for _, i in rows if i is not None]
    # capacity is cores x 4 (lowered under memory pressure), so /4 approximates
    # cores -- enough for a "bigger/smaller than the fleet" hint.
    cores = (sum(caps) / len(caps) / 4.0) if caps else None
    cpu_idle = (sum(idles) / len(idles)) if idles else None
    return {"n": len(rows),
            "cores": round(cores, 1) if cores is not None else None,
            "cpu_idle": round(cpu_idle, 3) if cpu_idle is not None else None}


def _set_detail(acct: CloudAccount, scope: str) -> str:
    # The access key id is an identifier; it is safe (and useful) in the
    # log. The secret never is, and is not touched here.
    return (f"set {scope} {_pname(acct.provider)} account "
            f"{acct.access_key_id or '(no id)'} "
            f"region={acct.region} memory_limit_mib={acct.ghost_memory_limit_mib or 'automatic'}"
            + (" ghost_insecure" if acct.ghost_insecure else ""))


def _settings(acct: CloudAccount) -> dict:
    """The row's values, to tell a save that changed something from one that
    did not."""
    return {c.key: getattr(acct, c.key) for c in CloudAccount.__table__.columns
            if c.key not in ("updated_at", "created_at", "failures_cleared_at")}


def _end_wait(acct: CloudAccount, request: Request) -> bool:
    """The autoscaler waits after launches that failed. A person who fixed or
    tested the account ends that; a key or a model must not, or it could
    launch in a loop."""
    if not is_person(request):
        return False
    acct.failures_cleared_at = datetime.now(UTC)
    return True


def _tested_stored(acct: CloudAccount | None, body: CloudTestIn, res: dict) -> bool:
    """Whether a test passed with the values that launches use, and Ghosts
    could reach this server."""
    if acct is None or not res.get("ok") or res.get("server_reachable") is False \
            or (body.secret_key or "").strip():
        return False
    stored = {"access_key_id": acct.access_key_id, "region": acct.region,
              **fleets.config_of(acct)}
    return all(not (v := (getattr(body, k) or "").strip()) or v == stored.get(k)
               for k in ("access_key_id", "region", "tenant_id",
                         "subscription_id", "gcp_project"))


async def _test(session: AsyncSession, request: Request,
                acct: CloudAccount | None, body: CloudTestIn,
                provider: str = "aws") -> dict:
    """The access test, either scope: typed values win, blanks fall back
    to the stored row (the sealed secret above all)."""
    akid = (body.access_key_id or "").strip() or (acct.access_key_id if acct else None)
    secret = (body.secret_key or "").strip() or (
        cloudcrypto.open_secret(acct.secret_key_sealed) if acct else None)
    meta = fleets.PROVIDERS[provider]
    region = (body.region or "").strip() or (acct.region if acct else meta.region)
    config = fleets.config_of(acct) if acct else {}
    config.update({k: v.strip() for k in ("tenant_id", "subscription_id", "gcp_project")
                   if (v := getattr(body, k))})
    if provider == "gcp" and secret:
        try:
            akid = fleets.parse_gcp_key(secret)["client_email"]
        except ValueError as e:
            raise HTTPException(422, str(e)) from None
    if provider != "aws":
        _region_shape(provider, region)
        if not secret or (provider == "azure" and not akid):
            raise HTTPException(
                409, f"no {meta.name} credential to test -- enter it, or save "
                     "an account first")
    elif not akid or not secret:
        raise HTTPException(
            409, "no access key and secret to test -- enter them, or save an "
                 "account first (a stored secret cannot be opened if "
                 "ODDJOB_SECRET changed)")
    if provider == "aws":
        res = await asyncio.to_thread(cloudaws.check_access, akid, secret, region)
    else:
        res = await asyncio.to_thread(fleets.check_access, provider, secret,
                                      akid, config, region)
    if acct is not None:
        url, explicit = effective_server_url(acct, request)
        insecure = bool(acct.ghost_insecure)
        res.update(server_url=url, server_url_explicit=explicit,
                   ghost_insecure=insecure)
        problem = server_url_problem(url, explicit)
        if problem:
            res.update(server_reachable=False, server_error=problem)
        else:
            res.update(await cloudaws.probe_server(url, insecure))
    res["_akid"], res["_region"] = akid or "(token)", region
    res["_provider"] = _pname(provider)
    return res


def _test_detail(res: dict) -> str:
    return (f"tested {res.pop('_provider')} key {res.pop('_akid')} "
            f"in {res.pop('_region')}: "
            + (f"ok, account {res.get('account')}" if res.get("ok")
               else f"refused ({res.get('error_code')})"))


async def _unterminated_count(session: AsyncSession, account_id: int) -> int:
    """Ghosts that may still have something in the cloud: launching, or with
    an instance whose termination is not confirmed."""
    from sqlalchemy import and_, func, or_
    n = await session.scalar(
        select(func.count()).select_from(Agent).where(
            Agent.cloud_account_id == account_id,
            or_(Agent.cloud_state == "provisioning",
                and_(Agent.cloud_instance_id.is_not(None),
                     func.coalesce(Agent.cloud_state, "") != "terminated"))))
    return int(n or 0)


async def _live_count(session: AsyncSession, account_id: int) -> int:
    from sqlalchemy import func
    n = await session.scalar(
        select(func.count()).select_from(Agent).where(
            Agent.cloud_account_id == account_id,
            Agent.cloud_state.in_(("provisioning", "running", "cycling"))))
    return int(n or 0)


@router.get("/providers", response_model=list[dict])
async def providers(_: User = Depends(get_current_user)):
    """The providers Oddjob can launch on, with what each form needs."""
    return [{"provider": p.key, "name": p.name, "secret_label": p.secret_label,
             "region": p.region, "instance_type": p.instance_type}
            for p in fleets.PROVIDERS.values()]


@router.get("", response_model=CloudAccountOut | None)
async def get_account(request: Request, project: str = Query(...),
                      provider: ProviderQ = "aws",
                      pr: Project = Depends(require_project("admin")),
                      session: AsyncSession = Depends(get_session)):
    """This engagement's OWN account (the override), or null if it has
    none -- in which case a provision uses the site account, if there is
    one; see `/effective`."""
    acct = await _get_account(session, pr.id, provider)
    if acct is None:
        return None
    return _out(acct, await _live_count(session, acct.id), request)


@router.put("", response_model=CloudAccountOut)
async def set_account(body: CloudAccountIn, request: Request,
                      project: str = Query(...),
                      provider: ProviderQ = "aws",
                      pr: Project = Depends(require_project("admin")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Create or update this project's own account, which overrides the
    site account for it. The secret is sealed on the way in and only
    replaced when a new one is sent."""
    acct = await _get_account(session, pr.id, provider)
    new = acct is None
    if acct is None:
        acct = CloudAccount(project_id=pr.id, provider=provider)
    else:
        await _refuse_move(session, acct, body)
    was_on = bool(acct.autoscale_enabled)
    before = _settings(acct)
    _apply(acct, body)
    if new:
        session.add(acct)
    # Same reason as set_autoscale: if this PUT turns autoscaling on but leaves
    # Server URL blank, pin the one this request resolves to so the unattended
    # floor is not a silent no-op.
    _pin_autoscale_server_url(acct, request)
    ended = _settings(acct) != before and _end_wait(acct, request)
    await audit.record(session, "ui", "cloud.account", user=user,
                       project_code=pr.code, detail=_set_detail(acct, "project"))
    await session.commit()
    await session.refresh(acct)
    await broker.publish("agents", action="cloud", project=pr.code)
    # Autoscaling just turned on via the account PUT: poke the cloud loop
    # so the fleet starts scaling to its floor at once, not on the next
    # minute's sweep. Only on a real off->on change.
    if ended or (acct.autoscale_enabled and not was_on):
        from .. import autoscale
        autoscale.wake()
    return _out(acct, await _live_count(session, acct.id), request)


@router.delete("", status_code=204)
async def delete_account(project: str = Query(...),
                         provider: ProviderQ = "aws",
                         pr: Project = Depends(require_project("admin")),
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Remove this project's override; the project falls back to the site
    account (if any). Instances already launched on it keep running —
    terminate them first, or they are left billing on an account Oddjob can
    no longer reach."""
    acct = await _get_account(session, pr.id, provider)
    if acct is None:
        return
    await audit.record(session, "ui", "cloud.account.delete", user=user,
                       project_code=pr.code,
                       detail=f"removed the project's {_pname(provider)} account "
                              "(override)")
    await session.delete(acct)
    await session.commit()
    await broker.publish("agents", action="cloud", project=pr.code)


@router.post("/test", response_model=dict)
async def test_access(request: Request, body: CloudTestIn | None = None,
                      project: str = Query(...),
                      provider: ProviderQ = "aws",
                      pr: Project = Depends(require_project("admin")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Check credentials with sts:GetCallerIdentity -- the stored ones, or
    values typed into the form and not saved yet. Admin, like the account
    itself: it exercises the operator's key. Answers 200 either way; `ok`
    says whether AWS accepted the key. Never returns the secret.

    Also checks, from this server, that the URL provisioned Ghosts would
    dial answers -- with TLS verified exactly as theirs would be (per
    `ghost_insecure`): `server_reachable`, `server_error`, and for https
    `cert_verifies`, so a self-signed certificate is caught here rather
    than by a Ghost that never arrives. From the server is not from an EC2
    instance; a security group can still differ. It catches a wrong
    scheme, port or certificate, which is what has actually gone wrong."""
    body = body or CloudTestIn()
    acct = await _get_account(session, pr.id, provider)
    res = await _test(session, request, acct, body, provider)
    ended = _tested_stored(acct, body, res) and _end_wait(acct, request)
    await audit.record(session, "ui", "cloud.test", user=user,
                       project_code=pr.code, detail=_test_detail(res))
    await session.commit()
    if ended:
        from .. import autoscale
        autoscale.wake()
        await broker.publish("agents", action="cloud", project=pr.code)
    return res


@router.get("/effective", response_model=EffectiveOut)
async def effective(request: Request, project: str = Query(...),
                    provider: AnyProviderQ = None,
                    pr: Project = Depends(require_project("user")),
                    session: AsyncSession = Depends(get_session)):
    """Which account a provision for this project would use, and where its
    Ghosts would dial -- for the Ghosts page to say before anyone clicks.
    `user` on the project: it carries no credential, only the region,
    instance type and server URL an operator needs to see."""
    found = await cloudaws.effective_accounts(session, pr.id)
    listed = [{"provider": a.provider, "name": _pname(a.provider),
               "scope": "site" if a.project_id is None else "project",
               "region": a.region} for a in found]
    acct = next((a for a in found if provider in (None, a.provider)), None)
    if acct is None:
        return EffectiveOut(configured=False, providers=listed)
    out = _effective_out(acct, request, await _live_count(session, acct.id))
    out.providers = listed
    return await _with_policy(session, pr, out)


async def _with_policy(session: AsyncSession, pr: Project,
                       out: EffectiveOut) -> EffectiveOut:
    """The autoscaling fields as the project's policy has them, when one
    applies: the account's own are not used then."""
    policy, source = await autoscale_policy.resolve(session, pr.id)
    out.autoscale_source = source
    if policy is None or out.provider is None:
        return out
    cloud = next((c for c in await autoscale_policy.clouds_of(session, pr.id, policy)
                  if c.provider == out.provider), None)
    out.autoscale_enabled = bool(policy.enabled and cloud and cloud.enabled)
    out.autoscale_min, out.autoscale_max = policy.min_ghosts, policy.max_ghosts
    out.autoscale_regions = cloud.regions if cloud else []
    out.instance_type = (cloud.instance_type if cloud else None) or out.instance_type
    return out


def _effective_out(acct: CloudAccount, request: Request,
                   live: int) -> EffectiveOut:
    """`EffectiveOut` for a resolved account -- shared by GET /effective and
    the autoscale PUT, so the two cannot disagree about the shape."""
    url, explicit = effective_server_url(acct, request)
    return EffectiveOut(
        configured=True,
        scope="site" if acct.project_id is None else "project",
        provider=acct.provider,
        region=acct.region, instance_type=acct.instance_type,
        ghost_memory_limit_mib=acct.ghost_memory_limit_mib,
        effective_server_url=url,
        server_url_problem=server_url_problem(url, explicit),
        ghost_insecure=bool(acct.ghost_insecure),
        max_instances=acct.max_instances, live_instances=live,
        usable=fleets.usable(acct),
        autoscale_enabled=bool(acct.autoscale_enabled),
        autoscale_min=acct.autoscale_min, autoscale_max=acct.autoscale_max,
        autoscale_regions=[r for r in (acct.autoscale_regions or "").split(",")
                           if r])


@router.put("/memory-limit", response_model=EffectiveOut)
async def set_memory_limit(body: CloudMemoryLimitIn, request: Request,
                           project: str = Query(...),
                           provider: AnyProviderQ = None,
                           pr: Project = Depends(require_project("admin")),
                           user: User = Depends(get_current_user),
                           session: AsyncSession = Depends(get_session)):
    """Set the Go memory limit for future launches on the project's own account."""
    if provider is None:
        for key in cloudaws.PROVIDER_KEYS:
            if await _get_account(session, pr.id, key) is not None:
                provider = key
                break
    acct = await _get_account(session, pr.id, provider or "aws")
    if acct is None:
        name = _pname(provider or "aws")
        raise HTTPException(409, f"This project has no {name} account of its own. "
                            f"Set a project override or edit the site {name} account "
                            "in Site Config.")
    acct.ghost_memory_limit_mib = body.ghost_memory_limit_mib
    limit = ("automatic" if body.ghost_memory_limit_mib is None
             else f"{body.ghost_memory_limit_mib} MiB")
    await audit.record(session, "ui", "cloud.memory_limit", user=user,
                       project_code=pr.code, detail=f"Ghost memory limit: {limit}")
    await session.commit()
    await session.refresh(acct)
    await broker.publish("agents", action="cloud", project=pr.code)
    return _effective_out(acct, request, await _live_count(session, acct.id))


def _no_account(provider: str | None) -> str:
    if provider in (None, "aws"):
        return cloudaws.NO_ACCOUNT
    return (f"No {_pname(provider)} account is configured. Configure one in Site "
            "settings, or in this project's settings.")


async def _usable_account(session: AsyncSession, pr: Project,
                          provider: str | None = None
                          ) -> tuple[CloudAccount, str]:
    """The effective account and its opened secret, or 409 saying which
    is missing."""
    acct = await cloudaws.effective_account(session, pr.id, provider)
    secret = cloudcrypto.open_secret(acct.secret_key_sealed) if acct else None
    if acct is None or not cloudaws.has_credentials(acct) or not secret:
        raise HTTPException(409, _no_account(provider) if acct is None else
                            "no usable access key and secret on the account")
    return acct, secret


@router.get("/regions", response_model=dict)
async def regions(project: str = Query(...), fresh: bool = Query(False),
                  provider: AnyProviderQ = None,
                  pr: Project = Depends(require_project("admin")),
                  session: AsyncSession = Depends(get_session)):
    """Every region the EFFECTIVE account can launch in, each with its
    Elastic IP headroom: {default_region, listed, note, cached, regions:
    [{region, in_use, quota, quota_source, free, note[, error]}]}.

    Admin, like provision: it reads the operator's account with the stored
    key. Up to REGIONS_WORKERS regions are read at once, all within
    REGIONS_TIMEOUT; one that fails or does not answer carries `error` and
    the rest stand. Cached per account for REGIONS_TTL (dropped on any
    provision, cycle or terminate; `fresh=true` skips it). If the key may
    not DescribeRegions, `listed` is false, the list is just the default
    region, and `note` says what the policy is missing."""
    acct, _ = await _usable_account(session, pr, provider)
    try:
        return await cloudaws.account_regions(acct, fresh=fresh)
    except cloudaws.CloudError as e:
        raise HTTPException(409, str(e)) from e


@router.put("/autoscale", response_model=EffectiveOut)
async def set_autoscale(body: AutoscaleIn, request: Request,
                        project: str = Query(...),
                        provider: AnyProviderQ = None,
                        pr: Project = Depends(require_project("admin")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Turn autoscaling on or off for this project and set its bounds, from the
    Ghosts page. Admin, like the account itself.

    The stored `max` is the operator's target; the real ceiling is how many
    Elastic IPs the chosen regions have free (the UI shows it, and
    `cloudaws.provision` re-checks under the region lock). This endpoint only
    records the target and holds the strict min<max rule.

    If the project has no account of its own but inherits the SITE account, the
    first change here CLONES the site account into a project override (the
    sealed secret carried over, never re-typed) and edits that -- a project
    needs an account of its own to carry an autoscaling setting, and one
    project's autoscaling must not change another's.

    With an autoscaling policy in force this edits the policy instead (see
    PUT autoscale-policy, which covers every cloud): min and max are then the
    whole fleet's, the rest is about `provider`, and no account is cloned and
    no cap is raised."""
    policy, _source = await autoscale_policy.resolve(session, pr.id)
    if policy is not None:
        return await _simple_policy_change(session, request, pr, user, body,
                                           provider)
    eff = await cloudaws.effective_account(session, pr.id, provider)
    if eff is None:
        raise HTTPException(409, _no_account(provider))
    if eff.provider != "aws":
        meta = fleets.PROVIDERS[eff.provider]
        if body.instance_type.strip() and not re.match(meta.instance_type_re,
                                                       body.instance_type.strip()):
            raise HTTPException(422, f"not a {meta.name} instance type")
        for r in body.regions:
            if r.strip():
                _region_shape(eff.provider, r.strip())
    own = await _get_account(session, pr.id, eff.provider)
    cloned = own is None
    if own is None:
        own = _clone_account(eff, pr.id)
        session.add(own)
    was_on = bool(own.autoscale_enabled)
    own.autoscale_enabled = body.enabled
    own.autoscale_min = body.min
    own.autoscale_max = body.max
    # A Max above the account's hard cap LIFTS the cap to match. The sweep's
    # ceiling is min(max_instances, autoscale_max), and this panel never shows
    # max_instances -- it holds Max only to free Elastic IPs. So without this,
    # a project override cloned from a site account at the default cap of 10
    # took "Max 20", read it back as 20, and then sat at 10 Ghosts for ever:
    # no error, no log line, the panel saying 20. Seen on a live engagement.
    #
    # Only ever RAISED, never lowered: max_instances also caps hand launches,
    # and lowering Max already drains the fleet through the sweep's ceiling
    # pass without touching it. And only on `own`, which is always this
    # project's account (cloned above if it inherited the site's), so no
    # other project's ceiling moves. Elastic-IP headroom still applies at
    # launch; this only stops a number nobody can see from winning.
    # Only while ENABLING: switching autoscaling off resubmits whatever Max was
    # stored (possibly one from before MAX_INSTANCES_CAP existed), and turning
    # the fleet off is no reason to widen anything.
    lifted_from = None
    if body.enabled and body.max is not None and body.max > own.max_instances:
        lifted_from, own.max_instances = own.max_instances, body.max
    regions = [r.strip() for r in body.regions if r.strip()]
    own.autoscale_regions = ",".join(regions) or None
    it = body.instance_type.strip()
    if it:
        own.instance_type = it
    # So the unattended floor can actually launch: a background sweep has no
    # request to infer the server URL from, and without one set the floor is a
    # no-op while the panel still reads "autoscale on". See the helper.
    pinned = _pin_autoscale_server_url(own, request)
    await audit.record(
        session, "ui", "cloud.autoscale", user=user, project_code=pr.code,
        detail=(f"autoscaling {'on' if body.enabled else 'off'} "
                f"min={body.min} "
                f"max={body.max if body.max is not None else 'account ceiling'} "
                f"regions={','.join(regions) or 'all'} type={own.instance_type}"
                + (" (created project override from the site account)"
                   if cloned else "")
                + (f" (pinned server_url={own.server_url} for unattended launch)"
                   if pinned else "")
                + (f" (raised max_instances {lifted_from} -> {own.max_instances} "
                   f"to match)" if lifted_from is not None else "")))
    await session.commit()
    await session.refresh(own)
    await broker.publish("agents", action="cloud", project=pr.code)
    # Autoscaling just turned on: poke the cloud-management loop so the
    # fleet starts scaling to its floor within a moment, rather than
    # waiting out the next minute's sweep. Only on a real off->on change,
    # so re-saving the bounds on an already-on account does not poke.
    if body.enabled and not was_on:
        from .. import autoscale
        autoscale.wake()
    return _effective_out(own, request, await _live_count(session, own.id))


async def _simple_policy_change(session: AsyncSession, request: Request,
                                pr: Project, user: User, body: AutoscaleIn,
                                provider: str | None) -> EffectiveOut:
    acct = await cloudaws.effective_account(session, pr.id, provider)
    if acct is None:
        raise HTTPException(409, _no_account(provider))
    try:
        policy, detail = await autoscale_policy.simple_change(
            session, pr.id, enabled=body.enabled, amin=body.min, amax=body.max,
            provider=provider, regions=body.regions,
            instance_type=body.instance_type,
            server_url=_request_url(request))
    except autoscale_policy.PolicyError as e:
        await session.rollback()
        raise HTTPException(422, str(e)) from e
    await _policy_saved(session, user, pr, detail, policy.enabled)
    out = _effective_out(acct, request, await _live_count(session, acct.id))
    return await _with_policy(session, pr, out)


# ------------------------------------------------- one policy, every cloud
def _request_url(request: Request) -> str | None:
    """Where this request reached us, if a Ghost could be sent there."""
    url, explicit = effective_server_url(CloudAccount(server_url=None), request)
    return None if server_url_problem(url, explicit) else url


async def _policy_saved(session: AsyncSession, user: User, pr: Project | None,
                        detail: str, enabled: bool) -> None:
    from .. import autoscale
    await audit.record(session, "ui", "cloud.autoscale_policy", user=user,
                       project_code=pr.code if pr else None, detail=detail)
    await session.commit()
    if pr is None:
        await broker.publish("agents", action="cloud")
    else:
        await broker.publish("agents", action="cloud", project=pr.code)
    if enabled:
        autoscale.wake()


async def _save_policy(session: AsyncSession, request: Request, user: User,
                       pr: Project | None,
                       body: autoscale_policy.PolicyIn) -> dict:
    try:
        policy, detail = await autoscale_policy.save(
            session, pr.id if pr else None, body, server_url=_request_url(request))
    except autoscale_policy.PolicyError as e:
        await session.rollback()
        raise HTTPException(422, str(e)) from e
    await _policy_saved(session, user, pr, detail, policy.enabled)
    return await autoscale_policy.view(session, pr, _request_url(request))


@router.get("/autoscale-policy", response_model=dict)
async def get_policy(request: Request, project: str = Query(...),
                     pr: Project = Depends(require_project("user")),
                     session: AsyncSession = Depends(get_session)):
    """How this project's fleet is autoscaled over all its clouds: the
    settings in force and where they come from (`source`), and per cloud its
    target and actual Ghosts, why it is behind, and the recent decisions with
    their reasons. Reads no cloud and carries no credential."""
    return await autoscale_policy.view(session, pr, _request_url(request))


@router.put("/autoscale-policy", response_model=dict)
async def set_policy(body: autoscale_policy.PolicyIn, request: Request,
                     project: str = Query(...),
                     pr: Project = Depends(require_project("admin")),
                     user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Set it. What is left out keeps its value. `mode` "auto" picks a cloud
    for each launch; "manual" follows the clouds' `share`, whole percentages
    that must sum to 100 over the enabled ones (422 otherwise). An account's
    `max_instances` always applies and is never changed here."""
    return await _save_policy(session, request, user, pr, body)


@router.delete("/autoscale-policy", response_model=dict)
async def follow_site_policy(request: Request, project: str = Query(...),
                             pr: Project = Depends(require_project("admin")),
                             user: User = Depends(get_current_user),
                             session: AsyncSession = Depends(get_session)):
    """Drop this project's policy and follow the site default. 409 if the
    site has none."""
    try:
        detail = await autoscale_policy.follow_site(session, pr.id)
    except autoscale_policy.PolicyError as e:
        raise HTTPException(409, str(e)) from e
    await _policy_saved(session, user, pr, detail, True)
    return await autoscale_policy.view(session, pr, _request_url(request))


@router.post("/autoscale-try", response_model=dict)
async def try_now(request: Request, project: str = Query(...),
                  provider: str = Query(..., pattern=PROVIDER_RE),
                  pr: Project = Depends(require_project("admin")),
                  user: User = Depends(require_person),
                  session: AsyncSession = Depends(get_session)):
    """Skip what is left of a cloud's wait after a failed launch, for one try.
    A person's button, once a minute: a key or a model gets 403. It launches
    only if the fleet needs a Ghost and every maximum allows one. If it fails,
    the next wait is longer. 409 if that cloud is not waiting."""
    from .. import autoscale, fleetscale
    v = await autoscale_policy.view(session, pr, _request_url(request))
    cloud = next((c for c in v["clouds"] if c["provider"] == provider), None)
    if not v["enabled"] or cloud is None or not cloud["waiting"]:
        raise HTTPException(409, f"{_pname(provider)} is not waiting after a "
                                 "failed launch")
    if not await fleetscale.request_try(session, pr.id, provider):
        raise HTTPException(429, "asked for less than a minute ago",
                            headers={"Retry-After": "60"})
    await audit.record(session, "ui", "cloud.autoscale_try", user=user,
                       project_code=pr.code, detail=f"try {provider} now")
    await session.commit()
    autoscale.wake()
    return v


@site_router.get("/autoscale-policy", response_model=dict)
async def get_site_policy(request: Request, _: User = Depends(require_site_admin),
                          session: AsyncSession = Depends(get_session)):
    """The site default: for every project with neither a policy nor a cloud
    account of its own, and any that chose to follow it."""
    return await autoscale_policy.view(session, None, _request_url(request))


@site_router.put("/autoscale-policy", response_model=dict)
async def set_site_policy(body: autoscale_policy.PolicyIn, request: Request,
                          user: User = Depends(require_site_admin),
                          session: AsyncSession = Depends(get_session)):
    """Set the site default. Each project gets its own fleet of this size."""
    return await _save_policy(session, request, user, None, body)


@site_router.delete("/autoscale-policy", response_model=dict)
async def delete_site_policy(request: Request,
                             user: User = Depends(require_site_admin),
                             session: AsyncSession = Depends(get_session)):
    """Remove the site default. Projects that followed it by default go back
    to the site accounts' own autoscale settings; those that chose to follow
    it are off."""
    policy = await autoscale_policy.stored(session, None)
    if policy is not None:
        await session.delete(policy)
        await _policy_saved(session, user, None, "removed the site default", False)
    return await autoscale_policy.view(session, None, _request_url(request))


@router.get("/instance-types", response_model=dict)
async def instance_types(project: str = Query(...), regions: str = Query(""),
                         provider: AnyProviderQ = None,
                         pr: Project = Depends(require_project("admin")),
                         session: AsyncSession = Depends(get_session)):
    """The recommended instance types for this project's autoscaling, filtered
    to what the selected regions actually offer (the intersection), each with
    vCPU, memory and a fit note from the current fleet.

    `regions` is a comma list; empty means every region the effective account
    can launch in (All Regions). Admin, like /regions: it reads the operator's
    account with the stored key. A selected region whose catalogue could not be
    read is named in `note` and left out of the match, rather than hiding every
    type."""
    acct, secret = await _usable_account(session, pr, provider)
    want = [r.strip() for r in regions.split(",") if r.strip()]
    if acct.provider != "aws":
        for r in want:
            _region_shape(acct.provider, r)
        if not want:
            listing = await cloudaws.account_regions(acct)
            want = [r["region"] for r in listing["regions"]]
    if not want:
        try:
            want, _ = await asyncio.to_thread(
                cloudaws.enabled_regions, acct.access_key_id, secret,
                acct.region)
        except Exception:                       # noqa: BLE001
            want = [acct.region]
    try:
        offerings = await cloudaws.instance_type_offerings(acct, want)
    except cloudaws.CloudError as e:
        raise HTTPException(409, str(e)) from e
    stats = await _fleet_stats(session, acct)
    types = cloudaws.recommend_instance_types(
        offerings, want, stats, cloudaws.curated_types(acct.provider))
    unread = [r for r in want if not offerings.get(r)]
    note = None
    if unread:
        note = ("instance types could not be read for "
                + ", ".join(unread) + "; left out of the match")
    elif not types:
        note = ("none of the recommended types are offered in every selected "
                "region")
    return {"types": types, "regions": want, "fleet": stats, "note": note}


@router.get("/eip-headroom", response_model=dict)
async def eip_headroom(project: str = Query(...),
                       region: str | None = Query(
                           None, pattern=r"^[a-z0-9-]+$", max_length=32),
                       provider: AnyProviderQ = None,
                       pr: Project = Depends(require_project("admin")),
                       session: AsyncSession = Depends(get_session)):
    """How many Elastic IPs the account's region has room for, read with the
    stored key: {region, in_use, quota, quota_source, free, note}. Its own
    call rather than part of the account GET because it goes to AWS, and the
    account is re-read on every fleet event. `quota_source` "assumed" means
    the quota could not be read and the AWS default stands in for it.
    Read on the EFFECTIVE account: the one a provision would launch on,
    in `region` if given, else its default region."""
    acct, secret = await _usable_account(session, pr, provider)
    if region:
        _region_shape(acct.provider, region)
    if acct.provider != "aws":
        def read() -> dict:
            return cloudaws.fleet_for(acct, region).eip_headroom()
        try:
            return await asyncio.to_thread(read)
        except cloudaws.CloudError as e:
            raise HTTPException(409, str(e)) from e
    return await asyncio.to_thread(
        cloudaws.eip_headroom, acct.access_key_id, secret,
        region or acct.region)


async def _check_region(acct: CloudAccount, region: str) -> None:
    """400 unless `region` is one the account can launch in. Its default
    region always passes. If the key may not list regions, the pattern
    the body already passed is all that can be checked; EC2 refuses a
    region that is not enabled at launch, and the row says so."""
    if region == acct.region:
        return
    try:
        listing = await cloudaws.account_regions(acct)
    except cloudaws.CloudError as e:
        raise HTTPException(409, str(e)) from e
    if listing["listed"] and region not in {
            r["region"] for r in listing["regions"]}:
        raise HTTPException(
            400, f"{region} is not a region enabled for this "
                 f"{_pname(acct.provider)} account")


@router.post("/provision", response_model=dict, status_code=201)
async def provision(body: ProvisionIn, request: Request,
                    project: str = Query(...),
                    provider: AnyProviderQ = None,
                    pr: Project = Depends(require_project("admin")),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Launch `count` Ghosts on the account and enrol them.

    Admin, because it starts billable infrastructure on the operator's
    account. The per-account ceiling is enforced underneath.

    Refused (409) before anything is launched if the URL does not answer
    from here: a Ghost that cannot connect cannot be fixed in place. A
    certificate this server cannot verify is returned as `warning`, not
    refused -- the Ghosts' trust store is not this server's.

    Launches on the EFFECTIVE account: the project's own, else the site's.
    With neither, 409 saying where to configure one.

    In `region` if given (else the account's default). Refused (409) when
    that region has fewer free Elastic IPs than `count` -- checked again
    by `cloudaws.provision` under the region's lock, whatever the dialog
    showed."""
    acct = await cloudaws.effective_account(session, pr.id, provider)
    if acct is None:
        raise HTTPException(409, _no_account(provider))
    scope = "site" if acct.project_id is None else "project"
    region = body.region or acct.region
    if body.region:
        _region_shape(acct.provider, region)
    server_url, explicit = effective_server_url(acct, request)
    problem = server_url_problem(server_url, explicit)
    if problem:
        raise HTTPException(409, problem)
    # The ceiling first: it is a database read, the preflight is a network
    # round trip, and a request refused either way should be refused fast.
    try:
        await cloudaws.check_ceiling(session, acct, body.count)
    except cloudaws.CloudError as e:
        raise HTTPException(400, str(e)) from e
    await _check_region(acct, region)
    problem, warning = await cloudaws.preflight_server(
        server_url, bool(acct.ghost_insecure))
    if problem:
        raise HTTPException(409, problem)
    try:
        agents = await cloudaws.provision(
            session, pr, acct, body.count, server_url=server_url,
            region=region)
    except cloudaws.CapacityError as e:
        raise HTTPException(409, str(e)) from e
    except cloudaws.CloudError as e:
        raise HTTPException(400, str(e)) from e
    ok = [a for a in agents if a.cloud_state == "running"]
    bad = [a for a in agents if a.cloud_state != "running"]
    await audit.record(
        session, "ui", "cloud.provision", user=user, project_code=pr.code,
        detail=f"provisioned {len(ok)}/{len(agents)} ghost(s) "
               f"({acct.instance_type} in {region}, {scope} account"
               + ("" if acct.provider == "aws" else f", {_pname(acct.provider)}")
               + ("" if region == acct.region or acct.provider != "aws"
                  else ", default VPC")
               + f") -> {server_url}"
               + (" (TLS verification off)" if acct.ghost_insecure else ""))
    # The provision already committed; this audit row is its own commit.
    await session.commit()
    await broker.publish("agents", action="cloud", project=pr.code)
    return {"ok": True, "launched": len(ok), "failed": len(bad),
            "region": region, "scope": scope,
            "server_url": server_url, "ghost_insecure": bool(acct.ghost_insecure),
            "warning": warning,
            "agents": [{"id": a.id, "name": a.name, "state": a.cloud_state,
                        "ip": a.outbound_ip,
                        "note": "; ".join(filter(None, [a.cloud_note,
                                                        a.cloud_setup_note])) or None,
                        "has_eip": bool(a.cloud_eip_alloc_id)}
                       for a in agents]}


async def _agent_for_cloud(session: AsyncSession, user: User, agent_id: int,
                           minimum: str) -> tuple[Agent, CloudAccount]:
    """Load a cloud Ghost and its account, checking the caller's role on the
    Ghost's project. Raises if it is not a cloud Ghost or the role is short."""
    agent = await session.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(404, "no such ghost")
    role = await effective_role(session, user, agent.project_id)
    from ..models import ROLE_ORDER
    if role is None or ROLE_ORDER[role] < ROLE_ORDER[minimum]:
        raise HTTPException(404, "no such ghost")      # don't disclose it exists
    if agent.cloud_account_id is None:
        raise HTTPException(409, "this Ghost was not provisioned by Oddjob")
    acct = await session.get(CloudAccount, agent.cloud_account_id)
    if acct is None:
        raise HTTPException(409, "the cloud account for this Ghost is gone")
    return agent, acct


@router.post("/{agent_id:int}/cycle", response_model=dict)
async def cycle(agent_id: int, user: User = Depends(get_current_user),
                session: AsyncSession = Depends(get_session)):
    """Bind a fresh public IP to this Ghost by hand. `user` on the project —
    an operator watching a target learn their address does not need admin to
    move it."""
    agent, acct = await _agent_for_cloud(session, user, agent_id, "user")
    try:
        ip = await cloudaws.cycle_ip(session, agent, acct)
    except cloudaws.CloudError as e:
        raise HTTPException(400, str(e)) from e
    pr = await session.get(Project, agent.project_id)
    await audit.record(session, "ui", "cloud.cycle_ip", user=user,
                       project_code=pr.code if pr else None,
                       detail=f"cycled {agent.name} to {ip}")
    await session.commit()
    await broker.publish("agents", action="update",
                         project=pr.code if pr else None)
    return {"ok": True, "ip": ip}


@router.post("/{agent_id:int}/terminate", response_model=dict)
async def terminate(agent_id: int, user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Terminate the instance and release its address. Admin — it destroys
    infrastructure. The agent row is marked retired, not deleted, so the
    record of what ran stays."""
    agent, acct = await _agent_for_cloud(session, user, agent_id, "admin")
    try:
        await cloudaws.terminate(session, agent, acct)
    except cloudaws.CloudError as e:
        raise HTTPException(400, str(e)) from e
    agent.retired_at = datetime.now(UTC)
    agent.retired_reason = "cloud instance terminated"
    if agent.status != "disabled":
        agent.status = "disabled"
    # A person stopped this Ghost, so its work is closed as a kill's is.
    from .agents import release_held
    await release_held(session, agent,
                       f"{agent.name}'s instance was terminated while it was "
                       "running this", requeue=False)
    pr = await session.get(Project, agent.project_id)
    await audit.record(session, "ui", "cloud.terminate", user=user,
                       project_code=pr.code if pr else None,
                       detail=f"terminated {agent.name}")
    await session.commit()
    await broker.publish("agents", action="update",
                         project=pr.code if pr else None)
    return {"ok": True}


# ================================================================ the site account
@site_router.get("", response_model=CloudAccountOut | None)
async def get_site_account(request: Request,
                           provider: ProviderQ = "aws",
                           _: User = Depends(require_site_admin),
                           session: AsyncSession = Depends(get_session)):
    """The site-wide account, or null. `live_instances` counts every
    project's Ghosts on it -- that is what its ceiling limits."""
    acct = await cloudaws.site_account(session, provider)
    if acct is None:
        return None
    return _out(acct, await _live_count(session, acct.id), request)


@site_router.put("", response_model=CloudAccountOut)
async def set_site_account(body: CloudAccountIn, request: Request,
                           provider: ProviderQ = "aws",
                           user: User = Depends(require_site_admin),
                           session: AsyncSession = Depends(get_session)):
    """Create or update the site account: what every project without an
    account of its own provisions on. Same rules as a project's."""
    acct = await cloudaws.site_account(session, provider)
    new = acct is None
    if acct is None:
        acct = CloudAccount(project_id=None, provider=provider)
    else:
        await _refuse_move(session, acct, body)
    before = _settings(acct)
    _apply(acct, body)
    if new:
        session.add(acct)
    ended = _settings(acct) != before and _end_wait(acct, request)
    await audit.record(session, "ui", "cloud.site_account", user=user,
                       detail=_set_detail(acct, "site"))
    await session.commit()
    await session.refresh(acct)
    await broker.publish("agents", action="cloud")
    if ended:
        from .. import autoscale
        autoscale.wake()
    return _out(acct, await _live_count(session, acct.id), request)


@site_router.delete("", status_code=204)
async def delete_site_account(provider: ProviderQ = "aws",
                              user: User = Depends(require_site_admin),
                              session: AsyncSession = Depends(get_session)):
    """Forget the site account. Projects without their own then have none;
    instances already launched on it keep running and billing, unreachable
    by Oddjob -- terminate them first."""
    acct = await cloudaws.site_account(session, provider)
    if acct is None:
        return
    await audit.record(session, "ui", "cloud.site_account.delete", user=user,
                       detail=f"removed the site {_pname(provider)} account")
    await session.delete(acct)
    await session.commit()
    await broker.publish("agents", action="cloud")


@site_router.post("/test", response_model=dict)
async def test_site_access(request: Request, body: CloudTestIn | None = None,
                           provider: ProviderQ = "aws",
                           user: User = Depends(require_site_admin),
                           session: AsyncSession = Depends(get_session)):
    """The access test against the site account (or typed, unsaved values).
    Same answer shape as the project test; never returns the secret."""
    acct = await cloudaws.site_account(session, provider)
    body = body or CloudTestIn()
    res = await _test(session, request, acct, body, provider)
    ended = _tested_stored(acct, body, res) and _end_wait(acct, request)
    await audit.record(session, "ui", "cloud.site_test", user=user,
                       detail=_test_detail(res))
    await session.commit()
    if ended:
        from .. import autoscale
        autoscale.wake()
        await broker.publish("agents", action="cloud")
    return res
