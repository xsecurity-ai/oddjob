"""Cloud accounts and the Ghosts provisioned from them.

Everything that reaches the operator's cloud lives behind this router: set the
credentials once (admin, because a key here spends money and opens the
operator's account), then provision, cycle an address, or tear an instance
down. The secret access key is written sealed and NEVER returned — a GET says
only whether one is on file.
"""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, cloudaws, cloudcrypto
from ..db import get_session
from ..events import broker
from ..models import Agent, CloudAccount, Project, User
from ..security import effective_role, get_current_user, require_project

router = APIRouter(prefix="/api/ghosts/cloud", tags=["ghosts"])


class CloudAccountIn(BaseModel):
    access_key_id: str | None = None
    #: Write-only. Omit to leave the stored secret untouched; send a value to
    #: replace it. Never comes back out.
    secret_key: str | None = None
    region: str = "us-east-1"
    instance_type: str = "t3.small"
    ami_id: str | None = None
    subnet_id: str | None = None
    security_group_id: str | None = None
    key_name: str | None = None
    ghost_image: str = "cr0n1cx/ghost:develop"
    server_url: str | None = None
    max_instances: int = Field(default=10, ge=1, le=100)
    #: Minutes between automatic IP rotations of each running Ghost; 0
    #: turns scheduled rotation off (an on-demand cycle on a block still
    #: works). Default 10.
    rotate_minutes: int = Field(default=10, ge=0, le=1440)


class CloudAccountOut(BaseModel):
    provider: str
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
    max_instances: int
    rotate_minutes: int
    #: How many Ghosts this account currently has launched.
    live_instances: int


class CloudTestIn(BaseModel):
    """Optional unsaved values to test. Any left out come from the stored
    account; with no secret here the stored (sealed) one is used."""
    access_key_id: str | None = None
    secret_key: str | None = None
    region: str | None = None


class ProvisionIn(BaseModel):
    count: int = Field(ge=1, le=50)


def _out(acct: CloudAccount, live: int) -> CloudAccountOut:
    return CloudAccountOut(
        provider=acct.provider, access_key_id=acct.access_key_id,
        secret_set=cloudcrypto.open_secret(acct.secret_key_sealed) is not None,
        region=acct.region, instance_type=acct.instance_type,
        ami_id=acct.ami_id, subnet_id=acct.subnet_id,
        security_group_id=acct.security_group_id, key_name=acct.key_name,
        ghost_image=acct.ghost_image, server_url=acct.server_url,
        max_instances=acct.max_instances, rotate_minutes=acct.rotate_minutes,
        live_instances=live)


async def _get_account(session: AsyncSession, project_id: int) -> CloudAccount | None:
    return (await session.execute(
        select(CloudAccount).where(
            CloudAccount.project_id == project_id))).scalar_one_or_none()


async def _live_count(session: AsyncSession, account_id: int) -> int:
    from sqlalchemy import func
    n = await session.scalar(
        select(func.count()).select_from(Agent).where(
            Agent.cloud_account_id == account_id,
            Agent.cloud_state.in_(("provisioning", "running", "cycling"))))
    return int(n or 0)


@router.get("", response_model=CloudAccountOut | None)
async def get_account(project: str = Query(...),
                      pr: Project = Depends(require_project("admin")),
                      session: AsyncSession = Depends(get_session)):
    """The cloud account for this engagement, or null if none is set."""
    acct = await _get_account(session, pr.id)
    if acct is None:
        return None
    return _out(acct, await _live_count(session, acct.id))


@router.put("", response_model=CloudAccountOut)
async def set_account(body: CloudAccountIn, request: Request,
                      project: str = Query(...),
                      pr: Project = Depends(require_project("admin")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Create or update the account. The secret is sealed on the way in and
    only replaced when a new one is sent."""
    acct = await _get_account(session, pr.id)
    if acct is None:
        acct = CloudAccount(project_id=pr.id, provider="aws")
        session.add(acct)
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
    acct.server_url = body.server_url or None
    acct.max_instances = body.max_instances
    acct.rotate_minutes = body.rotate_minutes
    # The access key id is an identifier; it is safe (and useful) in the log.
    # The secret never is, and is not touched here.
    await audit.record(session, "ui", "cloud.account", user=user,
                       project_code=pr.code,
                       detail=f"set AWS account {acct.access_key_id or '(no id)'} "
                              f"region={acct.region}")
    await session.commit()
    await session.refresh(acct)
    await broker.publish("agents", action="cloud", project=pr.code)
    return _out(acct, await _live_count(session, acct.id))


@router.delete("", status_code=204)
async def delete_account(project: str = Query(...),
                         pr: Project = Depends(require_project("admin")),
                         user: User = Depends(get_current_user),
                         session: AsyncSession = Depends(get_session)):
    """Forget the account's credentials. Instances already launched keep
    running — terminate them first, or they are left billing on an account
    Oddjob can no longer reach."""
    acct = await _get_account(session, pr.id)
    if acct is None:
        return
    await audit.record(session, "ui", "cloud.account.delete", user=user,
                       project_code=pr.code, detail="removed the AWS account")
    await session.delete(acct)
    await session.commit()
    await broker.publish("agents", action="cloud", project=pr.code)


@router.post("/test", response_model=dict)
async def test_access(body: CloudTestIn | None = None,
                      project: str = Query(...),
                      pr: Project = Depends(require_project("admin")),
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Check credentials with sts:GetCallerIdentity -- the stored ones, or
    values typed into the form and not saved yet. Admin, like the account
    itself: it exercises the operator's key. Answers 200 either way; `ok`
    says whether AWS accepted the key. Never returns the secret."""
    body = body or CloudTestIn()
    acct = await _get_account(session, pr.id)
    akid = (body.access_key_id or "").strip() or (acct.access_key_id if acct else None)
    secret = (body.secret_key or "").strip() or (
        cloudcrypto.open_secret(acct.secret_key_sealed) if acct else None)
    region = (body.region or "").strip() or (acct.region if acct else "us-east-1")
    if not akid or not secret:
        raise HTTPException(
            409, "no access key and secret to test -- enter them, or save an "
                 "account first (a stored secret cannot be opened if "
                 "ODDJOB_SECRET changed)")
    res = await asyncio.to_thread(cloudaws.check_access, akid, secret, region)
    await audit.record(
        session, "ui", "cloud.test", user=user, project_code=pr.code,
        detail=(f"tested AWS key {akid} in {region}: "
                + (f"ok, account {res.get('account')}" if res.get("ok")
                   else f"refused ({res.get('error_code')})")))
    await session.commit()
    return res


@router.post("/provision", response_model=dict, status_code=201)
async def provision(body: ProvisionIn, request: Request,
                    project: str = Query(...),
                    pr: Project = Depends(require_project("admin")),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Launch `count` Ghosts on the account and enrol them.

    Admin, because it starts billable infrastructure on the operator's
    account. The per-account ceiling is enforced underneath."""
    acct = await _get_account(session, pr.id)
    if acct is None:
        raise HTTPException(409, "set a cloud account for this project first")
    server_url = acct.server_url or str(request.base_url).rstrip("/")
    try:
        agents = await cloudaws.provision(
            session, pr, acct, body.count, server_url=server_url)
    except cloudaws.CloudError as e:
        raise HTTPException(400, str(e)) from e
    ok = [a for a in agents if a.cloud_state == "running"]
    bad = [a for a in agents if a.cloud_state != "running"]
    await audit.record(
        session, "ui", "cloud.provision", user=user, project_code=pr.code,
        detail=f"provisioned {len(ok)}/{len(agents)} ghost(s) "
               f"({acct.instance_type} in {acct.region})")
    # The provision already committed; this audit row is its own commit.
    await session.commit()
    await broker.publish("agents", action="cloud", project=pr.code)
    return {"ok": True, "launched": len(ok), "failed": len(bad),
            "agents": [{"id": a.id, "name": a.name, "state": a.cloud_state,
                        "ip": a.outbound_ip, "note": a.cloud_note}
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
    pr = await session.get(Project, agent.project_id)
    await audit.record(session, "ui", "cloud.terminate", user=user,
                       project_code=pr.code if pr else None,
                       detail=f"terminated {agent.name}")
    await session.commit()
    await broker.publish("agents", action="update",
                         project=pr.code if pr else None)
    return {"ok": True}
