"""Provision, cycle and tear down Ghosts on AWS EC2.

A Ghost goes on infrastructure the operator controls. When a target starts
blocking the address one is calling from, two things help: a fresh public IP
on the same instance, and more instances to spread the work across. Both want
the operator's cloud account, and this is the half of Oddjob that reaches into
it — the ONLY half, by the decision recorded on `CloudAccount`: the keys live
here, the Ghosts never hold them, so a Ghost compromised on a client's estate
leaks no route into the operator's cloud.

The split in this file is deliberate. `AwsFleet` is the sync, boto3-shaped
mechanics — launch an instance, move an Elastic IP, terminate — and nothing
else; it holds no database session and makes no policy decision. The async
functions below orchestrate: they mint the agent rows, call the fleet in a
worker thread (boto3 is synchronous and must not block the event loop), and
write down what happened. Tests inject a fake fleet and exercise the
orchestration without an AWS account; the thin boto3 layer is the only part
that cannot be unit-tested, and it is kept thin for exactly that reason.
"""
from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from . import cloudcrypto
from .models import Agent, CloudAccount, Project
from .security import new_agent_key

#: How long a provisioned Ghost's enrolment token stays good. Longer than the
#: hand-deploy default: a cold instance has to boot, install Docker and pull
#: the image before it can enrol, which is minutes, and a token that expired
#: mid-pull would strand an instance that is otherwise fine.
PROVISION_ENROLL_TTL = timedelta(hours=2)

#: The SSM public parameter for the current Amazon Linux 2023 x86-64 image,
#: used when the account pins no AMI. Resolved at launch so an engagement gets
#: the patched image, not whatever was current when the account was set up.
AL2023_SSM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


class CloudError(Exception):
    """A provider call failed, or the account is not usable. The message is
    safe to show an operator -- it names the operation, never the secret."""


def build_user_data(server_url: str, enroll_token: str, agent_name: str,
                    image: str) -> str:
    """The cloud-init script that turns a bare instance into a Ghost.

    Installs Docker and runs the Ghost container exactly as the deploy docs
    do by hand: host networking so a callback can be caught, every capability
    dropped but the three a scanner needs, and the enrolment token passed in
    so it claims its identity on first boot.

    The token lands in instance user-data, which anything on the box can read
    through the metadata service. That is a real exposure and a bounded one:
    the token is single-use, good for two hours, and buys one identity on one
    engagement -- and IMDSv2 is required on the instance (see `launch`) so a
    stray SSRF on the Ghost cannot reach it without a signed PUT first.
    """
    # The agent name is ours (unique_agent_name) and the token is base64url;
    # neither can carry a shell metacharacter, but they are still single-
    # quoted so a future caller passing something richer cannot break out.
    return f"""#!/bin/bash
set -euxo pipefail
if command -v dnf >/dev/null 2>&1; then dnf install -y docker; else yum install -y docker; fi
systemctl enable --now docker
docker run -d --name ghost --restart unless-stopped \\
  --network host \\
  --cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN --cap-add=NET_BIND_SERVICE \\
  -e GHOST_SERVER='{server_url}' \\
  -e GHOST_ENROLL_TOKEN='{enroll_token}' \\
  -v ghost-state:/var/lib/ghost/work \\
  '{image}' \\
  run --name '{agent_name}' --workdir /var/lib/ghost/work
"""


class AwsFleet:
    """boto3-backed EC2 mechanics for one account. Synchronous; call from a
    worker thread. Each method does one provider action and returns plain
    data, so the orchestration above can be tested against a fake of this."""

    def __init__(self, access_key_id: str, secret_key: str, region: str):
        import boto3  # lazy: unit tests inject a fake and never import it
        self._ec2 = boto3.client(
            "ec2", region_name=region,
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_key)
        self._ssm = boto3.client(
            "ssm", region_name=region,
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_key)
        self.region = region

    def resolve_ami(self) -> str:
        return self._ssm.get_parameter(Name=AL2023_SSM)["Parameter"]["Value"]

    def launch(self, *, ami: str, instance_type: str, user_data: str,
               name: str, subnet_id: str | None, security_group_id: str | None,
               key_name: str | None) -> str:
        """Run one instance, return its instance id. IMDSv2 required."""
        kw: dict = {
            "ImageId": ami, "InstanceType": instance_type,
            "MinCount": 1, "MaxCount": 1, "UserData": user_data,
            "MetadataOptions": {"HttpTokens": "required",
                                "HttpEndpoint": "enabled"},
            "TagSpecifications": [{
                "ResourceType": "instance",
                "Tags": [{"Key": "Name", "Value": name},
                         {"Key": "oddjob", "Value": "ghost"}]}],
        }
        if subnet_id:
            kw["SubnetId"] = subnet_id
        if security_group_id:
            kw["SecurityGroupIds"] = [security_group_id]
        if key_name:
            kw["KeyName"] = key_name
        r = self._ec2.run_instances(**kw)
        return r["Instances"][0]["InstanceId"]

    def allocate_and_associate(self, instance_id: str) -> tuple[str, str]:
        """Allocate a fresh Elastic IP and bind it. -> (allocation_id, ip)."""
        a = self._ec2.allocate_address(Domain="vpc")
        alloc, ip = a["AllocationId"], a["PublicIp"]
        try:
            self._ec2.associate_address(
                InstanceId=instance_id, AllocationId=alloc,
                AllowReassociation=True)
        except Exception:
            # Don't strand a paid-for address if the bind failed.
            self._safe_release(alloc)
            raise
        return alloc, ip

    def reassociate(self, instance_id: str,
                    old_alloc: str | None) -> tuple[str, str]:
        """Move the instance onto a BRAND-NEW address, freeing the old one.
        This is the IP cycle: a new allocation, bound with reassociation, and
        the burned address released. -> (new allocation_id, new ip)."""
        alloc, ip = self.allocate_and_associate(instance_id)
        if old_alloc and old_alloc != alloc:
            self._safe_release(old_alloc)
        return alloc, ip

    def terminate(self, instance_id: str, alloc: str | None) -> None:
        self._ec2.terminate_instances(InstanceIds=[instance_id])
        if alloc:
            self._safe_release(alloc)

    def _safe_release(self, alloc: str) -> None:
        try:
            self._ec2.release_address(AllocationId=alloc)
        except Exception:
            pass


def fleet_for(account: CloudAccount) -> AwsFleet:
    """Build a live fleet from an account, decrypting its secret. Raises
    CloudError if the secret cannot be opened under the current server key."""
    secret = cloudcrypto.open_secret(account.secret_key_sealed)
    if not account.access_key_id or not secret:
        raise CloudError(
            "this cloud account has no usable secret key — set it again "
            "(a stored one cannot be opened if ODDJOB_SECRET changed)")
    return AwsFleet(account.access_key_id, secret, account.region)


def _mint_token() -> tuple[str, dict]:
    """A fresh enrolment token and the key-hash fields a new Agent needs."""
    _, cb_hash = new_agent_key()
    _, ci_hash = new_agent_key()
    tok_raw, tok_hash = new_agent_key()
    return tok_raw, {
        "callback_key_hash": cb_hash, "call_in_key_hash": ci_hash,
        "enroll_token_hash": tok_hash,
        "enroll_expires_at": datetime.now(UTC) + PROVISION_ENROLL_TTL,
    }


async def provision(session: AsyncSession, pr: Project, account: CloudAccount,
                    count: int, *, server_url: str,
                    fleet: AwsFleet | None = None) -> list[Agent]:
    """Launch `count` Ghosts and record them. Returns the new agent rows.

    Each instance gets its own agent row and enrolment token up front, so the
    Ghost that boots finds the row waiting and claims it. A launch that fails
    leaves the row marked `error` rather than deleting it: the operator needs
    to see that a provision was attempted and why it did not arrive, not a
    silent short count.
    """
    from .routers.agents import unique_agent_name

    if count < 1:
        raise CloudError("count must be at least 1")
    running = await _running_count(session, account.id)
    if running + count > account.max_instances:
        raise CloudError(
            f"would exceed the account's ceiling of {account.max_instances} "
            f"instances ({running} already running); raise it or provision fewer")

    fleet = fleet or await asyncio.to_thread(fleet_for, account)
    ami = account.ami_id or await asyncio.to_thread(fleet.resolve_ami)

    created: list[Agent] = []
    for _ in range(count):
        tok_raw, keys = _mint_token()
        name = unique_agent_name(f"{pr.code.lower()}-cloud")
        agent = Agent(
            project_id=pr.id, name=name, connection_mode="callback",
            target_os="linux", status="offline",
            cloud_account_id=account.id, cloud_region=account.region,
            cloud_state="provisioning", **keys)
        session.add(agent)
        await session.flush()        # for a stable name; id not needed by AWS

        user_data = build_user_data(server_url, tok_raw, name,
                                    account.ghost_image)
        try:
            iid = await asyncio.to_thread(
                fleet.launch, ami=ami, instance_type=account.instance_type,
                user_data=user_data, name=name, subnet_id=account.subnet_id,
                security_group_id=account.security_group_id,
                key_name=account.key_name)
            alloc, ip = await asyncio.to_thread(
                fleet.allocate_and_associate, iid)
            agent.cloud_instance_id = iid
            agent.cloud_eip_alloc_id = alloc
            agent.outbound_ip = ip
            agent.outbound_ip_source = "cloud-provision"
            agent.cloud_state = "running"
            agent.cloud_note = None
            # Start the rotation clock at provision, so the first
            # scheduled rotation is a full interval away rather than
            # immediate on the next sweep.
            agent.cloud_ip_cycled_at = datetime.now(UTC)
        except Exception as e:       # noqa: BLE001 — provider errors are opaque
            agent.cloud_state = "error"
            agent.cloud_note = f"launch failed: {e}"[:500]
        created.append(agent)

    await session.commit()
    for a in created:
        await session.refresh(a)
    return created


async def cycle_ip(session: AsyncSession, agent: Agent, account: CloudAccount,
                   *, fleet: AwsFleet | None = None) -> str:
    """Bind a fresh public IP to this Ghost's instance, in place. Returns the
    new address. The instance keeps running, so a scan mid-flight survives the
    swap — the point of reassociation over a stop/start."""
    if not agent.cloud_instance_id:
        raise CloudError("this Ghost is not on a cloud instance Oddjob manages")
    fleet = fleet or await asyncio.to_thread(fleet_for, account)
    agent.cloud_state = "cycling"
    await session.commit()
    try:
        alloc, ip = await asyncio.to_thread(
            fleet.reassociate, agent.cloud_instance_id, agent.cloud_eip_alloc_id)
    except Exception as e:           # noqa: BLE001
        agent.cloud_state = "error"
        agent.cloud_note = f"ip cycle failed: {e}"[:500]
        await session.commit()
        raise CloudError(f"could not cycle the IP: {e}") from e
    agent.cloud_eip_alloc_id = alloc
    agent.outbound_ip = ip
    agent.outbound_ip_source = "cloud-cycle"
    agent.cloud_state = "running"
    agent.cloud_note = None
    agent.cloud_ip_cycled_at = datetime.now(UTC)
    agent.cloud_ip_cycles = (agent.cloud_ip_cycles or 0) + 1
    await session.commit()
    return ip


async def terminate(session: AsyncSession, agent: Agent, account: CloudAccount,
                    *, fleet: AwsFleet | None = None) -> None:
    """Terminate the instance and release its address. The agent row is left
    for the caller to retire — this only deals with the cloud side."""
    if not agent.cloud_instance_id:
        return
    fleet = fleet or await asyncio.to_thread(fleet_for, account)
    agent.cloud_state = "terminating"
    await session.commit()
    try:
        await asyncio.to_thread(
            fleet.terminate, agent.cloud_instance_id, agent.cloud_eip_alloc_id)
    except Exception as e:           # noqa: BLE001
        agent.cloud_state = "error"
        agent.cloud_note = f"terminate failed: {e}"[:500]
        await session.commit()
        raise CloudError(f"could not terminate the instance: {e}") from e
    agent.cloud_state = "terminated"
    agent.cloud_eip_alloc_id = None
    await session.commit()


async def _running_count(session: AsyncSession, account_id: int) -> int:
    from sqlalchemy import func, select
    n = await session.scalar(
        select(func.count()).select_from(Agent).where(
            Agent.cloud_account_id == account_id,
            Agent.cloud_state.in_(("provisioning", "running", "cycling"))))
    return int(n or 0)
