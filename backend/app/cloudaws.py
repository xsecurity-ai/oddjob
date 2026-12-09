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
import logging
import ssl
import time
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from . import cloudcrypto
from .models import Agent, CloudAccount, Project
from .security import new_agent_key

log = logging.getLogger(__name__)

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
                    image: str, insecure: bool = False) -> str:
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

    `insecure` appends `--insecure` to the `run` line (it is a flag of that
    subcommand's FlagSet, so it goes after `run`). The flag rather than
    GHOST_INSECURE because every Ghost image ever published understands the
    flag; an operator pinned to an older image would have the env var
    silently ignored and be back to a Ghost that never connects.
    """
    # The agent name is ours (unique_agent_name) and the token is base64url;
    # neither can carry a shell metacharacter, but they are still single-
    # quoted so a future caller passing something richer cannot break out.
    extra = " --insecure" if insecure else ""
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
  run --name '{agent_name}' --workdir /var/lib/ghost/work{extra}
"""


#: Where `probe_server` knocks. Not a public health check -- there is none
#: -- but any HTTP answer at all, a 401 included, proves the scheme, port,
#: name and (when verified) certificate a Ghost would use all work.
PROBE_PATH = "/api/health/site"
PROBE_TIMEOUT = 3.0


def _cert_failure(e: BaseException) -> bool:
    """Whether this transport error is a certificate that did not verify
    (as opposed to a refused connection, a timeout, a bad name)."""
    seen: BaseException | None = e
    for _ in range(6):
        if seen is None:
            break
        if isinstance(seen, ssl.SSLCertVerificationError) or \
                "CERTIFICATE_VERIFY_FAILED" in str(seen):
            return True
        seen = seen.__cause__ or seen.__context__
    return False


async def probe_server(url: str, insecure: bool) -> dict:
    """Can this server reach `url` the way a provisioned Ghost would?

    `server_reachable` / `server_error` / `server_status` answer that, with
    TLS verified unless `insecure` (the Ghost's own setting). For https,
    `cert_verifies` says whether the certificate passes verification: True,
    False, or None when it could not be determined (nothing answered). That
    is what suggests turning `ghost_insecure` on, or off again."""
    target = url.rstrip("/") + PROBE_PATH

    async def get(verify: bool) -> int:
        async with httpx.AsyncClient(timeout=PROBE_TIMEOUT, verify=verify,
                                     follow_redirects=False) as c:
            return (await c.get(target)).status_code

    out: dict = {"server_reachable": False, "server_error": None}
    https = url.lower().startswith("https://")
    try:
        out.update(server_reachable=True, server_status=await get(not insecure))
    except httpx.HTTPError as e:
        out["server_error"] = (f"{type(e).__name__}: {e}" if str(e)
                               else type(e).__name__)[:300]
        if https and not insecure:
            out["cert_verifies"] = False if _cert_failure(e) else None
        return out
    if https:
        if not insecure:
            out["cert_verifies"] = True
        else:
            try:
                await get(True)
                out["cert_verifies"] = True
            except httpx.HTTPError as e:
                out["cert_verifies"] = False if _cert_failure(e) else None
    return out


#: How long `wait_running` waits for a launched instance to leave `pending`:
#: 36 polls, 5 s apart, three minutes. A t3 normally gets there in under 30 s;
#: one that has not after three minutes is not going to, and is terminated
#: rather than left billing with no Ghost on it.
RUNNING_WAIT = {"Delay": 5, "MaxAttempts": 36}

#: Release attempts for an Elastic IP, and the first pause between them
#: (doubled each time: 1+2+4+8 = 15 s in all). EC2 is eventually
#: consistent: an address just disassociated -- by us, by AllowReassociation,
#: or by a terminating instance -- can still read as in use for seconds.
RELEASE_TRIES = 5
RELEASE_BACKOFF = 1.0

#: AssociateAddress attempts while EC2 still reports the instance pending
#: (1+2+4 s between them), and the codes that mean exactly that.
ASSOCIATE_TRIES = 4
NOT_YET_RUNNING = frozenset({"InvalidInstanceID", "IncorrectInstanceState"})

#: The tag every Elastic IP and instance Oddjob creates carries. The sweep
#: only ever releases an address that has it.
OWNER_TAG = ("oddjob", "ghost")


def _err_code(e: BaseException) -> str:
    """The EC2 error code of a botocore ClientError (or a fake shaped like
    one), else the exception's class name."""
    resp = getattr(e, "response", None)
    if isinstance(resp, dict):
        code = (resp.get("Error") or {}).get("Code")
        if code:
            return str(code)
    return type(e).__name__


def _gone(e: BaseException) -> bool:
    """The address (or association) no longer exists -- someone, possibly
    an earlier attempt of ours, already did what we were about to."""
    return _err_code(e).endswith(".NotFound")


class AwsFleet:
    """boto3-backed EC2 mechanics for one account and region. Synchronous;
    call from a worker thread. Each method does one provider job and returns
    plain data, so the orchestration below can be tested against it with a
    fake EC2 client in place of boto3's (`ec2=`, `ssm=`, `sleep=`)."""

    def __init__(self, access_key_id: str = "", secret_key: str = "",
                 region: str = "us-east-1", *, ec2=None, ssm=None,
                 sleep=None):
        if ec2 is None:
            import boto3  # lazy: unit tests inject a fake and never import it
            ec2 = boto3.client(
                "ec2", region_name=region,
                aws_access_key_id=access_key_id,
                aws_secret_access_key=secret_key)
            ssm = boto3.client(
                "ssm", region_name=region,
                aws_access_key_id=access_key_id,
                aws_secret_access_key=secret_key)
        self._ec2 = ec2
        self._ssm = ssm
        self._sleep = sleep or time.sleep
        self.region = region

    def resolve_ami(self) -> str:
        return self._ssm.get_parameter(Name=AL2023_SSM)["Parameter"]["Value"]

    def launch(self, *, ami: str, instance_type: str, user_data: str,
               name: str, subnet_id: str | None, security_group_id: str | None,
               key_name: str | None) -> str:
        """Run one instance, return its instance id. IMDSv2 required.

        The instance comes back `pending`; call `wait_running` before
        anything that needs it running (an address association does)."""
        kw: dict = {
            "ImageId": ami, "InstanceType": instance_type,
            "MinCount": 1, "MaxCount": 1, "UserData": user_data,
            "MetadataOptions": {"HttpTokens": "required",
                                "HttpEndpoint": "enabled"},
            "TagSpecifications": [{
                "ResourceType": "instance",
                "Tags": [{"Key": "Name", "Value": name},
                         {"Key": OWNER_TAG[0], "Value": OWNER_TAG[1]}]}],
        }
        if subnet_id:
            kw["SubnetId"] = subnet_id
        if security_group_id:
            kw["SecurityGroupIds"] = [security_group_id]
        if key_name:
            kw["KeyName"] = key_name
        r = self._ec2.run_instances(**kw)
        return r["Instances"][0]["InstanceId"]

    def wait_running(self, instance_id: str) -> None:
        """Block (this worker thread, never the event loop) until the
        instance is `running`, at most RUNNING_WAIT. AssociateAddress on a
        `pending` instance fails with IncorrectInstanceState, so this has to
        come between launch and the address. Raises on timeout, or as soon as
        the instance lands somewhere it cannot come back from (terminated)."""
        self._ec2.get_waiter("instance_running").wait(
            InstanceIds=[instance_id], WaiterConfig=dict(RUNNING_WAIT))

    def allocate_and_associate(self, instance_id: str, *,
                               agent_id: int | None = None,
                               name: str | None = None) -> tuple[str, str]:
        """Allocate a fresh, tagged Elastic IP and bind it. The instance must
        be running. -> (allocation_id, ip).

        Tagged at allocation, in the same call, so there is no moment when
        an address of ours exists untagged: the sweep finds anything that
        slips through below by that tag, and the allocation time lets it
        leave alone an address a provision is still in the middle of
        binding."""
        tags = [{"Key": OWNER_TAG[0], "Value": OWNER_TAG[1]},
                {"Key": "oddjob:allocated",
                 "Value": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}]
        if agent_id is not None:
            tags.append({"Key": "oddjob:agent-id", "Value": str(agent_id)})
        if name:
            tags.append({"Key": "Name", "Value": name})
        a = self._ec2.allocate_address(
            Domain="vpc",
            TagSpecifications=[{"ResourceType": "elastic-ip", "Tags": tags}])
        alloc, ip = a["AllocationId"], a["PublicIp"]
        try:
            self._associate(instance_id, alloc)
        except Exception:
            # Don't strand a paid-for address if the bind failed. If even
            # the release fails it is tagged and unassociated, which is
            # exactly what the sweep collects.
            self.release(alloc)
            raise
        return alloc, ip

    def _associate(self, instance_id: str, alloc: str) -> None:
        """AssociateAddress, retried briefly while EC2 still calls the
        instance pending. The waiter reads DescribeInstances; association
        is checked by a different part of EC2 that can lag it by seconds.
        On a real run EC2 answered `InvalidInstanceID` ("The pending
        instance ... is not in a valid state for this operation"), not the
        documented IncorrectInstanceState, so both are treated as "not yet"."""
        delay = RELEASE_BACKOFF
        for attempt in range(ASSOCIATE_TRIES):
            try:
                self._ec2.associate_address(
                    InstanceId=instance_id, AllocationId=alloc,
                    AllowReassociation=True)
                return
            except Exception as e:
                if (_err_code(e) not in NOT_YET_RUNNING
                        or attempt + 1 == ASSOCIATE_TRIES):
                    raise
            self._sleep(delay)
            delay *= 2

    def reassociate(self, instance_id: str, old_alloc: str | None, *,
                    agent_id: int | None = None, name: str | None = None,
                    ) -> tuple[str, str, str | None]:
        """Move the instance onto a BRAND-NEW address, freeing the old one.
        This is the IP cycle: a new allocation, bound with reassociation, and
        the burned address released.
        -> (new allocation_id, new ip, old allocation id if it could NOT be
        released, else None)."""
        alloc, ip = self.allocate_and_associate(
            instance_id, agent_id=agent_id, name=name)
        leaked = None
        if old_alloc and old_alloc != alloc and not self.release(old_alloc):
            leaked = old_alloc
        return alloc, ip, leaked

    def terminate(self, instance_id: str, alloc: str | None) -> str | None:
        """Terminate the instance, then detach and release its address.
        -> the allocation id if the address could NOT be released, else None.

        Terminate first: if EC2 refuses it, nothing has changed and the Ghost
        still has its address. Then disassociate explicitly -- a shutting-down
        instance holds its Elastic IP until it is fully terminated, and a
        release before that fails InUse -- and release with a bounded retry."""
        self._ec2.terminate_instances(InstanceIds=[instance_id])
        if not alloc:
            return None
        return None if self.release(alloc) else alloc

    def terminate_instance(self, instance_id: str) -> None:
        """Terminate an instance that has no address yet (a launch that never
        reached `running`)."""
        self._ec2.terminate_instances(InstanceIds=[instance_id])

    def describe(self, alloc: str) -> dict | None:
        """The address as EC2 sees it now, or None if it no longer exists."""
        try:
            r = self._ec2.describe_addresses(AllocationIds=[alloc])
        except Exception as e:
            if _gone(e):
                return None
            raise
        addrs = r.get("Addresses") or []
        return addrs[0] if addrs else None

    def disassociate(self, alloc: str) -> None:
        """Detach the address from whatever it is bound to, if anything.
        The association id is looked up rather than remembered: it changes
        on every association and is only meaningful while it lasts."""
        a = self.describe(alloc)
        assoc = (a or {}).get("AssociationId")
        if not assoc:
            return
        try:
            self._ec2.disassociate_address(AssociationId=assoc)
        except Exception as e:
            if not _gone(e):
                raise

    def release(self, alloc: str) -> bool:
        """Release an Elastic IP, detaching it first if it is still bound.
        True once it is gone (including if it already was); False if it is
        still allocated after RELEASE_TRIES -- logged, and the caller records
        it, because an address left allocated is billed by the hour and
        nobody will see it in the console unless they go looking."""
        delay = RELEASE_BACKOFF
        last: BaseException | None = None
        for attempt in range(RELEASE_TRIES):
            try:
                # Look first rather than release-and-see: a bound address
                # cannot be released, and saying why up front saves a
                # round trip on the common terminate path.
                self.disassociate(alloc)
                self._ec2.release_address(AllocationId=alloc)
                return True
            except Exception as e:
                if _gone(e):
                    return True
                last = e
            if attempt + 1 < RELEASE_TRIES:
                self._sleep(delay)
                delay *= 2
        log.warning("could not release Elastic IP %s in %s after %d tries: %s",
                    alloc, self.region, RELEASE_TRIES, last)
        return False

    def ghost_addresses(self) -> list[dict]:
        """Every Elastic IP in this region tagged as Oddjob's. The tag is
        filtered on server-side AND checked again here: an address without
        it is never returned, so never a candidate for release."""
        r = self._ec2.describe_addresses(Filters=[
            {"Name": f"tag:{OWNER_TAG[0]}", "Values": [OWNER_TAG[1]]}])
        out = []
        for a in r.get("Addresses") or []:
            tags = {t.get("Key"): t.get("Value") for t in a.get("Tags") or []}
            if tags.get(OWNER_TAG[0]) == OWNER_TAG[1] and a.get("AllocationId"):
                out.append({**a, "TagMap": tags})
        return out


def fleet_for(account: CloudAccount, region: str | None = None) -> AwsFleet:
    """Build a live fleet from an account, decrypting its secret. `region`
    overrides the account's: an instance stays in the region it was launched
    in even if the account's default has moved since. Raises CloudError if
    the secret cannot be opened under the current server key."""
    secret = cloudcrypto.open_secret(account.secret_key_sealed)
    if not account.access_key_id or not secret:
        raise CloudError(
            "this cloud account has no usable secret key — set it again "
            "(a stored one cannot be opened if ODDJOB_SECRET changed)")
    return AwsFleet(account.access_key_id, secret, region or account.region)


#: The Service Quotas code for "EC2-VPC Elastic IPs" (per region).
EIP_QUOTA_CODE = "L-0263D0A3"


def aws_client(service: str, access_key_id: str, secret_key: str, region: str):
    """A boto3 client for the access check: short timeouts and one retry,
    because an operator is waiting on a button and a wrong key should say
    so in seconds, not after boto3's default back-off. Tests replace this
    module attribute with a fake factory."""
    import boto3
    from botocore.config import Config
    return boto3.client(
        service, region_name=region,
        aws_access_key_id=access_key_id, aws_secret_access_key=secret_key,
        config=Config(connect_timeout=5, read_timeout=5,
                      retries={"total_max_attempts": 2, "mode": "standard"}))


def _denied(e: BaseException) -> bool:
    c = _err_code(e)
    return ("AccessDenied" in c or c in ("UnauthorizedOperation",
                                         "AuthFailure"))


def check_access(access_key_id: str, secret_key: str, region: str) -> dict:
    """Who these credentials are (sts:GetCallerIdentity, which needs no IAM
    permission and so tests the key alone), and -- if the policy allows
    reading it -- how much Elastic IP quota is left in the region.
    Synchronous; call in a worker thread. The secret never appears in what
    comes back: error messages are scrubbed of it, in case a provider ever
    echoes one."""
    def scrub(m: str) -> str:
        return m.replace(secret_key, "[secret]") if secret_key else m

    make = aws_client           # looked up per call so tests can swap it
    try:
        ident = make("sts", access_key_id, secret_key, region
                     ).get_caller_identity()
    except Exception as e:      # noqa: BLE001
        return {"ok": False, "error_code": _err_code(e),
                "message": scrub(str(e))[:500], "region": region}
    out: dict = {"ok": True, "account": ident.get("Account"),
                 "arn": ident.get("Arn"), "user_id": ident.get("UserId"),
                 "region": region}
    try:
        sq = make("service-quotas", access_key_id, secret_key, region)
        try:
            q = sq.get_service_quota(ServiceCode="ec2",
                                     QuotaCode=EIP_QUOTA_CODE)
        except Exception as e:  # noqa: BLE001
            # An account that never raised the quota has no applied value.
            if _err_code(e) != "NoSuchResourceException":
                raise
            q = sq.get_aws_default_service_quota(ServiceCode="ec2",
                                                 QuotaCode=EIP_QUOTA_CODE)
        quota = int(q["Quota"]["Value"])
        used = len(make("ec2", access_key_id, secret_key, region)
                   .describe_addresses().get("Addresses") or [])
        out.update(eip_quota=quota, eip_in_use=used, eip_room=quota - used)
    except Exception as e:      # noqa: BLE001
        out["eip_note"] = (
            "quota not readable (needs servicequotas:GetServiceQuota and "
            "ec2:DescribeAddresses)" if _denied(e)
            else f"quota not readable: {_err_code(e)}")
    return out


def leaked_of(agent: Agent) -> list[str]:
    """The Elastic IP allocations recorded as leaked on this Ghost."""
    return [x for x in (agent.cloud_eip_leaked or "").split(",") if x]


def _set_leaked(agent: Agent, allocs: list[str]) -> None:
    seen: list[str] = []
    for a in allocs:
        if a and a not in seen:
            seen.append(a)
    agent.cloud_eip_leaked = ",".join(seen) or None


def _record_leak(agent: Agent, alloc: str, when: str) -> None:
    _set_leaked(agent, [*leaked_of(agent), alloc])
    log.warning("cloud: Elastic IP %s of %s left allocated (%s); recorded "
                "for the sweep to retry", alloc, agent.name, when)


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
                                    account.ghost_image,
                                    insecure=bool(account.ghost_insecure))
        try:
            iid = await asyncio.to_thread(
                fleet.launch, ami=ami, instance_type=account.instance_type,
                user_data=user_data, name=name, subnet_id=account.subnet_id,
                security_group_id=account.security_group_id,
                key_name=account.key_name)
        except Exception as e:       # noqa: BLE001 — provider errors are opaque
            agent.cloud_state = "error"
            agent.cloud_note = f"launch failed: {e}"[:500]
            created.append(agent)
            continue
        # Recorded the moment it exists: whatever happens next, the row
        # names the instance, so it can be found and terminated.
        agent.cloud_instance_id = iid
        stage = "did not reach running"
        try:
            await asyncio.to_thread(fleet.wait_running, iid)
            stage = "could not get an Elastic IP"
            alloc, ip = await asyncio.to_thread(
                fleet.allocate_and_associate, iid,
                agent_id=agent.id, name=name)
        except Exception as e:       # noqa: BLE001 — provider errors are opaque
            # Anything after run_instances that leaves the instance without
            # its address: terminate it. A half-provisioned instance is not
            # usable -- the Ghost would come up on an ephemeral IP nobody
            # chose, outside rotation -- and it bills by the hour whether
            # anyone notices it or not. (This happened: five t3.mediums
            # left running behind five `error` rows.)
            try:
                await asyncio.to_thread(fleet.terminate_instance, iid)
                after = "instance terminated"
            except Exception as te:  # noqa: BLE001
                after = (f"terminate ALSO failed ({te}); the instance may "
                         f"still be running, terminate it by hand")
            agent.cloud_state = "error"
            agent.cloud_note = f"instance {iid} {stage}: {e}; {after}"[:500]
            created.append(agent)
            continue
        agent.cloud_eip_alloc_id = alloc
        agent.outbound_ip = ip
        agent.outbound_ip_source = "cloud-provision"
        agent.cloud_state = "running"
        agent.cloud_note = None
        # Start the rotation clock at provision, so the first scheduled
        # rotation is a full interval away rather than immediate on the
        # next sweep.
        agent.cloud_ip_cycled_at = datetime.now(UTC)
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
    fleet = fleet or await asyncio.to_thread(
        fleet_for, account, agent.cloud_region)
    agent.cloud_state = "cycling"
    await session.commit()
    try:
        alloc, ip, leaked = await asyncio.to_thread(
            fleet.reassociate, agent.cloud_instance_id, agent.cloud_eip_alloc_id,
            agent_id=agent.id, name=agent.name)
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
    if leaked:
        _record_leak(agent, leaked, "ip cycle")
        agent.cloud_note = (f"previous Elastic IP {leaked} could not be "
                            f"released; the sweep will retry")
    await session.commit()
    return ip


async def terminate(session: AsyncSession, agent: Agent, account: CloudAccount,
                    *, fleet: AwsFleet | None = None) -> None:
    """Terminate the instance and release its address. The agent row is left
    for the caller to retire — this only deals with the cloud side. An
    address EC2 would not let go of is recorded on the row
    (`cloud_eip_leaked`), not forgotten; `sweep_addresses` retries it."""
    if not agent.cloud_instance_id:
        return
    fleet = fleet or await asyncio.to_thread(
        fleet_for, account, agent.cloud_region)
    agent.cloud_state = "terminating"
    await session.commit()
    try:
        leaked = await asyncio.to_thread(
            fleet.terminate, agent.cloud_instance_id, agent.cloud_eip_alloc_id)
    except Exception as e:           # noqa: BLE001
        agent.cloud_state = "error"
        agent.cloud_note = f"terminate failed: {e}"[:500]
        await session.commit()
        raise CloudError(f"could not terminate the instance: {e}") from e
    agent.cloud_state = "terminated"
    agent.cloud_eip_alloc_id = None
    if leaked:
        _record_leak(agent, leaked, "terminate")
        agent.cloud_note = (f"instance terminated, but Elastic IP {leaked} "
                            f"could not be released; the sweep will retry")
    else:
        agent.cloud_note = None
    await session.commit()


async def _running_count(session: AsyncSession, account_id: int) -> int:
    from sqlalchemy import func, select
    n = await session.scalar(
        select(func.count()).select_from(Agent).where(
            Agent.cloud_account_id == account_id,
            Agent.cloud_state.in_(("provisioning", "running", "cycling"))))
    return int(n or 0)


#: How often `sweep_addresses` runs per account (driven from main.py), and
#: how old a tagged, unassociated address must be before it is collected.
#: The grace covers a provision or cycle that has allocated an address and
#: not yet bound it -- seconds, normally -- and whose agent row may not be
#: committed yet, so the database cannot vouch for it.
SWEEP_EVERY = timedelta(minutes=10)
SWEEP_GRACE = timedelta(minutes=10)


def _allocated_at(tags: dict) -> datetime | None:
    try:
        return datetime.strptime(tags.get("oddjob:allocated") or "",
                                 "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        return None


async def sweep_addresses(session: AsyncSession, account: CloudAccount, *,
                          fleet_for_region=None,
                          now: datetime | None = None) -> dict:
    """Release Elastic IPs of Oddjob's that no live Ghost is using.

    Two sources, both narrow on purpose:

    * Recorded leaks: `cloud_eip_leaked` on this account's agent rows --
      addresses a terminate or cycle could not release. Retried and
      cleared once gone.
    * Orphans: addresses tagged `oddjob=ghost` that are unassociated, are
      not any agent row's current allocation, and are older than
      SWEEP_GRACE. A provision that died between allocate and associate, a
      deleted agent row, a release that failed inside a provision.

    An address that is untagged, tagged otherwise, bound to anything, or
    named by an agent row is never touched. `fleet_for_region` is a
    callable region -> fleet (tests pass a fake); by default the account's
    credentials. -> {"released": [...], "still_leaked": [...]}.
    """
    from sqlalchemy import select

    now = now or datetime.now(UTC)
    make = fleet_for_region or (lambda r: fleet_for(account, r))
    rows = (await session.execute(select(Agent).where(
        Agent.cloud_account_id == account.id))).scalars().all()
    # Any row at all naming an address keeps it -- including error rows,
    # which an operator may still terminate through the normal path.
    current = {a.cloud_eip_alloc_id for a in rows if a.cloud_eip_alloc_id}
    regions = {account.region} | {a.cloud_region for a in rows if a.cloud_region}

    released: list[str] = []
    still: list[str] = []
    for region in sorted(regions):
        fleet = await asyncio.to_thread(make, region)
        # Recorded leaks first: they are known to be ours whatever their tags.
        for a in rows:
            if (a.cloud_region or account.region) != region:
                continue
            left = []
            for alloc in leaked_of(a):
                if alloc in current:
                    continue          # somehow live again: not a leak
                if await asyncio.to_thread(fleet.release, alloc):
                    released.append(alloc)
                else:
                    left.append(alloc)
            if left != leaked_of(a):
                _set_leaked(a, left)
            still.extend(left)
        for addr in await asyncio.to_thread(fleet.ghost_addresses):
            alloc = addr["AllocationId"]
            if (alloc in current or alloc in released
                    or addr.get("AssociationId") or addr.get("InstanceId")
                    or addr.get("NetworkInterfaceId")):
                continue
            born = _allocated_at(addr.get("TagMap") or {})
            if born is not None and now - born < SWEEP_GRACE:
                continue
            if await asyncio.to_thread(fleet.release, alloc):
                released.append(alloc)
                log.info("cloud: released orphaned Elastic IP %s (%s) in %s",
                         alloc, addr.get("PublicIp"), region)
    await session.commit()
    return {"released": released, "still_leaked": still}
