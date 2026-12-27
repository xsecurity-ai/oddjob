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
import functools
import ipaddress
import logging
import ssl
import time
import weakref
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import cloudcrypto
from .models import Agent, CloudAccount, Project, ShellSession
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


#: The scope label that claims the Ghost container for the watchtower beside
#: it (and tells any OTHER watchtower to leave it alone). Named once so the
#: `run` line and the watchtower's `WATCHTOWER_SCOPE` cannot drift apart.
_WATCHTOWER_SCOPE = "ghost"

#: The auto-updater, started before the Ghost so it is already watching when
#: the Ghost comes up (it adopts the labelled container on its first poll).
#:
#: Scoped to `_WATCHTOWER_SCOPE`, so it touches only the Ghost and nothing
#: else on the box. On the bridge, not host networking: it needs a registry
#: and nothing else, and the Ghost's reason for host networking (the client
#: must see the host's real address) does not apply. Five-minute poll, no
#: inbound hook -- opening watchtower's HTTP API would mean a new listening
#: port on the instance. Cleanup removes the superseded image so a long-lived
#: Ghost does not fill its disk; INCLUDE_STOPPED false so a Ghost stopped on
#: purpose is never restarted from a registry poll.
#:
#: The socket mount is root-on-this-box in practice. That is acceptable HERE,
#: and only here, because the instance is one we launched in our own account:
#: the grant is on infrastructure we own, not a new grant on a client's host
#: (which is exactly what `ghost/docker-compose.autoupdate.yaml` refuses to
#: make unasked). Recreating the Ghost on a new image keeps the named
#: `ghost-state` volume, so its identity and spool survive untouched; the one
#: cost is that a scan in flight when the swap happens is re-run.
_WATCHTOWER_RUN = f"""docker run -d --name watchtower --restart unless-stopped \\
  --network bridge \\
  -v /var/run/docker.sock:/var/run/docker.sock \\
  -e WATCHTOWER_SCOPE={_WATCHTOWER_SCOPE} \\
  -e WATCHTOWER_POLL_INTERVAL=300 \\
  -e WATCHTOWER_CLEANUP=true \\
  -e WATCHTOWER_INCLUDE_STOPPED=false \\
  ghcr.io/nicholas-fedor/watchtower:latest
"""


def build_user_data(server_url: str, enroll_token: str, agent_name: str,
                    image: str, insecure: bool = False,
                    auto_update: bool = True, *,
                    memory_limit_mib: int | None = None,
                    post_install: str | None = None,
                    host_setup: str | None = None) -> str:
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

    `auto_update` (on by default) adds a scoped watchtower that keeps the
    Ghost on the newest `image` digest, and labels the Ghost so that
    watchtower -- and only that one -- may recreate it. Off leaves the script
    byte-for-byte what it was: the Ghost is pinned to the image it launched
    with. See `_WATCHTOWER_RUN` for the trade this grant makes and why it is
    one we can make on our own instances.

    `post_install` is the operator's own bash (Project.ghost_post_install),
    appended VERBATIM after the `docker run` block so it runs on the instance
    HOST as root in the cloud-init context -- after the Ghost container is up,
    and NOT inside it (no `docker exec`; more bash in this same script already
    runs on the host). Empty or None appends nothing, so the script is
    byte-for-byte what it was -- the no-op is the default. This is
    root-level RCE on every instance the project launches; it is admin-gated
    at the API and lands in instance user-data, which is readable on the box
    by design (the enrolment-token note above covers the same exposure).
    """
    # The agent name is ours (unique_agent_name) and the token is base64url;
    # neither can carry a shell metacharacter, but they are still single-
    # quoted so a future caller passing something richer cannot break out.
    #
    # No `set -x`. It echoed every command, the `docker run` line and its
    # GHOST_ENROLL_TOKEN included, to the instance's console output, which
    # anyone with ec2:GetConsoleOutput can read. Nothing here prints the
    # token, and nothing may start to.
    # SETUID/SETGID beside the network caps: a jailed terminal runs the
    # operator's shell as a dedicated unprivileged uid (the iptables
    # owner-match the cage keys on), so the Ghost must be able to drop
    # into that uid. `--cap-drop=ALL` strips SETUID/SETGID from the
    # container's root, so without these a jail shell's PTY fails to
    # start (EPERM on setuid) while a plain host shell -- which keeps the
    # Ghost's own uid and never setuids -- works. These ADD the right to
    # drop privilege; they do not let the shell gain any.
    extra = " --insecure" if insecure else ""
    watch = _WATCHTOWER_RUN if auto_update else ""
    label = (f"  --label com.centurylinklabs.watchtower.scope="
             f"{_WATCHTOWER_SCOPE} \\\n" if auto_update else "")
    # Each EC2 instance runs one Ghost, so derive the Go memory limit
    # from a single-Ghost share of host RAM.
    memory_env = (f"  -e GOMEMLIMIT={memory_limit_mib:d}MiB \\\n"
                  if memory_limit_mib is not None else "")
    # The operator's commands run AFTER the Ghost is up, on the host, as
    # root. Appended verbatim under a clear marker and only when there is
    # something to append -- an empty hook leaves the script untouched, so
    # a project that set nothing gets exactly the byte stream it got before
    # this feature existed. Not `docker exec`'d: the point is the host, and
    # a `set -e` script that failed here would already have provisioned the
    # Ghost, so the hook's own failures do not unstart the scanner.
    hook = ""
    if post_install and post_install.strip():
        hook = ("\n# --- operator post-install (Project.ghost_post_install) "
                "---\n# Runs on the EC2 host as root, after the Ghost "
                "container is started.\n" + post_install.strip() + "\n")
    setup = host_setup or ("if command -v dnf >/dev/null 2>&1; then dnf install "
                           "-y docker; else yum install -y docker; fi")
    return f"""#!/bin/bash
set -euo pipefail
{setup}
systemctl enable --now docker
{watch}docker run -d --name ghost --restart unless-stopped \\
  --network host \\
  --cap-drop=ALL --cap-add=NET_RAW --cap-add=NET_ADMIN --cap-add=NET_BIND_SERVICE \\
  --cap-add=SETUID --cap-add=SETGID \\
  -e GHOST_MEM_SHARE=1 \\
{memory_env}  -e GHOST_SERVER='{server_url}' \\
  -e GHOST_ENROLL_TOKEN='{enroll_token}' \\
  -v ghost-state:/var/lib/ghost/work \\
{label}  '{image}' \\
  run --name '{agent_name}' --workdir /var/lib/ghost/work{extra}
{hook}"""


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


#: The whole preflight's budget. `probe_server`'s own timeout is per phase
#: (connect, read...), so it is bounded again as a whole: an operator is
#: waiting on the Provision button.
PREFLIGHT_TIMEOUT = 3.0

#: The WARNING when the certificate does not verify from this server and
#: Ghosts would check it. Deliberately not a refusal: on a live deployment
#: whose certificate is issued by a private CA, this server's own
#: verification failed while the Ghosts enrolled fine (the trust store
#: they verify against is not this process's), so refusing would block
#: provisions that work. The operator is told, and the never-connected
#: hint on the Ghost (`cloud_hint`) says so again if it really does fail.
CERT_WARNING = ("this server could not verify its own certificate at the "
                "Server URL; if the Ghosts cannot either they will sit at "
                "'awaiting first contact' -- tick 'Ghosts skip TLS "
                "verification' if that happens")


async def preflight_server(url: str, insecure: bool) -> tuple[str | None, str | None]:
    """(refusal, warning) for launching Ghosts that dial `url`.

    Probes it from this server the way `probe_server` does for Test access
    (looked up per call, so tests swap in a fake). REFUSES only when the URL
    does not answer at all -- a wrong scheme, port or name -- because a
    Ghost cannot be fixed in place (no SSH, no SSM). A certificate that does
    not verify HERE is only a warning: the TLS handshake reached a server,
    which is an answer, and the Ghosts' trust store is not this process's
    (see CERT_WARNING).

    From this server is not from the instance: a security group or a
    split-horizon name can still differ."""
    try:
        res = await asyncio.wait_for(probe_server(url, insecure),
                                     timeout=PREFLIGHT_TIMEOUT)
    except TimeoutError:
        return (f"this server could not reach {url} within "
                f"{PREFLIGHT_TIMEOUT:g}s, so Ghosts launched now would not "
                f"either — set Server URL on the cloud account to an address "
                f"that answers, then check it with Test access"), None
    if (url.lower().startswith("https://") and not insecure
            and res.get("cert_verifies") is False):
        why = res.get("server_error")
        return None, CERT_WARNING + (f" ({url}: {why})" if why else f" ({url})")
    if not res.get("server_reachable"):
        return (f"this server could not reach {url} "
                f"({res.get('server_error') or 'no answer'}), so Ghosts "
                f"launched now would not either — set Server URL on the cloud "
                f"account to an address that answers, then check it with "
                f"Test access"), None
    return None, None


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

#: The description every Ghost's primary network interface is launched
#: with (followed by the Ghost's name). Informational: the sweep goes by
#: the tag, never by this text, which anyone can type.
ENI_DESCRIPTION = "oddjob ghost"

#: The security group Oddjob ensures in a region when a Ghost launches there
#: without an operator-provided one. An operator's own `security_group_id` is
#: region-scoped and so applied only in the account's HOME region; a Ghost the
#: autoscaler launches anywhere else would otherwise land under the VPC's
#: DEFAULT security group, which drops all inbound from the internet -- and a
#: Ghost's decoy/takeover page and its out-of-band callbacks EXIST to receive
#: inbound, so on those Ghosts they are silently dark. This group, looked up by
#: name within the VPC and created once per region, opens the ports a Ghost
#: listens on. Found by name, not tag, because the name is the stable identity
#: EC2 enforces unique per VPC.
GHOST_SG_NAME = "oddjob-ghost-inbound"
GHOST_SG_DESCRIPTION = "Oddjob Ghost inbound: decoy page and OOB callbacks"

#: The inbound TCP ports that group opens to 0.0.0.0/0: the out-of-band callback
#: ports a target must reach (the order the callback runner prefers them --
#: 443, 80, 8443, 8080, 8000, 10000) and the decoy page's default port (9443,
#: `CloudAccount.welcome_port`). The account's configured welcome port is added
#: at launch when it differs. Outbound is left at EC2's default (all), which is
#: what lets a Ghost dial home. Opening these is the point of the Ghost, not an
#: exposure to close.
GHOST_INBOUND_PORTS = (80, 443, 8000, 8080, 8443, 9443, 10000)

#: How long the post-terminate ENI check waits for the instance to reach
#: `terminated`: 12 polls, 5 s apart, one minute. It runs after the
#: terminate request has answered (see `terminate`), and one that takes
#: longer is left to the sweep rather than waited on.
TERMINATED_WAIT = {"Delay": 5, "MaxAttempts": 12}

#: What AllocateAddress answers when the region's Elastic IP quota is used
#: up. The only error the release-first swap is a response to: anything
#: else is a real failure and is treated as one. (Provision no longer
#: keeps an instance without an address: it checks the room before it
#: launches and refuses past it -- `capacity_refusal`.)
QUOTA_FULL = "AddressLimitExceeded"

#: The AWS default "EC2-VPC Elastic IPs" quota per region, assumed when the
#: account's own quota cannot be read (and said to be assumed).
DEFAULT_EIP_QUOTA = 5
#: What Oddjob asks AWS for the first time it launches in a region.
EIP_QUOTA_TARGET = 20

#: The note a Ghost carries while it has no Elastic IP because the quota is
#: full. Kept constant so a rotation that fails the same way again leaves
#: it (and its "since") alone instead of re-stamping it every tick.
NO_EIP_QUOTA = "no Elastic IP: quota exhausted; will retry"


def _err_code(e: BaseException) -> str:
    """The EC2 error code of a botocore ClientError (or a fake shaped like
    one), else the exception's class name."""
    resp = getattr(e, "response", None)
    if isinstance(resp, dict):
        code = (resp.get("Error") or {}).get("Code")
        if code:
            return str(code)
    return type(e).__name__


def _refused(e: BaseException) -> bool:
    """The provider answered no to a launch, so nothing was made. False when
    the answer was lost, or an instance may exist all the same."""
    return bool(getattr(e, "response", None) and not getattr(e, "instance_id", None)
                and not getattr(e, "lost", False) and getattr(e, "status", 0) < 500)


def _gone(e: BaseException) -> bool:
    """The address (or association) no longer exists -- someone, possibly
    an earlier attempt of ours, already did what we were about to."""
    return _err_code(e).endswith(".NotFound")


def _open_tcp_ports_v6(group: dict) -> set[int]:
    return {int(p["FromPort"]) for p in group.get("IpPermissions") or []
            if p.get("IpProtocol") == "tcp" and p.get("FromPort") is not None
            and p.get("FromPort") == p.get("ToPort")
            and any(r.get("CidrIpv6") == "::/0" for r in p.get("Ipv6Ranges") or [])}


def _open_tcp_ports(group: dict) -> set[int]:
    """The single TCP ports a described security group opens to 0.0.0.0/0:
    every rule that is tcp, has FromPort == ToPort (a single port, not a
    range), and lists the anywhere CIDR. Used to add only the ports a reused
    ghost group is still missing."""
    out: set[int] = set()
    for perm in group.get("IpPermissions") or []:
        if perm.get("IpProtocol") != "tcp":
            continue
        fp, tp = perm.get("FromPort"), perm.get("ToPort")
        if fp is None or fp != tp:
            continue
        if any(r.get("CidrIp") == "0.0.0.0/0"
               for r in perm.get("IpRanges") or []):
            out.add(int(fp))
    return out


#: The name on the network made for Ghosts with IPv6, with OWNER_TAG beside it.
IPV6_NAME = "oddjob-ghost-ipv6"
#: Two seconds apart. AWS usually assigns the range in a few.
IPV6_WAIT_TRIES = 30


def _ipv6_blocks(res: dict) -> list[str]:
    """The IPv6 ranges in use on a VPC or subnet."""
    return [a["Ipv6CidrBlock"] for a in res.get("Ipv6CidrBlockAssociationSet") or []
            if a.get("Ipv6CidrBlock")
            and (a.get("Ipv6CidrBlockState") or {}).get("State") == "associated"]


class AwsFleet:
    """boto3-backed EC2 mechanics for one account and region. Synchronous;
    call from a worker thread. Each method does one provider job and returns
    plain data, so the orchestration below can be tested against it with a
    fake EC2 client in place of boto3's (`ec2=`, `ssm=`, `sleep=`).

    Also the reference for the interface every provider in `fleets`
    implements."""

    ip_noun = "Elastic IP"
    #: None: `build_user_data`'s own Amazon Linux lines.
    host_setup = None

    def __init__(self, access_key_id: str = "", secret_key: str = "",
                 region: str = "us-east-1", *, ec2=None, ssm=None,
                 quotas=None, sleep=None):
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
            if quotas is None:
                def quotas():
                    return aws_client("service-quotas", access_key_id,
                                      secret_key, region)
        self._ec2 = ec2
        self._ssm = ssm
        #: A zero-arg callable -> Service Quotas client. None (a fake fleet
        #: given none) reads as "not readable", so the default quota is
        #: assumed -- and said to be.
        self._quotas = quotas
        self._sleep = sleep or time.sleep
        self.region = region

    def resolve_ami(self) -> str:
        """The current Amazon Linux AMI in THIS fleet's region: the SSM
        public parameter is per region, and so is every AMI id."""
        return self._ssm.get_parameter(Name=AL2023_SSM)["Parameter"]["Value"]

    def eip_headroom(self) -> dict:
        """`eip_headroom` for this fleet's region, read through its own
        clients. What provision re-checks under the region lock."""
        def quotas():
            if self._quotas is None:
                raise CloudError("no Service Quotas client")
            return self._quotas()
        return _headroom(self.region, quotas, lambda: self._ec2)

    def launch(self, *, ami: str, instance_type: str, user_data: str,
               name: str, subnet_id: str | None, security_group_id: str | None,
               key_name: str | None, ipv6: dict | None = None) -> str:
        """Run one instance, return its instance id. IMDSv2 required.
        `ipv6` is what `prepare_ipv6` returned, for an IPv6 address too.

        The network config is explicit: one primary interface with
        `DeleteOnTermination` set, so terminating the instance removes its
        ENI by our say-so rather than by EC2's default. Subnet and security
        group go INSIDE that interface -- EC2 refuses SubnetId or
        SecurityGroupIds at the top level alongside NetworkInterfaces. With
        no subnet the default VPC's default subnet is used, as before. The
        ENI is tagged oddjob=ghost so the sweep can find one left behind.

        The instance comes back `pending`; call `wait_running` before
        anything that needs it running (an address association does)."""
        tags = [{"Key": "Name", "Value": name},
                {"Key": OWNER_TAG[0], "Value": OWNER_TAG[1]}]
        nic: dict = {"DeviceIndex": 0, "AssociatePublicIpAddress": True,
                     "DeleteOnTermination": True,
                     "Description": f"{ENI_DESCRIPTION} {name}"}
        if ipv6:
            nic["Ipv6AddressCount"] = 1
        if subnet_id:
            nic["SubnetId"] = subnet_id
        if security_group_id:
            nic["Groups"] = [security_group_id]
        kw: dict = {
            "ImageId": ami, "InstanceType": instance_type,
            "MinCount": 1, "MaxCount": 1, "UserData": user_data,
            "MetadataOptions": {"HttpTokens": "required",
                                "HttpEndpoint": "enabled"},
            "NetworkInterfaces": [nic],
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": list(tags)},
                {"ResourceType": "network-interface", "Tags": list(tags)}],
        }
        if key_name:
            kw["KeyName"] = key_name
        r = self._ec2.run_instances(**kw)
        return r["Instances"][0]["InstanceId"]

    def ensure_ghost_sg(self, ports, *, subnet_id: str | None = None) -> str:
        """Find or create the Ghost inbound security group in THIS fleet's
        region, open `ports` to the internet on it, and return its id.

        Why this exists: see `GHOST_SG_NAME`. A Ghost launched outside the
        account's home region gets no operator security group, so without this
        it has no inbound at all. The group MUST live in the same VPC as the
        instance -- the instance's subnet's VPC when a subnet is given, else
        the region's default VPC, which is where a Ghost with no subnet lands.

        Idempotent: the group is reused when it already exists, and only the
        ports it is missing are added, so changing the port set (an operator
        moving the welcome port) heals on the next launch rather than needing
        the group torn down. Runs in a worker thread like the rest of this
        class; the boto calls are synchronous."""
        vpc_id = self._vpc_for(subnet_id)
        gid, present = self._find_ghost_sg(vpc_id)
        if gid is None:
            gid = self._create_ghost_sg(vpc_id)
            present = set()
        missing = sorted({int(p) for p in ports} - present)
        if missing:
            self._open_ghost_ports(gid, missing)
        return gid

    # ---------------------------------------------------------------- IPv6
    def prepare_ipv6(self, *, subnet_id: str | None, security_group_id: str | None,
                     instance_type: str, reserved: int = 0) -> dict:
        """Where to launch an instance with IPv6: launch arguments that
        replace the usual ones. Raises when it cannot be had.

        The operator's own subnet is used when it has IPv6, and never
        changed. Otherwise a VPC of Oddjob's own: the default VPC may hold
        other people's machines, and adding a route to it would touch them.

        `reserved` is how many public addresses launches in progress still
        need, for a provider where IPv6 counts against the same quota."""
        if subnet_id:
            subs = self._ec2.describe_subnets(SubnetIds=[subnet_id]).get("Subnets") or []
            if not subs or not _ipv6_blocks(subs[0]):
                raise CloudError(f"subnet {subnet_id} has no IPv6 range")
            return {"subnet_id": subnet_id}
        if security_group_id:
            raise CloudError(
                "the account names a security group but no subnet; choose a subnet "
                "with IPv6 in that group's VPC")
        return {"subnet_id": self._ipv6_subnet(self._ipv6_vpc(), instance_type)}

    def open_ipv6(self, ports, *, subnet_id: str | None = None,
                  group: str | None = None) -> None:
        """Open to ::/0 the ports `ensure_ghost_sg` opened to 0.0.0.0/0."""
        gs = self._ec2.describe_security_groups(Filters=[
            {"Name": "group-id", "Values": [group]}]).get("SecurityGroups") or [{}]
        for p in sorted({int(p) for p in ports} - _open_tcp_ports_v6(gs[0])):
            try:
                self._ec2.authorize_security_group_ingress(
                    GroupId=group, IpPermissions=[{
                        "IpProtocol": "tcp", "FromPort": p, "ToPort": p,
                        "Ipv6Ranges": [{"CidrIpv6": "::/0",
                                        "Description": GHOST_SG_DESCRIPTION}]}])
            except Exception as e:  # noqa: BLE001 — provider errors are opaque
                if _err_code(e) != "InvalidPermission.Duplicate":
                    raise

    @staticmethod
    def _ours(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": [
            {"Key": OWNER_TAG[0], "Value": OWNER_TAG[1]},
            {"Key": "Name", "Value": IPV6_NAME}]}]

    @staticmethod
    def _find_ours(**also: str) -> list[dict]:
        want = {f"tag:{OWNER_TAG[0]}": OWNER_TAG[1], "tag:Name": IPV6_NAME, **also}
        return [{"Name": k, "Values": [v]} for k, v in want.items()]

    def _ipv6_vpc(self) -> dict:
        """Find or create the VPC, with its gateway attached. Each step is
        looked for first, so one that failed half way is finished later."""
        found = self._ec2.describe_vpcs(Filters=self._find_ours()).get("Vpcs") or []
        vpc = found[0] if found else self._ec2.create_vpc(
            CidrBlock="10.77.0.0/16", AmazonProvidedIpv6CidrBlock=True,
            TagSpecifications=self._ours("vpc"))["Vpc"]
        for _ in range(IPV6_WAIT_TRIES):
            if _ipv6_blocks(vpc):
                break
            self._sleep(2)
            vpc = (self._ec2.describe_vpcs(Filters=self._find_ours()).get("Vpcs")
                   or [vpc])[0]
        else:
            raise CloudError("the new VPC did not get an IPv6 range in time")
        gws = self._ec2.describe_internet_gateways(
            Filters=self._find_ours()).get("InternetGateways") or []
        gw = gws[0] if gws else self._ec2.create_internet_gateway(
            TagSpecifications=self._ours("internet-gateway"))["InternetGateway"]
        if not any(a.get("VpcId") == vpc["VpcId"] for a in gw.get("Attachments") or []):
            self._ec2.attach_internet_gateway(
                InternetGatewayId=gw["InternetGatewayId"], VpcId=vpc["VpcId"])
        return {**vpc, "gateway": gw["InternetGatewayId"]}

    def _ipv6_subnet(self, vpc: dict, instance_type: str) -> str:
        """A subnet in a zone that has the instance type, routed out."""
        zones = sorted(o["Location"] for o in self._ec2.describe_instance_type_offerings(
            LocationType="availability-zone", Filters=[
                {"Name": "instance-type", "Values": [instance_type]}],
        ).get("InstanceTypeOfferings") or [])
        if not zones:
            raise CloudError(f"no zone in {self.region} offers {instance_type}")
        in_vpc = {"vpc-id": vpc["VpcId"]}
        subs = self._ec2.describe_subnets(
            Filters=self._find_ours(**in_vpc)).get("Subnets") or []
        sub = next((s for s in subs if s.get("AvailabilityZone") in zones), None)
        if sub is None:
            taken = {s.get("CidrBlock") for s in subs}
            n = next((i for i in range(16) if f"10.77.{i * 16}.0/20" not in taken), None)
            if n is None:
                raise CloudError("no room for another subnet in Oddjob's VPC")
            six = list(ipaddress.ip_network(_ipv6_blocks(vpc)[0]).subnets(new_prefix=64))
            sub = self._ec2.create_subnet(
                VpcId=vpc["VpcId"], AvailabilityZone=zones[0],
                CidrBlock=f"10.77.{n * 16}.0/20", Ipv6CidrBlock=str(six[n]),
                TagSpecifications=self._ours("subnet"))["Subnet"]
        tables = self._ec2.describe_route_tables(
            Filters=self._find_ours(**in_vpc)).get("RouteTables") or []
        table = tables[0] if tables else self._ec2.create_route_table(
            VpcId=vpc["VpcId"], TagSpecifications=self._ours("route-table"))["RouteTable"]
        have = {r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock")
                for r in table.get("Routes") or []}
        for key, dest in (("DestinationCidrBlock", "0.0.0.0/0"),
                          ("DestinationIpv6CidrBlock", "::/0")):
            if dest not in have:
                self._ec2.create_route(RouteTableId=table["RouteTableId"],
                                       GatewayId=vpc["gateway"], **{key: dest})
        if not any(a.get("SubnetId") == sub["SubnetId"]
                   for a in table.get("Associations") or []):
            self._ec2.associate_route_table(RouteTableId=table["RouteTableId"],
                                            SubnetId=sub["SubnetId"])
        return str(sub["SubnetId"])

    def _vpc_for(self, subnet_id: str | None) -> str:
        """The VPC the ensured group must live in: the given subnet's VPC, or
        the region's default VPC when a Ghost launches with no subnet (the
        default subnet of that VPC is what EC2 then places it in)."""
        if subnet_id:
            r = self._ec2.describe_subnets(SubnetIds=[subnet_id])
            subs = r.get("Subnets") or []
            if not subs or not subs[0].get("VpcId"):
                raise CloudError(f"subnet {subnet_id} has no VPC")
            return str(subs[0]["VpcId"])
        r = self._ec2.describe_vpcs(
            Filters=[{"Name": "isDefault", "Values": ["true"]}])
        vpcs = r.get("Vpcs") or []
        if vpcs:
            return str(vpcs[0]["VpcId"])
        # A region whose default VPC was deleted cannot take a Ghost at all.
        try:
            return str(self._ec2.create_default_vpc()["Vpc"]["VpcId"])
        except Exception as e:  # noqa: BLE001 — provider errors are opaque
            if _err_code(e) == "DefaultVpcAlreadyExists":
                return self._vpc_for(subnet_id)
            raise CloudError(f"no default VPC in {self.region} and could not "
                             f"create one ({_err_code(e)})") from e

    def ensure_eip_quota(self) -> str | None:
        """Ask for EIP_QUOTA_TARGET addresses, once: only when the quota is
        readably lower and this region has never had a request, so a refused
        one is not refiled on every launch. -> why it could not, or None."""
        h = self.eip_headroom()
        if h["quota_source"] == "assumed":
            return f"Elastic IP quota increase not requested: {h['note']}"
        if h["quota"] >= EIP_QUOTA_TARGET:
            return None
        key = {"ServiceCode": "ec2", "QuotaCode": EIP_QUOTA_CODE}
        try:
            sq = self._quotas()
            if not sq.list_requested_service_quota_change_history_by_quota(
                    **key).get("RequestedQuotas"):
                sq.request_service_quota_increase(
                    DesiredValue=float(EIP_QUOTA_TARGET), **key)
        except Exception as e:  # noqa: BLE001 — provider errors are opaque
            return f"Elastic IP quota increase not requested: {_err_code(e)}"
        return None

    def _find_ghost_sg(self, vpc_id: str) -> tuple[str | None, set[int]]:
        """The ghost group's id and the TCP ports it already opens to
        0.0.0.0/0 in this VPC, or (None, empty) if it is not there yet."""
        r = self._ec2.describe_security_groups(Filters=[
            {"Name": "group-name", "Values": [GHOST_SG_NAME]},
            {"Name": "vpc-id", "Values": [vpc_id]}])
        groups = r.get("SecurityGroups") or []
        if not groups:
            return None, set()
        return str(groups[0]["GroupId"]), _open_tcp_ports(groups[0])

    def _create_ghost_sg(self, vpc_id: str) -> str:
        """Create the ghost group in this VPC, tagged as ours. A concurrent
        launch may have made it first (EC2 answers InvalidGroup.Duplicate):
        that is success, so look it up and use it."""
        try:
            r = self._ec2.create_security_group(
                GroupName=GHOST_SG_NAME, Description=GHOST_SG_DESCRIPTION,
                VpcId=vpc_id,
                TagSpecifications=[{"ResourceType": "security-group",
                                    "Tags": [{"Key": OWNER_TAG[0],
                                              "Value": OWNER_TAG[1]}]}])
            return str(r["GroupId"])
        except Exception as e:  # noqa: BLE001 — provider errors are opaque
            if _err_code(e) == "InvalidGroup.Duplicate":
                gid, _ = self._find_ghost_sg(vpc_id)
                if gid is not None:
                    return gid
            raise

    def _open_ghost_ports(self, group_id: str, ports: list[int]) -> None:
        """Authorize inbound TCP on each port from anywhere. A port already
        open (InvalidPermission.Duplicate, from a racing launch) is not an
        error -- the end state is what we wanted."""
        perms = [{"IpProtocol": "tcp", "FromPort": p, "ToPort": p,
                  "IpRanges": [{"CidrIp": "0.0.0.0/0",
                                "Description": GHOST_SG_DESCRIPTION}]}
                 for p in ports]
        try:
            self._ec2.authorize_security_group_ingress(
                GroupId=group_id, IpPermissions=perms)
        except Exception as e:  # noqa: BLE001 — provider errors are opaque
            if _err_code(e) != "InvalidPermission.Duplicate":
                raise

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
                    old_ip: str | None = None) -> dict:
        """Move the instance onto a BRAND-NEW address, freeing the old one.
        This is the IP cycle: a new allocation, bound with reassociation, and
        the burned address released.

        Allocating first needs one spare address under the region's quota.
        With every slot taken (as many Ghosts as the quota, the AWS default
        being 5) AllocateAddress answers AddressLimitExceeded every time, so
        that one error falls back to `swap`: release first, then allocate.

        -> {"alloc", "ip", "leaked", "swapped", "error"}: the new allocation
        and address; the old allocation if it could NOT be released; whether
        the release-first swap was used; and, when the swap freed the old
        address but could not get a new one, the error (with "alloc" None and
        "ip" the instance's auto-assigned public IP, or None if unknown)."""
        try:
            alloc, ip = self.allocate_and_associate(
                instance_id, agent_id=agent_id, name=name)
        except Exception as e:
            if _err_code(e) != QUOTA_FULL or not old_alloc:
                raise
            return self.swap(instance_id, old_alloc, agent_id=agent_id,
                             name=name, old_ip=old_ip)
        leaked = None
        if old_alloc and old_alloc != alloc and not self.release(old_alloc):
            leaked = old_alloc
        return {"alloc": alloc, "ip": ip, "leaked": leaked, "swapped": False,
                "error": None}

    def swap(self, instance_id: str, old_alloc: str, *,
             agent_id: int | None = None, name: str | None = None,
             old_ip: str | None = None) -> dict:
        """Release the instance's address, THEN allocate and bind a new one.
        For a full quota only. There is a gap of seconds in which the
        instance has no Elastic IP: in a default-VPC subnet EC2 gives it an
        auto-assigned public IP on disassociation, so a Ghost's tunnel drops
        and reconnects rather than going dark. (In a subnet that does not
        map public IPs it has none at all until the new address binds.)

        If the old address will not release, nothing was freed: it is bound
        back and this raises. If it released but the allocate still fails --
        something else took the slot in between -- the instance is left on
        its auto-assigned IP and the error is returned, not raised, because
        the old address is already gone and the caller has to record that.
        The caller serializes swaps per account and region (`region_lock`),
        so the something else is not another Ghost of this Oddjob."""
        if not self.release(old_alloc):
            try:
                self._associate(instance_id, old_alloc)
            except Exception as e:      # noqa: BLE001
                log.warning("swap: could not re-bind %s to %s: %s",
                            old_alloc, instance_id, e)
            raise CloudError(
                f"the {self.ip_noun} quota is full and the current address "
                f"{old_alloc} could not be released to make room")
        try:
            alloc, ip = self.allocate_and_associate(
                instance_id, agent_id=agent_id, name=name)
        except Exception as e:          # noqa: BLE001
            auto = self.public_ip(instance_id)
            if auto and auto == old_ip:
                auto = None     # EC2 has not caught up; do not record a stale one
            return {"alloc": None, "ip": auto, "leaked": None, "swapped": True,
                    "error": e}
        return {"alloc": alloc, "ip": ip, "leaked": None, "swapped": True,
                "error": None}

    def public_ip(self, instance_id: str) -> str | None:
        """The instance's public IPv4 as EC2 reports it now -- its Elastic IP
        if one is bound, else the auto-assigned one -- or None if it has
        none or the lookup failed (logged: this is a fact about the call,
        not about the instance)."""
        try:
            r = self._ec2.describe_instances(InstanceIds=[instance_id])
        except Exception as e:          # noqa: BLE001
            log.warning("could not read the public IP of %s: %s", instance_id, e)
            return None
        for res in r.get("Reservations") or []:
            for inst in res.get("Instances") or []:
                if inst.get("InstanceId") == instance_id:
                    return inst.get("PublicIpAddress") or None
        return None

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

    def instance_enis(self, instance_id: str) -> list[str]:
        """The network interface ids attached to the instance now, or []
        if they could not be read (logged; the sweep is the backstop)."""
        try:
            r = self._ec2.describe_instances(InstanceIds=[instance_id])
        except Exception as e:          # noqa: BLE001
            log.warning("could not read the ENIs of %s: %s", instance_id, e)
            return []
        out = []
        for res in r.get("Reservations") or []:
            for inst in res.get("Instances") or []:
                if inst.get("InstanceId") != instance_id:
                    continue
                for n in inst.get("NetworkInterfaces") or []:
                    if n.get("NetworkInterfaceId"):
                        out.append(n["NetworkInterfaceId"])
        return out

    def cleanup_enis(self, instance_id: str, eni_ids: list[str]) -> dict:
        """After a terminate: wait (TERMINATED_WAIT, at most) for the
        instance to be `terminated`, then make sure its interfaces went with
        it, deleting any left `available`. Best effort, never raises.

        -> {"terminated": bool, "deleted": [...], "remaining": [...]}.
        `remaining` is an interface still there and not deletable now (in
        use, or the delete failed); the sweep collects it once it is
        `available`. Not terminated in time: nothing is checked."""
        out: dict = {"terminated": False, "deleted": [], "remaining": []}
        try:
            self._ec2.get_waiter("instance_terminated").wait(
                InstanceIds=[instance_id], WaiterConfig=dict(TERMINATED_WAIT))
        except Exception as e:          # noqa: BLE001
            log.info("cloud: %s not terminated within the wait (%s); its "
                     "ENI is left to the sweep", instance_id, e)
            return out
        out["terminated"] = True
        if not eni_ids:
            return out
        try:
            # A filter, not NetworkInterfaceIds: an id that is already gone
            # (the expected case) is simply absent rather than failing the
            # whole call with InvalidNetworkInterfaceID.NotFound.
            r = self._ec2.describe_network_interfaces(Filters=[
                {"Name": "network-interface-id", "Values": list(eni_ids)}])
        except Exception as e:          # noqa: BLE001
            log.warning("cloud: could not check the ENIs of %s: %s",
                        instance_id, e)
            out["remaining"] = list(eni_ids)
            return out
        for n in r.get("NetworkInterfaces") or []:
            eni = n.get("NetworkInterfaceId")
            if n.get("Status") == "available" and self.delete_eni(eni):
                out["deleted"].append(eni)
            else:
                out["remaining"].append(eni)
        return out

    def delete_eni(self, eni_id: str) -> bool:
        """Delete a network interface. True once it is gone (including if it
        already was); False if EC2 refused (logged)."""
        try:
            self._ec2.delete_network_interface(NetworkInterfaceId=eni_id)
            return True
        except Exception as e:          # noqa: BLE001
            if _gone(e):
                return True
            log.warning("could not delete ENI %s in %s: %s",
                        eni_id, self.region, e)
            return False

    def orphan_enis(self) -> list[dict]:
        """Network interfaces in this region tagged as Oddjob's and
        `available` -- attached to nothing. Both are filtered on server-side
        AND checked again here: an interface without the tag, or one in use,
        is never returned, so never a candidate for deletion."""
        r = self._ec2.describe_network_interfaces(Filters=[
            {"Name": f"tag:{OWNER_TAG[0]}", "Values": [OWNER_TAG[1]]},
            {"Name": "status", "Values": ["available"]}])
        out = []
        for n in r.get("NetworkInterfaces") or []:
            tags = {t.get("Key"): t.get("Value") for t in n.get("TagSet") or []}
            if (tags.get(OWNER_TAG[0]) == OWNER_TAG[1]
                    and n.get("Status") == "available"
                    and n.get("NetworkInterfaceId")):
                out.append(n)
        return out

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


def has_credentials(account: CloudAccount) -> bool:
    """Whether the account holds what its provider signs in with (sealed or
    not: opening it is `fleet_for`'s business)."""
    if not account.secret_key_sealed:
        return False
    return account.provider == "digitalocean" or bool(account.access_key_id)


def fleet_for(account: CloudAccount, region: str | None = None):
    """Build a live fleet from an account, decrypting its secret. `region`
    overrides the account's: an instance stays in the region it was launched
    in even if the account's default has moved since. Raises CloudError if
    the secret cannot be opened under the current server key."""
    secret = cloudcrypto.open_secret(account.secret_key_sealed)
    if not has_credentials(account) or not secret:
        raise CloudError(
            "this cloud account has no usable secret key — set it again "
            "(a stored one cannot be opened if ODDJOB_SECRET changed)")
    if account.provider != "aws":
        from . import fleets
        return fleets.build(account.provider, secret, account.access_key_id,
                            fleets.config_of(account), region or account.region,
                            subnet_id=account.subnet_id)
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
    h = eip_headroom(access_key_id, secret_key, region)
    if h["quota_source"] != "assumed" and h["in_use"] is not None:
        out.update(eip_quota=h["quota"], eip_in_use=h["in_use"],
                   eip_room=h["quota"] - h["in_use"])
    else:
        out["eip_note"] = h["note"]
    return out


def eip_headroom(access_key_id: str, secret_key: str, region: str) -> dict:
    """How many Elastic IPs the region has room for: the quota (Service
    Quotas, the applied value or else AWS's default for the account) less
    every address allocated in the region, Oddjob's or not -- the quota is
    the account's, not ours. Synchronous; call in a worker thread.

    -> {region, in_use, quota, quota_source, free, note}. `quota_source` is
    "applied", "default", or "assumed" when the quota could not be read and
    DEFAULT_EIP_QUOTA stands in for it. `in_use` and `free` are None when
    the addresses could not be counted: unknown, not zero."""
    make = aws_client           # looked up per call so tests can swap it
    return _headroom(
        region,
        lambda: make("service-quotas", access_key_id, secret_key, region),
        lambda: make("ec2", access_key_id, secret_key, region))


def _headroom(region: str, quotas, ec2) -> dict:
    """The body of `eip_headroom`, over two zero-arg client factories (so
    a client that cannot even be built is a note, like any other failure).
    Shared by the read-only endpoint and the fleet's provision re-check."""
    out: dict = {"region": region, "in_use": None, "quota": DEFAULT_EIP_QUOTA,
                 "quota_source": "assumed", "free": None, "note": None}

    def why(e: BaseException) -> str:
        return ("quota not readable (needs servicequotas:GetServiceQuota and "
                "ec2:DescribeAddresses)" if _denied(e)
                else f"quota not readable: {_err_code(e)}")
    try:
        sq = quotas()
        try:
            q = sq.get_service_quota(ServiceCode="ec2",
                                     QuotaCode=EIP_QUOTA_CODE)
            src = "applied"
        except Exception as e:  # noqa: BLE001
            # An account that never raised the quota has no applied value.
            if _err_code(e) != "NoSuchResourceException":
                raise
            q = sq.get_aws_default_service_quota(ServiceCode="ec2",
                                                 QuotaCode=EIP_QUOTA_CODE)
            src = "default"
        out.update(quota=int(q["Quota"]["Value"]), quota_source=src)
    except Exception as e:      # noqa: BLE001
        out["note"] = why(e)
    try:
        out["in_use"] = len(ec2().describe_addresses().get("Addresses") or [])
    except Exception as e:      # noqa: BLE001
        out["note"] = out["note"] or why(e)
    if out["in_use"] is not None:
        out["free"] = max(out["quota"] - out["in_use"], 0)
    return out


#: An AWS region name: `us-east-1`, `ap-southeast-2`, `us-gov-west-1`.
#: Checked before a region typed into a request reaches boto3 or a log.
REGION_RE = r"^[a-z]{2}(-[a-z]+)+-\d$"

#: Opt-in states in which a region can be launched into.
_ENABLED = ("opt-in-not-required", "opted-in")

#: Per-region headroom reads: at most this many at once, and this long for
#: all of them together. An operator is waiting on a dialog; a region that
#: has not answered by then is reported as not answering, not waited on.
REGIONS_WORKERS = 8
REGIONS_TIMEOUT = 10.0

#: What the region list says when the key may not call DescribeRegions.
NO_DESCRIBE_REGIONS = "can't list regions (needs ec2:DescribeRegions)"


def enabled_regions(access_key_id: str, secret_key: str,
                    region: str) -> tuple[list[str], str | None]:
    """The regions this account can launch in (DescribeRegions, opted in or
    needing no opt-in), asked of `region`. Synchronous.

    -> (names, note). If they cannot be listed the answer is just `region`
    (the account's default, which is known to be wanted) and a note saying
    why -- a fact about the key, not a claim that no other region exists."""
    make = aws_client
    try:
        r = make("ec2", access_key_id, secret_key, region).describe_regions(
            AllRegions=False)
    except Exception as e:      # noqa: BLE001
        note = (NO_DESCRIBE_REGIONS if _denied(e)
                else f"can't list regions: {_err_code(e)}")
        return [region], note
    names = sorted({x["RegionName"] for x in r.get("Regions") or []
                    if x.get("RegionName")
                    and x.get("OptInStatus", "opt-in-not-required") in _ENABLED})
    if region not in names:
        names = sorted([*names, region])
    return names, None


def regions_headroom(access_key_id: str, secret_key: str,
                     region: str) -> dict:
    """Every enabled region with its Elastic IP headroom. Synchronous.

    -> {default_region, listed, note, regions: [...]}. Each entry is
    `eip_headroom`'s shape; one whose addresses could not be counted, or
    that did not answer within REGIONS_TIMEOUT, also carries `error` --
    and only that region is marked, the rest stand."""
    from concurrent.futures import ThreadPoolExecutor, wait

    names, note = enabled_regions(access_key_id, secret_key, region)
    ex = ThreadPoolExecutor(max_workers=REGIONS_WORKERS,
                            thread_name_prefix="eip-headroom")
    try:
        futs = {n: ex.submit(eip_headroom, access_key_id, secret_key, n)
                for n in names}
        wait(futs.values(), timeout=REGIONS_TIMEOUT)
    finally:
        # Never wait on a straggler: its result is not going to be used.
        ex.shutdown(wait=False, cancel_futures=True)
    out = []
    for n in names:
        f = futs[n]
        if not f.done() or f.cancelled():
            out.append({"region": n, "error": f"no answer within "
                                              f"{REGIONS_TIMEOUT:g}s"})
            continue
        try:
            h = f.result()
        except Exception as e:  # noqa: BLE001 -- eip_headroom should not raise
            out.append({"region": n, "error": f"{_err_code(e)}"[:200]})
            continue
        if h.get("free") is None:
            h = {**h, "error": h.get("note") or "Elastic IPs could not be counted"}
        out.append(h)
    return {"default_region": region, "listed": note is None, "note": note,
            "regions": out}


#: The region list per account, kept briefly: it is up to ~20 provider
#: calls, and the dialog asks on every open. Keyed on what the answer
#: depends on, so a changed key or default region is a miss, not stale.
REGIONS_TTL = 60.0
_regions_cache: dict[int, tuple[tuple, float, dict]] = {}


def invalidate_regions(account_id: int) -> None:
    """Drop an account's cached region list: its addresses just changed
    (a provision, a cycle, a terminate)."""
    _regions_cache.pop(account_id, None)


async def account_regions(account: CloudAccount, *,
                          fresh: bool = False) -> dict:
    """`regions_headroom` for an account, cached REGIONS_TTL per account.
    Adds `cached` (whether this came from the cache). Raises CloudError if
    the account has no usable key."""
    secret = cloudcrypto.open_secret(account.secret_key_sealed)
    if not has_credentials(account) or not secret:
        raise CloudError("no usable access key and secret on the account")
    sig = (account.access_key_id, account.region, account.secret_key_sealed,
           account.provider_config)
    hit = _regions_cache.get(account.id)
    now = time.monotonic()
    if not fresh and hit and hit[0] == sig and now - hit[1] < REGIONS_TTL:
        return {**hit[2], "cached": True}
    if account.provider == "aws":
        res = await asyncio.to_thread(regions_headroom, account.access_key_id,
                                      secret, account.region)
    else:
        from . import fleets
        res = await asyncio.to_thread(fleets.regions_headroom, account)
    _regions_cache[account.id] = (sig, time.monotonic(), res)
    return {**res, "cached": False}


#: A short, scanner-suited shortlist the autoscaler recommends, each with
#: vCPU and memory (GiB). Ghosts are CPU-bound scanners (nmap/masscan/
#: nuclei), so the list leans compute; memory is carried because the agent
#: lowers its own parallelism under memory pressure (128 MB a task). It is
#: curated rather than the whole EC2 catalogue on purpose -- an operator
#: wants "which of a handful" -- and is then filtered to what each region
#: actually offers. x86_64 only, matching the ghost image's architecture.
CURATED_INSTANCE_TYPES: tuple[dict, ...] = (
    {"instance_type": "t3.small", "vcpu": 2, "mem_gib": 2.0},
    {"instance_type": "t3.medium", "vcpu": 2, "mem_gib": 4.0},
    {"instance_type": "t3a.medium", "vcpu": 2, "mem_gib": 4.0},
    {"instance_type": "c6i.large", "vcpu": 2, "mem_gib": 4.0},
    {"instance_type": "c6a.large", "vcpu": 2, "mem_gib": 4.0},
    {"instance_type": "t3.large", "vcpu": 2, "mem_gib": 8.0},
    {"instance_type": "m6i.large", "vcpu": 2, "mem_gib": 8.0},
    {"instance_type": "c6i.xlarge", "vcpu": 4, "mem_gib": 8.0},
    {"instance_type": "c7i.xlarge", "vcpu": 4, "mem_gib": 8.0},
    {"instance_type": "t3.xlarge", "vcpu": 4, "mem_gib": 16.0},
    {"instance_type": "c6i.2xlarge", "vcpu": 8, "mem_gib": 16.0},
    {"instance_type": "t3.2xlarge", "vcpu": 8, "mem_gib": 32.0},
)
CURATED_TYPE_NAMES: tuple[str, ...] = tuple(
    t["instance_type"] for t in CURATED_INSTANCE_TYPES)

#: A region's instance-type catalogue barely changes, so this is cached far
#: longer than the EIP headroom (which moves on every provision).
OFFERINGS_TTL = 3600.0
_offerings_cache: dict[tuple[int, str], tuple[tuple, float, frozenset]] = {}


def invalidate_offerings(account_id: int) -> None:
    """Drop an account's cached instance-type offerings (key rotated)."""
    for k in [k for k in _offerings_cache if k[0] == account_id]:
        _offerings_cache.pop(k, None)


def curated_types(provider: str) -> tuple[dict, ...]:
    if provider == "aws":
        return CURATED_INSTANCE_TYPES
    from . import fleets
    return fleets.PROVIDERS[provider].instance_types


def _offerings_one(ec2, region: str, want: set[str]) -> set[str]:
    """The curated types EC2 offers in `region` (DescribeInstanceTypeOfferings,
    paginated), intersected with `want`."""
    got: set[str] = set()
    token = None
    while True:
        kw: dict = {"LocationType": "region",
                    "Filters": [{"Name": "instance-type",
                                 "Values": sorted(want)}], "MaxResults": 100}
        if token:
            kw["NextToken"] = token
        r = ec2.describe_instance_type_offerings(**kw)
        for o in r.get("InstanceTypeOfferings") or []:
            it = o.get("InstanceType")
            if it in want:
                got.add(it)
        token = r.get("NextToken")
        if not token:
            break
    return got


async def instance_type_offerings(account: CloudAccount,
                                  regions: list[str]) -> dict[str, set[str]]:
    """Which of the curated instance types each of `regions` offers, cached
    OFFERINGS_TTL per (account, region). Raises CloudError without a usable
    key. A region whose catalogue cannot be read maps to the empty set --
    unknown, not "offers everything": a type we cannot confirm is offered is
    not offered, the same rule the region/EIP reads follow.

    A region whose read RAISED is returned empty for this call but is NOT
    cached, so the next call retries it. A region read successfully -- even
    if it genuinely offers none of the curated types -- IS cached. See
    `read_all` for why that distinction matters."""
    secret = cloudcrypto.open_secret(account.secret_key_sealed)
    if not has_credentials(account) or not secret:
        raise CloudError("no usable access key and secret on the account")
    want = {t["instance_type"] for t in curated_types(account.provider)}
    sig = (account.access_key_id, account.secret_key_sealed)
    now = time.monotonic()
    out: dict[str, set[str]] = {}
    todo: list[str] = []
    for region in regions:
        hit = _offerings_cache.get((account.id, region))
        if hit and hit[0] == sig and now - hit[1] < OFFERINGS_TTL:
            out[region] = set(hit[2])
        elif region not in out:
            todo.append(region)

    def read_all() -> tuple[dict[str, set[str]], set[str]]:
        # Separate "the read RAISED" from "the read succeeded and the region
        # genuinely offers none of the curated types". The first must not be
        # cached; the second must. WHY: a transient failure (e.g. AccessDenied
        # while an IAM permission gap is being fixed) would otherwise poison
        # the cache for OFFERINGS_TTL -- an hour -- and the config panel keeps
        # showing "instance types could not be read for ..." long after the
        # cause is fixed. The old code returned an empty set for both cases
        # and cached both, so it could not tell a failed read from a
        # genuinely-empty one; `errored` is what lets the caller skip caching
        # only the failures.
        make = aws_client           # looked up per call so tests can swap it
        res: dict[str, set[str]] = {}
        errored: set[str] = set()
        for region in todo:
            try:
                if account.provider != "aws":
                    res[region] = fleet_for(account, region).offerings(want)
                    continue
                res[region] = _offerings_one(
                    make("ec2", account.access_key_id, secret, region),
                    region, want)
            except Exception:       # noqa: BLE001 -- unreadable now; empty THIS call, not cached
                res[region] = set()
                errored.add(region)
        return res, errored

    if todo:
        got, errored = await asyncio.to_thread(read_all)
        t = time.monotonic()
        for region, types in got.items():
            # A failed region is still returned empty for THIS call (so the
            # caller's "could not be read" note still appears this time), but
            # is not written to the cache -- the next call retries it instead
            # of serving a stale empty set for an hour.
            if region not in errored:
                _offerings_cache[(account.id, region)] = (
                    sig, t, frozenset(types))
            out[region] = types
    return out


def fit_note(vcpu: int, stats: dict) -> str:
    """A short, deterministic note on how a type's size sits against the
    current fleet. Neutral when the fleet has reported nothing: zero and
    "nothing has reported" are different answers and this says which."""
    cores = stats.get("cores")
    if not stats.get("n") or cores is None:
        return "no fleet telemetry yet; a general-purpose default"
    hot = stats.get("cpu_idle") is not None and stats["cpu_idle"] < 0.2
    if vcpu > cores + 0.5:
        return ("more CPU than the current fleet"
                + (", which is running hot" if hot else ""))
    if vcpu < cores - 0.5:
        return "smaller than the current fleet"
    return ("matches the current fleet"
            + (" (running hot -- consider larger)" if hot else ""))


def recommend_instance_types(offerings: dict[str, set[str]],
                             regions: list[str], stats: dict,
                             curated: tuple[dict, ...] = CURATED_INSTANCE_TYPES
                             ) -> list[dict]:
    """The curated types offered in the INTERSECTION of `regions` -- so one
    the autoscaler could launch in every selected region -- each annotated
    with vCPU, memory and a fit note from the current fleet. Pure.

    Only regions whose catalogue was actually read (a non-empty offering)
    count toward the intersection; one that could not be read is left out
    rather than zeroing the whole result, and the caller says so."""
    considered = [r for r in regions if offerings.get(r)]
    if not considered:
        return []
    common: set[str] = set.intersection(*(offerings[r] for r in considered))
    out = []
    for t in curated:
        if t["instance_type"] in common:
            out.append({**t, "offered_regions": considered,
                        "fit": fit_note(t["vcpu"], stats)})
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


#: Address work per (account, region) is serialized. A release-first swap
#: frees a slot and then fills it; with two in flight, Ghost B's allocate can
#: take the slot Ghost A just released and leave A with no address at all.
#: One lock per pair, per event loop (an asyncio.Lock belongs to the loop
#: that first waits on it, and the test suite runs several loops in turn).
_region_locks: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


@asynccontextmanager
async def region_lock(account_id: int, region: str):
    """Hold the address lock for this account and region."""
    loop = asyncio.get_running_loop()
    locks = _region_locks.setdefault(loop, {})
    lock = locks.setdefault((account_id, region), asyncio.Lock())
    async with lock:
        yield


#: Backoff for a failing scheduled cycle: the next attempt waits the
#: rotation interval times 2^failures, never more than this. A quota that
#: stays full should not be hammered every ten minutes by every Ghost.
CYCLE_BACKOFF_MAX = timedelta(hours=4)


def cycle_backoff(interval: timedelta, failures: int) -> timedelta:
    """How long after a failed cycle the next one is due."""
    if failures <= 0:
        return interval
    # Capped before the multiply so a long failure run cannot overflow.
    return min(interval * (2 ** min(failures, 16)), CYCLE_BACKOFF_MAX)


def cycle_due(agent: Agent, interval: timedelta, now: datetime) -> bool:
    """Whether a scheduled rotation should cycle this Ghost now: an
    interval after the last successful cycle, or -- while cycles are
    failing -- the backed-off delay after the last failed one."""
    # An IP ON HOLD never rotates on a schedule. The address is being held
    # precisely because something — a confirmed subdomain takeover — needs
    # it to stay put, and the scheduled rotation must not quietly move it
    # out from under that evidence. `cycle_ip` refuses it too, so a manual
    # or WAF-triggered cycle hits the same wall; this is the schedule's.
    if agent.ip_hold_at is not None:
        return False
    def aware(t: datetime | None) -> datetime | None:
        return t.replace(tzinfo=UTC) if t is not None and t.tzinfo is None else t
    fails = agent.cloud_cycle_failures or 0
    failed_at = aware(agent.cloud_cycle_failed_at)
    if fails > 0 and failed_at is not None:
        return now - failed_at >= cycle_backoff(interval, fails)
    last = aware(agent.cloud_ip_cycled_at)
    return last is None or now - last >= interval


def _stamp(body: str, now: datetime) -> str:
    return f"{body} (since {now:%Y-%m-%d %H:%M} UTC)"[:500]


def _note_failure(agent: Agent, body: str, now: datetime) -> None:
    """Count a failed cycle and say why -- once. The same failure again
    keeps the note and its "since" as they are: what an operator needs is
    how long it has been failing, not a fresh timestamp every tick that
    reads like a new problem."""
    agent.cloud_cycle_failures = (agent.cloud_cycle_failures or 0) + 1
    agent.cloud_cycle_failed_at = now
    body = body[:440]
    if not (agent.cloud_note or "").startswith(body + " (since "):
        agent.cloud_note = _stamp(body, now)


def _no_eip_body(e: BaseException) -> str:
    return (NO_EIP_QUOTA if _err_code(e) == QUOTA_FULL
            else f"no Elastic IP: {e}; will retry")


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


#: How long after launch a cloud Ghost may still be awaiting first contact
#: before the list says it probably never will. Boot, Docker install and
#: image pull take a few minutes; ten is well past that.
NEVER_CONNECTED_AFTER = timedelta(minutes=10)
NEVER_CONNECTED_HINT = ("never connected — check Server URL / TLS setting "
                        "with Test access")

#: Cloud states in which an instance is up and its Ghost should call in.
_LIVE_STATES = ("running", "cycling")


def cloud_hint(agent: Agent, now: datetime | None = None) -> str | None:
    """NEVER_CONNECTED_HINT for a live cloud Ghost that has not made first
    contact NEVER_CONNECTED_AFTER since it was created; else None. A
    hand-deployed Ghost never gets one: nothing says when it was started."""
    if (agent.cloud_account_id is None or agent.public_key
            or agent.retired_at is not None
            or agent.cloud_state not in _LIVE_STATES
            or agent.created_at is None):
        return None
    created = agent.created_at
    if created.tzinfo is None:
        created = created.replace(tzinfo=UTC)
    if (now or datetime.now(UTC)) - created < NEVER_CONNECTED_AFTER:
        return None
    return NEVER_CONNECTED_HINT


#: What a provision with no account says. The operator's next step is in it:
#: there are two places an account can be set, and either will do.
NO_ACCOUNT = ("No AWS account is configured. Configure one in Site settings "
              "-> AWS account, or in this project's settings -> AWS account.")


async def site_account(session: AsyncSession,
                       provider: str = "aws") -> CloudAccount | None:
    """The site-wide account (the row with no project), or None."""
    from sqlalchemy import select
    return (await session.execute(select(CloudAccount).where(
        CloudAccount.project_id.is_(None),
        CloudAccount.provider == provider))).scalar_one_or_none()


async def project_account(session: AsyncSession, project_id: int,
                          provider: str = "aws") -> CloudAccount | None:
    """This project's own account -- the override -- or None."""
    from sqlalchemy import select
    return (await session.execute(select(CloudAccount).where(
        CloudAccount.project_id == project_id,
        CloudAccount.provider == provider))).scalar_one_or_none()


#: Every provider, in the order an unnamed one is chosen.
PROVIDER_KEYS = ("aws", "digitalocean", "gcp", "azure")


async def effective_accounts(session: AsyncSession,
                             project_id: int) -> list[CloudAccount]:
    """The account in force for each provider that has one: the project's own,
    else the site's. In PROVIDER_KEYS order."""
    out = []
    for p in PROVIDER_KEYS:
        a = (await project_account(session, project_id, p)
             or await site_account(session, p))
        if a is not None:
            out.append(a)
    return out


async def effective_account(session: AsyncSession, project_id: int,
                            provider: str | None = None) -> CloudAccount | None:
    """The account a provision for this project uses NOW: its own if it has
    one, else the site's, else None. Only for new launches -- a Ghost
    already running keeps the row in `cloud_account_id`, so a later change
    of override does not strand it on credentials that never launched it.

    With no `provider` named: AWS if there is an AWS account at either scope
    (what every caller got before other providers existed), else the first
    provider that has one."""
    if provider is not None:
        return (await project_account(session, project_id, provider)
                or await site_account(session, provider))
    found = await effective_accounts(session, project_id)
    return found[0] if found else None


class CeilingError(CloudError):
    """The account already runs as many Ghosts as `max_instances` allows."""


async def check_ceiling(session: AsyncSession, account: CloudAccount,
                        count: int) -> None:
    """Raise CloudError if `count` more Ghosts is not allowed: fewer than
    one, or past the account's `max_instances`. Its own function so the
    router can refuse on it before the (network) server preflight.

    Counted per account ROW, whichever project launched them: the site
    account's ceiling is one budget shared by every project using it."""
    if count < 1:
        raise CloudError("count must be at least 1")
    running = await _running_count(session, account.id)
    if running + count > account.max_instances:
        where = (" across all projects using the site account"
                 if account.project_id is None else "")
        raise CeilingError(
            f"would exceed the account's ceiling of {account.max_instances} "
            f"instances ({running} already running{where}); raise it or "
            f"provision fewer")


class CapacityError(CloudError):
    """The region has fewer free Elastic IPs than Ghosts asked for. Nothing
    was launched. Its own class so the router can answer 409, not 400."""


#: Elastic IPs a provision in flight has claimed but not yet allocated,
#: per (account, region). Taken under `region_lock` together with the
#: headroom read, so two provisions at once cannot both count the same
#: free slots; given back one by one as each instance gets its address
#: (or fails), at which point the address count itself carries it.
_eip_reserved: dict[tuple[int, str], int] = {}


def _unreserve(key: tuple[int, str], n: int) -> None:
    left = _eip_reserved.get(key, 0) - n
    if left > 0:
        _eip_reserved[key] = left
    else:
        _eip_reserved.pop(key, None)


def capacity_refusal(h: dict, count: int, reserved: int = 0) -> str | None:
    """Why `count` Ghosts cannot be given an Elastic IP each in `h`'s
    region, or None. The cap is hard: a Ghost launched with no address of
    its own is outside rotation, which is the reason to launch it here.

    An unreadable quota still caps, at the AWS default it assumes, and
    says so. Addresses that could not be counted refuse outright: room
    that cannot be confirmed is not room."""
    region = h.get("region")
    noun = h.get("noun") or "Elastic IP"
    if h.get("free") is None:
        return (f"could not count the {noun}s in {region}"
                + (f" ({h['note']})" if h.get("note") else "")
                + "; the room for new Ghosts cannot be confirmed")
    k = max(h["free"] - reserved, 0)
    if count <= k:
        return None
    msg = (f"only {k} {noun}{'' if k == 1 else 's'} available in "
           f"{region}; request fewer or raise the quota")
    extra = []
    if h.get("quota_source") == "assumed":
        extra.append(f"the quota could not be read, so the "
                     f"{'AWS' if noun == 'Elastic IP' else 'provider'} default of "
                     f"{h['quota']} is assumed"
                     + (f": {h['note']}" if h.get("note") else ""))
    if reserved:
        extra.append(f"{reserved} held by a provision still in progress")
    return msg + (f" ({'; '.join(extra)})" if extra else "")


async def provision(session: AsyncSession, pr: Project, account: CloudAccount,
                    count: int, *, server_url: str, region: str | None = None,
                    fleet: AwsFleet | None = None,
                    instance_type: str | None = None, autoscaled: bool = False,
                    serves: str | None = None) -> list[Agent]:
    """Launch `count` Ghosts in `region` (default: the account's) and record
    them. Returns the new agent rows.

    Refuses (CapacityError) before anything is launched when the region
    has fewer free Elastic IPs than `count` -- read from AWS now, under the
    region's lock, less what other provisions in flight have claimed.

    The account's subnet, security group, key pair and pinned AMI all
    belong to ITS region, and EC2 ids do not cross regions: elsewhere the
    region's default VPC is used, with no security group or key pair, and
    the AMI is that region's current Amazon Linux.

    Each instance gets its own agent row and enrolment token up front, so the
    Ghost that boots finds the row waiting and claims it. A launch that fails
    leaves the row marked `error` rather than deleting it: the operator needs
    to see that a provision was attempted and why it did not arrive, not a
    silent short count.

    `instance_type` overrides the account's. `autoscaled` marks the rows as
    the autoscaler's from the moment they exist. `serves` is the region label
    the Ghost takes `geo`-routed work for.
    """
    from .routers.agents import unique_agent_name

    await check_ceiling(session, account, count)

    region = region or account.region
    home = region == account.region
    fleet = fleet or await asyncio.to_thread(fleet_for, account, region)

    key = (account.id, region)
    async with region_lock(account.id, region):
        h = await asyncio.to_thread(fleet.eip_headroom)
        why = capacity_refusal(h, count, _eip_reserved.get(key, 0))
        if why:
            raise CapacityError(why)
        _eip_reserved[key] = _eip_reserved.get(key, 0) + count
    held = count
    invalidate_regions(account.id)
    try:
        ami = ((account.ami_id if home else None)
               or await asyncio.to_thread(fleet.resolve_ami))
        created: list[Agent] = []
        for _ in range(count):
            try:
                created.append(await _provision_one(
                    session, pr, account, fleet, region, home, ami, server_url,
                    unique_agent_name(f"{pr.code.lower()}-cloud"),
                    instance_type=instance_type, autoscaled=autoscaled,
                    serves=serves))
            except CeilingError:
                # Another launch took the last slot after the check above.
                if not created:
                    raise
                break
            _unreserve(key, 1)
            held -= 1
    finally:
        _unreserve(key, held)
        invalidate_regions(account.id)   # whatever got allocated, or not

    await session.commit()
    for a in created:
        await session.refresh(a)
    return created


#: First half of the advisory lock key `_provision_one` takes per account.
_CEILING_LOCK = 0x6F6A01

#: A launch whose row still says `provisioning`, with no instance, after this
#: long was cut off by a restart. No launch step waits nearly as long.
LAUNCH_LOST_AFTER = timedelta(minutes=30)


async def recover_interrupted_launches(session: AsyncSession) -> int:
    """Mark launches a restart cut off as failed, so they stop counting
    against the account's ceiling. -> how many."""
    from sqlalchemy import update
    res = await session.execute(update(Agent).where(
        Agent.cloud_state == "provisioning", Agent.cloud_instance_id.is_(None),
        Agent.cloud_account_id.is_not(None),
        Agent.created_at < datetime.now(UTC) - LAUNCH_LOST_AFTER,
    ).values(cloud_state="error",
             cloud_note="launch interrupted by a restart; check the provider's "
                        "console for an instance with this Ghost's name"))
    await session.commit()
    return res.rowcount or 0


async def _provision_one(session: AsyncSession, pr: Project,
                         account: CloudAccount, fleet: AwsFleet, region: str,
                         home: bool, ami: str, server_url: str,
                         name: str, *, instance_type: str | None = None,
                         autoscaled: bool = False,
                         serves: str | None = None) -> Agent:
    """Launch, wait for, and address one Ghost. Raises only CeilingError,
    before anything exists: anything else that goes wrong is on the row."""
    from sqlalchemy import func, select
    tok_raw, keys = _mint_token()
    # Counted again under a lock on the account, and the row committed before
    # the lock goes: launches in parallel each see the others' rows, so
    # `max_instances` holds between them. Committed before the instance
    # exists, too, so a crash from here on leaves a row to look into.
    await session.execute(select(func.pg_advisory_xact_lock(
        _CEILING_LOCK, account.id)))
    await check_ceiling(session, account, 1)
    agent = Agent(
        project_id=pr.id, name=name, connection_mode="callback",
        target_os="linux", status="offline",
        cloud_account_id=account.id, cloud_region=region,
        cloud_provider=account.provider,
        cloud_state="provisioning", autoscaled=autoscaled, regions=serves,
        **keys)
    session.add(agent)
    await session.commit()

    user_data = build_user_data(server_url, tok_raw, name,
                                account.ghost_image,
                                insecure=bool(account.ghost_insecure),
                                auto_update=bool(account.ghost_auto_update),
                                memory_limit_mib=account.ghost_memory_limit_mib,
                                # Same hook on every Ghost this project
                                # launches -- hand-provisioned and
                                # autoscaled both reach here.
                                post_install=pr.ghost_post_install,
                                host_setup=getattr(fleet, "host_setup", None))

    # Inbound security group. An operator-set `security_group_id` is honoured
    # in the HOME region (their rules, their call); everywhere else -- and in
    # the home region when they set none -- ensure Oddjob's own named inbound
    # group in THIS region, so a Ghost's decoy page and callbacks are reachable
    # wherever the autoscaler launched it, not only at home. The subnet stays
    # home-only (the operator's subnet is region-scoped); outside the home
    # region EC2 uses the region's default subnet, and the group is ensured in
    # that same default VPC. Never fatal: a Ghost with no inbound group still
    # scans, so a failure here (a missing ec2:CreateSecurityGroup permission,
    # no default VPC) is noted on the Ghost and the launch goes on.
    notes: list[str] = []
    itype = instance_type or account.instance_type

    async def network(plan: dict | None) -> dict:
        """Launch arguments for the subnet and security group."""
        subnet_id = account.subnet_id if home else None
        sg_id = account.security_group_id if home else None
        extra: dict = {}
        if plan is not None:
            subnet_id = plan.get("subnet_id") or subnet_id
            # Never empty: launch() reads it as a yes.
            extra = {"ipv6": {"on": True, **plan}}
        if not sg_id or getattr(fleet, "extra_security_group", False):
            # The decoy port is per-Ghost (`Agent.welcome_port`, default 9443,
            # already in GHOST_INBOUND_PORTS); open this Ghost's if it was moved.
            want = set(GHOST_INBOUND_PORTS)
            if agent.welcome_port:
                want.add(int(agent.welcome_port))
            want_ports = tuple(sorted(want))
            try:
                made = await asyncio.to_thread(
                    fleet.ensure_ghost_sg, want_ports, subnet_id=subnet_id)
                sg_id = sg_id or made
                if plan is not None:
                    try:
                        await asyncio.to_thread(fleet.open_ipv6, want_ports,
                                                subnet_id=subnet_id, group=made)
                    except Exception as e:   # noqa: BLE001
                        notes.append(f"inbound IPv6 not opened: {e}")
            except Exception as e:   # noqa: BLE001 — provider errors are opaque
                notes.append(f"inbound not opened (decoy/callbacks will be dark): {e}")
        return {"subnet_id": subnet_id, "security_group_id": sg_id, **extra}

    plan: dict | None = None
    if account.ghost_ipv6:
        try:
            async with region_lock(account.id, region):
                plan = await asyncio.to_thread(
                    fleet.prepare_ipv6,
                    subnet_id=account.subnet_id if home else None,
                    security_group_id=account.security_group_id if home else None,
                    instance_type=itype,
                    reserved=_eip_reserved.get((account.id, region), 0))
        except Exception as e:   # noqa: BLE001 — provider errors are opaque
            notes.append(f"launched without IPv6: {e}")
    net = await network(plan)
    try:
        quota_note = await asyncio.to_thread(fleet.ensure_eip_quota)
    except Exception as e:      # noqa: BLE001 — never worth failing a launch
        quota_note = f"Elastic IP quota not checked: {_err_code(e)}"
    if quota_note:
        notes.append(quota_note)
    launch = functools.partial(
        asyncio.to_thread, fleet.launch, ami=ami, instance_type=itype,
        user_data=user_data, name=name,
        key_name=account.key_name if home else None)
    try:
        try:
            iid = await launch(**net)
        except Exception as e:   # noqa: BLE001 — provider errors are opaque
            # Once more without IPv6, but only when the provider said no: after
            # a lost answer the first instance may exist.
            if plan is None or not _refused(e):
                raise
            notes.append(f"launched without IPv6: {e}")
            iid = await launch(**await network(None))
        finally:
            agent.cloud_setup_note = "; ".join(notes)[:500] or None
    except Exception as e:       # noqa: BLE001 — provider errors are opaque
        agent.cloud_state = "error"
        agent.cloud_note = f"launch failed: {e}"[:500]
        # Set only when the instance may exist despite the failure.
        agent.cloud_instance_id = getattr(e, "instance_id", None)
        return agent
    # Recorded the moment it exists: whatever happens next, the row
    # names the instance, so it can be found and terminated.
    agent.cloud_instance_id = iid
    await session.commit()
    stage = "did not reach running"
    try:
        await asyncio.to_thread(fleet.wait_running, iid)
        noun = getattr(fleet, "ip_noun", "Elastic IP")
        stage = f"could not get {'an' if noun == 'Elastic IP' else 'a'} {noun}"
        async with region_lock(account.id, region):
            alloc, ip = await asyncio.to_thread(
                fleet.allocate_and_associate, iid,
                agent_id=agent.id, name=name)
    except Exception as e:       # noqa: BLE001 — provider errors are opaque
        # Anything after run_instances that leaves the instance without
        # its address: terminate it. That includes a full quota -- the
        # room was checked before launch, so this is someone outside
        # Oddjob taking the slot, and a Ghost without an Elastic IP of its
        # own is outside rotation, which is what it was launched for. A
        # half-provisioned instance also bills by the hour whether anyone
        # notices it or not. (This happened: five t3.mediums left running
        # behind five `error` rows.)
        try:
            await asyncio.to_thread(fleet.terminate_instance, iid)
            after = "instance terminated"
        except Exception as te:  # noqa: BLE001
            after = (f"terminate ALSO failed ({te}); the instance may "
                     f"still be running, terminate it by hand")
        agent.cloud_state = "error"
        agent.cloud_note = f"instance {iid} {stage}: {e}; {after}"[:500]
        return agent
    agent.cloud_eip_alloc_id = alloc
    agent.outbound_ip = ip
    agent.outbound_ip_source = "cloud-provision"
    agent.cloud_state = "running"
    agent.cloud_note = None
    # Start the rotation clock at provision, so the first scheduled
    # rotation is a full interval away rather than immediate on the
    # next sweep.
    agent.cloud_ip_cycled_at = datetime.now(UTC)
    return agent


#: The two states of a `ShellSession` that mean a listener is live: `open`
#: once a callback has landed, and `pending` while the Ghost is holding the
#: port waiting for one. A `pending` listener counts for the IP hold exactly
#: because that is the window a rotation would ruin -- the payload is already
#: out carrying the address, and nothing has dialled home yet.
OPEN_LISTENER_STATES = ("pending", "open")


async def _has_open_listener(session: AsyncSession, agent_id: int) -> bool:
    """Whether this Ghost is holding an OPEN C2 listener right now -- a
    reverse-shell session in `pending` or `open`.

    This is the live, COMPUTED half of the IP hold. It is never written to
    `ip_hold_at`: deriving it on demand means the hold releases itself the
    instant the listener closes, and that it can never clobber a manual or
    subdomain-takeover hold, which are the persistent kind. A held address
    that moved out from under a caught shell would cut the session's path
    home, so while one is open the IP does not rotate."""
    return bool(await session.scalar(
        select(ShellSession.id).where(
            ShellSession.agent_id == agent_id,
            ShellSession.state.in_(OPEN_LISTENER_STATES)).limit(1)))


async def agents_with_open_listener(
        session: AsyncSession, agent_ids: list[int]) -> set[int]:
    """Which of these Ghosts hold an open C2 listener -- one query for the
    whole set, for the callers that have many agents in hand and must not
    run a probe per row: the fleet list (which colours the IP-hold chip) and
    the scheduled rotation sweep (which pre-skips them before cycling)."""
    if not agent_ids:
        return set()
    return set((await session.execute(
        select(ShellSession.agent_id).where(
            ShellSession.agent_id.in_(agent_ids),
            ShellSession.state.in_(OPEN_LISTENER_STATES)).distinct())).scalars())


async def cycle_ip(session: AsyncSession, agent: Agent, account: CloudAccount,
                   *, fleet: AwsFleet | None = None) -> str:
    """Bind a fresh public IP to this Ghost's instance, in place. Returns the
    new address. The instance keeps running, so a scan mid-flight survives the
    swap — the point of reassociation over a stop/start.

    Serialized per account and region (`region_lock`), and the row is
    re-read once the lock is held: a cycle that waited behind another for
    the same Ghost must start from the address that one left, not the one
    it loaded before waiting.

    Raises CloudError on failure. The instance is still running either way,
    so the row goes back to `running`; the failure is counted (rotation backs
    off on it) and noted once. If a release-first swap freed the old address
    and could not get a new one, the row records no Elastic IP and the
    instance's auto-assigned public IP, and the next cycle allocates afresh."""
    if not agent.cloud_instance_id:
        raise CloudError("this Ghost is not on a cloud instance Oddjob manages")
    # An IP on hold does not move, however the cycle was asked for — a
    # manual "Cycle IP", a WAF-block rotation, or a scheduled one that
    # slipped past `cycle_due`. Refused rather than silently skipped so
    # the operator who clicked learns why nothing happened, and told to
    # clear the hold, which is the deliberate act that releases it.
    if agent.ip_hold_at is not None:
        raise CloudError(
            "this Ghost's IP is on hold and cannot rotate — "
            + (agent.ip_hold_reason or "clear the hold to rotate it"))
    # A live C2 listener holds the IP just as a manual hold does, but
    # computed rather than written: while a reverse shell is caught (or a
    # listener is waiting for one) the address must not move, or the
    # callback loses its way home. This releases itself when the listener
    # closes. Checked here — the one chokepoint every rotation path funnels
    # through (scheduled, WAF-triggered and manual) — so one guard covers
    # all three. The scheduled loop also pre-skips these to spare the log a
    # refusal per tick, but this is the hard wall.
    if await _has_open_listener(session, agent.id):
        raise CloudError(
            "a C2 listener is open on this Ghost; its IP is held until "
            "the listener closes")
    fleet = fleet or await asyncio.to_thread(
        fleet_for, account, agent.cloud_region)
    agent.cloud_state = "cycling"
    await session.commit()
    invalidate_regions(account.id)
    async with region_lock(account.id, agent.cloud_region or account.region):
        await session.refresh(agent)
        if agent.cloud_state in ("terminating", "terminated"):
            raise CloudError("this Ghost's instance was terminated meanwhile")
        try:
            res = await asyncio.to_thread(
                fleet.reassociate, agent.cloud_instance_id,
                agent.cloud_eip_alloc_id, agent_id=agent.id, name=agent.name,
                old_ip=agent.outbound_ip)
        except Exception as e:           # noqa: BLE001
            agent.cloud_state = "running"   # on the address it already had
            if agent.cloud_eip_alloc_id is None and _err_code(e) == QUOTA_FULL:
                _note_failure(agent, NO_EIP_QUOTA, datetime.now(UTC))
            else:
                _note_failure(agent, f"ip cycle failed: {e}", datetime.now(UTC))
            await session.commit()
            raise CloudError(f"could not cycle the IP: {e}") from e
        now = datetime.now(UTC)
        agent.cloud_state = "running"
        if res["alloc"] is None:
            # The swap released the old address and lost the slot.
            err = res["error"]
            agent.cloud_eip_alloc_id = None
            agent.outbound_ip = res["ip"]
            agent.outbound_ip_source = "cloud-auto"
            _note_failure(agent, _no_eip_body(err), now)
            await session.commit()
            where = (f"its auto-assigned public IP {res['ip']}" if res["ip"]
                     else "no public IP Oddjob could read")
            raise CloudError(
                f"released the old Elastic IP to make room but could not "
                f"allocate a new one ({err}); the instance is on {where}")
        agent.cloud_eip_alloc_id = res["alloc"]
        agent.outbound_ip = res["ip"]
        agent.outbound_ip_source = "cloud-cycle"
        agent.cloud_note = None
        agent.cloud_cycle_failures = 0
        agent.cloud_cycle_failed_at = None
        agent.cloud_ip_cycled_at = now
        agent.cloud_ip_cycles = (agent.cloud_ip_cycles or 0) + 1
        if res["swapped"]:
            agent.cloud_note = ("cycled by release-first swap: the Elastic IP "
                                "quota is full (brief IP gap)")
        if res["leaked"]:
            _record_leak(agent, res["leaked"], "ip cycle")
            agent.cloud_note = (f"previous Elastic IP {res['leaked']} could not "
                                f"be released; the sweep will retry")
        await session.commit()
    return res["ip"]


async def terminate(session: AsyncSession, agent: Agent, account: CloudAccount,
                    *, fleet: AwsFleet | None = None) -> None:
    """Terminate the instance and release its address. The agent row is left
    for the caller to retire — this only deals with the cloud side. An
    address EC2 would not let go of is recorded on the row
    (`cloud_eip_leaked`), not forgotten; `sweep_addresses` retries it.

    Once that is done, a background check (`_eni_followup`) waits a bounded
    time for the instance to be `terminated` and deletes any of its network
    interfaces left `available`; `drain_followups` awaits it."""
    if not agent.cloud_instance_id:
        return
    fleet = fleet or await asyncio.to_thread(
        fleet_for, account, agent.cloud_region)
    if account.provider in (None, "aws"):
        await _terminate(session, agent, account, fleet)
        return
    # The other clouds' cycles run for minutes, detached from the loop: wait
    # for one in progress, so it cannot mark a terminated Ghost running.
    async with region_lock(account.id, agent.cloud_region or account.region):
        await session.refresh(agent)
        await _terminate(session, agent, account, fleet)


async def _terminate(session: AsyncSession, agent: Agent, account: CloudAccount,
                     fleet: AwsFleet) -> None:
    agent.cloud_state = "terminating"
    await session.commit()
    invalidate_regions(account.id)
    iid = agent.cloud_instance_id
    # Read before the terminate: once the instance is gone its interfaces
    # are no longer listed on it, and these ids are how the follow-up
    # checks they went with it.
    enis = await asyncio.to_thread(fleet.instance_enis, iid)
    try:
        leaked = await asyncio.to_thread(
            fleet.terminate, iid, agent.cloud_eip_alloc_id)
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
    # The ENI check waits up to a minute for `terminated`; the operator is
    # not kept waiting on it. It writes nothing to the database: an
    # interface it cannot delete is tagged, and the sweep collects it.
    _spawn(_eni_followup(fleet, iid, enis))


#: Ghosts whose scheduled cycle is running on its own, and how many may.
_cycling: set[int] = set()
DETACHED_CYCLES = 8


def oldest_due_first(pairs: list[tuple[CloudAccount, Agent]]) -> list:
    """Longest-waiting first, across accounts, so that a pass that runs out
    of time does not starve the same accounts every time."""
    def last(pair) -> datetime:
        a = pair[1]
        seen = [t if t.tzinfo else t.replace(tzinfo=UTC)
                for t in (a.cloud_ip_cycled_at, a.cloud_cycle_failed_at) if t]
        return max(seen, default=datetime.min.replace(tzinfo=UTC))
    return sorted(pairs, key=last)


def start_cycle(agent_id: int, account_id: int) -> bool:
    """Cycle a Ghost in a task of its own, which no sweep timeout cancels
    half-way (an Azure operation can take minutes)."""
    if agent_id in _cycling or len(_cycling) >= DETACHED_CYCLES:
        return False
    _cycling.add(agent_id)
    _spawn(_detached_cycle(agent_id, account_id))
    return True


async def _detached_cycle(agent_id: int, account_id: int) -> None:
    from .db import SessionLocal
    from .events import broker
    from .models import Project
    try:
        async with SessionLocal() as s:
            agent = await s.get(Agent, agent_id)
            account = await s.get(CloudAccount, account_id)
            if agent is None or account is None or agent.cloud_state != "running":
                return
            ip = await cycle_ip(s, agent, account)
            pr = await s.get(Project, agent.project_id)
            await broker.publish("agents", action="update",
                                 project=pr.code if pr else None)
            log.info("cloud: rotated %s -> %s", agent.name, ip)
    except Exception as e:          # noqa: BLE001 -- nobody awaits this
        log.warning("cloud: rotate of agent %s failed: %s", agent_id, e)
    finally:
        _cycling.discard(agent_id)


async def recover_interrupted_cycles(session: AsyncSession) -> int:
    """At startup: a restart mid-cycle leaves a Ghost "cycling", which no
    scheduled pass selects. AWS is left as it always was."""
    from sqlalchemy import update
    res = await session.execute(update(Agent).where(
        Agent.cloud_state == "cycling",
        Agent.cloud_provider.is_not(None), Agent.cloud_provider != "aws").values(
        cloud_state="running",
        cloud_note="an IP cycle was interrupted; the next one will redo it"))
    await session.commit()
    return res.rowcount


#: Post-terminate ENI checks still running. Held so the event loop does
#: not garbage-collect a task it only weakly references.
_followups: set[asyncio.Task] = set()


def _spawn(coro) -> None:
    t = asyncio.get_running_loop().create_task(coro)
    _followups.add(t)
    t.add_done_callback(_followups.discard)


async def drain_followups() -> None:
    """Wait for this loop's post-terminate ENI checks to finish. For tests
    and for anything that must not exit with one in flight."""
    loop = asyncio.get_running_loop()
    while mine := [t for t in _followups if t.get_loop() is loop]:
        await asyncio.gather(*mine, return_exceptions=True)


async def _eni_followup(fleet: AwsFleet, instance_id: str,
                        enis: list[str]) -> dict:
    try:
        res = await asyncio.to_thread(fleet.cleanup_enis, instance_id, enis)
    except Exception as e:              # noqa: BLE001 — best effort
        log.warning("cloud: ENI check after terminating %s failed: %s",
                    instance_id, e)
        return {}
    if res.get("deleted"):
        log.info("cloud: deleted ENI(s) %s left by %s", res["deleted"],
                 instance_id)
    if res.get("remaining"):
        log.warning("cloud: ENI(s) %s of %s still present after terminate; "
                    "the sweep will retry", res["remaining"], instance_id)
    return res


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
    named by an agent row is never touched.

    Then network interfaces: an ENI tagged `oddjob=ghost` and `available`
    is deleted. One untagged, tagged otherwise, or in use never is.

    `fleet_for_region` is a callable region -> fleet (tests pass a fake);
    by default the account's credentials. -> {"released": [...],
    "still_leaked": [...], "enis_deleted": [...], "eni_errors": [...]}.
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
    enis_deleted: list[str] = []
    eni_errors: list[str] = []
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
        # Orphaned interfaces: tagged oddjob=ghost and `available`, i.e.
        # attached to nothing. A Ghost's ENI is deleted with its instance
        # (DeleteOnTermination); one that outlived it is billed nothing but
        # holds a subnet address and is clutter nobody else will remove.
        # Its own try: a key whose policy predates DescribeNetworkInterfaces
        # must not stop the address sweep above from being recorded.
        try:
            for n in await asyncio.to_thread(fleet.orphan_enis):
                eni = n["NetworkInterfaceId"]
                if await asyncio.to_thread(fleet.delete_eni, eni):
                    enis_deleted.append(eni)
                    log.info("cloud: deleted orphaned ENI %s in %s", eni, region)
        except Exception as e:          # noqa: BLE001
            log.warning("cloud: ENI sweep in %s failed: %s", region, e)
            eni_errors.append(f"{region}: {e}"[:300])
    await session.commit()
    return {"released": released, "still_leaked": still,
            "enis_deleted": enis_deleted, "eni_errors": eni_errors}
