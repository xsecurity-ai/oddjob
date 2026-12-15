"""Subdomain takeover, proved by our own decoy page.

A different, stronger method than `takeover.py`: that one reads a CNAME
chain and judges whether the name it points at is unclaimed. This one
catches the case where the client's record points at an ADDRESS — an
Elastic IP a provider just reassigned to one of our Ghosts. The moment a
Ghost is handed a new PUBLIC egress address, any client FQDN whose DNS
still resolves to that address now resolves to OUR Ghost, and we can
prove it outright rather than infer it.

The proof is the Ghost's decoy: a 100%-static "Welcome to Oddjob" page it
serves on `welcome_port`. We find the names landing on the new address
the way the Ghost's `reverse_ip` does — resolve the names we know forward,
keep the ones on the address — then fetch the page over HTTP. A body of
"Welcome to Oddjob" is a page only our Ghost serves, so the FQDN is
answering from our infrastructure: the takeover is real, not a guess from
a name that merely points near us.

A confirmed takeover is filed in Collateral Damage, and the Ghost's IP is
put ON HOLD so the next scheduled rotation cannot move the address out
from under the evidence (the dangling record would then resolve to
nothing and the finding could not be re-confirmed).

Resolution and the HTTP fetch are module-level functions so a test can
replace them without a network. Nil from either is the SAFE answer — no
candidate, no proof — never a false positive: a takeover is only ever
filed on a page body we actually read and recognised.

Best-effort throughout: this runs in the background off an IP change and
must never take a registration or a rotation down with it.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket
from datetime import UTC, datetime

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import audit, collateral, targetshare
from .db import SessionLocal
from .events import broker
from .lookups import is_ip
from .models import Agent, Project, Target

log = logging.getLogger("oddjob.decoy")

#: The body the Ghost's decoy page serves, and the whole of the proof.
#: Shared with the Ghost's welcome server (`ghost/internal/welcome`) — if
#: one changes the other must, or a live takeover reads as clean. Matched
#: as a substring so a trailing newline or a wrapping element cannot
#: defeat it.
MARKER = "Welcome to Oddjob"

#: Ceilings, so one rotation cannot turn into an unbounded sweep. A
#: project with tens of thousands of hosts still resolves a bounded
#: slice; the names most likely to dangle are the ones already in the
#: inventory, which this covers.
MAX_CANDIDATES = 2000
RESOLVE_CONCURRENCY = 50
FETCH_TIMEOUT_S = 5.0

#: Domain suffixes that belong to a hosting or cloud provider, not to a
#: client. A name under one of these is the provider's OWN name for an
#: address — `ec2-203-0-113-77.compute-1.amazonaws.com`, a `*.cloudapp.net`
#: vanity — reassigned together with the IP and never a takeover. These
#: matter most on the PTR path: our own EIP's reverse name forward-resolves
#: straight back to us and our decoy answers it, so without this filter we
#: would file our own cloud hostname as a finding. A real takeover is a
#: COMPANY name (acme.example) that still points at us. Matched on a dotted
#: boundary, so "notamazonaws.com" is not caught.
PROVIDER_SUFFIXES = (
    # AWS
    "amazonaws.com", "amazonaws.com.cn", "aws.dev", "compute.internal",
    "ec2.internal", "awsglobalaccelerator.com", "elasticbeanstalk.com",
    # Azure
    "cloudapp.net", "cloudapp.azure.com", "azure.com", "azurewebsites.net",
    "azure-dns.com", "azure-dns.net", "azureedge.net", "trafficmanager.net",
    "windows.net", "azurecontainer.io", "azurefd.net",
    # GCP
    "googleusercontent.com", "appspot.com", "google.internal", "gcp.gvt2.com",
    "run.app", "cloudfunctions.net",
    # Other hosting / CDN / IaaS
    "cloudfront.net", "akamaitechnologies.com", "akamaiedge.net",
    "digitaloceanspaces.com", "ondigitalocean.app", "linodeusercontent.com",
    "members.linode.com", "vultrusercontent.com", "vultr.com",
    "your-server.de", "hetzner.com", "oraclecloud.com", "oraclevcn.com",
    "cloudflare.net", "fastly.net", "herokuapp.com", "rackspacecloud.com",
    "ovh.net", "scw.cloud",
)

#: A reverse/auto hostname that encodes the IP itself, e.g.
#: `ip-10-0-1-7.…`, `ec2-203-0-113-77.…`, `host-1-2-3-4.…`. Provider or
#: ISP machinery, never a client's chosen name. Anchored at the start.
_AUTO_PTR = re.compile(
    r"^(?:ip|ec2|host|static|dynamic|dhcp|cpe|pool|nat|vps|srv)"
    r"[-.]?\d{1,3}[-.]\d{1,3}[-.]\d{1,3}[-.]\d{1,3}\b", re.I)


def is_company_name(name: str) -> bool:
    """Whether `name` is a client's own FQDN, and so a real takeover
    candidate — not a provider/reverse name reassigned with the address.

    Rejects bare addresses, the IP-encoding reverse names, and anything
    under a known hosting/cloud suffix. A wildcard record is fine: it is a
    concrete name like `app.dbtlabs.example` that happens to resolve via a
    `*.dbtlabs.example` entry, which this accepts and the resolve step then
    confirms actually lands on us."""
    n = (name or "").strip().rstrip(".").lower()
    if not n or is_ip(n):
        return False
    if _AUTO_PTR.match(n):
        return False
    return not any(n == suf or n.endswith("." + suf)
                   for suf in PROVIDER_SUFFIXES)


def is_public_ip(ip: str | None) -> bool:
    """A globally-routable address — the only kind a client could point a
    public DNS record at, and so the only kind worth checking. A private
    or container address (172.17.x, 10.x) is never a takeover candidate."""
    try:
        return ipaddress.ip_address((ip or "").strip()).is_global
    except ValueError:
        return False


async def _resolve_forward(name: str) -> set[str]:
    """Every address `name` resolves to, from THIS server's resolver.
    Empty on any failure — a name that does not resolve is not a sighting,
    which is exactly the clean answer. Overridable in tests."""
    try:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (OSError, socket.gaierror):
        return set()
    return {info[4][0] for info in infos if info[4]}


async def _reverse_ptr(ip: str) -> set[str]:
    """The PTR name(s) for `ip`, if any. This is the address OWNER's name,
    not the client's — kept only as an extra candidate, and believed only
    once it forward-resolves back onto the IP. Empty on failure.
    Overridable in tests."""
    try:
        host, aliases, _ = await asyncio.to_thread(socket.gethostbyaddr, ip)
    except (OSError, socket.herror, socket.gaierror):
        return set()
    return {h.rstrip(".").lower() for h in ([host, *aliases]) if h}


async def _fetch(url: str) -> str | None:
    """GET `url` and return the body text, or None on any failure.

    Plain HTTP (the decoy answers in the clear, as the operator asked),
    no redirects followed (a redirect is somebody else's server), a hard
    timeout, and only the first few KiB read — the marker is at the top of
    a one-line page and reading a hostile endpoint's unbounded body is how
    a prober hangs. Overridable in tests."""
    try:
        async with httpx.AsyncClient(
                follow_redirects=False, timeout=FETCH_TIMEOUT_S) as client:
            resp = await client.get(url)
            return resp.text[:8192]
    except (httpx.HTTPError, OSError):
        return None


async def _known_fqdns(session: AsyncSession, project_id: int) -> list[str]:
    """The project's own hostnames — the names most likely to dangle.

    `Target.host` for this project, minus bare addresses and the mobile
    and cloud assets that are not DNS names. Through `targetshare` so a
    name shared INTO this project counts too — a dangling record is a
    dangling record whoever first logged it. Bounded: the inventory can
    be enormous and this runs on every rotation."""
    rows = (await session.execute(
        select(Target.host).where(
            targetshare.in_project(project_id),
            Target.kind == "host").limit(MAX_CANDIDATES * 4))).scalars().all()
    out: list[str] = []
    seen: set[str] = set()
    for h in rows:
        name = (h or "").strip().rstrip(".").lower()
        if not name or name in seen or is_ip(name):
            continue
        seen.add(name)
        out.append(name)
        if len(out) >= MAX_CANDIDATES:
            break
    return out


async def candidates_for(session: AsyncSession, project_id: int,
                         ip: str) -> list[str]:
    """Known FQDNs that resolve to `ip`, plus any PTR name that does too.

    The same question the Ghost's `reverse_ip` answers — "which names land
    HERE" — and the same method: resolve the names we know forward and
    keep the ones on the address. A third-party reverse-IP API would
    answer "what is in this IP's reverse zone", the owner's choice and not
    the client's dangling record, so it is deliberately not used.

    Only COMPANY names survive: a provider/reverse name (our own EIP's
    `ec2-….amazonaws.com`, a `*.cloudapp.net`) resolves back to us and our
    decoy answers it, but it moved with the address and is not a takeover.
    `is_company_name` drops those before they can be filed."""
    names = [n for n in await _known_fqdns(session, project_id)
             if is_company_name(n)]
    hits: list[str] = []
    sem = asyncio.Semaphore(RESOLVE_CONCURRENCY)

    async def check(name: str) -> None:
        async with sem:
            if ip in await _resolve_forward(name):
                hits.append(name)

    await asyncio.gather(*(check(n) for n in names))

    # The PTR name is a candidate only if it is a client's own name AND
    # forward-resolves onto the IP: a reverse zone can say anything, the
    # provider's own reverse name is not a finding, and a name that does
    # not resolve back is not one a client's traffic would reach.
    for ptr in await _reverse_ptr(ip):
        if (ptr not in hits and is_company_name(ptr)
                and ip in await _resolve_forward(ptr)):
            hits.append(ptr)
    return sorted(set(hits))


async def _confirm(fqdn: str, port: int) -> bool:
    """Fetch the decoy over HTTP at the FQDN and recognise our page."""
    body = await _fetch(f"http://{fqdn}:{port}/")
    return body is not None and MARKER in body


async def check(session: AsyncSession, agent_id: int, ip: str) -> int:
    """Look for a takeover of `ip` by this Ghost. -> number confirmed.

    Loads the Ghost fresh (this runs after the registration that changed
    the address has committed), finds the names landing on `ip`, fetches
    the decoy at each, and for every one that answers with our page files
    a Collateral Damage sighting and — once — puts the Ghost's IP on hold.
    Commits its own work. Never raises."""
    try:
        agent = await session.get(Agent, agent_id)
        if agent is None or not agent.welcome_enabled:
            return 0
        # The address may already have rotated again, or a hold may already
        # be set from a prior run; trust the row, not the value we were
        # scheduled with.
        if agent.outbound_ip != ip or not is_public_ip(ip):
            return 0
        port = agent.welcome_port or 9443
        project = await session.get(Project, agent.project_id)
        if project is None:
            return 0

        confirmed: list[str] = []
        for fqdn in await candidates_for(session, agent.project_id, ip):
            if not await _confirm(fqdn, port):
                continue
            confirmed.append(fqdn)
            await collateral.remember(
                session, agent.project_id, "fqdn", fqdn,
                source="reverse_ip", seen_near=ip,
                reason=(f"SUBDOMAIN TAKEOVER — {fqdn} resolves to Ghost "
                        f"{agent.name} ({ip}) and that address served the "
                        f"Oddjob decoy page on port {port}. A client DNS "
                        f"record points at infrastructure we control."))
            await audit.record(
                session, "backend", "ghost.takeover",
                username=f"ghost:{agent.name}", project_code=project.code,
                detail=(f"subdomain takeover: {fqdn} → {agent.name} "
                        f"({ip}:{port}) served the Oddjob decoy page"))

        if confirmed and agent.ip_hold_at is None:
            agent.ip_hold_at = datetime.now(UTC)
            agent.ip_hold_reason = (
                f"Subdomain takeover confirmed: {', '.join(confirmed[:5])}"
                + (f" and {len(confirmed) - 5} more" if len(confirmed) > 5 else "")
                + f" resolve to {ip} and served the Oddjob decoy page. The "
                  "address is held so it cannot rotate out from under the "
                  "evidence; clear the hold to let it rotate again.")
            await audit.record(
                session, "backend", "ghost.ip_hold",
                username=f"ghost:{agent.name}", project_code=project.code,
                detail=(f"{agent.name} IP {ip} put on hold — "
                        f"{len(confirmed)} subdomain takeover(s) confirmed"))

        if confirmed:
            await session.commit()
            await broker.publish("agents", action="takeover", project=project.code)
        return len(confirmed)
    except Exception:                                # noqa: BLE001
        log.exception("decoy takeover check failed for agent %s ip %s",
                      agent_id, ip)
        return 0


async def _run(agent_id: int, ip: str) -> None:
    async with SessionLocal() as session:
        await check(session, agent_id, ip)


#: Live background checks, kept referenced so the event loop does not
#: garbage-collect a task that is still running (asyncio keeps only weak
#: references to bare tasks).
_INFLIGHT: set[asyncio.Task] = set()


def schedule(agent_id: int, ip: str) -> None:
    """Fire-and-forget the check off an IP change, so registration returns
    at once. Best-effort: a check lost to a restart is retried the next
    time the address changes, and the hold, once set, survives regardless.
    Only for public addresses — a private one is never a takeover candidate
    and resolving the inventory against it is waste."""
    if not is_public_ip(ip):
        return
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return
    task = asyncio.create_task(_run(agent_id, ip))
    _INFLIGHT.add(task)
    task.add_done_callback(_INFLIGHT.discard)
