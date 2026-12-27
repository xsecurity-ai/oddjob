"""Which Ghosts may take work whose targets are only on IPv6.

A Ghost says whether its IPv6 works (`agents.ipv6_ok`): it made a
connection over it, not only found an address. Work for a target with no
IPv4 goes only to a Ghost that said yes. One that never said -- an older
build -- counts as no: it would report such a target as down.

A task with any target reachable over IPv4 goes anywhere. The Ghost names
the part it could not test.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta

from sqlalchemy import exists, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Agent, AgentTask, DnsRecord, Target, TargetAddress, target_address_links
from .scopegate import TARGET_KEYS, as_host, task_hosts
from .targetshare import in_project

#: Kinds that send traffic to their targets. The same list as `ipv6Kinds`
#: in ghost/internal/tasks/ipv6.go. A DNS lookup or a passive source works
#: over either family.
KINDS = frozenset({
    "nmap", "masscan", "portscan", "httpx", "nuclei", "nuclei_tech",
    "nuclei_confirm", "nuclei_dast", "katana", "gobuster", "vhost", "screenshot",
    "browse", "browser_replay", "replay", "testssl", "poc",
    "params", "xss", "jwt_active", "graphql", "smb_shares"})

#: How long a task stays out of the queue window of Ghosts without IPv6.
#: Without this, a window's worth of such tasks would hide all other work
#: from them. Short, because a DNS answer can change what the task needs.
HIDE_FOR = timedelta(minutes=5)

WAIT_REASON = "no online Ghost has working IPv6, and its targets have no IPv4 address"


def _family(host: str) -> int | None:
    """4 or 6 for an address or range, None for a name."""
    try:
        # `a-b` is a range by its ends; the first says which family.
        net = ipaddress.ip_network(re.split("[%-]", host, maxsplit=1)[0], strict=False)
    except ValueError:
        return None
    if net.version == 6 and net.network_address.ipv4_mapped is None:
        return 6
    return 4


async def names_only_on_ipv6(session: AsyncSession, project_id: int) -> set[str]:
    """Hosts of this project with an IPv6 address on record and no IPv4 one."""
    links = target_address_links.c

    def has(version: int):
        return exists(select(1).select_from(target_address_links)
                      .join(TargetAddress, TargetAddress.id == links.address_id)
                      .where(links.target_id == Target.id,
                             TargetAddress.version == version))
    rows = (await session.execute(select(Target.host).where(
        in_project(project_id), has(6), ~has(4),
        ~exists(select(1).where(DnsRecord.target_id == Target.id,
                                DnsRecord.rtype == "A"))))).scalars()
    return {h.lower().rstrip(".") for h in rows}


def needs(kind: str, args: dict | str | None, names: set[str]) -> bool:
    """Whether a task's targets are all on IPv6 only. `names` is what
    `names_only_on_ipv6` gave."""
    hosts = _hosts(kind, args)
    families = [_family(h) for h in hosts]
    return bool(hosts) and 4 not in families and all(
        f == 6 or h in names for h, f in zip(hosts, families, strict=True))


def _hosts(kind: str, args: dict | str | None) -> list[str]:
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            return []
    if kind not in KINDS or not isinstance(args, dict):
        return []
    return [as_host(h) for h in task_hosts({k: args[k] for k in TARGET_KEYS if k in args})]


class Needs:
    """Whether a task's targets are all on IPv6 only. Reads the project's
    names once, and only when a task names one."""

    def __init__(self, session: AsyncSession, project_id: int) -> None:
        self._session, self._project_id = session, project_id
        self._names: set[str] | None = None

    async def __call__(self, kind: str, args: dict | str | None) -> bool:
        hosts = _hosts(kind, args)
        families = [_family(h) for h in hosts]
        if self._names is None and None in families and 4 not in families:
            self._names = await names_only_on_ipv6(self._session, self._project_id)
        return needs(kind, args, self._names or set())


def visible(now: datetime):
    """SQL: tasks a Ghost without IPv6 should look at."""
    return or_(AgentTask.ipv6_wait_until.is_(None), AgentTask.ipv6_wait_until < now)


async def holds_back(needs: Needs, a: Agent, task: AgentTask, now: datetime) -> bool:
    """Whether this Ghost must leave the task. Marks it as waiting."""
    if a.ipv6_ok:
        return False
    if await needs(task.kind, task.args):
        task.ipv6_wait_until = now + HIDE_FOR
        return True
    if task.ipv6_wait_until is not None:
        task.ipv6_wait_until = None
    return False


def waiting():
    """SQL: a queued task found to need IPv6 and passed over for it."""
    return AgentTask.ipv6_wait_until.is_not(None)
