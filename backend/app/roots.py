"""Which registrable zones a project could enumerate under.

One implementation, deliberately, because there were two and they
disagreed — which is the failure this module exists to end.

The "Search for more domains" dialog asked `/domains/roots`, which
derives zones from every hostname the project has seen and from the
scope entries, both `fqdn` and `wildcard`. The `auto_amass` standing
order asked its own snapshot, which derived them from `Target.host`
alone and read only `wildcard` scope rows. So the dialog kept
offering zones the standing order could not see, and an operator with
the toggle on still found work waiting every time they looked.

Projects with only `fqdn` scope entries had no standing-order scope.
The narrower sweep also missed alternate names and TLS SANs.

`tasked_subjects` carries the same warning for the same reason — two
implementations of "has this been done" would disagree, invisibly.
This is that lesson applied to "what is there to do".
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import clouds
from . import domains as gen
from .cooperate import Slicer
from .hosts import dns_subject, valid_reg_name
from .models import ProjectScope, Target, WebAddress
from .targetshare import in_project

#: Hostnames embedded in free text — certificate SANs, mostly.
_NAME_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                      r"[a-z]{2,24}\b", re.I)


def names_in(text: str) -> set[str]:
    return {m.group(0).lower().rstrip(".") for m in _NAME_RE.finditer(text or "")}


async def known_hosts(session: AsyncSession, project_id: int) -> list[str]:
    """Every hostname the project has seen, from every source.

    Not just the target list: alternate names from DNS and TLS, and the
    hosts of web addresses, are exactly the material that makes a
    suggestion good — and they are the names most often absent from the
    inventory, because nobody got round to adding them.

    A target whose kind says its identifier is not a DNS name
    contributes everything EXCEPT that identifier. See `dns_subject`:
    an ARN or a bundle id is not a hostname, and `registrable()` on
    one invents a zone that belongs to somebody else. The alternate
    names and SANs recorded against the same row were observed by
    asking DNS, so they are real names and stay.
    """
    out: set[str] = set()
    # Sliced (issue #511): JSON over every target, and this runs every
    # standing-orders cycle.
    slicer = Slicer()
    rows = (await session.execute(
        select(Target.host, Target.hostnames, Target.extra, Target.kind)
        .where(in_project(project_id)))).all()
    for host, names_json, extra_json, kind in rows:
        await slicer.tick()
        if host and dns_subject(kind):
            out.add(host.lower())
        for blob, key in ((names_json, None), (extra_json, "hostscripts")):
            if not blob:
                continue
            try:
                data = json.loads(blob)
            except (TypeError, ValueError):
                continue
            if isinstance(data, list):
                out.update(str(x).lower() for x in data if x)
            elif isinstance(data, dict) and key:
                # TLS SANs captured by nmap's ssl-cert script are a rich
                # source of names nothing else has recorded.
                for script_out in data.get(key, {}).values() if isinstance(
                        data.get(key), dict) else []:
                    out.update(names_in(str(script_out)))
        if extra_json:
            try:
                ex = json.loads(extra_json)
            except (TypeError, ValueError):
                ex = {}
            if isinstance(ex, dict):
                for v in ex.values():
                    if isinstance(v, dict):
                        for vv in v.values():
                            if isinstance(vv, str):
                                out.update(names_in(vv))

    # `scheme://authority` per URL, collapsed in SQL. This read every
    # `web_addresses` row and ran `urlsplit` on each -- ~1.5M on a large
    # project, every standing-orders cycle, on the event loop (#511) --
    # to arrive at a few thousand hosts. The prefix stops before the
    # first `/`, `?` or `#` after `//`, which is exactly where urlsplit
    # ends the netloc, so `urlsplit(prefix).hostname` is the same answer
    # `urlsplit(url).hostname` gave. A URL with no `//` has no hostname
    # either way; its NULL prefix is skipped. The same move
    # `webtargets.discoverable` made for the same reason.
    prefix = func.substring(WebAddress.url, "^[^/]*//[^/?#]*")
    urls = (await session.execute(
        select(prefix).join(Target, Target.id == WebAddress.target_id)
        .where(in_project(project_id)).distinct())).scalars().all()
    for u in urls:
        await slicer.tick()
        if not u:
            continue
        try:
            h = (urlsplit(u).hostname or "").lower()
        except ValueError:
            # A malformed netloc (an unclosed `[`) raised here before too,
            # on the whole URL, and failed the entire walk -- one bad row
            # stopped every zone being enumerated. Skipped instead: it
            # has no hostname to contribute either way.
            continue
        if h:
            out.add(h)
    return sorted(x for x in out if x and "." in x)


async def scope_roots(session: AsyncSession, project_id: int) -> set[str]:
    """Zones the SCOPE names, from both kinds of entry.

    Both kinds, and that is the bug this function was extracted to
    fix: reading only `wildcard` leaves a project scoped entirely by
    `fqdn` with nothing to enumerate.

    A wildcard NAMES its zone, so it is taken as written. A plain
    hostname does not, so the registrable domain is inferred — and the
    inference stays out of the way of an authority that wrote the zone
    down, because `registrable()` turns `*.sub.acme.example` into
    `acme.example` and `*.example.com.ve` into the public suffix
    `com.ve`.

    Excluded entries are left out rather than offered and refused
    later: proposing work that the gate is certain to reject is noise
    in every cycle, for ever.
    """
    out: set[str] = set()
    for value, included, kind in (await session.execute(
            select(ProjectScope.value, ProjectScope.included, ProjectScope.kind)
            .where(ProjectScope.project_id == project_id,
                   ProjectScope.kind.in_(("fqdn", "wildcard"))))).all():
        if not included:
            continue
        v = (value or "").strip().lstrip("*.").lower()
        if not v:
            continue
        r = v if kind == "wildcard" else gen.registrable(v)
        if r and "." in r:
            out.add(r)
    return out


async def enumerable_roots(session: AsyncSession, project_id: int) -> set[str]:
    """Every zone worth handing to amass, from both sources at once.

    This is the set the dialog offers and the set the standing order
    works from. If they ever diverge again, an operator with the
    toggle on will keep finding work the automation did not do, which
    is exactly how this was noticed.
    """
    hosts = await known_hosts(session, project_id)
    out = {r for r, _ in gen.roots_in(hosts) if r and "." in r}
    out |= await scope_roots(session, project_id)

    # Never a cloud provider's own zone.
    #
    # `amazonaws.com` has millions of names under it and none of them
    # belong to the client. Enumerating it produces an enormous list
    # of other people's infrastructure, burns hours, and -- if any of
    # it were acted on -- means touching hosts nobody authorised.
    # There is no engagement on which it is the right thing to do.
    #
    # Dropped here rather than refused at the gate, because the gate
    # answers "may we touch this" and the answer for a client's own
    # bucket is yes. The question this answers is different: "is there
    # anything to be learnt by walking this zone", and for a provider
    # it is no even when the project is authorised to work inside it.
    return {r for r in out if not clouds.is_cloud_domain(r)}


async def walked_zones(session: AsyncSession, project_id: int) -> set[str]:
    """Every registrable zone the project should hand to amass.

    Each known hostname maps to exactly ONE zone: its registrable
    domain (the apex). `kiwi.fde.acme.example` yields `acme.example`, not
    the full chain `kiwi.fde.acme.example / fde.acme.example / acme.example`.

    The old behaviour -- walking every hostname back through all
    intermediate labels to the apex and keeping each one as a separate
    amass task -- was redundant in two ways. First, amass enumerates a
    zone recursively: running it on `acme.example` discovers
    `fde.acme.example` and `kiwi.fde.acme.example` among its results, so
    handing those names to amass as separate tasks is the same work
    twice. Second, the vhost sweep stores file-path artefacts (e.g.
    `robots.txt.docs.files.acme.example`) in Target.hostnames;
    walking each one produced thousands of intermediate zones that all
    collapse to the same registrable domain anyway.

    The result is a small set -- one per registrable domain the project
    has touched -- rather than O(hostnames x labels) tasks draining the
    queue for hours.

    Scope roots are included even when no host under them has been
    observed: a fresh project scoped to `*.new.acme.example` has no
    targets and the walk is empty, but the zone is still worth
    enumerating. Cloud-provider zones are dropped, matching both
    `enumerable_roots` and the manual kitchen-sink path.
    """
    hosts = await known_hosts(session, project_id)
    out: set[str] = set()
    slicer = Slicer()
    for h in hosts:
        await slicer.tick()
        if gen.is_ip(h):
            continue
        # RFC 3986 reg-name gate: file-path pollution like
        # `robots.txt.docs.files.acme.example` passes DNS label
        # validation but is not a zone worth enumerating. Filtering here
        # stops bogus amass tasks from being derived from vhost sweep
        # artefacts stored in Target.hostnames.
        if not valid_reg_name(h):
            continue
        reg = gen.registrable(h)
        if reg and "." in reg and valid_reg_name(reg) \
                and not clouds.is_cloud_domain(reg):
            out.add(reg)
    # Scope roots are candidates in their own right even when no host
    # under them has been observed yet: a fresh project scoped to
    # `*.new.acme.example` has no targets and the walk is empty, but
    # the zone is still worth enumerating.
    out |= {z for z in await scope_roots(session, project_id)
            if not clouds.is_cloud_domain(z)}
    return out
