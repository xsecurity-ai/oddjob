"""Enforcing a project's scope lists.

`app/scope.py` decides whether a host is in scope. This decides what
happens about it: it loads a project's entries, caches the index for the
length of one operation, and refuses the request.

**Why one module and not a check per route.** A gate on five of six paths
is worse than no gate at all, because the five make people believe the
sixth is covered too. Everything that creates a target or sends a packet
goes through `assert_allowed` or `index_for`, so the list of places scope
is enforced is the list of callers of this file:

    routers/targets.py      create_target
    routers/projects.py     create_project, add_scope (named hosts -> targets)
    routers/bulk.py         target rows, child rows and autocreated orphans
    routers/domains.py      promote (candidate -> target)
    importers/policy.py     every scan import, via Policy.resolve
    routers/agents.py       create_task, create_pooled_task, heartbeat hand-out
    routers/web.py          replay (the one route that sends live traffic)
    routers/actions.py      request_action (active probes)
    agent/tools.py          add_target, task_ghost

Reads are deliberately NOT gated. Looking at a host the project already
has is not touching it, and hiding existing rows because a list changed
would lose the record of work that really happened.

**Two refusals, not one.** BARRED means the host is on the out-of-scope
list: nothing may touch it, new or existing. OUTSIDE means an in-scope
list exists and this host is not on it: nothing NEW. An out-of-scope
ruling is a 403 — the operator is not permitted to do this — and an
outside-the-allowlist ruling is a 422, because it is a fact about the
request that a change to the scope list would fix.
"""
from __future__ import annotations

import functools
import ipaddress
import re

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import ProjectScope, Target, TargetAddress, target_address_links
from .scope import BARRED, Ruling, ScopeIndex
from .targetshare import in_project

#: Status codes for each refusal. Distinct so a caller — and a test —
#: can tell "you may never do this" from "not with this list in force".
BARRED_STATUS = 403
OUTSIDE_STATUS = 422


async def index_for(session: AsyncSession, project_id: int) -> ScopeIndex:
    """Load one project's scope, ready to be asked about many hosts.

    Built per operation rather than cached across requests. The rows are
    a single indexed SELECT, and a cache would have to be invalidated by
    every scope edit from every worker — a stale allowlist is exactly the
    failure this feature exists to prevent.
    """
    rows = (await session.execute(
        select(ProjectScope).where(
            ProjectScope.project_id == project_id))).scalars().all()
    idx = ScopeIndex(rows)

    # Scope travels between a name and the address it was seen at.
    #
    # An operator whose scope says `*.corp.example` and who then scans the
    # address that `www.corp.example` resolves to is not going outside it;
    # refusing that made the gate read as broken, because the thing
    # being refused is the same machine under a different label.
    #
    # Only pairs this project has already OBSERVED, from its own
    # targets. Not a live lookup: resolving here would send traffic
    # from the gate and make a scope decision depend on what a resolver
    # happened to say. A name nothing has resolved yet inherits
    # nothing, which is the honest answer.
    #
    # Two columns, loaded once per operation like the rows above — now
    # over the join, because a target has many addresses and an address
    # has many targets. One row per observed pair.
    #
    # **This is where many-to-many could have become scope inheritance,
    # and does not.** The pairs are richer than they used to be: a CDN
    # address now links to every name the project has recorded at it,
    # where before one target held one string. `ScopeIndex.check` walks
    # these links exactly one step and asks whether the PARTNER matches
    # the scope document DIRECTLY — never whether the partner is itself
    # allowed, which would chain. So an in-scope name vouches for its
    # CDN address, and that address vouches for nothing further: the
    # other tenants sharing it match no entry of ours and stay outside.
    # `tests/scopetest.py` pins this rather than leaving it to be true
    # by construction.
    for host, addr in (await session.execute(
            select(Target.host, TargetAddress.address)
            .join(target_address_links,
                  target_address_links.c.target_id == Target.id)
            .join(TargetAddress,
                  TargetAddress.id == target_address_links.c.address_id)
            .where(in_project(project_id)))).all():
        idx.link(host, addr)
    return idx


def refuse(ruling: Ruling, what: str) -> HTTPException:
    """The exception for a ruling, naming the entry that caused it."""
    status = BARRED_STATUS if ruling.verdict == BARRED else OUTSIDE_STATUS
    return HTTPException(status, f"{what} refused: {ruling.reason}")


async def assert_allowed(session: AsyncSession, project_id: int, host: str,
                         what: str, ip=None) -> None:
    """Raise unless this project may do something new with `host`.

    `ip` is one address or a list of them — a host has as many as it
    has, and all of them bear on the decision. See `ScopeIndex.check`.

    For the single-host paths. Anything handling a list should take an
    index once with `index_for` and check against it, or it issues one
    query per host.
    """
    idx = await index_for(session, project_id)
    ruling = idx.check(host, ip)
    if not ruling.allowed:
        raise refuse(ruling, what)


# ---------------------------------------------------------------- ghost
#: Keys whose every token is a target, whatever it looks like.
#: `targets` is what the server sends; the rest are the names the
#: runners accept natively, and a bare `localhost` under one of these
#: is still a host even though nothing about the string says so.
TARGET_KEYS = ("targets", "target", "hosts", "host", "url", "urls")

#: Keys whose value is DATA the runner reads, not a host it dials.
#: A token under one of these is never tested against the scope list.
#:
#: `template` is the nuclei YAML body in a poc task: it contains file
#: paths (`news.js`, `highcharts.js`), example domains from the template
#: metadata (`attacker.tld`), and dotted identifiers that look exactly
#: like hosts to `targetish` but are data the runner feeds to nuclei,
#: not addresses the agent resolves or dials. The host a poc task
#: actually touches is in `url`, which IS in TARGET_KEYS above.
#:
#: `scope` and `out_of_scope` are katana's URL regexes. A pattern such
#: as `^https://www\.acme\.example/app/` has the shape of a URL and is
#: not one: nothing dials it, and katana ANDs it with the host rule, so
#: it can only narrow a crawl the subject already cleared. Tested as a
#: host it is refused on every project, which made the feature
#: unusable rather than safer.
#: `repository` is a repo_pull's display name (`acme.example/app`). The
#: Ghost gets the address over its sealed channel, after the repository's
#: own authorisation is checked (app/repos/service.py).
#: `steps` are a browse task's: selectors and text to type. Its `goto` steps
#: stay on the origin of `dest_url`, which is checked, and the Ghost's browser
#: can reach no other (app/browse.py).
NON_TARGET_KEYS = frozenset({"template", "scope", "out_of_scope", "repository", "steps"})

#: Everything else in the args dict is read too -- see `task_hosts`.
#: This used to be an allowlist of six keys and nothing else, which
#: was a gate with a door beside it:
#:
#:     {"kind": "nmap", "args": {"targets": ["in-scope.acme.example"],
#:                               "extra": "203.0.113.0/24"}}
#:
#: `extra` is split on whitespace and spliced into argv ahead of the
#: targets (`ghost/internal/tasks/tasks.go`), and nmap and masscan both
#: take bare targets anywhere on their command line. The decoy in
#: `targets` passed the gate and the range in `extra` was never looked
#: at. The same held for every runner's native argument name --
#: amass reads `domains`, katana `sites`, nslookup `queries`,
#: reverse_ip `ips`, amass again `resolvers` -- none of which were in
#: the list above.
#:
#: So the rule is inverted: everything in the args is examined, and a
#: token is tested if it could be a host. A new runner argument is
#: therefore gated the day it is added rather than the day somebody
#: remembers to add it here.


def targetish(tok: str) -> bool:
    """Could this argument token be something a scanner dials?

    The question is deliberately about *shape*, not about keys. A
    flag, a port list, a template path and a timing number are not
    hosts and testing them against the scope list would refuse
    `-sV` on an allowlisted project. An address, a CIDR, a URL or a
    dotted name is a host, and gets tested.

    Wrong in the safe direction twice over: a token that merely looks
    like a host is checked and almost always allowed, while a token
    that looks like nothing is not a host any resolver would accept
    either.
    """
    s = (tok or "").strip()
    if not s or s.startswith("-"):
        return False
    if "://" in s:
        return True
    h = as_host(s)
    if not h:
        return False
    if _is_cidr(h) or _parse_addr(h) is not None:
        return True
    # A dotted name. `2.3.4` is not one -- a version string reaches
    # here from `-sV` style arguments and from template names.
    return ("." in h and not h.replace(".", "").isdigit()
            and bool(re.fullmatch(r"[a-z0-9._*-]+", h)))


def _parse_addr(s: str):
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


def task_hosts(args: dict | None) -> list[str]:
    """Every host a queued task would touch, out of its arguments.

    Permissive on shape because the args are a free JSON object: a
    string, a list, or a comma/space separated run of them all appear.
    A host this misses is a host that gets scanned unchecked, so the
    parsing errs towards finding more rather than fewer.

    Under a key in `TARGET_KEYS` every token counts. Under any other
    key -- including `extra`, which lands on the command line verbatim
    -- a token counts if `targetish` says it could be a host.
    """
    out: list[str] = []

    def take(v, strict: bool) -> None:
        if isinstance(v, str):
            for p in re.split(r"[\s,]+", v):
                if p and (strict or targetish(p)):
                    out.append(p)
                elif p.startswith("-") and "=" in p:
                    # `-u=203.0.113.9`: Go's flags and nmap's both take it.
                    val = p.split("=", 1)[1].strip("\"'")
                    if targetish(val):
                        out.append(val)
        elif isinstance(v, (list, tuple)):
            for item in v:
                take(item, strict)
        elif isinstance(v, dict):
            # Nested objects are not a shape any runner uses today.
            # Walked anyway: the args are free-form JSON, and a gate
            # that stops at the first nesting level is a gate with a
            # documented way around it.
            for k, item in v.items():
                if k in NON_TARGET_KEYS:
                    continue
                take(item, strict or k in TARGET_KEYS)

    if isinstance(args, dict):
        for k, v in args.items():
            if k in NON_TARGET_KEYS:
                continue
            take(v, k in TARGET_KEYS)
    return out


# Cached: a pure function of one string, and the standing orders ask it
# about the same few thousand URLs once per kind every cycle (issue #511).
@functools.lru_cache(maxsize=65536)
def as_host(raw: str) -> str:
    """The host part of a task target, for a scope question.

    A Ghost target may be written as a URL or as host:port — both are
    things nmap and httpx accept — so the rest is stripped. A CIDR keeps
    its prefix; `_probes` deals with ranges.
    """
    s = (raw or "").strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    if "@" in s:
        # userinfo. `https://user@barred.example/` is a request for
        # barred.example, and leaving the prefix on made it a name
        # the lists could not match.
        s = s.rsplit("@", 1)[1]
    # `[2001:db8::/64]`, which a Ghost reads as the range. Cut at the slash,
    # only its first address would be checked.
    if s.startswith("[") and s.endswith("]") and _is_cidr(s[1:-1]):
        s = s[1:-1]
    if "/" in s and not _is_cidr(s):
        s = s.split("/", 1)[0]
    # The bracketed form FIRST. A bracketed IPv6 literal carrying a
    # port has colons inside it as well as before the port, so the
    # port rule below cannot be trusted to find the boundary -- and
    # `strip("[]")` only touches the ends, so running it last left
    # `2001:db8::1]:443`, which parses as no address at all and was
    # therefore compared only against the NAME list. A barred v6
    # address written as a URL walked through the gate.
    if s.startswith("["):
        head, sep, rest = s.partition("]")
        if sep:
            s = head[1:]
            # ...]:443
            if rest.startswith(":") and rest[1:].rstrip(".").isdigit():
                rest = ""
            if rest:
                # Anything else after the bracket is not a form we can
                # read. Returned whole so it fails to parse as a host
                # and the caller refuses it, rather than being
                # silently trimmed into something that passes.
                return s_lower(raw)
    elif s.count(":") == 1:
        # host:port, but not an unbracketed IPv6 literal, which has
        # several colons.
        head, _, tail = s.partition(":")
        if tail.rstrip(".").isdigit():
            s = head
    return s.strip("[]").rstrip(".").lower()


def s_lower(raw: str) -> str:
    return (raw or "").strip().lower()


def _is_cidr(s: str) -> bool:
    try:
        ipaddress.ip_network(s.strip(), strict=False)
    except ValueError:
        return False
    return "/" in s


def check_task_targets(idx: ScopeIndex, args: dict | None) -> Ruling | None:
    """-> the first refusing ruling among a task's targets, or None.

    Every target has to pass. A task naming ten hosts of which one is
    barred is a task that scans a barred host, and refusing the whole
    task is the only answer that does not require the agent to be
    trusted to drop one entry from its own command line.

    A CIDR argument is expanded to its network and broadcast addresses
    and both are checked — not every address in it, which for a /8 is not
    a check anybody is going to wait for. That is a partial answer and is
    said so here: a range whose edges are in scope may still contain a
    barred address, and the apply report is what finds those.
    """
    for raw in task_hosts(args):
        for probe in _probes(raw):
            ruling = idx.check(probe)
            if not ruling.allowed:
                return ruling
    return None


def _probes(raw: str) -> list[str]:
    s = as_host(raw)
    if not s:
        return []
    if _is_cidr(s):
        net = ipaddress.ip_network(s, strict=False)
        return sorted({str(net.network_address), str(net.broadcast_address)})
    # `first-last`: read as a name, no list would match either end.
    first, dash, last = s.partition("-")
    if dash and _parse_addr(first) is not None:
        if last.isdigit() and "." in first:         # 192.0.2.1-9
            last = first.rsplit(".", 1)[0] + "." + last
        if _parse_addr(last) is not None:
            return [first, last]
    return [s]


# ------------------------------------------------- the CNAME carve-out
#
# A name the client's own DNS points at, resolved and nothing else.
#
# `author.corporate.acme.example` is in scope. Its CNAME chain ends
# at `d111111abcdef8.cloudfront.net`, which is not and should not be
# -- that is AWS's infrastructure, the engagement does not cover it,
# and putting it on the scope list would authorise nmap and nuclei
# against it too.
#
# But the takeover detector cannot settle anything without resolving
# that hop. `dangling` means "the chain reached a name that does not
# resolve", and with no lookup there is no answer: on the engagement
# this was built for, 35 hops were refused and 18 rows stayed
# permanently undetermined as a result.
#
# So: a DNS lookup of a hop in an in-scope host's own chain is
# allowed, and nothing else is.
#
#   * One task kind. `nslookup` sends no packet to the named host at
#     all -- it asks a resolver, which is what every browser visiting
#     the client's site already does. A port scan of that hop would
#     be touching a third party and stays refused.
#   * The candidate set is not open. It is the hops already recorded
#     in THIS project's `takeovers` table, which the detector derived
#     from in-scope targets' own CNAMEs. A name nobody's chain
#     mentions is not reachable through this at all.
#   * Recorded as its own ruling, so an audit shows a lookup allowed
#     by the carve-out and not by the scope list.
#
# The chain is attacker-influenced in the sense that DNS answers
# are, which is the reason the permission granted is this small.
# Resolving a name is not testing it.

#: The only kind this applies to. Deliberately a set of one, and it
#: should stay that way: everything else sends something.
RESOLVE_ONLY_KINDS = frozenset({"nslookup"})


async def cname_hops(session: AsyncSession, project_id: int) -> set[str]:
    """Names this project's in-scope hosts point at, via CNAME.

    Read from `takeovers`, which the detector rebuilds from targets
    the project already holds -- so this set cannot name anything no
    in-scope host's own DNS does.
    """
    from .models import Takeover

    rows = (await session.execute(
        select(Takeover.cname, Takeover.cname_chain)
        .where(Takeover.project_id == project_id))).all()
    out: set[str] = set()
    for cname, chain in rows:
        if cname:
            out.add(cname.strip().lower().rstrip("."))
        for hop in (chain or "").split("\n"):
            hop = hop.strip().lower().rstrip(".")
            if hop:
                out.add(hop)
    return out


def resolvable_hop(kind: str, subject: str, hops: set[str]) -> bool:
    """Whether the carve-out covers this one task.

    Both halves required: the kind must send nothing, and the name
    must be one an in-scope host actually points at.
    """
    if kind not in RESOLVE_ONLY_KINDS:
        return False
    name = (as_host(subject) or subject or "").strip().lower().rstrip(".")
    return bool(name) and name in hops
