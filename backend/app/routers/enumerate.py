"""Turning Ghost lookups back into inventory, and naming what has not been scanned.

Two questions the Targets page asks that nothing could answer.

**What did the lookup actually find?** A `reverse_ip` or `nslookup`
result comes home as the raw JSON the agent produced and lands on
`agent_tasks.output`. That column is deliberately not on `TaskOut` —
the agent list would then carry every scan's output — so the answer
existed and the UI could not see it. These routes read the output of
the *completed* task and hand back only the choice it implies.

**Which scope ranges has nothing been scanned in?** Derived by asking
which included ranges contain no target we hold an address for. That
is a claim about our coverage, not about the client: a range with no
targets in it has not been looked at, which is not the same as a range
that is empty.

Nothing here is stored. A pending choice is recomputed from completed
tasks and the current inventory every time it is asked for, so acting
on one makes it disappear and there is no second table to keep in
step. The cost is that a lookup which found nothing keeps being
reported — correctly, because "we looked and nothing came back" stays
true until something changes it.

**Most results are no longer a choice at all.** They were, when
`Target.ip_address` was one column: four addresses for one slot is four
candidates, and a human had to pick. Addresses are many-to-many now, so
four addresses is just four addresses. `app/lookups.py` holds the rule
for which results are deterministic and which are not, and argues the
boundary at length; this module applies it. `POST /auto` writes every
deterministic outcome and reports what it did, and `GET /pending`
labels each row `auto`, `choice` or `blocked` so the queue can show the
three apart. A `blocked` row is not a question — the scope list refused
the name, or somebody already did — so it is reported and never
offered as something to pick.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
from collections import defaultdict
from dataclasses import asdict
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import addresses as addr_mod
from .. import audit, clouds, collateral, geoip, intel, lookups
from .. import merge as merge_mod
from ..db import SessionLocal, get_session
from ..domains import registrable
from ..events import broker
from ..hosts import InvalidHost, dns_subject, normalise_host, validate_host
from ..lookups import BLOCKED, CHOICE, LOOKUP_KINDS
from ..models import (
    AgentTask,
    DomainCandidate,
    Event,
    Project,
    ProjectScope,
    Target,
    TargetAddress,
    User,
)
from ..scope import BARRED, ScopeIndex
from ..scopegate import index_for
from ..security import get_current_user, require_project
from ..targetshare import in_project
from ..timeline import record

log = logging.getLogger("oddjob.enumerate")

router = APIRouter(prefix="/api/enumerate", tags=["enumerate"])

#: How far back through a project's finished lookups to read. A project
#: accumulates these for the life of the engagement and only the newest
#: answer per subject is of any use, so this is a cap on work, not on
#: completeness.
LOOKUP_SCAN_LIMIT = 300


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address((value or "").split("%", 1)[0])
        return True
    except ValueError:
        return False


class PendingChoice(BaseModel):
    """One finished lookup whose answer the inventory does not carry yet.

    Not all of these are choices any more, which is why `decision` is
    here. The name is kept because the route is `/pending` and the UI
    type is generated from it; what changed is that two thirds of the
    rows now say `auto`, carry a `plan`, and want a human to read them
    rather than answer them.
    """
    task_id: int
    kind: str = Field(description="reverse_ip | nslookup")
    #: What was looked up — an address for reverse_ip, a name for nslookup.
    subject: str
    #: The target this lands on, named as the inventory names it now.
    target_host: str
    #: What applying it would write. `host` renames or merges the
    #: address-named row; `ip_address` adds addresses to it.
    field: str = Field(description="host | ip_address")
    options: list[str] = []
    #: At least one source did not answer, so `options` is a floor and
    #: not a total. Saying "two names" when a source timed out would
    #: present our coverage gap as a fact about the address.
    partial: bool = False
    note: str | None = None
    finished_at: str | None = None
    #: auto | choice | blocked. See `app/lookups.py` for where the line
    #: falls and why.
    decision: str = CHOICE
    #: One sentence saying what will happen, or why nothing will.
    plan: str = ""
    #: The subset of `options` that would actually be written. For a
    #: reverse result that is the names the scope gate allows, which is
    #: usually fewer than came back.
    applicable: list[str] = []
    #: Each entry that will not be written, and why. Always reported:
    #: a name the gate refused is the operator's cue to edit the scope
    #: list, and a count they cannot act on is not a report.
    refused: dict[str, str] = {}


class ResolveIn(BaseModel):
    #: The target as the inventory names it right now.
    host: str
    field: str = Field(description="host | ip_address")
    value: str
    #: Every name the lookup returned, not only the one chosen.
    #:
    #: Picking one name does not make the others untrue. An address
    #: answering to six names is usually shared hosting or a load
    #: balancer, and those other names are leads — frequently the most
    #: useful thing a reverse lookup produces. Throwing them away
    #: because a dropdown only has room for one answer loses them
    #: silently, so they are recorded against the target.
    also_resolved: list[str] = []
    #: Of those others, the ones to create as targets in their own
    #: right. Recording a name on a timeline makes it findable; adding
    #: it makes it testable, and an operator looking at six names
    #: usually wants some of them in the inventory and the rest gone.
    #: Scope decides, exactly as it does everywhere else.
    add: list[str] = []
    #: And the ones to refuse. Remembered rather than merely skipped,
    #: so a later lookup on the same shared address does not ask for
    #: the same judgement a second time.
    deny: list[str] = []


class RangeCoverage(BaseModel):
    value: str
    kind: str
    #: How many addresses the range holds. A /16 and a /29 are both one
    #: row in the scope table and are not the same amount of scanning.
    addresses: int
    #: Targets we hold an address for inside this range. Zero means
    #: nothing here has been looked at — not that the range is empty.
    targets: int


# Read from `app/lookups.py`, which is where they now live -- the
# queueing path needs the same reading to decide what has already been
# answered, and two copies of a parser is how the two halves start
# disagreeing. Kept under the old private names so the rest of this
# module reads unchanged.
_parse = lookups.parse_records
_reverse_choice = lookups.reverse_choice
_forward_choice = lookups.forward_choice


async def _outstanding(session: AsyncSession, pr: Project
                       ) -> list[tuple[AgentTask, Target, str, str,
                                       list[str], bool, str | None]]:
    """Every finished lookup the inventory has not acted on yet.

    -> (task, target, subject, field, options, partial, note).

    One derivation shared by `/pending` and `/auto`, because the moment
    they were two the queue showed one thing and the apply did another.

    Only the newest task per subject is offered. An address looked up
    three times produces one row, not three, and it is the most recent
    answer — re-running a lookup is how you correct a stale one, so an
    older result must not be able to win.

    A row disappears once the target it would change no longer needs
    it. That is what makes this safe to derive: acting removes it, and
    nothing has to be marked done.
    """
    rows = (await session.execute(
        select(AgentTask)
        .where(AgentTask.project_id == pr.id,
               AgentTask.kind.in_(LOOKUP_KINDS),
               AgentTask.status == "done")
        .order_by(AgentTask.id.desc()).limit(LOOKUP_SCAN_LIMIT))).scalars().all()

    targets = (await session.execute(
        select(Target).where(in_project(pr.id)))).scalars().all()
    # Two indexes because the two lookups are addressed differently: a
    # reverse result names an address, a forward one names a host.
    #
    # `by_ip` now indexes EVERY address a target carries, not one
    # column. That is the many-to-many showing through: a reverse
    # lookup on the second address of a multi-homed host used to find
    # nothing and be silently dropped.
    by_ip: dict[str, Target] = {}
    by_host: dict[str, Target] = {}
    for t in targets:
        by_host[t.host.lower()] = t
        for a in [*t.ip_addresses, t.host.strip()]:
            if a and _is_ip(a) and a not in by_ip:
                by_ip[a] = t

    out = []
    seen_subjects: set[tuple[str, str]] = set()
    for task in rows:
        for rec in _parse(task.output):
            if task.kind == "reverse_ip":
                subject, options, partial, note = _reverse_choice(rec)
                field = "host"
                t = by_ip.get(subject)
                # Only offered while the target is still named by its
                # address. A target that already carries a name does not
                # need one, and overwriting it from a reverse lookup on
                # shared hosting would replace a known name with a
                # neighbour's.
                if t is None or not _is_ip(t.host):
                    continue
            else:
                subject, options, partial, note = _forward_choice(rec)
                field = "ip_address"
                t = by_host.get(subject)
                if t is None:
                    continue
                # Not "has no address" any more — a host may have four,
                # and a later lookup finding a fifth is still news. The
                # row drops out when every address it names is already
                # held, which is checked against the decision below.
                if not [a for a in options if a not in t.ip_addresses]:
                    continue
                # Only targets that are named by a name. A mobile app's
                # bundle id and a cloud resource's ARN or bucket name
                # are identifiers, not hostnames, so an address against
                # one is not an answer about that asset — and the
                # absence of one is not a gap to fill. This read
                # `kind == "mobile"` and let every cloud row through;
                # `dns_subject` is now the single statement of the
                # rule, shared with the standing orders.
                if not dns_subject(t.kind):
                    continue

            if not subject:
                continue
            key = (task.kind, subject)
            if key in seen_subjects:
                continue
            seen_subjects.add(key)
            out.append((task, t, subject, field, options, partial, note))
    return out


async def _rejected_names(session: AsyncSession, project_id: int) -> set[str]:
    """Names a human has already refused for this project.

    A rejected `DomainCandidate` row exists precisely so the same name
    coming back from a later lookup does not ask for the judgement a
    second time. Auto-adding one would reverse a decision somebody
    made, silently, which is the one thing automation here must not do.
    """
    return {n for (n,) in (await session.execute(
        select(DomainCandidate.name)
        .where(DomainCandidate.project_id == project_id,
               DomainCandidate.state == "rejected"))).all()}


def _gate(idx: ScopeIndex, rejected: set[str], known: set[str]):
    """-> a `allowed(name)` callable for `app/lookups.py`.

    Returns None to permit and a sentence to refuse. Every name is
    asked about separately and on its own merits: nothing is admitted
    because a name beside it in the same answer was.
    """
    def allowed(name: str, ip=None) -> str | None:
        n = name.strip().lower().rstrip(".")
        if n in rejected:
            return ("already refused for this project; promote the "
                    "candidate if that has changed")
        if not _is_ip(n):
            try:
                validate_host(n)
            except InvalidHost as e:
                return str(e)
        if n in known:
            # Already a target. The gate governs what is NEW, and
            # refusing a host the project already holds would freeze an
            # engagement the day its scope list was typed in — the same
            # reasoning as `bulk.py`. A merge into it is still gated by
            # the merge's own rules.
            return None
        ruling = idx.check(n, ip)
        return None if ruling.allowed else ruling.reason
    return allowed


async def _decisions(session: AsyncSession, pr: Project):
    """Pair every outstanding lookup with what should be done about it."""
    rows = await _outstanding(session, pr)
    if not rows:
        return []
    idx = await index_for(session, pr.id)
    rejected = await _rejected_names(session, pr.id)
    known = {h for (h,) in (await session.execute(
        select(Target.host).where(in_project(pr.id)))).all()}
    allowed = _gate(idx, rejected, known)

    out = []
    for task, t, subject, field, options, partial, note in rows:
        if field == "ip_address":
            # The addresses the target does not have yet. One it
            # already carries is not news and must not be reported as
            # something that would be added.
            fresh = [a for a in options if a not in t.ip_addresses]

            def at_name(a, _idx=idx, _n=t.host):
                # The forward direction is the SAFE half of the pair,
                # and the only one where the lookup's subject may vouch.
                # `_n` is a host this project holds and the resolver
                # says it lives at `a`; a scope document written as
                # names would otherwise be unable to record any address
                # at all, which is the failure `ScopeIndex`'s link rule
                # exists to prevent — "the thing being refused is the
                # same machine under a different label".
                #
                # Recording the pair on the index before asking is not a
                # shortcut round the gate. `check` walks the link ONE
                # step and requires the partner to match the document
                # DIRECTLY, so this only works because `_n` itself is on
                # the scope list; a third name sharing the address still
                # has to stand on its own. And the out-of-scope list is
                # consulted before any of it, so a barred address stays
                # barred however in-scope the name is.
                _idx.link(_n, a)
                return allowed(a)

            # Each address asked about separately. Nothing is admitted
            # because a sibling in the same answer was.
            d = lookups.decide_forward(fresh, at_name, partial)
        else:
            # NAME ONLY when the address answers to more than one — see
            # `app/lookups.py`. With a single name the address and the
            # name are the same asset we already hold, and
            # `check(name, ip)` is what that parameter is for.
            names = [n for n in options if n]
            def one(n, _s=subject, _n=names):
                return allowed(n, _s if len(_n) == 1 else None)
            d = lookups.decide_reverse(names, one, partial,
                                       lambda n: n in known)
        out.append((task, t, subject, field, options, partial, note, d))
    return out


#: The decisions, for callers outside this module. The agent tools read
#: it and the auto-apply writes from it, and they share this function
#: rather than each deriving the rule: if the agent's idea of what scope
#: allows could drift from the API's, that difference is the bug, and
#: having one function is the only way to be sure there is none to find.
lookup_decisions = _decisions


@router.get("/pending", response_model=list[PendingChoice])
async def pending(project: str = Query(...),
                  pr: Project = Depends(require_project("readonly")),
                  _: User = Depends(get_current_user),
                  session: AsyncSession = Depends(get_session)):
    """Finished lookups, each labelled with what should happen to it.

    Writes nothing, including for the rows marked `auto` — a GET that
    changed the inventory would make refreshing the page an action.
    `POST /auto` is what applies them.
    """
    return [
        PendingChoice(
            task_id=task.id, kind=task.kind, subject=subject,
            target_host=t.host, field=field, options=options,
            partial=partial, note=note,
            finished_at=task.finished_at.isoformat() if task.finished_at else None,
            decision=d.verdict, plan=d.plan, applicable=d.apply,
            refused=d.refused)
        for task, t, subject, field, options, partial, note, d
        in await _decisions(session, pr)
    ]


async def _decide_others(session: AsyncSession, pr: Project, user: User,
                         body: ResolveIn, others: list[str]
                         ) -> tuple[list[str], dict[str, str], list[str]]:
    """Act on the names the operator did not choose.

    Picking one name does not make the others untrue, and until now
    they went on the timeline and nowhere else — findable, but not
    testable, and offered again by the next lookup on that address.

    Two explicit decisions, both remembered:

      add   becomes a target in its own right, scope permitting. This
            is the one creation path where nothing has been observed
            at the name itself, only that an address answers to it, so
            `alive` stays None — a reverse lookup is not a probe.
      deny  is written as a rejected candidate. Not merely skipped:
            the row is what carries the decision forward, so the same
            name coming back from a later lookup on the same shared
            address does not ask for the judgement twice.

    Anything in neither list is left exactly as before, on the
    timeline. Silence is not a decision.
    """
    want_add = {n.strip().lower().rstrip(".") for n in body.add if n.strip()}
    want_deny = {n.strip().lower().rstrip(".") for n in body.deny if n.strip()}
    # Only names the lookup actually returned. A client that posts an
    # arbitrary host here would otherwise be creating targets through a
    # door meant for choosing between answers.
    allowed = set(others)
    want_add &= allowed
    want_deny &= allowed - want_add

    added: list[str] = []
    refused: dict[str, str] = {}
    denied: list[str] = []
    if not (want_add or want_deny):
        return added, refused, denied

    idx = await index_for(session, pr.id)
    now = datetime.now(UTC)
    for n in sorted(want_add):
        try:
            validate_host(n)
        except InvalidHost as e:
            refused[n] = str(e)
            continue
        dup = (await session.execute(
            select(Target).where(in_project(pr.id),
                                 Target.host == n))).scalar_one_or_none()
        if dup is not None:
            continue                      # already here; nothing to do
        ruling = idx.check(n)
        if not ruling.allowed:
            refused[n] = ruling.reason
            # The operator tried to add a name a reverse lookup returned
            # and scope barred it: a sighting worth keeping, not just a
            # line in this response.
            await collateral.remember(
                session, pr.id, "fqdn", n, source="reverse_ip",
                reason=ruling.reason, barred=(ruling.verdict == BARRED),
                seen_near=body.value)
            continue
        if clouds.is_cloud_domain(n):
            # A reverse lookup on a shared cloud IP (load balancers,
            # CDN edges) answers with dozens of provider-owned names.
            # None of them is a client asset; creating them pollutes the
            # inventory and feeds the automation loops.
            refused[n] = "cloud provider domain"
            continue
        t = Target(project_id=pr.id, host=n, alive=None)
        session.add(t)
        await session.flush()
        # The address it was seen at goes on it. That is the whole
        # content of a reverse lookup about this name, and without it
        # the new target is a bare string with no record of why it is
        # here — and the scope index has no pair to read back out.
        if _is_ip(body.host):
            await addr_mod.attach(session, t, [body.host])
        await record(session, t.id, "discovered",
                     f"added from a reverse lookup on {body.value}",
                     detail=(f"{body.value} answers to this name as well as "
                             f"to the one chosen. Nothing has been probed at "
                             f"it — it is a lead, added deliberately."),
                     actor=user, source="ghost:reverse_ip")
        added.append(n)

    for n in sorted(want_add | want_deny):
        # A row either way. The row is the decision: without one for
        # an accepted name, nothing distinguishes "chosen" from "never
        # looked at" once the target exists.
        row = (await session.execute(
            select(DomainCandidate)
            .where(DomainCandidate.project_id == pr.id,
                   DomainCandidate.name == n))).scalar_one_or_none()
        state = "accepted" if n in want_add else "rejected"
        if row is None:
            session.add(DomainCandidate(
                project_id=pr.id, name=n, root_domain=registrable(n) or n,
                source="reverse_ip", score=0,
                reason=f"seen on {body.value} alongside {body.value}",
                state=state, decided_by=user.id, decided_at=now))
        else:
            row.state, row.decided_by, row.decided_at = state, user.id, now
        if state == "rejected":
            denied.append(n)
    return added, refused, denied


async def _take_name(session: AsyncSession, pr: Project, user: User | None,
                     t: Target, name: str, who: str | None = None, *,
                     wait: bool = False) -> str:
    """Give the address-named target `t` the name `name`. -> what happened.

    "renamed" or "merged" when it did; "busy" or "refused" when it did
    not, and in neither case was anything written. "busy" means a row
    the merge needed was locked and `wait` was False -- the automatic
    callers re-derive this decision on their next pass, so it is simply
    left for then rather than queued behind somebody's import (#495).
    "refused" is `merge`'s engagement guard, which is a question for a
    person and not something to retry.

    Two outcomes, and which one it is depends only on whether the
    project already holds that name.

    **Rename** when it does not. The address the row was named for moves
    into `ip_addresses`, where before it had to fit a single column and
    sometimes could not.

    **Merge** when it does — and this reverses a refusal that stood here
    deliberately. Folding two targets together moves services, findings,
    PoCs, web exchanges, implants and a timeline between them, and that
    was a decision somebody should make rather than a side effect of a
    name appearing in a dropdown. The operator has ruled it automatic in
    ONE narrow direction: an address-named row merging into an
    established FQDN. That direction is low-risk because an address-named
    target is nearly always sparse — it exists because a sweep found an
    open port before anything knew what the machine was called — and
    because the FQDN target survives, keeps its name, and loses nothing.
    The reverse, and FQDN-to-FQDN, still refuse: see `resolve`.

    Sparse is not the same as empty, so the surviving target gets a
    timeline entry naming exactly what came across, with findings called
    out on the first line. An address-named row that HAD accumulated
    findings must be visible in the record, not silently absorbed.
    """
    clash = (await session.execute(
        select(Target).where(in_project(pr.id),
                             Target.host == name))).scalar_one_or_none()
    was = t.host
    if clash is None:
        got, _bad = await addr_mod.attach(session, t, [was])
        # The row the target was NAMED for often did not exist as an
        # address until this moment — an address-named target carries
        # the literal in `host` and frequently nothing in `addresses`.
        # So this is a new address, and the first chance to locate it.
        await _locate_new(session, pr.id, got)
        t.host = name
        await record(session, t.id, "change",
                     f"named {name} from a reverse lookup on {was}",
                     actor=user or who, source="ghost:reverse_ip")
        return "renamed"

    try:
        done = await merge_mod.merge(
            session, t, clash, actor=who or (user.username if user else "system"),
            wait=wait)
    except merge_mod.Busy:
        return "busy"
    if merge_mod.refused(done):
        # Nothing moved. Recording "folded in automatically" here, as
        # this used to, put a merge that never happened on the timeline
        # -- and told the apply loop it had made progress, so it went
        # round again and asked the same question up to five times.
        return "refused"
    summary = merge_mod.describe(done)
    await record(
        session, clash.id, "change", summary.split("\n")[0],
        detail=(f"A reverse lookup on {was} returned {name}, which this "
                f"project already held, so the two were one host all "
                f"along and the address-named row was folded in "
                f"automatically.\n\n{summary}"),
        actor=user or who, source="ghost:reverse_ip")
    # Also in the installation audit trail. A merge deletes a row, and
    # the timeline that would have explained it goes with it; this is
    # the only place that still names what was absorbed.
    await audit.record(session, "ui" if user else "ghost", "target.merge",
                       user=user, username=None if user else who,
                       project_code=pr.code,
                       detail=summary.replace("\n", "; ")[:4000])
    return "merged"


async def adopt_cert_names(session: AsyncSession, pr: Project,
                           who: str = "system",
                           cap: int = 200) -> list[tuple[str, str, str]]:
    """Give an address-named row the name its own certificate presents.

    A scan that reads a certificate already learns what the host calls
    itself, and the importers already keep it: `importers/certnames.py`
    turns the subject and SANs into `Target.hostnames` for both nmap's
    `ssl-cert` and httpx's `tls` block. Until now that name was only
    ever a hint -- mined for zones worth enumerating -- while the row
    itself stayed `198.51.100.10` with the answer sitting in its own
    column.

    **This is narrower than what `importers/certnames.py` warns
    against, and the warning still stands.** It says a SAN list must
    never become new targets, because a shared or CDN-issued
    certificate names hundreds of other people's hosts. Nothing here
    creates a target. It renames a row this project already holds, and
    only when the row has no name of its own to lose.

    Three rules keep that honest, and the middle one is the important
    one on a real estate:

    * **Only an address-named row.** A host that already has a name
      has nothing to gain and something to lose.
    * **Only when exactly ONE candidate survives the gate.** A CDN
      certificate names many hosts; picking one of them would be
      inventing a fact. Several in-scope names on one address is a
      question for a person, and it is left as one. Measured on a
      live engagement: 50 address-named rows carried a certificate
      name and the gate allowed a name on 2 of them -- the other 48
      were other tenants, which is exactly what this clause is for.
    * **The gate, per name.** `_gate` refuses a name a person already
      turned down, and the scope index refuses one the engagement
      never covered.

    `_take_name` does the work, so this renames or merges by the same
    rule the reverse-DNS path uses and writes the same timeline entry.
    Nothing is sent anywhere: the certificate was read when the scan
    ran and this only reads the database.

    Returns (was, name, outcome) per row changed. Caller commits.
    """
    idx = await index_for(session, pr.id)
    rejected = await _rejected_names(session, pr.id)
    known = {h for (h,) in (await session.execute(
        select(Target.host).where(in_project(pr.id)))).all()}
    allowed = _gate(idx, rejected, known)

    done: list[tuple[str, str, str]] = []
    rows = (await session.execute(
        select(Target).where(in_project(pr.id)))).scalars().all()
    for t in rows:
        if len(done) >= cap:
            break
        if not _is_ip(t.host):
            continue
        try:
            names = json.loads(t.hostnames or "[]")
        except (TypeError, ValueError):
            continue
        if not isinstance(names, list):
            continue
        fresh = {str(n).strip().lower().rstrip(".") for n in names if n}
        fresh = {n for n in fresh
                 if n and "." in n and not _is_ip(n) and n != t.host}
        ok = sorted(n for n in fresh if allowed(n) is None)
        if len(ok) != 1:
            # Nothing, or a choice. Both are left alone -- see the
            # middle rule above.
            continue
        name = ok[0]
        was = t.host
        outcome = await _take_name(session, pr, None, t, name, who)
        if outcome in ("busy", "refused"):
            # Nothing happened to this row; the next cycle looks again.
            continue
        await record(
            session,
            (await session.execute(select(Target.id).where(
                in_project(pr.id),
                Target.host == name))).scalar_one(),
            "change",
            f"{was} is {name}, from a certificate it presented",
            detail=("The certificate read from this host named it, and the "
                    "row had only an address for a name. No lookup was "
                    "needed and nothing was sent: the name was already in "
                    "this project's own scan output. It was the only name "
                    "on that certificate this engagement covers."),
            actor=who, source="cert")
        done.append((was, name, outcome))
    return done


async def _note_refused_only(session: AsyncSession, target_id: int,
                             subject: str, refused: dict[str, str]) -> bool:
    """A reverse lookup that found names and was allowed to use none.

    The row keeps an address for a name, and until this existed
    nothing anywhere said why. `refused` went into the API response of
    whoever happened to trigger the apply and then vanished; the row
    itself got no entry at all. The next person to look saw an
    address-named target and a lookup that appeared never to have run,
    and went and ran it again by hand.

    This is the distinction `_note_others` was written to preserve --
    "we did not look" against "we looked and were not allowed to
    follow it up" -- defeated in the one case that needs it most.
    `_note_others` is only reached once a name has been TAKEN, and
    here none was, so there was no surviving row to hang it on and no
    `chosen` to describe it against.

    Idempotent, and it has to be: the apply loop makes several passes,
    a blocked decision stays blocked across all of them, and the same
    decision is re-evaluated on every later apply. Without the check
    one refusal would become an entry per pass for ever. Returns
    whether it wrote one.
    """
    if not refused:
        return False
    summary = (f"{subject} resolves to {len(refused)} name(s), none of "
               f"which this project may use")
    if (await session.execute(
            select(Event.id).where(Event.target_id == target_id,
                                   Event.summary == summary)
            .limit(1))).first() is not None:
        return False
    await record(
        session, target_id, "discovered", summary,
        detail=("A reverse lookup on " + subject + " returned these "
                "names, and the scope list refused every one, so the "
                "row keeps its address. The lookup is not what failed "
                "here -- the names were found:\n\n"
                + "\n".join(f"{k} \u2014 {v}"
                             for k, v in sorted(refused.items()))
                + "\n\nIf one of them belongs in this engagement, "
                  "putting it in the scope list is what unblocks it."),
        source="ghost:reverse_ip")
    return True


async def _note_others(session: AsyncSession, target_id: int, subject: str,
                       chosen: str, others: list[str],
                       refused: dict[str, str] | None = None) -> None:
    """The names that were not the one this row took. Timeline only.

    Its own entry rather than folded into the rename line, because this
    is a finding about the ADDRESS — what else lives there — and not a
    note about the rename.

    **The refused ones are in here too, and this is the only place they
    survive.** Once the row has been renamed it stops being an
    outstanding lookup, so `GET /pending` can no longer report it; a
    name the scope gate turned down would then exist nowhere at all. It
    was found, and the record has to say so even though nothing was
    done with it — that is the difference between "we did not look" and
    "we looked and were not allowed to follow it up".
    """
    refused = refused or {}
    if not others and not refused:
        return
    shown = others[:40]
    more = f" (+{len(others) - len(shown)} more)" if len(others) > len(shown) else ""
    body = ""
    if others:
        body += "\n".join(shown) + more
    if refused:
        body += ("\n\nNot added, and why:\n"
                 + "\n".join(f"{k} — {v}" for k, v in sorted(refused.items())))
    await record(
        session, target_id, "discovered",
        f"{subject} also resolves to {len(others) + len(refused)} other name(s)",
        detail=("A reverse lookup on " + subject + " returned these as "
                "well as " + chosen + ". They are not necessarily the "
                "same host — an address answering to several names "
                "is usually shared hosting or a load balancer — but "
                "each is a lead and none is in scope merely because "
                "it appeared here:\n\n" + body),
        source="ghost:reverse_ip")


@router.post("/resolve")
async def resolve(body: ResolveIn, project: str = Query(...),
                  pr: Project = Depends(require_project("user")),
                  user: User = Depends(get_current_user),
                  session: AsyncSession = Depends(get_session)):
    """Write a chosen lookup answer onto the target.

    The one case that merges is an ADDRESS-named target taking a name
    the project already holds — see `_take_name`. Everything else that
    would fold two targets together still refuses and says which one it
    would have collided with: moving findings between two established
    FQDNs is a decision somebody makes at `/api/enumerate/merge`, with a
    plan in front of them, and not a side effect of picking a name off a
    list.
    """
    t = (await session.execute(
        select(Target).where(in_project(pr.id),
                             Target.host == body.host))).scalar_one_or_none()
    if t is None:
        raise HTTPException(404, f"{pr.code} has no target {body.host!r}")

    value = (body.value or "").strip()
    if not value:
        raise HTTPException(422, "nothing to apply")

    # Same shape whichever branch runs below: a caller should not have
    # to know which field it asked about to read the reply.
    added: list[str] = []
    refused: dict[str, str] = {}
    denied: list[str] = []
    surviving = t

    if body.field == "host":
        try:
            name = validate_host(value)
        except InvalidHost as e:
            raise HTTPException(422, str(e)) from e
        if _is_ip(name):
            raise HTTPException(
                422, f"{name} is an address, not a name — a reverse lookup "
                     f"that returns the address back is not a result")
        was = t.host
        if not _is_ip(was):
            # The narrow direction, enforced. `_take_name` would merge
            # happily; what makes the automatic merge acceptable is that
            # the row being absorbed is an address, and this is where
            # that is checked rather than assumed.
            clash = (await session.execute(
                select(Target).where(in_project(pr.id),
                                     Target.host == name))).scalar_one_or_none()
            if clash is not None:
                raise HTTPException(
                    409, f"{pr.code} already has a target named {name}. "
                         f"Renaming {was} to it would merge two named "
                         f"targets, which moves their services and findings "
                         f"— do that at /api/enumerate/merge, with the plan "
                         f"in front of you.")

        others = [n for n in
                  dict.fromkeys(x.strip().lower().rstrip(".")
                                for x in body.also_resolved)
                  if n and n != name]
        # Explicit decisions first, so the timeline note can say what was
        # done with them rather than only that they existed.
        added, refused, denied = await _decide_others(
            session, pr, user, body, others)

        # A person is waiting on this answer, so this one waits for the
        # locks like a Merge click does.
        outcome = await _take_name(session, pr, user, t, name, wait=True)
        if outcome == "refused":
            raise HTTPException(
                409, f"{was} cannot be merged into {pr.code}'s {name}: they "
                     f"belong to different engagements (share or unshare one "
                     f"so both belong to the same projects), or one of them "
                     f"is no longer there. Reload and retry.")
        if outcome == "merged":
            surviving = (await session.execute(
                select(Target).where(in_project(pr.id),
                                     Target.host == name))).scalar_one()
        await _note_others(session, surviving.id, was, name, others)
    elif body.field == "ip_address":
        # Plural now. One address was all a column could hold; a host
        # with an A record, a AAAA record and two more behind a load
        # balancer has four, and dropping three of them was never a fact
        # about the host.
        values = [value, *(x for x in body.also_resolved if x)]
        got, bad = await addr_mod.attach(session, t, values)
        if bad and not got:
            raise HTTPException(422, f"{bad[0]!r} is not an IP address")
        for b in bad:
            refused[b] = "not an IP address"
        if got:
            added = got
            await _locate_new(session, pr.id, got)
            await record(session, t.id, "change",
                         "addresses added: " + ", ".join(got)
                         + " (forward lookup)",
                         actor=user, source="ghost:nslookup")
    else:
        raise HTTPException(422, "field is host or ip_address")

    t = surviving

    await session.commit()
    await broker.publish("targets", action="update", host=t.host, project=pr.code)
    if added:
        await broker.publish("targets", action="create", project=pr.code)
    # Named, not counted: "3 added" with no list is not something an
    # operator can check, and `refused` is the half they most need.
    return {"host": t.host, "ip_address": t.ip_address,
            "ip_addresses": t.ip_addresses,
            "added": added, "denied": denied, "out_of_scope": refused}


@router.get("/ranges", response_model=list[RangeCoverage])
async def ranges(project: str = Query(...),
                 pr: Project = Depends(require_project("readonly")),
                 _: User = Depends(get_current_user),
                 session: AsyncSession = Depends(get_session)):
    """The project's included ranges, with how many targets sit in each.

    Excluded entries are left out entirely rather than returned with a
    flag: a scope document says "this /16 except these eight hosts",
    and offering the exclusions as scannable is how the eight get
    scanned.
    """
    rows = (await session.execute(
        select(ProjectScope).where(ProjectScope.project_id == pr.id,
                                   ProjectScope.included.is_(True),
                                   ProjectScope.kind == "cidr"))).scalars().all()
    addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    # Every address in the project, not one per target. A target counts
    # in every range it has an address in, because it genuinely is in
    # every one of them, and a /24 whose only resident is the second
    # address of a multi-homed host used to report as never looked at.
    # Distinct rows already, by the unique constraint on the table.
    for (ip,) in (await session.execute(
            select(TargetAddress.address)
            .where(TargetAddress.project_id == pr.id))).all():
        try:
            addrs.append(ipaddress.ip_address((ip or "").split("%", 1)[0]))
        except ValueError:
            continue

    out: list[RangeCoverage] = []
    for row in rows:
        try:
            net = ipaddress.ip_network(row.value, strict=False)
        except ValueError:
            # A malformed entry is reported as uncountable rather than
            # dropped; a range nobody can parse is still a range in the
            # scope document and the operator should see it.
            out.append(RangeCoverage(value=row.value, kind=row.kind,
                                     addresses=0, targets=0))
            continue
        inside = sum(1 for a in addrs if a.version == net.version and a in net)
        out.append(RangeCoverage(value=str(net), kind=row.kind,
                                 addresses=net.num_addresses, targets=inside))
    out.sort(key=lambda r: (r.targets, -r.addresses))
    return out


# -------------------------------------------------------- geolocation
#: Addresses located per call. Larger than the standing-order batch
#: because this one is somebody waiting on a button rather than a
#: timer with the rest of the day to finish, and an mmdb lookup is a
#: memory-mapped tree walk — a thousand of them is milliseconds, not a
#: thousand round trips.
GEO_BATCH = 2000


class GeoReport(BaseModel):
    """What locating the un-located addresses did, or could not do.

    Named and not counted, like `AutoReport`, and for the extra reason
    that the two kinds of blank are different claims: an address in
    `unknown` was asked and the databases hold nothing about it, and
    one still in `remaining` has never been asked at all. Reporting
    "41 located" over the top of both is how a coverage gap comes to
    look like a finished job.
    """
    #: Whether geolocation can run here at all. False is a
    #: configuration state, not an error — most installs never turn it
    #: on — so it comes back 200 with a note rather than as a failure.
    usable: bool = True
    #: Said in full when it cannot run, because "disabled" alone does
    #: not tell anyone which of the two switches is the one to throw.
    note: str = ""
    #: address -> "Tokyo, Japan (AS2497 Internet Initiative Japan)"
    located: dict[str, str] = {}
    #: Asked, and nothing is known. Ordinary for RFC1918 and for a
    #: freshly allocated range, and worth showing precisely so nobody
    #: asks again expecting a different answer.
    unknown: list[str] = []
    #: Never asked. On the GET this is the whole backlog; on the POST
    #: it is what the batch limit left behind, so a non-zero value
    #: means "press it again" rather than "it failed".
    remaining: int = 0


@router.get("/geolocation", response_model=GeoReport)
async def geolocation(project: str = Query(...),
                      pr: Project = Depends(require_project("readonly")),
                      _: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """How many addresses have never been located, and whether we can.

    Writes nothing — the toolbar asks this to decide whether to offer
    the action, and a GET that did the work would make opening a menu
    an operation on the inventory.
    """
    usable = await geoip.enabled(session)
    return GeoReport(usable=usable, note="" if usable else geoip.OFF_NOTE,
                     remaining=await geoip.pending(session, pr.id))


@router.post("/geolocate", response_model=GeoReport)
async def geolocate(project: str = Query(...),
                    pr: Project = Depends(require_project("user")),
                    user: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Locate every address in this project that has not been looked up.

    **This one sends no packets and needs no agent**, which makes it
    the odd entry in Enumerate. Everything else here queues work for a
    ghost; this reads MaxMind's GeoLite2 files on this machine's own
    disk. Nothing about the client's estate leaves the installation —
    the only request this feature ever makes to MaxMind is for the
    database file itself, and that carries no addresses with it. On an
    engagement that distinction is the whole reason it is done locally
    rather than against somebody's geolocation API.

    Until now the only thing that ever located an address was the
    standing-order worker, and that worker skips any project with no
    standing order switched on — so an engagement driven by hand never
    got geolocation at all, however carefully it had been configured.

    Bounded at `GEO_BATCH`; `remaining` says whether to press again.
    """
    done = await geoip.tag_all_missing(session, pr.id, limit=GEO_BATCH)
    if done.located or done.unknown:
        # `tag_all_missing` has already committed, so this entry is
        # written and committed on its own rather than joining a
        # transaction that has gone.
        await audit.record(
            session, "ui", "address.geolocate", user=user,
            project_code=pr.code, commit=True,
            detail=(f"located {len(done.located)}, "
                    f"no data for {len(done.unknown)}, "
                    f"{done.remaining} not yet asked"))
        await broker.publish("targets", action="update", project=pr.code)
    return GeoReport(usable=not done.note, note=done.note,
                     located=done.located, unknown=done.unknown,
                     remaining=done.remaining)


async def _locate_new(session: AsyncSession, project_id: int,
                      values: list[str]) -> None:
    """Locate addresses a lookup has just produced. Never fatal.

    The cheapest possible moment to ask: the rows exist, and the
    answer is a tree walk against a local file. Doing it here is what
    keeps the Targets grid's country column populated as an engagement
    runs, instead of only after somebody remembers to sweep.

    Swallowed on failure, for the same reason the standing-order cycle
    swallows it: geolocation is a nicety and resolving the address is
    the job. A corrupt .mmdb must not turn a successful lookup into a
    500 at the point where its result is being written.

    The caller commits.
    """
    try:
        await geoip.tag_addresses(session, project_id, values)
    except Exception as e:                       # noqa: BLE001
        log.warning("geoip: could not locate %d new address(es): %s",
                    len(values), e)


# ------------------------------------------------- automatic resolution
class AutoReport(BaseModel):
    """What applying the deterministic results did. Named, never counted.

    Every list here holds the things themselves. A reply saying "4
    applied, 2 refused" is not something an operator can check, and the
    refusals are the half they most need — a name the scope gate turned
    down is the cue to edit the scope list, and it is invisible if all
    they get is a number.
    """
    #: "host -> 198.51.100.4, 198.51.100.5" and the like.
    addresses_added: dict[str, list[str]] = {}
    #: Address-named rows that learned their name. "198.51.100.10 -> web01…"
    renamed: dict[str, str] = {}
    #: Address-named rows folded into a target the project already held.
    merged: dict[str, str] = {}
    #: New targets created from the other names on a shared address.
    created: list[str] = []
    #: Each thing not written, and why.
    refused: dict[str, str] = {}
    #: Results that are still a human's decision, with the question.
    deferred: dict[str, str] = {}


# Each apply walks every pending lookup, so two at once do the same writes:
# deadlocks, duplicate links and an empty connection pool. Every
# apply-and-commit goes through `applying`. In-process is enough, as the app
# is a single worker.
_locks: defaultdict[int, asyncio.Lock] = defaultdict(asyncio.Lock)
_wanted: set[int] = set()            # a result arrived while one was running
_follow_ups: set[asyncio.Task] = set()


async def publish_applied(code: str, report: AutoReport) -> None:
    """Tell open pages to refetch, if the apply changed the inventory."""
    if not (report.renamed or report.merged or report.created
            or report.addresses_added):
        return
    await broker.publish("targets", action="update", project=code)
    for ch in ("services", "vulns", "web"):
        await broker.publish(ch, action="merge", project=code)


@contextlib.asynccontextmanager
async def applying(pid: int):
    """Hold the project's apply lock; commit inside it."""
    try:
        async with _locks[pid]:
            _wanted.discard(pid)
            yield
    finally:
        if pid in _wanted:
            task = asyncio.create_task(_drain(pid))
            _follow_ups.add(task)
            task.add_done_callback(_follow_ups.discard)


async def _drain(pid: int) -> None:
    """Apply what arrived too late for the run that was holding the lock."""
    try:
        async with _locks[pid]:
            while pid in _wanted:
                _wanted.discard(pid)
                async with SessionLocal() as session:
                    pr = await session.get(Project, pid)
                    if pr is None:
                        return
                    report = await apply_auto(session, pr, actor="ghost:lookups")
                    await session.commit()
                    code = pr.code
                await publish_applied(code, report)
    except Exception:                            # noqa: BLE001
        log.warning("follow-up lookup apply for project %s failed", pid,
                    exc_info=True)


async def apply_coalesced(session: AsyncSession, pr: Project, *,
                          actor: str) -> AutoReport | None:
    """`apply_auto` and commit for a Ghost result. If an apply is already
    running, leave it the work and return None without waiting."""
    pid = pr.id
    if _locks[pid].locked():
        _wanted.add(pid)
        return None
    async with applying(pid):
        report = await apply_auto(session, pr, actor=actor)
        await session.commit()
    return report


@router.post("/auto", response_model=AutoReport)
async def auto(project: str = Query(...),
               pr: Project = Depends(require_project("user")),
               user: User = Depends(get_current_user),
               session: AsyncSession = Depends(get_session)):
    """Apply every lookup result whose answer is not in doubt."""
    async with applying(pr.id):
        report = await apply_auto(session, pr, user=user)
        await session.commit()
    await publish_applied(pr.code, report)
    return report


async def apply_auto(session: AsyncSession, pr: Project, *,
                     user: User | None = None,
                     actor: str | None = None) -> AutoReport:
    """Apply every lookup result whose answer is not in doubt.

    Called from the route above AND from the agent result handler, so
    that a lookup finishing resolves itself whether or not anybody has
    a browser open. "Automatic" that needs somebody to go and look at a
    page is not automatic; it is a button with a long name.

    The CALLER commits. The agent handler is mid-transaction with its
    own writes when it gets here and committing underneath it would
    split one result into two.

    Idempotent and safe to call on every refresh: the work list is
    derived from what the inventory is still missing, so a second call
    with nothing new to do writes nothing and reports nothing.

    What counts as "not in doubt" is argued in `app/lookups.py` and is
    the substance of this change. The short version: adding an address
    to a host we already hold is never a question, naming an
    address-named row from a single reverse answer never is either, and
    everything that turns on an address being SHARED stays with a human.

    One pass, one transaction. A reverse result that renames a target
    changes what the next result can see — the name it just created is
    now "already a target", which is what turns the following merge
    from a guess into a fact — so the decisions are re-derived rather
    than computed once and replayed.
    """
    # The agent path has no person behind it. `actor` is then the
    # ghost's own name, which is the honest answer to "who did this"
    # and the one worth having when a rename looks wrong.
    who = actor or (user.username if user else "system")
    report = AutoReport()
    # Out-of-scope sightings to record as collateral damage. Collected
    # across the passes and written once at the end: the loop re-derives
    # the same decisions up to five times, so persisting inside it would
    # count one sighting five times. Keyed on the value, first context
    # wins. `idx` classifies barred (explicitly out of scope) vs merely
    # outside; a refused value is never ALLOWED, so this never re-admits.
    idx = await index_for(session, pr.id)
    seen_off_scope: dict[str, tuple[str, str, str, int | None]] = {}
    # Bounded rather than `while True`. Each pass must make the next one
    # strictly smaller, and if a bug ever made that untrue this would
    # spin inside a request holding a transaction open. Five is far more
    # than any real queue needs: one pass settles the forward results,
    # and a chain of reverse results long enough to need five is not
    # something that happens to an engagement.
    for _ in range(5):
        progress = False
        for task, t, subject, field, options, partial, _note, d in \
                await _decisions(session, pr):
            key = f"{task.kind}:{subject}"
            for k, why in d.refused.items():
                report.refused.setdefault(k, why)
                seen_off_scope.setdefault(k, (why, task.kind, subject, task.id))
            if d.verdict == CHOICE:
                report.deferred.setdefault(key, d.plan)
                continue
            if d.verdict == BLOCKED or not d.apply:
                # The refusal belongs on the ROW, not only in this
                # response, which the next operator will never see.
                # Addresses are excluded: a forward lookup that
                # returned nothing usable is not a name the scope list
                # turned down. See `_note_refused_only`.
                if field != "ip_address":
                    await _note_refused_only(session, t.id, subject,
                                             d.refused)
                continue

            if field == "ip_address":
                got, _bad = await addr_mod.attach(session, t, d.apply)
                if not got:
                    continue
                report.addresses_added.setdefault(t.host, []).extend(got)
                await _locate_new(session, pr.id, got)
                floor = (" The resolver did not answer in full, so this is "
                         "a floor and not necessarily every address."
                         if partial else "")
                await record(
                    session, t.id, "change",
                    "addresses added: " + ", ".join(got),
                    detail=(f"A forward lookup on {subject} returned "
                            f"{', '.join(options)}. A host having several "
                            f"addresses is not a question, so these were "
                            f"recorded without asking.{floor}"),
                    actor=user or who, source="ghost:nslookup")
                progress = True
                continue

            # Reverse. The takeover first: it may delete `t`, and the
            # leads below have to be created against whatever survives.
            was = t.host
            name = d.takeover
            outcome = await _take_name(session, pr, user, t, name, who)
            if outcome == "busy":
                # Another transaction holds one of the two rows (usually
                # a ghost's import into it). Not progress, and not a
                # failure: the next apply re-derives this decision.
                report.deferred.setdefault(
                    key, f"{was} -> {name}: target busy, will retry")
                continue
            if outcome == "refused":
                report.deferred.setdefault(
                    key, f"{was} -> {name}: merge refused (the two belong "
                         f"to different engagements, or one is gone); a "
                         f"person must decide")
                continue
            (report.merged if outcome == "merged" else report.renamed)[was] = name
            surviving = (await session.execute(
                select(Target).where(in_project(pr.id),
                                     Target.host == name))).scalar_one()
            leads = [n for n in d.apply if n != name]
            report.created.extend(
                await _add_leads(session, pr, user, leads, was, who))
            await _note_others(session, surviving.id, was, name, leads,
                               d.refused)
            progress = True

        await session.flush()
        if not progress:
            break

    # The refusals, written down. A reverse answer the scope list barred
    # and a forward address outside it both arrive here; each is a real
    # sighting with provenance (the task that saw it) that used to reach
    # only this call's response. `_note_refused_only` above still puts the
    # human-readable note on the row; this is the queryable record the
    # Collateral Damage view reads.
    for val, (why, src, subj, tid) in seen_off_scope.items():
        is_addr = _is_ip(val)
        ruling = idx.check(val, ip=val if is_addr else None)
        if ruling.allowed:
            continue                      # in scope after all; not collateral
        await collateral.remember(
            session, pr.id, "ip" if is_addr else "fqdn", val,
            source=src, reason=why, barred=(ruling.verdict == BARRED),
            seen_near=subj, task_id=tid)

    return report


async def _add_leads(session: AsyncSession, pr: Project, user: User | None,
                     names: list[str], subject: str,
                     who: str | None = None) -> list[str]:
    """Create targets for names a shared address answers to. -> created.

    Already gated by the caller — these are the names that matched this
    project's scope document on their own merits, which under the
    several-names branch of `app/lookups.py` is the only way in. The
    address they were seen at vouches for none of them.

    `alive` stays None. A reverse lookup is not a probe, and recording
    "responding" because a resolver answered would be a claim about the
    host that nothing has tested.
    """
    now = datetime.now(UTC)
    made: list[str] = []
    for n in names:
        dup = (await session.execute(
            select(Target).where(in_project(pr.id),
                                 Target.host == n))).scalar_one_or_none()
        if dup is not None:
            continue
        if clouds.is_cloud_domain(n):
            # Same rule as the other reverse-IP path: a shared cloud IP
            # answers with provider-owned names that are not client assets.
            continue
        t = Target(project_id=pr.id, host=n, alive=None)
        session.add(t)
        await session.flush()
        await addr_mod.attach(session, t, [subject])
        await record(session, t.id, "discovered",
                     f"added from a reverse lookup on {subject}",
                     detail=(f"{subject} answers to this name as well as to "
                             f"the one that took over the address-named row. "
                             f"Nothing has been probed at it — it is a lead, "
                             f"and it is here because it matches this "
                             f"project's scope list in its own right."),
                     actor=user or who, source="ghost:reverse_ip")
        row = (await session.execute(
            select(DomainCandidate)
            .where(DomainCandidate.project_id == pr.id,
                   DomainCandidate.name == n))).scalar_one_or_none()
        if row is None:
            session.add(DomainCandidate(
                project_id=pr.id, name=n, root_domain=registrable(n) or n,
                source="reverse_ip", score=0,
                reason=f"seen on {subject}", state="accepted",
                decided_by=user.id if user else None, decided_at=now))
        else:
            row.state, row.decided_by, row.decided_at = \
                "accepted", user.id if user else None, now
        made.append(n)
    return made


# ------------------------------------------------------------- merging
class MergeIn(BaseModel):
    #: The target that will survive, named as the inventory names it.
    into: str
    #: Which of the two names the survivor carries. One of them, or
    #: None for the destination's -- which is what every caller before
    #: this field got, so leaving it out keeps the old behaviour.
    #:
    #: Not free text. A merge may move a name between rows; it may not
    #: invent a third one, because a name nobody has put in scope is a
    #: host nobody authorised and this is not the route that decides
    #: that. Refused at the edge rather than quietly ignored, so a
    #: caller that typo'd a name is told instead of silently getting
    #: the other one.
    keep_name: str | None = None
    #: Refuse unless the caller has seen a plan. Merging moves findings
    #: and deletes a row; approving a verb is not the same as approving
    #: a list of consequences.
    confirm: bool = False


@router.get("/merge-plan")
async def merge_plan(host: str = Query(...), into: str = Query(...),
                     project: str = Query(...),
                     pr: Project = Depends(require_project("readonly")),
                     _: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """What merging one target into another would do. Writes nothing."""
    src, dst = await _two(session, pr, host, into)
    return asdict(await merge_mod.plan(session, src, dst))


@router.post("/merge")
async def merge_targets(body: MergeIn, host: str = Query(...),
                        project: str = Query(...),
                        pr: Project = Depends(require_project("user")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Fold one target into another.

    The destination survives. Everything the source holds moves to it,
    and the source row goes.

    By default the survivor keeps its own name. `keep_name` may name
    the source's instead, in which case the survivor is renamed once
    the source row is gone. Either way both names are kept -- the one
    not carried becomes an alternate name on the survivor, so choosing
    is moving a name rather than losing one.

    Both sides get a timeline entry — the destination because it has
    absorbed another host's findings and that is material to anyone
    reading it later, and the entry names what moved rather than
    saying "merged", because "where did these services come from" is
    the question someone will have in three weeks.
    """
    src, dst = await _two(session, pr, host, body.into)
    if body.keep_name is not None and body.keep_name.strip().lower() not in (
            src.host.strip().lower(), dst.host.strip().lower()):
        raise HTTPException(
            422, f"keep_name must be {src.host!r} or {dst.host!r}. A merge "
                 f"can move a name between these two rows; it cannot give "
                 f"the survivor a name that is not one of them.")
    p = await merge_mod.plan(session, src, dst)
    blocking = [w for w in p.warnings
                if w.startswith(("a target cannot", "these targets are"))]
    if blocking:
        raise HTTPException(409, "; ".join(blocking))
    if not body.confirm:
        raise HTTPException(
            428, "merging moves findings and deletes a target. Fetch "
                 "/api/enumerate/merge-plan, show it, and repeat with "
                 "confirm=true.")

    done = await merge_mod.merge(session, src, dst, actor=user.username,
                                 keep_name=body.keep_name)
    summary = merge_mod.describe(done)
    await record(session, dst.id, "change", summary.split("\n")[0],
                 detail=summary, actor=user, source="merge")
    # Also in the audit trail, not only on the surviving target's
    # timeline: a merge deletes a row, and the timeline that would have
    # explained it went with it. The installation-level log is the only
    # place that still names what was absorbed.
    await audit.record(session, "ui", "target.merge", user=user,
                       project_code=pr.code,
                       detail=summary.replace("\n", "; ")[:4000])
    await session.commit()
    await broker.publish("targets", action="merge", host=dst.host,
                         project=pr.code)
    if done.intel_files_moved:
        await intel.publish(session, dst.id, "merge")
    for ch in ("services", "vulns", "web"):
        await broker.publish(ch, action="merge", project=pr.code)
    return {"ok": True, "surviving": dst.host, "removed": p.source,
            "summary": summary, **asdict(done)}


async def _two(session: AsyncSession, pr: Project, host: str,
               into: str) -> tuple[Target, Target]:
    async def one(name: str) -> Target:
        t = (await session.execute(
            select(Target).where(in_project(pr.id),
                                 Target.host == normalise_host(name)))
             ).scalar_one_or_none()
        if t is None:
            raise HTTPException(404, f"{pr.code} has no target {name!r}")
        return t
    return await one(host), await one(into)


# ----------------------------------------------------------- netblocks
class NetblockOut(BaseModel):
    network: str
    asn: int | None = None
    organisation: str | None = None
    known: int
    size: int
    version: int
    #: Whether "the rest of this prefix" is a real thing to go and
    #: look at. False for every IPv6 prefix and for IPv4 blocks larger
    #: than a /16.
    enumerable: bool
    #: Null when not enumerable. NOT zero -- the question does not
    #: apply, which is a different answer from "none left".
    unseen: int | None = None


class NetblockReport(BaseModel):
    usable: bool
    note: str = ""
    addresses: int = 0
    blocks: list[NetblockOut] = Field(default_factory=list)


@router.get("/netblocks", response_model=NetblockReport)
async def netblocks(project: str = Query(...),
                    limit: int = Query(100, le=1000),
                    pr: Project = Depends(require_project("readonly")),
                    _: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Which announced prefixes this engagement's addresses sit in.

    The point is the gap: twelve addresses resolved inside a /22 means
    1,012 addresses in that /22 nobody has looked at, and the
    forgotten assets live in the remainder.

    **Reads only, and sends nothing anywhere.** The prefix comes from
    the local GeoLite2-ASN database, which is already on disk for
    geolocation -- `get_with_prefix_len` returns the network the
    lookup matched on, built from the global routing table. No query
    naming the client goes to asnmap, Team Cymru or anyone else.

    **It does not expand anything.** Scanning the remainder of a
    prefix is precisely the automation that could put packets in
    somebody else's network, so this reports and an operator decides;
    anything they then queue goes through `scopegate` like every
    other task.

    Ordered by how much evidence there is that a prefix is the
    CLIENT'S -- density of addresses already held, not size of the
    remainder. Measured against a real engagement, sorting by the
    remainder put provider /16s holding a single address at the top,
    which is an invitation to scan somebody else's network rather
    than a finding.
    """
    if not await geoip.enabled(session):
        return NetblockReport(usable=False, note=geoip.OFF_NOTE)

    # `TargetAddress` carries `project_id` itself -- the same query
    # the geolocation sweep above uses -- so no join through the link
    # table is needed to scope this.
    rows = (await session.execute(
        select(TargetAddress.address)
        .where(TargetAddress.project_id == pr.id).distinct())).scalars().all()
    addresses = [a for a in rows if a]
    blocks = geoip.netblocks(addresses)
    return NetblockReport(
        usable=True, addresses=len(addresses),
        blocks=[NetblockOut(
            network=b.network, asn=b.asn, organisation=b.organisation,
            known=b.known, size=b.size, version=b.version,
            enumerable=b.enumerable, unseen=b.unseen)
            for b in blocks[:limit]])
