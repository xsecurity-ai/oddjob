"""Bulk import.

Design points that matter when loading thousands of rows:

ONE PROJECT, ONE TRANSACTION. Everything lands in the project named in the
payload and commits together, or not at all. A half-applied import is worse
than a failed one because you cannot tell which half landed.

IDEMPOTENT. Upsert keys, all scoped to the project:
    targets   host
    services  (host, port, protocol)
    vulns     external_id when supplied, else (host, title)
    pocs      (host, title)
Re-running an unchanged payload creates nothing.

BAD ROWS ARE SKIPPED, NOT FATAL. Host is validated per row here rather than by
the request model, so one wildcard like `*.acme.example` in a 6,000-row scanner
export is reported in `errors` instead of 422-ing the batch. Real exports
always contain some junk; an importer that refuses all-or-nothing just gets
worked around.

KEY LOOKUPS ARE BATCHED. Existing keys are read once per table, not per row.
"""
from __future__ import annotations

import time

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import addresses, clouds, holding, trash
from ..db import get_session
from ..events import broker
from ..hosts import InvalidHost, canonical_ip, validate_host
from ..models import (
    ROLE_ORDER,
    SEVERITIES,
    Credential,
    Poc,
    Project,
    ProjectACL,
    Service,
    Target,
    TargetAddress,
    User,
    Vuln,
    implies_alive,
    target_address_links,
)
from ..schemas import (
    BulkIds,
    BulkOpResult,
    BulkPatch,
    BulkPayload,
    BulkResult,
    PocIn,
    ServiceIn,
    TargetIn,
    VulnIn,
)
from ..scope import BARRED
from ..scopegate import index_for
from ..security import effective_role, get_current_user, is_site_admin_member
from ..targetshare import in_project, leave
from ..vulnquery import operator_sets, scanner_says, upsert_vuln

router = APIRouter(prefix="/api/bulk", tags=["bulk"])

def _fields(model, *join_keys: str) -> tuple[str, ...]:
    """Everything the input schema accepts, minus the keys we upsert on.

    Derived rather than written out: these were literal tuples, and when
    `remediation` was added to the vuln model it was absent here, so every
    bulk import silently discarded it while reporting success. A list of
    column names maintained by hand is a list that goes stale.
    """
    return tuple(k for k in model.model_fields if k not in join_keys)


#: Addresses are excluded here and written separately below. They are
#: not a column to copy, and `Target.ip_address` is read-only, so
#: `_set_if_given` would raise on the first row that carried one.
TARGET_FIELDS = _fields(TargetIn, "host", "ip_address", "ip_addresses")
SERVICE_FIELDS = _fields(ServiceIn, "host", "port", "protocol")
VULN_FIELDS = _fields(VulnIn, "host", "cvss_suggested")
POC_FIELDS = _fields(PocIn, "host", "title")
MAX_ERRORS = 50          # enough to diagnose, not enough to bury the response


def _set_if_given(obj, data: dict, fields) -> bool:
    """Copy only keys the caller actually sent. A partial payload must not
    blank out columns it said nothing about."""
    changed = False
    for f in fields:
        if f in data and data[f] is not None and getattr(obj, f) != data[f]:
            setattr(obj, f, data[f])
            changed = True
    return changed


def _amend_vuln(v, data: dict) -> bool:
    """`_set_if_given` for a finding this import found again.

    Severity goes through `scanner_says`, not a plain setattr: a bulk
    import is a tool's (or another system's) reading of the finding, and
    a severity a person set here stands against it (#526). Everything
    else is copied as before.
    """
    rest = [f for f in VULN_FIELDS if f not in ("severity", "cvss_vector")]
    changed = _set_if_given(v, data, rest)
    # A vector a person saved stands, like their severity.
    if v.cvss_source != "person" and data.get("cvss_vector"):
        source = "model" if data.get("cvss_suggested") else "person"
        if _set_if_given(v, data, ["cvss_vector"]) or v.cvss_source != source:
            v.cvss_source = source
            changed = True
    if data.get("severity") is not None:
        changed = scanner_says(v, data["severity"]) or changed
    return changed


def _new_vuln(target_id: int, data: dict, **extra) -> Vuln:
    fields = {k: val for k, val in data.items() if k != "cvss_suggested"}
    v = Vuln(target_id=target_id, **fields, **extra)
    if v.cvss_vector:
        v.cvss_source = "model" if data.get("cvss_suggested") else "person"
    return v


async def _lock_for_vector(session: AsyncSession, v: Vuln, data: dict) -> None:
    """`bulk_import` locks the rows it read. This is for one another request
    created since, which the upsert finds: re-read and hold it too."""
    if data.get("cvss_vector"):
        await session.flush()        # a refresh would drop unflushed changes
        await session.refresh(v, with_for_update={"key_share": True})


async def _held_elsewhere(session: AsyncSession, pid: int, made: list[str]) -> list[str]:
    """Which of the targets just created are addresses of a named one (#46).

    They stay targets of their own: an address can serve several names, and
    picking one is `_take_name`'s decision, once a lookup says which. But that
    later folds the row away, so the import says what it knew.
    """
    ips = sorted(h for h in made if canonical_ip(h))
    out: list[str] = []
    for i in range(0, len(ips), 1000):
        held: dict[str, list[str]] = {}
        for addr, host in (await session.execute(
                select(TargetAddress.address, Target.host)
                .join(target_address_links,
                      target_address_links.c.address_id == TargetAddress.id)
                .join(Target, Target.id == target_address_links.c.target_id)
                .where(in_project(pid), TargetAddress.address.in_(ips[i:i + 1000]),
                       Target.host != TargetAddress.address)
                .order_by(Target.host))).all():
            held.setdefault(addr, []).append(host)
        for addr, hosts in held.items():
            also = f" and {len(hosts) - 3} more" if len(hosts) > 3 else ""
            out.append(f"{addr} was created as a target of its own; it is also an "
                       f"address of {', '.join(hosts[:3])}{also}")
    if len(out) > MAX_ERRORS:
        out = [*out[:MAX_ERRORS], f"... and {len(out) - MAX_ERRORS} more like these"]
    return out


@router.post("", response_model=BulkResult)
async def bulk_import(payload: BulkPayload,
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    holding.mark_person()          # not held, unless a model is writing
    t0 = time.perf_counter()
    created = {"targets": 0, "services": 0, "vulns": 0, "pocs": 0}
    updated = {"targets": 0, "services": 0, "vulns": 0, "pocs": 0}
    skipped = {"targets": 0, "services": 0, "vulns": 0, "pocs": 0}
    errors: list[str] = []

    def note(msg: str) -> None:
        if len(errors) < MAX_ERRORS:
            errors.append(msg)
        elif len(errors) == MAX_ERRORS:
            errors.append("... further errors suppressed")

    # ------------------------------------------------------- the project
    pr = (await session.execute(
        select(Project).where(Project.code == payload.project))).scalar_one_or_none()
    if pr is None:
        if not payload.create_project:
            raise HTTPException(404, f"no project {payload.project!r}")
        if not await is_site_admin_member(session, user.id):
            # Database membership — see is_site_admin_member in security.py.
            # Creating a project is a site-level act; otherwise any user with
            # an import token could spawn projects outside the ACL model.
            raise HTTPException(
                403, f"no project {payload.project!r}, and creating one requires site admin")
        pr = Project(code=payload.project, name=payload.project_name or payload.project)
        session.add(pr)
        await session.flush()
        # The creator keeps admin on it, or they would immediately lose access.
        # Not announced, for the reason given at the same line in
        # `routers/projects.py`: whoever brought the project into existence
        # being its admin is implied by the project existing, and there is
        # no channel to post it into yet anyway — a project auto-created by
        # a bulk upsert has had no Slack configuration applied to it.
        session.add(ProjectACL(project_id=pr.id, user_id=user.id, role="admin"))
        await session.flush()
    else:
        role = await effective_role(session, user, pr.id)
        if role is None:
            raise HTTPException(404, f"no project {payload.project!r}")
        if ROLE_ORDER[role] < ROLE_ORDER["user"]:
            raise HTTPException(403, f"writing to {pr.code} needs user or admin; you have {role}")

    # ------------------------------------------------------------ hosts
    def ok_host(raw: str, kind: str) -> str | None:
        try:
            return validate_host(raw)
        except InvalidHost as e:
            skipped[kind] += 1
            note(f"{kind}: {e}")
            return None

    want: set[str] = set()
    clean_targets: list[tuple[str, dict]] = []
    for body in payload.targets:
        h = ok_host(body.host, "targets")
        if h:
            clean_targets.append((h, body.model_dump(exclude={"host"})))
            want.add(h)

    child_clean: dict[str, list[tuple[str, dict]]] = {}
    for kind, coll in (("services", payload.services), ("vulns", payload.vulns),
                       ("pocs", payload.pocs)):
        rows = []
        for body in coll:
            h = ok_host(body.host, kind)
            if h:
                rows.append((h, body.model_dump(exclude={"host"})))
                want.add(h)
        child_clean[kind] = rows

    existing = {
        t.host: t for t in (await session.execute(
            select(Target).where(in_project(pr.id), Target.host.in_(want)))).scalars()
    } if want else {}

    # -------------------------------------------------------- the scope
    # One index for the whole payload: the alternative is a query per
    # row, and this route exists to load thousands of them.
    #
    # Every host is filtered here, before any loop below can create one.
    # The children matter as much as the targets: `autocreate_targets`
    # turns a vuln row naming a host nobody declared into a new target,
    # which is a target creation path however it is spelled.
    idx = await index_for(session, pr.id)
    barred: dict[str, str] = {}
    for h in sorted(want):
        # Every address the payload gives for this host, not one. A row
        # whose second address is barred is a barred row.
        ips = next((d.get("ip_addresses") for hh, d in clean_targets if hh == h), None)
        ruling = idx.check(h, ips)
        # An existing target outside the in-scope list keeps working:
        # the lists govern what is new. One on the out list does not.
        if ruling.verdict == BARRED or (not ruling.allowed and h not in existing):
            barred[h] = ruling.reason
    if barred:
        want -= set(barred)
        kept_targets = [(h, d) for h, d in clean_targets if h not in barred]
        skipped["targets"] += len(clean_targets) - len(kept_targets)
        clean_targets = kept_targets
        for kind in child_clean:
            kept = [(h, d) for h, d in child_clean[kind] if h not in barred]
            skipped[kind] += len(child_clean[kind]) - len(kept)
            child_clean[kind] = kept
        # Dropped from `existing` too, so a child row cannot reach a
        # barred target that happens to already be in the project.
        existing = {h: t for h, t in existing.items() if h not in barred}
        for _host, why in sorted(barred.items()):
            note(f"scope: {why}")

    # Iterate the LIST, not a dict keyed by host: collapsing to a dict first
    # makes duplicate hosts vanish before they are counted, and the totals
    # then silently fail to add up.
    seen: set[str] = set()
    dupes = 0
    made: list[str] = []
    provider_names: list[str] = []
    for host, data in clean_targets:
        if host in seen:
            dupes += 1
        seen.add(host)
        if clouds.is_cloud_domain(host):
            # A bulk export routinely sweeps up provider-owned names (a
            # CNAME to azurewebsites.net, a CDN edge). They are not client
            # assets and should not be created in bulk.
            skipped["targets"] += 1
            provider_names.append(host)
            continue
        cur = existing.get(host)
        fresh = {k: v for k, v in data.items() if k in TARGET_FIELDS}
        if cur is None:
            cur = Target(project_id=pr.id, host=host, **fresh)
            session.add(cur)
            await session.flush()
            await addresses.attach(session, cur, data.get("ip_addresses") or [])
            existing[host] = cur
            made.append(host)
            created["targets"] += 1
        else:
            # Call once: _set_if_given mutates, so a second call would always
            # report "no change" and the row would count as both.
            touched = _set_if_given(cur, data, TARGET_FIELDS)
            # Added, not replaced. A bulk payload is a partial statement
            # — that is the whole contract of `_set_if_given` — and
            # "these are the addresses I know about" must not delete the
            # ones a scan found that the payload's author never saw.
            gained, _bad = await addresses.attach(
                session, cur, data.get("ip_addresses") or [])
            if touched or gained:
                updated["targets"] += 1
            else:
                skipped["targets"] += 1
    if dupes:
        note(f"{dupes} target row(s) repeated a host already in this payload and were "
             f"merged; host is unique per project.")

    orphans = want - set(existing)
    if orphans:
        if payload.autocreate_targets:
            for host in sorted(orphans):
                if clouds.is_cloud_domain(host):
                    # Same rule as the declared-targets loop above: a child
                    # row (service, vuln) pointing at a provider zone is not
                    # a client asset to create.
                    provider_names.append(host)
                    continue
                t = Target(project_id=pr.id, host=host)
                session.add(t)
                existing[host] = t
                made.append(host)
                created["targets"] += 1
        else:
            note(f"{len(orphans)} host(s) referenced but not declared, and "
                 f"autocreate_targets=false: {', '.join(sorted(orphans)[:10])}")

    await session.flush()                 # children need target ids
    tid = {h: t.id for h, t in existing.items()}

    # --------------------------------------------------------- services
    rows = child_clean["services"]
    if rows:
        ids = [tid[h] for h, _ in rows if h in tid]
        cur_map = {(s.target_id, s.port, s.protocol): s for s in (await session.execute(
            select(Service).where(Service.target_id.in_(ids)))).scalars()}
        # Targets this payload proves are up, resolved in one query after
        # the loop rather than one per service row.
        answered: set[int] = set()
        for host, data in rows:
            if host not in tid:
                skipped["services"] += 1
                continue
            key = (tid[host], data["port"], data["protocol"])
            cur = cur_map.get(key)
            if cur is None:
                cur = Service(target_id=tid[host], **data)
                session.add(cur)
                cur_map[key] = cur
                created["services"] += 1
            else:
                if _set_if_given(cur, data, SERVICE_FIELDS):
                    updated["services"] += 1
                else:
                    skipped["services"] += 1
            if implies_alive(data.get("state")):
                answered.add(tid[host])

        # A service that answered is proof the host is up. Only ever
        # upwards: this never marks a host down, because a payload that
        # mentions no open ports is not evidence of anything.
        if answered:
            for t in (await session.execute(
                    select(Target).where(Target.id.in_(answered),
                                         Target.alive.isnot(True)))).scalars():
                t.alive = True

    # ------------------------------------------------------------ vulns
    rows = child_clean["vulns"]
    if rows:
        ids = [tid[h] for h, _ in rows if h in tid]
        stmt = (select(Vuln).where(Vuln.target_id.in_(ids)).order_by(Vuln.id)
                .execution_options(**holding.SEE))
        if any(data.get("cvss_vector") for _, data in rows):
            # Held before who saved each vector is looked at, so a person's
            # save cannot land in between. All at once and in id order: locked
            # one by one in payload order, two imports can deadlock.
            stmt = stmt.with_for_update(key_share=True)
        have = (await session.execute(stmt)).scalars().all()
        # Per target: the same scanner id on another host is another finding.
        by_ext = {(v.target_id, v.external_id): v for v in have if v.external_id}
        by_title = {(v.target_id, v.title): v for v in have}
        for host, data in rows:
            if host not in tid:
                skipped["vulns"] += 1
                continue
            t_id = tid[host]
            # When external_id is supplied it is AUTHORITATIVE. Falling back to
            # (host, title) on an external_id miss merges two genuinely
            # distinct source records that happen to share a title -- and
            # "Coverage record — ..." style titles repeat constantly. That
            # silently destroyed 443 findings on the first real import.
            if data.get("external_id"):
                cur = by_ext.get((t_id, data["external_id"]))
            else:
                cur = by_title.get((t_id, data["title"]))
            if cur is None and data.get("external_id"):
                # A new row WITH an external_id: upsert, so a second bulk
                # request racing this one amends rather than tripping the
                # unique index (#441). The title-only path below has no
                # such index and stays a plain insert.
                ext = data["external_id"]

                def _build(t_id=t_id, data=data) -> Vuln:
                    return _new_vuln(t_id, data)

                async def _amend(v, data=data) -> None:
                    await _lock_for_vector(session, v, data)
                    _amend_vuln(v, data)

                cur, was_created = await upsert_vuln(
                    session, t_id, ext, _build, _amend)
                by_ext[(t_id, ext)] = cur
                by_title[(t_id, data["title"])] = cur
                if was_created:
                    created["vulns"] += 1
                else:
                    updated["vulns"] += 1
            elif cur is None:
                cur = _new_vuln(t_id, data,
                                scanner_severity=data.get("severity"))
                session.add(cur)
                by_title[(t_id, data["title"])] = cur
                created["vulns"] += 1
            else:
                if _amend_vuln(cur, data):
                    updated["vulns"] += 1
                else:
                    skipped["vulns"] += 1

    # ------------------------------------------------------------- pocs
    rows = child_clean["pocs"]
    if rows:
        ids = [tid[h] for h, _ in rows if h in tid]
        cur_map = {(p.target_id, p.title): p for p in (await session.execute(
            select(Poc).where(Poc.target_id.in_(ids)))).scalars()}
        for host, data in rows:
            if host not in tid:
                skipped["pocs"] += 1
                continue
            key = (tid[host], data["title"])
            cur = cur_map.get(key)
            if cur is None:
                cur = Poc(target_id=tid[host], **data)
                session.add(cur)
                cur_map[key] = cur
                created["pocs"] += 1
            else:
                if _set_if_given(cur, data, POC_FIELDS):
                    updated["pocs"] += 1
                else:
                    skipped["pocs"] += 1

    notes = await _held_elsewhere(session, pr.id, made)
    if provider_names:
        notes.append(f"{len(provider_names)} name(s) of a cloud provider were not "
                     f"made targets: {', '.join(sorted(provider_names)[:10])}")
    await session.commit()
    if any(created.values()) or any(updated.values()):
        await broker.publish("bulk", project=pr.code, created=created, updated=updated)
    return BulkResult(project=pr.code, created=created, updated=updated,
                      skipped=skipped, errors=errors, notes=notes,
                      elapsed_ms=int((time.perf_counter() - t0) * 1000))


# ===================================================== bulk edit / delete
# Addressed by row id, so there is no project in the path. Every row's own
# project is therefore resolved and role-checked individually: a selection
# can legitimately span projects the caller holds different roles on, and the
# permitted subset must be applied rather than the whole thing allowed or
# refused on the first row.

_MODELS = {"targets": Target, "services": Service, "vulns": Vuln,
           "pocs": Poc, "credentials": Credential}

# Only these may be set in bulk. An allow list, not a deny list: without it a
# caller could bulk-write project_id and move rows between engagements, or
# host and break the join key.
_PATCHABLE = {
    # `ip_address` is gone from here: it is not a column any more,
    # and a bulk edit that set one address would have had to mean
    # "and delete the others", which is not a thing to do to a
    # multi-selection by accident. Addresses are edited per target.
    "targets": {"alive", "hacked", "os", "notes", "tags"},
    "services": {"state", "name", "product", "version", "banner"},
    "vulns": {"severity", "status", "description", "remediation"},
    "pocs": {"status", "exit_code", "notes"},
    "credentials": {"kind", "validated", "source", "notes", "service", "port"},
}


async def _project_of(session: AsyncSession, kind: str, row) -> int:
    if kind == "targets":
        return row.project_id
    if kind == "credentials":
        return row.project_id
    t = await session.get(Target, row.target_id)
    return t.project_id if t else -1


async def _authorised(session: AsyncSession, user: User, kind: str, rows: list):
    """Split rows into (allowed, refused-with-reason, codes-of-the-allowed).

    The codes come back because one bulk call can span engagements, and the
    change event has to go to each of them separately -- resolved here, while
    the rows are still loaded and, in the delete case, still exist.
    """
    ok, bad = [], []
    codes: set[str] = set()
    cache: dict[int, str | None] = {}
    for r in rows:
        pid = await _project_of(session, kind, r)
        if pid not in cache:
            cache[pid] = await effective_role(session, user, pid)
        role = cache[pid]
        if role is None or ROLE_ORDER[role] < ROLE_ORDER["user"]:
            bad.append((r.id, role or "no access"))
        else:
            ok.append(r)
            pr = await session.get(Project, pid)
            if pr is not None:
                codes.add(pr.code)
    return ok, bad, codes


@router.post("/delete", response_model=BulkOpResult)
async def bulk_delete(body: BulkIds, request: Request,
                      user: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """Delete many rows by id. Deleting a target takes everything on it along.

    Targets and findings go to their project's trash, if it keeps one; the
    other kinds are deleted for good. A target another project also has is
    only taken out of this one.
    """
    Model = _MODELS[body.kind]
    rows = (await session.execute(select(Model).where(Model.id.in_(body.ids)))).scalars().all()
    ok, bad, codes = await _authorised(session, user, body.kind, rows)
    deleted: dict[int, trash.Deleted] = {}
    if body.kind in ("targets", "vulns"):
        roots = {}
        for r in ok:
            pid = await _project_of(session, body.kind, r)
            if body.kind == "vulns" or await leave(session, r, pid) == "sole":
                roots[r.id] = pid
        deleted = await trash.delete(
            session, {"targets": "target", "vulns": "finding"}[body.kind], roots,
            user=user, via=trash.channel(request), reason=body.reason)
    else:
        for r in ok:
            await session.delete(r)
    await session.commit()
    if deleted:
        trash.worker.wake()
    missing = len(body.ids) - len(rows)
    errors = [f"id {i}: {why}" for i, why in bad[:20]]
    if missing:
        errors.append(f"{missing} id(s) did not exist")
    if ok:
        for code in sorted(codes):
            await broker.publish(body.kind, action="bulk_delete",
                                 count=len(ok), project=code)
            if deleted:
                await broker.publish("trash", action="put", project=code)
    return BulkOpResult(kind=body.kind, requested=len(body.ids), changed=len(ok),
                        skipped=len(body.ids) - len(ok), errors=errors,
                        trash_ids=[i for d in deleted.values() for i in d.items],
                        permanent=not deleted or not all(d.days for d in deleted.values()))


@router.post("/patch", response_model=BulkOpResult)
async def bulk_patch(body: BulkPatch, user: User = Depends(get_current_user),
                     session: AsyncSession = Depends(get_session)):
    """Set the same fields on many rows."""
    Model = _MODELS[body.kind]
    allowed = _PATCHABLE[body.kind]
    unknown = set(body.fields) - allowed
    if unknown:
        raise HTTPException(
            422, f"cannot bulk-set {sorted(unknown)} on {body.kind}; "
                 f"allowed: {sorted(allowed)}")

    fields = dict(body.fields)
    # A person choosing a severity for a selection. Validated (it was
    # stored verbatim before) and marked operator-set, so the next import
    # of any of these findings does not put the scanner's value back
    # (#526). Set even where the value already matches: picking it is
    # the judgement.
    sev = None
    if body.kind == "vulns" and "severity" in fields:
        sev = str(fields.pop("severity") or "").lower()
        if sev not in SEVERITIES:
            raise HTTPException(
                422, f"severity is one of {', '.join(SEVERITIES)}")

    rows = (await session.execute(select(Model).where(Model.id.in_(body.ids)))).scalars().all()
    ok, bad, codes = await _authorised(session, user, body.kind, rows)
    changed = 0
    for r in ok:
        touched = False
        for k, v in fields.items():
            if getattr(r, k) != v:
                setattr(r, k, v)
                touched = True
        if sev is not None:
            touched = touched or r.severity != sev
            operator_sets(r, sev, None)
        changed += 1 if touched else 0
    await session.commit()
    missing = len(body.ids) - len(rows)
    errors = [f"id {i}: {why}" for i, why in bad[:20]]
    if missing:
        errors.append(f"{missing} id(s) did not exist")
    if changed:
        for code in sorted(codes):
            await broker.publish(body.kind, action="bulk_patch",
                                 count=changed, project=code)
    return BulkOpResult(kind=body.kind, requested=len(body.ids), changed=changed,
                        skipped=len(body.ids) - changed, errors=errors)
