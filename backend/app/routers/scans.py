"""Importing scanner and C2 output.

Every supported tool is parsed into one intermediate representation (see
`app/importers/model.py`) and ingested through a single path, so the upsert
keys, the scope checks and the timeline writing exist once rather than per
format. Adding a tool is a parser module and a registry line.

Upserts throughout — target by host, service by (target, port, protocol),
vuln by external_id else (host, title), implant by (target, framework, id).
Re-running a scan updates what is there; a wider scan next week adds to it.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import re
import secrets
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import and_, func, select
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from .. import (
    addresses,
    holding,
    importers,
    lifecycle,
    manifest,
    nsefindings,
    secretcrypto,
    secretdetector,
    secretvalidate,
    slack,
    trafficcrypto,
)
from ..assetnames import looks_like_product_name
from ..assetwork import is_placeholder_name, library_identity
from ..db import SessionLocal, get_session
from ..events import broker
from ..hosts import InvalidHost, normalise_host
from ..importers import jobs as import_jobs
from ..importers.model import (
    ImportError_,
    ParsedCredential,
    ParsedHost,
    ParsedImplant,
    ParsedScan,
    ParsedScreenshot,
    ParsedService,
    ParsedVuln,
    ParsedWebAddress,
)
from ..importers.policy import Decision, Policy, survey
from ..loginforms import looks_like_login
from ..models import (
    Credential,
    FindingSecret,
    Implant,
    ImportJob,
    PortScanCoverage,
    Project,
    Service,
    Target,
    User,
    Vuln,
    WebAddress,
    WebScreenshot,
    implies_alive,
)
from ..portcoverage import parse_ports
from ..scopegate import index_for
from ..security import get_current_user, require_project
from ..targetshare import in_project
from ..timeline import record
from ..vulnquery import scanner_says
from ..webtargets import invalidate_discoverable
from ..weburl import BadUrl, exchange_key, merge_sources, url_key
from ..weburl import parse as parse_url

router = APIRouter(prefix="/api/scans", tags=["scans"])

#: Ceiling for a format that has to be parsed as one document.
MAX_BYTES = 64 * 1024 * 1024

#: Ceiling for a streamed upload. Not a memory limit -- streaming holds
#: a few hundred MB regardless of file size -- just a backstop against
#: filling the disk with a spooled temp file.
HARD_MAX_BYTES = 16 * 1024 * 1024 * 1024


def _decisions_from(raw: str) -> dict:
    """Parse the `decisions` query parameter of an upload.

    It rides in the query string rather than the body because the body
    is the file. Bad JSON is rejected rather than ignored: silently
    treating it as "no decisions" would reject every unknown host and
    look like a successful import that dropped most of the data.
    """
    if not (raw or "").strip():
        return {}
    try:
        obj = json.loads(raw)
    except ValueError as e:
        raise HTTPException(422, f"decisions is not valid JSON: {e}") from e
    if not isinstance(obj, dict):
        raise HTTPException(422, "decisions must be a JSON object")
    try:
        return {k: HostDecision(**v) if isinstance(v, dict) else HostDecision(action=v)
                for k, v in obj.items()}
    except Exception as e:
        raise HTTPException(422, f"decisions entry is not usable: {e}") from e


class UnknownHostOut(BaseModel):
    host: str
    ip: str | None = None
    services: int = 0
    web: int = 0
    vulns: int = 0
    credentials: int = 0
    implants: int = 0
    notes: int = 0
    total: int = 0


class ImportResult(BaseModel):
    project: str
    format: str
    tool: str
    command: str | None = None
    hosts_seen: int = 0
    targets_created: int = 0
    targets_updated: int = 0
    services_created: int = 0
    services_updated: int = 0
    #: Ports recorded on a host because something else at the same
    #: address answered on them. Counted separately from
    #: `services_created` so a reader can tell what was observed by
    #: addressing the host from what was inferred from co-tenancy.
    services_shared: int = 0
    services_unknown: int = Field(
        0, description="Open ports whose service could not be identified")
    vulns_created: int = 0
    vulns_updated: int = 0
    credentials_created: int = 0
    implants_created: int = 0
    implants_updated: int = 0
    urls_created: int = 0
    urls_updated: int = 0
    #: Pictures of pages, stored and replaced. Counted apart from the
    #: URLs because a screenshot is one per URL and a URL row is one
    #: per exchange -- the two numbers do not line up and showing
    #: them as one would invite the reader to think they should.
    screenshots_created: int = 0
    screenshots_updated: int = 0
    hosts_flagged: int = Field(0, description="Targets newly marked compromised")
    #: Ports dropped because their host answers indiscriminately. Not
    #: an error and not silence: the number is what tells an operator
    #: that a host's open ports mean nothing, which is a finding about
    #: the host rather than about the ports.
    ports_indiscriminate: int = 0
    scripts_captured: int = 0
    notes_recorded: int = 0
    #: Set when a document with real size in it parsed to nothing at
    #: all -- no records and no errors. "Found nothing" and "could not
    #: read it" are different answers and this is the one that is
    #: usually a format change rather than a clean estate. Carries the
    #: sentence rather than a flag, because a bare boolean in a result
    #: is something every caller has to remember to render.
    parsed_nothing: str | None = None
    errors: list[str] = []
    #: Set when strict mode found hosts the project does not have. Nothing
    #: was written; the caller decides and posts again.
    needs_decision: bool = False
    #: Names the uploaded file, kept server-side while the caller decides.
    #: Send it to /api/scans/import/resume instead of uploading again.
    upload_id: str | None = None
    #: Set when the import was queued instead of run inline. Nothing is
    #: written yet; poll /api/scans/import/jobs/{job_id}.
    job_id: int | None = None
    unknown_hosts: list[UnknownHostOut] = []
    #: Hosts whose rows were dropped because nobody asked for them.
    rejected_hosts: dict[str, int] = {}
    #: host -> why the project's scope refused it. A different answer
    #: from `rejected_hosts`: nobody asked for those, while these were
    #: asked for and are not permitted. Named individually, because "14
    #: hosts were out of scope" is not something an operator can check.
    barred_hosts: dict[str, str] = {}
    #: host -> the existing target its data was attached to.
    mapped_hosts: dict[str, str] = {}
    created_hosts: list[str] = []


class HostDecision(BaseModel):
    action: str = Field(description="add | map | reject")
    target: str | None = Field(
        None, description="For 'map', the existing target to attach the data to")


class ImportBody(BaseModel):
    content: str = Field(description="The report text: XML, JSON or JSONL")
    format: str = Field("auto", description="Tool name, or 'auto' to detect")
    mode: str = Field(
        "strict",
        description="strict: write only for hosts the project already has, and "
                    "report the rest for a decision. open: create whatever the "
                    "file names.")
    decisions: dict[str, HostDecision] = Field(
        default_factory=dict,
        description="Answers for the hosts a previous strict attempt reported. "
                    "A host left out is rejected, not created.")


class FormatOut(BaseModel):
    name: str
    label: str


#: How many `tcpwrapped` ports on one host make it indiscriminate.
#:
#: Measured, not guessed. On the estate that produced this, 53 hosts
#: carried 917,402 of them -- an average of 17,300 each -- while a
#: host with a genuine tcpwrapper in front of a handful of services
#: has a handful. There is no real configuration between "a few" and
#: "most of the port range", so the threshold sits well clear of
#: both.
TCPWRAPPED_FLOOD = 100


def _j(v) -> str | None:
    return json.dumps(v) if v else None


# ------------------------------------------------ deferred target writes
#: `session.info` key for the column writes `ingest` owes the targets it
#: touched, applied in one go just before its commit. See `_defer`.
_DEFERRED = "oddjob.deferred_target_writes"


def _pending(session: AsyncSession) -> dict[int, tuple[Target, dict]]:
    return session.info.setdefault(_DEFERRED, {})


def _defer(session: AsyncSession, target: Target, key: str, value) -> None:
    """Owe `target.<key> = value`, written at the END of this import.

    An UPDATE takes the target's row lock and keeps it until COMMIT. The
    host-level writes here (`alive`, `extra`, `hostnames`, `hacked`, ...)
    happen while the FIRST host of a scan is read, and the transaction
    then goes on to insert every service, finding, web exchange and
    screenshot in the file before it commits. Setting the attribute
    inline meant the first autoflush issued `UPDATE targets ... WHERE
    id = ...` within milliseconds of the import starting, and the row
    stayed locked for the whole import: every other writer of that row
    -- a second ghost reporting on the same host, the standing orders,
    a merge -- queued behind it. Measured in production as
    `UPDATE targets` averaging 3.7 s and `SELECT ... FOR UPDATE` 12 s,
    two thirds of all database time, for statements that do
    microseconds of work (#495).

    Deferring the write to just before the commit makes the lock last
    for the commit and nothing else. Nothing inside an import reads
    these columns back from the database, and the few places that read
    them in Python go through `_current`, so the import still decides
    on the value it is about to write.
    """
    _pending(session).setdefault(target.id, (target, {}))[1][key] = value


def _current(session: AsyncSession, target: Target, key: str):
    """`target.<key>` as this import will leave it, owed writes included."""
    owed = _pending(session).get(target.id)
    if owed is not None and key in owed[1]:
        return owed[1][key]
    return getattr(target, key)


def _apply_deferred(session: AsyncSession) -> None:
    """Make the owed writes; the caller's commit follows immediately.

    In target-id order, so two imports touching an overlapping set of
    hosts take the row locks in the same order and cannot deadlock on
    each other. A value equal to what the row already holds is not
    written at all: an UPDATE that changes nothing still takes the row
    lock and still writes a new tuple (SQLAlchemy skips a no-op set,
    but being explicit costs nothing and survives a mutable type).
    """
    owed = session.info.pop(_DEFERRED, None) or {}
    for tid in sorted(owed):
        target, values = owed[tid]
        for key, value in values.items():
            if getattr(target, key) != value:
                setattr(target, key, value)


# --------------------------------------------------------------- services
async def _service(session: AsyncSession, target: Target, ps: ParsedService,
                   res: ImportResult,
                   nse_manifest: str | None = None) -> list[str]:
    row = (await session.execute(
        select(Service).where(Service.target_id == target.id,
                              Service.port == ps.port,
                              Service.protocol == ps.protocol))).scalar_one_or_none()
    fields = {
        "state": ps.state, "name": ps.name, "product": ps.product, "version": ps.version,
        "extrainfo": ps.extrainfo, "tunnel": ps.tunnel, "method": ps.method,
        "confidence": ps.confidence, "reason": ps.reason,
        "cpe": _j(ps.cpe), "scripts": _j(ps.scripts), "banner": ps.banner or None,
    }
    res.scripts_captured += len(ps.scripts)
    # The scripts are not only stored, they are read. nmap has been
    # told to run `vuln` and friends since the fleet was built, and
    # until this call every "Anonymous FTP login allowed" it reported
    # sat in a JSON column that nothing selected. No extra traffic:
    # this is the answer already in hand.
    # The manifest for NSE is the SCRIPT SET, taken from the nmap
    # command line this scan reported. It is the one thing that
    # decides what the scripts could have found, and a run with
    # `--script default` genuinely cannot speak for a finding that
    # `--script vuln` produced.
    res.vulns_created += await nsefindings.record_service(
        session, target.id, ps.port, ps.protocol, ps.scripts,
        run_manifest=nse_manifest)
    if ps.state == "open" and ps.name == "UNKNOWN":
        res.services_unknown += 1
    # A service that answered is proof the host is up, whatever the host
    # record says. Scanners routinely report ports without ever setting a
    # liveness flag — the Faraday import left 1,185 hosts marked "never
    # probed" while carrying 1,509 of their services.
    # Deferred, like every host-level write in an import: see `_defer`.
    if implies_alive(ps.state) and _current(session, target, "alive") is not True:
        _defer(session, target, "alive", True)

    if row is None:
        session.add(Service(target_id=target.id, port=ps.port,
                            protocol=ps.protocol, **fields))
        res.services_created += 1
        label = f"{ps.port}/{ps.protocol} {ps.name}"
        return [f"found {label}" + (f" — {ps.banner}" if ps.banner else "")]

    changes = []
    for key, new in fields.items():
        old = getattr(row, key)
        # A tool that did not look at this field must not erase what another
        # one found: masscan reporting a port says nothing about its banner.
        if new is None and old is not None:
            continue
        if key == "name" and new == "UNKNOWN" and old not in (None, "", "UNKNOWN"):
            continue
        if old != new:
            if key in ("state", "name", "version", "banner"):
                changes.append(f"{ps.port}/{ps.protocol} {key}: {old or 'none'} → {new}")
            setattr(row, key, new)
    if changes:
        res.services_updated += 1
    return changes


# ----------------------------------------------------------------- hosts
async def _host(session: AsyncSession, project: Project, ph: ParsedHost,
                scan: ParsedScan, res: ImportResult, source: str,
                policy: Policy) -> Target | None:
    # The policy decides whether this host may be written at all, and
    # whether its data belongs on a different target entirely. The
    # address goes with the name: a scope document written as ranges can
    # only recognise `web01.acme.example` by the address the scan found
    # it at.
    # Both addresses, not whichever is set. A scan that found a host at
    # a v4 address and a barred v6 one is a scan of a barred host, and
    # `or` would have let it through on the strength of the first.
    found_addrs = [a for a in (ph.ip_address, ph.ipv6_address) if a]
    allowed = policy.resolve(ph.host, found_addrs)
    if allowed is None:
        return None
    try:
        host = normalise_host(allowed)
    except InvalidHost as e:
        res.errors.append(f"{ph.host!r}: {e}")
        return None

    target = (await session.execute(
        select(Target).where(in_project(project.id),
                             Target.host == host))).scalar_one_or_none()
    fields = {
        "alive": ph.alive, "os": ph.os, "os_accuracy": ph.os_accuracy,
        "mac_address": ph.mac_address, "mac_vendor": ph.mac_vendor,
        "hostnames": _j(ph.hostnames), "extra": _j(ph.extra),
    }
    actor = scan.tool

    if target is None:
        target = Target(project_id=project.id, host=host,
                        notes=ph.notes, hacked=bool(ph.hacked), **fields)
        session.add(target)
        await session.flush()
        res.targets_created += 1
        if ph.hacked:
            res.hosts_flagged += 1
        await record(session, target.id, "discovered",
                     f"discovered by {scan.label}"
                     + (f" as {ph.ip_address}" if ph.ip_address else ""),
                     detail=scan.args, actor=actor, source=source)
        await addresses.attach(session, target, found_addrs)
    else:
        changed = []
        # Owed, not written: an UPDATE here would hold this target's row
        # lock until the whole import commits. See `_defer`.
        for key, new in fields.items():
            old = _current(session, target, key)
            if new is None and old is not None:
                continue
            if old != new:
                if key in ("alive", "os"):
                    changed.append(f"{key}: {old if old is not None else 'none'} → {new}")
                _defer(session, target, key, new)
        # ADD, never replace. This is where IPv6 used to be lost: the
        # column held one string, so `ip_address or ipv6_address` kept
        # the v4 and threw the v6 away, and a later IPv4-only scan of a
        # dual-stacked host would have overwritten the v6 even if it had
        # been kept. A scan not seeing an address is a fact about that
        # scan's coverage; deleting the address would record it as a
        # change to the host.
        gained, _bad = await addresses.attach(session, target, found_addrs)
        if gained:
            changed.append("addresses added: " + ", ".join(gained))
        # Compromise is one-way here. Losing a beacon, or a later scan that
        # saw nothing, is not evidence the access is gone.
        if ph.hacked and not _current(session, target, "hacked"):
            _defer(session, target, "hacked", True)
            res.hosts_flagged += 1
            changed.append("hacked: no → yes")
        if changed:
            res.targets_updated += 1
            await record(session, target.id, "change", "; ".join(changed),
                         actor=actor, source=source)

    if ph.os:
        acc = f" ({ph.os_accuracy}% confidence)" if ph.os_accuracy else ""
        await record(session, target.id, "scan", f"OS fingerprint: {ph.os}{acc}",
                     detail=json.dumps(ph.extra.get("os_matches"), indent=2)
                     if ph.extra.get("os_matches") else None,
                     actor=actor, source=source)

    # NSE findings are attributed to `nse` and not to `nmap` (see
    # nsefindings.SCANNER), so they need their OWN manifest: the
    # script set, not the port range. A run with `--script default`
    # cannot speak for a finding that `--script vuln` produced.
    nse_manifest = nsefindings.manifest_for(scan.args)
    # Stored as well as hashed, or "the script set changed" has
    # nothing behind it when somebody opens the finding and asks
    # which scripts.
    await lifecycle.remember_manifest(
        session, nsefindings.SCANNER, nse_manifest,
        nsefindings.manifest_detail(scan.args), datetime.now(UTC))

    # A host that answers EVERY port is not a host with ten thousand
    # services on it.
    #
    # `tcpwrapped` is nmap saying the handshake completed and the far
    # end closed the connection without a word. A handful of those is
    # ordinary. Seventeen thousand on one host is a firewall or a load
    # balancer SYN-ACKing indiscriminately, and recording each as a
    # service is the same mistake this project already made once with
    # `open|filtered` -- 42,890 rows against 13 genuinely open ports.
    #
    # On the estate this was found on it was 917,402 rows across 53
    # hosts: 99.7% of every service record in the database, none of
    # them carrying a product, a version or a banner, because a port
    # that said nothing has nothing to carry. They buried the 2,348
    # real ones.
    #
    # So above the threshold the ports are not recorded individually.
    # The FACT is -- once, on the target, where it belongs: this host
    # answers everything, so a port being open here means nothing.
    # Coverage is still written, because the ports were still looked
    # at and a later scan must not think otherwise.
    wrapped = [x for x in ph.services if (x.name or "") == "tcpwrapped"]
    indiscriminate = len(wrapped) >= TCPWRAPPED_FLOOD
    if indiscriminate:
        res.ports_indiscriminate += len(wrapped)
        await record(
            session, target.id, "scan",
            f"answers on {len(wrapped)} ports without responding on any "
            f"of them",
            detail="Every one of these completed a TCP handshake and then "
                   "closed the connection without sending a byte "
                   "(nmap calls it `tcpwrapped`). A host that does this "
                   "on thousands of ports is a firewall or load balancer "
                   "answering indiscriminately, not a host running "
                   "thousands of services — so an open port here is not "
                   "evidence of anything listening. The individual ports "
                   "were NOT recorded as services; they would bury the "
                   "ones that are real.",
            actor=actor, source=source)

    svc_changes: list[str] = []
    for ps in ph.services:
        if indiscriminate and (ps.name or "") == "tcpwrapped":
            continue
        svc_changes += await _service(session, target, ps, res, nse_manifest)
        if ps.scripts:
            await record(
                session, target.id, "scan",
                f"NSE on {ps.port}/{ps.protocol}: {', '.join(sorted(ps.scripts))}",
                detail="\n\n".join(f"--- {k} ---\n{v}"
                                   for k, v in sorted(ps.scripts.items())),
                actor=actor, source=source)

    if hostscripts := ph.extra.get("hostscripts"):
        await record(session, target.id, "scan",
                     f"host NSE: {', '.join(sorted(hostscripts))}",
                     detail="\n\n".join(f"--- {k} ---\n{v}"
                                        for k, v in sorted(hostscripts.items())),
                     actor=actor, source=source)

    if svc_changes:
        opened = len([c for c in svc_changes if c.startswith("found ")])
        head = (f"{scan.label}: {opened} service(s) found" if opened
                else f"{scan.label}: service details changed")
        await record(session, target.id, "service", head,
                     detail="\n".join(svc_changes), actor=actor, source=source)
    return target


# ----------------------------------------------------------------- vulns
async def _keep_secret(session: AsyncSession, vuln_id: int,
                       pv: ParsedVuln) -> None:
    """Store a finding's credential beside it, never inside it.

    One row per finding, upserted, the same rule `assetwork._file_vuln`
    applies to the secrets it finds: re-importing a crawl must not
    accumulate copies of a key. The value is then behind the reveal
    endpoint's role check and audit entry, and available to the proof
    flow, like every other secret Oddjob holds.
    """
    row = (await session.execute(select(FindingSecret).where(
        FindingSecret.vuln_id == vuln_id))).scalar_one_or_none()
    secret = (pv.secret or "")[:8000]
    # Rule ids verbatim (the Ghost's validator keys on them), free-text
    # spellings canonical -- see app/secretdetector.py.
    detector = secretdetector.stored_detector(pv.secret_detector)
    url = (pv.secret_url or "")[:2000] or None
    if row is None:
        row = FindingSecret(vuln_id=vuln_id, detector=detector, asset_url=url,
                            path=url, line=pv.line_number)
        session.add(row)
    else:
        row.detector = detector
        row.asset_url, row.path, row.line = url, url, pv.line_number
    # Sealed when a key is configured, plaintext as before when it is not.
    secretcrypto.apply(row, secret)
    # A verdict the scanner reached at crawl time lands in the same
    # columns the on-demand path writes, so the filter and the column
    # answer the same question whichever way the key was checked.
    sv = pv.secret_validation or {}
    if str(sv.get("status") or "") in secretvalidate.VERDICTS:
        row.validation_status = str(sv["status"])
        row.validator = (str(sv.get("validator") or "")[:128] or None)
        row.validation_contacted = json.dumps(
            [str(h)[:255] for h in (sv.get("contacted") or [])][:20])
        row.validation_message = (str(sv.get("message") or "")[:500] or None)
        row.validated_at = datetime.now(UTC)


async def _verdict_stands(session: AsyncSession, vuln_id: int,
                          pv: ParsedVuln) -> bool:
    """Does a recorded validation verdict outrank this import's severity?

    A secret validated live on demand is re-scored to high; the next
    crawl re-finds the same key unvalidated and files it at `low`, and
    an amend that took that severity would quietly demote a confirmed
    live credential. So when this import carries NO verdict of its own
    and the finding already has a definite one (valid or invalid), the
    severity that verdict set stands. An import that DID validate wins
    -- it is the newer answer. (issue #444)
    """
    if not pv.secret or pv.secret_validation:
        return False
    st = (await session.execute(
        select(FindingSecret.validation_status)
        .where(FindingSecret.vuln_id == vuln_id))).scalar_one_or_none()
    return st in ("valid", "invalid")


async def _vuln(session: AsyncSession, target: Target, pv: ParsedVuln,
                scan: ParsedScan, res: ImportResult, source: str,
                announce: list | None = None,
                scanner: str | None = None,
                seen_at: datetime | None = None,
                run_manifest: str | None = None) -> None:
    """Record one finding, and that this scanner saw it now.

    `seen_at` is passed in rather than taken here so every finding in
    one import shares one timestamp. Two findings from the same file
    with timestamps a millisecond apart would make one of them look
    older than a sweep that covered both.
    """
    seen_at = seen_at or datetime.now(UTC)
    row = None
    # Both lookups take the OLDEST match rather than demanding a unique
    # one. `scalar_one_or_none()` raises MultipleResultsFound, and both of
    # these can match more than one row in a healthy database:
    #
    #   (target_id, title, port) was never unique and was never meant to
    #   be. A semgrep rule id IS the title, so one rule firing in six
    #   hundred files on one target is six hundred rows that differ only
    #   by external_id. That is real data, not duplication -- the worst
    #   group in production is exactly six hundred rows -- so this lookup
    #   has to pick one rather than refuse to answer.
    #
    #   (target_id, external_id) should be unique, but nothing enforces
    #   it: there is no constraint, and a retried submit that raced an
    #   in-flight one can insert the row twice. Until a unique constraint
    #   exists, this cannot assume uniqueness either.
    #
    # Ordering by id makes the choice deterministic, and picking the
    # oldest keeps repeated imports updating the same finding instead of
    # alternating between duplicates and rewriting first_seen_at.
    if pv.external_id:
        row = (await session.execute(
            select(Vuln).where(Vuln.target_id == target.id,
                               Vuln.external_id == pv.external_id)
            .order_by(Vuln.id).limit(1)
            .execution_options(**holding.SEE))).scalars().first()
    if row is None:
        row = (await session.execute(
            select(Vuln).where(Vuln.target_id == target.id,
                               Vuln.title == pv.title,
                               Vuln.port == pv.port)
            .order_by(Vuln.id).limit(1)
            .execution_options(**holding.SEE))).scalars().first()
    if row is None:
        # A finding the version-signature matcher filed for the same CVE on
        # this host is taken over rather than doubled: the scanner's claim
        # is the stronger one, and a nuclei template that matched is the
        # confirmation that finding was waiting for (#543). The amend path
        # below then applies this import's own rules to it.
        from ..versionmatch import adopt as _adopt_version_match
        row = await _adopt_version_match(session, target.id, pv.title,
                                         pv.external_id, scanner, pv.port,
                                         pv.protocol)
    if row is None:
        v = Vuln(target_id=target.id, title=pv.title[:1000],
                 severity=pv.severity, status=pv.status,
                 port=pv.port, protocol=pv.protocol,
                 description=pv.description, remediation=pv.remediation,
                 external_id=pv.external_id,
                 file_path=pv.file_path, line_number=pv.line_number,
                 scanner=scanner, first_seen_at=seen_at,
                 last_seen_at=seen_at, scanner_severity=pv.severity,
                 found_by_manifest=run_manifest)
        try:
            # Inside a SAVEPOINT and flushed now, not at commit: the
            # (target_id, external_id) unique index means a retried submit
            # that raced an in-flight one (the duplicate this comment block
            # warned about, #441) makes this INSERT raise rather than fork a
            # second row. The savepoint keeps that from poisoning the rest
            # of the import.
            async with session.begin_nested():
                session.add(v)
                await session.flush()
        except IntegrityError:
            # Only (target_id, external_id) is unique, so a conflict can
            # only mean the external_id raced. Reload the winner and fall
            # through to the amend path below.
            if not pv.external_id:
                raise
            row = (await session.execute(
                select(Vuln).where(Vuln.target_id == target.id,
                                   Vuln.external_id == pv.external_id)
                .order_by(Vuln.id).limit(1)
                .execution_options(**holding.SEE))).scalars().first()
            if row is None:
                raise
        else:
            res.vulns_created += 1
            if pv.secret:
                await _keep_secret(session, v.id, pv)
            # Findings are one of only two things that reach Slack. Gathered
            # here and posted after the commit: a finding announced and then
            # rolled back is worse than one announced late. The id in the
            # tuple is pending until that same commit flushes it.
            if announce is not None:
                announce.append((pv.severity, target.host, pv.title, pv.port,
                                 pv.protocol, pv.description, v.id))
            await record(session, target.id, "vuln",
                         (f"{pv.severity.upper()}: {pv.title}"
                          + (" (candidate, awaiting validation)"
                             if holding.is_held(v) else ""))[:400],
                         detail=pv.description, actor=scan.tool, source=source)
            return
    # Seen again. Recorded before anything else, and whether or not
    # a single field changed: an unchanged finding reported by
    # today's scan is still there, and that is the fact the lifecycle
    # turns on. `vulns_updated` deliberately does not count it --
    # "updated" means the content moved, and a report that called
    # every unchanged finding an update would be noise.
    row.last_seen_at = seen_at
    if row.first_seen_at is None:
        row.first_seen_at = seen_at
    # The manifest of the run that LAST reported it, not the first.
    # A finding seen again by a narrower run is a finding that
    # narrower run can speak for, and holding the original would
    # make a later identical sweep look incomparable.
    row.found_by_manifest = run_manifest
    # Never overwritten once set. A finding first reported by Nessus
    # and later matched by title from an nmap import is still a
    # Nessus finding, and reassigning it would let an nmap sweep
    # resolve it.
    if not row.scanner and scanner:
        row.scanner = scanner
    changed = []
    # `scanner_says` keeps the reading and moves `severity` only while no
    # person has set one (#526) -- the import used to overwrite an
    # operator's downgrade here on every re-scan, while `triage` beside
    # it survived. A standing validation verdict (#444) outranks it too.
    before = row.severity
    verdict_stands = (row.severity != pv.severity
                      and await _verdict_stands(session, row.id, pv))
    if not verdict_stands and scanner_says(row, pv.severity):
        changed.append(f"severity: {before} → {pv.severity}")
    if pv.description and row.description != pv.description:
        changed.append("description updated")
        row.description = pv.description
    if pv.remediation and row.remediation != pv.remediation:
        changed.append("remediation updated")
        row.remediation = pv.remediation
    if pv.file_path and row.file_path != pv.file_path:
        changed.append(f"location: {pv.file_path}:{pv.line_number or '?'}")
        row.file_path = pv.file_path
        row.line_number = pv.line_number
    if pv.secret:
        await _keep_secret(session, row.id, pv)
    if changed:
        res.vulns_updated += 1
        await record(session, target.id, "vuln", f"{pv.title}: {'; '.join(changed)}"[:400],
                     actor=scan.tool, source=source)


# ------------------------------------------------------------ credentials
async def _credential(session: AsyncSession, project: Project,
                      pc: ParsedCredential, target: Target | None,
                      scan: ParsedScan, res: ImportResult, source: str) -> None:
    if not (pc.username or pc.secret):
        return
    dup = (await session.execute(
        select(Credential).where(Credential.project_id == project.id,
                                 Credential.host == pc.host,
                                 Credential.username == pc.username,
                                 Credential.secret == pc.secret))).scalar_one_or_none()
    if dup is not None:
        return
    session.add(Credential(
        project_id=project.id, host=pc.host, service=pc.service, port=pc.port,
        username=pc.username, secret=pc.secret, kind=pc.kind,
        source=pc.source or f"{scan.label} import", validated=pc.validated,
        notes=pc.notes))
    res.credentials_created += 1
    if target is not None:
        await record(session, target.id, "credential",
                     f"credential for {pc.username or '(no user)'}"
                     + (f" on {pc.service}" if pc.service else ""),
                     actor=scan.tool, source=source)


# --------------------------------------------------------------- implants
async def _implant(session: AsyncSession, target: Target, pi: ParsedImplant,
                   scan: ParsedScan, res: ImportResult, source: str) -> None:
    # A framework that gave us no id still needs a stable key, or every
    # export would insert the same callback again.
    ident = pi.implant_id or f"{pi.process or 'agent'}:{pi.pid or 'nopid'}"
    row = (await session.execute(
        select(Implant).where(Implant.target_id == target.id,
                              Implant.framework == pi.framework,
                              Implant.implant_id == ident))).scalar_one_or_none()
    fields = {
        "listener": pi.listener, "user": pi.user, "domain": pi.domain, "process": pi.process,
        "pid": pi.pid, "arch": pi.arch, "integrity": pi.integrity,
        "internal_ip": pi.internal_ip, "external_ip": pi.external_ip, "os": pi.os,
        "first_seen": pi.first_seen, "last_seen": pi.last_seen, "active": pi.active,
        "note": pi.note, "extra": _j(pi.extra),
    }
    who = " as " + (f"{pi.domain}\\{pi.user}" if pi.domain and pi.user
                    else pi.user) if pi.user else ""
    integ = f" ({pi.integrity})" if pi.integrity else ""

    if row is None:
        session.add(Implant(target_id=target.id, framework=pi.framework,
                            implant_id=ident, **fields))
        res.implants_created += 1
        await record(session, target.id, "implant",
                     f"{pi.framework} callback {ident}{who}{integ}",
                     detail="\n".join(f"{k}: {v}" for k, v in [
                         ("listener", pi.listener), ("process", pi.process),
                         ("pid", pi.pid), ("arch", pi.arch), ("os", pi.os),
                         ("internal", pi.internal_ip), ("external", pi.external_ip),
                         ("first seen", pi.first_seen), ("last seen", pi.last_seen),
                     ] if v) or None,
                     actor=pi.framework, source=source)
        return

    changed = []
    for key, new in fields.items():
        old = getattr(row, key)
        if new is None and old is not None:
            continue
        if old != new:
            if key in ("user", "integrity", "active", "last_seen"):
                changed.append(f"{key}: {old if old is not None else 'none'} → {new}")
            setattr(row, key, new)
    if changed:
        res.implants_updated += 1
        await record(session, target.id, "implant",
                     f"{pi.framework} {ident}: {'; '.join(str(c) for c in changed)}"[:400],
                     actor=pi.framework, source=source)


# ------------------------------------------------------------ web addresses
async def _preseal_web(web: list[ParsedWebAddress]) -> dict | None:
    """Seal every captured body in `web` off the event loop, keyed by `id(pw)`.

    None when the feature is off -- and then this is the ONLY work the whole
    import does for encryption: one `trafficcrypto.enabled()` check, no derive,
    no per-body cost, so a disabled instance imports at today's throughput.

    When on, one import can carry thousands of bodies and the AEAD is
    CPU-bound, exactly the shape that has frozen this single-worker event loop
    before. So the whole batch is sealed in a worker thread via
    ``asyncio.to_thread`` and the results handed to `_weburl`/`trafficcrypto.
    apply`, which then only assigns columns -- no crypto on the loop thread.
    """
    if not web or not trafficcrypto.enabled():
        return None
    reqs = [pw.request for pw in web]
    resps = [pw.response for pw in web]
    req_sealed, resp_sealed = await asyncio.to_thread(
        lambda: (trafficcrypto.seal_bodies(reqs), trafficcrypto.seal_bodies(resps)))
    return {id(pw): (req_sealed[i], resp_sealed[i]) for i, pw in enumerate(web)}


#: The captured-traffic columns of a web row: the only ones that grow
#: with the page. Everything else on the row is a few hundred bytes.
_BODY_COLUMNS = frozenset(("request", "response", "request_enc", "response_enc"))
_DEFER_BODIES = tuple(defer(getattr(WebAddress, c)) for c in sorted(_BODY_COLUMNS))


#: Selected beside a matched row in place of its bodies: an MD5 of each
#: stored body, and whether both are plaintext. See `_bodies_unchanged`.
_BODY_DIGESTS = (
    func.md5(WebAddress.request),
    func.md5(WebAddress.response),
    and_(WebAddress.request_enc.is_(None), WebAddress.response_enc.is_(None)),
)


def _bodies_unchanged(stored: tuple, pw: ParsedWebAddress) -> bool:
    """Whether a matched row's stored bodies already equal `pw`'s.

    Decided from digests Postgres computed in the same query that found the
    row (`_BODY_DIGESTS`), so 32 hex characters per body cross the wire
    rather than the body. Loading the bodies to compare them in Python
    moved every page from TOAST to this process and decoded it into a
    string on the event loop, once per matched exchange -- for a re-crawl,
    the entire crawl again (#470).

    Equal is the overwhelmingly common answer, since the row was found by
    a hash OF these bodies, but not the only one: the replay route keys its
    rows on `weburl.stable_response`, which ignores a moving `Date`, so a
    row it wrote can share a hash with a capture whose bytes differ. False
    sends the caller down the old path (load, compare, overwrite), so the
    rows written are identical either way.

    MD5 is fine here and is not standing in for integrity: the row already
    matched on SHA-256 over method, URL and both bodies, so a false "equal"
    would need that to collide as well. It is what Postgres computes
    without an extension. False whenever either body is sealed: comparing
    those needs the key, which lives in Python.
    """
    req_md5, resp_md5, plaintext = stored
    if not plaintext:
        return False
    for have, new in ((req_md5, pw.request), (resp_md5, pw.response)):
        if new is None:
            continue
        want = hashlib.md5(new.encode("utf-8", "surrogatepass"),
                           usedforsecurity=False).hexdigest()
        if have != want:
            return False
    return True


async def _weburl(session: AsyncSession, target: Target, pw: ParsedWebAddress,
                  scan: ParsedScan, res: ImportResult,
                  presealed: dict | None = None) -> str | None:
    # The bodies for THIS parsed exchange, already sealed off the event loop
    # when the feature is on (see `_preseal_web`). None throughout when the
    # feature is off -- `trafficcrypto.apply` then seals nothing and stores
    # plaintext exactly as before, which is the inert default.
    ps = presealed.get(id(pw)) if presealed else None
    req_sealed = ps[0] if ps else None
    resp_sealed = ps[1] if ps else None
    try:
        u = parse_url(pw.url, base_host=pw.host or target.host,
                      base_scheme=pw.scheme, base_port=pw.port)
    except BadUrl as e:
        res.errors.append(str(e))
        return None

    svc = (await session.execute(
        select(Service).where(Service.target_id == target.id,
                              Service.port == u.port,
                              Service.protocol == "tcp"))).scalar_one_or_none()
    method = (pw.method or "").upper()[:12]
    # Raw, deliberately — NOT `weburl.stable_response`, which the replay
    # route uses to keep a moving `Date` header from making every repeat
    # of a request look like a new exchange. Three reasons the importer
    # does not want the same treatment, and the first is the one that
    # settles it:
    #
    # The hash is stored on the row. Changing how it is computed does not
    # re-key what is already in the table, so the next import of a
    # history that was imported before would miss every existing row and
    # insert the lot again. The replay path has no such exposure — it
    # compares against rows it wrote itself, within one engagement, and a
    # stale key there costs one extra row once.
    #
    # The two paths are also asking different questions. Replay asks "did
    # I already send this and get this answer back", where the clock is
    # noise this server itself just stamped on. An import asks "do I
    # already hold this captured record", and the record is a file: two
    # entries in a proxy history that differ only in `Date` are two
    # visits, seconds apart, and the timeline is most of what a history
    # is for. Collapsing them would lose evidence rather than noise.
    #
    # And re-importing the same file is already a no-op, because the same
    # bytes hash the same way. The bug being fixed does not exist here.
    xk = exchange_key(method, u.url, pw.request, pw.response)

    # Identity is the EXCHANGE, not the address: the same endpoint hit
    # ten different ways is ten pieces of evidence, and the differences
    # between the responses are usually the finding. Keying on the URL
    # alone kept only the last one.
    #
    # Loaded WITHOUT its bodies (#470). The match is on a hash of the
    # bodies, so a matched row's bodies are -- with one exception, see
    # `_bodies_unchanged` -- the bodies this import is carrying, and
    # fetching them back is pure cost: a re-crawl of a site the engagement
    # already holds pulled every page's request and response out of TOAST
    # and decoded each into a Python string on the event loop, only to find
    # it equal. They are fetched only if the digest comparison in SQL says
    # they differ.
    hit = (await session.execute(
        select(WebAddress, *_BODY_DIGESTS).options(*_DEFER_BODIES)
        .where(WebAddress.target_id == target.id,
               WebAddress.exchange_hash == xk))).one_or_none()
    row, stored = (hit[0], tuple(hit[1:])) if hit is not None else (None, None)

    if row is None and (pw.request or pw.response):
        # A tool that reports no traffic (httpx, nuclei) leaves a row
        # with the URL and nothing else. The first capture for that URL
        # fills it in rather than sitting beside it as a near-duplicate;
        # later captures are their own rows.
        row = (await session.execute(
            select(WebAddress).where(
                WebAddress.target_id == target.id,
                WebAddress.url_hash == url_key(u.url),
                # No body in EITHER form: a sealed row has request/response
                # NULL but its ciphertext in `*_enc`, and is not metadata-only.
                WebAddress.request.is_(None),
                WebAddress.response.is_(None),
                WebAddress.request_enc.is_(None),
                WebAddress.response_enc.is_(None),
                WebAddress.method.in_(("", method))))).scalars().first()
        if row is not None:
            row.method = method or row.method
            trafficcrypto.apply(row, "request", pw.request, presealed=req_sealed)
            trafficcrypto.apply(row, "response", pw.response, presealed=resp_sealed)
            row.exchange_hash = xk
            row.has_login = looks_like_login(pw.response)

    if row is None:
        new_row = WebAddress(
            target_id=target.id, service_id=svc.id if svc else None,
            url=u.url, url_hash=url_key(u.url), exchange_hash=xk,
            scheme=u.scheme, port=u.port, path=u.path,
            method=method, status_code=pw.status_code, title=pw.title,
            content_type=pw.content_type, content_length=pw.content_length,
            webserver=pw.webserver, tech=_j(pw.tech),
            sources=scan.tool, crawled=pw.crawled, notes=pw.notes,
            has_login=looks_like_login(pw.response),
            truncated=bool(pw.truncated), extra=_j(pw.extra))
        # Seal (when a key is set) or store plaintext (the inert default).
        trafficcrypto.apply(new_row, "request", pw.request, presealed=req_sealed)
        trafficcrypto.apply(new_row, "response", pw.response, presealed=resp_sealed)
        session.add(new_row)
        res.urls_created += 1
        return u.url
    changed = False
    for key, new in (("status_code", pw.status_code), ("title", pw.title),
                     ("content_type", pw.content_type),
                     ("content_length", pw.content_length),
                     ("webserver", pw.webserver)):
        if new is not None and getattr(row, key) != new:
            setattr(row, key, new)
            changed = True
    # The bodies go through `trafficcrypto.apply` rather than a bare setattr:
    # a later import that carries the exchange fills in what an earlier
    # metadata-only one could not, and when a key is set that write must seal.
    #
    # A row matched on `exchange_hash` arrives with its bodies deferred (see
    # above). Either the database confirms they already equal this import's,
    # and there is nothing to write -- the common case, a re-crawl -- or they
    # are loaded for the comparison below, exactly as before.
    if (pw.request is not None or pw.response is not None) and \
            _BODY_COLUMNS & sa_inspect(row).unloaded:
        if stored is not None and _bodies_unchanged(stored, pw):
            body_pairs: tuple = ()
        else:
            await session.refresh(row, attribute_names=sorted(_BODY_COLUMNS))
            body_pairs = (("request", pw.request, req_sealed),
                          ("response", pw.response, resp_sealed))
    else:
        body_pairs = (("request", pw.request, req_sealed),
                      ("response", pw.response, resp_sealed))
    for field, new, sealed in body_pairs:
        if new is None:
            continue
        try:
            current = trafficcrypto.reveal(row, field)
        except trafficcrypto.WebBodyDecryptError:
            # An existing body sealed under a key this process can no longer
            # open: the fresh import wins rather than failing the whole run.
            current = None
        if current != new:
            trafficcrypto.apply(row, field, new, presealed=sealed)
            changed = True
            # A later import that fills in or replaces the body re-decides
            # whether this is a login page. (The fingerprint sweep also
            # re-derives it, so this is the immediate update, not the only
            # one.)
            if field == "response":
                row.has_login = looks_like_login(new)
    if pw.tech:
        # A union, not first-wins. Several tools label the same URL, and
        # nuclei's technology templates arrive one import at a time;
        # keeping only the first list dropped every later detection.
        # Same rule as `extra` below: not reported this time is not gone.
        try:
            have_tech = json.loads(row.tech) if row.tech else []
        except ValueError:
            have_tech = []
        if not isinstance(have_tech, list):
            have_tech = []
        merged_tech = have_tech + [t for t in pw.tech if t not in have_tech]
        if merged_tech != have_tech:
            row.tech = _j(merged_tech)
            changed = True
    if pw.extra:
        # Key by key, newest wins: a later probe of the same exchange
        # re-measures, and a key it did not report is kept rather than
        # erased -- "not measured this time" is not "gone".
        try:
            have = json.loads(row.extra) if row.extra else {}
        except ValueError:
            have = {}
        have = have if isinstance(have, dict) else {}
        merged = {**have, **pw.extra}
        # Nuclei detections are keyed by template inside one entry, and
        # one import holds only the templates that matched in it -- so
        # that entry merges by template rather than being replaced.
        if isinstance(have.get("nuclei"), dict) and isinstance(pw.extra.get("nuclei"), dict):
            merged["nuclei"] = {**have["nuclei"], **pw.extra["nuclei"]}
        if merged != have:
            row.extra = _j(merged)
            changed = True
    if pw.truncated and not row.truncated:
        row.truncated = True
    # Two tools agreeing is worth recording; it is also the only way to
    # tell a guessed path from one something actually fetched.
    before = row.sources
    row.sources = merge_sources(row.sources, scan.tool)
    if pw.crawled and not row.crawled:
        row.crawled = True
        changed = True
    if row.sources != before:
        changed = True
    if svc and row.service_id is None:
        row.service_id = svc.id
    if changed:
        res.urls_updated += 1
    return None


async def _screenshot(session: AsyncSession, target: Target,
                      ps: ParsedScreenshot, scan: ParsedScan,
                      res: ImportResult) -> bool:
    """One picture of one URL. -> whether it was stored.

    Keyed on `(target, url_hash)`, which is NOT how `web_addresses` is
    keyed, and the difference is the point. A URL row is one captured
    exchange, because the same endpoint probed ten ways is ten pieces
    of evidence. A picture is not evidence of that kind: ten pictures
    of one URL are ten copies of one page, and across an estate that
    has reached 51,000 URLs that is the difference between a database
    and a problem. So a re-shoot REPLACES, and `captured_at` says how
    old the one on file is.
    """
    try:
        u = parse_url(ps.url, base_host=ps.host or target.host)
    except BadUrl as e:
        res.errors.append(str(e))
        return False
    key = url_key(u.url)

    # The address row this is a picture of, when there is one. The
    # oldest matching row rather than the newest: `web_addresses` is
    # keyed on the exchange, so one URL can have many, and the first
    # is the one the rest were found beside. It is a convenience for
    # the viewer, never the identity -- a screenshot of a URL this
    # project has never otherwise recorded is still worth keeping.
    wa_id = (await session.execute(
        select(WebAddress.id)
        .where(WebAddress.target_id == target.id,
               WebAddress.url_hash == key)
        .order_by(WebAddress.id.asc()).limit(1))).scalar_one_or_none()

    row = (await session.execute(
        select(WebScreenshot).where(
            WebScreenshot.target_id == target.id,
            WebScreenshot.url_hash == key))).scalar_one_or_none()
    if row is None:
        session.add(WebScreenshot(
            target_id=target.id, web_address_id=wa_id,
            url=u.url, url_hash=key, final_url=ps.final_url,
            status_code=ps.status_code, title=ps.title,
            content_type=ps.content_type or "image/png",
            image=ps.image, bytes=len(ps.image), sha256=ps.sha256,
            width=ps.width, height=ps.height,
            captured_at=ps.captured_at, sources=scan.tool))
        res.screenshots_created += 1
        return True

    row.image = ps.image
    row.bytes = len(ps.image)
    row.sha256 = ps.sha256
    row.content_type = ps.content_type or "image/png"
    row.captured_at = ps.captured_at
    row.web_address_id = wa_id or row.web_address_id
    # The metadata is replaced rather than merged, unlike a URL row.
    # It describes THIS picture: keeping the old title beside the new
    # image would describe neither.
    row.final_url, row.status_code, row.title = (
        ps.final_url, ps.status_code, ps.title)
    row.width, row.height = ps.width, ps.height
    row.sources = merge_sources(row.sources, scan.tool)
    res.screenshots_updated += 1
    return True


# ------------------------------------------------------- co-tenancy
#: Most co-tenants one address may propagate to in a single import.
#:
#: A CDN edge or a shared-hosting IP can carry hundreds of names, and
#: an import that quietly wrote a service row onto four hundred hosts
#: would be a surprise nobody asked for. The cap is reported rather
#: than silently applied -- see the note where it is hit.
MAX_COTENANTS = 50


async def _propagate_ports(session: AsyncSession, project: Project,
                           scanned: Target, idx, res: ImportResult) -> None:
    """An open port belongs to the ADDRESS, not to the name.

    Scanning `10.0.0.1` and finding 443 open says 443 is open on
    `10.0.0.1`. Every name in this project that answers at that
    address shares the socket, and recording the fact only against
    whichever name the scan happened to be addressed to leaves the
    others looking unexamined when they are not.

    # What is copied, and what deliberately is not

    The port, the protocol and its state. NOT the product, version,
    banner or script output: on a shared address those are answers the
    server gave to a request for ONE virtual host, and attributing
    them to every other name at that address would be inventing
    evidence. A name recorded this way carries a note saying so, so a
    report can tell an observation from an inference.

    Coverage is not propagated either, and that asymmetry is
    deliberate. `port_scan_coverage` is what stops a future scan
    running; claiming a name was covered because its neighbour was
    would suppress a real scan permanently, while under-claiming only
    costs a rescan. Positive findings travel; permission to stop
    looking does not.

    # Scope

    Co-tenants are gated individually. `TargetAddress` says in terms
    that sharing an address with an in-scope name is not inheritance
    and must never become it, so a neighbour the scope does not cover
    gets nothing written about it -- it is somebody else's host that
    happens to sit on the same IP.
    """
    addrs = [a.address for a in scanned.addresses]
    if not addrs:
        return

    mine = {(x.port, x.protocol): x for x in (await session.execute(
        select(Service).where(Service.target_id == scanned.id))).scalars().all()}
    open_ports = [(port, proto, svc) for (port, proto), svc in mine.items()
                  if implies_alive(svc.state)]
    if not open_ports:
        return

    seen: set[int] = {scanned.id}
    spread = 0
    for addr in addrs:
        for other in await addresses.targets_sharing(session, project.id, addr):
            if other.id in seen:
                continue
            seen.add(other.id)
            if spread >= MAX_COTENANTS:
                res.errors.append(
                    f"{scanned.host}: more than {MAX_COTENANTS} other names "
                    f"answer at {addr}; ports were not copied to the rest. "
                    f"That many co-tenants usually means a CDN edge rather "
                    f"than shared hosting.")
                return
            if not idx.check(other.host, ip=[addr]).allowed:
                continue
            spread += 1
            await _copy_ports(session, other, addr, open_ports, res)


async def _copy_ports(session: AsyncSession, other: Target, addr: str,
                      open_ports: list, res: ImportResult) -> None:
    """Write the port facts onto one co-tenant, without overwriting."""
    existing = {(x.port, x.protocol) for x in (await session.execute(
        select(Service.port, Service.protocol)
        .where(Service.target_id == other.id))).all()}
    for port, proto, svc in open_ports:
        if (port, proto) in existing:
            # Already known here, by whatever means. Not touched: a row
            # written by addressing this host directly is better
            # evidence than this inference, and must not be downgraded.
            continue
        session.add(Service(
            target_id=other.id, port=port, protocol=proto, state=svc.state,
            # `name` is the port's service type, which follows the
            # socket. Product, version, banner and scripts are left
            # unset on purpose -- see _propagate_ports.
            name=svc.name,
            notes=f"observed at {addr}, which this host also answers at; "
                  f"not scanned by name"))
        res.services_shared += 1


# -------------------------------------------------------------- coverage
def _record_coverage(session: AsyncSession, target: Target,
                     scan: ParsedScan) -> None:
    """Note which ports this scan looked at, and how.

    Recorded per host rather than per scan because that is how it is
    read back: the next scan asks "what does THIS target already
    have". A scan covering forty hosts writes the same ranges forty
    times, which is the shape that makes the lookup an index hit
    instead of a join through a scan table.

    Only what the scanner said it did. `scan.coverage` is empty for
    tools that do not report their technique and port list — most of
    them — and an empty list writes nothing rather than guessing that
    a host was swept. A wrong entry here suppresses a real scan later,
    so silence is the safe default.
    """
    if not scan.coverage:
        return
    for technique, protocol, spec in scan.coverage:
        for lo, hi in parse_ports(spec):
            session.add(PortScanCoverage(
                target_id=target.id, protocol=protocol, technique=technique,
                port_lo=lo, port_hi=hi, source=scan.label[:64]))


# ---------------------------------------------------------------- ingest
async def ingest(session: AsyncSession, project: Project, scan: ParsedScan,
                 fmt: str, source: str, policy: Policy) -> ImportResult:
    #: (severity, host, title, port, protocol, detail) for each finding
    #: this import creates, posted to Slack once the write succeeds.
    new_findings: list = []
    res = ImportResult(project=project.code, format=fmt, tool=scan.label,
                       command=scan.args, hosts_seen=len(scan.hosts),
                       errors=list(scan.errors))

    # Writes owed by an earlier import on this session that raised
    # before its commit were rolled back with it; they are not this
    # import's to make.
    session.info.pop(_DEFERRED, None)
    targets: dict[str, Target] = {}
    #: Scanned this import, for the co-tenancy pass below. Deferred
    #: rather than done inline because the services are written by
    #: `_host` as it goes, and propagating before they exist would
    #: copy nothing.
    cotenants: list[Target] = []
    for ph in scan.hosts:
        t = await _host(session, project, ph, scan, res, source, policy)
        if t is not None:
            # Keyed on the name as the FILE spelled it, so children that
            # reference it resolve — even when it was mapped elsewhere.
            targets[ph.host.strip().rstrip(".").lower()] = t
            _record_coverage(session, t, scan)
            cotenants.append(t)

    async def resolve(name: str | None) -> Target | None:
        """Children name their host as a string; attach them to its row.

        A child whose host never appeared as a host record still deserves a
        target — a credential found for a box nobody scanned is exactly the
        kind of thing that must not be dropped on the floor. In strict mode
        the policy still gets the final say.
        """
        if not name:
            return None
        key = name.strip().rstrip(".").lower()
        if key in targets:
            return targets[key]
        t = await _host(session, project, ParsedHost(host=name), scan, res,
                        source, policy)
        if t is not None:
            targets[key] = t
        return t

    # An open port belongs to the address, not to the name, so every
    # other name in this project that answers at the same address gets
    # the fact too. Flushed first: the services were added to the
    # session as each host was read and a SELECT would not see them
    # otherwise, which would copy nothing and look like it worked.
    if cotenants:
        await session.flush()
        idx = await index_for(session, project.id)
        for t in cotenants:
            await _propagate_ports(session, project, t, idx, res)

    # One timestamp for the whole import. Two findings from the same
    # file stamped a millisecond apart would make one of them look
    # older than the sweep that covered both, and `resolved` turns on
    # exactly that comparison.
    seen_at = datetime.now(UTC)

    # What this run was configured to look FOR, from the tool's own
    # record of itself. Without it `resolved` has a hole: a nuclei
    # run with `-severity critical` does not report the high-severity
    # finding the previous run found, and nothing about the tool
    # name, the host or the timestamp says it was configured not to
    # look. See app/manifest.py.
    #
    # `scan.args` is what the TOOL said it ran, not what somebody
    # meant to run -- nmap asked for -sS without raw sockets performs
    # a connect scan and says so. A format that records no arguments
    # yields a manifest of the tool name alone, which compares equal
    # to itself and to nothing else: honest, and no worse than the
    # NULL every row had before this.
    run_manifest, manifest_detail = manifest.build(fmt, scan.args)
    await lifecycle.remember_manifest(session, fmt, run_manifest,
                                      manifest_detail, seen_at)

    for pv in scan.vulns:
        t = await resolve(pv.host)
        if t is not None:
            await _vuln(session, t, pv, scan, res, source, new_findings,
                        scanner=fmt, seen_at=seen_at,
                        run_manifest=run_manifest)

    # Every host this scan READ, not only the ones it found something
    # on. That is the whole point: a host swept by nuclei and reported
    # clean is the evidence that a nuclei finding there has gone, and a
    # sweep recorded only where findings landed could never say so.
    #
    # Recorded after the findings, so a failure writing one does not
    # leave a sweep claiming a look that produced nothing.
    for t in targets.values():
        await lifecycle.record_sweep(session, project.id, t.id, fmt, seen_at,
                                     run_manifest)

    for pc in scan.credentials:
        t = await resolve(pc.host) if pc.host else None
        await _credential(session, project, pc, t, scan, res, source)

    for pi in scan.implants:
        t = await resolve(pi.host)
        if t is not None:
            await _implant(session, t, pi, scan, res, source)

    web_by_host: dict[str, list[str]] = {}
    presealed = await _preseal_web(scan.web)
    # One transaction for the whole result, and that does NOT mean every
    # web row it writes is held in memory until the commit. The session
    # autoflushes before each query `_weburl` makes, and once flushed a row
    # is clean, and the identity map holds clean rows weakly -- so at most
    # one exchange's objects are alive at a time. Measured (#470,
    # ingestmemtest): a 98 MB crawl written or re-written in one
    # transaction peaks at ~1 MB over the parsed result. Batched commits
    # (as `_run_stream` does for files too large to parse) would buy
    # nothing here and would give up all-or-nothing, and the deferred
    # target writes' one-commit ordering, for it.
    for pw in scan.web:
        t = await resolve(pw.host) if pw.host else None
        if t is None:
            continue
        found = await _weburl(session, t, pw, scan, res, presealed)
        if found:
            web_by_host.setdefault(t.host, []).append(found)
    for hostname, urls in web_by_host.items():
        t = targets.get(hostname)
        if t is not None:
            await record(session, t.id, "web",
                         f"{scan.label}: {len(urls)} web address(es) found",
                         detail="\n".join(sorted(urls)[:200]),
                         actor=scan.tool, source=source)

    # Dependencies the pages pull in. Recorded against the PROJECT,
    # not as targets: the host serving jQuery is usually a CDN, which
    # is somebody else's infrastructure and is barred as a scan
    # target. "Our page loads this" is a fact about our page; it must
    # not become an address in the estate.
    if scan.assets:
        await _assets(session, project, scan, res, resolve)

    # Pictures of pages. After the web addresses deliberately: the row
    # a picture belongs to may have been created three lines ago, and
    # linking it needs an id, which needs a flush.
    if scan.screenshots:
        await session.flush()
        shot_hosts: dict[str, int] = {}
        for ps in scan.screenshots:
            t = await resolve(ps.host) if ps.host else None
            if t is None:
                continue
            if await _screenshot(session, t, ps, scan, res):
                shot_hosts[t.host] = shot_hosts.get(t.host, 0) + 1
        for hostname, n in shot_hosts.items():
            t = targets.get(hostname)
            if t is not None:
                await record(session, t.id, "web",
                             f"{scan.label}: {n} page(s) photographed",
                             actor=scan.tool, source=source)

    for pn in scan.notes:
        t = await resolve(pn.host)
        if t is not None:
            await record(session, t.id, pn.kind, pn.summary, detail=pn.detail,
                         actor=scan.tool, source=source)
            res.notes_recorded += 1

    res.rejected_hosts = dict(policy.rejected)
    # A host refused by name on an address-less row and then admitted on
    # its host row's address is not barred; it was written (#513).
    policy.reconcile()
    res.barred_hosts = dict(policy.barred)
    res.mapped_hosts = dict(policy.mapped)
    res.created_hosts = list(policy.created)
    # Last, so the target row locks these writes take are held for the
    # commit and not for the import. See `_defer`.
    _apply_deferred(session)
    await session.commit()
    for ch in ("targets", "services", "vulns", "credentials", "web"):
        await broker.publish(ch, action="import", project=project.code)
    # This import may have added services or web rows, so the origin map
    # that `webtargets.discoverable` caches for probe/crawl planning is now
    # stale. Drop it rather than wait out its TTL, so a host this scan just
    # found is offered for probing on the very next /probe-pending poll.
    # Every bulk importer funnels through `ingest`, so this one call covers
    # the HTTP import, the ghost-result path and the nmap/report imports.
    invalidate_discoverable(project.id)

    # After the commit, so nothing is announced that did not land. An
    # import of a large scan can create thousands of findings and
    # posting all of them would make the channel useless — and Slack
    # would rate-limit it anyway — so only the ones worth waking
    # someone for go out, and the rest are summarised.
    await _announce_findings(session, project, new_findings)
    return res


#: Severities that reach Slack from a bulk import. An import is not a
#: person triaging; it is a tool producing hundreds of INFO records,
#: and a channel that receives them stops being read.
ANNOUNCE_AT = ("critical", "high")
#: Beyond this, the channel gets a count instead of the findings.
ANNOUNCE_CAP = 10


async def _announce_findings(session, project, findings: list) -> None:
    worth = [f for f in findings if (f[0] or "").lower() in ANNOUNCE_AT]
    if not worth:
        return
    for sev, host, title, port, proto, detail, vid in worth[:ANNOUNCE_CAP]:
        await slack.announce_finding(session, project, severity=sev, host=host,
                                     title=title, port=port, protocol=proto,
                                     detail=detail, vuln_id=vid)
    if len(worth) > ANNOUNCE_CAP:
        # The overflow of the per-finding lines above, so it rides the
        # same verbosity category: a `default` channel that saw the first
        # few findings sees that there were more.
        await slack.announce(
            session, project,
            f":warning: …and {len(worth) - ANNOUNCE_CAP} more "
            f"{'/'.join(ANNOUNCE_AT)} findings from this import. See Oddjob.",
            category="finding")


async def _known(session: AsyncSession, project: Project) -> set[str]:
    return {h for (h,) in (await session.execute(
        select(Target.host).where(in_project(project.id)))).all()}


#: Counters that simply add up when a streamed import is assembled from
#: many chunks. Derived from the model so a new counter cannot be added
#: and silently left out of the total, which is how a streamed import
#: starts under-reporting what it wrote.
_SUM_FIELDS = tuple(
    n for n, f in ImportResult.model_fields.items()
    if f.annotation is int and n != "hosts_seen")


def _merge(agg: ImportResult, part: ImportResult) -> None:
    for n in _SUM_FIELDS:
        setattr(agg, n, getattr(agg, n) + getattr(part, n))
    for e in part.errors:
        if e not in agg.errors:
            agg.errors.append(e)
    agg.mapped_hosts.update(part.mapped_hosts)
    agg.barred_hosts.update(part.barred_hosts)
    for h, c in part.rejected_hosts.items():
        agg.rejected_hosts[h] = agg.rejected_hosts.get(h, 0) + c


async def _run_stream(session: AsyncSession, project: Project, path: str,
                      detected: str, source: str, mode: str,
                      decisions: dict | None,
                      on_progress=None) -> ImportResult:
    """Import a file too large to hold in memory, a chunk at a time.

    Used for the formats in `importers.STREAMABLE`. The shape is the
    same as `_run`, with two differences forced by the size:

    * The strict-mode survey comes from the importer's cheap host pass
      rather than from a parsed scan, because building the scan just to
      ask the question would decode every body in the file for nothing.
    * Each chunk is committed as it is written. A single transaction
      across a 2.5 GB file would hold a write lock for the whole import
      and lose everything on one bad record near the end. The trade is
      real and worth naming: an import that fails halfway leaves the
      first half imported, and the counts returned say how far it got.
    """
    stream, hosts_fn = importers.streamer(detected)
    known = await _known(session, project)
    policy = Policy(mode=("open" if mode == "open" else "strict"),
                    known=set(known),
                    scope=await index_for(session, project.id),
                    decisions={k.strip().rstrip(".").lower():
                               Decision(action=v.action, target=v.target)
                               for k, v in (decisions or {}).items()})

    if policy.mode == "strict":
        #: host -> every address the file recorded for it (`<host ip=...>`)
        addrs: dict[str, set[str]] = {}
        try:
            counts = hosts_fn(path, addrs)
        except ImportError_ as e:
            raise HTTPException(422, str(e)) from e
        # A host scope will refuse is not offered as a decision; see
        # policy.survey for why asking about one is worse than not. Asked
        # with the addresses, as `Policy.resolve` will ask when it writes:
        # on the name alone a project scoped by address had its hosts
        # reported barred here and then created by the write (#513).
        unknown = [UnknownHostOut(host=h, web=c, total=c)
                   for h, c in sorted(counts.items(), key=lambda kv: -kv[1])
                   if h not in known
                   and policy.scope_allows_new(h, sorted(addrs.get(h, ())) or None)]
        if [u for u in unknown if u.host not in policy.decisions]:
            return ImportResult(
                project=project.code, format=detected, tool="burp-history",
                hosts_seen=len(counts), needs_decision=True,
                unknown_hosts=unknown, barred_hosts=dict(policy.barred))

    agg = ImportResult(project=project.code, format=detected, tool=detected)
    seen: set[str] = set()
    # A commit expires every ORM object the session is holding, so the
    # next chunk touches an expired `project` and SQLAlchemy tries to
    # reload it from a non-async context -- MissingGreenlet, which is
    # what killed the second attempt at this import after ~450 rows.
    # Committing many times is the entire point here, so expiry is
    # turned off for the duration: the only object that outlives a chunk
    # is `project`, and nothing in this path mutates it.
    was_expiring = session.sync_session.expire_on_commit
    session.sync_session.expire_on_commit = False
    try:
        for part_scan in stream(path):
            seen.update(h.host for h in part_scan.hosts)
            agg.tool = part_scan.label or agg.tool
            part = await _write_chunk(session, project, part_scan, detected,
                                      f"{detected}:{source}", policy)
            _merge(agg, part)
            if on_progress is not None:
                await on_progress(agg.urls_created + agg.urls_updated, len(seen))
    except ImportError_ as e:
        raise HTTPException(422, str(e)) from e
    finally:
        session.sync_session.expire_on_commit = was_expiring
    agg.hosts_seen = len(seen)
    # The survey above refuses hosts before the first chunk is read, so
    # those reasons are not in any part result. Carried over here, or a
    # streamed import would silently drop the one thing it most needs to
    # say.
    #
    # Replaced rather than merged, after reconciling: the policy lives
    # across every chunk, so its `barred` is already the union of what the
    # parts reported, and a host an early chunk reported barred by name
    # that a later one wrote by address must come OFF the list (#513).
    policy.reconcile()
    agg.barred_hosts = dict(policy.barred)
    agg.created_hosts = list(policy.created)
    return agg


async def _write_chunk(session: AsyncSession, project: Project, scan,
                       detected: str, source: str, policy: Policy
                       ) -> ImportResult:
    """Ingest and commit one chunk.

    Ingest is an upsert keyed on (target, url, method), so re-running an
    import that died part-way converges on the same rows rather than
    duplicating them.
    """
    part = await ingest(session, project, scan, detected, source, policy)
    await session.commit()
    return part


async def _run(session: AsyncSession, project: Project, text: str, fmt: str,
               source: str, mode: str = "strict",
               decisions: dict | None = None,
               target_host: str | None = None,
               parsed: tuple | None = None) -> ImportResult:
    # `parsed` is `importers.parse(text, fmt, ...)` already done by the
    # caller. The ghost-result path parses once and hands the document to
    # both `_auto_decisions` and here (#470): parsing a large crawl is the
    # CPU-bound half of an import on a single event loop, and doing it
    # twice per result doubled how long every other request waited.
    #
    # In a worker thread when it is done here (#470). The importers are
    # pure CPU over one string, and run inline they stopped the event loop
    # -- every other request, every ghost heartbeat -- for as long as the
    # largest result took to read. The thread does not make the parse
    # cheaper and does not make it truly parallel (the GIL is still one
    # lock; the `json.loads` of the whole document is a single C call that
    # holds it throughout), but everything after that call is Python
    # bytecode, which yields the GIL every few milliseconds, so the loop
    # keeps serving between record loops instead of waiting for the end.
    try:
        detected, scan = parsed or await asyncio.to_thread(
            importers.parse, text, fmt, target_host=target_host)
    except ImportError_ as e:
        raise HTTPException(422, str(e)) from e

    # A document with substance in it that yields no records and no
    # errors is not an empty scan -- it is what a changed output
    # format looks like. Carried through to the result rather than
    # raised: the import is not wrong, and refusing it would be a
    # stronger claim than this can make. It just must not be reported
    # as a clean nothing.
    #
    # Asked only when the parse came back empty. The byte count is an
    # `encode` of the whole document -- a second copy of a result that can
    # be hundreds of MB, made on every import to answer a question that
    # only arises when nothing was read (#470).
    _nothing = (None if (scan.total or scan.errors)
                else scan.read_nothing(len(text.encode("utf-8", "replace"))))

    known = await _known(session, project)
    policy = Policy(mode=("open" if mode == "open" else "strict"), known=set(known),
                    scope=await index_for(session, project.id),
                    decisions={k.strip().rstrip(".").lower():
                               Decision(action=v.action, target=v.target)
                               for k, v in (decisions or {}).items()})

    if policy.mode == "strict":
        unknown = survey(scan, known, policy)
        undecided = [u for u in unknown
                     if u.host not in policy.decisions]
        if undecided:
            # Nothing is written. The caller shows the list, collects an
            # answer for each, and posts the same file again.
            return ImportResult(
                project=project.code, format=detected, tool=scan.label,
                command=scan.args, hosts_seen=len(scan.hosts),
                needs_decision=True,
                unknown_hosts=[UnknownHostOut(**{**u.__dict__, "total": u.total})
                               for u in unknown],
                barred_hosts=dict(policy.barred),
                parsed_nothing=_nothing,
                errors=list(scan.errors))

    res = await ingest(session, project, scan, detected,
                       f"{detected}:{source}", policy)
    if _nothing:
        res.parsed_nothing = _nothing
    return res



# ------------------------------------------------- held uploads
#: A strict-mode upload that is waiting for the operator to say what to
#: do about its unknown hosts. The spooled file is kept so answering the
#: question does not mean sending it again -- for a 2.5 GB proxy history
#: that second upload is most of the cost, and the browser has to hold
#: the File handle open across the whole decision to manage it.
#:
#: In-process and deliberately so: it is a scratch file belonging to one
#: upload, and surviving a restart is not worth a table. A restart drops
#: them, and the UI falls back to re-uploading.
class _Held:
    __slots__ = ("path", "project_id", "user_id", "fmt", "name", "size", "at")

    def __init__(self, path, project_id, user_id, fmt, name, size):
        self.path = path
        self.project_id = project_id
        self.user_id = user_id
        self.fmt = fmt
        self.name = name
        self.size = size
        self.at = time.time()


_HELD: dict[str, _Held] = {}

#: How long a held upload survives unanswered. Long enough to work
#: through several hundred hosts, short enough that an abandoned 2.5 GB
#: file is not left on disk indefinitely.
HELD_TTL = 60 * 60


#: Prefix for the spooled upload files, so orphans are identifiable.
HELD_PREFIX = "oddjob-import-"


def sweep_orphan_uploads() -> int:
    """Delete spooled upload files left by a previous process.

    The `finally` that removes a temp file does not run when the process
    is killed, and a held file is deliberately kept past the request. A
    2.5 GB history abandoned that way sits in the temp directory until
    someone notices -- one did, after an interrupted import. Called at
    startup, when by definition nothing is held in memory.
    """
    removed = 0
    with contextlib.suppress(OSError):
        for name in os.listdir(tempfile.gettempdir()):
            if not name.startswith(HELD_PREFIX):
                continue
            path = os.path.join(tempfile.gettempdir(), name)
            with contextlib.suppress(OSError):
                os.unlink(path)
                removed += 1
    return removed


def _reap_held() -> None:
    for key, h in list(_HELD.items()):
        if time.time() - h.at > HELD_TTL:
            _HELD.pop(key, None)
            with contextlib.suppress(OSError):
                os.unlink(h.path)


def _drop_held(key: str) -> None:
    h = _HELD.pop(key, None)
    if h is not None:
        with contextlib.suppress(OSError):
            os.unlink(h.path)


def _hold(path, project, user, fmt, name, size) -> str:
    """Keep `path` for a follow-up call. -> the token naming it."""
    _reap_held()
    key = secrets.token_urlsafe(24)
    _HELD[key] = _Held(path, project.id, user.id, fmt, name, size)
    return key


def _take_held(key: str, project: Project, user: User) -> _Held:
    """The held upload for `key`, or a 404/403.

    Bound to the user who uploaded it and the project it was uploaded
    for: the token is the only thing naming a file full of someone's
    proxy history, so it is not enough on its own.
    """
    _reap_held()
    h = _HELD.get(key or "")
    if h is None:
        raise HTTPException(
            404, "that upload is no longer held — it expired or the server "
                 "restarted. Upload the file again.")
    if h.user_id != user.id or h.project_id != project.id:
        raise HTTPException(403, "that upload belongs to someone else")
    if not os.path.exists(h.path):
        _HELD.pop(key, None)
        raise HTTPException(404, "the held file is gone; upload it again")
    return h


# ----------------------------------------------------------------- routes
@router.get("/formats", response_model=list[FormatOut])
async def formats(_: User = Depends(get_current_user)):
    """What can be imported. The UI builds its picker from this."""
    return [FormatOut(name=k, label=v[0]) for k, v in importers.REGISTRY.items()]


@router.post("/import", response_model=ImportResult)
async def import_report(body: ImportBody,
                        project: Project = Depends(require_project("user")),
                        _: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Import any supported report, detecting the format when not told.

    Targets, services, findings, credentials and C2 callbacks all land in
    one pass, and every change is written to the target's timeline. An open
    port whose service could not be identified is recorded as UNKNOWN.
    """
    holding.mark_person()          # not held, unless a model is writing
    return await _run(session, project, body.content, body.format, "inline",
                      mode=body.mode, decisions=body.decisions)


@router.post("/import/upload", response_model=ImportResult)
async def upload_report(file: UploadFile = File(...),
                        format: str = Query("auto"),
                        mode: str = Query("strict"),
                        decisions_json: str = Query(
                            "", alias="decisions",
                            description="JSON object of host -> {action, target}, "
                                        "answering a previous strict-mode survey"),
                        project: Project = Depends(require_project("user")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Same, as a file upload.

    The body is spooled to disk in fixed-size blocks and never held whole
    in memory. `await file.read()`, which this did before, would need as
    much RAM as the file is big -- a 2.5 GB Burp history took the process
    down rather than importing.

    From there the format decides the route: one in `importers.STREAMABLE`
    is read from the file a chunk at a time with no size limit, and
    anything else is loaded as text under `MAX_BYTES`.
    """
    holding.mark_person()          # not held, unless a model is writing
    decisions = _decisions_from(decisions_json)
    _reap_held()
    # Not a `with`: the file is meant to outlive this block. `delete=False`
    # and the `keep` flag below are what hand it to the hold, and a context
    # manager would close and unlink it out from under the resumed import.
    tmp = tempfile.NamedTemporaryFile(prefix=HELD_PREFIX, delete=False)  # noqa: SIM115
    keep = False
    size = 0
    try:
        while buf := await file.read(1024 * 1024):
            size += len(buf)
            if size > HARD_MAX_BYTES:
                raise HTTPException(
                    413, f"file exceeds {HARD_MAX_BYTES // (1024**3)} GB")
            tmp.write(buf)
        tmp.close()
        if not size:
            raise HTTPException(422, "the uploaded file was empty")

        if format in ("", "auto", None):
            detected = importers.detect_file(tmp.name)
            if not detected:
                raise HTTPException(422, importers.unknown_format_message())
        else:
            detected = format
        if detected not in importers.REGISTRY:
            raise HTTPException(422, f"unknown format {detected!r}")

        name = file.filename or "upload"
        # Announced before the work, not after: a 2.5 GB import runs for
        # a long time and "started" is the message that explains why the
        # numbers are moving.
        await slack.announce(session, project, slack.import_started(detected, name))

        res = await _from_file(session, project, tmp.name, detected,
                               name, mode, decisions, size)
        if not res.needs_decision:
            # Only when something was actually written. A strict-mode
            # survey writes nothing and is not a completed import.
            await slack.announce(session, project, slack.import_completed(
                detected, name,
                f"(+{res.targets_created} targets, +{res.services_created} "
                f"services, +{res.vulns_created} findings)"))
        if res.needs_decision:
            # Hold the file rather than making the browser send it twice.
            keep = True
            res.upload_id = _hold(tmp.name, project, user, detected,
                                  file.filename or "upload", size)
        return res
    finally:
        tmp.close()
        if not keep:
            with contextlib.suppress(OSError):
                os.unlink(tmp.name)


async def _from_file(session: AsyncSession, project: Project, path: str,
                     detected: str, name: str, mode: str, decisions: dict,
                     size: int, on_progress=None) -> ImportResult:
    """Run an import from a file on disk, streaming it where we can."""
    if importers.streamer(detected):
        return await _run_stream(session, project, path, detected,
                                 name, mode, decisions, on_progress)
    if size > MAX_BYTES:
        raise HTTPException(
            413,
            f"a {detected} report has to be read whole, and this one is "
            f"{size // (1024*1024)} MB against a {MAX_BYTES // (1024*1024)} MB "
            f"limit. Streaming is supported for: "
            f"{', '.join(importers.STREAMABLE)}.")
    text = Path(path).read_bytes().decode("utf-8", errors="replace")
    return await _run(session, project, text, detected, name,
                      mode=mode, decisions=decisions)


class ImportJobOut(BaseModel):
    id: int
    project: str
    filename: str
    format: str
    status: str
    rows_done: int = 0
    rows_total: int | None = None
    hosts_seen: int = 0
    error: str | None = None
    result: dict | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime | None = None

    @staticmethod
    def of(row: ImportJob, code: str) -> ImportJobOut:
        return ImportJobOut(
            id=row.id, project=code, filename=row.filename, format=row.fmt,
            status=row.status, rows_done=row.rows_done,
            rows_total=row.rows_total, hosts_seen=row.hosts_seen,
            error=row.error,
            result=json.loads(row.result) if row.result else None,
            started_at=row.started_at, finished_at=row.finished_at,
            created_at=row.created_at)


class ResumeBody(BaseModel):
    upload_id: str = Field(description="From a strict-mode import's result")
    decisions: dict[str, HostDecision] = Field(
        default_factory=dict,
        description="Answers for the hosts the survey reported. A host left "
                    "out is rejected, not created.")
    mode: str = Field("strict", description="strict or open")
    background: bool = Field(
        False,
        description="Queue it and return immediately. The import then "
                    "survives navigating away; poll /api/scans/import/jobs.")


@router.post("/import/resume", response_model=ImportResult)
async def resume_import(body: ResumeBody,
                        project: Project = Depends(require_project("user")),
                        user: User = Depends(get_current_user),
                        session: AsyncSession = Depends(get_session)):
    """Finish an import whose file the server is still holding.

    The strict-mode survey answers "which hosts in this file are new?"
    and writes nothing. Answering it used to mean uploading the whole
    file a second time -- for the 2.5 GB history that is another
    multi-gigabyte POST to import data the server has already read once.

    The file from that first upload is kept for `HELD_TTL`, and this
    runs the import straight off it. It is consumed either way: a
    success or a failure both release the disk, and a caller that wants
    to try different decisions uploads again.
    """
    holding.mark_person()          # not held, unless a model is writing
    h = _take_held(body.upload_id, project, user)

    if body.background:
        # Queue it. The response is the job, not the import: the point
        # is that the caller can close the tab.
        job = ImportJob(project_id=project.id, requested_by=user.id,
                        origin=holding.ORIGIN.get(),
                        filename=h.name, fmt=h.fmt, mode=body.mode,
                        status="queued",
                        rows_total=_expected_rows(h))
        session.add(job)
        await session.commit()
        await session.refresh(job)
        _JOB_WORK[job.id] = (body.upload_id, dict(body.decisions), body.mode)
        import_jobs.schedule(job.id)
        return ImportResult(project=project.code, format=h.fmt, tool=h.fmt,
                            job_id=job.id, upload_id=body.upload_id)

    try:
        res = await _from_file(session, project, h.path, h.fmt, h.name,
                               body.mode, body.decisions, h.size)
    except Exception:
        _drop_held(body.upload_id)
        raise
    if res.needs_decision:
        # Still unanswered hosts: keep holding, same token.
        res.upload_id = body.upload_id
        h.at = time.time()
        return res
    _drop_held(body.upload_id)
    return res


#: job id -> (upload token, decisions, mode). The decisions can be a few
#: hundred entries, which belongs in memory next to the held file rather
#: than serialised into the row; losing it to a restart is fine, because
#: a restart fails the job anyway.
_JOB_WORK: dict[int, tuple[str, dict, str]] = {}


def _expected_rows(h: _Held) -> int | None:
    """How many rows the job should produce, where the format can say.

    Only the streaming formats can answer cheaply, and only by reading
    the file again -- which for the host survey has already happened
    once. Returning None is honest; a progress bar against a guessed
    total is worse than one that just counts up.
    """
    return None


async def run_job_body(job_id: int) -> dict:
    """The actual work of a queued import. Called by the jobs runner."""
    from ..importers import jobs as import_jobs_mod

    work = _JOB_WORK.get(job_id)
    if work is None:
        raise RuntimeError("the queued import lost its decisions; re-upload")
    token, decisions, mode = work
    async with SessionLocal() as session:
        job = await session.get(ImportJob, job_id)
        project = await session.get(Project, job.project_id)
        user = await session.get(User, job.requested_by) if job.requested_by else None
        if project is None or user is None:
            raise RuntimeError("the import's project or user no longer exists")
        h = _take_held(token, project, user)

        async def on_progress(rows: int, hosts: int) -> None:
            await import_jobs_mod.progress(job_id, rows, hosts)

        try:
            # Who uploaded it, carried across to the job runner.
            with holding.origin(job.origin):
                res = await _from_file(
                    session, project, h.path, h.fmt, h.name, mode,
                    {k: HostDecision(**v) if isinstance(v, dict) else v
                     for k, v in decisions.items()},
                    h.size, on_progress)
        finally:
            _drop_held(token)
            _JOB_WORK.pop(job_id, None)
        return json.loads(res.model_dump_json())


@router.get("/import/jobs", response_model=list[ImportJobOut])
async def list_jobs(project: Project = Depends(require_project("readonly")),
                    _: User = Depends(get_current_user),
                    session: AsyncSession = Depends(get_session)):
    """Imports queued, running or finished for this project, newest first."""
    rows = (await session.execute(
        select(ImportJob).where(ImportJob.project_id == project.id)
        .order_by(ImportJob.id.desc()).limit(50))).scalars().all()
    return [ImportJobOut.of(r, project.code) for r in rows]


@router.get("/import/jobs/{job_id}", response_model=ImportJobOut)
async def get_job(job_id: int,
                  project: Project = Depends(require_project("readonly")),
                  _: User = Depends(get_current_user),
                  session: AsyncSession = Depends(get_session)):
    row = await session.get(ImportJob, job_id)
    if row is None or row.project_id != project.id:
        raise HTTPException(404, "no such import job")
    return ImportJobOut.of(row, project.code)


@router.delete("/import/held/{upload_id}", status_code=204)
async def discard_held(upload_id: str,
                       project: Project = Depends(require_project("user")),
                       user: User = Depends(get_current_user)):
    """Release a held upload when the operator cancels the decision."""
    _take_held(upload_id, project, user)
    _drop_held(upload_id)


@router.post("/nmap", response_model=ImportResult)
async def import_nmap(body: dict,
                      project: Project = Depends(require_project("user")),
                      _: User = Depends(get_current_user),
                      session: AsyncSession = Depends(get_session)):
    """nmap XML. Kept as its own route because it predates the generic one
    and scripts point at it; `/import` does the same thing for every tool."""
    holding.mark_person()          # not held, unless a model is writing
    xml = body.get("xml")
    if not isinstance(xml, str) or not xml.strip():
        raise HTTPException(422, "body must be {\"xml\": \"<nmaprun …>\"}")
    return await _run(session, project, xml, "nmap", "inline", mode="open")


#: URLs / ids per lookup statement in `_assets`. Well under asyncpg's
#: 32,767 bind parameters, and small enough that each IN list is a short
#: run of index probes rather than a plan that gives up and scans.
_ASSET_LOOKUP_CHUNK = 500


def _cache_busters(parsed) -> set[str]:
    """URLs whose "version" is the site's cache-buster, not the library's (#53).

    A CMS appends its own release as `?v=` to every script it serves. So a
    version that only the query states, and that differently named files on
    one host share, describes none of them.
    """
    shared: dict[tuple[str, str], dict[str, set[str]]] = {}
    for pa, u in parsed:
        v = pa.version
        parts = urlsplit(u.url)                 # the host is not evidence
        path, query = parts.path, parts.query
        if not v or v in path or not re.search(
                rf"(?:^|&)(?:v|ver|version)=v?{re.escape(v)}", query, re.I):
            continue
        # `bootstrap.min.js` and `bootstrap.css` are one library;
        # `jquery.validate` and `jquery.prettyPhoto` are two.
        product = (pa.name or path.rsplit("/", 1)[-1]).lower()
        product = re.sub(r"(?:\.(?:min|bundle|slim|js|css))+$", "", product)
        shared.setdefault((u.host, v), {}).setdefault(product, set()).add(u.url)
    return {url for names in shared.values() if len(names) > 1
            for urls in names.values() for url in urls}


async def _assets(session: AsyncSession, project: Project,
                  scan, res, resolve=None) -> None:
    """Upsert the dependencies a crawl observed, and who loads them.

    Two tables doing two jobs. `WebAsset` is the library: one row per
    distinct URL in the project, holding the bytes once.
    `WebAssetRef` is the sighting: one row per page that pulls it in.

    That split is what keeps the database small AND makes the
    per-page question answerable. Storing the file against every page
    would be four hundred copies of jQuery; storing only a count on
    the asset would say how popular a library is while being unable
    to name the one page still on the old version.
    """
    from sqlalchemy.orm import defer

    from ..domains import registrable
    from ..models import WebAsset, WebAssetRef

    # Parsed once up front, so the lookups below can be scoped to exactly
    # the URLs this crawl names.
    parsed = []
    for pa in scan.assets:
        try:
            parsed.append((pa, parse_url(pa.url)))
        except BadUrl:
            continue
    if not parsed:
        return

    # Only the assets THIS crawl names, and never their bodies (#470).
    #
    # This used to load every `WebAsset` in the project, every column --
    # and `body` is the fetched bundle, up to `max_asset_body` (5 MB)
    # each, which the asset worker fills in over the life of an
    # engagement. Every crawl result carrying a single script reference
    # therefore detoasted and built Python strings for the engagement's
    # whole library of JavaScript, then threw it away: the ~40 GB, 100%
    # CPU spike a reporting fleet produced, paid again per crawl. The
    # rows needed here are the handful this crawl names, found through
    # `uq_web_asset_project_url`; `body` is deferred because nothing
    # below reads it -- it is only ever ASSIGNED, which a deferred
    # attribute takes without loading the old value.
    #
    # Chunked so a crawl naming thousands of assets stays well inside
    # the bind-parameter limit and each statement stays a cheap index
    # probe.
    existing: dict[str, WebAsset] = {}
    urls = sorted({u.url for _pa, u in parsed})
    for i in range(0, len(urls), _ASSET_LOOKUP_CHUNK):
        for a in (await session.execute(
                select(WebAsset).options(defer(WebAsset.body))
                .where(WebAsset.project_id == project.id,
                       WebAsset.url.in_(urls[i:i + _ASSET_LOOKUP_CHUNK]))
                )).scalars():
            existing[a.url] = a

    # The same for the references: the (asset, page) pairs this crawl
    # could add, not every reference in the project as an ORM object.
    # Keyed on `page_url_hash` -- the column `uq_asset_ref_page` is
    # actually unique on -- rather than the unbounded page URL, so the
    # set holds 64-character digests whatever the pages are called.
    known_refs: set[tuple[int, str]] = set()
    ids = sorted({a.id for a in existing.values()})
    pages = sorted({url_key(pa.page) for pa, _u in parsed if pa.page})
    if ids and pages:
        for i in range(0, len(ids), _ASSET_LOOKUP_CHUNK):
            for j in range(0, len(pages), _ASSET_LOOKUP_CHUNK):
                known_refs.update((aid, h) for aid, h in (await session.execute(
                    select(WebAssetRef.asset_id, WebAssetRef.page_url_hash)
                    .where(WebAssetRef.asset_id.in_(ids[i:i + _ASSET_LOOKUP_CHUNK]),
                           WebAssetRef.page_url_hash.in_(
                               pages[j:j + _ASSET_LOOKUP_CHUNK])))).all())

    busters = _cache_busters(parsed)
    if busters:
        from ..software import retract_versions
        await retract_versions(session, project.id, {
            u.url: pa.version for pa, u in parsed if u.url in busters})
    for pa, u in parsed:
        version = None if u.url in busters else pa.version
        page_host = ""
        if pa.page:
            try:
                page_host = parse_url(pa.page).host
            except BadUrl:
                page_host = ""
        # Compared on the registrable domain, not the hostname: an
        # asset on `static.acme.example` serving `www.acme.example`
        # is the same party, and calling it third-party would bury
        # the genuinely external ones in noise.
        third = bool(page_host) and registrable(u.host) != registrable(page_host)

        # A hash, ID or number read off the filename is not a product
        # name (#13): stored as no name rather than as a fake library.
        name = pa.name if looks_like_product_name(pa.name, u.url) else None
        # `all.css` under `fontawesome-5.3.1/` still names its product, and
        # `library_leads` never sees a row with no name.
        if name is None and is_placeholder_name(pa.name):
            found = library_identity(pa.name, pa.version, u.url)
            name = found if looks_like_product_name(found) else None

        row = existing.get(u.url)
        if u.url in busters:
            version = ""       # rejected, not unknown: a later sighting of
        if row is None:        # this file alone must not put it back
            row = WebAsset(
                project_id=project.id, url=u.url, host=u.host,
                kind=pa.kind or "script", third_party=third,
                name=name, version=version,
                sha256=pa.sha256, bytes=pa.bytes,
                content_type=pa.content_type, status_code=pa.status_code,
                body=pa.body,
                first_page=pa.page, seen_on=0)
            session.add(row)
            await session.flush()
            existing[u.url] = row
        else:
            if name and not row.name:
                row.name = name
            if u.url in busters and row.version in (None, pa.version):
                row.version = ""                # recorded before we could tell
            elif version and row.version is None:
                row.version = version
            # A later run that actually fetched it fills in what a
            # reference-only sighting could not.
            if pa.sha256 and not row.sha256:
                row.sha256, row.bytes = pa.sha256, pa.bytes
                row.content_type = pa.content_type
                row.status_code = pa.status_code
                row.body = pa.body

        if not pa.page:
            continue
        key = (row.id, url_key(pa.page))
        if key in known_refs:
            continue
        known_refs.add(key)
        t = await resolve(page_host) if (resolve and page_host) else None
        session.add(WebAssetRef(asset_id=row.id, page_url=pa.page,
                                page_url_hash=url_key(pa.page),
                                target_id=t.id if t is not None else None))
        # Derived from the references rather than incremented blindly,
        # so re-importing the same crawl does not inflate it.
        row.seen_on = (row.seen_on or 0) + 1
    await session.flush()
