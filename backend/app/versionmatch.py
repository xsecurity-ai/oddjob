"""Version-signature matches, filed as findings and confirmed (#543).

The Exploit-DB and NVD feeds sync daily and, until this, created almost
nothing: a service whose banner says `Product 2.4.49`, matching a
KEV-listed CVE exactly, was visible only to somebody who opened the
software-exposure page. It was not a finding, so it was never triaged
and never reported.

This turns those matches into findings, labelled for what they are.

**Sources, and the one matcher.** Nothing here observes or matches
anything itself. The candidates are the software-exposure ranking's
groups (`softwareexposure._base`, the per-project cached ranking of
#538): services with product + version, web technology fingerprints
and detections, and known-software dossiers with an established
version, normalised by `softwarenorm` and matched against the local
corpus with `softwareexposure.verdict`. A second implementation would
be a second opinion that drifts; this reads the first one.

**Exact matches only.** A CVE counts when its NVD record names this
product at this version, or gives a range that contains it -- the
`AFFECTED` verdict. Product-wide CPEs, bounds that cannot be compared,
release families ("2.4"), distro builds (a backported fix keeps the
version string) and JavaScript libraries (filed per CVE already, by
`assetwork._library_findings`) are not filed.

**One finding per (target, port, CVE)**, keyed `version-match:tcp/<port>:<CVE>`
so a re-run amends rather than forks, and computed per (product,
version) once -- an estate running the same nginx on four hundred hosts
is one corpus read and four hundred findings, which is correct: each
host is its own exposure.

**Never a double.** When another finding on the same target already
names the CVE (NSE, nuclei, Nessus, a library match), no version-match
copy is kept: the scanner's row is the stronger claim. When a scanner's
import names a CVE a version-match finding already holds, it TAKES that
finding over (`adopt`) rather than filing beside it: one row, now the
scanner's, with the version evidence on the host's timeline.

**Labelled.** Scanner `version-match`, title `Product version — CVE-…`,
proof strength `theoretical`, verification `unverified` -- "version
match, not confirmed" -- and a description with what was observed,
which CPE or range matched, CVSS, KEV, EPSS and the Exploit-DB entries
for the CVE (attached as references, never filed as findings of their
own). Severity is CVSS's band; KEV and a public exploit raise PRIORITY
(the ordering) and say so in words, they do not make a medium critical.
Severity goes through `vulnquery.scanner_says`, so a person's choice
stands, and triage is never written here at all.

**Lifecycle.** A finding whose match has gone -- the observed version
changed, the endpoint stopped reporting one, or a feed update moved
the range -- is CLOSED, with the reason recorded (`VersionMatch.
closed_reason`) and written at the top of its description. If it
matches again it is reopened; one a PERSON closed is left closed.
Re-running changes nothing that has not changed.

**Confirmation** (`Project.auto_version_confirm`, on by default): each
open version-match finding's CVEs are handed to a `nuclei_confirm` task
for its endpoint -- `-id` naming those CVEs and nothing else, so it is
never a broad scan -- through the normal queue, under the scope gate and
the rules of engagement. A template that matches imports as a nuclei
finding that adopts this one (scanner nuclei, proof strength `observed`).
No match records the attempt and changes nothing else: nuclei cannot
tell an endpoint that did not answer from one that is not vulnerable,
so silence is an attempt, not a verdict. A task that could not run
changes nothing. A CVE the template corpus has no template for is
recorded as such and never queued. `auto_nuclei` is untouched.

**When.** A background worker, one project at a time: after every feed
sync (`wake`), and every `EVERY_S` for any project whose observations
changed since its last pass -- the change test is the exposure cache's
own (`_marker` / `_changed_since`), so an unchanged project costs two
small queries. The pass is time-sliced (`Slicer`), commits in batches,
and holds no transaction across the ranking, which is the slow part.
One pass per project at a time.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import weakref
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import holding
from .cooperate import Slicer
from .db import SessionLocal, release
from .models import (
    AgentTask,
    CveRecord,
    Exploit,
    NucleiTemplateCve,
    Project,
    Target,
    VersionMatch,
    Vuln,
)
from .timeline import record
from .vulnquery import scanner_says, upsert_vuln

log = logging.getLogger("oddjob.versionmatch")

SCANNER = "version-match"
PREFIX = "version-match:"
CONFIRM_KIND = "nuclei_confirm"

#: Which observations are trusted enough to file. `established` is a
#: researcher's dossier; `reported` is a scanner's clean version string.
#: A release family or a distro build is not an exact version.
FILE_CONFIDENCE = ("established", "reported")
#: Observation kinds never filed: a JS library has its own per-CVE path
#: (`assetwork._library_findings`), and a hand-registered row has no
#: version to match.
SKIP_SOURCES = ("asset", "registered")

#: Rows written between commits.
BATCH = 200
#: Most Exploit-DB references quoted in one description.
MAX_EXPLOITS_SHOWN = 10
#: How often the worker looks for changed projects, seconds.
EVERY_S = float(os.environ.get("ODDJOB_VERSION_MATCH_EVERY", "300"))

#: Confirmation pacing. Tasks queued per project per pass, and the most
#: `nuclei_confirm` tasks a project may have waiting before this adds more.
MAX_CONFIRM_TASKS = 20
CONFIRM_BACKLOG = 100
#: Most CVE ids on one nuclei command line (vulnfeed's own cap).
MAX_CONFIRM_IDS = 40
#: A confirmation that ran and matched nothing is asked again after this.
RECHECK_AFTER = timedelta(days=7)
#: One that could not run (failed, cancelled) is retried after this.
RETRY_UNTESTED = timedelta(days=1)

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
CONFIRM_HEADER = "Confirmation:"
CLOSED_HEADER = "NO LONGER MATCHES:"


def external_id(port: int | None, cve: str) -> str:
    """The upsert key: this CVE, on this port, on this host."""
    return f"{PREFIX}tcp/{port or 0}:{cve.upper()}"[:128]


def cves_named(*texts: str | None) -> set[str]:
    """Every CVE id in the given strings, upper-cased."""
    return {m.upper() for t in texts if t for m in _CVE.findall(t)}


def cvss_severity(score: float | None, fallback: str | None = None) -> str:
    """CVSS's own qualitative bands (v3: 9.0 / 7.0 / 4.0 / 0.1)."""
    if score is None:
        f = (fallback or "").lower()
        return f if f in ("critical", "high", "medium", "low") else "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


@dataclass
class Want:
    """One finding a pass wants to exist."""
    target_id: int
    port: int | None
    cve: dict
    group: dict
    endpoint: dict


def plan(items: list[dict], hosts: dict[str, int]) -> tuple[dict, dict, dict]:
    """The findings the ranking supports. Pure, so it is testable.

    -> (wants {(target_id, external_id): Want},
        observed {(target_id, port, product_key): version},
        counts).

    `items` are the exposure groups (with `_affected_all`); `hosts` maps a
    host name to the project's OWN target id -- a target shared in from
    another engagement gets its findings from that engagement's pass, so
    nothing here can file into another client's project.
    """
    wants: dict[tuple, Want] = {}
    observed: dict[tuple, str] = {}
    counts = {"groups": 0, "endpoints": 0, "unattributable": 0, "not_exact": 0}
    for g in items:
        version = g.get("version") or ""
        if not version:
            continue
        affected = g.get("_affected_all") or []
        for e in g.get("endpoints") or []:
            tid = hosts.get((e.get("host") or "").lower())
            if tid is None:
                if affected:
                    counts["unattributable"] += 1
                continue
            if e.get("best_source") in SKIP_SOURCES:
                continue
            if e.get("confidence") not in FILE_CONFIDENCE:
                if affected:
                    counts["not_exact"] += 1
                continue
            observed.setdefault((tid, e.get("port"), g["product_key"]), version)
            if not affected:
                continue
            counts["endpoints"] += 1
            for c in affected:
                key = (tid, external_id(e.get("port"), c["cve"]))
                # Items arrive worst-first, so the first claim on a key is
                # the strongest; a second product on the same port naming
                # the same CVE adds nothing a reader needs twice.
                wants.setdefault(key, Want(tid, e.get("port"), c, g, e))
        if affected:
            counts["groups"] += 1
    return wants, observed, counts


def _exploit_lines(exploits: list[dict]) -> list[str]:
    out = [f"  EDB-ID {x['edb_id']}: {x['title']}"
           + (f" ({x['type']}" + (", verified" if x.get("verified") else "") + ")"
              if x.get("type") else "")
           for x in exploits[:MAX_EXPLOITS_SHOWN]]
    if len(exploits) > MAX_EXPLOITS_SHOWN:
        out.append(f"  …and {len(exploits) - MAX_EXPLOITS_SHOWN} more in Exploit-DB")
    return out


def confirm_line(st: VersionMatch | None) -> str:
    """The confirmation state in words, for the description."""
    if st is None or not st.confirm_state:
        return "not yet attempted."
    when = st.confirm_at.date().isoformat() if st.confirm_at else "?"
    return {
        "queued": f"nuclei_confirm task #{st.confirm_task_id} queued {when}.",
        "no_match": f"nuclei_confirm task #{st.confirm_task_id} ran {when} and no "
                    f"template matched. nuclei cannot tell an endpoint that did not "
                    f"answer from one that is not vulnerable, so this is an attempt, "
                    f"not a verdict.",
        "untested": f"nuclei_confirm task #{st.confirm_task_id} could not run "
                    f"({when}); nothing was learned. It will be asked again.",
        "no_template": "the nuclei template corpus has no template for this CVE, "
                       "so no confirmation run was queued. Confirm by hand.",
        "refused": f"not queued: {st.confirm_detail or 'refused'}.",
        "matched": f"confirmed by {st.adopted_by or 'a scanner'} {when}.",
    }.get(st.confirm_state, st.confirm_state)


def describe(w: Want, exploits: list[dict], summary: str | None,
             st: VersionMatch | None) -> str:
    """What the finding says, in the words the evidence supports."""
    g, e, c = w.group, w.endpoint, w.cve
    where = e.get("endpoint") or f"{e.get('host')}:{e.get('port')}"
    bits = [f"{g['product']} {g['version']} was observed on {where}, and "
            f"{c['cve']} names that version.", ""]
    seen = f"Observed: {e.get('label') or g['product']}"
    if e.get("version_raw"):
        seen += f" version '{e['version_raw']}'"
    seen += (f" — best evidence: {e.get('best_source')}"
             f", version confidence: {e.get('confidence')}")
    if e.get("observed_at"):
        seen += f", as of {e['observed_at'][:10]}"
    bits.append(seen + ".")
    if e.get("sources"):
        bits.append("Recorded by: " + "; ".join(e["sources"][:5]) + ".")
    if e.get("conflicting_versions"):
        bits.append("Other versions reported for this endpoint: "
                    + ", ".join(e["conflicting_versions"][:5]) + ".")
    if c.get("matched"):
        bits.append(f"Matched: {c['matched']}.")
    bits.append("")
    score = (f"CVSS {c['cvss']:g}" if c.get("cvss") is not None else "No CVSS score")
    if c.get("severity"):
        score += f" ({c['severity']})"
    bits.append(score + ".")
    if c.get("kev"):
        bits.append("On CISA's Known Exploited Vulnerabilities list"
                    + (f" (added {c['kev_added']})" if c.get("kev_added") else "")
                    + ": it has been seen used against somebody. That raises its "
                      "priority; the severity above is still CVSS's.")
    if c.get("epss") is not None:
        bits.append(f"EPSS {c['epss']:.4f} — the probability it is exploited in "
                    f"the next 30 days.")
    if summary:
        bits += ["", summary.strip()[:800]]
    if exploits:
        bits += ["", "Public exploits (Exploit-DB):", *_exploit_lines(exploits)]
    bits += [
        "",
        "Status: version match, NOT confirmed. The version was read from what "
        "the endpoint reports; a backported fix leaves that string alone, and "
        "nothing here has tested the vulnerable code path.",
        "",
        f"{CONFIRM_HEADER} {confirm_line(st)}",
    ]
    return "\n".join(bits)


def remediation(w: Want) -> str:
    return (f"Upgrade {w.group['product']} to a release outside the range "
            f"{w.cve['cve']} affects, or apply the vendor's fix -- and if a "
            f"backported fix is already in place, record that on this finding "
            f"so the version match is not reported as open.")


def _replace_confirm(desc: str | None, st: VersionMatch) -> str:
    """Rewrite only the confirmation line of an existing description."""
    head = (desc or "").split(f"\n{CONFIRM_HEADER}", 1)[0].rstrip()
    return f"{head}\n\n{CONFIRM_HEADER} {confirm_line(st)}"[:8000]


async def _exploits(session: AsyncSession, ids: list[str]) -> dict[str, list[dict]]:
    """{CVE: [Exploit-DB entry]} for every id. Exact, not substring."""
    out: dict[str, list[dict]] = {}
    wanted = set(ids)
    for i in range(0, len(ids), 50):
        chunk = ids[i:i + 50]
        rows = (await session.execute(
            select(Exploit.id, Exploit.title, Exploit.type, Exploit.verified, Exploit.cves)
            .where(or_(*[Exploit.cves.like(f"%{c}%") for c in chunk])))).all()
        for eid, title, typ, verified, cves in rows:
            # LIKE is a substring test (CVE-2021-4177 is inside
            # CVE-2021-41773); the exact list decides.
            for c in {x.strip().upper() for x in (cves or "").split(",")} & wanted:
                out.setdefault(c, []).append({"edb_id": eid, "title": title,
                                              "type": typ, "verified": verified})
    for v in out.values():
        v.sort(key=lambda x: (not x.get("verified"), x["edb_id"]))
    return out


async def _summaries(session: AsyncSession, ids: list[str]) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for i in range(0, len(ids), 500):
        out.update(dict((await session.execute(
            select(CveRecord.id, CveRecord.summary).where(
                CveRecord.id.in_(ids[i:i + 500])))).all()))
    return out


_locks: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()


def _lock(project_id: int) -> asyncio.Lock:
    per_loop = _locks.setdefault(asyncio.get_running_loop(), {})
    lk = per_loop.get(project_id)
    if lk is None:
        lk = per_loop[project_id] = asyncio.Lock()
    return lk


def _close(v: Vuln, st: VersionMatch, reason: str) -> None:
    v.status = "closed"
    st.closed_reason = reason
    body = (v.description or "")
    if not body.startswith(CLOSED_HEADER):
        v.description = f"{CLOSED_HEADER} {reason}\n\n{body}"[:8000]


async def match_project(session: AsyncSession, project_id: int) -> dict:
    """One pass over one project. Idempotent. -> counts.

    Single flight per project: a second caller waits for the first and
    then runs its own (cheap, since nothing changed) pass.
    """
    async with _lock(project_id):
        return await _match(session, project_id)


async def _match(session: AsyncSession, project_id: int) -> dict:
    from . import softwareexposure as sx
    from . import vulnfeed

    out = {"created": 0, "updated": 0, "unchanged": 0, "reopened": 0, "closed": 0,
           "covered": 0}
    feeds = await vulnfeed.status(session)
    if not feeds.get("usable"):
        # An empty corpus is "could not determine". Closing every open
        # finding because nothing matches an empty corpus would be the
        # exact mistake the feed status exists to prevent.
        out["skipped"] = "the CVE / Exploit-DB corpus has not synced"
        return out
    # fresh=True: never file or close findings from a ranking the cache
    # knows is stale (#545 serves those to readers while it refreshes).
    base, _hit, _stale = await sx._base(session, project_id, feeds, fresh=True)
    items = base.items
    # The ranking was the slow part; nothing below holds a transaction
    # open across it.
    await release(session)
    slicer = Slicer()

    hosts = {h.lower(): i for i, h in (await session.execute(
        # holder only: findings are filed on targets this project HOLDS; a
        # shared-in host gets them from its holder's own pass.
        select(Target.id, Target.host).where(
            Target.project_id == project_id))).all()}  # holder only
    wants, observed, counts = plan(items, hosts)
    out.update(counts)
    out["wanted"] = len(wants)
    tids = sorted(set(hosts.values()))

    ids = sorted({w.cve["cve"] for w in wants.values()})
    exploits = await _exploits(session, ids) if ids else {}
    summaries = await _summaries(session, ids) if ids else {}

    # Ours, with their state, and every OTHER finding on these targets
    # that names a CVE -- the rows a version match must not double.
    ours: dict[tuple, tuple[Vuln, VersionMatch | None]] = {}
    others: dict[tuple, tuple[int, str | None]] = {}
    for i in range(0, len(tids), 1000):
        chunk = tids[i:i + 1000]
        for v, st in (await session.execute(
                select(Vuln, VersionMatch)
                .outerjoin(VersionMatch, VersionMatch.vuln_id == Vuln.id)
                .where(Vuln.target_id.in_(chunk),
                       Vuln.external_id.like(f"{PREFIX}%"))
                .execution_options(**holding.SEE))).all():
            ours[(v.target_id, v.external_id)] = (v, st)
        for vid, tid, title, eid, scanner in (await session.execute(
                select(Vuln.id, Vuln.target_id, Vuln.title, Vuln.external_id, Vuln.scanner)
                .where(Vuln.target_id.in_(chunk),
                       or_(Vuln.external_id.is_(None),
                           ~Vuln.external_id.like(f"{PREFIX}%")),
                       or_(Vuln.title.ilike("%cve-%"),
                           Vuln.external_id.ilike("%cve-%")))
                .order_by(Vuln.id)
                .execution_options(**holding.SEE))).all():
            await slicer.tick()
            for c in cves_named(title, eid):
                others.setdefault((tid, c), (vid, scanner))

    now = datetime.now(UTC)
    pending = 0
    for key, w in wants.items():
        await slicer.tick()
        tid, eid = key
        cve = w.cve["cve"].upper()
        cur = ours.get(key)
        cover = others.get((tid, cve))
        if cover is not None:
            if cur is not None and cur[0].status == "open" and cur[1] is not None:
                _close(cur[0], cur[1], f"covered by finding #{cover[0]}"
                       f" ({cover[1] or 'manual'}), which names {cve} on this host")
                out["closed"] += 1
                pending += 1
            out["covered"] += 1
            continue
        st = cur[1] if cur else None
        sev = cvss_severity(w.cve.get("cvss"), w.cve.get("severity"))
        title = f"{w.group['product']} {w.group['version']} — {cve}"[:1000]
        changed = False

        def _build(w=w, eid=eid, sev=sev, title=title, tid=tid, cve=cve) -> Vuln:
            return Vuln(target_id=tid, title=title, severity=sev, scanner_severity=sev,
                        status="open", port=w.port, protocol="tcp", external_id=eid,
                        scanner=SCANNER, poe_level="theoretical",
                        description=describe(w, exploits.get(cve, []),
                                             summaries.get(cve), None)[:8000],
                        remediation=remediation(w), remediation_source="scanner",
                        first_seen_at=now, last_seen_at=now)

        def _amend(v: Vuln, w=w, sev=sev, title=title, st=st, cve=cve) -> None:
            # Facts are refreshed; status (below), triage and an operator's
            # severity are not this function's to move.
            nonlocal changed
            body = describe(w, exploits.get(cve, []), summaries.get(cve), st)[:8000]
            for attr, val in (("title", title), ("description", body),
                              ("port", w.port), ("remediation", remediation(w))):
                if getattr(v, attr) != val:
                    setattr(v, attr, val)
                    changed = True
            before = v.scanner_severity
            if scanner_says(v, sev) or before != sev:
                changed = True
            # Only on a real change: an untouched re-run writes nothing,
            # which is what makes a pass over an unchanged estate free.
            if changed:
                v.last_seen_at = now

        if cur is not None:
            # Already loaded above: amend in place, no per-row lookup.
            v, created = cur[0], False
            _amend(v)
        else:
            v, created = await upsert_vuln(session, tid, eid, _build, _amend)
        if st is None:
            st = await session.get(VersionMatch, v.id)
        if st is None:
            st = VersionMatch(vuln_id=v.id, cve_id=cve)
            session.add(st)
        g, e = w.group, w.endpoint
        for attr, val in (("cve_id", cve), ("product_key", g["product_key"][:128]),
                          ("product", g["product"][:255]), ("version", g["version"][:64]),
                          ("endpoint", e.get("endpoint")),
                          ("confirm_target", e.get("confirm_target"))):
            if getattr(st, attr) != val:
                setattr(st, attr, val)
        if not created and v.status == "closed" and st.closed_reason:
            # This module closed it, and it matches again. One a person
            # closed (no `closed_reason`) stays closed.
            v.status = "open"
            st.closed_reason = None
            v.description = describe(w, exploits.get(cve, []), summaries.get(cve), st)[:8000]
            await record(session, tid, "vuln", f"{title}: matches again, reopened"[:400],
                         actor=SCANNER, source=f"vuln:{v.id}")
            out["reopened"] += 1
        elif created:
            out["created"] += 1
            await record(session, tid, "vuln",
                         f"{sev.upper()}: {title} (version match, not confirmed)"[:400],
                         actor=SCANNER, source=f"vuln:{v.id}")
        elif changed:
            out["updated"] += 1
        else:
            out["unchanged"] += 1
        pending += 1
        if pending >= BATCH:
            await session.commit()
            pending = 0

    # Gone: closed, with the reason. Never deleted -- "we matched this and
    # it no longer applies" is something a report should be able to say.
    for key, (v, st) in ours.items():
        await slicer.tick()
        if key in wants or v.status != "open" or st is None or st.adopted_by:
            continue
        now_v = observed.get((v.target_id, v.port, st.product_key))
        if now_v is None:
            why = (f"{st.product} {st.version} is no longer observed here with an "
                   f"exact version")
        elif now_v != st.version:
            why = f"the observed version is now {now_v} (was {st.version})"
        else:
            why = (f"{st.product} {st.version} can no longer be placed in "
                   f"{st.cve_id}'s affected range")
        _close(v, st, why)
        await record(session, v.target_id, "vuln",
                     f"{v.title}: no longer matches — {why}"[:400],
                     actor=SCANNER, source=f"vuln:{v.id}")
        out["closed"] += 1
        pending += 1
        if pending >= BATCH:
            await session.commit()
            pending = 0
    await session.commit()
    return out


# ------------------------------------------------------------ adoption
async def adopt(session: AsyncSession, target_id: int, title: str | None,
                eid: str | None, scanner: str | None, port: int | None,
                protocol: str | None) -> Vuln | None:
    """A scanner reports a CVE a version-match finding holds: take it over.

    Called by the import (`routers.scans._vuln`) before it creates a row.
    -> the adopted finding, re-keyed to the scanner's `external_id` so its
    next import amends it, or None when there is nothing to adopt.

    One row, not two: the scanner's claim is the stronger one, so the
    finding becomes the scanner's (its lifecycle, its sweeps), and the
    version evidence it carried goes to the host's timeline. A nuclei
    template that matched is proof strength `observed`. Triage and an
    operator's severity are untouched; the import's amend path runs next
    and applies its own rules to the rest.
    """
    cves = cves_named(title, eid)
    if not cves or not scanner or scanner == SCANNER:
        return None
    row = (await session.execute(
        select(Vuln, VersionMatch).join(VersionMatch, VersionMatch.vuln_id == Vuln.id)
        .where(Vuln.target_id == target_id, VersionMatch.cve_id.in_(sorted(cves)),
               VersionMatch.adopted_by.is_(None),
               Vuln.external_id.like(f"{PREFIX}%"))
        .order_by((Vuln.status != "open"), Vuln.id).limit(1)
        .execution_options(**holding.SEE))).first()
    if row is None:
        return None
    v, st = row
    before_title, before_desc = v.title, v.description
    if eid:
        v.external_id = eid[:128]
    if title:
        v.title = title[:1000]
    v.port, v.protocol = port, protocol
    v.scanner = scanner
    if scanner == "nuclei" and v.poe_level in ("none", "theoretical"):
        v.poe_level = "observed"
    if v.status == "closed" and st.closed_reason:
        v.status = "open"
    st.adopted_by = scanner[:64]
    st.closed_reason = None
    st.confirm_state = "matched"
    st.confirm_at = datetime.now(UTC)
    st.confirm_detail = f"{scanner} reported {st.cve_id}"
    await session.flush()
    await record(session, target_id, "vuln",
                 f"{before_title}: confirmed by {scanner}"[:400],
                 detail=("The version-match evidence this finding carried before "
                         f"{scanner} confirmed it:\n\n{before_desc or ''}")[:8000],
                 actor=scanner, source=f"vuln:{v.id}")
    return v


# -------------------------------------------------------- confirmation
async def queue_confirms(session: AsyncSession, project_id: int) -> dict:
    """Queue `nuclei_confirm` runs for open version-match findings. -> counts.

    Paced (`MAX_CONFIRM_TASKS` per pass, never past `CONFIRM_BACKLOG`
    waiting), deduped (an endpoint with a confirmation already in flight,
    from here or from `auto_nuclei`, is skipped; a finding asked recently
    is not asked again until `RECHECK_AFTER`), and gated like every
    standing order: the project's switch, its rules of engagement, a live
    fleet, and the scope gate for every endpoint.
    """
    from . import portargs, roe
    from .agent import missionctx
    from .automation import NUCLEI_PROFILES, _has_live_fleet, _import_as, cleared
    from .scopegate import index_for
    from .tasking import outstanding_subjects

    out = {"queued_tasks": 0, "queued_findings": 0, "no_template": 0, "refused": 0,
           "in_flight": 0}
    pr = await session.get(Project, project_id)
    if pr is None or not pr.auto_version_confirm or pr.status != "active":
        out["skipped"] = "auto_version_confirm is off"
        return out
    why = roe.refusal(pr, CONFIRM_KIND)
    if why:
        out["skipped"] = why
        return out
    if not await _has_live_fleet(session, project_id):
        out["skipped"] = "no live Ghost to run a confirmation"
        return out

    now = datetime.now(UTC)
    rows = (await session.execute(
        select(VersionMatch, Vuln.severity)
        .join(Vuln, Vuln.id == VersionMatch.vuln_id)
        .join(Target, Target.id == Vuln.target_id)
        .where(Target.project_id == project_id,  # holder only, as in _match
               Vuln.status == "open",
               VersionMatch.adopted_by.is_(None),
               VersionMatch.confirm_target.is_not(None),
               or_(VersionMatch.confirm_state.is_(None),
                   VersionMatch.confirm_state.in_(("no_template", "refused")),
                   (VersionMatch.confirm_state == "no_match")
                   & (VersionMatch.confirm_at < now - RECHECK_AFTER),
                   (VersionMatch.confirm_state == "untested")
                   & (VersionMatch.confirm_at < now - RETRY_UNTESTED)))
        .execution_options(**holding.SEE))).all()
    if not rows:
        return out

    indexed = int((await session.execute(
        select(func.count()).select_from(NucleiTemplateCve))).scalar_one())
    have: set[str] = set()
    if indexed:
        cves = sorted({st.cve_id for st, _ in rows})
        for i in range(0, len(cves), 1000):
            have |= set((await session.execute(select(NucleiTemplateCve.cve_id).where(
                NucleiTemplateCve.cve_id.in_(cves[i:i + 1000])))).scalars().all())

    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    groups: dict[str, list[VersionMatch]] = {}
    worst: dict[str, int] = {}
    for st, sev in rows:
        if indexed and st.cve_id not in have:
            if st.confirm_state != "no_template":
                st.confirm_state = "no_template"
                st.confirm_at = now
                st.confirm_detail = None
                v = await session.get(Vuln, st.vuln_id,
                                      execution_options=holding.SEE)
                if v is not None:
                    v.description = _replace_confirm(v.description, st)
            out["no_template"] += 1
            continue
        groups.setdefault(st.confirm_target, []).append(st)
        worst[st.confirm_target] = min(worst.get(st.confirm_target, 9), rank.get(sev, 4))

    idx = await index_for(session, project_id)
    in_flight = await outstanding_subjects(session, project_id, (CONFIRM_KIND,))
    waiting = int((await session.execute(
        select(func.count(AgentTask.id)).where(
            AgentTask.project_id == project_id, AgentTask.kind == CONFIRM_KIND,
            AgentTask.status == "queued"))).scalar_one())
    room = max(0, min(MAX_CONFIRM_TASKS, CONFIRM_BACKLOG - waiting))
    held = await missionctx.hold(session, project_id)
    for url in sorted(groups, key=lambda u: (worst[u], u)):
        sts = groups[url]
        if not cleared(idx, CONFIRM_KIND, url):
            for st in sts:
                if st.confirm_state != "refused":
                    st.confirm_state, st.confirm_at = "refused", now
                    st.confirm_detail = "the endpoint is outside the project's scope"
                    v = await session.get(Vuln, st.vuln_id,
                                      execution_options=holding.SEE)
                    if v is not None:
                        v.description = _replace_confirm(v.description, st)
            out["refused"] += len(sts)
            continue
        if held.blocks(CONFIRM_KIND, url):
            continue                    # until a person asks
        if (CONFIRM_KIND, url.lower()) in in_flight:
            out["in_flight"] += 1
            continue
        if room <= 0:
            break
        ids = sorted({st.cve_id for st in sts})[:MAX_CONFIRM_IDS]
        args = portargs.prepare(CONFIRM_KIND, {
            "targets": [url],
            "extra": NUCLEI_PROFILES[CONFIRM_KIND] + " -id " + ",".join(ids)})
        t = AgentTask(agent_id=None, project_id=project_id, requested_by=None,
                      kind=CONFIRM_KIND, args=json.dumps(args),
                      import_as=_import_as(CONFIRM_KIND), status="queued")
        session.add(t)
        await session.flush()
        for st in sts:
            if st.cve_id in ids:
                st.confirm_state, st.confirm_task_id = "queued", t.id
                st.confirm_at, st.confirm_detail = now, None
                v = await session.get(Vuln, st.vuln_id,
                                      execution_options=holding.SEE)
                if v is not None:
                    v.description = _replace_confirm(v.description, st)
                out["queued_findings"] += 1
        out["queued_tasks"] += 1
        room -= 1
    await session.commit()
    if out["queued_tasks"]:
        from .events import broker
        await broker.publish("agents", action="task", project=pr.code)
    return out


async def on_confirm_result(session: AsyncSession, task: AgentTask) -> int:
    """A `nuclei_confirm` task this module queued has finished. -> rows noted.

    Run after the result's import, so a template that matched has already
    adopted its finding (`adopt`, which marks it `matched`). What is left:

      done      ran, and no template matched -> `no_match`, recorded on the
                finding; nothing else about it changes.
      otherwise could not run -> `untested`; the finding is untouched and
                the confirmation is asked again after `RETRY_UNTESTED`.
    """
    sts = (await session.execute(select(VersionMatch).where(
        VersionMatch.confirm_task_id == task.id,
        VersionMatch.confirm_state == "queued"))).scalars().all()
    now = datetime.now(UTC)
    for st in sts:
        st.confirm_state = "no_match" if task.status == "done" else "untested"
        st.confirm_at = now
        v = await session.get(Vuln, st.vuln_id,
                                      execution_options=holding.SEE)
        if v is not None and not st.adopted_by:
            v.description = _replace_confirm(v.description, st)
    if sts:
        await session.commit()
    return len(sts)


# ---------------------------------------------------------------- worker
class Worker:
    """One loop: rematch changed projects, then queue their confirmations."""

    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self._wake = asyncio.Event()
        #: project id -> the exposure marker its last pass saw.
        self._seen: dict[int, object] = {}
        self.last: dict[int, dict] = {}

    def wake(self) -> None:
        """Rematch every project now (a feed just synced)."""
        self._seen.clear()
        self._wake.set()

    async def run_project(self, project_id: int, *, force: bool = False) -> dict:
        from . import softwareexposure as sx
        from . import vulnfeed

        async with SessionLocal() as s:
            feeds = await vulnfeed.status(s)
            mark = await sx._marker(s, project_id, feeds)
            prev = self._seen.get(project_id)
            fresh = (not force and prev is not None and prev.same(mark)
                     and not await sx._changed_since(s, project_id, prev.clock - sx._SKEW))
            await release(s)
            res: dict = {"matched": None}
            if not fresh:
                res["matched"] = await match_project(s, project_id)
                if not res["matched"].get("skipped"):
                    self._seen[project_id] = mark
            res["confirm"] = await queue_confirms(s, project_id)
            self.last[project_id] = res
            return res

    async def _cycle(self) -> None:
        async with SessionLocal() as s:
            pids = (await s.execute(select(Project.id).where(
                Project.status == "active").order_by(Project.id))).scalars().all()
        for pid in pids:
            try:
                res = await self.run_project(pid)
                m = res.get("matched") or {}
                if m.get("created") or m.get("closed") or m.get("reopened") \
                        or (res.get("confirm") or {}).get("queued_tasks"):
                    log.info("version match: project %s %s", pid, res)
            except asyncio.CancelledError:
                raise
            except Exception:                        # noqa: BLE001
                # One project's failure must not stop the others, and the
                # loop must outlive it: a dead background task is silent.
                log.exception("version match: project %s failed", pid)

    async def _loop(self) -> None:
        # After the readiness window: a restart answers requests first.
        await asyncio.sleep(120)
        while True:
            try:
                await self._cycle()
            except asyncio.CancelledError:
                raise
            except Exception:                        # noqa: BLE001
                log.exception("version match cycle failed")
            try:
                await asyncio.wait_for(self._wake.wait(), timeout=EVERY_S)
            except TimeoutError:
                pass
            finally:
                self._wake.clear()

    def start(self) -> None:
        if os.environ.get("ODDJOB_VERSION_MATCH", "1") == "0":
            return
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self.task is not None:
            self.task.cancel()
            try:
                await self.task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
            self.task = None


worker = Worker()
