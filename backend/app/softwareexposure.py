"""Known Software, ranked by what an operator should look at first.

The dossier catalog answers "what has been seen where". This answers the
question an operator actually opens the page with: which of these is
worth my next hour? One row per (product, version) across the project,
with every host that runs it, the CVEs whose NVD bounds contain that
version, whether CISA has seen them exploited, whether a public exploit
exists, and a nuclei confirmation run ready to queue.

Rules this keeps, because each was the thing that made the old view
useless or would make this one dangerous:

  * A CVE counts against a row only when a parsed version is inside the
    range NVD recorded (`softwarenorm.AFFECTED`). A product-wide CPE, a
    bound that cannot be compared, or a row with no version at all is
    listed for what it is and never scored as vulnerable.
  * Nothing here sends a packet. The CVE, KEV, EPSS and Exploit-DB data
    is the local corpus in app/vulnfeed.py; the confirmation task is a
    suggestion the operator (or agent) queues through the normal task
    route, where the scope gate and the rules of engagement apply.
  * An empty corpus is "could not determine", not "nothing found": the
    feed status rides along with every answer.
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
import weakref
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import String, cast, func, literal_column, or_, select
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.ext.asyncio import AsyncSession

from . import dossiercache, webobscache
from . import softwarenorm as norm
from .cooperate import Slicer
from .models import CveRecord, Exploit, KnownSoftware, Service, Target, WebAddress, WebAsset
from .software import (
    WEB_CHANGED,
    WEB_DETECTS,
    _dossier_sig,
    asset_observations,
    observations,
    service_observations,
)
from .targetshare import in_project

log = logging.getLogger(__name__)

#: How much each kind of observation is believed, for picking one per
#: (host, port, product). A researcher's established version beats a
#: scanner; nmap's probe beats a page's tech label; a JS library seen on
#: a page is the weakest claim about the host serving it.
SOURCE_RANK = {"established": 6, "manual": 5, "service": 4, "rule": 3, "nuclei": 3,
               "tech": 2, "asset": 1, "registered": 0}

#: Version-confidence labels, strongest first, and how much of a CVE
#: match's weight each carries into the score.
CONFIDENCE_WEIGHT = {"established": 1.0, "reported": 0.9, "family": 0.6,
                     "distro build": 0.6, "unknown": 0.0}

#: Most CVE ids on one nuclei command line; vulnfeed's own cap.
MAX_CONFIRM_IDS = 40
#: CVEs fetched per (vendor, product). Apache httpd has ~300 in NVD.
MAX_CVES_PER_PRODUCT = 3000

TIERS = ((70, "critical"), (45, "high"), (20, "medium"), (5, "low"), (0, "info"))

CAVEAT = ("Ranked from what this engagement has RECORDED and the local CVE corpus. A CVE "
          "counts only when the reported version is inside NVD's affected range; a patched "
          "or backported build reports the same version as a vulnerable one, so every "
          "match is a lead to confirm, not a finding.")


def tier(score: int) -> str:
    return next(name for floor, name in TIERS if score >= floor)


@dataclass
class _Seen:
    """The best observation for one (host, port, product)."""
    host: str
    port: int | None
    endpoint: str
    name: str
    product: norm.Product
    version: norm.Version
    rank: int
    confidence: str
    observed: object
    kind: str
    sources: list[str] = field(default_factory=list)
    versions_seen: set[str] = field(default_factory=set)
    service_name: str | None = None
    tunnel: str | None = None


def _confidence(kind: str, version: norm.Version) -> str:
    if not version.clean:
        return "unknown"
    if kind == "established":
        return "established"
    if version.distro:
        return "distro build"
    return "family" if version.kind == "family" else "reported"


def _better(a: _Seen, b: _Seen) -> bool:
    """Is `a` the better observation to keep than `b`?"""
    def when(x):
        return x.observed.timestamp() if hasattr(x.observed, "timestamp") else 0.0
    return (bool(a.version.clean), a.rank, when(a)) > (bool(b.version.clean), b.rank, when(b))


#: An exact report this much older than a major-only one is not current.
REFINES_WITHIN_DAYS = 30
#: What the matcher will file on (`versionmatch.SKIP_SOURCES`, and its
#: FILE_CONFIDENCE). Anything else must not replace a report it can file.
_UNFILED_SOURCES = ("asset", "registered")
_FILED_CONFIDENCE = ("established", "reported")


def _major_key(version: str) -> tuple:
    """"10,", "10.1.2" -> (10,); a train letter stays: "X15.2" -> ("x", 15)."""
    out: list = []
    for t in norm._release(version or ""):
        out.append(t)
        if isinstance(t, int):
            break
    return tuple(out)


def _refines(a: _Seen, b: _Seen) -> bool:
    """Is `a` the precise release behind `b`'s bare major, seen recently?"""
    fine, coarse = a.version.clean, b.version.clean
    if not fine or not coarse or norm.major_only(fine) or not norm.major_only(coarse):
        return False
    if a.kind in _UNFILED_SOURCES or a.confidence not in _FILED_CONFIDENCE:
        return False
    if b.confidence == "distro build":       # backports: upstream bounds lie
        return False
    if _major_key(fine) != _major_key(coarse) or norm._before_major(coarse, fine):
        return False
    if not (hasattr(a.observed, "timestamp") and hasattr(b.observed, "timestamp")):
        return True
    age = b.observed.timestamp() - a.observed.timestamp()
    return age <= REFINES_WITHIN_DAYS * 86400


async def _collect(session: AsyncSession, project_id: int, *, web_cache: bool = True):
    """-> ({(host, port, key): _Seen}, {(key, host, port): (sid, did)}).

    `web_cache` takes the web pass from `webobscache` -- the exchanges kept
    parsed, only what changed re-read (#555) -- rather than reading every
    detection-bearing exchange through `observations`. Same observations,
    same order, so the same answer; False is the full read, for the parity
    test that proves it.
    """
    seen: dict[tuple, _Seen] = {}
    exact: dict[tuple, dict[tuple, _Seen]] = {}

    def take(host, port, endpoint, name, version, kind, observed, source, *,
             cpes=None, banner=None, rank=None, service_name=None, tunnel=None,
             kind_hint=None, n=None):
        if n is None:
            n = norm.normalize(name, version, cpes, banner, kind_hint)
        if not host:
            host = endpoint
        key = (host, port, n.product.key)
        cand = _Seen(host=host, port=port, endpoint=endpoint, name=name, product=n.product,
                     version=n.version, rank=SOURCE_RANK[kind] if rank is None else rank,
                     confidence=_confidence(kind, n.version), observed=observed, kind=kind,
                     service_name=service_name, tunnel=tunnel)
        old = seen.get(key)
        if old is None:
            seen[key] = cand
            old = cand
        elif _better(cand, old):
            cand.sources, cand.versions_seen = old.sources, old.versions_seen
            seen[key] = cand
            old = cand
        old.sources.append(source)
        fine = n.version.clean
        if fine:
            old.versions_seen.add(fine)
        if (fine and not norm.major_only(fine) and kind not in _UNFILED_SOURCES
                and cand.confidence in _FILED_CONFIDENCE
                and not norm._before_major("".join(map(str, _major_key(fine))), fine)):
            # Which of these is current depends on the bare major that wins,
            # known at the end. The newest per rank is enough for that, so
            # memory follows the releases rather than the captures. Undated
            # ones are kept apart: age never rules them out.
            major = _major_key(fine)
            slot = (cand.rank, hasattr(cand.observed, "timestamp"))
            held = exact.setdefault((key, major), {})
            if slot not in held or _better(cand, held[slot]):
                held[slot] = cand

    def take_obs(o):
        kind = "manual" if o.kind == "service" and o.method == "manual" else o.kind
        take(o.host, o.port, o.endpoint, o.name, o.version, kind, o.observed, o.source,
             cpes=o.cpes, banner=o.banner, service_name=o.service_name, tunnel=o.tunnel,
             kind_hint="family" if "release family" in (o.detail or "") else None)

    if not web_cache:
        async for o in observations(session, project_id):
            take_obs(o)
    else:
        # The three passes of `observations`, in its order -- services, web,
        # assets -- with the middle one from the cache. Order matters: on a
        # tie `take` keeps the first observation it saw.
        async for o in service_observations(session, project_id):
            take_obs(o)
        slicer = Slicer()
        for r in await webobscache.rows(session, project_id):
            await slicer.tick()
            # A held exchange is an atom tuple (`webobscache.R_*`, its
            # observations `O_*`), so the collector need not trace it (#565).
            _stamp, _target, url, host, port, observed, obs = r
            for w in obs:
                name, kind, source, _version, _hint = w
                # A web observation's kind is never "service", its cpes are
                # [] and it has no banner, service name or tunnel; `n` is
                # `normalize` of exactly what `take` would pass it.
                take(host, port, url, name, None, kind, observed, source,
                     n=webobscache.norm_of(w))
        async for o in asset_observations(session, project_id):
            take_obs(o)

    # Dossiers: a researcher's established version outranks every
    # scanner, and a hand-registered row says the product is there even
    # when nothing reported a version. Also how rows link back to Intel.
    # Keyed by normalised product and place, not by label: the dossier
    # "Apache HTTP Server" and the nmap row "Apache httpd" on the same
    # port are one deployment.
    links: dict[tuple, tuple[int, str]] = {}
    # Each dossier's placed deployments come from the #540 parse cache --
    # parsed (and `url_host_port`-ed) once per revision in a worker thread,
    # so a rebuild re-parses only what changed (#545). This loop only
    # normalises and merges, and ticks per DEPLOYMENT: one dossier can hold
    # thousands, and production stalled 5-6.5 s in this loop when it ticked
    # per dossier and parsed inline.
    listed = (await session.execute(select(
        KnownSoftware.id, KnownSoftware.revision, KnownSoftware.updated_at).where(
        KnownSoftware.project_id == project_id).order_by(KnownSoftware.id))).all()
    parsed = await dossiercache.summaries(session, [tuple(r) for r in listed])
    slicer = Slicer()
    for rid, _rev, _upd in listed:
        summary = parsed.get(rid)
        if summary is None:
            continue  # deleted between the listing and the read
        name = summary.catalog["name"]
        pkey = norm.identify(name).key
        for d in summary.placed:
            await slicer.tick()
            links.setdefault((pkey, d.host or d.endpoint, d.port), (rid, d.deployment_id))
            if d.established:
                take(d.host, d.port, d.endpoint, name, d.version,
                     "established", d.assessed_at, f"Known Software {rid} assessment",
                     kind_hint=d.established)
            else:
                take(d.host, d.port, d.endpoint, name, None, "registered", d.assessed_at,
                     f"Known Software {rid}")
    refining = Slicer()
    for key, coarse in list(seen.items()):
        await refining.tick()
        major = coarse.version.clean
        if not major or not norm.major_only(major):
            continue
        usable = [c for c in exact.get((key, _major_key(major)), {}).values()
                  if _refines(c, coarse)]
        if usable:
            fine = usable[0]
            for other in usable[1:]:
                if _better(other, fine):
                    fine = other
            fine.sources, fine.versions_seen = coarse.sources, coarse.versions_seen
            seen[key] = fine
    return seen, links


async def _cves_for(session: AsyncSession, product: norm.Product) -> list[CveRecord]:
    """Every CVE whose product index names one of this product's CPEs."""
    likes = [CveRecord.products.like(f"%{v} {p}%".replace("_", " ").lower())
             for v, p in product.cpe]
    if not likes:
        return []
    return list((await session.execute(
        select(CveRecord).where(CveRecord.products.is_not(None), or_(*likes))
        .limit(MAX_CVES_PER_PRODUCT))).scalars().all())


def verdict(cve: CveRecord, product: norm.Product, version: str) -> str | None:
    """How one CVE relates to one product+version; None = not about it."""
    if cve.cpe_ranges is not None:
        try:
            entries = json.loads(cve.cpe_ranges)
        except ValueError:
            entries = None
        if isinstance(entries, list):
            return norm.strongest(norm.entry_verdict(e, product.cpe, version)
                                  for e in entries if isinstance(e, dict))
    try:
        cpes = json.loads(cve.cpes) if cve.cpes else []
    except ValueError:
        cpes = []
    return norm.strongest(norm.legacy_verdict(str(c), product.cpe, version) for c in cpes)


def matched_by(cve: CveRecord, product: norm.Product, version: str) -> str | None:
    """The CPE / range that put `version` inside `cve`, in words; None if none.

    The same test `verdict` makes, kept apart so the ranking's hot loop
    does not pay for the wording: only an AFFECTED row asks. A finding
    filed from a match (app/versionmatch.py) quotes this, because "NVD
    says so" is not something a reader can check and "cpe:...:http_server
    from 2.4.0 up to (excluding) 2.4.50" is.
    """
    if cve.cpe_ranges is not None:
        try:
            entries = json.loads(cve.cpe_ranges)
        except ValueError:
            entries = None
        if isinstance(entries, list):
            for e in entries:
                if (isinstance(e, dict)
                        and norm.entry_verdict(e, product.cpe, version) == norm.AFFECTED):
                    words = {"si": "from {} (including)", "se": "after {}",
                             "ei": "up to {} (including)", "ee": "up to {} (excluding)"}
                    bounds = [words[k].format(e[k]) for k in ("si", "se", "ei", "ee")
                              if e.get(k)]
                    return str(e.get("c") or "") + (" " + ", ".join(bounds) if bounds else "")
    try:
        cpes = json.loads(cve.cpes) if cve.cpes else []
    except ValueError:
        cpes = []
    for c in cpes:
        if norm.legacy_verdict(str(c), product.cpe, version) == norm.AFFECTED:
            return str(c)
    return None


def _cve_out(c: CveRecord, v: str) -> dict:
    return {"cve": c.id, "verdict": v, "cvss": c.cvss_score, "severity": c.severity,
            "kev": c.kev, "kev_added": c.kev_added.date().isoformat() if c.kev_added else None,
            "epss": c.epss, "summary": (c.summary or "")[:240],
            "ranges_recorded": c.cpe_ranges is not None}


def _triage(rows: list[dict]) -> list[dict]:
    """KEV, then EPSS, then CVSS -- vulnfeed.triage_order's rule, on this shape."""
    return sorted(rows, key=lambda c: (0 if c["kev"] else 1, -(c["epss"] or 0.0),
                                       -(c["cvss"] or 0.0), c["cve"]))


def score(group: dict) -> tuple[int, list[str]]:
    """0-100 and the reasons, in words. Pure, so ordering is testable.

    Weights: KEV +40; CVSS x3 (max 30); public exploit +15; EPSS x10;
    each scaled by version confidence. An affected-less row with an
    indeterminate bound gets +5 ("look at this"); spread across hosts
    adds up to +5; a client-side library counts half.
    """
    reasons: list[str] = []
    affected = group["affected"]
    w = CONFIDENCE_WEIGHT.get(group["version_confidence"], 0.0)
    s = 0.0
    if affected:
        kev = [c for c in affected if c["kev"]]
        top = max((c["cvss"] or 0.0) for c in affected)
        epss = max((c["epss"] or 0.0) for c in affected)
        if kev:
            s += 40 * w
            reasons.append(f"{len(kev)} CISA KEV CVE(s) in range: "
                           + ", ".join(c["cve"] for c in kev[:3]))
        s += 3 * top * w
        reasons.append(f"{len(affected)} CVE(s) whose NVD range contains "
                       f"{group['version']} (max CVSS {top:g})")
        if group["exploits"]:
            s += 15 * w
            reasons.append(f"{len(group['exploits'])} public exploit(s) in Exploit-DB")
        if epss:
            s += 10 * epss * w
            reasons.append(f"EPSS up to {epss:.2f}")
        if group["version_confidence"] != "reported":
            reasons.append(f"version confidence: {group['version_confidence']}")
    elif group["indeterminate"]:
        s += 5
        reasons.append(f"{len(group['indeterminate'])} CVE range(s) could not be compared "
                       f"with {group['version']}; check by hand")
    elif not group["version"]:
        reasons.append("version unknown: CVEs cannot be matched until one is established")
    hosts = len(group["hosts"])
    if s and hosts > 1:
        s += min(5, hosts - 1)
        reasons.append(f"on {hosts} hosts")
    if group["category"] == "library":
        s *= 0.5
        if s:
            reasons.append("client-side library: weighted at half")
    return min(100, round(s)), reasons


def confirm_target(e: _Seen) -> str:
    """What to hand nuclei for one endpoint: a URL for web, else host:port."""
    if "://" in e.endpoint:
        return e.endpoint.split("?", 1)[0]
    if e.port is None:
        return e.host
    web = (e.service_name or "").startswith("http") or e.port in (80, 443, 8080, 8443)
    if web:
        tls = e.tunnel == "ssl" or e.port in (443, 8443) or "https" in (e.service_name or "")
        return f"{'https' if tls else 'http'}://{e.host}:{e.port}"
    return f"{e.host}:{e.port}"


async def _rank(session: AsyncSession, project_id: int, *,
                web_cache: bool = True) -> list[dict]:
    """Every group in the project, ranked, BEFORE any caller's filter.

    The expensive half of `exposure`: the observations pass (every
    detection-bearing exchange -- kept parsed by `webobscache`, so only
    those changed since the last pass are read, #555) and one corpus read
    per product. What comes back is cached by
    `_base` and shared between callers, so nothing downstream may mutate
    it -- `exposure` only selects from it.
    """
    slicer = Slicer()
    seen, links = await _collect(session, project_id, web_cache=web_cache)
    groups: dict[tuple[str, str], dict] = {}
    for e in seen.values():
        await slicer.tick()
        # A hand-registered row with no version adds nothing a scanner's
        # row for the same endpoint has not already said.
        gkey = (e.product.key, e.version.clean)
        g = groups.get(gkey)
        if g is None:
            g = groups[gkey] = {
                "key": f"{e.product.key}@{e.version.clean or '?'}",
                "product": e.product.display, "product_key": e.product.key,
                "vendor": e.product.vendor, "category": e.product.category,
                "identity": e.product.basis,
                "cpe": [f"cpe:2.3:a:{v}:{p}" for v, p in e.product.cpe],
                "version": e.version.clean, "version_kind": e.version.kind,
                "version_confidence": e.confidence,
                "hosts": [], "endpoints": [], "_seen": [],
            }
        # The group's confidence is its weakest endpoint's: a score must
        # not borrow certainty from one host for another.
        order = list(CONFIDENCE_WEIGHT)
        if order.index(e.confidence) > order.index(g["version_confidence"]):
            g["version_confidence"] = e.confidence
        if e.host not in g["hosts"]:
            g["hosts"].append(e.host)
        link = links.get((e.product.key, e.host, e.port))
        g["_seen"].append(e)
        g["endpoints"].append({
            "host": e.host, "port": e.port, "endpoint": e.endpoint, "label": e.name,
            "version_raw": e.version.raw, "distro": e.version.distro,
            "confidence": e.confidence, "best_source": e.kind,
            # Tuples, not lists: this dict is held in the ranking cache for
            # every endpoint of the project, and a tuple of strings is one
            # object the garbage collector stops tracking, where a list is
            # traced in every full collection for as long as it is held
            # (#565). Served as JSON arrays all the same.
            "sources": tuple(sorted(set(e.sources))[:10]),
            "conflicting_versions": tuple(sorted(e.versions_seen - {e.version.clean})),
            "observed_at": e.observed.isoformat() if hasattr(e.observed, "isoformat") else None,
            "software_id": link[0] if link else None,
            "deployment_id": link[1] if link else None,
            # What a nuclei confirmation would be pointed at for THIS
            # endpoint; the group's `confirm` is the union of these.
            "confirm_target": confirm_target(e),
        })

    # One corpus read per product, not per row: an estate runs the same
    # nginx in four versions on four hundred hosts.
    corpus: dict[str, list[CveRecord]] = {}
    for g in groups.values():
        await slicer.tick()
        e0 = g["_seen"][0]
        if e0.product.key not in corpus:
            corpus[e0.product.key] = await _cves_for(session, e0.product)

    exploit_cache: dict[str, list[dict]] = {}
    items = []
    for g in groups.values():
        await slicer.tick()
        prod = g["_seen"][0].product
        g["noise"] = not g["version"] and (not prod.cpe or prod.category == "library")
        affected, indeterminate, product_level = [], [], 0
        for c in corpus.get(prod.key, []):
            # Per CVE: a product with a large corpus across many versions
            # is thousands of range checks in one group (#545).
            await slicer.tick()
            v = verdict(c, prod, g["version"])
            if v == norm.AFFECTED:
                out = _cve_out(c, v)
                out["matched"] = matched_by(c, prod, g["version"])
                affected.append(out)
            elif v == norm.INDETERMINATE:
                indeterminate.append(_cve_out(c, v))
            elif v in (norm.ANY_VERSION, norm.RANGE_UNKNOWN):
                product_level += 1
        affected = _triage(affected)
        g["affected"] = affected
        g["indeterminate"] = _triage(indeterminate)[:25]
        g["product_level_cves"] = product_level
        g["ranges_missing"] = sum(1 for c in corpus.get(prod.key, []) if c.cpe_ranges is None)
        ids = [c["cve"] for c in affected[:MAX_CONFIRM_IDS]]
        exploits: list[dict] = []
        if ids:
            ck = ",".join(ids)
            if ck not in exploit_cache:
                rows = (await session.execute(select(Exploit).where(
                    or_(*[Exploit.cves.like(f"%{i}%") for i in ids])).limit(50))).scalars()
                # LIKE is a substring test (CVE-2021-4177 is inside
                # CVE-2021-41773); the exact list decides.
                found = []
                for x in rows:
                    named = {c.strip() for c in (x.cves or "").split(",")}
                    hit = [i for i in ids if i in named]
                    if hit:
                        found.append({"edb_id": x.id, "title": x.title, "type": x.type,
                                      "verified": x.verified, "cves": hit})
                exploit_cache[ck] = found
            exploits = exploit_cache[ck]
        g["exploits"] = exploits
        with_exploit = {i for x in exploits for i in x["cves"]}
        for c in affected:
            c["exploit"] = c["cve"] in with_exploit
        g["kev"] = any(c["kev"] for c in affected)
        g["max_cvss"] = max((c["cvss"] or 0.0 for c in affected), default=None)
        g["priority"], g["reasons"] = score(g)
        g["tier"] = tier(g["priority"])
        room = max(0, MAX_CONFIRM_IDS - len(ids))
        confirm_ids = ids + [c["cve"] for c in g["indeterminate"]][:room]
        g["confirm"] = None
        if confirm_ids:
            targets = sorted({confirm_target(e) for e in g["_seen"]})
            g["confirm"] = {
                "kind": "nuclei_confirm",
                "args": {"targets": targets,
                         "extra": "-etags authenticated -id " + ",".join(sorted(confirm_ids))},
                "note": "Runs only the nuclei templates named by these CVE ids against these "
                        "endpoints; ids without a template are skipped by nuclei. Queue "
                        "through the task route so scope and rules of engagement apply.",
            }
        g["affected"] = affected[:50]
        g["affected_total"] = len(affected)
        # Every AFFECTED CVE, not the first fifty: app/versionmatch.py files
        # a finding per CVE and closes one that "no longer matches", and a
        # CVE pushed past the display cut by a new KEV entry has not
        # stopped matching. Underscored, so `exposure` never serves it.
        g["_affected_all"] = affected
        del g["_seen"]
        g["hosts"].sort()
        g["endpoints"].sort(key=lambda x: (x["host"], x["port"] or 0))
        items.append(g)
    items.sort(key=lambda g: (-g["priority"], not g["kev"], -(g["max_cvss"] or 0),
                              -len(g["hosts"]), g["product"].casefold(), g["version"]))
    return items


# ------------------------------------------------------------------ cache
#
# Issue #538: every page view, filter change and MCP call re-ran `_rank`
# over the whole project -- on a large engagement ~146k exchanges read and
# parsed per request, ~0.7 s mean and 35 s worst inside Postgres alone.
# The ranked base does not depend on the caller's filters, so it is built
# once per project and every read filters the same list.
#
# **When an entry is reused, and the staleness bound.** An entry is served
# only while ALL of these hold; otherwise the next read rebuilds it:
#
#   * it is younger than `CACHE_TTL_S` -- the hard bound. Whatever the
#     checks below cannot see (a row deleted outright, a write that
#     bypassed the ORM's `updated_at`, a transaction that stamped a row
#     more than `_SKEW` before the entry's clock and committed after its
#     read, an exchange that LOST its detection) is visible within it;
#   * the project's targets -- id and host of every member, held or
#     shared in -- are the same set (a share added or removed, a target
#     merged, deleted or renamed);
#   * the count and latest `updated_at` of its services carrying a
#     product are the same (a product or version recorded or changed, a
#     service deleted);
#   * its dossiers are the same (id, revision) set (an edit, a delete, a
#     new product: exactly `software._dossier_sig`);
#   * each feed's last successful sync is the same (a corpus refresh can
#     change any verdict);
#   * no detection-bearing exchange (`software.WEB_DETECTS`) and no named
#     web asset in the project has changed since the entry's clock less
#     `_SKEW` -- `WEB_CHANGED` is the #520 expression, so a fingerprint
#     label written without moving `updated_at` counts, and the probe is a
#     range read of `ix_web_addresses_changed` bounded by the writes of
#     the last `CACHE_TTL_S`, never by the size of the project.
#
# The entry's clock is the database's, taken BEFORE the full pass, so a
# write landing during the pass makes the next read rebuild rather than
# be missed. Every check is conservative: a false "changed" costs one
# rebuild, never a stale answer.
#
# **Stale while revalidating (#545).** With Ghosts scanning, the web
# probe above saw a changed detection-bearing row on nearly every read,
# so the "cached" endpoint ran a full pass every request or two and the
# pass stalled the loop. The checks therefore come in two kinds:
#
#   * OPERATOR changes -- the target set, the dossiers, a feed sync, or
#     an entry past `CACHE_TTL_S` -- are rebuilt inline, as before, and
#     are seen on the very next read;
#   * SCANNER changes -- services with a product, detection-bearing
#     exchanges, named web assets: what Ghosts write continuously -- do
#     NOT block the read. It is served the previous ranking at once,
#     marked `stale: true`, and ONE background rebuild is started if the
#     entry's pass began at least `REBUILD_INTERVAL_S` ago (single flight
#     per project, under the same lock as an inline rebuild). So a stream
#     of writes costs at most one full pass per project per interval.
#
# The staleness bound is therefore: a scanner change is reflected within
# `REBUILD_INTERVAL_S` plus one rebuild's duration of the entry's pass
# starting; and no answer is ever served from a pass older than
# `CACHE_TTL_S` (`max_staleness_s`), because past it the read rebuilds
# inline whatever kind of change it is. The first build for a project is
# always inline. `computed_at` is the served pass's own database clock,
# so it says honestly how old a stale answer is.
#
# **Concurrency.** Misses for one project are serialised by a per-project
# lock; a request that waited while another rebuilt takes that result
# (single flight), so a burst of UI and agent reads runs ONE full pass.
# What a waiter gets is at most one pass's duration older than its
# request. The full pass stays time-sliced, as `observations` is.
#
# **Memory.** In-process, which is right for the single uvicorn worker
# this runs as (a second worker would keep its own copy, still correct).
# At most `CACHE_PROJECTS` projects are held, least recently read evicted
# first; an entry is one project's ranked list, the same size as the
# response the endpoint already builds at limit=5000.

#: The hard staleness bound, in seconds. See above.
CACHE_TTL_S = 120.0
#: The least time between two background rebuilds of one project, measured
#: from the start of the pass that built the entry. See above.
REBUILD_INTERVAL_S = 60.0
#: Projects whose ranked base is held at once.
CACHE_PROJECTS = 8
#: Row timestamps are the app's clock (`utcnow()` at flush) and the entry's
#: is the database's: the change probe reaches back this far to cover skew
#: between the two and the moment between stamping a row and committing it.
_SKEW = timedelta(seconds=5)


@dataclass(frozen=True)
class _Marker:
    """What the cheap checks saw. `clock` is not compared: it is the floor."""
    clock: datetime
    targets: tuple
    services: tuple
    dossiers: frozenset
    feeds: tuple

    def same(self, other: _Marker) -> bool:
        return self.same_operator(other) and self.services == other.services

    def same_operator(self, other: _Marker) -> bool:
        """Equal in everything but what scanners write (services). A
        difference here is rebuilt inline; see "Stale while revalidating"."""
        return (self.targets, self.dossiers, self.feeds) == (
            other.targets, other.dossiers, other.feeds)


@dataclass
class _Base:
    marker: _Marker
    items: list[dict]
    #: monotonic: when the entry stops being servable, and when it was built.
    expires: float
    built: float
    #: monotonic: when the pass that built it began (the rebuild interval
    #: and the TTL are measured from here).
    started: float = 0.0


_cache: OrderedDict[int, _Base] = OrderedDict()
#: Per event loop, so a lock is never awaited from a loop it is not bound to
#: (the test harness runs several loops in one process).
_locks: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
#: Full passes run, for tests and for anyone measuring the hit rate.
computes = 0
#: Background rebuilds in flight, by event loop then project: single flight,
#: and a strong reference so a running task is not garbage-collected.
_refreshing: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()
#: monotonic time of the last background rebuild STARTED per project, so a
#: failing rebuild is retried once per interval, not on every read.
_attempted: dict[int, float] = {}
#: Where a background rebuild gets its own session (the request's is closed
#: by the time it runs). None = the app's `db.SessionLocal`; tests set theirs.
session_factory = None


def forget_exposure(project_id: int | None = None) -> None:
    """Drop one project's cached ranking (or all) and its parsed exchanges
    (`webobscache`); the next read rebuilds from nothing."""
    webobscache.forget(project_id)
    if project_id is None:
        _cache.clear()
        _attempted.clear()
    else:
        _cache.pop(project_id, None)
        _attempted.pop(project_id, None)


async def settle() -> None:
    """Wait for this loop's background rebuilds to finish (tests, shutdown)."""
    tasks = list((_refreshing.get(asyncio.get_running_loop()) or {}).values())
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


def _lock(project_id: int) -> asyncio.Lock:
    per_loop = _locks.setdefault(asyncio.get_running_loop(), {})
    lock = per_loop.get(project_id)
    if lock is None:
        lock = per_loop[project_id] = asyncio.Lock()
    return lock


async def _marker(session: AsyncSession, project_id: int, feeds: dict) -> _Marker:
    member = (Target.id, Target.host)
    targets = select(
        func.count(),
        func.md5(func.string_agg(cast(member[0], String) + ":" + member[1],
                                 aggregate_order_by(literal_column("','"), member[0]))),
    ).where(in_project(project_id)).subquery()
    services = select(func.count(), func.max(Service.updated_at)).join(Target).where(
        in_project(project_id), Service.product.is_not(None)).subquery()
    row = (await session.execute(select(
        func.statement_timestamp(), *targets.c, *services.c))).one()
    sig = await _dossier_sig(session, project_id)
    synced = tuple(sorted((k, str((v or {}).get("synced")))
                          for k, v in (feeds.get("feeds") or {}).items()))
    return _Marker(clock=row[0], targets=(row[1], row[2]), services=(row[3], row[4]),
                   dossiers=sig, feeds=synced)


async def _changed_since(session: AsyncSession, project_id: int, since: datetime) -> bool:
    """Has any exchange or asset `observations` reads changed after `since`?"""
    web = select(WebAddress.id).join(Target, Target.id == WebAddress.target_id).where(
        WEB_CHANGED > since, WEB_DETECTS, in_project(project_id)).limit(1)  # noqa: SIM300
    asset = select(WebAsset.id).where(
        WebAsset.project_id == project_id, WebAsset.name.is_not(None),
        WebAsset.updated_at > since).limit(1)
    web_hit, asset_hit = (await session.execute(select(web.exists(), asset.exists()))).one()
    return bool(web_hit or asset_hit)


async def _build(session: AsyncSession, project_id: int, mark: _Marker) -> _Base:
    """Run the full pass and store it. Caller holds `_lock(project_id)`."""
    global computes
    computes += 1
    started = time.monotonic()
    items = await _rank(session, project_id)
    now = time.monotonic()
    # `mark` was taken before the pass: its clock is the conservative floor.
    ent = _Base(marker=mark, items=items, expires=started + CACHE_TTL_S, built=now,
                started=started)
    _cache[project_id] = ent
    _cache.move_to_end(project_id)
    while len(_cache) > CACHE_PROJECTS:
        _cache.popitem(last=False)
    return ent


async def _refresh(project_id: int) -> None:
    """The background rebuild: its own session, the same lock as inline."""
    from . import vulnfeed
    factory = session_factory
    if factory is None:
        from .db import SessionLocal as factory
    try:
        async with _lock(project_id), factory() as session:
            feeds = await vulnfeed.status(session)
            await _build(session, project_id, await _marker(session, project_id, feeds))
    except Exception:  # noqa: BLE001 -- a failed refresh leaves the old entry; next interval retries
        log.exception("background exposure rebuild for project %s failed", project_id)
    finally:
        tasks = _refreshing.get(asyncio.get_running_loop()) or {}
        if tasks.get(project_id) is asyncio.current_task():
            del tasks[project_id]


def _revalidate(project_id: int, ent: _Base) -> None:
    """Start one background rebuild if none is running and the interval allows."""
    now = time.monotonic()
    tasks = _refreshing.setdefault(asyncio.get_running_loop(), {})
    if project_id in tasks:
        return
    if now - max(ent.started, _attempted.get(project_id, 0.0)) < REBUILD_INTERVAL_S:
        return
    _attempted[project_id] = now
    tasks[project_id] = asyncio.get_running_loop().create_task(_refresh(project_id))


async def _base(session: AsyncSession, project_id: int,
                feeds: dict, *, fresh: bool = False) -> tuple[_Base, bool, bool]:
    """-> (the project's ranked base, served from cache?, known stale?).

    `fresh=True` never serves a ranking known to be stale: where a read
    would get the held one and a background refresh (#545), the caller
    waits for an inline -- sliced -- rebuild instead. That is for a
    background job that ACTS on the ranking (version-match files and
    closes findings from it, #543), which must not do so from a pass it
    knows is out of date, and cannot simply skip a stale read either: on
    a project whose scanners write continuously every read is stale, and
    it would never run. A request path keeps the default.
    """
    arrived = time.monotonic()
    mark = await _marker(session, project_id, feeds)
    ent = _cache.get(project_id)
    if ent is not None and arrived < ent.expires and ent.marker.same_operator(mark):
        # Only scanner-written state can differ from here on: serve what is
        # held, and if it is out of date say so and refresh it behind us.
        if (ent.marker.services == mark.services
                and not await _changed_since(session, project_id, ent.marker.clock - _SKEW)):
            _cache.move_to_end(project_id)
            return ent, True, False
        if not fresh:
            _cache.move_to_end(project_id)
            _revalidate(project_id, ent)
            return ent, True, True
        # fresh: fall through and rebuild under the lock like a miss.
    async with _lock(project_id):
        ent = _cache.get(project_id)
        if ent is not None and ent.built >= arrived:
            # Rebuilt by a concurrent request (or a background refresh)
            # while this one waited.
            _cache.move_to_end(project_id)
            return ent, True, False
        return await _build(session, project_id, mark), False, False


async def exposure(session: AsyncSession, project_id: int, *,
                   include_noise: bool = False, min_priority: int = 0,
                   search: str = "") -> dict:
    """The project's software, grouped by product+version and ranked.

    The ranking is cached per project (see the block above `_Marker`):
    `computed_at` is the database time the served ranking was read at, and
    it is never more than `CACHE_TTL_S` (`max_staleness_s`) old. Operator
    changes are seen on the very next read; scanner writes are served
    stale (`stale: true`) while one background rebuild per
    `REBUILD_INTERVAL_S` catches up (#545). The filters --
    `search`, `include_noise`, `min_priority` -- select from it, so they
    cost nothing to change.
    """
    from . import vulnfeed

    feeds = await vulnfeed.status(session)
    base, hit, stale = await _base(session, project_id, feeds)
    items = []
    hidden = 0
    for g in base.items:
        if search and search.casefold() not in (g["product"] + " " + g["version"] + " "
                                                + " ".join(g["hosts"])).casefold():
            continue
        if g["noise"] and not include_noise:
            hidden += 1
            continue
        if g["priority"] < min_priority:
            continue
        # The cached group minus its private fields (`_affected_all`), as
        # a shallow copy: the cache entry is shared and must not be edited.
        items.append({k: v for k, v in g.items() if not k.startswith("_")})
    return {"items": items, "total": len(items), "hidden_noise": hidden,
            "feeds": feeds, "caveat": CAVEAT,
            "computed_at": base.marker.clock.isoformat(), "cached": hit, "stale": stale,
            "max_staleness_s": CACHE_TTL_S, "rebuild_interval_s": REBUILD_INTERVAL_S,
            # The web pass's cache against its budget (#563): `over_budget`
            # means this project's exchanges are read in full every rebuild.
            "web_cache": webobscache.stats(project_id),
            "summary": {
                "groups": len(items),
                "with_affected_cves": sum(1 for g in items if g["affected_total"]),
                "kev": sum(1 for g in items if g["kev"]),
                "version_unknown": sum(1 for g in items if not g["version"]),
                "ranges_missing": any(g["ranges_missing"] for g in items),
            }}
