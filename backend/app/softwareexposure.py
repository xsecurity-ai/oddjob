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

import json
from dataclasses import dataclass, field

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import softwarenorm as norm
from .models import CveRecord, Exploit, KnownSoftware
from .software import Dossier, current_interpretation, observations, url_host_port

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


async def _collect(session: AsyncSession, project_id: int):
    """-> ({(host, port, key): _Seen}, {(key, host, port): (sid, did)})."""
    seen: dict[tuple, _Seen] = {}

    def take(host, port, endpoint, name, version, kind, observed, source, *,
             cpes=None, banner=None, rank=None, service_name=None, tunnel=None,
             kind_hint=None):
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
        if n.version.clean:
            old.versions_seen.add(n.version.clean)

    async for o in observations(session, project_id):
        kind = "manual" if o.kind == "service" and o.method == "manual" else o.kind
        take(o.host, o.port, o.endpoint, o.name, o.version, kind, o.observed, o.source,
             cpes=o.cpes, banner=o.banner, service_name=o.service_name, tunnel=o.tunnel,
             kind_hint="family" if "release family" in (o.detail or "") else None)

    # Dossiers: a researcher's established version outranks every
    # scanner, and a hand-registered row says the product is there even
    # when nothing reported a version. Also how rows link back to Intel.
    # Keyed by normalised product and place, not by label: the dossier
    # "Apache HTTP Server" and the nmap row "Apache httpd" on the same
    # port are one deployment.
    links: dict[tuple, tuple[int, str]] = {}
    for row in (await session.scalars(select(KnownSoftware).where(
            KnownSoftware.project_id == project_id))).all():
        doc = Dossier.model_validate_json(row.document)
        pkey = norm.identify(doc.name).key
        for d in doc.deployments:
            host, port = url_host_port(d.endpoint)
            links.setdefault((pkey, host or d.endpoint, port), (row.id, d.id))
            interp = current_interpretation(d.intelligence)
            if interp and interp.knowledge.kind in ("exact", "family"):
                take(host, port, d.endpoint, doc.name, interp.knowledge.values[0],
                     "established", d.assessed_at, f"Known Software {row.id} assessment",
                     kind_hint=interp.knowledge.kind)
            else:
                take(host, port, d.endpoint, doc.name, None, "registered", d.assessed_at,
                     f"Known Software {row.id}")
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


async def exposure(session: AsyncSession, project_id: int, *,
                   include_noise: bool = False, min_priority: int = 0,
                   search: str = "") -> dict:
    """The project's software, grouped by product+version and ranked."""
    from . import vulnfeed

    seen, links = await _collect(session, project_id)
    groups: dict[tuple[str, str], dict] = {}
    for e in seen.values():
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
            "sources": sorted(set(e.sources))[:10],
            "conflicting_versions": sorted(e.versions_seen - {e.version.clean}),
            "observed_at": e.observed.isoformat() if hasattr(e.observed, "isoformat") else None,
            "software_id": link[0] if link else None,
            "deployment_id": link[1] if link else None,
        })

    # One corpus read per product, not per row: an estate runs the same
    # nginx in four versions on four hundred hosts.
    corpus: dict[str, list[CveRecord]] = {}
    for g in groups.values():
        e0 = g["_seen"][0]
        if e0.product.key not in corpus:
            corpus[e0.product.key] = await _cves_for(session, e0.product)

    exploit_cache: dict[str, list[dict]] = {}
    items = []
    hidden = 0
    for g in groups.values():
        prod = g["_seen"][0].product
        g["noise"] = not g["version"] and (not prod.cpe or prod.category == "library")
        affected, indeterminate, product_level = [], [], 0
        for c in corpus.get(prod.key, []):
            v = verdict(c, prod, g["version"])
            if v == norm.AFFECTED:
                affected.append(_cve_out(c, v))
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
        del g["_seen"]
        g["hosts"].sort()
        g["endpoints"].sort(key=lambda x: (x["host"], x["port"] or 0))
        if search and search.casefold() not in (g["product"] + " " + g["version"] + " "
                                                + " ".join(g["hosts"])).casefold():
            continue
        if g["noise"] and not include_noise:
            hidden += 1
            continue
        if g["priority"] < min_priority:
            continue
        items.append(g)
    items.sort(key=lambda g: (-g["priority"], not g["kev"], -(g["max_cvss"] or 0),
                              -len(g["hosts"]), g["product"].casefold(), g["version"]))
    feeds = await vulnfeed.status(session)
    return {"items": items, "total": len(items), "hidden_noise": hidden,
            "feeds": feeds, "caveat": CAVEAT,
            "summary": {
                "groups": len(items),
                "with_affected_cves": sum(1 for g in items if g["affected_total"]),
                "kev": sum(1 for g in items if g["kev"]),
                "version_unknown": sum(1 for g in items if not g["version"]),
                "ranges_missing": any(g["ranges_missing"] for g in items),
            }}
