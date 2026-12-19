"""Software research records shared by the UI and API callers.

    Observations are evidence; version confidence is a researcher's claim.
    Importing scanner inventory must never turn a reported version (or nmap's
    service-match score) into a verified version or a probability.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import uuid4

from pydantic import (
    AnyHttpUrl,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)
from sqlalchemy import func, or_, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from . import fingerprints
from .cooperate import Slicer
from .models import KnownSoftware, Service, Target, WebAddress, WebAsset, utcnow
from .targetshare import in_project
from .webtargets import fence, settle

Short = Annotated[str, Field(max_length=255)]
Note = Annotated[str, Field(max_length=65536)]
FileText = Annotated[str, StringConstraints(strip_whitespace=False), Field(max_length=65536)]
Identifier = Annotated[str, Field(min_length=1, max_length=80, pattern=r"^[\w.-]+$")]
# A dossier's observation lists (evidence, deployments, attempts, fingerprints,
# and the per-deployment evidence_ids) are each capped at this many entries.
# add_observation enforces it so a product observed past the cap on a large or
# flooded project cannot grow a list beyond the model's limit -- an over-cap
# list fails Dossier.model_validate on the next refresh and blocks that whole
# project's software inventory from updating (observed in production: a product
# whose evidence reached 11000 against this 10000 cap). One constant keeps the
# model's declared maxima and the add_observation guard in lockstep.
_OBSERVATION_LIST_CAP = 10000
README_GUIDANCE = (
    "Start with README.md. Keep it high level: summarize what is known and link to "
    "the files containing detailed research, evidence, and next steps. Use progressive "
    "disclosure so the next agent can read the overview before opening supporting files. "
    "README.md is required, but may be blank."
)


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    @field_validator("*", mode="after")
    @classmethod
    def no_nul(cls, value):
        if isinstance(value, str) and "\x00" in value:
            raise ValueError("text must not contain NUL characters")
        return value


class Evidence(Record):
    id: Identifier
    title: Annotated[str, Field(min_length=1, max_length=255)]
    kind: Literal["observation", "inference", "operator_report"] = "observation"
    source: Short = ""
    applies_to: Note = ""
    claim: Note = ""
    detail: Note = ""
    artifact: Note = ""
    recorded_at: datetime = Field(default_factory=utcnow)


class VersionKnowledge(Record):
    kind: Literal["exact", "family", "range", "candidates"]
    values: list[Short] = Field(default_factory=list, max_length=50)
    minimum: Short = ""
    maximum: Short = ""
    minimum_inclusive: bool = True
    maximum_inclusive: bool = False

    @model_validator(mode="after")
    def shape(self):
        if self.kind == "range":
            if not (self.minimum or self.maximum) or self.values:
                raise ValueError("a range needs at least one bound and no candidate values")
        else:
            count = len(self.values)
            if not count or any(not v.strip() or "\x00" in v for v in self.values):
                raise ValueError("version values must not be empty or contain NUL")
            if self.kind in ("exact", "family") and count != 1:
                raise ValueError("an exact version or release family needs one value")
            if self.kind == "candidates" and count < 2:
                raise ValueError("alternatives need at least two candidate versions")
            if self.minimum or self.maximum:
                raise ValueError("bounds belong to a range")
        return self


def version_label(knowledge: VersionKnowledge) -> str:
    if knowledge.kind != "range":
        return " or ".join(knowledge.values)
    bounds = []
    if knowledge.minimum:
        bounds.append(("≥" if knowledge.minimum_inclusive else ">") + knowledge.minimum)
    if knowledge.maximum:
        bounds.append(("≤" if knowledge.maximum_inclusive else "<") + knowledge.maximum)
    return ", ".join(bounds)


class ResearchArtifact(Record):
    id: Identifier
    filename: Annotated[str, Field(min_length=1, max_length=255)]
    description: Note = ""
    content: FileText = ""
    added_by: Short = ""
    added_at: datetime = Field(default_factory=utcnow)

    @field_validator("filename")
    @classmethod
    def basename(cls, value):
        if value in (".", "..") or any(c in value for c in "/\\\r\n"):
            raise ValueError("use a filename, not a path")
        return value


class FingerprintInterpretation(Record):
    matcher: Annotated[str, Field(min_length=1, max_length=255)]
    knowledge: VersionKnowledge
    confidence: Annotated[int, Field(ge=0, le=100)] | None = None
    confidence_basis: Note = ""
    reasoning: Note = ""


class VersionTemplate(Record):
    id: Identifier = Field(default_factory=lambda: "template-" + uuid4().hex)
    name: Annotated[str, Field(min_length=1, max_length=255)]
    revision: Annotated[str, Field(min_length=1, max_length=255)] = "1"
    description: Annotated[str, Field(max_length=1024)] = ""
    source_url: Annotated[str, Field(max_length=8192)] = ""
    yaml: Annotated[str, StringConstraints(strip_whitespace=False),
                    Field(min_length=1, max_length=200000)]
    interpretations: list[FingerprintInterpretation] = Field(min_length=1, max_length=100)
    validation: Note = ""
    submitted_by: Short = ""
    submitted_at: datetime = Field(default_factory=utcnow)

    @field_validator("source_url")
    @classmethod
    def source_link(cls, value):
        return str(AnyHttpUrl(value)) if value else value

    @model_validator(mode="after")
    def unique_matchers(self):
        if len({i.matcher for i in self.interpretations}) != len(self.interpretations):
            raise ValueError("a matcher must have one unambiguous interpretation per revision")
        return self


class VersionRun(Record):
    id: Identifier
    template_id: Identifier
    outcome: Literal["matched", "no_match", "could_not_test"]
    matchers: list[Short] = Field(default_factory=list, max_length=100)
    extracted_values: list[Short] = Field(default_factory=list, max_length=100)
    output: FileText = ""
    conclusion: Note = ""
    ran_at: datetime = Field(default_factory=utcnow)
    artifact_ids: list[Identifier] = Field(default_factory=list, max_length=100)


class VersionAssessment(Record):
    id: Identifier
    run_id: Identifier
    matcher: Short
    limitations: Note = ""


class RelatedLink(Record):
    id: Identifier = Field(default_factory=lambda: "link-" + uuid4().hex)
    kind: Literal["source", "binary", "intel"]
    title: Annotated[str, Field(min_length=1, max_length=255)]
    url: Annotated[str, Field(min_length=1, max_length=8192)]
    description: Note = ""

    @field_validator("url")
    @classmethod
    def web_link(cls, value):
        return str(AnyHttpUrl(value))


class RowIntelligence(Record):
    related_links: list[RelatedLink] = Field(default_factory=list, max_length=1000)
    artifacts: list[ResearchArtifact] = Field(default_factory=list, max_length=1000)
    templates: list[VersionTemplate] = Field(default_factory=list, max_length=1000)
    runs: list[VersionRun] = Field(default_factory=list, max_length=1000)
    assessments: list[VersionAssessment] = Field(default_factory=list, max_length=1000)
    current_assessment_id: Identifier | None = None

    @model_validator(mode="after")
    def links(self):
        # Older dossiers gain the same entrypoint as newly created folders.
        # All subsequent writes persist it, including an intentionally blank README.
        if not any(a.filename == "README.md" for a in self.artifacts):
            if len(self.artifacts) >= 1000:
                raise ValueError("leave room for the required README.md")
            existing = {a.id for a in self.artifacts}
            suffix = 0
            while (readme_id := f"README-{suffix}") in existing:
                suffix += 1
            self.artifacts.insert(0, ResearchArtifact(
                id=readme_id, filename="README.md", description="Folder entrypoint",
                added_by="Oddjob"))
        if len({a.filename for a in self.artifacts}) != len(self.artifacts):
            raise ValueError("folder filenames must be unique")
        for items in (self.artifacts, self.templates, self.runs, self.assessments,
                      self.related_links):
            if len({x.id for x in items}) != len(items):
                raise ValueError("intelligence record IDs must be unique within each collection")
        templates = {x.id: x for x in self.templates}
        runs = {x.id: x for x in self.runs}
        artifacts = {x.id for x in self.artifacts}
        for run in self.runs:
            if run.template_id not in templates or set(run.artifact_ids) - artifacts:
                raise ValueError("run references a missing template or artifact")
        for assessment in self.assessments:
            run = runs.get(assessment.run_id)
            if not run or run.outcome != "matched" or assessment.matcher not in run.matchers:
                raise ValueError("an assessment must reference an observed match")
            if not any(i.matcher == assessment.matcher
                       for i in templates[run.template_id].interpretations):
                raise ValueError("assessment matcher has no template interpretation")
        if self.current_assessment_id and not any(
                a.id == self.current_assessment_id for a in self.assessments):
            raise ValueError("current assessment does not exist")
        return self


def current_interpretation(intel: RowIntelligence) -> FingerprintInterpretation | None:
    assessment = next((a for a in intel.assessments
                       if a.id == intel.current_assessment_id), None)
    if not assessment:
        return None
    run = next(r for r in intel.runs if r.id == assessment.run_id)
    template = next(t for t in intel.templates if t.id == run.template_id)
    return next(i for i in template.interpretations if i.matcher == assessment.matcher)


DocumentationStatus = Literal[
    "not_started", "in_progress", "blocked", "documented", "not_applicable",
]


class Documentation(Record):
    status: DocumentationStatus = "not_started"
    notes: Note = ""
    updated_by: Short = ""
    updated_at: datetime | None = None


class Deployment(Record):
    id: Identifier
    endpoint: Annotated[str, Field(min_length=1, max_length=8192)]
    version: Short = "Unknown"
    confidence: Annotated[int, Field(ge=0, le=100)] | None = None
    basis: Note = ""
    reasoning: Note = ""
    unknowns: Note = ""
    assessed_by: Short = ""
    assessed_at: datetime = Field(default_factory=utcnow)
    evidence_ids: list[Identifier] = Field(default_factory=list, max_length=_OBSERVATION_LIST_CAP)
    intelligence: RowIntelligence = Field(default_factory=RowIntelligence)
    documentation: Documentation = Field(default_factory=Documentation)


def deployment_summary(deployment: Deployment) -> dict:
    intel = deployment.intelligence
    interpretation = current_interpretation(intel)
    assessment = next((a for a in intel.assessments
                       if a.id == intel.current_assessment_id), None)
    run = next((r for r in intel.runs if assessment and r.id == assessment.run_id), None)
    template = next((t for t in intel.templates if run and t.id == run.template_id), None)
    # Unrun attachments can be inspected without implying they established a version.
    attached = template or (intel.templates[-1] if intel.templates else None)
    return {
        "version": version_label(interpretation.knowledge) if interpretation else "Not established",
        # What the inventory reported when the deployment was recorded --
        # unverified, and shown as such beside the established version
        # rather than in place of it.
        "reported_version": deployment.version,
        "confidence": deployment.confidence,
        "confidence_by": deployment.assessed_by,
        "template_id": attached.id if attached else None,
        "template_revision": attached.revision if attached else None,
        "template_has_result": template is not None,
        "source_count": sum(link.kind == "source" for link in intel.related_links),
        "binary_count": sum(link.kind == "binary" for link in intel.related_links),
        "documentation_status": deployment.documentation.status,
    }


class Attempt(Record):
    id: Identifier
    method: Annotated[str, Field(min_length=1, max_length=255)]
    endpoint: Note = ""
    outcome: Literal["identified", "partial", "inconclusive", "refused", "failed"]
    result: Note = ""
    source: Short = ""
    recorded_at: datetime = Field(default_factory=utcnow)
    evidence_ids: list[Identifier] = Field(default_factory=list, max_length=_OBSERVATION_LIST_CAP)


class Fingerprint(Record):
    id: Identifier
    name: Annotated[str, Field(min_length=1, max_length=255)]
    revision: Short = "v1"
    status: Literal["idea", "prototype", "validated", "retired"] = "prototype"
    purpose: Note = ""
    artifact: Note = ""
    validation: Note = ""
    gaps: Note = ""
    history: Note = ""
    owner: Short = ""
    evidence_ids: list[Identifier] = Field(default_factory=list, max_length=_OBSERVATION_LIST_CAP)


class Dossier(Record):
    name: Annotated[str, Field(min_length=1, max_length=255)]
    vendor: Short = ""
    summary: Note = ""
    components: Note = ""
    research_question: Note = ""
    references: Note = ""
    completion_criteria: Note = ""
    sample: bool = False
    deployments: list[Deployment] = Field(default_factory=list, max_length=_OBSERVATION_LIST_CAP)
    evidence: list[Evidence] = Field(default_factory=list, max_length=_OBSERVATION_LIST_CAP)
    attempts: list[Attempt] = Field(default_factory=list, max_length=_OBSERVATION_LIST_CAP)
    fingerprints: list[Fingerprint] = Field(default_factory=list, max_length=_OBSERVATION_LIST_CAP)

    @model_validator(mode="after")
    def references_exist(self):
        for items in (self.deployments, self.evidence, self.attempts, self.fingerprints):
            if len({item.id for item in items}) != len(items):
                raise ValueError("record IDs must be unique within each collection")
        evidence = {item.id for item in self.evidence}
        for item in [*self.deployments, *self.attempts, *self.fingerprints]:
            if set(item.evidence_ids) - evidence:
                raise ValueError(f"{item.id} references evidence that is not in this dossier")
        return self


class SoftwareWrite(Record):
    revision: int = Field(ge=1)
    dossier: Dossier


def name_key(name: str) -> str:
    return hashlib.sha256(" ".join(name.casefold().split()).encode()).hexdigest()


def _digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:24]


def _clip(value, n: int = 300) -> str:
    return " ".join(str(value).split())[:n]


def detections(wid: int, raw_extra: str | None, sources: str | None):
    """Yield (name, version, source, detail, label) for the detections a
    web exchange carries in `extra`: Oddjob fingerprint rule matches and
    nuclei technology-template matches.

    Both are observations. A rule match says what the response printed;
    a nuclei match is a scanner's claim. Neither version is verified, and
    the detail says so in words an operator will read.
    """
    if not raw_extra:
        return
    try:
        extra = json.loads(raw_extra)
    except (ValueError, TypeError):
        return
    if not isinstance(extra, dict):
        return
    fp = extra.get("fingerprints")
    for m in (fp.get("matches") or []) if isinstance(fp, dict) else []:
        if not isinstance(m, dict) or not str(m.get("product") or "").strip():
            continue
        version = str(m.get("version") or "")
        kind = m.get("version_kind")
        lines = [f"Fingerprint rule: {m.get('rule')} ({m.get('tier')} tier, Oddjob ruleset)",
                 f"Product: {m['product']}" + (f" ({m['vendor']})" if m.get("vendor") else "")]
        if version:
            lines.append(f"Reported version: {version}" + (
                " (release family, not an exact release)" if kind == "family" else ""))
        else:
            lines.append("Reported version: unknown (the rule extracts none from this response)")
        facts = m.get("facts") or {}
        for key in sorted(k for k in facts if not k.endswith("_source")):
            src = facts.get(f"{key}_source")
            lines.append(f"{key.replace('_', ' ').capitalize()}: {facts[key]}"
                         + (f" (derived from {src}; not the version)" if src else ""))
        lines.append("Matched:")
        for ev in m.get("evidence") or []:
            if isinstance(ev, dict):
                lines.append(f"  {ev.get('field')} ~ /{_clip(ev.get('matcher'), 120)}/: "
                             f"{_clip(ev.get('snippet'))}")
        lines.append(f"Exchange sources: {sources or 'not recorded'}")
        lines.append("A rule match records what the response showed; it does not "
                     "verify the product or its version.")
        yield (str(m["product"]), version, f"Fingerprint {m.get('rule')} · web exchange {wid}",
               "\n".join(lines), str(m.get("label") or m["product"]))
    nuc = extra.get("nuclei")
    for _key, d in sorted(nuc.items()) if isinstance(nuc, dict) else []:
        if not isinstance(d, dict) or not str(d.get("product") or "").strip():
            continue
        version = str(d.get("version") or "")
        extracted = d.get("extracted") or []
        lines = [f"Scanner observation: nuclei template {d.get('template')}"
                 + (f" ({d['name']})" if d.get("name") else "")
                 + (f", matcher {d['matcher']}" if d.get("matcher") else ""),
                 f"Matched at: {d.get('matched_at') or 'not recorded'}",
                 f"Reported version: {version or 'not extracted by the template'}"]
        if extracted:
            lines.append("Extracted: " + ", ".join(_clip(x, 120) for x in extracted))
        lines.append("A template match is the scanner's claim; its version is not verified.")
        label = f"{d['product']}:{version}" if version else str(d["product"])
        yield (str(d["product"]), version, f"Nuclei {d.get('template')} · web exchange {wid}",
               "\n".join(lines), label)


@dataclass
class Observation:
    """One stored claim that a product runs somewhere, with what the
    exposure rollup needs beyond the dossier import's tuple."""
    name: str
    endpoint: str
    version: str | None
    source: str
    observed: datetime
    detail: str
    #: service | rule | nuclei | tech | asset
    kind: str
    host: str = ""
    port: int | None = None
    cpes: list[str] = field(default_factory=list)
    banner: str | None = None
    #: nmap's detection method for services: probed | table | manual.
    method: str | None = None
    service_name: str | None = None
    tunnel: str | None = None


async def inventory(session: AsyncSession, project_id: int, *, web_where=None):
    """Yield existing observations only. No probes, DNS, or agent tasks.

    Exact labels are grouped case-insensitively; alias resolution is a
    researcher decision. Source IDs and observation timestamps survive import.
    Raw exchanges are deliberately not copied into this general-purpose view.
    """
    async for o in observations(session, project_id, web_where=web_where):
        yield o.name, o.endpoint, o.version, o.source, o.observed, o.detail


def _cpe_list(raw: str | None) -> list[str]:
    try:
        value = json.loads(raw) if raw else []
    except (ValueError, TypeError):
        return []
    return [str(c) for c in value if isinstance(c, str)] if isinstance(value, list) else []


async def observations(session: AsyncSession, project_id: int, *, web_where=None):
    """Every stored software observation in a project, richly.

    `web_where` narrows the WEB pass -- the only large one -- to the
    exchanges it selects; `import_inventory` passes the rows changed since
    its last read (#520). None, the default, is every exchange, which is
    what the exposure rollup and an explicit import want.

    The one reader of the inventory: `inventory` (the dossier import)
    and the exposure rollup both come through here, so the two cannot
    disagree about what has been observed.

    Time-sliced: on a large project the web pass alone is hundreds of
    thousands of rows of JSON and URL parsing, and yielding to the
    consumer does not give the EVENT LOOP back. Run whole, it held the
    single worker for 5-28 s every software refresh (issue #511), so
    every loop below ticks a `Slicer`, which suspends every ~50 ms.
    """
    slicer = Slicer()
    rows = await session.execute(select(
        Service.id, Target.host, Service.port, Service.protocol, Service.product,
        Service.version, Service.method, Service.updated_at, Service.cpe,
        Service.banner, Service.name, Service.tunnel,
    ).join(Target).where(in_project(project_id), Service.product.is_not(None)))
    for (sid, host, port, protocol, product, version, method, observed, cpe,
         banner, sname, tunnel) in rows:
        await slicer.tick()
        if product and product.strip():
            endpoint = f"{host}:{port}/{protocol}"
            yield Observation(
                product, endpoint, version, f"Service {sid}", observed,
                f"Stored service product: {product}\nReported version: {version or 'unknown'}"
                f"\nDetection method: {method or 'not recorded'}",
                kind="service", host=host, port=port, cpes=_cpe_list(cpe), banner=banner,
                method=method, service_name=sname, tunnel=tunnel)

    # A web row is one captured exchange, so when it was observed is when
    # it was captured: `created_at`. `updated_at` moves for bookkeeping
    # -- the page sweep stamping `scanned_at`, another tool merging into
    # `sources`, a fingerprint label -- and evidence keyed on it was
    # re-imported as a fresh observation every time one of those ran.
    rows = await session.execute(select(
        WebAddress.id, WebAddress.url, WebAddress.tech, WebAddress.sources,
        WebAddress.created_at, WebAddress.extra,
    ).join(Target, Target.id == WebAddress.target_id).where(
        in_project(project_id), or_(
            WebAddress.tech.is_not(None),
            # Only rows that can carry a detection; `extra` is set on
            # most httpx rows and parsing every one would be waste.
            WebAddress.extra.contains('"fingerprints"'),
            WebAddress.extra.contains('"nuclei"')),
        *(() if web_where is None else (web_where,))))
    for wid, url, raw, sources, observed, extra in rows:
        await slicer.tick()
        # Rule matches and nuclei detections first, with the evidence
        # that explains them. Their labels are also in `tech` so the web
        # view shows them; those copies are skipped below rather than
        # imported a second time with less said about them.
        explained: set[str] = set()
        host, port = url_host_port(url)
        for name, version, source, detail, label in detections(wid, extra, sources):
            explained.add(label)
            yield Observation(name, url, version, source, observed, detail,
                              kind="nuclei" if source.startswith("Nuclei") else "rule",
                              host=host, port=port)
        if not raw:
            continue
        try:
            names = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if not isinstance(names, list):
            continue
        for label in names:
            if not isinstance(label, str) or not label.strip() or label in explained:
                continue
            # httpx technology labels use Product:version; leave other text
            # untouched rather than guessing a release from arbitrary digits.
            name, sep, version = label.rpartition(":")
            if not sep or not version[:1].isdigit():
                name, version = label, ""
            yield Observation(name, url, version, f"Web exchange {wid}", observed, (
                f"Technology label: {label}\nSource: {sources or 'not recorded'}"),
                kind="tech", host=host, port=port)

    rows = await session.execute(select(
        WebAsset.id, WebAsset.url, WebAsset.name, WebAsset.version, WebAsset.updated_at,
    ).where(WebAsset.project_id == project_id, WebAsset.name.is_not(None)))
    for aid, url, name, version, observed in rows:
        await slicer.tick()
        if name and name.strip():
            host, port = url_host_port(url)
            yield Observation(name, url, version, f"Web asset {aid}", observed, (
                f"Library inferred from asset: {name}\nReported version: {version or 'unknown'}"
                "\nA library reference does not establish ownership of its hosting server."),
                kind="asset", host=host, port=port)


def url_host_port(endpoint: str) -> tuple[str, int | None]:
    """(host, port) for a URL or a `host:port/proto` endpoint."""
    e = (endpoint or "").strip()
    if "://" in e:
        try:
            u = urlsplit(e)
            port = u.port or {"http": 80, "https": 443}.get(u.scheme.lower())
            return (u.hostname or "").lower(), port
        except ValueError:
            return "", None
    hostport = e.split("/", 1)[0]
    host, sep, port = hostport.rpartition(":")
    if sep and port.isdigit():
        return host.strip("[]").lower(), int(port)
    return hostport.lower(), None


def add_observation(doc: Dossier, endpoint: str, version: str | None,
                    source: str, observed: datetime, detail: str,
                    *, seen_ev: set[str] | None = None,
                    dep_by_ep: dict[str, Deployment] | None = None) -> bool:
    """Record one observation on a dossier; True if it was new.

    `seen_ev` and `dep_by_ep` are O(1) indexes of the dossier's existing
    evidence ids and of endpoint -> deployment, kept up to date by a
    caller that loops (import_inventory). Without them this scans
    `doc.evidence` and `doc.deployments` linearly -- fine for a single
    add, but O(observations * evidence) and quadratic when one dossier
    takes thousands of observations in a single import, which pinned the
    software-refresh loop's event-loop thread at 100% on a large
    project. The two paths decide identically; only the cost differs."""
    eid = "obs-" + _digest(source, endpoint, detail, observed.isoformat())
    duplicate = (eid in seen_ev if seen_ev is not None
                 else any(e.id == eid for e in doc.evidence))
    if duplicate:
        return False
    if len(doc.evidence) >= _OBSERVATION_LIST_CAP:
        # Dossier saturated: the model caps evidence (and the deployments and
        # per-deployment evidence_ids this method also grows) at
        # _OBSERVATION_LIST_CAP, and an over-cap list fails the Dossier
        # re-validation import_inventory runs before persisting, which would
        # block the whole project's software inventory from updating. Evidence
        # grows at least as fast as deployments and evidence_ids -- every
        # observation adds one evidence, only a new endpoint adds a deployment
        # -- so stopping here bounds all three. The first cap-many observations
        # are kept; a further near-duplicate observation of an already-saturated
        # product adds little, so it is dropped rather than overflow the list.
        return False
    doc.evidence.append(Evidence(
        id=eid, title=source, source=source, applies_to=endpoint,
        claim=f"Reported {doc.name}; version {version or 'unknown'}. Not independently verified.",
        detail=detail, recorded_at=observed))
    if seen_ev is not None:
        seen_ev.add(eid)
    did = "dep-" + _digest(endpoint)
    if dep_by_ep is not None:
        deployment = dep_by_ep.get(endpoint)
    else:
        deployment = next((d for d in doc.deployments if d.endpoint == endpoint), None)
    if deployment is None:
        new_dep = Deployment(
            id=did, endpoint=endpoint, version=version or "Unknown",
            basis="Imported inventory · unverified", assessed_by=source,
            assessed_at=observed, evidence_ids=[eid],
            unknowns="Independent product/version verification and deployment configuration.")
        doc.deployments.append(new_dep)
        if dep_by_ep is not None:
            dep_by_ep[endpoint] = new_dep
    else:
        # New observations may contradict a human assessment. Keep the claim
        # intact and add evidence for review instead of silently replacing it.
        deployment.evidence_ids.append(eid)
    return True


class InventoryConflict(Exception):
    """A dossier changed while inventory was being merged into it."""


def _revalidate(d: Dossier) -> tuple[Dossier, str]:
    """Re-validate a dossier built up in place, and serialise it.

    Pure CPU on an object only the calling import holds; run in a worker
    thread so a large dossier does not hold the event loop (#511).
    """
    doc = Dossier.model_validate(d.model_dump())
    return doc, doc.model_dump_json()


#: When a web exchange last changed in a way that can change what it
#: observes. `updated_at` moves on every ORM write -- an insert, a re-import
#: merging `tech`/`extra`/`sources`, a merge moving the row -- but the
#: fingerprint sweep deliberately writes labels WITHOUT moving it (see
#: `softwarework._WRITE`), and stamps `fingerprinted_at` instead. The later
#: of the two therefore covers every writer of the columns `observations`
#: reads. Indexed as this exact expression (`ix_web_addresses_changed`), or
#: "what changed since" would be the full scan it replaces.
WEB_CHANGED = func.greatest(WebAddress.updated_at, WebAddress.fingerprinted_at)

#: Both timestamps are the APP's clock (`utcnow()` at flush) and the read's
#: position is the DATABASE's, so every incremental read reaches back this
#: far before its floor. It covers clock skew between the two hosts and the
#: moment between a writer stamping a row and taking its transaction id;
#: the cost is re-reading this much recent churn, which is bounded by the
#: write rate, never by the size of the project.
_CLOCK_SKEW = timedelta(minutes=2)
#: The same backstops `webtargets._recorded` uses, for the same reasons:
#: a periodic full read for edits made out of band, and an age bound on
#: the re-read while a read cannot settle.
_OBS_REBUILD = 6 * 3600.0
_OBS_STUCK_S = 10.0
_OBS_INFLIGHT_MAX = timedelta(minutes=30)
#: More targets new to the project than this at once -> a full read.
_OBS_NEW_TARGETS_IN = 500


@dataclass
class _WebSeen:
    """How far `import_inventory` has read one project's web exchanges."""
    built: float
    #: Every change with `WEB_CHANGED <= mark - _CLOCK_SKEW` that this
    #: project can see has been merged. Database clock. None until the
    #: first read settles.
    mark: datetime | None = None
    #: Reads not yet settled: (database clock, `webtargets.fence`, monotonic).
    pending: list = field(default_factory=list)
    #: The project's targets at the last read. A target new since (shared
    #: in, or created with history moved onto it) is read in full.
    targets: set[int] = field(default_factory=set)
    #: The project's dossiers, as (id, revision), as the last import LEFT
    #: them. Anything else changing one -- an edit, a delete, a new
    #: product -- means the incremental answer may no longer equal the full
    #: one (a full read re-adds evidence somebody removed), so it forces a
    #: full read rather than being reasoned about.
    sig: frozenset = frozenset()
    #: `fingerprints.REVISION` at the last read.
    rules: str = ""


_web_seen: dict[int, _WebSeen] = {}


def forget_observations(project_id: int | None = None) -> None:
    """Make the next import of one project (or all) a full read."""
    if project_id is None:
        _web_seen.clear()
    else:
        _web_seen.pop(project_id, None)


async def _dossier_sig(session: AsyncSession, project_id: int) -> frozenset:
    return frozenset((await session.execute(
        select(KnownSoftware.id, KnownSoftware.revision)
        .where(KnownSoftware.project_id == project_id))).all())


async def _web_plan(session: AsyncSession, project_id: int, full: bool,
                    sig: frozenset):
    """-> (WHERE for the web pass or None for all of it, a `done` callback).

    **Why incremental is exact here.** The import is a MERGE: an
    observation already in a dossier is recognised by its evidence id and
    adds nothing, so re-reading an exchange that has not changed since the
    last import can only ever be a no-op. The rows that can add anything
    are the ones written since -- new, or changed by a re-import or the
    fingerprint sweep (`WEB_CHANGED`) -- plus the history of a target that
    joined the project. Everything else that could make the two answers
    differ forces a full read: an explicit import, a dossier changed by
    anything but this import, a new fingerprint ruleset, a large share,
    and the 6-hour backstop.

    The position is settled exactly as `webtargets._recorded` settles its
    id watermark (`webtargets.settle`, `webtargets.fence`): a read's clock
    becomes the floor only once a later snapshot shows every transaction
    running during it has ended, so a slow import committing an old
    timestamp late is still read. The probe (clock, xmin) is its own
    statement BEFORE the read; the read's snapshot is later, so it sees
    everything the probe's xmin says has ended, which is all the settle
    relies on. The fence is taken after the read, in `done`.

    `done(sig)` records the read; call it only once the import committed,
    so a conflict or a failure re-reads the same rows next time.
    """
    now = time.monotonic()
    clock, xmin = (await session.execute(select(
        func.statement_timestamp(),
        text("pg_snapshot_xmin(pg_current_snapshot())::text::bigint")))).one()
    targets = set((await session.execute(
        select(Target.id).where(in_project(project_id)))).scalars().all())
    st = _web_seen.get(project_id)
    new = targets - st.targets if st is not None else targets
    where = None
    if not (full or st is None or now - st.built > _OBS_REBUILD
            or st.rules != fingerprints.REVISION or st.sig != sig
            or len(new) > _OBS_NEW_TARGETS_IN):
        floor = st.mark
        if st.pending and (floor is None or now - st.pending[0][2] > _OBS_STUCK_S):
            # Unsettled (straight after a full read, or a long transaction
            # holding xmin back): bound the re-read by age instead.
            aged = clock - _OBS_INFLIGHT_MAX
            floor = aged if floor is None else max(floor, aged)
        if floor is not None:
            changed = WEB_CHANGED > floor - _CLOCK_SKEW  # noqa: SIM300
            where = (or_(changed, WebAddress.target_id.in_(sorted(new)))
                     if new else changed)
    incremental = where is not None

    async def done(sig_after: frozenset) -> None:
        # The fence is taken after the read (the caller has finished it), as
        # `webtargets.fence` requires.
        xmax = await fence(session)
        cur = st if incremental else _WebSeen(built=now)
        cur.targets = targets
        cur.rules = fingerprints.REVISION
        cur.sig = sig_after
        cur.mark, cur.pending = settle(cur.mark, cur.pending, (clock, xmax, now), xmin)
        _web_seen[project_id] = cur

    return where, done


async def import_inventory(session: AsyncSession, project_id: int, *,
                           full: bool = False) -> dict:
    """Merge stored observations into the project's dossiers; commit.

    Shared by the import-inventory route and the background refresh in
    app/softwarework.py, so the two cannot disagree about what an import
    is. Every write is revision-checked; a dossier edited concurrently
    raises InventoryConflict after rolling back, and nothing is written.
    The web pass reads only the exchanges changed since this project's
    last import (#520) unless `full` -- the Import inventory button -- or
    something `_web_plan` cannot account for asks for all of them. It used
    to read every exchange of the project each refresh: ~1.3M rows and
    ~1.2-1.5 s inside Postgres on a large engagement, to find the handful
    changed since. Either way the result is the same merge.
    -> {"created", "updated", "observations"}
    """
    # Ids and revisions only. The documents are read one at a time, when an
    # observation first names the product: once the web pass is incremental
    # most refreshes touch no product at all, and reading every dossier's
    # document up front -- tens of MB on a large project, thousands of
    # evidence entries each -- became most of what a refresh cost (#520).
    rows = {r.name_key: r for r in (await session.execute(
        select(KnownSoftware.id, KnownSoftware.name_key, KnownSoftware.revision)
        .where(KnownSoftware.project_id == project_id))).all()}
    web_where, web_done = await _web_plan(
        session, project_id, full, frozenset((r.id, r.revision) for r in rows.values()))
    # Parse each existing dossier only when an observation first references
    # it, not all of them up front. A refresh is driven by an import and
    # touches the handful of products that import mentioned; parsing every
    # product's document into a Dossier each cycle -- the whole inventory
    # resident at once -- is what pinned the software-refresh loop's memory
    # on a large project. A product with no observation this cycle is never
    # in `changed` and never read below, so it need never be parsed.
    docs: dict[str, Dossier] = {}
    changed: set[str] = set()
    observations = 0
    # O(1) dedup indexes per dossier, built once when the dossier is first
    # loaded: without them add_observation rescans the whole evidence list
    # on every call, so a product observed on many endpoints turns one
    # import into O(observations * evidence) -- quadratic, and it pinned
    # the software-refresh loop's event-loop thread at 100% on a large
    # project (profiled: ~33% of all samples here).
    ev_seen: dict[str, set[str]] = {}
    dep_by_ep: dict[str, dict[str, Deployment]] = {}
    async for name, endpoint, version, source, observed, detail in inventory(
            session, project_id, web_where=web_where):
        key = name_key(name)
        if key not in docs:
            # Existing product: parse its stored document now. New one:
            # start an empty dossier. Either way, build its dedup indexes
            # the once, here, so the loop below stays O(1) per observation.
            row = rows.get(key)
            # In a worker thread: a saturated dossier is thousands of
            # evidence entries and parsing one took ~0.7 s of pure CPU,
            # once per product per refresh, on the event loop (#511). The
            # input is a plain string and the result a fresh pydantic
            # object nothing else holds, so nothing is shared.
            d = (await asyncio.to_thread(
                Dossier.model_validate_json,
                await session.scalar(select(KnownSoftware.document).where(
                    KnownSoftware.id == row.id)))
                 if row is not None else Dossier(name=name.strip()))
            docs[key] = d
            ev_seen[key] = {e.id for e in d.evidence}
            dep_by_ep[key] = {dep.endpoint: dep for dep in d.deployments}
        if add_observation(docs[key], endpoint, version, source, observed, detail,
                           seen_ev=ev_seen[key], dep_by_ep=dep_by_ep[key]):
            changed.add(key)
            observations += 1
    created = 0
    slicer = Slicer()
    for key in changed:
        # A dossier can hold thousands of evidence entries; re-validating
        # and serialising each is real CPU, so the loop is sliced too.
        await slicer.tick()
        doc, document = await asyncio.to_thread(_revalidate, docs[key])
        if key not in rows:
            session.add(KnownSoftware(project_id=project_id, name=doc.name, name_key=key,
                                      document=document))
            created += 1
        else:
            row = rows[key]
            result = await session.execute(update(KnownSoftware).where(
                KnownSoftware.id == row.id, KnownSoftware.revision == row.revision).values(
                    document=document, revision=row.revision + 1,
                    updated_at=utcnow()))
            if result.rowcount != 1:
                await session.rollback()
                raise InventoryConflict("Dossier changed during import; retry.")
    try:
        await session.commit()
    except IntegrityError as e:
        await session.rollback()
        raise InventoryConflict(
            "This software name already exists; refresh the catalog.") from e
    # The dossiers as this import left them, read back rather than computed:
    # a created row's id is only known now. Something committing in the
    # instant between the commit above and this read would be taken as ours
    # and not force the next full read; the 6-hour backstop covers it.
    await web_done(await _dossier_sig(session, project_id))
    return {"created": created, "updated": len(changed) - created, "observations": observations}


# Focused agent writes cannot replace a dossier or manufacture scanner results.
class SoftwareRegistration(Record):
    name: Annotated[str, Field(min_length=1, max_length=255)]
    endpoint: Annotated[str, Field(min_length=1, max_length=8192)]


class FileChange(Record):
    kind: Literal["file"]
    filename: Annotated[str, Field(min_length=1, max_length=255)]
    content: FileText
    description: Note = ""

    @field_validator("filename")
    @classmethod
    def basename(cls, value):
        return ResearchArtifact.basename(value)


class LinkChange(Record):
    kind: Literal["link"]
    link: RelatedLink


class TemplateChange(Record):
    kind: Literal["template"]
    template: VersionTemplate


class ConfidenceChange(Record):
    kind: Literal["confidence"]
    confidence: Annotated[int, Field(ge=0, le=100)] | None
    reasoning: Note


class DocumentationChange(Record):
    kind: Literal["documentation"]
    status: DocumentationStatus
    notes: Note


IntelChange = Annotated[
    FileChange | LinkChange | TemplateChange | ConfidenceChange | DocumentationChange,
    Field(discriminator="kind"),
]


class SoftwareIntelWrite(Record):
    revision: int = Field(ge=1)
    deployment_id: Identifier
    change: IntelChange


class SoftwareIntelCommand(SoftwareIntelWrite):
    software_id: int = Field(ge=1)


def intel_summary(row_id: int, code: str, revision: int, doc: Dossier,
                  deployment: Deployment) -> dict:
    """Entry point plus indexes; large file and YAML contents are read on demand."""
    intel = deployment.intelligence
    return {
        "software_id": row_id, "project_code": code, "revision": revision,
        "name": doc.name, "deployment_id": deployment.id, "endpoint": deployment.endpoint,
        **deployment_summary(deployment),
        "confidence_reasoning": deployment.reasoning,
        "basis": deployment.basis,
        "unknowns": deployment.unknowns,
        "documentation": deployment.documentation.model_dump(mode="json"),
        "current_assessment": next((a.model_dump(mode="json") for a in intel.assessments
                                    if a.id == intel.current_assessment_id), None),
        "evidence": [e.model_dump(mode="json", exclude={"detail", "artifact"})
                     for e in doc.evidence if e.id in deployment.evidence_ids],
        "runs": [r.model_dump(mode="json", exclude={"output"}) for r in intel.runs],
        "readme": next(a.model_dump(mode="json") for a in intel.artifacts
                       if a.filename == "README.md"),
        "files": [a.model_dump(mode="json", exclude={"content"}) for a in intel.artifacts],
        "templates": [t.model_dump(mode="json", exclude={"yaml"}) for t in intel.templates],
        "related_links": [link.model_dump(mode="json") for link in intel.related_links],
        "sample": doc.sample, "nuclei_execution_available": False,
        "guidance": README_GUIDANCE + " Read files, templates, evidence or runs by id when needed. "
                    "To change Intel, send the current revision and one change. "
                    "On 409 reread, merge your intended change, and retry; never overwrite "
                    "concurrent research. Attaching a template does not run it or set a version.",
    }
