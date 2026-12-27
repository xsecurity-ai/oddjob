"""Software research records shared by the UI and API callers.

    Observations are evidence; version confidence is a researcher's claim.
    Importing scanner inventory must never turn a reported version (or nmap's
    service-match score) into a verified version or a probability.
"""
from __future__ import annotations

import asyncio
import contextvars
import functools
import hashlib
import json
import logging
import re
import time
from collections import OrderedDict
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
from sqlalchemy import delete, func, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from . import assetversions, fingerprints, heap
from .assetnames import is_asset_product
from .cooperate import Slicer
from .models import KnownSoftware, Service, Target, WebAddress, WebAsset, utcnow
from .softwarenorm import real_name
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

log = logging.getLogger("oddjob.software")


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


#: The web exchanges that can carry a software detection: the only ones
#: `observations` reads. `extra` is set on most httpx rows and parsing
#: every one would be waste. One expression, because the exposure cache
#: (`softwareexposure`) asks "has any of THESE changed" and must select
#: exactly the rows this read does, and `webobscache` keeps exactly these.
#:
#: The stored, trigger-maintained `has_detection` column, not the predicate
#: itself (`models.WEB_DETECTS_SQL`, #555): evaluating that per read meant
#: two LIKE scans of every row's `extra`, detoasted, on every exposure
#: rebuild. A bare boolean column so the planner can prove it implies the
#: partial index `ix_web_addresses_detects` (`WHERE has_detection`).
WEB_DETECTS = WebAddress.has_detection


async def observations(session: AsyncSession, project_id: int, *, web_where=None):
    """Every stored software observation in a project, richly.

    `web_where` narrows the WEB pass -- the only large one -- to the
    exchanges it selects; `import_inventory` passes the rows changed since
    its last read (#520). None, the default, is every exchange, which is
    what an explicit import wants. The exposure rollup reads the same three
    passes but takes the web one from `webobscache` (#555), which keeps
    these rows parsed and re-reads only what changed.

    The one reader of the inventory: `inventory` (the dossier import)
    and the exposure rollup both come through here, so the two cannot
    disagree about what has been observed.

    Time-sliced: on a large project the web pass alone is hundreds of
    thousands of rows of JSON and URL parsing, and yielding to the
    consumer does not give the EVENT LOOP back. Run whole, it held the
    single worker for 5-28 s every software refresh (issue #511), so
    every loop below ticks a `Slicer`, which suspends every ~50 ms.
    """
    async for o in service_observations(session, project_id):
        yield o
    slicer = Slicer()
    rows = await session.execute(select(*WEB_ROW).join(
        Target, Target.id == WebAddress.target_id).where(
        in_project(project_id), WEB_DETECTS,
        *(() if web_where is None else (web_where,))).order_by(WebAddress.id))
    for row in rows:
        await slicer.tick()
        for o in web_row_observations(*row[1:]):
            yield o
    async for o in asset_observations(session, project_id):
        yield o


_SPLIT = "Split from a product list:"
_NAME_TAIL = re.compile(r"\s*(inc|llc|ltd|gmbh|corp|co|s\.a|protocol)\b", re.I)
#: Spellings of one thing that detectors write side by side.
_ALIASES = {"aws-cloudfront": "cloudfront", "aws cloudfront service": "cloudfront"}


def split_products(product: str) -> list[str]:
    """`bigip, hugo, wordpress passive` is three products, not one.

    Importers fold a detected stack into one service line. A comma that
    belongs to a written name (`Acme Server, Inc`) is left alone."""
    parts = product.split(",")
    if len(parts) < 2 or any(_NAME_TAIL.match(p) for p in parts[1:]):
        return [product]
    if len(product) == 128:
        parts = parts[:-1]          # the column cut the last one short
    out: list[str] = []
    for part in parts:
        part = part.strip().removesuffix(" passive").strip()
        part = _ALIASES.get(part, part)
        if len(part) > 1 and part not in out:
            out.append(part)
    return out or [product]


def _names_something(product: str) -> bool:
    """A service product with no letter in it (`0`) is a parse artefact."""
    return any(c.isalpha() for c in product)


_AUTO_BASIS = "Imported inventory · unverified"
_AUTO_UNKNOWNS = "Independent product/version verification and deployment configuration."
#: Projects already pruned by this process: once per deploy, then only on
#: the Import inventory button. New junk is refused at the source.
_pruned: set[int] = set()


def _untouched(d: Deployment) -> bool:
    i = d.intelligence
    return (d.basis == _AUTO_BASIS and d.confidence is None
            and not d.reasoning and d.unknowns in ("", _AUTO_UNKNOWNS)
            and d.documentation.status == "not_started" and not d.documentation.notes
            and not (i.related_links or i.templates or i.runs or i.assessments)
            # Every deployment gets a blank README; anything said on it is work.
            and all((a.filename, a.content, a.description, a.added_by)
                    == ("README.md", "", "Folder entrypoint", "Oddjob") for a in i.artifacts))


def _pristine(e: Evidence, name: str) -> bool:
    """Exactly as `add_observation` wrote it: its id still matches its content,
    and its claim, which the id does not cover, is still the imported one."""
    lead, tail = f"Reported {name}; version ", ". Not independently verified."
    version = e.claim[len(lead):-len(tail)]
    return (e.claim == lead + version + tail and (version == "unknown" or version in e.detail)
            and e.id == observation_id(e.source, e.applies_to, e.detail, e.recorded_at)
            and e.title == e.source and e.kind == "observation" and not e.artifact)


def _as_imported(d: Deployment, evidence: dict[str, Evidence]) -> bool:
    """Endpoint and version are still what the import wrote, not a correction."""
    if d.id != "dep-" + _digest(d.endpoint) or any(
            evidence[i].applies_to != d.endpoint for i in d.evidence_ids if i in evidence):
        return False
    return d.version == "Unknown" or any(
        f"; version {d.version}. Not independently verified." in evidence[i].claim
        for i in d.evidence_ids if i in evidence)


@dataclass(slots=True)
class FalseProduct:
    """What one dossier loses: deployments that name a file, not a product."""
    id: int
    revision: int
    #: As stored, so that what is removed can be kept.
    document: str
    drop: list[Deployment]
    evidence: list[Evidence]
    #: The dossier without them, or None when nothing is left of it.
    left: Dossier | None
    #: The product that a scanner's label means: they go there.
    move_to: str | None = None


def _file_name_only(e: Evidence, name: str) -> bool:
    """Whether a "Web asset N" observation is of a file and not of a product.

    Judged on what the observation says itself, so it holds when the asset has
    since been deleted, or its name cleared."""
    if not e.source.startswith("Web asset ") or "\nVersion re" in e.detail:
        return False                 # a banner or a person said what it is
    claimed = e.claim.removeprefix(f"Reported {name}; version ").partition(
        ". Not independently verified.")[0]
    return not is_asset_product(name, None if claimed == "unknown" else claimed,
                                e.applies_to)


def _list_only(e: Evidence, name: str) -> bool:
    """Whether a "Service N" observation is of a list stored as one product.

    On what it says itself, for a service that has changed since. What was
    written after lists were split says `_SPLIT` and is of one product."""
    lead = "Stored service product: "
    if not (e.source.startswith("Service ") and e.detail.startswith(lead)):
        return False
    product = e.detail.removeprefix(lead).partition("\nReported version: ")[0]
    return name_key(product) == name_key(name) and split_products(product) != [product]


def _label_for(name: str) -> str | None:
    """The product, when `name` is a scanner's label for one."""
    if split_products(name) != [name] or name_key(real := real_name(name)) == name_key(name):
        return None
    return real


@dataclass(frozen=True, slots=True)
class _Rules:
    """What makes an observation one of a false product.

    `bad` and `listed` hold (source, name key): a service or asset that says
    something else now was still right about the product it named before."""
    bad: frozenset[tuple[str, str]]
    listed: frozenset[tuple[str, str]]
    #: Also judge an observation on what it says itself.
    every: bool

    def reject(self, e: Evidence, name: str) -> bool:
        said = (e.source, name_key(name))
        return (said in self.bad
                or (said in self.listed and not e.detail.startswith(_SPLIT))
                or (self.every and (_file_name_only(e, name) or _list_only(e, name))))


def _take(rid: int, revision: int, document: str, doc: Dossier, drop: list[Deployment],
          junk: set[str], move_to: str | None) -> FalseProduct:
    gone = {d.id for d in drop}
    doc.deployments = [d for d in doc.deployments if d.id not in gone]
    kept = {i for x in (*doc.deployments, *doc.attempts, *doc.fingerprints)
            for i in x.evidence_ids}
    lost = [e for e in doc.evidence if e.id not in kept and e.id in junk]
    doc.evidence = [e for e in doc.evidence if e.id in kept or e.id not in junk]
    return FalseProduct(rid, revision, document, drop, lost,
                        None if _is_empty(doc) else doc, move_to)


def _is_empty(doc: Dossier) -> bool:
    return not (doc.deployments or doc.evidence or doc.attempts or doc.fingerprints
                or doc.summary or doc.vendor or doc.components or doc.research_question
                or doc.references or doc.completion_criteria or doc.sample)


#: One in every deployment of a stored dossier, and nowhere else: a quote
#: inside a string is escaped.
_PER_DEPLOYMENT = '"unknowns":'
_EVIDENCE = '"evidence":['
_decode = json.JSONDecoder().raw_decode


def _stored_evidence(document: str):
    """The evidence of a stored dossier, without building the rest of it."""
    at = document.find(_EVIDENCE)
    while at >= 0:
        items, at = _decode(document, at + len(_EVIDENCE) - 1)
        yield from (e for e in items if isinstance(e, dict) and "claim" in e)
        at = document.find(_EVIDENCE, at)


def _judge(rid: int, revision: int, name: str, document: str,
           rules: _Rules) -> FalseProduct | None:
    """Pure CPU, for `dossier_cpu`."""
    move_to = _label_for(name) if rules.every else None
    # Most dossiers have nothing to lose, and this says so at a fraction of
    # the time and memory that the model's ten thousand objects take.
    if move_to is None and not any(rules.reject(Evidence.model_construct(**e), name)
                                   for e in _stored_evidence(document)):
        return None
    doc = Dossier.model_validate_json(document)
    junk = {e.id for e in doc.evidence if _pristine(e, doc.name)
            and (move_to is not None or rules.reject(e, doc.name))}
    by_id = {e.id: e for e in doc.evidence}
    drop = [d for d in doc.deployments
            if d.evidence_ids and set(d.evidence_ids) <= junk and _untouched(d)
            and _as_imported(d, by_id)]
    return _take(rid, revision, document, doc, drop, junk, move_to) if drop else None


#: Dossiers with nothing to remove, as (id, revision, rules), with their number
#: of deployments: not read again by the next preview, or by the next call of a
#: cleanup that ran out of time.
_NOTHING_MAX = 50_000
_nothing: OrderedDict[tuple[int, int, int], int] = OrderedDict()
#: Characters of documents read between two returns of freed memory.
_TRIM_EVERY = 64 * 2**20


async def false_products(session: AsyncSession, project_id: int, *,
                         every: bool = False, counted: dict[int, int] | None = None):
    """Yield a `FalseProduct` per dossier with something to remove. Reads only.

    Only deployments whose every piece of evidence is a rejected observation
    and that nobody has worked on. `every` is the reviewed cleanup: it also
    judges observations whose asset or service is gone or has changed, and
    scanner labels. An import by itself removes none of those. It reads every
    dossier once, and `counted` gets the deployments of each."""
    bad: set[tuple[str, str]] = set()
    listed: set[tuple[str, str]] = set()
    slicer = Slicer()
    async for aid, url, name, version, source in await session.stream(select(
            WebAsset.id, WebAsset.url, WebAsset.name, WebAsset.version,
            WebAsset.version_source,
    ).where(WebAsset.project_id == project_id, WebAsset.name.is_not(None))
            .execution_options(yield_per=2000)):
        await slicer.tick()
        if not assetversions.names_product(name, version, url, source):
            bad.add((f"Web asset {aid}", name_key(name)))
    async for sid, product in await session.stream(select(Service.id, Service.product).join(
            Target).where(in_project(project_id), Service.product.is_not(None))
            .execution_options(yield_per=2000)):
        await slicer.tick()
        if product.strip() and not _names_something(product):
            bad.add((f"Service {sid}", name_key(product)))
        elif split_products(product) != [product]:
            # Imported as one product before lists were split; what was
            # written since the split says so and is kept.
            listed.add((f"Service {sid}", name_key(product)))
    if not (bad or listed or every):
        return
    names = {key for _, key in bad | listed}
    ids = {r.id: r.revision for r in await session.execute(select(
        KnownSoftware.id, KnownSoftware.name_key, KnownSoftware.revision)
        .where(KnownSoftware.project_id == project_id)) if every or r.name_key in names}
    rules = _Rules(frozenset(bad), frozenset(listed), every)
    sig, read = hash((rules.bad, rules.listed, every)), 0
    try:
        for rid in sorted(ids):
            await slicer.tick()
            known = _nothing.get((rid, ids[rid], sig))
            if known is not None:
                if counted is not None:
                    counted[rid] = known
                continue
            row = (await session.execute(select(
                KnownSoftware.revision, KnownSoftware.name, KnownSoftware.document)
                .where(KnownSoftware.id == rid))).first()
            if row is None:
                continue
            read += len(row.document)
            f = await dossier_cpu(_judge, rid, row.revision, row.name, row.document, rules)
            deployments = row.document.count(_PER_DEPLOYMENT)
            if counted is not None:
                counted[rid] = deployments
            if f is None:
                _nothing[(rid, row.revision, sig)] = deployments
                while len(_nothing) > _NOTHING_MAX:
                    _nothing.popitem(last=False)
            del row
            if f is not None:
                yield f
                del f
            if read > _TRIM_EVERY:
                heap.trim()
                read = 0
    finally:
        if read > _TRIM_EVERY // 8:
            heap.trim()


async def move_label(session: AsyncSession, project_id: int, f: FalseProduct
                     ) -> tuple[FalseProduct | None, dict]:
    """Give the product that a label means what the label's row has.

    -> (`f`, less what found no room there; what was added). An endpoint that
    the product has already is not added. In the caller's transaction, before
    `remove_false_product`."""
    key = name_key(f.move_to)
    _doc, blank = await revalidate(Dossier(name=f.move_to))
    await session.execute(insert(KnownSoftware).values(
        project_id=project_id, name=f.move_to, name_key=key, document=blank, revision=1)
        .on_conflict_do_nothing(index_elements=["project_id", "name_key"]))
    row = (await session.execute(select(KnownSoftware.id, KnownSoftware.document).where(
        KnownSoftware.project_id == project_id, KnownSoftware.name_key == key)
        .with_for_update())).one()
    doc = await parse_dossier(row.document)
    have = {d.endpoint for d in doc.deployments}
    seen = {e.id for e in doc.evidence}
    by_id = {e.id: e for e in f.evidence}
    old = json.loads(f.document)["name"]
    stay: set[str] = set()
    moved: dict = {"to": doc.name, "deployments": [], "evidence": []}
    for d in f.drop:
        if d.endpoint in have:
            continue
        of = [by_id[i] for i in d.evidence_ids if i in by_id]
        # Evidence that something else on the label's row still points to.
        if len(of) < len(d.evidence_ids) or max(
                len(doc.evidence) + len(of), len(doc.deployments) + 1) > _OBSERVATION_LIST_CAP:
            stay.add(d.id)
            continue
        for e in of:
            version = e.claim.removeprefix(f"Reported {old}; version ").partition(
                ". Not independently verified.")[0]
            if add_observation(doc, e.applies_to, None if version == "unknown" else version,
                               e.source, e.recorded_at, e.detail, seen_ev=seen):
                moved["evidence"].append(e.id)
        moved["deployments"].append(d.id)
    if moved["deployments"]:
        _doc, document = await revalidate(doc)
        await session.execute(update(KnownSoftware).where(KnownSoftware.id == row.id).values(
            document=document, revision=KnownSoftware.revision + 1, updated_at=utcnow())
            .execution_options(synchronize_session=False))
    if stay:
        drop = [d for d in f.drop if d.id not in stay]
        if not drop:
            return None, moved
        f = _take(f.id, f.revision, f.document, await parse_dossier(f.document), drop,
                  {i for d in drop for i in d.evidence_ids}, f.move_to)
    return f, moved


async def remove_false_product(session: AsyncSession, f: FalseProduct) -> bool:
    """Write one. Revision-guarded, so a concurrent edit wins; the caller
    commits. -> whether it was written."""
    mine = (KnownSoftware.id == f.id, KnownSoftware.revision == f.revision)
    if f.left is None:
        done = await session.execute(delete(KnownSoftware).where(*mine))
    else:
        _doc, document = await revalidate(f.left)
        done = await session.execute(update(KnownSoftware).where(*mine).values(
            document=document, revision=f.revision + 1, updated_at=utcnow())
            .execution_options(synchronize_session=False))
    return done.rowcount == 1


async def prune_false_products(session: AsyncSession, project_id: int) -> int:
    """Remove what earlier imports took for products and are not. -> count.

    What goes is kept in `software_cleanups`, like a cleanup somebody asked
    for (app/softwareclean.py)."""
    from .softwareclean import keep
    removed, run = 0, uuid4().hex
    async for f in false_products(session, project_id):
        if await remove_false_product(session, f):
            keep(session, project_id, run, "Oddjob", f)
            removed += len(f.drop)
        await session.commit()
    return removed


async def service_observations(session: AsyncSession, project_id: int):
    """The services pass of `observations`: every service with a product."""
    slicer = Slicer()
    rows = await session.execute(select(
        Service.id, Target.host, Service.port, Service.protocol, Service.product,
        Service.version, Service.method, Service.updated_at, Service.cpe,
        Service.banner, Service.name, Service.tunnel,
    ).join(Target).where(in_project(project_id), Service.product.is_not(None)))
    for (sid, host, port, protocol, product, version, method, observed, cpe,
         banner, sname, tunnel) in rows:
        await slicer.tick()
        if not product or not _names_something(product):
            continue
        endpoint = f"{host}:{port}/{protocol}"
        names = split_products(product)
        listed = names != [product]
        for name in dict.fromkeys(real_name(n) for n in names):
            # One version for a list belongs to one of them, and nothing
            # says which: it is quoted as evidence and claimed by none.
            yield Observation(
                name, endpoint, None if listed else version, f"Service {sid}", observed,
                (f"{_SPLIT} {product}\nVersion recorded for the whole list: "
                 f"{version or 'none'}" if listed else
                 f"Stored service product: {product}\nReported version: {version or 'unknown'}")
                + f"\nDetection method: {method or 'not recorded'}",
                kind="service", host=host, port=port,
                cpes=[] if listed else _cpe_list(cpe), banner=banner,
                method=method, service_name=sname, tunnel=tunnel)


#: The columns the web pass reads, in `web_row_observations`' order after
#: `target_id`. One tuple, so the full read here and `webobscache`'s reads
#: cannot read different things.
#:
#: A web row is one captured exchange, so when it was observed is when
#: it was captured: `created_at`. `updated_at` moves for bookkeeping
#: -- the page sweep stamping `scanned_at`, another tool merging into
#: `sources`, a fingerprint label -- and evidence keyed on it was
#: re-imported as a fresh observation every time one of those ran.
WEB_ROW = (WebAddress.target_id, WebAddress.id, WebAddress.url, WebAddress.tech,
           WebAddress.sources, WebAddress.created_at, WebAddress.extra)


def web_row_observations(wid: int, url: str, raw: str | None, sources: str | None,
                         observed: datetime, extra: str | None) -> list[Observation]:
    """The observations one detection-bearing exchange makes. Pure CPU and
    no I/O, so `webobscache` can run it in a worker thread."""
    out: list[Observation] = []
    # Rule matches and nuclei detections first, with the evidence
    # that explains them. Their labels are also in `tech` so the web
    # view shows them; those copies are skipped below rather than
    # imported a second time with less said about them.
    explained: set[str] = set()
    host, port = url_host_port(url)
    for name, version, source, detail, label in detections(wid, extra, sources):
        explained.add(label)
        out.append(Observation(real_name(name), url, version, source, observed, detail,
                               kind="nuclei" if source.startswith("Nuclei") else "rule",
                               host=host, port=port))
    if not raw:
        return out
    try:
        names = json.loads(raw)
    except (ValueError, TypeError):
        return out
    if not isinstance(names, list):
        return out
    for label in names:
        if not isinstance(label, str) or not label.strip() or label in explained:
            continue
        # httpx technology labels use Product:version; leave other text
        # untouched rather than guessing a release from arbitrary digits.
        name, sep, version = label.rpartition(":")
        if not sep or not version[:1].isdigit():
            name, version = label, ""
        out.append(Observation(real_name(name), url, version, f"Web exchange {wid}", observed, (
            f"Technology label: {label}\nSource: {sources or 'not recorded'}"),
            kind="tech", host=host, port=port))
    return out


async def asset_observations(session: AsyncSession, project_id: int):
    """The web-assets pass of `observations`: every named library."""
    slicer = Slicer()
    rows = await session.execute(select(
        WebAsset.id, WebAsset.url, WebAsset.name, WebAsset.version, WebAsset.updated_at,
        WebAsset.version_source, WebAsset.version_evidence,
    ).where(WebAsset.project_id == project_id, WebAsset.name.is_not(None)))
    for aid, url, name, version, observed, source, evidence in rows:
        await slicer.tick()
        # A bundler's hash, a video ID or a number is not a product (#13);
        # older rows and older ghosts still carry such names.
        if assetversions.names_product(name, version, url, source):
            host, port = url_host_port(url)
            # Said only where there is something to say: the text is part of
            # an observation's id, and a new one is a new observation.
            basis = {"header": "\nVersion read from the file's own header.",
                     "person": f"\nVersion recorded by hand: {_clip(evidence, 2000)}",
                     }.get(source or "", "")
            yield Observation(name, url, version, f"Web asset {aid}", observed, (
                f"Library inferred from asset: {name}\nReported version: {version or 'unknown'}"
                f"{basis}"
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


def observation_id(source: str, endpoint: str, detail: str, observed: datetime) -> str:
    """The evidence id one observation is recorded under. Shared by
    `add_observation` and the import's no-parse check (`_DossierIndex`), so
    the two cannot disagree about what is a duplicate."""
    return "obs-" + _digest(source, endpoint, detail, observed.isoformat())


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
    eid = observation_id(source, endpoint, detail, observed)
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
            unknowns=_AUTO_UNKNOWNS)
        doc.deployments.append(new_dep)
        if dep_by_ep is not None:
            dep_by_ep[endpoint] = new_dep
    else:
        # New observations may contradict a human assessment. Keep the claim
        # intact and add evidence for review instead of silently replacing it.
        deployment.evidence_ids.append(eid)
        # Filling in a version nobody had is not replacing a claim.
        if version and deployment.version == "Unknown" and _untouched(deployment):
            deployment.version = version
    return True


async def retract_versions(session: AsyncSession, project_id: int,
                           rejected: dict[str, str]) -> int:
    """Withdraw versions imported for `rejected` (endpoint -> version). -> count.

    Only the untouched, automatically imported claim: anything a person or an
    agent has since assessed stays as they left it.
    """
    urls, ids = sorted(rejected), set()
    for i in range(0, len(urls), 200):
        ids.update((await session.execute(select(KnownSoftware.id).where(
            KnownSoftware.project_id == project_id,
            or_(*(KnownSoftware.document.contains(u, autoescape=True)
                  for u in urls[i:i + 200]))))).scalars())
    done = 0
    for rid in sorted(ids):                      # each dossier once
        for _attempt in range(3):
            row = (await session.execute(
                select(KnownSoftware.revision, KnownSoftware.document)
                .where(KnownSoftware.id == rid))).first()
            if row is None:
                break
            doc = await parse_dossier(row.document)
            stale = [d for d in doc.deployments
                     if rejected.get(d.endpoint) == d.version
                     and d.basis == "Imported inventory · unverified"]
            if not stale:
                break
            for d in stale:
                d.version = "Unknown"
            _doc, document = await revalidate(doc)
            # Revision-guarded: an edit committed meanwhile is read again,
            # never overwritten.
            wrote = await session.execute(update(KnownSoftware).where(
                KnownSoftware.id == rid, KnownSoftware.revision == row.revision)
                .values(document=document, revision=row.revision + 1,
                        updated_at=utcnow())
                .execution_options(synchronize_session=False))
            if wrote.rowcount == 1:
                done += len(stale)
                break
    return done


class InventoryConflict(Exception):
    """A dossier changed while inventory was being merged into it."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _revalidate(d: Dossier) -> tuple[Dossier, str]:
    """Re-validate a dossier built up in place, and serialise it.

    Pure CPU on an object only the calling import holds; run in a worker
    thread so a large dossier does not hold the event loop (#511).
    """
    doc = Dossier.model_validate(d.model_dump())
    return doc, doc.model_dump_json()


# ------------------------------------------------- dossier CPU, off the loop
#
# A worker thread moves a parse off the event loop but NOT off the GIL
# (#565). pydantic-core builds every object of a saturated dossier -- ten
# thousand evidence entries and as many deployments -- under the GIL, and
# parts of it (the JSON scan, `model_dump`, `model_dump_json`) are pure Rust
# that never offers the GIL back at all. One such thread costs the loop a
# few switch intervals per wake-up; several at once on the default executor
# are a convoy: each time the loop thread gives the GIL up for I/O it queues
# behind every one of them to get it back. Production logged 1-2 s stalls
# with the loop idle and a worker thread inside `model_validate_json`.
#
# Two things here, each measured by `tests/dossierbench.py` (numbers in the
# PR for #565):
#
#   * ONE dossier parse or re-validation at a time (`dossier_cpu`). The lag a
#     thread inflicts grows with the number of CPU-bound threads, roughly
#     linearly, so capping them at one caps the stall at what one costs.
#   * Most refreshes need no parse at all (`_DossierIndex`): what the import
#     asks of a dossier before it changes it is only "is this observation
#     new, and is there room for it" -- the evidence ids and the count.
#
# Measured on the production interpreter (CPython 3.14.8, Linux), one
# saturated dossier: the longest single hold during a parse is not the
# parse itself but the full (gen 2) GC collection its allocation burst sets
# off -- ~0.1 s there, and it grows with how many parsed dossiers are alive
# at once. That is a second reason for one at a time, and the reason the
# best fix is not parsing at all.
#
# Things measured and NOT done, so nobody re-tries them blind:
#
#   * Dropping the per-field `Record.no_nul` validator for a raw-string
#     check. It makes a parse ~20% cheaper, but the loop lag did not improve
#     (one parse's worst hold got longer): the Python callback is where
#     pydantic offers the GIL back, so without it the pure-Rust stretches
#     between switch points get longer. The validator stays.
#   * A process pool. It would only help if the WHOLE merge (parse, add
#     observations, re-validate, dump) ran in the child: a parsed `Dossier`
#     sent back is unpickled under the GIL in one C call, which is worse
#     than the parse. With the index below a refresh parses a dossier only
#     when it is about to change it, one at a time, so what is left did not
#     justify a second process.

_dossier_sems: dict[asyncio.AbstractEventLoop, asyncio.Semaphore] = {}


def _dossier_sem() -> asyncio.Semaphore:
    # One per event loop: an asyncio.Semaphore binds to the first loop that
    # waits on it, and the tests run several loops in one process.
    loop = asyncio.get_running_loop()
    sem = _dossier_sems.get(loop)
    if sem is None:
        for old in [lp for lp in _dossier_sems if lp.is_closed()]:
            del _dossier_sems[old]
        sem = _dossier_sems[loop] = asyncio.Semaphore(1)
    return sem


async def dossier_cpu(fn, *args):
    """Run `fn(*args)` -- a dossier parse, re-validation or dump -- in a
    worker thread, never more than one at a time (see above).

    The permit is released when the THREAD finishes, not when the caller
    stops waiting: cancelling a caller cannot stop a running thread, and
    releasing on cancellation would let the next parse start beside it --
    the overlap this exists to prevent. So the thread's future is shielded
    and the permit goes back from its done callback."""
    sem = _dossier_sem()
    await sem.acquire()
    try:
        loop = asyncio.get_running_loop()
        ctx = contextvars.copy_context()       # as asyncio.to_thread does
        fut = loop.run_in_executor(None, functools.partial(ctx.run, fn, *args))
    except BaseException:
        sem.release()
        raise

    def done(f: asyncio.Future) -> None:
        sem.release()
        if not f.cancelled():
            f.exception()       # retrieved: a cancelled caller's error is not "never retrieved"

    fut.add_done_callback(done)
    return await asyncio.shield(fut)


async def parse_dossier(document: str) -> Dossier:
    """A stored document as a fresh `Dossier` the caller owns."""
    return await dossier_cpu(Dossier.model_validate_json, document)


async def revalidate(doc: Dossier) -> tuple[Dossier, str]:
    """`_revalidate` off the loop, one at a time."""
    return await dossier_cpu(_revalidate, doc)


@dataclass(frozen=True, slots=True)
class _DossierIndex:
    """What `import_inventory` needs to know about a stored dossier to decide
    that an observation changes nothing -- without parsing it.

    `add_observation` changes a dossier only when the observation's evidence
    id is not already there AND the evidence list is below the cap. So a
    dossier whose stored revision is unchanged, and for which every
    observation of this refresh is a known id or finds it full, is never
    parsed: a saturated dossier is parsed once per revision, not once per
    refresh. Immutable, so a concurrent import reading the same entry
    shares nothing it could change.
    """
    evidence: frozenset[str]
    full: bool

    @classmethod
    def of(cls, doc: Dossier) -> _DossierIndex:
        return cls(frozenset(e.id for e in doc.evidence),
                   len(doc.evidence) >= _OBSERVATION_LIST_CAP)

    def unchanged_by(self, eid: str) -> bool:
        return self.full or eid in self.evidence


#: `(KnownSoftware.id, revision)` -> `_DossierIndex`, least recently used
#: first. Bounded by the evidence ids held, not the entry count: one
#: saturated dossier is 10,000 ids (~1 MB), a small one a handful. The
#: whole inventory is deliberately not kept resident (see import_inventory),
#: and this is a small fraction of it -- ids only, never evidence bodies.
_INDEX_MAX_IDS = 500_000
_index: OrderedDict[tuple[int, int], _DossierIndex] = OrderedDict()
_index_ids = 0
#: Dossier documents parsed by import_inventory, for the tests.
index_parses = 0


def _index_get(key: tuple[int, int]) -> _DossierIndex | None:
    hit = _index.get(key)
    if hit is not None:
        _index.move_to_end(key)
    return hit


def _index_put(key: tuple[int, int], idx: _DossierIndex) -> None:
    global _index_ids
    old = _index.pop(key, None)
    if old is not None:
        _index_ids -= len(old.evidence)
    _index[key] = idx
    _index_ids += len(idx.evidence)
    while _index_ids > _INDEX_MAX_IDS and len(_index) > 1:
        _, dropped = _index.popitem(last=False)
        _index_ids -= len(dropped.evidence)


def forget_dossier_index() -> None:
    """Drop every kept index (tests; never needed for correctness: a key
    carries its revision, so a stale entry is simply never asked for)."""
    global _index_ids
    _index.clear()
    _index_ids = 0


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
    # First, so that no version known to be the site's own is imported (#53).
    if any((await assetversions.settle(session, project_id)).values()):
        await session.commit()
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
    # Products whose stored dossier has not been parsed this import, by what
    # a kept `_DossierIndex` says of it. An observation that index proves
    # changes nothing is skipped without a parse; the first one that may
    # change it parses the document then (#565).
    indexed: dict[str, _DossierIndex] = {}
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

    async def load(key: str, name: str) -> None:
        # Existing product: parse its stored document now. New one: start an
        # empty dossier. Either way, build its dedup indexes the once, here,
        # so the loop below stays O(1) per observation.
        global index_parses
        row = rows.get(key)
        if row is not None:
            # In a worker thread, one at a time (`dossier_cpu`): a saturated
            # dossier is thousands of evidence entries and its parse is real
            # CPU under the GIL (#511, #565). The input is a plain string and
            # the result a fresh pydantic object nothing else holds.
            d = await parse_dossier(await session.scalar(
                select(KnownSoftware.document).where(KnownSoftware.id == row.id)))
            index_parses += 1
            _index_put((row.id, row.revision), _DossierIndex.of(d))
        else:
            d = Dossier(name=name.strip())
        indexed.pop(key, None)
        docs[key] = d
        ev_seen[key] = {e.id for e in d.evidence}
        dep_by_ep[key] = {dep.endpoint: dep for dep in d.deployments}

    async for name, endpoint, version, source, observed, detail in inventory(
            session, project_id, web_where=web_where):
        key = name_key(name)
        if key not in docs:
            if key not in indexed:
                row = rows.get(key)
                hit = _index_get((row.id, row.revision)) if row is not None else None
                if hit is None:
                    await load(key, name)
                else:
                    indexed[key] = hit
            if key in indexed:
                if indexed[key].unchanged_by(
                        observation_id(source, endpoint, detail, observed)):
                    continue
                await load(key, name)
        if add_observation(docs[key], endpoint, version, source, observed, detail,
                           seen_ev=ev_seen[key], dep_by_ep=dep_by_ep[key]):
            changed.add(key)
            observations += 1
    created = 0
    slicer = Slicer()
    written: list[tuple[tuple[int, int], _DossierIndex]] = []
    new_rows: dict[str, KnownSoftware] = {}
    for key in changed:
        # A dossier can hold thousands of evidence entries; re-validating
        # and serialising each is real CPU, so the loop is sliced too.
        await slicer.tick()
        doc, document = await revalidate(docs[key])
        if key not in rows:
            new_rows[key] = KnownSoftware(project_id=project_id, name=doc.name, name_key=key,
                                          document=document, revision=1)
            session.add(new_rows[key])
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
            # Kept only once the commit below lands: the revision it is
            # keyed by exists only then.
            written.append(((row.id, row.revision + 1), _DossierIndex.of(doc)))
    try:
        # Flushed first so a created row's id is known (and read now, before
        # the commit expires the object): the read-back check below needs
        # it -- a row deleted and re-created under the same name between
        # the commit and that read must not pass as this import's.
        await session.flush()
        created_ids = {key: obj.id for key, obj in new_rows.items()}
        await session.commit()
    except IntegrityError as e:
        await session.rollback()
        raise InventoryConflict(
            "This software name already exists; refresh the catalog.") from e
    for k, idx in written:
        _index_put(k, idx)
    # The dossiers as this import left them, read back.
    now = {r.name_key: (r.id, r.revision) for r in (await session.execute(
        select(KnownSoftware.id, KnownSoftware.name_key, KnownSoftware.revision)
        .where(KnownSoftware.project_id == project_id))).all()}
    after = frozenset(now.values())
    # But every dossier must be exactly as THIS import left it: the same
    # id, at its revision unchanged, one up where it wrote, and 1 where it
    # created one (any later writer moves the revision; a delete and
    # re-create changes the id).
    # Anything else means another writer committed during the import -- an
    # edit that removed evidence, say -- and the observations this import
    # skipped as "already there" (by a kept `_DossierIndex`, or a parse
    # made before that edit) were judged against the old document. Record
    # a signature no real state has, so the next refresh is a full read
    # and re-adds what the edit removed, rather than taking that writer's
    # revision as this import's and never looking again (#565 review).
    expect = {key: (r.id, r.revision + (key in changed)) for key, r in rows.items()}
    expect.update({key: (rid, 1) for key, rid in created_ids.items()})
    if any(now.get(key) != want for key, want in expect.items()):
        after = frozenset({(-1, -1)})
    await web_done(after)
    result = {"created": created, "updated": len(changed) - created, "observations": observations}
    # Last, once the merge is in: a merge that fails leaves nothing deleted,
    # and a removal is always in a result the caller announces.
    count = 0
    if full or project_id not in _pruned:
        count = await prune_false_products(session, project_id)
        _pruned.add(project_id)
    if count:
        log.info("pruned %d false software deployments, project %d", count, project_id)
        result["removed"] = count       # callers invalidate and announce on it too
    return result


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
