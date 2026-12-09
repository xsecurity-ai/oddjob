"""Software research records shared by the UI and API callers.

    Observations are evidence; version confidence is a researcher's claim.
    Importing scanner inventory must never turn a reported version (or nmap's
    service-match score) into a verified version or a probability.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime
from typing import Annotated, Literal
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
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Service, Target, WebAddress, WebAsset, utcnow
from .targetshare import in_project

Short = Annotated[str, Field(max_length=255)]
Note = Annotated[str, Field(max_length=65536)]
FileText = Annotated[str, StringConstraints(strip_whitespace=False), Field(max_length=65536)]
Identifier = Annotated[str, Field(min_length=1, max_length=80, pattern=r"^[\w.-]+$")]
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
    evidence_ids: list[Identifier] = Field(default_factory=list, max_length=10000)
    intelligence: RowIntelligence = Field(default_factory=RowIntelligence)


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
        "confidence": deployment.confidence,
        "confidence_by": deployment.assessed_by,
        "template_id": attached.id if attached else None,
        "template_revision": attached.revision if attached else None,
        "template_has_result": template is not None,
        "source_count": sum(link.kind == "source" for link in intel.related_links),
        "binary_count": sum(link.kind == "binary" for link in intel.related_links),
    }


class Attempt(Record):
    id: Identifier
    method: Annotated[str, Field(min_length=1, max_length=255)]
    endpoint: Note = ""
    outcome: Literal["identified", "partial", "inconclusive", "refused", "failed"]
    result: Note = ""
    source: Short = ""
    recorded_at: datetime = Field(default_factory=utcnow)
    evidence_ids: list[Identifier] = Field(default_factory=list, max_length=10000)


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
    evidence_ids: list[Identifier] = Field(default_factory=list, max_length=10000)


class Dossier(Record):
    name: Annotated[str, Field(min_length=1, max_length=255)]
    vendor: Short = ""
    summary: Note = ""
    components: Note = ""
    research_question: Note = ""
    references: Note = ""
    completion_criteria: Note = ""
    sample: bool = False
    deployments: list[Deployment] = Field(default_factory=list, max_length=10000)
    evidence: list[Evidence] = Field(default_factory=list, max_length=10000)
    attempts: list[Attempt] = Field(default_factory=list, max_length=10000)
    fingerprints: list[Fingerprint] = Field(default_factory=list, max_length=10000)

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


async def inventory(session: AsyncSession, project_id: int):
    """Yield existing observations only. No probes, DNS, or agent tasks.

    Exact labels are grouped case-insensitively; alias resolution is a
    researcher decision. Source IDs and observation timestamps survive import.
    Raw exchanges are deliberately not copied into this general-purpose view.
    """
    rows = await session.execute(select(
        Service.id, Target.host, Service.port, Service.protocol, Service.product,
        Service.version, Service.method, Service.updated_at,
    ).join(Target).where(in_project(project_id), Service.product.is_not(None)))
    for sid, host, port, protocol, product, version, method, observed in rows:
        if product and product.strip():
            endpoint = f"{host}:{port}/{protocol}"
            yield product, endpoint, version, f"Service {sid}", observed, (
                f"Stored service product: {product}\nReported version: {version or 'unknown'}"
                f"\nDetection method: {method or 'not recorded'}")

    rows = await session.execute(select(
        WebAddress.id, WebAddress.url, WebAddress.tech, WebAddress.sources,
        WebAddress.updated_at,
    ).join(Target, Target.id == WebAddress.target_id).where(
        in_project(project_id), WebAddress.tech.is_not(None)))
    for wid, url, raw, sources, observed in rows:
        try:
            names = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if not isinstance(names, list):
            continue
        for label in names:
            if not isinstance(label, str) or not label.strip():
                continue
            # httpx technology labels use Product:version; leave other text
            # untouched rather than guessing a release from arbitrary digits.
            name, sep, version = label.rpartition(":")
            if not sep or not version[:1].isdigit():
                name, version = label, ""
            yield name, url, version, f"Web exchange {wid}", observed, (
                f"Technology label: {label}\nSource: {sources or 'not recorded'}")

    rows = await session.execute(select(
        WebAsset.id, WebAsset.url, WebAsset.name, WebAsset.version, WebAsset.updated_at,
    ).where(WebAsset.project_id == project_id, WebAsset.name.is_not(None)))
    for aid, url, name, version, observed in rows:
        if name and name.strip():
            yield name, url, version, f"Web asset {aid}", observed, (
                f"Library inferred from asset: {name}\nReported version: {version or 'unknown'}"
                "\nA library reference does not establish ownership of its hosting server.")


def add_observation(doc: Dossier, endpoint: str, version: str | None,
                    source: str, observed: datetime, detail: str) -> bool:
    eid = "obs-" + _digest(source, endpoint, detail, observed.isoformat())
    if any(e.id == eid for e in doc.evidence):
        return False
    doc.evidence.append(Evidence(
        id=eid, title=source, source=source, applies_to=endpoint,
        claim=f"Reported {doc.name}; version {version or 'unknown'}. Not independently verified.",
        detail=detail, recorded_at=observed))
    did = "dep-" + _digest(endpoint)
    deployment = next((d for d in doc.deployments if d.endpoint == endpoint), None)
    if deployment is None:
        doc.deployments.append(Deployment(
            id=did, endpoint=endpoint, version=version or "Unknown",
            basis="Imported inventory · unverified", assessed_by=source,
            assessed_at=observed, evidence_ids=[eid],
            unknowns="Independent product/version verification and deployment configuration."))
    else:
        # New observations may contradict a human assessment. Keep the claim
        # intact and add evidence for review instead of silently replacing it.
        deployment.evidence_ids.append(eid)
    return True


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


IntelChange = Annotated[
    FileChange | LinkChange | TemplateChange | ConfidenceChange,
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
