"""Report packs: the authoring rules a report is written under.

A pack is a small bundle of guidance -- a template, a voice, the sections a
report must have, the severity labels the customer uses, the language they
want, plus any further documents and worked examples -- held under version
control of its own so a report can say exactly which rules it was written
to.

**Why packs exist at all.** Before this, a report was produced by one hard
coded generator with one hard coded layout. Every customer wanted something
slightly different, and every difference was a code change. A pack moves
that difference into data: the starter packs ship read-only with the app,
a project can clone one and edit it, and the report pins the pack *revision*
it was written under. Editing a pack afterwards does not silently change
what an old report claims to follow -- upgrading is an explicit act with a
new revision, and the old revision stays readable.

The built-in ones are seeded from the `reporting` skill's own guidance (see
`backend/skills/oddjob-reports/SKILL.md`), which is where the section lists,
the voice rules and the severity vocabulary come from. They are *cloned at
seed time*, not read from the skill at request time: a skill file edited
later must not change what an already-issued report said it followed.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

#: A pack manifest may not exceed these. Decided here rather than at the
#: call site so import, clone and create all refuse the same things.
MAX_DOCS = 64
MAX_DOC_BYTES = 256 * 1024
MAX_MANIFEST_BYTES = 64 * 1024

#: The severity vocabulary a pack may use. Fixed because the UI colours and
#: the report's own sorting are driven from these names; a pack chooses which
#: are in use and what they are CALLED, not what they are.
SEVERITY_KEYS = ("critical", "high", "medium", "low", "info")

DEFAULT_SEVERITIES = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
}

#: Doc names with meaning beyond "an extra file": the authoring pipeline
#: reads these by name, so a pack that omits them is still valid but the
#: agent has less to work from. Named rather than positional -- a pack's
#: files are a tree, and a tree has no order.
WELL_KNOWN_DOCS = {
    "template.md": "The report template: the headings a report must have, in order.",
    "voice.md": "How the report must sound; the shared voice rules for this customer.",
    "examples/README.md": "An index of worked examples in examples/.",
}

_SLUG = re.compile(r"[^a-z0-9]+")


def slug(text: str) -> str:
    """A pack id from a name. Lowercase, hyphenated, never empty."""
    s = _SLUG.sub("-", (text or "").strip().lower()).strip("-")
    return s[:60] or "pack"


@dataclass
class PackDoc:
    """One file in a pack. `path` is relative and may not escape the pack."""
    path: str
    text: str


@dataclass
class PackManifest:
    """The rules half of a pack. JSON-serialisable as a whole.

    Everything here is a *statement of rules*, not a rendered document. A
    report that cites this manifest at revision N is claiming to have been
    written under exactly these rules -- which is why the manifest is
    snapshotted per revision and never updated in place.
    """
    summary: str = ""
    #: The report kinds this pack is for: "finding", "daily_status", or a
    #: customer's own name. Free-form so a new kind needs no migration.
    kinds: list[str] = field(default_factory=lambda: ["finding"])
    #: The headings a report must contain, in order. The linter and the
    #: authoring agent both read this; the manifest is the contract.
    required_sections: list[str] = field(default_factory=list)
    #: severity key -> the label this customer uses for it.
    severities: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_SEVERITIES))
    #: BCP-47-ish: "en-GB", "en-US". Choosing is a statement, not a guess.
    language: str = "en-GB"
    #: British/American/plain spelling and the like.
    spelling: str = ""
    #: Any other rule the customer cares about, as name -> value. Kept
    #: free-form so pack authors are not blocked on a migration.
    rules: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        return {
            "summary": self.summary,
            "kinds": list(self.kinds),
            "required_sections": list(self.required_sections),
            "severities": dict(self.severities),
            "language": self.language,
            "spelling": self.spelling,
            "rules": dict(self.rules),
        }

    @classmethod
    def from_json(cls, raw: Any) -> PackManifest:
        """Coerce anything the API accepted into a manifest.

        Deliberately forgiving about *shape* (a hand-written manifest may
        omit half the keys) and strict about *types* (a list of sections
        that is not a list of strings is refused at the route, and anything
        that survives to here is coerced).
        """
        d = raw if isinstance(raw, dict) else {}
        sev = d.get("severities")
        severities = dict(DEFAULT_SEVERITIES)
        if isinstance(sev, dict):
            for k, v in sev.items():
                key = str(k).strip().lower()
                if key in SEVERITY_KEYS and isinstance(v, str) and v.strip():
                    severities[key] = v.strip()[:40]
        return cls(
            summary=str(d.get("summary") or "")[:4000],
            kinds=[str(k)[:40] for k in (d.get("kinds") or ["finding"])
                   if str(k).strip()] or ["finding"],
            required_sections=[str(s)[:200] for s in (d.get("required_sections") or [])
                               if str(s).strip()],
            severities=severities,
            language=str(d.get("language") or "en-GB")[:20],
            spelling=str(d.get("spelling") or "")[:200],
            rules=d.get("rules") if isinstance(d.get("rules"), dict) else {},
        )


@dataclass
class Pack:
    """A whole pack: manifest plus its documents. What import/export moves."""
    id: str
    name: str
    manifest: PackManifest
    docs: list[PackDoc]

    def doc(self, path: str) -> PackDoc | None:
        return next((d for d in self.docs if d.path == path), None)

    def to_json(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "manifest": self.manifest.to_json(),
            "documents": [{"path": d.path, "text": d.text} for d in self.docs],
        }

    @classmethod
    def from_json(cls, raw: Any) -> Pack:
        d = raw if isinstance(raw, dict) else {}
        docs = [
            PackDoc(path=str(x.get("path") or ""), text=str(x.get("text") or ""))
            for x in (d.get("documents") or []) if isinstance(x, dict)
        ]
        return cls(
            id=slug(str(d.get("id") or d.get("name") or "pack")),
            name=str(d.get("name") or "Pack")[:200],
            manifest=PackManifest.from_json(d.get("manifest")),
            docs=docs,
        )


def manifest_json(manifest: PackManifest) -> str:
    """Canonical JSON for storage and hashing.

    Sorted keys and no whitespace, so the same manifest always hashes to the
    same digest -- the revision's `sha256` is a check that the rules a report
    cites are the rules that were stored, and that only works if the
    serialisation is stable.
    """
    return json.dumps(manifest.to_json(), sort_keys=True, separators=(",", ":"))


def pack_digest(manifest: PackManifest, docs: list[PackDoc]) -> str:
    """sha256 over the manifest AND every document, path and text.

    Hashing the manifest alone would let a document change under a warm
    reference. The digest is what an import/export round-trip is checked
    against, so it has to cover everything the pack carries.
    """
    h = hashlib.sha256()
    h.update(manifest_json(manifest).encode())
    for d in sorted(docs, key=lambda d: d.path):
        h.update(b"\x00")
        h.update(d.path.encode())
        h.update(b"\x00")
        h.update(hashlib.sha256(d.text.encode()).hexdigest().encode())
    return h.hexdigest()


# ---------------------------------------------------------------- validation
class PackError(ValueError):
    """A pack that cannot be stored, with a reason a person can act on."""


_PATH_OK = re.compile(r"^[A-Za-z0-9._/-]+$")


def check_path(path: str) -> str:
    """Normalise and vet one document path.

    Refuses traversal, absolute paths, backslashes, empty segments and
    names that are not plain ASCII identifiers with an extension. The
    bundle is exported to a directory and re-imported; a path that escapes
    that directory is an import vulnerability, not a naming preference.
    """
    p = (path or "").strip().replace("\\", "/")
    if not p:
        raise PackError("a document has no path")
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p):
        raise PackError(f"{p!r}: use a path relative to the report type, not an absolute one")
    parts = p.split("/")
    if any(seg in ("", ".", "..") for seg in parts):
        raise PackError(f"{p!r}: '..', '.' and empty segments are not allowed")
    if not _PATH_OK.match(p):
        raise PackError(f"{p!r}: only letters, digits, dot, dash, underscore and /")
    if len(p) > 200:
        raise PackError(f"{p!r}: the path is longer than 200 characters")
    return p


def validate(manifest: PackManifest, docs: list[PackDoc]) -> None:
    """Refuse a pack that could not be exported, imported or read back."""
    if not manifest.summary.strip():
        raise PackError("the manifest needs a summary: what the report type is for")
    if not manifest.kinds:
        raise PackError("the manifest needs at least one kind (finding, daily_status, ...)")
    if len(manifest.kinds) > 10:
        raise PackError("at most 10 kinds per report type")
    if len(manifest.required_sections) > 60:
        raise PackError("at most 60 required sections")
    if any(len(s) > 200 for s in manifest.required_sections):
        raise PackError("a required section name is longer than 200 characters")
    if len(docs) > MAX_DOCS:
        raise PackError(f"at most {MAX_DOCS} documents per report type")
    seen: set[str] = set()
    for d in docs:
        p = check_path(d.path)
        if p in seen:
            raise PackError(f"two documents are both called {p!r}")
        seen.add(p)
        if len(d.text.encode()) > MAX_DOC_BYTES:
            raise PackError(f"{p}: larger than {MAX_DOC_BYTES // 1024} KB")
    if len(manifest_json(manifest).encode()) > MAX_MANIFEST_BYTES:
        raise PackError(f"the manifest is larger than {MAX_MANIFEST_BYTES // 1024} KB")


# ------------------------------------------------------------ starter packs
# The documents are module-level constants rather than inline strings so
# the manifest rules above and the prose below can be read and diffed
# separately -- and so a future pack can compose them.

_FINDING_TEMPLATE = """# {{title}}

## Identifier and title
{{identifier}} — {{test_window}}. Operator: {{author}}.

## Affected target and scope
{{system}}, {{endpoint}}, tested as {{access}}. Scope boundary: {{scope_limit}}.

## Description
Expected boundary, observed weakness, supported mechanism. Label any
root-cause hypothesis as a hypothesis.

## Reproduction
Recorded steps and prerequisites. Say what was actually run and when; a
proposed replay that was not run is not history.

## Evidence
The decisive excerpt or screenshot, the control it was compared against,
and where the complete record is.

## Impact and severity
What the demonstrated capability lets someone do in the customer's terms,
the prerequisite, and the limit. Severity as proposed by {{author}}, with
the customer as the owner of the final decision.

## Remediation and retest
The boundary-specific fix, compensating controls that are justified, and
an observable retest of the demonstrated stage.
"""

_FINDING_VOICE = """Write so the opening sentence is useful on its own: name the
weakness or capability, the system and the consequence before the mechanism.

Use connected paragraphs for explanation and numbered steps for procedure.
Do not put a bold label on every paragraph or create a subheading for each
requested detail. Avoid em dashes, decorative arrows and rhetorical
contrasts; prefer periods, commas and straight quotes.

Keep material limits beside the claim they qualify. A scoped negative is
not a universal. "Could not determine" is not "absent".

Preserve exact identifiers, URLs, status codes, ports, versions, CVEs and
dates. Approximate scale only with an honest unit and basis.
"""

_EXAMPLES_README = """# Examples

Worked examples for this pack go here. The repository ships none, on
purpose: an example carries a real engagement's facts, and a public
repository must not. Add examples to a project's clone of this pack.
"""

_DAILY_TEMPLATE = """# {{customer}} — daily status, {{date}}

## Summary
Two or three sentences: what was done and what it means for the engagement.

## Work completed
| Area | What was done | Outcome |
|---|---|---|
| {{area}} | {{action}} | {{outcome}} |

## Findings raised
Raised today only. Say the severity, the system and the consequence; the
full finding is delivered separately.

## Blocked and pending
What stopped work, who or what is needed, and since when. Say "not
determined" rather than guessing an answer.

## Next 24 hours
The plan for the next working day, and what it depends on.
"""

_DAILY_VOICE = """A status report is read by a sponsor who has ten minutes. Lead with the
outcome, not the method.

Counts carry their unit and their population. Ten "critical" from a scanner
are not ten exploitable criticals; say which you mean.

Plans are not completed work, and a proposed fix is not a verified one.
"""

#: The built-in, read-only packs. Cloned into `report_packs` at seed time so
#: a project can fork them and a report can pin them -- but the clone source
#: is marked `builtin` and the API never edits it in place. Changing a
#: starter means changing this file and letting the next startup clone the
#: new revision; an issued report keeps the revision it cites.
STARTER_PACKS: list[Pack] = [
    Pack(
        id="individual-finding",
        name="Individual Finding",
        manifest=PackManifest(
            summary=(
                "One customer-facing security finding: what the actor can do, to "
                "what, on which system, with the evidence that establishes it and "
                "the limits of that evidence."),
            kinds=["finding"],
            required_sections=[
                "Identifier and title",
                "Affected target and scope",
                "Description",
                "Reproduction",
                "Evidence",
                "Impact and severity",
                "Remediation and retest",
            ],
            language="en-GB",
            spelling="British English (authorised, organisation). Plain punctuation.",
            rules={
                "open_with": "the established weakness or outcome, the access "
                             "required, the affected system and the consequence",
                "evidence": "one decisive redacted exhibit inline, plus a precise "
                            "full-record locator when one was supplied",
                "severity": "attribute the rating; never infer HIGH by default",
                "omit_empty": True,
            },
        ),
        docs=[
            PackDoc("template.md", _FINDING_TEMPLATE),
            PackDoc("voice.md", _FINDING_VOICE),
            PackDoc("examples/README.md", _EXAMPLES_README),
        ],
    ),
    Pack(
        id="daily-status",
        name="Daily Status",
        manifest=PackManifest(
            summary=(
                "A daily assessment status report: what was tested, what was "
                "found, what changed since yesterday, what is blocked and what "
                "happens next."),
            kinds=["daily_status"],
            required_sections=[
                "Summary",
                "Work completed",
                "Findings raised",
                "Blocked and pending",
                "Next 24 hours",
            ],
            language="en-GB",
            spelling="British English.",
            rules={
                "audience": "the engagement sponsor, not the tester",
                "counts": "state the population and the unit for every count",
                "no_inflation": True,
            },
        ),
        docs=[
            PackDoc("template.md", _DAILY_TEMPLATE),
            PackDoc("voice.md", _DAILY_VOICE),
        ],
    ),
]

STARTER_BY_ID = {p.id: p for p in STARTER_PACKS}
