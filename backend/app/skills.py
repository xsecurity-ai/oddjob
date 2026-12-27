"""Skills: Markdown playbooks the agent loads on demand.

A skill is `skills/<slug>/SKILL.md` -- a YAML front-matter header and a
Markdown body. Oddjob already ships this shape for product-usage guides
(`oddjob-reports`, `oddjob-software`), each read by a bespoke loader
(`reports_skill.py`) and surfaced by a bespoke tool (`reports_guide`); the
body is injected as a tool result, not carried in the system prompt. This
module generalises that one-off pattern into a single loader over the whole
tree, so a new skill is a file, not a loader + a tool.

On top of the existing `name`/`description` header it adds OPTIONAL fields
for *technique* skills -- `triggers` (match hints the index ranks against a
host, Phase 1.2), `roe_tier` (blast radius, Phase 4.1), `ghost_tasks`. A
usage guide that omits them still loads: the extra fields describe when to
*fire* a skill, which a "how to write a report" guide does not need.

Validation is strict and early, like `pocscript.check`: a malformed skill
is rejected with the offending field named, never half-loaded. Unknown
front-matter keys are refused, so a typo in a trigger name is a loud error
rather than a skill that silently never fires.
"""
from __future__ import annotations

import functools
import pathlib
from dataclasses import dataclass, field

import yaml

#: Where the shipped skills live: backend/skills/<slug>/SKILL.md.
SKILLS_DIR = pathlib.Path(__file__).resolve().parent.parent / "skills"

#: What a skill may ask the agent to do, in rising order of blast radius.
#: `recon` runs freely; `active` needs the same plan-confirm Ghost tasking
#: already uses; `operator-go` is drafted for a human to run. Enforced in
#: roe.py (roadmap Phase 4.1); here the tier is only validated.
ROE_TIERS = ("recon", "active", "operator-go")

REQUIRED = ("name", "description")
OPTIONAL = ("category", "keywords", "triggers", "roe_tier", "ghost_tasks", "version")
ALLOWED = set(REQUIRED) | set(OPTIONAL)

#: The labels a shipped skill may carry (docs/reference.md, "Naming a skill").
#: A custom skill may use its own.
CATEGORIES = (
    "Active Directory", "AI and LLM", "API", "CI/CD", "Cloud and containers",
    "Exploitation", "Forensics", "Industrial control systems", "IoT and hardware",
    "Mobile", "Planning", "Platforms and frameworks", "Post-exploitation",
    "Product guides", "Reconnaissance", "Reporting", "Reverse engineering",
    "Smart contracts", "Social engineering", "Source code review", "Supply chain",
    "Threat actors", "Threat intelligence", "Web", "Wireless")

MAX_SKILL = 100_000


class SkillRejected(ValueError):
    pass


@dataclass(frozen=True)
class Skill:
    slug: str
    name: str
    description: str
    body: str
    #: Match hints against a host's fingerprints/ports/services, e.g.
    #: "port:443", "service:ftps", "fingerprint:drupal". The index does the
    #: matching (Phase 1.2). Empty for a usage guide that is not a technique.
    triggers: list[str] = field(default_factory=list)
    #: None for a usage guide; one of ROE_TIERS for a technique skill.
    roe_tier: str | None = None
    ghost_tasks: list[str] = field(default_factory=list)
    version: str = "0.0.0"
    #: What the page groups it under.
    category: str = ""
    #: Search terms the name and description leave out. They only help a search
    #: find the skill: unlike `triggers`, they never match it to a host.
    keywords: list[str] = field(default_factory=list)


def _split(text: str) -> tuple[dict, str]:
    """(front-matter dict, body). Rejects anything without a closed header."""
    t = (text or "").replace("\r\n", "\n")
    if not t.startswith("---\n"):
        raise SkillRejected("missing the '---' front-matter header")
    try:
        _, fm, body = t.split("---\n", 2)
    except ValueError as e:
        raise SkillRejected("the front-matter header is not closed with '---'") from e
    try:
        meta = yaml.safe_load(fm) or {}
    except yaml.YAMLError as e:
        raise SkillRejected(f"front-matter is not valid YAML: {e}") from e
    if not isinstance(meta, dict):
        raise SkillRejected("front-matter must be a mapping of fields")
    return meta, body.strip()


def parse(slug: str, text: str) -> Skill:
    """A Skill, if the text is a well-formed one. SkillRejected says why not."""
    if len(text or "") > MAX_SKILL:
        raise SkillRejected(f"the skill is over {MAX_SKILL} characters")
    meta, body = _split(text)
    extra = set(meta) - ALLOWED
    if extra:
        raise SkillRejected(f"unknown front-matter field(s): {', '.join(sorted(extra))}")
    for k in REQUIRED:
        if not meta.get(k):
            raise SkillRejected(f"missing required field: {k}")
    tier = meta.get("roe_tier")
    if tier is not None and tier not in ROE_TIERS:
        raise SkillRejected(f"roe_tier must be one of {ROE_TIERS}, not {tier!r}")
    triggers = meta.get("triggers") or []
    if not isinstance(triggers, list) or not all(isinstance(x, str) for x in triggers):
        raise SkillRejected("triggers must be a list of strings")
    tasks = meta.get("ghost_tasks") or []
    if not isinstance(tasks, list) or not all(isinstance(x, str) for x in tasks):
        raise SkillRejected("ghost_tasks must be a list of strings")
    keywords = meta.get("keywords") or []
    if not isinstance(keywords, list) or not all(isinstance(x, str) for x in keywords):
        raise SkillRejected("keywords must be a list of strings")
    category = meta.get("category") or ""
    if not isinstance(category, str):
        raise SkillRejected("category must be text")
    if not body:
        raise SkillRejected("the skill body is empty")
    return Skill(slug=slug, name=str(meta["name"]),
                 description=str(meta["description"]), body=body,
                 triggers=list(triggers), roe_tier=tier, ghost_tasks=list(tasks),
                 version=str(meta.get("version") or "0.0.0"),
                 category=category, keywords=list(keywords))


def load_one(path: pathlib.Path) -> Skill:
    return parse(path.parent.name, path.read_text(encoding="utf-8"))


@functools.lru_cache(maxsize=4)
def _parsed(files: tuple[tuple[pathlib.Path, int, int], ...]) -> tuple[Skill, ...]:
    """Parsing them all takes long enough to hold up every other request."""
    return tuple(load_one(p) for p, _, _ in files)


def load_all(root: pathlib.Path | None = None) -> list[Skill]:
    """Every shipped skill, by slug. A malformed one fails the load loudly
    rather than being skipped -- a broken skill in the tree is a bug, and
    the skillstest suite is what keeps the tree parseable."""
    root = root or SKILLS_DIR
    found = []
    for p in sorted(root.glob("*/SKILL.md")):
        st = p.stat()
        found.append((p, st.st_mtime_ns, st.st_size))
    return list(_parsed(tuple(found)))
