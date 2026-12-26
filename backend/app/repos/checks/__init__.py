"""The checks a model applies to source code: what to look for, and where.

Built in: `catalog/`, imported from agentgg-agents by
scripts/import-source-checks.py (see catalog/SOURCE.json for the pin).
A project can switch any of them off and add its own (`RepositoryCheck`).

A check is text that a model is told and patterns that run over somebody
else's files, so both are held to rules whoever wrote it: patterns must
compile in RE2, which runs in linear time whatever the file contains, and the
text is given to the model as advice under Oddjob's own instructions, which
say what it may do (`prompts.py`).
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

import re2
import yaml

CATALOG = Path(__file__).with_name("catalog")
SEMGREP = CATALOG / "semgrep"
SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{1,79}$")
NOISE = ("precise", "normal", "noisy")
MAX_TEXT = 40_000
MAX_PATTERNS = 40
MAX_PATTERN = 600
FILES_PER_BATCH = 5

_OPTS = re2.Options()
_OPTS.log_errors = False
_OPTS.max_mem = 16 << 20


class BadCheck(ValueError):
    """Not usable, in words for the person who wrote it."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Pattern:
    regex: str
    label: str = ""
    #: Which files it is looked for in. Empty: the check's own files.
    globs: tuple[str, ...] = ()
    not_globs: tuple[str, ...] = ()


@dataclass(frozen=True)
class Check:
    slug: str
    name: str
    description: str
    text: str
    category: str = "custom"
    noise: str = "normal"
    references: tuple[str, ...] = ()
    #: Any one of these has to be somewhere in the repository.
    needs: tuple[Pattern, ...] = ()
    #: In words, for what a pattern cannot say. Told to the model.
    applies: str = ""
    files: tuple[str, ...] = ()
    not_files: tuple[str, ...] = ()
    #: The lines to start from. None: the whole of each file.
    lines: tuple[Pattern, ...] = ()
    semgrep: tuple[str, ...] = ()
    batch: int = FILES_PER_BATCH
    proof: str = ""
    built_in: bool = True
    digest: str = field(default="", compare=False)

    @property
    def rank(self) -> int:
        return NOISE.index(self.noise)


def glob_regex(glob: str) -> str:
    """`**/*.{js,ts}` as an anchored RE2 pattern over a relative path."""
    out, i, depth = [], 0, 0
    while i < len(glob):
        c = glob[i]
        if glob.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if glob.startswith("**", i):
            out.append(".*")
            i += 2
            continue
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "{":
            depth += 1
            out.append("(?:")
        elif c == "}" and depth:
            depth -= 1
            out.append(")")
        elif c == "," and depth:
            out.append("|")
        else:
            out.append(re2.escape(c))
        i += 1
    return "^" + "".join(out) + ")" * depth + "$"


def compile_(regex: str):
    # Bytes: offsets are then byte offsets, and no file fails to decode.
    return re2.compile(("(?m)" + regex).encode(), _OPTS)


def _strings(v, what: str, limit: int = 60) -> tuple[str, ...]:
    if v is None:
        return ()
    if not isinstance(v, list) or len(v) > limit or not all(
            isinstance(x, str) and 0 < len(x) <= 300 for x in v):
        raise BadCheck(f"{what} must be a list of at most {limit} short texts")
    return tuple(v)


def _patterns(v, what: str) -> tuple[Pattern, ...]:
    if v is None:
        return ()
    if not isinstance(v, list) or len(v) > MAX_PATTERNS:
        raise BadCheck(f"{what} must be a list of at most {MAX_PATTERNS} patterns")
    out = []
    for x in v:
        if not isinstance(x, dict) or not isinstance(x.get("regex"), str):
            raise BadCheck(f"each of {what} needs a regex")
        if len(x["regex"]) > MAX_PATTERN:
            raise BadCheck(f"a regex in {what} is over {MAX_PATTERN} characters")
        try:
            if compile_(x["regex"]).match(b"") is not None:
                raise BadCheck(f"this regex in {what} matches everything: {x['regex'][:80]}")
        except re2.error as e:
            raise BadCheck(
                f"this regex in {what} cannot be used: {x['regex'][:80]} "
                "(lookarounds and backreferences are not supported)") from e
        out.append(Pattern(x["regex"], str(x.get("label") or "")[:200],
                           _strings(x.get("in"), "in"), _strings(x.get("notIn"), "notIn")))
    return tuple(out)


def parse(source: str, *, category: str = "custom", built_in: bool = False) -> Check:
    """A check from its text: YAML between two `---` lines, then the advice."""
    if len(source) > MAX_TEXT:
        raise BadCheck(f"a check is at most {MAX_TEXT} characters")
    parts = source.replace("\r\n", "\n").split("---\n", 2)
    if len(parts) != 3 or parts[0].strip():
        raise BadCheck("start with a line of ---, the settings, another ---, then the text")
    try:
        d = yaml.safe_load(parts[1])
    except yaml.YAMLError as e:
        raise BadCheck("the settings are not valid YAML") from e
    if not isinstance(d, dict):
        raise BadCheck("the settings must be names and values")
    slug, text = str(d.get("slug") or ""), parts[2].strip()
    if not SLUG.match(slug):
        raise BadCheck("slug must be lowercase letters, digits and dashes")
    if len(text) < 40:
        raise BadCheck("say what to look for, and what is not a finding")
    where, pre = d.get("where") or {}, d.get("precondition") or {}
    if not isinstance(where, dict) or not isinstance(pre, dict):
        raise BadCheck("where and precondition must be names and values")
    gate = pre.get("regex") or {}
    if not isinstance(gate, dict):
        raise BadCheck("precondition.regex must be names and values")
    noise = str(d.get("noiseTier") or "normal")
    if noise not in NOISE:
        raise BadCheck(f"noiseTier must be one of {', '.join(NOISE)}")
    starts = where.get("preFilter") or []
    if not isinstance(starts, list):
        raise BadCheck("where.preFilter must be a list")
    rules = [x["semgrepRule"] for x in starts if isinstance(x, dict) and x.get("semgrepRule")]
    if rules and not built_in:
        raise BadCheck("semgrepRule is for built-in checks; use a regex")
    files = [*_strings(where.get("filePatterns"), "where.filePatterns"),
             *(f"**/*.{e.lstrip('.')}" for e in _strings(
                 where.get("extensions"), "where.extensions"))]
    needs = _patterns(gate.get("patterns"), "precondition")
    # "This kind of file exists" is what choosing the files already asks.
    if not files and not needs:
        raise BadCheck("say which files to read: where.extensions or where.filePatterns")
    if not files:
        files = sorted({g for p in needs for g in p.globs})
    batch = where.get("maxFilesPerBatch") or FILES_PER_BATCH
    if not isinstance(batch, int) or not 1 <= batch <= 20:
        raise BadCheck("where.maxFilesPerBatch must be 1 to 20")
    return Check(
        slug=slug, name=str(d.get("name") or slug)[:200],
        description=str(d.get("description") or "")[:2000], text=text,
        category=category, noise=noise,
        references=_strings(d.get("references"), "references"),
        needs=needs, applies=str(pre.get("prompt") or "").strip()[:4000],
        files=tuple(files), not_files=_strings(where.get("excludePatterns"), "excludePatterns"),
        lines=_patterns([x for x in starts if not (isinstance(x, dict) and x.get("semgrepRule"))],
                        "where.preFilter"),
        semgrep=tuple(rules), batch=batch,
        proof=str(d.get("liveProofRule") or "").strip()[:4000], built_in=built_in,
        digest=hashlib.sha256(source.encode()).hexdigest())


@functools.lru_cache(maxsize=1)
def catalog() -> dict[str, Check]:
    out = {}
    for f in sorted(CATALOG.glob("*/*.md")):
        c = parse(f.read_text(encoding="utf-8"), category=f.parent.name, built_in=True)
        out[c.slug] = c
    return out


@functools.lru_cache(maxsize=1)
def source() -> dict:
    return json.loads((CATALOG / "SOURCE.json").read_text(encoding="utf-8"))
