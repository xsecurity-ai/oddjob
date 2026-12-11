"""Oddjob-owned product fingerprints: deterministic rules over stored exchanges.

The scanners label what they have rules for and nothing else. httpx's
tech-detect has never heard of WebFOCUS, nmap sees the F5 in front of it,
and the product went unrecorded unless somebody noticed and registered it
by hand. These rules are the deterministic half of that: a small,
reviewable file (`rules.yaml`, beside this module) evaluated against the
title, headers, cookies, body, own path and referenced asset URLs of an
exchange that is already in the database.

Why a YAML file and not Python data: a rule is a claim about a product,
reviewed by people who read regexes and not necessarily Python, and a
data file keeps that review a diff of claims rather than code. It is
validated into typed models and every regex is compiled once, when this
module is imported -- a broken rule fails the server's start, never a
scan half-way through.

Everything here is pure: no database, no network, no clock except the
deterministic epoch conversion. `app/softwarework.py` decides which rows
to read and what to write; this module only answers "what does this
exchange say it is, and why".

A match is EVIDENCE. The version a rule extracts is what the response
printed, not a verified release; `software.py` keeps that distinction and
so does everything written from here.
"""
from __future__ import annotations

import hashlib
import html
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

#: Bumped when the ENGINE changes what a rule means (a new field, a
#: different snippet rule), so stored results are re-evaluated even if
#: rules.yaml did not change. Also bumped when the sweep that reads each
#: response gains a new job: "2" added the login-form flag
#: (app/softwarework.py writes WebAddress.has_login), and the bump brings
#: every existing exchange back through the sweep to be labelled.
ENGINE = "2"
RULES_PATH = Path(__file__).with_name("rules.yaml")

FieldName = Literal["title", "body", "header", "cookie", "path", "asset"]

#: How much of a body the rules read. Login pages and error views are
#: small; a 2 MB captured bundle is not where a product names itself, and
#: running every regex over all of it for every row is how a sweep of a
#: proxy history takes an hour.
BODY_CAP = 1_000_000
#: Referenced asset URLs read from one body.
ASSET_CAP = 2000
#: Characters of context either side of a match, and the most kept.
SNIPPET_CONTEXT = 40
SNIPPET_CAP = 200
#: Evidence items kept per match. Enough to say why; not a copy of the page.
EVIDENCE_CAP = 6


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _fields(value):
    return [value] if isinstance(value, str) else value


def _compile(pattern: str, what: str) -> re.Pattern:
    try:
        return re.compile(pattern)
    except re.error as e:
        raise ValueError(f"{what}: bad regex {pattern!r}: {e}") from e


class Matcher(_Strict):
    field: list[FieldName]
    pattern: Annotated[str, Field(min_length=1, max_length=500)]
    #: Header-name regex, full match, case-insensitive. Header only.
    name: Annotated[str, Field(max_length=200)] | None = None

    @field_validator("field", mode="before")
    @classmethod
    def one_or_many(cls, v):
        return _fields(v)

    @model_validator(mode="after")
    def header_name(self):
        if not self.field:
            raise ValueError("a matcher needs at least one field")
        if ("header" in self.field) != (self.name is not None):
            raise ValueError("`name` is required for, and only for, a header matcher")
        if "header" in self.field and len(self.field) > 1:
            raise ValueError("a header matcher reads headers only")
        _compile(self.pattern, "pattern")
        if self.name is not None:
            _compile(self.name, "name")
        return self


class Extractor(Matcher):
    group: Annotated[int, Field(ge=0, le=9)] = 1
    fact: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,39}$")] = "version"
    kind: Literal["exact", "family"] = "exact"
    transform: Literal["none", "epoch_to_date"] = "none"

    @model_validator(mode="after")
    def has_group(self):
        if re.compile(self.pattern).groups < self.group:
            raise ValueError(f"pattern {self.pattern!r} has no group {self.group}")
        if self.fact == "version" and self.transform != "none":
            # A derived fact (a build date) is not a release, and letting a
            # transform produce the version would blur exactly that line.
            raise ValueError("a transform derives a separate fact, never the version")
        return self


class Rule(_Strict):
    id: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{1,79}$")]
    product: Annotated[str, Field(min_length=1, max_length=120)]
    vendor: Annotated[str, Field(max_length=120)] = ""
    tier: Literal["strong", "weak"]
    description: Annotated[str, Field(min_length=1, max_length=1000)]
    all: list[Matcher] = Field(default_factory=list, max_length=20)
    any: list[Matcher] = Field(default_factory=list, max_length=20)
    versions: list[Extractor] = Field(default_factory=list, max_length=10)

    @field_validator("product")
    @classmethod
    def plain_name(cls, v):
        # The label is "Product:version" and the inventory splits on the
        # last colon, so a colon in the name would read as a version.
        if ":" in v or "\x00" in v:
            raise ValueError("a product name cannot contain ':' or NUL")
        return v.strip()

    @model_validator(mode="after")
    def matches_something(self):
        if not (self.all or self.any):
            raise ValueError(f"rule {self.id} has no matchers")
        return self


# ---------------------------------------------------------------- compiled
@dataclass(frozen=True)
class _CMatcher:
    fields: tuple[str, ...]
    pattern: re.Pattern
    name: re.Pattern | None
    source: str


@dataclass(frozen=True)
class _CExtractor:
    m: _CMatcher
    group: int
    fact: str
    kind: str
    transform: str


@dataclass(frozen=True)
class CompiledRule:
    rule: Rule
    all: tuple[_CMatcher, ...]
    any: tuple[_CMatcher, ...]
    versions: tuple[_CExtractor, ...]


def _cm(m: Matcher) -> _CMatcher:
    return _CMatcher(tuple(m.field), re.compile(m.pattern),
                     re.compile(m.name, re.IGNORECASE) if m.name else None,
                     m.pattern)


def load(text: str) -> tuple[CompiledRule, ...]:
    """Validate and compile a rules document. Raises ValueError on any fault."""
    raw = yaml.safe_load(text) or []
    if not isinstance(raw, list):
        raise ValueError("rules file must be a list of rules")
    rules = [Rule.model_validate(r) for r in raw]
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("rule ids must be unique")
    return tuple(CompiledRule(
        r, tuple(_cm(m) for m in r.all), tuple(_cm(m) for m in r.any),
        tuple(_CExtractor(_cm(x), x.group, x.fact, x.kind, x.transform)
              for x in r.versions)) for r in rules)


_TEXT = RULES_PATH.read_text()
RULES: tuple[CompiledRule, ...] = load(_TEXT)
#: What a stored result was computed against. Rules or engine change ->
#: every exchange is evaluated again.
REVISION = hashlib.sha256((ENGINE + "\n" + _TEXT).encode()).hexdigest()[:16]


def catalog() -> list[dict]:
    """The rules as data, for the API and the agents."""
    return [r.rule.model_dump(mode="json") for r in RULES]


# ---------------------------------------------------------------- exchange
_TITLE = re.compile(r"<title[^>]*>(.*?)</title\s*>", re.IGNORECASE | re.DOTALL)
_REF = re.compile(r"""(?:src|href|action)\s*=\s*["']([^"'<>\s]{1,2048})["']""", re.IGNORECASE)


@dataclass(frozen=True)
class Exchange:
    """What the rules can see of one stored exchange."""
    url: str = ""
    path: str = ""
    title: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    cookies: tuple[str, ...] = ()
    body: str = ""
    assets: tuple[str, ...] = ()


def _split(response: str) -> tuple[str, str]:
    """-> (head, body). A response without a status line is all body."""
    if not response.startswith("HTTP/"):
        return "", response
    for sep in ("\r\n\r\n", "\n\n"):
        i = response.find(sep)
        if i != -1:
            return response[:i], response[i + len(sep):]
    return response, ""


def exchange(url: str | None, title: str | None = None,
             response: str | None = None) -> Exchange:
    """Build the rule view of an exchange from what a WebAddress row holds.

    `title` is the stored column when a tool reported one; otherwise the
    body's own <title>. Entities are decoded so `WebFOCUS&reg;` and
    `WebFOCUS®` read the same.
    """
    url = url or ""
    parts = urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    head, body = _split(response or "")
    body = body[:BODY_CAP]
    headers: list[tuple[str, str]] = []
    cookies: list[str] = []
    for line in head.splitlines()[1:]:
        name, sep, value = line.partition(":")
        if not sep or not name.strip():
            continue
        name, value = name.strip(), value.strip()
        headers.append((name, value))
        if name.lower() == "set-cookie":
            cname = value.split("=", 1)[0].strip()
            if cname:
                cookies.append(cname)
    if not title and body:
        m = _TITLE.search(body[:65536])
        title = m.group(1) if m else ""
    title = " ".join(html.unescape(title or "").split())
    assets = tuple(dict.fromkeys(m.group(1) for m in _REF.finditer(body)))[:ASSET_CAP]
    return Exchange(url=url, path=path, title=title, headers=tuple(headers),
                    cookies=tuple(cookies), body=body, assets=assets)


# ---------------------------------------------------------------- matching
def _snippet(text: str, m: re.Match) -> str:
    a = max(0, m.start() - SNIPPET_CONTEXT)
    b = min(len(text), m.end() + SNIPPET_CONTEXT)
    s = " ".join(text[a:b].split())
    if len(s) > SNIPPET_CAP:
        s = s[:SNIPPET_CAP - 1] + "…"
    return ("…" if a else "") + s + ("…" if b < len(text) else "")


def _search(ex: Exchange, cm: _CMatcher):
    """-> (field, match, text it matched in, header name) or None."""
    for f in cm.fields:
        if f == "header":
            for name, value in ex.headers:
                if cm.name.fullmatch(name) and (m := cm.pattern.search(value)):
                    return f, m, f"{name}: {value}", name
            continue
        if f == "cookie":
            texts = ex.cookies
        elif f == "asset":
            texts = ex.assets
        else:
            texts = ({"title": ex.title, "body": ex.body, "path": ex.path}[f],)
        for t in texts:
            if t and (m := cm.pattern.search(t)):
                return f, m, t, None
    return None


def _evidence(hit, label: str) -> dict:
    f, m, text, hname = hit
    # A header line is short and is itself the evidence; keep it whole
    # rather than a window into it.
    snippet = text[:SNIPPET_CAP] if hname is not None else _snippet(text, m)
    return {"field": f, "matcher": label[:200], "snippet": snippet}


def epoch_to_date(value: str) -> str | None:
    """A unix timestamp as an ISO date, or None if it is not a plausible one.

    Bounded to 2000-2100: a ten-digit run that decodes to 1973 or 2286 is
    not a build stamp, and recording it as one would be inventing a fact.
    """
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    if not 946684800 <= n < 4102444800:
        return None
    return datetime.fromtimestamp(n, UTC).date().isoformat()


@dataclass
class Match:
    rule: str
    product: str
    vendor: str
    tier: str
    version: str | None = None
    version_kind: str | None = None
    facts: dict[str, str] = field(default_factory=dict)
    evidence: list[dict] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{self.product}:{self.version}" if self.version else self.product

    def as_dict(self) -> dict:
        return {"rule": self.rule, "product": self.product, "vendor": self.vendor,
                "tier": self.tier, "version": self.version,
                "version_kind": self.version_kind, "facts": dict(self.facts),
                "evidence": list(self.evidence), "label": self.label}


def _apply(cr: CompiledRule, ex: Exchange) -> Match | None:
    hits = []
    for cm in cr.all:
        hit = _search(ex, cm)
        if hit is None:
            return None
        hits.append((hit, cm))
    if cr.any:
        found = [(h, cm) for cm in cr.any if (h := _search(ex, cm))]
        if not found:
            return None
        hits.extend(found)
    r = cr.rule
    out = Match(rule=r.id, product=r.product, vendor=r.vendor, tier=r.tier)
    extracted: list[dict] = []
    for x in cr.versions:
        if x.fact == "version" and out.version is not None:
            continue
        if x.fact != "version" and x.fact in out.facts:
            continue
        hit = _search(ex, x.m)
        if hit is None:
            continue
        raw = (hit[1].group(x.group) or "").strip()
        if not raw:
            continue
        if x.transform == "epoch_to_date":
            value = epoch_to_date(raw)
            if value is None:
                continue
            out.facts[x.fact] = value
            out.facts[f"{x.fact}_source"] = raw
        elif x.fact == "version":
            # The inventory reads "Product:version" and takes a version
            # only when it starts with a digit; anything else would be
            # silently read as part of the name.
            if not raw[:1].isdigit():
                continue
            out.version, out.version_kind = raw[:64], x.kind
        else:
            out.facts[x.fact] = raw[:120]
        extracted.append(_evidence(hit, f"{x.fact}: {x.m.source}"))
    # What a version or build date was read from is kept whatever else
    # is cut: a version without its source is a number nobody can check.
    extracted = extracted[:EVIDENCE_CAP]
    out.evidence = [_evidence(hit, cm.source)
                    for hit, cm in hits][:EVIDENCE_CAP - len(extracted)] + extracted
    return out


def evaluate(ex: Exchange, rules: tuple[CompiledRule, ...] = RULES) -> list[Match]:
    """Every rule that matches this exchange, strongest per product.

    A weak rule for a product a strong rule already matched on the same
    exchange is dropped: it says less about the same thing, and two
    observations of one product from one response would read as two
    pieces of evidence when there is one.
    """
    found = [m for cr in rules if (m := _apply(cr, ex))]
    strong = {m.product for m in found if m.tier == "strong"}
    return [m for m in found if m.tier == "strong" or m.product not in strong]
