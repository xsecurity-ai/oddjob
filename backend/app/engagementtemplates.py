"""Engagement templates: the preset a template carries, validated.

A template's `body` is a JSON object stored on `models.ProjectTemplate`.
It is validated HERE, on the way in (template create/update), so a bad
preset is refused with a legible message rather than stored and then
blowing up a create that applies it. Validating once on write means the
apply path in `routers/projects.create_project` can trust what it reads.

The preset's shape (every key optional):

    {
      "settings": {              # project columns to seed; allowlisted
        "noise_profile": "quiet",
        "max_impact": "read_only",
        "auto_httpx": true,
        ...
      },
      "scope": ["*.acme.example", "!10.0.0.5"],   # free-text scope lines
      "scope_include_subdomains": false,
      "categories": ["Red Team", "PCI"],          # by name; made if new
      "description": "Standard external web app test.",
      "target_color_legend": {"red": "Owned"}
    }

Only `settings` keys on the allowlist below are kept; an unknown or
mistyped one is REFUSED, not dropped, for the same reason the project
PATCH validators refuse a bad enum: a template that silently did
nothing with half its preset is worse than one that says what it does
not understand.
"""
from __future__ import annotations

import re
import unicodedata

from .models import (
    IMPACT_CHOICES,
    JWT_CHOICES,
    NMAP_CHOICES,
    NUCLEI_CHOICES,
    POC_CHOICES,
    WEB_CHOICES,
)
from .noise import NOISE_PROFILES

#: Ghost work-distribution modes. Not a tuple in models.py (nothing
#: validated it there), so the vocabulary lives here where it is first
#: enforced. See Project.ghost_mode.
GHOST_MODES = ("mesh", "primary", "geo")

#: Boolean project columns a template may seed. Each defaults off/on at
#: the model; a template sets the starting value.
_BOOL_SETTINGS = (
    "auto_amass", "auto_resolve_ips", "auto_reverse_dns", "nmap_aggressive",
    "auto_vhost", "auto_httpx", "kitchen_sink", "validate_secrets",
    "auto_params", "auto_graphql", "auto_shares", "auto_xss",
)

#: Enum project columns, each with the choices it validates against.
_ENUM_SETTINGS = {
    "noise_profile": NOISE_PROFILES,
    "max_impact": IMPACT_CHOICES,
    "auto_nmap": NMAP_CHOICES,
    "auto_web": WEB_CHOICES,
    "auto_nuclei": NUCLEI_CHOICES,
    "auto_poc": POC_CHOICES,
    "auto_jwt": JWT_CHOICES,
    "ghost_mode": GHOST_MODES,
}

#: Free-text columns a template may seed.
_TEXT_SETTINGS = ("url_wordlist", "user_agent")

#: Everything a `settings` object may legally name.
ALLOWED_SETTINGS = frozenset(
    _BOOL_SETTINGS + tuple(_ENUM_SETTINGS) + _TEXT_SETTINGS)


def slugify(name: str) -> str:
    """A URL- and filter-safe slug from a display name.

    Accents folded (not stripped), lowercased, runs of anything else
    collapsed to a single hyphen. Empty input, or a name made entirely
    of punctuation, yields "" -- the caller decides what to do with
    that (both category and template names are required and non-empty,
    so in practice it never is).
    """
    folded = "".join(c for c in unicodedata.normalize("NFKD", name or "")
                     if not unicodedata.combining(c))
    v = re.sub(r"[^a-z0-9]+", "-", folded.strip().lower())
    return v.strip("-")[:80]


def _as_bool(key: str, v: object) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.strip().lower() in ("true", "false"):
        return v.strip().lower() == "true"
    raise ValueError(f"settings.{key} must be true or false")


def _clean_user_agent(v: str) -> str | None:
    """Same rule as ProjectUpdate._ua: one header line, no controls."""
    v = (v or "").strip()
    if not v:
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in v):
        raise ValueError(
            "settings.user_agent must be a single header line: no "
            "newlines or control characters")
    if len(v) > 200:
        raise ValueError("settings.user_agent is limited to 200 characters")
    return v


def validate_settings(raw: object) -> dict:
    """The validated, normalised project-column overrides from a preset.

    Raises ValueError (surfaced as 422 on template write) for an unknown
    key or a bad value. The result is exactly the kwargs that may be
    passed to `models.Project(...)`.
    """
    if raw in (None, {}):
        return {}
    if not isinstance(raw, dict):
        raise ValueError("settings must be an object")
    unknown = sorted(set(raw) - ALLOWED_SETTINGS)
    if unknown:
        raise ValueError(
            f"settings has unknown key(s): {', '.join(unknown)}. "
            f"Allowed: {', '.join(sorted(ALLOWED_SETTINGS))}")
    out: dict = {}
    for key in _BOOL_SETTINGS:
        if key in raw:
            out[key] = _as_bool(key, raw[key])
    for key, choices in _ENUM_SETTINGS.items():
        if key in raw:
            val = str(raw[key] or "").strip().lower()
            if val not in choices:
                raise ValueError(
                    f"settings.{key} must be one of {', '.join(choices)}")
            out[key] = val
    if "url_wordlist" in raw:
        v = raw["url_wordlist"]
        out["url_wordlist"] = (str(v).strip() or None) if v is not None else None
    if "user_agent" in raw:
        out["user_agent"] = _clean_user_agent(str(raw["user_agent"] or ""))
    return out


def _str_list(key: str, v: object) -> list[str]:
    if v in (None, []):
        return []
    if not isinstance(v, list) or any(not isinstance(x, str) for x in v):
        raise ValueError(f"{key} must be a list of strings")
    return [x for x in (s.strip() for s in v) if x]


def validate_body(raw: object) -> dict:
    """Validate and normalise a whole template preset.

    Returns a dict with the canonical keys, each defaulted, so the
    stored JSON and the apply path see one shape. Raises ValueError for
    anything malformed.
    """
    if raw in (None, {}):
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("template body must be a JSON object")
    unknown = sorted(set(raw) - {
        "settings", "scope", "scope_include_subdomains", "categories",
        "description", "target_color_legend"})
    if unknown:
        raise ValueError(
            f"template body has unknown key(s): {', '.join(unknown)}")
    legend = raw.get("target_color_legend")
    if legend is not None and not isinstance(legend, dict):
        raise ValueError("target_color_legend must be an object")
    desc = raw.get("description")
    if desc is not None and not isinstance(desc, str):
        raise ValueError("description must be a string")
    return {
        "settings": validate_settings(raw.get("settings")),
        "scope": _str_list("scope", raw.get("scope")),
        "scope_include_subdomains": bool(raw.get("scope_include_subdomains")),
        "categories": _str_list("categories", raw.get("categories")),
        "description": (desc.strip() or None) if isinstance(desc, str) else None,
        "target_color_legend": legend or None,
    }
