"""One short browser script, run by a Ghost: its steps, its rules, its result.

The steps are data (`Step`). `check` is asked by the route and again before a
session's call waits for a person; the Ghost asks the same of what it is sent
(ghost/internal/tasks/browse.go). `apply` files what came back.
"""
from __future__ import annotations

import json
import re
from typing import Literal
from urllib.parse import parse_qsl, urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from . import loginguess
from .importers.model import scrub
from .weburl import BadUrl, Url
from .weburl import parse as parse_url

KIND = "browse"
MAX_STEPS = 25
MAX_SHOTS = 3
#: Steps that act on the page, so a request that changes something can follow.
ACTS = frozenset({"click", "type", "select", "press"})
KEYS = ("Enter", "Tab", "Escape", "Space", "Backspace", "Delete", "ArrowUp",
        "ArrowDown", "ArrowLeft", "ArrowRight", "Home", "End", "PageUp", "PageDown")

_NEEDS = {"goto": ("url",), "click": ("selector",), "type": ("selector", "value"),
          "select": ("selector", "value"), "press": ("key",)}
_TAKES = {"press": {"selector"}, "wait_for": {"selector", "text", "timeout_ms"},
          "read": {"selector"}}


class Step(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["goto", "click", "type", "select", "press", "wait_for",
                    "read", "links", "forms", "screenshot"]
    url: str | None = Field(None, max_length=8192, description="goto: a full URL")
    selector: str | None = Field(
        None, min_length=1, max_length=500,
        description="a CSS selector, or text=Save for a control by its exact text")
    value: str | None = Field(None, max_length=4000, description="type, select")
    key: Literal[KEYS] | None = Field(None, description="press")   # type: ignore[valid-type]
    text: str | None = Field(None, min_length=1, max_length=500, description="wait_for")
    timeout_ms: int | None = Field(None, ge=1, le=30_000, description="wait_for")

    @model_validator(mode="after")
    def _shape(self) -> Step:
        given = self.model_fields_set - {"action"}
        given = {k for k in given if getattr(self, k) is not None}
        needs = set(_NEEDS.get(self.action, ()))
        if needs - given:
            raise ValueError(f"{self.action} needs {', '.join(sorted(needs - given))}")
        if over := given - needs - _TAKES.get(self.action, set()):
            raise ValueError(f"{self.action} does not take {', '.join(sorted(over))}")
        if self.action == "wait_for" and len(given & {"selector", "text"}) != 1:
            raise ValueError("wait_for needs a selector or a text, not both")
        return self


class BrowseIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(max_length=8192, description="The page to open first, on a "
                     "host the engagement already has as a target")
    steps: list[Step] = Field(default_factory=list, max_length=MAX_STEPS)
    agent_id: int | None = None

    @model_validator(mode="after")
    def _shots(self) -> BrowseIn:
        if sum(s.action == "screenshot" for s in self.steps) > MAX_SHOTS:
            raise ValueError(f"at most {MAX_SHOTS} screenshots")
        return self


class BrowseOut(BaseModel):
    task_id: int
    agent: str
    agent_id: int
    state: str
    note: str = ""
    error: str | None = None
    project_code: str = ""
    #: What the browser saw. Text from the page is the target's, not ours.
    result: dict | None = None


def acts(steps) -> bool:
    """Whether a script can change something, for steps as anyone wrote them:
    what cannot be read counts as one that does."""
    if steps in (None, []):
        return False
    if not isinstance(steps, list):
        return True
    reads = set(Step.model_fields["action"].annotation.__args__) - ACTS
    return any(not isinstance(s, dict) or s.get("action") not in reads for s in steps)


class Refused(ValueError):
    """The script may not run as written."""


def why(e: ValidationError) -> str:
    """The first thing wrong with a script, in one line."""
    first = e.errors(include_url=False, include_input=False, include_context=False)[0]
    where = ".".join(str(p) for p in first["loc"])
    return f"{where}: {first['msg']}" if where else first["msg"]


#: Query names the Ghost will not send either (`secretField` in browse.go).
_NOT_IN_A_REQUEST = {"code", "community", "secret"}


def _names_secret(selector: str) -> bool:
    return any(loginguess.secret_name(w)
               for w in re.findall(r"[A-Za-z][\w-]*", selector))


def check(body: BrowseIn) -> Url:
    """The page the script starts on. Refused if any step leaves its origin,
    or would sign in."""
    first = _page(body.url)
    for i, s in enumerate(body.steps, 1):
        if s.action == "goto":
            to = _page(s.url or "")
            if (to.scheme, to.host, to.port) != (first.scheme, first.host, first.port):
                raise Refused(
                    f"step {i} leaves {origin(first)}. One script stays on one scheme, "
                    f"host and port; start another for {origin(to)}")
        if s.action == "type" and _names_secret(s.selector or ""):
            raise Refused(f"step {i} types into a password or code field, and a script "
                          f"may not sign in")
    return first


def _page(raw: str) -> Url:
    if not re.match(r"(?i)https?://", raw.strip()):
        raise Refused(f"{raw[:200]!r} is not a full http or https URL")
    try:
        u = parse_url(raw)
        parts = urlsplit(raw.strip())
    except (BadUrl, ValueError) as e:
        raise Refused(str(e)) from e
    if "@" in parts.netloc:
        raise Refused("a URL may not hold a login")
    for name, _ in parse_qsl(parts.query, keep_blank_values=True):
        if loginguess.secret_name(name) and loginguess.norm(name) not in _NOT_IN_A_REQUEST:
            raise Refused(f"the URL sends `{name[:40]}`, and a script may not sign in")
    return u


def wire(raw: str) -> str:
    """The address as the Ghost is sent it: our reading of it, not the text."""
    part = urlsplit(raw.strip()).fragment
    return parse_url(raw).url + (f"#{part}" if part else "")


def origin(u: Url) -> str:
    return f"{u.scheme}://{u.host}:{u.port}"


def pages(first: str, steps) -> list[str]:
    """Every address a script opens by itself."""
    return [first, *(str(s.get("url") or "") for s in steps or []
                     if isinstance(s, dict) and s.get("action") == "goto")]


# --------------------------------------------------------------------- result
#: What is kept of a Ghost's answer, and how much. A Ghost is the least
#: trusted thing that talks to this server.
_TEXT = 24_000
_ROWS = 250
_DEPTH = 6
_KEYS = ("url", "final_url", "title", "status", "stopped", "read_only", "notes",
         "dialogs", "console", "steps", "outline", "text", "clipped", "requests",
         "requests_not_listed")
MAX_EXCHANGES = 60


def _bounded(value, depth: int = 0):
    if isinstance(value, str):
        return scrub(value[:_TEXT])
    if isinstance(value, bool | int | float) or value is None:
        return value
    if depth >= _DEPTH:
        return None
    if isinstance(value, list):
        return [_bounded(v, depth + 1) for v in value[:_ROWS]]
    if isinstance(value, dict):
        return {scrub(str(k)[:60]): _bounded(v, depth + 1)
                for k, v in list(value.items())[:40]}
    return None


def shape(out: dict) -> dict:
    """The answer without its bodies and pictures, which are filed apart."""
    return {k: _bounded(out[k]) for k in _KEYS if k in out}


def result_of(output: str | None) -> dict | None:
    try:
        doc = json.loads(output or "")
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    kept = {k: _bounded(doc[k]) for k in ("exchanges", "screenshots")
            if doc.get("filed") and k in doc}
    return {**shape(doc), **kept}
