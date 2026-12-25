"""Keep credentials out of what a person or a model is shown.

One helper for every such boundary. The order of preference is: drop or
replace a whole field by its name, then replace the exact strings a stored
credential can appear as, and only then match header shapes in free text.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any

MASK = "[withheld]"

#: Field and header names whose whole value is a secret.
SECRET_NAMES = {"password", "passwd", "secret", "token", "api_key", "apikey",
                "cookie", "cookies", "set-cookie", "authorization",
                "proxy-authorization", "x-api-key", "x-auth-token"}

# No word boundary: in broken-off JSON a header follows a literal backslash-n.
# The value runs to the end of its line (real or escaped), quotes included.
_NAMED = re.compile(
    r"(?i)((?:proxy-)?authorization|set-cookie|cookies?|x-api-key|x-auth-token|"
    r"password|passwd|secret)((?:\\?[\"'])?(?:[ \t]|\\t)*[:=](?:[ \t]|\\t)*)"
    r"(?:(?!\\[rn])[^\r\n])+")
_USERINFO = re.compile(r"(://)[^/?#\s\"'\\@]+@")


def _b64(value: str) -> str:
    try:
        return base64.b64decode(value, validate=True).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""


def _cookie_values(line: str) -> set[str]:
    out = set()
    for part in line.split(";"):
        name, sep, value = part.partition("=")
        value = (value if sep else name).strip().strip('"')
        # Short ones are flags and locales; blanking them wrecks the text.
        if len(value) >= 6:
            out.add(value)
    return out


def header_forms(line: str) -> set[str]:
    """The secret strings inside one `Name: value` header line."""
    name, sep, value = line.partition(":")
    value = value.strip()
    if not sep or not value:
        return set()
    out = {value}
    scheme, _, token = value.partition(" ")
    token = token.strip()
    if scheme.lower() in ("basic", "bearer", "token") and token:
        out.add(token)
        if scheme.lower() == "basic":
            out.add(_b64(token).partition(":")[2])
    if "cookie" in name.lower():
        out |= _cookie_values(value)
    return out


def forms(secret: str, username: str = "", kind: str = "password") -> set[str]:
    """Every form one stored credential can turn up in."""
    secret = (secret or "").strip()
    kind = (kind or "password").lower()
    out = {secret, secret.strip('"')}
    if kind == "cookie":
        out |= _cookie_values(secret)
    elif kind == "other":
        out |= header_forms(secret)
    else:
        raw = f"{(username or '').strip()}:{secret}".encode()
        out.add(base64.b64encode(raw).decode("ascii"))
    return out


def ordered(found: set[str]) -> list[str]:
    """Longest first, plus how each looks inside a JSON document. A very
    short string is left out: it would blank ordinary words."""
    keep = {s for s in found if len(s) >= 4 and s != MASK}
    keep |= {json.dumps(s)[1:-1] for s in keep}
    return sorted(keep, key=len, reverse=True)


def replace(value: str, known: list[str]) -> str:
    """Only the exact known strings. For captured evidence."""
    for secret in known:
        value = value.replace(secret, MASK)
    return value


def clean(value: Any, known: list[str]) -> Any:
    """A copy of a decoded structure that is safe to show."""
    if isinstance(value, dict):
        # {"name": "Authorization", "value": ...}
        named = str(value.get("name") or "").lower() in SECRET_NAMES
        return {k: (MASK if v and isinstance(v, str | list | dict)
                    and (str(k).lower() in SECRET_NAMES
                         or (named and str(k).lower() == "value"))
                    else clean(v, known))
                for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v, known) for v in value]
    if isinstance(value, str):
        return text(value, known)
    return value


def text(value: str, known: list[str] | None = None) -> str:
    """A string that is safe to show. JSON is decoded first, so escapes and
    quotes cannot carry a value past the patterns."""
    known = known or []
    if value.lstrip()[:1] in ("{", "["):
        try:
            doc = json.loads(value)
        except ValueError:
            pass
        else:
            return json.dumps(clean(doc, known))
    value = replace(value, known)
    value = _NAMED.sub(lambda m: m.group(1) + m.group(2) + MASK, value)
    return _USERINFO.sub(r"\1" + MASK + "@", value)


def _headers(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [f"{k}: {v}" for k, v in value.items()]
    if isinstance(value, str):
        return value.splitlines()
    return [str(v) for v in value or []]


def secrets_in(args: Any) -> list[str]:
    """The secret strings a task's arguments carry, to find them elsewhere."""
    found: set[str] = set()
    if not isinstance(args, dict):
        return []
    for line in _headers(args.get("headers")):
        found |= header_forms(line)
    for key, value in args.items():
        name = str(key).lower()
        if name in SECRET_NAMES and isinstance(value, str):
            found |= forms(value, kind="cookie" if "cookie" in name else "token")
    raw = args.get("raw_b64")
    if isinstance(raw, str):
        head = _b64(raw).replace("\r\n", "\n").split("\n\n", 1)[0]
        for line in head.splitlines()[1:]:
            if _NAMED.search(line):
                found |= header_forms(line.strip())
    return ordered(found)


def args(raw: Any) -> dict:
    """A copy of a task's arguments that is safe to show."""
    if not isinstance(raw, dict):
        return {}
    known = secrets_in(raw)
    out: dict = {}
    for key, value in raw.items():
        name = str(key).lower()
        if value and name == "headers":
            # Any header an operator saved may be the credential, so only
            # the names survive.
            out[key] = [f"{h.partition(':')[0]}: {MASK}" if ":" in h else MASK
                        for h in _headers(value)]
        elif value and (name == "raw_b64" or name in SECRET_NAMES):
            out[key] = MASK            # raw_b64 is a whole request, body and all
        else:
            out[key] = clean(value, known)
    return out


def note(value: str | None, raw: str | None) -> str | None:
    """A task's summary, error or output, without the secrets it was sent with.

    Only the task's own secrets are replaced: a response header a tool
    captured is evidence, and stays.
    """
    if not value or not raw:
        return value
    try:
        known = secrets_in(json.loads(raw))
    except (TypeError, ValueError):
        return value
    return replace(value, known)


def result(value: Any, raw: str | None) -> Any:
    """`note` over every string of a parsed import result."""
    if isinstance(value, dict):
        return {k: result(v, raw) for k, v in value.items()}
    if isinstance(value, list):
        return [result(v, raw) for v in value]
    return note(value, raw) if isinstance(value, str) else value
