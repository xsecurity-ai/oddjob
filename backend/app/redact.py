"""Keep credentials out of what a person or a model is shown.

One helper for every such boundary. The order of preference is: withhold a
whole field or output, then replace a field by its name, then replace the
exact strings a stored credential can appear as, and only then match header
shapes in free text.

Tasks take the first way. Their arguments are shown from an allowlist, and
the output of a task that was sent with credentials is not shown at all to a
read-only user or a model. Nothing here tries to find a secret inside it.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

MASK = "[withheld]"

#: Field and header names whose whole value is a secret.
SECRET_NAMES = {"password", "passwd", "secret", "token", "api_key", "apikey",
                "cookie", "cookies", "set-cookie", "authorization",
                "proxy-authorization", "x-api-key", "x-auth-token"}

# No word boundary: in broken-off JSON a header follows a literal backslash-n.
# The value runs to the end of its line (real or escaped), quotes included.
_NAMED = re.compile(
    r"(?i)((?:proxy-)?authorization|set-cookie|cookies?|x-api-key|x-auth-token|"
    r"api[_-]?key|token|password|passwd|secret)((?:\\?[\"'])?(?:[ \t]|\\t)*[:=](?:[ \t]|\\t)*)"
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


#: The task arguments that are shown. Anything else -- headers, scanner
#: flags, templates, scripts, a whole request -- is free to hold a credential.
SHOWN_ARGS = {
    "target", "targets", "domain", "domains", "url", "urls", "dest_url", "host",
    "hosts", "ports", "port", "store_port", "mode", "technique", "scheme", "sni",
    "method", "tools", "wordlist", "extensions", "strategy", "profile", "scripts",
    "language", "region", "resolver", "resolvers", "rate", "field_scope",
    "page_load_strategy", "addressed_to", "basis",
}
#: Arguments that mean the task was sent with something to sign in with.
_SIGNS_IN = SECRET_NAMES | {"headers", "raw_b64", "username"}
#: A query string on a URL or a path. Signed URLs carry their credential there
#: under any parameter name, so none is listed: a query is enough.
_QUERY = re.compile(r"://[^\s\"']*\?|^/[^\s]*\?")
_FLAG = re.compile(r"(?:^|\s)(?:-H|-u|--header|--user|--cookie)(?:[\s=]|$)")


def carries(args: Any) -> bool:
    """Whether a task was sent with credentials, so what it says back may
    repeat them. Takes the stored JSON or the decoded arguments."""
    if isinstance(args, str):
        if args.lstrip()[:1] in ("{", "["):
            try:
                return carries(json.loads(args))
            except ValueError:
                pass
        return bool(_NAMED.search(args) or _USERINFO.search(args)
                    or _FLAG.search(args) or _QUERY.search(args))
    if isinstance(args, dict):
        # Some credentials are handed to the ghost when the task runs and are
        # never in the arguments: a proof's secret, a secret being validated.
        if args.get("needs_secret") or {"vuln_id", "basis"} <= args.keys():
            return True
        return any(v and (str(k).lower() in _SIGNS_IN or carries(v)
                          or (str(k).lower() in _PLACES and "?" in str(v)))
                   for k, v in args.items())
    if isinstance(args, list):
        return any(carries(v) for v in args)
    return False


#: The argument names that say where a task goes.
_PLACES = {"target", "targets", "domain", "domains", "url", "urls", "dest_url",
           "host", "hosts"}


def _is_network(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return True


def _place(value: str, origin_only: bool) -> str:
    """A target or URL without userinfo, query or fragment -- and without its
    path either when the task signs in, since a token can ride in any of them."""
    if "://" not in value:
        value = value.rsplit("@", 1)[-1].split("?", 1)[0].split("#", 1)[0]
        if origin_only and not _is_network(value):
            value = value.split("/", 1)[0]
        return value
    try:
        u = urlsplit(value)
    except ValueError:
        return MASK
    host = u.netloc.rsplit("@", 1)[-1]
    return f"{u.scheme}://{host}" + ("" if origin_only else u.path)


def args(raw: Any) -> dict:
    """A task's arguments as they are shown."""
    if not isinstance(raw, dict):
        return {}
    signed = carries(raw)

    def shown(value: Any, place: bool) -> Any:
        if value is None or isinstance(value, bool | int | float):
            return value
        if isinstance(value, str):
            return text(_place(value, signed and place))
        if isinstance(value, list):
            return [shown(v, place) for v in value]
        return MASK

    out: dict = {}
    for key, value in raw.items():
        name = str(key).lower()
        if value and name == "headers":
            lines = ([f"{k}: {v}" for k, v in value.items()] if isinstance(value, dict)
                     else value.splitlines() if isinstance(value, str)
                     else value if isinstance(value, list) else None)
            # Nothing validates the shape; an odd one is withheld whole.
            out[key] = MASK if lines is None else [
                f"{str(h).partition(':')[0]}: {MASK}" if ":" in str(h) else MASK
                for h in lines]
        elif name in SHOWN_ARGS or value is None or isinstance(value, bool | int | float):
            out[key] = (shown(value, name in _PLACES)
                        if name not in SECRET_NAMES or not value else MASK)
        else:
            out[key] = MASK if value else value
    return out


#: What of a task sent with credentials may still be shown. An allowlist, so a
#: new field that repeats what the tool said is withheld without anybody
#: remembering to add it here. Numbers, booleans and dates are always kept.
_KEPT = {
    "id", "task_id", "kind", "state", "raw_status", "status", "subject", "args",
    "agent", "agent_id", "agent_name", "priority", "priority_level", "created_at",
    "started_at", "finished_at", "cancel_requested_at", "cancel_acked_at",
    "requested_by", "region", "import_as", "project_code", "was", "note",
}


def hide(row: dict) -> dict:
    """A task row (or anything derived from one) without what the tool said."""
    out: dict = {}
    for key, value in row.items():
        if key in _KEPT or not isinstance(value, str | list | dict) or not value:
            out[key] = value
        elif isinstance(value, str):
            out[key] = MASK
        else:
            out[key] = [] if isinstance(value, list) else None
    said = row.get("import_result")
    if isinstance(said, dict):
        out["needs_decision"] = bool(said.get("needs_decision"))
    return out


def for_model(payload: Any) -> Any:
    """Anything about to be handed to a model, with every row marked
    `sensitive` hidden, however deeply it sits."""
    if isinstance(payload, list):
        return [for_model(v) for v in payload]
    if isinstance(payload, dict):
        if payload.get("sensitive"):
            return hide(payload)
        return {k: for_model(v) for k, v in payload.items()}
    return payload
