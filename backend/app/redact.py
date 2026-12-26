"""Keep credentials out of what a person or a model is shown.

One helper for every such boundary. The order of preference is: withhold a
whole field or output, then replace a field by its name, then replace the
exact strings a stored credential can appear as, and only then match header
shapes in free text.

Tasks take the first way. Their arguments are shown from an allowlist, and
what a task says back is not shown to a read-only user or a model unless its
kind and arguments are provably plain. Nothing here tries to decide whether a
credential is in them.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

from . import browserkinds, katanaargs, nmapscripts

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
_USERINFO = re.compile(r"(://)[^/?#\s\"'\\]+@")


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


#: A URL, as Python and Postgres both read it: the scheme and host are kept.
URL_PATTERN = r"([A-Za-z]+://)(?:[^/?# ]*@)?([^/?# @]*)[^ ]*"


def cut_urls(value: str) -> str:
    """Every URL in a line of text cut to where it goes."""
    return re.sub(URL_PATTERN, r"\1\2", value)


def replayed(value: str) -> str:
    """A log or timeline line, with the URLs cut if it is about a replay: the
    request's path can hold a token. Older rows stored the whole URL."""
    return cut_urls(value) if "eplay" in value else value


#: The task arguments that are shown. Anything else -- headers, scanner
#: flags, templates, scripts, a whole request -- is free to hold a credential.
SHOWN_ARGS = {
    "target", "targets", "domain", "domains", "url", "urls", "dest_url", "host",
    "hosts", "ports", "port", "store_port", "mode", "technique", "scheme", "sni",
    "method", "tools", "wordlist", "extensions", "strategy", "profile", "scripts",
    "language", "region", "resolver", "resolvers", "rate", "field_scope",
    "page_load_strategy", "addressed_to", "basis",
}
#: The argument names that say where a task goes.
_PLACES = {"target", "targets", "domain", "domains", "url", "urls", "dest_url",
           "host", "hosts"}


def _is_network(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return True


#: The kinds whose arguments can prove a task was sent with nothing but where to
#: go. A proof, a replayed request, a browser, a shell, a secret check, a
#: source scan and amass (given API keys at hand-over) are not among them, and
#: neither is a kind added later until somebody puts it here.
_PLAIN_KINDS = {"nmap", "masscan", "portscan", "gobuster", "vhost", "katana",
                "screenshot", "nuclei", "nuclei_tech", "nuclei_confirm",
                "nuclei_dast", "httpx", "dnsx", "testssl", "nslookup", "reverse_ip",
                "params", "xss", "graphql", "smb_shares"}
#: A bare name or address, or an http(s) origin. No userinfo, path or query.
_ORIGIN = re.compile(
    r"(?i)(?P<scheme>https?://)?(?P<host>\[[0-9a-f:.]+\]|[a-z0-9_][a-z0-9_.-]*)"
    r"(?::\d{1,5})?/?")
_PORTS = re.compile(r"(?:[TUS]:)?\d{1,5}(?:-\d{1,5})?(?:,(?:[TUS]:)?\d{1,5}(?:-\d{1,5})?)*")
#: Switches and counts: the scanner defaults stored on a task.
_NUMBERS = set(katanaargs.DEFAULTS) | {
    "aggressive", "scheme_inferred", "host_discovery", "headless", "max_domain_pages",
    "max_spec_endpoints", "rate", "timeout_seconds", "addressed_to",
    "rps", "max_requests"}
#: Numbers that are shown. A number under any other name may be a PIN or a code.
_SHOWN_NUMBERS = _NUMBERS | {
    "account_id", "recording_id", "step_count", "poc_id", "vuln_id", "callback_wait_s",
    "timeout", "concurrency", "threads", "depth", "web_id"}
#: Arguments that pick from a fixed list.
_WORDS = {
    "scripts": set(nmapscripts.MODES),
    "technique": {"syn", "connect", "tcp", "udp"},
    "profile": {"quick"},
    "field_scope": {"rdn", "fqdn"},
    "headless": {"off", "false", "standard", "on", "true", "headless", "hybrid"},
}


def _origin(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if "://" not in value and _is_network(value):
        return True
    return bool(_ORIGIN.fullmatch(value))


def _plain(name: str, value: Any) -> bool:
    """Whether one argument is provably nothing to sign in with."""
    if value is None or value is False or value == "" or value == [] or value == {}:
        return True
    if name in _PLACES:
        return all(map(_origin, value if isinstance(value, list) else [value]))
    if name in ("ports", "port", "store_port"):
        return isinstance(value, int) or (isinstance(value, str)
                                          and bool(_PORTS.fullmatch(value)))
    if isinstance(value, int | float):
        return name in _NUMBERS
    if name == "extra" and isinstance(value, str):
        from .loginguess import ours
        return ours(value)
    return isinstance(value, str) and value.lower() in _WORDS.get(name, ())


def sensitive(kind: str | None, args: Any) -> bool:
    """Whether what a task says back is withheld from read-only users and
    models: true unless its kind and every argument are provably plain. Takes
    the stored JSON or the decoded arguments."""
    if isinstance(args, str) or args is None:
        try:
            args = json.loads(args or "{}")
        except ValueError:
            return True
    if kind not in _PLAIN_KINDS or not isinstance(args, dict):
        return True
    return not all(_plain(str(k), v) for k, v in args.items())


def _place(value: str, origin_only: bool = False) -> str:
    """A target or URL without userinfo, query or fragment -- and without its
    path either when asked, since a token can ride in any of them."""
    if "://" not in value:
        value = value.rsplit("@", 1)[-1].split("?", 1)[0].split("#", 1)[0]
        if origin_only and not _is_network(value):
            value = value.split("/", 1)[0]
        return value
    try:
        u = urlsplit(value)
    except ValueError:
        return MASK
    return f"{u.scheme}://{u.netloc.rsplit('@', 1)[-1]}" + ("" if origin_only else u.path)


def cut(subject: str | None) -> str | None:
    """A task's subject cut to where it goes, for a sensitive task."""
    if subject and ("/" in subject or "@" in subject):
        return _place(subject, True)
    return subject


def origins(shown: dict) -> dict:
    """Shown arguments with every target and URL cut to where it goes."""
    return {k: ([cut(v) if isinstance(v, str) else v for v in value]
                if isinstance(value, list) else
                cut(value) if isinstance(value, str) else value)
            if str(k).lower() in _PLACES else value
            for k, value in shown.items()}


def args(raw: Any) -> dict:
    """A task's arguments as they are shown."""
    if not isinstance(raw, dict):
        return {}

    def shown(value: Any, place: bool) -> Any:
        if value is None or isinstance(value, bool | int | float):
            return value
        if isinstance(value, str):
            return text(_place(value) if place else value)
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
        elif (name in SHOWN_ARGS or value is None or isinstance(value, bool)
              or (isinstance(value, int | float) and name in _SHOWN_NUMBERS)):
            out[key] = (shown(value, name in _PLACES)
                        if name not in SECRET_NAMES or not value else MASK)
        elif name == "extra" and _plain(name, value):
            out[key] = value
        else:
            # Zero is a value too; only something empty has nothing to hide.
            out[key] = value if value in ("", [], {}) else MASK
    return out


#: What of a sensitive task may still be shown. An allowlist, so a
#: new field that repeats what the tool said is withheld without anybody
#: remembering to add it here. Numbers, booleans and dates are always kept.
_KEPT = {
    "id", "task_id", "kind", "state", "raw_status", "status", "subject", "args",
    "agent", "agent_id", "agent_name", "priority", "priority_level", "created_at",
    "started_at", "finished_at", "cancel_requested_at", "cancel_acked_at",
    "requested_by", "region", "import_as", "project_code", "was", "note",
    "updated_at",
    # A group of failures: a fixed word, dates and ids. See app/taskfailures.py.
    "category", "first_at", "last_at", "example_ids",
}


def hide(row: dict) -> dict:
    """A task row (or anything derived from one) without what the tool said."""
    out: dict = {}
    for key, value in row.items():
        if key == "args" and isinstance(value, dict):
            out[key] = origins(value)
        elif key == "subject" and isinstance(value, str):
            out[key] = cut(value)
        elif key in _KEPT or not isinstance(value, str | list | dict) or not value:
            out[key] = value
        elif isinstance(value, str):
            out[key] = MASK
        else:
            out[key] = [] if isinstance(value, list) else None
    # A sign-in check's receipt is rebuilt field by field from booleans,
    # bounded numbers and fixed words, so it is plain whatever the run said.
    if row.get("kind") == "browser_replay" and row.get("output"):
        receipt = browserkinds.agent_result(row["output"])
        out["output"] = json.dumps(receipt) if receipt else MASK
    if row.get("kind") == "browser_replay" and isinstance(row.get("browser_result"), dict):
        out["browser_result"] = browserkinds.agent_result(json.dumps(row["browser_result"]))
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
        if payload.get("proof_sensitive"):
            return proof(payload)
        if payload.get("output_sensitive") and payload.get("detail"):
            return {**payload, "detail": MASK}
        return {k: for_model(v) for k, v in payload.items()}
    return payload


def proof(row: dict) -> dict:
    """A proof without what running it said. Its title, state, exit code and
    the text a person wrote stay."""
    out = dict(row)
    # `reason` and `evidence` are what a held finding's proof printed.
    for key in ("verdict", "target_url", "reason", "evidence"):
        if out.get(key):
            out[key] = MASK
    if isinstance(out.get("last_run"), dict):
        out["last_run"] = hide(out["last_run"])
    return out
