"""What the code says it serves: routes, hosts and API descriptions.

Pattern matching, line by line, over the frameworks named below. It finds
the ordinary declaration and misses a route built at run time, and it says
where each one is so a person can look. Everything it returns is a
suggestion (`RepositoryLead`): a host named in source code is evidence of
who the code talks to, not that anybody may be tested.

Every pattern is anchored to one bounded line. The input is hostile.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass

from .. import lockfiles
from ..hosts import InvalidHost, validate_host

MAX_LINE = 500
MAX_LEADS = 5000
CODE = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt",
        ".go", ".rb", ".php", ".cs", ".scala", ".rs", ".ex", ".exs", ".vue"}
CONFIG = {".yml", ".yaml", ".json", ".toml", ".ini", ".env", ".conf", ".xml",
          ".properties", ".tf", ".sh", ".md", ".html"}

_Q = r"""["'`](/?[^"'`\s]{0,200})["'`]"""
_VERB = r"(get|post|put|patch|delete|head|options|all|any)"
#: extension -> (pattern, group of the method or None, group of the path)
_ROUTES: list[tuple[set[str], re.Pattern, int | None, int]] = [
    ({".py"}, re.compile(r"^\s{0,40}@[\w.]{1,60}\." + _VERB + r"\(\s{0,8}" + _Q, re.I), 1, 2),
    ({".py"}, re.compile(r"^\s{0,40}@[\w.]{1,60}\.route\(\s{0,8}" + _Q, re.I), None, 1),
    ({".py"}, re.compile(r"^\s{0,40}(?:re_)?path\(\s{0,8}r?" + _Q), None, 1),
    ({".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}, re.compile(
        r"\b(?:app|router|server|fastify|api|\w{1,30}Router)\." + _VERB
        + r"\(\s{0,8}" + _Q, re.I), 1, 2),
    ({".ts"}, re.compile(r"^\s{0,40}@(Get|Post|Put|Patch|Delete|Controller)\(\s{0,8}" + _Q), 1, 2),
    ({".java", ".kt", ".scala"}, re.compile(
        r"@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s{0,8}"
        r"(?:(?:value|path)\s{0,8}=\s{0,8})?\{?\s{0,8}" + _Q), 1, 2),
    ({".java", ".kt"}, re.compile(r"^\s{0,40}@Path\(\s{0,8}" + _Q), None, 1),
    ({".go"}, re.compile(r"\.(GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|"
                         r"Handle|HandleFunc)\(\s{0,8}" + _Q), 1, 2),
    ({".rb"}, re.compile(r"^\s{0,40}(get|post|put|patch|delete|match|resources?)"
                         r"\s{1,8}[:]?" + _Q), 1, 2),
    ({".php"}, re.compile(r"Route::" + _VERB + r"\(\s{0,8}" + _Q, re.I), 1, 2),
    ({".cs"}, re.compile(r"\[(HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete|Route)"
                         r"\(\s{0,8}" + _Q), 1, 2),
    ({".cs"}, re.compile(r"\.Map(Get|Post|Put|Patch|Delete)\(\s{0,8}" + _Q), 1, 2),
]
_NOT_VERB = {"handle", "handlefunc", "request", "route", "controller", "match",
             "resource", "resources", "all", "any"}
_URL = re.compile(r"\b(?:https?|wss?)://([A-Za-z0-9][A-Za-z0-9.-]{2,252})(?::(\d{2,5}))?")
#: Names that are in everybody's code and are nobody's target.
_NOISE = ("w3.org", "schema.org", "example.com", "example.org", "example.net",
          "xmlsoap.org", "json-schema.org", "apache.org", "mozilla.org",
          "opensource.org", "gnu.org", "spdx.org", "npmjs.org", "npmjs.com",
          "yarnpkg.com", "pypi.org", "python.org", "nodejs.org", "golang.org",
          "maven.org", "rubygems.org", "packagist.org", "nuget.org",
          "github.com", "githubusercontent.com", "gitlab.com", "shields.io",
          "googleapis.com", "gstatic.com", "jsdelivr.net", "unpkg.com",
          "cdnjs.cloudflare.com", "stackoverflow.com", "wikipedia.org",
          "creativecommons.org", "openxmlformats.org", "microsoft.com",
          "android.com", "docker.com", "docker.io", "readthedocs.io",
          "opencollective.com", "tidelift.com", "localhost")
_VENDORED = re.compile(r"(^|/)(node_modules|bower_components|vendor|third_party|"
                       r"\.venv|site-packages|dist|build)/|\.min\.(js|css)$|\.map$")

#: Lockfiles `app/lockfiles.py` has a parser for under another name.
_LOCK_ALIAS = {"poetry.lock": "cargo.lock", "uv.lock": "cargo.lock",
               "pdm.lock": "cargo.lock"}
_ECOSYSTEM = {"npm": "npm", "yarn": "npm", "composer": "Packagist",
              "gem": "RubyGems", "pip": "PyPI", "pipenv": "PyPI", "gomod": "Go",
              "gosum": "Go", "cargo": "crates.io"}


@dataclass(frozen=True)
class Lead:
    kind: str
    value: str
    detail: str | None
    path: str
    line: int | None


def vendored(path: str) -> bool:
    return bool(_VENDORED.search(path))


def _ext(path: str) -> str:
    base = path.rsplit("/", 1)[-1].lower()
    return ".env" if base.startswith(".env") else os.path.splitext(base)[1]


def wanted(path: str) -> bool:
    return not vendored(path) and _ext(path) in CODE | CONFIG


def _host(raw: str) -> str | None:
    h = raw.lower().rstrip(".-")
    if any(h == n or h.endswith("." + n) for n in _NOISE):
        return None
    try:
        ip = ipaddress.ip_address(h)
        return None if ip.is_loopback or ip.is_unspecified else h
    except ValueError:
        pass
    try:
        h = validate_host(h)
    except InvalidHost:
        return None
    return h if "." in h and not h.endswith((".test", ".invalid", ".localhost")) else None


def _spec(path: str, body: str) -> str | None:
    base = path.rsplit("/", 1)[-1].lower()
    ext = _ext(path)
    head = body[:4000]
    if ext in (".json", ".yml", ".yaml"):
        if re.search(r"""^\s{0,8}["']?(openapi|swagger)["']?\s{0,4}:\s{0,4}["']?[23]\.""",
                     head, re.M) or re.search(r"""\{\s{0,8}"(openapi|swagger)"\s{0,4}:""", head):
            return "OpenAPI"
        if '"_postman_id"' in head or re.search(
                r""""schema"\s{0,4}:\s{0,4}"https://schema\.getpostman\.com/""", head):
            return "Postman"
        if re.search(r"""^\s{0,4}["']?asyncapi["']?\s{0,4}:""", head, re.M):
            return "AsyncAPI"
    if ext in (".graphql", ".graphqls", ".gql") or base == "schema.graphql":
        return "GraphQL"
    if ext == ".wsdl":
        return "WSDL"
    if ext == ".proto" and re.search(r"^\s{0,8}service\s{1,8}\w", body[:200_000], re.M):
        return "gRPC"
    return None


SPEC_EXT = {".json", ".yml", ".yaml", ".graphql", ".graphqls", ".gql", ".wsdl", ".proto"}


def reads(path: str) -> bool:
    return wanted(path) or (not vendored(path) and _ext(path) in SPEC_EXT)


def leads(path: str, body: str) -> list[Lead]:
    out: list[Lead] = []
    kind = _spec(path, body)
    if kind:
        out.append(Lead("spec", path, kind, path, None))
    ext = _ext(path)
    if ext not in CODE | CONFIG:
        return out
    rules = [r for r in _ROUTES if ext in r[0]]
    # A lockfile or a data dump is a list of registry addresses.
    if lock_format(path) or (ext == ".json" and len(body) > 400_000):
        return out
    for n, ln in enumerate(body.split("\n"), 1):
        ln = ln[:MAX_LINE]
        for _, rx, verb, where in rules:
            m = rx.search(ln)
            if not m:
                continue
            p = m.group(where)
            if not p or (not p.startswith("/") and ext in (".js", ".mjs", ".cjs", ".jsx", ".tsx")):
                continue
            method = m.group(verb).lower().removeprefix("http") if verb else ""
            out.append(Lead("route", "/" + p.lstrip("/"),
                            None if not method or method in _NOT_VERB else method.upper(),
                            path, n))
            break
        for m in _URL.finditer(ln):
            h = _host(m.group(1))
            if h:
                out.append(Lead("host", h, m.group(2), path, n))
    return out


def lock_format(path: str) -> str | None:
    return lockfiles.format_of(_lock_name(path))


def _lock_name(path: str) -> str:
    base = path.rsplit("/", 1)[-1].lower()
    return _LOCK_ALIAS.get(base, base)


def dependencies(path: str, body: str) -> list[tuple[str, str, str]]:
    """(ecosystem, name, version) from one lockfile."""
    fmt = lock_format(path)
    if fmt is None or "/node_modules/" in "/" + path:
        return []
    base = path.rsplit("/", 1)[-1].lower()
    eco = "PyPI" if base in _LOCK_ALIAS else _ECOSYSTEM.get(fmt)
    if eco is None:
        return []
    try:
        pairs = lockfiles.parse(_lock_name(path), body)
    except (ValueError, TypeError, json.JSONDecodeError, RecursionError):
        return []
    return [(eco, n[:255], v[:128]) for n, v in pairs]


def _key(*parts: str | None) -> str:
    return hashlib.sha256("\0".join(p or "" for p in parts).encode()).hexdigest()


def lead_key(kind: str, value: str, detail: str | None) -> str:
    # A host's detail is a port seen beside it, not part of what it is.
    return _key(kind, value, detail if kind == "route" else None)


def dep_key(eco: str, name: str, version: str, path: str) -> str:
    return _key(eco, name, version, path)
