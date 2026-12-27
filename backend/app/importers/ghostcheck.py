"""The Ghost's own checks: params, xss, jwt, jwt_active, graphql, smb_shares.

One document for all six (`checkDoc` in ghost/internal/tasks/webcheck.go):

    {"oddjob_check": "params", "requests": 41,
     "results": [{"target": "https://x.acme.example/search", "url": "…",
                  "host": "x.acme.example", "port": 443,
                  "state": "found", "reason": "",
                  "params": [{"name": "lang", "how": "reflected"}],
                  "findings": [{"id": "…", "title": "…", "severity": "low",
                                "detail": "…", "param": "…"}],
                  "shares": […], "info": {…}}]}

`state` is `found`, `not_found` or `could_not_test`, and the timeline keeps
all three apart: a page nobody could test must not read as a clean one. Only
an entry in `findings` becomes a finding. The Ghost puts one there when it
saw the thing happen, not when it might.

A found parameter becomes a web address with that parameter on it, so the
Web view's parameter filters see it and the script injection check has
somewhere to go next.
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..scopegate import as_host
from .model import (
    ImportError_,
    ParsedNote,
    ParsedScan,
    ParsedService,
    ParsedVuln,
    ParsedWebAddress,
    norm_severity,
)

#: kind -> how the timeline names it.
CHECKS = {
    "params": "Hidden parameter search",
    "xss": "Cross-site scripting check",
    "jwt": "JSON Web Token review",
    "jwt_active": "JSON Web Token signature check",
    "graphql": "GraphQL check",
    "smb_shares": "File share listing",
}
_STATES = {"found": "found something", "not_found": "found nothing",
           "could_not_test": "could not test this"}
#: More than any one document holds: the Ghost stops at 50 targets.
_MAX_RESULTS = 200


def looks_like(text: str) -> bool:
    return text.lstrip()[:200].startswith("{") and '"oddjob_check"' in text[:200]


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")[:60] or "x"


def _list(v) -> list:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _with_param(url: str, name: str) -> str:
    u = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(u.query, keep_blank_values=True) if k != name]
    return urlunsplit((u.scheme, u.netloc, u.path, urlencode([*query, (name, "1")]), ""))


def parse(text: str) -> ParsedScan:
    try:
        doc = json.loads(text or "")
    except ValueError as e:
        raise ImportError_(f"not valid JSON: {e}") from e
    kind = doc.get("oddjob_check") if isinstance(doc, dict) else None
    if kind not in CHECKS:
        raise ImportError_("not the output of one of the Ghost's own checks")

    scan = ParsedScan(tool=kind)
    for r in _list(doc.get("results"))[:_MAX_RESULTS]:
        # A target that could not be tested may have got no further than its
        # name, and still belongs on that host's timeline.
        name = str(r.get("host") or as_host(str(r.get("target") or "")))
        name = name.strip().strip("[]").lower()
        if not name:
            scan.errors.append(f"{r.get('target')}: {r.get('reason') or 'no host'}")
            continue
        port = r.get("port") if isinstance(r.get("port"), int) else None
        url = str(r.get("url") or "")
        state = r.get("state")
        info = r.get("info") if isinstance(r.get("info"), dict) else {}
        findings = _list(r.get("findings"))
        params = _list(r.get("params"))
        shares = _list(r.get("shares"))

        host = scan.host_for(name)
        if kind == "smb_shares" and port and (info.get("dialect") or shares):
            # It answered in SMB, whether or not it let anybody in.
            host.alive = True
            host.services.append(ParsedService(
                port=port, protocol="tcp", state="open", name="microsoft-ds",
                method="probed",
                extrainfo=f"SMB {info['dialect']}" if info.get("dialect") else None))

        path = urlsplit(url).path if url else ""
        for f in findings:
            fid = str(f.get("id") or kind)
            param = str(f.get("param") or "")
            scan.vulns.append(ParsedVuln(
                host=name, title=str(f.get("title") or fid)[:300],
                severity=norm_severity(f.get("severity")),
                description=str(f.get("detail") or "").strip() or None,
                # One per place. A token's weakness is the issuer's, so it
                # is one per host however many pages carry the token.
                external_id="-".join(x for x in (
                    fid, _slug(name), str(port or 0),
                    "" if kind == "jwt" else _slug(path) if path else "",
                    _slug(param) if param else "") if x)[:200],
                port=port, protocol="tcp"))
        for p in params:
            if not p.get("name") or not url:
                continue
            pname, how = str(p["name"])[:100], str(p.get("how") or "")
            scan.web.append(ParsedWebAddress(
                url=_with_param(url, pname), host=name, port=port, method="GET", crawled=True,
                notes=f"Hidden parameter `{pname}`: {how}. {p.get('detail') or ''}".strip(),
                extra={"hidden_param": {"name": pname, "how": how}}))
        if kind == "graphql" and info.get("endpoint") and url:
            scan.web.append(ParsedWebAddress(
                url=url, host=name, port=port, method=str(info.get("method") or "POST"),
                crawled=True, notes="GraphQL endpoint", extra={"graphql": info}))

        lines = [url or str(r.get("target") or ""), str(r.get("reason") or "")]
        lines += [f"Parameter {p.get('name')}: {p.get('how')}" for p in params]
        lines += [f"Share {s.get('name')} ({s.get('type')}): {s.get('access')}"
                  + (f", {s['reason']}" if s.get("reason") else "") for s in shares]
        lines += [str(n) for n in info.get("notes") or []]
        lines += [f"{k.replace('_', ' ')}: {', '.join(map(str, v)) if isinstance(v, list) else v}"
                  for k, v in info.items() if k != "notes"]
        scan.notes.append(ParsedNote(
            host=name, summary=f"{CHECKS[kind]} {_STATES.get(state, 'gave no answer')}",
            detail="\n".join(x for x in lines if x)[:4000]))
    if not scan.notes and not scan.errors:
        raise ImportError_("the check reported no results")
    return scan
