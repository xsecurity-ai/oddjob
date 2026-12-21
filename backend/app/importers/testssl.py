"""Ghost `testssl` TLS-posture output.

The native crypto/tls probe (ghost/internal/tasks/testssl.go) emits a JSON
array, one object per host:port:

    [{"host":"x.acme.example","port":443,"reachable":true,
      "protocols":["TLS 1.0","TLS 1.2"],
      "findings":[{"id":"tls-proto-TLS10","title":"…","severity":"medium",
                   "detail":"…"}],
      "note":"native crypto/tls probe: SSLv2, SSLv3 … not assessed"}]

Each finding becomes one Vuln on the host, at the port, with the probe's
own severity — set per weakness by the grader that looked at it, the same
way nuclei's per-template severity is used as-is. A reachable endpoint also
records an `ssl`-tunnelled service so the findings hang off a port that
appears in the Services view.
"""
from __future__ import annotations

import json
import re

from .model import (
    ImportError_,
    ParsedScan,
    ParsedService,
    ParsedVuln,
    norm_severity,
)


def looks_like(text: str) -> bool:
    head = text.lstrip()[:4000]
    # The structural keys the report always carries, together: `reachable`
    # plus `findings`, which no other importer's documents write side by
    # side. The `tls-` finding-id prefix is required alongside them rather
    # than on its own, so a nuclei template whose id begins `tls-` (checked
    # earlier in ORDER anyway) cannot be mistaken for this.
    return '"reachable"' in head and '"findings"' in head


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", (s or "").lower()).strip("-")[:60] or "x"


def parse(text: str) -> ParsedScan:
    text = (text or "").strip()
    if not text:
        raise ImportError_("empty testssl output")
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ImportError_(f"not valid JSON: {e}") from e
    # One object is tolerated as well as the array the agent sends.
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ImportError_("expected a JSON array of testssl reports")

    scan = ParsedScan(tool="testssl")
    seen = False
    for rep in data:
        if not isinstance(rep, dict) or "host" not in rep:
            continue
        seen = True
        name = str(rep.get("host") or "").strip().lower()
        if not name:
            continue
        port = rep.get("port")
        try:
            port = int(port) if port is not None else None
        except (TypeError, ValueError):
            port = None

        host = scan.host_for(name)
        if rep.get("reachable"):
            host.alive = True
            # A TLS endpoint, recorded so the port shows in Services and
            # the findings attach to it. `method="probed"` — the agent
            # handshook, it did not infer this from a port number.
            if port and not any(s.port == port for s in host.services):
                host.services.append(ParsedService(
                    port=port, protocol="tcp", state="open",
                    name="https" if port == 443 else "ssl/tls",
                    tunnel="ssl", method="probed"))

        note = str(rep.get("note") or "").strip()
        for f in rep.get("findings") or []:
            if not isinstance(f, dict):
                continue
            fid = str(f.get("id") or "tls")
            detail = str(f.get("detail") or "").strip()
            desc = "\n\n".join(x for x in [detail or None,
                                           f"Note: {note}" if note else None] if x)
            scan.vulns.append(ParsedVuln(
                host=name,
                title=str(f.get("title") or fid),
                severity=norm_severity(f.get("severity")),
                description=desc or None,
                external_id=f"testssl-{fid}-{_slug(name)}-{port or 0}",
                port=port,
                protocol="tcp",
            ))
    if not seen:
        raise ImportError_("no testssl reports in this file "
                           "(expected objects with a `host`)")
    return scan
