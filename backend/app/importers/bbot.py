"""BBOT's JSON output (`-om json`): one event on each line.

Written from BBOT's documentation of its event format. An event has a `type`,
its `data` (`data_json` when that is an object, in version 2), the `host` it is
about, the addresses that host resolved to and its `scope_distance`.

Only events in BBOT's own scope (distance 0) are read. The rest are what it met
on the way: a mail provider, a CDN, somebody else's site. Oddjob's scope check
runs on what is left, as for every import.

An open port, a page that answered and a finding are evidence. A
`URL_UNVERIFIED` is a link nobody fetched, so it is kept as one.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from .httpx_json import _host_of, _int, _is_ip
from .model import ParsedScan, ParsedService, ParsedVuln, ParsedWebAddress, norm_severity
from .nuclei import iter_json

_TYPES = ("DNS_NAME", "IP_ADDRESS", "OPEN_TCP_PORT", "OPEN_UDP_PORT", "PROTOCOL", "URL",
          "URL_UNVERIFIED", "HTTP_RESPONSE", "TECHNOLOGY", "FINDING", "VULNERABILITY")


def looks_like(text: str) -> bool:
    head = text.lstrip()[:8000]
    return '"scope_distance"' in head and '"type"' in head and '"module"' in head


def _service(host, port: int, protocol: str = "tcp") -> ParsedService:
    for s in host.services:
        if (s.port, s.protocol) == (port, protocol):
            return s
    s = ParsedService(port=port, protocol=protocol)
    host.services.append(s)
    return s


def _port(url: str) -> tuple[str, int] | None:
    """-> (scheme, port) of a web URL, or None."""
    try:
        u = urlsplit(url)
        if u.scheme in ("http", "https") and u.hostname:
            return u.scheme, u.port or (443 if u.scheme == "https" else 80)
    except ValueError:
        pass
    return None


def parse(text: str) -> ParsedScan:
    scan = ParsedScan(tool="bbot")
    for e in iter_json(text):
        kind = str(e.get("type") or "")
        if kind not in _TYPES or e.get("scope_distance") not in (0, None):
            continue
        data = e.get("data_json") or e.get("data")
        about = data if isinstance(data, dict) else {}
        plain = data if isinstance(data, str) else ""
        url = str(about.get("url") or (plain if kind.startswith("URL") else ""))
        name = _host_of(e.get("host") or about.get("host") or url or plain)
        if not name:
            continue
        host = scan.host_for(name)
        # Addresses are what DNS said; whether it is up, only an answer shows.
        for a in e.get("resolved_hosts") or ():
            if _is_ip(str(a)) and str(a) != name:
                if ":" in str(a):
                    host.ipv6_address = host.ipv6_address or str(a)
                else:
                    host.ip_address = host.ip_address or str(a)

        port = _int(e.get("port") or about.get("port"))
        if kind in ("OPEN_TCP_PORT", "OPEN_UDP_PORT"):
            port = port or _int(plain.rsplit(":", 1)[-1])
            if port:
                host.alive = True
                _service(host, port, "udp" if "UDP" in kind else "tcp")
        elif kind == "PROTOCOL" and port:
            host.alive = True
            s = _service(host, port)
            s.name = str(about.get("protocol") or s.name).lower()
            s.banner_override = str(about.get("banner") or "")[:2000] or s.banner_override
        elif kind in ("URL", "URL_UNVERIFIED", "HTTP_RESPONSE"):
            if (web := _port(url)) is None:
                continue
            fetched = kind != "URL_UNVERIFIED"
            if fetched:
                host.alive = True
                _service(host, web[1]).name = web[0]
            status = _int(about.get("status_code"))
            for tag in e.get("tags") or ():
                if status is None and str(tag).startswith("status-"):
                    status = _int(str(tag)[7:])
            scan.web.append(ParsedWebAddress(
                url=url, host=name, scheme=web[0], port=web[1], status_code=status,
                title=str(about.get("title") or "")[:500] or None,
                webserver=str(about.get("webserver") or "")[:200] or None,
                crawled=fetched))
        elif kind == "TECHNOLOGY":
            web = _port(url)
            port = port or (web[1] if web else None)
            what = str(about.get("technology") or "")[:200]
            if port and what:
                s = _service(host, port)
                if what not in (s.extrainfo or ""):
                    s.extrainfo = ", ".join(x for x in (s.extrainfo, what) if x)[:1000]
        elif kind in ("FINDING", "VULNERABILITY"):
            said = str(about.get("description") or "").strip()
            if not said:
                continue
            web = _port(url)
            scan.vulns.append(ParsedVuln(
                host=name, title=(str(about.get("name") or "") or said.splitlines()[0])[:300],
                # BBOT gives a plain finding no severity; it is a lead.
                severity=norm_severity(about.get("severity")),
                description="\n\n".join(x for x in (
                    said, url, f"Reported by BBOT module {e.get('module') or 'unknown'}. "
                               "Not verified by Oddjob.") if x),
                port=port or (web[1] if web else None), protocol="tcp",
                external_id=f"bbot:{e.get('module') or 'unknown'}"[:120]))
    return scan
