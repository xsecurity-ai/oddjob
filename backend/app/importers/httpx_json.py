"""projectdiscovery httpx `-json` / `-jsonl`, and naabu's JSONL.

httpx: `{url, input, host, port, scheme, status_code, title, webserver,
tech, content_length, a, cname, cdn_name, asn, favicon, jarm_hash,
tls}` — a live-web inventory, not a findings tool, so it produces
targets and services and no vulns.

**The `tls` block is read, and was not.** This parsed sixteen fields
and the certificate was not among them, which threw away the richest
source of hostnames in the whole ingest: a cert names every host it
is valid for. See `_tls`.

**The exchange is read in both shapes.** The agent sends `request` and
`response` (headers and body together, already capped and with the
task's own credentials redacted). httpx's CLI with `-irr` writes
`request`, `raw_header` and `body` instead, and there is no `response`
key at all -- which this importer looked for, and so every hand-uploaded
`-irr` file, and every agent run while the agent shelled out to the
binary, stored the URL with an empty packet. See `_exchange`.

**A redirect chain is one exchange per hop.** With redirects followed,
httpx reports the INPUT url alongside the FINAL status, title and body.
Stored as given, `http://a/` would read "200 Welcome" when it is a 301.
Each hop goes to its own URL instead, and the page facts go to the URL
that actually served them. See `_hops`.

**What has no column goes on the row's `extra`**: body and header
hashes, line/word counts, response time, HTTP/2, websocket, the chain's
status codes, CPEs, WordPress plugins, names the body mentions. Per
exchange, not per host -- see `WebAddress.extra`.

naabu emits `{host, ip, port, protocol}` and nothing else; it is handled
here rather than in its own module because the ingest is identical and a
separate file would be ten lines of the same thing.

Named `httpx_json` because `httpx` is also the HTTP client this app uses —
shadowing it inside the package would be a genuinely nasty import bug.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from . import certnames
from .model import ImportError_, ParsedScan, ParsedService, ParsedWebAddress
from .nuclei import iter_json

#: How much of each side of an exchange to keep. The numbers this
#: importer and `crawl.py` have always used; the agent caps tighter
#: than this already, so these bind only on a hand-uploaded file.
REQ_CAP = 200_000
RESP_CAP = 2_000_000

#: Per-exchange keys copied onto `WebAddress.extra`, as httpx names them.
#: Listed, not "everything left over": the line also carries the whole
#: exchange, the certificate and per-host facts, none of which belong
#: on a row of their own, and a column of noise is how the useful keys
#: stop being read.
_EXTRA_KEEP = ("hash", "lines", "words", "time", "http2", "pipeline",
               "websocket", "vhost", "final_url", "chain_status_codes",
               "location", "favicon", "favicon_md5", "favicon_path",
               "favicon_url", "jarm_hash", "cdn", "cdn_name", "cdn_type",
               "wordpress", "extracts", "host_ip", "sni")


def looks_like(text: str) -> bool:
    head = text.lstrip()[:4000]
    if '"template-id"' in head:
        return False          # nuclei, which also carries a host field
    return (('"status_code"' in head or '"status-code"' in head)
            and ('"url"' in head or '"input"' in head)) \
        or ('"port"' in head and '"host"' in head and '"ip"' in head
            and '"protocol"' in head)


def parse(text: str) -> ParsedScan:
    scan = ParsedScan(tool="httpx")
    seen = False
    for o in iter_json(text):
        # Both reduced to a bare host FIRST, then compared. `input` is
        # whatever httpx was handed, and the Ghost hands it a URL
        # (`https://203.0.113.9:8443/`). The old code compared the raw
        # strings: `host` was the IP, a URL is not an IP, so it "preferred
        # the name" and took `input.split(":")[0]` -- which is `https`.
        # Every IP target with a web port then grew a sibling target
        # literally called `https` carrying that IP, and automation queued
        # katana/gobuster/vhost at `https://https:8443/`. Seen on a live
        # engagement under kitchen sink.
        name = _host_of(o.get("host") or o.get("input"))
        # httpx's `host` is sometimes the resolved IP and `input` the name;
        # prefer whichever is not an address so targets merge with DNS-named
        # ones from other tools.
        inp = _host_of(o.get("input"))
        if inp and _is_ip(name) and not _is_ip(inp):
            name, ip_guess = inp, name
        else:
            # `host_ip` is httpx v1.x's name for it; `ip` is older builds
            # and naabu. Reading only `ip` left every v1.12 line with no
            # address unless `a` happened to be present.
            ip_guess = str(o.get("host_ip") or o.get("ip") or "") or None
        if not name:
            continue
        seen = True

        host = scan.host_for(name)
        host.alive = True
        if ip_guess and not host.ip_address and _is_ip(ip_guess):
            host.ip_address = ip_guess
        if o.get("ip") and not host.ip_address and _is_ip(str(o["ip"])):
            host.ip_address = str(o["ip"])

        port = _int(o.get("port"))
        scheme = str(o.get("scheme") or "").lower()
        if port is None and scheme:
            port = 443 if scheme == "https" else 80
        if port is None:
            continue

        proto = str(o.get("protocol") or "tcp").lower()
        if proto not in ("tcp", "udp", "sctp"):
            proto = "tcp"
        svc = next((s for s in host.services
                    if s.port == port and s.protocol == proto), None)
        if svc is None:
            svc = ParsedService(port=port, protocol=proto, state="open",
                                name=scheme or "UNKNOWN")
            host.services.append(svc)
        if scheme:
            svc.name = scheme
            svc.tunnel = "ssl" if scheme == "https" else svc.tunnel

        # After a same-host redirect to another port -- http:80 to
        # https:443, the commonest redirect there is -- the title,
        # server and tech describe the service the chain ENDED on. The
        # port asked about answered with a redirect, and says so.
        svc = _final_service(o, host, name, port, proto, svc)

        tech = o.get("tech") or o.get("technologies")
        bits = [
            str(o.get("webserver")) if o.get("webserver") else None,
            f'"{o["title"]}"' if o.get("title") else None,
            f'HTTP {o["status_code"]}' if o.get("status_code") else None,
            ("tech: " + ", ".join(map(str, tech))) if isinstance(tech, list) and tech else None,
        ]
        line = " · ".join(b for b in bits if b)
        if line:
            svc.banner_override = line[:400]
        if o.get("webserver"):
            svc.product = str(o["webserver"])[:255]
        # httpx's CPE detector matches the title, body and favicon
        # against known products. The service's `cpe` column is the
        # same list nmap fills, and what the vuln feed matches on.
        for c in o.get("cpe") or []:
            v = c.get("cpe") if isinstance(c, dict) else c
            if isinstance(v, str) and v.startswith("cpe:") and v not in svc.cpe:
                svc.cpe.append(v[:255])
        for k in ("cname", "cdn_name", "cdn", "cdn_type"):
            if o.get(k):
                host.extra.setdefault("httpx", {})[k] = o[k]
        # Who owns the address, which is the question every ownership
        # ruling turns on and which nothing else here answers.
        #
        # Kept, but httpx is no longer the thing that fills it: v1.12
        # resolves ASNs through ProjectDiscovery's hosted service, so
        # `-asn` reports null without a PDCP key and sends every address
        # we ask about to a third party with one. The agent does not pass
        # the flag, and nothing is lost by that: `geoip.tag_missing`
        # already writes `geo_asn` and `geo_org` onto every TargetAddress
        # from the local GeoLite2-ASN database, which is the same answer
        # without the egress. This branch stays so that a capture made
        # elsewhere, or by a future httpx that answers offline, is still
        # read rather than dropped.
        if isinstance(asn := o.get("asn"), dict):
            host.extra.setdefault("httpx", {})["asn"] = {
                k: asn[k] for k in ("as_number", "as_name", "as_country")
                if asn.get(k)}
        # The two fingerprints that pivot. A favicon mmh3 hash is the
        # same number on every host serving that icon, so one hit names
        # the rest of an estate -- including addresses no name resolves
        # to. JARM does the same for the TLS stack underneath.
        #
        # Recorded per host, not per URL, because there is nowhere on a
        # web row to put them without a migration. A host serving two
        # apps with two icons keeps whichever httpx reported last; the
        # pivot still works, the completeness does not. Worth a column
        # if that case ever turns up for real.
        for src, dst in (("favicon", "favicon_mmh3"),
                         ("favicon_md5", "favicon_md5"),
                         ("favicon_path", "favicon_path"),
                         ("jarm_hash", "jarm")):
            if o.get(src):
                host.extra.setdefault("httpx", {})[dst] = str(o[src])[:128]
        # Every A record, not just the one that became `ip_address`.
        # A name on four addresses is four hosts to account for.
        if isinstance(a := o.get("a"), list) and a:
            host.extra.setdefault("httpx", {})["a"] = [str(x) for x in a][:32]
        if isinstance(aaaa := o.get("aaaa"), list) and aaaa:
            host.extra.setdefault("httpx", {})["aaaa"] = [str(x) for x in aaaa][:32]
            if not host.ipv6_address and _is_ip(str(aaaa[0])):
                host.ipv6_address = str(aaaa[0])

        _tls(o.get("tls"), host)

        # httpx fetched it, so this is a crawled address, not a guess.
        url = str(o.get("url") or "").strip()
        if url:
            method = str(o.get("method") or "").upper()[:12] or None
            hops = _hops(o, name, method)
            scan.web.extend(hops)
            # After a followed redirect the page facts belong to where
            # the chain ENDED, not to the url it was asked for.
            final = str(o.get("final_url") or "").strip() if hops else ""
            page = final or url
            fhost = _canon(urlsplit(page).hostname) or name
            request, response, cut = _exchange(o)
            scan.web.append(ParsedWebAddress(
                url=page, host=fhost, scheme=urlsplit(page).scheme or scheme or "http",
                port=_url_port(page) or port, method=method,
                status_code=_int(o.get("status_code") or o.get("status-code")),
                title=str(o["title"])[:512] if o.get("title") else None,
                content_type=(str(o.get("content_type")
                                  or o.get("content-type") or "")[:128] or None),
                content_length=_int(o.get("content_length") or o.get("content-length")),
                webserver=str(o["webserver"])[:255] if o.get("webserver") else None,
                tech=[str(t) for t in tech] if isinstance(tech, list) else [],
                crawled=True,
                request=request, response=response, truncated=cut,
                notes=("exchange not carried: the agent's body budget for "
                       "this task was spent") if o.get("body_skipped") else None,
                extra=_extra(o),
            ))
    if not seen:
        raise ImportError_("no httpx/naabu records found")
    return scan


#: Cert fields worth keeping, and no more. `fingerprint_hash` and the
#: full DNs are not here: they are long, they are not read by
#: anything, and a column of noise is how the useful fields stop
#: being looked at.
_TLS_KEEP = ("tls_version", "cipher", "not_after", "not_before",
             "subject_cn", "subject_org", "issuer_cn", "issuer_org",
             "serial", "self_signed", "expired", "mismatched", "revoked",
             "untrusted", "wildcard_certificate")


def _tls(tls, host) -> None:
    """The certificate, onto the host that presented it.

    **SANs are the point.** A certificate names every host it is
    valid for, which on a real estate is the single richest source
    of names nothing else has recorded -- and it was being thrown
    away entirely: this importer read sixteen fields and `tls` was
    not one of them.

    They go into `hostnames`, which is a JSON list on the host that
    ALREADY EXISTS. Deliberately not new targets. A shared or
    CDN-issued certificate names hundreds of other people's hosts,
    and a scan that quietly created targets from a SAN list would be
    scanning things nobody cleared. As alternate names they are
    evidence attached to a host we already have, `roots.py` already
    mines them for zones worth enumerating, and promoting one to a
    target stays a decision somebody makes.

    Tolerant by construction: httpx's schema has moved between
    versions and an older build omits half of this. A field that is
    not there is skipped, never defaulted -- "the cert did not say"
    and "the cert said no" are different facts, and `self_signed`
    is exactly the one where guessing would be a finding.
    """
    if not isinstance(tls, dict):
        return
    keep = {k: tls[k] for k in _TLS_KEEP if tls.get(k) is not None}
    if keep:
        host.extra.setdefault("tls", {}).update(keep)

    # The rule for what counts as a name lives in `certnames`, shared
    # with the nmap importer's `ssl-cert` parsing. Two copies of it
    # drifting apart is how one importer starts creating `*.example`
    # as a host while the other does not.
    names = certnames.san_names(tls.get("subject_an"))
    if cn := certnames.clean_name(tls.get("subject_cn")):
        names.insert(0, cn)
    certnames.add_names(host, names)


def _final_service(o: dict, host, name: str, port: int, proto: str,
                   svc: ParsedService) -> ParsedService:
    """The service the page facts belong to. See the call site."""
    chain = o.get("chain")
    if not isinstance(chain, list) or len(chain) < 2:
        return svc
    final = str(o.get("final_url") or "").strip()
    fport = _url_port(final) if final else None
    if (not final or fport in (None, port)
            or _canon(urlsplit(final).hostname) != name):
        return svc
    first = chain[0] if isinstance(chain[0], dict) else {}
    if first.get("status_code"):
        svc.banner_override = f'HTTP {first["status_code"]} -> {final}'[:400]
    fscheme = urlsplit(final).scheme.lower()
    out = next((s for s in host.services
                if s.port == fport and s.protocol == proto), None)
    if out is None:
        out = ParsedService(port=fport, protocol=proto, state="open",
                            name=fscheme or "UNKNOWN")
        host.services.append(out)
    if fscheme:
        out.name = fscheme
        out.tunnel = "ssl" if fscheme == "https" else out.tunnel
    return out


def _exchange(o: dict) -> tuple[str | None, str | None, bool]:
    """-> (request, response, truncated) for one line, in either shape.

    The agent's `response` is headers and body already joined. httpx's
    own `-irr` output splits them into `raw_header` and `body`, and
    has no `response` key; the two are put back together here so the
    packet view shows one response whichever way it arrived.
    """
    req = str(o["request"]) if o.get("request") else None
    resp = str(o["response"]) if o.get("response") else None
    if resp is None and (o.get("raw_header") or o.get("body")):
        head = str(o.get("raw_header") or "")
        body = str(o.get("body") or "")
        if head and body and not head.endswith(("\n\n", "\r\n\r\n")):
            head += "\r\n"
        resp = (head + body) or None
    cut = bool(o.get("truncated"))
    if req and len(req) > REQ_CAP:
        req, cut = req[:REQ_CAP], True
    if resp and len(resp) > RESP_CAP:
        resp, cut = resp[:RESP_CAP], True
    return req, resp, cut


def _hops(o: dict, name: str, method: str | None) -> list[ParsedWebAddress]:
    """Every hop of a followed redirect but the last, as its own exchange.

    The last hop is the line itself -- its body, title and tech -- and
    is stored by the caller under `final_url`. A line with no chain, or
    a chain of one (no redirect), yields nothing.

    Each hop is filed under ITS OWN host. With same-host following
    that is always `name`; with `-fr` a hop can leave the host, and
    the import's scope rules then decide whether that host is ours,
    exactly as they would for any other address.
    """
    chain = o.get("chain")
    if not isinstance(chain, list) or len(chain) < 2:
        return []
    out = []
    for hop in chain[:-1]:
        if not isinstance(hop, dict):
            continue
        u = str(hop.get("request-url") or hop.get("request_url") or "").strip()
        if not u:
            continue
        sp = urlsplit(u)
        req = str(hop["request"])[:REQ_CAP] if hop.get("request") else None
        resp = str(hop["response"])[:RESP_CAP] if hop.get("response") else None
        extra = {"location": str(hop["location"])} if hop.get("location") else {}
        out.append(ParsedWebAddress(
            url=u, host=_canon(sp.hostname) or name, scheme=sp.scheme or "http",
            port=_url_port(u), method=method,
            status_code=_int(hop.get("status_code")), crawled=True,
            request=req, response=resp, truncated=bool(hop.get("truncated")),
            extra=extra))
    return out


def _extra(o: dict) -> dict:
    """The per-exchange facts with no column of their own.

    `False` and `0` are kept: "HTTP/2: no" and "0 lines" are answers.
    A key httpx did not send is left out, never defaulted.
    """
    out = {k: o[k] for k in _EXTRA_KEEP if o.get(k) is not None and o.get(k) != ""}
    # Names the body mentions. Evidence about the page, NOT targets:
    # a page names its CDN, its analytics and its partners, and none of
    # those were cleared. Capped because a sitemap names thousands.
    for k in ("body_fqdn", "body_domains"):
        if isinstance(v := o.get(k), list) and v:
            out[k] = [str(x)[:255] for x in v][:100]
    cpes = [c.get("cpe") for c in o.get("cpe") or [] if isinstance(c, dict) and c.get("cpe")]
    if cpes:
        out["cpe"] = cpes[:50]
    return out


def _url_port(u: str) -> int | None:
    try:
        sp = urlsplit(u)
        return sp.port or {"https": 443, "http": 80}.get(sp.scheme.lower())
    except ValueError:
        return None


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _host_of(v) -> str:
    """The bare host in an httpx `host`/`input` value, lowercased, or "".

    The value may be a name, an address, `host:port`, or a whole URL with
    scheme and path. An IPv6 literal keeps its colons -- splitting on ':'
    would make `2001:db8::1` into `2001` -- and loses its brackets.
    """
    s = str(v or "").strip().lower()
    if not s:
        return ""
    # A BARE literal first. Not `_is_ip`, which also accepts `203.0.113.9:443`
    # and would hand the port back as part of the host -- a separate target
    # per port. `host:port` falls through to urlsplit, which strips it.
    bare = _canon(s)
    if _is_literal(bare):
        return bare
    try:
        h = urlsplit(s if "://" in s else "//" + s).hostname
    except ValueError:
        h = None
    return _canon(h)


def _is_literal(v: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _canon(h) -> str:
    """One spelling for a host key, wherever in a line it was read from.

    Lowercased, brackets and a trailing dot dropped, and an IP literal in
    `ipaddress`'s compressed form -- so `2001:0db8::7`, `[2001:db8::7]`
    and `2001:0db8:0:0:0:0:0:7` are one key. The parent host, the page's
    host and every redirect hop's host all go through here: a target
    stored under one spelling and an exchange filed under another would
    make a strict import ask about a host it already has.
    """
    import ipaddress
    s = str(h or "").strip().lower().strip("[]").rstrip(".")
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return s


def _is_ip(v: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        pass
    # `203.0.113.9:443` -- an IPv4 address with a port. Not applied to a
    # value with more than one colon, which is IPv6 and already answered.
    if v.count(":") != 1:
        return False
    try:
        ipaddress.ip_address(v.split(":")[0])
        return True
    except ValueError:
        return False
