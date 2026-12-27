"""Software names and versions, normalised far enough to match a CVE.

Pure functions, no database: the exposure rollup (app/softwareexposure.py)
and its tests both lean on them, and a table-driven test is the only
honest way to keep a banner parser from drifting.

Three questions, kept separate because they fail differently:

  identity   which product is this? nmap says "Apache httpd", httpx says
             "Apache HTTP Server", a Server header says "Apache/2.4.49".
             They are one product, and NVD calls it apache:http_server.
             An alias table names the ones that matter; anything else
             keeps its own label and is matched more cautiously.
  version    what release did the target report? "2.4.49 (Unix)",
             "7.4p1", "1.18.0-6ubuntu14" and "2.4.x" are four different
             kinds of answer.
  range      is that release inside the bounds NVD recorded? The answer
             is tri-state on purpose: inside, outside, or "cannot tell"
             (an OpenSSL letter release against a numeric bound). The
             third is never reported as either of the others.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# --------------------------------------------------------------- identity
#: (aliases, vendor, product, display, extra CPE (vendor, product) pairs,
#:  category). Aliases are compared after `_fold`: lowercased, punctuation
#: to spaces. The CPE pair is what NVD files CVEs under; the extras cover
#: products NVD lists under more than one vendor (nginx moved to f5).
#: `library` marks client-side code: a page loading jQuery 1.8 is a
#: finding about the page, and is weighted below a listening service.
_ALIASES: list[tuple[tuple[str, ...], str, str, str, tuple[tuple[str, str], ...], str]] = [
    (("apache", "apache httpd", "apache http server", "apache2", "httpd", "apache web server"),
     "apache", "http_server", "Apache HTTP Server", (), "server"),
    (("nginx", "nginx web server"), "f5", "nginx", "nginx", (("nginx", "nginx"),), "server"),
    (("openresty",), "openresty", "openresty", "OpenResty", (), "server"),
    (("openssh", "openssh server"), "openbsd", "openssh", "OpenSSH", (), "server"),
    (("microsoft iis", "microsoft iis httpd", "iis", "microsoft internet information services",
      "internet information services"),
     "microsoft", "internet_information_services", "Microsoft IIS", (), "server"),
    (("php",), "php", "php", "PHP", (), "server"),
    (("openssl",), "openssl", "openssl", "OpenSSL", (), "server"),
    (("apache tomcat", "tomcat", "apache tomcat coyote jsp engine", "apache coyote"),
     "apache", "tomcat", "Apache Tomcat", (), "server"),
    (("jetty", "eclipse jetty"), "eclipse", "jetty", "Jetty", (), "server"),
    (("lighttpd",), "lighttpd", "lighttpd", "lighttpd", (), "server"),
    (("caddy",), "caddyserver", "caddy", "Caddy", (), "server"),
    (("haproxy",), "haproxy", "haproxy", "HAProxy", (), "server"),
    (("squid", "squid http proxy"), "squid-cache", "squid", "Squid", (), "server"),
    (("express", "express js", "expressjs"), "expressjs", "express", "Express", (), "server"),
    (("node js", "nodejs", "node"), "nodejs", "node.js", "Node.js", (), "server"),
    (("exim", "exim smtpd"), "exim", "exim", "Exim", (), "server"),
    (("postfix", "postfix smtpd"), "postfix", "postfix", "Postfix", (), "server"),
    (("sendmail",), "sendmail", "sendmail", "Sendmail", (), "server"),
    (("dovecot", "dovecot imapd", "dovecot pop3d"), "dovecot", "dovecot", "Dovecot", (), "server"),
    (("vsftpd",), "beasts", "vsftpd", "vsftpd", (), "server"),
    (("proftpd",), "proftpd", "proftpd", "ProFTPD", (), "server"),
    (("pure ftpd", "pureftpd"), "pureftpd", "pure-ftpd", "Pure-FTPd", (), "server"),
    (("mysql",), "oracle", "mysql", "MySQL", (), "server"),
    (("mariadb",), "mariadb", "mariadb", "MariaDB", (), "server"),
    (("postgresql", "postgres"), "postgresql", "postgresql", "PostgreSQL", (), "server"),
    (("microsoft sql server", "ms sql server", "mssql"),
     "microsoft", "sql_server", "Microsoft SQL Server", (), "server"),
    (("redis", "redis key value store"), "redis", "redis", "Redis", (), "server"),
    (("mongodb",), "mongodb", "mongodb", "MongoDB", (), "server"),
    (("elasticsearch", "elasticsearch rest api"), "elastic", "elasticsearch", "Elasticsearch", (),
     "server"),
    (("kibana",), "elastic", "kibana", "Kibana", (), "server"),
    (("grafana",), "grafana", "grafana", "Grafana", (), "server"),
    (("jenkins",), "jenkins", "jenkins", "Jenkins", (), "server"),
    (("gitlab",), "gitlab", "gitlab", "GitLab", (), "server"),
    (("samba", "samba smbd"), "samba", "samba", "Samba", (), "server"),
    (("isc bind", "bind"), "isc", "bind", "ISC BIND", (), "server"),
    (("dnsmasq",), "thekelleys", "dnsmasq", "dnsmasq", (), "server"),
    (("oracle weblogic", "weblogic", "oracle weblogic server"),
     "oracle", "weblogic_server", "Oracle WebLogic Server", (), "server"),
    (("microsoft exchange", "exchange", "microsoft exchange server"),
     "microsoft", "exchange_server", "Microsoft Exchange Server", (), "server"),
    (("vmware vcenter", "vcenter", "vmware vcenter server"),
     "vmware", "vcenter_server", "VMware vCenter Server", (), "server"),
    (("fortios", "fortigate"), "fortinet", "fortios", "Fortinet FortiOS", (), "server"),
    (("roundcube", "roundcube webmail"), "roundcube", "webmail", "Roundcube Webmail", (), "server"),
    (("phpmyadmin",), "phpmyadmin", "phpmyadmin", "phpMyAdmin", (), "server"),
    (("wordpress",), "wordpress", "wordpress", "WordPress", (), "server"),
    (("drupal",), "drupal", "drupal", "Drupal", (), "server"),
    (("moodle",), "moodle", "moodle", "Moodle", (), "server"),
    (("adobe coldfusion", "coldfusion"), "adobe", "coldfusion", "Adobe ColdFusion", (), "server"),
    (("jquery",), "jquery", "jquery", "jQuery", (), "library"),
    (("jquery ui",), "jquery", "jquery_ui", "jQuery UI", (), "library"),
    (("bootstrap",), "getbootstrap", "bootstrap", "Bootstrap", (), "library"),
    (("angularjs", "angular js"), "angularjs", "angular.js", "AngularJS", (), "library"),
    (("lodash",), "lodash", "lodash", "Lodash", (), "library"),
    (("moment js", "moment", "momentjs"), "momentjs", "moment", "Moment.js", (), "library"),
    (("vue js", "vue", "vuejs"), "vuejs", "vue.js", "Vue.js", (), "library"),
]


def _fold(name: str) -> str:
    return " ".join(re.sub(r"[^a-z0-9.]+", " ", (name or "").lower()).split())


_BY_ALIAS: dict[str, int] = {}
for _i, (_names, *_rest) in enumerate(_ALIASES):
    for _n in _names:
        _BY_ALIAS[_fold(_n)] = _i


#: What a scanner's check is called, after the product it looks for.
_CHECK = re.compile(r"\s+(?:-\s*)?(?:version(?:\s+(?:disclosure|detection|detect))?"
                    r"|passive(?:\s+detection(?:\s*-.*)?)?)$|\s+-\s*detect$", re.I | re.S)
#: Checks and products written as one word. The `generic` ones are what a
#: check for a web firewall answers when it only knew the server's own page.
_WRITTEN = {"nginxgeneric": "nginx", "apachegeneric": "Apache HTTP Server",
            "aspgeneric": "ASP.NET"}
_CHECKED = {"aspnet": "ASP.NET", "asp.net": "ASP.NET", "aspnetmvc": "ASP.NET MVC",
            "asp.net mvc": "ASP.NET MVC"}


def real_name(name: str) -> str:
    """The product that a scanner's label is about: `AspNet Version Disclosure`
    is ASP.NET. Any other name is returned as it is."""
    text = " ".join(name.split())
    if whole := _WRITTEN.get(text.lower()):
        return whole
    base = _CHECK.sub("", text)
    if base == text or not any(c.isalpha() for c in base):
        return name
    i = _BY_ALIAS.get(_fold(base))
    return _CHECKED.get(base.lower()) or (_ALIASES[i][3] if i is not None else base)


@dataclass(frozen=True)
class Product:
    """Who a label refers to. `key` is what rows group on."""
    key: str
    display: str
    vendor: str = ""
    product: str = ""
    #: Every (vendor, product) NVD files this under; empty when unmapped.
    cpe: tuple[tuple[str, str], ...] = ()
    category: str = "other"          # server | library | other
    #: How identity was reached: alias, cpe (from a scanner CPE), label.
    basis: str = "label"


def _from_alias(i: int) -> Product:
    _names, vendor, product, display, extra, category = _ALIASES[i]
    return Product(key=f"{vendor}:{product}", display=display, vendor=vendor, product=product,
                   cpe=((vendor, product), *extra), category=category, basis="alias")


def _cpe_parts(cpe: str) -> tuple[str, str, str] | None:
    """(vendor, product, version) from a CPE 2.2 URI or 2.3 string."""
    c = (cpe or "").strip()
    if c.startswith("cpe:2.3:"):
        bits = c.split(":")
        if len(bits) >= 6:
            return bits[3], bits[4], bits[5]
    elif c.startswith("cpe:/"):
        bits = c[5:].split(":")
        if len(bits) >= 3:
            return bits[1], bits[2], bits[3] if len(bits) > 3 else ""
    return None


def identify(name: str, cpes: list[str] | None = None) -> Product:
    """The product a label (and optionally a scanner CPE) names."""
    folded = _fold(name)
    if folded in _BY_ALIAS:
        return _from_alias(_BY_ALIAS[folded])
    # A scanner CPE is better identity than a guess from the label --
    # nmap's -sV writes one for most products it names.
    for c in cpes or []:
        parts = _cpe_parts(c)
        if parts and parts[0] and parts[1] and parts[0] not in ("*", "-"):
            hit = next((i for i, a in enumerate(_ALIASES)
                        if (parts[0], parts[1]) == (a[1], a[2])
                        or (parts[0], parts[1]) in a[4]), None)
            if hit is not None:
                return _from_alias(hit)
            return Product(key=f"{parts[0]}:{parts[1]}", display=name.strip() or parts[1],
                           vendor=parts[0], product=parts[1],
                           cpe=((parts[0], parts[1]),), basis="cpe")
    # A trailing word like "httpd"/"server" is the commonest difference
    # between nmap's label and the alias ("Lighttpd httpd").
    trimmed = re.sub(r"\b(httpd|server|daemon|web server|smtpd|ftpd)$", "", folded).strip()
    if trimmed and trimmed in _BY_ALIAS:
        return _from_alias(_BY_ALIAS[trimmed])
    slug = folded.replace(" ", "_") or "unknown"
    return Product(key=f"?:{slug}", display=" ".join((name or "").split()) or slug)


# ---------------------------------------------------------------- banners
#: `Product/1.2.3` tokens, as in a Server header or a User-Agent.
_SLASH = re.compile(r"([A-Za-z][A-Za-z0-9._+-]{0,60})/v?(\d[0-9A-Za-z._+~-]{0,40})")
#: OpenSSH writes its own way: SSH-2.0-OpenSSH_7.4p1 Debian-10.
_UNDERSCORE = re.compile(r"\b(OpenSSH|Dropbear(?:_sshd)?|libssh)_(\d[0-9A-Za-z._-]{0,40})", re.I)


def parse_banner(text: str | None) -> list[tuple[str, str]]:
    """[(product, version)] a banner states outright, in order.

    Only `name/version` and `name_version` shapes: a version guessed from
    arbitrary digits in a banner is how "HTTP/1.1" became a release.
    Bounded input, linear regexes -- the remote host chooses the text.
    """
    t = (text or "")[:2048]
    out: list[tuple[str, str]] = []
    for m in _UNDERSCORE.finditer(t):
        out.append((m.group(1), m.group(2)))
    for m in _SLASH.finditer(t):
        name, ver = m.group(1), m.group(2)
        if name.upper() in ("HTTP", "HTTPS", "SSH", "RTSP", "SIP", "TLS", "SSL"):
            continue
        if (name, ver) not in out:
            out.append((name, ver))
    return out


# ---------------------------------------------------------------- version
@dataclass(frozen=True)
class Version:
    raw: str
    #: The comparable release: "2.4.49", "7.4p1", "1.0.2k". Empty = unknown.
    clean: str
    #: exact | family | unknown
    kind: str
    #: A packager's build ("-6ubuntu14", "+deb12u1"): fixes are routinely
    #: backported into these, so a range match is weaker evidence.
    distro: str = ""


_UNKNOWN = {"", "unknown", "not established", "n/a", "none", "-", "*"}
#: A distribution's name in the commentary after a version.
_DISTRO = re.compile(r"debian|ubuntu|deb\d|\bel\d|centos|red ?hat|rhel|suse|alpine|fedora"
                     r"|amzn|raspbian", re.I)


#: Not a product's own version. The ASP.NET CLR build leaks into
#: Server / X-AspNet-Version headers and rides along as the "version"
#: of whatever product the host was tagged as -- "4.0.30319" then reads
#: as that product's 4.0.x release and matches its CVEs (seen as
#: "Adobe ColdFusion 4.0.30319" blasting every ColdFusion CVE). These
#: are runtime builds, never a web product's release, so they are not a
#: version at all.
_RUNTIME_BUILD_NOISE = frozenset({
    "1.0.3705", "1.1.4322", "2.0.50727", "3.0.4506", "3.5.30729",
    "4.0.30319",
})


def parse_version(raw: str | None, kind_hint: str | None = None) -> Version:
    """What release a reported version string actually states."""
    r = " ".join((raw or "").split())[:64]
    if r.casefold() in _UNKNOWN:
        return Version(raw=r, clean="", kind="unknown")
    # "2.4.49 (Unix)", "1.24.0 (Ubuntu)", "7.4p1 Debian-10+deb9u7" -- the
    # tail is commentary, except that it names a distribution's build.
    s, _, tail = r.partition(" ")
    s, _, paren = s.partition("(")
    s = s.lstrip("vV")
    # One letter then digits is a vendor's release train ("X15.5.21" on
    # Cisco Expressway) and NVD spells it the same way; keep it whole.
    if not s[:1].isdigit() and not (s[:1].isalpha() and s[1:2].isdigit()):
        return Version(raw=r, clean="", kind="unknown")
    distro = (tail + " " + paren).strip() if _DISTRO.search(tail + " " + paren) else ""
    cuts = [i for i in (s.find(c) for c in "-+~") if i > 0]
    if cuts:
        distro, s = (s[min(cuts):] + (" " + distro if distro else "")).strip(), s[:min(cuts)]
    s = s.rstrip(".")
    if s in _RUNTIME_BUILD_NOISE:
        return Version(raw=r, clean="", kind="unknown")
    if s.endswith((".x", ".X", ".*")):
        return Version(raw=r, clean=s[:-2], kind="family", distro=distro)
    return Version(raw=r, clean=s, kind="family" if kind_hint == "family" else "exact",
                   distro=distro)


#: Pre-release markers sort BEFORE the release they precede.
_PRE = {"dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "pre": -1, "rc": -1}

#: Tags that are only ever pre-releases; a bare "a" or "b" may be a patch
#: letter, as in OpenSSL 1.0.0a.
_EXPLICIT_PRE = ("dev", "alpha", "beta", "pre", "rc")


def _tokens(v: str) -> list[int | str]:
    return [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", v.lower())]


def _release(v: str) -> list[int | str]:
    """`_tokens` without OpenSSH's portable suffix: "7.4p1" is release 7.4."""
    t = _tokens(v)
    if len(t) > 2 and t[-2] == "p" and isinstance(t[-1], int):   # not "P10"
        return t[:-2]
    return t


def _split_release(t: list[int | str]) -> tuple[list, list]:
    """Tokens -> (the leading numbers, everything from the first letter on)."""
    n = next((i for i, v in enumerate(t) if not isinstance(v, int)), len(t))
    return t[:n], t[n:]


def compare(a: str, b: str) -> int | None:
    """-1, 0 or 1; None when the two cannot be ordered honestly.

    Numeric segments compare as numbers (2.4.9 < 2.4.49). Pre-release
    tags sort before their release. OpenSSH's portable "p1" is the same
    release as the upstream number. An OpenSSL-style letter release
    (1.0.2k) sorts after its base and against another letter, but a
    letter against a number at the same position (1.0.2k vs 1.0.2.1)
    has no meaning to compare -- None, not a guess.
    """
    x, y = _release(a), _release(b)
    if not x or not y:
        return None                               # nothing readable to order
    # Against a pre-release the numbers decide first, zero-padded:
    # 10.0.1rc1 > 10.0rc9, and 10.0.0 > 10.0rc1.
    # Only when each side ends there or in such a tag: "a1" and "1.0.2k"
    # are left to the token walk. A shared train letter ("X15") is set aside.
    train = x[:1] if x[:1] == y[:1] and isinstance(x[0], str) and len(x[0]) == 1 else []
    (rx, tx), (ry, ty) = _split_release(x[len(train):]), _split_release(y[len(train):])
    pre_x, pre_y = bool(tx) and tx[0] in _EXPLICIT_PRE, bool(ty) and ty[0] in _EXPLICIT_PRE
    if rx and ry and (pre_x or pre_y) and (pre_x or not tx) and (pre_y or not ty):
        width = max(len(rx), len(ry))
        rx, ry = rx + [0] * (width - len(rx)), ry + [0] * (width - len(ry))
        if rx != ry:
            return -1 if rx < ry else 1
        if not (pre_x and pre_y):
            return -1 if pre_x else 1
        x, y = train + rx + tx, train + ry + ty
    for i in range(max(len(x), len(y))):
        p = x[i] if i < len(x) else None
        q = y[i] if i < len(y) else None
        if p == q:
            continue
        if p is None or q is None:
            rest, sign = (y[i:], -1) if p is None else (x[i:], 1)
            head = rest[0]
            if isinstance(head, int):
                if all(t == 0 for t in rest if isinstance(t, int)) and all(
                        isinstance(t, int) for t in rest):
                    return 0                      # 2.4 == 2.4.0
                tail = rest
                while tail and tail[0] == 0:
                    tail = tail[1:]
                if tail[0] in _EXPLICIT_PRE:
                    return -sign                  # 10.0.0rc1 < 10.0
                return sign
            if head in _PRE:
                return -sign                      # 2.0rc1 < 2.0
            return sign                           # 1.0.2k > 1.0.2
        if isinstance(p, int) and isinstance(q, int):
            return -1 if p < q else 1
        if isinstance(p, str) and isinstance(q, str):
            pp, qq = _PRE.get(p), _PRE.get(q)
            if pp is not None and qq is not None:
                if pp != qq:
                    return -1 if pp < qq else 1
                continue                          # same stage: its number decides
            if pp is None and qq is None:
                return -1 if p < q else 1
            return None
        return None
    return 0


# ------------------------------------------------------------------ ranges
#: Verdicts, strongest claim first. Only AFFECTED is a claim that the
#: reported version is vulnerable.
AFFECTED = "affected"            # version named exactly or inside the bounds
INDETERMINATE = "indeterminate"  # a bound could not be compared
ANY_VERSION = "any_version"      # CPE names the product, no version or bounds
RANGE_UNKNOWN = "range_unknown"  # wildcard CPE on a row synced without bounds
NOT_AFFECTED = "not_affected"    # outside every bound recorded
_ORDER = [AFFECTED, INDETERMINATE, RANGE_UNKNOWN, ANY_VERSION, NOT_AFFECTED]


def strongest(verdicts) -> str | None:
    vs = set(verdicts) - {None}
    return next((v for v in _ORDER if v in vs), None)


def _split(criteria: str) -> list[str]:
    # CPE 2.3 escapes ':' as '\:'; NVD product names rarely need it,
    # but splitting through an escape would shift every field.
    return re.split(r"(?<!\\):", criteria)


#: A major and nothing else: "10", or with a release-train letter, "X15".


def major_only(version: str) -> bool:
    # By tokens, so punctuation ("10,") is not read as release detail.
    t = _release(version or "")
    if len(t) == 2 and isinstance(t[0], str) and len(t[0]) == 1:
        t = t[1:]                                             # "P10"
    return len(t) == 1 and isinstance(t[0], int)


def _too_coarse(version: str, bound: str) -> bool:
    """Is `version` only a major while `bound` splits that major?

    Then where the install sits relative to the bound is unknown: reading "10"
    as 10.0.0 filed every CVE fixed in a later 10.x.
    """
    if not major_only(version) or _before_major(version, bound):
        return False
    head = _release(version)
    return _release(bound)[:len(head)] == head and compare(version, bound) not in (0, None)


def _before_major(version: str, bound: str) -> bool:
    """Is `bound` a pre-release of the first release of a major-only `version`,
    as "10.0.0rc1" is of "10"? Then every release of that major is above it."""
    if not major_only(version):
        return False
    head, full = _release(version), _release(bound)
    rest = full[len(head):]
    while rest and rest[0] == 0:
        rest = rest[1:]
    return full[:len(head)] == head and bool(rest) and rest[0] in _EXPLICIT_PRE


def entry_verdict(entry: dict, cpe: tuple[tuple[str, str], ...], version: str) -> str | None:
    """One `cpe_ranges` entry against a product and a clean version.

    None when the entry is about something else (another product, or a
    non-vulnerable platform node such as the OS a product runs on).
    """
    if not entry.get("v", True):
        return None
    bits = _split(str(entry.get("c") or ""))
    if len(bits) < 6 or (bits[3], bits[4]) not in cpe:
        return None
    ver, update = bits[5], bits[6] if len(bits) > 6 else "*"
    bounds = [(k, entry[k]) for k in ("si", "se", "ei", "ee") if entry.get(k)]
    unsure = False
    if ver not in ("*", "-", ""):
        if not version:
            return ANY_VERSION
        full = ver + (update if update not in ("*", "-", "") else "")
        c = compare(version, full)
        # A major alone may be any release in it, so equal is not a match.
        coarse = _too_coarse(version, full)
        unsure = c is None or coarse or (c == 0 and major_only(version))
        if c not in (0, None) and not coarse:
            return NOT_AFFECTED
        # Unsure about the name itself; a bound may still rule it out.
        if not bounds:
            return INDETERMINATE if unsure else AFFECTED
        # Bounds beside a named version still apply: fall through to them.
    elif not bounds:
        return ANY_VERSION
    if not version:
        return ANY_VERSION
    for k, bound in bounds:
        first = _before_major(version, str(bound))
        c = 1 if first else compare(version, bound)
        # At a bound equal to the major, only "including from" and "up to
        # (excluding)" hold for every release in it.
        if (c is None or (not first and _too_coarse(version, str(bound)))
                or (k in ("ei", "se") and major_only(version) and c == 0)):
            unsure = True                     # another bound may still rule it out
            continue
        ok = {"si": c >= 0, "se": c > 0, "ei": c <= 0, "ee": c < 0}[k]
        if not ok:
            return NOT_AFFECTED
    return INDETERMINATE if unsure else AFFECTED


def legacy_verdict(criteria: str, cpe: tuple[tuple[str, str], ...], version: str) -> str | None:
    """A plain CPE string from a row synced before bounds were kept."""
    bits = _split(criteria)
    if len(bits) < 6 or (bits[3], bits[4]) not in cpe:
        return None
    ver, update = bits[5], bits[6] if len(bits) > 6 else "*"
    if ver in ("*", "-", ""):
        return RANGE_UNKNOWN if version else ANY_VERSION
    if not version:
        return ANY_VERSION
    full = ver + (update if update not in ("*", "-", "") else "")
    c = compare(version, full)
    if c is None or _too_coarse(version, full) or (c == 0 and major_only(version)):
        return INDETERMINATE
    return AFFECTED if c == 0 else NOT_AFFECTED


@dataclass
class Normalized:
    product: Product
    version: Version
    #: Other (product, version) pairs the same banner stated.
    also: list[tuple[str, str]] = field(default_factory=list)


def normalize(name: str, version: str | None = None, cpes: list[str] | None = None,
              banner: str | None = None, kind_hint: str | None = None) -> Normalized:
    """Identity and version for one observation.

    A label that carries its own version ("Apache/2.4.49") is split; a
    missing version is taken from a scanner CPE before a banner, because
    the CPE was the scanner's structured answer and the banner is text.
    """
    label = (name or "").strip()
    stated = parse_banner(label)
    if stated and stated[0][0] and label.startswith(stated[0][0]) and not (version or "").strip():
        label, version = stated[0]
    prod = identify(label, cpes)
    ver = parse_version(version, kind_hint)
    if not ver.clean:
        for c in cpes or []:
            parts = _cpe_parts(c)
            if parts and parts[2] and parts[2] not in ("*", "-") and (
                    (parts[0], parts[1]) in prod.cpe or not prod.cpe):
                ver = parse_version(parts[2])
                break
    if not ver.clean and banner:
        for bname, bver in parse_banner(banner):
            if identify(bname).key == prod.key:
                ver = parse_version(bver)
                break
    return Normalized(product=prod, version=ver)
