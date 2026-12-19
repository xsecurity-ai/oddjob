"""Whose code is this? Deciding which host a scanned asset belongs to.

The asset pipeline FETCHES on the page's authority (see `assetwork`:
an asset an in-scope page loads is one we may retrieve), and that
ruling is right for fetching. It is wrong for ATTRIBUTION, and the
two were the same decision until this module existed.

What went wrong, as observed: a client sign-in page that federates to
Microsoft Entra loads Microsoft's hosted login bundle from
`aadcdn.msftauth.net`. The bundle was fetched (correctly -- the page
is in scope and a browser fetches it), scanned, and every DOM sink,
ReDoS pattern and "secret" inside Microsoft's code -- 82 of them, a
social-login client id among them -- was filed against the CLIENT's
sign-in host. Not one was the client's: the code is neither written
by them nor served from their infrastructure, and a reference to a
vendor's script does not make the vendor's script part of the
referencing host's attack surface. Every one was triaged false
positive by hand.

So a finding is filed against a host only when the asset's own
origin is that host, or is plausibly the same party's. Everything
else is skipped and COUNTED -- a suppression nobody can see is
indistinguishable from a scanner that found nothing.

Two further filters sit beside the origin rule:

* a denylist of public vendor/CDN origins whose code is never the
  client's however a page reaches it (`VENDOR_ORIGINS`), and
* vendored dependency paths -- `node_modules/` inside a source map,
  a `jquery-3.6.0.min.js` served from the client's own host -- whose
  contents are a library's, not the application's
  (`vendored_path`). Library VERSIONS are a separate question, and
  the CVE matcher answers it from the same files; nothing here
  touches that.

Pure functions, no database: `assetwork.scan_project` does the
lookups and asks this module to rule, so the rules can be tested
without a server.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from .clouds import is_cloud_domain
from .domains import registrable
from .scope import BARRED, ScopeIndex

#: Public origins that serve somebody else's code to everybody.
#:
#: Suffix-matched on a label boundary, so `msftauth.net` covers
#: `aadcdn.msftauth.net` and not `notmsftauth.net`. An entry is a
#: host whose content is a vendor's product, shared by every customer
#: of it -- a CDN mirroring open-source libraries, an identity
#: provider's hosted sign-in UI, a tag manager. None of it is written
#: by, or served from, the client whose page loads it.
#:
#: Deliberately NOT here: per-tenant cloud hosts (`*.cloudfront.net`,
#: `*.azureedge.net`, a storage bucket). Those are one customer's
#: distribution, and a client page loading a bundle from one is almost
#: always loading the client's own build -- see `attribute`.
#:
#: Overridden only by the scope document: an engagement whose in-scope
#: list NAMES one of these (the client is the vendor) gets its findings.
VENDOR_ORIGINS: tuple[str, ...] = (
    # Microsoft identity -- the case that prompted this.
    "msftauth.net", "msauth.net", "msftauthimages.net", "msauthimages.net",
    "login.microsoftonline.com", "login.microsoftonline.us",
    "login.live.com", "logincdn.msftauth.net",
    "ajax.aspnetcdn.com", "res.cdn.office.net", "static2.sharepointonline.com",
    "az416426.vo.msecnd.net", "js.monitor.azure.com",
    # Open-source library CDNs.
    "ajax.googleapis.com", "cdnjs.cloudflare.com", "cdn.jsdelivr.net",
    "fastly.jsdelivr.net", "unpkg.com", "code.jquery.com",
    "stackpath.bootstrapcdn.com", "maxcdn.bootstrapcdn.com",
    "cdn.bootcdn.net", "cdn.datatables.net", "cdn.ckeditor.com",
    "cdn.tiny.cloud", "polyfill.io", "cdn.polyfill.io", "esm.sh",
    "use.fontawesome.com", "kit.fontawesome.com", "ka-f.fontawesome.com",
    # Google's shared front-end hosts.
    "fonts.googleapis.com", "maps.googleapis.com", "apis.google.com",
    "accounts.google.com", "gstatic.com", "recaptcha.net",
    "googletagmanager.com", "google-analytics.com",
    "googlesyndication.com", "doubleclick.net",
    # Other identity, consent, analytics and payment vendors' hosted JS.
    "connect.facebook.net", "platform.twitter.com", "static.addtoany.com",
    "cdn.cookielaw.org", "geolocation.onetrust.com", "consent.cookiebot.com",
    "static.cloudflareinsights.com", "challenges.cloudflare.com",
    "js.stripe.com", "js.hcaptcha.com", "hcaptcha.com",
    "cdn.segment.com", "cdn.amplitude.com", "static.hotjar.com",
    "script.hotjar.com", "js.hs-scripts.com", "js.hsforms.net",
    "snap.licdn.com", "bat.bing.com", "clarity.ms",
    "awsstatic.com", "ok12static.oktacdn.com", "global.oktacdn.com",
    "cdn.auth0.com",
)

#: Directories that hold somebody else's package, wherever they
#: appear in a path: a source map's `sources`, or a URL.
_VENDOR_DIRS = re.compile(
    r"(?:^|/)(?:node_modules|bower_components|jspm_packages|"
    r"web_modules|\.yarn/cache)/", re.IGNORECASE)

#: Well-known library builds, by filename.
#:
#: Matched on the WHOLE basename with an optional version and `.min`,
#: so `jquery-3.6.0.min.js` and `knockout-3.5.1.js` match while
#: `app.jquery-helpers.js` and `main.3f9a.js` do not. Kept to names
#: that are unambiguously a library: `bootstrap.js` is also what an
#: Angular app calls its own entry point, so only the shapes Bootstrap
#: itself ships (`bootstrap.min.js`, `bootstrap.bundle.js`) are here.
_VENDOR_FILES = re.compile(
    r"^(?:jquery|jquery-ui|jquery-migrate|jquery\.validate|knockout|json2|"
    r"lodash|underscore|backbone|angular|angular-[a-z]+|react|react-dom|"
    r"vue|moment|moment-timezone|popper|require|modernizr|handlebars|"
    r"mustache|dompurify|purify|crypto-js|elliptic|zone|hammer|select2|"
    r"jquery\.dataTables|datatables|tinymce|ckeditor|highcharts|d3|"
    r"bootstrap\.bundle|bootstrap\.min|bootstrap\.bundle\.min|"
    r"es5-shim|es6-shim|html5shiv|respond|polyfill|core-js)"
    r"(?:[-.@]v?\d[\w.-]*)?(?:\.min)?\.js$", re.IGNORECASE)


def _host(url_or_host: str | None) -> str:
    v = (url_or_host or "").strip().lower()
    if "://" in v:
        try:
            v = (urlparse(v).hostname or "").lower()
        except ValueError:
            return ""
    return v.rstrip(".")


def vendor_origin(host: str | None) -> str | None:
    """The `VENDOR_ORIGINS` entry this host falls under, or None."""
    h = _host(host)
    if not h:
        return None
    for d in VENDOR_ORIGINS:
        if h == d or h.endswith("." + d):
            return d
    return None


def vendored_path(*paths: str | None) -> str | None:
    """Why any of these paths is a library's code, or None.

    Given the finding's own path (a source-map original, or the raw
    file's name) and the asset URL, since either can be the one that
    says so: a map's `sources` names `node_modules/knockout/...`; a
    raw file's only clue is that it is called `jquery-3.6.0.min.js`.
    """
    for p in paths:
        if not p:
            continue
        path = p
        if "://" in p:
            try:
                path = urlparse(p).path or ""
            except ValueError:
                continue
        path = path.replace("\\", "/")
        m = _VENDOR_DIRS.search(path)
        if m:
            return f"vendored dependency path ({m.group(0).strip('/')}/)"
        base = path.rsplit("/", 1)[-1]
        if _VENDOR_FILES.match(base):
            return f"well-known library file ({base})"
    return None


@dataclass(frozen=True)
class Attribution:
    """Where a finding from this asset goes, and why.

    `target_id` None means: do not file it. `reason` is always set, so
    a count of skipped findings can say what kind of skip it was.
    """
    target_id: int | None
    reason: str

    @property
    def keep(self) -> bool:
        return self.target_id is not None


def attribute(asset_host: str | None, target_id: int, target_host: str | None,
              idx: ScopeIndex, own_target: int | None = None) -> Attribution:
    """Rule on whether a finding in this asset belongs to `target_id`.

    `target_id`/`target_host` is the host the pipeline would have filed
    it on (the asset's referencing page). `own_target` is the project's
    target whose host IS the asset's host, if it has one -- the caller
    looks it up, because this function does not touch the database.

    In order, and the order is the policy:

    1. No host to compare (an inline or malformed URL): unchanged.
    2. The asset host is BARRED by the scope document: never filed.
    3. Same host as the target: filed there. The ordinary case.
    4. A public vendor origin, unless the in-scope list names it: skip.
       Before (5) on purpose, so a vendor host that somehow became a
       target does not collect every page's copy of the vendor's code.
    5. The asset host is itself a target of this project: filed THERE,
       on its own origin, not on whichever page referenced it.
    6. Same registrable domain (`static.acme.example` serving
       `www.acme.example`): the same party, filed on the target.
    7. The in-scope list covers the asset host: filed on the target.
    8. A per-tenant cloud host (`d1234.cloudfront.net`): filed on the
       target. A single customer's distribution loaded by the client's
       page is, in the common case, the client's own build -- and those
       bundles are the ones worth reading. Shared vendor hosts under a
       cloud zone (`ajax.googleapis.com`, `cdnjs.cloudflare.com`) were
       already removed by (4).
    9. Anything else is a third party's origin: skip.
    """
    h = _host(asset_host)
    th = _host(target_host)
    if not h:
        return Attribution(target_id, "no asset host to compare")
    ruling = idx.check(h)
    if ruling.verdict == BARRED:
        return Attribution(None, f"asset origin {h} is out of scope")
    if th and h == th:
        return Attribution(target_id, "asset served from the target host")
    v = vendor_origin(h)
    if v is not None and not idx.lists(h):
        return Attribution(None, f"third-party vendor origin {h} ({v})")
    if own_target is not None:
        return Attribution(own_target, f"asset origin {h} is a target")
    reg = registrable(h)
    if reg and th and reg == registrable(th):
        return Attribution(target_id, f"same registrable domain {reg}")
    if idx.lists(h):
        return Attribution(target_id, f"asset origin {h} is in scope")
    if is_cloud_domain(h):
        return Attribution(target_id, f"per-tenant cloud host {h}")
    return Attribution(None, f"third-party origin {h}")
