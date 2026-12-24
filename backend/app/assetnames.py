"""Does an asset's filename name a software product? (#13)

The crawler reads a library name off every script, stylesheet and iframe
it sees: `jquery-3.6.0.min.js` is jquery. Most modern sites, though, ship
files named by a bundler or a CDN -- `/_next/static/chunks/170-ef06c888.js`,
`/wp-content/litespeed/js/<md5>.js`, `youtube.com/embed/<video id>` -- and
read the same way those became "products" by the hundred on the Software
page. This module is the one gate both the asset import and the Software
observations use, so a name that is really a hash never becomes a row.

Kept dependency-free (no models, no database) so anything can import it.
The ghost mirrors these rules in `ghost/internal/tasks/katana.go`.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

#: Asset filenames (and the directories a versioned segment sits under)
#: that do not name a product. No CVE is ever associated with one of these.
PLACEHOLDER_NAMES = frozenset({
    "all", "app", "application", "base", "build", "bundle", "bundles",
    "chunk", "chunks", "common", "components", "core", "css", "custom",
    "default", "dist", "font", "fonts", "framework", "global", "globals",
    "index", "init", "js", "layout", "lib", "libs", "main", "master",
    "min", "plugin", "plugins", "polyfill", "polyfills", "print",
    "public", "runtime", "script", "scripts", "shared", "site", "src",
    "static", "assets", "style", "styles", "stylesheet", "stylesheets",
    "theme", "util", "utils", "vendor", "vendors", "web", "www",
    "npm", "ajax", "cdn", "resources", "content", "include", "includes",
})


#: 8+ hex characters anywhere: content hashes (`170-ef06c888078a1db6`,
#: `328.bundle.9bac7129`, md5 cache names).
_HEX_RUN = re.compile(r"[0-9a-f]{8,}", re.I)
#: Numbers, with or without separators: `20540293`, `2020`, `1.2.3`.
_NUMERIC = re.compile(r"^[\d._-]+$")
#: A long numeric prefix: `1292210090-docos_binary_i18n`.
_LONG_DIGIT_PREFIX = re.compile(r"^\d{6,}")
#: Characters no product name contains; a name with one is a fragment
#: of script text parsed as a URL (`'.concat(h,`).
_BAD_CHARS = re.compile(r"[\s'\"`()+,;<>{}=\\]")
#: Where every file is named by a bundler, a cache or an ID.
_OPAQUE_PATHS = ("/_next/static/", "/litespeed/", "/rsrc.php/", "/chunks/")
_EMBED_HOSTS = ("youtube.com", "youtube-nocookie.com", "player.vimeo.com")
#: A versioned CDN path names its product outright, whatever the file is.
_CDN_PRODUCT = re.compile(r"/ajax/libs/[^/]+/\d|/npm/(?:@[^/]+/)?[^/@]+@\d", re.I)


def _id_token(name: str) -> bool:
    """A random-looking token: no separators, 10+ characters, with digits,
    and either mixed case (`35gDFrM7UGK`, but not camelCase words around one
    number such as `i18nextHttpBackend`) or letters and digits interleaved
    three or more times (`0boy20s5hzvfo`). Words (`moment-with-locales`,
    `html5shiv`) have separators, no digits, or one digit run."""
    if len(name) < 10 or re.search(r"[-_.]", name) or not re.search(r"\d", name):
        return False
    if name != name.lower() and name != name.upper():
        # Words: one number, and every capital starts 3+ letters.
        return len(re.findall(r"\d+", name)) > 1 or bool(re.search(r"[A-Z](?![a-z]{2})", name))
    transitions = sum(1 for a, b in zip(name, name[1:], strict=False) if a.isdigit() != b.isdigit())
    return transitions >= 3


#: Libraries whose name alone identifies them, version or not.
KNOWN_LIBRARIES = frozenset("""
jquery jquery-ui jqueryui jquery-migrate jquery-mobile bootstrap angular angularjs react
react-dom vue vuejs ember backbone underscore lodash moment momentjs modernizr popper
d3 chartjs chart.js highcharts leaflet openlayers three axios swiper slick owl.carousel
select2 datatables tinymce ckeditor videojs video.js hammer dompurify handlebars mustache
knockout prototype mootools yui dojo extjs zepto require requirejs foundation materialize
semantic fontawesome font-awesome uswds polyfill.io html5shiv respond pdf.js pdfjs
fancybox lightbox magnific-popup flexslider isotope masonry wow aos gsap tweenmax
""".split())
#: Families whose plugins are named `<family>.<plugin>`, and are products.
_FAMILIES = ("jquery", "bootstrap", "angular", "fontawesome", "font-awesome")


def known_library(name: str) -> bool:
    n = name.strip().lower()
    if n in KNOWN_LIBRARIES:        # `chart.js` is a name, not a suffix
        return True
    n = re.sub(r"(?:[.-](?:min|bundle|slim|pack|js|css))+$", "", n)
    return n in KNOWN_LIBRARIES or re.split(r"[.\-_]", n)[0] in _FAMILIES


def is_asset_product(name: str | None, version: str | None, url: str) -> bool:
    """Whether a web asset is evidence that a PRODUCT runs, not just a file.

    Most files are a site's own (`accordion.js`, `account.css`): a name read
    off one is a product only if it is a known library, or carries a version
    in its path (one only in the query string is usually a cache-buster)."""
    if not looks_like_product_name(name, url):
        return False
    if known_library(name):
        return True
    if not version:
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return version in parts.path


def looks_like_product_name(name: str | None, url: str | None = None) -> bool:
    """True when `name` could be a product; False for hashes, IDs, numbers,
    placeholders, script fragments, and anything served from a path where
    every file is opaque (unless a versioned CDN path names the product)."""
    n = (name or "").strip()
    if len(n) < 2 or _BAD_CHARS.search(n):
        return False
    low = n.lower()
    if low in PLACEHOLDER_NAMES or low.split(".")[0] in PLACEHOLDER_NAMES:
        return False
    if _NUMERIC.match(n) or _LONG_DIGIT_PREFIX.match(n) or _HEX_RUN.search(n):
        return False
    if _id_token(n):
        return False
    if url:
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        host, path = (parts.hostname or "").lower(), parts.path or ""
        if not _CDN_PRODUCT.search(path):
            if any(host == h or host.endswith("." + h) for h in _EMBED_HOSTS):
                return False
            if any(seg in path for seg in _OPAQUE_PATHS):
                return False
    return True
