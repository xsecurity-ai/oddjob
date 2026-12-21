"""Crawl output from the Ghost's in-process katana.

`{"sites": [...], "depth": N, "urls": [...], "by_type": {...}}` — the
shape `tasks/katana.go` writes, and the shape gospider's runner wrote
before it, which is why one importer reads both.

**This did not exist, and the absence was silent.** `katana` and
`gospider` were registered with no `import_as`, so an agent would
crawl a client's site, post several thousand URLs back, and the
server would store the blob on the task and do nothing further with
it. The Web view reads `web_addresses`; nothing wrote there; the page
was empty while 135,597 URLs sat in `agent_tasks.output`. Nothing
errored, because nothing was asked to.

**Everything here is `crawled=False`.** The distinction is already in
the model and it matters more for a crawler than for anything else: a
URL in this list was LINKED TO, not fetched. katana follows links and
reports what it saw referenced, and a referenced URL is a claim by
the page that wrote it, not evidence the resource exists. httpx sets
`crawled=True` because it actually got a response. Marking these as
fetched would turn "the site mentions /admin/backup.sql" into "there
is a /admin/backup.sql", which is exactly the kind of inference a
report must not make on its own.
"""
from __future__ import annotations

import json
import re

from ..assetscan import fingerprint, redact
from ..weburl import BadUrl
from ..weburl import parse as parse_url
from .model import (
    ImportError_,
    ParsedAsset,
    ParsedScan,
    ParsedVuln,
    ParsedWebAddress,
    norm_severity,
)

#: Anything of the form `scheme:`, which is how a non-web URL in the
#: markup announces itself.
_SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")

#: One crawl of a large site can return tens of thousands of URLs.
#: Bounded so a single task cannot write an unbounded number of rows
#: in one transaction; the tail of a crawl that big is near-duplicate
#: pagination anyway, and the count is reported either way.
MAX_URLS = 20000


def looks_like(text: str) -> bool:
    head = text.lstrip()[:2000]
    if not head.startswith("{"):
        return False
    return '"urls"' in head and ('"by_type"' in head or '"sites"' in head)


def parse(text: str) -> ParsedScan:
    scan = ParsedScan(tool="katana")
    try:
        doc = json.loads(text or "")
    except ValueError as e:
        raise ImportError_(f"not a crawl result: {e}") from e
    if not isinstance(doc, dict):
        raise ImportError_("a crawl result is an object")

    # `pages` carries the response the crawler actually got -- verb,
    # status, title, server. `urls` is the older shape, a bare list of
    # addresses, and is still read because tasks delivered before the
    # agent reported the detail are still in the database and their
    # results are still worth having.
    _assets(scan, doc.get("assets"))
    _secrets(scan, doc.get("secrets"))

    pages = doc.get("pages")
    if isinstance(pages, list) and pages:
        _from_pages(scan, pages)
        # After the pages, so an address the crawler actually fetched
        # keeps its response and a spec's or a script's mention of the
        # same address does not add a weaker second row for it.
        _references(scan, pages, doc.get("spec_endpoints"))
        return scan

    urls = doc.get("urls")
    if not isinstance(urls, list):
        raise ImportError_("a crawl result carries a `urls` list")

    seen: set[str] = set()
    for raw in urls[:MAX_URLS]:
        u = str(raw or "").strip()
        if not u:
            continue
        # Rejected BEFORE parsing, and this is not merely tidiness.
        # `weburl.parse` prepends `http://` to anything with no `://`,
        # so `mailto:nobody@acme.example` becomes
        # `http://mailto:nobody@acme.example` — where `mailto:nobody@`
        # reads as USERINFO and the host becomes whatever follows the
        # `@`. That is correct URL parsing and the wrong answer here.
        #
        # It matters because this input is markup from the client's
        # own site, which an attacker may influence: a crafted href
        # would otherwise invent an inventory row pointing at a host
        # of their choosing, inside an engagement scoped to somebody
        # else's estate. The scope gate would catch it on the way out,
        # but a scanner's inventory should not need saving from its
        # own importer.
        if (m := _SCHEME.match(u)) and m.group(1).lower() not in ("http", "https"):
            continue
        try:
            parsed = parse_url(u)
        except BadUrl:
            # A crawler reports what it found in the markup, which
            # includes `javascript:`, `mailto:` and the occasional
            # template left unrendered. Not an error in the crawl and
            # not worth failing an import of 5,000 good URLs over.
            continue
        if parsed.url in seen:
            continue
        seen.add(parsed.url)
        scan.web.append(ParsedWebAddress(
            url=parsed.url, host=parsed.host, scheme=parsed.scheme,
            port=parsed.port,
            # Linked to, not fetched. See the module docstring.
            crawled=False,
            notes="found by crawling"))

    if not scan.web:
        # An empty crawl is a real answer -- a site that links nowhere
        # -- but it is not an import. Refusing keeps "we crawled it and
        # it had nothing" out of the inventory as a row count of zero
        # rather than as a successful import of nothing.
        raise ImportError_("the crawl returned no usable URLs")
    return scan


def _from_pages(scan: ParsedScan, pages: list) -> ParsedScan:
    """The richer shape: one record per page the crawler requested.

    `crawled` is True here and False in the `urls` branch, and the
    difference is real rather than bookkeeping. A record in `pages`
    has a response: the crawler asked for that address and something
    answered. The old shape could not tell an address that was
    fetched from one that was merely linked to, so everything from it
    is recorded as the weaker claim.
    """
    seen: set[str] = set()
    for rec in pages[:MAX_URLS]:
        if not isinstance(rec, dict):
            continue
        u = str(rec.get("url") or "").strip()
        if not u:
            continue
        if (m := _SCHEME.match(u)) and m.group(1).lower() not in ("http", "https"):
            continue
        try:
            parsed = parse_url(u)
        except BadUrl:
            continue
        if parsed.url in seen:
            continue
        seen.add(parsed.url)
        status = rec.get("status")
        tech = rec.get("tech")
        scan.web.append(ParsedWebAddress(
            url=parsed.url, host=parsed.host, scheme=parsed.scheme,
            port=parsed.port,
            method=(str(rec.get("method") or "").upper()[:12] or None),
            # A status of 0 is the agent saying it had no response,
            # not a status. `omitempty` on the agent side means it is
            # usually absent; this guards the case where it is not.
            status_code=int(status) if isinstance(status, int) and status else None,
            title=(str(rec["title"])[:512] if rec.get("title") else None),
            content_type=(str(rec.get("content_type") or "")[:128] or None),
            content_length=(int(rec["length"])
                            if isinstance(rec.get("length"), int) else None),
            webserver=(str(rec["server"])[:255] if rec.get("server") else None),
            tech=[str(t) for t in tech] if isinstance(tech, list) else [],
            # It answered. See the docstring.
            crawled=bool(rec.get("status")),
            # The exchange itself, so a finding can be shown rather
            # than described. The agent redacts `Cookie` and the
            # other credential headers before it leaves the host --
            # the engagement's own session is not evidence about the
            # client, and this table is read by everyone on the
            # project.
            request=(str(rec["request"])[:200000] if rec.get("request") else None),
            response=(str(rec["response"])[:2000000]
                      if rec.get("response") else None),
            notes=_page_notes(rec)))
    if not scan.web:
        raise ImportError_("the crawl returned no usable URLs")
    return scan


def _assets(scan: ParsedScan, raw) -> None:
    """Third-party scripts and stylesheets the pages pull in.

    Read off the DOM the crawler already had, so nothing was fetched
    to produce these. A missing `version` means the URL did not say
    -- a fingerprinted bundle like `app.a1b2c3.js` -- and that is
    reported as unknown rather than guessed at. A wrong version is
    worse than no version: one is a gap, the other is a finding
    somebody acts on.
    """
    if not isinstance(raw, list):
        return
    seen: set[str] = set()
    for rec in raw[:MAX_URLS]:
        if not isinstance(rec, dict):
            continue
        u = str(rec.get("url") or "").strip()
        if not u or u in seen:
            continue
        if (m := _SCHEME.match(u)) and m.group(1).lower() not in ("http", "https"):
            continue
        try:
            parse_url(u)
        except BadUrl:
            continue
        seen.add(u)
        status = rec.get("status")
        scan.assets.append(ParsedAsset(
            url=u,
            page=(str(rec["page"]) if rec.get("page") else None),
            kind=(str(rec.get("kind") or "script")[:16]),
            name=(str(rec["name"])[:128] if rec.get("name") else None),
            version=(str(rec["version"])[:64] if rec.get("version") else None),
            # Present only when the bundle was pulled back. A hash
            # without a body means the agent read it and the body
            # was dropped in transit; a body without a hash should
            # not happen and is treated as unfetched.
            sha256=(str(rec["sha256"])[:64] if rec.get("sha256") else None),
            bytes=(int(rec["bytes"]) if isinstance(rec.get("bytes"), int) else None),
            content_type=(str(rec.get("content_type") or "")[:128] or None),
            status_code=(int(status) if isinstance(status, int) and status else None),
            body=(str(rec["body"]) if rec.get("body") else None)))


def _page_notes(rec: dict) -> str:
    """What the crawler knew about a page beyond its response.

    Carried as the row's notes because each is a sentence about the
    page rather than a value anything filters on: how it was found
    (a link, or an endpoint read out of JavaScript), what the
    knowledge base took it for, the forms on it and what each form
    is for. Dropping them is what the importer did before, and the
    agent had sent them.
    """
    bits = ["found by crawling"]
    src = str(rec.get("attribute") or "")
    if src.startswith("jsluice") or rec.get("tag") == "script":
        bits.append("endpoint read from JavaScript"
                    + (f" ({src})" if src else ""))
    if rec.get("spec"):
        bits.append("an OpenAPI/Swagger document")
    if rec.get("page_type"):
        bits.append(f"page type: {str(rec['page_type'])[:40]}")
    if rec.get("endpoint"):
        bits.append(f"API call: {str(rec['endpoint'])[:16]}")
    kinds = rec.get("form_types")
    kinds = kinds if isinstance(kinds, list) else []
    forms = rec.get("forms")
    for i, f in enumerate(forms[:5] if isinstance(forms, list) else []):
        if not isinstance(f, dict):
            continue
        params = [str(p)[:40] for p in (f.get("parameters") or [])][:12]
        kind = kinds[i].get("type") if i < len(kinds) and isinstance(
            kinds[i], dict) else None
        bits.append(f"form: {str(f.get('method') or 'GET').upper()[:8]} "
                    f"{str(f.get('action') or '')[:200]}"
                    + (f" ({', '.join(params)})" if params else "")
                    + (f" [{str(kind)[:30]}]" if kind else ""))
    if rec.get("truncated"):
        bits.append("response truncated")
    if rec.get("body_skipped"):
        bits.append("body not carried: past the task's budget")
    if rec.get("body_binary"):
        bits.append("binary body: headers only")
    return "; ".join(bits)[:4000]


def _web_ref(u: str, method: str | None, notes: str) -> ParsedWebAddress | None:
    """A URL the crawl learned of without fetching it, or None."""
    u = (u or "").strip()
    if not u:
        return None
    if (m := _SCHEME.match(u)) and m.group(1).lower() not in ("http", "https"):
        return None
    try:
        parsed = parse_url(u)
    except BadUrl:
        return None
    return ParsedWebAddress(
        url=parsed.url, host=parsed.host, scheme=parsed.scheme,
        port=parsed.port, method=(method or "").upper()[:12] or None,
        # Named, not fetched. See the module docstring.
        crawled=False, notes=notes[:4000])


def _references(scan: ParsedScan, pages: list, specs) -> None:
    """Addresses named by an API spec or requested by a page's script.

    `crawled=False`: the crawl did not request these (or, for a spec
    GET it did request, the page record above already carries the
    response). A spec listing `DELETE /users/{id}` is a fact about
    the API worth having in the inventory, and it is exactly the
    request a crawler must never send -- so it is recorded here, with
    the method, and nothing was sent.

    Scope is not decided here: the import is strict, so a reference
    to a host the project does not hold is reported for a decision
    rather than written.
    """
    have = {(w.method or "GET", w.url) for w in scan.web}
    added = 0

    def add(w: ParsedWebAddress | None) -> None:
        nonlocal added
        if w is None or added >= MAX_URLS:
            return
        key = (w.method or "GET", w.url)
        if key in have:
            return
        have.add(key)
        scan.web.append(w)
        added += 1

    for e in specs if isinstance(specs, list) else []:
        if not isinstance(e, dict) or not e.get("url"):
            continue
        why = str(e.get("why") or "")
        add(_web_ref(str(e["url"]), str(e.get("method") or "GET"),
                     f"listed in the API spec {str(e.get('spec') or '')[:500]}"
                     f" as {str(e.get('method') or 'GET').upper()} "
                     f"{str(e.get('path') or '')[:500]}"
                     + (f"; {why}" if why else "")))
    for rec in pages[:MAX_URLS]:
        if not isinstance(rec, dict):
            continue
        for x in rec.get("xhr") or []:
            if isinstance(x, dict) and x.get("url"):
                add(_web_ref(str(x["url"]), str(x.get("method") or "GET"),
                             "requested by script on "
                             f"{str(rec.get('url') or '')[:500]} "
                             "(headless crawl)"))


#: Severity rank, lowest to highest, for flooring a validated secret.
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _at_least(sev: str, floor: str) -> str:
    """Whichever of `sev` and `floor` ranks higher."""
    return sev if _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0) else floor


def _is_challenge_url(u: str) -> bool:
    """A bot-challenge / block page, not the client's content.

    Its body is per-request random base64, so the vendor-prefix rules
    hit it constantly -- 72 of 74 un-triaged false positives on one
    engagement came from Cloudflare challenge responses. `app/blocked.py`
    classifies them by status + headers + body; here, at import time, all
    we have is the URL, so match the two URL shapes the challenge flow
    produces: the `/cdn-cgi/` service path and the `__cf_chl_*` query
    tokens. (issue #438, server side)
    """
    low = u.lower()
    return "/cdn-cgi/" in low or "__cf_chl" in low


#: Case-insensitive titus rules whose vendor prefix is a fixed case. A
#: rule written `(?xi)` matches "sbp_", "SBP_" and "Sbp_" alike, but only
#: one spelling is a real key of that vendor -- the others are
#: coincidental base64 that happens to start the right way. The Ghost
#: drops these at the source (ghost/internal/tasks/secretfilter.go,
#: vendorPrefixes); mirror it here so an older Ghost or an imported crawl
#: cannot reintroduce them. (issue #439)
_VENDOR_PREFIX = {
    "kingfisher.alibabacloud.1": "LTAI",
    "kingfisher.supabase.1": "sbp_",
    "kingfisher.confluent.3": "cflt",
}


def _wrong_vendor_case(rule: str, value: str) -> bool:
    """True when a fixed-case vendor rule matched the wrong-case prefix."""
    want = _VENDOR_PREFIX.get(rule)
    return bool(want) and not value.startswith(want)


#: Keys that are MEANT to ship to the browser. Filing them as leaks adds
#: noise to every web engagement, so they go to `info` with a note to
#: check their restrictions instead of treating them as a breach. Matched
#: on the value's own prefix in its canonical case -- a real key always
#: carries it -- which also keeps a differently-cased collision in random
#: base64 from mattering. The secret siblings are excluded first so a real
#: credential is never downgraded. (issue #442)
_PUBLIC_VALUE_PREFIXES = ("phc_", "pk_live_", "pk_test_", "NRJS-", "AIza")
_SECRET_SIBLING_PREFIXES = ("phx_", "sk_", "rk_")
_PUBLIC_NOTE = ("Client-side key, public by design: it is shipped to the "
                "browser deliberately. Check its restrictions (allowed "
                "referrers / APIs, quota abuse) rather than treating it as "
                "a leak.")


def _public_by_design(value: str) -> bool:
    v = value.strip()
    if any(v.startswith(p) for p in _SECRET_SIBLING_PREFIXES):
        return False
    if any(v.startswith(p) for p in _PUBLIC_VALUE_PREFIXES):
        return True
    # A Sentry DSN carries only the public key half, in a URL.
    vl = v.lower()
    return vl.startswith("http") and "sentry.io" in vl


def _secrets(scan: ParsedScan, raw) -> None:
    """Credentials the crawl found in what it fetched.

    One finding per distinct (rule, value) per host, keyed on a
    fingerprint of the two so a re-crawl amends rather than
    duplicates. The value goes to `finding_secrets` through
    ParsedVuln.secret, where the reveal endpoint and the proof flow
    already read it; the description carries a redaction and never
    the value.

    Severity says how far the match was confirmed, which is the only
    honest thing a regex hit can claim. A key the Ghost confirmed live
    is high, or critical where the scanner already said so for a
    cloud/admin kind. Everything else is capped at `low`: a rejected
    key ("found, not live" -- still worth recording, it was published,
    but not urgent) and, crucially, an UNVALIDATED one, which is the
    default since `validate_secrets` is usually off. An unchecked
    vendor-prefix match is "found, not checked", not a live credential;
    filing it at the scanner's suggested critical is what buried a vuln
    list under Cloudflare noise. A key that is public by design goes to
    `info`. (issues #442, #443)
    """
    if not isinstance(raw, list):
        return
    for rec in raw[:MAX_URLS]:
        if not isinstance(rec, dict):
            continue
        value = str(rec.get("secret") or "")
        u = str(rec.get("url") or "").strip()
        rule = str(rec.get("rule") or "")[:120]
        if not value or not u or not rule:
            continue
        if _is_challenge_url(u):
            # A challenge/block page, not the client's content. Drop it
            # rather than file random base64 as a vendor key. (issue #438)
            continue
        if _wrong_vendor_case(rule, value):
            # A case-insensitive vendor rule matched coincidental base64;
            # only the exact-case prefix is a real key. (issue #439)
            continue
        try:
            host = parse_url(u).host
        except BadUrl:
            continue
        if not host:
            continue
        kind = str(rec.get("kind") or rule)[:200]
        val = rec.get("validation") if isinstance(rec.get("validation"), dict) else {}
        status = str(val.get("status") or "")
        public = _public_by_design(value)
        if public:
            sev = "info"
        elif status == "valid":
            # Only a Ghost-confirmed live key goes high/critical; keep a
            # scanner-assigned critical for a cloud/admin kind, floor at high.
            sev = _at_least(norm_severity(rec.get("severity"), default="high"),
                            "high")
        else:
            # Unvalidated or rejected: capped at low. (issue #443)
            sev = "low"
        also = [str(x) for x in (rec.get("also_at") or [])][:20]
        line = rec.get("line") if isinstance(rec.get("line"), int) else None
        desc = [f"Detector: {kind} ({rule}), found by the crawler's "
                f"secret scanner in a response from {u}"
                + (f", line {line}" if line else "") + ".",
                f"Value: {redact(value)}. The full value is stored against "
                "this finding and is shown by the Reveal button, which is "
                "recorded in the audit log."]
        if public:
            desc.append(_PUBLIC_NOTE)
        if also:
            desc.append("Also served by: " + ", ".join(also))
        if status:
            contacted = ", ".join(str(c) for c in (val.get("contacted") or []))
            desc.append(
                f"Validation: {status}"
                + (f" by {val.get('validator')}" if val.get("validator") else "")
                + (f", contacting {contacted}" if contacted else "")
                + (f" -- {str(val.get('message'))[:300]}"
                   if val.get("message") else ""))
        # The list must say which of three answers this is: found and
        # confirmed, found and dead, or found but never checked.
        if public:
            state = " (public by design)"
        elif status == "valid":
            state = " (confirmed live)"
        elif status == "invalid":
            state = " (found, not live)"
        else:
            state = " (unvalidated)"
        title = f"{kind} in {u}" + state
        scan.vulns.append(ParsedVuln(
            host=host, title=title[:1000], severity=sev,
            description="\n\n".join(desc)[:8000],
            external_id=f"katana-secrets:{fingerprint('titus', rule, value)}"[:128],
            line_number=line,
            secret=value[:8000], secret_detector=rule, secret_url=u[:2000],
            secret_validation=(val if status else None)))
