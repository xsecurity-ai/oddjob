"""The arguments a `katana` task carries, and their defaults.

One place for both, applied wherever a katana task is created -- the
Ghost page, the bulk/Enumerate path, the assistant and the `auto_web`
standing order -- so a crawl queued by hand and one queued by a
policy do the same thing.

The Ghost applies the same defaults itself (`ghost/internal/tasks/
katana_config.go`), so a task queued before this existed, or by a
script that sends only `targets`, still runs them. Stamping them here
as well is what makes the STORED task say what it did: "was form
filling on for this crawl" is answered by reading the task, not by
knowing which agent version ran it.

Two rules decide every default:

  * Reading more out of what the crawl already fetched is ON. JS
    endpoint scraping, jsluice, form extraction, technology
    detection, page/form classification, endpoint classification and
    secret detection send nothing a plain crawl would not.
  * Changing what is SENT is OFF and needs the argument by name:
    `form_fill` submits the client's forms, `headless` runs a browser
    that executes the client's JavaScript, and `validate_secrets`
    sends a found credential to its issuer. That last one also needs
    the engagement's permission, `Project.validate_secrets`, which is
    the authority: without it the argument is refused at queue time
    and stripped at hand-over.

Scope can only be narrowed here. `field_scope` takes `rdn` or `fqdn`;
katana's `dn` is a keyword match (`acme` admits
`acme-lookalike.example`) and a custom pattern can name anything, so
both are refused rather than passed through. `scope` and
`out_of_scope` are URL regexes katana ANDs with the host rule, so
they cannot admit a host the field scope refused.
"""
from __future__ import annotations

import re

from . import roe

KIND = "katana"

#: What every katana task carries unless it says otherwise. The
#: user-specified crawl profile: depth 10, JS crawling, jsluice, form
#: extraction, technology detection and the knowledge base all on.
#:
#: Depth 10 is bounded by the caps below, not by itself: `max_urls`
#: (5,000, which also caps pages per registrable domain via
#: `max_domain_pages`) and the 45-minute task deadline
#: (`timeout_seconds`). The Ghost stops the crawl at whichever is
#: reached first.
DEFAULTS: dict[str, object] = {
    "depth": 10,
    "js_crawl": True,
    "jsluice": True,
    "form_extraction": True,
    "tech_detect": True,
    "knowledge_base": True,
    "endpoints": True,
    "secrets": True,
    "openapi": True,
    "max_urls": 5000,
    # Opt-in, recorded explicitly so the stored task says so.
    "form_fill": False,
    "headless": False,
    "validate_secrets": False,
}

_BOOLS = {"js_crawl", "jsluice", "form_extraction", "tech_detect",
          "knowledge_base", "endpoints", "secrets", "openapi",
          "form_fill", "validate_secrets", "xhr", "ignore_query_params",
          "filter_similar", "path_climb", "disable_redirects",
          "tls_impersonate", "subdomains", "fetch_assets",
          "refetch_assets", "bypass_waf"}
_POSITIVE = {"depth", "max_urls", "max_domain_pages", "max_spec_endpoints",
             "concurrency", "rate", "timeout_s", "retries", "max_body",
             "body_budget"}
_HEADLESS = {"off", "false", "standard", "on", "true", "headless", "hybrid"}
_FIELD_SCOPES = {"rdn", "fqdn"}


class KatanaArgError(ValueError):
    """A katana argument the Ghost would refuse, refused first."""


def prepare(kind: str, args: dict | None, project=None) -> dict:
    """-> `args` with katana's defaults filled in and checked.

    Anything the caller sent wins over a default. Other kinds pass
    through untouched. Raises KatanaArgError on a value that would
    widen scope or that the Ghost cannot read -- refusing it here is
    an error the operator sees; refusing it on the agent is a failed
    task they have to go and find.
    """
    out = dict(args or {})
    if kind != KIND:
        return out
    for k, v in DEFAULTS.items():
        out.setdefault(k, v)
    _check(out)
    # The engagement decides whether a secret may be sent to its issuer;
    # the task only asks. Refused rather than quietly dropped, so the
    # operator who ticked it learns why it will not happen. Hand-over
    # strips it again (routers/agents.py), for a task queued before the
    # rules of engagement changed.
    if out.get("validate_secrets") is True and project is not None:
        why = roe.secret_validation_refusal(project)
        if why:
            raise KatanaArgError(f"katana `validate_secrets`: {why}")
    return out


def for_handover(kind: str, args: dict, project) -> dict:
    """The arguments as they leave for the Ghost, under today's rules.

    A task queued while the engagement permitted secret validation and
    claimed after the permission was withdrawn must not validate: the
    authorisation that counts is the one in force when the request
    would be sent. Stripped (set False), not refused -- the crawl
    itself is still authorised, and the result's `config` says
    validation was off.
    """
    if kind != KIND or not args.get("validate_secrets"):
        return args
    if project is None or roe.secret_validation_refusal(project):
        return {**args, "validate_secrets": False}
    return args


def _check(a: dict) -> None:
    for k in _BOOLS & a.keys():
        if not isinstance(a[k], bool):
            raise KatanaArgError(f"katana `{k}` is true or false, "
                                 f"not {a[k]!r}")
    for k in _POSITIVE & a.keys():
        v = a[k]
        if isinstance(v, bool) or not isinstance(v, int) or v <= 0:
            raise KatanaArgError(f"katana `{k}` is a positive whole "
                                 f"number, not {v!r}")
    fs = a.get("field_scope")
    if fs is not None and str(fs).strip().lower() not in _FIELD_SCOPES:
        raise KatanaArgError(
            f"katana `field_scope` is rdn or fqdn, not {fs!r}: `dn` and "
            "custom patterns widen the crawl beyond the target")
    h = a.get("headless")
    if h is not None and not isinstance(h, bool) and \
            str(h).strip().lower() not in _HEADLESS:
        raise KatanaArgError(f"katana `headless` is true, false or "
                             f"'hybrid', not {h!r}")
    for k in ("scope", "out_of_scope"):
        v = a.get(k)
        if v is None:
            continue
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            raise KatanaArgError(f"katana `{k}` is a list of URL regexes")
        for pat in v:
            # Python's dialect, not Go's RE2. Close enough to catch a
            # typo here; the Ghost compiles it again and refuses what
            # RE2 cannot read.
            try:
                re.compile(pat)
            except re.error as e:
                raise KatanaArgError(f"katana `{k}` regex {pat!r}: {e}") from e
