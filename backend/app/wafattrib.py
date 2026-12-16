"""The attribution rule, as pure data, with no database in the way.

Lives here rather than inside `wafobs` so the suite can exercise every
case it claims to handle without building a target, a share and a
membership table to ask one question. `wafobs.captures` fills a
`Facts` from the database; `attribute` decides what that means; the
router applies the answer. One rule, one place.

# The durable fact is a column on the exchange itself

A capture is one row in `web_addresses`, keyed on
`sha256(method, url, request, response)` -- so one URL probed ten ways is
ten exchanges. The fact that decides who may read it is
`WebAddress.captured_project_id`: WHICH engagement's own tools captured
THIS exchange, set only by the real, authenticated, project-aware proxy
writer (`app/proxycapture.py`). It is NULL for a capture no attributing
writer made -- an importer, a crawler, or a pre-attribution proxy.

It is deliberately NOT

  * `target_origins.page_url` or any `target_origins` row -- that table is
    target DISCOVERY, read across every project that shares the target by
    `/api/targets/origins` and the detail view; a capture filed there is
    both a leak (one engagement's captured URLs to the other) and a
    category error (a request is not a discovery). See `app/models.py`.
  * a URL match -- the same URL is not the same exchange: `web_addresses`
    hashes method, URL, request and response, and two projects recording
    the same URL (one from a crawl, one from a proxied browser) is the
    normal case.
  * a username in `WebAddress.sources`, or target membership -- see
    `attribute` for why each is right for the wrong project.

With no durable fact, the rule falls back on the TARGET's shape, and
says so honestly: a shared target fails closed (`ambiguous`), and a
target in exactly one project is readable as `shared` -- not a claim that
nobody else ever captured it, only that, under the target's current
membership, this project is the one holding it.
"""
from __future__ import annotations

from dataclasses import dataclass

#: What can be said about who captured an exchange.
#:
#:   own          a project-scoped, durable fact says it is THIS project's
#:   other        a durable fact says it is somebody else's
#:   shared       no durable fact, and the target is held by exactly one
#:                project -- which is the only project that could reach it
#:                NOW. Not proof that nobody else ever captured it; see
#:                `attribute`.
#:   ambiguous    no durable fact, on a SHARED target. Membership is not
#:                evidence (see `attribute`), so this is unknowable.
#:   unattributed nothing to go on at all.
#:
#: `own` and `shared` are readable; everything else is withheld whole.
CAPTURE_STATES = ("own", "other", "shared", "ambiguous", "unattributed")

#: The states a caller may cite as evidence. Anything else would store a
#: record whose capture can never be shown, which is a record that should
#: not exist.
CITABLE = ("own", "shared")


@dataclass(frozen=True)
class Facts:
    """Everything the rule is allowed to consider, already fetched."""
    #: Project ids from a DURABLE, per-exchange fact: the exchange's own
    #: `WebAddress.captured_project_id` when a project-aware writer set
    #: it (at most one), else empty. A URL match is not one, and a
    #: username never is.
    durable: frozenset[int]
    #: Whether the target is in more than one project.
    shared: bool
    #: The project holding the target. Only read when `shared` is false,
    #: where it is the sole candidate.
    holder: int


def attribute(facts: Facts, project_id: int | None) -> str:
    """-> one of CAPTURE_STATES, from `project_id`'s point of view.

    **A username in `WebAddress.sources` is not used, on purpose.** It
    reads like a fact about an engagement and is not one:

      * a dual member (one person holding both engagements) writes their
        own name for both, so the name matches whichever side asks;
      * membership changes. Somebody removed from a project yesterday
        leaves records that still name them today, and the answer moves;
      * an old share keeps `sources` pointing at a person who may no
        longer be in the sharing project at all.

    Each of those turns "who typed it" into "which project did it", which
    is the leap this function refuses to make. What it will use is a
    durable fact about THIS exchange -- its `captured_project_id` -- and
    when there is none, on a shared target, the honest answer is that
    nobody knows.

    The sole-project case is still decided, because under the target's
    CURRENT membership it is the only project that can reach the exchange
    -- but the answer is `shared`, not `own`: the source is unknown, and
    it is said to be readable here rather than proven ours. That is not a
    claim that nobody else ever captured it; a project once shared into
    this target and since removed could have, and this rule neither knows
    nor guesses that.
    """
    if facts.durable:
        if project_id is not None and project_id in facts.durable:
            return "own"
        return "other"
    if facts.shared:
        return "ambiguous"
    if project_id is not None and project_id == facts.holder:
        return "shared"
    return "unattributed"


#: What a reader is told when the capture is not theirs to see. Never
#: names another engagement, and never claims the exchange is gone: it
#: exists, and saying otherwise would be a different false statement.
WITHHELD_TEXT = {
    "other": ("This record cites an exchange that belongs to another "
              "engagement. It is not shown here; nothing in this record "
              "was derived from its response."),
    "ambiguous": ("This record cites an exchange on a shared target, and "
                  "nothing recorded which engagement captured it. It is "
                  "not shown here; nothing in this record was derived from "
                  "its response."),
    "unattributed": ("The exchange this record cites has no recorded "
                     "origin, so it cannot be confirmed as this "
                     "engagement's. It is not shown here; nothing was "
                     "derived from its response."),
}
