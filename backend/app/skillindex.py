"""Skill index + ranking — the compact view the agent sees, and how a host
picks its techniques.

Two jobs, both pure so the index test drives them without a database:

- **index** — slug/name/description/tier/triggers for every skill, never a
  body. The agent lists this, then pulls one body with `get_skill` once it
  commits to a technique. Progressive disclosure: a hundred skills cost the
  context of a hundred one-line rows, not a hundred playbooks.
- **rank** — score each skill's triggers against a host's fingerprint. The
  fingerprint is the signal a scan already left: a host's services and web
  addresses. A `fingerprint:drupal` trigger fires when "drupal" shows up in
  a product string, a page title, or a Server header — the same columns
  `find_by_technology` unions over, so the two agree on what a host runs.
"""
from __future__ import annotations

from .skills import Skill

#: A browse with no `query` and no `host` is "list the whole catalogue".
#: With 300+ built-in skills that is tens of KB of index rows straight
#: into the model's context; callers that offer an unbounded browse
#: (agent.tools.list_skills, the MCP list_skills tool) slice to this
#: and say so, rather than ever returning every row at once.
BROWSE_LIMIT = 40


def index_row(s: Skill) -> dict:
    return {"slug": s.slug, "name": s.name, "category": s.category,
            "description": s.description,
            "roe_tier": s.roe_tier, "triggers": s.triggers,
            "ghost_tasks": s.ghost_tasks}


def index(skills) -> list[dict]:
    """Every skill as a one-line row, by slug."""
    return [index_row(s) for s in sorted(skills, key=lambda s: s.slug)]


def search(skills, query: str) -> list[Skill]:
    """The skills that contain every word of `query`, by slug, name, category,
    description, trigger or keyword. The agent, the MCP server and the page
    share it, so one question gets one answer everywhere."""
    words = (query or "").lower().split()
    return [s for s in skills
            if all(w in " ".join((s.slug, s.name, s.category, s.description,
                                  *s.triggers, *s.keywords)).lower() for w in words)]


#: Fits an unattended turn's result limit with room for JSON escaping.
PART_CHARS = 12_000


def parts(text: str) -> list[str]:
    """`text` in pieces of at most PART_CHARS, cut at line ends where it can."""
    out = []
    while len(text) > PART_CHARS:
        cut = text.rfind("\n", 0, PART_CHARS) + 1 or PART_CHARS
        out.append(text[:cut])
        text = text[cut:]
    return [*out, text]


def pick(skills, slug: str) -> Skill | None:
    for s in skills:
        if s.slug == slug:
            return s
    return None


def host_signals(services, webs) -> tuple[set[str], str]:
    """A host's fingerprint as (explicit tokens, free-text blob).

    `services`/`webs` are plain dicts (ORM rows or API items), so this is a
    pure function. Explicit tokens are the structured facts a trigger can
    name exactly — `port:443`, `service:https`. The blob is everything a
    substring trigger searches: product, version, banner, service name, URL,
    title, Server header — the columns `find_by_technology` reads.
    """
    explicit: set[str] = set()
    blob: list[str] = []
    for s in services or []:
        port = s.get("port")
        if port is not None:
            explicit.add(f"port:{port}")
        name = (s.get("name") or "").strip().lower()
        if name:
            explicit.add(f"service:{name}")
        for k in ("product", "version", "banner", "name"):
            v = s.get(k)
            if v:
                blob.append(str(v).lower())
    for w in webs or []:
        port = w.get("port")
        if port is not None:
            explicit.add(f"port:{port}")
        for k in ("url", "title", "webserver"):
            v = w.get(k)
            if v:
                blob.append(str(v).lower())
    return explicit, " ".join(blob)


def _trigger_hits(trigger: str, explicit: set[str], blob: str) -> bool:
    t = (trigger or "").strip().lower()
    if not t:
        return False
    kind, _, value = t.partition(":")
    # A structured trigger names a fact, so it matches the structured token
    # exactly: `service:https` is "a service called https", not the "https"
    # inside some URL in the blob. A fingerprint (or a bare word) is fuzzy on
    # purpose: `fingerprint:drupal` fires wherever "drupal" was recorded.
    if value and kind in ("port", "service"):
        return t in explicit
    v = value or t
    return t in explicit or (bool(v) and v in blob)


def score(triggers, explicit: set[str], blob: str) -> int:
    return sum(1 for tr in (triggers or []) if _trigger_hits(tr, explicit, blob))


def rank(rows, explicit: set[str], blob: str) -> list[dict]:
    """Matching index rows, best first, each carrying its `match` count. Works
    on rows (dicts with `triggers`), not Skill objects, so the agent (which
    has `index()` rows) and the MCP client (which has rows from /api/skills)
    rank the same way. A row with no matching trigger is dropped: the question
    is what applies to THIS host, not the whole catalogue. Ties break by slug,
    so the order is stable."""
    scored = [(sc, {**r, "match": sc})
              for r in rows
              if (sc := score(r.get("triggers"), explicit, blob))]
    scored.sort(key=lambda p: (-p[0], p[1].get("slug", "")))
    return [row for _sc, row in scored]
