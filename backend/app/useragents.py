"""The pool of real User-Agent strings a project can rotate through.

A project with `user_agent_random` set does not send its one static
attribution string; it sends a different real browser User-Agent on
each task that carries one. The point is blending into ordinary web
traffic during a scan, which a single fixed string -- ours or the
engagement's -- does not do.

The list is VENDORED (``app/data/user_agents.txt``), not fetched at
scan time, for the same reason the agent vendors its wordlists: a scan
must not fail, or worse quietly send a blank header, because some third
party's "latest user agents" endpoint was down or rate-limited at the
moment a task was handed over. ``scripts/refresh_user_agents.py``
regenerates the file from an upstream source when someone chooses to;
nothing does it automatically.

Every entry is validated the same way the static `user_agent` is
(schemas.ProjectBase._ua, tasks' own `userAgent`): one header line, no
control bytes, at most 200 chars. A bad line in the data file is
dropped at load rather than carried into a header -- a vendored file
is still input, and a CR in it would be request splitting against the
client's own infrastructure exactly as a typed one would.
"""
from __future__ import annotations

import random
from pathlib import Path

_DATA = Path(__file__).with_name("data") / "user_agents.txt"

#: Longest a User-Agent may be, matching the `user_agent` column width
#: (models.Project.user_agent is String(200)) so a rotated value can
#: never be one a static value could not have been.
_MAX_LEN = 200


def _clean(line: str) -> str | None:
    """One pool entry, or None if it is not a usable header line.

    Mirrors schemas.ProjectBase._ua: trimmed, non-empty, single line,
    no C0 controls or DEL, within the column width.
    """
    ua = line.strip()
    if not ua or len(ua) > _MAX_LEN:
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in ua):
        return None
    return ua


def _load() -> tuple[str, ...]:
    """Read and clean the vendored list once, at import.

    Deduplicated while preserving order so the file is readable as a
    ranked "top N", and so a line accidentally repeated upstream does
    not weight the random choice toward it.
    """
    try:
        raw = _DATA.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return ()
    out: list[str] = []
    seen: set[str] = set()
    for line in raw:
        ua = _clean(line)
        if ua is None or ua in seen:
            continue
        seen.add(ua)
        out.append(ua)
    return tuple(out)


#: The pool, loaded once. Empty only if the vendored file is missing or
#: every line was unusable -- callers treat empty as "no pool", which
#: falls back to the static/default User-Agent rather than sending none.
POOL: tuple[str, ...] = _load()


def have_pool() -> bool:
    """Whether rotation can actually be done.

    A worker that cannot do its job says which half is missing rather
    than looking idle: an empty pool with the box checked is a
    misconfiguration (the data file was dropped), not "send a blank
    header", so the caller falls back and this is how it tells.
    """
    return bool(POOL)


def random_user_agent() -> str | None:
    """A random real User-Agent, or None if the pool is empty.

    None -- not "" -- so the caller falls back to the static or the
    agent's own default, never to a blank User-Agent (which some WAFs
    block outright; see models.Project.user_agent).
    """
    if not POOL:
        return None
    return random.choice(POOL)
