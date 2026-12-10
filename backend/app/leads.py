"""Leads: what a later stage learned that an earlier one can use.

The standing orders run forward. amass finds names, nmap finds ports,
gobuster finds paths, and each stage runs once per subject, ever (see
`automation`'s docstring for why that rule exists). What that left out
is the case this module is for: an agent reads a blog post that
gobuster found and comes away with the product's internal codename,
the path convention its API uses, and two hostnames' worth of naming
scheme. Every one of those is a better input to a stage that has
already run, and "once ever" meant nothing would ever ask again.

**Not a back-edge.** Nothing here reaches into a finished stage and
re-runs it. A lead is a fact recorded against the project; each
standing order that can use a kind of lead treats the accepted ones as
part of its input, and the planner's ordinary every-cycle question --
what is owed? -- now includes "inputs this subject has not been run
with". The pipeline stays a forward fixpoint and the order stages run
in stops mattering.

**Only what is new is sent.** The words already sent for a subject are
read back from the tasks themselves (`covered`), and a re-run carries
only the difference, so learning one new word costs one request per
origin, not the whole wordlist again. That is also why "one attempt
per subject" survives intact: per subject AND input, nothing is ever
sent twice.

**Re-runs follow the base run, never race it.** A delta is only queued
for a subject the standing order has already run once, and never while
anything for that subject is still in flight -- which is the cool-down.

**A model's guess does not send traffic by itself.** Leads an agent
proposes stay `proposed` until a person accepts them, unless the
project has switched `leads_auto_accept` on. An operator's own leads
are accepted when written. Same reasoning as `auto_poc`: what reaches
the client should be something somebody decided to send.

**Scope is unchanged.** A guessed name or a path is gated per subject
exactly like everything else the planner queues, at queue time and
again at dispatch.

Kinds, and what consumes them:

    path_word   gobuster, on every origin (or one host's)   auto_web
    name_label  guessed `label.zone` names, resolved under
                every zone amass has already enumerated     auto_amass
    root        a new zone for amass                        auto_amass
    term, tech  recorded and readable by agents; no
                standing order consumes them yet
"""
from __future__ import annotations

import json
import re
from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .hosts import InvalidHost, validate_host
from .models import AgentTask, Lead, Target
from .tasking import NEVER_SENT

KINDS = ("path_word", "name_label", "root", "term", "tech")
STATUSES = ("proposed", "accepted", "rejected")
SOURCES = ("operator", "agent", "extractor")

#: The task arguments a lead re-run carries. Read back by `covered`,
#: written by `automation.plan`, understood by the Ghost.
GOBUSTER_WORDS = "lead_words"
GOBUSTER_ONLY = "lead_words_only"
AMASS_WORDS = "brute_words"
AMASS_ONLY = "brute_only"

#: At most this many new words in one re-run task. The rest go on the
#: next cycle, after this one finishes -- a pasted list of ten thousand
#: is then a queue that drains, not one enormous task.
MAX_WORDS_PER_TASK = 500

#: The first Ghost build that understands the arguments above. An older
#: one ignores arguments it does not know, so it would run a lead
#: re-run as a FULL re-run -- the whole wordlist again, or a whole
#: passive enumeration -- which is the opposite of what was asked. Such
#: a task is left queued for a newer Ghost instead (see
#: routers/agents.py, `_too_old`).
MIN_GHOST_VERSION = (0, 4, 19)

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")
_WORD_BAD = re.compile(r"[\s?#]|\.\.|://")


def usable_label(v: str) -> bool:
    """Is this a name label worth guessing under a zone?

    Not when any part of it is purely numeric. `15` and `1990` are the
    labels an extractor lifts out of a page -- a year, a version, an
    article number -- and nobody names a host after them. Both were
    accepted on one engagement and turned into `15.<zone>` and
    `1990.<zone>` under every zone the project had enumerated: 2,700
    amass tasks, every one of which either failed or found nothing,
    holding every Ghost slot while an operator's replays waited.

    Syntactic on purpose. The planner runs every minute and must not
    resolve anything to decide what to queue; asking DNS is the Ghost's
    job, once the task exists.
    """
    v = (v or "").strip(".").lower()
    if not v or not _LABEL.match(v):
        return False
    return not any(part.isdigit() for part in v.split("."))


def clean(kind: str, value: str) -> str:
    """The canonical spelling of a lead, or ValueError saying why not."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    v = (value or "").strip()
    if not v:
        raise ValueError("value is empty")
    if kind == "path_word":
        # One path, relative to an origin. gobuster appends it to the
        # URL, so a leading slash is the same word.
        v = v.lstrip("/")
        if not v or _WORD_BAD.search(v) or len(v) > 200:
            raise ValueError(f"{value!r} is not a usable path (no spaces, "
                             f"queries, '..' or URLs; at most 200 chars)")
        return v
    if kind == "name_label":
        v = v.lower().strip(".")
        if not _LABEL.match(v) or len(v) > 120:
            raise ValueError(f"{value!r} is not a DNS label (e.g. 'staging' "
                             f"or 'api.dev')")
        if not usable_label(v):
            raise ValueError(f"{value!r} is a number, not a naming scheme -- "
                             f"a purely numeric label is never guessed "
                             f"under a zone")
        return v
    if kind == "root":
        try:
            v = validate_host(v.lower().strip("."))
        except InvalidHost as e:
            raise ValueError(str(e)) from e
        if "." not in v:
            raise ValueError(f"{value!r} is not a domain")
        return v
    # term / tech: free text, but one line and bounded.
    v = " ".join(v.split())
    if len(v) > 120:
        raise ValueError("at most 120 characters")
    return v


def version_ok(reported: str | None,
               minimum: tuple[int, int, int] = MIN_GHOST_VERSION) -> bool:
    """Is this Ghost new enough for a lead re-run?

    "dev" and anything unparseable are allowed: a hand-built binary is
    someone working on the Ghost itself, and refusing it work would be
    the wrong surprise. A version that parses and is older is not.
    """
    m = re.match(r"v?(\d+)\.(\d+)\.(\d+)", (reported or "").strip())
    if not m:
        return True
    return tuple(int(x) for x in m.groups()) >= minimum


def is_lead_task(kind: str, args: dict) -> bool:
    return ((kind == "gobuster" and bool(args.get(GOBUSTER_WORDS)))
            or (kind == "amass" and bool(args.get(AMASS_WORDS))))


async def accepted(session: AsyncSession, project_id: int
                   ) -> dict[str, dict[str | None, set[str]]]:
    """{kind: {host-or-None: {value, ...}}} of the accepted leads."""
    out: dict[str, dict[str | None, set[str]]] = defaultdict(
        lambda: defaultdict(set))
    rows = (await session.execute(
        select(Lead.kind, Lead.value, Target.host)
        .outerjoin(Target, Target.id == Lead.target_id)
        .where(Lead.project_id == project_id,
               Lead.status == "accepted"))).all()
    for kind, value, host in rows:
        out[kind][host.lower() if host else None].add(value)
    return out


async def covered(session: AsyncSession, project_id: int
                  ) -> dict[tuple[str, str], set[str]]:
    """{(kind, subject): words already sent for it by a lead re-run}.

    Read from the tasks rather than kept in a table of its own, for the
    reason `tasking.tasked_subjects` gives: two records of "what has
    been sent" would drift, and the task IS what was sent. Cancelled
    tasks never left the queue, so their words do not count.
    """
    out: dict[tuple[str, str], set[str]] = defaultdict(set)
    for kind, raw in (await session.execute(
            select(AgentTask.kind, AgentTask.args).where(
                AgentTask.project_id == project_id,
                AgentTask.kind.in_(("gobuster", "amass")),
                AgentTask.status.notin_(NEVER_SENT)))).all():
        try:
            a = json.loads(raw or "{}")
        except ValueError:
            continue
        if kind == "amass":
            subj = str(a.get("domain") or "").lower()
            words = a.get(AMASS_WORDS) or []
        else:
            ts = a.get("targets") or []
            subj = str(ts[0]).lower() if ts else ""
            words = a.get(GOBUSTER_WORDS) or []
        if subj and words:
            out[(kind, subj)].update(str(w) for w in words)
    return out
