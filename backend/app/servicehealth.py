"""What each subsystem last actually did, and whether it worked.

Configuration does not answer "is Slack working". A token can be present
and valid while the workspace refuses every message, and the first
anybody hears of it is a finding that quietly never arrived. SMTP is
worse: a magic link that is never delivered looks, from this side,
exactly like one nobody clicked.

So nothing here is a synthetic probe. Probes test the probe, and a probe
that passes while real traffic fails is an alibi rather than a check.
Every record below is the outcome of a real send that something actually
wanted to make.

`note()` is called from INSIDE `slack.post` and `mailer.send_mail`, not
from their call sites. There are fourteen call sites between the two,
and a health page that silently misses one is worse than no health page
at all — it reports green for a path nobody is watching.

`fleet_versions()` at the bottom is the one thing here that is not a
record of an attempt. It lives in this module rather than in the router
because it is a pure function of a list of strings — no session, no
request — which makes it the only part of the ghost-version summary a
test can hold still and assert on. routers/health.py stays an assembler
that fetches rows and calls things; the judgement about what a split
fleet means belongs somewhere it can be exercised directly.
"""
from __future__ import annotations

import logging
import re
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from . import redact
from .models import HealthSample, ServiceHealth

log = logging.getLogger("oddjob.health")

#: Past this, "it worked once" stops being reassuring. Used only to
#: label a row, never to hide one.
STALE_AFTER = timedelta(days=7)

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL = re.compile(r"[A-Za-z][\w+.-]*://\S+")


def safe_text(value: str | None, limit: int = 240) -> str | None:
    """A line of status text with no address, person or credential in it."""
    if not value:
        return None
    value = redact.text(_EMAIL.sub("[address]", _URL.sub("[url]", str(value))))
    return value[:limit]


async def note(service: str, ok: bool, detail: str = "",
               error: str = "", *, latency_ms: float | None = None) -> None:
    """Record one real attempt. Never raises, and never blocks the caller.

    Opens its own session deliberately. The callers are `slack.post` and
    `send_mail`, which are reached from request handlers, background
    workers and the Slack socket loop alike — some hold a session, some
    hold one mid-transaction, and joining whichever happens to be open
    would make a health write able to roll back a user's actual work.
    """
    try:
        from .db import SessionLocal
        async with SessionLocal() as s:
            row = await s.get(ServiceHealth, service)
            if row is None:
                row = ServiceHealth(service=service)
                s.add(row)
            now = datetime.now(UTC)
            if ok:
                row.last_ok_at = now
                row.ok_count = (row.ok_count or 0) + 1
            else:
                row.last_error_at = now
                row.error_count = (row.error_count or 0) + 1
                # Kept after a later success on purpose. "Working now,
                # but it broke an hour ago" is usually the more useful
                # of the two facts, and clearing it on the next success
                # is how an intermittent fault stays invisible.
                row.last_error = (error or detail or "failed")[:500]
            if detail:
                row.last_detail = detail[:300]
            # The same attempt, kept as history. The counters above
            # answer "how many ever"; this answers "how many lately",
            # which is the question a card with a line on it is for.
            s.add(HealthSample(service=service[:32], at=now,
                               ok=1 if ok else 0, errors=0 if ok else 1,
                               latency_ms=latency_ms))
            await s.commit()
    except Exception as e:                       # noqa: BLE001
        # A failure to record a failure must not become a third failure.
        # The caller is usually something that has promised not to raise.
        log.warning("could not record %s health: %s", service, e)


def _aware(dt: datetime | None) -> datetime | None:
    """UTC-stamp a timestamp that arrived naive.

    Comparing a naive one to `now()` raises, and this page's whole job
    is to be available when things are broken.
    """
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt


def describe(row: ServiceHealth | None, *,
             never_used: str = "has never been used") -> dict:
    """One subsystem's row as the health page reads it.

    Three states, never two. "Working", "broken", and "nothing has ever
    tried" are different answers, and collapsing the third into either
    of the others is how a page comes to report green for something that
    has never run at all.

    Quiet is not a fault: a mail server nobody has needed for a month
    still worked the last time. It is said in a note, not in the state.
    """
    if row is None or (row.last_ok_at is None and row.last_error_at is None):
        return {"state": "unused", "note": never_used,
                "last_ok": None, "last_error_at": None, "last_error": None,
                "ok_count": 0, "error_count": 0}

    now = datetime.now(UTC)
    ok_at, err_at = _aware(row.last_ok_at), _aware(row.last_error_at)
    note = None
    if ok_at is not None and (err_at is None or ok_at >= err_at):
        state = "ok"
        if now - ok_at > STALE_AFTER:
            note = f"last used {(now - ok_at).days} days ago"
    else:
        state = "failing"
    return {
        "state": state,
        "note": note,
        "last_ok": ok_at.isoformat() if ok_at else None,
        "last_error_at": err_at.isoformat() if err_at else None,
        # Shown even when the state is ok: an error an hour ago that has
        # since recovered is exactly what somebody debugging wants.
        "last_error": safe_text(row.last_error),
        "last_detail": safe_text(row.last_detail),
        "ok_count": row.ok_count or 0,
        "error_count": row.error_count or 0,
    }


# ---------------------------------------------------------- versions
#
# What the fleet is actually running, which is a different question
# from what the newest ghost is running. A site admin chasing "this
# task behaves differently depending on which ghost takes it" needs to
# see the split; "the newest one is 0.1.0" tells them nothing, because
# the ghost that misbehaved is one of the other two.

#: `X.Y.Z`, with semver's optional pre-release and build-metadata
#: tails. Anchored, so a version that is merely version-shaped — an
#: old agent reporting `dev`, or a `git describe` string from before
#: VERSION existed — does not half-match and sort as though it parsed.
_SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z.-]+))?"
    r"(?:\+[0-9A-Za-z.-]+)?$"
)


def semver_key(v: str) -> tuple:
    """Sort key putting the newest version first under `reverse=True`.

    Semver's own precedence rules, which differ from a string sort in
    two ways that both matter here:

    * `0.10.0` is newer than `0.9.0`. A lexical sort says the opposite,
      and this is the classic way a "which is newest" column starts
      lying somewhere around the tenth minor release.
    * `0.0.1-dev-1759900000` is OLDER than `0.0.1`. A pre-release
      precedes the release it leads to, so a developer's build of a
      version sorts below the release of it rather than above — which
      is what you want when the question is "is anything out here
      ahead of the server".

    Build metadata (`+...`) is matched and then ignored, because semver
    says it does not participate in precedence.

    Anything that does not parse sorts below everything that does. It
    is not a lower version — it is a thing we cannot order at all — and
    the only safe place to put an unorderable value in a "newest first"
    list is the end, where it is visibly not being claimed as newest.
    """
    m = _SEMVER.match(v or "")
    if not m:
        return (0, 0, 0, 0, 0, ())
    major, minor, patch, pre = m.groups()
    if pre is None:
        # The `1` outranks the `0` below: 1.0.0 beats 1.0.0-rc1.
        return (1, int(major), int(minor), int(patch), 1, ())
    # Dot-separated identifiers, compared left to right. A numeric
    # identifier is lower than an alphanumeric one, and numerics
    # compare numerically — so `rc.2` beats `rc.10` on a string sort
    # and loses here, correctly.
    ids = tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part)
        for part in pre.split(".")
    )
    return (1, int(major), int(minor), int(patch), 0, ids)


def fleet_versions(versions: Iterable[str | None], *,
                   server_version: str | None = None) -> dict:
    """Which versions the ghosts are running, and how many on each.

    `versions` is one entry per ghost heard from lately, straight off
    `Agent.version` — including the Nones. The caller leaves out the rest:
    every ghost ever enrolled is history, not a fleet. A ghost that has never told
    us its version is counted separately and never folded into a
    bucket: "we do not know what that one is running" is a third
    answer, and quietly dropping those rows would make a fleet of ten
    with four silent ones look like a tidy fleet of six.

    `server_version` is Oddjob's own, so each row can say whether it
    matches. The common real question is not "are they all the same"
    but "are they the same as me", because that is the pair whose
    protocol has to line up.
    """
    counts: dict[str, int] = {}
    unreported = 0
    for raw in versions:
        v = (raw or "").strip()
        if not v:
            unreported += 1
            continue
        counts[v] = counts.get(v, 0) + 1

    rows = [
        {
            "version": v,
            "count": n,
            "matches_server": bool(server_version) and v == server_version,
            # Surfaced per row rather than inferred in the UI from a
            # substring: the marker is defined in one place
            # (version.DEV_MARKER) and the view should not be the
            # second place that knows what a dev build looks like.
            "dev": "-dev-" in v,
            # So the UI can grey out a row it cannot order rather than
            # presenting the end of the list as "oldest".
            "parsed": bool(_SEMVER.match(v)),
        }
        for v, n in counts.items()
    ]
    # Name as the tie-break, so two unparseable versions come out in a
    # stable order rather than in whatever order the rows arrived.
    rows.sort(key=lambda r: (semver_key(str(r["version"])), str(r["version"])),
              reverse=True)

    reported = sum(counts.values())
    total = reported + unreported
    if total == 0:
        state = "unused"
    elif unreported or len(rows) > 1:
        # Yellow, not red. A split fleet and a silent ghost are both
        # things to go and look at, and neither is an outage — calling
        # them failing is how a page teaches people to ignore it.
        state = "attention"
    else:
        state = "ok"

    if total == 0:
        note = "no ghost has checked in within the last 24 hours"
    elif unreported and len(rows) > 1:
        note = (f"{len(rows)} versions in use, and {unreported} ghost(s) have "
                f"not reported one")
    elif unreported:
        note = f"{unreported} ghost(s) have not reported a version"
    elif len(rows) > 1:
        note = f"the fleet is split across {len(rows)} versions"
    else:
        note = None

    return {
        "state": state,
        "note": note,
        "versions": rows,
        "distinct": len(rows),
        "reported": reported,
        "unreported": unreported,
        # The highest version anybody is running, or None when nobody
        # has reported a parseable one. Deliberately None rather than
        # the server's version: this field answers "what is out there",
        # and defaulting it to our own would answer a question nobody
        # asked with data we do not have.
        "newest": next((str(r["version"]) for r in rows if r["parsed"]), None),
        "matching_server": counts.get(server_version or "", 0),
        "server_version": server_version,
    }


# --------------------------------------------------------------- series
#
# The cards answer "is it working". These answer "is it getting
# worse", which is a different question and the one that actually
# prompts somebody to act. A total of 41 Slack errors reads the same
# whether they were all last Tuesday or all in the past hour.

#: How much history a card draws.
SERIES_WINDOW = timedelta(hours=24)

#: Points on that line. 24 hours in 48 buckets is half an hour each,
#: which is fine enough to see a spike and coarse enough that one
#: retry does not look like an outage.
SERIES_BUCKETS = 48

#: How long a row is kept. Longer than the window so the window can be
#: widened later without the data already being gone, and short enough
#: that a chatty install does not accumulate for ever.
KEEP_SAMPLES = timedelta(days=14)

#: A measurement is worth recording this often, however often the
#: health page is polled. At a 10-second poll this is the difference
#: between 8,640 rows a day and 1,440.
MEASURE_EVERY = timedelta(minutes=1)


async def record_latency(service: str, latency_ms: float) -> None:
    """Record one timing, at most once a minute. Never raises.

    Rate-limited here rather than at the caller because the caller is
    a health endpoint that several browsers may be polling at once,
    and "how often did somebody look at the page" is not a property
    anybody wants plotted.
    """
    try:
        from sqlalchemy import delete
        from sqlalchemy import select as _select

        from .db import SessionLocal
        now = datetime.now(UTC)
        async with SessionLocal() as s:
            last = (await s.execute(
                _select(HealthSample.at)
                .where(HealthSample.service == service,
                       HealthSample.latency_ms.is_not(None))
                .order_by(HealthSample.at.desc()).limit(1))).scalar()
            if (a := _aware(last)) is not None and now - a < MEASURE_EVERY:
                return
            s.add(HealthSample(service=service[:32], at=now,
                               latency_ms=float(latency_ms)))
            # Pruned here because this is the one writer that runs on a
            # clock rather than on demand. Doing it on `note` instead
            # would tie housekeeping to how often Slack is used.
            await s.execute(delete(HealthSample).where(
                HealthSample.at < now - KEEP_SAMPLES))
            await s.commit()
    except Exception as e:                       # noqa: BLE001
        log.warning("could not record %s latency: %s", service, e)


async def prune_samples() -> None:
    """Drop history past its keep. Also done when a latency is recorded, but
    that needs somebody to be looking at the page."""
    from sqlalchemy import delete

    from .db import SessionLocal
    async with SessionLocal() as s:
        await s.execute(delete(HealthSample).where(
            HealthSample.at < datetime.now(UTC) - KEEP_SAMPLES))
        await s.commit()


async def recent_rates(session, services: Iterable[str], *,
                       now: datetime | None = None) -> dict[str, dict]:
    """-> {service: attempts and failures over the last hour and day}."""
    from sqlalchemy import case, func
    from sqlalchemy import select as _select

    now = now or datetime.now(UTC)
    hour = HealthSample.at >= now - timedelta(hours=1)
    services = list(services)
    out = {s: {"attempts_1h": 0, "errors_1h": 0, "attempts_24h": 0,
               "errors_24h": 0} for s in services}
    for svc, ok, err, ok1, err1 in (await session.execute(
            _select(HealthSample.service, func.sum(HealthSample.ok),
                    func.sum(HealthSample.errors),
                    func.sum(case((hour, HealthSample.ok), else_=0)),
                    func.sum(case((hour, HealthSample.errors), else_=0)))
            .where(HealthSample.service.in_(services),
                   HealthSample.at >= now - timedelta(hours=24))
            .group_by(HealthSample.service))).all():
        out[svc] = {"attempts_1h": int(ok1 + err1), "errors_1h": int(err1),
                    "attempts_24h": int(ok + err), "errors_24h": int(err)}
    return out


def bucket_series(rows: Iterable[tuple[datetime, int, int, float | None]],
                  now: datetime, window: timedelta = SERIES_WINDOW,
                  buckets: int = SERIES_BUCKETS) -> list[dict]:
    """Rows -> one point per bucket, oldest first. No database.

    Every bucket is present, including the empty ones. A line drawn
    only from the buckets that have data compresses a quiet night into
    nothing and makes a steady trickle of errors look like a spike --
    the gaps are most of the information.

    `latency` is None for a bucket nobody measured in, which is not
    the same as a bucket that measured zero, and the chart draws a gap
    rather than a dive to the floor.
    """
    span = window / buckets
    start = now - window
    out: list[dict] = [
        {"t": (start + span * (i + 1)).isoformat(),
         "ok": 0, "errors": 0, "latency": None, "samples": 0}
        for i in range(buckets)]
    totals: list[float] = [0.0] * buckets

    for at, ok, errors, latency in rows:
        a = _aware(at)
        if a is None or a < start or a > now:
            continue
        # The bucket this falls in, clamped: a row stamped exactly at
        # `now` would otherwise index one past the end.
        i = min(int((a - start) / span), buckets - 1)
        out[i]["ok"] += int(ok or 0)
        out[i]["errors"] += int(errors or 0)
        if latency is not None:
            totals[i] += float(latency)
            out[i]["samples"] += 1

    for i, point in enumerate(out):
        if point["samples"]:
            point["latency"] = round(totals[i] / point["samples"], 2)
    return out


async def series(session, services: tuple[str, ...],
                 window: timedelta = SERIES_WINDOW,
                 buckets: int = SERIES_BUCKETS) -> dict[str, list[dict]]:
    """-> {service: [point, ...]} over the window, oldest point first."""
    from sqlalchemy import select as _select

    now = datetime.now(UTC)
    rows = (await session.execute(
        _select(HealthSample.service, HealthSample.at, HealthSample.ok,
                HealthSample.errors, HealthSample.latency_ms)
        .where(HealthSample.service.in_(services),
               HealthSample.at >= now - window)
        .order_by(HealthSample.at))).all()

    by_service: dict[str, list] = {s: [] for s in services}
    for svc, at, ok, errors, latency in rows:
        by_service.setdefault(svc, []).append((at, ok, errors, latency))
    return {svc: bucket_series(rs, now, window, buckets)
            for svc, rs in by_service.items()}
