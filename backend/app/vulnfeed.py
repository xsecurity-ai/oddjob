"""Public exploit and CVE data, kept locally and matched locally.

**Why local.** The data is public; the question is not. "Is anything
known about Apache 2.4.49" is harmless on its own, but asked against a
third-party API on behalf of a host it becomes "this client runs Apache
2.4.49", sent out of the building, once per service, every time anybody
looks. Over a 4,000-host engagement that is a complete software
inventory of the client's estate, handed to someone who did not sign
the scope document.

So the databases come here on a schedule, and the matching — the part
that names a target — never leaves.

**Two feeds, deliberately different in character.**

  exploitdb  One CSV, about 46,000 rows, a few megabytes. Fetched
             whole every time because it is small enough that
             incremental sync would be more code than it saves, and
             because a full replace cannot drift.
  nvd        About 290,000 CVEs. Far too big to refetch, so it is
             incremental: every run asks only for what changed since
             the last success, which is what makes "current to the day"
             affordable rather than a daily 2GB download.

**Failure is reported, never papered over.** A feed that cannot reach
its source leaves the previous data in place and records why. The one
thing this must never do is answer "no known exploits" from an empty
or stale table as though it were a finding — see `status()`, which is
what every caller is expected to show alongside a result.
"""
from __future__ import annotations

import asyncio
import csv
import io
import json
import logging
import re
from datetime import UTC, datetime, timedelta

import httpx
import sqlalchemy as sa
from sqlalchemy import any_, bindparam, delete, func, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession

from .models import CveRecord, Exploit, FeedState, NucleiTemplateCve
from .targetshare import in_project

log = logging.getLogger("oddjob.vulnfeed")

#: The exploitdb CSV, from the project's own repository. The raw file
#: rather than a git clone: one HTTP GET against one URL is easier to
#: allow through an egress policy than git over SSH, and an engagement
#: host frequently has the former and not the latter.
EXPLOITDB_CSV = ("https://gitlab.com/exploit-database/exploitdb/-/raw/main/"
                 "files_exploits.csv")

#: NVD's CVE API. 2,000 records per page is its maximum.
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PAGE = 2000

#: Without an API key NVD allows 5 requests per 30 seconds; with one,
#: 50. The delay is deliberately a little over the documented floor:
#: being rate-limited mid-sync costs the whole run, and the difference
#: between 6 and 7 seconds is nothing against a feed that is allowed to
#: take an hour.
#: How many times one NVD request is retried before the run gives up.
#: NVD answers in well under a second when it is healthy and goes quiet
#: for minutes when it is not. A single read timeout used to end the
#: whole invocation -- survivable for a daily top-up, but a first
#: backfill is many windows long, so on a bad afternoon it never
#: finishes. Three attempts, spaced by the pacing delay.
NVD_ATTEMPTS = 3

NVD_DELAY_NO_KEY = 7.0
NVD_DELAY_KEY = 1.0

#: NVD refuses a range wider than 120 days, so a first sync walks
#: backwards in windows. 2002 is where its data begins.
NVD_WINDOW = timedelta(days=110)
NVD_EPOCH = datetime(2002, 1, 1, tzinfo=UTC)

_TIMEOUT = httpx.Timeout(60.0, connect=20.0)
_UA = "Oddjob vulnerability feed (authorised security assessment)"


async def _count_cves(session: AsyncSession) -> int:
    """How many CVEs are held. Counted in the database, not by loading
    every id into this process to call len() on it."""
    return int((await session.execute(
        select(func.count()).select_from(CveRecord))).scalar_one())


SOURCES = ("exploitdb", "nvd", "kev", "epss")
EVERY = timedelta(hours=24)


async def seconds_until_due(session: AsyncSession) -> float:
    """How long until the daily sync is due: 0 if any feed has never
    succeeded or last succeeded over 24 hours ago."""
    now = datetime.now(UTC)
    rows = {st.source: st for st in (await session.execute(
        select(FeedState).where(FeedState.source.in_(SOURCES)))).scalars()}
    waits = []
    for src in SOURCES:
        st = rows.get(src)
        last = st.last_success_at if st else None
        if last is None:
            return 0
        if last.tzinfo is None:
            last = last.replace(tzinfo=UTC)
        waits.append((last + EVERY - now).total_seconds())
    return max(0.0, min(waits))


async def _state(session: AsyncSession, source: str) -> FeedState:
    st = await session.get(FeedState, source)
    if st is None:
        st = FeedState(source=source)
        session.add(st)
        await session.flush()
    return st


# ----------------------------------------------------------- exploitdb
def _parse_exploits(text: str) -> list[dict]:
    """Rows from the exploitdb CSV, as this database wants them.

    Separated from the fetch so it can be tested without the network,
    which matters more than usual here: the column set has changed
    before, and a silent change turns a sync into a table of nulls.
    """
    # Keyed by id, not a list: the published CSV contains the same id
    # more than once, which a straight insert discovers as a primary
    # key violation after it has already deleted the old table. Found
    # against the real feed, not a fixture — the last occurrence wins,
    # which matches how a re-published entry supersedes its predecessor.
    byid: dict[int, dict] = {}
    for row in csv.DictReader(io.StringIO(text)):
        try:
            edb = int((row.get("id") or "").strip())
        except (TypeError, ValueError):
            continue
        port = None
        try:
            p = int((row.get("port") or "").strip())
            port = p if 0 < p < 65536 else None
        except (TypeError, ValueError):
            pass
        codes = (row.get("codes") or "").strip()
        cves = ",".join(sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}",
                                              codes.upper()))))
        byid[edb] = {
            "id": edb,
            "title": (row.get("description") or "").strip()[:4000] or "(untitled)",
            "path": (row.get("file") or "").strip()[:512] or None,
            "author": (row.get("author") or "").strip()[:255] or None,
            "published": (row.get("date_published") or row.get("date")
                          or "").strip()[:32] or None,
            "platform": (row.get("platform") or "").strip().lower()[:64] or None,
            "type": (row.get("type") or "").strip().lower()[:32] or None,
            "port": port,
            "verified": (row.get("verified") or "").strip() in ("1", "true", "True"),
            "cves": cves or None,
        }
    return list(byid.values())


async def sync_exploitdb(session: AsyncSession) -> dict:
    """Replace the exploit table from Exploit-DB. -> a status dict."""
    st = await _state(session, "exploitdb")
    st.last_attempt_at = datetime.now(UTC)
    st.running = True
    await session.commit()
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT,
                                     headers={"User-Agent": _UA},
                                     follow_redirects=True) as c:
            r = await c.get(EXPLOITDB_CSV)
            r.raise_for_status()
            # ~46,000 CSV rows, each with a regex scan for CVE ids: seconds
            # of pure-Python CPU. Off the event loop, for the same reason
            # `_decode` is in sync_epss -- on the loop it stalls every
            # request on the single worker until the parse finishes.
            # `_parse_exploits` touches no session, so the whole call is
            # safe to hand to a thread.
            rows = await asyncio.to_thread(_parse_exploits, r.text)

        if not rows:
            # An empty parse is a changed format, not an empty database.
            # Keeping what we have is the only safe reading.
            raise ValueError("the feed parsed to zero rows — the CSV format "
                             "has probably changed; keeping the existing data")

        # Replace wholesale. Exploit-DB withdraws entries, and an upsert
        # would leave the withdrawn ones in place forever.
        await session.execute(delete(Exploit))
        for i in range(0, len(rows), 1000):
            session.add_all(Exploit(**r) for r in rows[i:i + 1000])
            await session.flush()

        st.records = len(rows)
        st.last_success_at = datetime.now(UTC)
        st.error = None
        st.running = False
        await session.commit()
        log.info("exploitdb: %d entries", len(rows))
        return {"source": "exploitdb", "ok": True, "records": len(rows)}
    except Exception as e:                       # noqa: BLE001
        await session.rollback()
        st = await _state(session, "exploitdb")
        st.running = False
        st.error = _why(e)
        await session.commit()
        log.warning("exploitdb sync failed: %s", e)
        return {"source": "exploitdb", "ok": False, "error": st.error}


# --------------------------------------------------------- kev / epss
#
# Two small feeds that answer the question CVSS cannot.
#
# A findings list sorted by CVSS puts a 9.8 that nobody has ever used
# above a 7.5 that is being exploited this week. Both of these are
# published, free, cacheable and tiny next to NVD, and together they
# turn that ordering the right way up:
#
#   KEV   CISA's Known Exploited Vulnerabilities. Binary and
#         conservative -- an entry means somebody has been SEEN using
#         it against somebody. About 1,300 CVEs, a few hundred KB.
#   EPSS  FIRST's probability that a CVE will be exploited in the
#         next 30 days. Scores every CVE, refreshed daily, ~250k
#         rows as a gzipped CSV.
#
# Both are stored ON the CVE row rather than in tables of their own:
# one fact per CVE, always wanted together with the CVE, and a join
# per finding to answer "how should I sort this" is a join nobody
# needs.
#
# **Neither names a target.** These are whole-corpus downloads, like
# NVD and Exploit-DB: we fetch the entire list and match locally, so
# nothing about the client's estate leaves. That is the same reason
# the rest of this module exists and it is not an accident that the
# shape repeats.

#: CISA's KEV catalogue, the JSON form.
KEV_JSON = ("https://www.cisa.gov/sites/default/files/feeds/"
            "known_exploited_vulnerabilities.json")

#: FIRST's EPSS, current scores, gzipped CSV. The dated URL exists
#: too; this one is the rolling latest, which is what a daily sync
#: wants.
EPSS_CSV_GZ = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"


def _day(value: str | None) -> datetime | None:
    """A CISA `YYYY-MM-DD` into an aware datetime, or None."""
    if not value:
        return None
    try:
        return datetime.strptime(value.strip()[:10], "%Y-%m-%d").replace(
            tzinfo=UTC)
    except (ValueError, TypeError):
        return None


def parse_kev(doc: dict) -> dict[str, dict]:
    """CISA's catalogue into {CVE: fields}. -> {} if it is not one.

    An empty result from a document that parsed is treated by the
    caller as a format change rather than an empty catalogue, for the
    same reason `sync_exploitdb` does: CISA has never published zero.
    """
    out: dict[str, dict] = {}
    for item in (doc.get("vulnerabilities") or []):
        cve = str(item.get("cveID") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        out[cve] = {
            "kev": True,
            "kev_added": _day(item.get("dateAdded")),
            "kev_due": _day(item.get("dueDate")),
        }
    return out


def parse_epss(text: str) -> dict[str, tuple[float, float]]:
    """The EPSS CSV into {CVE: (score, percentile)}.

    The file opens with a `#model_version` comment line and then a
    header, both of which `csv` will happily hand back as data; rows
    that do not start with a CVE id are skipped rather than trusted.
    """
    out: dict[str, tuple[float, float]] = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 3:
            continue
        cve = row[0].strip().upper()
        if not cve.startswith("CVE-"):
            continue
        try:
            out[cve] = (float(row[1]), float(row[2]))
        except (TypeError, ValueError):
            continue
    return out


async def sync_kev(session: AsyncSession) -> dict:
    """Mark which CVEs CISA says are being exploited. -> status dict."""
    st = await _state(session, "kev")
    st.last_attempt_at = datetime.now(UTC)
    st.running = True
    await session.commit()
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT,
                                     headers={"User-Agent": _UA},
                                     follow_redirects=True) as c:
            r = await c.get(KEV_JSON)
            r.raise_for_status()
            found = parse_kev(r.json())

        if not found:
            raise ValueError("the KEV feed parsed to zero entries — the "
                             "format has probably changed; keeping the "
                             "existing data")

        # Cleared first, so a CVE REMOVED from the catalogue stops
        # being marked. CISA does withdraw entries, and a flag that
        # only ever goes on would quietly overstate the list for ever.
        #
        # False rather than NULL: "synced, and not on the list" is a
        # different answer from "never synced", which is the
        # distinction the column exists for.
        #
        # Only rows whose answer CHANGES are written. This used to set
        # every row in the table to False and then mark the listed ones
        # one at a time -- a rewrite of ~300k rows on every run, and a
        # run on every restart, which on a busy deploy day was the
        # largest single load on the server and its database.
        listed = set(found)
        cur = {cid: (kev, added, due) for cid, kev, added, due in (await session.execute(
            select(CveRecord.id, CveRecord.kev, CveRecord.kev_added, CveRecord.kev_due)
            .where(sa.or_(CveRecord.kev.is_(True), CveRecord.id.in_(listed))))).all()}
        # Off the list now, or never synced: False. The NULL rows are new
        # CVEs since the last run; the True ones not listed were withdrawn.
        withdrawn = [c for c, (kev, _a, _d) in cur.items() if kev and c not in listed]
        for i in range(0, len(withdrawn), 1000):
            await session.execute(
                CveRecord.__table__.update()
                .where(CveRecord.id.in_(withdrawn[i:i + 1000]))
                .values(kev=False, kev_added=None, kev_due=None))
        await session.execute(
            CveRecord.__table__.update().where(CveRecord.kev.is_(None))
            .values(kev=False))

        def _same(a, b) -> bool:
            if a is None or b is None:
                return a is b
            if a.tzinfo is None:
                a = a.replace(tzinfo=UTC)
            if b.tzinfo is None:
                b = b.replace(tzinfo=UTC)
            return a == b

        changes = [
            {"b_id": c, "b_added": found[c]["kev_added"], "b_due": found[c]["kev_due"]}
            for c in sorted(listed & set(cur))
            if not (cur[c][0] is True and _same(cur[c][1], found[c]["kev_added"])
                    and _same(cur[c][2], found[c]["kev_due"]))]
        marked = len(listed & set(cur))
        if changes:
            stmt = (CveRecord.__table__.update()
                    .where(CveRecord.id == sa.bindparam("b_id"))
                    .values(kev=True, kev_added=sa.bindparam("b_added"),
                            kev_due=sa.bindparam("b_due")))
            for i in range(0, len(changes), 1000):
                await session.execute(stmt, changes[i:i + 1000])
        await session.flush()

        st.records = len(found)
        st.last_success_at = datetime.now(UTC)
        st.error = None
        st.running = False
        await session.commit()
        # `marked` is the overlap, not the catalogue size, and the gap
        # between them is information: a KEV entry for a CVE this NVD
        # mirror has not got yet means the mirror is behind.
        log.info("kev: %d listed, %d matched a CVE we hold",
                 len(found), marked)
        return {"source": "kev", "ok": True, "records": len(found),
                "matched": marked}
    except Exception as e:                       # noqa: BLE001
        await session.rollback()
        st = await _state(session, "kev")
        st.running = False
        st.error = _why(e)
        await session.commit()
        log.warning("kev sync failed: %s", e)
        return {"source": "kev", "ok": False, "error": st.error}


async def sync_epss(session: AsyncSession) -> dict:
    """Store FIRST's exploit-probability per CVE. -> status dict."""
    import gzip

    st = await _state(session, "epss")
    st.last_attempt_at = datetime.now(UTC)
    st.running = True
    await session.commit()
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT,
                                     headers={"User-Agent": _UA},
                                     follow_redirects=True) as c:
            r = await c.get(EPSS_CSV_GZ)
            r.raise_for_status()
            raw = r.content
        # Served gzipped; httpx transparently decodes a
        # `Content-Encoding: gzip` but NOT a body that is simply a
        # .gz file, which this is. Try both rather than assume.
        def _decode(raw: bytes) -> dict:
            try:
                text = gzip.decompress(raw).decode("utf-8", "replace")
            except (OSError, EOFError):
                text = raw.decode("utf-8", "replace")
            return parse_epss(text)
        # Off the event loop: a few hundred thousand lines of CSV is
        # seconds of CPU, and every request waits behind it otherwise.
        scores = await asyncio.to_thread(_decode, raw)

        if not scores:
            raise ValueError("the EPSS feed parsed to zero rows — the "
                             "format has probably changed; keeping the "
                             "existing data")

        # Only CVEs we hold. EPSS scores everything; writing rows for
        # CVEs this mirror has never seen would be inventing records
        # with no summary, no CPE and nothing to match a service on.
        # Only scores that CHANGED are written (most do not, day to day).
        #
        # This diff is over the WHOLE CVE corpus -- hundreds of thousands
        # of rows (427,306 EPSS scores against a comparable mirror) -- and
        # every bit of it is pure-Python CPU: materialising the rows,
        # building `cur`, filtering `matched`, and the `_differs` float
        # comparison inside `touch`. Run on the event loop it was the
        # ~12-minute stall that made the single worker unresponsive during
        # a sync; off it, the GIL's time-slicing lets health checks and
        # requests through. Same reason `_decode` above is threaded. The
        # async fetch (session.execute) stays on the loop; the buffered
        # Result and the in-memory `scores` dict are all that cross into
        # the thread, which never touches the AsyncSession.
        result = await session.execute(
            select(CveRecord.id, CveRecord.epss, CveRecord.epss_percentile))

        def _diff_scores(result, scores: dict) -> tuple[list, list]:
            cur = {c: (e, p) for c, e, p in result.all()}
            matched = [c for c in cur if c in scores]

            def _differs(old, new) -> bool:
                return old is None or abs(float(old) - float(new)) > 1e-9

            touch = sorted(c for c in matched
                           if _differs(cur[c][0], scores[c][0])
                           or _differs(cur[c][1], scores[c][1]))
            return matched, touch

        matched, touch = await asyncio.to_thread(_diff_scores, result, scores)
        # ONE statement per chunk, not one per CVE.
        #
        # This loop used to issue an UPDATE per row: 418,608 of them
        # per sweep, 34.8 MILLION statements over three weeks of
        # production, and 1.5 hours of database time spent almost
        # entirely on round trips rather than on work. The rows are
        # the same; what changed is how many times we ask.
        #
        # `executemany` with a bound parameter name per column -- the
        # WHERE key has to be called something other than `id`,
        # because a bind parameter sharing a column's name collides
        # with the one in SET and silently updates the wrong row.
        stmt = (CveRecord.__table__.update()
                .where(CveRecord.id == sa.bindparam("b_id"))
                .values(epss=sa.bindparam("b_epss"),
                        epss_percentile=sa.bindparam("b_pct")))
        for i in range(0, len(touch), 5000):
            chunk = touch[i:i + 5000]
            await session.execute(stmt, [
                {"b_id": c, "b_epss": scores[c][0], "b_pct": scores[c][1]}
                for c in chunk])
            await session.flush()

        st.records = len(matched)
        st.last_success_at = datetime.now(UTC)
        st.error = None
        st.running = False
        await session.commit()
        log.info("epss: %d scored, %d matched a CVE we hold, %d changed",
                 len(scores), len(matched), len(touch))
        return {"source": "epss", "ok": True, "records": len(matched), "changed": len(touch),
                "scored": len(scores)}
    except Exception as e:                       # noqa: BLE001
        await session.rollback()
        st = await _state(session, "epss")
        st.running = False
        st.error = _why(e)
        await session.commit()
        log.warning("epss sync failed: %s", e)
        return {"source": "epss", "ok": False, "error": st.error}


# ------------------------------------------------------- nuclei templates
#
# Which CVEs the public nuclei template corpus can test (#543). Fetched
# whole, like every feed here -- the corpus's own index, nothing about
# the client sent -- and used for one decision: whether a version-match
# finding's CVE is worth handing to `nuclei_confirm`. `-id CVE-X` with no
# template named CVE-X runs nothing, and a run that tested nothing reads
# afterwards exactly like a clean one; so a CVE with no template is
# recorded as having none and never queued.
#
# Not in `SOURCES`: those four decide when the daily sync is due, and a
# failing optional index must not drag NVD into an hourly resync.

#: The corpus's CVE index: JSON lines, one template each, with `ID` and
#: `file_path`. The same file the corpus publishes for its own tooling.
NUCLEI_CVES_JSON = ("https://raw.githubusercontent.com/projectdiscovery/"
                    "nuclei-templates/main/cves.json")
NUCLEI_SOURCE = "nucleitemplates"
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def parse_nuclei_cves(text: str) -> dict[str, str | None]:
    """The template index into {CVE: template path}. Pure.

    Takes JSON lines (what the corpus publishes) or one JSON array, and
    keeps only entries whose `ID` is a CVE id -- the index has carried
    other ids beside them, and a non-CVE id can never be a `-id CVE-...`.
    """
    out: dict[str, str | None] = {}
    text = (text or "").strip()
    items: list = []
    if text.startswith("["):
        try:
            doc = json.loads(text)
            items = doc if isinstance(doc, list) else []
        except ValueError:
            items = []
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except ValueError:
                continue
    for it in items:
        if not isinstance(it, dict):
            continue
        cid = str(it.get("ID") or it.get("id") or "").strip().upper()
        if _CVE_ID.match(cid):
            path = it.get("file_path") or it.get("path")
            out[cid] = str(path)[:255] if path else None
    return out


async def replace_nuclei_templates(session: AsyncSession,
                                   found: dict[str, str | None]) -> None:
    """Make the stored index exactly `found`. Caller commits."""
    await session.execute(delete(NucleiTemplateCve))
    rows = [{"cve_id": k, "path": v} for k, v in sorted(found.items())]
    for i in range(0, len(rows), 2000):
        await session.execute(NucleiTemplateCve.__table__.insert(), rows[i:i + 2000])


async def sync_nuclei_templates(session: AsyncSession) -> dict:
    """Refresh which CVEs nuclei has a template for. -> status dict."""
    st = await _state(session, NUCLEI_SOURCE)
    st.last_attempt_at = datetime.now(UTC)
    st.running = True
    await session.commit()
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT,
                                     headers={"User-Agent": _UA},
                                     follow_redirects=True) as c:
            r = await c.get(NUCLEI_CVES_JSON)
            r.raise_for_status()
            text = r.text
        found = await asyncio.to_thread(parse_nuclei_cves, text)
        if not found:
            raise ValueError("the nuclei template index parsed to zero CVEs "
                             "— the format has probably changed; keeping "
                             "the existing data")
        await replace_nuclei_templates(session, found)
        st.records = len(found)
        st.last_success_at = datetime.now(UTC)
        st.error = None
        st.running = False
        await session.commit()
        log.info("nuclei templates: %d CVE template(s) indexed", len(found))
        return {"source": NUCLEI_SOURCE, "ok": True, "records": len(found)}
    except Exception as e:                       # noqa: BLE001
        await session.rollback()
        st = await _state(session, NUCLEI_SOURCE)
        st.running = False
        st.error = _why(e)
        await session.commit()
        log.warning("nuclei template index sync failed: %s", e)
        return {"source": NUCLEI_SOURCE, "ok": False, "error": st.error}


# ----------------------------------------------------------------- nvd
def _cvss(metrics: dict) -> tuple[float | None, str | None, str | None]:
    """Score, vector and severity, preferring the newest CVSS present."""
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in metrics.get(key) or []:
            data = m.get("cvssData") or {}
            score = data.get("baseScore")
            if score is None:
                continue
            sev = (data.get("baseSeverity") or m.get("baseSeverity") or "")
            return float(score), (data.get("vectorString") or "")[:128], \
                (sev or "").lower()[:16] or None
    return None, None, None


#: cpeMatch bound field -> the short key stored in `cpe_ranges`.
_RANGE_KEYS = {"versionStartIncluding": "si", "versionStartExcluding": "se",
               "versionEndIncluding": "ei", "versionEndExcluding": "ee"}


def _cpe_ranges(cve: dict) -> list[dict]:
    """Each cpeMatch with its bounds, compactly.

    Kept apart from `_cpes` because `cpes` is read with LIKE by the lead
    engine and must stay a list of plain CPE strings.
    """
    out: list[dict] = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                c = m.get("criteria")
                if not c:
                    continue
                entry = {"c": c, "v": bool(m.get("vulnerable", True))}
                for k, short in _RANGE_KEYS.items():
                    if m.get(k):
                        entry[short] = str(m[k])[:64]
                out.append(entry)
    return out


def _cpes(cve: dict) -> tuple[list[str], str]:
    """Every CPE in the record, and a cheap product index for it."""
    out: list[str] = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                c = m.get("criteria")
                if c:
                    out.append(c)
    # cpe:2.3:a:apache:http_server:2.4.49:… -> "apache http_server"
    pairs = set()
    for c in out:
        bits = c.split(":")
        if len(bits) > 5 and bits[3] and bits[4]:
            pairs.add(f"{bits[3]} {bits[4]}".replace("_", " ").lower())
    return out, " | ".join(sorted(pairs))[:4000]


def parse_cve(item: dict) -> dict | None:
    """One NVD record, flattened. None when it is not usable."""
    cve = item.get("cve") or item
    cid = cve.get("id")
    if not cid:
        return None
    summary = ""
    for d in cve.get("descriptions") or []:
        if d.get("lang") == "en":
            summary = d.get("value") or ""
            break
    score, vector, sev = _cvss(cve.get("metrics") or {})
    cpes, products = _cpes(cve)
    ranges = _cpe_ranges(cve)

    def _dt(v):
        if not v:
            return None
        try:
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return None

    return {
        "id": cid[:32],
        "published": _dt(cve.get("published")),
        "modified": _dt(cve.get("lastModified")),
        "summary": summary[:8000] or None,
        "cvss_score": score, "cvss_vector": vector, "severity": sev,
        "cpes": json.dumps(cpes[:200]) if cpes else None,
        # "[]" rather than NULL when NVD lists no configurations, so a
        # synced-but-unanalysed CVE is distinguishable from a row synced
        # before ranges were kept.
        "cpe_ranges": json.dumps(ranges[:200]),
        "products": products or None,
    }


def _why(e: Exception) -> str:
    """`Type: message`, and just `Type` when there is no message.

    httpx's timeout and transport exceptions carry an EMPTY str(), so
    `f"{type(e).__name__}: {e}"` wrote "ReadTimeout: " into the feed's
    error column -- a trailing colon introducing nothing, which tells an
    operator that something failed and refuses to say what. A bare
    "ReadTimeout" is no more informative but it is at least not
    pretending to explain itself; callers that know more should say so
    themselves, as the NVD fetch below does.
    """
    msg = str(e).strip()
    return (f"{type(e).__name__}: {msg}" if msg else type(e).__name__)[:500]


def _nvd_windows(start: datetime,
                 end: datetime) -> list[tuple[datetime, datetime]]:
    """Split a span into ranges NVD will accept.

    NVD refuses a `lastModStartDate`/`lastModEndDate` range wider than
    120 days. Everything that asks for a date range goes through here so
    there is one place that cannot emit an illegal one.
    """
    out: list[tuple[datetime, datetime]] = []
    cur = start
    while cur < end:
        nxt = min(cur + NVD_WINDOW, end)
        out.append((cur, nxt))
        cur = nxt
    return out or [(start, end)]


async def _nvd_get(c: httpx.AsyncClient, params: dict,
                   delay: float) -> httpx.Response:
    """One NVD page, retried through a transient stall.

    Only TRANSPORT failures are retried -- a timeout, a dropped
    connection, a DNS blip. An HTTP status is an answer and is handled
    by the caller: retrying a 403 would spend the rate limit that
    caused it, and retrying a 404 would be asking the same wrong
    question louder.

    The error raised on exhaustion says what the httpx exception will
    not: NVD's timeout exceptions have an empty message, so the feed
    recorded "ReadTimeout: " and the operator had no way to tell a slow
    afternoon at NIST from a broken deployment.
    """
    last: Exception | None = None
    for attempt in range(1, NVD_ATTEMPTS + 1):
        try:
            return await c.get(NVD_API, params=params)
        except (httpx.TimeoutException, httpx.TransportError) as e:
            last = e
            if attempt < NVD_ATTEMPTS:
                # Spaced by the pacing delay, widening: a stall NVD is
                # working through is not helped by asking again at once.
                await asyncio.sleep(delay * attempt)
    raise TimeoutError(
        f"NVD did not answer after {NVD_ATTEMPTS} attempts "
        f"({type(last).__name__}, read timeout {_TIMEOUT.read:.0f}s) for "
        f"{params.get('lastModStartDate', '?')[:10]}.."
        f"{params.get('lastModEndDate', '?')[:10]} "
        f"at offset {params.get('startIndex')}") from last


async def sync_nvd(session: AsyncSession, api_key: str = "",
                   max_pages: int = 400) -> dict:
    """Bring the CVE table up to date. Incremental after the first run.

    `max_pages` bounds one invocation rather than the whole sync: a
    first run over twenty years of CVEs is resumable, and the cursor
    means the next run carries on rather than starting again.
    """
    st = await _state(session, "nvd")
    st.last_attempt_at = datetime.now(UTC)
    st.running = True
    await session.commit()

    delay = NVD_DELAY_KEY if api_key else NVD_DELAY_NO_KEY
    headers = {"User-Agent": _UA}
    if api_key:
        headers["apiKey"] = api_key

    now = datetime.now(UTC)
    since = None
    if st.cursor:
        try:
            since = datetime.fromisoformat(st.cursor)
        except ValueError:
            since = None

    written = 0
    pages = 0
    requests = 0
    # Bound before the try: the failure path reads them, and a crash
    # early enough to leave them unset is exactly when it runs.
    windows: list[tuple[datetime, datetime]] = []
    resume_from: datetime | None = None
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT, headers=headers) as c:
            # Chunked from the cursor, or from the epoch on a first run.
            # Always chunked, never a single span: a backfill that ran
            # out of page budget leaves the cursor years in the past, and
            # asking for (cursor, now) in one window is a range NVD
            # rejects outright — which would wedge every later sync.
            windows = _nvd_windows(since - timedelta(minutes=5) if since
                                   else NVD_EPOCH, now)

            # The boundary every window before this one is known to be
            # complete through. Parked on the failure path below, so a
            # dropped connection costs the window in flight rather than
            # the whole run. A first sync is hours long; discarding all
            # of it for one failed DNS lookup means that on a flaky
            # connection it never completes at all.
            resume_from = windows[0][0] if windows else None

            for w_start, w_end in windows:
                offset = 0
                while True:
                    if pages >= max_pages:
                        # Out of budget for this invocation. The cursor
                        # is advanced to the window we finished, so the
                        # next run resumes rather than restarts.
                        st.running = False
                        st.error = None
                        st.cursor = w_start.isoformat()
                        st.records = await _count_cves(session)
                        await session.commit()
                        return {"source": "nvd", "ok": True, "partial": True,
                                "written": written,
                                "note": "page budget reached; the next run "
                                        "resumes from the cursor"}
                    params = {
                        "resultsPerPage": NVD_PAGE, "startIndex": offset,
                        "lastModStartDate": w_start.strftime("%Y-%m-%dT%H:%M:%S.000"),
                        "lastModEndDate": w_end.strftime("%Y-%m-%dT%H:%M:%S.000"),
                    }
                    # Paced per request, not per page within a window.
                    # Most 110-day windows hold under one page, so a
                    # page-only sleep would fire eighty requests back to
                    # back during a backfill and earn a 403.
                    if requests:
                        await asyncio.sleep(delay)
                    r = await _nvd_get(c, params, delay)
                    pages += 1
                    requests += 1
                    if r.status_code == 403:
                        raise PermissionError(
                            "NVD refused the request (403). Without an API key "
                            "it allows 5 requests per 30 seconds; set one in "
                            "Site Config to raise that to 50.")
                    r.raise_for_status()
                    # A full 2,000-record page is several megabytes of
                    # JSON; json.loads on the event loop blocks every
                    # request for the length of the parse, once per page
                    # across a ~290k-record backfill. Off the loop, like
                    # the other whole-corpus decode steps. The per-record
                    # parse_cve below is left on the loop deliberately: it
                    # interleaves with `await session.get` per item, so it
                    # already yields and never monopolises.
                    body = await asyncio.to_thread(r.json)
                    items = body.get("vulnerabilities") or []
                    for it in items:
                        rec = parse_cve(it)
                        if not rec:
                            continue
                        existing = await session.get(CveRecord, rec["id"])
                        if existing is None:
                            session.add(CveRecord(**rec))
                        else:
                            for k, v in rec.items():
                                setattr(existing, k, v)
                        written += 1
                    await session.commit()

                    total = int(body.get("totalResults") or 0)
                    offset += NVD_PAGE
                    if offset >= total or not items:
                        break
                # Every page of this window is in. Anything that fails
                # from here resumes at its end, not at the epoch.
                resume_from = w_end

        st.cursor = now.isoformat()
        st.last_success_at = now
        st.error = None
        st.running = False
        st.records = await _count_cves(session)
        await session.commit()
        log.info("nvd: %d record(s) written", written)
        return {"source": "nvd", "ok": True, "written": written}
    except Exception as e:                       # noqa: BLE001
        await session.rollback()
        st = await _state(session, "nvd")
        st.running = False
        st.error = _why(e)
        # Keep the ground already covered. The rows committed before the
        # failure are in the table whatever happens here; parking the
        # cursor is what stops the next run fetching them all again, and
        # re-counting is what stops `records` reporting a number the
        # table stopped matching several thousand rows ago.
        try:
            if (resume_from is not None and windows
                    and resume_from > windows[0][0]):
                st.cursor = resume_from.isoformat()
            st.records = await _count_cves(session)
        except Exception:                        # noqa: BLE001
            # Best effort. The error above is the thing worth reporting.
            pass
        await session.commit()
        log.warning("nvd sync failed: %s", e)
        return {"source": "nvd", "ok": False, "error": st.error,
                "written": written,
                "resume_from": st.cursor}


# -------------------------------------------------------------- status
async def status(session: AsyncSession) -> dict:
    """How current each feed is, and how much it holds.

    Returned beside every match, because "no known exploits" means one
    thing from a feed synced this morning and something else entirely
    from one that has never run.
    """
    out: dict = {"feeds": {}, "usable": True, "warnings": []}
    now = datetime.now(UTC)
    for source in ("exploitdb", "nvd", "kev", "epss", NUCLEI_SOURCE):
        st = await session.get(FeedState, source)
        if st is None or st.last_success_at is None:
            out["feeds"][source] = {"synced": None, "records": 0,
                                    "error": st.error if st else None}
            # `usable` is about whether a CVE lookup can answer at
            # all, which is NVD and Exploit-DB. KEV and EPSS only
            # affect ORDERING: without them a findings list is sorted
            # less well, not wrongly, and blocking the whole feature
            # on them would be the wrong trade.
            if source in ("exploitdb", "nvd"):
                out["usable"] = False
            out["warnings"].append(
                f"{source} has never synced — a result from it means "
                f"'nothing is recorded here', not 'nothing exists'"
                if source in ("exploitdb", "nvd") else
                f"{source} has never synced, so a version-match "
                f"confirmation cannot tell a CVE with no nuclei template "
                f"from one with a template, and is queued for both"
                if source == NUCLEI_SOURCE else
                f"{source} has never synced, so findings are ordered by "
                f"severity alone — nothing is marked as being exploited "
                f"in the wild, which is not the same as nothing being "
                f"exploited")
            continue
        age = now - st.last_success_at
        out["feeds"][source] = {
            "synced": st.last_success_at.isoformat(),
            "age_hours": round(age.total_seconds() / 3600, 1),
            "records": st.records, "error": st.error,
            "running": st.running,
        }
        if age > timedelta(days=2):
            out["warnings"].append(
                f"{source} last synced {age.days} day(s) ago"
                + (f"; last attempt failed: {st.error}" if st.error else ""))
    return out


#: How a findings list should be ordered, worst-first.
#:
#: CVSS alone puts "a 9.8 nobody has ever used" above "a 7.5 being
#: exploited this week", which is the wrong way round for somebody
#: deciding what to fix on a Tuesday. The order is:
#:
#:   1. on CISA's KEV list      somebody has been SEEN using it
#:   2. EPSS, descending        how likely it is to be used next
#:   3. CVSS, descending        how bad it would be if it were
#:
#: KEV first and binary, because "observed in the wild" is a
#: different kind of claim from "probably will be" and should not be
#: averaged with it. EPSS before CVSS because likelihood is the thing
#: CVSS cannot express at all.
#:
#: A CVE with no EPSS sorts as though it were 0 rather than being
#: dropped: an unscored CVE is unscored, not harmless.
def triage_order(rows: list) -> list:
    """Sort CVE-ish rows worst-first. Pure, so it is testable.

    Takes anything with `.kev`, `.epss` and `.cvss_score`, or the
    mapping equivalent -- the findings list and the agent's lead tool
    hold different shapes and should not need two orderings.
    """
    def key(r):
        get = (r.get if isinstance(r, dict) else lambda k: getattr(r, k, None))
        return (0 if get("kev") else 1,
                -(get("epss") or 0.0),
                -(get("cvss_score") or 0.0))
    return sorted(rows, key=key)


# ------------------------------------------------------------ matching
#: Words that appear in half of all product strings and match nothing
#: useful. Without this, "Apache httpd" against the CVE index returns
#: every CVE that mentions a server.
_NOISE = {"server", "http", "https", "httpd", "service", "daemon", "software",
          "application", "web", "ssl", "tls", "open", "source", "the", "and"}


def product_terms(product: str | None, name: str | None = None,
                  banner: str | None = None) -> list[str]:
    """The words worth searching a CVE index for, strongest first.

    `product` is what `nmap -sV` identified and is the only one of the
    three that is reliably a product name. `name` is nmap's guess at the
    service and `banner` is whatever the port said about itself; both
    are used, and both are noisier.
    """
    words: list[str] = []
    for src in (product, name, banner):
        for w in re.split(r"[^A-Za-z0-9.+_-]+", (src or "").lower()):
            w = w.strip("-_.")
            if len(w) < 3 or w in _NOISE or w.replace(".", "").isdigit():
                continue
            if w not in words:
                words.append(w)
    return words[:6]


def version_matches(cpe: str, version: str | None) -> bool:
    """Does this CPE cover that version?

    Exact segment comparison only. CPE version ranges live in sibling
    fields this does not store, so a wildcard CPE is treated as "covers
    everything", which over-matches rather than under-matches — the
    right way round for something producing leads a person will check.
    """
    return match_kind(cpe, version) is not None


def _name_tokens(s: str) -> list[str]:
    """`font_awesome`, `Font-Awesome`, `font awesome` -> [font, awesome]."""
    return [t for t in re.split(r"[^a-z0-9]+", (s or "").lower()) if t]


def cpe_names_term(cpe: str, term: str) -> bool:
    """Does this CPE's vendor or product actually NAME the searched term?

    `leads_for_service` finds its candidates with `products LIKE
    '%term%'`, which is a substring test over a "vendor product | ..."
    index -- fast, and only a first pass. Taken as the answer it is a
    collision engine: the term `all` (an asset served as `all.css`) is
    inside `firewall`, `install`, `small`, and an "exact" version match
    was then decided against EVERY CPE on the CVE, whichever product it
    named. That is how a Font Awesome 5.3.1 stylesheet came to carry
    nineteen Cisco CVEs that name some Cisco release 5.3.1 (#472): the
    version agreed, and nothing ever asked whether the product did.

    So the second pass asks. The term must be a whole word run of the
    CPE's vendor or product (`jquery` in `jquery_ui`, `apache` as a
    vendor), or the same name spelled without separators (`fontawesome`
    is `font_awesome`). A substring inside another word is not a match.
    """
    bits = cpe.split(":")
    if len(bits) < 6:
        return False
    want = _name_tokens(term)
    if not want:
        return False
    joined = "".join(want)
    n = len(want)
    for field in (bits[3], bits[4]):
        have = _name_tokens(field)
        if not have:
            continue
        if "".join(have) == joined:
            return True
        if any(have[i:i + n] == want for i in range(len(have) - n + 1)):
            return True
    return False


def version_candidates(version: str | None) -> list[str]:
    """The forms of a version worth comparing a CPE against.

    A banner and a CPE do not spell the same release the same way.
    OpenSSH reports `8.2p1`, and NVD records
    `cpe:2.3:a:openbsd:openssh:8.2:p1:*` — the patch level lives in the
    CPE's *update* segment, which is a different field. Comparing the
    banner string to the version segment therefore never matches, and
    every OpenSSH lookup silently returned product-level hits only.

    Also trims a packager's suffix: Debian and Ubuntu ship
    `1.18.0-6ubuntu14`, and nobody files a CVE against that.

    Scanned rather than matched with a regular expression, deliberately.
    This runs on a version string taken from a service banner, which is
    whatever a remote host chose to send us — `[a-z]+\\d*$` against a
    few hundred kilobytes of 'a' is quadratic, and the host on the other
    end picks the input. Backward scans are linear and cannot be made
    to behave badly.
    """
    v = (version or "").strip()
    if not v:
        return []
    # A version is short. Anything longer came from a banner that is not
    # really a version, and bounding it keeps the LIKE built from it
    # bounded too.
    v = v[:64]
    out = [v]

    def add(candidate: str) -> None:
        candidate = candidate.strip(".-_")
        if candidate and candidate not in out:
            out.append(candidate)

    # 1.18.0-6ubuntu14 -> 1.18.0
    cuts = [i for i in (v.find(c) for c in "-+~") if i > 0]
    if cuts:
        add(v[:min(cuts)])

    # A trailing letter run, with optional digits after it:
    # 8.2p1 -> 8.2, and 1.0.2k -> 1.0.2.
    end = len(v)
    while end > 0 and v[end - 1].isdigit():
        end -= 1
    start = end
    while start > 0 and v[start - 1].isalpha():
        start -= 1
    if start < end:                     # there was a letter run
        add(v[:start])
    return out


def match_kind(cpe: str, version: str | None) -> str | None:
    """How a CPE matched: `exact`, `any-version`, or None for no match.

    Split out from `version_matches` because the two carry very
    different weight. A wildcard CPE matches 2.4.49 and every other
    release alike, so reporting it as "version matched" would dress a
    product-level hit up as a version-level one.
    """
    bits = cpe.split(":")
    if len(bits) < 6:
        return None
    cpe_ver = bits[5]
    if cpe_ver in ("*", "-", ""):
        return "any-version"
    if not version:
        return None
    return "exact" if cpe_ver in version_candidates(version) else None


#: One sweep's worth of answers, keyed by what was asked.
#:
#: The same question arrives again and again: an estate runs the same
#: nginx on four hundred hosts, and a lockfile sweep asks about `lodash
#: 4.17.21` once per lockfile that pins it. `suspected_cves` already
#: deduplicates per (product, version); the asset and lockfile sweeps
#: did not, and between them drove 460,446 calls.
#:
#: Bounded and cleared by `reset_lead_cache`, which the sweeps call
#: when they start. NOT a long-lived cache: the CVE corpus is synced
#: daily and an answer kept across syncs would quietly stop reflecting
#: it. This exists to stop one sweep asking one question a thousand
#: times, not to remember anything between them.
_LEAD_CACHE: dict[tuple, dict] = {}
_LEAD_CACHE_MAX = 4096


def reset_lead_cache() -> None:
    """Forget the per-sweep answers. Called when a sweep begins."""
    _LEAD_CACHE.clear()


async def leads_for_service(session: AsyncSession, product: str | None,
                            version: str | None, name: str | None = None,
                            banner: str | None = None,
                            limit: int = 25) -> dict:
    """Public exploits and CVEs that might apply to one service.

    **These are leads.** Version matching against CPE strings is
    approximate, a banner is frequently wrong, and a patched system
    reports the same version as an unpatched one. Nothing here has been
    confirmed against the host — confirming it is the engagement.
    """
    # Normalised once, here. `version` of "   " is truthy, so a guard
    # written as `if version:` runs the version-specific branch and then
    # builds an or_() out of an empty candidate list — a deprecation
    # today and an error in a later SQLAlchemy. Asking the candidate
    # list whether there is a version to match on cannot drift from
    # what the matching actually uses.
    versions = version_candidates(version)

    key = (product, version, name, banner, limit)
    hit = _LEAD_CACHE.get(key)
    if hit is not None:
        return hit

    terms = product_terms(product, name, banner)
    if not terms:
        return {"terms": [], "exploits": [], "cves": [],
                "note": "nothing identifiable about this service to search on "
                        "— a -sV pass would give it a product and version"}

    cves: list[dict] = []
    seen_cve: set[str] = set()
    for term in terms:
        rows: list[CveRecord] = []
        # The products index is "vendor product" with `_` turned into a
        # space, so `font-awesome` read off a path would never LIKE
        # `font awesome`. Asking for the spaced spelling too keeps the
        # prefilter in step with `cpe_names_term`, which accepts both.
        # (A name run together -- `fontawesome` against a CPE that only
        # says `font_awesome` -- cannot be found this way without an
        # index over the de-spaced column; most libraries' CPE vendor
        # is the joined name, which is what the LIKE then finds.)
        spaced = " ".join(_name_tokens(term))
        like = [CveRecord.products.like(f"%{term}%")]
        if spaced and spaced != term:
            like.append(CveRecord.products.like(f"%{spaced}%"))
        if versions:
            # Fetch the version-specific ones FIRST, and by name.
            #
            # Ordering the whole candidate set by score and taking the
            # top few looks reasonable and is quietly wrong: 507 Apache
            # CVEs score 9.8 or above, so the one CVE whose CPE actually
            # names 2.4.49 never entered the window, and sorting
            # afterwards cannot surface a row that was never fetched.
            # Asking the database for the version is the only way to be
            # sure the exact match is in the running at all.
            # Every spelling of the version, for the same reason
            # match_kind accepts more than one: searching only the
            # banner's own string misses the CPE that records it
            # differently, which is most of them.
            rows += (await session.execute(
                select(CveRecord)
                .where(CveRecord.products.is_not(None),
                       or_(*like),
                       or_(*[CveRecord.cpes.like(f"%:{v}:%")
                             for v in versions]))
                .order_by(CveRecord.cvss_score.desc().nullslast())
                .limit(limit * 2))).scalars().all()
        rows += (await session.execute(
            select(CveRecord)
            .where(CveRecord.products.is_not(None), or_(*like))
            .order_by(CveRecord.cvss_score.desc().nullslast())
            .limit(limit * 4))).scalars().all()
        for c in rows:
            if c.id in seen_cve:
                continue
            try:
                cpes = json.loads(c.cpes) if c.cpes else []
            except ValueError:
                cpes = []
            # Only the CPEs that name the product asked about count
            # (see `cpe_names_term`). A CVE that reached here through
            # a substring of some OTHER product's name is not a lead
            # about this one at any version, so it is dropped rather
            # than listed as "product only".
            if cpes:
                cpes = [x for x in cpes if cpe_names_term(x, term)]
                if not cpes:
                    continue
            kinds = {match_kind(x, version) for x in cpes} - {None}
            if version and cpes and not kinds:
                continue
            # A CVE NVD has not analysed yet carries no CPE list, so it
            # cannot be version-matched either way. It is kept rather
            # than dropped — dropping it would turn "not yet analysed"
            # into "does not apply" — and labelled so the reader can
            # tell which of the three a row is.
            if not version:
                match = "no version given"
            elif not cpes:
                match = "unknown — NVD has not published a CPE list for this CVE"
            elif "exact" in kinds:
                match = "exact — a CPE names this version"
            else:
                match = ("product only — the CPE covers every version, so this "
                         "is not evidence about the one you asked about")
            seen_cve.add(c.id)
            cves.append({"cve": c.id, "score": c.cvss_score,
                         "severity": c.severity,
                         "summary": (c.summary or "")[:300],
                         "matched_on": term,
                         "version_match": match,
                         # Tri-state, deliberately. False means CISA
                         # has not listed it; None means the KEV feed
                         # has never synced here, and a reader must
                         # not be shown those the same way.
                         "kev": c.kev,
                         "kev_added": (c.kev_added.date().isoformat()
                                       if c.kev_added else None),
                         "epss": c.epss,
                         "epss_percentile": c.epss_percentile})
            if len(cves) >= limit:
                break
        if len(cves) >= limit:
            break

    # Exact version matches first. Ordering by score alone buries the
    # one CVE that names this exact release under a dozen wildcard CPEs
    # that happen to score 9.8, which is the wrong thing to read first.
    #
    # Within that, KEV then EPSS then CVSS -- see `triage_order` for
    # why likelihood comes before severity. Version match still wins
    # over both: a CVE that names this exact release is evidence
    # about THIS host, and one being exploited elsewhere is not yet.
    _rank = {"exact": 0}
    cves.sort(key=lambda c: (
        _rank.get(str(c["version_match"]).split(" ")[0], 1),
        0 if c.get("kev") else 1,
        -(c.get("epss") or 0.0),
        -(c["score"] or 0)))

    # Exploits by CVE first — a cited CVE is a real link — then by
    # title, which is a guess.
    exploits: list[dict] = []
    seen_edb: set[int] = set()
    if seen_cve:
        for c in list(seen_cve)[:40]:
            for e in (await session.execute(
                    select(Exploit).where(Exploit.cves.like(f"%{c}%"))
                    .limit(10))).scalars():
                if e.id not in seen_edb:
                    seen_edb.add(e.id)
                    exploits.append({"edb_id": e.id, "title": e.title,
                                     "type": e.type, "platform": e.platform,
                                     "verified": e.verified, "via": c})
    for term in terms[:2]:
        for e in (await session.execute(
                select(Exploit).where(Exploit.title.ilike(f"%{term}%"))
                .limit(limit))).scalars():
            if e.id not in seen_edb and len(exploits) < limit * 2:
                seen_edb.add(e.id)
                exploits.append({"edb_id": e.id, "title": e.title,
                                 "type": e.type, "platform": e.platform,
                                 "verified": e.verified, "via": f"title~{term}"})

    def _n(prefix: str) -> int:
        return sum(1 for c in cves
                   if str(c.get("version_match", "")).startswith(prefix))

    unmatchable, loose, exact = _n("unknown"), _n("product only"), _n("exact")
    caveat = ("Leads, not findings. Version matching against CPE is "
              "approximate, a banner is often wrong, and a patched host "
              "reports the same version as an unpatched one. Confirming "
              "any of this against the target is the engagement.")
    if version and cves:
        caveat += (f" Of {len(cves)}: {exact} name this version exactly, "
                   f"{loose} match the product at any version, and "
                   f"{unmatchable} could not be matched because NVD has not "
                   "analysed them yet. Only the first group is evidence about "
                   "the version you asked about.")
    out = {
        "terms": terms,
        "cves": cves,
        "exploits": exploits,
        "caveat": caveat,
        "feeds": await status(session),
    }
    # Only the real answers are cached. The "nothing identifiable"
    # early return above is not: it costs one function call and
    # caching it would spend an entry per unidentifiable service.
    if len(_LEAD_CACHE) < _LEAD_CACHE_MAX:
        _LEAD_CACHE[key] = out
    return out


# ------------------------------------------- confirmation, not discovery
#
# Which CVEs are worth asking nuclei about on a given origin.
#
# The vulnerability run is already filtered -- `-severity
# critical,high -tags cve -etags authenticated` -- so this is not
# about taming an unfiltered scan. It is a different question:
# instead of asking every critical CVE template whether it applies,
# ask only the ones the local corpus has ALREADY matched to a
# service on that host.
#
# That turns nuclei from discovery into confirmation, and the two
# want different template sets:
#
#   discovery      every critical/high CVE template. Finds things the
#                  version banner never mentioned, and costs a full
#                  template run per URL.
#   confirmation   `-id CVE-…,CVE-…` for the suspected ones. Seconds
#                  rather than minutes, and every hit is evidence for
#                  a lead that already existed rather than a new
#                  claim to triage.
#
# Neither replaces the other, which is why this is a separate task
# kind rather than a change to the existing one: a CPE match needs a
# version to have been detected, and plenty of services do not give
# one.

#: Most CVE ids to put on one command line. nuclei takes `-id` as a
#: comma list and an argv has a length limit; past this the run is
#: not a confirmation of anything in particular anyway.
MAX_CONFIRM_IDS = 40


async def suspected_cves(session: AsyncSession, project_id: int,
                         origins: dict[str, list[str]],
                         limit: int = MAX_CONFIRM_IDS,
                         ) -> dict[str, list[str]]:
    """-> {origin: [CVE, …]} the corpus already links to that host.

    `origins` is {origin: hosts}, as `webtargets.discoverable` gives
    it. Read once per cycle so the planner stays pure data.

    Only services with BOTH a product and a version are asked about.
    Without a version a CPE match is product-wide, which is every CVE
    that vendor has ever had -- a confirmation run built from that
    would be the unfiltered scan this exists to avoid.
    """
    from .models import Service, Target

    if not origins:
        return {}
    # Flattened: `discoverable` gives every host serving an origin,
    # not one of them. It used to give one, chosen by whatever order
    # an unordered scan returned, so a host known only as the second
    # target on a shared origin was silently never confirmed.
    hosts = {h for hs in origins.values() for h in hs if h}
    if not hosts:
        return {}

    # `= ANY(:hosts)` with ONE array parameter, not `IN (...)` (#559).
    # `hosts` is every host serving a web origin -- the whole estate on a
    # large project -- and an expanding IN gives each one its own bind
    # parameter: past 32,767 hosts asyncpg refuses the statement outright
    # (the standing-orders cycle failed), and below that SQLAlchemy still
    # builds a bind name and value pair per host on the event loop every
    # cycle, an allocation burst big enough to set off a full GC on a large
    # heap. Production's stall watchdog caught `Worker._loop` inside
    # `_literal_execute_expanding_parameter` for 1.1 s. One array bind is
    # one parameter at any size; Postgres matches it exactly as it did the
    # list. `tests/loopblocktest.py` drives this past the limit.
    host_list = bindparam("suspect_hosts", sorted(hosts), type_=ARRAY(sa.Text))
    rows = (await session.execute(
        select(Target.host, Service.product, Service.version, Service.name)
        .join(Service, Service.target_id == Target.id)
        .where(in_project(project_id),
               Target.host == any_(host_list),
               Service.product.is_not(None),
               Service.version.is_not(None)))).all()

    # Per (product, version), not per service: an estate runs the same
    # nginx on four hundred hosts and the lookup is identical for all
    # of them.
    by_pair: dict[tuple, list[str]] = {}
    per_host: dict[str, set[str]] = {}
    for host, product, version, name in rows:
        key = (product, version, name)
        if key not in by_pair:
            leads = await leads_for_service(session, product, version, name,
                                            limit=limit)
            by_pair[key] = [c["cve"] for c in (leads.get("cves") or [])
                            # Only an exact CPE version match. "Product
                            # only" means the CPE covers every release,
                            # which is not evidence about this one and
                            # would put a confirmation run back where
                            # it started.
                            if str(c.get("version_match", "")).startswith(
                                "exact")]
        if by_pair[key]:
            per_host.setdefault(host, set()).update(by_pair[key])

    out: dict[str, list[str]] = {}
    for origin, served_by in origins.items():
        # The UNION over every host serving the origin, not one of
        # them. This read `origins` as {origin: host} and used the
        # value as a dict key -- which raises TypeError now that the
        # value is a list, for every input that reaches this loop.
        #
        # The union is also the right answer on the merits, which is
        # why the fix is not to pick one host back out. A confirmation
        # run is nuclei against the ORIGIN; whichever host answers on
        # the day could be the vulnerable one, so the CVEs worth
        # asking about are the ones suspected on any of them. Choosing
        # a single host is what the old code did by accident, and a
        # CVE present only on the second target was never confirmed.
        got: set[str] = set()
        for host in served_by:
            got |= per_host.get(host) or set()
        if got:
            # Sorted so the same estate produces the same command line
            # twice, which is what makes two runs comparable. Still
            # capped at `limit`: a union is wider than one host's list.
            out[origin] = sorted(got)[:limit]
    return out
