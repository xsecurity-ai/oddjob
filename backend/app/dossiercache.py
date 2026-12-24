"""Parse each Known Software dossier once, off the event loop (issue #540).

`GET /api/software` (the catalog) and `GET /api/software/deployments` both
list every visible dossier, and both used to run
`Dossier.model_validate_json(row.document)` on each one, on the event loop,
with no await in between. A dossier is a large document (deployments,
evidence, attempts, fingerprints, each up to 10,000 entries) and the `no_nul`
validator runs on every field of it, so a cold call on a real project held
the single uvicorn worker for seconds -- the stall watchdog caught one at
3.1 s. Each endpoint had its own short-TTL cache, keyed by project and
search string, so typing in the search box or switching project brought the
whole parse back, and the two endpoints paid it twice.

This module is the one place those lists get a dossier's contents from:

  * **Parse once.** What the two lists need from a dossier -- its catalog
    counts and its flattened deployment rows -- is derived once and kept,
    keyed by row id and stamped with `(revision, updated_at)`. Every write
    path moves `revision` (the optimistic-concurrency guard) and the ORM
    moves `updated_at`, so a stamp that still matches means the document is
    the one that was parsed. Both endpoints and every search string share
    it; a new search re-filters the kept rows and parses nothing.
  * **Parse in a worker thread** (`asyncio.to_thread`), not by ticking a
    `cooperate.Slicer` on the loop. A Slicer can only yield BETWEEN items,
    and one saturated dossier is a single ~0.7 s parse (see the note in
    `software.import_inventory`), so a Slicer cannot bound the hold below
    one whole parse. A thread can: pydantic calls back into Python for the
    `no_nul` validator on every field, so the interpreter's switch interval
    (5 ms) hands the GIL back to the loop all through a parse. The thread is
    measured not to hold the loop in `tests/dossiercachetest.py` -- but only
    one such thread at a time: several at once queue the loop behind each of
    them for the GIL (#565), hence `dossier_cpu` below. Only the
    raw `str` documents go in and only fresh plain dicts come out, so nothing
    the thread touches is shared with the loop; the database reads stay on
    the loop, as they must (an `AsyncSession` is not thread-safe).
  * **Fetch only what is missing.** The listing reads `(id, revision,
    updated_at)` -- not the documents -- and the documents are fetched only
    for rows whose stamp is new, in batches, so a warm read moves no
    document bytes out of Postgres at all.
  * **Bounded.** Entries for rows that no longer exist are dropped whenever
    a batch is parsed, and at most `CACHE_MAX` entries are held, least
    recently read evicted first. What is kept is the summary, not the
    parsed `Dossier`: the evidence bodies, attempt notes and fingerprints
    that make a dossier large are never held.

Every parse and dump here goes through `software.dossier_cpu`, which runs it
in a worker thread ONE AT A TIME across the whole app (#565): a thread moves
the work off the loop but not off the GIL, and several dossier parses at
once starve the loop thread of it.

Single-worker uvicorn, one event loop: a plain dict is coherent, and two
concurrent cold calls at worst parse the same documents twice, which is what
every call did before.
"""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import KnownSoftware
from .software import (
    Dossier,
    current_interpretation,
    deployment_summary,
    dossier_cpu,
    url_host_port,
)

#: The most dossiers whose summaries are kept. A summary is a few hundred
#: bytes plus one small dict per deployment, so this is generous; it exists
#: so a site with many projects cannot grow the cache without limit.
CACHE_MAX = 5000
#: Documents fetched and parsed per worker-thread call. Bounds how many raw
#: documents are in memory at once on a cold read of a large project.
BATCH = 100

#: How many dossiers have been parsed through here -- for the tests, which
#: assert that a warm read parses none and an edit parses exactly one.
parses = 0


@dataclass(frozen=True, slots=True)
class Summary:
    """What the catalog and deployment lists read from one dossier.

    Treated as immutable: callers build fresh response dicts from it and
    never hand these dicts out themselves.
    """
    #: `(revision, updated_at)` of the document this was derived from.
    stamp: tuple[int, datetime]
    #: The catalog row's dossier-derived fields, in response order (the
    #: router adds `id` and `project_code` before and `updated_at` after).
    catalog: dict
    #: One `(casefolded "name endpoint", row)` per deployment, in dossier
    #: order. The row lacks only `project_code`, which the router appends.
    deployments: tuple[tuple[str, dict], ...]
    #: What the exposure ranking reads (#545), one `Placed` per deployment in
    #: dossier order, so a ranking rebuild parses nothing that is kept.
    placed: tuple[Placed, ...] = ()


@dataclass(frozen=True, slots=True)
class Placed:
    """One deployment as `softwareexposure._collect` uses it: where it is
    (`url_host_port`, also computed in the thread) and the researcher's
    established version, if the current interpretation gives one."""
    deployment_id: str
    endpoint: str
    host: str
    port: int | None
    #: "exact" / "family" when an interpretation establishes a version, else None.
    established: str | None
    version: str | None
    assessed_at: datetime


_cache: OrderedDict[int, Summary] = OrderedDict()


def forget() -> None:
    """Drop every kept summary (tests; never needed for correctness)."""
    _cache.clear()


def summarize(row_id: int, revision: int, updated_at: datetime, document: str) -> Summary:
    """Parse one document and derive its two list views. Pure CPU, no I/O:
    runs in the worker thread. Exactly what the two endpoints computed
    inline before, field for field and in the same order."""
    doc = Dossier.model_validate_json(document)
    versions = []
    rows = []
    placed = []
    for deployment in doc.deployments:
        host, port = url_host_port(deployment.endpoint)
        interp = current_interpretation(deployment.intelligence)
        known = interp is not None and interp.knowledge.kind in ("exact", "family")
        placed.append(Placed(
            deployment_id=deployment.id, endpoint=deployment.endpoint, host=host, port=port,
            established=interp.knowledge.kind if known else None,
            version=interp.knowledge.values[0] if known else None,
            assessed_at=deployment.assessed_at))
        summary = deployment_summary(deployment)
        version, confidence = summary["version"], summary["confidence"]
        # A banner's version is not an assessment, but "Not established" alone
        # reads as nothing being known.
        reported = summary["reported_version"]
        if version == "Not established" and reported not in ("", "Unknown"):
            version = f"Not established (reported {reported})"
        versions.append(f"{version} ({confidence}% estimate)"
                        if confidence is not None else version)
        rows.append(((doc.name + " " + deployment.endpoint).casefold(), {
            "id": f"{row_id}:{deployment.id}", "software": doc.name,
            "software_id": row_id, "deployment_id": deployment.id,
            **summary, "target": deployment.endpoint}))
    catalog = {"name": doc.name, "vendor": doc.vendor,
               "deployments": len(doc.deployments), "evidence": len(doc.evidence),
               "documented": sum(d.documentation.status == "documented"
                                 for d in doc.deployments),
               "attempts": len(doc.attempts), "fingerprints": len(doc.fingerprints),
               "version_assessments": "; ".join(dict.fromkeys(versions)),
               "research_question": doc.research_question, "sample": doc.sample}
    return Summary(stamp=(revision, updated_at), catalog=catalog, deployments=tuple(rows),
                   placed=tuple(placed))


async def summaries(session: AsyncSession,
                    listed: list[tuple[int, int, datetime]]) -> dict[int, Summary]:
    """-> {id: Summary} for every `(id, revision, updated_at)` listed.

    Kept summaries whose stamp still matches are reused; the rest are
    fetched and parsed in a worker thread, a batch at a time.
    """
    global parses
    out: dict[int, Summary] = {}
    missing: list[int] = []
    for rid, rev, upd in listed:
        hit = _cache.get(rid)
        if hit is not None and hit.stamp == (rev, upd):
            _cache.move_to_end(rid)
            out[rid] = hit
        else:
            missing.append(rid)
    if not missing:
        return out
    for i in range(0, len(missing), BATCH):
        chunk = missing[i:i + BATCH]
        # Each document is read WITH its own stamp, so what is kept is
        # always labelled with the revision it was parsed from -- even if a
        # write landed between the listing and this read.
        docs = (await session.execute(select(
            KnownSoftware.id, KnownSoftware.revision, KnownSoftware.updated_at,
            KnownSoftware.document).where(KnownSoftware.id.in_(chunk)))).all()
        # One dossier per worker-thread call, not the whole batch: the permit
        # `dossier_cpu` takes is app-wide, and a batch of saturated dossiers
        # would hold it for many seconds against every other dossier read
        # and write. Per dossier, a waiting request gets in between.
        for rid, rev, upd, document in docs:
            summary = await dossier_cpu(summarize, rid, rev, upd, document)
            parses += 1
            _cache[rid] = summary
            _cache.move_to_end(rid)
            out[rid] = summary
    # Something changed, so this is the moment to prune: drop rows that no
    # longer exist (deleted dossiers, deleted projects), then the least
    # recently read past the cap. Ids only -- a small integer column.
    present = set((await session.execute(select(KnownSoftware.id))).scalars())
    for rid in [r for r in _cache if r not in present]:
        del _cache[rid]
    while len(_cache) > CACHE_MAX:
        _cache.popitem(last=False)
    return out


async def parse_documents(documents: list[str]) -> list[Dossier]:
    """Full `Dossier` objects for callers that need more than the summary
    (the exposure ranking), parsed in a worker thread for the same reason
    as above. Not kept: a whole parsed dossier is the large thing this
    module exists not to hold. Not counted in `parses`, which is about
    the kept summaries."""
    return [await dossier_cpu(Dossier.model_validate_json, d) for d in documents]


async def parse_document(document: str) -> Dossier:
    """One full `Dossier`, parsed in a worker thread.

    For the single-dossier routes (read, Intel, artifact, handoff, every
    write's re-read). One saturated dossier is itself a multi-second parse
    -- production caught a 7 s stall inside the `RowIntelligence.links`
    validator from a request handler -- so even reading ONE on the loop is
    a stall. Returns a fresh object the caller owns and may mutate."""
    return await dossier_cpu(Dossier.model_validate_json, document)


async def dump(doc: Dossier) -> str:
    """`doc.model_dump_json()` in a worker thread, for the same reason."""
    return await dossier_cpu(doc.model_dump_json)
