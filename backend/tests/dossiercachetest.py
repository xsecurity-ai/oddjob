"""The software lists parse each dossier once, off the event loop (#540).

`GET /api/software` and `GET /api/software/deployments` used to run
`Dossier.model_validate_json` over every visible dossier on the event loop on
each cache miss -- the stall watchdog caught a 3.1 s freeze -- and each
endpoint, project and search string paid for the parse separately. Both now
read per-dossier summaries from `app.dossiercache`, parsed in a worker thread
and kept by `(id, revision, updated_at)`. This suite asserts:

  parity     both endpoints answer exactly what the old inline implementation
             (kept below as `old_*`) answers: every project, several search
             strings, paging;
  no stall   with a few hundred large synthetic dossiers, a cold call never
             holds the loop past MAX_BLOCK_S, measured by a 10 ms lag ticker
             beside it (the old implementation is measured the same way, for
             the record);
  parse once a second endpoint, another search, another project parse
             nothing; an edited dossier is seen on the next read and is the
             ONLY one re-parsed; a deleted one is dropped from the cache; the
             size cap holds.

Runs on the suite's own Postgres (`_pg.emptied_engine`), with synthetic ACME /
FALCON data. `DOSSIERCACHE_N` scales the dossier count for a measurement.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from _pg import emptied_engine  # noqa: E402
from fastapi import HTTPException  # noqa: E402
from sqlalchemy import select, text, update  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker  # noqa: E402

from app import dossiercache as dc  # noqa: E402
from app import software as sw  # noqa: E402
from app.models import KnownSoftware, Project, ProjectACL, User, utcnow  # noqa: E402
from app.routers import software as rs  # noqa: E402
from app.security import visible_project_ids  # noqa: E402

ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label} {extra}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


N = int(os.environ.get("DOSSIERCACHE_N", "300"))
DEPLOYMENTS, EVIDENCE, ATTEMPTS = 40, 800, 60
MAX_BLOCK_S = 0.1
BIG_DEPLOYMENTS = 3000
ACME, FALCON = 1, 2


def dossier(i: int) -> sw.Dossier:
    """A large, valid dossier: what makes a real one slow to parse is the
    number of fields, every one of which runs the `no_nul` validator."""
    ev = [sw.Evidence(id=f"EV-{k}", title=f"Observation {k}", kind="observation",
                      source="httpx", detail=f"Banner seen on h{k}.acme.example " * 4)
          for k in range(EVIDENCE)]
    deps = [sw.Deployment(
        id=f"D-{k}", endpoint=f"h{(i * 7 + k) % 500}.acme.example:{443 + k % 3}",
        version=f"2.{k % 5}", confidence=(None if k % 3 else 40 + k % 50),
        assessed_by="ACME researcher" if k % 4 == 0 else "",
        evidence_ids=[f"EV-{k}", f"EV-{k + 1}"],
        documentation=sw.Documentation(status="documented") if k % 6 == 0
        else sw.Documentation())
        for k in range(DEPLOYMENTS)]
    att = [sw.Attempt(id=f"A-{k}", method="Version probe", outcome="inconclusive",
                      result="No version string in the response", evidence_ids=[f"EV-{k}"])
           for k in range(ATTEMPTS)]
    return sw.Dossier(name=f"Product {i:04d}", vendor=f"Vendor {i % 17}",
                      research_question="Which release is deployed?", sample=i % 9 == 0,
                      evidence=ev, deployments=deps, attempts=att,
                      fingerprints=[sw.Fingerprint(id="F-1", name="Family signature")])


async def build(mk):
    async with mk() as s:
        await s.execute(text(
            "INSERT INTO projects (id, name, code, status, slack_delivery,"
            " created_at, updated_at) VALUES"
            " (1, 'ACME', 'ACME', 'active', 'off', now(), now()),"
            " (2, 'FALCON', 'FALCON', 'active', 'off', now(), now())"))
        await s.execute(text("SELECT setval(pg_get_serial_sequence('projects', 'id'), 2)"))
        both = User(username="both")
        acme_only = User(username="acmeonly")
        s.add_all([both, acme_only])
        await s.flush()
        s.add_all([ProjectACL(project_id=ACME, user_id=both.id, role="readonly"),
                   ProjectACL(project_id=FALCON, user_id=both.id, role="readonly"),
                   ProjectACL(project_id=ACME, user_id=acme_only.id, role="readonly")])
        for i in range(N):
            d = dossier(i)
            s.add(KnownSoftware(project_id=ACME if i % 5 else FALCON, name=d.name,
                                name_key=sw.name_key(d.name), document=d.model_dump_json()))
        await s.commit()
        return (SimpleNamespace(id=both.id, groups=[]),
                SimpleNamespace(id=acme_only.id, groups=[]))


# ---- the implementation before #540, verbatim but for the row source ----

async def old_rows(s, user, project):
    vis = await visible_project_ids(s, user)
    stmt = select(KnownSoftware, Project.code).join(Project)
    if vis is not None:
        stmt = stmt.where(KnownSoftware.project_id.in_(vis))
    if project:
        pr = (await s.execute(select(Project).where(
            Project.code == project.upper()))).scalar_one_or_none()
        if not pr or (vis is not None and pr.id not in vis):
            raise HTTPException(404, "project not found")
        stmt = stmt.where(KnownSoftware.project_id == pr.id)
    return await s.execute(stmt.order_by(KnownSoftware.name, KnownSoftware.id))


async def old_catalog(s, user, project):
    items = []
    for row, code in await old_rows(s, user, project):
        doc = sw.Dossier.model_validate_json(row.document)
        versions = []
        for deployment in doc.deployments:
            summary = sw.deployment_summary(deployment)
            version, confidence = summary["version"], summary["confidence"]
            reported = summary["reported_version"]
            if version == "Not established" and reported not in ("", "Unknown"):
                version = f"Not established (reported {reported})"
            versions.append(f"{version} ({confidence}% estimate)"
                            if confidence is not None else version)
        items.append({"id": row.id, "project_code": code, "name": doc.name, "vendor": doc.vendor,
                      "deployments": len(doc.deployments), "evidence": len(doc.evidence),
                      "documented": sum(d.documentation.status == "documented"
                                        for d in doc.deployments),
                      "attempts": len(doc.attempts), "fingerprints": len(doc.fingerprints),
                      "version_assessments": "; ".join(dict.fromkeys(versions)),
                      "research_question": doc.research_question,
                      "sample": doc.sample, "updated_at": row.updated_at})
    return {"items": items, "total": len(items)}


async def old_deployments(s, user, project, search, limit, offset):
    items = []
    for row, code in await old_rows(s, user, project):
        doc = sw.Dossier.model_validate_json(row.document)
        for deployment in doc.deployments:
            label = (doc.name + " " + deployment.endpoint).casefold()
            if search and search.casefold() not in label:
                continue
            items.append({"id": f"{row.id}:{deployment.id}", "software": doc.name,
                          "software_id": row.id, "deployment_id": deployment.id,
                          **sw.deployment_summary(deployment),
                          "target": deployment.endpoint,
                          "project_code": code})
    return page(items, limit, offset)


def page(items, limit, offset):
    page = items[offset:offset + limit]
    return {"items": page, "total": len(items), "returned": len(page),
            "next_offset": offset + len(page) if offset + len(page) < len(items) else None}


# ---- the new endpoints, called as FastAPI would ----

async def new_catalog(mk, user, project):
    async with mk() as s:
        return await rs.list_software(project=project, user=user, session=s)


async def new_deployments(mk, user, project, search="", limit=10000, offset=0):
    async with mk() as s:
        return await rs.list_deployments(project=project, search=search, limit=limit,
                                         offset=offset, user=user, session=s)


def cold():
    """Forget every cache, as after a restart."""
    rs.invalidate_deployments()
    dc.forget()


class Lag:
    """The longest single stretch the loop could not run a 10 ms timer."""

    def __init__(self):
        self.max = 0.0

    async def run(self):
        loop = asyncio.get_running_loop()
        while True:
            t = loop.time()
            await asyncio.sleep(0.01)
            self.max = max(self.max, loop.time() - t - 0.01)


async def measured(make):
    """-> (result, max loop hold s, wall s), with a lag ticker beside it."""
    lag = Lag()
    ticker = asyncio.get_running_loop().create_task(lag.run())
    await asyncio.sleep(0.02)
    t = time.perf_counter()
    try:
        out = await make()
    finally:
        wall = time.perf_counter() - t
        await asyncio.sleep(0.02)
        ticker.cancel()
    return out, lag.max, wall


async def parity_section(mk, both, acme_only):
    print("--- parity: the new lists answer what the old ones did ---")
    bad = []
    n = 0
    for user in (both, acme_only):
        for project in (None, "ACME", "acme", "FALCON"):
            async with mk() as s:
                try:
                    old = await old_catalog(s, user, project)
                except HTTPException as e:
                    old = e.status_code
            cold()
            try:
                new = await new_catalog(mk, user, project)
            except HTTPException as e:
                new = e.status_code
            n += 1
            if old != new:
                bad.append(("catalog", user.id, project))
            for search in ("", "PRODUCT 01", "h7.acme", ":445", "nothing"):
                # The old list is built once per search and paged the way the
                # old endpoint paged it: the build is the slow, verbatim part.
                async with mk() as s:
                    try:
                        whole = await old_deployments(s, user, project, search, 10**9, 0)
                    except HTTPException as e:
                        whole = e.status_code
                for limit, offset in ((10000, 0), (25, 0), (25, 50), (7, 10_000)):
                    old = whole if isinstance(whole, int) else page(whole["items"], limit, offset)
                    try:
                        new = await new_deployments(mk, user, project, search, limit, offset)
                    except HTTPException as e:
                        new = e.status_code
                    n += 1
                    if old != new:
                        bad.append(("deployments", user.id, project, search, limit, offset))
    check(f"{n} catalog/deployment requests: identical to the old implementation",
          not bad, bad[:3])
    full = await new_deployments(mk, both, None)
    check("...over a non-trivial list (both projects, every deployment)",
          full["total"] == N * DEPLOYMENTS and len({i["project_code"] for i in full["items"]}) == 2,
          f"{full['total']} deployments")
    check("an invisible project is still a 404",
          await _status(new_deployments(mk, acme_only, "FALCON")) == 404
          and await _status(new_catalog(mk, acme_only, "FALCON")) == 404)


async def _status(coro):
    try:
        await coro
    except HTTPException as e:
        return e.status_code
    return 200


async def stall_section(mk, both):
    print("--- no stall: a cold call never holds the loop ---")

    async def old():
        async with mk() as s:
            return await old_deployments(s, both, None, "", 10000, 0)
    _, old_hold, old_wall = await measured(old)
    print(f"  INFO  old implementation, {N} dossiers cold:"
          f" {old_wall * 1000:.0f} ms, max loop hold {old_hold * 1000:.0f} ms")

    cold()
    before = dc.parses
    out, hold, wall = await measured(lambda: new_deployments(mk, both, None))
    check(f"cold deployments call: no stretch holds the loop past {MAX_BLOCK_S * 1000:.0f} ms",
          hold < MAX_BLOCK_S, f"max hold {hold * 1000:.0f} ms, wall {wall * 1000:.0f} ms")
    check("...and it parsed every dossier once", dc.parses - before == N,
          f"{dc.parses - before} parses")

    before = dc.parses
    rs.invalidate_deployments()  # the TTL cache gone; the parse cache kept
    _, hold2, wall2 = await measured(lambda: new_catalog(mk, both, None))
    check("the catalog after it parses nothing", dc.parses == before, f"{wall2 * 1000:.0f} ms")
    _, hold3, wall3 = await measured(lambda: new_deployments(mk, both, None, "product 01"))
    check("...nor does a new search string", dc.parses == before,
          f"{wall3 * 1000:.0f} ms, max hold {hold3 * 1000:.0f} ms")
    await new_deployments(mk, both, "FALCON", "acme")
    await new_catalog(mk, both, "ACME")
    check("...nor another project", dc.parses == before)
    print(f"  INFO  new implementation, {N} dossiers: cold {wall * 1000:.0f} ms"
          f" (max hold {hold * 1000:.0f} ms); warm parse cache, TTL cache cleared:"
          f" catalog {wall2 * 1000:.0f} ms, new search {wall3 * 1000:.0f} ms"
          f" (max hold {max(hold2, hold3) * 1000:.0f} ms)")
    check("a warm rebuild is far cheaper than the cold one", wall3 < wall / 3,
          f"{wall3 * 1000:.0f} vs {wall * 1000:.0f} ms")


async def edit_section(mk, both):
    print("--- edits: seen on the next read, only the edited one re-parsed ---")
    await new_deployments(mk, both, None)  # everything kept
    async with mk() as s:
        row = (await s.scalars(select(KnownSoftware).order_by(KnownSoftware.id).limit(1))).one()
        d = sw.Dossier.model_validate_json(row.document)
        d.deployments.append(sw.Deployment(id="D-new", endpoint="edited.acme.example:8443"))
        d.vendor = "Edited Vendor"
        await s.execute(update(KnownSoftware).where(KnownSoftware.id == row.id).values(
            document=d.model_dump_json(), revision=row.revision + 1, updated_at=utcnow()))
        await s.commit()
        edited = row.id
    rs.invalidate_deployments()  # what every software write path does
    before = dc.parses
    out = await new_deployments(mk, both, None, "edited.acme")
    check("the edited dossier's new deployment is on the next read",
          [i["id"] for i in out["items"]] == [f"{edited}:D-new"])
    check("...and only that one dossier was re-parsed", dc.parses - before == 1,
          f"{dc.parses - before} parses")
    cat = await new_catalog(mk, both, None)
    check("the catalog shows the edit too, with no further parse",
          dc.parses - before == 1 and any(
              i["id"] == edited and i["vendor"] == "Edited Vendor"
              and i["deployments"] == DEPLOYMENTS + 1 for i in cat["items"]))
    async with mk() as s:
        old = await old_catalog(s, both, None)
    check("...and still matches the old implementation after the edit", old == cat)

    # Revision moved alone (a writer that did not touch updated_at): still seen.
    async with mk() as s:
        await s.execute(text("UPDATE known_software SET revision = revision + 1,"
                             " document = :d WHERE id = :i"),
                        {"d": sw.Dossier(name="Renamed In Place").model_dump_json(),
                         "i": edited})
        await s.commit()
    rs.invalidate_deployments()
    cat = await new_catalog(mk, both, None)
    check("a revision bump without updated_at is a miss",
          any(i["id"] == edited and i["name"] == "Renamed In Place" for i in cat["items"]))

    async with mk() as s:
        await s.execute(text("DELETE FROM known_software WHERE id = :i"), {"i": edited})
        await s.commit()
        other = (await s.scalars(select(KnownSoftware.id).order_by(KnownSoftware.id)
                                 .limit(1))).one()
        await s.execute(update(KnownSoftware).where(KnownSoftware.id == other).values(
            revision=KnownSoftware.revision + 1))
        await s.commit()
    rs.invalidate_deployments()
    await new_catalog(mk, both, None)
    check("a deleted dossier is dropped from the parse cache", edited not in dc._cache)

    cap = dc.CACHE_MAX
    dc.CACHE_MAX = 10
    cold()
    out = await new_catalog(mk, both, None)
    check("at most CACHE_MAX summaries are kept", len(dc._cache) <= 10, f"{len(dc._cache)}")
    async with mk() as s:
        old = await old_catalog(s, both, None)
    check("...and the answer is complete regardless", out == old and out["total"] == N - 1)
    dc.CACHE_MAX = cap


async def single_section(mk, both):
    print("--- one huge dossier: the single-dossier routes do not stall either ---")
    big = sw.Dossier(
        name="Huge Product", vendor="ACME",
        evidence=[sw.Evidence(id=f"EV-{k}", title=f"Observation {k}",
                              detail="Banner seen on h1.acme.example " * 4)
                  for k in range(sw._OBSERVATION_LIST_CAP)],
        deployments=[sw.Deployment(id=f"D-{k}", endpoint=f"h{k}.acme.example:443",
                                   evidence_ids=[f"EV-{k}"])
                     for k in range(BIG_DEPLOYMENTS)])
    async with mk() as s:
        row = KnownSoftware(project_id=ACME, name=big.name, name_key=sw.name_key(big.name),
                            document=big.model_dump_json())
        s.add(row)
        await s.commit()
        sid, document = row.id, row.document

    async def old():
        t = time.perf_counter()
        sw.Dossier.model_validate_json(document)  # what each route did inline
        return time.perf_counter() - t
    old_s, old_hold, _ = await measured(old)

    async def intel():
        async with mk() as s:
            return await rs.get_software_intel(software_id=sid, deployment_id="D-7",
                                               user=both, session=s)
    got, hold, wall = await measured(intel)
    want = sw.intel_summary(sid, "ACME", 1, sw.Dossier.model_validate_json(document),
                            sw.Dossier.model_validate_json(document).deployments[7])
    check("GET /{id}/intel on a huge dossier: same answer as the inline parse", got == want)
    check(f"...without holding the loop past {MAX_BLOCK_S * 1000:.0f} ms",
          hold < MAX_BLOCK_S, f"max hold {hold * 1000:.0f} ms, wall {wall * 1000:.0f} ms")

    async def one():
        async with mk() as s:
            return await rs.get_software(software_id=sid, user=both, session=s)
    got, hold2, _ = await measured(one)
    check("GET /{id} on it: the same dossier, loop not held",
          got["dossier"] == big and hold2 < MAX_BLOCK_S, f"max hold {hold2 * 1000:.0f} ms")
    print(f"  INFO  one dossier of {BIG_DEPLOYMENTS} deployments and"
          f" {sw._OBSERVATION_LIST_CAP} evidence: inline parse {old_s * 1000:.0f} ms"
          f" (loop held {old_hold * 1000:.0f} ms); via the routes max hold"
          f" {max(hold, hold2) * 1000:.0f} ms")


async def main():
    eng = await emptied_engine()
    mk = async_sessionmaker(eng, expire_on_commit=False)
    cold()
    both, acme_only = await build(mk)
    await parity_section(mk, both, acme_only)
    await stall_section(mk, both)
    await edit_section(mk, both)
    await single_section(mk, both)
    cold()
    await eng.dispose()


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
