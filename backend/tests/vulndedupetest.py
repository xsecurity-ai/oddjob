"""The finding de-duplication key is enforced, and its race is closed (#441).

Two imports of the same finding used to race past the in-memory
"have I seen this external_id" check and insert the row twice, because
nothing at the database stopped them. That duplicate then crash-looped
the asset/NSE workers (#470). This suite proves the two halves of the
fix:

  * a partial UNIQUE index on (target_id, external_id) now refuses the
    second row -- including under a genuinely concurrent write; and
  * `app.vulnquery.upsert_vuln` turns the loser's IntegrityError back
    into an amend, so the caller gets one row and no exception, which is
    the acceptance test on the issue ("import the same result twice
    concurrently; exactly one finding must exist");

and that the migration's clean-up merges a legacy duplicate pair into
the oldest row, carrying its evidence and proofs across.

DB-only: it drives `app` in-process with one asyncio.run() per section
(the server the harness starts beside it is not used), so a pooled
connection never crosses loops.
"""
import asyncio
import importlib.util
import os
import pathlib
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import func, select, text  # noqa: E402
from sqlalchemy.exc import IntegrityError  # noqa: E402

from app.db import SessionLocal  # noqa: E402
from app.models import (  # noqa: E402
    FindingEvidenceQuote,
    Poc,
    Project,
    Target,
    Vuln,
)
from app.vulnquery import upsert_vuln  # noqa: E402

ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


# The migration under test, loaded by path -- `alembic/versions` is not a
# package, so it cannot simply be imported.
_MIG = pathlib.Path(__file__).resolve().parents[1] / "alembic" / "versions" / \
    "791305112fc6_vuln_external_id_unique_index_and_dedupe.py"
_spec = importlib.util.spec_from_file_location("_mig_dedupe", _MIG)
mig = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mig)


async def _mk_target() -> int:
    async with SessionLocal() as s:
        p = Project(code="DEDUPE", name="Dedupe")
        s.add(p)
        await s.flush()
        t = Target(project_id=p.id, host="h1.acme.example", kind="host")
        s.add(t)
        await s.flush()
        await s.commit()
        return t.id


def _vuln(tid, eid, title="t"):
    return Vuln(target_id=tid, title=title, severity="low", status="open",
                external_id=eid)


async def _count(s, tid, eid) -> int:
    return (await s.execute(select(func.count()).select_from(Vuln).where(
        Vuln.target_id == tid, Vuln.external_id == eid))).scalar()


TID = asyncio.run(_mk_target())


# -- the index refuses a second row ------------------------------------
print("== the unique index enforces (target_id, external_id) ==")


async def _raw_dup():
    async with SessionLocal() as s:
        s.add(_vuln(TID, "idx:1", "a"))
        await s.flush()
        s.add(_vuln(TID, "idx:1", "b"))
        try:
            await s.flush()
            raised = False
        except IntegrityError:
            raised = True
        await s.rollback()
        return raised


check("a second (target_id, external_id) INSERT is rejected",
      asyncio.run(_raw_dup()))


async def _null_exempt():
    async with SessionLocal() as s:
        s.add_all([_vuln(TID, None, "n1"), _vuln(TID, None, "n2")])
        try:
            await s.flush()
            ok_null = True
        except IntegrityError:
            ok_null = False
        await s.rollback()
        return ok_null


check("two NULL-external_id rows are allowed (partial index exempts NULL)",
      asyncio.run(_null_exempt()))


# -- upsert_vuln is idempotent -----------------------------------------
print("\n== upsert_vuln: insert once, amend after ==")


async def _upsert_twice():
    async with SessionLocal() as s:
        def build():
            return _vuln(TID, "up:1", "created")

        def amend(v):
            v.title = "amended"

        _, c1 = await upsert_vuln(s, TID, "up:1", build, amend)
        _, c2 = await upsert_vuln(s, TID, "up:1", build, amend)
        await s.commit()
        n = await _count(s, TID, "up:1")
        title = (await s.execute(select(Vuln.title).where(
            Vuln.target_id == TID, Vuln.external_id == "up:1"))).scalar()
        return c1, c2, n, title


_c1, _c2, _n, _title = asyncio.run(_upsert_twice())
check("the first call creates", _c1 is True)
check("the second call amends, not creates", _c2 is False)
check("exactly one row exists", _n == 1, _n)
check("the amend ran on the existing row", _title == "amended", _title)


async def _upsert_async_cb():
    """The amend/build may be coroutine functions (some callers need I/O)."""
    async with SessionLocal() as s:
        async def build():
            return _vuln(TID, "up:2", "created")

        async def amend(v):
            v.title = "async-amended"

        await upsert_vuln(s, TID, "up:2", build, amend)
        v, created = await upsert_vuln(s, TID, "up:2", build, amend)
        await s.commit()
        return created, v.title


_created, _t2 = asyncio.run(_upsert_async_cb())
check("coroutine build/amend callbacks are awaited", _created is False
      and _t2 == "async-amended", _t2)


# -- the acceptance test: a genuine concurrent race --------------------
print("\n== two concurrent upserts of one key leave exactly one row ==")


async def _race():
    async def one():
        async with SessionLocal() as s:
            def build():
                return _vuln(TID, "race:1", "race")
            await upsert_vuln(s, TID, "race:1", build, lambda v: None)
            await s.commit()

    # Separate sessions -> separate connections (NULLPOOL), so these two
    # really contend on the index in Postgres, not just in one session.
    await asyncio.gather(one(), one())
    async with SessionLocal() as s:
        return await _count(s, TID, "race:1")


check("neither insert duplicated; one finding survives the race",
      asyncio.run(_race()) == 1)


# -- the migration merges a legacy duplicate pair ----------------------
print("\n== migration _dedupe folds a legacy pair into the oldest ==")


async def _legacy_dedupe():
    async with SessionLocal() as s:
        # Make a pair the index would now refuse, by dropping it inside
        # this transaction; the rollback at the end restores it.
        await s.execute(text("DROP INDEX uq_vulns_target_external_id"))
        eid = "legacy:dup"
        a, b = _vuln(TID, eid, "A"), _vuln(TID, eid, "B")
        s.add_all([a, b])
        await s.flush()
        keep, lose = min(a.id, b.id), max(a.id, b.id)
        # Children on the LOSER, to prove they carry across to the keeper.
        s.add(FindingEvidenceQuote(vuln_id=lose, quote="evidence"))
        s.add(Poc(target_id=TID, vuln_id=lose, title="a proof"))
        await s.flush()

        # Run the real migration routine against this transaction.
        await s.run_sync(lambda ss: mig._dedupe(ss.connection()))
        s.expire_all()

        survivors = (await s.execute(select(Vuln.id).where(
            Vuln.target_id == TID, Vuln.external_id == eid))).scalars().all()
        quote_vid = (await s.execute(select(FindingEvidenceQuote.vuln_id)
                     .where(FindingEvidenceQuote.quote == "evidence"))).scalar()
        poc_vid = (await s.execute(select(Poc.vuln_id)
                   .where(Poc.title == "a proof"))).scalar()
        await s.rollback()   # restores the index, discards the fixture
        return survivors, keep, lose, quote_vid, poc_vid


_surv, _keep, _lose, _qvid, _pvid = asyncio.run(_legacy_dedupe())
check("exactly one of the pair survives", len(_surv) == 1, _surv)
check("...and it is the OLDEST (lowest id)", _surv == [_keep], (_surv, _keep))
check("the loser's evidence quote is reassigned to the keeper",
      _qvid == _keep, (_qvid, _keep, _lose))
check("the loser's proof is reassigned, not orphaned by SET NULL",
      _pvid == _keep, (_pvid, _keep, _lose))


print(f"\n{'='*56}\n  {ok} passed, {fail} failed\n{'='*56}")
sys.exit(1 if fail else 0)
