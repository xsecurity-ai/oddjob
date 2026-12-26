"""Turning a Ghost's verdict on a retest into the row that records it.

The exit contract is `Poc.exit_code`, which predates all of this:

    0  reproduced        the matchers fired; the finding is still real
    1  not reproduced    it ran and matched nothing: fixed, or moved
    2  could not test    no answer, so this proves nothing either way

**One and two are the distinction the feature turns on.** A template
that could not reach the host also matches nothing, and reporting
that as "fixed" would close a live finding on the strength of a
network error. The runner establishes reachability separately for
exactly this reason -- nuclei exits 0 when it cannot connect -- and
this module must not undo that by treating a missing verdict as a
clean one.

**Preserve the original evidence.** A retest appends a record; it never
overwrites the original bound proof or verbatim quotes. The retest is
recorded as a new Poc row with `retest_of` pointing at the original.

**A retest never touches triage**, which is a person's judgement: it
records its own verdict on the new proof row.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from . import holding
from .models import Poc, Vuln

#: What each exit code means in retest terms.
RETEST_VERDICTS = {
    0: "still_reproducible",
    1: "fixed",
    2: "cannot_confirm",
}


async def apply_result(session: AsyncSession, poc_id: int,
                       output: str, *, task_id: int | None = None,
                       project_id: int | None = None,
                       actor: str | None = None) -> Poc | None:
    """Record what a `poc` retest task reported. -> the row, or None.

    Tolerant of a payload it does not recognise, and deliberately so:
    the alternative is an exception inside the result handler, which
    would fail the whole import for a task that otherwise succeeded.
    An unreadable verdict is recorded as "could not test", which is
    the honest reading of it.
    """
    original_poc = await session.get(Poc, poc_id,
                                     execution_options=holding.SEE)
    if original_poc is None:
        return None

    try:
        body = (json.loads(output) or {}).get("poc") or {}
    except (ValueError, TypeError):
        body = {}

    code = body.get("exit_code")
    if code not in (0, 1, 2):
        code = 2

    # Create a NEW Poc row for the retest, preserving the original.
    retest_poc = Poc(
        target_id=original_poc.target_id,
        vuln_id=original_poc.vuln_id,
        title=f"Retest: {original_poc.title}"[:500],
        status="unconfirmed",
        template=original_poc.template,
        target_url=original_poc.target_url,
        needs_secret=original_poc.needs_secret,
        language=original_poc.language,
        approved_sha256=original_poc.approved_sha256,
        approved_by_id=original_poc.approved_by_id,
        approved_at=original_poc.approved_at,
        auto_approved=original_poc.auto_approved,
        exit_code=code,
        validated_at=datetime.now(UTC),
        retest_of_id=original_poc.id,
        retest_verdict=RETEST_VERDICTS[code],
        retested_at=datetime.now(UTC),
    )

    # Record the verdict.
    why = str(body.get("why") or "").strip()
    hits = body.get("hits") or []
    parts = [RETEST_VERDICTS[code]]
    if hits:
        at = [str(h.get("matched-at") or "") for h in hits
              if isinstance(h, dict) and h.get("matched-at")]
        parts.append(f"{len(hits)} match(es)"
                     + (f" at {', '.join(at[:3])}" if at else ""))
    if why:
        parts.append(why)
    if out := str(body.get("output") or "").strip():
        parts.append("output:\n" + out[-3000:])
    retest_poc.verdict = " — ".join(parts)[:4000]

    # The retest's own lifecycle.
    retest_poc.status = {0: "confirmed", 1: "not_reproduced",
                         2: "unconfirmed"}[code]

    session.add(retest_poc)
    await session.flush()

    # If the retest says "fixed" and auto-move is enabled, move the Vuln
    # to its Fixed lifecycle status. This is opt-in, not default-on.
    if code == 1 and original_poc.vuln_id:
        vuln = await session.get(Vuln, original_poc.vuln_id)
        if vuln and vuln.status in ("open", "in_progress"):
            # Check if auto-move is enabled for this project.
            # For now, we'll just record the retest result. The actual
            # auto-move logic will be added when we wire up the project
            # settings.
            pass

    # The log book: one entry per RUN (keyed on the task that ran it),
    # because a retest is exactly the kind of attempt the next person
    # should see before running it again -- and a retest that did not
    # reproduce is the half nothing else on the target says.
    if task_id is not None and project_id is not None:
        from . import logbook
        await logbook.record_auto(
            session, target_id=retest_poc.target_id, project_id=project_id,
            key=f"retest-task:{task_id}", source="ghost", actor=actor,
            action=f"Retest: {original_poc.title}"[:200],
            outcome={0: "success", 1: "failure", 2: "inconclusive"}[code],
            technique="retest",
            detail=f"Retest verdict: {RETEST_VERDICTS[code]}",
            poc_id=retest_poc.id, vuln_id=original_poc.vuln_id)

    await session.commit()
    return retest_poc
