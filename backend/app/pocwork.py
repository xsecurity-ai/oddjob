"""Turning a Ghost's verdict on a proof into the row that records it.

The exit contract is `Poc.exit_code`, which predates all of this:

    0  reproduced        the matchers fired; the finding is still real
    1  not reproduced    it ran and matched nothing: fixed, or moved
    2  could not test    no answer, so this proves nothing either way

**One and two are the distinction the feature turns on.** A script
that could not reach the host also finds nothing, and reporting
that as "fixed" would close a live finding on the strength of a
network error. The runner establishes reachability separately for
exactly this reason, and
this module must not undo that by treating a missing verdict as a
clean one.

Nothing here closes a finding. A proof that does not reproduce is
recorded as not reproducing and the finding's own triage is left to a
person: "the check we wrote did not fire today" and "this is fixed"
are different claims, and only the first is ours to make.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from . import holding
from .models import Poc, Vuln

#: What each exit code means, in the words the UI shows.
VERDICTS = {
    0: "reproduced",
    1: "not reproduced",
    2: "could not test",
}

#: What the operator reads in the PoC column of the findings table.
#:
#: Three states because there are three answers, and the middle one
#: is the reason the first two are not enough: a proof that needs a
#: credential nobody has, or a person to click a link, is a real
#: proof that cannot be run from here. Calling that "not available"
#: would throw away work somebody did; calling it "confirmed" would
#: claim a result nobody has seen.
NOT_AVAILABLE = "Not Available"
CONFIRMED = "Available, Confirmed"
UNCONFIRMED = "Available, Not Confirmed"


def availability(poc: Poc | None) -> str:
    """What the PoC column says for a finding. `poc` may be None.

    **Available means there is a script.** A `Rejected` build writes
    a row with no template, to record that a proof was attempted and
    could not be written -- that row must read "Not Available", or
    the column would advertise a proof that does not exist.

    **Confirmed means it ran here and worked**: exit 0, and a run
    that actually happened. `validated_at` and not `exit_code` alone,
    because a row that has never run has no exit code and a run that
    could not test settled nothing. Exit 1 -- it ran and matched
    nothing -- is also unconfirmed: that is a proof which did not
    work, which is exactly not confirmed.
    """
    if poc is None or not (poc.template or "").strip():
        return NOT_AVAILABLE
    if poc.validated_at is not None and poc.exit_code == 0:
        return CONFIRMED
    return UNCONFIRMED


def why_unconfirmed(poc: Poc | None) -> str | None:
    """The sentence behind "Not Confirmed", or None.

    A state word without its reason is a state word the reader has to
    take on trust, and this is the one that most deserves not to be:
    "never run", "the host did not answer" and "it ran and matched
    nothing" send an operator to three different places.
    """
    if availability(poc) != UNCONFIRMED or poc is None:
        return None
    if poc.validated_at is None:
        return "written, not run yet"
    # The verdict's first words only. The rest is what the run said, which
    # listings show to readers who may not see it; `PocDetail.verdict` has it.
    return VERDICTS.get(poc.exit_code or 2, "could not test")


async def apply_result(session: AsyncSession, poc_id: int,
                       output: str, *, task_id: int | None = None,
                       project_id: int | None = None,
                       actor: str | None = None) -> Poc | None:
    """Record what a `poc` task reported. -> the row, or None.

    Tolerant of a payload it does not recognise, and deliberately so:
    the alternative is an exception inside the result handler, which
    would fail the whole import for a task that otherwise succeeded.
    An unreadable verdict is recorded as "could not test", which is
    the honest reading of it.
    """
    poc = await session.get(Poc, poc_id, execution_options=holding.SEE)
    if poc is None:
        return None
    try:
        body = (json.loads(output) or {}).get("poc") or {}
    except (ValueError, TypeError):
        body = {}

    code = body.get("exit_code")
    if code not in (0, 1, 2):
        code = 2
    poc.exit_code = code
    poc.validated_at = datetime.now(UTC)
    if t := body.get("target"):
        poc.target_url = str(t)[:2000]

    why = str(body.get("why") or "").strip()
    hits = body.get("hits") or []
    # The verdict, then the evidence or the reason there is none. A
    # reader who sees "reproduced" and nothing else has to take it on
    # trust, which is the one thing a proof is supposed to remove.
    parts = [VERDICTS[code]]
    if hits:
        at = [str(h.get("matched-at") or "") for h in hits
              if isinstance(h, dict) and h.get("matched-at")]
        parts.append(f"{len(hits)} match(es)"
                     + (f" at {', '.join(at[:3])}" if at else ""))
    if why:
        parts.append(why)
    # A script proof's own output: what it printed is the evidence.
    if out := str(body.get("output") or "").strip():
        parts.append("output:\n" + out[-3000:])
    poc.verdict = " — ".join(parts)[:4000]

    # `status` is the PoC's own lifecycle and is not the finding's.
    # Nothing here triages the vuln: "the check we wrote did not fire
    # today" and "this is fixed" are different claims.
    poc.status = {0: "confirmed", 1: "not_reproduced",
                  2: "unconfirmed"}[code]

    # A finding published because it could not be checked, and now
    # reproduced, has been validated. Only ever upwards: a later failure to
    # reproduce changes nothing about a published finding.
    if code == 0 and poc.vuln_id and not poc.held:
        v = await session.get(Vuln, poc.vuln_id)
        if v is not None and v.validation_state in (holding.COULD_NOT,
                                                    holding.NOT_VALIDATED):
            v.validation_state = holding.VALIDATED
            v.validation_reason = None
            v.validation_evidence = poc.verdict
            v.validation_finished_at = datetime.now(UTC)

    # The log book: one entry per RUN (keyed on the task that ran it),
    # because a proof run is exactly the kind of attempt the next person
    # should see before running it again -- and a run that did not
    # reproduce is the half nothing else on the target says. Exit codes
    # map without judgement: 0 worked, 1 ran and did not, 2 proved
    # nothing either way. Never fatal: see `logbook.record_auto`.
    if task_id is not None and project_id is not None:
        from . import logbook
        await logbook.record_auto(
            session, target_id=poc.target_id, project_id=project_id,
            key=f"poc-task:{task_id}", source="ghost", actor=actor,
            action=f"PoC run: {poc.title}"[:logbook.ACTION_MAX],
            outcome={0: "success", 1: "failure", 2: "inconclusive"}[code],
            technique="poc", detail=VERDICTS[code], poc_id=poc.id,
            task_id=task_id, vuln_id=poc.vuln_id)
    return poc
