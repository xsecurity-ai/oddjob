"""AI source checks: a model reads the code, a second reading tries to
disprove what the first one said, and what is left becomes findings.

A run (`RepositoryReview`) is planned without a model (checks/plan.py), waits
for a person with its cost on screen, then works through units. Each unit is
one short read-only conversation, and its row says whether it finished, so a
restart or a pause continues where it was.

What this never does: run code from the repository, reach a network other
than the model's, mark something fixed because a later pass did not mention
it, or claim that anything was shown on a live target.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import assetscan, audit, cvss, holding, redact
from ..agent.accounting import llm_call_from_reply, usage_breakdown, usage_totals
from ..agent.llmcontent import add_call
from ..agent.providers import anthropic_chat, explain, openai_chat
from ..agent.tools import Tool, _obj
from ..agent.turnbudget import Pacer, active, charged
from ..agent.untrusted import frame
from ..assetwork import file_finding
from ..db import SessionLocal
from ..events import broker
from ..models import (
    Project,
    Repository,
    RepositoryReview,
    RepositoryReviewCandidate,
    RepositoryReviewUnit,
    Vuln,
)
from . import paths, scans, service, urls
from .checks import Check, plan, prompts

log = logging.getLogger(__name__)

SCANNER = "ai-source"
OPEN = ("planning", "running", "paused")
#: Requests in one conversation, and how much a file tool returns.
STEPS = 14
READ_LINES = 400
UNIT_TOKENS = 150_000
UNIT_SECONDS = 900.0
#: The last part of the token cap is kept for reading candidates again: a
#: report nobody checked is worth less than one more file.
FIND_SHARE = 0.8
ATTEMPTS = 2
MAX_PER_UNIT = 20
MAX_PASSES = 5
IDLE = 20.0
SEVERITIES = ("critical", "high", "medium", "low", "info")


class Paused(Exception):
    """The run cannot go on now, in words for a person."""


# ------------------------------------------------------------ asking for one
async def live(session: AsyncSession, repo_id: int) -> RepositoryReview | None:
    return (await session.execute(select(RepositoryReview).where(
        RepositoryReview.repository_id == repo_id,
        RepositoryReview.status.in_((*OPEN, "estimated")))
        .order_by(RepositoryReview.id.desc()).limit(1))).scalars().first()


async def cap_for(session: AsyncSession) -> int:
    from ..routers.settings import load_all
    v = (await load_all(session)).get("repos.review_tokens")
    return v if isinstance(v, int) and v > 0 else 2_000_000


async def request(session: AsyncSession, repo: Repository, *, by: str | None,
                  passes: int = 1, cap: int | None = None, fresh: bool = False,
                  changed_only: bool = False) -> RepositoryReview:
    """Plan a run. Calls no model; caller commits and wakes the worker."""
    r = RepositoryReview(
        repository_id=repo.id, commit=repo.commit, requested_by=by, fresh=fresh,
        changed_only=changed_only, passes=max(1, min(passes, MAX_PASSES)),
        token_cap=cap or await cap_for(session))
    session.add(r)
    await session.flush()
    return r


async def after_pull(session: AsyncSession, project: Project, repo: Repository) -> None:
    """The "AI source checks" order: the files this pull changed. Caller commits.

    Only once a person has confirmed a run of this repository, and only from
    the commit that run was of. Otherwise more than the changes is unread,
    and how much of that to pay for is a person's decision.
    """
    if not project.auto_source_checks or await live(session, repo.id):
        return
    since, _ = await asyncio.to_thread(scans._changed, repo)
    last = await _last_done(session, repo.id)
    if last is None or since is None or last.commit != since:
        return
    await request(session, repo, by=None, changed_only=True, cap=last.token_cap)
    worker.wake()


async def _last_done(session: AsyncSession, repo_id: int) -> RepositoryReview | None:
    first = await session.scalar(select(RepositoryReview.id).where(
        RepositoryReview.repository_id == repo_id, RepositoryReview.status == "done",
        RepositoryReview.confirmed_by.is_not(None)).limit(1))
    if first is None:
        return None
    return (await session.execute(select(RepositoryReview).where(
        RepositoryReview.repository_id == repo_id, RepositoryReview.status == "done")
        .order_by(RepositoryReview.id.desc()).limit(1))).scalars().first()


async def begin(session: AsyncSession, r: RepositoryReview, by: str | None) -> None:
    """Start or continue it. Caller commits and wakes the worker."""
    if r.status == "paused":
        # What failed gets another go: that is why somebody pressed it.
        await session.execute(update(RepositoryReviewUnit).where(
            RepositoryReviewUnit.review_id == r.id,
            RepositoryReviewUnit.status == "failed")
            .values(status="queued", attempts=0))
    r.confirmed_by = r.confirmed_by or by
    r.status, r.detail = "running", None
    r.started_at = r.started_at or datetime.now(UTC)


# ------------------------------------------------------------ reading code
@dataclass
class Code:
    """One pulled copy, as the read-only tools see it."""
    repo: Repository
    known: list[str]
    read: set[str] = field(default_factory=set)

    def mask(self, text: str) -> str:
        return redact.text(text, self.known)

    def body(self, path: str) -> str | None:
        with contextlib.suppress(paths.Gone, OSError):
            return paths.text(self.repo, path)
        return None

    def problem(self, path: str, line: int, quote: str) -> str | None:
        """Why this quote is not what the file says at that line."""
        body = self.body(path)
        if body is None:
            return f"there is no readable file {path!r}"
        want = [_flat(x) for x in quote.strip("\n").split("\n") if _flat(x)]
        if not want or len("".join(want)) < 4:
            return "quote the vulnerable line exactly as it is in the file"
        rows = body.split("\n")

        def at(n: int) -> bool:
            got = [_flat(rows[i]) for i in range(n - 1, len(rows)) if _flat(rows[i])]
            return len(got) >= len(want) and 0 < n <= len(rows) and all(
                w in (g, _flat(self.mask(g))) or (len(w) >= 12 and w in g)
                for w, g in zip(want, got, strict=False))
        if line and at(line) and _flat(rows[line - 1]):
            return None
        other = [i for i in range(1, len(rows) + 1) if _flat(rows[i - 1]) and at(i)]
        if other:
            return f"that text is at line {other[0]}, not {line}"
        return f"line {line} of {path} does not say that"


def _flat(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def _reader(code: Code) -> list[Tool]:
    async def read_file(path: str, start: int = 1, count: int = 200):
        try:
            got = await asyncio.to_thread(
                paths.read, code.repo, str(path), max(1, int(start)),
                max(1, min(int(count), READ_LINES)))
        except paths.Gone as e:
            return {"error": str(e)}
        first = got.get("start") or 1
        code.read.add(str(path))
        return {**{k: v for k, v in got.items() if k != "lines"}, "text": "\n".join(
            f"{first + i}: {x[:400]}" for i, x in enumerate(got.get("lines") or []))}

    async def search_code(text: str, path: str = ""):
        if not 2 <= len(str(text)) <= 200:
            return {"error": "text must be 2 to 200 characters"}
        try:
            return await asyncio.to_thread(paths.search, code.repo, str(text),
                                           under=str(path or ""), limit=60)
        except paths.Gone as e:
            return {"error": str(e)}
    return [
        Tool("read_file", "Numbered lines of one file.", _obj({
            "path": {"type": "string"}, "start": {"type": "integer"},
            "count": {"type": "integer", "description": f"at most {READ_LINES}"}}, ["path"]),
            read_file, title="Read file",
            summary="Reads lines of a file in the repository under review."),
        Tool("search_code", "Exact text, in any case, in file names and contents.",
             _obj({"text": {"type": "string"},
                   "path": {"type": "string", "description": "a directory to stay in"}},
                  ["text"]), search_code, title="Search code",
             summary="Finds text in the repository under review.")]


# ------------------------------------------------------------- the model
async def _models(session: AsyncSession, project: Project) -> list[tuple]:
    """Who may be asked, in order. Raises Paused with why nobody may."""
    from ..agent.taskbudget import Budget
    from ..routers.agent import _resolve_with_failover
    if why := await service.source_refusal(session, "agent", project):
        raise Paused(why)
    chain = [c for c in await _resolve_with_failover(session, project)
             if (c[4] if c[0] == "local" else c[1])]
    if not chain:
        raise Paused("no model is set up for this project")
    budget = Budget.from_config(chain[0][5], hard_step_cap=STEPS)
    if budget.active:
        verdict = budget.assess(await usage_totals(session, project_id=project.id))
        if not verdict.may_start:
            raise Paused(f"paused by the task budget: {verdict.reason}")
    return chain


@dataclass
class Said:
    tokens: int
    calls: list
    error: str | None = None


async def converse(chain: list[tuple], code: Code, system: str, user: str,
                   tools: list[Tool], *, project_id: int | None, label: str,
                   steps: int = STEPS) -> Said:
    """One conversation. No database session is held while the model works."""
    used = 0
    by = {t.name: t for t in tools}

    async def runner(tool, args) -> str:
        nonlocal used
        used += 1
        t = by.get(tool.name)
        try:
            out = await t.fn(**(args or {})) if t else {"error": "no such tool"}
        except (TypeError, ValueError) as e:
            out = {"error": f"those arguments do not fit: {type(e).__name__}"}
        return frame(code.mask(json.dumps(out, ensure_ascii=False)))

    calls, error, tokens = [], None, 0
    for provider, token, model, _src, base_url, _cfg in chain:
        started = datetime.now(UTC)
        args = (token, model, system, [{"role": "user", "content": user}], tools, runner, steps)
        pacer = Pacer(UNIT_TOKENS, UNIT_SECONDS)
        try:
            with active(pacer):
                reply = (await anthropic_chat(*args) if provider == "anthropic"
                         else await openai_chat(*args, base_url=base_url))
        except Exception as e:                       # noqa: BLE001
            # Never its text: a provider error can quote what was sent.
            error = explain(e, pacer.request_seconds)
            tokens += charged(usage_breakdown(pacer.usage))
            if used:
                break          # another model would repeat what ran
            continue
        # A server that reports no usage still has to count against the cap.
        tokens += charged(usage_breakdown(reply.usage)) or (len(system) + len(user)) // 4
        calls.append(llm_call_from_reply(
            reply, provider=provider, model=model, project_id=project_id, kind="source-check",
            label=label[:64], started_at=started, finished_at=datetime.now(UTC)))
        return Said(tokens, calls)
    return Said(tokens, calls, error or "the model did not answer")


@dataclass
class Plain:
    calls: list
    error: str | None = None


async def plain(chain: list[tuple], system: str, user: str, *,
                project_id: int | None) -> tuple[Plain, str]:
    """One question with no tools. -> (what to record, the answer)."""
    async def nothing(tool, args):
        return "no such tool"
    error = None
    for provider, token, model, _src, base_url, _cfg in chain:
        started = datetime.now(UTC)
        args = (token, model, system, [{"role": "user", "content": user}], [], nothing, 0)
        try:
            reply = (await anthropic_chat(*args) if provider == "anthropic"
                     else await openai_chat(*args, base_url=base_url))
        except Exception as e:                       # noqa: BLE001
            error = explain(e, UNIT_SECONDS)
            continue
        return Plain([llm_call_from_reply(
            reply, provider=provider, model=model, project_id=project_id,
            kind="source-check", label="draft", started_at=started,
            finished_at=datetime.now(UTC))]), reply.text.split("</think>", 1)[-1]
    return Plain([], error or "the model did not answer"), ""


# ------------------------------------------------------------- the two readings
async def find(chain, code: Code, check: Check, files: list, *,
               project_id: int | None = None) -> tuple[Said, list[dict]]:
    """One check over a few files. -> what it reported, every quote checked."""
    got: list[dict] = []

    async def report_finding(path: str, line: int, quote: str, title: str,
                             explanation: str, severity: str = "medium"):
        path, line = str(path), int(line)
        why = await asyncio.to_thread(code.problem, path, line, str(quote))
        if why:
            return {"error": f"not recorded: {why}"}
        if len(got) >= MAX_PER_UNIT:
            return {"error": "that is enough from these files; stop here"}
        row = (await asyncio.to_thread(code.body, path)).split("\n")[line - 1]
        got.append({"path": path, "line": line, "quote": code.mask(row.strip())[:1000],
                    "title": _flat(str(title))[:200], "detail": str(explanation)[:6000],
                    "severity": severity if severity in SEVERITIES else "medium"})
        return {"ok": True}

    tool = Tool("report_finding", "Record one flaw. The quote is compared with the file.", _obj({
        "path": {"type": "string"}, "line": {"type": "integer"},
        "quote": {"type": "string", "description": "that line, copied exactly"},
        "title": {"type": "string"}, "explanation": {"type": "string"},
        "severity": {"type": "string", "enum": list(SEVERITIES)}},
        ["path", "line", "quote", "title", "explanation"]), report_finding,
        title="Report finding", summary="Records a flaw whose quote matches the file.")

    def text() -> str:
        out = []
        for path, _blob, lines in files:
            body = code.body(path)
            if body:
                out.append(plan.shown(path, body, lines)[:plan.BATCH_CHARS])
        return code.mask("\n\n".join(out))
    user = (f"{prompts.about(check)}\n\nThe files to start from:\n"
            f"{frame(await asyncio.to_thread(text))}")
    said = await converse(chain, code, prompts.FIND, user, [*_reader(code), tool],
                          project_id=project_id, label=f"check:{check.slug}")
    return said, got


async def judge(chain, code: Code, claim: dict, *, again: bool = False,
                project_id: int | None = None) -> tuple[Said, dict]:
    """The second reading of one report. -> {verdict, reason, vector, fix}."""
    out: dict = {}

    async def verdict(verdict: str, reason: str, cvss_vector: str = "", fix: str = ""):
        if verdict not in ("confirmed", "refuted", "unsure"):
            return {"error": "verdict is confirmed, refuted or unsure"}
        vector = None
        if cvss_vector:
            try:
                vector = cvss.normalise(cvss_vector.strip())
            except ValueError as e:
                return {"error": f"not a CVSS 3.1 base vector: {e}"}
        out.update(verdict=verdict, reason=str(reason)[:4000], vector=vector,
                   fix=str(fix)[:3000] if verdict == "confirmed" else "")
        return {"ok": True, "note": "recorded; stop here"}

    tool = Tool("verdict", "Your conclusion. Call it once, last.", _obj({
        "verdict": {"type": "string", "enum": ["confirmed", "refuted", "unsure"]},
        "reason": {"type": "string"}, "cvss_vector": {"type": "string"},
        "fix": {"type": "string"}}, ["verdict", "reason"]), verdict,
        title="Verdict", summary="Records whether a reported flaw holds up.")
    user = "The report:\n" + frame(code.mask(json.dumps(claim, ensure_ascii=False)))
    said = await converse(chain, code, prompts.RECHECK if again else prompts.VERIFY, user,
                          [*_reader(code), tool], project_id=project_id,
                          label="recheck" if again else "second reading")
    return said, out


def merge_key(path: str, line: int) -> str:
    return hashlib.sha256(f"{path}\0{line}".encode()).hexdigest()


def severity_of(vector: str | None, said: str) -> str:
    if not vector:
        return said
    n = cvss.score(vector)
    return ("critical" if n >= 9 else "high" if n >= 7 else
            "medium" if n >= 4 else "low" if n > 0 else "info")


def fingerprint(repo_id: int, path: str, quote: str) -> str:
    """The repository, file and TEXT of the line, as scans._semgrep does."""
    return assetscan.fingerprint("repo-ai", repo_id, path, _flat(quote))


# ------------------------------------------------------------- the worker
class Worker:
    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self.event = asyncio.Event()

    def wake(self) -> None:
        self.event.set()

    async def tick(self) -> bool:
        """Plan one run, or take the next units of one. -> was there anything."""
        async with SessionLocal() as s:
            r = (await s.execute(select(RepositoryReview).where(
                RepositoryReview.status.in_(("planning", "running")))
                .order_by((RepositoryReview.status == "planning").desc(), RepositoryReview.id)
                .limit(1))).scalars().first()
            if r is None:
                return False
            repo = await s.get(Repository, r.repository_id)
            project = await s.get(Project, repo.project_id)
            rid, code = r.id, project.code
            try:
                if repo.commit != r.commit:
                    await self._stop(s, r, "stopped: the repository was pulled again")
                elif why := await service.refusal(s, project, repo):
                    await self._stop(s, r, f"stopped: {why}")
                elif r.status == "planning":
                    await _plan(s, r, repo)
                else:
                    await _advance(s, r, repo, project)
            except Paused as e:
                await s.rollback()
                await s.execute(update(RepositoryReview).where(
                    RepositoryReview.id == rid, RepositoryReview.status == "running")
                    .values(status="paused", detail=str(e)[:1000]))
                await s.execute(update(RepositoryReviewUnit).where(
                    RepositoryReviewUnit.review_id == rid,
                    RepositoryReviewUnit.status == "running").values(status="queued"))
            except Exception as e:                   # noqa: BLE001
                log.exception("source checks: run %s failed", rid)
                await s.rollback()
                gone = isinstance(e, paths.Gone)
                await s.execute(update(RepositoryReview).where(RepositoryReview.id == rid).values(
                    status="failed", finished_at=datetime.now(UTC),
                    detail=str(e)[:1000] if gone else
                    f"stopped by an internal error ({type(e).__name__})"))
            await s.commit()
            await service.changed(code)
        return True

    @staticmethod
    async def _stop(s: AsyncSession, r: RepositoryReview, why: str) -> None:
        r.status, r.detail, r.finished_at = "stopped", why[:1000], datetime.now(UTC)
        await _cover(s, r)

    async def _loop(self) -> None:
        with contextlib.suppress(Exception):
            async with SessionLocal() as s:
                await s.execute(update(RepositoryReviewUnit).where(
                    RepositoryReviewUnit.status == "running").values(status="queued"))
                await s.commit()
        while True:
            try:
                self.event.clear()
                while await self.tick():
                    await asyncio.sleep(0)
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self.event.wait(), IDLE)
            except asyncio.CancelledError:
                raise
            except Exception:                        # noqa: BLE001
                log.exception("source check worker iteration failed")
                await asyncio.sleep(60)

    def start(self) -> None:
        from .work import enabled
        if enabled() and (self.task is None or self.task.done()):
            self.task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self.task is not None:
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.task


worker = Worker()


async def _plan(s: AsyncSession, r: RepositoryReview, repo: Repository) -> None:
    only = None
    if r.changed_only:
        _, only = await asyncio.to_thread(scans._changed, repo)
    seen: set[tuple[str, str, str]] = set()
    if not r.fresh:
        for dg, files in (await s.execute(
                select(RepositoryReviewUnit.digest, RepositoryReviewUnit.files)
                .join(RepositoryReview, RepositoryReview.id == RepositoryReviewUnit.review_id)
                .where(RepositoryReview.repository_id == repo.id,
                       RepositoryReviewUnit.kind == "find",
                       RepositoryReviewUnit.status == "done"))).all():
            seen |= {(dg, f[0], f[1]) for f in json.loads(files)}
    made = await plan.make(s, repo, passes=r.passes, only=only, seen=seen)
    for n in range(1, r.passes + 1):
        for u in made["units"]:
            s.add(RepositoryReviewUnit(
                review_id=r.id, kind="find", slug=u["slug"], digest=u["digest"],
                pass_no=n, files=json.dumps(u["files"]), tokens=u["tokens"]))
    r.estimate, r.skipped = json.dumps(made["estimate"]), json.dumps(made["skipped"])
    r.status = "estimated"
    if r.requested_by is None:
        need = made["estimate"]["tokens"]
        if need > r.token_cap:
            r.detail = ("the standing order did not start this: the changed files need "
                        f"about {need:,} tokens, over the limit of {r.token_cap:,}")
        else:
            await begin(s, r, None)


async def _advance(s: AsyncSession, r: RepositoryReview, repo: Repository,
                   project: Project) -> None:
    """The next few units, or the next stage, or the end. Commits."""
    from ..agent.cvssworker import _known_secrets
    from ..routers.settings import load_all
    U = RepositoryReviewUnit
    stage = "find"
    if not await _left(s, r.id, "find"):
        await _second_stage(s, r, repo)
        stage = "second"
        if not await _left(s, r.id, "verify", "recheck"):
            r.status, r.finished_at = "done", datetime.now(UTC)
            await _cover(s, r)
            return
    cap = r.token_cap * (FIND_SHARE if stage == "find" else 1)
    if r.tokens_used >= cap:
        # Said on the page: what was not read is part of the answer.
        await s.execute(update(U).where(
            U.review_id == r.id, U.status == "queued",
            U.kind.in_(("find",) if stage == "find" else ("verify", "recheck")))
            .values(status="limit", tokens=0))
        return
    chain = await _models(s, project)
    r.model = f"{chain[0][0]}, {chain[0][2]}"[:160]
    known = await _known_secrets(s, repo.target_id)
    if known is None:
        raise Paused("a stored credential could not be decrypted, so it cannot be kept "
                     "out of what the model reads")
    n = (await load_all(s)).get("repos.review_parallel")
    n = max(1, min(n, 8)) if isinstance(n, int) else 2
    units = (await s.execute(select(U).where(U.review_id == r.id, U.status == "queued")
                             .order_by(U.id).limit(n))).scalars().all()
    checks, _ = await plan.for_project(s, project.id)
    jobs = []
    for u in units:
        u.status, u.attempts = "running", u.attempts + 1
        cand = await s.get(RepositoryReviewCandidate, u.candidate_id) if u.candidate_id else None
        v = await s.get(Vuln, u.vuln_id) if u.vuln_id else None
        jobs.append((u.id, u.kind, u.slug, json.loads(u.files), _claim(cand, v)))
    rid, repo_id, pid = r.id, repo.id, project.id
    s.expunge(repo)
    await s.commit()
    code = Code(repo, known)

    async def one(job):
        _uid, kind, slug, files, claim = job
        if kind == "find":
            if slug not in checks:
                return Said(0, [], None), []
            return await find(chain, code, checks[slug], files, project_id=pid)
        return await judge(chain, code, claim, again=kind == "recheck", project_id=pid)
    results = await asyncio.gather(*(one(j) for j in jobs))

    spent, failed = 0, 0
    for job, (said, got) in zip(jobs, results, strict=True):
        u = await s.get(U, job[0], populate_existing=True)
        for c in said.calls:
            await add_call(s, c)
        if u is None:
            continue
        spent += said.tokens
        u.tokens = said.tokens
        if said.error:
            failed += 1
            u.detail = said.error[:500]
            u.status = "failed" if u.attempts >= ATTEMPTS else "queued"
            continue
        if u.kind == "find":
            u.status = "done"
            await _collect(s, rid, u, got)
        elif not got:
            # It stopped without a conclusion, which is not one.
            u.status, u.detail = "done", "ended without a verdict"
            got = {"verdict": "unsure", "reason": "the second reading reached no conclusion"}
            await _conclude(s, repo_id, u, got)
        else:
            u.status = "done"
            await _conclude(s, repo_id, u, got)
        await s.commit()
    await s.execute(update(RepositoryReview).where(RepositoryReview.id == rid).values(
        tokens_used=RepositoryReview.tokens_used + spent))
    await s.commit()
    if failed == len(jobs) and jobs:
        raise Paused(f"the model did not answer: {results[0][0].error}. "
                     "Continue to try again from here.")


def _claim(c: RepositoryReviewCandidate | None, v: Vuln | None) -> dict:
    if c is not None:
        return {"title": c.title, "file": c.path, "line": c.line, "quoted": c.quote,
                "explanation": c.detail}
    if v is not None:
        return {"title": v.title, "file": v.file_path, "line": v.line_number,
                "explanation": (v.description or "")[:6000]}
    return {}


async def _left(s: AsyncSession, review_id: int, *kinds: str) -> int:
    return await s.scalar(select(func.count(RepositoryReviewUnit.id)).where(
        RepositoryReviewUnit.review_id == review_id, RepositoryReviewUnit.kind.in_(kinds),
        RepositoryReviewUnit.status.in_(("queued", "running")))) or 0


async def _collect(s: AsyncSession, review_id: int, u: RepositoryReviewUnit,
                   got: list[dict]) -> None:
    """One line is one candidate, whichever checks and passes reported it."""
    for g in got:
        key = merge_key(g["path"], g["line"])
        c = (await s.execute(select(RepositoryReviewCandidate).where(
            RepositoryReviewCandidate.review_id == review_id,
            RepositoryReviewCandidate.key == key))).scalar_one_or_none()
        if c is None:
            c = RepositoryReviewCandidate(review_id=review_id, key=key, slugs="[]",
                                          passes="[]", **g)
            s.add(c)
        elif len(g["detail"]) > len(c.detail):
            c.title, c.detail = g["title"], g["detail"]
        c.slugs = json.dumps(sorted({*json.loads(c.slugs), u.slug}))
        c.passes = json.dumps(sorted({*json.loads(c.passes), u.pass_no}))
        await s.flush()


async def _by_line(s: AsyncSession, repo_id: int, target_id: int, path: str,
                   quote: str) -> Vuln | None:
    return (await s.execute(select(Vuln).where(
        Vuln.target_id == target_id, Vuln.repository_id == repo_id,
        Vuln.external_id == f"{SCANNER}:{fingerprint(repo_id, path, quote)}"[:128])
        # One remembered as a false positive is hidden, and is the answer here.
        .execution_options(**holding.SEE))).scalar_one_or_none()


async def _second_stage(s: AsyncSession, r: RepositoryReview, repo: Repository) -> None:
    """Queue what has to be read again. Idempotent; caller commits."""
    U, C = RepositoryReviewUnit, RepositoryReviewCandidate
    if await s.scalar(select(U.id).where(
            U.review_id == r.id, U.kind != "find").limit(1)) or (
            r.coverage is not None):
        return
    now = datetime.now(UTC)
    met: set[int] = set()
    for c in (await s.execute(select(C).where(
            C.review_id == r.id, C.verdict.is_(None)).order_by(C.id))).scalars().all():
        v = await _by_line(s, repo.id, repo.target_id, c.path, c.quote)
        if v is not None:
            met.add(v.id)
            v.last_seen_at = now
            c.vuln_id = v.id
            # Asked and answered about this very line: by a person, or by an
            # earlier second reading.
            if v.triage == "false_positive":
                c.verdict = "refuted"
                c.reason = ("marked a false positive"
                            + (f" at {v.triage_commit[:12]}" if v.triage_commit else "")
                            + "; the line has not changed")
                continue
            if v.code_confirmed_commit:
                c.verdict, c.reason = "confirmed", "confirmed before; the line has not changed"
                v.repo_commit, v.line_number = repo.commit, c.line
                continue
        s.add(U(review_id=r.id, kind="verify", slug=json.loads(c.slugs)[0],
                candidate_id=c.id))
    # Earlier findings whose line is gone. Not being mentioned is no evidence;
    # changed code is a reason to go and look.
    for v in (await s.execute(select(Vuln).where(
            Vuln.repository_id == repo.id, Vuln.scanner == SCANNER,
            Vuln.status == "open", Vuln.triage != "false_positive",
            Vuln.id.not_in(met or {0})))).scalars().all():
        quote = await s.scalar(select(C.quote).where(C.vuln_id == v.id)
                               .order_by(C.id.desc()).limit(1))
        if v.repo_commit == repo.commit or not quote or not v.file_path:
            continue
        body = None
        with contextlib.suppress(paths.Gone, OSError):
            body = await asyncio.to_thread(paths.text, repo, v.file_path)
        if body is not None and _flat(quote) in {_flat(x) for x in body.split("\n")}:
            continue
        s.add(U(review_id=r.id, kind="recheck", slug="", vuln_id=v.id))
    r.coverage = json.dumps({"met": sorted(met)})
    await s.flush()


async def _conclude(s: AsyncSession, repo_id: int, u: RepositoryReviewUnit,
                    got: dict) -> None:
    repo = await s.get(Repository, repo_id)
    if u.kind == "recheck":
        v = await s.get(Vuln, u.vuln_id) if u.vuln_id else None
        if v is None:
            return
        u.detail = f"{got['verdict']}: {got['reason']}"[:2000]
        if got["verdict"] == "refuted":
            v.status = "fixed"
            v.description = (f"{v.description or ''}\n\nFixed in the code at "
                             f"{(repo.commit or '')[:12]}, read again by a model: "
                             f"{got['reason']}")[:8000]
        elif got["verdict"] == "confirmed":
            v.code_confirmed_commit = v.repo_commit = repo.commit
        return
    c = await s.get(RepositoryReviewCandidate, u.candidate_id)
    if c is None:
        return
    c.verdict, c.reason = got["verdict"], got["reason"]
    c.cvss_vector, c.fix = got.get("vector"), got.get("fix") or None
    if c.verdict == "confirmed":
        await file_it(s, repo, c)


async def file_it(s: AsyncSession, repo: Repository, c: RepositoryReviewCandidate) -> Vuln:
    """Make a candidate a finding, through the path every scanner uses, so it
    is triaged, held for validation and exported like the rest."""
    sure = c.verdict == "confirmed"
    commit = (repo.commit or "")[:12]
    parts = [c.detail, f"Line {c.line}:\n{c.quote}"]
    if sure:
        parts.append(f"Confirmed in the code at {commit}: a second reading tried to disprove "
                     f"it and could not. {c.reason}\nThis is not proof on a live target.")
    else:
        parts.append(f"Not confirmed: {c.reason or 'it was not read a second time'}. "
                     "A person filed it.")
    if c.fix:
        parts.append(f"Suggested fix, not tested:\n{c.fix}")
    f = assetscan.Finding(
        scanner=SCANNER, rule=json.loads(c.slugs)[0], title=f"{c.title} in {c.path}"[:1000],
        severity=severity_of(c.cvss_vector, c.severity), path=c.path, line=c.line,
        detail="\n\n".join(parts), fingerprint=fingerprint(repo.id, c.path, c.quote))
    link = urls.web_link(repo.provider, repo.url, repo.commit, c.path, c.line)
    v, _new = await file_finding(s, repo.target_id, f,
                                 link or (repo.url if repo.provider != "upload" else repo.name))
    v.repository_id, v.repo_commit = repo.id, repo.commit
    if sure:
        v.code_confirmed_commit = repo.commit
    if c.cvss_vector and not v.cvss_vector:
        v.cvss_vector, v.cvss_source = c.cvss_vector, "model"
    c.vuln_id = v.id
    await s.flush()
    return v


async def _cover(s: AsyncSession, r: RepositoryReview) -> None:
    """What was and was not looked at, for the page. Caller commits."""
    U, C = RepositoryReviewUnit, RepositoryReviewCandidate
    est = json.loads(r.estimate or "{}")
    met = set((json.loads(r.coverage or "{}")).get("met") or ())
    read: set[str] = set()
    planned: set[str] = set()
    by: dict[str, set[str]] = {}
    count: dict[str, int] = {}
    for u in (await s.execute(select(U).where(U.review_id == r.id))).scalars():
        count[f"{u.kind}_{u.status}"] = count.get(f"{u.kind}_{u.status}", 0) + 1
        if u.kind == "find":
            mine = {f[0] for f in json.loads(u.files)}
            planned |= mine
            by.setdefault(u.slug, set()).add(u.status)
            if u.status == "done":
                read |= mine
        elif u.kind == "recheck" and u.vuln_id:
            met.add(u.vuln_id)
    met |= {v for (v,) in (await s.execute(select(C.vuln_id).where(
        C.review_id == r.id, C.vuln_id.is_not(None)))).all()}
    # Still open, in a file this run read, and not reported by it. Said, and
    # nothing more: one reading missing a flaw is not the flaw being gone.
    unseen = [i for i, p in (await s.execute(select(Vuln.id, Vuln.file_path).where(
        Vuln.repository_id == r.repository_id, Vuln.scanner == SCANNER,
        Vuln.status == "open", Vuln.triage != "false_positive"))).all()
        if i not in met and p in read]
    r.coverage = json.dumps({
        "files_read": len(read), "files_planned": len(planned),
        "files_unchanged": est.get("files_unchanged", 0),
        "files_total": est.get("files_total", 0),
        "checks_finished": sum(1 for v in by.values() if v == {"done"}),
        "checks_cut_short": sorted(k for k, v in by.items() if v & {"limit", "queued"}),
        "checks_failed": sorted(k for k, v in by.items() if "failed" in v),
        "not_read_again": count.get("verify_limit", 0) + count.get("verify_failed", 0)
        + count.get("verify_queued", 0),
        "not_seen": unseen})


async def announce(session: AsyncSession, action: str, r: RepositoryReview, user,
                   code: str, detail: str) -> None:
    await audit.record(session, audit.current_actor(), action, user=user,
                       project_code=code, detail=f"run {r.id}: {detail}")


async def publish(code: str) -> None:
    await service.changed(code)
    await broker.publish("vulns", action="update", project=code)
