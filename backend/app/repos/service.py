"""Repositories: whether one may be read, pulling it, and deleting it.

**Reachable is not authorised.** A repository is fetched when its host is
on the project's scope list, or when a signed-in person has said it is
authorised and is on record as having said so. A shared host is never
enough: `github.com` being in scope says nothing about whose repository
is being read. The answer is asked for again at every pull and again when
a Ghost collects the credential, because scope is edited in between.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import resource
import shutil
import signal
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit, roe
from ..events import broker
from ..models import (
    Agent,
    AgentTask,
    Project,
    Repository,
    RepositoryDependency,
    RepositoryLead,
    RepositoryPull,
    RepositoryReviewCandidate,
    RepositoryScan,
    Target,
    User,
    Vuln,
)
from ..scope import BARRED
from ..scopegate import index_for
from ..taskqueue import PRIORITY_HIGH
from . import creds, paths, urls

log = logging.getLogger(__name__)

#: The Ghost task kind. Must match `Runners` in ghost/internal/tasks.
KIND = "repo_pull"
LIVE = ("queued", "fetching", "received", "reading")
SCANNERS = ("semgrep", "trufflehog", "osv")
_BACKEND = Path(__file__).resolve().parents[2]
#: The worker's address space. A pack is inflated object by object, so
#: this is about the largest object and the tables, not the repository.
_MEMORY = 3 * 1024 ** 3
FETCH_SECONDS = 1800
READ_SECONDS = 1200


class Refused(Exception):
    """Not done, and why, for the person who asked."""

    def __init__(self, message: str, status: int = 409) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class Standing:
    """Whether a location may be read by a project."""
    ok: bool
    basis: str | None
    why: str
    #: A person may settle it by confirming. False when it is on the out list.
    confirmable: bool = False


async def standing(session: AsyncSession, project: Project,
                   loc: urls.Location) -> Standing:
    """What the project's scope says about a location, and nothing else."""
    idx = await index_for(session, project.id)
    ruling = idx.check(loc.host)
    if ruling.verdict == BARRED:
        return Standing(False, None, f"{loc.host} is on this project's "
                                     f"out-of-scope list: {ruling.reason}")
    if loc.shared_host:
        return Standing(False, None, f"{loc.host} hosts everybody's "
                        f"repositories, so the scope list cannot say whether "
                        f"{loc.label} is covered. Someone has to confirm it.", True)
    if idx.defined and ruling.allowed:
        return Standing(True, "scope", f"{loc.host} is in this project's scope")
    return Standing(False, None, f"{loc.host} is not in this project's scope. "
                    f"Being able to read a repository is not permission to: "
                    f"someone has to confirm it is authorized.", True)


async def refusal(session: AsyncSession, project: Project,
                  repo: Repository) -> str | None:
    """Why this repository may not be read right now, or None."""
    if repo.authorized_at is None:
        return "nobody has confirmed that this repository is authorized"
    if repo.provider == "upload":
        return None
    try:
        loc = urls.parse(repo.url, repo.access)
    except urls.BadLocation as e:
        return e.sentence
    st = await standing(session, project, loc)
    if st.ok or (st.confirmable and repo.authorized_basis == "confirmed"):
        return None
    return st.why


def confirm(repo: Repository, basis: str, who: str) -> None:
    repo.authorized_basis, repo.authorized_by = basis, who[:128]
    repo.authorized_at = datetime.now(UTC)


async def limits(session: AsyncSession) -> dict:
    from ..routers.settings import load_all
    s = await load_all(session)

    def n(key: str, least: int) -> int:
        v = s.get(key)
        return max(least, v if isinstance(v, int) else least)
    return {"max_bytes": n("repos.max_mb", 1) << 20,
            "max_files": n("repos.max_files", 100),
            "max_file_bytes": n("repos.max_file_mb", 1) << 20,
            "quota": n("repos.quota_gb", 1) << 30,
            "osv": bool(s.get("repos.osv_lookup"))}


async def used_bytes(session: AsyncSession) -> int:
    return int(await session.scalar(
        select(func.coalesce(func.sum(Repository.size_bytes), 0))) or 0)


async def quota_refusal(session: AsyncSession, lim: dict) -> str | None:
    used = await used_bytes(session)
    if used >= lim["quota"]:
        return (f"repositories already use {used / (1 << 30):.1f} GB of the "
                f"{lim['quota'] >> 30} GB allowed. Delete one, or raise the "
                f"limit in site settings")
    root = paths.root()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    free = shutil.disk_usage(root).free
    # The pack and the files exist side by side while one is unpacked.
    if free < 2 * lim["max_bytes"]:
        return (f"the server has {free / (1 << 30):.1f} GB of disk free, too "
                f"little to unpack a repository safely")
    return None


async def anchor(session: AsyncSession, repo: Repository) -> Target:
    """The `repo` target its findings hang from, made on first need."""
    t = await session.get(Target, repo.target_id) if repo.target_id else None
    if t is not None:
        return t
    if repo.provider == "upload":
        label = f"upload/{repo.id}"
    else:
        loc = urls.parse(repo.url, repo.access)
        label = f"{loc.host}/{loc.label}"
    label = "".join(c if c.isalnum() or c in "._:/-" else "-"
                    for c in label.lower())[:253]
    t = (await session.execute(select(Target).where(
        # Its findings are this project's own, whoever else shares a copy.
        Target.project_id == repo.project_id,       # holder only
        Target.host == label)
        .limit(1))).scalars().first()
    if t is None:
        t = Target(project_id=repo.project_id, host=label, kind="repo")
        session.add(t)
        await session.flush()
    repo.target_id = t.id
    return t


# ------------------------------------------------------------- the pull
async def ghosts(session: AsyncSession, project_id: int) -> list[Agent]:
    """Online Ghosts of this project whose build can pull, best first."""
    from ..routers.agents import OFFLINE_AFTER, _can_take
    rows = (await session.execute(
        select(Agent).where(Agent.project_id == project_id,
                            Agent.status != "disabled",
                            Agent.retired_at.is_(None),
                            Agent.last_seen >= datetime.now(UTC) - OFFLINE_AFTER)
        .order_by(Agent.priority, Agent.id))).scalars().all()
    return [a for a in rows if _can_take(a, KIND)]


async def live_pull(session: AsyncSession, repo_id: int) -> RepositoryPull | None:
    return (await session.execute(select(RepositoryPull).where(
        RepositoryPull.repository_id == repo_id,
        RepositoryPull.status.in_(LIVE)).limit(1))).scalars().first()


async def request_pull(session: AsyncSession, project: Project, repo: Repository,
                       *, user: User | None, source: str, via: str = "auto",
                       agent_id: int | None = None, ref: str | None = None,
                       full_history: bool = False,
                       then_scan: tuple[str, ...] = ()) -> RepositoryPull:
    """Queue a fetch. Caller commits."""
    if repo.provider == "upload":
        raise Refused("this repository was uploaded; upload a newer archive "
                      "to update it")
    if why := await refusal(session, project, repo):
        raise Refused(why, 403)
    if why := roe.refusal(project, KIND):
        raise Refused(why, 403)
    lim = await limits(session)
    if why := await quota_refusal(session, lim):
        raise Refused(why, 507)
    running = Refused("a pull of this repository is already running")
    if await live_pull(session, repo.id):
        raise running
    loc = urls.parse(repo.url, repo.access)
    ref = urls.check_ref(ref) if ref is not None else repo.ref
    pull = RepositoryPull(repository_id=repo.id, via="server", ref=ref,
                          full_history=full_history,
                          then_scan=",".join(then_scan) or None,
                          previous_commit=repo.commit,
                          requested_by=user.username if user else None)
    able = await ghosts(session, project.id) if via != "server" else []
    if agent_id is not None:
        able = [a for a in able if a.id == agent_id]
        if not able:
            raise Refused("that Ghost is not online in this project, or its "
                          "build cannot pull repositories")
    if via == "ghost" and not able:
        raise Refused("no online Ghost in this project can pull repositories")
    if able:
        g = able[0]
        pull.via, pull.source, pull.source_ip = "ghost", g.name, seen_as(g)
    else:
        # What this server cannot do, said now and not after a queue.
        if loc.scheme == "ssh":
            raise Refused("ssh addresses are pulled by a Ghost, and none that "
                          "can is online. Use the https address, or bring a "
                          "Ghost online")
        if repo.access == "exposed_git":
            raise Refused("an exposed .git directory is read by a Ghost, and "
                          "none that can is online")
        pull.source = "Oddjob server"
    # Serializes two clicks on one repository. Last, because the assistant's
    # transaction stays open after a refusal and would hold the row with it.
    await session.execute(select(Repository.id).where(
        Repository.id == repo.id).with_for_update())
    if await live_pull(session, repo.id):
        raise running
    session.add(pull)
    await session.flush()
    if able:
        t = AgentTask(
            agent_id=able[0].id, project_id=project.id,
            requested_by=user.id if user else None, kind=KIND, import_as=None,
            priority=PRIORITY_HIGH, status="queued",
            # What to fetch, with what, is collected over the sealed channel
            # by the Ghost holding the task. The tasks list shows this.
            args=json.dumps({"repository_id": repo.id, "pull_id": pull.id,
                             "repository": loc.label[:200]}))
        session.add(t)
        await session.flush()
        pull.task_id = t.id
    repo.status, repo.status_detail = "queued", None
    repo.ref, repo.full_history = ref, full_history
    await audit.record(session, source, "repository.pull", user=user,
                       project_code=project.code,
                       detail=f"pull of repository {repo.id} ({loc.label}) via "
                              f"{pull.source}; authorized by "
                              f"{repo.authorized_by} ({repo.authorized_basis})")
    return pull


def seen_as(a: Agent) -> str | None:
    """The address a provider will see this Ghost come from."""
    return a.outbound_ip or a.last_ip


async def fail(session: AsyncSession, pull: RepositoryPull, repo: Repository,
               why: str) -> None:
    pull.status, pull.error = "failed", why[:1000]
    pull.finished_at = datetime.now(UTC)
    # The copy already on disk is still good.
    repo.status = "ready" if repo.snapshot else "failed"
    repo.status_detail = f"The last pull failed: {why}"[:1000]


# ----------------------------------------------------------- the worker
def _bound() -> None:
    """In the forked child. Best effort, as `assetscan._bound_memory`."""
    os.setsid()
    for what, cap in ((resource.RLIMIT_AS, _MEMORY), (resource.RLIMIT_CORE, 0)):
        with contextlib.suppress(ValueError, OSError):
            resource.setrlimit(what, (cap, cap))


async def run_worker(job: dict, seconds: float) -> dict:
    """One job in `worker.py`. -> its answer, `error` set when it failed."""
    env = {k: os.environ[k] for k in
           ("PATH", "LANG", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR",
            "ODDJOB_ALLOW_LOOPBACK_TARGETS", "LD_LIBRARY_PATH") if k in os.environ}
    env["PYTHONPATH"] = str(_BACKEND) + (
        os.pathsep + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "app.repos.worker",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL, cwd=str(_BACKEND), env=env,
        preexec_fn=_bound)
    try:
        out, _ = await asyncio.wait_for(
            proc.communicate(json.dumps(job).encode()), seconds)
    except TimeoutError:
        return {"error": f"it took longer than {int(seconds // 60)} minutes"}
    finally:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            await proc.wait()
    try:
        ans = json.loads(out)
    except ValueError:
        return {"error": "it was too large to unpack within the memory allowed"}
    return ans if isinstance(ans, dict) else {"error": "it could not be read"}


async def ingest(session: AsyncSession, pull: RepositoryPull,
                 repo: Repository) -> None:
    """Fetch (server) or unpack (ghost, upload), then switch to the copy."""
    project = await session.get(Project, repo.project_id)
    lim = await limits(session)
    for why in (await refusal(session, project, repo),
                await quota_refusal(session, lim)):
        if why:
            await fail(session, pull, repo, why)
            discard(pull)
            await session.commit()
            return
    name = f"p{pull.id}"
    dest = paths.repo_dir(repo) / name
    paths.remove(dest)
    dest.mkdir(parents=True, mode=0o700)
    job: dict = {"dest": str(dest), "limits": lim}
    seconds = READ_SECONDS
    if pull.via == "server":
        loc = urls.parse(repo.url, repo.access)
        job |= {"job": "fetch", "url": loc.url, "ref": pull.ref,
                "full_history": pull.full_history,
                "pack": str(paths.incoming() / f"{pull.id}.pack")}
        try:
            got = await creds.reveal(session, repo)
        except creds.CredentialError as e:
            await fail(session, pull, repo, str(e))
            await session.commit()
            return
        if got:
            job |= {"username": urls.token_username(repo.provider, got[1]),
                    "secret": got[2]}
        discard(pull)
        seconds += FETCH_SECONDS
        pull.status, repo.status = "fetching", "pulling"
    elif pull.via == "upload":
        job |= {"job": "archive", "archive": str(paths.incoming() / f"{pull.id}.archive")}
        pull.status, repo.status = "reading", "pulling"
    else:
        meta = json.loads((paths.incoming() / f"{pull.id}.json").read_text())
        job |= {"job": "pack", "pack": str(paths.incoming() / f"{pull.id}.pack"), **meta}
        pull.status, repo.status = "reading", "pulling"
    pid, rid, code = pull.id, repo.id, project.code
    await session.commit()
    await changed(code)
    try:
        ans = await run_worker(job, seconds)
    finally:
        job.clear()
    # Minutes may have passed: the row can be gone.
    session.expire_all()
    pull = await session.get(RepositoryPull, pid)
    repo = await session.get(Repository, rid)
    if pull is None or repo is None:
        paths.remove(dest)
        return
    discard(pull)
    if ans.get("error"):
        paths.remove(dest)
        await fail(session, pull, repo, str(ans["error"]))
        await session.commit()
        await changed(code)
        return
    await _switch(session, pull, repo, name, ans)
    await session.commit()
    keep = repo.snapshot
    for old in paths.repo_dir(repo).iterdir():
        if old.name != keep:
            await asyncio.to_thread(paths.remove, old)
    await changed(code)


def discard(pull: RepositoryPull) -> None:
    for ext in ("pack", "json", "archive"):
        with contextlib.suppress(OSError):
            (paths.incoming() / f"{pull.id}.{ext}").unlink()


def _diff(old: dict | None, new: dict) -> list[str]:
    return sorted(p for p, v in new.items()
                  if old is None or old.get(p, [None])[0] != v[0])


async def _switch(session: AsyncSession, pull: RepositoryPull, repo: Repository,
                  name: str, ans: dict) -> None:
    """Make the new copy the one the row names. Caller commits."""
    try:
        old = await asyncio.to_thread(paths.manifest, repo)
    except paths.Gone:
        old = None
    before = {}
    spots = (await session.execute(select(
        Vuln.id, Vuln.file_path, Vuln.line_number).where(
            Vuln.repository_id == repo.id, Vuln.triage_commit.is_not(None),
            Vuln.recheck_commit.is_(None),
            Vuln.file_path.is_not(None)))).all() if old else []
    for vid, path, line in spots:
        before[vid] = await asyncio.to_thread(_near, repo, path, line)
    was = repo.commit
    repo.snapshot, repo.commit = name, ans["commit"]
    new = await asyncio.to_thread(paths.manifest, repo)
    diff = _diff(old, new)
    (paths.repo_dir(repo) / name / "changed.json").write_text(
        json.dumps({"since": was if old is not None else None, "paths": diff}))
    # A verdict was about certain lines. When they are no longer there it
    # stands, and asks to be looked at again; it is never reused silently.
    moved = []
    for vid, path, _ in spots:
        if path in new and old.get(path, [None])[0] == new[path][0]:
            continue
        text = before[vid]
        body = await asyncio.to_thread(_whole, repo, path)
        if text is None or body is None or text not in body:
            moved.append(vid)
    if moved:
        await session.execute(update(Vuln).where(Vuln.id.in_(moved)).values(
            recheck_commit=repo.commit))
    at = ans.get("committed_at")
    now = datetime.now(UTC)
    with contextlib.suppress(OverflowError, OSError, ValueError, TypeError):
        repo.committed_at = datetime.fromtimestamp(at, UTC) if at else None
    repo.commits = ans.get("commits")
    repo.size_bytes, repo.file_count = int(ans["bytes"]), int(ans["files"])
    repo.skipped = json.dumps(ans["skipped"]) if ans.get("skipped") else None
    if ans.get("default_branch"):
        repo.default_branch = str(ans["default_branch"])[:255]
    repo.pulled_at, repo.status, repo.status_detail = now, "ready", None
    pull.status, pull.commit, pull.finished_at = "done", repo.commit, now
    pull.previous_commit, pull.error = was, None
    pull.size_bytes = repo.size_bytes
    pull.changed_files = len(diff) if old is not None else None
    await anchor(session, repo)
    # The code map is network-free and is what makes the page useful, so it
    # follows every pull. Scanners run only when somebody asked for them.
    # The standing order is somebody asking for them after every pull.
    asked = [x for x in (pull.then_scan or "").split(",") if x]
    project = await session.get(Project, repo.project_id)
    if project.auto_repo_scan:
        asked = list(dict.fromkeys((*asked, *SCANNERS)))
    for tool in ("map", *asked):
        await queue_scan(session, repo, tool, by=pull.requested_by,
                         changed_only=old is not None and tool in ("semgrep", "trufflehog"),
                         history=tool == "trufflehog" and pull.full_history)
    from . import review
    await review.after_pull(session, project, repo)


def _near(repo: Repository, path: str, line: int | None) -> str | None:
    """The line a verdict was about, with one either side."""
    body = _whole(repo, path)
    if body is None or not line:
        return body
    return "\n".join(body.split("\n")[max(0, line - 2):line + 1])


def _whole(repo: Repository, path: str) -> str | None:
    try:
        return paths.text(repo, path)
    except (paths.Gone, OSError):
        return None


async def queue_scan(session: AsyncSession, repo: Repository, tool: str, *,
                     by: str | None, changed_only: bool = False,
                     history: bool = False) -> RepositoryScan:
    """Queue one scanner, or return the one already waiting."""
    live = (await session.execute(select(RepositoryScan).where(
        RepositoryScan.repository_id == repo.id, RepositoryScan.tool == tool,
        RepositoryScan.status == "queued").limit(1))).scalars().first()
    if live is not None:
        live.changed_only = live.changed_only and changed_only
        live.history = live.history or history
        return live
    s = RepositoryScan(repository_id=repo.id, tool=tool, commit=repo.commit,
                       changed_only=changed_only, history=history,
                       requested_by=by)
    session.add(s)
    await session.flush()
    return s


async def standing_order(session: AsyncSession) -> int:
    """`Project.auto_repo_scan`: pull again what was last pulled long enough
    ago. The scans follow from the pull (`_switch`). -> pulls queued.

    Only what a person has already authorized and pulled once. An exposed
    `.git` is a person's click every time, and an upload has nowhere to be
    pulled from. A refusal waits for the next interval like a failure does,
    so a Ghost being offline is not asked about every few seconds.
    """
    from ..routers.settings import load_all
    hours = (await load_all(session)).get("repos.repull_hours")
    hours = max(1, hours) if isinstance(hours, int) else 24
    now = datetime.now(UTC)
    last = (select(func.max(RepositoryPull.created_at))
            .where(RepositoryPull.repository_id == Repository.id).scalar_subquery())
    rows = (await session.execute(
        select(Repository, Project).join(Project, Project.id == Repository.project_id)
        .where(Project.auto_repo_scan.is_(True), Project.status == "active",
               Repository.provider != "upload", Repository.access != "exposed_git",
               Repository.authorized_at.is_not(None), Repository.snapshot.is_not(None),
               last < now - timedelta(hours=hours))
        .order_by(Repository.pulled_at).limit(20))).all()
    made = 0
    for repo, project in rows:
        if _held.get(repo.id, now) > now:
            continue
        rid, code = repo.id, project.code
        try:
            await request_pull(session, project, repo, user=None, source="automation",
                               full_history=repo.full_history)
        except (Refused, urls.BadLocation) as e:
            await session.rollback()
            _held[rid] = now + timedelta(minutes=30)
            log.info("standing order: repository %s not pulled: %s", rid, e)
            return made      # the rollback expired the other rows
        await session.commit()
        await changed(code)
        made += 1
    return made


#: repository id -> when the standing order may ask about it again.
_held: dict[int, datetime] = {}


async def source_refusal(session: AsyncSession, audience: str,
                         project: Project) -> str | None:
    """Why source code may not go to a model, or None.

    `audience` is who is asking: "person" (the browser), "agent" (the
    assistant, whose provider this site chose) or "mcp" (somebody's own
    client, whose model this site knows nothing about).

    A project can have its own provider and a list of others to fall back
    to. "Local only" asks that every one of them is local: the fallback is
    tried with the same prompt.
    """
    if audience == "person":
        return None
    from ..routers.settings import load_all
    cfg = await load_all(session)
    mode = cfg.get("agent.source_code") or "configured"
    if mode == "never":
        return ("reading repository files is off for models on this site "
                "(Site Config, Agent)")
    if mode == "local" and (audience == "mcp" or any(
            p != "local" for p, _ in await _models(session, project))):
        return ("this site sends source code to a local model only, and this is "
                "not one (Site Config, Agent)")
    return None


async def _models(session: AsyncSession, project: Project) -> list[tuple[str, str]]:
    """(provider, model) this project uses, then the ones it falls back to."""
    from ..routers.agent import _resolve_with_failover
    return [(c[0], c[2]) for c in await _resolve_with_failover(session, project)]


async def source_model(session: AsyncSession, project: Project) -> dict:
    """Which model would read the source, for the notice beside the button."""
    models = await _models(session, project)
    provider, model = models[0] if models else (None, None)
    return {"provider": provider, "model": model,
            "local": bool(models) and all(p == "local" for p, _ in models),
            "fallbacks": [f"{p}, {m}" for p, m in models[1:]],
            "refusal": await source_refusal(session, "agent", project)}


async def code_map(session: AsyncSession, repo: Repository, limit: int = 150) -> dict:
    """What is known of the code without reading it: where it answers, what it
    talks to, what the scanners said. The text in it is the repository's."""
    leads = (await session.execute(select(RepositoryLead).where(
        RepositoryLead.repository_id == repo.id, RepositoryLead.state != "dismissed")
        .order_by(RepositoryLead.kind.desc(), RepositoryLead.value))).scalars().all()
    by: dict[str, list] = {"route": [], "host": [], "spec": []}
    for r in leads:
        by[r.kind].append({"value": f"{r.detail} {r.value}" if r.kind == "route" and r.detail
                           else r.value, "at": f"{r.file_path}:{r.line_number or 1}"})
    vulns = (await session.execute(select(Vuln).where(
        Vuln.repository_id == repo.id, Vuln.triage != "false_positive")
        .order_by(Vuln.id.desc()).limit(limit))).scalars().all()
    deps = (await session.execute(select(RepositoryDependency).where(
        RepositoryDependency.repository_id == repo.id,
        RepositoryDependency.advisories.is_not(None),
        RepositoryDependency.advisories != "[]").limit(limit))).scalars().all()
    from .checks import catalog
    known = catalog()

    def seen(v: Vuln) -> dict:
        out = {"id": v.id, "title": v.title, "severity": v.severity,
               "at": f"{v.file_path}:{v.line_number or 1}"}
        if v.code_confirmed_commit:
            out["confirmed_in_code"] = True
        return out
    # How to tell, on a running host, that the flaw is there: advice from the
    # check. What may be sent is decided by the session's own rules.
    slugs = set((await session.execute(select(RepositoryReviewCandidate.slugs).where(
        RepositoryReviewCandidate.vuln_id.in_([v.id for v in vulns] or [0])))).scalars())
    proof = {s: known[s].proof for x in slugs for s in json.loads(x)
             if s in known and known[s].proof}
    return {"repository_id": repo.id, "commit": repo.commit, "files": repo.file_count,
            **({"how_a_live_proof_looks": proof} if proof else {}),
            "routes": by["route"][:limit], "hosts": by["host"][:limit],
            "api_descriptions": by["spec"][:limit],
            "findings": [seen(v) for v in vulns],
            "vulnerable_dependencies": [
                {"name": d.name, "version": d.version, "in": d.file_path,
                 "advisories": json.loads(d.advisories)} for d in deps],
            "not_listed": {k: len(v) - limit for k, v in by.items() if len(v) > limit}}


async def changed(project_code: str) -> None:
    await broker.publish("repositories", action="update", project=project_code)


async def delete(session: AsyncSession, repo: Repository) -> Path:
    """Delete the record. -> the directory to remove once that commits."""
    where = paths.repo_dir(repo)
    for t in (await session.execute(select(AgentTask).join(
            RepositoryPull, RepositoryPull.task_id == AgentTask.id).where(
            RepositoryPull.repository_id == repo.id,
            AgentTask.status == "queued"))).scalars():
        t.status, t.error = "cancelled", "the repository was deleted"
        t.finished_at = datetime.now(UTC)
    await session.delete(repo)
    return where
