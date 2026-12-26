"""One background task: unpack what arrived, then scan it, in order.

One at a time on purpose. Unpacking and scanning are disk and CPU on the
machine that also answers requests. State is in the rows, so a restart
picks up where it was: an interrupted pull or scan is simply run again.
`ODDJOB_REPO_WORKER=0` switches it off.
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re

from sqlalchemy import func, select, update

from ..db import SessionLocal
from ..models import AgentTask, Project, Repository, RepositoryPull, RepositoryScan
from . import paths, scans, service

log = logging.getLogger(__name__)
IDLE = 15


def enabled() -> bool:
    return os.environ.get("ODDJOB_REPO_WORKER", "1") != "0"


async def take_result(session, t: AgentTask) -> None:
    """A Ghost finished (or gave up on) a `repo_pull`. Caller commits.

    What the Ghost says about the pack is checked for shape here and for
    truth when the pack is read; it chooses no path and no address.
    """
    pull = (await session.execute(select(RepositoryPull).where(
        RepositoryPull.task_id == t.id))).scalars().first()
    if pull is None or pull.status not in ("queued", "fetching"):
        return
    repo = await session.get(Repository, pull.repository_id)
    if t.status != "done":
        await service.fail(session, pull, repo,
                           (t.error or t.summary or f"the task was {t.status}")[:600])
        service.discard(pull)
        return
    try:
        d = json.loads(t.output or "")
        oid = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
        meta = {"object": d["object"], "sha256": d["sha256"],
                "shallow": list(d.get("shallow") or [])[:200_000],
                "refs": dict(d.get("refs") or {})}
        ok = all(isinstance(x, str) and oid.fullmatch(x) for x in (
            meta["object"], meta["sha256"], *meta["shallow"], *meta["refs"].values()))
    except (ValueError, KeyError, TypeError):
        ok, d, meta = False, {}, {}
    pack = paths.incoming() / f"{pull.id}.pack"
    if not ok or not pack.is_file():
        await service.fail(session, pull, repo, "the Ghost's copy did not arrive")
        service.discard(pull)
        return
    (paths.incoming() / f"{pull.id}.json").write_text(json.dumps(meta))
    if isinstance(d.get("default_branch"), str):
        repo.default_branch = d["default_branch"][:255] or repo.default_branch
    if isinstance(d.get("host_key"), str) and repo.cred_kind == "deploy_key" \
            and not repo.ssh_host_key:
        # Trusted on first use, then pinned: a later change is refused.
        repo.ssh_host_key = d["host_key"][:2000]
    pull.status = "received"


class Worker:
    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self.event = asyncio.Event()

    def wake(self) -> None:
        self.event.set()

    async def recover(self) -> None:
        """Put back what a restart interrupted, and drop orphaned files."""
        async with SessionLocal() as s:
            await s.execute(update(RepositoryPull).where(
                RepositoryPull.via == "server",
                RepositoryPull.status.in_(("fetching", "reading")))
                .values(status="queued"))
            await s.execute(update(RepositoryPull).where(
                RepositoryPull.via != "server",
                RepositoryPull.status == "reading").values(status="received"))
            await s.execute(update(RepositoryScan).where(
                RepositoryScan.status == "running").values(status="queued"))
            await s.commit()
            have = set((await s.execute(select(Repository.id))).scalars())
            newest = max(have, default=0)
            waiting = set((await s.execute(select(RepositoryPull.id).where(
                RepositoryPull.status.in_(service.LIVE)))).scalars())
        await asyncio.to_thread(self._orphans, have, newest, waiting)

    @staticmethod
    def _orphans(have: set[int], newest: int, waiting: set[int]) -> None:
        root = paths.root()
        if not root.is_dir():
            return
        for f in paths.incoming().iterdir():
            if f.stem.isdigit() and int(f.stem) not in waiting:
                with contextlib.suppress(OSError):
                    f.unlink()
        for p in root.iterdir():
            if not p.name.isdigit():
                continue
            for r in p.iterdir():
                # Only ids this database has moved past. An empty or older
                # database pointed at the volume must not empty it.
                if r.name.isdigit() and int(r.name) not in have and int(r.name) < newest:
                    log.info("removing the files of deleted repository %s", r.name)
                    paths.remove(r)

    async def tick(self) -> bool:
        """One piece of work. -> True if there was any."""
        async with SessionLocal() as s:
            # A cancelled, lost or deleted Ghost task never calls back.
            rows = (await s.execute(
                select(RepositoryPull, AgentTask)
                .outerjoin(AgentTask, AgentTask.id == RepositoryPull.task_id)
                .where(RepositoryPull.via == "ghost",
                       RepositoryPull.status.in_(("queued", "fetching")),
                       func.coalesce(AgentTask.status, "gone").in_(
                           ("failed", "cancelled", "done", "gone"))))).all()
            for pull, t in rows:
                repo = await s.get(Repository, pull.repository_id)
                if t is None:
                    await service.fail(s, pull, repo, "the Ghost task was deleted")
                else:
                    await take_result(s, t)
                pr = await s.get(Project, repo.project_id)
                await s.commit()
                await service.changed(pr.code)
            pull = (await s.execute(select(RepositoryPull).where(
                ((RepositoryPull.via == "server") & (RepositoryPull.status == "queued"))
                | (RepositoryPull.status == "received"))
                .order_by(RepositoryPull.id).limit(1))).scalars().first()
            if pull is not None:
                pid = pull.id
                try:
                    await service.ingest(s, pull, await s.get(Repository, pull.repository_id))
                except Exception as e:               # noqa: BLE001
                    log.exception("repository pull %s failed", pid)
                    await s.rollback()
                    pull = await s.get(RepositoryPull, pid)
                    if pull is not None:
                        repo = await s.get(Repository, pull.repository_id)
                        await service.fail(s, pull, repo, "stopped by an internal "
                                           f"error ({type(e).__name__})")
                        service.discard(pull)
                        await s.commit()
                return True
            scan = (await s.execute(select(RepositoryScan).where(
                RepositoryScan.status == "queued")
                .order_by(RepositoryScan.id).limit(1))).scalars().first()
            if scan is not None:
                await scans.run(s, scan)
                return True
            if await service.standing_order(s):
                return True
        return False

    async def _loop(self) -> None:
        errors = 0
        with contextlib.suppress(Exception):
            await self.recover()
        while True:
            try:
                self.event.clear()
                while await self.tick():
                    await asyncio.sleep(0)
                errors = 0
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self.event.wait(), IDLE)
            except asyncio.CancelledError:
                raise
            except Exception:                        # noqa: BLE001
                errors += 1
                log.exception("repository worker iteration failed")
                await asyncio.sleep(min(30 * errors, 600))

    def start(self) -> None:
        if enabled() and (self.task is None or self.task.done()):
            self.task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self.task is not None:
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.task


worker = Worker()
