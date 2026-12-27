"""The scanners, over a copy that is already here.

The same opengrep and trufflehog the web asset sweep runs, through the
same functions (`assetwork.scan_batch`, `assetwork.file_finding`), so a
finding from source code is triaged, held, exported and its secret
verified exactly as one from a page is. Two things are done differently:

  * the fingerprint is made from the repository, rule, path and the TEXT
    of the line, so code moving down a file is the same finding and
    changed code is another one;
  * a changed-files scan never records a sweep. It did not look at the
    rest, and `lifecycle` would read a sweep as "the others are gone".
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
from datetime import UTC, datetime
from pathlib import Path

import httpx
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import assetscan, lifecycle, manifest
from ..assetwork import file_finding, scan_batch
from ..events import broker
from ..models import (
    Project,
    Repository,
    RepositoryDependency,
    RepositoryLead,
    RepositoryScan,
)
from . import codemap, paths, service, urls

log = logging.getLogger(__name__)

BATCH_FILES = 150
BATCH_BYTES = 6 * 1024 * 1024
#: Longer files are generated or data; the rules take minutes on them.
CODE_FILE = 1024 * 1024
OSV_API = "https://api.osv.dev/v1"
OSV_BATCH = 500
MAX_ADVISORIES = 400


class ScanFailed(Exception):
    """Did not finish, in words for a person."""


async def run(session: AsyncSession, scan: RepositoryScan) -> None:
    """One queued scan, start to end. Commits."""
    repo = await session.get(Repository, scan.repository_id)
    project = await session.get(Project, repo.project_id)
    scan.status, scan.started_at = "running", datetime.now(UTC)
    scan.commit = repo.commit
    sid, code = scan.id, project.code
    await session.commit()
    await service.changed(code)
    try:
        # Authorisation can have been withdrawn since the pull.
        if why := await service.refusal(session, project, repo):
            raise ScanFailed(why)
        await {"semgrep": _semgrep, "trufflehog": _trufflehog, "osv": _osv,
               "map": _map}[scan.tool](session, repo, scan)
        scan.status = "done"
    except (ScanFailed, paths.Gone) as e:
        await session.rollback()
        scan = await session.get(RepositoryScan, sid)
        if scan is None:
            return
        scan.status, scan.detail = "failed", str(e)[:1000]
    except Exception as e:                           # noqa: BLE001
        log.exception("repository scan %s failed", sid)
        await session.rollback()
        scan = await session.get(RepositoryScan, sid)
        if scan is None:
            return
        scan.status = "failed"
        scan.detail = f"stopped by an internal error ({type(e).__name__})"
    scan.finished_at = datetime.now(UTC)
    found = scan.new_findings
    await session.commit()
    await service.changed(code)
    if found is not None:
        await broker.publish("vulns", action="update", project=code)


def _changed(repo: Repository) -> tuple[str | None, set[str]]:
    try:
        d = json.loads((paths.snapshot_dir(repo) / "changed.json").read_text("utf-8"))
        return d.get("since"), set(d.get("paths") or [])
    except (OSError, ValueError):
        return None, set()


async def _scope(session: AsyncSession, repo: Repository, scan: RepositoryScan,
                 files: list[str]) -> list[str]:
    """The files this scan reads: all, or those changed since the last.

    Only when the last finished scan was of the commit the change list
    starts from. Otherwise some changes were never read, and the scan
    quietly becomes a full one.
    """
    if not scan.changed_only:
        return files
    since, diff = await asyncio.to_thread(_changed, repo)
    last = (await session.execute(select(RepositoryScan.commit).where(
        RepositoryScan.repository_id == repo.id, RepositoryScan.tool == scan.tool,
        RepositoryScan.status == "done")
        .order_by(RepositoryScan.id.desc()).limit(1))).scalar_one_or_none()
    if since is None or last != since:
        scan.changed_only = False
        return files
    return [p for p in files if p in diff]


def _batches(repo: Repository, files: list[str], cap: int):
    """(id, path, body) lists, bounded by count and size."""
    batch: list[tuple[int, str, str]] = []
    size = 0
    for i, p in enumerate(files):
        body = paths.text(repo, p)
        if not body or len(body) > cap:
            continue
        if batch and (len(batch) >= BATCH_FILES or size + len(body) > BATCH_BYTES):
            yield batch
            batch, size = [], 0
        batch.append((i, p, body))
        size += len(body)
    if batch:
        yield batch


async def _sweep(session: AsyncSession, repo: Repository, scan: RepositoryScan,
                 scanner: str) -> None:
    if scan.changed_only:
        return
    sha, detail = manifest.build(scanner)
    now = datetime.now(UTC)
    await lifecycle.remember_manifest(session, scanner, sha, detail, now)
    await lifecycle.record_sweep(session, repo.project_id, repo.target_id,
                                 scanner, now, sha)


async def _file(session: AsyncSession, repo: Repository, f: assetscan.Finding,
                commit: str | None = None) -> bool:
    commit = commit or repo.commit
    link = urls.web_link(repo.provider, repo.url, commit, f.path, f.line)
    where = link or (repo.url if repo.provider != "upload" else repo.name)
    v, new = await file_finding(session, repo.target_id, f, where)
    v.repository_id, v.repo_commit = repo.id, commit
    return new


async def _semgrep(session: AsyncSession, repo: Repository,
                   scan: RepositoryScan) -> None:
    if not assetscan.available().get("opengrep"):
        raise ScanFailed("semgrep rules (opengrep) are not installed on this server")
    every = await asyncio.to_thread(paths.manifest, repo)
    code = [p for p in every if not codemap.vendored(p) and assetscan.rules_for(p)]
    files = await _scope(session, repo, scan, code)
    left_out = len(every) - len(code)
    found = new = read = 0
    failed = 0
    batches = _batches(repo, files, CODE_FILE)
    while (batch := await asyncio.to_thread(next, batches, None)) is not None:
        got, ok = await scan_batch(batch, frozenset({"opengrep"}))
        failed += 0 if ok else len(batch)
        read += len(batch)
        bodies = {i: body.split("\n") for i, _, body in batch}
        for i, items in got.items():
            seen: dict[tuple, int] = {}
            for f in items:
                lines = bodies[i]
                text = lines[f.line - 1].strip() if f.line and f.line <= len(lines) else ""
                n = seen[(f.rule, text)] = seen.get((f.rule, text), 0) + 1
                f = dataclasses.replace(f, fingerprint=assetscan.fingerprint(
                    "repo", repo.id, f.rule, f.path, text, n))
                new += await _file(session, repo, f)
                found += 1
        await session.commit()
    scan.files, scan.findings, scan.new_findings = read, found, new
    notes = [f"{left_out} vendored or unsupported files not read"] if left_out else []
    if len(files) > read:
        notes.append(f"{len(files) - read} empty, binary or very large files not read")
    if failed:
        # Never a clean result, and never a sweep: part of it was not looked at.
        scan.detail = f"the scanner did not finish on {failed} of {read} files"
        if failed == read:
            raise ScanFailed(scan.detail)
        notes.insert(0, scan.detail)
    else:
        await _sweep(session, repo, scan, "opengrep")
    scan.detail = "; ".join(notes) or None


async def _trufflehog(session: AsyncSession, repo: Repository,
                      scan: RepositoryScan) -> None:
    if not assetscan.available().get("trufflehog"):
        raise ScanFailed("trufflehog is not installed on this server")
    every = await asyncio.to_thread(paths.manifest, repo)
    files = await _scope(session, repo, scan, list(every))
    done: set[str] = set()
    counts = {"found": 0, "new": 0, "read": 0, "failed": 0}

    async def sweep(batches, commits: dict[int, str] | None) -> None:
        while (batch := await asyncio.to_thread(next, batches, None)) is not None:
            got, ok = await scan_batch(batch, frozenset({"trufflehog"}))
            counts["failed"] += 0 if ok else len(batch)
            counts["read"] += len(batch)
            for i, items in got.items():
                for f in items:
                    # One key is one finding, wherever and how often it is.
                    fp = assetscan.fingerprint("repo-secret", repo.id, f.rule,
                                               f.secret or f"{f.path}:{f.line}")
                    if fp in done:
                        continue
                    done.add(fp)
                    f = dataclasses.replace(f, fingerprint=fp)
                    at = commits.get(i) if commits else None
                    if at:
                        f = dataclasses.replace(f, detail=(
                            f"{f.detail}\n\nIt is not in the current files. It "
                            f"was committed in {at} and is still in the "
                            f"repository's history, so removing it from the "
                            f"file did not take it back."))
                    counts["new"] += await _file(session, repo, f, at)
                    counts["found"] += 1
            await session.commit()

    await sweep(_batches(repo, files, paths.TEXT_CAP), None)
    notes = []
    if scan.history and repo.provider == "upload":
        notes.append("an uploaded archive has no history to read")
    elif scan.history:
        notes.append(await _history(session, repo, sweep))
    elif repo.commits and repo.commits > 1:
        notes.append("current files only; history was not read")
    scan.files, scan.findings, scan.new_findings = (
        counts["read"], counts["found"], counts["new"])
    if counts["failed"]:
        notes.insert(0, f"the scanner did not finish on {counts['failed']} files")
        if counts["failed"] == counts["read"]:
            raise ScanFailed(notes[0])
    elif scan.history or not repo.commits or repo.commits <= 1:
        await _sweep(session, repo, scan, "trufflehog")
    scan.detail = "; ".join(notes) or None


async def _history(session: AsyncSession, repo: Repository, sweep) -> str:
    lim = await service.limits(session)
    snap = await asyncio.to_thread(paths.snapshot_dir, repo)
    dest = snap.with_name(f"{snap.name}.history")
    await asyncio.to_thread(paths.remove, dest)
    try:
        ans = await service.run_worker(
            {"job": "history", "snapshot": str(snap), "dest": str(dest),
             "max_file_bytes": paths.TEXT_CAP, "max_bytes": lim["max_bytes"],
             "max_files": lim["max_files"]}, service.READ_SECONDS)
        if ans.get("error"):
            raise ScanFailed(f"the history could not be read: {ans['error']}")
        index = json.loads((dest / "index.json").read_text("utf-8"))
        await sweep(_versions(dest, index),
                    {i: e["commit"] for i, e in enumerate(index)})
    finally:
        await asyncio.to_thread(paths.remove, dest)
    note = f"{ans['versions']} earlier file versions in {ans['commits']} commits read"
    if ans["shallow"]:
        note += " (this copy is shallow: pull with full history to read the rest)"
    return note + (f"; {ans['cut']}" if ans.get("cut") else "")


def _versions(dest: Path, index: list[dict]):
    batch, size = [], 0
    for i, e in enumerate(index):
        body = (dest / str(i)).read_bytes().decode("utf-8", "replace")
        if batch and (len(batch) >= BATCH_FILES or size + len(body) > BATCH_BYTES):
            yield batch
            batch, size = [], 0
        batch.append((i, e["path"], body))
        size += len(body)
    if batch:
        yield batch


# ---------------------------------------------------------- the code map
async def _map(session: AsyncSession, repo: Repository,
               scan: RepositoryScan) -> None:
    snap = await asyncio.to_thread(paths.snapshot_dir, repo)
    ans = await service.run_worker(
        {"job": "map", "snapshot": str(snap)}, service.READ_SECONDS)
    if ans.get("error"):
        raise ScanFailed(ans["error"])
    now = {codemap.lead_key(d["kind"], d["value"], d["detail"]): d
           for d in reversed(ans["leads"])}
    have = {r.key: r for r in (await session.execute(select(RepositoryLead).where(
        RepositoryLead.repository_id == repo.id))).scalars()}
    for key, d in now.items():
        r = have.pop(key, None)
        if r is None:
            r = RepositoryLead(repository_id=repo.id, key=key, kind=d["kind"],
                               value=d["value"][:1000], detail=d["detail"])
            session.add(r)
        r.file_path, r.line_number = d["path"][:1024], d["line"]
        r.commit = repo.commit
    # What the code no longer says goes, unless a person decided about it.
    gone = [r.id for r in have.values() if r.state == "new"]
    if gone:
        await session.execute(delete(RepositoryLead).where(RepositoryLead.id.in_(gone)))
    deps = {codemap.dep_key(*d): d for d in ans["dependencies"]}
    old = {r.key: r for r in (await session.execute(select(RepositoryDependency).where(
        RepositoryDependency.repository_id == repo.id))).scalars()}
    for key, (eco, name, version, path) in deps.items():
        if old.pop(key, None) is None:
            session.add(RepositoryDependency(
                repository_id=repo.id, key=key, ecosystem=eco, name=name,
                version=version, file_path=path[:1024]))
    if old:
        await session.execute(delete(RepositoryDependency).where(
            RepositoryDependency.id.in_([r.id for r in old.values()])))
    scan.files = ans["files"]
    scan.detail = (f"{len(now)} suggestions, {len(deps)} dependencies"
                   + ("; the first "
                      f"{codemap.MAX_LEADS} suggestions only" if ans["cut"] else ""))


# ------------------------------------------------------------------ osv
async def _osv(session: AsyncSession, repo: Repository,
               scan: RepositoryScan) -> None:
    lim = await service.limits(session)
    if not lim["osv"]:
        raise ScanFailed("checking dependencies against osv.dev is switched off "
                         "in site settings")
    # The list comes from the code map; make sure it is of THIS commit.
    await _map(session, repo, scan)
    # No transaction is held open across the calls to osv.dev.
    await session.commit()
    rows = (await session.execute(select(RepositoryDependency).where(
        RepositoryDependency.repository_id == repo.id))).scalars().all()
    packs: dict[tuple[str, str, str], list[RepositoryDependency]] = {}
    for r in rows:
        packs.setdefault((r.ecosystem, r.name, r.version), []).append(r)
    scan.findings = scan.new_findings = 0
    scan.files = len({r.file_path for r in rows})
    if not packs:
        scan.detail = "no lockfile this reads is in the repository"
        return
    try:
        hits, details = await _ask_osv(list(packs))
    except (httpx.HTTPError, ValueError, KeyError) as e:
        raise ScanFailed(f"osv.dev did not answer ({type(e).__name__})") from e
    for pack, where in packs.items():
        ids = hits.get(pack, [])
        for r in where:
            r.advisories = json.dumps(ids)
        if not ids:
            continue
        eco, name, version = pack
        known = [details[i] for i in ids if i in details]
        sev = max((d["severity"] for d in known), default="medium",
                  key=("info", "low", "medium", "high", "critical").index)
        cves = sorted({a for d in known for a in d["aliases"] if a.startswith("CVE-")})
        f = assetscan.Finding(
            scanner="osv", rule=ids[0][:128],
            title=f"{name} {version} has {len(ids)} known "
                  f"{'vulnerability' if len(ids) == 1 else 'vulnerabilities'}"
                  + (f" ({', '.join(cves[:3])})" if cves else ""),
            severity=sev, path=where[0].file_path, line=None,
            detail="\n".join(
                [f"The lockfile pins {name} {version} ({eco}). osv.dev lists:", ""]
                + [f"- {d['id']}"
                   + (f" ({', '.join(d['aliases'][:4])})" if d["aliases"] else "")
                   + (f": {d['summary']}" if d["summary"] else "")
                   + (f" Fixed in {', '.join(d['fixed'][:4])}." if d["fixed"] else "")
                   for d in known[:40]]
                + [f"- {i}" for i in ids if i not in details][:40]
                + ["", "A vulnerable version is present; whether the vulnerable "
                       "code is reachable has not been checked."]),
            fingerprint=assetscan.fingerprint("repo-dep", repo.id, eco, name, version))
        new = await _file(session, repo, f)
        scan.findings += 1
        scan.new_findings += new
    await _sweep(session, repo, scan, "osv")
    scan.detail = f"{len(packs)} packages checked against osv.dev"


async def _ask_osv(packs: list[tuple[str, str, str]]
                   ) -> tuple[dict[tuple, list[str]], dict[str, dict]]:
    """Names and versions go out; advisory ids come back."""
    hits: dict[tuple, list[str]] = {}
    async with httpx.AsyncClient(timeout=30, follow_redirects=False,
                                 headers={"User-Agent": "Oddjob"}) as http:
        for at in range(0, len(packs), OSV_BATCH):
            part = packs[at:at + OSV_BATCH]
            r = await http.post(f"{OSV_API}/querybatch", json={"queries": [
                {"package": {"ecosystem": e, "name": n}, "version": v}
                for e, n, v in part]})
            r.raise_for_status()
            for pack, res in zip(part, r.json()["results"], strict=True):
                ids = [str(v["id"])[:64] for v in (res or {}).get("vulns") or []]
                if ids:
                    hits[pack] = ids
        wanted = sorted({i for ids in hits.values() for i in ids})[:MAX_ADVISORIES]
        gate = asyncio.Semaphore(8)

        async def one(i: str) -> dict | None:
            async with gate:
                r = await http.get(f"{OSV_API}/vulns/{i}")
            return r.json() if r.status_code == 200 else None
        got = await asyncio.gather(*(one(i) for i in wanted))
    return hits, {i: _advisory(i, d) for i, d in zip(wanted, got, strict=True) if d}


_OSV_SEV = {"LOW": "low", "MODERATE": "medium", "MEDIUM": "medium",
            "HIGH": "high", "CRITICAL": "critical"}


def _advisory(i: str, d: dict) -> dict:
    sev = str((d.get("database_specific") or {}).get("severity") or "").upper()
    fixed = {str(e["fixed"])[:40] for a in d.get("affected") or []
             for r in a.get("ranges") or [] if r.get("type") != "GIT"
             for e in r.get("events") or [] if e.get("fixed")}
    return {"id": i, "severity": _OSV_SEV.get(sev, "medium"),
            "aliases": [str(a)[:40] for a in d.get("aliases") or []],
            "summary": str(d.get("summary") or "")[:200], "fixed": sorted(fixed)}
