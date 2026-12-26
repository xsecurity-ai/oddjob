"""Where pulled copies are kept, and reading them back.

    <root>/<project id>/<repository id>/<snapshot>/
        manifest.json    {path: [git blob id, bytes]} for what was kept
        tree/            the files
        git/             the pack, absent for an upload
    <root>/incoming/     packs and archives on their way in

On the data volume and not in Postgres: a repository is thousands of files
that are read by scanners as files. `<root>` is `ODDJOB_REPO_DIR`, or
`data/repos` beside the application, which is the volume the deployment
already mounts. **A database backup does not contain it** (docs/repositories.md).

A path from a caller is only ever used as a KEY into the manifest. What is
opened is a path this server wrote.
"""
from __future__ import annotations

import json
import os
import shutil
import time
from collections import OrderedDict
from pathlib import Path

from ..models import Repository

TEXT_CAP = 2 * 1024 * 1024
_cache: OrderedDict[str, dict[str, list]] = OrderedDict()


class Gone(Exception):
    """There is no copy, or no such file in it."""


def root() -> Path:
    env = os.environ.get("ODDJOB_REPO_DIR")
    return Path(env) if env else Path(__file__).resolve().parents[2] / "data" / "repos"


def project_dir(project_id: int) -> Path:
    return root() / str(int(project_id))


def repo_dir(repo: Repository) -> Path:
    return project_dir(repo.project_id) / str(int(repo.id))


def snapshot_dir(repo: Repository) -> Path:
    if not repo.snapshot:
        raise Gone("this repository has not been pulled yet")
    d = repo_dir(repo) / repo.snapshot
    if not (d / "manifest.json").is_file():
        raise Gone("the copy is not on this server's disk (a restored "
                   "database does not bring it); pull again")
    return d


def incoming() -> Path:
    d = root() / "incoming"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


def remove(path: Path) -> None:
    shutil.rmtree(path, ignore_errors=True)


def manifest(repo: Repository) -> dict[str, list]:
    """{path: [blob id, size]}. Blocking: call it in a thread."""
    d = snapshot_dir(repo)
    key = str(d)
    hit = _cache.get(key)
    if hit is None:
        hit = json.loads((d / "manifest.json").read_text("utf-8"))["files"]
        _cache[key] = hit
        while len(_cache) > 4:
            _cache.popitem(last=False)
    else:
        _cache.move_to_end(key)
    return hit


def _open(repo: Repository, path: str) -> bytes:
    if path not in manifest(repo):
        raise Gone("there is no such file in this copy")
    full = snapshot_dir(repo) / "tree" / path
    fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        return fh.read(TEXT_CAP + 1)


def text(repo: Repository, path: str) -> str | None:
    """A file as text, or None when it is binary. NULs never get through."""
    data = _open(repo, path)
    if b"\0" in data[:8000]:
        return None
    return data[:TEXT_CAP].decode("utf-8", "replace").replace("\0", "\ufffd")


def listing(repo: Repository, base: str = "") -> dict:
    """The direct children of one directory."""
    base = base.strip("/")
    lead = base + "/" if base else ""
    dirs: dict[str, int] = {}
    files = []
    for p, (sha, size) in manifest(repo).items():
        if not p.startswith(lead):
            continue
        head, slash, _ = p[len(lead):].partition("/")
        if slash:
            dirs[head] = dirs.get(head, 0) + 1
        else:
            files.append({"name": head, "path": p, "kind": "file",
                          "size": size, "sha": sha})
    if lead and not dirs and not files:
        raise Gone("there is no such directory in this copy")
    return {"path": base, "entries": [
        *({"name": d, "path": lead + d, "kind": "dir", "files": n}
          for d, n in sorted(dirs.items())),
        *sorted(files, key=lambda f: f["name"])]}


def read(repo: Repository, path: str, start: int = 1, count: int = 2000) -> dict:
    size = manifest(repo).get(path, [None, 0])[1]
    body = text(repo, path)
    out = {"path": path, "size": size, "commit": repo.commit}
    if body is None:
        return {**out, "binary": True, "lines": [], "total_lines": 0, "start": 1}
    lines = body.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    start = max(1, start)
    part = [ln.rstrip("\r")[:4000] for ln in lines[start - 1:start - 1 + count]]
    return {**out, "binary": False, "start": start, "lines": part,
            "total_lines": len(lines), "truncated": size > TEXT_CAP}


def search(repo: Repository, needle: str, *, under: str = "",
           limit: int = 200, seconds: float = 8.0) -> dict:
    """Case-insensitive fixed text, in names and contents.

    Fixed text and not a pattern: a pattern run over somebody else's files
    is how one request takes a worker for minutes.
    """
    want = needle.lower()
    lead = under.strip("/") + "/" if under.strip("/") else ""
    out: list[dict] = []
    seen = 0
    stop = time.monotonic() + seconds
    cut = None
    for p in manifest(repo):
        if not p.startswith(lead):
            continue
        if time.monotonic() > stop:
            cut = "stopped at the time limit"
            break
        seen += 1
        if want in p.lower():
            out.append({"path": p, "line": None, "text": None})
        body = text(repo, p)
        if body is not None and want in body.lower():
            for n, ln in enumerate(body.split("\n"), 1):
                if want in ln.lower():
                    at = max(0, ln.lower().find(want) - 100)
                    out.append({"path": p, "line": n, "text": ln[at:at + 300].strip()})
                    if len(out) >= limit:
                        break
        if len(out) >= limit:
            cut = f"the first {limit} matches"
            break
    return {"query": needle, "matches": out[:limit], "files_read": seen, "cut": cut}
