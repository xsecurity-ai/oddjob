"""Everything that parses repository bytes, in a process of its own.

`python -m app.repos.worker`: one JSON job on stdin, one JSON answer on
stdout. A process because

  * the bytes are hostile, and a decompression bomb should exhaust this
    process's memory limit and not the application's;
  * it is minutes of CPU, which on the application's one event loop is
    every request waiting (CLAUDE.md, and `app/dsworker.py`);
  * a credential handed over on stdin is in nobody's argument list or
    environment. The environment it runs with holds no secret at all.

What it writes is a directory of plain files. It creates no symbolic
link, sets no executable bit, reads no hook, attribute, filter or
submodule, and runs nothing.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import sys
import tarfile
import zipfile
from collections import Counter

#: Longest path and deepest directory written. Most filesystems stop at 255
#: bytes a component; the depth is about not walking a tree built to be walked.
MAX_PATH = 1000
MAX_DEPTH = 60
CHUNK = 1 << 20


class Refused(Exception):
    """A limit or a rule, in words for a person."""


class Out:
    """The copy being written, and every limit on it."""

    def __init__(self, root: str, limits: dict) -> None:
        self.root = root
        self.max_total = int(limits["max_bytes"])
        self.max_file = int(limits["max_file_bytes"])
        self.max_files = int(limits["max_files"])
        self.files: dict[str, list] = {}
        self.total = 0
        self.seen = 0
        self.skipped: Counter = Counter()
        os.makedirs(root, mode=0o700)

    def entry(self) -> None:
        """Count one entry of any kind. A tree that names itself over and
        over is a few hundred bytes and billions of these."""
        self.seen += 1
        if self.seen > self.max_files * 3:
            raise Refused(f"more than {self.max_files} files")

    def name(self, path: str) -> str | None:
        """The path to write to, or None with the reason counted."""
        parts = path.split("/")
        why = None
        if (not path or "\\" in path
                or any(ord(c) < 32 or 0x7f <= ord(c) < 0xa0
                       or 0xd800 <= ord(c) < 0xe000 for c in path)
                or any(p in ("", ".", "..") for p in parts)
                or parts[0][1:2] == ":"):
            why = "unsafe path"
        elif any(p.lower().rstrip(". ") == ".git" for p in parts):
            why = "git metadata"
        elif (len(path) > MAX_PATH or len(parts) > MAX_DEPTH
                or any(len(p.encode()) > 250 for p in parts)):
            why = "path too long"
        if why:
            self.skipped[why] += 1
            return None
        return path

    def write(self, path: str, chunks, declared: int) -> None:
        """One regular file. `chunks` is read only as far as the limits."""
        if len(self.files) >= self.max_files:
            raise Refused(f"more than {self.max_files} files")
        if declared > self.max_file:
            self.skipped["file too large"] += 1
            return
        full = os.path.join(self.root, *path.split("/"))
        try:
            os.makedirs(os.path.dirname(full), mode=0o700, exist_ok=True)
            fd = os.open(full, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0), 0o600)
        except (FileExistsError, NotADirectoryError, IsADirectoryError):
            # The same name twice, or a file where a directory is.
            self.skipped["name clash"] += 1
            return
        size = 0
        whole = []
        with os.fdopen(fd, "wb") as fh:
            for data in chunks:
                size += len(data)
                self.total += len(data)
                if self.total > self.max_total:
                    raise Refused(f"over the {self.max_total // (1 << 20)} MB "
                                  f"limit once unpacked")
                if size > self.max_file:
                    break
                fh.write(data)
                whole.append(data)
        if size > self.max_file:
            os.unlink(full)
            self.skipped["file too large"] += 1
            return
        # Git's own id for these bytes, so an upload and a pull compare.
        h = hashlib.sha1(b"blob %d\0" % size, usedforsecurity=False)
        for data in whole:
            h.update(data)
        self.files[path] = [h.hexdigest(), size]


# ----------------------------------------------------------------- git
def _commit_of(store, sha: bytes):
    """Follow an annotated tag to its commit."""
    from dulwich.objects import Commit, Tag
    for _ in range(5):
        obj = store[sha]
        if isinstance(obj, Commit):
            return obj
        if not isinstance(obj, Tag):
            break
        sha = obj.object[1]
    raise Refused("that name points at something that is not a commit")


def _walk(store, tree: bytes, out: Out) -> None:
    from dulwich.objects import Tree
    stack = [(tree, "")]
    while stack:
        sha, base = stack.pop()
        try:
            t = store[sha]
        except KeyError:
            out.skipped["missing from the copy"] += 1
            continue
        if not isinstance(t, Tree):
            continue
        for e in t.items():
            out.entry()
            path = out.name(base + e.path.decode("utf-8", "surrogateescape"))
            if path is None:
                continue
            if stat.S_ISDIR(e.mode):
                stack.append((e.sha, path + "/"))
            elif stat.S_IFMT(e.mode) == 0o160000:
                out.skipped["submodule"] += 1
            elif stat.S_ISLNK(e.mode):
                out.skipped["symbolic link"] += 1
            elif stat.S_ISREG(e.mode):
                try:
                    _, data = store.get_raw(e.sha)
                except KeyError:
                    out.skipped["missing from the copy"] += 1
                    continue
                if data.startswith(b"version https://git-lfs.github.com/"):
                    out.skipped["LFS pointer kept, file not fetched"] += 1
                out.write(path, [data], len(data))
            else:
                out.skipped["unusual entry"] += 1


def _commits(repo):
    """Every commit in the copy, newest first, tolerating a cut history."""
    from dulwich.walk import Walker
    store = repo.object_store
    shallow = set(repo.get_shallow())
    heads = sorted(set(repo.refs.as_dict().values()))
    for e in Walker(store, heads, get_parents=lambda c: [] if c.id in shallow
                    else [p for p in c.parents if p in store]):
        yield e.commit


def ingest_pack(job: dict) -> dict:
    """A pack file -> `<dest>/git` and `<dest>/tree`."""
    from dulwich.repo import Repo
    dest, pack = job["dest"], job["pack"]
    if job.get("sha256") and _sha256(pack) != job["sha256"]:
        raise Refused("the copy arrived damaged; pull again")
    git = os.path.join(dest, "git")
    os.makedirs(git, mode=0o700)
    repo = Repo.init_bare(git)
    try:
        f, commit, abort = repo.object_store.add_pack()
        try:
            with open(pack, "rb") as fh:
                shutil.copyfileobj(fh, f, CHUNK)
        except BaseException:
            abort()
            raise
        commit()
        os.unlink(pack)
        try:
            c = _commit_of(repo.object_store, job["object"].encode())
        except KeyError as e:
            raise Refused("the commit asked for is not in the copy") from e
        repo.refs[b"refs/heads/pulled"] = c.id
        repo.refs.set_symbolic_ref(b"HEAD", b"refs/heads/pulled")
        for i, sha in enumerate(sorted(set((job.get("refs") or {}).values()))):
            try:
                repo.refs[b"refs/heads/other-%d" % i] = _commit_of(
                    repo.object_store, sha.encode()).id
            except (KeyError, Refused):
                continue
        if job.get("shallow"):
            repo.update_shallow([s.encode() for s in job["shallow"]], None)
        out = Out(os.path.join(dest, "tree"), job["limits"])
        _walk(repo.object_store, c.tree, out)
        return _finish(dest, out, commit=c.id.decode(),
                       committed_at=int(c.commit_time),
                       commits=sum(1 for _ in _commits(repo)))
    finally:
        repo.close()


def _finish(dest: str, out: Out, **more) -> dict:
    if not out.files:
        why = ", ".join(f"{n} {k}" for k, n in out.skipped.most_common(4))
        raise Refused("there are no files in it that can be kept"
                      + (f" ({why})" if why else ""))
    with open(os.path.join(dest, "manifest.json"), "x", encoding="utf-8") as fh:
        json.dump({"files": out.files}, fh)
    return {"files": len(out.files), "bytes": _du(dest),
            "skipped": dict(out.skipped), **more}


def _du(path: str) -> int:
    return sum(os.lstat(os.path.join(d, f)).st_size
               for d, _, files in os.walk(path) for f in files)


def _sha256(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


# ------------------------------------------------------------- archives
def _read(fh, cap: int):
    """Chunks, stopping one byte past `cap`: enough to know it is over."""
    left = cap + 1
    while left > 0 and (data := fh.read(min(CHUNK, left))):
        left -= len(data)
        yield data


def ingest_archive(job: dict) -> dict:
    """A zip or tar -> `<dest>/tree`. Links, devices and nested archives
    are never followed; a member is a name and some bytes."""
    dest, path = job["dest"], job["archive"]
    digest = _sha256(path)
    out = Out(os.path.join(dest, "tree"), job["limits"])
    try:
        (_zip if zipfile.is_zipfile(path) else _tar)(path, out)
    except (zipfile.BadZipFile, zlib_error(), tarfile.TarError, EOFError,
            ValueError, NotImplementedError, RuntimeError, OSError) as e:
        raise Refused("that is not a zip or tar archive this can read") from e
    os.unlink(path)
    _unwrap(out)
    return _finish(dest, out, commit=digest, committed_at=None, commits=None)


def zlib_error():
    import zlib
    return zlib.error


def _zip(path: str, out: Out) -> None:
    with zipfile.ZipFile(path) as z:
        for i in z.infolist():
            out.entry()
            if i.is_dir():
                continue
            # `filename` has had a NUL and a backslash "corrected" already.
            name = out.name(i.orig_filename)
            if name is None:
                continue
            mode = i.external_attr >> 16
            if stat.S_ISLNK(mode):
                out.skipped["symbolic link"] += 1
            elif stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                out.skipped["unusual entry"] += 1
            elif i.flag_bits & 1:
                out.skipped["encrypted"] += 1
            elif i.file_size > out.max_file:
                out.skipped["file too large"] += 1
            else:
                with z.open(i) as fh:
                    # The declared size is the archive's claim; the bytes
                    # are counted as they come out.
                    out.write(name, _read(fh, out.max_file), i.file_size)


class _Counted:
    """The decompressed tar stream, refusing to run past the limit.

    Skipped members are read past too, so a bomb in one would otherwise
    cost its full size in time without ever being written."""

    def __init__(self, fh, cap: int) -> None:
        self.fh, self.left, self.cap = fh, cap, cap

    def read(self, n: int = -1) -> bytes:
        data = self.fh.read(n if n >= 0 else CHUNK)
        self.left -= len(data)
        if self.left < 0:
            raise Refused(f"over the {self.cap // (1 << 20)} MB limit once "
                          f"unpacked")
        return data


def _tar(path: str, out: Out) -> None:
    import bz2
    import gzip
    import lzma
    with open(path, "rb") as fh:
        head = fh.read(6)
    opener = (gzip.open if head[:2] == b"\x1f\x8b" else
              bz2.open if head[:3] == b"BZh" else
              lzma.open if head == b"\xfd7zXZ\0" else open)
    with opener(path, "rb") as raw, tarfile.open(
            fileobj=_Counted(raw, out.max_total * 2), mode="r|") as t:
        for m in t:
            out.entry()
            if m.isdir():
                continue
            if m.issym() or m.islnk():
                out.skipped["symbolic link"] += 1
                continue
            if not m.isreg() or m.issparse():
                out.skipped["unusual entry"] += 1
                continue
            name = out.name(m.name.removeprefix("./"))
            if name is None:
                continue
            fh = t.extractfile(m)
            if fh is not None:
                out.write(name, _read(fh, out.max_file), m.size)


def _unwrap(out: Out) -> None:
    """Drop the single top directory a provider's archive is wrapped in."""
    tops = {p.split("/", 1)[0] for p in out.files}
    if len(tops) != 1 or any("/" not in p for p in out.files):
        return
    inner = out.root + ".inner"
    os.rename(os.path.join(out.root, tops.pop()), inner)
    shutil.rmtree(out.root)
    os.rename(inner, out.root)
    out.files = {p.split("/", 1)[1]: v for p, v in out.files.items()}


# -------------------------------------------------------------- history
def history(job: dict) -> dict:
    """Write out every file version that is not in the current copy.

    For the secret scanner: a key removed in the next commit is still in
    the repository. Each version is attributed to the oldest commit in the
    copy that has it. Files are named by number; `index.json` maps them.
    """
    from dulwich.diff_tree import tree_changes
    from dulwich.repo import Repo
    src, dest = job["snapshot"], job["dest"]
    max_file, max_total = int(job["max_file_bytes"]), int(job["max_bytes"])
    with open(os.path.join(src, "manifest.json"), encoding="utf-8") as fh:
        seen = {v[0] for v in json.load(fh)["files"].values()}
    os.makedirs(dest, mode=0o700)
    index: list[dict] = []
    total = commits = 0
    cut = None
    repo = Repo(os.path.join(src, "git"))
    try:
        store = repo.object_store
        shallow = set(repo.get_shallow())
        for c in reversed(list(_commits(repo))):
            commits += 1
            parent = None
            if c.id not in shallow and c.parents and c.parents[0] in store:
                parent = store[c.parents[0]].tree
            for ch in tree_changes(store, parent, c.tree):
                new = ch.new
                if new is None or new.sha is None or not stat.S_ISREG(new.mode or 0):
                    continue
                sha = new.sha.decode()
                if sha in seen:
                    continue
                seen.add(sha)
                try:
                    _, data = store.get_raw(new.sha)
                except KeyError:
                    continue
                if len(data) > max_file or b"\0" in data[:8000]:
                    continue
                total += len(data)
                if total > max_total or len(index) >= int(job["max_files"]):
                    cut = "the size limit for reading history was reached"
                    break
                with open(os.path.join(dest, str(len(index))), "xb") as fh:
                    fh.write(data)
                index.append({"path": new.path.decode("utf-8", "replace")[:1000],
                              "commit": c.id.decode()})
            if cut:
                break
    finally:
        repo.close()
    with open(os.path.join(dest, "index.json"), "x", encoding="utf-8") as fh:
        json.dump(index, fh)
    return {"versions": len(index), "commits": commits,
            "shallow": bool(shallow), "cut": cut}


def fetch(job: dict) -> dict:
    from . import gitfetch
    got = gitfetch.fetch(job["url"], job["pack"], ref=job.get("ref"),
                         full_history=bool(job.get("full_history")),
                         username=job.get("username"), secret=job.get("secret"),
                         max_bytes=int(job["limits"]["max_bytes"]))
    out = ingest_pack({**job, **got, "sha256": None})
    out["default_branch"] = got["default_branch"]
    return out


def code_map(job: dict) -> dict:
    """Suggestions and dependencies, from the files. See `codemap.py`."""
    from dataclasses import asdict

    from . import codemap
    src = job["snapshot"]
    with open(os.path.join(src, "manifest.json"), encoding="utf-8") as fh:
        files = json.load(fh)["files"]
    leads: list[dict] = []
    deps: list[tuple] = []
    seen: set[str] = set()
    read = 0
    cut = False
    for path in files:
        lock = codemap.lock_format(path)
        if not lock and not codemap.reads(path):
            continue
        with open(os.path.join(src, "tree", path), "rb") as fh:
            body = fh.read(2 << 20).decode("utf-8", "replace").replace("\0", "")
        read += 1
        if lock:
            deps += [(*d, path) for d in codemap.dependencies(path, body)]
            continue
        for lead in codemap.leads(path, body):
            key = codemap.lead_key(lead.kind, lead.value, lead.detail)
            if key in seen:
                continue
            if len(seen) >= codemap.MAX_LEADS:
                cut = True
                break
            seen.add(key)
            leads.append(asdict(lead))
    return {"leads": leads, "dependencies": deps[:20_000], "files": read, "cut": cut}


def survey(job: dict) -> dict:
    """Which source checks apply where. See `checks/survey.py`."""
    from .checks import survey as checks
    src = job["snapshot"]
    with open(os.path.join(src, "manifest.json"), encoding="utf-8") as fh:
        files = json.load(fh)["files"]
    only = job.get("only")
    return checks.run(src, [p for p in files if only is None or p in set(only)],
                      job["checks"], job["seconds"])


JOBS = {"fetch": fetch, "pack": ingest_pack, "archive": ingest_archive,
        "history": history, "map": code_map, "survey": survey}


def _scrub(text: str, secret: str | None) -> str:
    s = (secret or "").strip()
    return text.replace(s, "[removed]") if len(s) >= 4 else text


def main() -> None:
    from . import gitfetch, guard
    job = json.load(sys.stdin)
    try:
        ans = JOBS[job["job"]](job)
    except (Refused, guard.Blocked, gitfetch.FetchError) as e:
        ans = {"error": _scrub(str(e), job.get("secret"))[:600]}
    except MemoryError:
        ans = {"error": "it needs more memory to unpack than is allowed"}
    except Exception as e:                           # noqa: BLE001
        # The type and no more: a parser's message can quote its input.
        ans = {"error": f"it could not be read ({type(e).__name__})"}
    json.dump(ans, sys.stdout)


if __name__ == "__main__":
    main()
