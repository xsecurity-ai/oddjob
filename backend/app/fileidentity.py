"""Whether a code rule's hit in another file is the same finding.

opengrep says "this rule, on this line", and that is a finding's id. The same
rule on the same line of two files is one flaw when the code it matched is the
same, usually a library that is served twice, and two when it is not. So a
finding lists the files it is in (`finding_files`), and a hit belongs to

    the finding that lists its file, else
    the one that matched the same code, else
    a new one, `opengrep:<rule and line>:<file>`, while there is room for it.

With no room it is listed on the finding there is, apart from the files with the
same code. A finding from before the list keeps its id, and all that hangs on it.

A file is known by where it is asked for (`file_key`), without what changes on
every release: a content hash in the name, a version, a `?v=`. The address a
redirect led to is not part of it.

Within one file, a rule on a line is one finding however often it matched there:
a minified bundle is a single line.

Scanners that find a credential do not need this. They are keyed on its value:
one key in two files is one key to revoke. One that trufflehog names without
showing is the exception, and is known by its place too.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qsl, urlencode, urlsplit

from sqlalchemy import case, delete, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from . import holding
from .assetscan import Finding
from .models import FindingFile, Target, Vuln, WebAsset, WebAssetFile

#: Findings one rule and line may add to its first on a target, and all rules
#: together may add in a day, and ever.
MORE_PER_HIT = 3
MORE_PER_DAY = 25
MORE_PER_TARGET = 100
#: Files recorded for one finding, and how much of its evidence they may take.
FILES_KEPT = 200
LISTED_CHARS = 2500
#: Of one match.
CODE_CHARS = 2000

_VERSION = re.compile(r"(?<![0-9A-Za-z])v?\d{1,5}(?:\.\d{1,5})+(?![0-9A-Za-z])")
_BUSTERS = frozenset("v ver version t ts time timestamp _ cb rev r h hash build "
                     "cache cachebuster nocache".split())
#: Says nothing about which chunk it is. Such a name keeps its hash: a new
#: finding after a release is better than two chunks taken for one.
_GENERIC = frozenset("chunk bundle vendor vendors async min js css mjs cjs map".split())


def _opaque(token: str) -> bool:
    """A build's hash rather than a word: `a1b2c3d4`, `BkD3f9Qa`, `DxKqWzPb`."""
    if len(token) < 8 or not token.isalnum():
        return False
    if token.isdigit():
        return True
    if any(c.isdigit() for c in token):
        # `bootstrap4` and `k8sconfig` are words, with a number in them.
        turns = sum(a.isdigit() != b.isdigit()
                    for a, b in zip(token, token[1:], strict=False))
        return bool(re.fullmatch(r"[0-9a-f]+|[0-9A-F]+", token)) or turns >= 3
    # `accountSettings` has long runs between its capitals; a hash has not.
    return len(re.findall(r"[A-Z]", token[1:])) >= 3 and len(token) <= 24 \
        and re.search(r"[a-z]{3}", token) is None


def _stable(segment: str) -> str:
    """One path segment without its hash or version."""
    out = _VERSION.sub("*", segment)
    return "".join("*" if _opaque(p) else p for p in re.split(r"([.\-_~])", out))


def _stable_name(name: str) -> str:
    stable = _stable(name)
    if stable == name:
        return name
    words = [w for w in re.split(r"[.\-_~*]+", stable.lower()) if w]
    return stable if any(w not in _GENERIC for w in words) else name


def _place(url: str) -> tuple[str, list[str], str]:
    """-> (host, path segments, query)"""
    try:
        u = urlsplit(url)
        host = (u.hostname or "").lower()
        if u.port and u.port not in (80, 443):
            host += f":{u.port}"
    except ValueError:
        return "", [url], ""
    return host, (u.path or "/").split("/"), u.query


def file_key(url: str, origin: str = "raw", path: str = "") -> str:
    """The file, for an asset asked for at `url`.

    A source-map original is known by its own path beside the bundle's folder:
    the chunks of one build carry copies of the same sources. A raw file and
    our readable rendering of it are one file.
    """
    host, parts, query = _place(url)
    folder = "/".join(_stable(p) for p in parts[:-1])
    if origin == "source":
        return "\x00".join(("source", host, folder, path))
    # `load.php?file=a.js` and `?file=b.js` are two files; `?v=1` and `?v=2` one.
    kept = sorted((k, v) for k, v in parse_qsl(query, keep_blank_values=True)
                  if v and k.lower() not in _BUSTERS)
    return "\x00".join(("asset", host, folder, _stable_name(parts[-1]), urlencode(kept)))


def page_key(url: str) -> str:
    """A page, whatever was asked of it: `/item/7?x=1` is `/item/8`."""
    host, parts, _query = _place(url)
    return "\x00".join(("page", host, "/".join(
        "*" if p.isdigit() else _stable(p) for p in parts)))


def _plain(code: str) -> str:
    """Without what a formatter changes."""
    return "".join(code.split()).replace("'", '"').rstrip(";")


def matched(body: bytes, span: tuple[int, int] | None) -> tuple[str, ...]:
    if not span:
        return ()
    # Whitespace is dropped after the cut, so take more than is kept.
    text = body[span[0]:min(span[1], span[0] + CODE_CHARS * 4)].decode("utf-8", "replace")
    return tuple(t for t in (_plain(text)[:CODE_CHARS],) if t)


def per_file(findings: list[Finding]) -> list[Finding]:
    """One file's hits, those of one code rule on one line as one."""
    out: dict[object, Finding] = {}
    for n, f in enumerate(findings):
        at = f.fingerprint if f.scanner == "opengrep" else n
        first = out.get(at)
        out[at] = f if first is None else replace(
            first, matched=tuple(dict.fromkeys(first.matched + f.matched)))
    return list(out.values())


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


@dataclass(frozen=True)
class Spot:
    """Where a hit is filed."""
    external_id: str
    key: str
    code: frozenset[str]
    #: The finding's own location is this file.
    main: bool = True


async def _seed(session: AsyncSession, project_id: int, v: Vuln) -> FindingFile | None:
    """The file that a finding from before `finding_files` says it is in."""
    before, found, tail = (v.description or "").rpartition("\n\nFile: ")
    path = v.file_path or (re.sub(r":\d+$", "", tail) if found else None)
    url = before.rpartition("\n\n")[2].strip() if found else ""
    asset = await session.get(WebAsset, v.asset_id) if v.asset_id else None
    if asset is None and url:
        asset = (await session.execute(select(WebAsset).where(
            WebAsset.project_id == project_id,
            or_(WebAsset.url == url, WebAsset.final_url == url))
            .order_by((WebAsset.url == url).desc(), WebAsset.id)
            .limit(1))).scalar_one_or_none()
    if asset is None:
        # A page is its own place. A file whose asset is gone is nobody's now.
        if not path or "://" not in path:
            return None
        key = page_key(path)
    else:
        origin = await session.scalar(select(WebAssetFile.origin).where(
            WebAssetFile.asset_id == asset.id, WebAssetFile.path == path).limit(1))
        key = file_key(asset.url, origin or "raw", path or "")
    row = FindingFile(
        vuln_id=v.id, key=_hash(key), asset_id=asset.id if asset else None,
        url=url or (asset.url if asset else path or ""), path=path or "", main=True,
        seen_at=v.last_seen_at or v.created_at)
    session.add(row)
    await session.flush()
    return row


async def _has_code(session: AsyncSession, at: FindingFile, f: Finding) -> bool:
    """Is what `f` matched on that line of the file too? For a file recorded
    before the code was."""
    if not (f.matched and f.line and at.asset_id):
        return False
    body = await session.scalar(select(WebAssetFile.body).where(
        WebAssetFile.asset_id == at.asset_id, WebAssetFile.path == at.path).limit(1))
    start = 0
    for _ in range(f.line - 1):
        start = (body or "").find("\n", start) + 1
        if not start:
            return False
    end = (body or "").find("\n", start)
    # A match may run on over the lines below.
    there = _plain((body or "")[start:(len(body or "") if end < 0 else end) + CODE_CHARS * 2])
    return any(m in there for m in f.matched)


async def _room(session: AsyncSession, target_id: int, scanner: str) -> bool:
    day = datetime.now(UTC) - timedelta(days=1)
    total, today = (await session.execute(
        select(func.count(), func.count(case((Vuln.first_seen_at >= day, 1))))
        .select_from(Vuln)
        .where(Vuln.target_id == target_id, Vuln.external_id.startswith(f"{scanner}:"),
               func.split_part(Vuln.external_id, ":", 3) != "")
        .execution_options(**holding.SEE))).one()
    return total < MORE_PER_TARGET and today < MORE_PER_DAY


async def settle(session: AsyncSession, target_id: int, shared: str, key: str,
                 f: Finding, sha256: str | None) -> Spot:
    """Which finding a hit belongs to. `shared` is its id without a file."""
    key = _hash(key)
    code = frozenset(_hash(m)[:32] for m in f.matched) or frozenset(
        [f"file:{sha256[:32]}"] if sha256 else [])
    rows = (await session.execute(
        select(Vuln).where(Vuln.target_id == target_id,
                           or_(Vuln.external_id == shared,
                               Vuln.external_id.startswith(f"{shared}:", autoescape=True)))
        .order_by(Vuln.external_id != shared, Vuln.id).with_for_update()
        # Candidates and suppressed ones too, or a false positive comes back
        # as a new finding.
        .execution_options(**holding.SEE))).scalars().all()
    if not rows:
        return Spot(shared, key, code)
    ids = [v.id for v in rows]
    known = set((await session.execute(select(FindingFile.vuln_id).where(
        FindingFile.vuln_id.in_(ids)))).scalars())
    # A file read again since, without this hit, is not in the finding now.
    await session.execute(delete(FindingFile).where(
        FindingFile.vuln_id.in_(ids), FindingFile.key != key,
        select(WebAssetFile.id).where(
            WebAssetFile.asset_id == FindingFile.asset_id,
            WebAssetFile.path == FindingFile.path,
            WebAssetFile.scanned_at > FindingFile.seen_at).exists())
        .execution_options(synchronize_session=False))
    files: dict[int, list[FindingFile]] = {i: [] for i in ids}
    for at in (await session.execute(select(FindingFile).where(
            FindingFile.vuln_id.in_(ids)).order_by(FindingFile.id)
            .execution_options(populate_existing=True))).scalars():
        files[at.vuln_id].append(at)
    project_id = await session.scalar(select(Target.project_id).where(Target.id == target_id))
    for v in rows:
        if v.id not in known and (at := await _seed(session, project_id, v)):
            files[v.id].append(at)

    def here(v: Vuln) -> Spot:
        main = next((x for x in files[v.id] if x.main), None)
        return Spot(v.external_id, key, code, main is None or main.key == key)

    for v in rows:
        if any(x.key == key for x in files[v.id]):
            return here(v)
    for v in rows:
        if any(code & set(x.code.split()) for x in files[v.id]):
            return here(v)
    for v in rows:
        # Nothing it was in is left: this is where it is now.
        if not files[v.id]:
            return here(v)
        for x in files[v.id]:
            if not x.code and await _has_code(session, x, f):
                return here(v)
    more = sum(v.external_id != shared for v in rows)
    if more < MORE_PER_HIT and await _room(session, target_id, shared.partition(":")[0]):
        return Spot(f"{shared}:{key[:16]}", key, code)
    # Rather on one that people still look at.
    return here(min(rows, key=lambda v: v.triage == "false_positive"
                    or v.validation_state == holding.FALSE_POSITIVE))


def _listing(files: list[FindingFile]) -> str:
    main = next((x for x in files if x.main), None)
    mine = set(main.code.split()) if main else set()
    rest = [x for x in files if not x.main]
    same = [x for x in rest if not mine or mine & set(x.code.split())]
    other = [x for x in rest if x not in same]
    out: list[str] = []
    for title, group in (("Also in:", same),
                         ("Also in, where the rule matched different code:", other)):
        if not group:
            continue
        lines, size = [title], 0
        for n, x in enumerate(group):
            line = f"- {x.path}" + (f" ({x.url})" if x.url and x.url != x.path else "")
            size += len(line)
            if size > LISTED_CHARS // 2:
                lines.append(f"- and {len(group) - n} more")
                break
            lines.append(line)
        out.append("\n".join(lines))
    return "\n".join(out)


async def note(session: AsyncSession, v: Vuln, spot: Spot, url: str, f: Finding,
               asset_id: int | None) -> None:
    """Record the file on its finding, and list the others in the evidence."""
    row = {"asset_id": asset_id, "url": url, "path": f.path, "main": spot.main,
               "code": " ".join(sorted(spot.code)), "seen_at": datetime.now(UTC)}
    files = {x.key for x in (await session.execute(select(FindingFile).where(
        FindingFile.vuln_id == v.id))).scalars()}
    if spot.key in files or spot.main or len(files) < FILES_KEPT:
        await session.execute(insert(FindingFile)
                              .values(vuln_id=v.id, key=spot.key, **row)
                              .on_conflict_do_update(
                                  constraint="uq_finding_files_vuln_key", set_=row))
    listing = _listing(list((await session.execute(
        select(FindingFile).where(FindingFile.vuln_id == v.id).order_by(FindingFile.id)
        .execution_options(populate_existing=True))).scalars()))
    # The location stays last: `origin_block` is read back out of it.
    before, found, tail = (v.description or "").rpartition("\n\nFile: ")
    if not found:
        return
    detail, _, where = before.rpartition("\n\n")
    detail = re.sub(r"\n\nAlso in[:,].*\Z", "", detail, flags=re.S)
    parts = [detail, listing, where] if listing else [detail, where]
    v.description = ("\n\n".join(parts) + found + tail)[:8000]
