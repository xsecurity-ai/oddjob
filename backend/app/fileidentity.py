"""Which file a finding is in, so that two files are two findings.

opengrep says "this rule, on this line". Its `external_id` used to be made of
just that, so two files of one target with the same rule on the same line
shared a finding, and its evidence followed whichever was read last. Now it is

    opengrep:<rule and line>:<file>

where the first half is the old id. A finding from before keeps its row, and
with it its triage, notes and PoCs: the file it describes takes it over
(`external_id`), and another file gets one of its own.

A file is known by where it is asked for (`file_key`), without what changes on
every release: a content hash in the name, a version, a `?v=`. The address a
redirect led to is not part of it. What a name cannot show, the bytes can: the
same bytes under another name are the same file.

Scanners that find a credential do not need this. They are keyed on its value:
one key in two files is one key to revoke. One that trufflehog names without
showing is the exception, and is known by its place too.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import parse_qsl, urlencode, urlsplit

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from . import holding
from .models import Target, Vuln, WebAsset, WebAssetFile

#: Files with a finding of their own for one rule and line on one target. A
#: minified bundle is a single line, so a site of two hundred chunks has the
#: same rule on line 1 of them all. Any more share one finding, as all did.
FILES_PER_HIT = 10
#: Findings beyond one per rule and line that one target may get this way.
EXTRA_PER_TARGET = 200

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


def finding_id(shared: str, key: str) -> str:
    return f"{shared}:{hashlib.sha256(key.encode('utf-8', 'replace')).hexdigest()[:16]}"


async def _described(session: AsyncSession, project_id: int,
                     v: Vuln) -> tuple[str | None, str | None]:
    """(key, sha256) of the file an older finding is about, as far as it says."""
    _before, found, tail = (v.description or "").rpartition("\n\nFile: ")
    path = v.file_path or (re.sub(r":\d+$", "", tail) if found else None)
    url = _before.rpartition("\n\n")[2].strip() if found else ""
    asset = await session.get(WebAsset, v.asset_id) if v.asset_id else None
    if asset is None and url:
        asset = (await session.execute(select(WebAsset).where(
            WebAsset.project_id == project_id,
            or_(WebAsset.url == url, WebAsset.final_url == url))
            .order_by((WebAsset.url == url).desc(), WebAsset.id)
            .limit(1))).scalar_one_or_none()
    if asset is None:
        # A page is its own place. A file whose asset is gone is nobody's now.
        page = path if path and "://" in path else None
        return (page_key(page) if page else None), None
    file = (await session.execute(select(WebAssetFile.origin, WebAssetFile.sha256).where(
        WebAssetFile.asset_id == asset.id, WebAssetFile.path == path)
        .limit(1))).first() if path else None
    return (file_key(asset.url, file.origin if file else "raw", path or ""),
            file.sha256 if file else None)


async def settle(session: AsyncSession, target_id: int, shared: str, key: str,
                 sha256: str | None) -> str:
    """The `external_id` for a hit in this file, adopting a finding it owns.

    `shared` is the id without the file. The caller writes the finding and
    commits. No new finding is made here."""
    mine = finding_id(shared, key)
    rows = {v.external_id: v for v in (await session.execute(
        select(Vuln).where(Vuln.target_id == target_id,
                           or_(Vuln.external_id == shared,
                               Vuln.external_id.startswith(f"{shared}:", autoescape=True)))
        .order_by(Vuln.id).with_for_update()
        # Candidates and suppressed ones too, or a false positive comes back
        # as a new finding.
        .execution_options(**holding.SEE))).scalars()}
    if mine in rows:
        return mine
    old = rows.pop(shared, None)
    if sha256 and rows:
        # The same bytes under another name.
        same = (await session.execute(
            select(Vuln.external_id)
            .join(WebAssetFile, (WebAssetFile.asset_id == Vuln.asset_id)
                  & (WebAssetFile.path == Vuln.file_path))
            .where(Vuln.id.in_([v.id for v in rows.values()]),
                   WebAssetFile.sha256 == sha256)
            .order_by(Vuln.id).limit(1)
            .execution_options(**holding.SEE))).scalar_one_or_none()
        if same:
            return same
    if not (rows or old):
        return mine                         # the first of its kind here
    room = len(rows) < FILES_PER_HIT
    if room:
        held = Vuln.external_id
        extra = await session.scalar(
            select(func.count() - func.count(func.distinct(func.split_part(held, ":", 2))))
            .where(Vuln.target_id == target_id,
                   held.startswith(shared.partition(":")[0] + ":"))
            .execution_options(**holding.SEE))
        room = (extra or 0) < EXTRA_PER_TARGET
    if old is not None:
        project_id = await session.scalar(
            select(Target.project_id).where(Target.id == target_id))
        about, bytes_ = await _described(session, project_id, old)
        if about is None or about == key or (sha256 and bytes_ == sha256):
            if not room:
                # Handing it over would free the shared id for one more.
                return shared
            old.external_id = mine
            await session.flush()
            return mine
    return mine if room else shared
