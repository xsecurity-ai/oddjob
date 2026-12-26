"""Which version of a library a page really loads, and what that rests on (#53).

A crawler reads `?v=11.4.14` off a script's URL and calls it the library's
version. Often it is the CMS's own, added to every file it serves so that a
browser fetches them again after an upgrade. Matched against CVE ranges it is
wrong both ways: a hole that is not there, and one that is and gets missed.

In order of what is believed:

    person   somebody recorded it, and what they saw
    header   the file's own banner: `/*! jQuery v3.6.0 | ...`
    url      the file name or the path; the query only while nothing says
             it is the site's (`shared`, `platform`)

A rejected version is stored as "" rather than removed, so that a later crawl
seeing the same URL alone does not put it back.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from urllib.parse import urlsplit

from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .assetnames import looks_like_product_name
from .cooperate import Slicer
from .models import Target, WebAddress, WebAsset
from .targetshare import in_project

#: A banner is at the top. More of the file is code, and in a bundle it is
#: the banners of other libraries.
HEAD = 4096
#: Files read for a banner per pass, for rows from before there was one.
BATCH = 500

_SUFFIX = re.compile(r"(?:\.(?:min|bundle|slim|js|css))+$")
_NUMBER = r"v?(\d{1,6}\.\d{1,6}(?:\.\d{1,6})?(?:-[0-9a-z.]{1,20})?)(?![\w.]*\d)"
#: `jQuery v3.6.0`, `jQuery UI - v1.12.1`, `Font Awesome Free 5.15.4`.
_AFTER_NAME = re.compile(
    r"(?:\.js|\.css)?[\s\-:,(|]{0,8}"
    r"(?:(?:js|css|javascript|library|core|plugin|free|pro|version|release)"
    r"[\s\-:,(]{1,8}){0,3}" + _NUMBER, re.I)
#: `Version: 3.1.6`, `@version 1.2`, `//! version : 2.29.4`.
_LABELLED = re.compile(r"[\s*!@/#]{0,12}version\s{0,8}[:=]?\s{0,8}" + _NUMBER, re.I)
_NOT_ITSELF = re.compile(r"\b(?:requires?|depends?|compatible|needs|tested|for use with)\b", re.I)


def product(name: str | None, path: str = "") -> str:
    """`bootstrap.min.js` and `bootstrap.css` are one library;
    `jquery.validate` and `jquery.prettyPhoto` are two."""
    return _SUFFIX.sub("", (name or path.rsplit("/", 1)[-1]).lower())


def from_query(version: str | None, url: str) -> bool:
    """Whether only the query string states this version."""
    if not version:
        return False
    try:
        parts = urlsplit(url)               # the host is not evidence
    except ValueError:
        return False
    return version not in parts.path and bool(re.search(
        rf"(?:^|&)(?:v|ver|version)=v?{re.escape(version)}", parts.query, re.I))


def shared(rows: Iterable[tuple[str, str | None, str | None]]) -> set[str]:
    """URLs whose query version differently named files on one host share.

    `rows` is (url, name, version). It describes none of them."""
    seen: dict[tuple[str, str], dict[str, set[str]]] = {}
    for url, name, version in rows:
        if from_query(version, url):
            parts = urlsplit(url)
            seen.setdefault(((parts.hostname or "").lower(), version or ""), {}) \
                .setdefault(product(name, parts.path), set()).add(url)
    return {url for names in seen.values() if len(names) > 1
            for urls in names.values() for url in urls}


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def is_platforms(name: str | None, url: str, version: str,
                 labels: Iterable[str]) -> bool:
    """Whether `Product:version` labels of the pages say this version is
    another product's. A label naming the library itself agrees with it."""
    mine = _squash(product(name, urlsplit(url).path))
    for label in labels:
        what, sep, number = label.rpartition(":")
        if not sep or number.strip().lstrip("vV") != version.lstrip("vV"):
            continue
        other = _squash(what)
        if other and not (mine and (mine in other or other in mine)):
            return True
    return False


async def platform(session: AsyncSession, project_id: int,
                   rows: Iterable[tuple[str, str | None, str | None, Iterable[str]]]
                   ) -> set[str]:
    """URLs whose query version is that of something the page runs on.

    `rows` is (url, name, version, hosts of the file and its pages)."""
    want = [(u, n, v, {h.lower() for h in hosts if h})
            for u, n, v, hosts in rows if from_query(v, u)]
    versions = sorted({v for _u, _n, v, _h in want if v})
    hosts = sorted({h for *_x, hs in want for h in hs})
    labels: dict[str, set[str]] = {}
    for i in range(0, len(hosts), 500):
        for j in range(0, len(versions), 50):
            for host, tech in (await session.execute(
                    select(Target.host, WebAddress.tech)
                    .join(Target, Target.id == WebAddress.target_id)
                    .where(in_project(project_id), Target.host.in_(hosts[i:i + 500]),
                           WebAddress.tech.is_not(None),
                           or_(*(WebAddress.tech.contains(f":{v}", autoescape=True)
                                 for v in versions[j:j + 50])))
                    .distinct())).all():
                try:
                    names = json.loads(tech)
                except ValueError:
                    continue
                if isinstance(names, list):
                    labels.setdefault(host, set()).update(
                        x for x in names if isinstance(x, str))
    return {u for u, n, v, hs in want if v and is_platforms(
        n, u, v, (x for h in hs for x in labels.get(h, ())))}


def _banner(body: str) -> str:
    """The comments a file opens with. A scan, not a pattern: the text is a
    stranger's and may be built to make one backtrack."""
    text, at, out = body[:HEAD], 0, []
    while len(out) < 6:
        while at < len(text) and text[at] in " \t\r\n;\ufeff":
            at += 1
        if text.startswith("/*", at):
            end = text.find("*/", at)
            end = len(text) if end < 0 else end + 2
        elif text.startswith("//", at):
            end = text.find("\n", at)
            end = len(text) if end < 0 else end
        elif text.startswith(("@charset", "'use strict'", '"use strict"'), at):
            at = text.find(";", at)
            if at < 0:
                break
            continue
        else:
            break
        out.append(text[at:end])
        at = end
    return "\n".join(out)


def header_version(name: str | None, body: str | None) -> str | None:
    """The version the file's own banner gives for the library called `name`.

    The banner has to name it: the one on a bundle, or on a file somebody
    renamed, is about something else. Two different answers are none."""
    key = product(name)
    if len(_squash(key)) < 2 or not body:
        return None
    lines = [ln[:300] for ln in _banner(body).splitlines()]
    # `jquery.prettyPhoto` calls itself prettyPhoto.
    keys = [key]
    family, sep, rest = key.partition(".")
    if sep and family in ("jquery", "bootstrap", "angular") and len(_squash(rest)) > 2:
        keys.append(rest)
    named = [re.compile(r"(?<![a-z0-9])" + r"[\W_]?".join(map(re.escape, _squash(k)))
                        + r"(?![a-z0-9])", re.I) for k in keys]
    beside: set[str] = set()
    labelled: set[str] = set()
    known = False
    for line in lines:
        if m := _LABELLED.match(line):
            labelled.add(m.group(1).lower())
        for pattern in named:
            hit = pattern.search(line)
            if hit is None or _NOT_ITSELF.search(line[:hit.start()]):
                continue
            known = True
            if m := _AFTER_NAME.match(line, hit.end()):
                beside.add(m.group(1).lower())
    found = beside or (labelled if known else set())
    return found.pop()[:64] if len(found) == 1 else None


def read_banner(asset: WebAsset, body: str | None) -> str | None:
    """Take the version from the file itself. -> the URL's version it replaces.

    Never over a person's."""
    if asset.version_source == "person" or not body:
        return None
    found = header_version(asset.name, body)
    if found is None:
        # A file that changed no longer says what it said.
        if asset.version_source == "header":
            asset.version = None
        asset.version_source = "url"
        return None
    was, asset.version, asset.version_source = asset.version, found, "header"
    return was if was and was != found else None


async def settle(session: AsyncSession, project_id: int) -> dict[str, int]:
    """Bring the stored versions in line with what is known now.

    A crawl can record a script before anything has said what the page runs
    on, and rows older than this module never had their banner read. The
    caller commits.
    """
    from .software import retract_versions

    slicer = Slicer()
    out = {"headers": 0, "rejected": 0}
    gone: dict[str, str] = {}
    same = {"updated_at": WebAsset.updated_at}     # bookkeeping, not a new sighting
    read: list[int] = []
    for aid, url, name, version, head in (await session.execute(
            select(WebAsset.id, WebAsset.url, WebAsset.name, WebAsset.version,
                   func.left(WebAsset.body, HEAD))
            .where(WebAsset.project_id == project_id, WebAsset.version_source.is_(None),
                   WebAsset.name.is_not(None), WebAsset.body.is_not(None))
            .order_by(WebAsset.id).limit(BATCH))).all():
        await slicer.tick()
        found = header_version(name, head)
        if found is None:
            read.append(aid)
            continue
        out["headers"] += 1
        await session.execute(update(WebAsset).where(WebAsset.id == aid).values(
            version=found, version_source="header", **(same if found == version else {})))
        if version and version != found:
            gone[url] = version
    if read:
        await session.execute(update(WebAsset).where(WebAsset.id.in_(read))
                              .values(version_source="url", **same))

    rows = []
    for aid, url, host, page, name, version in (await session.execute(
            select(WebAsset.id, WebAsset.url, WebAsset.host, WebAsset.first_page,
                   WebAsset.name, WebAsset.version)
            .where(WebAsset.project_id == project_id, WebAsset.version != "",
                   func.coalesce(WebAsset.version_source, "url") == "url",
                   WebAsset.url.contains("?")))).all():
        await slicer.tick()
        if from_query(version, url):
            rows.append((aid, url, name, version, (host, _host(page))))
    if rows:
        bad = shared((u, n, v) for _i, u, n, v, _h in rows)
        bad |= await platform(session, project_id, ((u, n, v, h) for _i, u, n, v, h in rows))
        ids = [i for i, u, *_x in rows if u in bad]
        for i in range(0, len(ids), 1000):
            await session.execute(update(WebAsset).where(WebAsset.id.in_(ids[i:i + 1000]))
                                  .values(version=""))
        gone.update({u: v for _i, u, _n, v, _h in rows if u in bad})
        out["rejected"] = len(ids)
    if gone:
        await retract_versions(session, project_id, gone)
    return out


def _host(url: str | None) -> str:
    try:
        return (urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return ""


def established(source: str | None) -> bool:
    """A version somebody or the file itself vouches for."""
    return source in ("header", "person")


def names_product(name: str | None, version: str | None, url: str,
                  source: str | None) -> bool:
    """`is_asset_product`, knowing where the version came from."""
    from .assetnames import is_asset_product
    if source == "person" and name:
        return True
    if source == "header" and looks_like_product_name(name, url):
        return True
    return is_asset_product(name, version, url)
