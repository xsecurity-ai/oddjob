"""Canonical virtual paths. Never interpret one as a local filesystem path."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .access import IntelError

_SEGMENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*\Z")


def _invalid():
    raise IntelError(422, "invalid_path", "invalid target intel path")


@dataclass(frozen=True)
class PathRef:
    target_id: int | None
    relative: str
    kind: str
    directory: bool


def check_relative(relative: str, *, file: bool = False) -> str:
    if not isinstance(relative, str) or not relative.isascii() or len(relative) > 512:
        _invalid()
    if not relative and not file:
        return relative
    segments = relative.split("/")
    if len(segments) > 16 or any(not _SEGMENT.fullmatch(s) for s in segments):
        _invalid()
    return relative


def parse_path(path: str) -> PathRef:
    if not isinstance(path, str) or not path.startswith("/targets") or len(path) > 560:
        _invalid()
    directory = path.endswith("/")
    parts = (path[:-1] if directory else path).split("/")
    if parts[:2] != ["", "targets"]:
        _invalid()
    if len(parts) == 2:
        return PathRef(None, "", "targets", True)
    if not re.fullmatch(r"[1-9][0-9]{0,9}", parts[2]):
        _invalid()
    tid = int(parts[2])
    if tid > 2_147_483_647:
        _invalid()
    if len(parts) == 3:
        return PathRef(tid, "", "target", True)
    if parts[3] != "intel":
        _invalid()
    relative = "/".join(parts[4:])
    if len(parts) > 4 and not relative:
        _invalid()
    if relative != ".trash":
        check_relative(relative)
    return PathRef(tid, relative, "intel", directory or not relative)


def address(target_id: int, relative: str = "") -> str:
    return f"/targets/{target_id}/intel/{relative}"


def file_path(path: str, target_id: int) -> str:
    ref = parse_path(path)
    if ref.target_id != target_id or ref.kind != "intel" or ref.directory:
        _invalid()
    return check_relative(ref.relative, file=True)
