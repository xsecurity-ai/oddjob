"""Skills added through the UI, who may load each one, and the call log.

Shipped skills are files in the image and stay read-only. A custom skill is a
small tree of text files in the database, parsed by the same `skills.parse`,
so nothing the agent is handed skips the checks a shipped one passes.
"""
from __future__ import annotations

import io
import logging
import re
import stat
import zipfile

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import skills
from .db import SessionLocal
from .models import SkillCall, SkillEntry

log = logging.getLogger(__name__)

SKILL_FILE = "SKILL.md"
SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?")
_PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_. -]{0,99}")
MAX_FILES = 100
MAX_FILE = skills.MAX_SKILL
MAX_TOTAL = 2_000_000
MAX_ZIP = 4_000_000
VIA = ("agent", "mcp")


def check_path(path: str) -> str:
    """A relative file path inside a skill, or SkillRejected."""
    parts = (path or "").split("/")
    if len(parts) > 5 or not all(_PART.fullmatch(p) for p in parts):
        raise skills.SkillRejected(f"not a usable file path: {path[:120]!r}")
    return path


def check_files(slug: str, files: dict[str, str]) -> skills.Skill:
    """Validate a whole tree and return the parsed skill."""
    if not SLUG.fullmatch(slug or ""):
        raise skills.SkillRejected(
            "the name must be 1-64 lowercase letters, digits or hyphens")
    if len(files) > MAX_FILES:
        raise skills.SkillRejected(f"a skill holds at most {MAX_FILES} files")
    total = 0
    for path, text in files.items():
        check_path(path)
        if "\x00" in text:
            raise skills.SkillRejected(f"{path} is not a text file")
        if len(text) > MAX_FILE:
            raise skills.SkillRejected(f"{path} is over {MAX_FILE} characters")
        total += len(text)
    if total > MAX_TOTAL:
        raise skills.SkillRejected("the skill is too large")
    if SKILL_FILE not in files:
        raise skills.SkillRejected(f"a skill needs a {SKILL_FILE}")
    return skills.parse(slug, files[SKILL_FILE])


def unzip(data: bytes) -> dict[str, str]:
    """The text files of an uploaded archive, relative to its SKILL.md."""
    if len(data) > MAX_ZIP:
        raise skills.SkillRejected("the archive is too large")
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        infos = [i for i in z.infolist()
                 if not i.is_dir() and not i.filename.startswith("__MACOSX/")
                 and not i.filename.endswith(".DS_Store")]
        if len(infos) > MAX_FILES:
            raise skills.SkillRejected(f"a skill holds at most {MAX_FILES} files")
        roots = sorted((i.filename[:-len(SKILL_FILE)] for i in infos
                        if i.filename.rsplit("/", 1)[-1] == SKILL_FILE), key=len)
        if not roots:
            raise skills.SkillRejected(f"the archive has no {SKILL_FILE}")
        files, total = {}, 0
        for info in infos:
            if not info.filename.startswith(roots[0]):
                continue
            if stat.S_ISLNK(info.external_attr >> 16):
                raise skills.SkillRejected("the archive holds a symbolic link")
            # Read one byte past the cap: the header's size is only a claim.
            with z.open(info) as fh:
                raw = fh.read(MAX_FILE * 4 + 1)
            total += len(raw)
            if len(raw) > MAX_FILE * 4 or total > MAX_TOTAL * 4:
                raise skills.SkillRejected("the archive unpacks too large")
            files[check_path(info.filename[len(roots[0]):])] = raw.decode("utf-8")
    except (zipfile.BadZipFile, UnicodeDecodeError, RuntimeError,
            NotImplementedError) as e:
        raise skills.SkillRejected(f"not a readable zip of text files: {e}") from e
    return files


async def entries(session: AsyncSession) -> dict[str, SkillEntry]:
    return {e.slug: e for e in (await session.execute(select(SkillEntry))).scalars()}


async def catalogue(session: AsyncSession, via: str | None = None) -> list[skills.Skill]:
    """Shipped plus custom skills; with `via`, only those that caller may load."""
    rows = await entries(session)
    out = {s.slug: s for s in skills.load_all()}
    for slug, e in rows.items():
        if e.files and slug not in out:
            try:
                out[slug] = check_files(slug, e.files)
            except skills.SkillRejected as why:
                log.warning("custom skill %s no longer parses: %s", slug, why)
    if via in VIA:
        for slug, e in rows.items():
            if not getattr(e, f"for_{via}"):
                out.pop(slug, None)
    return [out[k] for k in sorted(out)]


async def files_of(session: AsyncSession, slug: str) -> dict[str, str] | None:
    """Every file of one skill, shipped or custom."""
    if not SLUG.fullmatch(slug or ""):
        return None
    # Picked from the directory listing: the request's text never builds a path.
    shipped = next((d for d in skills.SKILLS_DIR.iterdir() if d.name == slug), None)
    if shipped is not None and (shipped / SKILL_FILE).is_file():
        out = {}
        for p in sorted(shipped.rglob("*")):
            if p.is_file() and not p.is_symlink():
                try:
                    out[p.relative_to(shipped).as_posix()] = p.read_text(encoding="utf-8")
                except UnicodeDecodeError:
                    continue
        return out
    e = await session.get(SkillEntry, slug)
    return dict(e.files) if e and e.files else None


async def record(slug: str, via: str, *, found: bool,
                 project_id: int | None = None) -> None:
    """Log one load, in its own transaction: a failure never costs the load."""
    try:
        async with SessionLocal() as s:
            s.add(SkillCall(slug=(slug or "")[:64], via=via, found=found,
                            project_id=project_id))
            await s.commit()
    except Exception:  # noqa: BLE001 -- statistics only
        log.warning("could not record a skill call", exc_info=True)
