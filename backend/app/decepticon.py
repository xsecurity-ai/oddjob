"""Filing what a Decepticon engagement folder holds into a project.

The folder is pushed file by file by `decepticon_sync.py`. Findings become
findings on targets the project already has (scope is not widened from here),
timeline lines naming one become log book entries, and every file is kept.
"""
from __future__ import annotations

import hashlib
import json
import re

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import LogbookEntry, Project, Target, Vuln
from .targetshare import in_project
from .vulnquery import scanner_says, upsert_vuln

SEVERITIES = ("critical", "high", "medium", "low", "info")
#: One class, one quantifier: nothing for a crafted file to make it backtrack.
_WORD = re.compile(r"[\w.-]+")
#: Kept on a result so the client sends the file again once targets exist.
UNMATCHED = "no matching target"


def frontmatter(text: str) -> tuple[dict, str]:
    """A finding's `"key": <json>` header and its body."""
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        return {}, text
    meta: dict = {}
    for i, line in enumerate(lines[1:], 1):
        if line.strip() == "---":
            return meta, "\n".join(lines[i + 1:]).strip()
        key, colon, value = line.partition(":")
        key, value = key.strip().strip('"'), value.strip()
        if colon and key.isidentifier():
            try:
                meta[key] = json.loads(value)
            except ValueError:
                meta[key] = value
    return {}, text


async def _targets(session: AsyncSession, pr: Project, text: str) -> list[Target]:
    words = (w.strip(".-").lower() for w in _WORD.findall(text))
    names = sorted({w for w in words if "." in w and "_" not in w})[:500]
    if not names:
        return []
    return list((await session.execute(
        select(Target).where(in_project(pr.id), func.lower(Target.host).in_(names))
    )).scalars())


def _assets(meta: dict, body: str) -> str:
    """Where a finding says it is: the header, else its Assets/Location section."""
    if meta.get("assets") or meta.get("Location"):
        return json.dumps([meta.get("assets"), meta.get("Location")])
    found = re.search(r"^## (?:Assets|Location)\b(.*?)(?=^## |\Z)", body, re.S | re.M)
    return found.group(1) if found else str(meta.get("title") or "")


async def finding(session: AsyncSession, pr: Project, text: str) -> str:
    """File one `findings/*.md`. -> what happened, for the file's row."""
    meta, body = frontmatter(text)
    title = str(meta.get("title") or "").strip()
    severity = str(meta.get("severity") or meta.get("cvss_severity") or "").lower()
    if not title or severity not in (*SEVERITIES, "informational"):
        return "stored"                     # notes and roll-ups, not a finding
    severity = "info" if severity == "informational" else severity

    ids = [i for i in meta.get("oddjob_ids") or [] if isinstance(i, int)]
    if ids:
        # Decepticon filed these itself; a second copy would be a duplicate.
        mine = (await session.execute(
            select(Vuln.id).join(Target).where(Vuln.id.in_(ids), in_project(pr.id))
        )).scalars().all()
        if mine:
            return f"already filed as {', '.join(f'#{i}' for i in sorted(mine))}"

    targets = await _targets(session, pr, _assets(meta, body))
    if not targets:
        return UNMATCHED
    key = str(meta.get("slug") or title).lower()
    external_id = "decepticon:" + hashlib.sha256(key.encode()).hexdigest()[:32]
    verified = str(meta.get("verification_status") or "not stated")
    description = f"Imported from Decepticon (verification: {verified}).\n\n{body}"

    def amend(v: Vuln) -> None:
        v.title, v.description = title[:1000], description
        scanner_says(v, severity)

    filed = []
    for t in targets:
        v, _ = await upsert_vuln(
            session, t.id, external_id,
            lambda t=t: Vuln(target_id=t.id, external_id=external_id,
                             title=title[:1000], severity=severity,
                             description=description),
            amend)
        filed.append(v.id)
    return f"filed as {', '.join(f'#{i}' for i in filed)}"


async def timeline(session: AsyncSession, pr: Project, text: str) -> str:
    """Log book entries for `timeline.jsonl` lines that name a target."""
    added = 0
    for line in text.splitlines():
        try:
            row = json.loads(line)
            named = " ".join(map(str, row.get("targets") or []))
        except (ValueError, TypeError, AttributeError):
            continue
        for t in await _targets(session, pr, named):
            key = "dcp:" + hashlib.sha256(f"{pr.id}|{t.id}|{line}".encode()).hexdigest()[:48]
            if await session.scalar(select(LogbookEntry.id).where(LogbookEntry.auto_key == key)):
                continue
            action = str(row.get("technique") or row.get("summary") or "Decepticon activity")
            detail = "\n\n".join(str(row[k]) for k in ("ts", "result", "summary", "evidence")
                                 if row.get(k))
            session.add(LogbookEntry(
                target_id=t.id, project_id=pr.id, source="system",
                actor=f"decepticon:{row.get('agent') or 'agent'}"[:128],
                action=action[:200], outcome="info", detail=detail[:20000], auto_key=key))
            added += 1
    return f"stored; {added} log book entr{'y' if added == 1 else 'ies'} added"


async def apply(session: AsyncSession, pr: Project, path: str, data: bytes) -> str:
    text = data.decode("utf-8", "replace").replace("\x00", "")
    if re.fullmatch(r"findings/[^/]+\.md", path):
        return await finding(session, pr, text)
    if path == "timeline.jsonl":
        return await timeline(session, pr, text)
    return "stored"
