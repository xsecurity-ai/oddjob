"""Keep credentials out of what an unattended mission reads.

The tools a mission gets are already a short list (missions.READ_TOOLS).
This is for what still rides inside an ordinary answer: a header in a
finding's evidence, a login in a URL, a task's error echoing its command.
The masking itself is app/redact.py.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import redact
from ..models import Credential


async def stored(session: AsyncSession, project_id: int) -> list[str]:
    """Every form the project's stored credentials could turn up in."""
    out: set[str] = set()
    rows = await session.execute(
        select(Credential.username, Credential.secret, Credential.kind)
        .where(Credential.project_id == project_id))
    for user, secret, kind in rows:
        out |= redact.forms(secret, user, kind)
    return redact.ordered(out)


def scrub(text: str, secrets: list[str]) -> str:
    return redact.text(text, secrets)
