"""Keep credentials out of what an unattended mission reads.

The tools a mission gets are already a short list (missions.READ_TOOLS).
This is for what still rides inside an ordinary answer: a header in a
finding's evidence, a login in a URL, a task's error echoing its command.
"""
from __future__ import annotations

import base64
import json
import re

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Credential

MASK = "[withheld]"
# No word boundary: in a JSON result a header follows a literal backslash-n.
_NAMED = re.compile(
    r"(?i)((?:proxy-)?authorization|set-cookie|cookies?|x-api-key|x-auth-token|"
    r"password|passwd|secret)((?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?)[^\r\n\"'\\]+")
_USERINFO = re.compile(r"(://)[^/?#\s\"'\\@]+@")


async def stored(session: AsyncSession, project_id: int) -> list[str]:
    """Every form the project's stored credentials could turn up in."""
    out: set[str] = set()
    rows = await session.execute(
        select(Credential.username, Credential.secret)
        .where(Credential.project_id == project_id))
    for user, secret in rows:
        secret = (secret or "").strip()
        if len(secret) < 4:
            continue                    # too short to replace without wreckage
        basic = base64.b64encode(f"{(user or '').strip()}:{secret}".encode()).decode()
        out.update((secret, json.dumps(secret)[1:-1], basic))
    return sorted(out, key=len, reverse=True)


def scrub(text: str, secrets: list[str]) -> str:
    for s in secrets:
        text = text.replace(s, MASK)
    text = _NAMED.sub(rf"\1\2{MASK}", text)
    return _USERINFO.sub(rf"\1{MASK}@", text)
