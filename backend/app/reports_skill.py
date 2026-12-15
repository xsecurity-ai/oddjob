"""The shipped report-authoring skill, as text.

A single function, and a single file, because the skill is data the image
must carry: `backend/skills/oddjob-reports/SKILL.md`. It is read on demand
rather than at import, so a build without it still serves the API and the
one route that reads it says so plainly.
"""
from __future__ import annotations

from pathlib import Path

from fastapi import HTTPException

SKILL_DIR = Path(__file__).resolve().parents[1] / "skills" / "oddjob-reports"


def read() -> str:
    path = SKILL_DIR / "SKILL.md"
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        raise HTTPException(
            503, "the report-authoring skill is not in this build "
                 "(backend/skills/oddjob-reports/SKILL.md is missing)") from None
