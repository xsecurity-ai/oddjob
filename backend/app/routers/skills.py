"""Read-only HTTP surface for the skill catalogue.

Skills are generic playbooks shipped in the image, not engagement data, so
these routes want a signed-in user but no project scope — every user sees
the same catalogue. Host-ranking is deliberately NOT here: the agent ranks
in-process (it holds the host in session) and the MCP client ranks with
`skillindex` over `/api/services`; the server only has to serve the rows and
the bodies. Bodies come one at a time (`/{slug}`) so neither front door
pays for a hundred playbooks to show a list.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from .. import skillindex, skills
from ..models import User
from ..security import get_current_user

router = APIRouter(prefix="/api/skills", tags=["skills"])


@router.get("")
async def list_skills(q: str = "", _: User = Depends(get_current_user)):
    """The catalogue: one row per skill, no bodies. `q` filters by slug,
    name, description or trigger."""
    rows = skillindex.index(skills.load_all())
    term = (q or "").strip().lower()
    if term:
        rows = [r for r in rows
                if term in r["slug"].lower() or term in r["name"].lower()
                or term in r["description"].lower()
                or any(term in t.lower() for t in r["triggers"])]
    return {"items": rows, "total": len(rows)}


@router.get("/{slug}")
async def read_skill(slug: str, _: User = Depends(get_current_user)):
    """One skill in full, including the methodology body."""
    s = skillindex.pick(skills.load_all(), slug)
    if s is None:
        raise HTTPException(404, f"no skill {slug!r}")
    return {"slug": s.slug, "name": s.name, "description": s.description,
            "roe_tier": s.roe_tier, "triggers": s.triggers,
            "ghost_tasks": s.ghost_tasks, "instructions": s.body}
