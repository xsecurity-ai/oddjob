"""What a model can call here: the built-in agent's tools and the MCP server's.

Read from the two registries themselves, so the page cannot fall behind them.
Names, descriptions and argument shapes only; nothing is callable from here.
"""
from __future__ import annotations

from types import SimpleNamespace

from fastapi import APIRouter, Depends

from ..agent.tools import build
from ..models import User
from ..security import get_current_user

router = APIRouter(prefix="/api/tools", tags=["tools"])


def _type(spec: dict) -> str:
    """A schema's shape in one line: `array of integer`, `string: a | b`."""
    kind = spec.get("type") or ""
    out = " or ".join(kind) if isinstance(kind, list) else str(kind)
    if spec.get("enum"):
        out += ": " + " | ".join(str(v) for v in spec["enum"])
    if spec.get("items"):
        out += f" of {_type(spec['items'])}"
    if props := spec.get("properties"):
        inner = ", ".join(f"{k}: {_type(v)}" for k, v in props.items())
        out += f" {{{inner}}}"
    return out


def _agent_args(schema: dict) -> list[dict]:
    required = set(schema.get("required") or ())
    return [{"name": name, "type": _type(spec),
             "required": name in required,
             "description": str(spec.get("description") or "")}
            for name, spec in (schema.get("properties") or {}).items()]


def catalog() -> list[dict]:
    """One row per capability; a tool both surfaces have is one row, with each
    surface's own arguments."""
    import oddjob_mcp

    # Building only declares the tools, so a placeholder project will do. Both
    # ways round: project writes exist only with a project in view, and
    # `create_project` only without one.
    anywhere = build(None, None, None, True)
    inside = build(None, SimpleNamespace(id=0, code=""), None, True, role="admin")
    rows = {t.name: {"name": t.name, "title": t.title, "summary": t.summary,
                     "agent": True, "mcp": [], "writes": t.writes,
                     "description": t.description, "args": _agent_args(t.schema)}
            for t in (*anywhere, *inside)}
    for m in oddjob_mcp.MANIFEST.values():
        row = rows.get(m.agent_equivalent or m.name)
        if row is None:
            row = rows[m.name] = {
                "name": m.name, "title": m.title, "summary": m.summary,
                "agent": False, "mcp": [], "writes": m.writes,
                "description": m.description, "args": []}
        row["mcp"].append({"name": m.name, "title": m.title,
                           "description": m.description, "args": [
            {"name": n, "type": p["annotation"], "required": p["required"],
             "description": ""} for n, p in m.params.items()]})
        row["writes"] = row["writes"] or m.writes
    return sorted(rows.values(), key=lambda r: r["name"])


@router.get("")
async def tools(_: User = Depends(get_current_user)):
    return {"items": catalog()}
