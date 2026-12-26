"""Response-header tools for the in-product assistant (issue #431).

The same code as the HTTP routes and the MCP tools (`app/webheaders.py`),
scoped by the caller's own `tscoped()` closure from `tools.build`, so a
host outside the conversation's reach is not found here either.
"""
from __future__ import annotations

from sqlalchemy import select

from .. import trafficcrypto, webheaders
from ..models import Target, WebAddress

SEARCH_DOC = (
    "Estate-wide search of captured RESPONSE headers. `name` is exact and "
    "case-insensitive (WWW-Authenticate, Server, Strict-Transport-Security, "
    "Access-Control-Allow-Origin...); `value` is a literal case-insensitive "
    "substring (e.g. NTLM, Negotiate). `absent=true` with a `name` lists "
    "exchanges whose response lacks it (missing HSTS/CSP). Returns matching "
    "exchanges plus a per-host count. `unindexed` > 0 means the background "
    "sweep has not reached every exchange yet, so the answer may be "
    "incomplete. Set-Cookie values are redacted; names and flags are kept.")

GET_DOC = (
    "The parsed request and response headers of one captured exchange, by "
    "`web_id`. Credentials (Authorization, Cookie, Set-Cookie values) are "
    "redacted to their length; the scheme and cookie flags are kept. "
    "`response_headers` null means no response head was recorded, not that "
    "none were sent.")


def build_webheader_tools(session, tscoped):
    from .tools import Tool, _obj

    async def get_web_headers(web_id: int) -> dict:
        row = (await session.execute(
            select(WebAddress, Target.host)
            .join(Target, Target.id == WebAddress.target_id)
            .where(tscoped(), WebAddress.id == int(web_id)))).first()
        if row is None:
            return {"error": "no such web address in this engagement"}
        w, host = row
        try:
            req = trafficcrypto.reveal(w, "request")
            resp = trafficcrypto.reveal(w, "response")
        except trafficcrypto.WebBodyDecryptError as exc:
            return {"id": w.id, "host": host, "url": w.url, "error": str(exc)}
        return {"id": w.id, "host": host, "url": w.url, "method": w.method,
                "status_code": w.status_code, "truncated": bool(w.truncated),
                **webheaders.exchange_headers(req, resp, bool(w.truncated))}

    async def search_web_headers(name: str = "", value: str = "",
                                 absent: bool = False, host: str = "",
                                 limit: int = 100, offset: int = 0) -> dict:
        try:
            return await webheaders.search(
                session, tscoped(), name=name or None, value=value or None,
                absent=bool(absent), host=host or None,
                limit=min(int(limit or 100), 200), offset=int(offset or 0),
                host_cap=200)
        except webheaders.SearchError as e:
            return {"error": str(e)}

    return [
        Tool("get_web_headers", GET_DOC,
             _obj({"web_id": {"type": "integer"}}, ["web_id"]),
             get_web_headers,
             title="Read web headers",
             summary="Shows the headers of one captured request and response."),
        Tool("search_web_headers", SEARCH_DOC,
             _obj({"name": {"type": "string",
                            "description": "header name, e.g. WWW-Authenticate"},
                   "value": {"type": "string",
                             "description": "substring of the value, e.g. NTLM"},
                   "absent": {"type": "boolean"},
                   "host": {"type": "string"},
                   "limit": {"type": "integer", "description": "max 200"},
                   "offset": {"type": "integer"}}),
             search_web_headers,
             title="Search response headers",
             summary="Finds captured responses by header name or value."),
    ]
