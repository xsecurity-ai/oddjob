"""HTTP headers of captured exchanges: read one, or search the estate.

Issue #431. A web row already keeps the raw exchange (`request` /
`response`, or their sealed `*_enc` forms), so the headers were never
missing -- only unreadable as headers, and unsearchable without
re-parsing every stored response. Two things live here:

* **Per exchange**: `split_head` / `exchange_headers` parse the stored
  bytes directly. Nothing is duplicated for this; the stored exchange is
  the evidence and is read as such.

* **Across the estate**: `web_response_headers` holds a derived copy of
  each response header, written by the fingerprint sweep
  (`app/softwarework.py`) as it reads each response anyway. `search`
  answers "which exchanges carry header X (with a value containing Y)"
  and "which lack X" from that table, scoped by the caller's own target
  predicate so the ACL is whatever the caller already enforces.

Redaction. A request's `Authorization` / `Cookie` and a response's
`Set-Cookie` value are credentials. They are kept in the stored packet
(the UI's packet view shows them, with its warning), but these
header-shaped answers go to MCP clients whose context leaves the
deployment, so a secret's VALUE is replaced with its length. The
scheme of an `Authorization` header and a cookie's name and attributes
(`HttpOnly`, `Secure`, `SameSite`) are kept, because those are what a
finding is made of.
"""
from __future__ import annotations

from sqlalchemy import and_, delete, exists, func, insert, or_, select

from .models import Target, WebAddress, WebResponseHeader

#: Headers never copied into the search table. They are on nearly every
#: response, carry no finding, and would be most of the table's rows.
#: The search refuses these names outright rather than answering
#: "absent" for a header it never recorded.
NOT_INDEXED = frozenset({
    "date", "content-length", "connection", "keep-alive",
    "transfer-encoding", "accept-ranges", "age", "etag", "last-modified",
    "expires",
})

#: Request headers whose VALUE is a credential.
SECRET_REQUEST = frozenset({
    "authorization", "proxy-authorization", "cookie", "x-api-key",
    "api-key", "x-auth-token", "x-access-token", "x-amz-security-token",
    "x-csrf-token", "x-xsrf-token",
})

NAME_CAP = 128
#: A stored value is cut here. Long enough for any WWW-Authenticate
#: challenge and most CSPs; the full value is always in the packet.
VALUE_CAP = 2048
#: Headers copied per exchange. A response with hundreds is a fuzzing
#: artefact, not a server's real header set.
PER_ROW_CAP = 100
#: Where a head can end. A response that never reaches a blank line in
#: the first 64 KB is not a head worth parsing.
HEAD_CAP = 65536


class Head:
    """A parsed head. `complete` is False when the head may have been cut
    short -- no blank line ends it and the capture was truncated, or it
    ran past `HEAD_CAP` -- so a header missing from it is not evidence
    the server did not send one."""
    __slots__ = ("start", "headers", "complete")

    def __init__(self, start: str, headers: list[tuple[str, str]], complete: bool):
        self.start, self.headers, self.complete = start, headers, complete


def split_head(raw: str | None, truncated: bool = False) -> Head | None:
    """The head of a stored request or response, or None when there is none.

    A stored response without a status line is a body only (some tools
    keep just that); it has no headers to read, which is "not recorded",
    not "none sent". Obsolete line folding (a line starting with
    whitespace) is joined onto the header before it.

    A head with no terminating blank line is accepted as complete only
    when the capture says it was not cut short and it fits in
    `HEAD_CAP` -- some tools store a body-less response trimmed of its
    trailing CRLFs. Otherwise it is parsed but marked incomplete.
    """
    if not raw:
        return None
    text = raw[:HEAD_CAP]
    end = -1
    for sep in ("\r\n\r\n", "\n\n"):
        i = text.find(sep)
        if i != -1 and (end == -1 or i < end):
            end = i
    if end == -1:
        complete = not truncated and len(raw) <= HEAD_CAP
        end = len(text)
    else:
        complete = True
    lines = text[:end].splitlines()
    if not lines:
        return None
    first = lines[0].strip()
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if line[:1] in (" ", "\t") and headers:
            n, v = headers[-1]
            headers[-1] = (n, (v + " " + line.strip()).strip())
            continue
        name, sep, value = line.partition(":")
        name = name.strip()
        # A token: no spaces. A line that is not `Name: value` is noise.
        if not sep or not name or " " in name:
            continue
        headers.append((name, value.strip()))
    return Head(first, headers, complete)


def _is_response(start: str | None) -> bool:
    return bool(start) and start.upper().startswith("HTTP/")


def redact_cookie(value: str) -> str:
    """`sid=abc; Path=/; HttpOnly` -> `sid=<redacted 3 chars>; Path=/; HttpOnly`."""
    first, sep, rest = value.partition(";")
    name, eq, val = first.partition("=")
    if not eq:
        return value
    return f"{name.strip()}=<redacted {len(val.strip())} chars>{sep}{rest}"


def redact_request(name: str, value: str) -> str:
    low = name.lower()
    if low not in SECRET_REQUEST:
        return value
    if low == "cookie":
        return "; ".join(
            f"{k.strip()}=<redacted {len(v.strip())} chars>" if eq else k.strip()
            for k, eq, v in (p.partition("=") for p in value.split(";") if p.strip()))
    if low in ("authorization", "proxy-authorization"):
        scheme, sp, cred = value.partition(" ")
        if sp and cred:
            # The scheme is the point: Basic over plain http is a finding.
            return f"{scheme} <redacted {len(cred)} chars>"
    return f"<redacted {len(value)} chars>"


#: Response headers whose VALUE is a credential. A token minted by a
#: login endpoint in `X-Auth-Token` is as live as a cookie, and copying
#: it verbatim into a plaintext search table would undo encryption at
#: rest of the exchange it came from.
SECRET_RESPONSE = (SECRET_REQUEST - {"cookie"}) | {"x-subject-token", "x-session-token"}


def redact_response(name: str, value: str) -> str:
    low = name.lower()
    if low == "set-cookie":
        return redact_cookie(value)
    if low in ("authorization", "proxy-authorization"):
        return redact_request(low, value)
    if low in SECRET_RESPONSE:
        return f"<redacted {len(value)} chars>"
    return value


def exchange_headers(request: str | None, response: str | None,
                     truncated: bool = False) -> dict:
    """The headers of one stored exchange, redacted as described above.

    `response_headers` None = no response head recorded. When a head
    was recorded but may have been cut short, `response_head_complete`
    is False: what is listed is real, what is missing is unknown.
    """
    out: dict = {}
    resp = split_head(response, truncated)
    if resp is not None and _is_response(resp.start):
        out["status_line"] = resp.start
        out["response_headers"] = [
            {"name": n, "value": redact_response(n, v)} for n, v in resp.headers]
        out["response_head_complete"] = resp.complete
    else:
        out["status_line"] = None
        out["response_headers"] = None
        out["response_head_complete"] = None
    req = split_head(request, truncated)
    if req is not None and req.start and not _is_response(req.start):
        out["request_line"] = req.start
        out["request_headers"] = [
            {"name": n, "value": redact_request(n, v)} for n, v in req.headers]
    else:
        out["request_line"] = None
        out["request_headers"] = None
    return out


#: The marker row written for every exchange whose response head was
#: recorded COMPLETE. It is what makes an exchange eligible for an
#: "absent" answer: a head made only of noise headers (or none at all)
#: still proves HSTS was not sent, while a body-only capture, a cut-short
#: head, or one past `PER_ROW_CAP` proves nothing. A colon cannot appear
#: in a real header name, so this can never collide with one; its value
#: is the status line.
HEAD_MARKER = ":head"


def index_rows(web_id: int, target_id: int, response: str | None,
               truncated: bool = False) -> list[dict]:
    """Rows for `web_response_headers` from one stored response."""
    parsed = split_head(response, truncated)
    if parsed is None or not _is_response(parsed.start):
        return []
    rows: list[dict] = []
    complete = parsed.complete
    for name, value in parsed.headers:
        low = name.lower()[:NAME_CAP]
        if low in NOT_INDEXED:
            continue
        if len(rows) >= PER_ROW_CAP:
            # Headers past the cap are not recorded, so this exchange can
            # no longer prove any header ABSENT.
            complete = False
            break
        rows.append({"web_address_id": web_id, "target_id": target_id,
                     "name": low,
                     "value": redact_response(low, value)[:VALUE_CAP]})
    if complete:
        rows.append({"web_address_id": web_id, "target_id": target_id,
                     "name": HEAD_MARKER, "value": parsed.start[:VALUE_CAP]})
    return rows


async def reindex(session, ids: list[int], rows: list[dict]) -> None:
    """Replace the stored headers of exchanges `ids` with `rows`.

    Delete-then-insert, in the caller's transaction: a re-read exchange
    never ends up with two copies, and one that now has no head ends up
    with none.
    """
    if not ids:
        return
    await session.execute(delete(WebResponseHeader).where(
        WebResponseHeader.web_address_id.in_(ids)))
    if rows:
        await session.execute(insert(WebResponseHeader), rows)


class SearchError(ValueError):
    pass


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


async def search(session, scope, *, name: str | None = None,
                 value: str | None = None, absent: bool = False,
                 host: str | None = None, limit: int = 100,
                 offset: int = 0, host_cap: int = 500) -> dict:
    """Exchanges whose response carries (or lacks) a header.

    `scope` is a predicate on `Target` -- the caller's own ACL. `name`
    matches the header name exactly, case-insensitively; `value` is a
    literal case-insensitive substring of the value (`%` and `_` mean
    themselves). `absent=True` returns exchanges whose response HAS
    indexed headers but not `name` -- an exchange with no recorded head
    is not evidence a header is missing, so it is never in that answer.

    Always reports `unindexed`: exchanges in scope the sweep has not
    reached yet. A zero with a backlog is "not known yet", and says so.
    """
    name = (name or "").strip().lower()[:NAME_CAP] or None
    value = (value or "").strip() or None
    if absent and not name:
        raise SearchError("`absent` needs a header `name`")
    if absent and value:
        raise SearchError("`absent` and `value` cannot be combined")
    if not name and not value:
        raise SearchError("give a header `name`, a `value` substring, or both")
    if name and ":" in name:
        raise SearchError("a header name cannot contain ':'")
    if name in NOT_INDEXED:
        raise SearchError(
            f"{name!r} is not indexed (it carries no finding and is on "
            "nearly every response); read it per exchange with "
            "get_web_headers. Not indexed: " + ", ".join(sorted(NOT_INDEXED)))
    limit = max(1, min(int(limit or 100), 1000))
    offset = max(0, int(offset or 0))
    where_t = [scope]
    if host:
        where_t.append(Target.host == host.strip().lower())

    H = WebResponseHeader
    if absent:
        any_h = exists().where(H.web_address_id == WebAddress.id,
                               H.name == HEAD_MARKER)
        has_n = exists().where(H.web_address_id == WebAddress.id, H.name == name)
        base = (select(WebAddress.id.label("web_id"), Target.host,
                       WebAddress.url, WebAddress.method,
                       WebAddress.status_code)
                .join(Target, Target.id == WebAddress.target_id)
                .where(*where_t, any_h, ~has_n))
    else:
        # The marker rows are bookkeeping, never an answer.
        cond = [H.name != HEAD_MARKER]
        if name:
            cond.append(H.name == name)
        if value:
            cond.append(H.value.ilike(f"%{_escape_like(value)}%", escape="\\"))
        base = (select(WebAddress.id.label("web_id"), Target.host,
                       WebAddress.url, WebAddress.method,
                       WebAddress.status_code, H.name, H.value)
                .select_from(H)
                .join(Target, Target.id == H.target_id)
                .join(WebAddress, WebAddress.id == H.web_address_id)
                .where(*where_t, and_(*cond)))

    sub = base.subquery()
    total = int((await session.execute(
        select(func.count()).select_from(sub))).scalar_one())
    per_host = (await session.execute(
        select(sub.c.host, func.count(func.distinct(sub.c.web_id)))
        .group_by(sub.c.host)
        .order_by(func.count(func.distinct(sub.c.web_id)).desc(), sub.c.host)
        .limit(host_cap))).all()
    hosts_total = int((await session.execute(
        select(func.count(func.distinct(sub.c.host))))).scalar_one())
    rows = (await session.execute(
        base.order_by(Target.host, WebAddress.id).limit(limit).offset(offset))).all()
    unindexed = int((await session.execute(
        select(func.count()).select_from(WebAddress)
        .join(Target, Target.id == WebAddress.target_id)
        .where(*where_t, or_(
            WebAddress.headers_indexed_at.is_(None),
            # Re-captured since it was indexed (an import filled a
            # metadata-only row, say): the index is stale until re-swept.
            WebAddress.updated_at > WebAddress.headers_indexed_at)))).scalar_one())

    items = []
    for r in rows:
        d = {"web_id": r.web_id, "host": r.host, "url": r.url,
             "method": r.method, "status_code": r.status_code}
        if not absent:
            d["header"] = r.name
            d["value"] = r.value
        items.append(d)
    out = {"name": name, "value": value, "absent": absent,
           "items": items, "total": total, "limit": limit, "offset": offset,
           "hosts": [{"host": h, "exchanges": n} for h, n in per_host],
           "hosts_total": hosts_total, "unindexed": unindexed}
    if unindexed:
        out["note"] = (f"{unindexed} exchange(s) in scope have not been "
                       "header-indexed yet; the background sweep is working "
                       "through them, so this answer may be incomplete. "
                       "run_fingerprints (dry_run false) indexes a batch now.")
    return out
