"""The scoped, read-only view of the target intel filesystem."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from collections import defaultdict

from sqlalchemy import and_, func, literal, select, tuple_, union

from ..intel_guide import GUIDE, GUIDE_NAME
from ..models import IntelFile, IntelLink, IntelRevision, Project, Target, Vuln
from ..security import SECRET
from ..targetshare import membership
from .access import Access, IntelError
from .paths import address, check_relative, parse_path

README = "README.md"
TRASH = ".trash"
LIST_BUDGET = 12 * 1024
SEARCH_BUDGET = 6 * 1024
READ_BUDGET = 12 * 1024
PREVIEW_BUDGET = 2 * 1024


def _size(value):
    # The agent's default JSON serialization escapes even non-ASCII text.
    return len(json.dumps(value, ensure_ascii=True))


def _clip(text, budget):
    """Return the longest prefix fitting a JSON string byte budget."""
    text = text[:budget]
    low, high = 0, len(text)
    while low < high:
        mid = (low + high + 1) // 2
        if _size(text[:mid]) <= budget:
            low = mid
        else:
            high = mid - 1
    return text[:low]


def _iso(value):
    return value.isoformat() if value is not None else None


def _missing():
    return IntelError(404, "not_found", "No accessible intel entry at that address.")


def _bad_cursor():
    return IntelError(400, "invalid_cursor", "Restart this listing without a cursor.")


def _limit(n):
    return max(1, min(n, 100))


def _like(text):
    # Use a non-backslash escape; both LIKE and ILIKE must treat text literally.
    return text.replace("!", "!!").replace("%", "!%").replace("_", "!_")


class _Page:
    def __init__(self, access, operation, filters, cursor, limit, budget=LIST_BUDGET):
        self.limit, self.budget = _limit(limit), budget
        self.binding = hashlib.sha256(json.dumps([
            operation, filters, access.user.id, getattr(access.project, "id", access.project),
            access.scope_ids, access.source,
        ]).encode()).digest()
        self.after = self._decode(cursor) if cursor is not None else None

    def _sign(self, payload):
        return hmac.digest(SECRET.encode(), b"oddjob:intel:page:1\0" + self.binding + payload,
                           "sha256")

    def _decode(self, cursor):
        try:
            if len(cursor) > 1500:
                raise ValueError
            data = base64.b64decode(cursor, altchars=b"-_", validate=True)
            sig, payload = data[:32], data[32:]
            if not hmac.compare_digest(sig, self._sign(payload)):
                raise ValueError
            return tuple(json.loads(payload))
        except (binascii.Error, ValueError, TypeError):
            raise _bad_cursor() from None

    def _encode(self, key):
        payload = json.dumps(key, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(self._sign(payload) + payload).decode()

    def pack(self, rows, **extra):
        """Every accepted row reserves its *own* continuation, even on byte overflow."""
        result = {"items": [], "next_cursor": None, "more": False, **extra}
        accepted_key = None
        for index, (key, item) in enumerate(rows):
            if index == self.limit:
                break
            result["items"].append(item)
            result["next_cursor"] = self._encode(key) if index + 1 < len(rows) else None
            result["more"] = result["next_cursor"] is not None
            if _size(result) > self.budget:
                result["items"].pop()
                if accepted_key is None:
                    raise IntelError(413, "too_large", "Entry too large; use a narrower read.")
                result.update(next_cursor=self._encode(accepted_key), more=True)
                break
            accepted_key = key
        return result


def _live_files(access, *fields):
    return _files(access, *fields).where(IntelFile.deleted_at.is_(None))


def _files(access, *fields):
    return (select(*fields).select_from(IntelFile).join(Target, Target.id == IntelFile.target_id)
            .where(access.targets()))


def _file_order(stmt, page):
    columns = (IntelFile.target_id, IntelFile.path)
    if page.after is not None:
        stmt = stmt.where(tuple_(*columns) > tuple_(*page.after))
    return stmt.order_by(*columns).limit(page.limit + 1)


async def _project_labels(session, access, target_ids):
    ids = set(target_ids)
    if not ids:
        return {}
    members = membership()
    # Limit per target before fetching labels. A huge share set must not turn
    # into a metadata dump, and the limit must never count hidden memberships.
    ranked = (select(members.c.target_id, Project.code,
                     func.row_number().over(partition_by=members.c.target_id,
                                            order_by=Project.code).label("rn"))
              .select_from(members).join(Project, Project.id == members.c.pid)
              .join(Target, Target.id == members.c.target_id)
              .where(members.c.target_id.in_(ids), access.targets()))
    if access.scope_ids is not None:
        ranked = ranked.where(Project.id.in_(access.scope_ids))
    ranked = ranked.subquery()
    visible = defaultdict(list)
    rows = await session.execute(select(ranked.c.target_id, ranked.c.code)
                                 .where(ranked.c.rn <= 25).order_by(ranked.c.rn))
    for tid, code in rows:
        if code not in visible[tid]:
            visible[tid].append(code)
    result = {}
    for tid, names in visible.items():
        kept = []
        for code in names[:24]:
            if _size([*kept, code]) > 768:
                break
            kept.append(code)
        result[tid] = {"projects": kept}
        if len(kept) < len(names):
            result[tid]["more_projects"] = True
    return result


def _identity(tid, host, labels):
    return {"target_id": tid, "host": host, **labels.get(tid, {"projects": []})}


def _meta(tid, host, labels, path, fid, revision):
    return {**_identity(tid, host, labels), "path": address(tid, path), "file_id": fid,
            "version": f"{fid}:{revision}" if fid is not None else "absent",
            "revision": revision}


def _describe(meta, path, body, size, updated_at):
    title = path.rsplit("/", 1)[-1]
    para = []
    markdown = path.lower().endswith((".md", ".markdown"))
    for line in body.split("\n"):
        line = line.strip()
        if not line or (markdown and line.startswith(("#", "```", "~~~"))):
            if para:
                break
            if line.startswith("# ") and title == path.rsplit("/", 1)[-1]:
                title = line[2:].strip() or title
            continue
        para.append(line)
    return {**meta, "title": _clip(title, 256), "summary": _clip(" ".join(para), 384),
            "bytes": size, "updated_at": _iso(updated_at)}


def _guide_meta(tid, host, labels):
    return {**_meta(tid, host, labels, GUIDE_NAME, None, None), "version": "system",
            "system": True, "read_only": True}


def _dir(tid, host, labels, path):
    return {**_identity(tid, host, labels), "path": path, "type": "directory"}


def _file_meta(row, labels):
    return _meta(row.target_id, row.host, labels, row.path, row.id, row.revision)


def _details(row, labels):
    return _describe(_file_meta(row, labels), row.path, row.head, row.bytes, row.updated_at)


def _projection():
    return (IntelFile.target_id, Target.host, IntelFile.path, IntelFile.id, IntelFile.revision)


async def _readme_preview(session, access, tid):
    preview = await session.scalar(_live_files(access, func.left(IntelFile.body, PREVIEW_BUDGET))
                                   .where(IntelFile.target_id == tid, IntelFile.path == README))
    return _clip(preview or "", PREVIEW_BUDGET)


async def summary(session, access: Access, target_id) -> dict:
    await access.target(session, target_id)
    count = await session.scalar(_live_files(access, func.count())
                                 .where(IntelFile.target_id == target_id))
    return {"has_intel": bool(count), "file_count": count, "path": address(target_id),
            "readme_preview": await _readme_preview(session, access, target_id)}


async def ls(session, access: Access, path="/targets", cursor=None, limit=20, *, file_id=None):
    if file_id is not None:
        if path != "/targets" or type(file_id) is not int or not 0 < file_id <= 2_147_483_647:
            raise IntelError(400, "invalid_path", "Supply one file path or a positive file ID.")
        tid = await session.scalar(_files(access, IntelFile.target_id)
                                   .where(IntelFile.id == file_id))
        if tid is None:
            raise _missing()
        page = _Page(access, "ls-id", [tid, file_id], cursor, limit)
        return await _history(session, access, tid, file_id, page, include_deleted=True)
    ref = parse_path(path)
    page = _Page(access, "ls", [ref.kind, ref.target_id, ref.relative, ref.directory],
                 cursor, limit)
    tid = ref.target_id
    if ref.kind == "targets":
        stmt = select(Target.id, Target.host).where(access.targets())
        if page.after is not None:
            stmt = stmt.where(Target.id > page.after[0])
        rows = (await session.execute(stmt.order_by(Target.id).limit(page.limit + 1))).all()
        labels = await _project_labels(session, access, (r.id for r in rows))
        return page.pack([((r.id,), _dir(r.id, r.host, labels, f"/targets/{r.id}/")) for r in rows])

    target = await access.target(session, tid)
    if ref.kind == "target":
        labels = await _project_labels(session, access, [tid])
        return page.pack([((tid,), _dir(tid, target.host, labels, address(tid)))])

    relative = ref.relative
    if relative.rstrip("/") == TRASH:
        return await _trash(session, access, tid, page)
    if relative and not ref.directory:
        if relative == GUIDE_NAME:
            labels = await _project_labels(session, access, [tid])
            row = _describe(_guide_meta(tid, target.host, labels), GUIDE_NAME, GUIDE,
                            len(GUIDE.encode()), None)
            return page.pack([((0,), row)])
        fid = await session.scalar(_live_files(access, IntelFile.id)
                                   .where(IntelFile.target_id == tid, IntelFile.path == relative))
        if fid is not None:
            if page.after is not None and len(page.after) != 2:
                raise _bad_cursor()
            return await _history(session, access, tid, fid, page)
        if relative == README:
            labels = await _project_labels(session, access, [tid])
            meta = _meta(tid, target.host, labels, README, None, None)
            row = _describe(meta, README, "", 0, None)
            row.update(revision=None)
            return page.pack([((0,), row)])
    if page.after is not None and len(page.after) != 1:
        raise _bad_cursor()
    return await _children(session, access, target, relative.rstrip("/"), page)


async def _children(session, access, target, relative, page):
    tid = target.id
    prefix = relative + "/" if relative else ""
    child = func.split_part(func.substr(IntelFile.path, len(prefix) + 1), "/", 1)
    base = _live_files(access, child.label("name")).where(IntelFile.target_id == tid)
    if prefix:
        base = base.where(IntelFile.path.like(_like(prefix) + "%", escape="!"))
        children = base.distinct().subquery()
    else:
        # The blank README and the system guide exist without authored rows.
        children = union(base, select(literal(README)), select(literal(GUIDE_NAME))).subquery()
    names = select(children.c.name)
    if page.after is not None:
        names = names.where(children.c.name > page.after[0])
    names = names.order_by(children.c.name).limit(page.limit + 1).subquery()
    found = (select(names.c.name, IntelFile.id, IntelFile.revision,
                    func.left(IntelFile.body, 4096).label("head"),
                    func.octet_length(IntelFile.body).label("bytes"), IntelFile.updated_at)
             .select_from(names).join(Target, Target.id == tid)
             .outerjoin(IntelFile, and_(IntelFile.target_id == tid,
                                        IntelFile.path == literal(prefix) + names.c.name,
                                        IntelFile.deleted_at.is_(None)))
             .where(access.targets()).order_by(names.c.name))
    records = (await session.execute(found)).all()
    if not records and relative and page.after is None:
        raise _missing()
    labels = await _project_labels(session, access, [tid])
    rows = []
    for r in records:
        full_path = prefix + r.name
        if full_path == GUIDE_NAME:
            row = _describe(_guide_meta(tid, target.host, labels), GUIDE_NAME, GUIDE,
                            len(GUIDE.encode()), None)
        elif r.id is not None or full_path == README:
            meta = _meta(tid, target.host, labels, full_path, r.id, r.revision)
            row = _describe(meta, full_path, r.head or "", r.bytes or 0, r.updated_at)
        else:
            row = _dir(tid, target.host, labels, address(tid, full_path + "/"))
        rows.append(((r.name,), row))
    extra = {"readme_preview": await _readme_preview(session, access, tid)} if not relative else {}
    return page.pack(rows, **extra)


async def _trash(session, access, tid, page):
    stmt = _files(access, *_projection(), func.left(IntelFile.body, 4096).label("head"),
                  func.octet_length(IntelFile.body).label("bytes"),
                  IntelFile.updated_at, IntelFile.deleted_at).where(
        IntelFile.target_id == tid, IntelFile.deleted_at.is_not(None))
    if page.after is not None:
        stmt = stmt.where(tuple_(IntelFile.path, IntelFile.id) > tuple_(*page.after))
    rows = (await session.execute(stmt.order_by(IntelFile.path, IntelFile.id)
                                  .limit(page.limit + 1))).all()
    labels = await _project_labels(session, access, [tid])
    return page.pack([((r.path, r.id), {**_details(r, labels), "deleted_at": _iso(r.deleted_at)})
                      for r in rows])


async def _history(session, access, tid, fid, page, *, include_deleted=False):
    scoped = _files if include_deleted else _live_files
    stmt = scoped(access, IntelRevision.revision, IntelRevision.path, IntelRevision.operation,
                  IntelRevision.actor, IntelRevision.source, IntelRevision.created_at,
                  func.left(IntelRevision.reason, 512).label("reason"))
    stmt = (stmt.join(IntelRevision, IntelRevision.file_id == IntelFile.id)
            .where(IntelFile.id == fid, IntelFile.target_id == tid))
    if page.after is not None:
        old_fid, rev = page.after
        if fid != old_fid:
            raise _bad_cursor()
        stmt = stmt.where(IntelRevision.revision < rev)
    rows = (await session.execute(stmt.order_by(IntelRevision.revision.desc())
                                  .limit(page.limit + 1))).all()
    return page.pack([((fid, r.revision), {
        "file_id": fid, "target_id": tid, "revision": r.revision, "version": f"{fid}:{r.revision}",
        "path": address(tid, r.path), "operation": r.operation, "actor": _clip(r.actor, 512),
        "source": r.source, "created_at": _iso(r.created_at),
        "reason": _clip(r.reason, 768) if r.reason is not None else None,
    }) for r in rows])


def _body_lines(body):
    # LF is the line boundary in both reads and Postgres grep. A terminal LF
    # ends a line; it does not introduce an extra synthetic empty line.
    return body.removesuffix("\n").split("\n") if body else []


async def read(session, access: Access, *, path=None, file_id=None, start_line=1,
               line_count=100, revision=None, char_offset=0):
    if (path is None) == (file_id is None):
        raise IntelError(400, "invalid_path", "Supply one file path or file_id.")
    if min(start_line, line_count) < 1 or char_offset < 0:
        raise IntelError(400, "invalid_range", "Use positive line numbers and nonnegative offsets.")
    if any(x is not None and not 1 <= x <= 2_147_483_647 for x in (file_id, revision)):
        raise _missing()
    tid = relative = None
    if path is not None:
        ref = parse_path(path)
        if ref.kind != "intel" or ref.directory or not ref.relative or ref.relative == TRASH:
            raise IntelError(400, "invalid_path", "Read a text file, not a directory.")
        tid, relative = ref.target_id, check_relative(ref.relative, file=True)
    stmt = _files(access, *_projection())
    if relative is not None:
        stmt = stmt.where(IntelFile.target_id == tid, IntelFile.path == relative)
    else:
        stmt = stmt.where(IntelFile.id == file_id)
    if relative is not None or revision is None:
        stmt = stmt.where(IntelFile.deleted_at.is_(None))
    if revision is None:
        stmt = stmt.add_columns(IntelFile.body, IntelFile.updated_at)
    else:
        stmt = (stmt.join(IntelRevision, IntelRevision.file_id == IntelFile.id)
                .where(IntelRevision.revision == revision)
                .add_columns(IntelRevision.body, IntelRevision.path.label("historical_path"),
                             IntelRevision.created_at.label("updated_at")))
    row = (await session.execute(stmt)).one_or_none()
    if row is None:
        if relative not in (README, GUIDE_NAME) or revision is not None:
            raise _missing()
        target = await access.target(session, tid)
        labels = await _project_labels(session, access, [tid])
        if relative == GUIDE_NAME:
            meta, body, updated = _guide_meta(tid, target.host, labels), GUIDE, None
        else:
            meta, body, updated = _meta(tid, target.host, labels, README, None, None), "", None
    else:
        relative = row.path if revision is None else row.historical_path
        labels = await _project_labels(session, access, [row.target_id])
        revision = row.revision if revision is None else revision
        meta = _meta(row.target_id, row.host, labels, relative, row.id, revision)
        body, updated = row.body, row.updated_at
    lines = _body_lines(body)
    result = {**_describe(meta, relative, body[:4096], len(body.encode()), updated),
              "revision": revision, "line_count": len(lines), "lines": [],
              "next_line": None, "next_char_offset": None, "more": False}
    if char_offset and (start_line > len(lines) or char_offset > len(lines[start_line - 1])):
        raise IntelError(400, "invalid_range", "Character offset is outside the requested line.")
    end = min(len(lines), start_line - 1 + min(line_count, 500))
    # Reserve the most expensive possible continuation fields up front.
    reserved = {**result, "next_line": len(lines), "next_char_offset": len(body), "more": False}
    used = _size(reserved)
    for num in range(start_line, end + 1):
        offset = char_offset if num == start_line else 0
        text = lines[num - 1][offset:]
        sep = 2 if result["lines"] else 0
        allowance = READ_BUDGET - used - sep - _size([num, ""]) + 2
        part = _clip(text, allowance)
        if allowance < 2 or (text and not part):
            result.update(next_line=num, next_char_offset=offset, more=True)
            break
        result["lines"].append([num, part])
        if len(part) < len(text):
            result.update(next_line=num, next_char_offset=offset + len(part), more=True)
            break
        used += sep + _size([num, part])
    else:
        if end < len(lines) and end >= start_line:
            result.update(next_line=end + 1, next_char_offset=0, more=True)
    return result


async def backlinks(session, access: Access, *, target_id, finding_id, cursor=None, limit=20):
    if not all(1 <= x <= 2_147_483_647 for x in (target_id, finding_id)):
        raise _missing()
    page = _Page(access, "backlinks", [target_id, finding_id], cursor, limit)
    finding = await session.scalar(select(Vuln.id).join(Target, Target.id == Vuln.target_id)
                                   .where(Vuln.id == finding_id, Vuln.target_id == target_id,
                                          access.targets()))
    if finding is None:
        raise _missing()
    stmt = (_live_files(access, *_projection())
            .where(IntelFile.target_id == target_id,
                   select(IntelLink.id).where(IntelLink.file_id == IntelFile.id,
                                              IntelLink.kind == "finding",
                                              IntelLink.ref_id == finding_id).exists()))
    rows = (await session.execute(_file_order(stmt, page))).all()
    labels = await _project_labels(session, access, (r.target_id for r in rows))
    return page.pack([((r.target_id, r.path), _file_meta(r, labels)) for r in rows])


# Keep the search implementation alongside, not in a transport-specific adapter.
async def find(session, access: Access, *, path="/targets", name=None, path_glob=None,
               cursor=None, limit=20):
    from .search import find_files

    return await find_files(session, access, path, name, path_glob, cursor, limit)


async def grep(session, access: Access, *, pattern, path="/targets", mode="fixed",
               ignore_case=False, files_only=False, context=0, glob=None, cursor=None, limit=20):
    from .search import grep_files

    return await grep_files(session, access, pattern, path, mode, ignore_case, files_only,
                            context, glob, cursor, limit)
