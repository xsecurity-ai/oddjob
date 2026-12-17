"""Serialized target-intel writes; the caller owns commit and notifications."""
from __future__ import annotations

import hashlib
import posixpath
import re
from dataclasses import dataclass

from sqlalchemy import case, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import audit
from ..assetsearch import SECRET_RULES
from ..intel_guide import GUIDE_NAME
from ..models import (
    FindingSecret,
    IntelFile,
    IntelLink,
    IntelRevision,
    LogbookEntry,
    Poc,
    Target,
    Vuln,
    WebAddress,
    utcnow,
)
from ..reports.lint import _SECRETS as REPORT_SECRET_RULES
from .access import Access, IntelError
from .paths import address, file_path

README = "README.md"
MAX_BODY = 64 * 1024
MAX_BATCH = 32
MAX_BATCH_BYTES = 256 * 1024
MAX_REFS = 128
MAX_ID = 2**31 - 1
_VERSION = re.compile(r"[1-9][0-9]{0,9}:[1-9][0-9]{0,9}\Z")
_REFS = {"finding": Vuln, "web": WebAddress, "logbook": LogbookEntry,
         "poc": Poc, "intel-file": IntelFile}
# Also recognize plain typed mentions, reference-style link destinations and autolinks.
TYPED = re.compile(r"(?<![\w:/-])(intel-file|finding|web|logbook|poc):([0-9]+)(?![\w/-])")
_RELATIVE = re.compile(r"(?<!!)\[[^\]\n]*\]\(<?([^\s<>\)#?]+)(?:[?#][^\s<>\)]*)?>?\)")
_FILLER = re.compile(r"\b(?:comprehensive (?:review|security assessment)|"
                     r"apply best practices|further investigation is recommended)\b", re.I)
_SECRET = tuple(re.compile(pattern) for _, confidence, pattern in SECRET_RULES
                if confidence == "firm") + tuple(pattern for _, pattern in REPORT_SECRET_RULES) + (
    re.compile(r"\b(?:msk|ojk|ghost)_[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"(?i)\bauthorization\s*:\s*basic\s+[A-Za-z0-9+/]{8,}=*"),
    re.compile(r"(?i)\b(?:set-cookie|cookie)\s*:\s*[^\s=;]+=[A-Za-z0-9._~%+/=-]{8,}"),
)


def _string(value, limit: int) -> str:
    if not isinstance(value, str):
        raise IntelError(400, "invalid_change", "Supply text for this operation.")
    if len(value) > limit:
        raise IntelError(413, "too_large", "Split the change into smaller files or batches.")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError:
        raise IntelError(400, "invalid_change", "Supply valid UTF-8 text.") from None
    if size > limit:
        raise IntelError(413, "too_large", "Split the change into smaller files or batches.")
    if "\x00" in value:
        raise IntelError(400, "invalid_change", "Text must not contain NUL characters.")
    return value


def _secret(text: str) -> None:
    if any(pattern.search(text) for pattern in _SECRET):
        raise IntelError(400, "secret_detected",
                         "Possible credential blocked. Store the value in the protected "
                         "credential or finding-secret store and cite the record instead.")


def _path(value, target_id: int) -> str:
    if isinstance(value, str) and len(value) <= 560:
        _secret(value)
    path = file_path(value, target_id)
    if path == GUIDE_NAME or path.startswith(GUIDE_NAME + "/"):
        raise IntelError(400, "read_only", "The root AGENTS.md is application-owned and read-only.")
    return path


def _positive(value) -> int:
    if type(value) is not int or not 0 < value <= MAX_ID:
        raise IntelError(400, "invalid_change", "Supply a valid positive file ID or revision.")
    return value


def version(row: IntelFile) -> str:
    return f"{row.id}:{row.revision}"


def _metadata(row: IntelFile, *, removed: bool = False) -> dict:
    data = {"path": address(row.target_id, row.path), "file_id": row.id, "version": version(row)}
    if removed:
        data["removed"] = True
    return data


def _cas(row: IntelFile | None, expected, target_id: int, path: str) -> None:
    if not isinstance(expected, str) or (expected != "absent" and not _VERSION.fullmatch(expected)):
        raise IntelError(400, "invalid_change", "Supply the exact current version or 'absent'.")
    current = version(row) if row else "absent"
    if expected != current:
        current_path = address(target_id, row.path if row else path)
        raise IntelError(409, "conflict", "The file changed. Re-read it and retry deliberately.",
                         current_version=current, current_path=current_path,
                         version=current, path=current_path)


def _collision(target_id: int, path: str) -> None:
    raise IntelError(409, "conflict", "A file or directory occupies that path. Choose another.",
                     path=address(target_id, path))


def _parents(path: str):
    while "/" in path:
        path = path.rsplit("/", 1)[0]
        yield path


def _mentions(body: str) -> set[tuple[str, int]]:
    refs = set()
    for match in TYPED.finditer(body):
        kind, value = match.groups()
        if len(value) > 10 or not 0 < int(value) <= MAX_ID:
            raise IntelError(400, "invalid_reference", "Use a valid same-target reference ID.")
        refs.add((kind, int(value)))
        if len(refs) > MAX_REFS:
            raise IntelError(413, "too_large", "Split pages with many references.")
    return refs


async def _validate_refs(session: AsyncSession, target_id: int,
                         refs: set[tuple[str, int]], extra: set[int], removed: set[int]) -> None:
    # Each record type here follows target visibility. Logbook.project_id
    # records provenance, not an additional permission boundary.
    for kind, model in _REFS.items():
        ids = {ref for typ, ref in refs if typ == kind}
        if kind == "intel-file":
            if ids & removed:
                raise IntelError(400, "invalid_reference", "A reference is unavailable.")
            ids -= extra
        if not ids:
            continue
        stmt = select(model.id).where(model.target_id == target_id, model.id.in_(ids))
        if kind == "intel-file":
            stmt = stmt.where(IntelFile.deleted_at.is_(None))
        found = set((await session.scalars(stmt)).all())
        if found != ids:
            raise IntelError(400, "invalid_reference", "A reference is unavailable on this target.")


async def replace_links(session: AsyncSession, file_id: int, refs: set[tuple[str, int]]) -> None:
    await session.execute(delete(IntelLink).where(IntelLink.file_id == file_id))
    session.add_all(IntelLink(file_id=file_id, kind=kind, ref_id=ref) for kind, ref in sorted(refs))


def snapshot(session: AsyncSession, row: IntelFile, operation: str, reason: str = "") -> None:
    session.add(IntelRevision(file_id=row.id, revision=row.revision, path=row.path,
                              body=row.body, operation=operation, actor=row.updated_by,
                              source=row.source, reason=reason, created_at=row.updated_at))


async def _audit(session: AsyncSession, access: Access, row: IntelFile, operation: str) -> None:
    project_code = access.project.code if access.project else None
    await audit.record(session, access.source, f"intel.{operation}", user=access.user,
                       username=access.actor, project_code=project_code,
                       detail=f"target_id={row.target_id} file_id={row.id} revision={row.revision}")


async def _live(session: AsyncSession, target_id: int) -> dict[str, int | None]:
    return dict((await session.execute(select(IntelFile.path, IntelFile.id).where(
        IntelFile.target_id == target_id, IntelFile.deleted_at.is_(None)))).all())


async def _get(session: AsyncSession, target_id: int, file_id: int) -> IntelFile:
    row = await session.scalar(select(IntelFile).where(
        IntelFile.target_id == target_id, IntelFile.id == file_id
    ).execution_options(populate_existing=True))
    if row is None:
        raise IntelError(404, "not_found", "Intel file not found.")
    return row


async def _path_cas(session: AsyncSession, target_id: int, path: str,
                    row: IntelFile | None, expected) -> None:
    # If the expected file has moved or been removed, tell the caller where
    # its head is now. Still reject even when the old path has been reused.
    if (isinstance(expected, str) and _VERSION.fullmatch(expected)
            and (row is None or expected != version(row))):
        fid = int(expected.split(":", 1)[0])
        if fid <= MAX_ID and (row is None or row.id != fid):
            stmt = select(IntelFile.id, IntelFile.revision, IntelFile.path).where(
                IntelFile.target_id == target_id, IntelFile.id == fid)
            current = (await session.execute(stmt)).one_or_none()
            if current is not None:
                current_version = f"{current.id}:{current.revision}"
                current_path = address(target_id, current.path)
                raise IntelError(409, "conflict", "The file moved or was removed. Re-read it.",
                                 current_version=current_version, current_path=current_path,
                                 version=current_version, path=current_path)
    _cas(row, expected, target_id, path)


@dataclass
class _Step:
    op: str
    row: IntelFile | None
    path: str
    body: str
    refs: set[tuple[str, int]] | None = None
    origin_key: str | None = None
    origin_hash: str | None = None


async def _apply(session: AsyncSession, access: Access, target_id: int,
                 steps: list[_Step], reason: str) -> list[dict]:
    now = utcnow()
    # Release outgoing unique keys before assigning incoming ones. The partial
    # unique index cannot be deferred; intermediate states stay uncommitted.
    for step in steps:
        if step.row is not None and step.row.deleted_at is None and (
                step.op == "remove" or step.row.path != step.path):
            step.row.deleted_at = now
    await session.flush()
    for step in steps:
        if step.op == "noop":
            continue
        row = step.row
        if row is None:
            row = step.row = IntelFile(target_id=target_id, revision=0,
                                       origin_key=step.origin_key, origin_hash=step.origin_hash)
            session.add(row)
        row.path, row.body = step.path, step.body
        row.deleted_at = now if step.op == "remove" else None
        row.revision += 1
        row.updated_by, row.source, row.updated_at = access.actor, access.source, now
    await session.flush()
    result = []
    for step in steps:
        row = step.row
        assert row is not None
        if step.op == "noop":
            continue
        snapshot(session, row, step.op, reason)
        if step.refs is not None:
            await replace_links(session, row.id, step.refs)
        await _audit(session, access, row, step.op)
        result.append(_metadata(row, removed=step.op == "remove"))
    await session.flush()
    return result


async def change(session: AsyncSession, access: Access, target_id: int,
                 changes: list[dict], reason: str = "") -> dict:
    await access.target(session, target_id, write=True, lock=True)
    if not isinstance(changes, list) or not changes:
        raise IntelError(400, "invalid_change", "Supply at least one change.")
    if len(changes) > MAX_BATCH:
        raise IntelError(413, "too_large", "Split the changes into smaller batches.")
    reason = _string(reason, 1024)
    _secret(reason)
    live = await _live(session, target_id)
    steps: list[_Step] = []
    touched: set[int] = set()
    removed: set[int] = set()
    restored: set[int] = set()
    total_bytes = len(reason.encode("utf-8"))
    for entry in changes:
        if not isinstance(entry, dict):
            raise IntelError(400, "invalid_change", "Supply a change object.")
        op = entry.get("op")
        if op not in ("put", "edit", "move", "remove", "restore"):
            raise IntelError(400, "invalid_change", "Choose put, edit, move, remove or restore.")
        if op == "restore":
            row = await _get(session, target_id, _positive(entry.get("file_id")))
            path = row.path
            _cas(row, entry.get("expected"), target_id, path)
        else:
            path = _path(entry.get("path"), target_id)
            if path == README and op in ("move", "remove"):
                raise IntelError(400, "invalid_change", "Use put to clear the root README.")
            # A create promises the path will be free after outgoing names
            # in this batch are released. Existing-file operations identify
            # their original heads, so input order does not matter.
            create = op == "put" and entry.get("expected") == "absent"
            row_id = None if create else live.get(path)
            row = await _get(session, target_id, row_id) if row_id is not None else None
            await _path_cas(session, target_id, path, row, entry.get("expected"))
        if row is None and op != "put":
            raise IntelError(404, "not_found", "Intel file not found; create it with put instead.")
        if row is not None:
            if row.id in touched:
                raise IntelError(400, "invalid_change", "Change each file at most once per batch.")
            touched.add(row.id)
        dest, refs = path, None
        body = row.body if row else ""
        if op == "put":
            body = _string(entry.get("body"), MAX_BODY)
        elif op == "edit":
            old = _string(entry.get("old"), MAX_BODY)
            new = _string(entry.get("new"), MAX_BODY)
            total_bytes += len(old.encode("utf-8")) + len(new.encode("utf-8"))
            first = body.find(old)
            if not old or first < 0 or body.find(old, first + 1) != -1:
                raise IntelError(409, "conflict", "Old text must occur once; re-read the file.")
            body = body[:first] + new + body[first + len(old):]
        elif op == "move":
            dest = _path(entry.get("destination"), target_id)
        elif op == "restore":
            assert row is not None
            if entry.get("revision") is not None or row.deleted_at is None:
                chosen = await session.scalar(select(IntelRevision.body).where(
                    IntelRevision.file_id == row.id,
                    IntelRevision.revision == _positive(entry.get("revision"))))
                if chosen is None:
                    raise IntelError(404, "not_found", "Intel revision not found.")
                body = chosen
            if entry.get("destination") is not None:
                dest = _path(entry["destination"], target_id)
            if path == README and dest != README:
                raise IntelError(400, "invalid_change", "Restore the root README in place.")
            restored.add(row.id)
        else:
            assert row is not None
            refs = set()
            removed.add(row.id)

        if op in ("put", "edit", "restore"):
            body = _string(body, MAX_BODY)
            _secret(body)
            total_bytes += len(body.encode("utf-8"))
            if op in ("put", "edit") and row is not None and body == row.body:
                op = "noop"
            else:
                refs = _mentions(body)
        if total_bytes > MAX_BATCH_BYTES:
            raise IntelError(413, "too_large", "Split the changes into smaller batches.")

        steps.append(_Step(op, row, dest, body, refs))

    for step in steps:
        row = step.row
        if row is not None and row.deleted_at is None and (
                step.op == "remove" or step.path != row.path):
            del live[row.path]
    for step in steps:
        if step.op == "remove":
            continue
        row_id = step.row.id if step.row is not None else None
        if step.path in live and (row_id is None or live[step.path] != row_id):
            existing = live[step.path]
            if row_id is None and existing is not None:
                occupant = await _get(session, target_id, existing)
                _cas(occupant, "absent", target_id, step.path)
            _collision(target_id, step.path)
        live[step.path] = row_id

    # Prefix conflicts are an end-state invariant, not an ordering constraint
    # on, for example, removing a.md and adding a.md/topic.md in one batch.
    for path in live:
        if any(parent == README or parent in live for parent in _parents(path)):
            _collision(target_id, path)

    warnings = []
    for step in steps:
        if step.refs:
            await _validate_refs(session, target_id, step.refs, restored, removed)
        if step.op in ("noop", "remove"):
            continue
        if step.path == README and len(step.body.split()) > 400:
            warnings.append("Keep the root README brief (aim for 400 words).")
        if not step.path.lower().endswith((".md", ".markdown")):
            continue
        if step.body.strip() and not re.search(r"^# \S", step.body, re.M):
            warnings.append(f"Add a descriptive H1 to {address(target_id, step.path)}.")
        if _FILLER.search(step.body):
            warnings.append(f"Check {address(target_id, step.path)} for generic filler; "
                            "prefer a specific claim, uncertainty or evidence.")
        for match in _RELATIVE.finditer(step.body):
            dest = match[1]
            if ":" in dest or dest.startswith("/"):
                continue
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(step.path), dest))
            if (resolved not in live and resolved not in (".", README, GUIDE_NAME)
                    and not any(path.startswith(resolved + "/") for path in live)):
                warnings.append(f"Check relative links in {address(target_id, step.path)}.")
                break

    changed = await _apply(session, access, target_id, steps, reason)
    return {"changed": changed, "warnings": warnings}


async def purge(session: AsyncSession, access: Access, target_id: int,
                file_id: int, expected: str) -> dict:
    await access.target(session, target_id, write=True, minimum="admin", lock=True)
    row = await _get(session, target_id, _positive(file_id))
    _cas(row, expected, target_id, row.path)
    # Admin purge is distinct from a normal removal: it can erase even an
    # exposed live README (the empty virtual README will still be present).
    await _audit(session, access, row, "purge")
    await session.execute(delete(IntelLink).where(
        IntelLink.kind == "intel-file", IntelLink.ref_id == row.id))
    await session.delete(row)
    await session.flush()
    return {"changed": [_metadata(row, removed=True)], "warnings": []}


async def backfill(session: AsyncSession, access: Access, target_id: int, *,
                   notes: bool = False, finding_ids: list[int] | None = None,
                   apply: bool = False) -> dict:
    await access.target(session, target_id, write=True, lock=apply)
    ids = finding_ids or []
    if len(ids) + int(notes) > MAX_BATCH:
        raise IntelError(413, "too_large", "Select fewer legacy records at once.")
    ids = sorted({_positive(i) for i in ids})
    sources = []
    if notes:
        # The target may be cached in an adapter's session: read the notes
        # fresh, after acquiring the lock for apply.
        notes_size = func.octet_length(Target.notes)
        note, too_large = (await session.execute(select(
            case((notes_size <= MAX_BODY, Target.notes)), notes_size > MAX_BODY
        ).where(Target.id == target_id))).one()
        sources.append((f"notes:{target_id}", "legacy/notes.md", "# Legacy target notes",
                        note, False, too_large))
    if ids:
        finding_size = func.octet_length(Vuln.description)
        protected = FindingSecret.id.is_not(None)
        findings = (await session.execute(select(
            Vuln.id, case(((finding_size <= MAX_BODY) & ~protected, Vuln.description)),
            protected, finding_size > MAX_BODY,
        ).outerjoin(FindingSecret, FindingSecret.vuln_id == Vuln.id).where(
            Vuln.target_id == target_id, Vuln.id.in_(ids)).order_by(Vuln.id))).all()
        if len(findings) != len(ids):
            raise IntelError(404, "not_found", "A selected finding was not found on this target.")
        for fid, description, protected, too_large in findings:
            sources.append((f"finding:{fid}", f"legacy/finding-{fid}.md",
                            f"# Legacy finding {fid}\n\n[Original finding](finding:{fid})",
                            description, protected, too_large))

    keys = [s[0] for s in sources]
    rows = (await session.execute(select(
        IntelFile.origin_key, IntelFile.id, IntelFile.path, IntelFile.origin_hash
    ).where(IntelFile.target_id == target_id, IntelFile.origin_key.in_(keys)))).all()
    origins = {key: (fid, path, digest) for key, fid, path, digest in rows}
    live = await _live(session, target_id)
    candidates, warnings, steps = [], [], []
    payload = 0
    for key, path, header, original, protected, too_large in sources:
        prior = origins.get(key)
        item = {"source": key, "path": address(target_id, prior[1] if prior else path)}
        candidates.append(item)
        if protected:
            item["status"] = "blocked"
            warnings.append(f"{key}: protected finding content was not imported or shown.")
            continue
        if too_large:
            item["status"] = "blocked"
            warnings.append(f"{key}: Legacy content exceeds the per-file limit.")
            continue
        if not original or not original.strip():
            item["status"] = "source_changed" if prior else "empty"
            if prior:
                warnings.append(f"{key}: Legacy source changed; review the existing import.")
            continue
        body = f"{header}\n\n{original}"
        try:
            _string(body, MAX_BODY)
            _secret(body)
            digest = hashlib.sha256(original.encode("utf-8")).hexdigest()
            if prior:
                item.update(file_id=prior[0], status=(
                    "source_changed" if digest != prior[2] else "unchanged"))
                if digest != prior[2]:
                    warnings.append(f"{key}: Legacy source changed; review the existing import.")
                continue
            refs = _mentions(body)
            await _validate_refs(session, target_id, refs, set(), set())
        except IntelError:
            item["status"] = "blocked"
            warnings.append(f"{key}: Possible credential, invalid reference or oversized text.")
            continue
        if (path in live or any(parent in live for parent in _parents(path))
                or any(other.startswith(path + "/") for other in live)):
            item["status"] = "collision"
            warnings.append(f"{key}: path occupied; the existing page was not overwritten.")
            continue
        size = len(body.encode("utf-8"))
        if payload + size > MAX_BATCH_BYTES:
            item["status"] = "deferred"
            warnings.append(f"{key}: select fewer sources to preview or import this page.")
            continue
        payload += size
        item["status"] = "created" if apply else "ready"
        if not apply:
            item["preview"] = body
        steps.append(_Step("backfill", None, path, body, refs, key, digest))

    changed = []
    if apply and steps:
        changed = await _apply(session, access, target_id, steps, "Legacy source import")
    return {"changed": changed, "warnings": warnings, "items": candidates, "applied": apply}
