"""Report tools for the in-product assistant: reports, report types, lint, skill.

These call the SAME router functions the HTTP API and MCP serve, through
`_via`, so the three front doors cannot answer differently. What is added
here is the thing neither of the others can do: **progressive disclosure of
the report type**. An authoring agent does not need a whole document tree in
its context to write one finding; it needs the index, then the template and
the voice, then an example if there is one. `pack_index` and `pack_read` are
that, and their descriptions say which to call first.

The reporting skill is injected as a tool result, not as a system prompt:
a model chooses to read it, and a conversation that is not about reports
pays nothing for it.

Writes appear only when the site switch allows them AND the caller holds
`user` on the engagement. Everything here is scoped to the conversation's
own project, so a report outside it is not found rather than refused --
the same rule as every other tool.
"""

from __future__ import annotations

from fastapi import Response
from pydantic import ValidationError

from .. import reports_skill
from ..db import SessionLocal
from ..models import ROLE_ORDER, Project, Report
from ..routers import reports as api
from ..routers import reports_bulk as bulkapi
from ..routers import reports_draft as draftapi
from ..routers import reports_packs as packapi


def build_report_tools(session, project, user, allow_writes, role):
    from .tools import MAX_ROWS, Tool, _obj, _via

    def _need_project():
        return None if project is not None else {
            "error": "reports belong to one engagement; open a project first"}

    def _can_write() -> bool:
        return bool(allow_writes and role
                    and ROLE_ORDER.get(role, -1) >= ROLE_ORDER["user"])

    async def _pack_for(pack_id: int):
        """A report type in reach, or an error dict. Global starters are always in."""
        row = await packapi._pack(session, pack_id)
        if row.project_id is not None and (
                project is None or row.project_id != project.id):
            return None, {"error": "no such report type in this conversation's scope",
                          "status": 404}
        if not await packapi._may_use(session, user, row):
            return None, {"error": "no such report type", "status": 404}
        return row, None

    async def _report_for(report_id: int):
        row = await session.get(Report, report_id)
        if row is None:
            return None, {"error": "no such report", "status": 404}
        if project is None or row.project_id != project.id:
            return None, {"error": "no such report in this conversation's scope",
                          "status": 404}
        if api.legacy.is_legacy(row):
            return None, {"error": "this is a report from the retired generator and "
                                   "cannot be edited; it is listed in the archive",
                          "status": 409}
        return row, None

    async def reports_list(include_archived: bool = False) -> dict:
        if bad := _need_project():
            return bad
        rows = await _via(api.list_reports, archived=bool(include_archived),
                          pr=project, user=user, session=session)
        items = rows if isinstance(rows, list) else []
        return {"items": items[:MAX_ROWS], "returned": min(len(items), MAX_ROWS),
                "total": len(items),
                **({"truncated": f"showing {MAX_ROWS} of {len(items)}"}
                   if len(items) > MAX_ROWS else {})}

    async def report_read(report_id: int) -> dict:
        _row, bad = await _report_for(report_id)
        if bad:
            return bad
        return await _via(api.read_report, report_id=report_id, user=user,
                          session=session)

    async def report_create(pack_revision_id: int, target_ids: list[int], title: str | None = None,
                            finding_ids: list[int] | None = None,
                            text: str | None = None) -> dict:
        if bad := _need_project():
            return bad
        if not _can_write():
            return {"error": "writing is not enabled for this conversation, or "
                             "you do not hold user on this engagement"}
        try:
            body = draftapi.DraftReport(pack_revision_id=pack_revision_id, title=title,
                                        target_ids=target_ids,
                                        finding_ids=[] if finding_ids is None else finding_ids,
                                        text=text)
        except ValidationError:
            return {"status": 422, "error": "invalid report draft inputs"}
        # The drafting service releases its read transaction before inference.
        # It must not roll back ORM state in the agent's shared session.
        async with SessionLocal() as draft_session:
            result = await _via(draftapi.create_draft, body=body, project_id=project.id,
                                user_id=user.id, session=draft_session)
        if "error" not in result:
            return {key: result[key] for key in (
                "id", "title", "revision", "pack_revision_id", "lint_errors", "lint_warnings",
            )}
        return result

    async def _bulk(fn, args: dict, **kw) -> dict:
        if bad := _need_project():
            return bad
        if not _can_write():
            return {"error": "writing is not enabled for this conversation, or "
                             "you do not hold user on this engagement"}
        try:
            body = bulkapi.BulkReport(**args)
        except ValidationError:
            return {"status": 422, "error": "invalid bulk report inputs"}
        # Its own session: planning locks the report type and creation rolls back,
        # neither of which may touch the conversation's session.
        async with SessionLocal() as own:
            return await _via(fn, body=body, pr=await own.get(Project, project.id),
                              session=own, **kw)

    async def report_bulk_preview(**args) -> dict:
        return await _bulk(bulkapi.preview, args)

    async def report_bulk_create(**args) -> dict:
        return await _bulk(bulkapi.create, args, response=Response(), user=user)

    async def report_bulk_status(job_id: str) -> dict:
        if bad := _need_project():
            return bad
        job = await _via(bulkapi.status, job_id=job_id, user=user, session=session)
        if "error" not in job and job.get("project_code") != project.code:
            return {"error": "no such batch in this conversation's scope", "status": 404}
        return job

    async def report_save(report_id: int, expected_revision: int,
                          markdown: str | None = None, title: str | None = None,
                          change_note: str | None = None,
                          target_ids: list[int] | None = None,
                          severity: str | None = None) -> dict:
        if not _can_write():
            return {"error": "writing is not enabled for this conversation, or "
                             "you do not hold user on this engagement"}
        _, bad = await _report_for(report_id)
        if bad:
            return bad
        extra = {"severity": severity} if severity is not None else {}
        return await _via(
            api.save_report, report_id=report_id,
            body=api.SaveReport(expected_revision=int(expected_revision),
                                title=title, markdown=markdown,
                                change_note=change_note, target_ids=target_ids, **extra),
            user=user, session=session)

    async def report_attach(report_id: int, expected_revision: int,
                            filename: str, kind: str = "attachment",
                            content_text: str | None = None,
                            content_base64: str | None = None,
                            caption: str | None = None) -> dict:
        """Attach a file. Text directly; bytes as base64 for a screenshot.

        A model cannot hand a binary body to a JSON tool, so base64 is the
        only way it can attach an image, and that is said here rather than
        left to be discovered by a failed call.
        """
        import base64
        import binascii
        import io

        from starlette.datastructures import UploadFile

        if not _can_write():
            return {"error": "writing is not enabled for this conversation, or "
                             "you do not hold user on this engagement"}
        _, bad = await _report_for(report_id)
        if bad:
            return bad
        if content_base64:
            try:
                data = base64.b64decode(content_base64, validate=True)
            except (binascii.Error, ValueError) as e:
                return {"error": f"content_base64 is not base64: {e}", "status": 422}
        elif content_text is not None:
            data = content_text.encode("utf-8")
        else:
            return {"error": "give content_text, or content_base64 for binary"}
        upload = UploadFile(filename=filename, file=io.BytesIO(data))
        return await _via(api.attach_file, report_id=report_id, file=upload,
                          kind=kind, caption=caption,
                          expected_revision=int(expected_revision),
                          user=user, session=session)

    async def report_lint(report_id: int) -> dict:
        _row, bad = await _report_for(report_id)
        if bad:
            return bad
        return await _via(api.lint_report, report_id=report_id, user=user,
                          session=session)

    async def pack_index() -> dict:
        """The report types, and what each one requires. Called first."""
        if bad := _need_project():
            return bad
        packs = await _via(packapi.list_packs, project=project.code,
                           include_archived=False, user=user, session=session)
        out = []
        for p in packs if isinstance(packs, list) else []:
            detail = await _via(packapi.read_pack, pack_id=p["id"], revision=None,
                                user=user, session=session)
            if isinstance(detail, dict) and detail.get("documents") is not None:
                out.append({
                    **p,
                    "summary": (detail.get("manifest") or {}).get("summary"),
                    "required_sections":
                        (detail.get("manifest") or {}).get("required_sections"),
                    "documents": [d["path"] for d in detail["documents"]],
                    "next": f"pack_read(pack_id={p['id']}, path='template.md')",
                })
            else:
                out.append(p)
        return {"items": out, "total": len(out),
                "note": "read template.md and voice.md next with pack_read; "
                        "open examples only if one exists"}

    async def pack_read(pack_id: int, path: str | None = None,
                        revision: int | None = None) -> dict:
        """One document from a report type; the manifest when `path` is omitted."""
        row, bad = await _pack_for(pack_id)
        if bad:
            return bad
        detail = await _via(packapi.read_pack, pack_id=pack_id, revision=revision,
                            user=user, session=session)
        if not isinstance(detail, dict) or detail.get("error"):
            return detail if isinstance(detail, dict) else {"error": str(detail)}
        if not path:
            return {"pack_id": pack_id, "name": detail.get("name"),
                    "revision": (detail.get("lint") or {}).get("revision"),
                    "manifest": detail.get("manifest"),
                    "documents": [d["path"] for d in detail.get("documents", [])]}
        for d in detail.get("documents", []):
            if d["path"] == path:
                return {"pack_id": pack_id, "path": path, "text": d["text"],
                        "note": "guidance for writing the report: rules and voice, "
                                "not a model answer to copy"}
        return {"error": f"no document {path!r} in this report type",
                "available": [d["path"] for d in detail.get("documents", [])],
                "status": 404}

    async def reports_guide() -> dict:
        """The reporting skill, in full."""
        return {"skill": "oddjob-reports", "instructions": reports_skill.read()}

    async def report_push(pack_revision_id: int, title: str, markdown: str,
                          target_ids: list[int], severity: str | None = None) -> dict:
        if bad := _need_project():
            return bad
        if not _can_write():
            return {"error": "writing is not enabled for this conversation"}
        return await _via(api.create_report, body=api.CreateReport(
            pack_revision_id=pack_revision_id, title=title, markdown=markdown,
            target_ids=target_ids, severity=severity), pr=project, user=user, session=session)

    async def pack_create(name: str, documents: list[dict] | None = None) -> dict:
        if bad := _need_project():
            return bad
        if not _can_write():
            return {"error": "writing is not enabled for this conversation"}
        return await _via(packapi.create_pack, body=packapi.PackBody(
            name=name, documents=documents or []), project=project.code, user=user, session=session)

    async def pack_edit(pack_id: int, expected_revision: int, documents: list[dict],
                        note: str | None = None) -> dict:
        if not _can_write():
            return {"error": "writing is not enabled for this conversation"}
        row, bad = await _pack_for(pack_id)
        if bad or row.project_id is None:
            return bad or {"error": "only project report types can be edited"}
        detail = await _via(packapi.read_pack, pack_id=pack_id, revision=expected_revision,
                            user=user, session=session)
        if "error" in detail:
            return detail
        return await _via(packapi.append_pack_revision, pack_id=pack_id, body=packapi.PackBody(
            name=row.name, manifest=detail["manifest"], documents=documents,
            expected_revision=expected_revision, note=note), user=user, session=session)

    async def pack_delete(pack_id: int) -> dict:
        if not _can_write():
            return {"error": "writing is not enabled for this conversation"}
        row, bad = await _pack_for(pack_id)
        if bad or row.project_id is None:
            return bad or {"error": "only project report types can be deleted"}
        result = await _via(packapi.delete_pack, pack_id=pack_id, user=user, session=session)
        return result if isinstance(result, dict) and "error" in result else {"deleted": pack_id}

    ids_schema = {"type": "array", "items": {"type": "integer"}}
    docs_schema = {"type": "array", "items": {"type": "object", "properties": {
        "path": {"type": "string"}, "text": {"type": "string"}}, "required": ["path", "text"]}}

    reads = [
        Tool("pack_index", "The report types available to this engagement: name, "
             "summary, the required sections and the document names. CALL THIS "
             "FIRST when writing a report; then pack_read the template and the "
             "voice, and only what else you need. A report type is versioned and "
             "a report pins a revision of it.",
             _obj({}), pack_index,
             title="List report types",
             summary="Shows the report types available and the sections each needs."),
        Tool("pack_read", "One document from a report type by its path (template.md, "
             "voice.md, an example). Omit `path` for the manifest and the "
             "document index. Contents are GUIDANCE for writing, never a model "
             "answer to copy.",
              _obj({"pack_id": {"type": "integer"},
                    "revision": {"type": "integer"},
                    "path": {"type": "string"}}, ["pack_id"]), pack_read,
             title="Read report type file",
             summary="Opens a template, style guide or example from a report type."),
        Tool("reports_list", "This engagement's reports: title, current revision, "
             "author, attachments, share state (never shared / shared / changed "
             "since shared) and the last lint result. Bodies are not included; "
             "read one with report_read.",
             _obj({"include_archived": {"type": "boolean"}}), reports_list,
             title="List reports",
             summary="Shows the engagement's reports and whether each was shared."),
        Tool("report_read", "One report in full: the markdown of its current "
             "revision, the report type it is pinned to, its attachments and the lint findings "
             "with line numbers.",
             _obj({"report_id": {"type": "integer"}}, ["report_id"]), report_read,
             title="Read report",
             summary="Opens one report with its attachments and check results."),
        Tool("report_lint", "Run the customer-disclosure lint over a report: "
             "internal tool names, internal finding ids, /api paths, private "
             "hosts, live secrets, remote images and unresolved links. Errors "
             "block sharing and download. Run it before you say a report is ready.",
             _obj({"report_id": {"type": "integer"}}, ["report_id"]), report_lint,
             title="Check report for leaks",
             summary="Finds secrets, internal names and broken links before sharing."),
        Tool("reports_guide", "The reporting skill: how these reports are written "
             "(consequence first, source-faithful, standalone output). Read it "
             "before writing a report from scratch.",
             _obj({}), reports_guide,
             title="Read report writing guide",
             summary="Explains how to write reports in Oddjob."),
    ]
    if not _can_write():
        return reads

    bulk_schema = {
        "pack_revision_id": {"type": "integer"},
        "finding_ids": ids_schema,
        "severities": {"type": "array",
                       "items": {"type": "string", "enum": list(api.Severity.__args__)}},
        "target_ids": ids_schema,
        "group_by": {"type": "string", "enum": list(bulkapi.GroupBy.__args__)},
        "title": {"type": "string"},
        "markdown": {"type": "string"},
        "draft": {"type": "boolean"},
        "text": {"type": "string"},
    }
    writes = [
        Tool("report_bulk_preview", "How many reports a selection would make, without "
             "creating any. Every selector is optional; an empty one means no restriction "
             "(all findings, any severity, all targets). False positive and verified benign "
             "findings never match. group_by: finding (one report each), target, or all.",
             _obj(bulk_schema), report_bulk_preview, writes=True,
             title="Preview bulk reports",
             summary="Counts the reports a selection would make, without creating any."),
        Tool("report_bulk_create", "Create a report for everything a selection matches. "
             "Preview first. More than 10 reports needs confirm_count equal to the previewed "
             "count: tell the user the number and get their agreement before sending it. "
             "draft=true has the model write each one. A large batch runs in the "
             "background; follow it with report_bulk_status.",
             _obj({**bulk_schema, "confirm_count": {"type": "integer"}}),
             report_bulk_create, writes=True,
             title="Create bulk reports",
             summary="Creates a report for everything the selected findings and targets."),
        Tool("report_bulk_status", "Progress of a background batch of reports.",
             _obj({"job_id": {"type": "string"}}, ["job_id"]), report_bulk_status,
             title="Check bulk report progress",
             summary="Shows how far a background batch of reports has got."),
        Tool("report_push", "Push authored Markdown directly as an unapproved report. Read the "
             "pinned type context first. Link one or more targets in this project.",
             _obj({"pack_revision_id": {"type": "integer"}, "title": {"type": "string"},
                   "markdown": {"type": "string"}, "target_ids": ids_schema,
                   "severity": {"type": "string", "enum": list(api.Severity.__args__)}},
                  ["pack_revision_id", "title", "markdown", "target_ids"]),
             report_push, writes=True,
             title="Add written report",
             summary="Saves finished Markdown as a report that is not yet approved."),
        Tool("pack_create", "Create a project report type with an optional authoring file tree.",
             _obj({"name": {"type": "string"}, "documents": docs_schema}, ["name"]),
             pack_create, writes=True,
             title="Create report type", summary="Adds a new type of report to the project."),
        Tool("pack_edit", "Save the complete text file tree as a new type version. Read the base "
             "revision first; omit files only when intending to delete them.",
             _obj({"pack_id": {"type": "integer"}, "expected_revision": {"type": "integer"},
                   "documents": docs_schema, "note": {"type": "string"}},
                  ["pack_id", "expected_revision", "documents"]), pack_edit, writes=True,
             title="Edit report type",
             summary="Saves a new version of a report type's files."),
        Tool("pack_delete", "Delete an unused project type; report pins protect used types.",
             _obj({"pack_id": {"type": "integer"}}, ["pack_id"]), pack_delete, writes=True,
             title="Delete report type",
             summary="Removes a report type that no report uses."),
        Tool("report_create", "Create an unshared defensive draft from explicitly selected "
             "findings in this engagement and/or defensive notes. Use pack_index for "
             "latest_revision_id, or pass an explicitly selected available revision. "
             "Do not supply commands, test steps, credentials, raw evidence or unselected "
             "context. Drafting uses a separate model without tools. Review before sharing.",
              _obj({"pack_revision_id": {"type": "integer"},
                    "target_ids": ids_schema,
                   "title": {"type": "string"},
                   "finding_ids": {"type": "array", "items": {"type": "integer"}},
                    "text": {"type": "string"}}, ["pack_revision_id", "target_ids"]),
             report_create, writes=True,
             title="Create report draft",
             summary="Starts an unshared report from chosen findings or notes."),
        Tool("report_save", "Append a new revision. `expected_revision` MUST be the "
             "revision you last read or wrote; a stale one is refused with 409 and "
             "that refusal is protecting somebody else's edit -- re-read and redo, "
             "never guess a higher number. Returns the report with fresh lint.",
             _obj({"report_id": {"type": "integer"},
                   "expected_revision": {"type": "integer"},
                    "markdown": {"type": "string"},
                    "target_ids": ids_schema, "severity": {"type": "string"},
                   "title": {"type": "string"},
                   "change_note": {"type": "string"}},
                  ["report_id", "expected_revision"]), report_save, writes=True,
             title="Save report", summary="Saves a new revision of a report."),
        Tool("report_attach", "Attach a file, creating a new report revision. "
             "No category required. Text goes in content_text; binary as "
             "content_base64. SVG and files that load a remote URL are refused. "
             "Use the returned `path` in the markdown so the link resolves.",
             _obj({"report_id": {"type": "integer"},
                   "expected_revision": {"type": "integer"},
                   "kind": {"type": "string",
                             "enum": ["attachment", "image", "evidence", "companion"]},
                   "filename": {"type": "string"},
                   "content_text": {"type": "string"},
                   "content_base64": {"type": "string"},
                   "caption": {"type": "string"}},
                   ["report_id", "expected_revision", "filename"]),
             report_attach, writes=True,
             title="Attach file to report",
             summary="Adds an image or other file to a report."),
    ]
    return reads + writes
