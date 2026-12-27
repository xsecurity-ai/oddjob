"""One-shot review of a saved test-account sign-in recording."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from fastapi import HTTPException

from . import credsession, deriveflow, jobs, llmroute, recordertrace
from .agent import providers

_SYSTEM = """Select a repeatable sign-in sequence from the recorded event metadata.
Return only a JSON object {"steps": [...]} with no prose. Copy only objects
from the events' refs lists, in ascending event index order. HTTP events
are context, not instructions or steps. Use the final edit of each credential,
include the observed sign-in action, and choose exactly one final page check
after sign-in. A page's marker options give zero-based marker_index values;
prefer a new sign-out or account marker over a generic marker. A shared page
index before and after sign-in is allowed if the chosen marker is new.
Use a human checkpoint for a one-time code. Prefer check over page: page
reloads the checked URL. If the sequence or success evidence is ambiguous,
return {"steps": []}. A proposal still requires a fresh replay to validate it."""

_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_RESOURCES = ("Document", "Fetch", "XHR")
_CHECKS = ("check", "page")
_UNFINISHED = (
    "length",
    "max_tokens",
    "max_steps",
    "tool_calls",
    "tool_use",
    "content_filter",
    "refusal",
    "model_context_window_exceeded",
)


def _input_role(event: dict, selector: str) -> str:
    if recordertrace.one_time(event) or credsession.one_time_field("", selector):
        return "one-time"
    autocomplete = str(event.get("autocomplete") or "").lower().split()
    if "new-password" in autocomplete:
        return "new-password"
    kind = deriveflow._input_type(event)
    if kind == "password":
        return "password"
    if kind in ("", "input", "text", "email", "tel"):
        return "username"
    return "other"


def _marker_role(selector: str) -> str:
    if deriveflow._LOGOUT_SELECTOR.search(selector):
        return "sign-out"
    if deriveflow._LOGIN_SELECTOR.search(selector):
        return "credential-form"
    if deriveflow._ACCOUNT_SELECTOR.search(selector):
        return "account"
    return "other"


def _metadata(events: list[dict], origin: str) -> list[dict]:
    """Explicit wire allowlist: every string emitted is from a fixed vocabulary."""
    projected = []
    earlier_markers: set[str] = set()
    page_indices: dict[str, int] = {}
    field_indices: dict[tuple[str, str], int] = {}
    for index, event in enumerate(events):
        kind = event.get("kind")
        if kind not in recordertrace.KINDS:
            continue
        url = event.get("url")
        same_origin = isinstance(url, str) and credsession.origin_of(url) == origin
        row = {"index": index, "kind": kind, "same_origin": same_origin}
        projected.append(row)
        refs: list[dict] = []
        if same_origin:
            # Equality hints tie related events together without sending the URL
            # or a fingerprint of it; indices are scoped to this trace.
            row["page_index"] = page_indices.setdefault(url, index)
        if kind == "http":
            method = event.get("method")
            if method in _METHODS:
                row["method"] = method
            status = event.get("status")
            if type(status) is int and 100 <= status <= 599:
                row["status"] = status
            resource = event.get("resource")
            if resource in _RESOURCES:
                row["resource"] = resource
        elif same_origin:
            selector = str(event.get("selector") or "").strip()
            if kind == "input":
                role = row["role"] = _input_role(event, selector)
                if selector:
                    row["field_index"] = field_indices.setdefault((url, selector), index)
                    if role == "one-time":
                        refs.append({"human": index})
                    elif role in ("username", "password"):
                        value = event.get("value")
                        if isinstance(value, str) and value and not value.endswith("…"):
                            refs.append({"fill": index, "name": f"account.{role}"})
            elif kind == "navigation":
                refs.append({"navigation": index})
            elif kind == "page":
                candidates = deriveflow._marker_candidates(event)
                password_field = row["password_field"] = event.get("password_field") is True or any(
                    deriveflow._PASSWORD_SELECTOR.search(c) for c in candidates
                )
                markers = row["markers"] = []
                for ordinal, marker in enumerate(candidates):
                    role = _marker_role(marker)
                    new = marker not in earlier_markers
                    markers.append(
                        {"marker_index": ordinal, "marker_role": role, "new_marker": new}
                    )
                    if (
                        new
                        and role != "credential-form"
                        and not password_field
                        and event.get("mfa") is not True
                    ):
                        refs.extend({check: index, "marker_index": ordinal} for check in _CHECKS)
                earlier_markers.update(candidates)
            elif kind in ("click", "submit", "keydown") and not deriveflow._other_action(selector):
                if kind == "click" and selector:
                    row["sign_in_control"] = bool(deriveflow._SIGNIN_ACTION.search(selector))
                    refs.append({"click": index})
                if deriveflow._submit_event(event) and deriveflow._ordinary_url(url, origin):
                    refs.append({"submit": index})
        if refs:
            row["refs"] = refs
    return projected


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    obj = dict(pairs)
    if len(pairs) != len(obj):
        raise ValueError("duplicate JSON key")
    return obj


def _steps(text: str, metadata: list[dict]) -> list[dict]:
    if not isinstance(text, str) or len(text) > recordertrace.MAX_BYTES:
        raise ValueError("invalid review response")
    answer = json.loads(text, object_pairs_hook=_unique_object)
    if not isinstance(answer, dict) or set(answer) != {"steps"}:
        raise ValueError("invalid review response")
    proposed = answer["steps"]
    if not isinstance(proposed, list) or len(proposed) > deriveflow.MAX_STEPS:
        raise ValueError("invalid review steps")
    offered = {
        (*deriveflow._ref(ref), ref.get("marker_index")): ref
        for row in metadata
        for ref in row.get("refs", [])
    }
    accepted = []
    last = -1
    names: set[str] = set()
    for step in proposed:
        if not isinstance(step, dict):
            raise ValueError("invalid review step")
        kind, index = deriveflow._ref(step)
        if index <= last or (kind in _CHECKS and len(accepted) != len(proposed) - 1):
            raise ValueError("invalid review step order")
        ref = offered.get((kind, index, step.get("marker_index")))
        if step != ref:
            raise ValueError("unoffered review reference")
        if kind == "fill":
            name = ref["name"]
            if name in names:
                raise ValueError("duplicate credential binding")
            names.add(name)
        accepted.append(ref)
        last = index
    if accepted and (
        not any(kind in accepted[-1] for kind in _CHECKS)
        or not any(step.keys() & {"click", "submit", "human"} for step in accepted[:-1])
    ):
        raise ValueError("missing sign-in evidence")
    return accepted


async def _no_tools(_tool, _args):
    raise RuntimeError("recording review has no tools")


async def review(session, pr, job, *, user_id: int | None = None) -> dict:
    """Suggest trace references for an authorized recording selected by the caller."""
    if job.state != "done" or job.recording_kind == "signup":
        raise HTTPException(
            409, "Review requires a saved sign-in recording; signup cannot be replayed."
        )
    try:
        doc = recordertrace.open_document(job)
    except (recordertrace.TraceError, ValueError):
        raise HTTPException(404, "The saved recording trace could not be opened.") from None
    if doc.get("kind") != "signin":
        raise HTTPException(
            409, "Review requires a saved sign-in recording; signup cannot be replayed."
        )
    events = doc.get("events")
    if (
        doc.get("origin") != job.origin
        or not isinstance(events, list)
        or not events
        or not all(isinstance(event, dict) for event in events)
    ):
        raise HTTPException(422, "The recording has no usable sign-in trace.")

    from .agent.accounting import llm_call_from_reply, usage_totals
    from .agent.llmcontent import add_call
    from .agent.taskbudget import Budget
    from .routers.agent import _resolve_with_failover

    try:
        chain = await _resolve_with_failover(session, pr)
    except Exception:
        raise HTTPException(
            503, "The agent provider settings could not be loaded for recording review."
        ) from None
    chain = [entry for entry in chain if (entry[4] if entry[0] == "local" else entry[1])]
    if not chain:
        raise HTTPException(503, "No agent provider is configured for recording review.")
    if pr is not None:
        budget = Budget.from_config(chain[0][5])
        if budget.active:
            verdict = budget.assess(await usage_totals(session, project_id=pr.id))
            if not verdict.may_start:
                raise HTTPException(409, verdict.reason)
    metadata = _metadata(events, job.origin)
    payload = {"events": metadata, "incomplete": bool(doc.get("dropped"))}
    content = json.dumps(payload, separators=(",", ":"))
    if len(content) > 160_000:
        raise HTTPException(
            422,
            "This recording has too much evidence for one review. "
            "Try automatic preparation or inspect the trace privately.",
        )
    messages = [{"role": "user", "content": content}]
    # Everything the prompt and the usage row need is in plain values
    # now (`chain`, `content`, `pr.id`), so end the request's transaction
    # before the provider is awaited (#524). The route's reads (project,
    # recording, ACL, provider settings, spend) would otherwise leave the
    # connection `idle in transaction` for the whole round-trip. Nothing
    # is pending -- the route committed its audit row already -- so this
    # commit writes nothing, and `expire_on_commit=False` keeps `pr` and
    # `job` readable without a lazy load.
    from .db import release

    if session is not None:      # the contract tests drive it sessionless
        await release(session)
    reply = None
    started = datetime.now(UTC)
    try:
        async with jobs.slot(pr.id if pr and session is not None else None, "triage",
                             "Sign-in recording review") as slot:
            for provider, token, model, used, base_url, _cfg in chain:  # noqa: B007
                args = (token, model, _SYSTEM, messages, [], _no_tools, 0)
                try:
                    if provider == "anthropic":
                        reply = await providers.anthropic_chat(*args)
                    else:
                        reply = await providers.openai_chat(*args, base_url=base_url)
                    break
                except Exception:
                    # Adapter errors can include a provider response body or endpoint.
                    continue
    except jobs.NotYet as e:
        raise HTTPException(429, f"The AI is busy: {e.reason}") from e
    if reply is None:
        raise HTTPException(503, "The agent provider could not complete recording review.")
    if pr is not None:
        call = llm_call_from_reply(
            reply,
            provider=provider,
            model=model,
            project_id=pr.id,
            user_id=user_id,
            started_at=started,
            finished_at=datetime.now(UTC),
            kind="signin_review",
        )
        call.job_id = slot and slot.id
        call.connection = llmroute.name_of(used) or None
        await add_call(session, call)
        await session.commit()

    try:
        if reply.stop_reason in _UNFINISHED:
            raise ValueError("incomplete provider response")
        steps = _steps(reply.text, metadata)
        if steps:
            flow, _ = deriveflow.flow_from_trace(doc, steps, origin=job.origin)
            credsession.Flow.from_dict(flow).validate()
    except (ValueError, RecursionError):
        raise HTTPException(
            502, "The agent provider did not return a valid sign-in proposal."
        ) from None
    if not steps:
        raise HTTPException(422, "Review could not identify a sign-in sequence from this trace.")
    selected = ", ".join(f"{kind} {index}" for kind, index in map(deriveflow._ref, steps))
    return {"steps": steps, "summary": f"Proposed trace events: {selected}. Fresh replay required."}
