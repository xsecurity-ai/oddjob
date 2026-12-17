"""The native traffic trace a recording's browser observed, sealed at rest.

A recorder used to send back a screencast plus the steps an operator typed
in. The browser can say far more than that on its own: which element a
person clicked, what a form field was called, what request the page made
and what came back, what the document looked like when it was done. That
is the input an agent needs to build a sign-in flow without a human naming
selectors, and it is also raw material from a client's application --
passwords typed into it, session tokens in headers, page text.

So it is one JSON document, sealed under the installation's EXISTING report
blob key (`reports.blobs`) with the AAD naming the job it belongs to, and
then bounded before it is ever sealed:

* **events** -- at most `MAX_EVENTS`. A browser open for twenty minutes on
  a chatty application produces thousands; a trace nobody can open is not
  a record of anything.
* **bytes** -- at most `MAX_BYTES` of JSON. Each event's own string fields
  are cut to `MAX_FIELD` first, so ONE enormous response body cannot push
  every later event out of the document.

Dropping is counted, not silent: `dropped` travels with the trace, and
every reader says the trace is incomplete. The alternative -- keeping the
first N and calling it the trace -- is the same class of error as
reporting "not found" for "could not look".

Nothing here reads the database or the clock. `tests/recordertracetest.py`
drives it directly.

**Values are kept.** A password field's value, a form's fields, a request
or response body and a session cookie the trace saw are stored as they
were: the flow derived from them must type the same thing, and an agent
given a redacted trace would have to invent it. What protects them is the
seal (the installation's blob key), the role gate on reading (`user`), and
the audit row every read writes -- not a second redaction layer inside the
document.
"""
from __future__ import annotations

import json
from datetime import datetime

from . import credseal
from .reports import blobs

TRACE_AAD = "oddjob-recording-trace"

#: The event kinds a trace may carry. A Ghost that invents one has it
#: dropped rather than stored: the reader is a model choosing steps, and a
#: kind nobody defined is a step nobody validated.
KINDS = ("navigation", "click", "input", "submit", "keydown", "http", "page", "error")

MAX_EVENTS = 2000
MAX_BYTES = 1024 * 1024
#: Per string field, before the document is assembled. Generous enough for
#: a form value or a short response body, small enough that a few hundred
#: events still fit.
MAX_FIELD = 2048


class TraceError(ValueError):
    """A trace that cannot be read or bounded. Always says which rule."""


def _clip(v):
    if isinstance(v, str):
        if "\x00" in v:
            # Postgres rejects NUL in text, and captured HTTP responses
            # contain it. Scrubbed here rather than at the column, because
            # the document is JSON text by the time it is stored.
            v = v.replace("\x00", "\ufffd")
        return v if len(v) <= MAX_FIELD else v[:MAX_FIELD] + "…"
    if isinstance(v, dict):
        return {str(k)[:120]: _clip(x) for k, x in list(v.items())[:60]}
    if isinstance(v, (list, tuple)):
        return [_clip(x) for x in list(v)[:60]]
    if isinstance(v, bool) or v is None or isinstance(v, (int, float)):
        return v
    return str(v)[:MAX_FIELD]


def _ts(v) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return 0.0
    # Seconds since the epoch, as the Ghost reports it. Milliseconds are a
    # common mistake and would put every event in 1970; anything that looks
    # like one is divided down rather than trusted.
    v = float(v)
    return v / 1000.0 if v > 1e11 else v


def event(raw: dict, *, origin: str) -> dict | None:
    """One `trace` line as a stored event, or None if it is not one.

    `url`, where present, must be an http(s) URL -- and is recorded whether
    or not it is on `origin`, because leaving the origin is exactly what a
    trace has to be able to show. The replay rules (`credsession`) are
    where that is refused; suppressing it here would make the trace lie by
    omission.
    """
    if not isinstance(raw, dict):
        return None
    kind = raw.get("kind")
    if kind not in KINDS:
        return None
    out: dict = {"kind": kind, "ts": _ts(raw.get("ts"))}
    for k, v in raw.items():
        if k in ("kind", "ts"):
            continue
        out[str(k)[:60]] = _clip(v)
    if "url" in out and out["url"]:
        from .credsession import origin_of
        if origin_of(str(out["url"])) is None:
            out["url"] = ""
    return out


def facts(raw: dict | None) -> dict:
    """The end-of-recording facts, bounded. No cookie jar lives here."""
    if not isinstance(raw, dict):
        return {"judged": "unknown"}
    return _clip({k: raw.get(k) for k in (
        "origin", "status", "final_url", "password_field", "session_cookie",
        "positive", "mfa", "error") if k in raw}) | {"judged": _judged(raw)}


def _judged(raw: dict) -> str:
    from .credsession import AuthFacts, judge
    try:
        state, _ = judge(AuthFacts.from_dict(raw))
    except (TypeError, ValueError):
        return "unknown"
    return state


#: `input_type` and `autocomplete` values that mean "a value the application
#: will only accept once". An OTP is the case this exists for; a form field
#: named `one-time-code` and a password the application asked to be reset are
#: the same shape. A trace input that carries `mfa: true` is one of these
#: whatever its type says, because the recorder's own listener knows.
_ONE_TIME_TYPES = ("one-time-code", "otp", "totp", "sms-code")
_ONE_TIME_AUTOCOMPLETE = ("one-time-code", "current-password-reset",
                          "new-password-confirm-otp")


def one_time(ev: dict) -> bool:
    """Whether a trace input event holds a value that may not be reused.

    The rule behind `credsession`'s decision: an OTP typed during a
    recording is proof that a person completed it ONCE. Turning it into a
    recurring fill would store a dead code as a credential and make every
    later replay fail as "not authenticated" -- blaming the account for our
    own arithmetic. It becomes a `human` checkpoint instead.
    """
    if ev.get("kind") != "input":
        return False
    if ev.get("mfa") is True:
        return True
    t = str(ev.get("input_type") or "").strip().lower()
    if t in _ONE_TIME_TYPES:
        return True
    ac = ev.get("autocomplete")
    if isinstance(ac, list):
        ac = ac[0] if ac else ""
    parts = [p.strip().lower() for p in str(ac or "").split()]
    if any(p in _ONE_TIME_AUTOCOMPLETE for p in parts):
        return True
    name_or_id = f"{ev.get('name') or ''} {ev.get('id') or ''}".lower()
    return any(w in name_or_id for w in ("otp", "one-time", "onetime",
                                         "verification-code", "totp"))


def document(*, origin: str, kind: str, events: list[dict], dropped: int,
             facts: dict, cookies: list[dict], at: datetime | None) -> dict:
    """Assemble the stored document from already-bounded parts."""
    return {
        "version": 1,
        "origin": origin,
        "kind": kind,
        "at": at.isoformat() if at else None,
        "events": events,
        "dropped": dropped,
        "facts": facts,
        "cookies": cookies,
    }


def collects(events: list[dict], more: list[dict]) -> list[dict]:
    """Bounds a batch of raw events. -> the events that may be stored.

    A kind nobody defined is dropped here rather than stored: the reader
    is a model choosing steps, and a kind it cannot map is a step nobody
    validated. Repeats are NOT collapsed -- two clicks on the same button
    are two clicks, and a flow that lost the second would replay the wrong
    thing. How many were dropped for the CAP is the caller's arithmetic;
    this only shapes.
    """
    out: list[dict] = []
    for e in more:
        got = event(e, origin="")
        if got is not None:
            out.append(got)
    return out


def size(doc: dict) -> int:
    return len(json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode())


def fits(doc: dict) -> bool:
    return size(doc) <= MAX_BYTES


def trim(doc: dict) -> tuple[dict, int]:
    """Cut the tail until the document is under `MAX_BYTES`.

    -> (document, events dropped for size). The tail is the newest
    material, which is the wrong end to prefer on reflection -- but the
    START of a recording is the navigation that got there, and a flow
    without it replays from nowhere. `dropped` says how much was cut so a
    reader is never told the trace is whole when it is not.
    """
    events = list(doc.get("events") or [])
    dropped = int(doc.get("dropped") or 0)
    doc = {**doc, "events": events}
    while events and not fits(doc):
        events.pop()
        dropped += 1
    doc["dropped"] = dropped
    return doc, dropped


def seal_document(job_id: int, doc: dict) -> tuple[bytes, str, int]:
    if not credseal.key_available():
        raise credseal.SealedStoreError(
            "no report blob key is configured, so this recording's trace "
            "would have to be stored in the clear. Set "
            "Site Config -> Report attachment encryption key, then record "
            "again. Nothing was stored.")
    plain = json.dumps(doc, separators=(",", ":"), ensure_ascii=False).encode()
    sealed, nonce, version = blobs.seal(plain, aad=_aad(job_id))
    if nonce is None or version is None:      # pragma: no cover - guarded above
        raise credseal.SealedStoreError("the trace was stored without a key; refusing")
    return sealed, nonce, version


def open_document(job) -> dict:
    """One `BrowserJob`'s trace, or a `TraceError` saying why not.

    An unsealed trace is a document whose envelope is broken: the AAD binds
    it to the job, so a trace copied onto another job's row does not open.
    """
    if not job.trace_sealed:
        raise TraceError("this recording has no trace")
    try:
        raw = blobs.open_sealed(job.trace_sealed, job.trace_nonce,
                                job.trace_key_version, aad=_aad(job.id))
    except blobs.UploadRefused as e:
        raise TraceError(str(e)) from e
    got = json.loads(raw.decode("utf-8"))
    if not isinstance(got, dict):
        raise TraceError("the stored trace is not a document")
    return got


def _aad(job_id: int) -> bytes:
    return f"{TRACE_AAD}:{job_id}".encode()
