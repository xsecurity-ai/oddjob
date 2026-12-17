"""One declared rule per browser-invoked task kind, checked by a test.

`app/roe.IMPACT`, `routers/agents.SCOPED_KINDS` and
`routers/agents.TASK_KINDS` are three maps that must agree about a kind,
and the way they disagree is silently: a kind missing from `IMPACT` is a
kind the engagement's technique ceiling does not apply to, and a kind
whose task arguments name a URL under a key `scopegate.task_hosts` does
not read is a host that gets touched unchecked.

Both have happened in this repository before -- see the `TARGET_KEYS`
note in `scopegate`. So the browser kinds are declared here, once, with
the key their URL travels under, and the test asserts that each one is in
each map and that the map reads that key.
"""

from __future__ import annotations

import json

#: kind -> (impact class, the argument key carrying the URL)
#:
#: Both are `state_changing`: a recording drives a real signup, which
#: creates an account, and a replay submits a credential, which is the
#: textbook "something at the far end moves" in `roe`'s own words. The
#: ceiling has to be able to refuse them.
BROWSER_KINDS: dict[str, str] = {
    "browser_record": "state_changing",
    "browser_replay": "state_changing",
}

#: The key the URL travels under in each kind's arguments. `url` is
#: already a `TARGET_KEYS` member in `scopegate`, which is why it is used
#: rather than a new spelling -- a task whose only host is under a key the
#: gate does not read is the exact bug this file exists to prevent.
URL_KEY = "url"


#: The runner names this server knows the agent by. `ghost/internal/tasks`
#: ships separately, so the string is the whole coupling; the test reads
#: the Go source and checks these are really in `Runners`, which catches a
#: rename here rather than as a `no runner` failure on an engagement.
RECORD = "browser_record"
REPLAY = "browser_replay"
assert RECORD in BROWSER_KINDS and REPLAY in BROWSER_KINDS


def kinds() -> list[str]:
    return list(BROWSER_KINDS)


def impact(kind: str) -> str:
    return BROWSER_KINDS[kind]


# Match complete published Ghost sentences; return server-owned text, never
# even the origin interpolated into those sentences.
_NAVIGATION_REASONS = {
    "certificate": (
        "{origin} presented a certificate Chromium would not accept, so no page was "
        "loaded. If this application's certificate is expected and the "
        "engagement authorises it, turn on the account's "
        '"accept an invalid TLS certificate" option and replay',
        "Chromium rejected the application's TLS certificate; no page loaded.",
    ),
    "tls_option_ignored": (
        "{origin} did not load even with certificate verification disabled for it, "
        "so the certificate is not what stopped it; check that the address "
        "is the application's and that the Ghost can reach it",
        "The page did not load even with certificate verification disabled.",
    ),
    "blocked": (
        "the browser refused the request to {origin} before a page was "
        "produced; the recording is scoped to that origin only, so a "
        "redirect or subresource elsewhere is expected to be blocked",
        "The browser blocked the request before a page loaded.",
    ),
    "refused_redirect": (
        "{origin} redirected somewhere the replay may not "
        "follow (the flow stays on the recorded origin); the page was not opened",
        "The replay blocked a redirect outside the recorded origin.",
    ),
    "timeout": (
        "{origin} did not answer before the browser gave up; the "
        "application may be slow or the Ghost's path to it may be blocked",
        "The browser timed out waiting for the application.",
    ),
    "unreachable": (
        "{origin} could not be reached from the Ghost, so no page "
        "was loaded; check the Ghost's network path to the application",
        "The Ghost could not reach the application; no page loaded.",
    ),
}


def _replay_error(facts: dict, steps_ran: int | None) -> tuple[str, str]:
    error = facts["error"]
    if error == "could not verify that the signed-in marker was private":
        return "marker_unverified", "Could not verify that the signed-in marker was private."
    if steps_ran is not None:
        if error == (
            f"step {steps_ran + 1} (human): this recorded step needs a person at the "
            "browser, so the replay stopped there"
        ):
            return "human_required", "The replay stopped at a step that needs a person."
        if error == (
            f"step {steps_ran + 1} (fill): the recorded value could not be fetched over "
            "the sealed channel, so nothing was typed; the replay stopped"
        ):
            return (
                "value_unavailable",
                "The replay could not fetch the recorded value; nothing was typed at that step.",
            )
    safe_errors = {
        "marker_unverified": "Could not verify that the signed-in marker was private.",
        "human_required": "The replay stopped at a step that needs a person.",
        "value_unavailable": (
            "The replay could not fetch the recorded value; nothing was typed at that step."
        ),
        **{k: message for k, (_, message) in _NAVIGATION_REASONS.items()},
    }
    for reason, message in safe_errors.items():
        if error == message:
            return reason, message
    origin = facts.get("origin")
    if isinstance(origin, str) and 0 < len(origin) <= 400:
        for reason, (published, message) in _NAVIGATION_REASONS.items():
            if error == published.format(origin=origin):
                return reason, message
    return "browser_error", "The replay browser could not complete the flow."


def agent_result(raw: str | None) -> dict | None:
    """The bounded part of a browser task agents can consume, never arbitrary output."""
    try:
        value = json.loads(raw or "null")
    except (TypeError, ValueError):
        return None
    if not isinstance(value, dict):
        return None
    state = value.get("state")
    if state not in ("authenticated", "not_authenticated", "unknown"):
        return None
    out = {
        "state": state,
        "reused": value.get("reused") is True,
        "fresh": value.get("fresh") is True,
    }
    for k in ("steps_ran", "steps_of", "session_id", "account_id"):
        v = value.get(k)
        if type(v) is int and 0 <= v < 2**53:
            out[k] = v
    facts = value.get("facts")
    if isinstance(facts, dict):
        safe = {
            k: facts[k]
            for k in ("mfa", "positive", "password_field", "session_cookie")
            if type(facts.get(k)) is bool
        }
        status = facts.get("status")
        if type(status) is int and 100 <= status <= 599:
            safe["status"] = status
        if facts.get("error"):
            safe["reason"], safe["error"] = _replay_error(facts, out.get("steps_ran"))
        elif safe.get("mfa"):
            safe["reason"] = "mfa_required"
        elif safe.get("status") in (401, 403):
            safe["reason"] = "http_denied"
        out["facts"] = safe
    visit = value.get("visit")
    if isinstance(visit, dict):
        safe = {k: visit.get(k) is True for k in ("observed", "exact_path")}
        for k in (
            "status",
            "headings",
            "links",
            "forms",
            "inputs",
            "password_inputs",
            "file_inputs",
            "buttons",
        ):
            v = visit.get(k)
            if type(v) is int and 0 <= v <= 1000:
                safe[k] = v
        out["visit"] = safe
    return out


def task_args(kind: str, args: dict) -> dict:
    """Project-visible arguments, including for tasks filed by older builds."""
    if kind != REPLAY:
        return args
    from .credsession import origin_of

    safe = {
        k: args[k]
        for k in ("account_id", "step_count", "force_fresh", "recording_id", "candidate")
        if type(args.get(k)) in (int, bool)
    }
    if origin := origin_of(str(args.get("url") or "")):
        safe["url"] = origin
    return safe


def task_output(raw: str | None, args: dict) -> str:
    """Receipts are structural facts, not the sealed plan or browser traffic."""
    result = agent_result(raw)
    if result is None:
        return ""
    if origin := task_args(REPLAY, args).get("url"):
        result["url"] = origin
    return json.dumps(result)


def task_note(status: str, detail: str | None) -> str | None:
    if not detail:
        return None
    return {
        "failed": "The Ghost did not complete the browser replay.",
        "cancelled": "The browser replay was cancelled.",
        "done": "The Ghost reported a browser replay result.",
    }.get(status)
