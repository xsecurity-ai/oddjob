"""Deriving a constrained sign-in flow from a recorded trace.

A recording now carries the trace its browser observed (`app/recordertrace`):
the navigation, the clicks, the form inputs (with the selector the DOM
really gave, and the value a password field held), and the pages it landed
on. A flow is built from THAT -- by the person who recorded it, or by an
authorised agent reading the trace -- and this module is the one place that
turns trace references into `credsession` steps, so the conversation's
"step 3 fills the password" and the stored flow cannot mean different
things.

# A reference is an index, never a selector typed by hand

A `save_test_signin_flow` step names a trace event by its position:
`{"fill": 7, "name": "login.password"}` is "the 8th event in this trace,
which is an input". The selector comes from that event. That is what keeps
this a recording: a hand-written selector claims to have observed something
nobody visited, which is the difference `credsession` exists to hold.
For `check` and `page`, `marker_index` selects an observed candidate by its
zero-based position among the page's distinct recorded selectors.

# What is refused, and what is converted

* **A signup is never blessed.** However it is saved, a signup's account
  keeps `kind=signup` and no replay of it is queued. A trace labelled
  "signup" cannot be derived into a repeatable sign-in at all: an
  application that just issued this account did not have a login to
  observe, so any step sequence built from it would be invented.
* **A one-time code is never a fill.** An OTP (or any field the trace marks
  `mfa`, or one whose type/name says so) can only become a `human`
  checkpoint. The code that was typed is dead the moment it is used, and
  storing it as a recurring value would make every later replay type it,
  fail, and report the account as not authenticated. A reference that asks
  for it as a fill is REFUSED with that sentence, not quietly converted --
  the caller asked for a capability the product does not have, and a
  converted flow that silently differs from what was asked for is worse
  than a refusal. Asking for it as `{"human": 7}` is how it is expressed.
* **A trace from another origin is not this account's sign-in.** The
  endpoint naming the application has to be an event in the trace.

# The honest report

A derived flow is queued for validation in a fresh browser with no held
grant. Until that task reports, the account is `unvalidated` and the reply
says `validation: pending` -- a flow that has never run is not a working
sign-in, and the fresh run is the only thing that can say it is.
"""

from __future__ import annotations

import re
from urllib.parse import unquote, urlsplit

from . import credsession, recordertrace

#: How many steps one derived flow may have, trace references included.
MAX_STEPS = recordertrace.MAX_EVENTS

#: Reference kinds a derived step may use, and what each needs.
REFERENCE_KINDS = ("fill", "click", "page", "navigation", "human", "check", "submit")


#: Which TRACE event kind each reference names. `fill` is an input the
#: browser reported, `page` is a document that loaded; the flow step kinds
#: they become (`fill`, `check`) are different words for different things
#: and conflating them is how a reference ends up checked against the wrong
#: event.
_REF_EVENT = {
    "fill": "input",
    "click": "click",
    "human": "input",
    "navigation": "navigation",
    "page": "page",
    "check": "page",
}


class DeriveError(ValueError):
    """A derivation the product will not make, in a sentence to act on."""


def _ref(step: dict) -> tuple[str, int]:
    """The single trace reference in a derived step -> (kind, index)."""
    got = [(k, v) for k, v in step.items() if k in REFERENCE_KINDS]
    if len(got) != 1:
        raise DeriveError(
            "a derived step names exactly one trace event, as "
            f"`{'`, `'.join(REFERENCE_KINDS)}`: an index into this "
            "recording's trace"
        )
    kind, idx = got[0]
    if type(idx) is not int or idx < 0:
        raise DeriveError(f"`{kind}` must be the event's index in the trace")
    if "marker_index" in step:
        marker = step["marker_index"]
        if kind not in ("page", "check"):
            raise DeriveError("`marker_index` is only allowed on a `page` or `check` reference")
        if "selector" in step or "marker" in step:
            raise DeriveError("choose `marker_index`, `selector` or `marker` for a page check")
        if type(marker) is not int or marker < 0:
            raise DeriveError("`marker_index` must be a non-negative integer")
    return kind, idx


#: Reference kind -> the word the trace uses for that kind of event. Only
#: used to make a refusal read as the trace reader's own vocabulary
#: ("an `input`", not "a `input`").
_EVENT_WORD = {
    "input": "an input",
    "click": "a click",
    "page": "a page",
    "navigation": "a navigation",
    "error": "an error",
}


def _event(events: list[dict], idx: int, kind: str) -> dict:
    if idx >= len(events):
        raise DeriveError(f"the trace has {len(events)} events, so there is no event {idx}")
    ev = events[idx]
    if ev.get("kind") != kind:
        raise DeriveError(
            f"event {idx} of the trace is {_EVENT_WORD.get(str(ev.get('kind')), ev.get('kind'))}, "
            f"not {_EVENT_WORD.get(kind, kind)}"
        )
    return ev


def _selector(ev: dict) -> str:
    sel = str(ev.get("selector") or "").strip()
    if not sel:
        raise DeriveError(
            "that event's element had no selector the recorder could name, "
            "so a replay could not find it again"
        )
    return sel


def _submit_event(ev: dict) -> bool:
    return (
        ev.get("kind") == "submit"
        or ev.get("kind") == "click"
        and ev.get("tag") == "form"
        or ev.get("kind") == "keydown"
        and ev.get("key") == "Enter"
    )


def _auto_refusal(detail: str) -> DeriveError:
    return DeriveError(detail + " Use explicit trace indices to derive the sign-in instead.")


_PASSWORD_SELECTOR = re.compile(r"\[type=['\"]?password['\"]?\]", re.I)
_LOGIN_SELECTOR = re.compile(r"log.?in|sign.?in|password|register|sign.?up|^input\b|^form\b", re.I)
_LOGOUT_SELECTOR = re.compile(r"log.?out|sign.?out", re.I)
_ACCOUNT_SELECTOR = re.compile(r"dashboard|account|profile|private|\bwho\b", re.I)
_SIGNIN_ACTION = re.compile(
    r"log[-_\s]?in|sign[-_\s]?in|authenticate|\[type=['\"]?submit['\"]?\]", re.I
)
_OTHER_ACTION = re.compile(
    r"(?<![a-z])(?:sign[-_\s]?up|register|registration|reset|change|forgot|"
    r"create[-_\s]?account|delete|remove|destroy|log[-_\s]?out|sign[-_\s]?out)(?![a-z])",
    re.I,
)


def _other_action(value: str) -> bool:
    return bool(_OTHER_ACTION.search(re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", value)))


def _input_type(ev: dict) -> str:
    kind = str(ev.get("input_type") or "").lower()
    if _PASSWORD_SELECTOR.search(str(ev.get("selector") or "")):
        return "password"
    return kind


def _ordinary_url(url: object, origin: str) -> bool:
    return (
        isinstance(url, str)
        and credsession.origin_of(url) == origin
        and not urlsplit(url).query
        and not urlsplit(url).fragment
    )


def propose_signin(doc: dict, *, origin: str) -> list[dict]:
    """Select observed steps for a single ordinary password sign-in."""
    if doc.get("kind") != "signin":
        raise _auto_refusal("Only a saved sign-in recording can be used for automatic derivation.")
    events = doc.get("events") or []
    if doc.get("dropped"):
        raise _auto_refusal("The trace dropped events, so the sign-in sequence may be incomplete.")
    if (doc.get("facts") or {}).get("mfa") is True or any(
        e.get("mfa") is True or recordertrace.one_time(e) for e in events
    ):
        raise _auto_refusal(
            "The trace shows MFA or a one-time code; "
            "it cannot be saved as an automatic password sign-in."
        )

    input_events = [(i, e) for i, e in enumerate(events) if e.get("kind") == "input"]
    if any(
        not isinstance(e.get("selector"), str) or not e["selector"].strip() for _, e in input_events
    ):
        raise _auto_refusal("At least one edited field has no captured selector.")
    inputs = {e["selector"]: (i, e) for i, e in input_events}
    passwords = [(i, e) for i, e in inputs.values() if _input_type(e) == "password"]
    if len(inputs) != 2 or len(passwords) != 1:
        raise _auto_refusal("Could not identify exactly one username field and one password field.")
    pw_i, password = passwords[0]
    user_i, username = next((i, e) for i, e in inputs.values() if i != pw_i)
    login = password.get("url")
    if (
        not _ordinary_url(login, origin)
        or username.get("url") != login
        or any(e.get("url") != login for e in events if e.get("kind") == "input")
        or _input_type(username) not in ("text", "email", "input", "")
        or any(
            not isinstance(e.get("selector"), str)
            or not e["selector"].strip()
            or not isinstance(e.get("value"), str)
            or not e["value"]
            or e["value"].endswith("…")
            or "new-password" in str(e.get("autocomplete") or "").lower()
            for e in (username, password)
        )
    ):
        raise _auto_refusal(
            "The trace does not contain both ordinary credential values on one sign-in page."
        )

    last_input = max(user_i, pw_i)
    pages = [(i, e) for i, e in enumerate(events) if e.get("kind") == "page"]
    if not pages:
        raise _auto_refusal(
            "The trace contains no page snapshots to compare before and after sign-in."
        )
    check_i, final = pages[-1]
    if (
        check_i <= last_input
        or not _ordinary_url(final.get("url"), origin)
        or final.get("password_field") is True
        or any(_PASSWORD_SELECTOR.search(sel) for sel in _page_candidates(final))
    ):
        raise _auto_refusal(
            "The last page snapshot does not show a signed-out to signed-in transition."
        )

    if _other_action(unquote(urlsplit(login).path)):
        raise _auto_refusal(
            "The form URL indicates signup, a reset, or another action rather than sign-in."
        )
    for e in events[min(user_i, pw_i) : check_i]:
        if e.get("kind") != "http" or not isinstance(e.get("url"), str):
            continue
        method = str(e.get("method") or "").upper()
        if method == "DELETE" or (
            method in ("POST", "PUT", "PATCH") and _other_action(unquote(urlsplit(e["url"]).path))
        ):
            raise _auto_refusal(
                "The recorded request indicates signup, a reset, "
                "or a different write rather than sign-in."
            )

    actions = [
        (i, e) for i, e in enumerate(events) if last_input < i < check_i and e.get("url") == login
    ]
    clicks = [
        (i, e)
        for i, e in actions
        if e.get("kind") == "click"
        and e.get("selector")
        and (
            e.get("tag") in ("button", "input")
            and e.get("selector") not in inputs
            or e.get("tag") in (None, "")
            and e.get("selector") not in inputs
        )
    ]
    submits = [(i, e) for i, e in actions if _submit_event(e)]
    if any(_other_action(str(e.get("selector") or "")) for _, e in clicks + submits):
        raise _auto_refusal(
            "The observed action indicates signup, a reset, or another action rather than sign-in."
        )
    if len(clicks) == 1 and len(submits) <= 1 and (not submits or clicks[0][0] < submits[0][0]):
        action_i, click = clicks[0]
        if not submits and not _SIGNIN_ACTION.search(click["selector"]):
            raise _auto_refusal(
                "The clicked control has no sign-in or submit evidence; "
                "a later page change is not enough."
            )
        action = {"click": action_i}
    elif not clicks and len(submits) == 1 and pw_i == last_input:
        action_i, _ = submits[0]
        action = {"submit": action_i}
    else:
        raise _auto_refusal(
            "Could not identify one observed sign-in button, Enter, "
            "or form submission after the credentials."
        )

    before = [e for i, e in pages if i < action_i and e.get("url") == login]
    if not any(
        _page_candidates(e)
        and (e.get("password_field") is True or password["selector"] in _page_candidates(e))
        for e in before
    ):
        raise _auto_refusal("No signed-out snapshot shows the password form before submission.")
    prior = {sel for i, e in pages if i < action_i for sel in _page_candidates(e)}
    candidates = {
        sel
        for sel in _page_candidates(final)
        if sel not in prior and not _LOGIN_SELECTOR.search(sel)
    }
    # Prefer a logout control, then an account/dashboard marker. A tie is
    # ambiguous; a random new button is not a defensible positive marker.
    markers = {sel for sel in candidates if _LOGOUT_SELECTOR.search(sel)}
    if not markers:
        markers = {sel for sel in candidates if _ACCOUNT_SELECTOR.search(sel)} or candidates
    if len(markers) != 1:
        raise _auto_refusal(
            "Could not choose one new visible signed-in marker "
            "absent from the earlier page snapshots."
        )
    return [
        {"fill": i, "name": name}
        for i, name in sorted(((user_i, "account.username"), (pw_i, "account.password")))
    ] + [action, {"check": check_i, "selector": next(iter(markers))}]


def flow_from_trace(
    doc: dict,
    steps: list[dict],
    *,
    origin: str,
    account_names: dict[str, str] | None = None,
    auto: bool = False,
) -> tuple[dict, dict[str, str]]:
    """-> (a `credsession` flow as a dict, {name: value from the trace}).

    The second return value is what the caller seals: the value the trace
    observed for each named fill, taken from the trace itself so an agent
    never has to type a password. A field the trace did not capture a
    value for is refused -- there would be nothing to seal, and an empty
    fill is a replay that types nothing and blames the account.
    """
    events = list(doc.get("events") or [])
    if not events:
        raise DeriveError("this recording has no trace, so there is nothing to derive a flow from")
    if doc.get("origin") != origin:
        raise DeriveError("the trace belongs to another origin")
    if not isinstance(steps, list) or not steps:
        raise DeriveError("a flow needs at least one step")
    if len(steps) > MAX_STEPS:
        raise DeriveError("that is more steps than a sign-in")
    if doc.get("kind") == "signup":
        raise DeriveError(
            "this recording created an account: a signup cannot be turned "
            "into a repeatable sign-in. Sign in to the account and record "
            "that, or save the signup itself as the account"
        )

    out: list[dict] = []
    values: dict[str, str] = {}
    seen_check = False
    for i, raw in enumerate(steps, 1):
        if not isinstance(raw, dict):
            raise DeriveError(f"step {i} is not an object")
        kind, idx = _ref(raw)
        same = str(raw.get("if_url") or "")
        # A page guard: every page-taking step checks that the caller and
        # the trace agree about WHICH page the event was on, which is what
        # catches indices read from a different recording.
        if kind in ("fill", "click"):
            ev = _event(events, idx, _REF_EVENT[kind])
            _require_same_page(ev, same, i, idx)
        if kind == "fill":
            name = str(raw.get("name") or "")
            if not credsession.name_ok(name):
                raise DeriveError(f"step {i}: a fill needs a value name such as `login.password`")
            if recordertrace.one_time(ev):
                raise DeriveError(
                    f"step {i}: event {idx} is a one-time code (or a field "
                    f"the application only accepts once). A code that was "
                    f"typed during a recording cannot be a recurring fill -- "
                    f"storing it would make every later replay type a dead "
                    f'code. Use {{"human": {idx}}} so the replay stops and '
                    f"asks a person, and it will report `unknown`, not "
                    f"`authenticated`, until somebody answers."
                )
            value = ev.get("value")
            if not isinstance(value, str) or not value:
                raise DeriveError(
                    f"step {i}: the trace did not capture a value for event "
                    f"{idx}, so there is nothing to seal for `{name}`"
                )
            out.append({"kind": "fill", "selector": _selector(ev), "secret": name})
            values[name] = value
        elif kind == "click":
            out.append({"kind": "click", "selector": _selector(ev)})
        elif kind == "submit":
            if (
                idx >= len(events)
                or not _submit_event(events[idx])
                or not _ordinary_url(events[idx].get("url"), origin)
            ):
                raise DeriveError(
                    f"step {i}: submit must reference an observed form submission "
                    "or Enter on this origin"
                )
            # Verify the Ghost's press contract: Selector is the key name.
            out.append({"kind": "press", "selector": "Enter"})
        elif kind == "human":
            ev = _event(events, idx, _REF_EVENT["human"])
            note = str(raw.get("note") or "")
            if note and "\x00" in note:
                raise DeriveError(f"step {i}: the human checkpoint note is not text")
            out.append({"kind": "human", "selector": _selector(ev), "note": note[:200]})
        elif kind == "navigation":
            ev = _event(events, idx, _REF_EVENT["navigation"])
            url = str(ev.get("url") or "")
            if credsession.origin_of(url) is None:
                raise DeriveError(f"step {i}: event {idx} is not an http(s) navigation")
            if origin_of_checked(url) != origin:
                raise DeriveError(
                    f"step {i}: event {idx} navigates outside this account's application"
                )
            out.append({"kind": "goto", "url": url})
        elif kind in ("page", "check"):
            ev = _event(events, idx, _REF_EVENT[kind])
            url = str(ev.get("url") or "")
            if "marker_index" in raw:
                candidates = _marker_candidates(ev)
                ordinal = raw["marker_index"]
                if ordinal >= len(candidates):
                    raise DeriveError(f"step {i}: event {idx} has no marker_index {ordinal}")
                marker = candidates[ordinal]
            else:
                marker = str(raw.get("selector") or raw.get("marker") or _first_candidate(ev) or "")
                if not marker.strip():
                    raise DeriveError(
                        f"step {i}: a check needs the selector of "
                        f"the signed-in element; the trace's page "
                        f"had no candidate this recorder saw"
                    )
                _check_evidence(ev, marker, i, idx)
            if credsession.origin_of(url) is None:
                raise DeriveError(f"step {i}: event {idx} is not a page on an http(s) origin")
            if origin_of_checked(url) != origin:
                # THE Ghost's verdict (player.Play, Verify) is
                # `final_url == step.url`, so a check whose URL is another
                # origin can never be positive.
                raise DeriveError(f"step {i}: event {idx} is a proving page on another origin")
            # Let the observed transition settle. Reload only for `page`:
            # restarting a same-URL SPA can discard the signed-in view.
            out.append({"kind": "wait", "ms": 1200})
            if kind == "page":
                out.append({"kind": "goto", "url": url})
            out.append({"kind": "check", "expect": "authenticated", "selector": marker, "url": url})
            seen_check = True
        else:  # pragma: no cover - _ref
            raise DeriveError(f"step {i}: unknown reference {kind!r}")
    if not out or out[0].get("kind") != "goto":
        # A replay starts by navigating. Without a real, observed goto
        # first, the first `fill` would run against `about:blank` and the
        # run would fail for a reason that blames the selector.
        first = first_input_index(steps, events)
        nav = events[first]["url"] if auto else _first_navigation(events, before=first)
        if nav is None:
            raise DeriveError(
                "the flow must begin with a `goto` to the sign-in page. "
                'Name the navigation event as {"navigation": i}, or make '
                "sure the trace has the page the first fill happened on"
            )
        out.insert(0, {"kind": "goto", "url": nav})
    if not seen_check:
        raise DeriveError(
            "no step says which page proves the sign-in. A flow without a "
            "`check` (or the `page` that builds one) can never produce a "
            "session an agent may use -- name the page event the "
            "application showed AFTER signing in"
        )
    origins = sorted({credsession.origin_of(str(s.get("url") or "")) for s in out} - {None})
    if origins != [origin]:
        raise DeriveError("the derived flow visits outside its own origin")
    check_ev = next((s for s in out if s.get("kind") == "check"), {})
    flow = {
        "steps": out,
        "origins": [origin],
        "recorded_by": credsession.RECORDED_LIVE,
        "start_url": None,
        "derived_from_trace": True,
        # What the trace proved about the signed-in page, so a reader
        # can see the check rests on an observation rather than a name.
        "page_evidence": {
            "url": check_ev.get("url") or "",
            "selector": check_ev.get("selector") or "",
            "candidates": (
                _page_candidates(_event(events, _ref_of_check(steps), "page"))
                if 0 <= _ref_of_check(steps) < len(events)
                else []
            )[:20],
        },
    }
    return flow, values


def _ref_of_check(steps: list[dict]) -> int:
    for raw in reversed(steps):
        if isinstance(raw, dict):
            for k in ("check", "page"):
                v = raw.get(k)
                if type(v) is int and v >= 0:
                    return v
    return -1


def origin_of_checked(url: str) -> str | None:
    from .credsession import origin_of

    return origin_of(url)


def _first_navigation(events: list[dict], before: int) -> str | None:
    """The last `navigation` at or before `before` in the trace.

    The page a person was on when they started typing is the one the
    replay has to open; picking the FIRST navigation would open a landing
    page they were redirected away from.
    """
    best = None
    for i, ev in enumerate(events):
        if before is not None and i > before:
            break
        if ev.get("kind") == "navigation":
            url = str(ev.get("url") or "")
            if origin_of_checked(url):
                best = url
    return best or _first_input_page(events)


def _first_input_page(events: list[dict]) -> str | None:
    for ev in events:
        if ev.get("kind") == "input":
            url = str(ev.get("url") or "")
            if origin_of_checked(url):
                return url
    return None


def first_input_index(steps: list[dict], events: list[dict]) -> int | None:
    """The trace index of the first input a step references."""
    for raw in steps:
        if not isinstance(raw, dict):
            continue
        for k in ("fill", "human"):
            v = raw.get(k)
            if type(v) is int and 0 <= v < len(events):
                return v
    return None


def _first_candidate(ev: dict) -> str:
    """The first selector the trace's page event recorded, if any."""
    cands = ev.get("selectors") or ev.get("selector_candidates")
    if isinstance(cands, list):
        for c in cands:
            if isinstance(c, str) and c.strip():
                return c
    return ""


def _page_candidates(ev: dict) -> list[str]:
    """Every selector the trace's page event says the page showed."""
    out: list[str] = []
    for key in ("selectors", "selector_candidates", "markers", "elements"):
        got = ev.get(key)
        if isinstance(got, list):
            out += [c for c in got if isinstance(c, str) and c.strip()]
    return out


def _marker_candidates(ev: dict) -> list[str]:
    """Ordinal order, without counting the recorder's mirrored marker list twice."""
    return list(dict.fromkeys(_page_candidates(ev)))


def _check_evidence(ev: dict, marker: str, i: int, idx: int) -> None:
    """The marker MUST be one the trace's page event actually recorded.

    There is no "unchecked" allowance. A marker nobody saw is a claim about
    a page this recording did not visit; the fresh replay fails it for a
    reason that reads as "the account is broken". A native trace carries
    `selectors` from the page's own DOM (`ghost/internal/livedriver`), so
    an event without any candidate list cannot prove a signed-in marker and
    the derivation is refused rather than blessed on the strength of a name
    the caller made up.
    """
    known = _page_candidates(ev)
    if marker in known:
        return
    if not known:
        raise DeriveError(
            f"step {i}: event {idx} recorded no selectors. Choose a different "
            "page event or inspect the trace privately"
        )
    raise DeriveError(
        f"step {i}: the marker was not observed at event {idx}. Inspect the trace privately"
    )


def _require_same_page(ev: dict, same: str, i: int, idx: int) -> None:
    """`if_url` names the originating page the caller saw in the trace.

    Not a replay-time condition -- `credsession` steps have no `if`. This
    checks the caller and the trace agree about WHICH page the event was on,
    which is what catches a trace whose indices were read from a different
    recording.
    """
    if not same:
        return
    here = str(ev.get("url") or "")
    if same != here:
        raise DeriveError(
            f"step {i}: the page guard does not match event {idx}. Check the trace indices"
        )
