"""Provisioned test accounts: what a recorded browser flow is, and what it may do.

An engagement is routinely given test accounts on the client's own
application. Some are handed over ("here is a login"); most are created
by signing up, and the account a signup mints is the one worth keeping,
because the application itself issued it and it will still work next
week. Those end up in a spreadsheet and a browser window on one laptop,
and the password travels to every agent that needs to be signed in.

This module is the pure half of doing that properly:

* a **flow** is what a person actually did in a browser -- the field
  selections and clicks they made -- with a *name* where a secret was;
* a **one-time** flow (a signup) may not run again; a **repeatable** one
  (a sign-in) may;
* a credential is either something **supplied** (the human typed the
  login the client gave us) or something **minted** (we generated it, and
  the application accepted it);
* a replay is either **authenticated** -- checked against a positive
  signal on the page -- or it is not, and "we could not tell" is a third
  answer that is never spent as a session;
* the origins a flow may touch are the ones it *observed* itself, and a
  replay that wants to leave them is refused.

Nothing here reads the database, the network or the clock beyond what is
passed in, so every rule below is asserted directly in
`tests/credsessiontest.py` and the router cannot quietly implement a
second version of it.

# Why the selector comes from the page and not from a recipe author

The thing that must not exist is a script somebody wrote by hand and
called a recording. A hand-written selector for a field nobody visited
claims to have observed something it did not, and the failure it causes
-- a replay that silently fills nothing and still reports success --
lands on a customer's application. So a step is only ever built from an
element the recorder found in the DOM (see `ghost/internal/livedriver`
and the `fill`/`click` steps it emits), and `recorded_by` is carried so a
stored flow can say whether it came from a live browser or was imported.

# What "authenticated" means, and what it deliberately does not

`expect` is checked against observable facts about the page the replay
ended on: the document's status, whether it still presents a credential
field, and whether the browser holds a cookie for the flow's origin. A
page that still shows a password input is not signed in, whatever it
says. A 401 is not signed in. A cookie plus no credential field plus a
2xx/3xx is the ordinary shape of success -- and anything short of that is
`unknown`, reported as `unknown`.

`unknown` is not a session. An agent asking for one gets the reason the
replay did not settle, and no material.
"""

from __future__ import annotations

import json
import re
import secrets
import string
from dataclasses import dataclass, field
from urllib.parse import urlsplit

#: How a flow came to exist. `live` is a browser we drove; `manual` is a
#: flow somebody typed in, and it is carried only so the UI can refuse to
#: present it as a recording. A manual flow may not be saved as a
#: *recording* (see `Flow.validate`), which is the rule that keeps the
#: feature honest.
RECORDED_LIVE = "live"
RECORDED_MANUAL = "manual"

#: Step kinds. Anything else is refused rather than ignored: a step we do
#: not understand is a step we would skip, and skipping one in a sign-in
#: flow produces a session that is not the one that was tested.
STEP_KINDS = ("goto", "fill", "click", "press", "wait", "check", "capture", "human")

#: The only success signal a replay is allowed to claim. See the module
#: note: this is a page observation, not a wish.
CHECK_KINDS = ("authenticated",)

#: Rooms the page may be in when a replay ends, in the words the UI shows.
STATE_AUTHENTICATED = "authenticated"
STATE_NOT_AUTHENTICATED = "not_authenticated"
STATE_UNKNOWN = "unknown"

#: How a value came to be. See the module note.
ORIGIN_SUPPLIED = "supplied"
ORIGIN_MINTED = "minted"

#: The characters a minted password is drawn from. Deliberately free of
#: quotes, backslashes and `<`/`>`: the value is typed into a browser and
#: then stored, and a password that breaks a form's own escaping shows up
#: as "the application rejected it", which is a wrong answer to the
#: operator's question. 24 characters of this alphabet is well over 100
#: bits.
_MINT_ALPHABET = string.ascii_letters + string.digits + "!@#%^*-_=+."
MINT_LENGTH = 24

#: Names a flow may refer to. A dotted path, so `login.password` and
#: `signup.password` are different values even in one flow.
_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)*$")

#: A placeholder as it appears in a step: `{{signup.password}}`.
_PLACEHOLDER_RE = re.compile(r"\{\{\s*([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)*)\s*\}\}")


class FlowError(ValueError):
    """A flow that may not be stored, or may not run. Always says which rule."""


def mint() -> str:
    """A password for a signup, from a fixed alphabet. See `_MINT_ALPHABET`."""
    return "".join(secrets.choice(_MINT_ALPHABET) for _ in range(MINT_LENGTH))


def name_ok(name: str) -> bool:
    return bool(_NAME_RE.match(name or ""))


#: Words that mean "a value the application accepts once". Anywhere in a
#: fill's value NAME or its selector (id/name/autocomplete attribute), they
#: are the OTP rule: a checkpoint, never a stored fill.
_ONE_TIME_WORDS = (
    "otp",
    "one-time",
    "onetime",
    "one_time",
    "totp",
    "verification-code",
    "verification_code",
    "2fa-code",
)


def one_time_field(name: str, selector: str) -> bool:
    """Whether a fill names a one-time code rather than a reusable value.

    Checked against BOTH the value name and the selector: a flow that
    called an OTP `login.password` would still be caught by
    `#one-time-code` in the selector, and one that renamed the selector
    would be caught by the name. The cost of a false positive is a
    checkpoint a person answers; the cost of a false negative is a dead
    code stored as a credential.
    """
    hay = f"{name} {selector}".lower()
    return any(w in hay for w in _ONE_TIME_WORDS)


def origin_of(url: str) -> str | None:
    """`scheme://host[:port]` lowercased, or None. No path, no default port."""
    try:
        p = urlsplit((url or "").strip())
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.hostname:
        return None
    try:
        port = p.port
    except ValueError:
        return None
    if p.username is not None or p.password is not None:
        return None
    host = p.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    default = 443 if p.scheme == "https" else 80
    return f"{p.scheme}://{host}" + ("" if port in (None, default) else f":{port}")


def placeholders(step: dict) -> list[str]:
    """Every `{{name}}` a step mentions, in order, without duplicates.

    A step may carry a value as a placeholder rather than in a `secret`
    field -- a `goto` to a URL built from a captured id, say -- and both
    spellings mean the same thing to a replay: fetch this, do not store
    it here.
    """
    out: list[str] = []
    for v in step.values():
        if not isinstance(v, str):
            continue
        for m in _PLACEHOLDER_RE.finditer(v):
            if m.group(1) not in out:
                out.append(m.group(1))
    # The declared binding, even when the value itself appears
    # elsewhere. `secret` IS the name in the recorded shape.
    if (
        isinstance(step.get("secret"), str)
        and step["secret"] not in out
        and name_ok(step["secret"])
    ):
        out.insert(0, step["secret"])
    return out


def validate_step(step: dict, i: int) -> None:
    """Refuse one step that a replay could not carry out. Raises `FlowError`.

    `i` is the step's position, for the message. Used by `Flow.validate`
    and by the live recorder, which checks each step as it arrives rather
    than discovering after the recording that step 9 was never runnable --
    and the two going through one function is what makes "the recorder
    accepted it" and "the replay can run it" the same statement.
    """
    kind = step.get("kind")
    if kind not in STEP_KINDS:
        raise FlowError(f"step {i}: {kind!r} is not a recorded action ({', '.join(STEP_KINDS)})")
    if kind == "check":
        if step.get("expect") not in CHECK_KINDS:
            raise FlowError(
                f"step {i}: a check may only expect "
                f"{', '.join(CHECK_KINDS)}; anything else is a "
                f"claim about the page nobody verified"
            )
        return
    if kind == "goto":
        if origin_of(str(step.get("url") or "")) is None:
            raise FlowError(f"step {i}: goto needs an http(s) url")
        return
    if kind == "wait":
        if not isinstance(step.get("ms"), int) or not 0 < step["ms"] <= 20000:
            raise FlowError(f"step {i}: wait needs ms between 1 and 20000")
        return
    # Everything left acts on an element.
    if not str(step.get("selector") or "").strip():
        raise FlowError(f"step {i}: {kind} needs the selector the recorder saw")
    if kind == "capture":
        if not name_ok(str(step.get("name") or "")):
            raise FlowError(f"step {i}: capture needs a name")
        if step.get("from") not in (ORIGIN_SUPPLIED, ORIGIN_MINTED):
            raise FlowError(f"step {i}: capture is either {ORIGIN_SUPPLIED} or {ORIGIN_MINTED}")
    if kind == "fill" and one_time_field(
        str(step.get("secret") or ""), str(step.get("selector") or "")
    ):
        # The OTP rule, where EVERY stored flow passes: a fill whose value
        # name or selector says "one-time code" is a dead code stored as a
        # credential. `deriveflow` refuses it when it converts a trace;
        # this refuses it when anything else builds the step.
        raise FlowError(
            f"step {i}: `{step.get('secret')}` looks like a "
            f"one-time code. A code cannot be replayed; make the "
            f"step a `human` checkpoint"
        )
    if kind == "human" and step.get("value") is not None:
        # A checkpoint is where a replay STOPS for a person. A value beside
        # it would be one more thing a stored flow could type -- and the
        # code that made somebody type this once is exactly what must not
        # become a recurring fill.
        raise FlowError(
            f"step {i}: a human checkpoint carries no value; a "
            f"one-time code is answered by a person at the time"
        )
    if "secret" in step and not name_ok(str(step["secret"])):
        raise FlowError(f"step {i}: a secret is referred to by name, not by value")


@dataclass
class Flow:
    """What was done, in order, and under what names the secrets sit.

    `origins` is what the browser actually visited, recorded as the flow
    ran. It is the allowlist for a replay: leaving it is refused, because
    a recorded sign-in that can be redirected to another host is a
    recorded sign-in that can be redirected to somebody else's.
    """

    steps: list[dict] = field(default_factory=list)
    origins: list[str] = field(default_factory=list)
    recorded_by: str = RECORDED_LIVE
    #: The page the replay must settle on to be called signed in, when it
    #: is not the last `goto`. Empty means "wherever the last step left
    #: it", which is the common case.
    start_url: str | None = None

    def validate(self, *, stored_as_recording: bool = True, require_secrets: bool = True) -> None:
        """Refuse a flow that is not one. Raises `FlowError`."""
        if stored_as_recording and self.recorded_by != RECORDED_LIVE:
            raise FlowError(
                "a flow may only be stored as a recording when a browser "
                "produced it; a hand-written one would claim to have "
                "observed steps nobody visited"
            )
        if not self.steps:
            raise FlowError("a flow needs at least one step")
        if len(self.steps) > 200:
            raise FlowError(
                "a flow of more than 200 steps is not a sign-in; "
                "split it up or record the part that matters"
            )
        checks = 0
        for i, s in enumerate(self.steps, 1):
            validate_step(s, i)
            if s.get("kind") == "check":
                checks += 1
        for i, step in enumerate(self.steps, 1):
            if (
                require_secrets
                and step.get("kind") == "fill"
                and not name_ok(str(step.get("secret") or ""))
            ):
                raise FlowError(f"step {i}: a recorded fill needs a selected value name")
            if step.get("kind") == "check" and not step.get("selector"):
                raise FlowError(f"step {i}: select a positive signed-in element")
        if checks > 1 or checks and self.steps[-1].get("kind") != "check":
            raise FlowError("a recording ends with exactly one signed-in check")
        if checks == 0:
            raise FlowError(
                "a flow with no `check expect=authenticated` step can never "
                "be verified, so it can never produce a session an agent may "
                "use -- record one"
            )

    def secret_names(self) -> list[str]:
        """Every name this flow needs a value for, in first-use order."""
        out: list[str] = []
        for s in self.steps:
            for n in placeholders(s):
                if n not in out:
                    out.append(n)
        return out

    def as_dict(self) -> dict:
        return {
            "steps": self.steps,
            "origins": self.origins,
            "recorded_by": self.recorded_by,
            "start_url": self.start_url,
        }

    @classmethod
    def from_dict(cls, raw: dict | str | None) -> Flow:
        if isinstance(raw, str):
            raw = json.loads(raw or "{}")
        raw = raw or {}
        steps = raw.get("steps") or []
        if not isinstance(steps, list) or not all(isinstance(s, dict) for s in steps):
            raise FlowError("a flow's steps are a list of objects")
        return cls(
            steps=list(steps),
            origins=list(raw.get("origins") or []),
            recorded_by=str(raw.get("recorded_by") or RECORDED_LIVE),
            start_url=raw.get("start_url"),
        )


def refusal_for_origin(flow: Flow, url: str) -> str | None:
    """Why this navigation is outside a flow's own scope, or None.

    Compared by origin, not by exact URL: a sign-in legitimately moves
    from `/login` to `/`, and a redirect within one origin is the
    application's own business. Another origin is not.
    """
    o = origin_of(url)
    if o is None:
        return f"{url!r} is not an http(s) URL"
    if o not in set(flow.origins):
        return (
            f"{o} was not visited when this flow was recorded "
            f"(it may only use {', '.join(flow.origins) or 'nothing'})"
        )
    return None


def judge(af: AuthFacts) -> tuple[str, str]:
    """The page as the replay found it. -> (state, why).

    The three facts are taken together deliberately. Any one of them
    alone is wrong in a way that matters:

    * a cookie by itself says the site set something, not that the
      account is signed in -- some sites set a session cookie on the
      login page;
    * "no password field" alone is true of a 500 page and of an error
      that rendered as a blank shell;
    * a 200 alone says nothing, because many sites answer a failed login
      with 200 and a fresh form.

    So success needs all three, and the answer says which of them failed
    -- "the page came back 200 with no session cookie" is actionable in a
    way that "login failed" is not.
    """
    if af.mfa:
        return (
            STATE_UNKNOWN,
            "the application requires a one-time code; "
            "a person must complete the sign-in in the recorder",
        )
    if af.error:
        return STATE_UNKNOWN, f"the browser reported {af.error}"
    if af.status in (401, 403):
        return STATE_NOT_AUTHENTICATED, (
            f"the page answered {af.status}, so the application refused "
            f"the request{_tail(af.final_url)}"
        )
    if af.password_field:
        return STATE_NOT_AUTHENTICATED, (
            "the page still presents a credential field, so it is the "
            "sign-in page rather than what is behind it" + _tail(af.final_url)
        )
    if af.status is None:
        return STATE_UNKNOWN, (
            "the browser never reported a response for the page, so it may "
            "be a cached document or a failed navigation" + _tail(af.final_url)
        )
    if af.status < 200 or af.status >= 400:
        return STATE_UNKNOWN, (
            f"the page answered {af.status}, which is the application "
            f"failing rather than an answer about the account"
        )
    if not af.authenticated_cookie:
        return STATE_UNKNOWN, (
            "the page rendered without a credential field, but the browser "
            "holds no cookie for this origin -- so either the session lives "
            "somewhere we cannot see (an Authorization header, storage) or "
            "the page we landed on is public" + _tail(af.final_url)
        )
    if not af.positive or origin_of(af.final_url or "") != af.origin:
        return STATE_UNKNOWN, "the recorded signed-in element was not observed on its origin"
    return STATE_AUTHENTICATED, (
        f"the page answered {af.status} with no credential field and the "
        f"browser holds a session cookie for {af.origin}" + _tail(af.final_url)
    )


def _tail(url: str | None) -> str:
    return f" (at {url})" if url else ""


@dataclass
class AuthFacts:
    """What the replay observed about the page it ended on.

    Filled by the Ghost (`livedriver`), carried home in the task result.
    Contains no secret: a status, a flag per fact, a URL.
    """

    origin: str = ""
    status: int | None = None
    final_url: str | None = None
    password_field: bool = False
    authenticated_cookie: bool = False
    positive: bool = False
    mfa: bool = False
    error: str | None = None

    @classmethod
    def from_dict(cls, d: dict | None) -> AuthFacts:
        d = d or {}
        status = d.get("status")
        return cls(
            origin=str(d.get("origin") or ""),
            status=int(status) if isinstance(status, (int, float)) else None,
            final_url=d.get("final_url"),
            password_field=bool(d.get("password_field")),
            authenticated_cookie=bool(d.get("session_cookie")),
            positive=bool(d.get("positive")),
            mfa=bool(d.get("mfa")),
            error=d.get("error"),
        )
