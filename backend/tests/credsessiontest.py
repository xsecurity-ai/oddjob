"""What a recorded test account's flow is, and what it may do.

No server, no database and no network: every rule asserted here is one
`app/credsession` and `app/credseal` decide from their arguments alone.
That is deliberate — the router (`routers/accounts.py`) is not allowed a
second opinion on any of it, so the interesting failures are reachable
without standing an app up, and a rule that changes here changes for the
API and the agent's tools together.

The values are ACME's: `app.acme.example` and nothing else.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

from app import credseal, credsession  # noqa: E402
from app.credsession import (  # noqa: E402
    AuthFacts,
    Flow,
    FlowError,
    judge,
)
from app.reports import blobs  # noqa: E402

passed = failed = 0


def check(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}" + (f" {got}" if got is not None else ""))
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f" {got}" if got is not None else ""))


def refuses(label, fn, contains):
    """`fn()` raises FlowError mentioning `contains`, or says which it was."""
    try:
        fn()
    except FlowError as e:
        check(label, contains in str(e), str(e))
        return
    except Exception as e:                        # noqa: BLE001
        check(label, False, f"raised {type(e).__name__}: {e}")
        return
    check(label, False, "did not raise")


SIGNIN = [
    {"kind": "goto", "url": "https://app.acme.example/login"},
    {"kind": "fill", "url": "https://app.acme.example/login",
     "selector": "#username", "secret": "login.username"},
    {"kind": "fill", "url": "https://app.acme.example/login",
     "selector": "#password", "secret": "login.password"},
    {"kind": "click", "url": "https://app.acme.example/login",
     "selector": "button[type=submit]"},
    {"kind": "check", "url": "https://app.acme.example/",
     "expect": "authenticated", "selector": "#who"},
]


def flow(steps=None, **kw) -> Flow:
    kw.setdefault("origins", ["https://app.acme.example"])
    return Flow(steps=[dict(s) for s in (steps if steps is not None else SIGNIN)],
                **kw)


print("== validate_step: a step a replay could not carry out ==")

refuses("unknown kind is refused, and named",
        lambda: credsession.validate_step({"kind": "hover", "selector": "#x"}, 3),
        "'hover' is not a recorded action")
refuses("a fill with no selector is refused",
        lambda: credsession.validate_step(
            {"kind": "fill", "secret": "login.password"}, 2),
        "needs the selector the recorder saw")
refuses("a click with a blank selector is refused",
        lambda: credsession.validate_step({"kind": "click", "selector": "  "}, 4),
        "needs the selector")
refuses("a check expecting anything but `authenticated` is refused",
        lambda: credsession.validate_step(
            {"kind": "check", "expect": "probably fine"}, 5),
        "may only expect authenticated")
refuses("a check with no expect at all is refused",
        lambda: credsession.validate_step({"kind": "check"}, 5),
        "may only expect authenticated")
refuses("a goto to a non-http scheme is refused",
        lambda: credsession.validate_step(
            {"kind": "goto", "url": "file:///etc/passwd"}, 1),
        "goto needs an http(s) url")
refuses("a wait outside the window is refused",
        lambda: credsession.validate_step({"kind": "wait", "ms": 90000}, 1),
        "ms between 1 and 20000")
refuses("a secret given as a VALUE rather than a name is refused",
        lambda: credsession.validate_step(
            {"kind": "fill", "selector": "#password", "secret": "hunter2!"}, 2),
        "by name, not by value")
refuses("a capture with no name is refused",
        lambda: credsession.validate_step(
            {"kind": "capture", "selector": "#p", "from": "minted"}, 6),
        "capture needs a name")
refuses("a capture that is neither supplied nor minted is refused",
        lambda: credsession.validate_step(
            {"kind": "capture", "selector": "#p", "name": "signup.password",
             "from": "guessed"}, 6),
        "either supplied or minted")

ok = True
for s in SIGNIN:
    try:
        credsession.validate_step(s, 1)
    except FlowError:
        ok = False
check("every step of a real recorded sign-in passes", ok)

print("== validate: the flow as a whole ==")

refuses("a flow with no check step can never be verified",
        lambda: flow([s for s in SIGNIN if s["kind"] != "check"]).validate(),
        "no `check expect=authenticated` step")
refuses("an empty flow is refused",
        lambda: Flow(steps=[], origins=[]).validate(),
        "at least one step")
refuses("a flow of more than 200 steps is refused",
        lambda: Flow(steps=[{"kind": "wait", "ms": 1}] * 201,
                     origins=[]).validate(),
        "more than 200 steps")
refuses("a hand-authored flow may not be stored as a recording",
        lambda: flow(recorded_by=credsession.RECORDED_MANUAL).validate(),
        "a hand-written one would claim to have observed")
check("...and the same steps are allowed as a non-recording, which is what "
      "the UI uses to refuse to present one as a recording",
      flow(recorded_by=credsession.RECORDED_MANUAL).validate(
          stored_as_recording=False) is None)

f = flow()
check("a recorded sign-in validates", f.validate() is None)
check("secret_names is first-use order, without duplicates",
      f.secret_names() == ["login.username", "login.password"],
      f.secret_names())

print("== placeholders ==")

check("a placeholder in a url is a name the flow needs",
      credsession.placeholders(
          {"kind": "goto", "url": "https://app.acme.example/u/{{user.id}}"})
      == ["user.id"])
check("the declared `secret` comes first",
      credsession.placeholders(
          {"kind": "fill", "selector": "#p", "secret": "signup.password",
           "url": "https://app.acme.example/{{signup.email}}"})
      == ["signup.password", "signup.email"])
check("two spellings of one name are one entry",
      credsession.placeholders(
          {"kind": "fill", "selector": "#p", "secret": "a.b",
           "value": "{{a.b}} {{a.b}}"}) == ["a.b"])
check("a non-name placeholder is ignored",
      credsession.placeholders(
          {"kind": "goto", "url": "https://x.example/{{Not A Name}}"}) == [])
check("a step with no placeholder needs nothing",
      credsession.placeholders({"kind": "click", "selector": "#go"}) == [])
check("a secret that is not a name is not listed as needed (validate "
      "refuses the step instead)",
      credsession.placeholders(
          {"kind": "fill", "selector": "#p", "secret": "Hunter2!"}) == [])

print("== origin_of: normalisation ==")

check("https default port is dropped",
      credsession.origin_of("https://app.acme.example:443/login")
      == "https://app.acme.example")
check("http default port is dropped",
      credsession.origin_of("http://app.acme.example:80/")
      == "http://app.acme.example")
check("a non-default port is kept",
      credsession.origin_of("https://app.acme.example:8443/x?y=1")
      == "https://app.acme.example:8443")
check("host is lowercased and the path is gone",
      credsession.origin_of("HTTPS://APP.ACME.EXAMPLE/Login?next=/a")
      == "https://app.acme.example")
check("a trailing slash and a fragment are not part of an origin",
      credsession.origin_of("https://app.acme.example/#/dash")
      == "https://app.acme.example")
check("surrounding whitespace is trimmed",
      credsession.origin_of("  https://app.acme.example/a  ")
      == "https://app.acme.example")
for bad in ("", "app.acme.example/login", "ftp://app.acme.example",
            "javascript:alert(1)", "https://", "mailto:a@acme.example"):
    check(f"{bad!r} is not an origin",
          credsession.origin_of(bad) is None, credsession.origin_of(bad))

print("== refusal_for_origin: a flow may only touch what it saw ==")

f = flow(origins=["https://app.acme.example"])
check("the same origin at another path is fine",
      credsession.refusal_for_origin(f, "https://app.acme.example/dashboard")
      is None)
check("the same origin on its default port is fine",
      credsession.refusal_for_origin(f, "https://app.acme.example:443/dash")
      is None)
why = credsession.refusal_for_origin(f, "https://admin.acme.example/")
check("another host is refused, and says which origins were allowed",
      why is not None and "https://admin.acme.example was not visited" in why
      and "https://app.acme.example" in why, why)
check("another port is a different origin",
      credsession.refusal_for_origin(f, "https://app.acme.example:8443/")
      is not None)
why = credsession.refusal_for_origin(f, "wss://app.acme.example/socket")
check("a non-http scheme is refused as not an http(s) URL",
      why is not None and "is not an http(s) URL" in why, why)
why = credsession.refusal_for_origin(flow(origins=[]), "https://app.acme.example/")
check("a flow with no origins allows nothing",
      why is not None and "nothing" in why, why)

print("== judge: three answers, and the facts that produce each ==")

base = {"origin": "https://app.acme.example", "status": 200,
        "final_url": "https://app.acme.example/dashboard",
        "password_field": False, "session_cookie": True, "positive": True}

state, why = judge(AuthFacts.from_dict(base))
check("200, no credential field, a session cookie -> authenticated",
      state == credsession.STATE_AUTHENTICATED, state)
check("...and the reason names the cookie's origin",
      "session cookie for https://app.acme.example" in why, why)

for changed in ({"positive": False}, {"final_url": "https://outside.acme.example/"}, {"status": 404}):
    state, _ = judge(AuthFacts.from_dict({**base, **changed}))
    check(f"no authenticated verdict without a positive marker, origin and successful HTTP status: {changed}",
          state == credsession.STATE_UNKNOWN, state)

state, why = judge(AuthFacts.from_dict({**base, "status": 401}))
check("401 -> not_authenticated", state == credsession.STATE_NOT_AUTHENTICATED,
      state)
check("...saying the application refused the request",
      "answered 401" in why, why)

state, _ = judge(AuthFacts.from_dict({**base, "status": 403}))
check("403 -> not_authenticated", state == credsession.STATE_NOT_AUTHENTICATED,
      state)

state, why = judge(AuthFacts.from_dict({**base, "password_field": True}))
check("a page still showing a credential field -> not_authenticated",
      state == credsession.STATE_NOT_AUTHENTICATED, state)
check("...saying it is the sign-in page", "sign-in page" in why, why)

state, why = judge(AuthFacts.from_dict({**base, "status": 500}))
check("500 -> unknown, never a session",
      state == credsession.STATE_UNKNOWN, state)
check("...saying the application failed rather than the account",
      "failing rather than an answer" in why, why)

state, why = judge(AuthFacts.from_dict({**base, "session_cookie": False}))
check("no cookie -> unknown", state == credsession.STATE_UNKNOWN, state)
check("...saying the session may live somewhere we cannot see",
      "holds no cookie" in why, why)

state, why = judge(AuthFacts.from_dict({**base, "status": None,
                                        "final_url": None}))
check("no response at all -> unknown", state == credsession.STATE_UNKNOWN,
      state)

state, why = judge(AuthFacts.from_dict(
    {**base, "error": "net::ERR_CONNECTION_REFUSED"}))
check("an error from the browser -> unknown, and it is quoted",
      state == credsession.STATE_UNKNOWN
      and "ERR_CONNECTION_REFUSED" in why, why)

state, _ = judge(AuthFacts())
check("nothing observed at all -> unknown", state == credsession.STATE_UNKNOWN,
      state)
check("only the authenticated state is ever a state to store a session for",
      {judge(AuthFacts.from_dict(d))[0] for d in (
          base, {**base, "status": 401}, {**base, "status": 500},
          {**base, "session_cookie": False}, {})}
      == {credsession.STATE_AUTHENTICATED,
          credsession.STATE_NOT_AUTHENTICATED, credsession.STATE_UNKNOWN})

print("== credseal: no key, no storage ==")

_real_key = blobs.blob_key
blobs.blob_key = lambda: None
try:
    check("key_available() is False with no key", credseal.key_available() is False)
    try:
        credseal.seal_value(1, "login.password", "hunter2")
    except credseal.SealedStoreError as e:
        check("sealing with no key refuses rather than storing plaintext",
              "nothing was stored" in str(e), str(e)[:60])
        check("...and names the setting to add",
              "Report attachment encryption key" in str(e))
    else:
        check("sealing with no key refuses rather than storing plaintext", False)
    try:
        credseal.seal_session(1, [{"name": "sid", "value": "x"}])
    except credseal.SealedStoreError as e:
        check("sealing a session with no key refuses too",
              "nothing was stored" in str(e), str(e)[:60])
    else:
        check("sealing a session with no key refuses too", False)
finally:
    blobs.blob_key = _real_key

print("== credseal: a value opens only where it was sealed ==")

# A 32-byte key, as the version the store reads back. `blob_key` is the
# only thing monkeypatched: the envelope is `blobs`'s own construction,
# which is the point of `credseal` reusing it.
blobs.blob_key = lambda: (bytes(range(32)), 1)
try:
    class Row:
        """The columns `open_value` reads off a `TestAccountSecret`."""
        def __init__(self, account_id, name, sealed, nonce, key_version):
            self.account_id, self.name = account_id, name
            self.sealed, self.nonce = sealed, nonce
            self.key_version = key_version

    sealed, nonce, version = credseal.seal_value(7, "login.password", "hunter2")
    check("a sealed value does not look like its plaintext",
          b"hunter2" not in sealed and version == 1, nonce)
    check("it opens under its own account and name",
          credseal.open_value(Row(7, "login.password", sealed, nonce, version))
          == "hunter2")

    for label, acct, name in (
            ("another account id", 8, "login.password"),
            ("another name in the same account", 7, "signup.password"),
            ("another account AND name", 9, "signup.password")):
        try:
            got = credseal.open_value(Row(acct, name, sealed, nonce, version))
        except credseal.SealedStoreError as e:
            check(f"a value moved to {label} does not open",
                  "does not authenticate" in str(e), str(e)[:50])
        else:
            check(f"a value moved to {label} does not open", False, got)

    # The AAD is what does that, so a ciphertext sealed as a report
    # attachment must not open as a test-account value either: the two
    # tables share the envelope, deliberately, and must not share a slot.
    plain, att_nonce, att_ver = blobs.seal(b"hunter2")
    try:
        credseal.open_value(Row(7, "login.password", plain, att_nonce, att_ver))
    except credseal.SealedStoreError:
        check("a report attachment's ciphertext does not open as a "
              "test-account value", True)
    else:
        check("a report attachment's ciphertext does not open as a "
              "test-account value", False)

    s_sealed, s_nonce, s_ver = credseal.seal_session(
        3, [{"name": "sid", "value": "abc", "domain": "app.acme.example",
             "path": "/", "secure": True, "http_only": True}])

    class SRow:
        def __init__(self, id_, sealed, nonce, key_version):
            self.id, self.sealed = id_, sealed
            self.nonce, self.key_version = nonce, key_version

    check("a session opens under its own id",
          credseal.open_session(SRow(3, s_sealed, s_nonce, s_ver))[0]["name"]
          == "sid")
    try:
        credseal.open_session(SRow(4, s_sealed, s_nonce, s_ver))
    except credseal.SealedStoreError:
        check("a session cookie jar moved to another session id does not open",
              True)
    else:
        check("a session cookie jar moved to another session id does not open",
              False)
finally:
    blobs.blob_key = _real_key

print("== credseal: a value sealed under another key version ==")

blobs.blob_key = lambda: (bytes(range(32)), 2)
try:
    try:
        credseal.open_value(Row(7, "login.password", sealed, nonce, 1))
    except credseal.SealedStoreError as e:
        check("a version mismatch is reported, not guessed at",
              "version 1" in str(e) and "version 2" in str(e), str(e)[:70])
    else:
        check("a version mismatch is reported, not guessed at", False)
finally:
    blobs.blob_key = _real_key

print("== mint: what a signup's password is drawn from ==")

minted = {credsession.mint() for _ in range(50)}
check("mint() returns MINT_LENGTH characters",
      all(len(m) == credsession.MINT_LENGTH for m in minted))
check("50 mints are 50 different passwords", len(minted) == 50)
check("a minted password avoids quotes, backslashes and angle brackets, "
      "which break a form's own escaping",
      not any(c in m for m in minted for c in "\"'\\<>"))
check("a minted value is a usable secret name's VALUE, never its name "
      "(it is not a dotted name)",
      all(not credsession.name_ok(m) for m in minted))

print(f"\n{passed} passed, {failed} failed")
_sys.exit(1 if failed else 0)
