"""Does this response body show a login form?

One pure predicate, `looks_like_login`, used in two places: at ingest
(app/weburl.py, so every capture is labelled as it lands) and in the
fingerprint sweep (app/softwarework.py, which re-reads every stored
response, so existing captures and future imports are labelled the same
way). Keep it pure and conservative — the "Login Forms" view is only
useful if a page on it really is a place to log in.

Conservative means: a bare "Forgot your password?" link, or the word
"login" in a nav bar, is not a login form. We want a real credential
entry point. The signals, any one of which is enough:

  * an `<input type="password">` — the strongest signal, and on its own
    almost always a real login/credential form;
  * a `<form>` whose action/id/name/class names a login intent
    (login, signin, logon, sso, authenticate, session, ...);
  * a username/email field next to a password-ish field;
  * a recognised federated "Sign in with ..." button.

Nil-safe: None, empty, or a body with no HTML markers returns False.
"""
from __future__ import annotations

import re

# A password input is the single most reliable marker. Match
# `type = "password"` with any attribute order and quoting around it.
_PASSWORD_INPUT = re.compile(
    r"<input\b[^>]*\btype\s*=\s*['\"]?password\b", re.IGNORECASE)

# Login-intent vocabulary, used both for form attributes and SSO text.
_LOGIN_WORD = r"log[\s_-]?in|sign[\s_-]?in|logon|sso|authenticate|session"

# A <form ...> opening tag whose action/id/name/class attribute value
# carries a login-intent word. We look at the tag's attributes only, so
# a form that merely *contains* the word "login" somewhere in its body
# does not qualify.
_LOGIN_FORM = re.compile(
    r"<form\b[^>]*\b(?:action|id|name|class)\s*=\s*['\"][^'\"]*"
    r"(?:" + _LOGIN_WORD + r")",
    re.IGNORECASE)

# A username / email field, to pair with a password-ish field below.
_USERNAME_FIELD = re.compile(
    r"<input\b[^>]*\b(?:name|id|autocomplete)\s*=\s*['\"][^'\"]*"
    r"(?:user(?:name)?|email|login|userid)",
    re.IGNORECASE)

# A password-ish field by name/id (covers the rare case of a password
# field rendered as type=text with a telling name, e.g. a custom widget).
_PASSWORD_FIELD = re.compile(
    r"<input\b[^>]*\b(?:name|id|autocomplete)\s*=\s*['\"][^'\"]*"
    r"(?:pass(?:word|wd|code)?|current-password)",
    re.IGNORECASE)

# Federated sign-in buttons / links. "Sign in with Google", "Continue
# with Apple", "Log in with SSO", etc. Conservative: requires the
# "<verb> with <provider>" shape, not a bare provider name.
_SSO_BUTTON = re.compile(
    r"(?:sign[\s_-]?in|log[\s_-]?in|continue)\s+with\s+"
    r"(?:google|apple|microsoft|github|facebook|okta|saml|sso|azure|"
    r"your\s+(?:account|organization))",
    re.IGNORECASE)

# Cheap guard: if there is no HTML form or input at all, nothing below
# can match, so skip the rest.
_HAS_FORMISH = re.compile(r"<(?:form|input)\b", re.IGNORECASE)


def looks_like_login(response_text: str | None) -> bool:
    """True when the response body presents a login / credential form.

    Pure and side-effect free. None/empty/non-form bodies return False.
    """
    if not response_text:
        return False
    text = response_text
    if not _HAS_FORMISH.search(text):
        return False
    if _PASSWORD_INPUT.search(text):
        return True
    if _LOGIN_FORM.search(text):
        return True
    if _USERNAME_FIELD.search(text) and _PASSWORD_FIELD.search(text):
        return True
    return bool(_SSO_BUTTON.search(text))
