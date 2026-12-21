"""One display name per kind of credential, whatever scanner found it.

`finding_secrets.detector` holds what the scanner said, verbatim, and
the scanners do not agree on spelling. One engagement's secrets list
showed the same credential type as three groups -- `JSON Web Token`
(detect-secrets' name), `JWT` (trufflehog's) and `np.jwt.1` (a Nosey
Parker / titus rule id) -- and every rule-id scanner contributes a
`<scanner>.<thing>.<n>` that reads as noise to anyone triaging:
`kingfisher.openweather.1`, `np.generic.17`. Grouping "by type" was
grouping by which tool happened to look.

`canonical_detector` is the one place that answers "what kind of
credential is this", and every surface that SHOWS, GROUPS or FILTERS a
detector goes through it.

**Rule ids are stored verbatim on purpose, and only displayed
canonical.** The Ghost's `secret_validate` task picks its validator by
the stored detector, and the titus validators match the exact rule id
(`CanValidate(ruleID) == "np.zendesk.1"`). Rewriting `np.zendesk.1` to
`Zendesk` in the database would silently turn every validation into
"no permitted validator" -- `skipped`, which reads like an answer. The
rule id is also the most precise provenance we hold (`np.aws.1` and
`np.aws.2` are different patterns). So `stored_detector`, used on
write, keeps a rule id as it came and normalises only the free-text
spellings (`JWT` -> `JSON Web Token`), which no validator keys on.
"""
from __future__ import annotations

import functools
import json
import re
from pathlib import Path

#: `<scanner>.<thing>.<n>` -- Nosey Parker / titus (`np.`), Kingfisher
#: (`kingfisher.`), and the same shape from gitleaks-style rule packs.
#: The middle may itself be dotted (`np.azure.storage.1`). Requiring a
#: lowercase scanner prefix and a trailing number is what keeps a
#: free-text name with a dot in it from being read as a rule id.
_RULE_ID = re.compile(r"^([a-z][a-z0-9_-]*)\.([A-Za-z0-9_.-]+?)\.(\d+)$")


def _key(s: str) -> str:
    """Case, space, hyphen and underscore insensitive: `GitHub-PAT`,
    `github_pat` and `githubpat` are the same spelling."""
    return re.sub(r"[^a-z0-9]", "", s.lower())


#: Spelling (as `_key`) -> the one display name. Keyed on the
#: normalised form so a new scanner's `Json-Web-Token` lands without an
#: entry of its own. Kept to aliases of the SAME credential: an AWS
#: access key id and its secret key are both "AWS" (one account, one
#: thing to rotate), but nothing here merges two different products.
#: Rule-id middles (`np.<thing>.1`) are looked up in the same table, so
#: `np.jwt.1` and `JWT` meet at one entry.
_ALIASES: dict[str, str] = {}


def _alias(name: str, *spellings: str) -> None:
    for s in (name, *spellings):
        _ALIASES[_key(s)] = name


_alias("JSON Web Token", "JWT", "JsonWebToken", "jwt token")
_alias("AWS", "aws access key", "aws access key id", "aws secret access key",
       "aws secret key", "aws api key")
_alias("GitHub", "github token", "github pat", "github access token",
       "github personal access token", "github oauth")
_alias("GitLab", "gitlab token", "gitlab pat")
_alias("Slack", "slack token", "slack bot token", "slack webhook",
       "slack webhook url")
_alias("Google API Key", "google api", "gcp api key", "googleapikey")
_alias("Google Cloud", "gcp", "google cloud", "gcp service account")
_alias("Stripe", "stripe api key", "stripe access key", "stripe key")
_alias("Private Key", "rsa private key", "ec private key",
       "openssh private key", "pkcs8 private key", "pem private key")
_alias("Generic Secret", "generic", "generic api key", "generic secret")
# Product names whose capitalisation title-casing would get wrong. A
# rule id's middle not listed here is title-cased, which is right for
# most (`np.zendesk.1` -> "Zendesk").
_alias("Alibaba Cloud", "alibabacloud", "alibaba")
_alias("OpenWeather", "openweathermap")
_alias("Generic Password", "generic username and password")
_alias("Generic API Key")
_alias("Connection String")
_alias("reCAPTCHA", "recaptcha key")
_alias("RabbitMQ")
_alias("Sentry")
_alias("LinkedIn")
_alias("OpenAI")
_alias("SendGrid")
_alias("DigitalOcean")
_alias("HubSpot")
_alias("PyPI")
_alias("npm")
_alias("Azure")
_alias("Twilio")
_alias("Mailgun")
_alias("Mailchimp")
_alias("Cloudflare")
_alias("Okta")
_alias("Zendesk")
_alias("Box")


# ---------------------------------------------------------------- kinds
#
# Issue #541. The aliases above are SPELLINGS of one name, and
# `stored_detector` writes the canonical spelling. What follows is
# coarser: different scanners' names for the same KIND of credential,
# collapsed for display, grouping and filtering only, and stored as the
# scanner said it. `GoogleGeminiAPIKey` (trufflehog) and `np.google.8`
# (titus) are both an `AIza...` Google API key -- one thing to rotate,
# one group -- but "Gemini" is provenance worth keeping on the row, and
# detect-secrets' `Base64` vs `Hex` entropy split is what assetscan's
# noise filters key on before a row is written. So these are read-time
# only, like everything else here (see the module docstring).

#: Free-text detector names (as `_key`) -> kind. Display only.
_KINDS: dict[str, str] = {}


def _kind(name: str, *spellings: str) -> None:
    for s in spellings:
        _KINDS[_key(s)] = name


# trufflehog names a Google key by the product it was scoped for; the
# key itself is one Google API key whichever product it unlocks.
_kind("Google API Key", "GoogleGeminiAPIKey", "Google Gemini API Key",
      "GoogleGemini", "GoogleMapsAPIKey", "YouTubeAPIKey")
# detect-secrets' entropy buckets: the alphabet is not a kind.
_kind("High Entropy String", "Base64 High Entropy String",
      "Hex High Entropy String")
# trufflehog's `Privacy` detector is privacy.com's API; the bare word
# reads like a category, so the product is named.
_kind("Privacy.com", "Privacy")

#: The generic / non-vendor kinds, kept as their own small set (#541):
#: nothing in them names an issuer, so nothing can validate one, and
#: grouping them apart keeps the vendor groups meaning "a key for X".
GENERIC_KINDS = frozenset({
    "Generic Secret", "Generic API Key", "Generic Password",
    "Connection String", "High Entropy String", "Secret Keyword",
    "JWT Signing Secret",
})

#: Exact rule ids whose kind differs from their family's (below). Taken
#: from the rule NAMES in titus v1.2.0's built-in rules
#: (pkg/rule/rules/*.yml), which carry Nosey Parker's `np.` and
#: Kingfisher's `kingfisher.` rule packs. `np.generic.N` is a generic
#: kind, never a vendor: the number picks the pattern (a keyword
#: assignment, a .NET config value, a JS object literal), not an issuer.
_RULE_KINDS: dict[str, str] = {
    # generic.yml
    "np.generic.1": "Generic Secret",      # Generic Secret
    "np.generic.2": "Generic API Key",     # Generic API Key
    "np.generic.3": "Generic Password",    # Generic Username and Password
    "np.generic.4": "Generic Password",    # Generic Username and Password
    "np.generic.5": "Generic Password",    # Generic Password
    "np.generic.6": "Generic Password",    # Generic Password
    "np.generic.7": "Generic Password",    # .NET NetworkCredential
    "np.generic.8": "Generic Password",    # .NET DirectoryEntry
    "np.generic.9": "Generic Secret",      # Sensitive Value in .NET config
    "np.generic.10": "Connection String",  # Connection String in .NET config
    "np.generic.11": "Generic Password",   # Generic Password
    "np.generic.12": "Generic Password",   # Generic Password
    "np.generic.13": "Generic Password",   # Generic Username and Password
    "np.generic.14": "Generic Password",   # Generic Username and Password
    "np.generic.15": "Generic Secret",     # Generic Secret
    "np.generic.16": "Generic Secret",     # Generic Secret
    "np.generic.17": "Generic Password",   # Password in JavaScript Object
    "np.generic.18": "Generic Password",   # Username+Password in JS Object
    "np.generic.19": "Generic Password",   # Credential in JSON key-value
    # google.yml: the OAuth client pieces are not API keys. 5, 7 and 8
    # are, and fall through to the family below.
    "np.google.1": "Google OAuth Client",  # Google Client ID
    "np.google.2": "Google OAuth Client",  # Google OAuth Client Secret
    "np.google.3": "Google OAuth Client",  # Google OAuth Client Secret
    "np.google.6": "Google OAuth Client",  # Google OAuth Credentials
    "np.google.4": "Google OAuth Access Token",
    # jwt.yml: a token is not the key that signs tokens.
    "np.jwt.2": "JWT Signing Secret",
    "np.jwt.3": "JWT Signing Secret",
}

#: Rule-id families -> kind, by the middle of `<scanner>.<family>.<n>`
#: (as `_key`), whatever the scanner prefix. Checked after the exact
#: table and before the alias table. Only where the family name alone
#: would read wrong or split a kind; the rest title-case or alias.
_RULE_FAMILIES: dict[str, str] = {
    # np.google.5/7/8 (Google API Key, base64, Maps) and np.youtube.1
    # (YouTube API Key) are all the same `AIza...` key.
    "google": "Google API Key",
    "youtube": "Google API Key",
    "gcs": "Google Cloud Storage Bucket",
    "gcp": "Google Cloud",
    "jwt": "JSON Web Token",
    "generic": "Generic Secret",
    "aws": "AWS",
    "s3": "AWS S3 Bucket",
    # An ARN names a resource; it authenticates nothing. Kept apart from
    # "AWS" so a list of AWS credentials is a list of credentials.
    "arn": "AWS Resource Name (ARN)",
}


def is_rule_id(raw: str | None) -> bool:
    """True for a scanner rule id (`np.aws.1`, `kingfisher.x.2`)."""
    return bool(raw) and _RULE_ID.match(raw.strip()) is not None


def canonical_detector(raw: str | None) -> str | None:
    """The display name for a stored detector value.

    None and blank stay None: "no detector recorded" is its own answer
    and the UI renders it as such. A value that is neither a rule id
    nor a known alias comes back as stored (stripped) -- a scanner's
    own name for something we have not seen is still the best name we
    have, and guessing would be worse than passing it through.

    Order: an exact rule id (`np.generic.17`), then a rule family
    (`np.google.*`), then the spelling aliases, then the display-only
    kinds (`GoogleGeminiAPIKey`), then a rule id's middle title-cased.
    """
    if raw is None:
        return None
    s = raw.strip()
    if not s:
        return None
    m = _RULE_ID.match(s)
    if m:
        hit = _RULE_KINDS.get(s.lower())
        if hit:
            return hit
        middle = _key(m.group(2))
        hit = _RULE_FAMILIES.get(middle) or _ALIASES.get(middle)
        if hit:
            return hit
        return " ".join(w.capitalize()
                        for w in re.split(r"[._-]+", m.group(2)) if w)
    k = _key(s)
    return _ALIASES.get(k) or _KINDS.get(k) or s


def stored_detector(raw: str | None) -> str | None:
    """What to WRITE to `finding_secrets.detector`.

    A rule id verbatim (the validator keys on it -- see the module
    docstring); anything else canonical, so a new free-text spelling
    never reaches the table as a second group.
    """
    if raw is None or not raw.strip():
        return None
    s = raw.strip()[:128]
    if is_rule_id(s):
        return s
    # Spellings only. A display-only KIND (`GoogleGeminiAPIKey` ->
    # "Google API Key", the two entropy buckets) is stored as the
    # scanner said it: see `_KINDS`.
    return _ALIASES.get(_key(s), s)[:128]


def canonical_map(raws) -> dict[str, str]:
    """{stored value: display name} for the values that differ.

    Built from the DISTINCT stored values so a filter can be pushed into
    SQL as a CASE over a small literal map (finding_secrets is hundreds
    of rows, its distinct detectors a few dozen).
    """
    out = {}
    for r in raws:
        if r is None:
            continue
        c = canonical_detector(r)
        if c is not None and c != r:
            out[r] = c
    return out


# ------------------------------------------------------------ validation
#
# Which stored detectors the Ghost's `secret_validate` task can check
# (issue #541). The server needs to know BEFORE queueing: an automatic
# pass that queued every secret would send hundreds of tasks to a Ghost
# that answers `skipped` for most of them, and a finding with no
# validator should say so at once rather than sit at "validating".
#
# The list is the exact set of titus built-in rule ids that one of the
# Ghost's allow-listed validators (ghost/internal/tasks/
# katana_validators.go) claims. It is a checked-in data file, not a
# guess: ghost's TestSecretValidatorRuleList derives the set from titus
# itself and fails if this file differs, in either direction.

_RULES_FILE = Path(__file__).resolve().parent / "data" / "secret_validator_rules.json"


@functools.cache
def validatable_rules() -> frozenset[str]:
    try:
        return frozenset(json.loads(_RULES_FILE.read_text()))
    except (OSError, ValueError):
        # No list, no automatic validation: the safe answer. The manual
        # route still queues (the Ghost decides), so nothing is lost
        # but the automation, and the worker says why it is idle.
        return frozenset()


#: A kind whose scanner names carry no rule id the Ghost knows, mapped
#: to the rule id whose validator checks the same key. Only where the
#: VALUE is the same shape -- a trufflehog `GoogleGeminiAPIKey` is an
#: `AIza...` key exactly as `np.google.5` matches one, so the same
#: allow-listed GET checks it. Never a guess across shapes.
_VALIDATE_AS: dict[str, str] = {
    "Google API Key": "np.google.5",
}


def validation_rule(raw: str | None) -> str | None:
    """The rule id to hand the Ghost's validator for this stored
    detector, or None when no allow-listed validator can check it."""
    if raw is None or not raw.strip():
        return None
    s = raw.strip()
    rules = validatable_rules()
    if s in rules:
        return s
    alt = _VALIDATE_AS.get(canonical_detector(s) or "")
    return alt if alt in rules else None
