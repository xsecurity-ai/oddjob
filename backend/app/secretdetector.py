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

import re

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
    """
    if raw is None:
        return None
    s = raw.strip()
    if not s:
        return None
    hit = _ALIASES.get(_key(s))
    if hit:
        return hit
    m = _RULE_ID.match(s)
    if m:
        middle = m.group(2)
        hit = _ALIASES.get(_key(middle))
        if hit:
            return hit
        return " ".join(w.capitalize()
                        for w in re.split(r"[._-]+", middle) if w)
    return s


def stored_detector(raw: str | None) -> str | None:
    """What to WRITE to `finding_secrets.detector`.

    A rule id verbatim (the validator keys on it -- see the module
    docstring); anything else canonical, so a new free-text spelling
    never reaches the table as a second group.
    """
    if raw is None or not raw.strip():
        return None
    s = raw.strip()[:128]
    return s if is_rule_id(s) else (canonical_detector(s) or s)[:128]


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
