"""Pydantic v2 request/response models.

Two flavours of input model exist on purpose:

  *Create  strict. A bad host raises, the request 422s with a precise message.
           Right for a single POST, where the caller made one mistake.
  *In      lenient. `host` is a plain string and is validated per row INSIDE
           the bulk handler, so one wildcard in a 6,000-row scanner export is
           reported and skipped instead of rejecting the whole batch.
"""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    computed_field,
    field_validator,
    model_validator,
)

from . import cloudnames, cvss
from .hosts import InvalidHost, validate_cloud_id, validate_host
from .models import (
    IMPACT_CHOICES,
    JWT_CHOICES,
    NMAP_CHOICES,
    NUCLEI_CHOICES,
    POC_CHOICES,
    PROJECT_STATUSES,
    SEVERITIES,
    SLACK_VERBOSITY_LEVELS,
    WEB_CHOICES,
)
from .noise import NOISE_PROFILES

#: The most bounded planner cycles one engagement may be set to run
#: unattended (feat-06). A ceiling on the ceiling: the first slice runs
#: one cycle a call, and even once a loop lands, an engagement is tens of
#: moves of real work, not thousands, so a four-figure value is a typo,
#: not an intent. See ProjectUpdate.autonomy_max_cycles.
AUTONOMY_MAX_CYCLES_CAP = 100


class Page[T](BaseModel):
    """Every list endpoint returns this. `total` is the count BEFORE
    limit/offset, so a client can page without a second request."""
    items: list[T]
    total: int
    limit: int
    offset: int


def norm_sev(v: str | None) -> str:
    v = (v or "info").strip().lower()
    alias = {"informational": "info", "med": "medium", "crit": "critical",
             "unclassified": "info", "none": "info", "": "info"}
    v = alias.get(v, v)
    return v if v in SEVERITIES else "info"


def clean_ip(v: str | None) -> str | None:
    """Coerce anything that is not an IP literal to null.

    Scanner exports routinely put a hostname -- or a marker like
    'SYNTHETIC-...-nonresolving' -- in the IP column. The column means "IP
    address", so a non-IP belongs there as nothing. Widening it to fit a
    hostname would quietly redefine the field as "some string".
    """
    if v is None:
        return None
    v = v.strip()
    if not v:
        return None
    try:
        ipaddress.ip_address(v.strip("[]").split("%", 1)[0])
    except ValueError:
        return None
    # The canonical spelling, so `2001:DB8:0::1` and `2001:db8::1` are
    # one value -- see hosts.canonical_ip.
    from .hosts import canonical_ip
    return (canonical_ip(v) or v)[:45]


# ------------------------------------------------------------- projects
class ProjectBase(BaseModel):
    code: str = Field(min_length=1, max_length=64,
                      description="Short slug, e.g. FALCON-1. Unique.")
    #: The operation's internal name — a client code is ACME, its operation name FALCON.
    #: Separate from `code` because the code is the client's and shows up
    #: in their deliverables, while the codename is what the scan
    #: directories, the Slack channels and the operators are named after.
    codename: str | None = Field(default=None, max_length=64)
    name: str = Field(min_length=1, max_length=255)
    client: str | None = None
    description: str | None = None
    status: str = "active"

    @field_validator("codename")
    @classmethod
    def _codename(cls, v: str | None) -> str | None:
        v = (v or "").strip().upper().replace(" ", "-")
        return v or None

    @field_validator("code")
    @classmethod
    def _code(cls, v: str) -> str:
        v = v.strip().upper().replace(" ", "-")
        if not v:
            raise ValueError("project code is empty")
        return v

    @field_validator("status")
    @classmethod
    def _status(cls, v: str) -> str:
        v = (v or "active").strip().lower()
        if v not in PROJECT_STATUSES:
            raise ValueError(f"status must be one of {PROJECT_STATUSES}")
        return v


class ProjectCreate(ProjectBase):
    """A new engagement.

    `code` is optional here and required everywhere else. It is the join
    key — it is in every URL, every scan directory and every report
    filename — but it is not something anyone wants to invent twice:
    an engagement has one name, and the code is that name in a form a
    path can hold. Omit it and the server derives it from the name,
    making it unique if it has to.
    """
    code: str | None = Field(
        default=None, max_length=64,
        description="Derived from the name when omitted. Unique.")

    @field_validator("code")
    @classmethod
    def _code(cls, v: str | None) -> str | None:
        # Overrides the base rule, which rejects empty. Here empty means
        # "you choose", and is the ordinary case.
        v = (v or "").strip().upper().replace(" ", "-")
        return v or None


class ProjectUpdate(BaseModel):
    codename: str | None = None
    name: str | None = None
    client: str | None = None
    description: str | None = None
    status: str | None = None
    #: Closing a project (complete, archived) removes what is in its trash.
    confirm_trash: bool = False
    # Empty string means "leave it alone", same rule as site settings;
    # clearing is an explicit DELETE.
    slack_token: str | None = None
    slack_channel: str | None = None
    slack_delivery: str | None = None
    slack_private: bool | None = None
    #: How much this engagement's channel is told: debug | default |
    #: quality. None leaves it alone (a partial update does not touch it);
    #: "" clears it back to inheriting the site default. See
    #: models.Project.slack_verbosity.
    slack_verbosity: str | None = None

    # Standing orders. See app/automation.py -- each one queues scans
    # against the client, so each is explicit and defaults to off.
    auto_amass: bool | None = None
    auto_resolve_ips: bool | None = None
    auto_reverse_dns: bool | None = None
    auto_nmap: str | None = None
    #: `-sV -O -A` on standing-order TCP scans. Default on.
    nmap_aggressive: bool | None = None
    #: "off" | "crawl" | "gobuster" | "both".
    auto_web: str | None = None
    #: "off" | "vuln" | "tech" | "both".
    auto_nuclei: str | None = None
    auto_vhost: bool | None = None
    auto_httpx: bool | None = None
    auto_poc: str | None = None
    kitchen_sink: bool | None = None
    #: The Ghost's own checks. Not part of `kitchen_sink`. See
    #: app/webscans.py.
    auto_params: bool | None = None
    auto_graphql: bool | None = None
    auto_shares: bool | None = None
    auto_xss: bool | None = None
    #: "off" | "passive" (sends nothing) | "active".
    auto_jwt: str | None = None
    #: Agentic testing after deterministic testing, and whether what it
    #: would hold for a person is approved automatically. See app/agentic.py.
    agentic_testing: bool | None = None
    agentic_auto_approve: bool | None = None
    auto_repo_scan: bool | None = None
    auto_source_checks: bool | None = None
    #: Whether sessions may also edit and delete recorded target data.
    agentic_auto_edit: bool | None = None
    agentic_lead: bool | None = None
    #: The named model connection this project is pinned to, and limits on
    #: its AI work. Set by a person; null clears.
    llm_connection_id: int | None = None
    agent_max_jobs: int | None = Field(None, ge=0, le=1000)
    agent_token_limit: int | None = Field(None, ge=0)
    agent_cost_limit: float | None = Field(None, ge=0)
    #: Extra content-discovery paths, one per line. Appended to the
    #: agent's wordlist, never replacing it.
    url_wordlist: str | None = None
    #: What tools that send a User-Agent should call themselves.
    #: None or "" leaves the agent's own attributable default alone.
    user_agent: str | None = None
    #: Rotate the User-Agent per task from the vendored pool instead of
    #: sending `user_agent`. None means "leave it alone" (a partial
    #: update does not touch it); when True, `user_agent` is ignored.
    user_agent_random: bool | None = None
    #: Bash run as root on every AWS Ghost's EC2 host after the Ghost
    #: container starts. None (unset) leaves it alone; "" clears it;
    #: either way an empty hook is a no-op at provision. Setting this is
    #: root-level RCE on every instance the project launches, so the
    #: route that accepts it is admin-only -- see routers/projects.py.
    ghost_post_install: str | None = None

    #: The rules of engagement. None means "leave it alone", like
    #: every other field here, so there is no way to CLEAR a date
    #: through this -- which is deliberate: removing the end date of
    #: a live engagement is not something a partial update should do
    #: by accident. `DELETE /projects/{code}/engagement-window`
    #: clears them explicitly.
    engagement_starts_at: datetime | None = None
    engagement_ends_at: datetime | None = None
    max_impact: str | None = None
    #: May a crawl send a secret it found to the secret's issuer to
    #: check it is live. See Project.validate_secrets and app/roe.py.
    validate_secrets: bool | None = None
    #: Confirm version-match findings with a nuclei run naming only their
    #: CVEs (#543). None leaves it alone. See Project.auto_version_confirm.
    auto_version_confirm: bool | None = None
    #: AI triage of new findings. None leaves it alone.
    auto_triage: bool | None = None
    #: How hard this engagement may lean on a target host:
    #: quiet | balanced | aggressive. None leaves it alone. See
    #: Project.noise_profile and app/noise.py.
    noise_profile: str | None = None
    #: The autonomous planner's ceiling (feat-06): how many bounded
    #: planner cycles this engagement may run unattended. 0 is OFF (the
    #: planner only proposes); None leaves it alone. Capped so a typo
    #: cannot turn one engagement into an unattended loop. See
    #: Project.autonomy_max_cycles and app/agent/planner.py.
    autonomy_max_cycles: int | None = None

    @field_validator("autonomy_max_cycles")
    @classmethod
    def _autonomy_max_cycles(cls, v: int | None) -> int | None:
        if v is None:
            return None
        # A bound, not a free integer: autonomy is the one setting here
        # that makes the tool act on its own, so its ceiling is itself
        # ceilinged. Negative reads as off rather than as an error, the
        # same lenient reading app/agent/taskbudget.py gives a nonsense
        # cap; above the cap is refused so "1000" cannot slip through as
        # a surprise.
        v = int(v)
        if v < 0:
            return 0
        if v > AUTONOMY_MAX_CYCLES_CAP:
            raise ValueError(
                f"autonomy_max_cycles may not exceed {AUTONOMY_MAX_CYCLES_CAP}")
        return v

    #: feat-06 slice 2: whether a planner cycle may FIRE a real probe (queue
    #: a read-only reconnaissance task) to conclude an open intent, or only
    #: record intents. The switch that puts packets on the estate; OFF by
    #: default and independent of autonomy_max_cycles (both must be on, and
    #: a cycle still passes the gate, the ROE ceiling, the budget and the
    #: noise profile). None leaves it alone. See Project.autonomy_fire_probes.
    autonomy_fire_probes: bool | None = None

    @field_validator("noise_profile")
    @classmethod
    def _noise_profile(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = (v or "").strip().lower()
        # Refused rather than coerced, the same way max_impact and
        # auto_nmap are: a typo silently becoming the default is the
        # failure where the operator believes they turned the noise
        # down and did not.
        if v not in NOISE_PROFILES:
            raise ValueError(
                f"noise_profile must be one of {', '.join(NOISE_PROFILES)}")
        return v

    @field_validator("slack_verbosity")
    @classmethod
    def _slack_verbosity(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = (v or "").strip().lower()
        v = "validated_only" if v == "quality" else v      # retired level
        # "" is kept, not refused: it is the explicit "clear back to the
        # site default" the way an empty slack_token is. A typo is refused
        # rather than coerced -- an operator who meant `quality` and typed
        # `qualuty` must hear about it, not silently stay on `debug`.
        if v == "":
            return ""
        if v not in SLACK_VERBOSITY_LEVELS:
            raise ValueError(
                "slack_verbosity must be one of "
                f"{', '.join(SLACK_VERBOSITY_LEVELS)}")
        return v

    @field_validator("max_impact")
    @classmethod
    def _max_impact(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = (v or "").strip().lower()
        # Refused rather than coerced. The coercion that would feel
        # natural here is "unknown means strictest", and it is the
        # wrong one: an operator who typed `readonly` and got a
        # project that refuses every scan has no idea why, while an
        # operator who gets a 422 naming the three values does.
        if v not in IMPACT_CHOICES:
            raise ValueError(
                f"max_impact must be one of {', '.join(IMPACT_CHOICES)} — "
                f"{v!r} is not a technique ceiling this tool knows")
        return v

    @field_validator("auto_nmap")
    @classmethod
    def _nmap(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v = (v or "").strip().lower()
        # Refused rather than coerced to "off". A typo silently
        # becoming "do nothing" is the failure where the operator
        # believes scanning is on and it is not.
        if v not in NMAP_CHOICES:
            raise ValueError(
                f"auto_nmap must be one of {', '.join(NMAP_CHOICES)}")
        return v

    @field_validator("auto_nuclei")
    @classmethod
    def _nuclei(cls, v: str | None) -> str | None:
        """Same refusal again, and it matters most here.

        This policy sends CVE templates at a client's production
        systems. A typo becoming "off" means believing that happened
        when it did not; a typo becoming anything else would be worse.
        """
        if v is None:
            return None
        v = (v or "").strip().lower()
        if v not in NUCLEI_CHOICES:
            raise ValueError(
                f"auto_nuclei must be one of {', '.join(NUCLEI_CHOICES)}")
        return v

    @field_validator("auto_poc")
    @classmethod
    def _poc(cls, v: str | None) -> str | None:
        """Same refusal again, and it matters more here than anywhere.

        The value is a FLOOR, not a mode: `medium` means medium, high
        and critical. So a typo that fell through to a default would
        not merely do the wrong amount of work -- it would silently
        change which findings get a payload written for them and
        fired, and the operator would have no way to tell from the
        screen that the number they set is not the number in force.
        """
        if v is None:
            return None
        v = (v or "").strip().lower()
        if v not in POC_CHOICES:
            raise ValueError(
                f"auto_poc must be one of {', '.join(POC_CHOICES)} — the "
                f"value is the LOWEST severity to prove, so 'medium' "
                f"covers medium, high and critical")
        return v

    @field_validator("auto_web")
    @classmethod
    def _web(cls, v: str | None) -> str | None:
        """Same refusal as auto_nmap, for the same reason.

        A typo quietly becoming "off" is the failure where the
        operator believes the estate is being crawled and it is not.
        """
        if v is None:
            return None
        v = (v or "").strip().lower()
        if v not in WEB_CHOICES:
            raise ValueError(
                f"auto_web must be one of {', '.join(WEB_CHOICES)}")
        return v

    @field_validator("auto_jwt")
    @classmethod
    def _jwt(cls, v: str | None) -> str | None:
        """Same refusal, same reason."""
        if v is None:
            return None
        v = (v or "").strip().lower()
        if v not in JWT_CHOICES:
            raise ValueError(f"auto_jwt must be one of {', '.join(JWT_CHOICES)}")
        return v

    @field_validator("user_agent")
    @classmethod
    def _ua(cls, v: str | None) -> str | None:
        """Refuse anything that would not be one header line.

        This string is written into an HTTP header by several tools.
        A carriage return or newline in it ends the header early and
        begins another, which is request splitting -- the operator
        would be injecting headers into their own client's traffic,
        and against a proxy in the path it is worse than that.

        Other C0 controls are refused for the same family of reason:
        a NUL truncates the header in some C clients and not in
        others, so the request that goes out stops matching the
        request anyone reviewed.

        Blank is normalised to None, which means "the agent's own
        default". An empty User-Agent header is a distinct thing that
        some WAFs block, and nobody arrives at it by clearing a box.
        """
        if v is None:
            return None
        v = v.strip()
        if not v:
            return None
        bad = [c for c in v if ord(c) < 0x20 or ord(c) == 0x7F]
        if bad:
            raise ValueError(
                "user_agent must be a single header line: it cannot "
                "contain newlines or control characters")
        if len(v) > 200:
            raise ValueError("user_agent is limited to 200 characters")
        return v


class ProjectOut(ProjectBase):
    model_config = ConfigDict(from_attributes=True)
    id: int
    # What is standing. Reported so the toggles show the state the
    # server holds rather than whatever the browser last sent.
    auto_amass: bool = False
    auto_resolve_ips: bool = False
    auto_reverse_dns: bool = False
    auto_nmap: str = "off"
    nmap_aggressive: bool = True
    auto_nuclei: str = "off"
    # Both of these were accepted by ProjectUpdate and never declared
    # here, so the API took the write, stored it, and then never said
    # so again. `from_attributes` drops what it is not told about, and
    # the UI reads `auto_web ?? 'off'` -- which made choosing a mode
    # look like it reverted to Off a moment later, while the database
    # held the value the whole time.
    #
    # The unit tests did not catch it because they exercise `plan()`,
    # which is a pure function over a Snapshot and never crosses the
    # API. The round trip is what was untested, and is what is tested
    # now.
    auto_web: str = "off"
    auto_vhost: bool = False
    auto_httpx: bool = False
    auto_poc: str = "off"
    #: Everything on, at its most thorough. Resolved when the
    #: policies are read rather than copied into the fields above, so
    #: turning it off returns the project to whatever was set before.
    #: Deliberately does not imply the two lookups that send a
    #: client's domain to a third party.
    kitchen_sink: bool = False
    auto_params: bool = False
    auto_graphql: bool = False
    auto_shares: bool = False
    auto_xss: bool = False
    auto_jwt: str = "off"
    agentic_testing: bool = False
    agentic_auto_approve: bool = False
    auto_repo_scan: bool = False
    auto_source_checks: bool = False
    agentic_auto_edit: bool = False
    agentic_lead: bool = False
    llm_connection_id: int | None = None
    agent_max_jobs: int | None = None
    agent_token_limit: int | None = None
    agent_cost_limit: float | None = None
    url_wordlist: str | None = None
    user_agent: str | None = None
    #: Reported so the checkbox shows the state the server holds. When
    #: True the UI greys out the static User-Agent field and the server
    #: rotates instead; see models.Project.user_agent_random.
    user_agent_random: bool = False
    #: Operator bash run on each AWS Ghost's EC2 host at provision.
    #: Serialized back so the settings UI shows the stored value; it is
    #: not a secret (it is readable on the instance by design), but it
    #: is admin-gated to WRITE. None/empty means no hook.
    ghost_post_install: str | None = None
    #: The authorisation letter's other two sentences. See app/roe.py.
    #: NULL dates mean unbounded, which is what every project had
    #: before these existed -- not "starts now".
    engagement_starts_at: datetime | None = None
    engagement_ends_at: datetime | None = None
    #: read_only | state_changing | destructive. The most intrusive
    #: technique this engagement permits.
    max_impact: str = "destructive"
    #: See Project.validate_secrets.
    validate_secrets: bool = True
    #: See Project.auto_version_confirm.
    auto_version_confirm: bool = True
    auto_triage: bool = True
    #: quiet | balanced | aggressive. How hard this engagement's own
    #: fetchers may lean on a target host. See Project.noise_profile.
    noise_profile: str = "balanced"
    #: feat-06: the autonomous planner ceiling. 0 is OFF (propose only).
    #: See Project.autonomy_max_cycles and app/agent/planner.py.
    autonomy_max_cycles: int = 0
    #: feat-06 slice 2: whether a planner cycle may fire a real probe to
    #: conclude an open intent (vs only record intents). See
    #: Project.autonomy_fire_probes.
    autonomy_fire_probes: bool = False
    # The token itself is never returned — only whether an override exists.
    slack_token_set: bool = False
    # Whether a notification posted now would reach a channel: a token
    # resolves AND the channel has been seen in the workspace. A project
    # on the site-wide bot is active with no override of its own, so
    # this and `slack_token_set` answer genuinely different questions.
    slack_active: bool = False
    # present | missing | unknown | no_token. "unknown" is a real answer
    # and not a synonym for missing — it means Slack could not be asked,
    # and a rate limit must never render as "your channel is gone".
    slack_channel_state: str = "unknown"
    slack_channel_checked_at: datetime | None = None
    #: Why the last check produced no channel. None when it did.
    slack_channel_error: str | None = None
    slack_channel: str | None = None
    slack_delivery: str = "site"
    # None means "inherit the site default"; the resolved value is also given
    # so a caller does not have to fetch site settings to know what happens.
    slack_private: bool | None = None
    slack_private_effective: bool = True
    #: debug | default | validated_only, or None when the project inherits the
    #: site default (`slack.verbosity`). Raw, as stored: the resolved
    #: level is applied server-side by the slack.py filter.
    slack_verbosity: str | None = None

    @field_validator("slack_verbosity")
    @classmethod
    def _retired_level(cls, v: str | None) -> str | None:
        return "validated_only" if v == "quality" else v

    total_targets: int = 0
    total_services: int = 0
    total_vulns: int = 0
    total_pocs: int = 0
    created_at: datetime
    updated_at: datetime



def _as(v, want):
    """Decode a JSON text column into `want` (list or dict), or an empty one.

    Used wherever a column holds JSON. Never raises: a row with one corrupt
    JSON field should still render, minus that field.
    """
    empty = want()
    if v is None or v == "":
        return empty
    if isinstance(v, want):
        return v
    try:
        out = json.loads(v)
    except (TypeError, ValueError):
        return empty
    return out if isinstance(out, want) else empty


# -------------------------------------------------------------- targets
class _TargetFields(BaseModel):
    kind: Literal["host", "mobile", "cloud", "repo"] = Field(
        default="host",
        description="host: a machine at an address. mobile: an application, "
                    "named by its bundle/package id, with no IP of its own. "
                    "cloud: a managed resource — bucket, function, tenant, "
                    "account — named as the provider names it. repo: a source "
                    "code repository, named by its clone URL or org/slug.")
    provider: str | None = Field(
        default=None, max_length=32,
        description="Which cloud, for kind=cloud. aws, azure, gcp, oracle, "
                    "cloudflare, … Free text: the list does not end at three.")
    #: Every address this host answers at, IPv4 and IPv6 together.
    #:
    #: On the way IN this is the set: sending it replaces what the
    #: target has. On the way OUT it is every address on record, oldest
    #: observation first.
    ip_addresses: list[str] = Field(
        default_factory=list,
        description="IPv4/IPv6 literals. A host legitimately has several — "
                    "an A record, a AAAA record, and more behind a load "
                    "balancer. Anything that is not a literal is dropped "
                    "and named back.")
    #: The first address, for the places that can only print one: a
    #: report table cell, the REST summary, the grid column. Writable
    #: on the way in as a one-address convenience, where it means the
    #: same as a one-element `ip_addresses`.
    ip_address: str | None = Field(
        default=None, description="IPv4/IPv6 literal; anything else is "
                                  "coerced to null. The first of "
                                  "ip_addresses — see that field for the "
                                  "whole truth.")
    # Tri-state: None = not probed yet, which is a different claim from
    # False = probed and did not respond.
    alive: bool | None = Field(
        default=None, description="true responding, false no response, null not probed")
    hacked: bool = False
    os: str | None = None
    notes: str | None = None
    tags: str | None = None

    @field_validator("ip_address")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        return clean_ip(v)

    @field_validator("ip_addresses")
    @classmethod
    def _ips(cls, v: list[str]) -> list[str]:
        """Each entry cleaned on its own, duplicates collapsed.

        Deliberately not `[x for x in v if clean_ip(x)]` in one breath:
        `clean_ip` is what turns `' 203.0.113.9 '` and `'203.0.113.9'`
        into one value, and without the dedupe AFTER it the same address
        spelled two ways survives as two entries and then fails the
        unique constraint at write time instead of here.
        """
        out: list[str] = []
        for x in v or []:
            c = clean_ip(x if isinstance(x, str) else str(x))
            if c and c not in out:
                out.append(c)
        return out

    @model_validator(mode="after")
    def _kind_implies(self):
        """A mobile app has no IP, and saying so is not the same as
        leaving it blank.

        An empty `ip_addresses` on a host means "not resolved yet" — a
        gap in coverage. On an application it means there is nothing to
        resolve. Clearing it here keeps an address someone pasted by
        mistake from turning an app into a scannable host, and keeps
        liveness from ever being inferred for one.
        """
        # One address written the short way is a one-element set. Folded
        # together here rather than at four call sites, so a client that
        # only knows the old field and one that knows the new one cannot
        # disagree about what the target ends up with.
        if self.ip_address and self.ip_address not in self.ip_addresses:
            self.ip_addresses = [self.ip_address, *self.ip_addresses]
        if self.kind in ("mobile", "repo"):
            self.ip_address = None
            self.ip_addresses = []
            self.alive = None
        if self.kind not in ("cloud",):
            # A provider on a host or an app is meaningless and would
            # show up in filters as if it meant something.
            self.provider = None
        elif self.provider:
            self.provider = self.provider.strip().lower() or None
        return self


class TargetCreate(_TargetFields):
    host: str = Field(min_length=1, max_length=255)

    @model_validator(mode="after")
    def _check_host(self):
        """Validated against the rules for its kind.

        A host and a mobile bundle id are both hostname-shaped. A cloud
        resource often is not — `arn:aws:iam::123:role/admin` is a
        perfectly good identifier and fails every DNS rule — so
        refusing it would leave the engagement's cloud findings with
        nowhere to live. A repo is identified by its clone URL or
        org/slug, which contains slashes, so it uses the same broader
        validation as cloud resources.
        """
        try:
            if self.kind in ("cloud", "repo"):
                self.host = validate_cloud_id(self.host)
            else:
                self.host = validate_host(self.host)
        except InvalidHost as e:
            raise ValueError(str(e)) from e
        return self


class TargetIn(_TargetFields):
    """Bulk variant — host validated per row inside the handler."""
    host: str


TargetReachability = Literal["unknown", "reachable", "partial", "blocked"]


class _TargetWafFields(BaseModel):
    observed_waf: str | None = Field(
        default=None, max_length=255, description="Operator-entered WAF product or signature.")
    reachability: TargetReachability = Field(
        default="unknown", description="Whether observed requests reached the web application. "
        "Unknown means insufficient evidence; reachable means all observed requests reached it; "
        "partial means some reached it and some were blocked at the edge; "
        "blocked means all observed requests were blocked at the edge.")
    waf_notes: str | None = Field(default=None, description="Operator-entered WAF evidence notes.")


def _clean_text(value):
    """NUL out, trimmed, empty to None. A captured locator carries NUL
    characters and Postgres refuses them in a text column."""
    if isinstance(value, str):
        return value.replace("\x00", "").strip() or None
    return value


WafObservationSource = Literal["saved_capture", "configuration", "observation"]
#: How a record's provenance stands now, derived on every read and never
#: stored -- see `WafObservationOut.provenance`.
WafProvenance = Literal["capture", "capture_deleted", "recorded"]
#: Who captured the cited exchange, from a durable record of it -- never
#: from a username. See `app/wafattrib.py` and
#: `WafObservationOut.capture_provenance`.
WafCaptureProvenance = Literal["own", "other", "shared", "ambiguous",
                               "unattributed"]


class WafObservationIn(BaseModel):
    """One endpoint observation, as an operator writes it.

    Everything about WHAT was observed is theirs to state; everything about
    WHO and WHEN it was written is the server's. `recorded_by` is the
    authenticated caller and is not an input; `recorded_at` is the database's.
    `observed_at` is optional because a record written up on Friday about
    Tuesday must not claim to have been seen on Friday.
    """
    endpoint: str = Field(
        min_length=1, max_length=8192,
        description="What was looked at: a path, or `METHOD /path`. Two "
                    "records for the same endpoint that disagree are kept "
                    "as two records, not merged.")
    web_address_id: int | None = Field(
        default=None,
        description="An immutable saved exchange on this target. The record "
                    "holds a reference to it and no copy of the response.")
    product: str | None = Field(
        default=None, max_length=255,
        description="The product or signature the operator confirms, if any. "
                    "Null means not determined, which is not 'none'.")
    observed_result: TargetReachability | None = Field(
        default=None,
        description="What happened to the request, in the same four words as "
                    "the target's own reachability. Null means the record "
                    "does not say.")
    source: WafObservationSource = Field(
        default="observation",
        description="saved_capture: from an exchange in this installation. "
                    "configuration: read off the product's configuration. "
                    "observation: anything else somebody saw.")
    observed_at: datetime | None = Field(
        default=None, description="When it was observed, if known. Never "
                                  "defaulted to the time of writing.")
    note: str | None = Field(
        default=None, max_length=20000,
        description="Evidence notes. Never copied from a response body.")

    @model_validator(mode="after")
    def _validate(self):
        # Cleaned through the instance's dictionary rather than by
        # assignment, so this validator does not report every field as
        # sent -- see WafObservationEdit._clean for what that costs.
        for f in ("endpoint", "product", "note"):
            object.__setattr__(self, f, _clean_text(getattr(self, f)))
        if not self.endpoint:
            raise ValueError(
                "endpoint is empty once control characters are removed")
        if self.source == "saved_capture" and self.web_address_id is None:
            raise ValueError("source 'saved_capture' requires web_address_id")
        return self


class WafObservationEdit(BaseModel):
    """A correction to one record. Every field optional; `exclude_unset`
    decides what was sent, as `TargetUpdate` does.

    `target`, the owning project and the author do not move -- a correction
    that could be re-filed under another engagement is a different record,
    and `recorded_by` is who wrote it, not who last tidied it.

    What is NOT checked here: whether the record still has a saved capture
    after the patch. An edit that clears `web_address_id` while leaving
    `source` at `saved_capture` is refused by the route, which can see the
    stored row as well as the patch.
    """
    endpoint: str | None = Field(default=None, max_length=8192)
    web_address_id: int | None = None
    product: str | None = Field(default=None, max_length=255)
    observed_result: TargetReachability | None = None
    source: WafObservationSource | None = None
    observed_at: datetime | None = None
    note: str | None = Field(default=None, max_length=20000)

    @model_validator(mode="after")
    def _clean(self):
        # The set is taken FIRST, and that is the whole subtlety: assigning
        # a field adds it to `model_fields_set`, so a validator that cleans
        # all three reports all three as sent and `exclude_unset` -- which
        # is how the route decides what to patch -- sends `endpoint=None`
        # along with a `product` edit. Cleaning only the fields actually
        # present, and restoring the set afterwards, keeps "not sent" and
        # "sent as empty" apart.
        sent = set(self.model_fields_set)
        # `source` is NOT NULL in the database, and it has no "clear"
        # meaning: leaving it out already says "keep it". An explicit
        # `source: null` is therefore a mistake we refuse here as a 422,
        # rather than let the route `setattr(row, "source", None)` and
        # turn a NOT NULL violation into a 500. Same shape as an empty
        # `endpoint` -- cleaned below, refused by the route.
        if "source" in sent and self.source is None:
            raise ValueError(
                "source cannot be null; omit it to keep the current value")
        for f in ("endpoint", "product", "note"):
            if f in sent:
                object.__setattr__(self, f, _clean_text(getattr(self, f)))
        object.__setattr__(self, "__pydantic_fields_set__", sent)
        return self


class WafCaptureOut(BaseModel):
    """The cited exchange, as far as this project may see it.

    Deliberately a summary: the locator, the verb and the status. The
    capture's own body, headers and cookies are read through the packet
    view, which already decides who may see them -- copying any of it into
    this record would be a second, unscrubbed copy of a client's session.

    Only ever present when the capture is attributed to the READING project
    (`capture_provenance` is `own` or `shared`). An exchange captured by
    another engagement, by a tool on a shared target, or recorded with no
    origin at all is withheld whole and appears as `capture: null` plus
    `capture_withheld`.
    """
    id: int
    url: str
    method: str | None = None
    status_code: int | None = None


class WafObservationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    target_id: int
    #: The engagement that observed it. A record on a shared target is read
    #: only where its own project is the caller's.
    project_code: str
    endpoint: str
    product: str | None = None
    observed_result: TargetReachability | None = None
    source: WafObservationSource
    observed_at: datetime | None = None
    recorded_at: datetime
    recorded_by: str | None = None
    note: str | None = None
    web_address_id: int | None = None
    capture: WafCaptureOut | None = None
    #: capture -- the cited exchange is still on file. capture_deleted --
    #: the source was a saved capture and the exchange it named is gone, so
    #: what is left is somebody's record of it. recorded -- there was never
    #: an exchange; the record is what the operator wrote. Derived on every
    #: read rather than stored, for the same reason share state is.
    provenance: WafProvenance
    #: WHO captured the cited exchange, decided by a durable record and
    #: never by membership or a username -- both are unreliable when a
    #: person holds two engagements, when membership changes, or when a
    #: share is old. Null when nothing is cited.
    #:
    #:   own           a durable origin row names THIS project
    #:   shared        no durable origin, and only this project holds the
    #:                 target, so it cannot be anybody else's
    #:   other         a durable origin row names another project
    #:   ambiguous     shared target with no durable origin: unknowable,
    #:                 and withheld rather than guessed
    #:   unattributed  no recorded origin on a target this project does
    #:                 not hold
    #:
    #: Only `own` and `shared` carry a `capture`; see `capture_withheld`.
    capture_provenance: WafCaptureProvenance | None = None
    #: Why `capture` is null although the record cites an exchange, or null
    #: when it is shown. Never names another engagement. Read it as "this
    #: record's evidence could not be checked here", not "the capture does
    #: not exist".
    capture_withheld: str | None = None
    #: Read-only, TENTATIVE, and never saved. Present only for a capture
    #: this project may see: the suggestion is derived from the captured
    #: response, so it is withheld for exactly the same rows. A recognised
    #: bot-filter refusal (see app/blocked.py) whose product the record does
    #: not already name -- the record is the operator's, and this is the
    #: installation offering a second opinion it has not adopted.
    suggested_product: str | None = None
    suggestion: str | None = None


class TargetUpdate(_TargetWafFields):
    #: Sending either of these REPLACES the target's addresses. A PATCH
    #: that only wanted to append would have to say which of the four
    #: it meant to keep, and "set the address" meaning "and delete the
    #: other three" is at least unambiguous; the importers, which must
    #: never delete an address a different tool found, add rather than
    #: replace and do not come through here.
    ip_address: str | None = None
    ip_addresses: list[str] | None = None
    alive: bool | None = None
    hacked: bool | None = None
    os: str | None = None
    notes: str | None = None
    tags: str | None = None
    #: One of the sixteen keys in app/targetcolors.py; null or "" clears.
    color: str | None = None

    @field_validator("observed_waf", "waf_notes", mode="before")
    @classmethod
    def _clean_waf_text(cls, value):
        if isinstance(value, str):
            return value.replace("\x00", "").strip() or None
        return value

    @field_validator("color")
    @classmethod
    def _color(cls, v):
        from .targetcolors import clean
        return clean(v)


class TargetOut(_TargetFields, _TargetWafFields):
    model_config = ConfigDict(from_attributes=True)
    id: int
    host: str
    project_id: int
    project_code: str
    #: The operator's color tag (app/targetcolors.py), or null.
    color: str | None = None
    #: Every engagement this target belongs to, holder first, when it is
    #: SHARED -- empty for the ordinary one-project target. The same row
    #: and the same findings in each; see app/targetshare.py.
    shared_projects: list[str] = []
    # Populated by a scan import; absent on a hand-made target.
    os_accuracy: int | None = None
    mac_address: str | None = None
    mac_vendor: str | None = None
    hostnames: list[str] = []
    dns_record_types: list[str] = Field(
        default_factory=list,
        description="DNS record types observed for this name, e.g. "
                    "[\"a\", \"cname\"]. Empty when unknown.")
    extra: dict = {}

    # Read-only roll-ups of the geolocation held on each address; see
    # the properties on `Target`. Out only — geolocation is written by
    # looking an address up, never by a client asserting it.
    geo_country: str | None = Field(
        default=None, description="ISO code of the first located address, "
                                  "null if none has been located")
    geo_country_name: str | None = None
    geo_countries: list[str] = Field(
        default_factory=list,
        description="Every distinct country this target's addresses are "
                    "in. More than one is normal behind a CDN or anycast.")
    geo_pending: int = Field(
        default=0, description="Addresses never looked up. Non-zero with a "
                               "null country means not asked, which is not "
                               "the same as asked and not known.")

    # Whether this row's NAME is a cloud provider's own template
    # rather than something somebody chose. Derived, not stored: it
    # is a pure function of `host`, so a column would mean a
    # migration, a backfill and a second copy that goes stale the
    # day a provider adds a suffix. See app/cloudnames.py.
    #
    # This says nothing about whether the host matters. A
    # `*.bc.googleusercontent.com` with an open port is a finding and
    # the UI shows it as one; the PTR simply is not its name.

    @computed_field(  # type: ignore[prop-decorator]
        description="Provider naming template this host's name matches, "
                    "e.g. 'gcp-compute'. Null for a name somebody chose.")
    @property
    def cloud_family(self) -> str | None:
        return cloudnames.classify(self.host)[0]

    @computed_field(  # type: ignore[prop-decorator]
        description="Which cloud the name belongs to, when it is a "
                    "provider template.")
    def cloud_provider(self) -> str | None:
        return cloudnames.classify(self.host)[1]

    @computed_field(  # type: ignore[prop-decorator]
        description="True when the provider assigns this name per address, "
                    "so it carries no information about who is using it. "
                    "These are the rows worth condensing; a name chosen "
                    "inside a cloud is not.")
    def cloud_ephemeral(self) -> bool:
        return cloudnames.classify(self.host)[2]

    # Both are stored as JSON strings. A column that failed to parse must not
    # sink the whole row — the rest of the target is still worth returning —
    # so each falls back to its own empty value.
    @field_validator("hostnames", mode="before")
    @classmethod
    def _hostnames(cls, v):
        return _as(v, list)

    @field_validator("dns_record_types", mode="before")
    @classmethod
    def _dns_record_types(cls, v):
        return _as(v, list)

    @field_validator("extra", mode="before")
    @classmethod
    def _extra(cls, v):
        return _as(v, dict)
    total_vulns: int = 0
    total_criticals: int = 0
    total_highs: int = 0
    total_pocs: int = 0
    total_ports: int = 0
    #: Number of web addresses (URLs) recorded for this target.
    #: Non-zero means the target has been web-enumerated.
    web_count: int = 0
    #: Open services recognised as web servers, crawled or not.
    web_services: int = 0
    created_at: datetime
    updated_at: datetime


# -------------------------------------------------------------- services
class _ServiceFields(BaseModel):
    port: int = Field(ge=0, le=65535)
    protocol: str = "tcp"
    state: str = "open"
    name: str | None = None
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    notes: str | None = None
    # nmap -sV / NSE detail. All optional: a hand-entered service has none.
    extrainfo: str | None = None
    tunnel: str | None = None
    method: str | None = None
    confidence: int | None = None
    reason: str | None = None

    @field_validator("protocol")
    @classmethod
    def _proto(cls, v: str) -> str:
        return (v or "tcp").strip().lower()

    @field_validator("state")
    @classmethod
    def _state(cls, v: str) -> str:
        return (v or "open").strip().lower()


class ServiceCreate(_ServiceFields):
    host: str

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        return validate_host(v)


class ServiceIn(_ServiceFields):
    host: str


class ServiceRecord(BaseModel):
    """Software somebody fingerprinted by hand, for `PUT /api/services`.

    Not `ServiceCreate`: that is the shape of a scanner's row, with
    nmap's own match detail and no CPE. This is what an operator knows
    after reading a banner, a login page's build string or a SIP
    `Server:` header -- the product, its version, and how they know.

    `evidence` is what the service said about itself and lands in
    `banner`; `source` is how it was learned and lands in `notes`. The
    model keeps those two apart on purpose (see `Service.banner`).
    """
    host: str
    port: int = Field(ge=0, le=65535)
    protocol: str = "tcp"
    product: str = Field(min_length=1, max_length=255)
    version: str | None = Field(default=None, max_length=128)
    #: The service name, nmap-style: "sip-tls", "https", "ssh".
    name: str | None = Field(default=None, max_length=128)
    cpe: list[str] = []
    evidence: str | None = Field(default=None, max_length=8000)
    source: str | None = Field(default=None, max_length=2000)

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        return validate_host(v)

    @field_validator("protocol")
    @classmethod
    def _proto(cls, v: str) -> str:
        v = (v or "tcp").strip().lower()
        if v not in ("tcp", "udp", "sctp"):
            raise ValueError("protocol must be tcp, udp or sctp")
        return v

    @field_validator("cpe", mode="before")
    @classmethod
    def _cpe_in(cls, v):
        # One CPE as a bare string is the common case from a person.
        if v is None:
            return []
        if isinstance(v, str):
            v = [v]
        return v

    @field_validator("cpe")
    @classmethod
    def _cpe_clean(cls, v: list[str]) -> list[str]:
        out = []
        for c in v:
            c = (c or "").strip()
            if not c:
                continue
            if not c.startswith("cpe:"):
                raise ValueError(f"not a CPE: {c[:80]!r} (expected cpe:/... or cpe:2.3:...)")
            if len(c) > 512:
                raise ValueError("a CPE is longer than 512 characters")
            out.append(c)
        return list(dict.fromkeys(out))[:20]

    @field_validator("product", "version", "name", "evidence", "source")
    @classmethod
    def _text(cls, v: str | None) -> str | None:
        # A banner is attacker-supplied text, and Postgres refuses NUL.
        if v is None:
            return None
        v = v.replace("\x00", "").strip()
        return v or None



class ServiceUpdate(BaseModel):
    state: str | None = None
    name: str | None = None
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    #: An operator's note about the service.
    notes: str | None = None


class ServiceOut(_ServiceFields):
    model_config = ConfigDict(from_attributes=True)
    id: int
    target_id: int
    host: str
    project_code: str
    # Read-only: these are produced by a scan importer, which writes the
    # columns directly. Keeping them off the input model stops a JSON value
    # being handed to a TEXT column by anything that posts a service.
    cpe: list[str] = []
    scripts: dict[str, str] = {}

    @field_validator("cpe", mode="before")
    @classmethod
    def _cpe(cls, v):
        return _as(v, list)

    @field_validator("scripts", mode="before")
    @classmethod
    def _scripts(cls, v):
        return _as(v, dict)
    created_at: datetime
    updated_at: datetime


class ServiceRecordOut(BaseModel):
    #: "created" or "updated" -- whether (host, port, protocol) existed.
    action: Literal["created", "updated"]
    #: The fields that actually moved, as "field: old → new".
    changed: list[str] = []
    service: ServiceOut


# ----------------------------------------------------------------- vulns
class _VulnFields(BaseModel):
    title: str
    severity: str = "info"
    status: str = "open"
    #: What a person concluded, as opposed to `status`, which is what
    #: has been done. See models.Vuln.triage.
    triage: str = "needs_investigating"
    port: int | None = None
    protocol: str | None = None
    description: str | None = None
    remediation: str | None = None
    external_id: str | None = None
    #: Source location for code findings (SAST/SCA). NULL for network.
    file_path: str | None = None
    line_number: int | None = None

    @field_validator("severity")
    @classmethod
    def _sev(cls, v: str) -> str:
        return norm_sev(v)


def norm_cvss(v: str | None) -> str | None:
    """A CVSS 3.1 base vector in canonical order; blank is none."""
    return cvss.normalise(v) if v and v.strip() else None


class VulnCreate(_VulnFields):
    host: str
    #: The score is worked out from this; there is no field to send one.
    cvss_vector: str | None = None
    #: True when a model chose the vector: shown as a suggestion until a
    #: person saves it.
    cvss_suggested: bool = False
    #: Exchanges on the same host that show it (app/findingtraffic.py).
    evidence_web_ids: list[int] = Field(default=[], max_length=20)

    _vec = field_validator("cvss_vector")(norm_cvss)

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        return validate_host(v)


class VulnIn(_VulnFields):
    host: str
    cvss_vector: str | None = None
    #: As on `VulnCreate`: the model-facing bulk tools set it.
    cvss_suggested: bool = False

    _vec = field_validator("cvss_vector")(norm_cvss)


class VulnOut(_VulnFields):
    model_config = ConfigDict(from_attributes=True)
    id: int
    target_id: int
    host: str
    project_code: str
    created_at: datetime
    updated_at: datetime

    #: `scanner` or `operator` -- who decided `severity`. An operator's
    #: value is not moved by a re-import (#526). See models.Vuln.
    severity_source: str = "scanner"
    #: The tool's own last reading, shown beside an override. NULL when
    #: none has been recorded (hand-filed, or not re-imported since).
    scanner_severity: str | None = None
    #: Why a person set the severity, when they said.
    severity_reason: str | None = None
    #: Why a person reached the current `triage` verdict, who, and when
    #: (#533). NULL note with a `triage_by` means a verdict was recorded
    #: without a reason; all three NULL means none recorded since these
    #: existed (earlier ones are on the host's timeline). See
    #: `app.vulnquery.record_triage`.
    triage_note: str | None = None
    triage_by: str | None = None
    triage_at: datetime | None = None
    #: For a finding in a pulled repository (app/repos/): which one, the
    #: commit its line is in, the commit the verdict was given on, and the
    #: later commit whose code there is different ("check again").
    repository_id: int | None = None
    repo_commit: str | None = None
    #: Where a second reading of the code confirmed it. Not proof on a host.
    code_confirmed_commit: str | None = None
    triage_commit: str | None = None
    recheck_commit: str | None = None

    #: CVSS 3.1 base vector, the score worked out from it, and who chose
    #: it: `model` (a suggestion nobody has saved) or `person`.
    cvss_vector: str | None = None
    cvss_score: float | None = None
    cvss_source: str | None = None
    #: How it got published: `validated`, `could_not_validate`,
    #: `not_validated`, `published_override`, or null (entered by a
    #: person, or older than validation). See app/holding.py.
    validation_state: str | None = None
    validation_reason: str | None = None
    validation_evidence: str | None = None

    # ---- lifecycle. See app/lifecycle.py ----------------------------
    #: Which tool reported it. NULL for a finding somebody typed in,
    #: and for anything imported before this existed.
    scanner: str | None = None
    #: When a scan first reported it and when one last did. NOT
    #: `created_at`/`updated_at`, which move when somebody edits a
    #: severity or writes a remediation.
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    #: new | present | resolved | unconfirmed.
    #:
    #: Derived per request rather than stored, so a re-scan that finds
    #: a thing again revives it without anything having to clear a
    #: column first. `unconfirmed` is a real answer and not a hedge:
    #: it means nothing that reports this kind of finding has looked
    #: since it was last seen.
    lifecycle: str = "unconfirmed"
    #: The sentence behind that word. A `resolved` shown without one
    #: is a claim the reader has to take on trust, and it is the
    #: claim that most deserves not to be.
    lifecycle_why: str | None = None
    #: When a tool that reports this kind of finding last looked at
    #: this host. None means never.
    last_looked_at: datetime | None = None

    # ---- the proof, if there is one. See app/pocwork.py -------------
    #: Not Available | Available, Confirmed | Available, Not Confirmed.
    #:
    #: "Available" means a script exists; "Confirmed" means it ran
    #: here and worked. The middle state is the one that needed
    #: saying: a proof that wants a credential nobody has, or a
    #: person to click a link, is real work that cannot be run from
    #: here, and it is neither of the other two.
    poc_state: str = "Not Available"
    #: The sentence behind "Not Confirmed" -- never run, the host did
    #: not answer, it ran and matched nothing. Three different places
    #: to go, so the word alone is not enough.
    poc_detail: str | None = None
    #: The proof's row, for opening it. None when there is none.
    poc_id: int | None = None

    #: For a secret finding, whether its credential was checked live:
    #: valid | invalid | undetermined | skipped | pending | not_run.
    #: None when the finding carries no stored credential at all.
    #: See app/secretvalidate.py (issue #444).
    secret_validation: str | None = None


# ------------------------------------------------------------------ pocs
#: Every status a PoC row can hold. `not_reproduced` is written by
#: app/pocwork.py when a run exits 1 (ran, matched nothing); it was
#: missing here, so any PoC in that state made every listing that
#: serialised it -- the host detail, list_pocs -- answer 500.
PocStatus = Literal["confirmed", "unconfirmed", "not_reproduced"]


class _PocFields(BaseModel):
    title: str
    status: PocStatus = "unconfirmed"
    path: str | None = None
    exit_code: int | None = None
    notes: str | None = None


class PocCreate(_PocFields):
    host: str
    #: bash | python; left out, read from the shebang. `nuclei` is refused.
    #: A script is not run until a person approves its text -- see
    #: app/pocscript.py.
    language: Literal["nuclei", "python", "bash"] | None = None
    #: The proof itself. Optional: a proof can be recorded first and
    #: written later in the editor.
    template: str | None = Field(default=None, max_length=200_000)
    #: The finding this proof proves, when known. Optional -- a proof
    #: often predates the finding being filed. Validated on the server
    #: to be a finding ON THE SAME TARGET, so a proof for one
    #: engagement's finding can never be filed against another's asset.
    #: The findings "proven" rollup reads `pocs.vuln_id`, so setting it
    #: here is what makes the proof show against its finding.
    vuln_id: int | None = None

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        return validate_host(v)


class PocIn(_PocFields):
    host: str


class PocOut(_PocFields):
    model_config = ConfigDict(from_attributes=True)
    id: int
    #: The finding this proof proves, or null when it stands alone.
    vuln_id: int | None = None
    language: str = "bash"
    target_id: int
    host: str
    project_code: str
    created_at: datetime
    updated_at: datetime


# ------------------------------------------------------------------ bulk
class BulkPayload(BaseModel):
    """Upsert any mix of entities into ONE project, in one transaction.

    Upsert keys (all scoped to the project):
        targets   host
        services  (host, port, protocol)
        vulns     external_id when supplied, else (host, title)
        pocs      (host, title)

    Re-running an unchanged payload creates nothing. Rows whose host is not a
    valid host -- wildcards like `*.acme.example`, regex fragments, anything with
    whitespace -- are skipped and named in `errors`, rather than failing the
    batch.
    """
    project: str = Field(description="Project code, e.g. FALCON-1")
    create_project: bool = Field(
        default=True, description="Create the project if the code is unknown")
    project_name: str | None = Field(
        default=None, description="Name to use if the project is created")
    targets: list[TargetIn] = []
    services: list[ServiceIn] = []
    vulns: list[VulnIn] = []
    pocs: list[PocIn] = []
    autocreate_targets: bool = Field(
        default=True,
        description="Create a bare target for a host referenced only by a child row")

    @field_validator("project")
    @classmethod
    def _proj(cls, v: str) -> str:
        return v.strip().upper().replace(" ", "-")


class BulkResult(BaseModel):
    project: str
    created: dict[str, int]
    updated: dict[str, int]
    skipped: dict[str, int]
    errors: list[str]
    #: What was done differently from what the rows alone suggest: an address
    #: another target holds, a provider's own name left out.
    notes: list[str] = []
    elapsed_ms: int


class Stats(BaseModel):
    projects: int
    targets: int
    hacked: int
    services: int
    open_ports: int
    vulns: int
    by_severity: dict[str, int]
    pocs: int


# ------------------------------------------------------------------ auth
class GroupOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    description: str | None = None


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    email: str | None = None
    full_name: str | None = None
    avatar_url: str | None = None
    #: Offered as the default when joining an engagement that uses Slack.
    slack_handle: str | None = None
    # Derived from membership of the site-admins group, not stored per user.
    is_site_admin: bool
    is_active: bool
    # Which sign-in methods actually work for this account.
    has_password: bool = False
    has_google: bool = False
    #: NULL until the account signs in for the first time. The Invite
    #: button is an onboarding link, so it is offered only while this
    #: is unset -- see `User.last_login_at`.
    last_login_at: datetime | None = None
    groups: list[GroupOut] = []
    created_at: datetime


class UserCreate(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=8, description="minimum 8 characters")
    email: str | None = None
    full_name: str | None = None

    @field_validator("username")
    @classmethod
    def _u(cls, v: str) -> str:
        v = v.strip().lower()
        if not v.replace("-", "").replace("_", "").replace(".", "").isalnum():
            raise ValueError("username may contain only letters, digits, . _ -")
        return v


class UserUpdate(BaseModel):
    email: str | None = None
    full_name: str | None = None
    #: Renaming an account. Same alphabet as UserCreate; the endpoint
    #: checks it against the other accounts before applying it.
    username: str | None = Field(default=None, min_length=1, max_length=64)
    password: str | None = Field(default=None, min_length=8)
    is_active: bool | None = None


class GroupCreate(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    description: str | None = None


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class MeResponse(BaseModel):
    user: UserOut
    # project code -> effective role, so the UI can hide what it cannot use.
    projects: dict[str, str]


class AclGrant(BaseModel):
    role: str
    username: str | None = None
    group: str | None = None

    @field_validator("role")
    @classmethod
    def _r(cls, v: str) -> str:
        v = (v or "").strip().lower()
        if v not in ("readonly", "user", "admin"):
            raise ValueError("role must be readonly, user or admin")
        return v


class AclOut(BaseModel):
    id: int
    project_code: str
    role: str
    username: str | None = None
    group: str | None = None


class ApiKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    prefix: str
    revoked: bool
    #: Tools called with it skip Require Approval.
    bypass_approvals: bool = False
    last_used_at: datetime | None = None
    created_at: datetime


class ApiKeyCreated(ApiKeyOut):
    # Returned exactly once, at creation. Never retrievable afterwards.
    key: str


# ------------------------------------------------------------ web addresses
class WebAddressOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    target_id: int
    service_id: int | None = None
    host: str = ""
    project_code: str = ""
    url: str
    scheme: str = "http"
    port: int | None = None
    path: str = "/"
    method: str = ""
    status_code: int | None = None
    title: str | None = None
    content_type: str | None = None
    content_length: int | None = None
    webserver: str | None = None
    tech: list[str] = []
    sources: str | None = None
    crawled: bool = False
    #: Whether this response showed a login form — drives the "Login
    #: Forms" view and lets a row carry a badge.
    has_login: bool = False
    notes: str | None = None
    created_at: datetime
    updated_at: datetime

    @field_validator("tech", mode="before")
    @classmethod
    def _tech(cls, v):
        return _as(v, list)


class WebShot(BaseModel):
    """What is known about a stored screenshot, minus the image.

    `captured_at` is here because a picture is only as good as its
    date: a page photographed three weeks ago may have been rebuilt
    twice since, and a viewer that shows the image without saying
    when it was taken invites it to be read as current.
    """
    id: int
    url: str
    #: Where the browser ended up, when that differs from `url`.
    final_url: str | None = None
    status_code: int | None = None
    title: str | None = None
    width: int | None = None
    height: int | None = None
    bytes: int = 0
    sha256: str | None = None
    captured_at: str | None = None
    sources: str | None = None


class WebPacket(BaseModel):
    """One exchange, fetched on demand.

    Deliberately not part of WebAddressOut: a 5,000-row listing carrying
    every request and response would be hundreds of megabytes, and these
    are only ever wanted one at a time.
    """
    id: int
    url: str
    method: str | None = None
    status_code: int | None = None
    host: str = ""
    request: str | None = None
    response: str | None = None
    truncated: bool = False
    sources: str | None = None
    notes: str | None = None
    #: What a probe measured about this exchange -- see
    #: `WebAddress.extra`. Here and not on WebAddressOut, for the same
    #: reason the exchange is.
    extra: dict = {}
    #: The picture of this URL, when a ghost has taken one. Metadata
    #: only -- the image itself is a separate request, for the same
    #: reason the exchange is: nobody wants a megabyte of PNG inside
    #: a JSON document they opened to read a status code.
    screenshot: WebShot | None = None

    @field_validator("extra", mode="before")
    @classmethod
    def _extra(cls, v):
        return _as(v, dict)


class WebAddressCreate(BaseModel):
    target_id: int
    url: str = Field(min_length=1, max_length=2048)
    method: str = ""
    status_code: int | None = None
    title: str | None = None
    notes: str | None = None
    crawled: bool = False


class WebAddressUpdate(BaseModel):
    status_code: int | None = None
    title: str | None = None
    notes: str | None = None
    crawled: bool | None = None


# ------------------------------------------------------- domain discovery
class DomainCandidateOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    root_domain: str
    source: str
    score: int
    reason: str | None = None
    state: str
    times_seen: int
    created_at: datetime


class AgentOverride(BaseModel):
    """Per-project agent credentials. Blank means 'leave unchanged', the
    same write-only rule the Slack token and SMTP password follow."""
    agent_provider: str | None = None
    agent_anthropic_token: str | None = None
    agent_openai_token: str | None = None
    agent_model: str | None = None
    #: For provider='local': the server URL (e.g. http://llm.example:8000/v1).
    agent_local_base_url: str | None = None
    #: For provider='local': optional bearer token for the local server.
    agent_local_token: str | None = None

    @field_validator("agent_provider")
    @classmethod
    def _prov(cls, v):
        if v in (None, ""):
            return None
        if v not in ("anthropic", "openai", "local"):
            raise ValueError("provider must be 'anthropic', 'openai' or 'local'")
        return v


class PromoteRequest(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=2000)


# -------------------------------------------------------------- LLM profiles
class LlmProfileIn(BaseModel):
    """One LLM configuration in a project's failover chain."""
    name: str = Field(min_length=1, max_length=128)
    provider: str
    model: str = Field(min_length=1, max_length=128)
    #: NULL inherits the project's default token for this provider.
    token: str | None = None
    #: For provider='local': the server URL.
    base_url: str | None = None

    @field_validator("provider")
    @classmethod
    def _prov(cls, v):
        if v not in ("anthropic", "openai", "local"):
            raise ValueError("provider must be 'anthropic', 'openai' or 'local'")
        return v


class LlmProfileOut(BaseModel):
    """One LLM profile, as returned by the API. Tokens are never returned."""
    model_config = ConfigDict(from_attributes=True)
    id: int
    priority: int
    name: str
    provider: str
    model: str
    token_set: bool
    base_url: str | None


class LlmProfilesSet(BaseModel):
    """Replace the project's entire failover chain."""
    profiles: list[LlmProfileIn] = Field(min_length=0, max_length=10)


# -------------------------------------------------------------- implants
class ImplantOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    target_id: int
    host: str = ""
    project_code: str = ""
    framework: str
    implant_id: str
    listener: str | None = None
    user: str | None = None
    domain: str | None = None
    process: str | None = None
    pid: int | None = None
    arch: str | None = None
    integrity: str | None = None
    internal_ip: str | None = None
    external_ip: str | None = None
    os: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    active: bool | None = None
    note: str | None = None
    extra: dict = {}
    created_at: datetime
    updated_at: datetime

    @field_validator("extra", mode="before")
    @classmethod
    def _extra_json(cls, v):
        return _as(v, dict)


# -------------------------------------------------------------- timeline
class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    target_id: int
    at: datetime
    kind: str
    summary: str
    detail: str | None = None
    actor: str | None = None
    source: str | None = None


class EventCreate(BaseModel):
    kind: str = "note"
    summary: str = Field(min_length=1, max_length=2000)
    detail: str | None = None
    source: str | None = None


class TargetOriginOut(BaseModel):
    """One place a target was discovered in.

    **An empty list is "not recorded", never "found nowhere".** Only
    the code that discovers a target can say where it came from, and
    only the asset sweep does so today: a target typed in by hand,
    loaded from a scan import or created before provenance was kept
    has no row here and nothing in the system knows its origin. The
    UI is required to say that rather than render a blank as an
    absence of sources.
    """
    model_config = ConfigDict(from_attributes=True)
    id: int
    target_id: int
    #: How it was found. "asset" — named in the code of a web asset.
    source: str
    #: The asset the identifier was read out of. Snapshotted at
    #: discovery, so it survives the asset being re-fetched or deleted.
    asset_url: str | None = None
    #: Which recovered file inside that asset. `src/config.ts` out of
    #: a source map says far more than "somewhere in app.min.js".
    file_path: str | None = None
    #: The page that asset was first seen on.
    page_url: str | None = None
    #: Every page known to load that asset, newest query wins — this
    #: is read live from `web_asset_refs` rather than stored, because
    #: a page added to the crawl later genuinely adds a site this came
    #: from. Capped; `pages_total` is the full count.
    pages: list[str] = []
    pages_total: int = 0
    created_at: datetime

    @computed_field(  # type: ignore[prop-decorator]
        description="Hostname of the page this was found on, for a "
                    "one-value cell. Null when no page is known, which "
                    "is not the same as no page existing.")
    @property
    def site(self) -> str | None:
        from urllib.parse import urlsplit
        for u in (self.page_url, *self.pages, self.asset_url):
            if not u:
                continue
            try:
                h = urlsplit(u).hostname
            except ValueError:
                continue
            if h:
                return h.lower()
        return None


class TargetDetail(BaseModel):
    """Everything about one target, in a single round trip.

    The host modal needs target + services + vulns + PoCs together; four
    separate fetches would mean four loading states and a visibly staggered
    render. The MCP get_target tool composes the same shape.
    """
    target: TargetOut
    services: list[ServiceOut]
    vulns: list[VulnOut]
    pocs: list[PocOut]
    intel: dict = {}
    implants: list[ImplantOut] = []
    #: Where this target came from, when anything recorded it. Empty
    #: means nothing did — see `TargetOriginOut`.
    origins: list[TargetOriginOut] = []
    #: Credentials on file for this target: the ones assigned to it by
    #: hand and the ones whose recorded host is one of its names. These
    #: are what a queued web task will carry — see `app/credauth.py`.
    credentials: list[CredentialOut] = []


class TargetAssignCreds(BaseModel):
    """The full set of credential ids assigned to a target.

    Replaces rather than appends: the caller sends everything the target
    should have, which makes "remove one" the same call as "add one" and
    leaves no partial state if the list is edited twice in quick succession.
    """
    credential_ids: list[int] = []


# --------------------------------------------------------------- explore
class NameCount(BaseModel):
    name: str
    count: int


class ExploreHost(BaseModel):
    host: str
    project_code: str
    port: int
    protocol: str
    state: str
    name: str | None = None
    banner: str | None = None
    vulns: int = 0
    criticals: int = 0


class ExploreOut(BaseModel):
    """Aggregate picture of one port, or one service name, across the estate."""
    dimension: str
    value: str
    protocol: str | None = None
    total_services: int
    total_hosts: int
    by_state: dict[str, int]
    service_names: list[NameCount]
    ports: list[NameCount]
    products: list[NameCount]
    banners: list[NameCount]
    vulns_total: int
    vulns_by_severity: dict[str, int]
    hosts: list[ExploreHost]
    truncated: bool = False


# ------------------------------------------------------ exploration graph
#: Legacy wire names: `clean` means a logbook success/failure or a scanner
#: sweep, never that a target is safe; `unscanned` means limited evidence.
#: Planning and dispatch facts alone are not evidence of testing.
COVERAGE_STATES = ("untouched", "planned", "unscanned", "clean", "findings")


class CoverageRow(BaseModel):
    """One in-scope target, rolled up from recorded evidence and plans.

    A computed row, hand-listed like `ExploreHost` -- these are
    aggregates over anchors/nodes, not the columns of any one table, so
    there is nothing to derive from a model here.
    """
    host: str
    #: COVERAGE_STATES.
    state: str
    intents: int = 0
    facts: int = 0
    #: Actual target findings, including scanner imports, regardless of triage.
    findings: int = 0
    #: Canonical logbook entries in this project; their lineage mirrors are not counted.
    attempts: int = 0
    #: Sum of reported minutes only; NULL when no attempt reports time.
    hands_on_minutes: int | None = None
    timed_attempts: int = 0
    #: Nonblank live Target Intel files, not revisions or virtual starter files.
    intel_files: int = 0
    #: Stored HTTP exchanges with a request or response, not actual network volume.
    http_captures: int = 0
    open_services: int = 0
    known_urls: int = 0
    outcomes: dict[str, int] = Field(default_factory=dict)
    techniques: list[str] = Field(default_factory=list)
    sweep_scanners: list[str] = Field(default_factory=list)
    #: Distinct ports in the union of actual scan ranges per protocol.
    tcp_ports: int = 0
    udp_ports: int = 0
    last_attempt_at: datetime | None = None
    last_sweep_at: datetime | None = None
    last_scan_at: datetime | None = None
    last_test_at: datetime | None = None
    #: When the most recent fact was recorded here, ISO-8601, or null.
    last_fact_at: str | None = None


class CoverageOut(BaseModel):
    """The coverage ledger for one project: the in-scope denominator and
    a per-host rollup. Computed, never stored."""
    total_in_scope: int
    tested: int
    untested: int
    with_attempts: int = 0
    open_services: int = 0
    known_urls: int = 0
    rows: list[CoverageRow]
    truncated: bool = False


# ------------------------------------------------------- exploration graph
class NodeOut(BaseModel):
    """One exploration node, straight off the model -- the lineage view's
    vertices. Derived from `ExplorationNode`, not hand-listed."""
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    session_id: int | None = None
    node_type: str
    title: str
    detail: str | None = None
    outcome: str | None = None
    source: str
    actor: str | None = None
    logbook_id: int | None = None
    vuln_id: int | None = None
    task_id: int | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None


class EdgeOut(BaseModel):
    """One typed link, off `ExplorationEdge`. The lineage view's edges."""
    model_config = ConfigDict(from_attributes=True)
    id: int
    src_id: int
    dst_id: int
    edge_type: str


class AnchorOut(BaseModel):
    """Which asset a node touched. `host` is resolved in the router, so
    this one is hand-listed -- it is a join, not a table row."""
    id: int
    node_id: int
    target_id: int
    host: str | None = None
    service_id: int | None = None
    web_id: int | None = None
    endpoint: str | None = None


class LineageOut(BaseModel):
    """The graph for one host or one run: nodes, their typed edges, and
    the assets they anchor to. The lean graph view reads this."""
    nodes: list[NodeOut]
    edges: list[EdgeOut]
    anchors: list[AnchorOut]
    truncated: bool = False


class FrontierIntent(BaseModel):
    """An open direction: an intent with nothing concluded under it yet."""
    node_id: int
    title: str
    session_id: int | None = None
    #: The anchored host, when the intent names one.
    host: str | None = None
    #: The anchored host's target id, when the intent names one -- so the
    #: planner can anchor a dispatched-probe fact to it (feat-06 s2).
    target_id: int | None = None
    #: The goal that spawned it, when one did.
    goal_title: str | None = None
    created_at: str | None = None
    #: Staleness, so the planner can prefer the oldest unfinished intent.
    age_hours: float = 0.0


class FrontierAsset(BaseModel):
    """An in-scope host with no fact or finding anchored to it yet."""
    host: str
    target_id: int
    #: Intents already pointed at it (0 = genuinely dark).
    intents: int = 0
    #: A pre-feature port scan or finding sweep touched it.
    scanned: bool = False
    #: "never explored" (dark) or "scanned, not probed".
    reason: str = "never explored"


class FrontierFact(BaseModel):
    """A host whose only attempts were inconclusive -- attempted, never
    concluded, so it is worth another look."""
    host: str
    target_id: int
    inconclusive_facts: int = 0
    last_fact_at: str | None = None


class FrontierOut(BaseModel):
    """What is unexplored or worth doing next, for a project -- the stable
    read contract a future planner pops its frontier from. Three ranked
    lists, each already ordered weakest-explored first; `counts` gives the
    totals before the per-list `limit`, and `truncated` says a list was
    cut."""
    project: str
    generated_at: str
    open_intents: list[FrontierIntent]
    untested_assets: list[FrontierAsset]
    stale_facts: list[FrontierFact]
    counts: dict[str, int]
    truncated: bool = False


# ------------------------------------------------- the autonomous planner
class PlanStep(BaseModel):
    """One ranked move in a proposed plan, worst-explored first.

    `kind` is what the move would do -- `probe_asset` (turn a dark host
    into a recorded intent to probe), `recheck_fact` (a host whose only
    attempts were inconclusive, worth another look) or `advance_intent`
    (an intent already open, which needs a real-world action to conclude
    and so is proposed but not auto-run in this slice). `actionable` says
    whether a bounded cycle can execute it on its own now; `recorded_id`
    is the intent node this step wrote, when proposing recorded it."""
    kind: str
    subject: str
    host: str | None = None
    target_id: int | None = None
    #: For advance_intent: the open intent this move is about.
    intent_node_id: int | None = None
    rationale: str
    actionable: bool
    #: Which frontier list the move came from.
    source: str
    #: Set when proposing recorded this step as an intent node.
    recorded_id: int | None = None


class PlanOut(BaseModel):
    """A ranked plan over the frontier, with the readiness it was built
    against. `blocked` names the missing half when the planner cannot act
    -- `no_model`, `no_budget` or `no_frontier` -- so a planner that
    cannot proceed says which, rather than looping silently. `goal_id` is
    the goal node the proposal recorded the steps under, when writes let
    it; `recorded` counts the steps turned into intent nodes."""
    project: str
    generated_at: str
    #: autonomy_max_cycles: 0 is OFF, propose-only.
    autonomy_max_cycles: int
    model_configured: bool
    budget_ok: bool
    #: True when at least one actionable move exists.
    has_frontier: bool
    #: None when ready; otherwise no_model | no_budget | no_frontier.
    blocked: str | None = None
    note: str = ""
    steps: list[PlanStep]
    goal_id: int | None = None
    recorded: int = 0
    counts: dict[str, int] = {}
    #: feat-06 slice 2: whether this project may fire real probes. When
    #: False, `advance_intent` moves are proposed but never actionable.
    fire_probes: bool = False


class CycleOut(BaseModel):
    """The result of one bounded planner cycle (the `step` endpoint).

    `executed` says whether a move actually ran; when it did not,
    `blocked` names why -- `autonomy_off`, `no_model`, `no_budget`,
    `no_frontier`, `gate` (an approval rule denied or held the action,
    which is honored, never worked around), and for a fired probe (feat-06
    s2) `roe` (window closed or technique ceiling too low) or `dispatch`
    (the probe could not be queued). `step` is the move that was
    chosen; `frontier_before`/`frontier_after` are the per-list counts
    around the cycle, so the one subject the cycle advanced is visible."""
    project: str
    generated_at: str
    executed: bool
    blocked: str | None = None
    note: str = ""
    step: PlanStep | None = None
    recorded_id: int | None = None
    #: The gate's sentence when `blocked` is `gate`.
    gate_reason: str | None = None
    #: feat-06 slice 2: the ghost task a fired cycle queued, when it advanced
    #: an intent by dispatching a real probe (None for a record-only cycle).
    task_id: int | None = None
    #: The probe kind queued, when `task_id` is set (e.g. "portscan").
    probe_kind: str | None = None
    frontier_before: dict[str, int] = {}
    frontier_after: dict[str, int] = {}
    #: The planner ceiling and how much of it this call used (1, or 0 when
    #: it could not act). The loop that spends the rest is a follow-up.
    autonomy_max_cycles: int = 0
    cycles_run: int = 0


# --------------------------------------------------------------- actions
class ActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    kind: str
    service_id: int
    status: str
    result: str | None = None
    error: str | None = None
    created_at: datetime
    finished_at: datetime | None = None
    #: In a listing.
    host: str | None = None
    port: int | None = None
    project_code: str | None = None


class ActionRequest(BaseModel):
    kind: str = Field(description="currently: grab_banner")


class ProfileUpdate(BaseModel):
    """Self-service edits. Deliberately excludes is_active and group
    membership: those are administrative, and a user editing their own
    authorisation is the whole problem."""
    full_name: str | None = None
    email: str | None = None
    #: The account's name. Same alphabet as UserCreate; the endpoint
    #: checks it against the other accounts before applying it.
    username: str | None = Field(default=None, min_length=1, max_length=64)
    #: The handle to offer when an engagement with Slack asks. Stored
    #: without the @, so the two spellings do not become two people.
    slack_handle: str | None = Field(default=None, max_length=128)
    new_password: str | None = Field(default=None, min_length=8)
    current_password: str | None = Field(
        default=None, description="required when changing an existing password")


class GoogleStatus(BaseModel):
    enabled: bool
    reason: str | None = None


# ----------------------------------------------------------- credentials
class CredentialBase(BaseModel):
    host: str | None = None
    service: str | None = None
    port: int | None = Field(default=None, ge=0, le=65535)
    username: str | None = None
    kind: str = "password"
    source: str | None = None
    validated: str = "none"
    notes: str | None = None

    @field_validator("kind")
    @classmethod
    def _k(cls, v: str) -> str:
        v = (v or "password").strip().lower()
        if v not in ("password", "hash", "key", "token", "cookie", "other"):
            raise ValueError("kind must be password, hash, key, token, cookie or other")
        return v

    @field_validator("validated")
    @classmethod
    def _v(cls, v: str) -> str:
        v = (v or "none").strip().lower()
        if v not in ("none", "works", "failed"):
            raise ValueError("validated must be none, works or failed")
        return v


class CredentialCreate(CredentialBase):
    secret: str | None = None


class CredentialUpdate(BaseModel):
    host: str | None = None
    service: str | None = None
    port: int | None = None
    username: str | None = None
    secret: str | None = None
    kind: str | None = None
    source: str | None = None
    validated: str | None = None
    notes: str | None = None


class CredentialOut(CredentialBase):
    model_config = ConfigDict(from_attributes=True)
    id: int
    project_id: int
    project_code: str
    # Withheld from readonly callers; `secret_set` still tells them one exists.
    secret: str | None = None
    secret_set: bool = False
    created_at: datetime
    updated_at: datetime


# ------------------------------------------------------- bulk edit/delete
class DeletedOut(BaseModel):
    """What became of a deleted target, finding or report."""
    #: Its id in the trash, to undo with. Empty when it is gone for good.
    trash_ids: list[int] = []
    retention_days: int = 0
    permanent: bool = False
    #: A big target is still being moved, and is listed until that is done.
    moving: bool = False
    restorable_until: datetime | None = None
    #: Another project has the target too: it was only taken out of this one.
    kept_elsewhere: bool = False


class BulkIds(BaseModel):
    """Operate on many rows by id. `kind` names the table."""
    kind: Literal["targets", "services", "vulns", "pocs", "credentials"]
    ids: list[int] = Field(min_length=1, max_length=10000)
    #: Kept with a deleted target or finding in the trash.
    reason: str | None = Field(None, max_length=1000)


class BulkPatch(BulkIds):
    """The same change to many rows, named by `ids` or chosen by `where`."""
    kind: Literal["targets", "services", "vulns", "pocs", "credentials",
                  "web", "logbook", "scope"]
    ids: list[int] | None = Field(None, min_length=1, max_length=10000)
    # Only keys present are written, so a bulk edit that sets one field does
    # not blank the others.
    fields: dict[str, object] = Field(min_length=1)
    #: Keep to one project: a row outside it is reported missing. Required
    #: with `where`.
    project: str | None = None
    #: Conditions, as in `RecordFilter` (app/bulkrecords.py).
    where: dict[str, object] | None = None
    #: Work out what would happen and change nothing.
    dry_run: bool = False
    #: How many rows `where` matches, as `dry_run` said. Required above 10.
    confirm_count: int | None = Field(None, ge=0)
    #: Refuse a `where` that matches more than this.
    max_rows: int = Field(5000, ge=1, le=5000)
    #: id -> the `updated_at` the caller last read. A row that changed since
    #: is left alone and reported as a conflict.
    expected: dict[int, datetime] | None = None


class BulkItem(BaseModel):
    id: int
    #: changed | unchanged | missing | refused | conflict. In a dry run, what
    #: it would be.
    result: str
    error: str | None = None


class BulkSample(BaseModel):
    id: int
    label: str


class BulkOpResult(BaseModel):
    kind: str
    requested: int
    changed: int
    skipped: int
    errors: list[str]
    #: A delete's items in the trash, and whether any of it is gone for good.
    trash_ids: list[int] = []
    permanent: bool = False


# ------------------------------------------------- project scope/contacts
class ScopeEntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    kind: str
    value: str
    included: bool
    #: True on an `fqdn` whose zone comes with it. Always false on the
    #: other kinds — see models.ProjectScope.include_subdomains.
    include_subdomains: bool = False
    #: Operator-declared, never looked up. See models.ProjectScope.country.
    country: str | None = None
    notes: str | None = None


class ContactIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    email: str | None = None
    phone: str | None = None
    title: str | None = None
    primary_contact: bool = False
    notes: str | None = None


class ContactPatch(BaseModel):
    """Only the keys sent are changed."""
    name: str | None = Field(default=None, min_length=1, max_length=255)
    email: str | None = Field(default=None, max_length=255)
    phone: str | None = Field(default=None, max_length=64)
    title: str | None = Field(default=None, max_length=255)
    primary_contact: bool | None = None
    notes: str | None = None


class ContactOut(ContactIn):
    model_config = ConfigDict(from_attributes=True)
    id: int


class MemberIn(BaseModel):
    """A team member and their role on the project.

    'viewer' is accepted as a friendlier spelling of the stored `readonly`
    role — the UI says Viewer, the database has always said readonly, and
    renaming the stored value would invalidate every existing ACL row.
    """
    username: str
    role: str = "readonly"

    @field_validator("role")
    @classmethod
    def _r(cls, v: str) -> str:
        v = (v or "readonly").strip().lower()
        v = {"viewer": "readonly", "read-only": "readonly"}.get(v, v)
        if v not in ("readonly", "user", "admin"):
            raise ValueError("role must be admin, user or viewer")
        return v


class ProjectCreateFull(ProjectCreate):
    """Everything the new-project modal collects, in one transaction."""
    # Free text, one entry per line. Kinds are derived, not supplied.
    scope: list[str] = []
    #: Whether the names in `scope` bring their subdomains. Named for
    #: the list it applies to, because this model also carries contacts
    #: and members and a bare `include_subdomains` would not say which.
    #: The paste-time twin of ScopeAdd.include_subdomains in
    #: routers/projects.py — the two entry points have to agree, or the
    #: option exists on one of them and the other quietly refuses the
    #: apex. Dropped on every kind but `fqdn`; see scope.classify().
    scope_include_subdomains: bool = False
    contacts: list[ContactIn] = []
    members: list[MemberIn] = []
    slack_token: str | None = Field(
        default=None, description="Per-project override; write-only, never returned")
    slack_channel: str | None = Field(
        default=None, description="Defaults to the site prefix plus the codename")
    slack_delivery: str = Field(
        default="site",
        description="site | override | both. 'both' posts to the site workspace "
                    "AND the override. Needs a token for anything but 'site'.")
    slack_private: bool | None = Field(
        default=None, description="None inherits the site default")
    #: Seed this engagement from a saved template: its id or slug.
    #: Applied as DEFAULTS that the explicit fields above override, so a
    #: create with no template is byte-for-byte what it was. See
    #: models.ProjectTemplate and routers/projects.create_project.
    template: str | None = Field(
        default=None,
        description="A ProjectTemplate id or slug to seed defaults from.")

    @field_validator("slack_delivery")
    @classmethod
    def _delivery(cls, v: str) -> str:
        v = (v or "site").strip().lower()
        if v not in ("site", "override", "both"):
            raise ValueError("slack_delivery must be site, override or both")
        return v


class CategoryIn(BaseModel):
    """A new engagement category. The slug is derived from the name."""
    name: str = Field(min_length=1, max_length=80)
    #: A palette key or #hex for the UI chip. Stored as given.
    color: str | None = Field(default=None, max_length=16)
    description: str | None = None


class CategoryUpdate(BaseModel):
    #: Renaming re-derives the slug. None leaves a field alone; "" on
    #: color/description clears it.
    name: str | None = Field(default=None, max_length=80)
    color: str | None = Field(default=None, max_length=16)
    description: str | None = None


class CategoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    slug: str
    color: str | None = None
    description: str | None = None
    #: How many VISIBLE projects are in this category. The rollup the
    #: listing exists for; 0 on a plain read that does not count.
    project_count: int = 0


class BrowserSessionIn(BaseModel):
    """Register an operator browser session against a host the project has.

    `host` must already be a target in the project -- this never creates
    one, for the same reason `replay` does not: adding a host is a scope
    decision, not a side effect of opening a browser.
    """
    host: str = Field(min_length=1, max_length=255)
    #: The capture label the identity-diff analyzer groups on. "anon" when
    #: the operator names none.
    identity: str = Field(default="anon", min_length=1, max_length=64)


class BrowserSessionOut(BaseModel):
    """A browser session's lifecycle state -- never any of its secrets."""
    id: int
    project_code: str
    host: str | None = None
    identity: str
    state: str
    opened_by: str | None = None
    agent_id: int | None = None
    lock_holder_id: int | None = None
    lock_expires_at: datetime | None = None
    last_at: datetime | None = None
    created_at: datetime | None = None


class ProjectCreated(BaseModel):
    project: ProjectOut
    scope: list[ScopeEntryOut]
    contacts: list[ContactOut]
    members: list[AclOut]
    # Scope lines that could not be classified, named individually.
    scope_errors: list[str]
    member_errors: list[str]
    #: Categories the project ended up in. Empty unless a template
    #: seeded some, or the create named them -- additive, so existing
    #: callers that ignore the field see no change.
    categories: list[CategoryOut] = []


class TemplateIn(BaseModel):
    """A new engagement template. `body` is validated server-side; see
    app/engagementtemplates.validate_body for its shape."""
    name: str = Field(min_length=1, max_length=120)
    description: str | None = None
    body: dict = Field(default_factory=dict)


class TemplateUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    description: str | None = None
    #: The whole preset, replaced. None leaves it alone.
    body: dict | None = None


class TemplateOut(BaseModel):
    """A template as the API returns it. `body` is the decoded preset,
    built by the router rather than read off the model (which stores it
    as JSON text)."""
    id: int
    name: str
    slug: str
    description: str | None = None
    body: dict = {}
