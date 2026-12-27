"""Oddjob data model.

    Project 1---* Target 1---* Service
                         1---* Vuln
                         1---* Poc

Identity rules the whole app leans on:

  Project  keyed by `code`, a short slug (FALCON-1). Every target belongs to
           exactly one; there is no such thing as a loose target.

  Target   keyed by (project_id, host). Host is an FQDN or a bare IP.
           Uniqueness is PER PROJECT, not global: the same asset legitimately
           recurs across consecutive engagements, and a global unique index
           would make importing a second project impossible. It is deliberately
           not keyed by IP -- one IP serves many vhosts, and a hostname moves
           between addresses mid-engagement.

  Service  keyed by (target_id, port, protocol). A "port" and a "service" are
           one physical fact -- nmap emits port, protocol, state, name and
           banner as a single row -- so they share one table. The Ports view is
           this table filtered to state='open'; the Services view is the same
           rows with the name shown.

Children hang off target_id, not the host string, because host is only unique
within a project. The API still speaks `host` for convenience and resolves it
to a target within the active project.

Vuln and Poc exist because the Targets grid shows live counts of them. Those
counts are aggregated at query time, never stored on Target, so they cannot
drift.
"""
from __future__ import annotations

import contextvars
import json
from datetime import UTC, date, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Table,
    Text,
    UniqueConstraint,
    event,
    false,
    func,
    text,
    true,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, validates

from . import cvss


def utcnow() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )


SEVERITIES = ("critical", "high", "medium", "low", "info")

#: What a person concluded about a finding. See `Vuln.triage`.
#: `needs_investigating` is the default and the only one a scanner
#: can produce; the other two are somebody's judgement.
TRIAGE_STATES = ("needs_investigating", "true_positive", "false_positive",
                 "verified_benign")
#: Verdicts that take a finding OUT of every count and rollup (#12). A
#: host whose only critical was dismissed is not a critical host, and must
#: not sort as one. The finding itself is kept: the list still shows it.
DISMISSED_TRIAGE = ("false_positive", "verified_benign")

#: How far the exploit was actually taken, worst-proof last. A
#: proof-of-exploitation LEVEL is a different axis from `triage` (what
#: a person concluded) and from `poc_state` (whether a runnable proof
#: exists): it records what was DEMONSTRATED, not what was decided or
#: whether a script is on file.
#:
#:   none         nothing beyond the detector's word
#:   theoretical  reasoned but not exercised against the target
#:   observed     the response shows the condition (e.g. the quote is
#:                there in the bound response), but it was not driven
#:   reproduced   the exploit was run and its effect reproduced
#:
#: Ordered, so "at least observed" is a comparison and a report can
#: rank by strength. A tuple in Python, like SEVERITIES -- no DB enum,
#: so adding a level later is one line here and a widened CHECK, not a
#: migration that rewrites every row.
POE_LEVELS = ("none", "theoretical", "observed", "reproduced")

#: Retired: triage covers it. Kept, with the column, so stored data survives.
#: Whether the finding has been VERIFIED, as distinct from triaged.
#: `unverified` is the default -- a scanner has verified nothing -- and
#: `verified` is reserved for a finding that a bound proof/response and
#: its verbatim evidence quotes actually support (see app/verification.py).
#: `cannot_confirm` is the honest third answer: somebody looked and the
#: evidence does not settle it, which is not the same as not having
#: looked.
VERIFICATION_STATES = ("unverified", "verified", "cannot_confirm")

PROJECT_STATUSES = ("active", "paused", "complete", "archived")

#: How much a project's Slack channel is told (`Project.slack_verbosity`,
#: NULL inheriting the site default `slack.verbosity`). Ordered loudest to
#: quietest -- the order the filter in `slack.py` reasons about.
#:   debug   -- everything, which is today's behaviour.
#:   default -- findings, new users, and permission changes.
SLACK_VERBOSITY_LEVELS = ("debug", "default", "validated_only")

#: What `Project.auto_web` may be.
#:
#: `crawl` follows the application's own links; `gobuster` asks for
#: paths nothing links to. They answer different questions, which is
#: why `both` exists and why neither is the default.
WEB_CHOICES = ("off", "crawl", "gobuster", "both")

#: What `Project.auto_nmap` may be. Here rather than in
#: app/automation.py because `schemas.py` validates against it and
#: importing the worker module into the schemas to read one tuple is
#: how an import cycle starts. The task arguments each choice maps to
#: stay in automation.py, which is behaviour rather than vocabulary.
NMAP_CHOICES = ("off", "top100", "full")

#: What `Project.max_impact` may be, here for the same reason: the
#: schemas validate against it, and importing `app/roe.py` into the
#: schemas to read one tuple is how an import cycle starts. What each
#: value MEANS, and which task kinds fall under it, stays in roe.py —
#: that is behaviour rather than vocabulary.
#:
#: Ordered least to most permissive, which is what "at most" means.
IMPACT_CHOICES = ("read_only", "state_changing", "destructive")

#: What `Project.auto_poc` may be: `off`, or the LOWEST severity worth
#: proving. `medium` means medium, high and critical — the value is
#: the floor, so one column carries both "is this on" and "how far
#: down does it go" and the two cannot disagree.
#:
#: Ordered worst first, which is the order the floor is read against.
#:
#: Off by default, and this is the most deliberate `off` in the file.
#: Every other standing order sends a scanner's own traffic. This one
#: asks a model to WRITE a check for a specific finding on a specific
#: host and then fires it, so what goes at the client is something
#: nobody reviewed first. The nuclei note below describes CVE
#: templates as "indistinguishable from an attack in a log"; this is
#: that, with the template written to order.
#:
#: `info` is permitted and is a bad idea on a real estate: it means a
#: PoC for every technology-detection finding. It is here because the
#: floor has to be expressible, not because anybody should pick it.
POC_CHOICES = ("off", "critical", "high", "medium", "low", "info")

#: What `Project.auto_nuclei` may be, for the same reason as above.
#:
#: Two runs rather than one, because the filters that make each
#: useful are mutually exclusive. The vulnerability run asks for
#: `-severity critical,high`; every technology-detection template is
#: `info`, so that same filter discards all 1,228 of them. They
#: cannot be one task, and pretending otherwise would mean one of
#: the two silently doing nothing.
#:
#:   vuln   CVE templates at critical and high
#:   tech   what the thing IS -- feeds the service, not the findings
#:   both   both, as separate tasks per URL
NUCLEI_CHOICES = ("off", "vuln", "tech", "both",
                  # Confirmation runs: nuclei asked only about the
                  # CVEs the local corpus already matched to a
                  # service on that host. See automation.NUCLEI_KINDS.
                  "confirm", "both+confirm")

#: What `Project.auto_jwt` does with a captured JSON Web Token: nothing,
#: read it (sends nothing), or also send unsigned copies back to the page
#: it was used on.
JWT_CHOICES = ("off", "passive", "active")


class Project(Base, TimestampMixin):
    __tablename__ = "projects"
    next_report_number: Mapped[int] = mapped_column(Integer, default=1, server_default="1")

    id: Mapped[int] = mapped_column(primary_key=True)
    code: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    #: The operation's name, as people actually refer to it — ACME is
    #: FALCON, GLOBEX is KESTREL. Kept separate from `code` because the code
    #: is the client and appears in their deliverables, while the
    #: codename is internal and is what the scan directories, the Slack
    #: channels and the operators are all named after.
    codename: Mapped[str | None] = mapped_column(String(64), index=True)

    #: How work is spread when a project has more than one Ghost.
    #:
    #: mesh    — any online agent takes the next task. Whoever asks
    #:           first gets it, which balances by capacity for free:
    #:           a busy agent is not asking.
    #: primary — one agent does the work and the others stand by. The
    #:           primary is *derived*, not stored: the enabled, online
    #:           agent with the lowest `priority`. So if it stops
    #:           heartbeating the next one takes over on the next poll,
    #:           with no leader record to go stale and no two agents
    #:           able to believe they are primary at once.
    #: geo     — a task is routed to an agent that serves its region.
    #:           Regions are declared by the operator on both sides,
    #:           not looked up: resolving a target address to a country
    #:           would mean sending the client's addresses to a
    #:           third-party geolocation service.
    ghost_mode: Mapped[str] = mapped_column(
        String(16), default="mesh", server_default="mesh")
    #: How many tasks one agent may run at once on this engagement.
    #:
    #: A ceiling, not a target. The agent also decides for itself what
    #: its host can stand — cores, memory, and what masscan can
    #: actually emit — and the lower of the two wins. This is the
    #: operator's half of that: an engagement running against a
    #: fragile estate wants a small number regardless of how much
    #: machine the scanner has under it.
    #:
    #: 0 is UNLIMITED, and the default: no project ceiling, so each Ghost
    #: runs what its own host can stand. A number is for the fragile
    #: estate, chosen on purpose.
    ghost_max_parallel: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0")
    #: Per-kind ceilings on top of that, PER GHOST: a JSON object
    #: {kind: max running at once on one ghost}, e.g. {"nuclei_dast": 1}.
    #: For the kind whose cost a slot does not describe -- a nuclei
    #: -dast run grows to 600 MB, and four of them in a 1.2 GB container
    #: were OOM-killed in turn. NULL or {} is no per-kind limits.
    ghost_kind_limits: Mapped[str | None] = mapped_column(Text)
    ghost_proxy_policy: Mapped[dict | None] = mapped_column(JSONB)

    #: Operator-supplied bash run on EVERY AWS-deployed Ghost's EC2 host
    #: during provisioning, AFTER the Ghost container has been started.
    #:
    #: It is appended verbatim to the cloud-init user-data (see
    #: app/cloudaws.build_user_data), so it runs on the INSTANCE HOST as
    #: root in the cloud-init context -- NOT inside the Ghost container.
    #: It covers both hand-provisioned and autoscaled Ghosts, because
    #: every launch goes through `_provision_one`.
    #:
    #: NULL or empty is a complete no-op: nothing is appended and the
    #: script is byte-for-byte what it was. Nullable for exactly that
    #: reason -- adding the column changes no existing behaviour and
    #: needs no backfill.
    #:
    #: This is root-level remote code execution on every instance this
    #: project launches, so SETTING it is gated behind the project ADMIN
    #: role (the whole project PATCH route is admin-only) and the change
    #: is audited. The commands land in instance user-data, which is
    #: readable on the box through the metadata service by design -- the
    #: same exposure the enrolment token already documents. Do not put a
    #: long-lived secret here.
    ghost_post_install: Mapped[str | None] = mapped_column(Text)

    #: What each target color means on THIS engagement: JSON object of
    #: palette key -> label, e.g. {"red": "Hacked", "green": "Nothing
    #: found"}. See app/targetcolors.py.
    target_color_legend: Mapped[str | None] = mapped_column(Text)

    #: Countries this ENGAGEMENT is authorised to test, as ISO 3166-1
    #: alpha-2 codes, comma-separated. Empty or NULL means everywhere,
    #: which is what every project has until somebody says otherwise —
    #: so adding this column changed no existing behaviour.
    #:
    #: Derived, not declared. The country of a host is
    #: `TargetAddress.geo_country`, filled by a LOCAL GeoLite2 lookup,
    #: which is what makes this feasible at all: the note on
    #: `ghost_mode` above says regions cannot be looked up because it
    #: would mean sending the client's addresses to a third party, and
    #: that was true until geolocation arrived. It no longer is, and
    #: nothing here leaves the machine.
    #:
    #: Needs MaxMind. With no database there is no country to gate on,
    #: so the control is disabled in the UI rather than quietly
    #: ignored — see `app/countrygate.py` and `geoip.enabled()`.
    scan_countries: Mapped[str | None] = mapped_column(String(512))

    # ------------------------------------------------- standing orders
    #: Four policies the operator can leave running, so the obvious
    #: follow-up to "a new host appeared" happens without anyone
    #: remembering to ask for it. All default OFF: each one sends
    #: packets at a client's estate, and a feature that starts scanning
    #: because a row appeared is not something to inherit by upgrading.
    #:
    #: They are standing orders rather than triggers on insert. A
    #: trigger only ever covers what arrives after it is switched on,
    #: which means turning one on does nothing visible and the operator
    #: concludes it is broken. These are evaluated against whatever is
    #: outstanding, so switching one on drains the backlog too — all of
    #: it, in the first cycle. What keeps that off the client's network
    #: is the Ghost's own max_parallel, not a cap on the queue; see the
    #: automation module docstring.
    #:
    #: Every candidate still goes through the scope gate individually.
    #: An automation that could queue one out-of-scope host is worse
    #: than no automation, because nobody is watching it.

    #: Hand every in-scope zone to amass once.
    auto_amass: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false")
    #: Resolve any hostname that has no address recorded.
    auto_resolve_ips: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false")
    #: Find names for any address-named host that has none.
    auto_reverse_dns: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false")
    #: "off" | "top100" | "full". Not a bool, because the difference
    #: between the hundred commonest ports and all 65,535 is hours of
    #: traffic at a client, and that is the operator's call to make
    #: explicitly rather than a default hiding behind a checkbox.
    auto_nmap: Mapped[str] = mapped_column(
        String(16), default="off", server_default="off")
    #: Whether the TCP scans `auto_nmap` queues are `-sV -O -A` rather
    #: than `-sV` alone. On by default, unlike the policies themselves:
    #: it changes how thorough a scan already switched on is, not
    #: whether one runs. The opt-out is for an estate where OS
    #: fingerprinting is unwelcome. See automation.NMAP_PROFILES.
    nmap_aggressive: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="true")

    #: "off" | "crawl" | "gobuster" | "both". Not a bool because the
    #: two do different things and cost different amounts: a crawl
    #: follows what the application links to, content discovery asks
    #: for 4,751 paths it does not. Running both against every web
    #: address in a large estate is a great deal of traffic, so which
    #: of them runs is the operator's call rather than a default.
    auto_web: Mapped[str] = mapped_column(
        String(16), default="off", server_default="off")

    #: "off" | "vuln" | "tech" | "both" | "confirm" | "both+confirm".
    #: See NUCLEI_CHOICES.
    #:
    #: Off by default like the rest, and more deliberately than most:
    #: the vulnerability half runs CVE templates, which means sending
    #: a known exploit's request at a client's production system. The
    #: templates are detection rather than exploitation, but the
    #: traffic is indistinguishable from an attack in a log and the
    #: engagement has to have authorised it.
    auto_nuclei: Mapped[str] = mapped_column(
        String(16), default="off", server_default="off")

    #: Ask each web origin what OTHER names it answers to. A host
    #: serving twelve virtual hosts is twelve applications behind one
    #: address, and eleven of them were invisible to everything else
    #: here: content discovery asks what PATHS exist, and this asks
    #: what SITES do.
    auto_vhost: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false")
    #: Probe every URL the project knows and record what answered.
    #: The cheapest thing in the catalogue and the one that decides
    #: whether anything else is worth queueing against a URL.
    auto_httpx: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false")
    #: Confirm each version-match finding (#543) with a `nuclei_confirm`
    #: run naming only its CVEs, queued by app/versionmatch.py. ON by
    #: default -- server_default too, so every existing project has it --
    #: because a version match nobody tests is a lead that sits in the
    #: report as one. Separate from `auto_nuclei`, deliberately: that
    #: switch starts broad template runs, and this one never does -- a
    #: finding with no template behind its CVE queues nothing.
    auto_version_confirm: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true")
    #: "off" or the lowest severity worth proving. See POC_CHOICES.
    #:
    #: Build a proof for every finding at or above the floor, run it,
    #: and record whether it reproduced. Covers the backlog as well as
    #: new findings, because a floor somebody sets today is a
    #: statement about the engagement rather than about this minute.
    #:
    #: The proof is a nuclei template and the exit contract is the one
    #: `Poc.exit_code` already defines — 0 reproduced, 1 not
    #: reproduced, 2 could not test — so the same artefact answers
    #: "is this real" now and "has it been fixed" on any later run.
    auto_poc: Mapped[str] = mapped_column(
        String(16), default="off", server_default="off")
    #: Standing order: the model triages each new finding (app/agent/
    #: triage.py). On by default; inert without a model, and it never
    #: reaches back over findings that existed already.
    auto_triage: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=true())

    #: Days a deleted target, finding or report can be restored. NULL follows
    #: the site setting, 0 keeps nothing. Written by one route: app/routers/trash.py.
    trash_retention_days: Mapped[int | None] = mapped_column(Integer)
    #: Start an agentic testing session on each target once its
    #: deterministic testing has finished (app/agentic.py). Off by default,
    #: and deliberately not part of `kitchen_sink`.
    agentic_testing: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false")
    #: "Scan repositories": every pull is followed by the scanners, and
    #: repositories are pulled again on a schedule (repos/service.py).
    auto_repo_scan: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"))
    #: "AI source checks": after a pull, a model reads the files that changed
    #: (repos/review.py). Nothing until a person has confirmed a first run.
    auto_source_checks: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"))
    #: Approve what those sessions would otherwise hold for a person. It
    #: widens nothing: scope, the rules of engagement, deny rules and
    #: budgets apply as before. A separate decision from the one above.
    agentic_auto_approve: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false")
    #: Let those sessions also edit and delete what is recorded about targets,
    #: approved the same way. Its own decision, and off once the one above is.
    #: AI tasks may work as a team: a planner and minions under the task.
    agentic_lead: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="0", default=False)
    agentic_auto_edit: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false")
    #: The one model connection this project's AI work runs on; null: in turn.
    llm_connection_id: Mapped[int | None] = mapped_column(
        ForeignKey("llm_connections.id", ondelete="SET NULL"), index=True)
    #: Limits on this project's AI work, set by a person. Null or 0: none.
    #: Tokens and cost are counted over the last 30 days.
    agent_max_jobs: Mapped[int | None] = mapped_column(Integer)
    agent_token_limit: Mapped[int | None] = mapped_column(BigInteger)
    agent_cost_limit: Mapped[float | None] = mapped_column(Float)
    #: Who switched each on. Sessions act with the first one's rights, and
    #: an automatic approval is recorded against the second.
    agentic_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    agentic_auto_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    # There is deliberately no `auto_geolocate`. Geolocation already
    # runs for every project this worker touches -- it is a walk of a
    # memory-mapped file on this machine, nothing leaves, and it
    # costs nothing to ask -- so a switch for it would be a switch
    # that does not switch anything, which is worse than none.

    #: Everything on, at its most thorough, and kept that way.
    #:
    #: One switch instead of nine, for the engagement where the answer
    #: to every "should we also..." is yes. It does not COPY values
    #: into the other columns -- it is resolved when the policies are
    #: read, so turning it off returns the project to whatever was set
    #: before rather than to whatever the sink happened to leave
    #: behind.
    #:
    #: **It deliberately does not imply the two policies that send a
    #: client's domain to a third party** -- Certificate Transparency
    #: and archived-URL lookups. Those are gated by an explicit site
    #: decision for a documented reason (see app/ctlogs.py), and a
    #: convenience switch that routed around a vendor-approval gate
    #: would be the gate not existing. They stay separate and stay
    #: off until somebody says.
    kitchen_sink: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false")

    #: The Ghost's own checks, run from what other scans found: see
    #: app/webscans.py. All off by default, and none of them part of
    #: `kitchen_sink`: a project that has that on asked for the scans it
    #: listed at the time, not for new traffic after an upgrade.
    auto_params: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false")
    auto_graphql: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false")
    auto_shares: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false")
    auto_xss: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false")
    #: See JWT_CHOICES.
    auto_jwt: Mapped[str] = mapped_column(
        String(16), nullable=False, default="off", server_default="off")
    #: How far `webscans.sweep` has read: the kinds, a time and a row id.
    scan_cursor: Mapped[str | None] = mapped_column(String(160))

    #: Extra paths for content discovery, one per line, APPENDED to
    #: whichever wordlist the agent is using rather than replacing it.
    #:
    #: Engagements accumulate names nothing public knows: an internal
    #: framework's console, a deploy path somebody mentioned in a
    #: ticket, a vendor's admin route seen on a sibling host. Those are
    #: the paths most worth asking for and the least likely to be in
    #: SecLists, and before this the only way to use them was to build
    #: a wordlist by hand and put it on every agent.
    #:
    #: Appended, never substituted. An operator adding three paths
    #: means "also these", and reading it as "only these" would
    #: silently turn a 4,751-entry sweep into a three-request one that
    #: still reports as a content-discovery scan.
    url_wordlist: Mapped[str | None] = mapped_column(Text)

    #: What every tool that sends one should call itself.
    #:
    #: An engagement is usually required to be attributable from the
    #: client's own logs — "who was scanning us at 03:00" should be
    #: answerable without anybody having to ask us — and the string
    #: they want differs per engagement, so it cannot be a constant
    #: baked into the agent.
    #:
    #: NULL means the agent's own default, which is attributable
    #: already. Deliberately not "" -- an empty User-Agent is a choice
    #: some WAFs block outright, and it would be an odd thing to arrive
    #: at by leaving a box blank.
    user_agent: Mapped[str | None] = mapped_column(String(200))

    #: Rotate the User-Agent instead of sending the one above. When set,
    #: each task that carries a User-Agent gets a different real browser
    #: string from the vendored pool (app/useragents.py), and the static
    #: `user_agent` is IGNORED -- the point is to not look like one fixed
    #: client across a scan, which a single attribution string does not
    #: achieve. Off by default: attribution is the normal expectation,
    #: and blending in is the deliberate exception an operator opts into.
    user_agent_random: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false", default=False)

    #: How hard this engagement may lean on a target host:
    #: `quiet | balanced | aggressive`. The rules-of-engagement dial
    #: for noise -- it sets the per-host rate, burst, in-flight cap,
    #: jitter and 429/503 back-off that Oddjob's own fetchers use. See
    #: `app/noise.py` for what each word resolves to, and
    #: `noise.NOISE_PROFILES` for the vocabulary the schemas validate
    #: against (kept there, like the other choice tuples, so validating
    #: it does not drag a behaviour module into `schemas.py`).
    #:
    #: server_default, not just default=: a Python-side default emits
    #: `ADD COLUMN ... NOT NULL` with no DDL default, which Postgres
    #: refuses against a populated table. `balanced` is close to the
    #: pace the fetchers used before this existed, so existing projects
    #: are unchanged by getting it.
    noise_profile: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="balanced",
        default="balanced")

    # ---- the rest of the authorisation letter -----------------------
    #
    # The scope list has been enforced config since the beginning.
    # The testing window and technique restrictions are also enforced
    # configuration. See `app/roe.py`.
    #
    #: When testing is authorised from, and until. NULL at either end
    #: means unbounded, which is what every project had before these
    #: existed -- and is why they are nullable rather than defaulted
    #: to anything.
    #:
    #: UTC, like every other timestamp here. A window written in the
    #: client's local time is a conversion the operator makes once
    #: when they type it, not one re-derived per task from a timezone
    #: nobody recorded.
    engagement_starts_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    engagement_ends_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: The most intrusive thing this engagement permits:
    #: `read_only`, `state_changing` or `destructive`. "No intrusive
    #: testing" in a letter becomes `read_only` here and the gate
    #: enforces it, including against the operator who forgot.
    #:
    #: server_default, not just default=: a Python-side default
    #: produces `ADD COLUMN ... NOT NULL` with no DDL default, which
    #: neither SQLite nor Postgres accepts against a populated table.
    #:
    #: Defaults to `destructive` -- everything permitted. That is a
    #: decision, not an oversight: this arrived after engagements were
    #: already running, and a default that silently stopped a live
    #: scan would be a worse failure than the one it prevents.
    max_impact: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="destructive",
        default="destructive")
    #: Whether a secret found on the client's estate may be sent to the
    #: service that issued it, to ask whether it is live. A GitHub token
    #: checked against api.github.com, say.
    #:
    #: A separate authorisation from `max_impact`, because it is a
    #: request to a THIRD PARTY rather than to the client: the issuer
    #: logs it against the credential's owner, and no technique
    #: ceiling written about the client's systems covers it. Asked
    #: once, per engagement, and recorded, rather than left to whoever
    #: ticks a box on one crawl.
    #:
    #: The task still has to ask (`validate_secrets` on a katana task,
    #: off by default); this is what permits it. Off here, the argument
    #: is refused at queue time and stripped at hand-over. See
    #: app/roe.py.
    #:
    #: It does NOT gate automatic verification of stored secret findings
    #: (#541, app/secretautoverify.py), which runs in every project by
    #: the owner's decision; it gates the crawl and the manual route.
    #:
    #: Defaults to permitted: the operator's decision, matching the
    #: checkbox's default, and nothing runs without the task asking.
    validate_secrets: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="true", default=True)

    name: Mapped[str] = mapped_column(String(255))
    client: Mapped[str | None] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(16), default="active", index=True)
    # Per-project Slack override. When set, this engagement's notifications go
    # here instead of the site-wide token — engagements frequently run in the
    # customer's own workspace. Write-only over the API, like every secret.
    slack_token: Mapped[str | None] = mapped_column(Text)
    slack_channel: Mapped[str | None] = mapped_column(String(128))
    #: Slack is off for this engagement: nothing is sent and nobody is asked
    #: to join a channel.
    slack_disabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false")
    # Whether that channel actually exists in the workspace, which a
    # token alone does not tell you — posting to a channel nobody
    # created fails with channel_not_found. Recorded rather than derived
    # because it is a fact about a remote workspace: one listing call
    # per token refreshes every project using it.
    #
    # Three states, not two. An id means it was seen. A checked_at with
    # no id means the workspace answered and the channel was not there.
    # A NULL checked_at means nobody has been able to look, which is not
    # the same as absent and must not render as it.
    slack_channel_id: Mapped[str | None] = mapped_column(String(32))
    slack_channel_checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    slack_channel_error: Mapped[str | None] = mapped_column(String(300))
    # site | override | both. Only meaningful once an override token exists;
    # "both" is for an engagement that must be visible in the customer's
    # workspace AND stay on the internal record.
    slack_delivery: Mapped[str] = mapped_column(String(16), default="site")
    # How much this engagement's channel is told: debug | default | quality.
    # NULL inherits the site default (`slack.verbosity`), so changing the
    # site policy moves every project that never chose, and one engagement
    # can go quiet (quality) without silencing the rest. debug is today's
    # behaviour -- everything. default = findings + membership changes.
    # quality = only findings that have been verified. Set from the UI or
    # the `/oddjob verbosity` slash command; the filter lives in slack.py.
    slack_verbosity: Mapped[str | None] = mapped_column(String(16))
    # Per-project agent credentials. NULL means "use the site setting",
    # which is what makes one customer's engagement able to run on their
    # own account without every other project moving with it.
    agent_provider: Mapped[str | None] = mapped_column(String(16))
    agent_anthropic_token: Mapped[str | None] = mapped_column(Text)
    agent_openai_token: Mapped[str | None] = mapped_column(Text)
    agent_model: Mapped[str | None] = mapped_column(String(128))
    # Per-project local LLM config. NULL inherits the site setting.
    agent_local_base_url: Mapped[str | None] = mapped_column(Text)
    agent_local_token: Mapped[str | None] = mapped_column(Text)
    # NULL inherits the site default rather than hard-coding one here, so
    # changing the site policy moves every project that never chose.
    slack_private: Mapped[bool | None] = mapped_column(Boolean, default=None)
    #: The autonomous planner's opt-in switch (feat-06). How many bounded
    #: planner cycles this engagement MAY run unattended. 0 is OFF, and it
    #: is the default on purpose: an engine that drives agent actions
    #: against a client's estate must never start because a column was
    #: forgotten. With it 0 the planner only PROPOSES; a positive value is
    #: the ceiling the step loop stops at.
    #:
    #: server_default, not just default=: a Python-side default emits
    #: `ADD COLUMN ... NOT NULL` with no DDL default, which Postgres
    #: refuses against a populated table. "0" (off) leaves every existing
    #: engagement exactly as it was -- proposing only, never acting.
    autonomy_max_cycles: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)

    #: feat-06 slice 2: whether a planner cycle may FIRE a real reconnaissance
    #: probe (queue a ghost task) to conclude an open intent, or only record
    #: intents. The second, separate switch, and it is the one that puts
    #: packets on the client's estate -- so recording an intent (which costs
    #: no packets) and dispatching a probe (which does) are two deliberate
    #: decisions, not one. OFF by default: `autonomy_max_cycles > 0` alone
    #: keeps the slice-1 behaviour (record intents only). With BOTH on, a
    #: cycle advances the oldest open intent by queuing one conservative,
    #: read-only probe -- still through the approval gate, the ROE ceiling,
    #: the budget and the noise profile. server_default "false" so every
    #: existing engagement stays record-only until someone flips it.
    autonomy_fire_probes: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false", default=False)

    targets: Mapped[list[Target]] = relationship(
        back_populates="project", cascade="all, delete-orphan", passive_deletes=True
    )
    acls: Mapped[list[ProjectACL]] = relationship(
        back_populates="project", cascade="all, delete-orphan", passive_deletes=True
    )
    scope: Mapped[list[ProjectScope]] = relationship(
        back_populates="project", cascade="all, delete-orphan", passive_deletes=True
    )
    contacts: Mapped[list[ProjectContact]] = relationship(
        back_populates="project", cascade="all, delete-orphan", passive_deletes=True
    )


#: Which targets answer at which addresses. One row per (host, address)
#: pair, because the relationship really is many-to-many and nothing
#: smaller expresses it: a CDN or a shared-hosting address serves dozens
#: of names, and a single name routinely has an A record, a AAAA record
#: and several more behind a load balancer.
#:
#: The surrogate `id` is not decoration. It is the only thing that makes
#: "the first address this target was seen at" a stable, answerable
#: question — `Target.addresses` orders by it, so `Target.ip_address`
#: (the one-address view the reports and the grid still need) means
#: "the first one observed" rather than "whichever one the database
#: handed back this time".
target_address_links = Table(
    "target_address_links", Base.metadata,
    Column("id", Integer, primary_key=True),
    Column("target_id", ForeignKey("targets.id", ondelete="CASCADE"),
           nullable=False, index=True),
    Column("address_id", ForeignKey("target_addresses.id", ondelete="CASCADE"),
           nullable=False, index=True),
    UniqueConstraint("target_id", "address_id", name="uq_target_address_link"),
)


#: The mission on whose behalf rows are being written, if one. Set by
#: app/agent/missionctx.py around its turns and around importing its scans.
MISSION_ORIGIN: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    "oddjob_mission_origin", default=None)


class Target(Base, TimestampMixin):
    __tablename__ = "targets"
    __table_args__ = (
        UniqueConstraint("project_id", "host", name="uq_target_project_host"),
        Index("ix_targets_project_host", "project_id", "host"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True
    )
    #: The mission that first found this host. Automation leaves it alone
    #: until a person tasks it (app/agent/missionctx.py).
    mission_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_missions.id", ondelete="SET NULL"), index=True,
        default=MISSION_ORIGIN.get)
    #: The identity of this asset, unique per project and ALWAYS
    #: lowercase. A single FQDN, or a single IP literal when no name is
    #: known yet. Never a list and never a pattern — see `app/hosts.py`.
    #:
    #: Lowercasing is not cosmetic either. `host` is the join key the
    #: API speaks, and two rows differing only in case are two buckets
    #: that findings for one machine get split across. Writers go
    #: through `normalise_host`; the uniqueness constraint below then
    #: means something.
    host: Mapped[str] = mapped_column(String(255), index=True)
    #: What kind of asset this is.
    #:
    #:   host    a machine reachable at an address
    #:   mobile  an application, named by its bundle or package id,
    #:           with no IP of its own
    #:   cloud   a managed resource — a bucket, a function, a tenant,
    #:           an account — named by whatever identifies it with the
    #:           provider
    #:   repo    a source code repository, named by its clone URL or
    #:           org/slug. No IP, no liveness; findings carry file:line.
    #:
    #: The distinction is not cosmetic. A mobile app has no address to
    #: scan, so an empty `ip_addresses` on one is a fact, not a gap in
    #: coverage, and liveness means nothing for it. A cloud resource is
    #: different again: it often DOES resolve, so its addresses are
    #: kept, but "no open ports" on a storage bucket is not the finding
    #: that the same result on a server would be. A repo is like mobile
    #: in having no address; findings on it carry file_path and
    #: line_number rather than port and protocol.
    kind: Mapped[str] = mapped_column(
        String(16), default="host", server_default="host", index=True)
    #: Which cloud, for `kind="cloud"`. Free text rather than an enum
    #: because the list does not end at the big three — Oracle,
    #: DigitalOcean, Cloudflare and a dozen others turn up in scope —
    #: and an unrecognised provider must be recordable, not rejected.
    # Not indexed: nothing filters targets by provider (the cloud views
    # key off CloudAccount, a different table), so the index was dead.
    provider: Mapped[str | None] = mapped_column(String(32))
    # Three-state on purpose. NULL means "not probed yet", which is not the
    # same claim as "did not respond" -- collapsing the two would record a gap
    # in our coverage as a fact about the asset.
    alive: Mapped[bool | None] = mapped_column(Boolean, default=None, index=True)
    hacked: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    #: An operator's color tag, one of the keys in app/targetcolors.py.
    #: What it means is the project's legend (`Project.target_color_legend`).
    color: Mapped[str | None] = mapped_column(String(16), index=True)
    os: Mapped[str | None] = mapped_column(String(255))
    # How confident the OS guess is, and what it was derived from. An nmap
    # fingerprint at 87% and one at 100% are different claims, and a report
    # that prints only the name turns the first into the second.
    os_accuracy: Mapped[int | None] = mapped_column(Integer)
    mac_address: Mapped[str | None] = mapped_column(String(32))
    mac_vendor: Mapped[str | None] = mapped_column(String(128))
    hostnames: Mapped[str | None] = mapped_column(Text)      # JSON list
    #: DNS record types observed for this name, as a JSON list of
    #: lowercase labels (e.g. ["a", "cname"]). Populated by the amass
    #: importer; NULL means no record-type information was recorded.
    dns_record_types: Mapped[str | None] = mapped_column(Text)  # JSON list
    # Everything a scanner reported that has no column of its own: OS class
    # rows, uptime, TCP sequence analysis, traceroute, host-level NSE output.
    # Kept whole because discarding it to fit a schema is how you find out
    # six weeks later that the one field you needed was thrown away.
    extra: Mapped[str | None] = mapped_column(Text)          # JSON object

    notes: Mapped[str | None] = mapped_column(Text)
    tags: Mapped[str | None] = mapped_column(Text)

    # Operator observations about application traffic, independent of host liveness.
    observed_waf: Mapped[str | None] = mapped_column(String(255))
    reachability: Mapped[str] = mapped_column(String(16), server_default="unknown")
    waf_notes: Mapped[str | None] = mapped_column(Text)

    #: Every address this target answers at, oldest observation first.
    #:
    #: `lazy="selectin"`, not the default. A Target is almost never
    #: rendered without its addresses — the grid, the modal, the report
    #: and `TargetOut` all want them — and a lazy load inside the async
    #: session raises MissingGreenlet rather than quietly issuing a
    #: query, so "load it when touched" is not an option here. One extra
    #: SELECT per page of targets beats a hundred, and beats a crash.
    #:
    #: Writes go through `app/addresses.py`, never by appending a bare
    #: `TargetAddress`: an address row is unique per project and shared
    #: between targets, so attaching one is find-or-create, not create.
    addresses: Mapped[list[TargetAddress]] = relationship(
        secondary=target_address_links,
        order_by=target_address_links.c.id,
        back_populates="targets",
        lazy="selectin",
        passive_deletes=True,
    )
    project: Mapped[Project] = relationship(back_populates="targets")
    events: Mapped[list[Event]] = relationship(
        back_populates="target", cascade="all, delete-orphan", passive_deletes=True,
        order_by="Event.at.desc()",
    )
    implants: Mapped[list[Implant]] = relationship(
        back_populates="target", cascade="all, delete-orphan", passive_deletes=True,
    )
    web_addresses: Mapped[list[WebAddress]] = relationship(
        back_populates="target", cascade="all, delete-orphan", passive_deletes=True,
    )
    #: Dated, endpoint-scoped WAF evidence. Never loaded with the target:
    #: a host can accumulate a record per endpoint per day, and every read
    #: that wants one goes through the list route, which pages.
    waf_observations: Mapped[list[TargetWafObservation]] = relationship(
        back_populates="target", cascade="all, delete-orphan", passive_deletes=True,
    )
    services: Mapped[list[Service]] = relationship(
        back_populates="target", cascade="all, delete-orphan", passive_deletes=True
    )
    vulns: Mapped[list[Vuln]] = relationship(
        back_populates="target", cascade="all, delete-orphan", passive_deletes=True
    )
    pocs: Mapped[list[Poc]] = relationship(
        back_populates="target", cascade="all, delete-orphan", passive_deletes=True
    )

    @property
    def ip_addresses(self) -> list[str]:
        """Every address, as plain strings, oldest observation first."""
        return [a.address for a in self.addresses]

    @property
    def ip_address(self) -> str | None:
        """The first address observed, or None.

        **Read-only, and deliberately so.** There used to be a column
        here and a great deal of code still wants one address to print:
        a report table cell, the REST summary, the agent's host list.
        Those are all fine — what is not fine is writing through it,
        because "set the address" has no meaning once a host may have
        four. Assigning raises AttributeError, which is the correct and
        loud failure; `app/addresses.py` is where addresses are written.

        "First observed", not "primary". Nothing here ranks addresses,
        because nothing in the data does: the A record a scanner happened
        to hit first is not more real than the other three. Callers that
        need the whole truth read `ip_addresses`.
        """
        a = self.addresses
        return a[0].address if a else None

    # ------------------------------------------------------- geoip
    # Geolocation is a fact about an ADDRESS (see `TargetAddress`), and
    # these roll it up to the target for the places that show one row
    # per host. They mirror `ip_address`/`ip_addresses` deliberately:
    # one value for a cell, the whole set beside it, and the singular
    # one means "first observed" rather than "primary", because nothing
    # in the data ranks a host's addresses.

    @property
    def geo_countries(self) -> list[str]:
        """Distinct ISO country codes across this target's addresses.

        More than one is not a glitch. A host behind a CDN or an
        anycast front genuinely answers in several countries at once,
        and that is frequently the single most interesting thing on
        the row — flattening it to the first would hide exactly the
        case worth looking at.
        """
        out: list[str] = []
        for a in self.addresses:
            if a.geo_country and a.geo_country not in out:
                out.append(a.geo_country)
        return out

    @property
    def geo_country(self) -> str | None:
        """The first located address's country, for a one-value cell."""
        c = self.geo_countries
        return c[0] if c else None

    @property
    def geo_country_name(self) -> str | None:
        """The long name matching `geo_country`. "JP" -> "Japan"."""
        want = self.geo_country
        if not want:
            return None
        for a in self.addresses:
            if a.geo_country == want and a.geo_country_name:
                return a.geo_country_name
        return None

    @property
    def geo_pending(self) -> int:
        """How many of this target's addresses have never been located.

        The field that keeps the column honest. A blank country can
        mean the address was never looked up or that it was looked up
        and nothing is known, and those are different claims — one is
        a gap in our coverage and the other is a fact about MaxMind's
        data. Without this the UI would have to guess, and it would
        guess the flattering way.
        """
        return sum(1 for a in self.addresses if a.geo_at is None)


class IntelFile(Base, TimestampMixin):
    """The current head of a target text file, including tombstones."""

    __tablename__ = "intel_files"
    __table_args__ = (
        CheckConstraint("NOT (path = 'AGENTS.md' OR starts_with(path, 'AGENTS.md/'))",
                        name="ck_intel_files_root_agents_reserved"),
        Index("uq_intel_files_live_path", "target_id", "path", unique=True,
              postgresql_where=text("deleted_at IS NULL")),
        Index("ix_intel_files_target_origin", "target_id", "origin_key"),
        Index("ix_intel_files_live_body_trgm", "body", postgresql_using="gin",
              postgresql_ops={"body": "gin_trgm_ops"},
              postgresql_where=text("deleted_at IS NULL")),
        Index("ix_intel_files_live_path_trgm", "path", postgresql_using="gin",
              postgresql_ops={"path": "gin_trgm_ops"},
              postgresql_where=text("deleted_at IS NULL")),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    path: Mapped[str] = mapped_column(String(512))
    body: Mapped[str] = mapped_column(Text)
    revision: Mapped[int] = mapped_column(Integer)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str] = mapped_column(String(255))
    source: Mapped[str] = mapped_column(String(32))
    origin_key: Mapped[str | None] = mapped_column(String(100))
    origin_hash: Mapped[str | None] = mapped_column(String(64))


class IntelRevision(Base):
    """Immutable snapshot of a file head at a particular version."""

    __tablename__ = "intel_revisions"
    __table_args__ = (UniqueConstraint("file_id", "revision"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    file_id: Mapped[int] = mapped_column(ForeignKey("intel_files.id", ondelete="CASCADE"))
    revision: Mapped[int] = mapped_column(Integer)
    path: Mapped[str] = mapped_column(String(512))
    body: Mapped[str] = mapped_column(Text)
    operation: Mapped[str] = mapped_column(String(16))
    actor: Mapped[str] = mapped_column(String(255))
    source: Mapped[str] = mapped_column(String(32))
    reason: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IntelLink(Base):
    """Typed mentions derived from live heads; not an access grant."""

    __tablename__ = "intel_links"
    __table_args__ = (
        UniqueConstraint("file_id", "kind", "ref_id"),
        Index("ix_intel_links_reference", "kind", "ref_id"),
        CheckConstraint("kind IN ('finding', 'web', 'logbook', 'poc', 'intel-file')",
                        name="ck_intel_links_kind"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    file_id: Mapped[int] = mapped_column(ForeignKey("intel_files.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(16))
    ref_id: Mapped[int] = mapped_column(Integer)


class TargetAddress(Base, TimestampMixin):
    """One address, within one project.

    **Scoped per project, never global.** The unique constraint is on
    (project_id, address) rather than on the address alone, and that is
    load-bearing twice over. Engagements legitimately recur against the
    same estate, and a global address row would join two clients' data
    through a shared CDN edge — the same reason `Target` is keyed per
    project and not globally.

    Why a row of its own rather than (target_id, address) pairs in one
    table: "which other names answer here" is the question the shared-
    hosting and CDN cases turn on, and with an address entity it is a
    foreign-key join rather than a string scan over every target in the
    installation. It also means the address is written once and spelled
    one way, so `203.0.113.9` and ` 203.0.113.9 ` cannot become two
    different co-tenancy groups.

    Note what this table does NOT do: carrying an address here says
    nothing about scope. An address is in scope when the scope document
    says so, or when a host that matches the document directly was
    observed at it — see `ScopeIndex.check`. Sharing an address with an
    in-scope name is not inheritance, and must never become it.
    """
    __tablename__ = "target_addresses"
    __table_args__ = (
        UniqueConstraint("project_id", "address",
                         name="uq_target_address_project_addr"),
        Index("ix_target_addresses_project_addr", "project_id", "address"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: The compressed, lowercase literal. 45 chars covers the longest
    #: IPv6 form including an embedded IPv4 and a zone id.
    address: Mapped[str] = mapped_column(String(45), index=True)
    #: 4 or 6. Stored rather than re-parsed because the range-coverage
    #: query filters on it per row, and parsing a few thousand strings
    #: per request to answer "is this v4" is work the database can do.
    version: Mapped[int] = mapped_column(Integer, nullable=False,
                                         server_default="4", default=4)

    # ------------------------------------------------------- geoip
    #: Where MaxMind places this address, tagged onto the ADDRESS
    #: rather than onto any target, because that is what it is a fact
    #: about. Every name that answers here shares it, for the same
    #: reason an open port does.
    #:
    #: All nullable: geolocation is optional, often partial, and
    #: absent entirely for private ranges. A null country means "not
    #: looked up or not known", which `geo_at` disambiguates.
    geo_country: Mapped[str | None] = mapped_column(String(2))
    geo_country_name: Mapped[str | None] = mapped_column(String(80))
    geo_subdivision: Mapped[str | None] = mapped_column(String(80))
    geo_city: Mapped[str | None] = mapped_column(String(120))
    geo_latitude: Mapped[float | None] = mapped_column(Float)
    geo_longitude: Mapped[float | None] = mapped_column(Float)
    #: MaxMind's stated precision in km, and the field that stops the
    #: coordinates lying. An address it cannot place answers with the
    #: centroid of its country and a radius near 1000 km; a real city
    #: answers with 20. Without this the two are identical and a map
    #: pins Google's resolvers to a field in Kansas.
    geo_accuracy_km: Mapped[int | None] = mapped_column(Integer)
    geo_asn: Mapped[int | None] = mapped_column(Integer)  # not filtered on
    geo_org: Mapped[str | None] = mapped_column(String(160))
    #: When the lookup ran. Distinguishes "no data for this address"
    #: from "never asked", which otherwise look the same and lead to
    #: re-looking-up every private address on every pass.
    geo_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    targets: Mapped[list[Target]] = relationship(
        secondary=target_address_links,
        back_populates="addresses",
        passive_deletes=True,
    )


class Service(Base, TimestampMixin):
    __tablename__ = "services"
    __table_args__ = (
        UniqueConstraint("target_id", "port", "protocol", name="uq_service_target_port_proto"),
        Index("ix_services_state", "state"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True
    )
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(8), default="tcp")
    state: Mapped[str] = mapped_column(String(16), default="open")
    # Never NULL once a scanner has looked: a port whose service could not be
    # identified is recorded as UNKNOWN, which is a finding. An empty cell
    # reads as "nobody checked" and the two get confused in exactly the
    # situation where it matters.
    name: Mapped[str | None] = mapped_column(String(128))
    product: Mapped[str | None] = mapped_column(String(255))
    version: Mapped[str | None] = mapped_column(String(128))
    extrainfo: Mapped[str | None] = mapped_column(String(255))
    tunnel: Mapped[str | None] = mapped_column(String(32))       # "ssl"
    # nmap's own confidence in the -sV match, and how it got there.
    method: Mapped[str | None] = mapped_column(String(32))       # table | probed
    confidence: Mapped[int | None] = mapped_column(Integer)
    cpe: Mapped[str | None] = mapped_column(Text)                # JSON list
    reason: Mapped[str | None] = mapped_column(String(64))       # syn-ack, reset…
    # Port-level NSE output, {script-id: output}. This is where ssl-cert,
    # http-title, smb-os-discovery and friends land.
    scripts: Mapped[str | None] = mapped_column(Text)            # JSON object
    # What the service said about itself: "Apache 2.4.52", "OpenSSH_9.6p1".
    # NOT a place for commentary — see `notes`.
    banner: Mapped[str | None] = mapped_column(Text)
    # What a person recorded about it. Kept apart from the banner because
    # the two answer different questions, and conflating them put
    # "coverage gap" and "Created by DEADEYE for T138 residue" in a column
    # whose whole job is to say what software is listening.
    notes: Mapped[str | None] = mapped_column(Text)

    target: Mapped[Target] = relationship(back_populates="services")


class KnownSoftware(Base, TimestampMixin):
    """A project-owned research dossier, independent of any one deployment.

    The typed document is validated in software.py. Keeping it together lets
    researchers and agents read the same handoff atomically; revision guards
    keep concurrent editors from silently replacing each other's evidence.
    """
    __tablename__ = "known_software"
    __table_args__ = (
        UniqueConstraint("project_id", "name_key", name="uq_software_project_name"),
    )
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    name_key: Mapped[str] = mapped_column(String(64))
    document: Mapped[str] = mapped_column(Text)
    revision: Mapped[int] = mapped_column(Integer, default=1, server_default="1")


class Repository(Base, TimestampMixin):
    """A source code repository this engagement can read. See app/repos/.

    The files are NOT here: they are on the data volume, under
    `repos.paths.root()`, in the directory `snapshot` names. The row says
    which copy that is, where it came from, and why reading it is allowed.

    **Access is not authorisation.** `access` records how it became
    readable; `authorized_at` records that somebody was entitled to say
    yes. Without the second nothing is fetched, scanned or shown.
    """
    __tablename__ = "repositories"
    __table_args__ = (
        UniqueConstraint("project_id", "url_key", name="uq_repository_project_url"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: The `repo` target its findings hang from (`Vuln.target_id` is NOT NULL).
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), index=True)
    #: github | gitlab | bitbucket | azure | git | upload
    provider: Mapped[str] = mapped_column(String(16))
    #: Never holds a credential: `repos.urls.parse` refuses one.
    url: Mapped[str] = mapped_column(String(1000))
    #: SHA-256 of the normalised location, so two spellings are one row.
    url_key: Mapped[str] = mapped_column(String(64))
    owner: Mapped[str | None] = mapped_column(String(255))
    name: Mapped[str] = mapped_column(String(255))
    #: unknown | public | private | internal
    visibility: Mapped[str] = mapped_column(
        String(16), default="unknown", server_default="unknown")
    default_branch: Mapped[str | None] = mapped_column(String(255))
    #: public | client_provided | credential_found | exposed_git
    access: Mapped[str] = mapped_column(String(24))
    notes: Mapped[str | None] = mapped_column(Text)
    #: The finding that led here (an exposed .git, a leaked token).
    found_by_vuln_id: Mapped[int | None] = mapped_column(
        ForeignKey("vulns.id", ondelete="SET NULL", use_alter=True,
                   name="fk_repositories_found_by_vuln"), index=True)

    #: scope | confirmed. `scope`: its host is on the project's in list.
    #: `confirmed`: a signed-in person said it is authorised.
    authorized_basis: Mapped[str | None] = mapped_column(String(16))
    authorized_by: Mapped[str | None] = mapped_column(String(128))
    authorized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    #: token | deploy_key | None. The value is sealed (repos/creds.py) and
    #: no route returns it. `credential_id` refers to a stored one instead.
    cred_kind: Mapped[str | None] = mapped_column(String(16))
    cred_username: Mapped[str | None] = mapped_column(String(255))
    cred_sealed: Mapped[str | None] = mapped_column(Text)
    credential_id: Mapped[int | None] = mapped_column(
        ForeignKey("credentials.id", ondelete="SET NULL"), index=True)
    #: scheme://host:port it was given for. It is sent nowhere else.
    cred_host: Mapped[str | None] = mapped_column(String(300))
    #: The ssh host key a deploy key may be offered to, `known_hosts` form.
    ssh_host_key: Mapped[str | None] = mapped_column(Text)

    #: Branch, tag or commit to pull. None: the default branch.
    ref: Mapped[str | None] = mapped_column(String(255))
    full_history: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false())

    #: new | queued | pulling | ready | failed
    status: Mapped[str] = mapped_column(
        String(16), default="new", server_default="new", index=True)
    status_detail: Mapped[str | None] = mapped_column(Text)
    #: The commit on disk (for an upload, the archive's SHA-256).
    commit: Mapped[str | None] = mapped_column(String(64))
    committed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    commits: Mapped[int | None] = mapped_column(Integer)
    snapshot: Mapped[str | None] = mapped_column(String(40))
    size_bytes: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default="0")
    file_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0")
    #: JSON {reason: count} for entries left out of the copy.
    skipped: Mapped[str | None] = mapped_column(Text)
    pulled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[str | None] = mapped_column(String(128))


class RepositoryPull(Base):
    """One attempt to fetch a repository, and which commit it brought."""
    __tablename__ = "repository_pulls"

    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    #: ghost | server | upload
    via: Mapped[str] = mapped_column(String(8))
    #: The Ghost's name and the address the provider saw, where known.
    source: Mapped[str | None] = mapped_column(String(255))
    source_ip: Mapped[str | None] = mapped_column(String(64))
    task_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_tasks.id", ondelete="SET NULL"), index=True)
    ref: Mapped[str | None] = mapped_column(String(255))
    full_history: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false())
    #: queued | fetching | received | reading | done | failed
    status: Mapped[str] = mapped_column(
        String(16), default="queued", server_default="queued", index=True)
    error: Mapped[str | None] = mapped_column(Text)
    commit: Mapped[str | None] = mapped_column(String(64))
    previous_commit: Mapped[str | None] = mapped_column(String(64))
    #: Paths added or changed since the previous copy; None on the first.
    changed_files: Mapped[int | None] = mapped_column(Integer)
    size_bytes: Mapped[int | None] = mapped_column(BigInteger)
    requested_by: Mapped[str | None] = mapped_column(String(128))
    #: Comma-separated scanners to start when it is done.
    then_scan: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RepositoryScan(Base):
    """One scanner over one commit of a pulled copy."""
    __tablename__ = "repository_scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    #: semgrep | trufflehog | osv | map
    tool: Mapped[str] = mapped_column(String(16))
    commit: Mapped[str | None] = mapped_column(String(64))
    changed_only: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false())
    #: trufflehog: read earlier commits too.
    history: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false())
    #: queued | running | done | failed
    status: Mapped[str] = mapped_column(
        String(16), default="queued", server_default="queued", index=True)
    #: What it did NOT look at, or why it failed.
    detail: Mapped[str | None] = mapped_column(Text)
    files: Mapped[int | None] = mapped_column(Integer)
    findings: Mapped[int | None] = mapped_column(Integer)
    new_findings: Mapped[int | None] = mapped_column(Integer)
    requested_by: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RepositoryCheck(Base):
    """What a project changed about the source checks (repos/checks/): a
    built-in one it switched off, or one of its own."""
    __tablename__ = "repository_checks"
    __table_args__ = (UniqueConstraint("project_id", "slug", name="uq_repocheck_slug"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    slug: Mapped[str] = mapped_column(String(80))
    #: NULL: the row is about the built-in check of that name.
    definition: Mapped[str | None] = mapped_column(Text)
    #: draft (nobody has reviewed it, so it never runs) | on | off
    state: Mapped[str] = mapped_column(String(8), default="on", server_default="on")
    #: The finding a model drafted it from.
    from_vuln_id: Mapped[int | None] = mapped_column(
        ForeignKey("vulns.id", ondelete="SET NULL"), index=True)
    created_by: Mapped[str | None] = mapped_column(String(128))
    reviewed_by: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)


class RepositoryReview(Base):
    """One run of the source checks over one commit."""
    __tablename__ = "repository_reviews"

    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    commit: Mapped[str | None] = mapped_column(String(64))
    #: planning | estimated (waits for a person) | running | paused | done |
    #: stopped | failed
    status: Mapped[str] = mapped_column(
        String(16), default="planning", server_default="planning", index=True)
    detail: Mapped[str | None] = mapped_column(Text)
    #: Only files the last pull changed.
    changed_only: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"))
    #: Read again what an earlier run already read unchanged.
    fresh: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"))
    passes: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    token_cap: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    tokens_used: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    #: JSON: checks, files and approximate tokens, as shown before starting.
    estimate: Mapped[str | None] = mapped_column(Text)
    #: JSON {slug: why it was not run}.
    skipped: Mapped[str | None] = mapped_column(Text)
    #: JSON, written at the end: files read of the total, limits reached,
    #: findings not seen this time.
    coverage: Mapped[str | None] = mapped_column(Text)
    model: Mapped[str | None] = mapped_column(String(160))
    #: NULL: the standing order.
    requested_by: Mapped[str | None] = mapped_column(String(128))
    confirmed_by: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RepositoryReviewUnit(Base):
    """One conversation of a review: a check over a few files, or a second
    look at one candidate. What a restart continues from."""
    __tablename__ = "repository_review_units"
    __table_args__ = (Index("ix_repo_review_units_next", "review_id", "status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    review_id: Mapped[int] = mapped_column(
        ForeignKey("repository_reviews.id", ondelete="CASCADE"))
    #: find | verify | recheck
    kind: Mapped[str] = mapped_column(String(8))
    slug: Mapped[str] = mapped_column(String(80))
    pass_no: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    #: JSON [[path, blob sha, [lines]]]
    files: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")
    #: The check's text and the prompts it was run with.
    digest: Mapped[str | None] = mapped_column(String(64))
    candidate_id: Mapped[int | None] = mapped_column(
        ForeignKey("repository_review_candidates.id", ondelete="CASCADE"), index=True)
    vuln_id: Mapped[int | None] = mapped_column(
        ForeignKey("vulns.id", ondelete="SET NULL"), index=True)
    #: queued | running | done | limit (the token cap came first) | failed
    status: Mapped[str] = mapped_column(
        String(8), default="queued", server_default="queued")
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    tokens: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    detail: Mapped[str | None] = mapped_column(Text)


class RepositoryReviewCandidate(Base):
    """Something a pass reported, with the line it quoted. Becomes a finding
    when the second reading agrees, or a person files it."""
    __tablename__ = "repository_review_candidates"
    __table_args__ = (UniqueConstraint("review_id", "key", name="uq_repocand_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    review_id: Mapped[int] = mapped_column(
        ForeignKey("repository_reviews.id", ondelete="CASCADE"), index=True)
    key: Mapped[str] = mapped_column(String(64))
    path: Mapped[str] = mapped_column(String(1024))
    line: Mapped[int] = mapped_column(Integer)
    quote: Mapped[str] = mapped_column(Text)
    title: Mapped[str] = mapped_column(String(300))
    detail: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16), default="medium", server_default="medium")
    cvss_vector: Mapped[str | None] = mapped_column(String(128))
    fix: Mapped[str | None] = mapped_column(Text)
    #: JSON lists: the checks and the passes that reported it.
    slugs: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")
    passes: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")
    #: NULL until read again: confirmed | refuted | unsure
    verdict: Mapped[str | None] = mapped_column(String(12))
    reason: Mapped[str | None] = mapped_column(Text)
    vuln_id: Mapped[int | None] = mapped_column(
        ForeignKey("vulns.id", ondelete="SET NULL"), index=True)


class RepositoryLink(Base):
    """A target or a software record this repository is the source of."""
    __tablename__ = "repository_links"
    __table_args__ = (
        UniqueConstraint("repository_id", "target_id", name="uq_repolink_target"),
        UniqueConstraint("repository_id", "software_id", name="uq_repolink_software"),
        CheckConstraint("(target_id IS NULL) <> (software_id IS NULL)",
                        name="ck_repolink_one"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    software_id: Mapped[int | None] = mapped_column(
        ForeignKey("known_software.id", ondelete="CASCADE"), index=True)
    created_by: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)


class RepositoryLead(Base):
    """A route, host or API description read out of the code.

    A SUGGESTION. Nothing here is a target, and no scanner reads it.
    """
    __tablename__ = "repository_leads"
    __table_args__ = (
        UniqueConstraint("repository_id", "key", name="uq_repolead_key"),
        Index("ix_repolead_repo_kind", "repository_id", "kind", "state"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"))
    #: route | host | spec
    kind: Mapped[str] = mapped_column(String(8))
    #: SHA-256 of kind and value; values are too long to index.
    key: Mapped[str] = mapped_column(String(64))
    value: Mapped[str] = mapped_column(String(1000))
    #: The HTTP method of a route, the format of a spec.
    detail: Mapped[str | None] = mapped_column(String(64))
    file_path: Mapped[str] = mapped_column(String(1024))
    line_number: Mapped[int | None] = mapped_column(Integer)
    commit: Mapped[str | None] = mapped_column(String(64))
    #: new | queued | linked | dismissed
    state: Mapped[str] = mapped_column(
        String(12), default="new", server_default="new")
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), index=True)
    decided_by: Mapped[str | None] = mapped_column(String(128))


class RepositoryDependency(Base):
    """A package a lockfile in the pulled copy names."""
    __tablename__ = "repository_dependencies"
    __table_args__ = (
        UniqueConstraint("repository_id", "key", name="uq_repodep"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    repository_id: Mapped[int] = mapped_column(
        ForeignKey("repositories.id", ondelete="CASCADE"), index=True)
    #: SHA-256 of the four fields below: together they can outgrow a btree entry.
    key: Mapped[str] = mapped_column(String(64))
    ecosystem: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(255))
    version: Mapped[str] = mapped_column(String(128))
    file_path: Mapped[str] = mapped_column(String(1024))
    #: JSON list of advisory ids, or None: not checked.
    advisories: Mapped[str | None] = mapped_column(Text)


class Binary(Base, TimestampMixin):
    """A compiled program people collected, for Ghidra to read. app/binaries.py.

    Unique by content in a project, which is also what makes one analysis per
    file. `sha256` is null only while the file is still arriving.
    """
    __tablename__ = "binaries"
    __table_args__ = (
        UniqueConstraint("project_id", "sha256", name="uq_binary_project_sha256"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    size: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    sha256: Mapped[str | None] = mapped_column(String(64))
    sha1: Mapped[str | None] = mapped_column(String(40))
    md5: Mapped[str | None] = mapped_column(String(32))
    created_by: Mapped[str | None] = mapped_column(String(128))

    #: uploading | new | queued | running | done | failed
    status: Mapped[str] = mapped_column(
        String(12), default="uploading", server_default="uploading", index=True)
    #: Why it failed.
    detail: Mapped[str | None] = mapped_column(Text)
    requested_by: Mapped[str | None] = mapped_column(String(128))
    requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: How long this run may take.
    seconds: Mapped[int | None] = mapped_column(Integer)
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    #: SHA-256 of what the worker was given to name this run.
    ticket_hash: Mapped[str | None] = mapped_column(String(64), unique=True)


class BinaryPart(Base):
    """A sealed piece of a program, or of what Ghidra said about it.

    `kind` and `n`: `file` in 1 MB pieces; `overview`, `functions` and
    `strings`, one each; and `code`, one per function, numbered as in
    `functions`. Nothing here can be searched by the database, on purpose.
    """
    __tablename__ = "binary_parts"

    binary_id: Mapped[int] = mapped_column(
        ForeignKey("binaries.id", ondelete="CASCADE"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(12), primary_key=True)
    n: Mapped[int] = mapped_column(Integer, primary_key=True)
    sealed: Mapped[bytes] = mapped_column(LargeBinary)


class SoftwareCleanup(Base):
    """What one step of a software cleanup removed, so it can be put back (#13).

    `kind` is `names` (a batch of `[asset id, name]` pairs) or `software` (one
    dossier: the deployments and evidence taken off it, and the whole document
    when nothing was left). Written in the transaction that removes it.
    """
    __tablename__ = "software_cleanups"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    run: Mapped[str] = mapped_column(String(32), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    #: How many asset names or deployments are in `data`.
    count: Mapped[int] = mapped_column(Integer)
    data: Mapped[str] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)
    restored_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PortScanCoverage(Base):
    """Which ports have been scanned with which technique, per target.

    Separate from `services` because the two answer different
    questions. A `Service` row says *something was found here*;
    coverage says *this was looked at*. A scan of 1-65535 that finds
    one open port leaves one service row, and without this table
    "was 8080 ever checked?" cannot be distinguished from "8080 is
    closed" — which is exactly the question the next scan needs
    answered.

    Stored as ranges rather than a row per port: a full TCP sweep of
    one host would otherwise be 65,535 rows for each technique.

    `technique` is one of `app.portcoverage.LEVELS` — syn, connect or
    version, weakest to strongest — and is taken from what the scanner
    reported it actually did, never from what it was asked to do. See
    the module docstring there for why those differ and which way the
    ambiguity is resolved.

    Rows accumulate rather than being updated in place. A host scanned
    `1-1024` with syn and later `80` with version holds both, and the
    stronger one wins on 80 by the ordering, not by having overwritten
    anything. Keeping the weaker row means "when was this last swept
    at all" stays answerable.
    """

    __tablename__ = "port_scan_coverage"
    __table_args__ = (
        Index("ix_pscov_target_proto", "target_id", "protocol"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True
    )
    protocol: Mapped[str] = mapped_column(String(8), default="tcp")
    technique: Mapped[str] = mapped_column(String(16))
    #: Inclusive, both ends.
    port_lo: Mapped[int] = mapped_column(Integer)
    port_hi: Mapped[int] = mapped_column(Integer)
    scanned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    #: What produced this, for "why does it think 80 is covered" — the
    #: tool and version as the importer reported them, e.g. "nmap 7.94".
    #: A string rather than a foreign key: coverage arrives from agent
    #: results and from hand uploads alike, and there is no one table
    #: that both land in to point at.
    source: Mapped[str | None] = mapped_column(String(64))


class Vuln(Base, TimestampMixin):
    __tablename__ = "vulns"
    __table_args__ = (
        Index("ix_vulns_target_sev", "target_id", "severity"),
        # The finding de-duplication key, enforced at the database so the
        # concurrent-import race can no longer leave two rows sharing it
        # (#441). Partial -- NULL external_id (manual/agent findings) is not
        # de-duplicated, so those rows are exempt. Write through
        # `app.vulnquery.upsert_vuln`, which turns the losing INSERT's
        # IntegrityError back into an amend. Mirrored by migration
        # 791305112fc6; keep the two in step.
        Index("uq_vulns_target_external_id", "target_id", "external_id",
              unique=True,
              sqlite_where=text("external_id IS NOT NULL"),
              postgresql_where=text("external_id IS NOT NULL")),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True
    )
    title: Mapped[str] = mapped_column(String(1000))
    severity: Mapped[str] = mapped_column(String(16), default="info", index=True)
    #: Who decided `severity`: `scanner` (a tool's reading, which the
    #: next import of the same finding may move) or `operator` (a
    #: person set it, through the severity endpoint, the finding editor,
    #: or an agent/MCP tool that calls them). An import that sees an
    #: `operator` row refreshes `last_seen_at` and `scanner_severity`
    #: and leaves `severity` alone -- the same rule `triage` has always
    #: had. Without it a routine re-scan silently put an over-rated
    #: severity back into the report a person had already corrected
    #: (#526). See `app.vulnquery.scanner_says` / `operator_sets`.
    #:
    #: server_default so the migration can add it NOT NULL to a populated
    #: table; every existing row starts as `scanner`.
    severity_source: Mapped[str] = mapped_column(
        String(16), nullable=False, default="scanner",
        server_default="scanner")
    #: What the tool itself last said, kept apart from `severity` so an
    #: operator's override does not hide the scanner's reading. NULL
    #: means no tool reading has been recorded since this column
    #: existed (a hand-filed finding, or one not re-imported yet) -- not
    #: "the scanner said nothing".
    scanner_severity: Mapped[str | None] = mapped_column(String(16))
    #: Why a person moved the severity, as sent with the change. Also on
    #: the host's timeline and in the audit log; kept here so it travels
    #: with the finding and is visible beside the value it explains.
    severity_reason: Mapped[str | None] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(32), default="open")
    #: Whether a PERSON thinks this is real, as distinct from
    #: `status`, which is what has been done about it. The two are
    #: independent: a confirmed issue can be open and a false
    #: positive can be closed, and one column could not say both.
    #:
    #: Defaults to `needs_investigating` because a scanner has not
    #: decided anything. The field exists to separate what a tool
    #: reported from what somebody concluded, so defaulting to
    #: either verdict would put words in their mouth.
    triage: Mapped[str] = mapped_column(
        String(24), default="needs_investigating",
        server_default="needs_investigating", index=True)
    #: Why the verdict above was reached, who reached it and when (#533).
    #: Written only by a person's triage (the triage routes, and the
    #: agent/MCP tools that call them -- see `app.vulnquery.record_triage`).
    #: The LATEST rationale lives here so it travels with the finding and
    #: sits beside the verdict it explains; every earlier one is still on
    #: the host's timeline (one entry per change, note as its detail) and
    #: in the audit log, so this is not the only copy of the history.
    #: NULL means nobody recorded one -- not "the reason was empty".
    triage_note: Mapped[str | None] = mapped_column(Text)
    #: Username of whoever last recorded a verdict or a note. A string,
    #: like `Event.actor`, so it still says who after the account is gone.
    triage_by: Mapped[str | None] = mapped_column(String(128))
    triage_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: CVSS 3.1 base vector. Setting it works out `cvss_score` (below), so
    #: the number is never taken from input. Independent of `severity`
    #: and `triage`, which it does not move.
    cvss_vector: Mapped[str | None] = mapped_column(String(64))
    cvss_score: Mapped[float | None] = mapped_column(Float, index=True)
    #: `model` -- suggested, nobody has saved it yet. `person` -- saved by
    #: somebody, and no model path may replace it.
    cvss_source: Mapped[str | None] = mapped_column(String(16))
    #: The suggestion worker's bookkeeping, as for remediation.
    cvss_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0")
    cvss_error: Mapped[str | None] = mapped_column(String(500))

    @validates("cvss_vector")
    def _cvss(self, _key, value):
        value = cvss.normalise(value) if value else None
        self.cvss_score = cvss.score(value) if value else None
        return value

    #: When a `validated_only` channel was told a person confirmed this
    #: finding (#11). Set once, so moving it out of true_positive and back
    #: never announces it twice.
    slack_tp_announced_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[str | None] = mapped_column(String(8))
    description: Mapped[str | None] = mapped_column(Text)
    # Kept apart from the description because a report needs them in
    # different columns. Scanners supply it (Nessus `solution`, Faraday
    # `resolution`); folding it into the description, as the first version
    # of the Nessus importer did, means it can never be pulled back out.
    remediation: Mapped[str | None] = mapped_column(Text)
    # scanner | agent | manual. A client reading a report is entitled to
    # know which advice came from a tool, which from a person, and which
    # was written by a model — they do not carry the same weight.
    remediation_source: Mapped[str | None] = mapped_column(String(16), index=True)
    #: How many times the agent has tried and failed. Capped, so one
    #: finding that always errors cannot occupy the queue forever.
    #:
    #: server_default, not just default=0: a Python-side default produces
    #: `ADD COLUMN ... NOT NULL` with no DDL default, which neither SQLite
    #: nor Postgres will accept against a table that already has rows.
    remediation_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    remediation_error: Mapped[str | None] = mapped_column(String(500))
    # Stable id from the source system, so a re-import updates in place rather
    # than forking a duplicate. Unique per project, not globally.
    external_id: Mapped[str | None] = mapped_column(String(128), index=True)

    #: Somebody asked for a proof of this finding, and it has not been
    #: written yet.
    #:
    #: `auto_poc` is a FLOOR and says "prove everything this bad or
    #: worse, for ever". This is the other half: "prove these, the
    #: ones I am looking at right now" -- a host, a vulnerability
    #: across the estate, or a credential -- without moving the floor
    #: and committing the engagement to every finding at that
    #: severity from now on.
    #:
    #: A timestamp rather than a flag because a proof is queued, not
    #: built: the worker drains these one at a time against a shared
    #: model, so a request made at noon may be answered at ten past,
    #: and "when did somebody ask" is the only thing that distinguishes
    #: a backlog from a stall. It is NOT cleared when the proof is
    #: written -- `pocs.vuln_id` existing is what takes the finding out
    #: of the queue, and keeping the timestamp records that this proof
    #: exists because a person asked rather than because a floor
    #: covered it.
    #: The unattended mission that filed this, or whose scan found it. A
    #: default, so every importer and tool that adds a finding sets it.
    mission_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_missions.id", ondelete="SET NULL"), index=True,
        default=MISSION_ORIGIN.get)

    poc_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), index=True)
    #: WHICH proof was asked for: `exposure` (the key is still served
    #: at that URL) or `auth` (the key still works). Two different
    #: claims, and only the second needs the credential's value at run
    #: time. NULL alongside a request means `exposure`, which is the
    #: safe reading -- a request that lost its mode must not silently
    #: become the one that authenticates.
    poc_request_mode: Mapped[str | None] = mapped_column(String(16))

    # ---- validated before publishing --------------------------------
    #
    # See app/holding.py. `candidate`, `validating` and `false_positive`
    # rows are NOT vulnerability entries and no ordinary query returns
    # them; the other values say how a published one got there. NULL is a
    # finding a person entered, or one older than this column.
    validation_state: Mapped[str | None] = mapped_column(String(24), index=True)
    #: Why it could not be validated, or why it was judged false.
    validation_reason: Mapped[str | None] = mapped_column(Text)
    #: What the proof printed, kept with the verdict.
    validation_evidence: Mapped[str | None] = mapped_column(Text)
    validation_queued_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: Model calls that failed, so one finding cannot be retried for ever.
    validation_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0")
    #: The `poc` task and proof in flight. Plain ids: either may be
    #: deleted, and the worker reads a missing one as "no answer".
    validation_task_id: Mapped[int | None] = mapped_column(Integer)
    validation_poc_id: Mapped[int | None] = mapped_column(Integer)
    validation_finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))

    # ---- AI triage (app/agent/triage.py) ------------------------------
    #: Waiting for the model to triage it. Set when a finding is created
    #: or published in a project with `auto_triage` on, or by the
    #: "triage untriaged" action; never swept over old rows by itself.
    ai_triage_queued_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), index=True)
    ai_triage_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0")

    # ---- formal verification: proof strength and status ------------
    #
    # See `app/verification.py`. These say what was DEMONSTRATED about a
    # finding, which neither `triage` (what a person concluded) nor
    # `poc_state` (whether a runnable script exists) answers.
    #
    #: One of `POE_LEVELS`. server_default, not a Python default: a
    #: plain `default=` produces `ADD COLUMN ... NOT NULL` with no DDL
    #: default, which Postgres refuses against a table that already has
    #: rows -- the same reason `remediation_attempts` carries one.
    poe_level: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="none", default="none")
    #: One of `VERIFICATION_STATES`. Indexed because a report filters on
    #: it ("show me what is verified") and the findings grid sorts by it.
    verification_status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="unverified",
        default="unverified", index=True)
    #: When the verification was last COMPUTED -- not when the row was
    #: written. A finding marked `verified` and then edited so its
    #: bound proof no longer carries the quote is a stale `verified`,
    #: and this is what a re-check compares against. NULL means never
    #: computed.
    verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))

    # ---- lifecycle: what happened to this between scans -------------
    #
    # See `app/lifecycle.py`. These three answer "is it still there",
    # which a row that only ever had `created_at` could not: a finding
    # written in March sat at `open` for ever, through nine re-scans
    # that no longer saw it.
    #
    #: Which tool reported it -- the import format (`nmap`, `nuclei`,
    #: `burp`), or the in-process scanner's own name. Matched against
    #: `finding_sweeps.scanner`, so an nmap run cannot resolve a Burp
    #: finding.
    #:
    #: NULL means nobody is responsible for looking again: a finding
    #: somebody typed in, or one from before this existed. Those are
    #: never resolved by a sweep — a person's finding is not something
    #: a tool gets to close.
    #: The web asset this finding came out of, when it came out of
    #: one. NULL for everything else — a port scan finding, a page
    #: finding, something somebody typed in.
    #:
    #: Stored rather than derived. The asset URL has always been in
    #: the description (see `assetwork.origin_block`), and parsing
    #: prose to answer "how many findings does this bundle carry" is
    #: the arrangement that put `codename` and `remediation` in the
    #: database and nowhere else.
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_assets.id", ondelete="SET NULL"), index=True)
    scanner: Mapped[str | None] = mapped_column(String(64), index=True)
    #: When a scan first reported it, and when one last did. Distinct
    #: from `created_at`/`updated_at`, which move for reasons that have
    #: nothing to do with observation — a triage change, a remediation
    #: being written, a severity edit.
    first_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    # Not indexed: it is only ever compared per-row against a joined
    # sweep time in a CASE (resolution logic), never a WHERE/ORDER a
    # btree on it could serve, so the index saw zero lifetime scans.
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: The manifest of the run that last REPORTED it, so a later
    #: sweep can be checked for being able to find the same thing.
    found_by_manifest: Mapped[str | None] = mapped_column(String(32))
    #: Source location for code findings (SAST, SCA). NULL for network
    #: findings. The file path is relative to the repo root; combined with
    #: the target's host (the repo slug) it identifies the exact position.
    file_path: Mapped[str | None] = mapped_column(String(1024))
    line_number: Mapped[int | None] = mapped_column(Integer)
    #: The repository and commit that file is in (app/repos/).
    repository_id: Mapped[int | None] = mapped_column(
        ForeignKey("repositories.id", ondelete="SET NULL"), index=True)
    repo_commit: Mapped[str | None] = mapped_column(String(64))
    #: The commit a person's verdict was given on, and the later one whose
    #: copy no longer has the same lines there. The verdict stands; the
    #: second column asks for it to be looked at again.
    triage_commit: Mapped[str | None] = mapped_column(String(64))
    recheck_commit: Mapped[str | None] = mapped_column(String(64))
    #: The commit at which a second reading of the code agreed with this
    #: finding (repos/review.py). It says nothing about a live target.
    code_confirmed_commit: Mapped[str | None] = mapped_column(String(64))

    target: Mapped[Target] = relationship(back_populates="vulns")
    evidence_quotes: Mapped[list[FindingEvidenceQuote]] = relationship(
        back_populates="vuln", cascade="all, delete-orphan",
        passive_deletes=True)


class FindingEvidenceQuote(Base, TimestampMixin):
    """A string that must appear VERBATIM in a finding's bound evidence.

    The rigour the verification model is built on: a finding is only
    `verified` when a bound proof or captured response actually
    contains the quotes an operator says prove it. The quote is kept
    here, as text, and checked against the decoded bound evidence --
    `app/verification.py` does the gzip/deflate decode and the
    substring check, and writes `present` back so the UI can show which
    quotes landed and which did not.

    Its own table, one-to-many, rather than a JSON column on the
    finding: a quote has state of its own (`present`, `checked_at`),
    the set is edited one at a time, and a report lists them -- all of
    which a packed JSON blob makes awkward and none of which it makes
    cheaper.
    """
    __tablename__ = "finding_evidence_quotes"

    id: Mapped[int] = mapped_column(primary_key=True)
    vuln_id: Mapped[int] = mapped_column(
        ForeignKey("vulns.id", ondelete="CASCADE"), index=True)
    #: The exact string that must be present. Text, not String: a quote
    #: can be a whole response line or a JSON fragment, and truncating
    #: it would change what "verbatim" means.
    quote: Mapped[str] = mapped_column(Text)
    #: Whether it was found verbatim in the bound evidence at the last
    #: check. NULL means never checked -- distinct from False (checked,
    #: and absent), because "nobody has looked" and "looked and it is
    #: gone" are different answers a reader must be able to tell apart.
    present: Mapped[bool | None] = mapped_column(Boolean)
    #: When that check ran. NULL alongside a NULL `present`.
    checked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))

    vuln: Mapped[Vuln] = relationship(back_populates="evidence_quotes")


class RunManifest(Base):
    """What one scan configuration was, keyed by its hash.

    Stored once per distinct configuration rather than on every
    sweep row: one nuclei profile covers every host in an
    engagement, and copying the same JSON four thousand times would
    be four thousand copies of one sentence.

    Kept at all because a hash that cannot be explained is a hash
    nobody will trust when it says two runs differ. "The
    configuration changed" is only actionable if somebody can see
    which part of it.
    """
    __tablename__ = "run_manifests"

    #: The hash itself is the key. Two runs with identical
    #: configuration ARE the same manifest, so there is nothing for a
    #: surrogate id to distinguish.
    manifest: Mapped[str] = mapped_column(String(32), primary_key=True)
    scanner: Mapped[str] = mapped_column(String(64), index=True)
    #: The selectors that produced the hash, as JSON. Shown to a
    #: person reading why a finding could not be called resolved.
    detail: Mapped[str] = mapped_column(Text)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False)


class FindingSweep(Base):
    """One tool looked at one host, and this is when it last did.

    The positive record that makes `resolved` sayable. Without it,
    the absence of a finding from a new scan means nothing: a nuclei
    run with a narrower template set, a scan that errored half way
    and a host that was down all produce the same silence, and none
    of them is a remediation.

    One row per (target, scanner), holding the LAST time rather than
    every time. An append log over months of recurring scanning
    would be enormous and would answer no question this does not --
    nothing asks "how many times", only "when last".
    """
    __tablename__ = "finding_sweeps"
    __table_args__ = (
        # The lookup is always (target, scanner), and it is also the
        # uniqueness: two rows for one pair would mean two answers to
        # "when did nmap last look at this host".
        Index("ix_finding_sweeps_target_scanner", "target_id", "scanner",
              unique=True),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Denormalised from the target so a project's whole sweep table
    #: loads in one query. A report over 4,000 findings would
    #: otherwise join per finding.
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    scanner: Mapped[str] = mapped_column(String(64))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
                                         nullable=False)
    #: What this run was configured to look FOR. See `app/manifest.py`.
    #:
    #: Without it, `resolved` had a hole in it: a nuclei run with
    #: `-severity critical` does not report the high-severity finding
    #: the previous run found, and nothing about the tool name, the
    #: host or the timestamp says it was configured not to look.
    #:
    #: NULL means the configuration was not recorded — every scan
    #: imported before this, and every file somebody uploads by hand.
    #: That is NOT the same as "configured differently", and
    #: `lifecycle.verdict` treats the two differently.
    manifest: Mapped[str | None] = mapped_column(String(32), index=True)


class FindingSecret(Base, TimestampMixin):
    """The actual credential behind a secret finding.

    Deliberately NOT in `vulns.description`. That field is listed,
    searched, exported into reports and pasted into Slack, and a
    credential in it is a credential in all of those. Here it is
    read by exactly one endpoint, which checks a role and writes an
    audit entry before answering.

    The finding therefore stays shareable while the value stays
    deliberate: somebody who needs to verify or rotate a key can
    see it, and looking leaves a record of who did.
    """
    __tablename__ = "finding_secrets"

    id: Mapped[int] = mapped_column(primary_key=True)
    vuln_id: Mapped[int] = mapped_column(
        ForeignKey("vulns.id", ondelete="CASCADE"), unique=True, index=True)
    #: The credential in the clear. Still the only column when encryption at
    #: rest is OFF (the default), and the fallback a read uses whenever the
    #: row carries no ciphertext -- so rows written before a key existed, and
    #: whole instances that never set one, keep working unchanged. When a row
    #: IS sealed this holds the empty string (NOT NULL), never the value.
    secret: Mapped[str] = mapped_column(Text)
    #: Envelope-encrypted value, present only when a key was configured at
    #: write time (`app/secretcrypto.py`). NULL -> `secret` holds the value.
    #: Nullable and never backfilled: existing rows need no migration, and a
    #: merge with no key set leaves every one of these NULL and inert.
    secret_enc: Mapped[str | None] = mapped_column(Text)
    #: Which construction sealed `secret_enc`, and a non-secret fingerprint
    #: of the key that did -- so a reveal under a rotated key can say so, and
    #: a re-seal can tell which rows are still on the old key.
    enc_alg: Mapped[str | None] = mapped_column(String(64))
    enc_key_id: Mapped[str | None] = mapped_column(String(64))
    detector: Mapped[str | None] = mapped_column(String(128))
    #: Where it was found. Also formatted into the finding's
    #: description for a human reading one finding; here as columns
    #: so a list of secrets can show origins without parsing prose
    #: back out of a text field.
    #:
    #: NULL means not recorded -- rows written before these columns
    #: existed whose description did not parse. Not the same as "no
    #: URL", and the UI says so rather than showing a blank.
    asset_url: Mapped[str | None] = mapped_column(Text)
    path: Mapped[str | None] = mapped_column(Text)
    line: Mapped[int | None] = mapped_column(Integer)

    # ---- live validation (issue #444). See app/secretvalidate.py ----
    #: valid | invalid | undetermined | skipped | pending. NULL means no
    #: validator has ever been asked -- "not run", which is a different
    #: answer from `skipped` (asked, and no permitted validator exists
    #: for this kind) and from `undetermined` (asked, and the provider
    #: did not say). Collapsing those is how a live key reads as dead.
    validation_status: Mapped[str | None] = mapped_column(String(16), index=True)
    #: The allow-listed validator that ran (titus's name for it).
    validator: Mapped[str | None] = mapped_column(String(128))
    #: JSON list of host:port the validator dialled -- the answer to
    #: "who did we send this key to". Never the value.
    validation_contacted: Mapped[str | None] = mapped_column(Text)
    validation_message: Mapped[str | None] = mapped_column(String(500))
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: When a person last asked, and who. On what basis (the ROE switch
    #: or an explicit per-request confirmation) is in the audit entry
    #: written at the same moment.
    validation_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    validation_requested_by: Mapped[str | None] = mapped_column(String(200))


class Takeover(Base, TimestampMixin):
    """A hostname whose CNAME points at something unclaimed.

    Its own table rather than a `Vuln`, because the lifecycle is
    different: this is re-derived from DNS every time the detector
    runs, and a vuln row is written once and triaged forever. Folding
    them together would mean either re-raising a finding an operator
    has already dismissed, or never noticing that a dangling record
    was finally cleaned up.

    `verdict` carries how it was decided, and the three values are not
    degrees of the same thing -- see `app/takeover.py`. `dangling` and
    `fingerprint` are evidence. `candidate` is the absence of evidence
    either way, and it is kept visible rather than dropped because
    "this points at Heroku and we could not check" is a real state an
    operator should see, not a finding to assert.
    """
    __tablename__ = "takeovers"
    __table_args__ = (
        UniqueConstraint("project_id", "hostname",
                         name="uq_takeover_project_hostname"),
        Index("ix_takeovers_project_verdict", "project_id", "verdict"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: Indexed because the detector deletes through it on every pass.
    #: `web_addresses.service_id` had no index and deleting 46,811
    #: services sequentially scanned 294,251 rows per delete; this is
    #: the same shape and gets the index up front.
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)

    hostname: Mapped[str] = mapped_column(String(253))
    #: The hop that landed on the provider, which is not always the
    #: last one in the chain.
    cname: Mapped[str] = mapped_column(String(253))
    #: The whole chain as observed, newline separated, so a reader can
    #: see what pointed at what without re-resolving.
    cname_chain: Mapped[str | None] = mapped_column(Text)
    provider: Mapped[str] = mapped_column(String(64))
    #: False when the name is not freely re-registerable -- the record
    #: still dangles and should still go, but it is hygiene rather
    #: than an exploitable takeover, and conflating the two is how a
    #: report overstates its own findings.
    claimable: Mapped[bool] = mapped_column(Boolean, nullable=False,
                                            server_default="true", default=True)

    #: One of `takeover.VERDICTS`.
    verdict: Mapped[str] = mapped_column(String(16), nullable=False,
                                         server_default="candidate",
                                         default="candidate")
    #: What convicted it: the marker string that matched, or the name
    #: in the chain that failed to resolve. Null for `candidate`,
    #: which is the point of `candidate`.
    evidence: Mapped[str | None] = mapped_column(Text)

    #: One of `TRIAGE_STATES`. Same vocabulary as a vuln so an
    #: operator triages one thing one way.
    state: Mapped[str] = mapped_column(String(32), nullable=False,
                                       server_default="needs_investigating",
                                       default="needs_investigating")
    note: Mapped[str | None] = mapped_column(Text)

    #: When the detector last saw it. Distinguishes "checked today and
    #: still dangling" from a row nothing has confirmed in a month.
    seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Poc(Base, TimestampMixin):
    __tablename__ = "pocs"

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True
    )
    #: The finding this proves, where it proves one.
    #:
    #: Nullable, because a PoC written by hand during an engagement
    #: often predates the finding being filed -- and because the
    #: column arrived after the table did. A PoC WITHOUT one is still
    #: a PoC; what it cannot be is a candidate for the `auto_poc`
    #: standing order, which is phrased in terms of findings.
    #:
    #: SET NULL rather than CASCADE: deleting a finding should not
    #: destroy the evidence that it was real.
    vuln_id: Mapped[int | None] = mapped_column(
        ForeignKey("vulns.id", ondelete="SET NULL"), index=True)
    title: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(32), default="unconfirmed", index=True)
    path: Mapped[str | None] = mapped_column(String(1000))
    #: This proof AUTHENTICATES with a stored credential, so its
    #: template carries a `{{secret}}` placeholder rather than a
    #: value. The value is released to the agent holding the task,
    #: over its own route, and is never written into the template,
    #: the task args, or anything that is listed or exported.
    needs_secret: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=false(), default=False)
    # 0 reproduced | 1 not reproduced | 2 could not test
    exit_code: Mapped[int | None] = mapped_column(Integer)
    notes: Mapped[str | None] = mapped_column(Text)

    #: The proof itself: a bash or python script (legacy rows: a nuclei
    #: template, never run). See app/pocscript.py. A script runs only
    #: while its text hashes to `approved_sha256`: set by a person, or by
    #: the validator for its own credential-free scripts.
    template: Mapped[str | None] = mapped_column(Text)
    #: bash | python. `nuclei` is LEGACY: a template written before proofs
    #: became scripts. It is kept, never run, and can be written again.
    language: Mapped[str] = mapped_column(
        String(8), default="bash", server_default="nuclei")
    #: The proof of a finding that is not published yet. Hidden with it.
    held: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false())
    #: The server's own validator wrote this script and marked it to run
    #: without a person reading it. Only ever set for a script that holds
    #: no credential; the Ghost cages those (no egress but the target).
    auto_approved: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=false())
    #: Who approved the script, when, and the SHA-256 of the exact text
    #: they approved. A script runs only while its text still hashes to
    #: this -- an edit, by anyone or anything, un-approves it.
    approved_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    approved_sha256: Mapped[str | None] = mapped_column(String(64))
    #: Where it was last pointed. One target, because "it reproduces"
    #: spread across twelve hosts is a sentence about none of them.
    target_url: Mapped[str | None] = mapped_column(Text)
    #: When it last RAN, which is not when the row was written. A
    #: proof built and never run is the "not validated" case, and
    #: `exit_code` alone cannot tell that from a run that is pending.
    validated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: What the run said, in the agent's own words, for the cases the
    #: exit code cannot carry -- which host did not answer, which
    #: matcher fired, why the template was refused.
    verdict: Mapped[str | None] = mapped_column(Text)

    # ---- retest: was this proof run again, and what did it say? ----
    #
    # A retest is a NEW Poc row that points back at the original. The
    # original is never overwritten: the evidence that a finding was
    # real is preserved, and the retest is an ADDITIONAL data point.
    #
    #: The Poc this one retests. NULL for the original; set for a retest.
    #: SET NULL rather than CASCADE: deleting the original should not
    #: destroy the retest record.
    retest_of_id: Mapped[int | None] = mapped_column(
        ForeignKey("pocs.id", ondelete="SET NULL"), index=True)
    #: What the retest concluded, in the words the UI shows.
    #: One of: still_reproducible, fixed, cannot_confirm.
    retest_verdict: Mapped[str | None] = mapped_column(String(32), index=True)
    #: When the retest was run. NULL for the original.
    retested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))

    target: Mapped[Target] = relationship(back_populates="pocs")
    retest_of: Mapped[Poc] = relationship(
        remote_side="Poc.id", back_populates="retests")
    retests: Mapped[list[Poc]] = relationship(
        back_populates="retest_of", remote_side="Poc.retest_of_id")


# ===================================================================== auth
# Roles are ordered: readonly < user < admin. An endpoint declares the minimum
# it needs and the check compares ordinals, so adding a role later means
# adding one entry here rather than auditing every route.
ROLES = ("readonly", "user", "admin")
# Site-wide authority is group membership, not a per-user flag -- one
# mechanism instead of two. Membership of this reserved group bypasses every
# per-project ACL. The group cannot be deleted and cannot be emptied, because
# either would permanently lock everyone out of user administration.
SITE_ADMIN_GROUP = "site-admins"
ROLE_ORDER = {r: i for i, r in enumerate(ROLES)}

user_groups = Table(
    "user_groups",
    Base.metadata,
    Column("user_id", ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("group_id", ForeignKey("groups.id", ondelete="CASCADE"), primary_key=True),
)


class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    email: Mapped[str | None] = mapped_column(String(255))
    full_name: Mapped[str | None] = mapped_column(String(255))
    # Nullable: a Google-registered account has no local password, and
    # storing an unusable placeholder hash would make "can this user sign in
    # with a password" un-answerable.
    password_hash: Mapped[str | None] = mapped_column(String(255))
    google_sub: Mapped[str | None] = mapped_column(String(64), unique=True, index=True)
    avatar_url: Mapped[str | None] = mapped_column(String(512))
    #: The handle this person uses in Slack, as a default. Offered when
    #: they join an engagement that has Slack, so the common case is
    #: one click rather than typing it again per project -- while
    #: still letting them use a different one, because a consultant
    #: may be in the client's workspace under another name.
    slack_handle: Mapped[str | None] = mapped_column(String(128))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    #: When this account last signed in successfully, by any method.
    #:
    #: NULL means it never has -- which is what an invited account
    #: looks like until somebody uses the link. That distinction is
    #: the point: an invite is an onboarding link, and offering it for
    #: an account already in use sends a password-setting email to a
    #: working user.
    #:
    #: Stored rather than derived from the `auth.login` audit entries,
    #: which say the same thing and then expire. A signal that
    #: disappears on a retention sweep would quietly re-enable the
    #: button months later.
    last_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))

    groups: Mapped[list[Group]] = relationship(
        secondary=user_groups, back_populates="users", lazy="selectin")
    acls: Mapped[list[ProjectACL]] = relationship(
        back_populates="user", cascade="all, delete-orphan", passive_deletes=True)

    @property
    def has_password(self) -> bool:
        return bool(self.password_hash)

    @property
    def has_google(self) -> bool:
        return bool(self.google_sub)

    @property
    def is_site_admin(self) -> bool:
        """Site authority is "member of site-admins", nothing else."""
        return any(g.name == SITE_ADMIN_GROUP for g in self.groups)


class Group(Base, TimestampMixin):
    __tablename__ = "groups"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text)

    users: Mapped[list[User]] = relationship(
        secondary=user_groups, back_populates="groups", lazy="selectin")
    acls: Mapped[list[ProjectACL]] = relationship(
        back_populates="group", cascade="all, delete-orphan", passive_deletes=True)


class UserSlackIdentity(Base, TimestampMixin):
    """One person's Slack identity in one workspace.

    The per-project record below answers "did we add them to THIS
    engagement's channel". This answers "who are they in Slack", which
    is a property of the workspace and not of the engagement — someone
    who has already told us their handle for the workspace an
    engagement posts to should not be asked again because a second
    engagement started in the same place.

    Keyed by a digest of the bot token rather than the token itself: it
    is the cheapest stable identifier for "the same Slack", needs no
    extra API call, and storing a second copy of a credential to use as
    a lookup key would be indefensible.
    """
    __tablename__ = "user_slack_identities"
    __table_args__ = (
        UniqueConstraint("user_id", "workspace_key", name="uq_slack_identity"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)
    #: sha256 of the bot token, truncated. Not reversible to the token.
    workspace_key: Mapped[str] = mapped_column(String(64), index=True)
    handle: Mapped[str | None] = mapped_column(String(128))
    #: Slack's own id. A handle can be changed by its owner; this cannot.
    slack_user_id: Mapped[str | None] = mapped_column(String(32))
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: Saying no is per workspace too — someone declining to be added to
    #: a customer's workspace has not declined their own company's.
    declined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ProjectSlackMember(Base, TimestampMixin):
    """One person's Slack handle for one engagement, and whether we asked.

    Separate from ProjectACL because access can be granted to a group,
    and a group has no Slack handle -- the thing being recorded here is
    about a person on a project, which is not the same shape as a
    grant.

    `declined_at` exists so the prompt is asked once and not on every
    visit. Someone who says no is saying no to this engagement's
    channels, not to being asked ever again about anything.
    """
    __tablename__ = "project_slack_members"
    __table_args__ = (
        UniqueConstraint("project_id", "user_id", name="uq_slack_member"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)
    #: What they gave for this project. May differ from the profile
    #: default, which is the whole reason it is stored per project.
    handle: Mapped[str | None] = mapped_column(String(128))
    #: Slack's own id, once resolved. Kept because a handle can be
    #: changed by its owner and the id cannot.
    slack_user_id: Mapped[str | None] = mapped_column(String(32))
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    declined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: What happened when we tried to add them, kept verbatim. An
    #: invite that failed should be visible as a failure rather than
    #: looking like it worked.
    invite_result: Mapped[str | None] = mapped_column(Text)


class ProjectACL(Base, TimestampMixin):
    """One grant: a role on a project, to EITHER a user or a group.

    Both subject columns are nullable with exactly one set — enforced by a
    CHECK constraint rather than convention, because an ACL row that grants to
    nobody (or to both) is a silent authorisation hole.
    """
    __tablename__ = "project_acls"
    __table_args__ = (
        CheckConstraint(
            "(user_id IS NOT NULL AND group_id IS NULL) OR "
            "(user_id IS NULL AND group_id IS NOT NULL)",
            name="ck_acl_exactly_one_subject"),
        UniqueConstraint("project_id", "user_id", name="uq_acl_project_user"),
        UniqueConstraint("project_id", "group_id", name="uq_acl_project_group"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)
    group_id: Mapped[int | None] = mapped_column(
        ForeignKey("groups.id", ondelete="CASCADE"), index=True)
    role: Mapped[str] = mapped_column(String(16), default="readonly")

    project: Mapped[Project] = relationship(back_populates="acls")
    user: Mapped[User | None] = relationship(back_populates="acls")
    group: Mapped[Group | None] = relationship(back_populates="acls")


class ApiKey(Base, TimestampMixin):
    """Long-lived credential for scripts and the MCP server.

    Only a hash is stored; the plaintext is shown once at creation. A prefix is
    kept so a key can be identified in a list without revealing it.
    """
    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    prefix: Mapped[str] = mapped_column(String(12), index=True)
    key_hash: Mapped[str] = mapped_column(String(255))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    #: Tools called with this key skip Require Approval, deletes included.
    #: Off, and only its owner signed in to the UI can turn it on.
    bypass_approvals: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="0", default=False)


# =================================================================== actions
# Statuses. `unavailable` is deliberately distinct from `failed`: "no probe
# backend is configured" is a fact about this deployment, not about the
# target, and collapsing the two would read as though the host refused us.
ACTION_STATUSES = ("pending", "running", "done", "failed", "unavailable")


#: Service states that are evidence the host answered. `open` means
#: something replied on that port, which is proof of life regardless of
#: whether anything pinged it. `filtered` and `open|filtered` are the
#: absence of a reply and prove nothing; `closed` is ambiguous in imported
#: data, where it is often an operator's note about a port learned from a
#: config rather than a probe result, so it is deliberately excluded.
ALIVE_STATES = frozenset({"open"})


def implies_alive(state: str | None) -> bool:
    return (state or "").strip().lower() in ALIVE_STATES


#: Timeline entry kinds. `note` is the only one a human writes directly;
#: everything else is recorded by the code that performed the change.
EVENT_KINDS = (
    "discovered",   # the target first appeared, and from where
    "note",         # written by a person
    "scan",         # a tool ran against it (nmap, dirb, a banner grab)
    "service",      # a port/service appeared, changed or closed
    "vuln",         # a finding was raised, amended or resolved
    "poc",          # a proof-of-concept was attached or its result changed
    "credential",   # a credential for this host was recorded
    "implant",      # a C2 agent checked in from this host
    "web",          # URLs discovered on an http(s) service
    "change",       # a field on the target itself was edited
    "status",       # alive/hacked flipped — the two that change how it is read
)


class Event(Base):
    """One thing that happened to a target, in order.

    Separate from an audit log: this is the engagement narrative for a single
    asset — when it was discovered, what answered on it, what was tried, what
    was found, and every note anyone wrote. The question it exists to answer
    is "what do we know about this host and how did we come to know it",
    which the current-state tables cannot answer because they only hold the
    latest value.

    Append-only by convention. Entries are never rewritten when the
    underlying row changes; a correction is another entry.
    """
    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_target_at", "target_id", "at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), index=True)
    kind: Mapped[str] = mapped_column(String(16), index=True)
    # One line, written to be read in a list without expanding anything.
    summary: Mapped[str] = mapped_column(Text)
    # Optional long form: the NSE output, the diff, the note body.
    detail: Mapped[str | None] = mapped_column(Text)
    # Who or what did it. A username, or a tool name like "nmap" — the
    # distinction matters when reconstructing who to ask about an entry.
    actor: Mapped[str | None] = mapped_column(String(128))
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    # Free-form provenance: a scan id, a file name, an action id.
    source: Mapped[str | None] = mapped_column(String(255))

    target: Mapped[Target] = relationship(back_populates="events")


#: "Content discovery found this URL", as SQL. The predicate of the partial
#: index `ix_web_addresses_gobuster` and the one clause `webtargets.crawl_seeds`
#: filters on, so the two are one string and cannot drift: a partial index is
#: used only when the planner can prove the query's WHERE implies the index's,
#: and a difference of one character makes it a full scan again (#516).
GOBUSTER_SOURCES_SQL = "sources ILIKE '%gobuster%'"
GOBUSTER_ROWS = text(f"web_addresses.{GOBUSTER_SOURCES_SQL}")

#: An exchange the fingerprint / header-index sweep still owes work for a
#: reason that is a fact about the ROW: never fingerprinted, never
#: header-indexed, or re-captured since either (`app/softwarework.py`).
#: `ix_web_addresses_fp_due` is a partial index on exactly this, so it
#: holds only the rows still owed -- empty once the sweep has caught up --
#: and "find work" costs the work, not the table (#527). The other reason a
#: row is owed, a new fingerprint-rule REVISION, is not a fact about the row
#: and is tracked per project instead. Column-to-column comparisons are
#: immutable, so Postgres accepts them in an index predicate. One string for
#: the index and the query, as with GOBUSTER_SOURCES_SQL: the planner uses a
#: partial index only when it can prove the query implies its predicate.
FP_DUE_SQL = ("fingerprinted_at IS NULL OR headers_indexed_at IS NULL"
              " OR updated_at > fingerprinted_at"
              " OR updated_at > headers_indexed_at")
FP_DUE_ROWS = text(
    "(web_addresses.fingerprinted_at IS NULL"
    " OR web_addresses.headers_indexed_at IS NULL"
    " OR web_addresses.updated_at > web_addresses.fingerprinted_at"
    " OR web_addresses.updated_at > web_addresses.headers_indexed_at)")

#: "This exchange can carry a software detection", as SQL: a technology
#: label, or an Oddjob fingerprint / nuclei detection in `extra`. The one
#: definition of it. `software.observations` and the exposure cache's
#: change test used to evaluate it on every read -- two LIKE scans of
#: `extra` per row, TOASTed blobs detoasted to answer them -- and on a large
#: project that read ~146k rows of `extra` per exposure rebuild (#555). It
#: is now evaluated ONCE per write, by the `web_addresses_detection` trigger
#: (migration 974597fd1106), into the stored `has_detection` column that
#: every reader filters on (`software.WEB_DETECTS`) and that
#: `ix_web_addresses_detects` indexes. A trigger rather than application
#: code because every writer of `tech`/`extra` -- importers, ghost result
#: ingest, merges, the fingerprint sweep, raw SQL -- then maintains it
#: without knowing it exists. Changing this string needs a migration that
#: replaces the trigger function and recomputes the column; `webobscachetest`
#: fails if the two disagree on any row.
WEB_DETECTS_SQL = ("tech IS NOT NULL OR extra LIKE '%\"fingerprints\"%'"
                   " OR extra LIKE '%\"nuclei\"%'")

#: The page sweep's backlog: 2xx exchanges with a body in either form
#: (plaintext, or sealed in `response_enc`) that the scanners have not read.
#: `ix_web_addresses_page_backlog` is a partial index on `target_id` with
#: exactly this predicate, so `assetwork.pending()` can COUNT the backlog
#: index-only -- never visiting the heap, never touching a TOASTed body.
#: Counting through `ix_web_addresses_unscanned` (id, WHERE scanned_at IS
#: NULL) re-checked status and body on the heap for every row, and its cost
#: grew with the backlog: ~1.1 s a call when the queue was deep (#529).
#:
#: The bounds are LITERALS on purpose. A partial index is used only when
#: the planner can prove the query's WHERE implies the index's; with the
#: bounds as bind parameters that proof fails as soon as asyncpg's prepared
#: statement switches to a generic plan, and the count is a heap scan again.
#: One string, used by the index and the queries, so the two cannot drift.
PAGE_BACKLOG_SQL = ("scanned_at IS NULL AND status_code >= 200 "
                    "AND status_code < 300 "
                    "AND (response IS NOT NULL OR response_enc IS NOT NULL)")


class WebAddress(Base, TimestampMixin):
    """One URL seen on an http(s) service.

    Separate from Service because a web server is not one thing: a single
    :443 can carry a login page, an admin console, an API and a forgotten
    status endpoint, and the engagement question is almost always "what is
    reachable" rather than "what port is open". Flattening those into the
    service's banner loses the only list anyone actually wants.

    Keyed on `(target_id, url)`. The URL is stored normalised — scheme and
    host lowercased, the default port dropped — so the same page found by
    httpx, Burp and nuclei is one row with three sources rather than three
    rows, which is what makes "everything we have seen on this host" a
    question the table can answer.
    """
    __tablename__ = "web_addresses"
    # Keyed on (target, METHOD, url). The method is part of the identity
    # because `GET /login` and `POST /login` are different things and a
    # tester needs both; keying on the URL alone silently kept whichever
    # the importer happened to see last.
    #
    # Never NULL — it is a unique key column, and SQL treats NULLs as
    # distinct from each other, so a nullable method would defeat the
    # deduplication it is part of. Unknown is "", not NULL.
    __table_args__ = (
        UniqueConstraint("target_id", "exchange_hash",
                         name="uq_weburl_target_method_url"),
        Index("ix_weburl_target_status", "target_id", "status_code"),
        # The page sweep's queue, and the reason it is PARTIAL: every
        # row starts with `scanned_at` NULL, so an index on the column
        # alone contains the whole table and the planner ignores it.
        # This one holds only the rows still owed, in id order, and
        # shrinks as they are done. Measured on 168,231 rows / 1.7 GB
        # -- see migration 9c2e1f4ab7d3.
        Index("ix_web_addresses_unscanned", "id",
              postgresql_where=text("scanned_at IS NULL")),
        # The Web -> URLs tab collapses exchanges with GROUP BY
        # (target_id, url_hash). The separate ix_web_addresses_target_id
        # and ix_..._url_hash do not serve the pair, so the aggregate was
        # a full seq-scan + hash-aggregate -- ~21s on 1.39M rows (#486).
        # Built CONCURRENTLY; see the migration.
        Index("ix_web_addresses_target_url_hash", "target_id", "url_hash"),
        # Content discovery's rows only -- a few percent of the table, and
        # the only rows `crawl_seeds` reads. Without it that question was a
        # pass over every exchange in the project on every standing-orders
        # cycle (#516). See GOBUSTER_SOURCES_SQL.
        Index("ix_web_addresses_gobuster", "target_id",
              postgresql_where=text(GOBUSTER_SOURCES_SQL)),
        # When an exchange last changed in a way Known Software can see:
        # the import reads only rows past its last position in this (#520).
        # `software.WEB_CHANGED` is the same expression; see the migration.
        Index("ix_web_addresses_changed",
              text("GREATEST(updated_at, fingerprinted_at)")),
        # The rows the fingerprint / header-index sweep still owes (#527):
        # see FP_DUE_SQL. Without it every sweep walked the project's whole
        # primary key to find that nothing was due. Led by `target_id` so a
        # project reads ITS owed rows only: keyed on `id` alone, one
        # archived or never-swept project's backlog would be walked by
        # every other project's sweep.
        Index("ix_web_addresses_fp_due", "target_id", "id",
              postgresql_where=text(FP_DUE_SQL)),
        # The page-scan backlog, countable index-only. See PAGE_BACKLOG_SQL
        # and migration 9e287ef6fcca (#529).
        Index("ix_web_addresses_page_backlog", "target_id",
              postgresql_where=text(PAGE_BACKLOG_SQL)),
        # The exchanges that can carry a software detection (#555): a few
        # percent of the table, and the only rows the Known Software and
        # exposure reads want. `(target_id, id)` so a project's set -- its
        # ids, its count -- is an index-only read that never touches `extra`.
        Index("ix_web_addresses_detects", "target_id", "id",
              postgresql_where=text("has_detection")),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    #: Indexed because it is a foreign key that rows get deleted
    #: through. Without it, deleting one service makes Postgres scan
    #: every web address to check the constraint — clearing 46,811
    #: services against 294,251 addresses did not finish in ten
    #: minutes. An unindexed FK is a landmine, not a missing nicety.
    service_id: Mapped[int | None] = mapped_column(
        ForeignKey("services.id", ondelete="SET NULL"), index=True)
    #: Unbounded: a real URL in a proxy history reached 8,221 characters,
    #: and SQLite stored it happily because it ignores VARCHAR limits.
    #: Postgres does not, so the declared 2048 was a lie that only
    #: surfaced on the first import against a real database.
    url: Mapped[str] = mapped_column(Text)
    #: sha256 of `url`, which is what the uniqueness and the upsert
    #: lookup are actually keyed on. Postgres btree entries are capped
    #: near 2.7 KB, so a long URL cannot be indexed directly at all —
    #: and comparing a 64-character digest beats comparing kestrelbytes of
    #: query string on every row of an import.
    url_hash: Mapped[str] = mapped_column(String(64), index=True)
    #: sha256 of (method, url, request, response) — what makes one
    #: captured exchange distinct from another.
    #:
    #: Identity used to be (target, method, url), which collapsed every
    #: hit of a URL into one row and kept only the last response. For a
    #: proxy history that is the wrong unit: the same endpoint probed
    #: ten ways is ten pieces of evidence, and the differences between
    #: the responses are usually the finding. The URL is still indexed,
    #: so the UI can group the hits back together under it.
    exchange_hash: Mapped[str] = mapped_column(String(64), index=True)
    scheme: Mapped[str] = mapped_column(String(8), default="http")
    # port/path/method were each indexed on their own, but nothing filters
    # or orders by them alone -- `path` is only read in a SELECT case(),
    # `method` is filtered via .in_() alongside the far more selective
    # target_id/url_hash, and `port` only appears in a group_by(scheme,
    # port) a single-column index cannot serve. The path index alone was
    # 458 MB for 28 lifetime scans. Dropped (see the drop-dead-indexes
    # migration); status_code stays (it is genuinely filtered).
    port: Mapped[int | None] = mapped_column(Integer)
    path: Mapped[str] = mapped_column(String(1024), default="/")
    method: Mapped[str] = mapped_column(
        String(12), nullable=False, server_default="", default="")
    status_code: Mapped[int | None] = mapped_column(Integer, index=True)
    title: Mapped[str | None] = mapped_column(String(512))
    content_type: Mapped[str | None] = mapped_column(String(128))
    content_length: Mapped[int | None] = mapped_column(Integer)
    webserver: Mapped[str | None] = mapped_column(String(255))
    tech: Mapped[str | None] = mapped_column(Text)          # JSON list
    # Which tools have reported this URL, comma separated. A URL both httpx
    # and Burp saw is better evidence than one only a wordlist guessed at.
    sources: Mapped[str | None] = mapped_column(String(255))
    #: True once something actually fetched it, as opposed to merely
    #: referencing it. A link harvested from a page is not a visited page.
    crawled: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    #: True when this response body shows a login form — a password
    #: input, a login-intent form, or an SSO sign-in. Set at ingest
    #: (app/weburl.py) and re-derived by the fingerprint sweep
    #: (app/softwarework.py), so katana, httpx, agent captures and
    #: imports all feed the "Login Forms" view uniformly. Indexed
    #: because the view filters on it. server_default again: a
    #: Python-only default emits ADD COLUMN NOT NULL with no DDL
    #: default, which no database accepts against a populated table.
    has_login: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false", default=False, index=True)
    notes: Mapped[str | None] = mapped_column(Text)

    # The exchange itself, where the source had it. Capped on the way in —
    # see app/importers/burphistory.py. These are deliberately NOT returned
    # by the list endpoint: a 5,000-row page would be hundreds of
    # megabytes, and they are only wanted one at a time.
    #
    # They routinely contain session cookies, bearer tokens and
    # credentials. The database is already secret material (see
    # Credential) but this raises the stakes, and the packet view says so.
    request: Mapped[str | None] = mapped_column(Text)
    response: Mapped[str | None] = mapped_column(Text)
    #: Envelope-encrypted request/response bodies, present only when a key
    #: was configured at write time (`app/trafficcrypto.py`, which reuses
    #: feat-13's `ODDJOB_SECRET_ENC_KEY` and `secretcrypto.enabled()` — one
    #: key, one switch). When a body is sealed its ciphertext lives here and
    #: the plaintext column alongside is NULL; reads prefer the `*_enc`
    #: column and fall back to the plaintext one, so a row written before a
    #: key existed — and whole instances that never set one — keep working.
    #:
    #: Nullable and never backfilled: existing rows need no migration, and a
    #: merge with no key set leaves every one of these NULL and inert.
    #: Deliberately NOT indexed: these are long bodies, Postgres btree
    #: entries cap near 2.7 KB, and nothing looks a body up by its content.
    request_enc: Mapped[str | None] = mapped_column(Text)
    response_enc: Mapped[str | None] = mapped_column(Text)
    #: Which construction sealed the bodies above, and a non-secret
    #: fingerprint of the key that did -- so a read under a rotated key can
    #: say so, and a re-seal can tell which rows are still on the old key.
    #: Shared by both bodies of a row: they are always sealed together, under
    #: the one key the process holds.
    enc_alg: Mapped[str | None] = mapped_column(String(64))
    enc_key_id: Mapped[str | None] = mapped_column(String(64))
    #: Whether either side was cut short, so the viewer does not present a
    #: truncated body as the whole exchange.
    #:
    #: server_default again: a Python-side default emits `ADD COLUMN ...
    #: NOT NULL` with no DDL default, which no database accepts against a
    #: populated table. Second time this has bitten; it is in CLAUDE.md.
    truncated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="0", default=False)
    #: When the asset scanners last read this response body. NULL
    #: means "never", which is what the page sweep queues on -- the
    #: same resume key `WebAssetFile.scanned_at` gives the file
    #: sweep, for the same reason: a run interrupted at 300 of 900
    #: picks up at 301.
    #:
    #: Deliberately not set on a response the scanners failed to
    #: read. A timeout has examined nothing, and stamping the row
    #: would retire it from the queue for ever on the strength of a
    #: failure.
    #: Indexed by `ix_web_addresses_unscanned`, a PARTIAL index on
    #: `id WHERE scanned_at IS NULL` declared in __table_args__ --
    #: not `index=True` here. An index on the column alone contains
    #: every row, which is exactly no help to a query whose whole
    #: job is to find the rows where it is still NULL.
    scanned_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: What a probe measured about THIS exchange that has no column of
    #: its own: body and header hashes, line/word counts, response
    #: time, the redirect chain's status codes and final URL, the
    #: favicon hash, HTTP/2, websocket, CPEs, WordPress plugins. JSON
    #: object, NULL when nothing was measured.
    #:
    #: One JSON column rather than fifteen because these are read one
    #: row at a time (the packet view), never sorted or filtered on,
    #: and the set grows with whatever the tool learns to report.
    #: Per row, not on the target: a host serving two applications has
    #: two favicons and two body hashes, and `Target.extra` could only
    #: keep whichever was imported last.
    extra: Mapped[str | None] = mapped_column(Text)
    #: WEB_DETECTS_SQL, stored. Maintained by a database trigger on every
    #: INSERT and on every UPDATE that sets `tech` or `extra`, never by
    #: application code: see WEB_DETECTS_SQL. Do not write it.
    has_detection: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=false())
    #: Which revision of Oddjob's own fingerprint rules
    #: (`app.fingerprints.REVISION`) last read this exchange, and when.
    #: NULL means "never evaluated" -- not "nothing matched", which is a
    #: row with a revision and no `fingerprints` entry in `extra`.
    #:
    #: Two columns because there are two reasons to look again: the
    #: rules changed (revision differs), or the exchange did
    #: (`updated_at` is later than `fingerprinted_at`). The sweep that
    #: writes these leaves `updated_at` alone -- a derived label is not a
    #: new observation -- so its own write never looks like a change.
    #: See app/softwarework.py.
    fingerprint_rev: Mapped[str | None] = mapped_column(String(16))
    fingerprinted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: When this exchange's response headers were last copied into
    #: `web_response_headers` (`app/webheaders.py`), by the same paced
    #: sweep that fingerprints it (`app/softwarework.py`). NULL means
    #: "not indexed yet" -- the estate-wide header search reports how
    #: many in scope are still owed, so its zero is never read as
    #: "nobody sends that header" while the backlog is being worked.
    #:
    #: Nullable with no default, so adding it to a table of millions of
    #: rows is a catalogue change and not a rewrite, and the backfill is
    #: the sweep's ordinary batching rather than a giant UPDATE.
    headers_indexed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))

    #: WHICH engagement's own tools captured THIS EXCHANGE, when a writer
    #: that knows does. NULL means "no writer that records attribution
    #: made this row", which is the honest state for every row created by
    #: an importer, a crawler or a pre-attribution proxy -- and is NOT
    #: "nobody captured it".
    #:
    #: This is the durable fact the WAF attribution rule (`app/wafattrib.py`)
    #: reads. It is deliberately NOT on `target_origins`: that table is
    #: target DISCOVERY ("the asset named this host"), read across every
    #: project sharing the target by `/api/targets/origins` and the detail
    #: view. Filing a capture there would publish one engagement's captured
    #: URLs to the other and turn the origins panel into a capture list.
    #: This column is per-exchange, not read by any origin/list route, and
    #: surfaced only where `wafobs` decides the reader may see the capture.
    #:
    #: Only a real, authenticated, project-aware writer sets it (`app/
    #: proxycapture.py`, which captured the exchange through that project's
    #: own Ghost). It is never inferred from `sources`, a username, a URL or
    #: target membership -- each of those can be right for the wrong project
    #: (see `app/wafattrib.py`).
    #:
    #: `SET NULL`, not `CASCADE`: deleting the capturing project must not
    #: delete evidence another engagement's shared target can still see. The
    #: attribution becomes unknown and the rule fails closed on a shared
    #: target, which is the truth. Indexed because it is a foreign key rows
    #: are deleted through (an unindexed FK is a landmine; see `service_id`).
    captured_project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="SET NULL",
                   name="fk_web_addresses_captured_project_id"),
        index=True)

    target: Mapped[Target] = relationship(back_populates="web_addresses")


class WebResponseHeader(Base):
    """One response header of one captured exchange, for estate-wide search.

    Derived, never authoritative: the exchange's stored response is the
    evidence and `GET /api/web/{id}/headers` parses it directly. This
    table exists only so "which hosts answer `WWW-Authenticate: NTLM`"
    is one indexed query rather than a re-parse of every stored response
    -- gigabytes of TOAST -- on each question. Written by the fingerprint
    sweep (`app/softwarework.py` via `app/webheaders.py`), which already
    reads each response once and is already paced; every writer of web
    rows is covered without touching any of them.

    `name` is lowercased (HTTP header names are case-insensitive). `value`
    is capped and deliberately NOT indexed: a btree entry caps near
    2.7 KB, a CSP routinely exceeds that, and the question asked of a
    value is a substring, which a btree cannot answer anyway. A
    `Set-Cookie` value is stored with the cookie's VALUE redacted (name
    and attributes kept): the flags are the finding, and a second copy of
    every session token in a table built for broad search is not.

    A handful of headers that carry no finding (`Date`, `Content-Length`,
    `ETag`...) are not copied at all -- they are most of the rows and
    none of the questions -- and the search refuses to answer for them
    rather than reporting a false "absent". See `webheaders.NOT_INDEXED`.
    """
    __tablename__ = "web_response_headers"
    __table_args__ = (
        # The search: one header name, within the targets in scope.
        # Leading `target_id` also serves the FK (rows are deleted through
        # it when a target goes).
        Index("ix_web_response_headers_target_name", "target_id", "name"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    #: Indexed: rows are deleted through it (re-indexing an exchange, and
    #: the cascade when an exchange is removed).
    web_address_id: Mapped[int] = mapped_column(
        ForeignKey("web_addresses.id", ondelete="CASCADE"), index=True)
    #: Denormalised from the exchange so the scope join is one hop.
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(128))
    value: Mapped[str] = mapped_column(Text, default="", server_default="")


#: What a `TargetWafObservation` is made of. Three sources, three
#: different claims about how much of the record the reader can check:
#:
#:   saved_capture  an exchange already in `web_addresses`. The reader can
#:                  open the capture and see the response for themselves.
#:   configuration  the operator read the setting where it is configured
#:                  and wrote it down. One person's word, checkable with
#:                  them and not from this installation.
#:   observation    anything else somebody saw: a proxy, a scope call, the
#:                  client telling us. Least structured of the three.
#:
#: The distinction is not a workflow state and nothing ranks it. It is here
#: so a row never reads as stronger evidence than it is -- a product name
#: typed from memory and one read off a captured block page are the same
#: `product` and a different fact.
WAF_OBSERVATION_SOURCES = ("saved_capture", "configuration", "observation")


class TargetWafObservation(Base, TimestampMixin):
    """One dated, endpoint-scoped record that a target's traffic was
    filtered, and what happened to it.

    **Why this is not on `Target`.** `Target.observed_waf` and
    `Target.reachability` are the operator's current conclusion and they
    stay the only place a conclusion lives: the grid, the filters and the
    summary read them, and nothing here writes them. But "the API is behind
    Example Edge and the form POST is refused" is not one fact, it is two
    endpoints answering differently on one day, and a single row on the
    target can hold the first and lose the second. So the evidence is kept
    per endpoint and per act of looking, the conclusion stays a conclusion,
    and **nothing rolls up automatically** -- an observation does not move
    the target's fields, because an inference that silently overwrote what
    a person typed would be indistinguishable from the person typing it.

    **Conflicts stay separate.** Two records for the same locator that
    disagree -- one reachable, one blocked -- are two things somebody
    observed, and merging them would pick a winner nobody chose. The list
    orders them together so the disagreement is visible; that is the whole
    treatment.

    **Evidence may not be copied here.** No request, response or header
    blob: a row names a `WebAddress` at most, and the reader opens it to
    see what was captured. A copy would be a second place a client's
    session cookie lives, and the one that is not scrubbed, capped or
    rendered by the packet view.
    """
    __tablename__ = "target_waf_observations"
    __table_args__ = (
        # The list is always "this target's records, newest first". Ordered
        # on the observation date rather than on when it was written,
        # `id` last so rows sharing a date (or all NULL) still come back
        # in one stable order.
        Index("ix_waf_obs_target_observed", "target_id", "observed_at", "id"),
        # `project_id` is indexed by its own `index=True` below; a second
        # explicit `Index("ix_waf_obs_project", ...)` here duplicated it
        # (two identical btrees, the maintenance paid twice). The column's
        # own index is what the per-project badge reads.
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: The target this was observed on, by identity and not by name. Two
    #: targets that resolve to the same hostname are still two records.
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    #: The engagement that observed it, and it is NOT `Target.project_id`.
    #:
    #: A target can be shared (see `TargetShare`), and two projects looking
    #: at the same host see the same capture. What project A concluded --
    #: the product they identified, the note they wrote, which exchange
    #: they looked at -- is a fact about their engagement: a note saying
    #: "asked the client, it is theirs" is disclosure to project B, and
    #: the distinction is the same one `Target.observed_waf` would lose if
    #: sharing were ever made to roll it up. So the owning project is
    #: explicit here and every read filters on it.
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: WHAT was looked at: the endpoint as the operator writes it, e.g.
    #: `/api/login` or `POST /api/v1/forms/submit`. Bounded Text rather
    #: than String on purpose: a locator is a path or a URI and has reached
    #: 8,221 characters in this database -- see `WebAddress.url` -- so a
    #: narrow column would be a lie Postgres enforces at INSERT time.
    #: Never indexed as text (btree entries cap near 2.7 KB) and NUL-stripped
    #: on the way in, because a captured locator can carry one.
    endpoint: Mapped[str] = mapped_column(Text)
    #: Where that came from, when it came from something captured. SET NULL,
    #: not CASCADE: an import that re-keys or prunes the exchange must not
    #: take the record of what was concluded with it. `web_address_id` NULL
    #: on a `saved_capture` row is then a real and reportable state --
    #: `capture_deleted` -- and not a missing field.
    web_address_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_addresses.id", ondelete="SET NULL"), index=True)
    #: The product or signature the operator is willing to put their name
    #: to. NULL means "not determined", which is not "none".
    product: Mapped[str | None] = mapped_column(String(255))
    #: What was seen to happen, using the same four words as
    #: `Target.reachability` so the two cannot be read as different scales.
    #: Nullable here where the target's copy is not: a record that says
    #: "the client confirms Example Edge" often has nothing to say about
    #: whether a request got through, and `unknown` would be putting a word
    #: in the operator's mouth that a default wrote.
    observed_result: Mapped[str | None] = mapped_column(String(16))
    #: One of WAF_OBSERVATION_SOURCES.
    source: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="observation",
        default="observation")
    #: When this was observed, where the operator knows. Optional, and NULL
    #: is kept NULL: stamping `recorded_at` into it would record the day
    #: somebody typed it up as the day it happened, which is a fact this
    #: column exists to keep separate.
    observed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    raised_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    #: The author, copied in at write time for the same reason as
    #: `AuditEvent.username`: a record whose author resolves to a deleted
    #: account no longer says who wrote it.
    recorded_by: Mapped[str | None] = mapped_column(String(128))
    #: The operator's evidence note. Stays in this row and in the audit
    #: trail. It is deliberately NOT mirrored onto `events`, which is keyed
    #: on the TARGET and therefore read by every project a shared target is
    #: in -- see the router's `_mirror`.
    note: Mapped[str | None] = mapped_column(Text)
    #: The cited exchange proves nothing about who may read it. A
    #: `WebAddress` has no owning project, and its `target_id` names the
    #: host, which a shared target hands to everyone; so the capture's
    #: provenance is read from `WebAddress.sources` -- see
    #: `wafobs.captured_by` and the router's `_capture_visibility`.

    target: Mapped[Target] = relationship(back_populates="waf_observations")


class WebScreenshot(Base, TimestampMixin):
    """A picture of one URL, as a browser drew it.

    Taken by a ghost (`ghost/internal/tasks/screenshot.go`), because
    the ghost is the thing standing inside the engagement: a capture
    made from this server would come from the wrong egress address
    and might be a photograph of a different front door.

    # One row per URL, not per capture

    `web_addresses` is keyed on the EXCHANGE, because the same
    endpoint probed ten ways is ten pieces of evidence. A picture is
    not evidence of that kind: ten captures of the same URL are ten
    copies of one page, at ~200 KB each, across an estate that has
    reached 51,000 URLs. So this is keyed on `(target_id, url_hash)`
    and a re-shoot REPLACES the image, with `captured_at` saying how
    old the one on file is. Keeping the history would be the single
    biggest thing in the database and would answer a question nobody
    asked.

    # Why the bytes are in the database

    The alternative is a directory on disk, and it loses on every
    count that matters here. This application has no file store: the
    only thing it ever writes outside the database is a spooled
    upload that is deleted when the import finishes. A directory
    would be a second durability story -- another thing to back up,
    another thing to restore in the right order, a path to configure
    per deployment, and orphaned files to reap when a project is
    deleted. In the database, `ON DELETE CASCADE` is the reaper and
    the existing backup is the backup.

    The usual argument against blobs is that they bloat the rows the
    planner walks, and Postgres already answers it: a `bytea` this
    size is TOASTed out of line, so a row here is a few hundred bytes
    plus a pointer, and nothing but the image endpoint ever selects
    the column (it is `deferred`, so an ORM load does not drag it in
    by accident). The precedent is beside it: `web_addresses.response`
    holds up to 2 MB of captured body per row already.

    What keeps the total bounded is the CAP, not the storage choice:
    one image per URL, a hard size limit on the way in (see
    `importers/screenshot.py`), and a task that photographs a page at
    a time by request rather than a standing order that photographs
    an estate nobody asked about.
    """
    __tablename__ = "web_screenshots"
    __table_args__ = (
        # One picture per URL per target. The uniqueness rides on the
        # hash, never on `url`: a Postgres btree entry caps near
        # 2.7 KB and a real URL in this database has reached 8,221
        # characters, so an index on the text itself fails the INSERT
        # rather than the query.
        UniqueConstraint("target_id", "url_hash", name="uq_screenshot_url"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Indexed because rows are deleted THROUGH it. An unindexed FK is
    #: the landmine this codebase has already stepped on once:
    #: clearing 46,811 services scanned 294,251 web addresses per
    #: delete and did not finish in ten minutes.
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    #: The address this is a picture of, where one is on file. SET
    #: NULL rather than CASCADE, and indexed for the same reason as
    #: above: a URL row can be re-keyed or removed by a later import,
    #: and losing the photograph because the exchange beside it
    #: changed would throw away the evidence to keep the bookkeeping
    #: tidy.
    web_address_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_addresses.id", ondelete="SET NULL"), index=True)
    url: Mapped[str] = mapped_column(Text)
    url_hash: Mapped[str] = mapped_column(String(64), index=True)
    #: Where the browser ended up. A page that redirects to an SSO
    #: host is a different answer from one that serves its own login
    #: form, and the picture alone cannot say which happened.
    final_url: Mapped[str | None] = mapped_column(Text)
    #: The main document's status, as the browser saw it. NULL means
    #: the browser never reported one -- a navigation that ended in
    #: its own error page -- which is "could not determine" and not
    #: 200.
    status_code: Mapped[int | None] = mapped_column(Integer)
    title: Mapped[str | None] = mapped_column(String(512))
    #: The image. `image/png` today; a column rather than an
    #: assumption so a later JPEG capture is a value and not a
    #: migration.
    content_type: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default="image/png",
        default="image/png")
    #: Deferred: nothing but the image endpoint should ever pull
    #: megabytes off this table, and a listing that forgets to say so
    #: would pull every one of them.
    image: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    #: Carried as its own column so a list can show the size without
    #: loading the bytes to measure them.
    bytes: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    #: Of the image, not of the page. Two URLs with the same digest
    #: are the same picture -- which is how a wildcard host serving
    #: one holding page to 400 names announces itself.
    sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    width: Mapped[int | None] = mapped_column(Integer)
    height: Mapped[int | None] = mapped_column(Integer)
    #: When the shutter went, not when the row was written. A picture
    #: is only as good as its date and an import can be days later.
    captured_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: What took it, for the same reason `web_addresses.sources`
    #: exists: a reader needs to know whether this came from a ghost
    #: inside the estate or from somewhere else.
    sources: Mapped[str | None] = mapped_column(String(255))


class AgentSession(Base, TimestampMixin):
    """One conversation with the project agent, shared by the project.

    **The transcript used to live only in the browser.** That was a
    deliberate choice -- see routers/agent.py -- and the reason to
    change it is equally deliberate: an engagement is worked by
    several people, and "what did we already ask the agent" is a
    fact about the engagement, not about whoever happened to have
    the tab open. Two testers duplicating the same question, or
    losing an answer when a tab closes, is the cost of keeping it
    client-side.

    **Scoped to the project, not the user.** Everyone with a role on
    the engagement reads the same thread. Switching project does not
    carry the conversation across -- a different engagement is a
    different subject and a different client, and a transcript that
    followed you between them would mix two clients' data in one
    scroll-back, which is the one thing this application exists to
    prevent.
    """
    __tablename__ = "agent_sessions"
    __table_args__ = (
        # The common read is "the newest session for this project".
        Index("ix_agent_sessions_project_seen", "project_id", "last_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: Who opened it. Not who owns it -- see the class docstring.
    opened_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    #: First question, trimmed, so a list of sessions is readable
    #: without opening each one.
    title: Mapped[str | None] = mapped_column(String(200))
    #: Last activity, which is what the list sorts on. Distinct from
    #: `updated_at`: a title correction is not activity.
    last_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: Closed sessions stay readable. The record of what was asked
    #: during an engagement is part of the engagement.
    closed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="0", default=False)
    #: The target this conversation is ABOUT, when it is one.
    #:
    #: A target session is the working context for one host: opened
    #: from the host's own window, reopened from it next time, and
    #: never closed, so what was tried against the box and what came
    #: back stays with the box for the life of the engagement. Null is
    #: an ordinary engagement-wide thread, which is every session that
    #: existed before this column did.
    #:
    #: CASCADE, not SET NULL: a session stripped of its target would
    #: surface in the engagement's tab strip as a conversation about a
    #: host that is no longer there, with nothing on screen saying so.
    #: A merge MOVES the session to the survivor (see `app/merge.py`),
    #: so the cascade only fires when the host itself is deleted.
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)

    #: "Turbo" auto-approves this thread's gated actions (feat-03). It is
    #: a convenience for a trusted operator working fast, and it is
    #: deliberately scoped to ONE thread -- it is not a site switch and
    #: it does not touch another conversation. It auto-approves what a
    #: rule marked `require`, recording the decision as `decided_by=turbo`
    #: so the audit trail still says a human turned the key; it does NOT
    #: override a `deny` rule, which is the whole point of having two
    #: effects. Off by everywhere until someone sets it per thread.
    turbo: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="0", default=False)
    #: Who switched it on. A call with Require Approval skips it only on the
    #: word of somebody who could have approved it: whoever is calling, or a
    #: person holding the role the call needs. Null, as on a switch thrown
    #: before Require Approval existed, covers none of those.
    turbo_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)

    turns: Mapped[list[AgentTurn]] = relationship(
        back_populates="session", cascade="all, delete-orphan",
        order_by="AgentTurn.seq")


class AgentTurn(Base, TimestampMixin):
    """One message in an agent conversation.

    `content` is the provider-shaped message, as JSON, because that
    is what has to go back to the model on the next turn and
    re-deriving it from prose would not round-trip.

    **A credential never lands here.** `get_finding_secret` returns
    a value that `reveal_secret` releases only to a `user` role and
    only with an audit entry naming who asked. A transcript readable
    by everyone on the project -- including `readonly`, which exists
    precisely to be handed out more freely -- would be a way around
    both. So the tool RESULT for that one tool is replaced with a
    note before it is stored. The agent still saw it in its own
    turn; the database does not keep it.
    """
    __tablename__ = "agent_turns"
    __table_args__ = (
        UniqueConstraint("session_id", "seq", name="uq_agent_turn_seq"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("agent_sessions.id", ondelete="CASCADE"), index=True)
    #: Order within the session. Explicit rather than relying on id,
    #: because the id sequence is shared across every project.
    seq: Mapped[int] = mapped_column(Integer)
    #: user | assistant — the provider's own vocabulary.
    role: Mapped[str] = mapped_column(String(16))
    #: The provider-shaped message, JSON encoded.
    content: Mapped[str] = mapped_column(Text)
    #: Who typed it, for a `user` turn. Null for the assistant.
    author_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    #: What the UI shows: the assistant's prose, or the question.
    #: Kept beside `content` so rendering a transcript does not mean
    #: parsing provider-specific shapes in the browser.
    text: Mapped[str | None] = mapped_column(Text)
    #: The tool calls made on this turn, JSON, already redacted.
    steps: Mapped[str | None] = mapped_column(Text)

    session: Mapped[AgentSession] = relationship(back_populates="turns")


class BrowserSession(Base, TimestampMixin):
    """One operator-driven browser session held against an in-scope host.

    The lifecycle object for feat-11 (operator live-browser take-over for
    2FA/CAPTCHA/login). A live session is stateful across requests -- it
    outlives the one request that a `replay` is -- so unlike the agent
    chat's analyzer siblings it needs a row to hang that state on.

    **This table is deliberately thin, and holds NO secrets.** The live
    secret state of a session -- the cookie jar, the CDP handle, the
    browser profile directory -- stays on the GHOST that hosts the
    browser, exactly as the replay route keeps the request bytes on the
    ghost and the proxy keeps the TLS opaque. What lands here is lifecycle
    and labels: which project, which host, which ghost, who opened it, who
    holds the operator lock, and what state it is in. There is no cookie
    column, no token column, no credential column, and no CDP endpoint
    column, by design -- a dump of this table reveals who did what, never a
    live session anyone can resume.

    **Scoped to the project, shared by it** -- like `AgentSession`. Every
    role-bearing operator on the engagement can see the session; switching
    project does not carry one across, because a browser session authent-
    icated to one client's host has no business appearing in another's.

    This slice is INERT: a session is registered against a host the project
    already has, parked in `requested`, and torn down. The live browser, the
    recording proxy, the screencast relay, the operator lock enforcement and
    the agent verb API are later slices, gated on feat-03 and feat-10. The
    `agent_id`, `lock_holder_id` and `lock_expires_at` columns exist now so
    those slices need no second migration, but nothing writes them yet.
    """

    __tablename__ = "browser_sessions"
    __table_args__ = (
        # The common read is "this project's sessions, newest activity first".
        Index("ix_browser_sessions_project_seen", "project_id", "last_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: The in-scope host this session is against. Resolved to an existing
    #: target at register time and never created from one -- adding a host
    #: is a scope decision, not a side effect of opening a browser. CASCADE
    #: because a session about a host that is no longer a target is a
    #: session about nothing.
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    #: The ghost that will host the browser. Null in this inert slice (no
    #: browser is attached yet); SET NULL so retiring a ghost does not take
    #: the session's lifecycle record with it.
    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL"))
    #: The capture label. Feeds feat-05's `sources = "capture:<identity>"`,
    #: so a session under `alice` and one under `bob` become the A/B the
    #: identity-diff analyzer groups on. Operator-named; `anon` when none.
    identity: Mapped[str] = mapped_column(String(64), nullable=False,
                                          server_default="anon", default="anon")
    #: requested (registered, no browser) | live | operator (lock held) |
    #: idle | closed | failed. Only requested/closed/failed occur in this
    #: inert slice; the rest arrive with the live-session slice.
    state: Mapped[str] = mapped_column(String(16), nullable=False,
                                       server_default="requested",
                                       default="requested")
    #: Who opened it, and their name denormalised so a listing reads without
    #: a join and survives the user being deleted (SET NULL on the fk).
    opened_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    opened_by_name: Mapped[str | None] = mapped_column(String(100))
    #: The operator currently holding the exclusive drive-lock, and when
    #: that lock lapses to the idle timeout. Both null until a hand-off
    #: grants one -- which is a later slice; nothing sets them here.
    lock_holder_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    lock_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: Last activity, for the idle timer and for sorting a listing. Distinct
    #: from `updated_at`, which a label correction also moves.
    last_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class LlmCall(Base, TimestampMixin):
    """One model call the in-product agent made, and what it cost.

    **One row per chat invocation, not per HTTP round-trip.** A single
    question can send the model several times -- it answers, calls a
    tool, is handed the result and answers again -- and `turns` counts
    those round-trips. The token figures are the sum the provider
    reported across all of them, because that sum is what the call
    actually spent and what a budget has to be measured against.

    **Both provider shapes are normalised here.** Anthropic reports
    `input_tokens`/`output_tokens` with `cache_read_input_tokens` and
    `cache_creation_input_tokens`; OpenAI reports
    `prompt_tokens`/`completion_tokens`/`total_tokens`. The columns are
    the common denominator so a reader -- or feat-02's budget -- never
    has to know which provider answered. `cache_read`/`cache_write` are
    zero where the provider does not report them, which is UNKNOWN
    collapsed into "none", and is the one soft spot: a provider that
    cached silently would read as if it had not.

    **`project_id` is nullable on purpose.** The all-engagements chat
    mode belongs to no single project, so a call made there has nothing
    to charge; it is still recorded, with a null project, rather than
    dropped. Every call that *is* a project's carries the id, which is
    what a per-project budget sums over.

    **`kind` names the task the call served** -- `chat` for the
    interactive assistant, `remediation` and `poc` for the background
    workers, `slack` for the Slack bot -- and `label` is its subject
    (`vuln:123`), so the call-log groups by task without a join. Kept a
    short bounded string, not indexed: it is read within a project's
    already-narrowed set, never searched across the table.
    """
    __tablename__ = "llm_calls"
    __table_args__ = (
        # Budget reads and the call-log both want "this project's calls,
        # newest first", and a per-project / per-window SUM rides the
        # same index. project_id leads, so this also covers the delete
        # through the project FK -- CLAUDE.md records a delete through an
        # unindexed FK sequentially scanning the child table per row.
        Index("ix_llm_calls_project_created", "project_id", "created_at"),
        # The session FK is deleted through when a thread is removed, and
        # the per-session call-log reads on it.
        Index("ix_llm_calls_session", "session_id"),
        # The health page totals the last day across every project.
        Index("ix_llm_calls_created", "created_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: The engagement this call belongs to, when it is one. Null for the
    #: all-engagements chat, which has no single project to charge.
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"))
    #: The chat thread it was part of, for an interactive call. Null for
    #: the background workers and the Slack bot, which have no AgentSession.
    session_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_sessions.id", ondelete="CASCADE"))
    #: Who triggered it, when a person did. SET NULL, like everywhere
    #: else: a deleted account must not drag the spend record out of the
    #: table a budget reads.
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    #: The AI job it was part of (app/jobs.py), the model connection that
    #: served it, and what it cost at that connection's prices.
    job_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_jobs.id", ondelete="SET NULL"), index=True)
    connection: Mapped[str | None] = mapped_column(String(128))
    cost: Mapped[float | None] = mapped_column(Float)

    #: Which task the call served: chat | remediation | poc | slack.
    kind: Mapped[str] = mapped_column(
        String(32), nullable=False, server_default="chat", default="chat")
    #: The task's subject, for grouping -- e.g. `vuln:123`. Bounded, and
    #: not indexed: read within a project's already-small set.
    label: Mapped[str | None] = mapped_column(String(200))

    provider: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="", default="")
    model: Mapped[str] = mapped_column(
        String(128), nullable=False, server_default="", default="")

    #: Tokens the provider billed, normalised across providers. NOT NULL
    #: with a server_default so the migration does not fail on a
    #: populated table and a reader never has to coalesce a NULL to 0.
    prompt_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    completion_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    cache_read_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    cache_write_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    #: The provider's own total where it reports one, otherwise the sum
    #: of the parts. Stored rather than derived so a budget's SUM reads
    #: one column.
    total_tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    #: Model round-trips in this call -- answer, tool, answer again.
    turns: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)

    #: Why the loop ended: end_turn | tool_use | stop | max_steps | error.
    stop_reason: Mapped[str | None] = mapped_column(String(32))
    #: Wall-clock milliseconds the whole call took.
    duration_ms: Mapped[int | None] = mapped_column(Integer)

    #: What was said, in its own table so nothing that reads this row's
    #: columns (the call log, its totals) can carry it. Never loaded here.
    content: Mapped[LlmCallContent | None] = relationship(
        uselist=False, lazy="raise", passive_deletes=True)
    #: When the request was sent. `created_at` is when the row landed,
    #: which is a hair later; the pair reads as request-then-record.
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))


class LlmCallContent(Base, TimestampMixin):
    """The masked input and output of one model call.

    Written only by app/agent/llmcontent.py and deleted by the retention
    sweep, so the usage row outlives it.
    """
    __tablename__ = "llm_call_contents"
    __table_args__ = (Index("ix_llm_call_contents_created_at", "created_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    llm_call_id: Mapped[int] = mapped_column(
        ForeignKey("llm_calls.id", ondelete="CASCADE"), unique=True)
    system: Mapped[str | None] = mapped_column(Text)
    #: JSON lists of {role, type, name, text}.
    input: Mapped[str | None] = mapped_column(Text)
    output: Mapped[str | None] = mapped_column(Text)
    truncated: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false", default=False)
    #: Why there is no text, when the call was made but none could be kept.
    withheld: Mapped[str | None] = mapped_column(Text)


class LlmProfile(Base, TimestampMixin):
    """A named LLM configuration a project can use, with failover order.

    **One row per provider+model+token combination.** A project might
    configure Anthropic Sonnet as primary, OpenAI GPT-4o as secondary,
    and a local Ollama as tertiary. The `priority` column orders them:
    the agent tries priority 0 first, then 1, then 2, and so on, until
    one succeeds or the list is exhausted.

    **Tokens are stored per-profile, not inherited from the project.**
    A project's `agent_anthropic_token` is the *default* when no profile
    is configured. Once profiles exist, each one carries its own token
    (or inherits the project's if the token column is NULL). This lets
    a project use different accounts for different providers without
    duplicating the token in the project row.

    **`priority` is the failover order, not a weight.** The agent walks
    the list in order and stops at the first success. A profile that
    fails (401, 429, timeout) moves to the next. This is simpler than
    weighted routing and matches how people actually think about
    failover: "try this, then that, then the other."

    **Local profiles carry a base URL.** The `base_url` column is only
    used when `provider` is `local`; it is NULL for Anthropic and
    OpenAI. A local profile usually has no token at all, so `token` is
    nullable.
    """
    __tablename__ = "llm_profiles"
    __table_args__ = (
        # The agent reads "this project's profiles, in priority order"
        # on every call. project_id leads so the index covers the delete
        # through the project FK.
        Index("ix_llm_profiles_project_priority", "project_id", "priority"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: The engagement this profile belongs to. CASCADE: deleting a project
    #: deletes its profiles.
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"))
    #: Failover order. 0 is tried first, 1 second, and so on. NOT NULL
    #: with a server_default so the migration does not fail on a populated
    #: table (though there are no rows yet).
    priority: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    #: A human-readable name for the profile, shown in the UI. "Primary
    #: Anthropic", "OpenAI fallback", "Local Ollama". Bounded, not indexed.
    name: Mapped[str] = mapped_column(String(128))
    #: Which provider: anthropic | openai | local.
    provider: Mapped[str] = mapped_column(String(16))
    #: The model to use, e.g. "claude-sonnet-5-5", "gpt-4o", "qwen3".
    model: Mapped[str] = mapped_column(String(128))
    #: The token for this provider. NULL inherits the project's
    #: `agent_<provider>_token`. A local profile usually has no token.
    token: Mapped[str | None] = mapped_column(Text)
    #: For a local provider, the base URL of the OpenAI-compatible server.
    #: NULL for Anthropic and OpenAI.
    base_url: Mapped[str | None] = mapped_column(Text)


#: Assets still to be fetched, and asset files still to be scanned: the two
#: other backlogs `assetwork.pending()` counts. Partial indexes on
#: `project_id` with exactly these predicates make both counts index-only,
#: for the reason PAGE_BACKLOG_SQL gives (#529). The kinds are
#: `assetfetch.FETCHABLE_KINDS` spelled as SQL literals -- literals, not
#: parameters, so the planner can match the index -- and assettest asserts
#: the two still agree.
ASSET_UNFETCHED_SQL = ("fetched_at IS NULL "
                       "AND kind IN ('other', 'script', 'stylesheet')")
ASSET_FILE_UNSCANNED_SQL = "scanned_at IS NULL"


class WebAsset(Base, TimestampMixin):
    """A script, stylesheet or font a page pulls in, and what it is.

    Separate from `WebAddress`, and the separation is a scope
    decision rather than a modelling preference. A page on the
    client's estate loads jQuery from `cdnjs.cloudflare.com`; that
    host is somebody else's infrastructure, it is barred as a target,
    and writing it as an address would either be refused by the gate
    or -- worse -- quietly admitted and then scanned. What it IS is a
    fact about the client's page: this application depends on that
    file. So it is recorded against the page, never as an asset of
    the estate.

    **Keyed on (project, url).** One copy of jQuery referenced by
    four hundred pages is one row with a count, not four hundred
    rows. `sha256` deduplicates further: two URLs serving identical
    bytes are the same dependency under two names, which is how a
    version-pinned CDN path and a `latest` one get recognised as the
    same thing.

    `version` is what the URL admits to -- `jquery-3.6.0.min.js`,
    `bootstrap@5.3.2`, `?v=1.2.3`. It is absent for a hashed bundle
    like `app.a1b2c3.js`, and absent means UNKNOWN rather than
    current: a fingerprinted bundle is the case where the version
    matters most and the filename helps least.
    """
    __tablename__ = "web_assets"
    __table_args__ = (
        UniqueConstraint("project_id", "url", name="uq_web_asset_project_url"),
        Index("ix_web_assets_sha", "sha256"),
        Index("ix_web_assets_name", "name"),
        Index("ix_web_assets_unfetched", "project_id",
              postgresql_where=text(ASSET_UNFETCHED_SQL)),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: The page it was first seen on. A reference, not an owner: the
    #: same asset is usually on many pages, and `seen_on` counts them.
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), index=True)
    first_page: Mapped[str | None] = mapped_column(Text)

    url: Mapped[str] = mapped_column(Text)
    #: The host serving it, which is the whole point of `third_party`.
    host: Mapped[str | None] = mapped_column(String(255), index=True)
    #: script | stylesheet | font | image | iframe | other
    kind: Mapped[str] = mapped_column(String(16), default="script")
    #: Served from somewhere other than the page's own registrable
    #: domain. Indexed because "what do our pages load from other
    #: people" is the question this table exists to answer.
    third_party: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="0", default=False, index=True)

    #: Inferred from the filename. None means the URL did not say.
    name: Mapped[str | None] = mapped_column(String(128))
    #: "" is a version that was read and REJECTED: the site's cache-buster.
    version: Mapped[str | None] = mapped_column(String(64))
    #: What `version` rests on, strongest first: `person` (somebody recorded
    #: it, with `version_evidence`), `header` (the file's own banner says so)
    #: or `url`. NULL is a row whose file has not been read for a banner yet.
    #: A weaker one never replaces a stronger one (app/assetversions.py).
    version_source: Mapped[str | None] = mapped_column(String(8))
    version_evidence: Mapped[str | None] = mapped_column(Text)
    #: Where the bytes came from, after any redirects. `url` stays what the
    #: page asked for; a finding in the file is located by this (#58). NULL:
    #: not fetched, or fetched before this was kept.
    final_url: Mapped[str | None] = mapped_column(Text)

    #: Set once the bytes have been fetched. Absent means the asset
    #: is known by reference only -- nothing has retrieved it.
    sha256: Mapped[str | None] = mapped_column(String(64))
    bytes: Mapped[int | None] = mapped_column(Integer)
    content_type: Mapped[str | None] = mapped_column(String(128))
    status_code: Mapped[int | None] = mapped_column(Integer)
    #: The file itself, when it was pulled back. Deduplicated by the
    #: unique key above, so one copy per distinct URL rather than one
    #: per page that loads it.
    body: Mapped[str | None] = mapped_column(Text)

    #: When the bytes were last pulled back, and why not if they were
    #: not. A null body cannot distinguish "never tried", "fetched and
    #: it was empty" and "the server refused" -- three different facts
    #: and only the last is about the asset.
    fetched_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    fetch_error: Mapped[str | None] = mapped_column(String(300))
    #: Whether the body looks machine-generated. None means nothing
    #: has looked.
    minified: Mapped[bool | None] = mapped_column(Boolean)
    #: The source map the file pointed at, if it pointed at one.
    sourcemap_url: Mapped[str | None] = mapped_column(Text)
    #: When the scanners last ran over this asset's files.
    scanned_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: How many distinct pages reference it.
    seen_on: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="1", default=1)

    project: Mapped[Project] = relationship()


class WebAssetFile(Base, TimestampMixin):
    """One FILE recovered from a web asset.

    The grain matters. A minified bundle is one URL and, once its
    source map is read, a hundred original files -- and a secret or a
    vulnerable call lives in one of those originals, at a real path.
    A finding that can only say "somewhere in app.min.js" has located
    nothing; one that says `src/auth/session.ts:40` is actionable.

    Three origins, kept apart rather than collapsed:

        raw          exactly what the server returned
        beautified   the raw bytes reformatted, when there is no map
        source       an original file out of a source map

    `beautified` is a rendering WE produced and `source` is what the
    developer wrote. Reporting a line number from the first as though
    it were the second would send somebody to a line that exists only
    in our copy.
    """
    __tablename__ = "web_asset_files"
    __table_args__ = (
        UniqueConstraint("asset_id", "origin", "path", name="uq_asset_file"),
        Index("ix_web_asset_files_unscanned", "project_id",
              postgresql_where=text(ASSET_FILE_UNSCANNED_SQL)),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("web_assets.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    origin: Mapped[str] = mapped_column(String(16))
    path: Mapped[str] = mapped_column(Text)
    body: Mapped[str | None] = mapped_column(Text)
    sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    bytes: Mapped[int | None] = mapped_column(Integer)
    #: When the scanners last ran over THIS file. Per file, not per
    #: asset, so a map that yields new sources on a later fetch gets
    #: them scanned without re-scanning the ninety that did not change.
    scanned_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))

    asset: Mapped[WebAsset] = relationship()


class FindingFile(Base):
    """A file that a finding of a code rule was seen in (app/fileidentity.py)."""
    __tablename__ = "finding_files"
    __table_args__ = (
        UniqueConstraint("vuln_id", "key", name="uq_finding_files_vuln_key"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    vuln_id: Mapped[int] = mapped_column(ForeignKey("vulns.id", ondelete="CASCADE"))
    #: sha256 of which file it is. Not of what is in it.
    key: Mapped[str] = mapped_column(String(64))
    #: NULL for a page. Gone with the asset.
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_assets.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(Text)
    path: Mapped[str] = mapped_column(Text)
    #: The file the finding's own location and evidence are about.
    main: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    #: Hashes of the code matched, space separated. Empty: not known, for the
    #: file of a finding from before this table.
    code: Mapped[str] = mapped_column(Text, default="", server_default="")
    seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class WebAssetEndpoint(Base, TimestampMixin):
    """A route a bundle references, that nothing linked to.

    A crawl finds what the application LINKS to; its JavaScript
    contains what it CALLS. The API routes, the admin paths and the
    pages behind a feature flag are all in the bundle and none of
    them is reachable by following anchors.

    **Deliberately not a `Vuln`.** An endpoint is not a finding, it
    is a place to go and look. Filing hundreds of them as
    vulnerabilities would bury the findings that are real.

    **And deliberately not a `WebAddress`.** Those are things
    observed answering. These are strings out of a bundle that may
    or may not exist -- "we found this referenced" has to stay
    distinguishable from "we requested this and it responded".
    """
    __tablename__ = "web_asset_endpoints"
    __table_args__ = (
        UniqueConstraint("asset_id", "value", name="uq_asset_endpoint"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("web_assets.id", ondelete="CASCADE"), index=True)
    file_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_asset_files.id", ondelete="CASCADE"), index=True)
    #: path | url
    kind: Mapped[str] = mapped_column(String(8))
    value: Mapped[str] = mapped_column(Text)
    #: The hostname, for URLs. A host found this way may itself be
    #: in scope under the engagement's rules; a path never is.
    host: Mapped[str | None] = mapped_column(String(255), index=True)


class WebAssetRef(Base):
    """One page loading one asset.

    The asset holds the bytes ONCE; this holds the fact that a
    particular page pulls it in. jQuery referenced by four hundred
    pages is one `WebAsset` carrying one copy of the file and four
    hundred of these, each a few dozen bytes — rather than four
    hundred copies of jQuery.

    That is also what makes "what does this page load" answerable at
    all. A count on the asset says how popular a library is; it
    cannot say which page is the one still on the old version.
    """
    __tablename__ = "web_asset_refs"
    # The uniqueness and the index are carried by a sha256 of page_url, NOT
    # the URL itself. page_url is unbounded Text, and a Postgres btree entry
    # caps near 2.7 KB -- a crawled page URL can blow past that (a login
    # redirect carrying a multi-kilobyte JWT stateToken is a real one), so a
    # btree on the raw URL makes the INSERT fail, not the query. Same fix as
    # web_addresses.url_hash (migration 7e1d79f1be45 / c4f954018e23).
    __table_args__ = (
        UniqueConstraint("asset_id", "page_url_hash", name="uq_asset_ref_page"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("web_assets.id", ondelete="CASCADE"), index=True)
    #: The target the page belongs to, where one is known. SET NULL
    #: rather than CASCADE: losing the target should not erase the
    #: record that the dependency was observed.
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), index=True)
    page_url: Mapped[str] = mapped_column(Text)
    #: sha256 of page_url, which is what the uniqueness and the index are
    #: keyed on -- the URL itself is unbounded and cannot sit in a btree.
    #: Computed with weburl.url_key, the same digest web_addresses.url_hash
    #: uses, so the two never disagree about what a URL hashes to.
    page_url_hash: Mapped[str] = mapped_column(String(64), index=True)

    asset: Mapped[WebAsset] = relationship()


#: How a target came to exist. One value today; the column is here
#: because the question "where did this come from" is asked of every
#: row sooner or later, and only the discovering code can answer it.
ORIGIN_SOURCES = (
    "asset",        # named in the code of a web asset this project fetched
)


class TargetShare(Base, TimestampMixin):
    """A target that also belongs to a second engagement.

    **One live row, two projects.** The target keeps its `project_id`
    -- the project that holds it, which matters only for bookkeeping --
    and each row here makes it a member of another project as well.
    Services, findings, web exchanges, notes and Ghost results hang
    off the TARGET, so they are the same in every project it belongs
    to: an import from either side is seen by both, which is what
    "shared" was asked to mean.

    **Membership is symmetric.** Every query that asks "the targets of
    project P" goes through `app/targetshare.py`, which answers owned OR
    shared, so nothing downstream can tell the two apart. Removing it
    from the holding project hands it to a remaining member rather than
    deleting it; see `targetshare.leave`.

    This deliberately relaxes the rule the rest of the schema keeps --
    one engagement per row -- and only through a deliberate act: admin
    on both projects, typed confirmation when the clients differ, and an
    audit entry. `app/merge.py` still refuses to fold two targets of
    different engagements together; sharing is a link, never a merge.
    """
    __tablename__ = "target_shares"
    __table_args__ = (
        UniqueConstraint("target_id", "project_id",
                         name="uq_target_share_target_project"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Both indexed: the cascade deletes through each of them, and the
    #: membership predicate reads by project on every target query.
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    shared_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))


class DnsRecord(Base):
    """One DNS resource record seen at a target's name. app/dnsrecords.py.

    Every type the Ghost asks for (A through URI, plus TXT at _dmarc.),
    so `name` is the record's owner as answered -- usually the target's
    host, but a CNAME chain or `_dmarc.` puts others here too.
    """
    __tablename__ = "dns_records"
    __table_args__ = (UniqueConstraint("target_id", "rtype", "name", "value_sha",
                                       name="uq_dns_record"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    rtype: Mapped[str] = mapped_column(String(12), index=True)
    name: Mapped[str] = mapped_column(String(255))
    value: Mapped[str] = mapped_column(Text)
    #: SHA-256 of `value`, for the unique key: a TXT record can be longer
    #: than an index entry may be.
    value_sha: Mapped[str] = mapped_column(String(64))
    ttl: Mapped[int | None] = mapped_column(Integer)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Tag(Base, TimestampMixin):
    """A free-text tag on a target, a finding or a service.

    Whatever the operator types, kept as typed (trimmed, nothing else):
    "phase 2", "Needs retest", "owned by J". Matched exactly.

    One row per (thing, tag). The thing is named twice on purpose:
    `entity_type`/`entity_id` is what is unique and what the API
    speaks, and exactly one of the three foreign keys is set so that
    deleting the thing deletes its tags rather than leaving them
    pointing at nothing. Tags hang off the row, not the project, so a
    shared target carries the same tags in every engagement it is in.
    """
    __tablename__ = "tags"
    __table_args__ = (
        UniqueConstraint("entity_type", "entity_id", "tag",
                         name="uq_tag_entity_tag"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: target | vuln | service
    entity_type: Mapped[str] = mapped_column(String(8), index=True)
    entity_id: Mapped[int] = mapped_column(Integer, index=True)
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    vuln_id: Mapped[int | None] = mapped_column(
        ForeignKey("vulns.id", ondelete="CASCADE"), index=True)
    service_id: Mapped[int | None] = mapped_column(
        ForeignKey("services.id", ondelete="CASCADE"), index=True)
    tag: Mapped[str] = mapped_column(String(200), index=True)
    created_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))


class Fact(Base, TimestampMixin):
    """One entry in an engagement's working memory (app/factgraph.py).

    The agent and its workers have no structured state beyond the chat
    thread, so a campaign loses its reasoning the moment tool results fall
    out of context. A Fact is a durable note any worker in the engagement
    can write and read back: a `fact` observed, an `intent` to pursue, or a
    `hint` worth recalling. Keyed by `subject` (usually a host, a product,
    or a technique) so a later worker can ask "what do we know about X".

    Scoped to the project, hard: every read filters on `project_id`, so one
    engagement's working memory is invisible to another -- the same
    isolation the agent's tool layer enforces everywhere else.
    """
    __tablename__ = "facts"

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False,
        index=True)
    #: fact | intent | hint
    kind: Mapped[str] = mapped_column(String(8), nullable=False, index=True)
    #: What the fact is ABOUT -- a host, a product, a technique. Indexed so
    #: `read_facts(subject=...)` is cheap.
    subject: Mapped[str] = mapped_column(String(200), nullable=False,
                                         index=True)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    #: Who wrote it -- a worker name or tool, for provenance. Free text.
    source: Mapped[str | None] = mapped_column(String(64))


#: Who wrote a log book entry. `manual` is a person in the UI or the
#: API with a session; `assistant` the in-product agent; `mcp` an API
#: key (the operator's own MCP client, usually); `ghost` and `system`
#: are the automatic entries `app/logbook.record_auto` writes; `planner`
#: is the autonomous planner (feat-06), kept distinct so a goal/intent it
#: wrote on its own is never read as an operator's or the chat agent's.
LOGBOOK_SOURCES = ("manual", "assistant", "mcp", "ghost", "system",
                   "planner")
#: What came of the attempt. `inconclusive` is "it ran and proved
#: nothing" -- the could-not-test answer -- and must stay distinct from
#: `failure`, which is "it ran and did not work". `info` is a record
#: that something was done with no pass/fail to it (a replay sent).
LOGBOOK_OUTCOMES = ("success", "failure", "partial", "inconclusive", "info")


class LogbookEntry(Base, TimestampMixin):
    """One thing somebody (or something) TRIED against a target, and how
    it went.

    Not the timeline. `events` is everything that happened to a target,
    most of it written by importers; a scan finishing is an event. This
    is narrower and deliberate: an attempt, with an outcome, written so
    the next person -- or the next model -- going through the target
    can see what has been tried and not try it again. A failed attempt
    is the half nothing else records: a finding exists only when
    something worked, and "SQLi on /login was tried with sqlmap level 5
    and got nowhere" is otherwise lost the moment the tester's terminal
    closes.

    Hangs off the TARGET, like notes, so a shared target shows the same
    log book in every engagement it belongs to (see `TargetShare`).
    `project_id` is provenance -- the engagement it was written in --
    not visibility.
    """
    __tablename__ = "target_logbook"
    __table_args__ = (
        Index("ix_target_logbook_target_created", "target_id", "created_at"),
        CheckConstraint("hands_on_minutes >= 0", name="ck_target_logbook_hands_on_minutes"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    author_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    #: LOGBOOK_SOURCES
    source: Mapped[str] = mapped_column(String(16), default="manual",
                                        server_default="manual")
    #: A username, "assistant(alice)", an API key's name, a ghost's name.
    actor: Mapped[str | None] = mapped_column(String(128))
    #: One line: "SQLi on /login username param".
    action: Mapped[str] = mapped_column(String(200))
    #: LOGBOOK_OUTCOMES
    outcome: Mapped[str] = mapped_column(String(16), index=True)
    #: Short category -- sqli, auth, recon -- lowercased. What
    #: `logbook_check` matches exactly.
    technique: Mapped[str | None] = mapped_column(String(64), index=True)
    #: Markdown. Commands run, payloads, why it failed.
    detail: Mapped[str | None] = mapped_column(Text)
    #: Operator-reported hands-on time. NULL means not reported; never
    #: infer it from an automated task's runtime or timestamps.
    hands_on_minutes: Mapped[int | None] = mapped_column(Integer)
    # References. Plain integers rather than foreign keys: the thing an
    # entry points at may be deleted (a web row pruned, a task purged)
    # and the record that it was tried must outlive it.
    port: Mapped[int | None] = mapped_column(Integer)
    url: Mapped[str | None] = mapped_column(Text)
    web_id: Mapped[int | None] = mapped_column(Integer)
    task_id: Mapped[int | None] = mapped_column(Integer)
    vuln_id: Mapped[int | None] = mapped_column(Integer)
    poc_id: Mapped[int | None] = mapped_column(Integer)
    #: JSON list of short strings.
    tags: Mapped[str | None] = mapped_column(Text)
    #: Set only on automatic entries: "poc-task:123", "replay-task:45".
    #: Unique, so one PoC run or one replay is one entry however many
    #: times its result is delivered.
    auto_key: Mapped[str | None] = mapped_column(String(64), unique=True)


class TargetOrigin(Base, TimestampMixin):
    """Where a target was discovered, as recorded by whatever found it.

    A bucket named in a JavaScript bundle is not reachable from any
    CIDR, nothing links to it, and no port scan meets it: the file
    that mentions it is the ONLY reason we know it exists. Without
    this table the target arrives in the list with no account of
    itself, and the first question an operator asks -- "where did
    this come from" -- has no answer anywhere in the system.

    **Absent is not nothing.** A target with no row here was not
    found to come from nowhere; nothing recorded where it came from.
    Rows created before this table existed, and targets typed in by
    hand or loaded from a scan import, all have none, and the UI says
    "not recorded" rather than "none" for exactly that reason.

    **Snapshots beside the foreign keys, deliberately.** `asset_id`
    and `file_id` are `SET NULL`: an asset re-fetched, superseded or
    deleted must not take the provenance with it. The URL and path
    are copied in at discovery time so the answer survives the row it
    came from.
    """
    __tablename__ = "target_origins"
    __table_args__ = (
        # One row per (target, place it was found in). A sweep sees
        # the same bundle every pass; without this the table grows
        # without bound while saying nothing new.
        #
        # Keyed on a digest rather than the URL itself: a Postgres
        # btree entry caps near 2.7 KB and bundle URLs run past it,
        # so the index cannot carry the text. Same reason, and same
        # shape, as `web_addresses.url_hash`.
        UniqueConstraint("target_id", "origin_hash", name="uq_target_origin"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: Indexed, and not only for reads: deleting a project deletes its
    #: targets, and every delete goes through this key.
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    #: One of ORIGIN_SOURCES.
    source: Mapped[str] = mapped_column(String(16))

    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_assets.id", ondelete="SET NULL"), index=True)
    file_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_asset_files.id", ondelete="SET NULL"), index=True)
    #: The asset the identifier was read out of, copied in at
    #: discovery so it outlives `asset_id`.
    asset_url: Mapped[str | None] = mapped_column(Text)
    #: Which recovered file inside that asset -- `src/config.ts` in a
    #: source map beats "somewhere in app.min.js".
    file_path: Mapped[str | None] = mapped_column(Text)
    #: The page that loads that asset, where one is known. This is
    #: the "site it came from" an operator means.
    page_url: Mapped[str | None] = mapped_column(Text)
    #: sha256 over (source, asset_url, file_path). See the constraint.
    origin_hash: Mapped[str] = mapped_column(String(64), index=True)


# ======================================================= domain discovery
#: How a candidate hostname was arrived at. Recorded because the reader's
#: first question about a suggested name is always "why do you think so".
CANDIDATE_SOURCES = (
    "sibling",      # another name under the same registrable domain
    "label",        # a first label seen elsewhere in the estate, applied here
    "sequence",     # web01 -> web02
    "environment",  # prod -> uat/dev/staging
    "certificate",  # a SAN from a TLS certificate we already captured
    "reference",    # a hostname appearing in captured content or a CNAME
)

CANDIDATE_STATES = ("new", "accepted", "rejected", "exists")


class DomainSearch(Base, TimestampMixin):
    """A domain this project has already handed to enumeration.

    Written for the offline candidate generator, then orphaned when that
    went and enumeration became amass on a Ghost. It was kept rather than
    dropped — a table drop cannot be undone, and the rows were somebody's
    record of what had been run — and it is in use again: every domain
    `/api/domains/enumerate` queues an amass task for gets a row here,
    and Kitchen Sink Lookup reads them to avoid re-queueing a zone it has
    already enumerated.

    **A row means "handed to amass", not "amass finished".** It is
    written when the task is queued, because the thing being prevented is
    a duplicate task, and a run that fails is still a run somebody has to
    decide to repeat. "Rescan already scanned domains" on the request is
    what repeats it.

    `candidates_found` belongs to the generator and stays 0. Amass files
    what it finds as targets directly, so there are no candidate rows to
    count — the column is left rather than repurposed, because a number
    that silently changed meaning is worse than one that is honestly
    zero.
    """
    __tablename__ = "domain_searches"
    __table_args__ = (
        UniqueConstraint("project_id", "domain", name="uq_domsearch_project_domain"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    domain: Mapped[str] = mapped_column(String(255), index=True)
    runs: Mapped[int] = mapped_column(Integer, default=0)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    candidates_found: Mapped[int] = mapped_column(Integer, default=0)
    #: Names already known at the time of the last run, so a later run can
    #: report what is genuinely new rather than re-listing the estate.
    known_at_last_run: Mapped[int] = mapped_column(Integer, default=0)
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    note: Mapped[str | None] = mapped_column(Text)


class ScanCandidate(Base, TimestampMixin):
    """One thing a Ghost check is worth running against, once.

    Written by `webscans.sweep` and queued by the standing orders. The
    unique key is the dedupe: see that module for what makes two addresses
    the same thing to check.
    """
    __tablename__ = "scan_candidates"
    __table_args__ = (
        UniqueConstraint("project_id", "kind", "subject_key",
                         name="uq_scan_candidate"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Led by the unique constraint's index, so it needs none of its own.
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(32))
    #: sha256: the key itself holds a URL, which can be too long to index.
    subject_key: Mapped[str] = mapped_column(String(64))
    #: With any token taken out.
    url: Mapped[str] = mapped_column(Text)
    #: The exchange it was seen in, and which token of it. Not foreign keys:
    #: a check that ran stays run when the exchange is deleted.
    web_id: Mapped[int | None] = mapped_column(Integer)
    token: Mapped[str | None] = mapped_column(String(16))
    #: When a task was queued for it, and which.
    queued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    task_id: Mapped[int | None] = mapped_column(Integer)
    #: When the scope gate last refused it, which sends it to the back.
    looked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DomainCandidate(Base, TimestampMixin):
    """A hostname worth trying, and why.

    Generated offline from what the project already holds — no lookups, no
    packets. Promotion to a real Target is a deliberate act, because a
    guessed name is a hypothesis and an inventory row is a claim.
    """
    __tablename__ = "domain_candidates"
    __table_args__ = (
        UniqueConstraint("project_id", "name", name="uq_domcand_project_name"),
        Index("ix_domcand_project_state", "project_id", "state"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255), index=True)
    root_domain: Mapped[str] = mapped_column(String(255), index=True)
    source: Mapped[str] = mapped_column(String(16), index=True)
    #: 0-100. A ranking hint only — it is derived from how the name was
    #: reached and how often the pattern recurs, not from any evidence the
    #: host exists.
    score: Mapped[int] = mapped_column(Integer, default=0, index=True)
    reason: Mapped[str | None] = mapped_column(String(500))
    state: Mapped[str] = mapped_column(String(16), default="new", index=True)
    #: How many separate generation runs proposed it. A name three different
    #: patterns agree on is a better bet than one only a sequence produced.
    times_seen: Mapped[int] = mapped_column(Integer, default=1)
        # Indexed because it is a foreign key we may delete through:
        # CLAUDE.md records a delete through an unindexed FK scanning
        # the whole child table per row. See `e7a3f92c81d4`.
    decided_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


#: What a `DiscoveredAsset.kind` may be. An FQDN or an IP is a name or an
#: address the engagement SAW but is not testing; a cloud bucket is one
#: read out of a page asset. Three because the evidence differs: an FQDN/IP
#: comes from a DNS answer (the task holds the blob), a cloud identifier
#: from a file at a byte offset.
DISCOVERED_KINDS = ("fqdn", "ip", "cloud")


class DiscoveredAsset(Base, TimestampMixin):
    """Something we found but are NOT testing — collateral damage.

    A reverse lookup on an in-scope address answers with names the scope
    list bars; a forward lookup returns addresses outside it; a JS bundle
    names a bucket that belongs to a vendor. Each is a real sighting with
    real provenance, and until now each was refused and dropped — the
    reason went into one API response and nowhere a second operator could
    read it.

    This is the record of the refusal: the asset, where it was seen, and
    whether the scope list named it explicitly (`barred`, matched an
    out-of-scope entry) or merely did not admit it (`barred=False`, it is
    outside an in-list). It is deliberately NOT a target and NOT a
    `DomainCandidate`: a candidate is an in-scope hypothesis waiting to be
    promoted, this is an out-of-scope sighting waiting to be judged. The
    "Collateral Damage" view reads it; the two actions on a row add it to
    the in- or out-of-scope list (and in-scope also spawns a target).

    Keyed on `(project_id, kind, value_hash)` — one row per asset per
    project, `times_seen` counting the sightings. `value` is unbounded
    Text (an ARN or a long bucket name exceeds any VARCHAR worth setting)
    with `value_hash` carrying the uniqueness and the index, the same
    shape `WebAddress.url`/`url_hash` uses for the 2.7 KB btree cap.
    """
    __tablename__ = "discovered_assets"
    __table_args__ = (
        UniqueConstraint("project_id", "kind", "value_hash",
                         name="uq_discovered_asset"),
        Index("ix_discasset_project_kind", "project_id", "kind"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(8))            # DISCOVERED_KINDS
    value: Mapped[str] = mapped_column(Text)
    #: sha256(value) — the uniqueness and the index live here because the
    #: value itself can be longer than a btree entry may be.
    value_hash: Mapped[str] = mapped_column(String(64), index=True)
    #: The cloud provider, for `kind="cloud"`; null otherwise.
    provider: Mapped[str | None] = mapped_column(String(32))
    #: The runner or path that saw it: a task kind (reverse_ip, nslookup,
    #: dnsx) or "asset" for a cloud identifier read from a page bundle.
    source: Mapped[str] = mapped_column(String(24))
    #: The scope sentence that explains the refusal, as the operator would
    #: read it before editing the list.
    reason: Mapped[str | None] = mapped_column(String(500))
    #: True when the value matched an EXPLICIT out-of-scope entry (scope
    #: verdict BARRED), as opposed to merely not being admitted by an
    #: in-list (OUTSIDE). Drives the "Explicitly Out of Scope" column.
    #: Server-default False so existing rows adopt it with no rewrite; the
    #: read path recomputes it live so a scope edit is reflected at once.
    barred: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false")

    # --- provenance: where it was seen, enough to open and highlight ----
    #: The name or address it was seen alongside (the lookup subject).
    seen_near: Mapped[str | None] = mapped_column(Text)
    #: The DNS task whose output names it — the blob the evidence view
    #: shows for an fqdn/ip. SET NULL: the sighting outlives the task.
    task_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_tasks.id", ondelete="SET NULL"), index=True)
    #: The page asset and file a cloud identifier was read from, plus the
    #: offset of the match, so the evidence view opens the file and
    #: highlights the exact span.
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_assets.id", ondelete="SET NULL"), index=True)
    file_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_asset_files.id", ondelete="SET NULL"), index=True)
    asset_url: Mapped[str | None] = mapped_column(Text)
    file_path: Mapped[str | None] = mapped_column(Text)
    page_url: Mapped[str | None] = mapped_column(Text)
    match_offset: Mapped[int | None] = mapped_column(Integer)
    match_text: Mapped[str | None] = mapped_column(String(200))

    # --- put here by a person, not by a sighting (#52) -------------------
    #: When somebody moved it here, and who. NULL: only ever sighted.
    moved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    moved_by: Mapped[str | None] = mapped_column(String(128))
    #: Why, in their words. Not `reason`, which each sighting rewrites.
    moved_reason: Mapped[str | None] = mapped_column(Text)
    #: The target this was. The row itself is untouched, with its findings
    #: and log book; while `moved_at` is set it is left out of THIS project's
    #: target lists. Per project, because a target can be shared.
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), index=True)
    #: The exclusion the move added, so that moving back can take it off.
    scope_entry_id: Mapped[int | None] = mapped_column(
        ForeignKey("project_scope.id", ondelete="SET NULL"), index=True)

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)
    times_seen: Mapped[int] = mapped_column(Integer, default=1)


#: queued -> running -> ready | failed. Nothing moves backwards.
#: The retired generator's statuses. Nothing writes these any more; the
#: reader in app/reports/legacy.py still displays rows that carry them.
REPORT_STATUSES = ("queued", "running", "ready", "failed")
REPORT_KINDS = ("executive", "findings", "full")

#: The `reports.*` columns the retired generator owned. Kept on the table
#: (dropping them would destroy data on a populated install) and never
#: written by the new store. Named once here so the reader and the
#: migration-adjacent tools agree on what "legacy" means.
LEGACY_REPORT_COLUMNS = ("kind", "fmt", "status", "requested_by", "started_at",
                         "finished_at", "error", "content", "size_bytes",
                         "summary", "emailed_to", "email_error")

#: A report with any of these set is a record of the generator's work. The
#: new store sets none of them, so "does this row have a status?" is the
#: question that separates the two without a flag column nobody backfills.
LEGACY_REPORT_MARKER = "status"


class LegacyReportRender(Base):
    """A generated PDF or DOCX, as the retired generator kept it.

    Renamed from `report_renders` by migration a7c1e4d92b60 -- a rename,
    not a drop, because the bytes are the only copy some installs have of
    a deliverable they sent. Nothing reads this table through the API any
    more; `app/reports/legacy.py` reads it for the one thing still owed:
    letting somebody fetch a file the tool generated for them.

    LargeBinary rather than Text: a PDF contains NUL, and Postgres rejects
    NUL in a text column. That difference has bitten this project before.
    """
    __tablename__ = "legacy_report_renders"
    __table_args__ = (
        UniqueConstraint("report_id", "fmt", name="uq_report_render"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    # A real FK, and `index=True` so the model asks for exactly the index
    # the migration leaves behind. Both were renamed with the table (see
    # the migration) rather than left carrying `report_renders` in their
    # names, because a differently-named index reads to `alembic check`
    # as missing, and the fix someone reaches for next is to add a second.
    report_id: Mapped[int] = mapped_column(
        ForeignKey("reports.id", ondelete="CASCADE"), index=True)
    fmt: Mapped[str] = mapped_column(String(8))
    data: Mapped[bytes] = mapped_column(LargeBinary)
    bytes: Mapped[int] = mapped_column(Integer)
    rendered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False)


class ReportPack(Base, TimestampMixin):
    """A pack's identity. Its rules live in `report_pack_revisions`.

    A pack is either global (project_id NULL, managed by an admin on the
    config screen) or owned by one project. The slug is unique *within*
    that scope -- two projects may both have a pack called
    `individual-finding`, because each cloned the starter independently.

    **Scope uniqueness is an expression index**, `uq_report_packs_scope_slug`
    over `(COALESCE(project_id, 0), slug)`, because a plain UNIQUE does not
    stop two globals sharing a slug: in SQL NULL <> NULL, so the constraint
    would never fire for the rows it matters most for. SQLAlchemy cannot
    describe that index from the model, so it is declared here as a raw
    Index and named in `REPORT_PACK_BTREE_TEXT` for Alembic to ignore.
    """
    __tablename__ = "report_packs"
    __table_args__ = (
        Index("uq_report_packs_scope_slug",
              text("COALESCE(project_id, 0)"), "slug", unique=True),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    slug: Mapped[str] = mapped_column(String(60))
    name: Mapped[str] = mapped_column(String(200))
    #: True for the clone of a shipped starter. Read-only through the API:
    #: editing it would change the meaning of "this report followed the
    #: starter" for every report pinned to it.
    builtin: Mapped[bool] = mapped_column(Boolean, default=False,
                                          server_default=false())
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)


class ReportPackRevision(Base):
    """One immutable version of a pack: manifest, documents, and a digest.

    Immutable on purpose. A report pins one of these ids, and the whole
    value of that pin is that the rules it cites cannot change underneath
    it. Editing a pack appends a revision; it never updates one.
    """
    __tablename__ = "report_pack_revisions"
    __table_args__ = (
        UniqueConstraint("pack_id", "revision",
                         name="uq_report_pack_revisions_pack_rev"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    pack_id: Mapped[int] = mapped_column(
        ForeignKey("report_packs.id", ondelete="CASCADE"), index=True)
    revision: Mapped[int] = mapped_column(Integer)
    #: The PackManifest as JSON: required sections, severity labels,
    #: language, and any free-form rules. JSONB so an operator can query
    #: "which packs require an Evidence section" without a migration.
    manifest: Mapped[dict] = mapped_column(JSONB)
    #: path -> text for every document in the pack.
    documents: Mapped[dict] = mapped_column(JSONB)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    note: Mapped[str | None] = mapped_column(Text)
    author: Mapped[str | None] = mapped_column(String(200))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False)


class ReportBlob(Base):
    """File content, stored once per distinct sha256.

    Content-addressed because the same screenshot attached to three
    revisions is one blob. That is not an optimisation here so much as a
    correctness property: deduplication is by what the bytes ARE, never
    by name, so two files called `screenshot.png` with different content
    cannot collide.

    **Encryption.** When a blob key is configured (env
    `ODDJOB_REPORT_KEY` or the `report.blob_key` setting, supplied
    externally -- this never generates one), `ciphertext` holds AES-256-GCM
    output, `nonce` the 12-byte IV as hex, and `key_version` the version
    the key was registered under. With no key the plain bytes are stored
    and `key_version` is NULL: that is a decision the operator made by not
    configuring one, and the API says so on every response rather than
    implying encryption that is not there. See app/reports/blobs.py.
    """
    __tablename__ = "report_blobs"
    __table_args__ = (UniqueConstraint("sha256", name="uq_report_blobs_sha256"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    mime: Mapped[str] = mapped_column(String(120))
    size: Mapped[int] = mapped_column(Integer)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[str | None] = mapped_column(String(64))
    key_version: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False)


class Report(Base, TimestampMixin):
    """A customer-facing report. The row is the report's identity and
    current state; its text is in `ReportRevision`.

    **This is the table the retired generator wrote to as well.** Those
    columns (`kind`, `status`, `content`, ...) are still here and still
    populated on an older install, because a generated deliverable is a
    record of work done and dropping it silently is not on. The new store
    leaves them null. `LEGACY_REPORT_MARKER` is how the two are told
    apart; `app/reports/legacy.py` is the only reader.
    """
    __tablename__ = "reports"
    __table_args__ = (
        Index("ix_reports_project_status", "project_id", "status"),
        Index("ix_reports_project_archived", "project_id", "archived_at"),
        UniqueConstraint("project_id", "number", name="uq_reports_project_number"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)

    # ---- the new store. `title` is shared with the generator on purpose:
    # it is the one column both understand, and reusing it means the list
    # can sort and display generated rows beside authored ones without a
    # union of two shapes.
    title: Mapped[str] = mapped_column(String(300))
    slug: Mapped[str | None] = mapped_column(String(120))
    number: Mapped[int | None] = mapped_column(Integer)
    position: Mapped[int | None] = mapped_column(Integer)
    #: The revision number of the newest ReportRevision. Optimistic
    #: concurrency reads against this: a save carrying a different
    #: `expected_revision` is a 409, not a silent overwrite. Carries a
    #: server default because the migration had to add it to a populated
    #: table, and a model that says otherwise makes `alembic check` report
    #: a drift that is only a disagreement about spelling.
    revision: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    pack_revision_id: Mapped[int | None] = mapped_column(
        ForeignKey("report_pack_revisions.id", name="fk_reports_pack_revision_id"), index=True)
    archived_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), index=True)
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)

    # ---- the retired generator's columns. Never written by this store.
    kind: Mapped[str | None] = mapped_column(String(16), index=True)
    fmt: Mapped[str | None] = mapped_column(String(8))
    status: Mapped[str | None] = mapped_column(String(16), index=True)
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)
    content: Mapped[str | None] = mapped_column(Text)
    size_bytes: Mapped[int | None] = mapped_column(Integer)
    summary: Mapped[str | None] = mapped_column(Text)
    emailed_to: Mapped[str | None] = mapped_column(String(255))
    email_error: Mapped[str | None] = mapped_column(String(500))


class ReportRevision(Base):
    """One immutable version of a report's text.

    Every save appends one. The alternative -- a single mutable body -- is
    what makes "restore" impossible and "what did we send them" unanswerable
    six months later. `sha256` is over the exact markdown bytes, so a
    revision's content can be checked without trusting the row.
    """
    __tablename__ = "report_revisions"
    __table_args__ = (
        UniqueConstraint("report_id", "revision",
                         name="uq_report_revisions_report_rev"),
        CheckConstraint("severity IN ('critical','high','medium','low','info')",
                        name="ck_report_revision_severity"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    report_id: Mapped[int] = mapped_column(
        ForeignKey("reports.id", ondelete="CASCADE"), index=True)
    revision: Mapped[int] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str | None] = mapped_column(String(16))
    # The server defaults match the migration, which had to give them
    # because the column is NOT NULL on a table that may already have rows.
    # A model that omits them makes `alembic check` call it drift.
    markdown: Mapped[str] = mapped_column(Text, default="", server_default="")
    sha256: Mapped[str] = mapped_column(String(64))
    #: The pack revision this text was written under, pinned. A referenced
    #: revision cannot be deleted, even after a report upgrades or is archived.
    pack_revision_id: Mapped[int | None] = mapped_column(
        ForeignKey("report_pack_revisions.id", name="fk_report_revisions_pack_revision_id"),
        index=True)
    author: Mapped[str | None] = mapped_column(String(200))
    #: Where the text came from: "create" | "edit" | "restore" | "import".
    source: Mapped[str] = mapped_column(String(16), default="edit",
                                        server_default="edit")
    change_note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False)


class SlackReportThread(Base):
    """A Slack thread a report was drafted into (#8).

    Replies in that thread are edit instructions for THIS report, so the
    link is kept durably rather than guessed from the thread's text.
    """
    __tablename__ = "slack_report_threads"
    __table_args__ = (
        UniqueConstraint("channel", "thread_ts", name="uq_slack_report_thread"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    channel: Mapped[str] = mapped_column(String(32))
    thread_ts: Mapped[str] = mapped_column(String(32))
    report_id: Mapped[int] = mapped_column(
        ForeignKey("reports.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ReportRevisionTarget(Base):
    """The target and its label as recorded in an immutable report revision.

    Removing a target must not rewrite what a historical report said about it.
    The link may become null; the recorded label remains part of the report.
    """
    __tablename__ = "report_revision_targets"
    __table_args__ = (
        UniqueConstraint("revision_id", "target_id", name="uq_report_revision_target"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    revision_id: Mapped[int] = mapped_column(
        ForeignKey("report_revisions.id", ondelete="CASCADE"), index=True)
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), index=True)
    label: Mapped[str] = mapped_column(Text)


class ReportFile(Base):
    """A file attached to one report revision, under a path inside the pack.

    `path` is what the zip lays out under images/, evidence/ or
    companion/, and it is unique per revision so two attachments cannot
    silently overwrite each other on export.
    """
    __tablename__ = "report_files"
    __table_args__ = (
        UniqueConstraint("revision_id", "path", name="uq_report_files_rev_path"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    revision_id: Mapped[int] = mapped_column(
        ForeignKey("report_revisions.id", ondelete="CASCADE"), index=True)
    #: RESTRICT, not CASCADE: a blob may be shared by several attachments,
    #: and deleting one attachment must not remove bytes another still
    #: points at. The API never deletes a blob directly.
    blob_id: Mapped[int] = mapped_column(
        ForeignKey("report_blobs.id", ondelete="RESTRICT"), index=True)
    path: Mapped[str] = mapped_column(String(255))
    #: "image" | "evidence" | "companion" -- which directory it lands in.
    kind: Mapped[str] = mapped_column(String(16))
    caption: Mapped[str | None] = mapped_column(String(500))
    position: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False)


#: What a report event can be. Share state is derived from `share` events
#: AND the current revision -- never stored, so it cannot drift.
REPORT_EVENT_KINDS = ("share", "edit", "restore", "archive", "download",
                      "attach", "create")


class ReportEvent(Base):
    """Append-only history for one report: shares, edits, downloads, restores.

    Two readers, one table, on purpose. The activity panel shows all of
    it; the share state ("Never shared" / "Shared" / "Changed since
    shared") is the newest `share` event's revision compared against the
    report's current one. Storing the share state instead would mean
    updating it on every save and getting it wrong the first time a save
    path was added.
    """
    __tablename__ = "report_events"
    __table_args__ = (
        Index("ix_report_events_report_at", "report_id", "at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    report_id: Mapped[int] = mapped_column(
        ForeignKey("reports.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16), index=True)
    #: The report revision in effect when the event happened. Nullable
    #: because a create precedes any revision and a download of an
    #: archived row has none.
    revision: Mapped[int | None] = mapped_column(Integer)
    actor: Mapped[str | None] = mapped_column(String(200))
    #: For a share: who it went to, as a LABEL the caller supplied
    #: ("ACME security team"), never an address this tool would mail.
    recipient: Mapped[str | None] = mapped_column(String(200))
    channel: Mapped[str | None] = mapped_column(String(40))
    at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False)
    detail: Mapped[str | None] = mapped_column(Text)


#: What a shell session can be. `open` means the socket is up and a
#: command sent now would reach it; everything else is history.
SHELL_STATES = ("open", "closed", "lost")


class ShellSession(Base, TimestampMixin):
    """A reverse shell a Ghost caught, and the record of what was done on it.

    Distinct from `Implant`, which is a callback IMPORTED from
    somebody else's framework -- a Cobalt Strike beacon, a Mythic
    callback -- and is a record of a session Oddjob never held. This
    is one Oddjob is holding: a socket on a Ghost, right now, that
    commands go down and output comes back from.

    **It belongs to a target, because that is the point.** A shell is
    the strongest evidence an engagement produces about a host and it
    is routinely the least well recorded -- it lives in a terminal
    scrollback on one operator's laptop and is gone. Filing the
    session against the target means "what did we do on this box" has
    an answer in the same place as "what is open on it".

    The listener is on the GHOST, not here. Oddjob has no inbound
    path to a client's estate and should not have one; the Ghost is
    already the thing sitting on infrastructure the engagement chose,
    and it already holds a websocket out to this server. See
    `app/shelltunnel.py`.
    """
    __tablename__ = "shell_sessions"
    __table_args__ = (
        Index("ix_shell_sessions_project_state", "project_id", "state"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Denormalised from the target so the C2 list is one query. A
    #: session is always on a target and a target is always in one
    #: project, so this cannot drift -- and the list reads by project
    #: and state, which is an index this table can have and the join
    #: cannot.
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: Nullable: a callback can arrive from an address the project has
    #: no target for, and refusing it would throw away a live shell
    #: because the inventory was behind. The session is filed against
    #: the target as soon as one exists.
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), index=True)
    #: Which Ghost is holding the socket. SET NULL rather than
    #: CASCADE: losing the agent record should not erase what was
    #: done through it.
    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL"), index=True)

    #: `reverse` | `host` | `jail`. A `reverse` session is a callback the
    #: Ghost CAUGHT on a listener -- the original meaning of this table,
    #: and the default so every existing row stays one. A `host` session
    #: is one the operator OPENED, outward, to the Ghost's own login
    #: shell on the box the engagement provisioned; it has no peer, no
    #: listener and no probe, and it belongs to no target because the
    #: Ghost's own box is not one.
    #:
    #: A `jail` session is a `host` shell with a leash. It is still a
    #: terminal on OUR own box -- so it never flips a target's pwned flag,
    #: same as `host` -- but the Ghost confines its egress, with an
    #: iptables owner rule on a dedicated uid, to the addresses in
    #: `jail_cidrs` and nothing else, and files it AGAINST the target it
    #: is leashed to (`target_id`). The point is a scoped, audited hands-
    #: on session: a reachable-only-to-this-host terminal whose whole
    #: transcript lands on the target, where "what did we do to this box"
    #: is answered beside "what is open on it".
    #:
    #: The distinction is load-bearing. A `reverse` shell lands from a
    #: client's estate and IS the compromise -- it flips the target's
    #: pwned flag. `host` and `jail` are terminals on our own attack
    #: infrastructure and must never do that, so the kind is what the
    #: caught-shell paths check before touching a target.
    kind: Mapped[str] = mapped_column(
        String(16), default="reverse", server_default="reverse",
        nullable=False)

    #: Where the callback came FROM, as the Ghost saw it, and the
    #: port it landed on. Both recorded because "a shell arrived on
    #: 443 from 203.0.113.9" is the whole provenance of the session.
    #: Both NULL on a `host` session: it did not arrive, it was opened.
    peer: Mapped[str | None] = mapped_column(String(64))
    listen_port: Mapped[int | None] = mapped_column(Integer)

    state: Mapped[str] = mapped_column(
        String(16), default="open", server_default="open", index=True)

    #: pending | shell | scanner | silent -- whether anything on the
    #: far end behaves like a shell. See `app/shellprobe.py`.
    #:
    #: A listener open to the internet catches scanners as well as
    #: payloads, and on this fleet the scanners outnumbered the
    #: shells four to one within hours. This is what lets the list
    #: hide them without deleting them.
    #:
    #: `silent` is kept and SHOWN. A real shell can be slow, or
    #: speak its own protocol, or have lost our probe -- hiding it
    #: would make an absence of evidence into evidence.
    #: Whether the Ghost terminated TLS for this callback.
    #:
    #: A property of the SESSION, not of the listener: one port
    #: takes both, decided per connection from the first bytes. An
    #: operator needs it because it says whether the shell crossed
    #: the client's network in cleartext, where their monitoring --
    #: and anybody else's -- could read every command.
    encrypted: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false")
    probe: Mapped[str] = mapped_column(
        String(16), default="pending", server_default="pending", index=True)
    #: Why it was judged that way, in words an operator can check:
    #: "sent an HTTP request (GET / HTTP/1.1), not shell output".
    probe_note: Mapped[str | None] = mapped_column(String(200))
    #: Last time anything crossed the socket in either direction.
    #: Distinct from `updated_at`, which moves when somebody renames
    #: the session.
    last_seen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    closed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: What the operator calls it. Null until somebody names one.
    label: Mapped[str | None] = mapped_column(String(200))

    #: The egress leash for a `jail` session: the target's known
    #: addresses, comma-separated (v4 and v6, host IPs or CIDRs), that the
    #: Ghost's iptables rule allows the jailed shell to reach -- everything
    #: else is rejected. Computed from the target when the session opens
    #: and sent to the Ghost in the heartbeat's `jail_shells`. NULL on
    #: every other kind: only a `jail` session is leashed.
    jail_cidrs: Mapped[str | None] = mapped_column(String(2000))

    target: Mapped[Target | None] = relationship()
    exchanges: Mapped[list[ShellExchange]] = relationship(
        back_populates="session", cascade="all, delete-orphan")


class ShellExchange(Base, TimestampMixin):
    """One thing typed, and what came back.

    **The pairing is best effort and the schema says so**, because a
    shell is a byte stream and not a request/response protocol. There
    is no marker in `sh` that says "this is where the output of your
    last command ends"; what arrives is bytes, when they arrive.

    So: a command is recorded when it is sent, and output is
    attributed to the most recent command until the next one goes
    down. Output with no command in front of it -- a banner, a
    background job writing to the terminal, the second half of
    something slow -- is stored with `command` NULL rather than
    glued onto whichever command happened to be last. A transcript
    that invented the attachment would be worse than one that admits
    the bytes arrived on their own.

    `seq` orders them within a session. Wall-clock time is recorded
    too but is not the sort key: two frames in the same millisecond
    are ordinary on a fast shell.
    """
    __tablename__ = "shell_exchanges"
    __table_args__ = (
        UniqueConstraint("session_id", "seq", name="uq_shell_exchange_seq"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("shell_sessions.id", ondelete="CASCADE"), index=True)
    seq: Mapped[int] = mapped_column(Integer)
    #: What was typed. NULL for output that arrived unprompted.
    command: Mapped[str | None] = mapped_column(Text)
    #: What came back, as it came back. Stored raw, including the
    #: control bytes: a transcript that stripped them would not be
    #: what the operator saw, and an engagement record of a shell has
    #: to be what happened rather than a tidied version of it.
    output: Mapped[str | None] = mapped_column(Text)
    #: Who typed it. NULL for output.
    actor_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))

    session: Mapped[ShellSession] = relationship(back_populates="exchanges")


class ShellListener(Base, TimestampMixin):
    """A port a Ghost has been told to hold open for callbacks.

    Configuration, not evidence: it says what an operator asked for,
    and `state` says what the Ghost managed to do about it. Those are
    two different facts and the table keeps them apart -- "we asked
    for 443" and "443 is bound" are not the same claim, and a UI that
    shows the first while meaning the second sends somebody to debug
    a payload when the real answer is that nginx already had the
    port.

    One row per protocol and port, so a Ghost holding 443/tcp and
    53/udp is two rows. The alternative -- a list on the agent -- made
    "which Ghost is listening on 443" a scan of every agent's JSON,
    and that question is the whole point of the Listeners tab.

    CASCADE from the agent, unlike `ShellSession.agent_id`, which is
    SET NULL. A session is a record of what was done and outlives the
    Ghost that held it; a listener is an instruction to a Ghost that
    no longer exists, which is not a record of anything.
    """
    __tablename__ = "shell_listeners"
    __table_args__ = (
        # One instruction per port. Asking twice is the same ask, and
        # two rows would have the Ghost bind, fail on the second, and
        # report a failure that is really a duplicate.
        UniqueConstraint("agent_id", "protocol", "port",
                         name="uq_shell_listener_agent_port"),
        Index("ix_shell_listeners_project_enabled", "project_id", "enabled"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Denormalised from the agent, for the same reason
    #: `ShellSession.project_id` is: the Listeners tab reads by
    #: project, and that is an index this table can have.
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: Indexed because the heartbeat reads by it on every beat of
    #: every agent, and because deleting a Ghost deletes through it.
    agent_id: Mapped[int] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), index=True)

    #: tcp | udp. Both, because a payload that can only reach you over
    #: UDP is a payload you otherwise cannot catch at all.
    protocol: Mapped[str] = mapped_column(
        String(3), default="tcp", server_default="tcp")
    port: Mapped[int] = mapped_column(Integer)

    #: Off keeps the row and stops the Ghost holding the port. An
    #: operator who wants 443 back for an hour should not have to
    #: retype the listener afterwards.
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true")

    #: pending | bound | failed -- what the GHOST last said.
    #:
    #: `pending` means the Ghost has not reported, which is a third
    #: answer and not a quiet "failed": an agent that is offline, or
    #: too old to know about listeners, has told us nothing and the
    #: UI has to say so rather than invent a red cross.
    state: Mapped[str] = mapped_column(
        String(16), default="pending", server_default="pending")
    #: Why, when it failed. "address already in use" is the entire
    #: answer most of the time and it should be on the screen.
    state_detail: Mapped[str | None] = mapped_column(String(300))
    state_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    #: Free text from whoever set it up: which payload this is for.
    note: Mapped[str | None] = mapped_column(String(300))
    created_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))

    agent: Mapped[Agent] = relationship()


class Implant(Base, TimestampMixin):
    """A C2 callback: an agent running on a host we control.

    Framework-neutral on purpose. Cobalt Strike calls it a beacon, Mythic a
    callback, Merlin and Sliver an agent or session, Havoc a demon. The
    fields an engagement record needs — which box, as whom, at what
    integrity, last seen when — are the same across all of them, and
    normalising is what makes a mixed-framework operation reportable.

    Keyed `(target_id, framework, implant_id)` so re-importing the operator's
    session list updates the rows instead of growing a new one per export.
    A callback with no id from its framework falls back to the process and
    pid, which is the next most stable thing about it.
    """
    __tablename__ = "implants"
    __table_args__ = (
        UniqueConstraint("target_id", "framework", "implant_id",
                         name="uq_implant_target_fw_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    framework: Mapped[str] = mapped_column(String(32), index=True)
    implant_id: Mapped[str] = mapped_column(String(128))
    listener: Mapped[str | None] = mapped_column(String(255))
    user: Mapped[str | None] = mapped_column(String(255))
    domain: Mapped[str | None] = mapped_column(String(255))
    process: Mapped[str | None] = mapped_column(String(255))
    pid: Mapped[int | None] = mapped_column(Integer)
    arch: Mapped[str | None] = mapped_column(String(32))
    # unknown | low | medium | high | system — normalised from whatever the
    # framework reports, because "elevated" and "integrity_level: 3" are the
    # same claim written two ways.
    integrity: Mapped[str | None] = mapped_column(String(16))
    internal_ip: Mapped[str | None] = mapped_column(String(45))
    external_ip: Mapped[str | None] = mapped_column(String(45))
    os: Mapped[str | None] = mapped_column(String(255))
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    active: Mapped[bool | None] = mapped_column(Boolean, default=None)
    note: Mapped[str | None] = mapped_column(Text)
    #: Fields the importer did not recognise, kept verbatim rather than dropped.
    extra: Mapped[str | None] = mapped_column(Text)

    target: Mapped[Target] = relationship(back_populates="implants")


class Action(Base, TimestampMixin):
    """One requested operation against a service, and its outcome.

    Modelled as a job rather than a synchronous call because the real
    implementations (nmap, a TLS handshake, an HTTP fetch) take seconds to
    minutes. Doing it synchronously now would mean rewriting the endpoint and
    the UI the moment nmap lands.

    It is also the audit trail: who asked for an active probe against which
    asset, and when.
    """
    __tablename__ = "actions"
    __table_args__ = (Index("ix_actions_service_status", "service_id", "status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)
    service_id: Mapped[int] = mapped_column(
        ForeignKey("services.id", ondelete="CASCADE"), index=True)
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    result: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# =============================================================== credentials
CREDENTIAL_KINDS = ("password", "hash", "key", "token", "cookie", "other")


class Credential(Base, TimestampMixin):
    """A credential obtained during an engagement.

    STORED IN PLAINTEXT. There is no encryption at rest: doing it properly
    needs a key that does not live beside the database, and a half-built
    scheme would be worse than an honest one because it reads as protection.
    Treat the database, its volume and its dumps as secret material —
    access control, full-disk encryption, and do not copy them around.

    `host` is a free-text reference rather than a FK to Target: credentials
    are routinely found for a system that is not yet an inventory row, and a
    hard FK would mean discarding the find or inventing a target to hang it on.
    """
    __tablename__ = "credentials"
    __table_args__ = (Index("ix_credentials_project_user", "project_id", "username"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    host: Mapped[str | None] = mapped_column(String(255), index=True)
    service: Mapped[str | None] = mapped_column(String(128))
    port: Mapped[int | None] = mapped_column(Integer)
    username: Mapped[str | None] = mapped_column(String(255))
    secret: Mapped[str | None] = mapped_column(Text)
    kind: Mapped[str] = mapped_column(String(16), default="password", index=True)
    source: Mapped[str | None] = mapped_column(String(500))
    # none | works | failed — whether it has actually been tried.
    validated: Mapped[str] = mapped_column(String(16), default="none", index=True)
    notes: Mapped[str | None] = mapped_column(Text)


class TargetCredential(Base):
    """An explicit assignment of a credential to a target.

    A `Credential` carries a free-text `host`, which is how the importers
    file what they find; nothing stops two targets from sharing that name,
    and nothing makes a credential found on one name apply to another. This
    row IS the operator's decision: "this credential is for this target",
    whatever either of them is called.

    There is deliberately no `kind` or scope here beyond the pair itself.
    The credential already says what it is (password, token, cookie); the
    target already says where it lives. What this row adds is the link, and
    a link has nothing else to say.

    Matching at task-queue time is the union of these rows and credentials
    whose `host` equals the target's own name — see `app.credauth`, which
    builds the arguments from both without this table having to duplicate
    what the importers already wrote down.
    """
    __tablename__ = "target_credentials"
    __table_args__ = (
        UniqueConstraint("target_id", "credential_id",
                         name="uq_target_credential"),
        Index("ix_target_credentials_target", "target_id"),
        Index("ix_target_credentials_credential", "credential_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"))
    credential_id: Mapped[int] = mapped_column(
        ForeignKey("credentials.id", ondelete="CASCADE"))


# ================================================================ settings
class Setting(Base, TimestampMixin):
    """Site-wide configuration, one row per key.

    Key/value rather than a wide table: the set of settings changes far more
    often than the schema should, and a column per toggle means a migration
    for every new switch.

    Secret values (SMTP password, Slack token) are stored here in plaintext —
    the same honest caveat as Credential. They are never returned by the API;
    see SECRET_KEYS in settings.py.
    """
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str | None] = mapped_column(Text)
    updated_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))


class MagicLink(Base, TimestampMixin):
    """A single-use, short-lived sign-in token sent by email.

    Only a HASH is stored. The plaintext exists in the email and nowhere
    else, so a dump of this table does not let anyone sign in as anybody —
    which matters precisely because these are bearer tokens that skip the
    password entirely.

    Rows are kept after use rather than deleted: `used_at` is what makes the
    link single-use, and keeping it is also the audit trail of who was sent
    one and whether it was redeemed.
    """
    __tablename__ = "magic_links"
    __table_args__ = (Index("ix_magic_user_exp", "user_id", "expires_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(255), index=True)
    # "login" or "invite" — only affects the wording of the email.
    purpose: Mapped[str] = mapped_column(String(16), default="login")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ====================================================== scope and contacts
SCOPE_KINDS = ("cidr", "ipv4", "ipv6", "fqdn", "wildcard", "country")


class ProjectScope(Base, TimestampMixin):
    """One scope entry: a CIDR, an address, a name, a wildcard or a country.

    `kind` is DERIVED from the value, not chosen by the person typing it —
    asking someone to classify 400 pasted lines by hand is how a /24 ends up
    filed as an FQDN. See scope.classify(). The exception is `country`,
    which is entered as its own list: a bare "jp" is indistinguishable from
    a single-label hostname, and guessing between the two would put a
    typo'd hostname on the geographic allowlist.

    `included` carries exclusions in the same table. A scope document is
    almost always "this range, except these hosts", and keeping exclusions
    somewhere else is how they get missed. It is also what makes the two
    lists one list: out always trumps in, and a rule that has to compare
    two tables to decide that is a rule that will one day read only one.

    This table is ENFORCED, not merely recorded — see app/scopegate.py for
    every path that consults it.
    """
    __tablename__ = "project_scope"
    __table_args__ = (
        UniqueConstraint("project_id", "value", name="uq_scope_project_value"),
        Index("ix_scope_project_kind", "project_id", "kind"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(255))
    included: Mapped[bool] = mapped_column(Boolean, default=True)
    #: On an `fqdn`, whether the zone under it comes with it:
    #: `acme.example` with this set covers `a.acme.example` and
    #: `a.b.acme.example` too. Meaningless on every other kind — a
    #: wildcard already says it and a range has no subdomains — and
    #: scope.classify() drops it there rather than storing a claim the
    #: row does not have.
    #:
    #: **Why a column and not two rows.** Ticking the box could instead
    #: have written `acme.example` AND `*.acme.example`, with no schema
    #: change at all. That is the cheaper build and it was rejected,
    #: because a pair of independent rows is not the thing the operator
    #: said:
    #:
    #:   - Untick is then "delete the other one too", and nothing in the
    #:     table records which other one. Half of a pair deleted is a
    #:     rule whose coverage changed with no trace that it ever had a
    #:     second half — the same failure ScopeEntryPatch refuses `value`
    #:     to avoid.
    #:   - `add_scope` decides per VALUE, so a re-paste lands on the two
    #:     rows separately. `acme.example` moving to the out list while
    #:     `*.acme.example` is refused for being there already leaves the
    #:     zone in a state nobody asked for. One row cannot half-apply.
    #:   - The unique key is (project_id, value), so emitting
    #:     `*.acme.example` would silently amend a wildcard row the
    #:     project already had — flipping its list, or stamping this
    #:     batch's country onto it.
    #:
    #: What the column cost instead: one migration, one field on three
    #: schemas, and one more input to the matcher. That last is the real
    #: price and it is paid in `_Side.add`, which expands the row into
    #: the two dicts the matcher already had, so `match_name` itself is
    #: unchanged. Reads are wrong in one place or not at all.
    include_subdomains: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="0", default=False)
    #: Which country this entry's addresses are in, ISO 3166-1 alpha-2,
    #: as DECLARED by the operator. This is the whole of Oddjob's
    #: geolocation: nothing resolves an address to a country, because
    #: doing so means sending the client's target list to a third party.
    #: An entry with no country here contributes nothing to the country
    #: lists, and a host no annotated entry covers has an UNDETERMINED
    #: country, which is not the same as "no country" — scope.check()
    #: treats the two differently on purpose.
    country: Mapped[str | None] = mapped_column(String(2))
    notes: Mapped[str | None] = mapped_column(Text)

    project: Mapped[Project] = relationship(back_populates="scope")


class ProjectContact(Base, TimestampMixin):
    """A point of contact on the customer side."""
    __tablename__ = "project_contacts"

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(255))
    email: Mapped[str | None] = mapped_column(String(255))
    phone: Mapped[str | None] = mapped_column(String(64))
    title: Mapped[str | None] = mapped_column(String(255))
    # Who to wake at 3am vs who to cc on the report.
    primary_contact: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(Text)

    project: Mapped[Project] = relationship(back_populates="contacts")


class Category(Base, TimestampMixin):
    """A way to group engagements for filtering and rollups.

    Site-level vocabulary: a category is shared across the whole
    instance and a project may be in several. Additive -- a project in
    no category is the default, and the only state every existing
    project has. See `routers/categories.py`.
    """
    __tablename__ = "categories"

    id: Mapped[int] = mapped_column(primary_key=True)
    #: As typed (trimmed), e.g. "Red Team", "PCI". The display name,
    #: unique so two categories cannot read as the same thing.
    name: Mapped[str] = mapped_column(String(80), unique=True)
    #: A URL- and filter-safe form of the name, unique: how the API
    #: addresses a category alongside its numeric id, and what a
    #: template stores so it survives a category being renamed.
    slug: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    #: Optional palette key or #hex for the UI chip. NULL is no color.
    color: Mapped[str | None] = mapped_column(String(16))
    description: Mapped[str | None] = mapped_column(Text)


#: Which engagements are in which category. Many-to-many; each foreign
#: key indexed and cascade-deleted, so removing a project or a category
#: drops its links rather than leaving a row pointing at nothing.
project_category_links = Table(
    "project_category_links", Base.metadata,
    Column("id", Integer, primary_key=True),
    Column("project_id", ForeignKey("projects.id", ondelete="CASCADE"),
           nullable=False, index=True),
    Column("category_id", ForeignKey("categories.id", ondelete="CASCADE"),
           nullable=False, index=True),
    UniqueConstraint("project_id", "category_id", name="uq_project_category"),
)


class ProjectTemplate(Base, TimestampMixin):
    """A named, reusable preset that seeds a new engagement.

    The thing repeatable engagements rebuild by hand every time: a
    scope shape, the standing-order and noise defaults, the categories
    the work belongs in, a starting description. Applied once, at
    create time -- a project created WITHOUT a template behaves exactly
    as it did before this existed. See `app/engagementtemplates.py` for
    the preset's shape and `routers/templates.py` for the API.
    """
    __tablename__ = "project_templates"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    #: URL-safe, unique: how the API and a create-from-template request
    #: address the template alongside its numeric id.
    slug: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    description: Mapped[str | None] = mapped_column(Text)
    #: The preset, as a JSON object validated on write (so a bad preset
    #: cannot be stored and then fail a create that applies it). Text
    #: rather than a column per field, so widening the preset later is a
    #: code change rather than a migration. NOT NULL with a server
    #: default of `{}`, an empty preset that seeds nothing.
    body: Mapped[str] = mapped_column(
        Text, nullable=False, default="{}", server_default="{}")


class ImportJob(Base, TimestampMixin):
    """A background import, and the record of running it.

    An import of a large proxy history takes minutes to an hour. Held
    open as one HTTP request it is hostage to the tab: navigating away
    aborts the upload, and there is nowhere to look afterwards to find
    out what happened. The row is what makes it survivable — it exists
    from the moment the work is queued, so the UI can show progress,
    and it outlives the page that started it.

    The file itself is NOT stored here. It is the spooled upload the
    server is already holding; this row names it while the work runs.
    """
    __tablename__ = "import_jobs"
    __table_args__ = (Index("ix_import_jobs_project_status", "project_id", "status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    filename: Mapped[str] = mapped_column(String(300), default="upload")
    #: Who uploaded: "person" or "agent" (see app/holding.py).
    origin: Mapped[str | None] = mapped_column(String(8))
    fmt: Mapped[str] = mapped_column(String(32), default="auto")
    mode: Mapped[str] = mapped_column(String(8), default="strict")
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    #: Rows written so far and, where the format can say, the total
    #: expected. A proxy history knows its item count from the cheap
    #: host pass, so the bar is real rather than a spinner with a label.
    rows_done: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    rows_total: Mapped[int | None] = mapped_column(Integer)
    hosts_seen: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)
    #: The ImportResult, as JSON, once it finishes.
    result: Mapped[str | None] = mapped_column(Text)


class Agent(Base, TimestampMixin):
    """A Ghost instance: a scanner the server tasks and talks to.

    Two keys, because the two directions are not the same trust. The
    agent proves itself to the server with `callback_key` on every
    outbound connection; the server proves itself to the agent with
    `call_in_key` when it reaches in. Only the hashes live here — a
    dump of this table must not let anyone impersonate either side, and
    the plaintext is shown exactly once, when the agent is enrolled.

    The agent dials out and holds the connection open, so it works from
    behind NAT with nothing exposed. `call_in_url` is the optional
    reverse path, set by the agent itself when it is reachable, and is
    a convenience for waking it rather than the channel the system
    depends on.
    """
    __tablename__ = "agents"
    __table_args__ = (Index("ix_agents_project_status", "project_id", "status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    #: An agent belongs to one engagement. Tasking is scoped to it, so
    #: a scanner enrolled for one client cannot be pointed at another.
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(128), index=True)
    callback_key_hash: Mapped[str] = mapped_column(String(128))
    call_in_key_hash: Mapped[str | None] = mapped_column(String(128))
    call_in_url: Mapped[str | None] = mapped_column(String(300))

    #: Whether this Ghost will relay a SOCKS5 proxy stream.
    #:
    #: Off, and the default is the point. A proxy is a live socket
    #: into wherever the Ghost sits, which is a different kind of
    #: thing from a task: a task is queued, scoped and finished, while
    #: this is open for as long as somebody holds it. Switching it on
    #: is a deliberate act per agent, and `proxy_grants` are refused
    #: while it is off even if the credential is otherwise good.
    proxy_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="false", default=False)
    #: The OTHER switch: whether the Ghost itself was started willing
    #: to carry a tunnel (`--proxy` / `GHOST_PROXY`), as it last said on
    #: a heartbeat. NULL is "never said", which is every build that
    #: predates the tunnel client -- a different answer from False, and
    #: a different fix (upgrade it, rather than restart it with the
    #: flag). Reported, not controlled: nothing here can turn it on.
    proxy_allowed: Mapped[bool | None] = mapped_column(Boolean)

    #: The agent's Ed25519 public key, base64 raw. The private half is
    #: made on the agent's own host at enrollment and never sent, so what
    #: is stored here cannot impersonate it -- unlike the key hashes
    #: above, which authenticate a secret that existed in two places.
    #: Null for an agent enrolled before identities existed; those still
    #: authenticate by key. Once this is set, a key alone is refused, so
    #: an attacker cannot strip the signature to get the weaker scheme.
    public_key: Mapped[str | None] = mapped_column(String(64))

    #: The agent's X25519 public half, for sealing the payload.
    #:
    #: Signing proves who sent a thing; it does not hide it. What
    #: travels here is a client's own vulnerability inventory, and the
    #: agent sits inside that client's network where a TLS-terminating
    #: proxy is ordinary corporate furniture. TLS protects it from
    #: everyone except the box reading everything, so the body is
    #: sealed under a key only the two endpoints hold.
    kex_public_key: Mapped[str | None] = mapped_column(String(64))

    #: One-time enrollment. The token is what the operator pastes into
    #: the agent once; the agent exchanges it for an identity and it is
    #: burned. Short-lived, because an unused enrollment token lying in
    #: a terminal history is a way onto the engagement.
    enroll_token_hash: Mapped[str | None] = mapped_column(String(128))
    enroll_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    enroll_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    #: callback | call_in. Which way the connection is made. Callback is
    #: the default and the one that works from inside a client network
    #: with nothing exposed; call_in exists for a host that cannot dial
    #: out but can be reached.
    connection_mode: Mapped[str] = mapped_column(
        String(16), default="callback", server_default="callback")
    #: The OS the operator said they were deploying to, which is how the
    #: UI knows which binary and which install snippet to hand them. The
    #: agent reports `platform` for itself once it connects; this is the
    #: intent, that is the fact, and they are kept apart on purpose.
    target_os: Mapped[str | None] = mapped_column(String(16))

    #: Lower goes first when the project is in `primary` mode. Ties
    #: break on id, so the order is always total and two agents cannot
    #: both consider themselves next.
    priority: Mapped[int] = mapped_column(
        Integer, default=100, server_default="100")
    #: Comma-separated region labels this agent serves, for `geo` mode
    #: — "jp", "eu", "us-east". Free text on purpose: the useful
    #: division is the client's network, not a standard country list.
    regions: Mapped[str | None] = mapped_column(String(255))

    #: Countries whose targets THIS GHOST will accept work against,
    #: ISO 3166-1 alpha-2, comma-separated. Empty or NULL means it
    #: takes work anywhere, which is the default and what every
    #: existing agent keeps.
    #:
    #: Deliberately not `regions` above. Those are free-text labels
    #: the operator declares on both sides and match by string; this
    #: is the country MaxMind resolved the target's address to. One is
    #: a routing hint the operator maintains, the other is a fact
    #: about where the packets are going, and a gate has to be the
    #: second kind.
    scan_countries: Mapped[str | None] = mapped_column(String(512))

    #: What it reported about itself on registration.
    platform: Mapped[str | None] = mapped_column(String(32))     # linux|darwin|windows
    arch: Mapped[str | None] = mapped_column(String(16))
    version: Mapped[str | None] = mapped_column(String(32))
    hostname: Mapped[str | None] = mapped_column(String(255))
    #: Whether it is running with the privileges that SYN scanning and
    #: raw sockets need. Recorded rather than assumed: a task that
    #: silently fell back to a connect scan is a different scan, and a
    #: report that does not say so is wrong.
    privileged: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false")
    #: JSON: {tool: version} for what it actually has installed.
    tools: Mapped[str | None] = mapped_column(Text)
    #: JSON: {tool: why} for what it tried to install and could not.
    #: Reported by the agent at startup. The dispatcher reads it so an
    #: agent is never handed work that needs a tool it does not have —
    #: that task failed three times and told the operator nothing they
    #: could act on.
    missing_tools: Mapped[str | None] = mapped_column(Text)
    #: JSON list: the task kinds this ghost's BUILD has a runner for,
    #: as it said at registration. NULL means it never said -- a build
    #: from before the field existed -- and is read as "unknown", not
    #: as "nothing": see `_has_runner` in routers/agents.py.
    #:
    #: Separate from `tools` because the two fail independently. A
    #: ghost can hold the nuclei binary and still be a build from
    #: before `nuclei_dast` existed, and the server used to check only
    #: the binary -- so every such ghost took the task, failed it with
    #: "no runner", and passed it to the next old ghost until it died.
    runner_kinds: Mapped[str | None] = mapped_column(Text)
    #: JSON list: kinds this ghost has FAILED with "no runner for
    #: kind", learned from its results. The only way to know this of a
    #: build that never sends `runner_kinds`. Cleared on every
    #: registration, because a restart is how a ghost gets a new build
    #: and the version string does not always change across builds.
    no_runner_kinds: Mapped[str | None] = mapped_column(Text)
    #: When this ghost confirmed it had stopped, and what it took with
    #: it. Set by the ghost's own last message, not by the kill: an
    #: operator pressing Kill knows what they asked for, and what they
    #: need to know afterwards is whether it actually happened.
    #:
    #: A ghost killed while its host is off stays unretired here
    #: forever, which is the honest answer — the tools are still on
    #: that host and somebody has to deal with it.
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    retired_reason: Mapped[str | None] = mapped_column(String(300))
    #: Restarts, counted by the random id each ghost PROCESS sends at
    #: registration (one start registers twice, so registrations are
    #: not the count). A ghost being OOM-killed every two minutes
    #: re-registers within seconds and otherwise just looks online;
    #: this is the number that says it is not.
    boot_id: Mapped[str | None] = mapped_column(String(64))
    boot_count: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0")
    last_boot_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: Starts that followed a process which did NOT exit cleanly, and
    #: the ghost's own account of the latest one (its last snapshot:
    #: memory, limit, what was in flight). NULL last_exit is "the
    #: last start followed a clean stop, or a ghost too old to say".
    unclean_exits: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0")
    last_exit: Mapped[str | None] = mapped_column(Text)
    #: Tasks this ghost reported as interrupted by its own stop, and
    #: when the latest was. Each was requeued without spending an
    #: attempt -- see `AgentTask.interruptions`.
    interrupted_tasks: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0")
    last_interrupted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: JSON {removed: [], kept: [], failed: []}. `failed` is the list
    #: that matters: it is the cleanup still owed on someone's machine.
    retired_cleanup: Mapped[str | None] = mapped_column(Text)

    #: What this agent decided its host can run at once, and why.
    #: Reported by the agent, not assumed here: it is the only side
    #: that can see the cores, the memory and what masscan actually
    #: managed to emit. The project's ceiling is applied on top.
    capacity: Mapped[int | None] = mapped_column(Integer)
    capacity_reason: Mapped[str | None] = mapped_column(String(300))

    #: Live pressure fractions in [0,1], reported by the agent on each
    #: heartbeat. NULL means the agent has not sent them (older version)
    #: or could not measure. -1 means "measured but unknown" (non-Linux).
    cpu_idle: Mapped[float | None] = mapped_column(Float)
    mem_free: Mapped[float | None] = mapped_column(Float)
    disk_free: Mapped[float | None] = mapped_column(Float)
    #: JSON array of recent readings for the charts, newest last.
    #: Each entry: {"t": "2026-11-07T15:56:48Z", "cpu": 0.3, "mem": 0.7, "disk": 0.85}
    pressure_history: Mapped[str | None] = mapped_column(Text)
    #: JSON: what the last heartbeat asked for and what the dispatcher
    #: did with it -- `ready`, `slots_free`, `unaffordable`, how many
    #: it was handed, and how many pooled candidates it passed over and
    #: why. None of those inputs was kept anywhere, so a ghost the
    #: server would not feed and a ghost that would not ask looked
    #: identical: idle, with a deep queue and no reason on record.
    last_dispatch: Mapped[str | None] = mapped_column(Text)

    #: What an OPERATOR says this one ghost may run at once, overriding
    #: the agent's own assessment. NULL means "let the agent decide",
    #: which is the default and right almost always.
    #:
    #: Separate from `Project.ghost_max_parallel` because they answer
    #: different questions. The project ceiling is about the CLIENT --
    #: a fragile estate wants a small number however much machine is
    #: pointed at it -- so it still applies on top of this. This one is
    #: about the HOST: the operator knows something the agent cannot
    #: see, usually that a container's limit is not what /proc says, or
    #: that the box is quieter than its core count suggests.
    #:
    #: Pushed down to the agent on the next heartbeat rather than only
    #: applied here. The agent reports `slots_free` computed from its
    #: own capacity, so a number the agent has not been told about gets
    #: clamped straight back to what it already believed -- which is
    #: how a setting ends up looking like it does nothing.
    parallel_override: Mapped[int | None] = mapped_column(Integer)

    #: offline | online | busy | lost | disabled. `disabled` is an
    #: operator decision and survives reconnection; the rest are
    #: observations, recomputed from `last_seen`. `lost` is the one
    #: with a consequence attached: past that point the agent leaves
    #: the routing pool and whatever it was holding goes back in the
    #: queue for somebody else.
    status: Mapped[str] = mapped_column(
        String(16), default="offline", server_default="offline", index=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: Where the connection arrived from, as the server saw it. This is
    #: the last hop, not the agent: behind NAT it is the gateway,
    #: through a reverse tunnel it is 127.0.0.1.
    last_ip: Mapped[str | None] = mapped_column(String(45))
    #: What the agent says its own internet-facing address is. This is
    #: the one that answers "what will the client see in their logs",
    #: which `last_ip` cannot.
    outbound_ip: Mapped[str | None] = mapped_column(String(45))
    #: How the agent arrived at `outbound_ip`, in its own words:
    #: public-service, host-route, container-host-netns,
    #: container-internal, interface, unknown.
    #:
    #: Stored because the six are not interchangeable and the address
    #: alone cannot be told apart. A ghost in Docker reported
    #: 172.17.0.2 here and it rendered exactly like an egress address —
    #: an operator writing an incident notification would have given
    #: the client a number that appears in nobody's logs.
    outbound_ip_source: Mapped[str | None] = mapped_column(String(32))
    #: What qualifies it: which lookup failed, what the address is not.
    #: Prose from the agent, for a tooltip rather than a column.
    outbound_ip_note: Mapped[str | None] = mapped_column(Text)
    #: Whether its IPv6 works, proven by a connection. NULL: it has not
    #: said, which app/ipv6.py reads as no.
    ipv6_ok: Mapped[bool | None] = mapped_column(Boolean)
    outbound_ipv6: Mapped[str | None] = mapped_column(String(45))
    #: How it was decided, or what failed.
    ipv6_note: Mapped[str | None] = mapped_column(Text)
    #: What `outbound_ip` is CALLED, from a PUBLIC resolver.
    #:
    #: 8.8.8.8 and not the agent's own resolver, which is the whole
    #: point: a Ghost in a VPC or behind split-horizon DNS gets an
    #: internal answer -- `ip-10-0-1-7`, or a corporate name -- and
    #: the question this answers is what the CLIENT sees when our
    #: traffic reaches them. Resolved on the agent for the same
    #: reason: this server's resolver is somewhere else entirely.
    public_name: Mapped[str | None] = mapped_column(String(253))
    #: Why there is no name: no PTR, not a public address, or the
    #: resolver could not be reached. The third is not the first, and
    #: a UI that shows a blank cell for all three is hiding the one
    #: that means our lookup failed rather than that no name exists.
    public_name_note: Mapped[str | None] = mapped_column(String(300))

    #: Whether this host can bind a port below 1024, as the AGENT
    #: reports it, and whether it was able to find out.
    #:
    #: Two columns because "no" and "we could not tell" are different
    #: answers. A Ghost deployed with `--cap-drop=ALL` and only
    #: NET_RAW/NET_ADMIN is uid 0, scans perfectly, and cannot hold
    #: 443 -- which is the port a callback listener most wants. That
    #: failed at bind time with `permission denied` and nothing
    #: before it said why; this is so the port picker can.
    can_bind_privileged: Mapped[bool | None] = mapped_column(Boolean)
    bind_note: Mapped[str | None] = mapped_column(String(300))

    #: Whether this Ghost will open an interactive login shell on its
    #: own box when the operator asks (`GHOST_HOST_SHELL`, on by
    #: default). The Ghost reports it on every beat. NULL means it has
    #: never said -- a build older than the feature -- which the UI
    #: must read as "unknown", not "no": offering the terminal on a
    #: Ghost that cannot serve it would open a session that never
    #: connects. False means the operator turned it off on that host.
    host_shell: Mapped[bool | None] = mapped_column(Boolean)

    #: JSON list of every usable address on the host. A jump box
    #: usually has one facing us and another facing the target.
    interfaces: Mapped[str | None] = mapped_column(Text)
    #: The OS of the machine underneath, where it differs from
    #: `platform`. A Linux container on WSL2 on Windows Server is
    #: platform=linux, host_platform=windows — both true, answering
    #: different questions: which binary to ship, and which machine
    #: this is.
    #:
    #: NULL means undetermined, which is deliberately distinct from
    #: "linux". Nothing here guesses.
    host_platform: Mapped[str | None] = mapped_column(String(32))
    #: The evidence for `host_platform`, so the claim can be checked
    #: rather than taken: the kernel string, the markers found.
    host_platform_source: Mapped[str | None] = mapped_column(Text)
    #: The container runtime this agent is inside, NULL if none was
    #: detected. Absence of a marker is not proof of absence of a
    #: container, so this says what was found and never that there is
    #: nothing.
    container: Mapped[str | None] = mapped_column(String(32))
    notes: Mapped[str | None] = mapped_column(Text)

    #: Whether this agent ships its own log back.
    #:
    #: Off by default and deliberately not sticky across an
    #: engagement: a ghost's log is the most detailed thing it can
    #: send, it names the hosts it is scanning, and the whole point of
    #: the store is that it is small enough to read. It is turned on
    #: when a ghost is misbehaving and off again afterwards.
    debug: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False)

    # ---------------------------------------------------------- cloud fleet
    #: The cloud account this Ghost was provisioned from, NULL for a Ghost
    #: an operator deployed by hand. A provisioned Ghost is one Oddjob can
    #: terminate and whose public IP it can cycle; a hand-deployed one is
    #: not, and the difference is exactly this link.
    cloud_account_id: Mapped[int | None] = mapped_column(
        ForeignKey("cloud_accounts.id", ondelete="SET NULL"), index=True)
    #: The provider's own id for the instance (`i-0abc…`) and the region it
    #: runs in. The region is kept beside the id because every API call that
    #: acts on the instance needs it and the account's default region may
    #: have moved on since this one was launched.
    cloud_instance_id: Mapped[str | None] = mapped_column(String(128))
    cloud_region: Mapped[str | None] = mapped_column(String(32))
    #: Which cloud it is in (aws, digitalocean, gcp, azure), kept on the row
    #: so it can be said after the account is gone. NULL reads as aws.
    cloud_provider: Mapped[str | None] = mapped_column(String(16))
    #: The allocation id of the Elastic IP currently associated, so cycling
    #: can release the old address after binding the new one. NULL once no
    #: EIP is attached — a Ghost on its instance's ephemeral public IP.
    cloud_eip_alloc_id: Mapped[str | None] = mapped_column(String(128))
    #: Elastic IP allocations of this Ghost's that EC2 would not release
    #: (comma-separated) -- after a terminate or an IP cycle, through every
    #: retry. Each is billed until it goes, so it is written down rather
    #: than dropped; the periodic sweep in main.py retries and clears them.
    cloud_eip_leaked: Mapped[str | None] = mapped_column(Text)
    #: provisioning | running | cycling | terminating | terminated | error.
    #: What Oddjob last did or saw for this instance, so a cycle in flight
    #: is not mistaken for a healthy Ghost and a failed launch is visible
    #: rather than a row that never connects for no stated reason.
    cloud_state: Mapped[str | None] = mapped_column(String(16))
    #: The last thing the provider told us when something went wrong, for a
    #: tooltip. Prose, not parsed.
    cloud_note: Mapped[str | None] = mapped_column(String(500))
    #: What region setup could not do at launch. Its own column because IP
    #: cycles rewrite `cloud_note`.
    cloud_setup_note: Mapped[str | None] = mapped_column(String(500))
    #: When this Ghost's public IP was last cycled, and how many times over
    #: its life. The count is a cost and a nuisance signal both: a Ghost
    #: cycling every few minutes is one the target is winning against, and
    #: an operator should move the whole fleet rather than keep paying for
    #: remaps that buy a minute each.
    cloud_ip_cycled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    cloud_ip_cycles: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=False)
    #: Scheduled IP cycles that have failed in a row, and when the last one
    #: did. Rotation backs off on them (interval x 2^failures, capped; see
    #: `cloudaws.cycle_due`) instead of retrying a full Elastic IP quota every
    #: interval; both reset on the next successful cycle.
    cloud_cycle_failures: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=False)
    cloud_cycle_failed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))

    #: This Ghost was launched by autoscaling, not by hand. Only these are
    #: scaled back down: a Ghost an operator provisioned or hand-deployed is
    #: theirs to remove, and the autoscaler never terminates one it did not
    #: create. See cloudaws.autoscale_sweep.
    autoscaled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False)
    #: When autoscaling cordoned this Ghost for scale-down. While set, the
    #: dispatcher hands it no new work (`_may_claim`); it finishes what it
    #: is running and is terminated once idle and carrying no live shell.
    #: NULL means not draining. Cleared if a scale-down is called off.
    drain_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: When an OPERATOR told this Ghost to stop accepting work. While set,
    #: the dispatcher hands it no new tasks (`_may_claim`), exactly like
    #: `drain_requested_at` -- but this one is a reversible, deliberate
    #: pause, NOT a prelude to termination: the Ghost stays enrolled and
    #: online, keeps heartbeating, finishes what it is already running,
    #: and is never torn down on account of it. Resuming clears it. Kept
    #: distinct from `drain_requested_at` on purpose: one means "an
    #: operator parked this box for now", the other means "the autoscaler
    #: is about to delete this instance", and collapsing them would have
    #: a resume cancel a scale-down, or a called-off scale-down un-pause a
    #: box the operator meant to keep parked.
    paused_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))

    #: The decoy web page. A Ghost serves a 100%-static "Welcome to
    #: Oddjob" page on `welcome_port` so that, the moment the Ghost's
    #: public address is handed to it, a client FQDN still pointing at
    #: that address (a dangling DNS record — a subdomain takeover) can be
    #: PROVED: resolve the names that land on the new IP, fetch the page,
    #: and a body of "Welcome to Oddjob" is the page only our Ghost
    #: serves. On by default so the proof is available without anyone
    #: turning it on; a port because 9443 is the default but an operator
    #: may already be using it.
    welcome_enabled: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="true", nullable=False)
    welcome_port: Mapped[int] = mapped_column(
        Integer, default=9443, server_default="9443", nullable=False)
    #: When the Ghost's egress IP was put ON HOLD, and why. While set, the
    #: address MUST NOT rotate -- `cloudaws.cycle_due`/`cycle_ip` refuse
    #: it -- so the evidence of a subdomain takeover (the dangling record
    #: still resolving to us, the page still answering) is preserved
    #: rather than moved out from under the finding on the next scheduled
    #: cycle. Set automatically when a takeover is confirmed, cleared only
    #: by an operator through "Clear IP Hold". NULL means not held.
    ip_hold_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    ip_hold_reason: Mapped[str | None] = mapped_column(Text)


class CloudAccount(Base, TimestampMixin):
    """Credentials and launch defaults for provisioning Ghosts in a cloud.

    Two scopes. A row with `project_id` is that engagement's own account,
    an override; the one row with NO project is the SITE account, used by
    every project that has none of its own (`cloudaws.effective_account`).
    A Ghost records the row it was actually launched from
    (`Agent.cloud_account_id`), so cycling and terminating it keep using
    those credentials even after the project's effective account changes.
    `provider` is aws, digitalocean, gcp or azure (see `fleets`), at most one
    row per provider per scope. The secret column holds that provider's one
    secret: an AWS secret key, a DigitalOcean token, a GCP service account
    key file or an Azure client secret.

    The access key id is an identifier and is stored as given. The secret
    access key is sealed with `cloudcrypto` under the server's master
    secret, which is NOT in this database — so a dump of it cannot spin up
    instances on the operator's account. See that module for the honest
    limit of that claim in a bare dev checkout.
    """
    __tablename__ = "cloud_accounts"
    __table_args__ = (
        # One account per provider per project.
        UniqueConstraint("project_id", "provider",
                         name="uq_cloud_account_project_provider"),
        # One site account (project_id NULL) per provider. The constraint
        # above cannot say it: Postgres treats NULLs as distinct.
        Index("uq_cloud_account_site", "provider", unique=True,
              postgresql_where=text("project_id IS NULL")),)

    id: Mapped[int] = mapped_column(primary_key=True)
    #: The project this account belongs to, or NULL for the site account.
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(
        String(16), default="aws", server_default="aws", nullable=False)

    #: The AWS access key id (`AKIA…`). An identifier, not the secret.
    access_key_id: Mapped[str | None] = mapped_column(String(128))
    #: The secret access key, SEALED (base64 nonce||ciphertext). Never
    #: returned to a client and never logged. NULL means the account has an
    #: id on file but the secret has not been set or could not be re-opened
    #: under the current server secret.
    secret_key_sealed: Mapped[str | None] = mapped_column(Text)

    #: JSON of the non-secret identifiers some providers need: Azure's
    #: tenant_id and subscription_id, GCP's gcp_project. Never a secret.
    provider_config: Mapped[str | None] = mapped_column(Text)

    #: Where to launch, and what. All overridable per provision call; these
    #: are the defaults the operator set once so they do not retype them.
    region: Mapped[str] = mapped_column(
        String(32), default="us-east-1", server_default="us-east-1",
        nullable=False)
    instance_type: Mapped[str] = mapped_column(
        String(64), default="t3.small", server_default="t3.small",
        nullable=False)
    #: A specific AMI, or NULL to resolve the current Amazon-Linux/Ubuntu
    #: image from SSM at launch — pinning rots, and an engagement a year
    #: apart wants the patched image, not the one that was current when the
    #: account was configured.
    ami_id: Mapped[str | None] = mapped_column(String(255))
    #: Optional existing subnet and security group to launch into. NULL
    #: lets the provisioner use the account's default VPC, which is what a
    #: throwaway scanning account almost always has and wants.
    subnet_id: Mapped[str | None] = mapped_column(String(255))
    security_group_id: Mapped[str | None] = mapped_column(String(255))
    #: An EC2 key pair name to attach, for break-glass SSH. Optional and
    #: discouraged: a provisioned Ghost needs no inbound access to do its
    #: job, and a key pair is one more way onto the box.
    key_name: Mapped[str | None] = mapped_column(String(128))
    #: The ghost container image to run on the instance. Defaults to the
    #: published one; an operator on an air-gapped account points it at
    #: their own registry.
    ghost_image: Mapped[str] = mapped_column(
        String(255), default="cr0n1cx/ghost:develop",
        server_default="cr0n1cx/ghost:develop", nullable=False)
    #: The base URL the provisioned Ghost dials home to. NULL means "the
    #: URL this Oddjob is served at", resolved at provision time — but an
    #: Oddjob reached through a different name from inside a cloud VPC than
    #: from the operator's desk needs to say which.
    server_url: Mapped[str | None] = mapped_column(String(300))
    #: Run provisioned Ghosts with `--insecure`: skip TLS verification of
    #: `server_url`, for an Oddjob on a self-signed certificate. Transport
    #: only -- payloads are still sealed under keys pinned at enrolment.
    #: Off by default; a Ghost that verifies is the right answer whenever
    #: the server has a real certificate.
    ghost_insecure: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False)
    #: Run a scoped watchtower beside each provisioned Ghost so a newly
    #: published `ghost_image` rolls out on its own. On by default, which it
    #: can afford to be here and not in the hand-deploy overlay: these
    #: instances are ours, launched in this account, so the docker-socket
    #: grant watchtower needs is on infrastructure we own rather than a new
    #: grant on a client's host. A Ghost keeps its identity and spool across
    #: the recreate (both on a named volume), so the only cost is that an
    #: in-flight scan is re-run -- see `build_user_data`. Off pins the Ghost
    #: to the image it launched with until it is reprovisioned.
    ghost_auto_update: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="true", nullable=False)
    #: Give new instances IPv6 as well. Off by default: it can add a network
    #: to the account. A launch goes on without it when it cannot be set up.
    ghost_ipv6: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False)
    #: Optional Go soft memory limit in MiB for new instances.
    ghost_memory_limit_mib: Mapped[int | None] = mapped_column(Integer)

    #: A ceiling on how many instances this account may have running at
    #: once, as a guard against a fat-fingered provision call billing the
    #: account into the ground. Enforced on every launch.
    max_instances: Mapped[int] = mapped_column(
        Integer, default=10, server_default="10", nullable=False)
    #: Rotate each running Ghost's public IP this often, in MINUTES, so a
    #: target that fingerprints an address never watches the same one for
    #: long. 0 turns scheduled rotation off (a block still cycles on
    #: demand). Default 10. Enforced by the background rotation loop in
    #: main.py against each Ghost's `cloud_ip_cycled_at`.
    rotate_minutes: Mapped[int] = mapped_column(
        Integer, default=10, server_default="10", nullable=False)

    #: Autoscaling: when on, the background loop grows and shrinks this
    #: account's fleet to fit the work, within `max_instances`. Off by
    #: default, so nothing provisions or terminates on its own until an
    #: operator turns it on. See cloudaws.autoscale_sweep.
    autoscale_enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False)
    #: Scale UP when the estimated time to clear a project's remaining
    #: work (queued + in-flight) is longer than this many hours. The one
    #: threshold the operator sets; the scale-down ones (15 min of work
    #: left, 15 min idle) are constants in autoscale. Stored as a float so
    #: the default -- 0.25h, fifteen minutes: scale up whenever more than a
    #: quarter-hour of work is queued -- is expressible.
    autoscale_hours: Mapped[float] = mapped_column(
        Float, default=0.25, server_default="0.25", nullable=False)
    #: Which regions autoscaling may launch into, comma-separated. NULL or
    #: empty means ALL regions enabled for the account (the default). A
    #: region here must be one DescribeRegions returns for the account, the
    #: same rule a manual provision's region is held to.
    autoscale_regions: Mapped[str | None] = mapped_column(String(600))
    #: The autoscaled fleet it keeps PER PROJECT: at least `autoscale_min`
    #: (launched even with no work, never drained below), at most
    #: `autoscale_max`. Min is never less than 1 — a floor of zero is just
    #: autoscaling turned off — and defaults to 1. Max NULL means no limit of
    #: its own; `max_instances` is still the hard account-wide ceiling either
    #: way.
    autoscale_min: Mapped[int] = mapped_column(
        Integer, default=1, server_default="1", nullable=False)
    autoscale_max: Mapped[int | None] = mapped_column(Integer)
    #: Recycle an autoscaled Ghost once its version falls a MINOR release
    #: behind the server's own: cordon it so its work drains, let it
    #: terminate, and let the scale-up on the same loop bring a replacement
    #: up on the current image. The backstop for a Ghost that cannot update
    #: itself in place -- one launched before `ghost_auto_update` existed
    #: carries no watchtower, so nothing else would ever move it off the
    #: image it booted with, and it sits on a stale scanner set for the life
    #: of the engagement. Minor-level, not patch: the build number bumps on
    #: every commit and the `:develop` image lags a merge by its build, so a
    #: patch threshold would thrash and recycle Ghosts that are effectively
    #: current. One recycle is in flight at a time (see autoscale_sweep), so
    #: the fleet rolls gradually and never drains out from under the queue.
    #: On by default -- it only ever acts on Ghosts the autoscaler itself
    #: launched; off leaves version drift to watchtower alone.
    autoscale_recycle_stale: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="true", nullable=False)
    #: When a signed-in person last changed these settings or tested them with
    #: success. The autoscaler does not wait because of launches that failed
    #: before then. Never set for an API key or a model.
    failures_cleared_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))


class AutoscalePolicy(Base, TimestampMixin):
    """How one project's fleet is sized and spread over its clouds.

    The row with no project is the SITE default. While neither exists a
    project keeps the older arrangement, where each `CloudAccount` row
    carries its own autoscale settings and is sized on its own: upgrading
    creates no policy, so it changes no fleet. `autoscale_policy.resolve`
    says which applies.
    """
    __tablename__ = "autoscale_policies"
    __table_args__ = (
        Index("uq_autoscale_policy_project", "project_id", unique=True),
        # Postgres treats NULLs as distinct, so the site row needs its own.
        Index("uq_autoscale_policy_site", text("(project_id IS NULL)"),
              unique=True, postgresql_where=text("project_id IS NULL")),)

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"))
    #: A project that chose to follow the site default. Its own row stays, so
    #: that its older per-account settings do not come back to life.
    inherit: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False)
    enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False)
    #: "auto": pick a cloud for each launch. "manual": the clouds' shares.
    mode: Mapped[str] = mapped_column(
        String(8), default="auto", server_default="auto", nullable=False)
    #: The whole fleet, over every cloud.
    min_ghosts: Mapped[int] = mapped_column(
        Integer, default=1, server_default="1", nullable=False)
    max_ghosts: Mapped[int | None] = mapped_column(Integer)
    hours: Mapped[float] = mapped_column(
        Float, default=0.25, server_default="0.25", nullable=False)
    recycle_stale: Mapped[bool] = mapped_column(
        Boolean, default=True, server_default="true", nullable=False)
    #: What a Ghost dials when its account names no server URL. Taken from the
    #: request that enabled autoscaling: a background launch has none to ask.
    server_url: Mapped[str | None] = mapped_column(String(300))


class AutoscaleCloud(Base):
    """One cloud's part in an `AutoscalePolicy`."""
    __tablename__ = "autoscale_clouds"
    __table_args__ = (UniqueConstraint(
        "policy_id", "provider", name="uq_autoscale_cloud_policy_provider"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    policy_id: Mapped[int] = mapped_column(
        ForeignKey("autoscale_policies.id", ondelete="CASCADE"), nullable=False)
    provider: Mapped[str] = mapped_column(String(16), nullable=False)
    enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False)
    #: The account that was in force when somebody enabled this cloud. If a
    #: different one is in force now, nothing launches on it until somebody
    #: enables it again: a new account must never start spending by itself.
    account_id: Mapped[int | None] = mapped_column(
        ForeignKey("cloud_accounts.id", ondelete="SET NULL"), index=True)
    #: Percent, used in manual mode. The enabled clouds sum to 100.
    share: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0", nullable=False)
    #: At most this many of the project's autoscaled Ghosts here, or NULL. The
    #: account's `max_instances` applies either way.
    cap: Mapped[int | None] = mapped_column(Integer)
    #: Comma-separated; NULL is every region the account can launch in.
    regions: Mapped[str | None] = mapped_column(String(600))
    #: NULL is the account's own.
    instance_type: Mapped[str | None] = mapped_column(String(64))


class AutoscaleState(Base):
    """What autoscaling last saw and decided for a project. Not settings."""
    __tablename__ = "autoscale_states"

    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    #: JSON {provider: {failures, failed_at, retry_at, error, blocked, room}}.
    clouds: Mapped[str | None] = mapped_column(Text)
    #: JSON list, newest first, of {at, action, provider, region, reason}.
    decisions: Mapped[str | None] = mapped_column(Text)


class AutoscaleLease(Base):
    """A short claim on a piece of autoscaling work, so that two sweeps (two
    processes during a deploy, or a slow one and the next) do not both do it."""
    __tablename__ = "autoscale_leases"

    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    token: Mapped[str] = mapped_column(String(32), nullable=False)
    taken_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False)


class GhostBlock(Base, TimestampMixin):
    """A record that one Ghost is being blocked reaching one target host.

    Written when a Ghost reports — from its OWN baseline, having first seen
    the host answer normally — that the host is now refusing it: a WAF
    fingerprint, a run of 403/429 where 200s used to be, resets after
    success. A cold failure is not one of these: a host that never answered
    this Ghost is unreachable or out of scope, which is a different fact and
    does not land here.

    Two jobs. It is the EXCLUSION the dispatcher reads, so the task that was
    blocked is not handed straight back to the Ghost the target just shut
    out — "try another ghost" is this row refusing this agent for this host
    until it clears. And it is the record an operator reads to see which of
    their egress addresses a target has learned, which is the signal to
    cycle an IP or move the fleet.
    """
    __tablename__ = "ghost_blocks"
    __table_args__ = (
        UniqueConstraint("agent_id", "host",
                         name="uq_ghost_block_agent_host"),
        Index("ix_ghost_blocks_project_host", "project_id", "host"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    agent_id: Mapped[int] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: The target host the Ghost is blocked on, as the Ghost named it — the
    #: hostname it was scanning, not a resolved address, because the block
    #: is applied by name at the WAF and two names on one address can be
    #: treated differently.
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    #: The product that refused it, as `browserfetch.Blocked` named it
    #: ("Cloudflare", "AWS WAF", …), or NULL when the signal was a status
    #: pattern rather than a fingerprinted page.
    waf: Mapped[str | None] = mapped_column(String(64))
    #: The status the block came back as, and a short line of evidence for
    #: the operator: "was 200, now 403×7" — the baseline the Ghost is
    #: asserting, which is the whole point of trusting the report.
    status: Mapped[int | None] = mapped_column(Integer)
    evidence: Mapped[str | None] = mapped_column(String(500))
    #: How many times the Ghost has reaffirmed this block since it cleared
    #: or was created. A high count on a cycled Ghost means cycling is not
    #: working against this target.
    hits: Mapped[int] = mapped_column(
        Integer, default=1, server_default="1", nullable=False)
    #: When the block was first seen and last reaffirmed. The dispatcher
    #: excludes the agent while `cleared_at` is NULL; a block goes stale on
    #: its own after a cooldown so a Ghost is not shut out of a host for
    #: ever on one bad afternoon.
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False)
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False)
    #: Set when the Ghost reports the host answering normally again, or when
    #: the cooldown lapses. A cleared row is kept rather than deleted: the
    #: history of which addresses a target has blocked is the value.
    cleared_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ProxyGrant(Base, TimestampMixin):
    """A SOCKS5 credential that routes through one Ghost.

    Its own table and not a reuse of anything a person logs in with.
    SOCKS5 sends the password in clear text on every connection, so
    whatever is typed into a browser's proxy settings must be a
    secret that is worth exactly this one capability and can be taken
    away without touching an account.

    Only the hash is kept, as with `Agent.callback_key_hash`: a dump
    of this table must not hand anybody a route into the engagement.
    The plaintext is shown once, when the grant is made.

    **Scoped to one agent on purpose.** A grant that floated across a
    project would let a credential issued for a lab Ghost be used
    through one sitting inside the client, which is precisely the
    mistake worth making impossible rather than improbable.
    """
    __tablename__ = "proxy_grants"
    __table_args__ = (
        UniqueConstraint("username", name="uq_proxy_grant_username"),
        Index("ix_proxy_grants_agent_revoked", "agent_id", "revoked_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Indexed, and the detector deletes through it when an agent goes.
    agent_id: Mapped[int] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)

    #: What goes in the browser's proxy username box. Unique across
    #: the installation so a lookup needs no second field, and so two
    #: engagements cannot collide on one.
    username: Mapped[str] = mapped_column(String(64))
    password_hash: Mapped[str] = mapped_column(String(128))

    #: Who asked for it, for the question that gets asked later.
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"))
    note: Mapped[str | None] = mapped_column(String(300))

    #: Revocation is a timestamp rather than a delete, so the audit
    #: trail still has something to point at. A grant with this set is
    #: refused; nothing reads it back.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: When it stops working regardless. A proxy credential that lives
    #: for ever is one nobody remembers to take away.
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ProxyConnection(Base):
    """One connection the proxy accepted or refused, and where to.

    Written for ACCEPTED and REFUSED alike. A proxy that only records
    what it allowed cannot answer "did anybody try to reach that", and
    a refusal is the more interesting half when somebody asks whether
    a credential was misused.

    No bodies and no byte contents -- just the decision, the
    destination and who held the credential. The traffic itself is the
    client's and does not belong in our database.
    """
    __tablename__ = "proxy_connections"
    __table_args__ = (
        Index("ix_proxy_conn_project_at", "project_id", "at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Nullable, and the NULL means something: a credential that
    #: resolved to nothing has no engagement to be filed against.
    #: This column was NOT NULL and `record` therefore returned
    #: without writing, which made every failed credential attempt
    #: against the internet-facing port invisible -- the one thing
    #: this table exists to be able to answer. A row on the wrong
    #: project would have been worse than no row; a row with no
    #: project is the true one.
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL"), index=True)
    grant_id: Mapped[int | None] = mapped_column(
        ForeignKey("proxy_grants.id", ondelete="SET NULL"), index=True)

    #: The destination as the CLIENT asked for it -- a name stays a
    #: name. What the Ghost resolved it to is a different fact and is
    #: not invented here.
    host: Mapped[str] = mapped_column(String(253))
    port: Mapped[int] = mapped_column(Integer)
    #: NULL for historical rows, whose ingress protocol wasn't recorded.
    transport: Mapped[str | None] = mapped_column(String(16))
    asset_key: Mapped[str | None] = mapped_column(String(253))
    #: allowed | refused_scope | refused_auth | refused_command | ...
    outcome: Mapped[str] = mapped_column(String(24), index=True)
    #: The scope gate's own sentence, when it is the one that refused.
    reason: Mapped[str | None] = mapped_column(String(300))
    at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False)

    # Written once, when the relay ends (`proxyauth.finish`). All four
    # stay NULL on a refusal -- there was no relay to measure -- and on
    # a connection still open. NULL is "no answer", never zero.
    #: When the relay ended.
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: Client -> target bytes, as relayed.
    bytes_up: Mapped[int | None] = mapped_column(BigInteger)
    #: Target -> client bytes, as relayed.
    bytes_down: Mapped[int | None] = mapped_column(BigInteger)
    #: The server_name in the client's TLS ClientHello, read from the
    #: first record as it crosses the relay -- no decryption, the
    #: hello is plaintext. It can differ from `host`, which is what
    #: the scope gate ruled on; that difference is the point of it.
    tls_sni: Mapped[str | None] = mapped_column(String(253))


class AgentDebugLog(Base):
    """One line a ghost logged, kept only while debug is on.

    This exists because diagnosing a ghost meant having an account on
    the box it runs on. The fleet is a GCP VM reached through IAP, a
    Windows host whose docker lives inside WSL2, and a droplet -- so
    the answer to "why did that agent stop" was three different SSH
    procedures, and when the GCP host lost its route there was no way
    in at all. The agent can say what happened; it just had nowhere to
    say it.

    Not the result of a task. A task's output already comes back and
    lands in `agent_tasks.output`; this is what the agent says about
    *itself* -- what it decided, what it could not reach, why it
    thinks it has one slot free rather than six.

    No TimestampMixin: `at` is when the agent logged the line, which
    is the only time that matters here and is not when the row was
    written. A batch arrives seconds late and a spooled one can
    arrive after a reconnect, so a server-side created_at would
    quietly reorder the agent's own log.
    """
    __tablename__ = "agent_debug_logs"
    __table_args__ = (
        Index("ix_agent_debug_logs_agent_at", "agent_id", "at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    agent_id: Mapped[int] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), index=True)
    #: Carried rather than joined through the agent, so the project
    #: scope filter is one predicate on this table. Debug lines are
    #: read while something is wrong, often across a whole fleet.
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: When the AGENT logged it, from the agent's own clock.
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    #: Free text as the agent emitted it. Bounded on the way in: a
    #: single log line is not allowed to be a scan's whole output.
    line: Mapped[str] = mapped_column(Text)


class GhostIpHistory(Base):
    """One egress address a Ghost held, with the window it was live.

    `agents.outbound_ip` is only the address a Ghost sends from *now*; a
    rotation overwrites it and the `ghost.ip` audit line is pruned, so the
    full set of addresses a Ghost used -- the one thing an engagement needs
    after the fact, and otherwise only in the cloud provider's own
    allocation log -- lived nowhere in Oddjob. This is where it lives.

    An interval log: one row per address, `allocated_at` to `released_at`.
    The single row per Ghost with `released_at` NULL is the live address; a
    rotation closes it and opens the next. Written from one place --
    `ghostip.record_rotation`, on the register path -- so it cannot drift
    from the `ghost.ip` audit line. No TimestampMixin: `allocated_at` is the
    time that matters and is set from the register, not a row-write clock.
    """
    __tablename__ = "ghost_ip_history"
    __table_args__ = (
        # Find the open row for a Ghost (release-on-rotation) without
        # scanning its whole history.
        Index("ix_ghost_ip_history_agent_open", "agent_id", "released_at"),
        # The project export (`get_ips`) reads every row for one project
        # in allocation order.
        Index("ix_ghost_ip_history_project_alloc", "project_id", "allocated_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: SET NULL, not CASCADE: the record of where a Ghost sent from is
    #: audit-grade and must outlive the Ghost row being deleted. The name
    #: is snapshotted below so the row still identifies the Ghost once the
    #: link is gone.
    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL"), index=True)
    #: Carried rather than joined through the agent, so the project scope
    #: filter is one predicate and the row survives agent deletion with its
    #: engagement still attached. CASCADE: the history dies with the
    #: engagement, as the rest of its data does.
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: The Ghost's name AS IT WAS when this address was allocated. A
    #: snapshot on purpose: a rename should not rewrite which name sent
    #: from an address six weeks ago, and the row must still name the Ghost
    #: after the agent row is gone (agent_id SET NULL above).
    ghost_name: Mapped[str | None] = mapped_column(String(128))
    #: The egress address, exactly as the Ghost reported it -- the number a
    #: client sees in their logs. v4 or v6, hence 45.
    ip: Mapped[str] = mapped_column(String(45))
    #: How the Ghost determined the address (its `outbound_ip_source`),
    #: carried for context: an operator reading the history wants to know a
    #: cloud EIP from a self-reported guess.
    source: Mapped[str | None] = mapped_column(String(64))
    #: When this address became the Ghost's egress -- first seen, or the
    #: moment it rotated in. From the register, not a row-write clock.
    allocated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True)
    #: When the Ghost rotated OFF this address. NULL means it is the one
    #: live now -- the single open row per Ghost.
    released_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))


class AgentMission(Base, TimestampMixin):
    """A goal the project's agent works at with nobody typing.

    The worker (app/agent/missions.py) runs one turn of the agent loop at a
    time into an ordinary thread until the agent says it is done, a budget
    runs out, or someone stops it. Everything needed to carry on is in this
    row, so a restart resumes rather than repeats.
    """
    __tablename__ = "agent_missions"
    __table_args__ = (
        # One open session per (target, service) -- a host-wide session and
        # one scoped to each of its services may all be open at once, but
        # never two of the same scope -- and one per scan generation ever.
        # The scope is the stored port and protocol, not `service_id`: that
        # goes NULL with the service and would then read as host-wide. NULL =
        # NULL is never true in a unique index, hence the COALESCE.
        Index("uq_agent_sessions_open", "project_id", "target_id",
              text("COALESCE(service_port, -1)"),
              text("COALESCE(service_protocol, '')"), unique=True,
              postgresql_where=text(
                  "kind = 'session' AND status IN "
                  "('proposed', 'queued', 'running', 'waiting', 'paused')")),
        Index("uq_agent_sessions_generation", "project_id", "target_id",
              "scan_gen", text("COALESCE(service_port, -1)"),
              text("COALESCE(service_protocol, '')"), unique=True,
              postgresql_where=text("kind = 'session'")),
        Index("ix_agent_missions_due", "status", "next_run_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("agent_sessions.id", ondelete="CASCADE"), index=True)
    #: Whose rights the mission acts with, re-checked every turn.
    owner_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    goal: Mapped[str] = mapped_column(Text)
    #: "mission" (a goal across the project's scope) or "session" (a task on
    #: one target or service; app/agent/sessions.py). AI -> Tasks lists both.
    kind: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="mission", default="mission")
    #: The one host a session is about.
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), index=True)
    #: The record of the service a session is narrowed to, while there is one.
    #: SET NULL rather than CASCADE: a service dropping out of the inventory
    #: should not take the record of having tested it along.
    service_id: Mapped[int | None] = mapped_column(
        ForeignKey("services.id", ondelete="SET NULL"), index=True)
    #: What a session is confined to, kept from its start; NULL for a
    #: host-wide one. Never read the limit from `service_id`.
    service_port: Mapped[int | None] = mapped_column(Integer)
    service_protocol: Mapped[str | None] = mapped_column(String(8))
    #: The port-scan task that began the scan generation a session answers.
    #: Not a foreign key: it is a mark, and outlives the task row.
    scan_gen: Mapped[int | None] = mapped_column(Integer)
    #: Whether a person asked for a session rather than the standing order.
    #: NULL on one from before this was kept.
    by_hand: Mapped[bool | None] = mapped_column(Boolean)
    #: The time it may take, counted from when it gets its place.
    max_minutes: Mapped[int | None] = mapped_column(Integer)
    #: How many times it goes over its goal, and which it is on
    #: (app/agent/passes.py, which also owns the JSON in `pass_state`).
    passes: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="1", default=1)
    pass_no: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="1", default=1)
    pass_state: Mapped[str | None] = mapped_column(Text)
    #: "Test from source": the repository a session reads while it tests.
    repository_id: Mapped[int | None] = mapped_column(
        ForeignKey("repositories.id", ondelete="SET NULL"), index=True)
    #: Since when a session has been unable to act (approval, no Ghost).
    #: That time is not charged against its time budget.
    blocked_since: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: running | waiting (on Ghost tasks) | paused (on approval) |
    #: done | stopped | exhausted | failed, and for a session before it
    #: starts: proposed (needs approval) | queued (for a slot) | denied
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="running", default="running")
    reason: Mapped[str | None] = mapped_column(Text)
    report: Mapped[str | None] = mapped_column(Text)
    max_turns: Mapped[int] = mapped_column(Integer)
    max_tokens: Mapped[int] = mapped_column(Integer)
    turns_used: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    tokens_used: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    errors: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    #: Turns in a row that did nothing and left nothing to wait for.
    idle: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    deadline: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    next_run_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_turn_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: Held by the worker running a turn, and refreshed while it does.
    lease_owner: Mapped[str | None] = mapped_column(String(36))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: A turn started and has not been stored. Found set, it was cut short.
    in_turn: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="0", default=False)
    #: When a session was given a place to run. It opens before that.
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: The newest thing that went wrong, kept after it stops being the reason.
    last_error: Mapped[str | None] = mapped_column(Text)
    last_error_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: The session this one tries again, when that one ended before it had
    #: done much. A session with this set is not tried again itself.
    retry_of_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_missions.id", ondelete="SET NULL"), index=True)
    #: JSON [{at, status, reason}]: every state it has been in, so that a gap
    #: can be explained afterwards. Written by `_journal` below, whoever
    #: changes the row.
    journal: Mapped[str | None] = mapped_column(Text)


#: Kept per mission: how it began, and how it is going.
JOURNAL_FIRST, JOURNAL_LAST = 20, 100


@event.listens_for(AgentMission, "before_insert")
@event.listens_for(AgentMission, "before_update")
def _journal(_mapper, _connection, m: AgentMission) -> None:
    rows = json.loads(m.journal or "[]")
    now = {"status": m.status or "running", "reason": m.reason}
    if rows and {k: rows[-1][k] for k in now} == now:
        return
    rows.append({"at": datetime.now(UTC).isoformat(timespec="seconds"), **now})
    if len(rows) > JOURNAL_FIRST + JOURNAL_LAST:
        del rows[JOURNAL_FIRST]
    m.journal = json.dumps(rows)


class LlmConnection(Base, TimestampMixin):
    """A named model the site runs AI work on, beside the one Site Config names.

    Work that no project setting or pin ties to a model takes these in turn
    (app/jobs.py). The token is write-only: no route or tool returns it.
    """
    __tablename__ = "llm_connections"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    #: anthropic | openai | local
    provider: Mapped[str] = mapped_column(String(16))
    model: Mapped[str] = mapped_column(String(128))
    base_url: Mapped[str | None] = mapped_column(Text)
    #: Plaintext only when no encryption key is configured (app/secretcrypto.py).
    token: Mapped[str | None] = mapped_column(Text)
    token_enc: Mapped[str | None] = mapped_column(Text)
    enc_alg: Mapped[str | None] = mapped_column(String(32))
    enc_key_id: Mapped[str | None] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="1", default=True)
    #: USD per million tokens, for cost limits. Null counts as free.
    price_in: Mapped[float | None] = mapped_column(Float)
    price_out: Mapped[float | None] = mapped_column(Float)


class AgentJob(Base, TimestampMixin):
    """One piece of AI work: a chat turn, a task, a session, a proof, a triage.

    The queue (app/jobs.py). A job holds a slot only while `status` is
    `running`: waiting on a Ghost task, a person or the clock is `sleeping`
    or `waiting_approval` and holds nothing.
    """
    __tablename__ = "agent_jobs"
    __table_args__ = (
        Index("ix_agent_jobs_status", "status", "priority", "queued_at"),
        Index("ix_agent_jobs_project_id_id", "project_id", "id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: chat | mission | session | proof | validation | triage
    kind: Mapped[str] = mapped_column(String(16))
    #: queued | running | sleeping | waiting_approval | paused | completed |
    #: failed | cancelled
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, server_default="queued", default="queued")
    priority: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    title: Mapped[str] = mapped_column(String(300))
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), index=True)
    mission_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_missions.id", ondelete="CASCADE"), index=True)
    #: The finding a proof, validation or triage job is about.
    vuln_id: Mapped[int | None] = mapped_column(
        ForeignKey("vulns.id", ondelete="SET NULL"), index=True)
    #: Whose rights the work runs with; null for the server's own workers.
    owner_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    #: The Ghost this work sticks to.
    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL"), index=True)
    #: Which model served it: "site" or a connection's name, and the model.
    connection: Mapped[str | None] = mapped_column(String(128))
    model: Mapped[str | None] = mapped_column(String(128))
    wait_reason: Mapped[str | None] = mapped_column(Text)
    #: When to look again, whatever has happened.
    wake_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: Notes from a person, handed to the next turn once.
    steer: Mapped[str | None] = mapped_column(Text)
    paused_by: Mapped[str | None] = mapped_column(String(128))
    queued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: While running: refreshed by whoever runs it. Past, the slot is free.
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    tokens: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default="0", default=0)
    cost: Mapped[float] = mapped_column(
        Float, nullable=False, server_default="0", default=0.0)
    # What a lead AI needs, so that adding one changes no table.
    parent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_jobs.id", ondelete="CASCADE"), index=True)
    role: Mapped[str | None] = mapped_column(String(32))
    model_reason: Mapped[str | None] = mapped_column(Text)
    #: JSON: what the job was asked, and what came of it (findings, facts,
    #: open questions, status), readable without the transcript.
    brief: Mapped[str | None] = mapped_column(Text)
    result: Mapped[str | None] = mapped_column(Text)


class JobGoal(Base, TimestampMixin):
    """Something a job is to establish, closed with what shows it."""
    __tablename__ = "job_goals"

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    job_id: Mapped[int] = mapped_column(
        ForeignKey("agent_jobs.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(500))
    #: open | met | dropped
    status: Mapped[str] = mapped_column(
        String(8), nullable=False, server_default="open", default="open")
    evidence: Mapped[str | None] = mapped_column(Text)
    #: A username, or "agent".
    set_by: Mapped[str] = mapped_column(String(128))
    met_by: Mapped[str | None] = mapped_column(String(128))
    met_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AgentQuestion(Base, TimestampMixin):
    """What an AI task, or one of its minions, asked a person
    (app/agent/questions.py). The words are a model's: show them as such."""
    __tablename__ = "agent_questions"
    __table_args__ = (
        Index("uq_agent_questions_open", "mission_id", unique=True,
              postgresql_where=text("status = 'open'")),
        Index("ix_agent_questions_waiting", "project_id", "id",
              postgresql_where=text("status = 'open'")),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: The task, and whoever asked: the task itself or one of its minions.
    task_id: Mapped[int] = mapped_column(
        ForeignKey("agent_missions.id", ondelete="CASCADE"), index=True)
    mission_id: Mapped[int] = mapped_column(
        ForeignKey("agent_missions.id", ondelete="CASCADE"), index=True)
    question: Mapped[str] = mapped_column(Text)
    #: Answers to choose from, as a JSON list.
    options: Mapped[str] = mapped_column(
        Text, nullable=False, server_default="[]", default="[]")
    #: open | answered | dismissed | timed_out | ended
    status: Mapped[str] = mapped_column(
        String(12), nullable=False, server_default="open", default="open")
    answer: Mapped[str | None] = mapped_column(Text)
    #: An API key's or an MCP client's answer. The asker never sees it: a
    #: person sends it, changed or not, as their own.
    draft: Mapped[str | None] = mapped_column(Text)
    draft_by: Mapped[str | None] = mapped_column(String(200))
    settled_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    settled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: Whether whoever asked has had a turn that was told.
    told: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="0", default=False)


class FindingTraffic(Base, TimestampMixin):
    """An exchange that shows a finding. Only which one: never its text."""
    __tablename__ = "finding_traffic"
    __table_args__ = (
        UniqueConstraint("vuln_id", "web_address_id", name="uq_finding_traffic"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    vuln_id: Mapped[int] = mapped_column(
        ForeignKey("vulns.id", ondelete="CASCADE"), index=True)
    web_address_id: Mapped[int] = mapped_column(
        ForeignKey("web_addresses.id", ondelete="CASCADE"), index=True)
    #: proof | control | related
    role: Mapped[str] = mapped_column(
        String(8), nullable=False, server_default="proof", default="proof")


class TargetLease(Base, TimestampMixin):
    """One job testing one target at a time. Expires on its own."""
    __tablename__ = "target_leases"

    id: Mapped[int] = mapped_column(primary_key=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), unique=True)
    job_id: Mapped[int] = mapped_column(
        ForeignKey("agent_jobs.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AgentTask(Base, TimestampMixin):
    """One unit of work handed to an agent.

    `kind` names the runner on the agent side; `args` is its JSON
    input. Output comes back as the tool's own native format —
    nmap -oX, masscan -oX — and is handed to the importer that already
    reads it, so a scan run remotely lands exactly as one run locally.

    Status is a deliberate ladder: queued -> claimed -> running ->
    done|not_tested|failed|cancelled. `claimed` exists so two agents polling the
    same queue cannot both take the same task.
    """
    __tablename__ = "agent_tasks"
    __table_args__ = (
        Index("ix_agent_tasks_agent_status", "agent_id", "status"),
        # The engagement's task list: keyset pages, and date windows.
        Index("ix_agent_tasks_project_id_id", "project_id", "id"),
        Index("ix_agent_tasks_project_created", "project_id", "created_at"),
        Index("ix_agent_tasks_project_started", "project_id", "started_at"),
        Index("ix_agent_tasks_project_finished", "project_id", "finished_at"),
        # "What finished in the last hour", asked by every health poll.
        Index("ix_agent_tasks_finished", "finished_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Null while the task is waiting for the project's routing policy
    #: to pick an agent. A task queued at the project rather than at a
    #: named agent sits unassigned until one asks for work and is
    #: eligible, which is what makes mesh, primary and geo possible
    #: without a scheduler process.
    #:
    #: SET NULL rather than CASCADE: deleting an agent that had claimed
    #: a task should return that task to the pool, not delete the
    #: record of work that may already have run.
    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL"), index=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
        # Indexed because it is a foreign key we may delete through:
        # CLAUDE.md records a delete through an unindexed FK scanning
        # the whole child table per row. See `e7a3f92c81d4`.
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)

    #: The mission that queued this, so it knows what it is waiting for.
    mission_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_missions.id", ondelete="SET NULL"), index=True)

    #: The AI work (app/jobs.py) that queued this.
    job_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_jobs.id", ondelete="SET NULL"), index=True)

    #: For `geo` routing: which region this work must run from. Set by
    #: the operator, because the alternative is resolving the target's
    #: address with a third-party service.
    region: Mapped[str | None] = mapped_column(String(32))

    kind: Mapped[str] = mapped_column(String(32), index=True)
    args: Mapped[str | None] = mapped_column(Text)              # JSON
    #: Only the sealed browser-session endpoint may set this verdict.
    browser_validation_state: Mapped[str | None] = mapped_column(String(24))
    #: User-requested protected visit path. Only the sealed plan carries it.
    browser_visit_path: Mapped[str | None] = mapped_column(String(512))
    #: Higher goes first. Zero for everything a scan queues.
    #:
    #: Four bands, named in `app/taskqueue.py`: critical 200, high 100,
    #: normal 0, low -100. The "somebody is waiting" jump below is the
    #: high band (PRIORITY_INTERACTIVE == PRIORITY_HIGH), so the rows
    #: that predate the names already read correctly. Kept a number
    #: rather than a string so the dispatch ORDER BY is one comparison
    #: and a fifth band could be slotted between two others later.
    #:
    #: The queue is ordered by age within a kind, which is right for
    #: work nobody is waiting on and wrong for work somebody is. An
    #: operator who presses Send on a replayed request is sitting
    #: looking at the dialog; a project with four thousand queued
    #: crawls would make that a twenty-minute wait for one packet, and
    #: the feature would read as broken rather than as busy.
    #:
    #: Not an index of its own. Every dispatch query already narrows on
    #: (agent_id, status) or (project_id, agent_id IS NULL, status),
    #: all of which are indexed; the ordering then happens over a set
    #: the planner has already cut down, and a second index on a column
    #: that is 0 for almost every row would not be read.
    priority: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0")
    #: Where an operator put this task by hand, within its band of its
    #: queue (one agent's addressed work, or the project pool). NULL for
    #: almost everything: an unmoved task sits in the fair, round-robin
    #: middle of its band. Negative pins it ahead of that middle,
    #: positive behind it -- "move to top" and "move to bottom" each
    #: write one row that way instead of renumbering a band that may
    #: hold thousands. See `taskqueue.plan_move`.
    #:
    #: Its own column rather than more arithmetic on `priority`: the
    #: first reorder did exactly that, and "move to bottom" of a normal
    #: task produced priority -1, which nobody could tell apart from a
    #: real band. Not indexed, for the reason `priority` is not.
    queue_pos: Mapped[int | None] = mapped_column(BigInteger)
    #: Set when a Ghost without IPv6 passed this over because every target
    #: is on IPv6 only; hides it from such Ghosts until then. app/ipv6.py.
    ipv6_wait_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: How many times an agent has tried and failed this.
    #:
    #: A failure is usually about the agent or the moment, not the
    #: request — a container that died mid-scan, a resolver that timed
    #: out, a host that was unreachable for a minute — so the task goes
    #: back in the queue for somebody else to try. Bounded, because a
    #: request that is simply wrong fails identically on every agent
    #: and an unbounded retry would grind the queue on it forever.
    attempts: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0")
    #: How many times the AGENT running this died under it -- reported
    #: on its next start as "the agent stopped while this task was
    #: running". Counted apart from `attempts` because it is usually
    #: not about this task: an OOM kill takes every task in the
    #: process, and charging each an attempt failed 213 tasks in 35
    #: minutes for sharing a process with one heavy crawl. Bounded
    #: separately and more loosely (MAX_INTERRUPTIONS), because a task
    #: that is itself what kills the agent must still stop eventually.
    interruptions: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0")
    status: Mapped[str] = mapped_column(
        String(16), default="queued", server_default="queued", index=True)

    #: How many times a ghost reported this task's scanner killed by the
    #: kernel's OOM killer (the result's `oom` flag). Counted apart from
    #: `attempts`: it says the ghost ran short of memory, not that the
    #: task is wrong, so it is requeued without spending one -- up to
    #: MAX_OOM_KILLS, after which it fails with advice to lower the
    #: kind's parallelism. `oom_agent_id` is the ghost it last died on,
    #: which the next hand-out avoids if another can take it. Not a
    #: foreign key: a hint, and a deleted ghost's id matches nothing.
    oom_kills: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0")
    oom_agent_id: Mapped[int | None] = mapped_column(Integer)

    #: What the agent sent back. `output` is the raw tool output and is
    #: what gets imported; `summary` is for the UI; `stderr` is kept
    #: because a tool that printed a warning and still succeeded is a
    #: different outcome from one that worked cleanly.
    output: Mapped[str | None] = mapped_column(Text)
    stderr: Mapped[str | None] = mapped_column(Text)
    summary: Mapped[str | None] = mapped_column(Text)
    exit_code: Mapped[int | None] = mapped_column(Integer)
    error: Mapped[str | None] = mapped_column(Text)
    #: The format the output should be imported as, when it should be.
    import_as: Mapped[str | None] = mapped_column(String(32))
    #: The ImportResult once the output has been ingested.
    import_result: Mapped[str | None] = mapped_column(Text)
    #: Deferred-import state. NULL for the ordinary path (imported inline
    #: in the result handler, or nothing to import). "pending" means a
    #: scan import was shed under load because another import was already
    #: running — the single `importwork` worker drains these one at a
    #: time so a fleet reporting at once cannot hold N large crawl
    #: documents in memory concurrently. "error" is a deferred import that
    #: failed unexpectedly, left set so a poison result cannot be retried
    #: forever. Indexed because the worker selects on it every cycle.
    import_state: Mapped[str | None] = mapped_column(String(16), index=True)

    claimed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    #: An operator asked for this RUNNING task to be stopped. Columns
    #: rather than a new `status` word, deliberately: every slot count,
    #: every "what is this ghost holding" query and the reaper read
    #: `status IN ('claimed', 'running')`, and a task being cancelled
    #: is still exactly that -- it is on the ghost, holding a slot,
    #: until the ghost says it has stopped. A `cancelling` status would
    #: have made it vanish from all of them while its scanner was still
    #: sending packets. The UI reads the pair and says "cancelling".
    #:
    #: Delivered on the holder's heartbeat (`cancel: [ids]`) until
    #: `cancel_acked_at` is set -- by the ghost's ack on a later beat,
    #: or by its result. A ghost that never acks (a build that predates
    #: this, or one that is offline) is closed out after
    #: CANCEL_ACK_GRACE as `cancelled`, and whatever it sends later is
    #: discarded. See `routers/agents.py`, "cancelling running work".
    cancel_requested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    cancel_acked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))


class TaskResourceSample(Base, TimestampMixin):
    """How much of a ghost one task used.

    A single row per task, written when the agent reports its result:
    the CPU it burned as a fraction of one core over the whole run,
    the peak memory its process tree held, and the network bytes it
    moved. The question this answers is "how much would this kind of
    work cost on this host", which is what an operator needs before
    pointing a heavy scan at a small ghost.

    **Internal by design.** The data lives here rather than on
    `agent_tasks` and is exposed only through a site-admin endpoint,
    because it describes the fleet's own machinery, not the client's
    estate: nothing in a report or a project view should read "this
    scan used 3.1 cores".

    The numbers are the agent's own measurement of its own child
    process tree, so they are honest about the tool but say nothing
    about the host around it -- which is exactly the point.
    """
    __tablename__ = "task_resource_samples"
    __table_args__ = (Index("ix_task_resources_task", "task_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    #: CASCADE with the task: a sample without its task is an orphan,
    #: and deleting a project takes its tasks and their costs with it.
    #: The named index in `__table_args__` covers reads; no second one.
    task_id: Mapped[int] = mapped_column(
        ForeignKey("agent_tasks.id", ondelete="CASCADE"))
    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL"))
    #: Seconds of CPU consumed across all cores, over the run. A task
    #: that pinned two cores for a minute reports ~120 here; one that
    #: idled most of its time reports close to zero.
    cpu_seconds: Mapped[float | None] = mapped_column(Float)
    #: The peak resident memory of the task's process tree, in bytes.
    #: BigInteger: a full-port nmap with scripts peaks past 2 GiB, and
    #: an int32 column turned every such result into a 500 that the
    #: agent retried forever -- the scan ran, and never arrived.
    mem_peak_bytes: Mapped[int | None] = mapped_column(BigInteger)
    #: Network bytes the task moved, both directions, over the run.
    net_bytes: Mapped[int | None] = mapped_column(BigInteger)
    #: How long the run took, so a CPU figure can be read as a rate.
    duration_seconds: Mapped[float | None] = mapped_column(Float)


# ========================================================== audit trail
#: Where an entry came from. Kept as a small closed set because the log
#: is read by filtering it, and a free-form origin string turns that
#: into guesswork about spelling.
AUDIT_SOURCES = (
    "middleware",   # an HTTP request, recorded by the AuditTrail middleware
    "ui",           # a deliberate action a person took in the SPA
    # the in-product assistant acting on a person's behalf, in process
    # (`agent`, not an HTTP request of its own). `ui` would have said a
    # human typed what a model did; the router takes a hidden `source`
    # for exactly this.
    "agent",
    "ghost",         # a scanner enrolling, calling in, or returning results
    "backend",      # the server acting on its own: retention, workers, startup
)


class AuditEvent(Base):
    """One thing that happened, for the site admin to read later.

    Deliberately NOT `Event`, which is the per-target engagement
    narrative and is scoped to one asset. This answers a different
    question -- "who did what to this installation, and from where" --
    and so it is keyed on time rather than on a target, and survives the
    deletion of everything it refers to.

    **`username` is denormalised on purpose.** `user_id` is a nullable
    FK so a deleted account does not drag its history out of the table,
    but an audit entry that cannot say who acted is not an audit entry.
    The name is therefore copied in at write time and never resolved
    through the relationship afterwards.

    **Nothing secret may be written here.** Site admins can read every
    row, so a token that reaches this table is a token disclosed to all
    of them. `audit.scrub_path` exists because magic-link sign-in
    tokens travel in the URL PATH, and recording a request verbatim
    would hand one admin another user's account. Bodies, headers and
    cookies are never recorded at all.
    """
    __tablename__ = "audit_events"
    __table_args__ = (
        # The log is almost always read newest-first, optionally narrowed
        # to one origin. `id` rides along in the first index so that
        # entries written inside the same clock tick still come back in a
        # stable order rather than shuffling between pages.
        Index("ix_audit_at_id", "at", "id"),
        Index("ix_audit_source_at", "source", "at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True)
    source: Mapped[str] = mapped_column(String(16), index=True)
    #: A short stable verb: `request`, `project.create`, `ghost.enroll`.
    #: Dotted rather than prose so it can be filtered on.
    action: Mapped[str] = mapped_column(String(64), index=True)
    username: Mapped[str | None] = mapped_column(String(128), index=True)
        # Indexed because it is a foreign key we may delete through:
        # CLAUDE.md records a delete through an unindexed FK scanning
        # the whole child table per row. See `e7a3f92c81d4`.
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    ip: Mapped[str | None] = mapped_column(String(64))
    method: Mapped[str | None] = mapped_column(String(8))
    #: Scrubbed before it arrives. Never the query string.
    path: Mapped[str | None] = mapped_column(String(512))
    status: Mapped[int | None] = mapped_column(Integer)
    ms: Mapped[int | None] = mapped_column(Integer)
    #: Which engagement it concerned, when that is knowable. A code
    #: rather than an FK, for the same reason as `username`.
    project_code: Mapped[str | None] = mapped_column(String(64), index=True)
    #: One human-readable line. Never a request body.
    detail: Mapped[str | None] = mapped_column(Text)


# ===================================== vulnerability intelligence
#
# A local copy of public exploit and CVE data, so that "is anything
# known about Apache 2.4.49" can be answered without telling anybody
# that a client is running Apache 2.4.49.
#
# That is the whole reason this is a table and not an API call. Matching
# a version live against NVD means sending a client's software
# inventory to a third party on every lookup, host by host. The data is
# public and the question is not: the question names the target. So the
# database comes here and the matching happens locally.


class Exploit(Base):
    """One entry from Exploit-DB, as `searchsploit` would show it."""
    __tablename__ = "exploits"
    __table_args__ = (
        Index("ix_exploits_search", "platform", "type"),
    )

    #: Exploit-DB's own id, which is stable and is what an operator
    #: quotes. Not a surrogate key: two syncs of the same row are the
    #: same exploit.
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    title: Mapped[str] = mapped_column(Text, index=True)
    #: Path within the exploitdb tree, e.g. `exploits/linux/remote/1234.rb`.
    path: Mapped[str | None] = mapped_column(String(512))
    author: Mapped[str | None] = mapped_column(String(255))
    published: Mapped[str | None] = mapped_column(String(32))
    #: linux, windows, php, multiple…
    platform: Mapped[str | None] = mapped_column(String(64), index=True)
    #: remote, local, webapps, dos…
    type: Mapped[str | None] = mapped_column(String(32), index=True)
    port: Mapped[int | None] = mapped_column(Integer)
    #: Exploit-DB marks which entries somebody actually ran. An
    #: unverified entry is a lead; a verified one is a lead that worked
    #: once, for somebody, somewhere.
    #:
    #: `server_default` as well as `default`, to match the migration and
    #: because a bulk insert that bypasses the ORM must not be able to
    #: leave this NULL — an unknown here reads as "not verified", which
    #: is the safe direction, but only if the column enforces it.
    verified: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False)
    #: CVE ids this entry cites, comma separated. The join between the
    #: two halves of this table pair.
    cves: Mapped[str | None] = mapped_column(Text, index=True)


class CveRecord(Base):
    """One CVE, enough of it to decide whether to care."""
    __tablename__ = "cve_records"
    # No __table_args__, and that is a measured decision rather than
    # an omission. This table carried five btree indexes that took
    # ZERO scans in three weeks of production traffic -- the planner
    # never chose one, because every query that reaches this table is
    # a `LIKE '%x%'` over `products` or `cpes`, which a btree cannot
    # serve at all. They cost 308 MB and were re-maintained on every
    # row of the EPSS sweep, which rewrites all 418,608 rows.
    #
    # The trigram indexes that DO serve those queries are created in
    # migration `e7a3f92c81d4` and are deliberately not declared here:
    # see `_MIGRATION_ONLY_INDEXES` in alembic/env.py for why they
    # stay owned by the migration.
    #
    # If a query here ever needs ordering by score or triage again,
    # measure first: `pg_stat_user_indexes.idx_scan` is what says
    # whether an index on this table is doing anything.

    #: CVE-2021-41773. The natural key, for the same reason as above.
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    published: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # modified/severity were indexed but nothing filters or orders the
    # CVE feed by them -- the importer upserts by cve_id and exposure
    # ranking reads `products` -- so both indexes were dead (0 lifetime
    # scans, ~45 MB together). Dropped in the drop-dead-indexes migration.
    modified: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    summary: Mapped[str | None] = mapped_column(Text)
    cvss_score: Mapped[float | None] = mapped_column(Float)
    cvss_vector: Mapped[str | None] = mapped_column(String(128))
    severity: Mapped[str | None] = mapped_column(String(16))
    #: JSON list of CPE match strings. What makes version matching
    #: possible at all, and the reason a CVE row is worth storing rather
    #: than looked up by id on demand.
    cpes: Mapped[str | None] = mapped_column(Text)
    #: JSON list of the cpeMatch entries WITH their version bounds:
    #: {"c": criteria, "v": vulnerable, "si"/"se"/"ei"/"ee": start
    #: including/excluding, end including/excluding}. Most NVD records
    #: name a wildcard CPE and put the affected releases in these bounds,
    #: so without them a range cannot be tested at all. NULL on rows
    #: synced before the column existed: "range not recorded", never
    #: "not affected". See app/softwarenorm.py for the comparison.
    cpe_ranges: Mapped[str | None] = mapped_column(Text)
    #: Lowercased "vendor product" pairs pulled out of the CPEs, for a
    #: cheap first pass before the expensive one. A LIKE over this is
    #: what keeps matching a 4,000-host project from being a join
    #: against 290,000 rows per service.
    #: Not btree-indexed: every read of it is `LIKE '%term%'`, which a
    #: btree cannot answer. The trigram index that can is in
    #: `e7a3f92c81d4`.
    products: Mapped[str | None] = mapped_column(Text)
    #: On CISA's Known Exploited Vulnerabilities list: somebody has
    #: been seen using this, in the wild, against somebody.
    #:
    #: Columns on the CVE rather than a table of their own, because
    #: both of these are one fact per CVE and the question is always
    #: asked WITH the CVE ("sort these findings"). A join per finding
    #: to answer it would be a join nobody needs.
    #:
    #: Tri-state on purpose. False is "CISA has not listed it";
    #: NULL is "the KEV feed has never been synced here", and a
    #: findings list must not show those the same way -- the whole
    #: reason `status()` exists in vulnfeed.py is that an empty table
    #: is not evidence of absence.
    kev: Mapped[bool | None] = mapped_column(Boolean, index=True)
    #: When CISA added it. Useful on its own: a KEV entry from last
    #: week is a different conversation from one added in 2021.
    kev_added: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: The date CISA set for federal agencies to have fixed it. Not
    #: binding on a private client, and worth showing anyway -- it is
    #: the clearest public statement of how urgent somebody
    #: independent thought this was.
    kev_due: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: FIRST's EPSS: probability, 0..1, that this CVE will be
    #: exploited in the next 30 days. Answers the question CVSS
    #: cannot -- "a 9.8 nobody has ever used" and "a 7.5 being
    #: exploited this week" sort identically by severity alone.
    #: Not indexed, for the same reason as `cvss_score`: nothing has
    #: ever ordered or filtered on it in SQL, and the index was being
    #: rewritten 418,608 times per EPSS sweep to serve no query.
    epss: Mapped[float | None] = mapped_column(Float)
    #: Percentile among all scored CVEs. Carried because the raw
    #: probability is small and hard to read: 0.00042 means little,
    #: "higher than 11% of all CVEs" means something.
    epss_percentile: Mapped[float | None] = mapped_column(Float)


class NucleiTemplateCve(Base):
    """A CVE the public nuclei template corpus has a template for.

    The `nucleitemplates` feed in app/vulnfeed.py: the corpus's own
    `cves.json` index, downloaded whole like every other feed here, so
    nothing about the client leaves. Read by app/versionmatch.py before
    it queues a `nuclei_confirm`: asking nuclei to run `-id CVE-X` when
    no template is named CVE-X runs nothing and reads, afterwards,
    exactly like a clean result -- so a CVE with no template is recorded
    as such and never queued.

    Its own small table (a few thousand rows) rather than a flag on
    `cve_records`, so a daily refresh rewrites thousands of rows and not
    a column across ~450,000.
    """
    __tablename__ = "nuclei_template_cves"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    #: The template's path in the corpus, for the finding's evidence.
    path: Mapped[str | None] = mapped_column(String(255))


class VersionMatch(Base, TimestampMixin):
    """Why a `version-match` finding exists, and what confirming it found.

    One per finding app/versionmatch.py filed (#543): the product and
    version it was filed for, which lets a later pass say WHY it closed
    one ("the observed version is now 2.4.58") rather than only that it
    did, and the state of the nuclei confirmation it queued. Kept beside
    the finding rather than in its description, which every pass
    rewrites.
    """
    __tablename__ = "version_matches"

    vuln_id: Mapped[int] = mapped_column(
        ForeignKey("vulns.id", ondelete="CASCADE"), primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), index=True)
    product_key: Mapped[str] = mapped_column(String(128))
    product: Mapped[str] = mapped_column(String(255))
    version: Mapped[str] = mapped_column(String(64))
    #: Where it was observed: a URL, or `host:port`.
    endpoint: Mapped[str | None] = mapped_column(Text)
    #: What a nuclei confirmation is pointed at for this endpoint.
    confirm_target: Mapped[str | None] = mapped_column(Text)
    #: NULL (never asked) | queued | no_match | matched | no_template |
    #: refused (scope or rules of engagement said no).
    confirm_state: Mapped[str | None] = mapped_column(String(16), index=True)
    confirm_task_id: Mapped[int | None] = mapped_column(Integer)
    confirm_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    confirm_detail: Mapped[str | None] = mapped_column(Text)
    #: Set when THIS module closed the finding, with why. NULL on an open
    #: finding, and on one a person closed -- which is how a later match
    #: knows it may reopen the first and must leave the second alone.
    closed_reason: Mapped[str | None] = mapped_column(Text)
    #: The scanner whose finding took this one over (a nuclei template
    #: that matched, a Nessus plugin naming the CVE). Once set, the row
    #: is that scanner's: its import keeps it current and its sweeps
    #: resolve it, and this module leaves it alone.
    adopted_by: Mapped[str | None] = mapped_column(String(64))


class FeedState(Base):
    """Where each feed got to, and whether it is telling the truth.

    Separate from the data so that "we have 290,000 CVEs" and "the last
    sync failed four days ago" are both answerable. A stale feed that
    reports nothing is the failure mode worth designing against: the
    answer "no known exploits" is only worth having if the thing
    answering knows how current it is.
    """
    __tablename__ = "feed_state"

    #: exploitdb | nvd
    source: Mapped[str] = mapped_column(String(32), primary_key=True)
    last_success_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    last_attempt_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: For incremental feeds: the high-water mark to resume from.
    cursor: Mapped[str | None] = mapped_column(String(64))
    records: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    #: Why the last attempt did not finish, or NULL when it did.
    error: Mapped[str | None] = mapped_column(String(500))
    #: True while a sync is running, so two do not start at once.
    running: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false")


# ========================================= subsystem health
#
# "Has Slack worked recently?" is not answerable from configuration.
# A token can be present and valid and the workspace can still be
# refusing every message, and the only moment anybody finds out is when
# a finding quietly fails to arrive. The same is true of SMTP: a magic
# link that is never delivered looks, from the server's side, exactly
# like one nobody clicked.
#
# So each subsystem records the outcome of its last real attempt. Not a
# synthetic probe — probes test the probe. This is written from inside
# `slack.post` and `mailer.send_mail` rather than at their call sites,
# because there are fourteen call sites between them and a health page
# that silently misses one is worse than no health page at all.


class ServiceHealth(Base):
    """The last thing a subsystem actually did, and whether it worked."""
    __tablename__ = "service_health"

    #: slack | smtp | ghost | … — the subsystem's own name.
    service: Mapped[str] = mapped_column(String(32), primary_key=True)
    last_ok_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    last_error_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: Why the last failure failed. Kept after a later success, so
    #: "working now, but it broke an hour ago" stays visible — that is
    #: usually the more useful of the two facts.
    last_error: Mapped[str | None] = mapped_column(String(500))
    #: What the last attempt was, in a few words. Never a message body,
    #: a recipient or a token: site admins all read this.
    last_detail: Mapped[str | None] = mapped_column(String(300))
    ok_count: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0")
    error_count: Mapped[int] = mapped_column(
        Integer, default=0, server_default="0")


class HealthSample(Base):
    """One moment in a subsystem's history, so a card can draw a line.

    `ServiceHealth` above holds the LAST thing that happened and a
    running total. Both are the wrong shape for the question an
    operator actually asks, which is "is this getting worse". A total
    of 41 Slack errors says nothing about whether forty of them were
    last Tuesday or all of them in the past hour.

    Two kinds of row, distinguished by which column is filled:

      * an ATTEMPT -- `ok` or `errors` is 1, from `servicehealth.note`,
        written once per real send. Not a probe: see that module.
      * a MEASUREMENT -- `latency_ms` is set, from the database check
        on the health page, written at most once a minute however
        often the page is polled.

    Bucketing happens at read time rather than here. A row per attempt
    is the honest record and costs nothing at this volume; deciding at
    write time what size bucket a reader will want is how a series
    ends up unable to answer the question that gets asked later.
    """
    __tablename__ = "health_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    #: db | slack | smtp — matches `ServiceHealth.service` where both
    #: exist. `db` has no row there, because there is no "attempt" to
    #: record: the connection either answers or the page says so.
    service: Mapped[str] = mapped_column(String(32), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True),
                                         index=True)
    ok: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    errors: Mapped[int] = mapped_column(Integer, default=0,
                                        server_default="0")
    #: Only on a measurement row. Nullable because "we did not measure"
    #: and "we measured zero" are different facts.
    latency_ms: Mapped[float | None] = mapped_column(Float)

    __table_args__ = (
        Index("ix_health_samples_service_at", "service", "at"),
    )


#: The four layers of the exploration graph, weakest to strongest as a
#: reasoning chain: a `goal` is the operator's intent for the engagement,
#: an `intent` is a concrete thing to try, a `fact` is what one attempt
#: established (it REFLECTS a `LogbookEntry`), and a `finding` is a
#: confirmed issue (it REFLECTS a `Vuln`). A string-enum tuple validated
#: in `schemas.py`, exactly like SEVERITIES/LOGBOOK_OUTCOMES -- no DB enum
#: type, so the migration stays a plain create_table.
EXPLORATION_NODE_TYPES = ("goal", "intent", "fact", "finding")
#: Typed links between two nodes. `spawns` goal->intent; `derived_from`
#: intent->fact; `yields`/`proves`/`refutes` fact->finding. Only the
#: vocabulary lives here in the first slice -- edges are written by the
#: follow-up seams, not by `logbook.create`.
EXPLORATION_EDGE_TYPES = ("spawns", "derived_from", "yields", "proves",
                          "refutes")


class ExplorationNode(Base, TimestampMixin):
    """One reasoning step, over the rows that already exist.

    The lineage graph is a VIEW, not a second copy. A `fact` node carries
    a one-line `title` snapshot and a back-reference to the `LogbookEntry`
    it reflects (`logbook_id`); the body stays in `target_logbook`. A
    `finding` reflects a `Vuln` (`vuln_id`). `goal`/`intent` nodes are the
    one layer nothing else records -- they are born here.

    The references are plain integers, not foreign keys, for exactly the
    reason `LogbookEntry` gives (models.py, "the thing an entry points at
    may be deleted ... and the record that it was tried must outlive it"):
    a logbook row or a vuln can be purged, and the fact that the step
    happened must outlive it.
    """
    __tablename__ = "exploration_nodes"
    __table_args__ = (
        Index("ix_expl_nodes_project_type", "project_id", "node_type"),
        Index("ix_expl_nodes_session", "session_id"),
        # Trashing a finding or log book entry takes the nodes that mirror it.
        Index("ix_expl_nodes_vuln", "vuln_id",
              postgresql_where=text("vuln_id IS NOT NULL")),
        Index("ix_expl_nodes_logbook", "logbook_id",
              postgresql_where=text("logbook_id IS NOT NULL")),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Scope + delete key, CASCADE like every other table, so a project
    #: delete reaps its graph for free.
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: The run/"task" that produced it. SET NULL, not CASCADE: a session
    #: expiring must not erase the reasoning it recorded. NULL means the
    #: node was written out of band (e.g. a logbook entry typed by hand).
    session_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_sessions.id", ondelete="SET NULL"))
    #: EXPLORATION_NODE_TYPES.
    node_type: Mapped[str] = mapped_column(String(16))
    #: One line, for the graph label.
    title: Mapped[str] = mapped_column(String(1000))
    #: Markdown. For a `fact` this is at most a short echo -- the body
    #: lives in the source row -- and is usually NULL.
    detail: Mapped[str | None] = mapped_column(Text)
    #: LOGBOOK_OUTCOMES, on `fact` nodes only. The three-state coverage
    #: cell reads it: an `inconclusive` fact is "attempted, not
    #: concluded", not "clean".
    outcome: Mapped[str | None] = mapped_column(String(16))
    #: LOGBOOK_SOURCES, defaulted so the column lands non-null on a fresh
    #: (empty) table without a backfill.
    source: Mapped[str] = mapped_column(
        String(16), default="assistant", server_default="assistant")
    actor: Mapped[str | None] = mapped_column(String(128))
    #: Back-references to the rows this node REFLECTS. Plain ints: see the
    #: class docstring.
    logbook_id: Mapped[int | None] = mapped_column(Integer)
    vuln_id: Mapped[int | None] = mapped_column(Integer)
    task_id: Mapped[int | None] = mapped_column(Integer)


class ExplorationEdge(Base):
    """A typed link between two nodes.

    No `updated_at`: an edge is an immutable fact, and a correction is a
    new edge or a removed one, never an edited one.
    """
    __tablename__ = "exploration_edges"
    __table_args__ = (
        UniqueConstraint("src_id", "dst_id", "edge_type", name="uq_expl_edge"),
        # Both directions are walked by the planner, and both are delete
        # keys (CLAUDE.md: index every FK you delete through).
        Index("ix_expl_edges_src", "src_id"),
        Index("ix_expl_edges_dst", "dst_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Denormalised like finding_sweeps.project_id, for project-scoped
    #: reads and deletes.
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    src_id: Mapped[int] = mapped_column(
        ForeignKey("exploration_nodes.id", ondelete="CASCADE"))
    dst_id: Mapped[int] = mapped_column(
        ForeignKey("exploration_nodes.id", ondelete="CASCADE"))
    #: EXPLORATION_EDGE_TYPES.
    edge_type: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)


class ExplorationAnchor(Base, TimestampMixin):
    """Which asset a node touched. The join the coverage ledger lives on.

    Anchoring is to the TARGET, the stable per-project asset identity
    (`uq_target_project_host`). A `service_id` is carried only when the
    step touched a specific port AND a Service row for it is known.

    `web_addresses` churn hard -- pruned and re-keyed by every import, see
    `WebAddress` -- so a touched URL is kept the way `LogbookEntry` keeps
    one: a plain `web_id` int plus a snapshot of the path. The snapshot is
    NUL-stripped unbounded `Text`, carried for uniqueness and indexing by
    an `endpoint_hash` sibling, never indexed as text (the ~2.7 KB btree
    cap, CLAUDE.md).
    """
    __tablename__ = "exploration_anchors"
    __table_args__ = (
        # One anchor per (node, target, endpoint). endpoint_hash, not
        # endpoint: the btree cap again.
        UniqueConstraint("node_id", "target_id", "endpoint_hash",
                         name="uq_expl_anchor"),
        # The coverage-ledger read key.
        Index("ix_expl_anchor_target", "target_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    node_id: Mapped[int] = mapped_column(
        ForeignKey("exploration_nodes.id", ondelete="CASCADE"), index=True)
    target_id: Mapped[int] = mapped_column(
        ForeignKey("targets.id", ondelete="CASCADE"), index=True)
    #: SET NULL, not CASCADE: a service row pruned by a re-scan must not
    #: erase the record that the step touched that port.
    service_id: Mapped[int | None] = mapped_column(
        ForeignKey("services.id", ondelete="SET NULL"), index=True)
    #: Snapshot of the touched URL/path, NUL-stripped. Never indexed.
    web_id: Mapped[int | None] = mapped_column(Integer)
    endpoint: Mapped[str | None] = mapped_column(Text)
    #: sha256(endpoint), carries uniqueness and the index.
    endpoint_hash: Mapped[str | None] = mapped_column(String(64), index=True)


# ====================================================================
# Interception / approval gate (feat-03)
# ====================================================================
#
# An action the agent is about to take can be held for a human to
# approve, or refused outright, by a rule the operator wrote. The two
# tables below are the rules and the decisions they produced; the
# matcher and the enforcement hook live in app/agent/gate.py, which is
# consulted at the single agent-action chokepoint (app/agent/tools.py's
# `run`). See that module for why framing and gating share that one door.
#
# The decider is recorded on every decision, because "who let this run"
# is the question the gate exists to answer. A `turbo` auto-approval is
# still a decision with a decider (turbo), not an absence of one -- an
# action that ran because nobody was watching is exactly what this must
# not look like.

#: The provenance values a decision can carry. `rule` is an automatic
#: deny by a matched rule; `turbo` is a per-thread auto-approve; `human`
#: is an operator in the panel. `model` and `system` are reserved for
#: later deciders (a model self-approval, a system policy) and are not
#: produced by this first slice -- kept in the set so the column's domain
#: is the whole vocabulary from the start rather than widened later.
#: `turbo`, `auto` and `key` are auto-approval: a chat's switch, a project's
#: standing order, and an API key's switch.
DECIDERS = ("human", "rule", "model", "system", "turbo", "auto", "key")

#: What a rule does when it matches. `require` holds the action for a
#: human (or turbo) to approve; `deny` refuses it, and NOTHING overrides
#: a deny -- not turbo, not a later approval. Two effects, because
#: "auto-approve everything except the things that are never allowed" is
#: the shape an operator actually wants.
RULE_EFFECTS = ("require", "deny")

#: How a rule says what it matches. See app/agent/gate.py for the exact
#: semantics of each, including why an argv-prefix never matches a
#: compound command.
RULE_PATTERN_TYPES = ("string", "regex", "argv_prefix")

#: What a rule limited to one task is: made by approving a call "for this
#: task" (routers/approvals.py), never written by hand.
TASK_RULE_EFFECT, TASK_RULE_PATTERN = "allow", "tool"


class ApprovalRule(Base, TimestampMixin):
    """One rule that gates an agent action.

    A rule matches a tool/action call by one of three means: a literal
    `string` (substring of the rendered call), a `regex`, or an
    `argv_prefix` -- a JSON array of 1-8 tokens that must equal the
    parsed prefix of a single simple command assembled from the call's
    arguments, flags ignored, compound commands never matching. The
    matcher is in app/agent/gate.py and is deliberately a pure function
    so it can be tested without a database.

    `project_id` null means the rule applies to EVERY engagement -- a
    site-wide guardrail ("never let the agent run `rm`"). A project id
    scopes it to one engagement. Both are read at decision time; a
    project's own rules and the site-wide ones are evaluated together.
    """
    __tablename__ = "approval_rules"
    __table_args__ = (
        # The decision-time read: enabled rules for a project plus the
        # site-wide ones. project_id is nullable, so this index carries
        # the NULLs too (btree does), which is the site-wide slice.
        Index("ix_approval_rules_scope", "project_id", "enabled"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Null = site-wide. CASCADE so deleting an engagement takes its own
    #: rules with it; a site-wide rule has no project to cascade from.
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: The one task it is for. It applies while that task is open.
    mission_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_missions.id", ondelete="CASCADE"), index=True)
    #: A human label, shown in the panel and named in the decision's
    #: provenance ("denied by rule: no outbound curl").
    name: Mapped[str] = mapped_column(String(200))
    #: One of RULE_PATTERN_TYPES, or TASK_RULE_PATTERN.
    pattern_type: Mapped[str] = mapped_column(String(16))
    #: The pattern itself. For argv_prefix this is a JSON array string
    #: (e.g. '["nmap"]'); for string/regex it is the literal/expression.
    #: Text, never indexed: a regex or a long literal would blow the
    #: btree key cap, and nothing looks a rule up by its pattern.
    pattern: Mapped[str] = mapped_column(Text)
    #: One of RULE_EFFECTS, or TASK_RULE_EFFECT.
    effect: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="require", default="require")
    #: A disabled rule is kept but ignored -- turning a guardrail off for
    #: an afternoon should not mean losing how it was written.
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default="1", default=True)
    #: Who wrote it. SET NULL: the rule outlives the account. Indexed
    #: like every FK here.
    created_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)


class Approval(Base, TimestampMixin):
    """One decision the gate made (or is waiting to make) about one call.

    A `pending` row is an action the agent tried to take that a `require`
    rule held: it did not run, and it waits for a human in the panel or
    for the thread's turbo switch. `approved`/`denied` is the settled
    decision, stamped with its `decided_by` provenance.

    `subject_key` is a hash of (session, tool, rendered call) so a second
    attempt at the same call in the same thread finds the first decision
    rather than stacking another pending row -- and so an approval granted
    in the panel lets the next identical attempt through. It is the one
    column looked up at decision time, so it carries the index.
    """
    __tablename__ = "approvals"
    __table_args__ = (
        # The panel read ("pending on this project") and the gate's own
        # "has this exact call already been decided in this thread" read.
        Index("ix_approvals_project_status", "project_id", "status"),
        Index("ix_approvals_key_status", "subject_key", "status"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: The thread the call was made in -- the "task" turbo is scoped to.
    #: Null for a surface with no thread (the Slack path has no session).
    #: CASCADE with the thread; the decision has no meaning without it.
    session_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_sessions.id", ondelete="CASCADE"), index=True)
    #: The tool/action that was called.
    tool_name: Mapped[str] = mapped_column(String(128))
    #: The rendered call -- tool name plus its arguments as JSON -- which
    #: is what string/regex rules matched and what the panel shows so a
    #: human can see what they are approving. NUL-free by construction
    #: (JSON), never indexed (it is unbounded).
    subject: Mapped[str] = mapped_column(Text)
    #: The simple command assembled from the call's string arguments, if
    #: one could be built -- what an argv_prefix rule matched. Kept for
    #: the audit trail; null when the call carried no command-shaped args.
    command: Mapped[str | None] = mapped_column(Text)
    #: sha256(session_id | tool_name | subject). The dedupe/lookup key.
    subject_key: Mapped[str] = mapped_column(String(64), index=True)
    #: The proof a `run_poc_script` approval is for (app/pocapproval.py).
    poc_id: Mapped[int | None] = mapped_column(
        ForeignKey("pocs.id", ondelete="CASCADE"), index=True)
    #: The rule that fired, if one did. SET NULL: a deleted rule must not
    #: erase the record of the decision it caused.
    rule_id: Mapped[int | None] = mapped_column(
        ForeignKey("approval_rules.id", ondelete="SET NULL"), index=True)
    #: pending | approved | denied.
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="pending", default="pending")
    #: One of DECIDERS, or null while still pending.
    decided_by: Mapped[str | None] = mapped_column(String(16))
    #: The operator who decided, for a human decision. SET NULL.
    decided_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    decided_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True))
    #: An optional note left with a human decision.
    note: Mapped[str | None] = mapped_column(Text)
    #: When the held call was run, or for an automatic decision, when it was
    #: allowed through. An agentic session runs a call a person approved
    #: itself, once, and this is what stops a restart running it again.
    ran_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: What the call would do, for the person deciding: a delete's preview.
    #: Null where `subject` says it all.
    preview: Mapped[str | None] = mapped_column(Text)
    #: Whose model asked. An approval with no project is theirs to decide, or
    #: a site admin's. SET NULL like every other person here.
    requested_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    #: The role the action itself needs, and so the least its approver holds:
    #: "user", "admin" or "site".
    min_role: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="user", default="user")


class ToolPolicy(Base, TimestampMixin):
    """A site admin's answer to "does this tool wait for a person?".

    One row per tool that was changed. Without one the default in
    `app/tooldefs.py` holds.
    """
    __tablename__ = "tool_policies"

    name: Mapped[str] = mapped_column(String(128), primary_key=True)
    require_approval: Mapped[bool] = mapped_column(Boolean, nullable=False)
    #: False: no agent and no MCP client may call it.
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default="true")
    updated_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)


class ToolCallDay(Base):
    """How often one agent called one tool on one day. See app/toolstats.py."""
    __tablename__ = "tool_call_days"

    day: Mapped[date] = mapped_column(Date, primary_key=True)
    #: Its name in the catalog, whichever surface called it.
    tool: Mapped[str] = mapped_column(String(128), primary_key=True)
    #: assistant | slack | mission | session | mcp
    agent: Mapped[str] = mapped_column(String(16), primary_key=True)
    calls: Mapped[int] = mapped_column(Integer, nullable=False)
    #: Of `calls`, those that answered an error. Not measured for `mcp`.
    failed: Mapped[int] = mapped_column(Integer, nullable=False)


class McpServer(Base, TimestampMixin):
    """Somebody else's MCP server whose tools our agents may be given.

    See app/mcpclient.py for what is and is not trusted about one.
    """
    __tablename__ = "mcp_servers"

    id: Mapped[int] = mapped_column(primary_key=True)
    #: Part of every tool's name, so it never changes.
    slug: Mapped[str] = mapped_column(String(20), unique=True)
    name: Mapped[str] = mapped_column(String(80))
    url: Mapped[str] = mapped_column(String(500))
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false")
    #: Keys of `mcpclient.AGENTS`.
    agents: Mapped[list] = mapped_column(JSON, nullable=False)
    #: The header its key is sent in, and the key: see app/secretcrypto.py.
    header: Mapped[str] = mapped_column(String(64), nullable=False)
    secret: Mapped[str] = mapped_column(Text, nullable=False, default="")
    secret_enc: Mapped[str | None] = mapped_column(Text)
    enc_alg: Mapped[str | None] = mapped_column(String(64))
    enc_key_id: Mapped[str | None] = mapped_column(String(64))
    #: What it offered when a site admin last asked.
    tools: Mapped[list | None] = mapped_column(JSON)
    tools_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: Null once it has worked again.
    last_error: Mapped[str | None] = mapped_column(String(500))
    latency_ms: Mapped[int | None] = mapped_column(Integer)
    created_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)


class ProjectMcpServer(Base):
    """An admin of this project allowed its data to be sent to this server."""
    __tablename__ = "project_mcp_servers"

    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    server_id: Mapped[int] = mapped_column(
        ForeignKey("mcp_servers.id", ondelete="CASCADE"), primary_key=True, index=True)
    allowed_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    allowed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False)


class ToolConfirmation(Base):
    """A delete that was previewed and not yet carried out.

    The caller holds the token; only its hash is here. It is good for one use,
    by one person, on one project, for exactly the rows it was made for, and
    only while they still look as they did (`fingerprint`).
    """
    __tablename__ = "tool_confirmations"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: sha256 of the tool's name and arguments, token left out.
    call_hash: Mapped[str] = mapped_column(String(64))
    fingerprint: Mapped[str] = mapped_column(String(64))
    preview: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ---------------------------------------------------- test accounts
#
# Provisioned accounts live BESIDE the captured credentials, not among
# them. A `Credential` is a fact somebody found -- a password in a config
# file, a token in a bundle -- and the whole captured store is built on
# that reading (see `credsession` for what replaces it here). An account
# is a thing with a lifecycle: it was signed up or signed in, its flow
# may or may not be repeatable, its session expires, and it exists so an
# agent can be given a working sign-in rather than a password. Folding
# that into `credentials` would change the behaviour of a feature that
# already works, which is the one thing this must not do.

ACCOUNT_KINDS = ("signup", "signin")


class TestAccount(Base, TimestampMixin):
    """One provisioned test account on the client's own application.

    **No plaintext values on this row.** The active values a flow needs are in
    `TestAccountSecret`, sealed; this holds the label, the scope, the
    flow and the state. The rule exists because this table is read by
    list endpoints and by the agent's tools, and neither should be one
    forgotten `SELECT *` away from a password.

    `kind` is the one thing a reviewer must be able to see at a glance:

      * `signup`  -- the account was CREATED by the recorded flow. It can
                     run once, ever. Running it again would create a
                     second account, which is an act on the client's
                     application nobody asked for.
      * `signin`  -- the flow signs in to an account that already exists.
                     It may be repeated, which is what makes automatic
                     renewal possible.

    `state` is what the last check found, never what we hoped:
    `authenticated` / `not_authenticated` / `unknown` are `credsession`'s
    three answers, and `unrecorded` is a row whose flow has not been run
    end to end yet. `unknown` is not a session.
    """
    __tablename__ = "test_accounts"
    __table_args__ = (
        Index("ix_test_accounts_project_state", "project_id", "state"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: Free text, for a person: "admin on app.acme.example". Never a
    #: secret, and never used as a key.
    label: Mapped[str] = mapped_column(String(200))
    #: The application this account is for, as an origin
    #: (`https://app.acme.example`). One account belongs to one
    #: application; a cookie for one is meaningless at another, which is
    #: the isolation rule the replay depends on.
    origin: Mapped[str] = mapped_column(String(400), index=True)
    #: signup | signin -- see the class note.
    kind: Mapped[str] = mapped_column(String(16), default="signin", index=True)
    #: The target this account's application is, when the inventory knows
    #: it. Optional: an account can exist for an app the estate has not
    #: scanned yet, and refusing to record one until nmap had run would
    #: make the feature useless exactly when it is wanted.
    target_id: Mapped[int | None] = mapped_column(
        ForeignKey("targets.id", ondelete="SET NULL"), index=True)

    #: The recorded flow, as `credsession.Flow.as_dict()`. Never a value.
    flow: Mapped[str | None] = mapped_column(Text)         # JSON
    signup_flow: Mapped[str | None] = mapped_column(Text)
    #: The latest staged sign-in attempt and its temporary sealed envelope.
    #: `flow` and TestAccountSecret remain the active version until promotion.
    candidate_task_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_tasks.id", ondelete="SET NULL"), index=True)
    candidate_sealed: Mapped[bytes | None] = mapped_column(LargeBinary)
    candidate_nonce: Mapped[str | None] = mapped_column(String(64))
    candidate_key_version: Mapped[int | None] = mapped_column(Integer)
    #: The origins the flow observed, for a cheap allowlist check without
    #: parsing the flow on every navigation.
    origins: Mapped[str | None] = mapped_column(Text)      # JSON list
    #: authenticated | not_authenticated | unknown | unrecorded
    state: Mapped[str] = mapped_column(String(24), default="unrecorded",
                                       index=True)
    #: Why the last check said what it said, in the operator's words.
    state_detail: Mapped[str | None] = mapped_column(String(1000))
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: Which Ghost last ran the flow. Kept because "renewal started
    #: failing on Tuesday and the agent was replaced on Tuesday" is a
    #: diagnosis, and there is no other row that would connect them.
    last_agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL"), index=True)
    #: Set when a signup has been spent, or when an operator withdrew it.
    #: A retired account keeps its history and holds no session.
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: Whether a replay of this account's flow skips TLS verification for
    #: its origin. Default FALSE, which is `verify`: an install that never
    #: touches this verifies certificates. An operator turns it off for one
    #: origin at a time -- a test application with a self-signed certificate
    #: is the case it exists for -- and turning it back on is the same
    #: narrow route in reverse. It travels to the Ghost in the sealed
    #: plan, so a Ghost too old to read the field keeps verifying.
    allow_invalid_tls: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"))


class TestAccountSecret(Base):
    """One value a test account's flow needs, sealed at rest.

    The envelope is `report.blobs`'s construction -- AES-256-GCM under the
    installation's blob key -- and deliberately NOT a key this feature
    invents: an installation that has not set one stores nothing here at
    all (see `app/credseal.py`), because "encrypted" by a key sitting
    beside the ciphertext is a label rather than a protection.

    `nonce` and `key_version` are `blobs.seal`'s return values and are
    what lets a value sealed under an old key still be read after the key
    is rotated in (the version mismatch is reported, not guessed at).
    """
    __tablename__ = "test_account_secrets"
    __table_args__ = (
        UniqueConstraint("account_id", "name",
                         name="uq_test_account_secrets_account_name"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey("test_accounts.id", ondelete="CASCADE"), index=True)
    #: The name the flow refers to it by: `login.username`,
    #: `signup.password`. A dotted path, validated by `credsession.name_ok`.
    name: Mapped[str] = mapped_column(String(120))
    #: supplied | minted -- who produced the value. Minted means the
    #: application accepted a password we generated, which is worth
    #: knowing when a replay of a signup starts failing.
    origin: Mapped[str] = mapped_column(String(16), default="supplied")
    #: The sealed bytes. LargeBinary, not Text: ciphertext contains NUL,
    #: which Postgres rejects in a text column outright.
    sealed: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[str | None] = mapped_column(String(64))
    key_version: Mapped[int | None] = mapped_column(Integer)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC),
        onupdate=lambda: datetime.now(UTC))


class TestSession(Base):
    """A sign-in we hold as cookies; grants are separate, holder-bound rows.

    **Cookies, not a jar and not a header.** Each one keeps the domain,
    path and flags the browser reported it with, because a replay plants
    them with `Network.setCookie` and the browser then applies the site's
    own rules: a cookie set for `.acme.example` and path `/app` goes to
    `/app` and nowhere else. Turning these into one `Cookie:` header and
    sending it on every request -- the tempting shortcut -- sends one
    site's session to every subresource the page loads.

    The material is sealed (see `TestAccountSecret` for why the key is the
    installation's). It never leaves through a list, a tool reply or a
    task's `args`; the holder gets a separate single-use grant.
    """
    __tablename__ = "test_sessions"
    __table_args__ = (
        Index("ix_test_sessions_account_state", "account_id", "state"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    account_id: Mapped[int] = mapped_column(
        ForeignKey("test_accounts.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    #: valid | expired | failed | unknown -- what the check found when
    #: this session was obtained. `valid` is the only one an agent may be
    #: given.
    state: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    #: Which agent obtained it last, for the same diagnosis as
    #: `TestAccount.last_agent_id`.
    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL"), index=True)
    #: The cookies, sealed, as JSON `[{name,value,domain,path,secure,
    #: http_only,same_site,expires}]`. Never rendered.
    sealed: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[str | None] = mapped_column(String(64))
    key_version: Mapped[int | None] = mapped_column(Integer)
    #: The earliest expiry among the cookies, or None for a session cookie
    #: -- which is not the same as "valid forever": it means the site did
    #: not say, and it dies with the browser either way.
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    obtained_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC))


class TestSessionHandle(Base):
    """Who may spend which session, and how long they have.

    A handle is issued to one named holder -- an agent, or an operator --
    for one project, and is refused for anyone else. This is the same
    shape as `ProxyGrant`: possession of the string is not enough, the
    holder has to match, so a handle quoted into the wrong conversation
    is a handle that does nothing.
    """
    __tablename__ = "test_session_handles"

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("test_sessions.id", ondelete="CASCADE"), index=True)
    #: The agent the handle was issued to, or NULL when a person asked.
    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    redeemed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC))


class BrowserJob(Base, TimestampMixin):
    """A recording, in progress or finished, as the Credentials tab shows it.

    Only the recorder needs one: it binds the operator and Ghost for the
    live socket. A replay is an ordinary `AgentTask` and files nothing
    here, because its result belongs on the account.

    `state` is `starting` / `running` / `needs_human` / `done` /
    `failed` / `cancelled`. `needs_human` is the MFA pause and the
    failed-flow pause, and nothing else -- there is no approval queue.

    The relay tracks live interaction in memory. If no relay exists,
    the heartbeat uses `updated_at` to expire an abandoned job row.
    """
    __tablename__ = "browser_jobs"
    __table_args__ = (
        Index("ix_browser_jobs_project_state", "project_id", "state"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    agent_id: Mapped[int | None] = mapped_column(
        ForeignKey("agents.id", ondelete="SET NULL"), index=True)
    requested_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    #: Recording only; replay is an ordinary AgentTask.
    kind: Mapped[str] = mapped_column(String(16), default="record")
    state: Mapped[str] = mapped_column(String(16), default="starting",
                                       index=True)
    #: The origin the browser was pointed at.
    origin: Mapped[str] = mapped_column(String(400))
    #: Why it is paused or stopped, for `needs_human` and `failed`.
    note: Mapped[str | None] = mapped_column(String(1000))
    #: Token that 401s an operator who is not the one driving it. Held
    #: out of every response: the dialog got it when it started the job.
    owner_token_hash: Mapped[str | None] = mapped_column(String(128))
    #: The account this recording became, once saved.
    account_id: Mapped[int | None] = mapped_column(
        ForeignKey("test_accounts.id", ondelete="SET NULL"), index=True)
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: The heartbeat uses this clock if the live relay has gone away.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    #: What the operator said this recording would become when they opened
    #: it: `signup` or `signin` (`routers/accounts.start_recording`). The
    #: save may still choose -- this is what the Ghost and the viewer are
    #: told so the UI can label the session, and what the account lock reads
    #: if the operator never says.
    recording_kind: Mapped[str | None] = mapped_column(String(16))
    #: Skip TLS verification for `origin` in the browser this job opens.
    #: Read once, into the plan the heartbeat sends; see `TestAccount`'s own
    #: column for why it exists and why the default is verify.
    allow_invalid_tls: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"))

    #: The native traffic trace the browser observed: one sealed JSON
    #: document (events + end facts), under the installation's report blob
    #: key with AAD `oddjob-recording-trace:<job id>`. Sealed for the same
    #: reason a fill value is: it holds request bodies, field values and
    #: page text from a client's application, and the account tables are
    #: read by list endpoints and by models.
    trace_sealed: Mapped[bytes | None] = mapped_column(LargeBinary)
    trace_nonce: Mapped[str | None] = mapped_column(String(64))
    trace_key_version: Mapped[int | None] = mapped_column(Integer)
    #: Bounded counts, so a list can say "412 events" without opening the
    #: trace, and so a document that grew past the cap says by how much.
    trace_events: Mapped[int | None] = mapped_column(Integer)
    trace_bytes: Mapped[int | None] = mapped_column(Integer)
    trace_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    #: How many events the Ghost dropped for going over the cap. Non-zero
    #: means the trace is incomplete, and reading it says so.
    trace_dropped: Mapped[int | None] = mapped_column(Integer)
    #: The fresh-browser replay that validates a flow derived from this
    #: trace. Set by `save_test_signin_flow`; NOT by `browser_jobs.account_id`
    #: (which is what the recording became), because a recording can be
    #: re-derived and the validation is about the flow, not the account.
    replay_task_id: Mapped[int | None] = mapped_column(
        ForeignKey("agent_tasks.id", ondelete="SET NULL"), index=True)


class DecepticonLink(Base, TimestampMixin):
    """A project's Decepticon integration. The sync token is stored hashed."""
    __tablename__ = "decepticon_links"

    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    token_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    token_prefix: Mapped[str | None] = mapped_column(String(16))
    last_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DecepticonFile(Base, TimestampMixin):
    """One file of a synced engagement folder, deflated."""
    __tablename__ = "decepticon_files"
    __table_args__ = (UniqueConstraint("project_id", "path_hash",
                                       name="uq_decepticon_file"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    engagement: Mapped[str] = mapped_column(String(120))
    path: Mapped[str] = mapped_column(String(700))
    #: sha256 of engagement and path, which together can pass a btree's limit.
    path_hash: Mapped[str] = mapped_column(String(64))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    note: Mapped[str] = mapped_column(String(200), default="stored")
    content: Mapped[bytes] = mapped_column(LargeBinary)


class SkillEntry(Base, TimestampMixin):
    """A custom skill, or the visibility setting of a shipped one."""

    __tablename__ = "skill_entries"

    slug: Mapped[str] = mapped_column(String(64), primary_key=True)
    #: {path: text} for a custom skill; null when the row only hides a shipped one.
    files: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    for_agent: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())
    for_mcp: Mapped[bool] = mapped_column(Boolean, default=True, server_default=true())


class SkillCall(Base):
    """One time a model asked for a skill."""

    __tablename__ = "skill_calls"

    id: Mapped[int] = mapped_column(primary_key=True)
    slug: Mapped[str] = mapped_column(String(64), index=True)
    via: Mapped[str] = mapped_column(String(8))
    found: Mapped[bool] = mapped_column(Boolean)
    project_id: Mapped[int | None] = mapped_column(
        ForeignKey("projects.id", ondelete="SET NULL"), nullable=True, index=True)
    at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True)


#: What `TrashItem.kind` may be, and the table its record came from.
TRASH_KINDS = {"target": "targets", "finding": "vulns", "report": "reports"}


class TrashItem(Base):
    """One deleted target, finding or report, until it is restored or purged.

    The record itself is not in its own table any more. Its rows are in
    `trash_rows`, where nothing that reads targets, findings or reports can
    find them. Only `app/trash.py` touches either table.
    """
    __tablename__ = "trash_items"
    __table_args__ = (
        UniqueConstraint("kind", "root_id", name="uq_trash_items_kind_root"),
        Index("ix_trash_items_project_deleted", "project_id", "deleted_at"),
        Index("ix_trash_items_state_deleted", "state", "deleted_at"),
        Index("ix_trash_items_parent", "parent_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"))
    #: A key of TRASH_KINDS.
    kind: Mapped[str] = mapped_column(String(16))
    #: The id the record had, and gets back.
    root_id: Mapped[int] = mapped_column(Integer)
    #: Host name or title.
    name: Mapped[str] = mapped_column(Text)
    #: A finding's target, followed when that target is merged into another.
    parent_id: Mapped[int | None] = mapped_column(Integer)
    parent_name: Mapped[str | None] = mapped_column(Text)
    #: trashed, or being worked on: moving | discarding | restoring | purging.
    state: Mapped[str] = mapped_column(
        String(12), default="trashed", server_default="trashed")
    deleted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now())
    deleted_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), index=True)
    deleted_by: Mapped[str | None] = mapped_column(String(128))
    #: person | chat | session | mcp | api_key, and which one.
    via: Mapped[str] = mapped_column(String(16))
    via_detail: Mapped[str | None] = mapped_column(String(200))
    reason: Mapped[str | None] = mapped_column(Text)
    #: The project was closed out: it goes at the next purge.
    closed_out: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false())
    #: For the worker: why it is purged, or who is restoring it.
    note: Mapped[str | None] = mapped_column(String(300))
    #: {table: rows} held, and what a restore could not put back.
    counts: Mapped[dict] = mapped_column(JSONB, default=dict, server_default="{}")
    lost: Mapped[dict] = mapped_column(JSONB, default=dict, server_default="{}")
    size_bytes: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    #: Why the last background attempt at it failed.
    error: Mapped[str | None] = mapped_column(Text)

    @property
    def target_id(self) -> int | None:
        """The host it is about, for a conversation held to one host."""
        return self.root_id if self.kind == "target" else self.parent_id


class TrashRow(Base):
    """One row of a trashed record, as the database wrote it.

    Sealed columns are still sealed, and a secret stored in the clear is in
    the clear here too. Never returned by any route.
    """
    __tablename__ = "trash_rows"
    __table_args__ = (Index("ix_trash_rows_item", "item_id", "tbl", "pk"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    item_id: Mapped[int] = mapped_column(
        ForeignKey("trash_items.id", ondelete="CASCADE"))
    #: Its table, or `~table.column` for a reference from a row that stayed.
    tbl: Mapped[str] = mapped_column(String(80))
    pk: Mapped[int] = mapped_column(BigInteger)
    data: Mapped[dict] = mapped_column(JSON)



# Findings are held until validated. Installed with the models, so there
# is no way to query or insert one without the rule in place.
from . import holding  # noqa: E402

holding.install()
