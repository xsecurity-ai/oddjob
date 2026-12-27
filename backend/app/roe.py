"""The rules of engagement, as config the tool enforces.

A scope list is already enforced config here: `app/scopegate.py`
turns "these hosts and no others" from a sentence in a document into
a gate every packet-sending path goes through. The rest of the same
document was not enforced at all.

An authorisation letter says three things, and Oddjob could only
read one of them:

    hosts        -> app/scope.py, enforced since the beginning
    dates        -> nothing
    techniques   -> nothing

Dates and technique restrictions are now enforced at the same two
points scope is: when a task is queued and when it is handed out.

**Two points, not one.** The same reason scope has two. A task
queued inside the window and dispatched a week later is a task that
runs outside the window, and the queue-time check cannot see that
coming. An engagement that ends with work still queued must stop,
not drain.

# Impact, and why it is per kind

Every task kind is classified by what running it does TO THE TARGET.
Not by how dangerous the tool is in general, and not by what it
finds -- by what it leaves behind.

    read_only        the target is not altered. A SYN sweep, a DNS
                     query, a GET.
    state_changing   something at the far end moves: a form is
                     submitted, a payload is sent, a session is
                     created or destroyed.
    destructive      unbounded, or specifically able to break
                     something.

The ceiling is a project setting and the gate refuses anything above
it. "No intrusive testing" becomes `max_impact = read_only` and the
tool enforces it, including against the operator who forgot.

**The classification is conservative on purpose.** Where a kind is
arguable it is classified upward. A `katana` crawl is
`state_changing` and not `read_only` because a crawler follows links
-- and a link can be `/logout`, `/admin/users/14/delete` or a form
that sends mail. It usually does nothing of the sort. "Usually" is
not the standard a client's authorisation letter is held to.
"""
from __future__ import annotations

from datetime import UTC, datetime

#: What running one task kind does to the target.
#:
#: Every kind in `TASK_KINDS` must appear here -- a kind missing from
#: this table would be a kind the ceiling does not apply to, which is
#: the shape of bug `scopegate.TARGET_KEYS` just had. `missing()`
#: below is asserted by the test suite.
IMPACT: dict[str, str] = {
    # ---- read_only: the target is not altered -------------------
    #: A SYN sweep. The handshake is never completed, so nothing at
    #: the far end accepts a connection.
    "masscan": "read_only",
    #: A CONNECT scan, so it DOES complete the handshake and appears
    #: in the application's logs. Still read-only: being seen is not
    #: being changed, and an entry in an access log is not a state
    #: the client has to undo.
    "portscan": "read_only",
    #: DNS, and nothing but DNS.
    "amass": "read_only",
    "nslookup": "read_only",
    "reverse_ip": "read_only",
    #: Bulk DNS resolution through the dnsx library. DNS queries and
    #: nothing else — the same band as nslookup and amass.
    "dnsx": "read_only",
    #: TLS/SSL posture, probed natively with crypto/tls. read_only, and
    #: the line is worth stating because it looks active: it opens many
    #: TLS handshakes to see which protocols and ciphers a host offers and
    #: reads the certificate it presents, then tears the connection down.
    #: It sends NO application data and NO payload, so nothing at the far
    #: end moves — the same reasoning that makes a CONNECT `portscan`
    #: read_only, and strictly less than `nuclei_tech` (also read_only),
    #: which sends real HTTP requests. "Active-but-safe" in the client's
    #: words maps here: not destructive, and it leaves nothing behind.
    "testssl": "read_only",
    #: One allow-listed, GET-only validator asking a secret's ISSUER
    #: whether the key is live (app/secretvalidate.py). It sends nothing
    #: to the client's estate at all; read_only rather than `internal`
    #: because packets do leave the ghost, and a ceiling below read_only
    #: should stop them. Sending a client's key to a third party is a
    #: separate authorisation -- `validate_secrets`, or a recorded
    #: operator confirmation -- checked by the queue gate and again when
    #: the ghost asks for the value. The exception is automatic
    #: verification (#541, `app/secretautoverify.py`), which by the
    #: owner's decision is not gated on that switch; this ceiling and the
    #: engagement's dates still apply to it.
    "secret_validate": "read_only",
    #: Reading a repository from the server that hosts it. The Ghost has no
    #: push path (ghost/internal/tasks/repo_pull.go).
    "repo_pull": "read_only",
    #: GET and HEAD against paths that may or may not exist. A 404 is
    #: not a change.
    "httpx": "read_only",
    "gobuster": "read_only",
    #: The same request with a different Host header.
    "vhost": "read_only",
    #: Technology fingerprinting. The templates in this profile read
    #: banners and response shapes; they do not send payloads --
    #: which is the entire reason it is a separate kind from
    #: `nuclei`.
    "nuclei_tech": "read_only",
    #: Reads a captured token. Sends nothing at all.
    "jwt": "read_only",

    # ---- state_changing: something at the far end moves ----------
    #: `--script default,safe,vuln`. nmap itself draws this line: the
    #: `safe` category is the one it guarantees will not crash a
    #: service or change its state, and `vuln` is explicitly outside
    #: it. Several of those scripts send the trigger.
    "nmap": "state_changing",
    #: A crawler follows links, and a link can be `/logout`,
    #: `/admin/users/14/delete` or a form that sends mail. It usually
    #: does nothing of the sort; "usually" is not the standard an
    #: authorisation letter is held to.
    "katana": "state_changing",
    #: A headless browser loading the page.
    #:
    #: NOT read-only, and the distinction is the whole point of
    #: classifying by what a technique DOES rather than by what it is
    #: called. Fetching a URL and rendering it are different acts: the
    #: renderer EXECUTES the page's JavaScript. Whatever the author
    #: wrote to run on load, runs -- analytics beacons, a WebSocket,
    #: an XHR that writes a session row, a single-page application
    #: that routes itself somewhere on boot and fetches that too. The
    #: agent asks for one URL; the browser decides what else to ask
    #: for, and it does it in milliseconds with nobody watching.
    #:
    #: `katana` is state-changing because a link can be `/logout`.
    #: This is a strictly larger claim: it does everything a link can
    #: do AND runs the site's own code. Classifying it read-only
    #: because "it is only a screenshot" would let a `read_only`
    #: engagement run a browser over a client's estate, which is the
    #: ceiling failing at precisely the case it was written for.
    "screenshot": "state_changing",
    #: Templates that send payloads. That is what they are for.
    "nuclei": "state_changing",
    #: An operator's edited request, sent verbatim. Classified upward
    #: for the reason the note at the top of this file gives: the
    #: request is whatever somebody typed, and the interesting ones
    #: are POSTs with a payload in them. A tool cannot read the verb
    #: and conclude the target is unchanged -- a GET to `/logout` is
    #: state-changing and looks exactly like a GET. "Usually
    #: read-only" is not the standard an authorisation letter is held
    #: to, and a client who wrote "no intrusive testing" did not mean
    #: "except by hand".
    "replay": "state_changing",
    #: A script of steps in a browser. Without a click it only reads, but it
    #: runs the page's own script, as `screenshot` does.
    "browse": "state_changing",
    #: An operator-driven browser session held against an in-scope host
    #: (feat-11). The interactive, stateful sibling of `replay`: where
    #: replay sends one operator-crafted request, this holds a live,
    #: cookie-bearing browser and RENDERS pages -- so it executes the
    #: page's JavaScript (the `screenshot` reasoning) and a human or the
    #: agent can submit a form through it (the `replay` reasoning). Both of
    #: those are state_changing, and neither is destructive on its own: a
    #: genuinely destructive intent (a DELETE, a bulk action) is a per-
    #: intent act the feat-03 gate stops, not a property of holding the
    #: session. Classified here so that merely REGISTERING a session is
    #: gated by the engagement's technique ceiling, not just its live use.
    "browser": "state_changing",
    #: A proof of concept: one nuclei template, written for one
    #: finding, run at one host to answer "does this still
    #: reproduce".
    #:
    #: `state_changing` and not `read_only`, even though most proofs
    #: only read. The template is written for THIS finding rather
    #: than drawn from a reviewed corpus, so what it sends is not
    #: knowable in advance the way `nuclei_tech`'s fingerprinting
    #: is -- and a client who wrote "no intrusive testing" has not
    #: agreed to a request composed for the occasion.
    #:
    #: Not `destructive`: the runner refuses anything but a template,
    #: never enables nuclei's `code` protocol, and validates before
    #: it sends. A proof that could delete something would have to
    #: get past all three.
    #:
    #: **A proof that AUTHENTICATES is this same band and not a
    #: higher one**, and the line is worth stating because it looks
    #: like it should be worse. Presenting a credential the client
    #: already leaked, to the client's own service, reading the
    #: reply and changing nothing, is a request — it is what every
    #: other check here does, with a header on it. What would move
    #: it is using the credential to act: rotating, writing,
    #: enumerating behind it. The template is refused if it sends
    #: anywhere but the host under test, and refused if it reaches
    #: for a protocol other than http, which is what keeps it a
    #: request. See `pocbuild.check(carries_secret=True)`.
    #:
    #: It is still `state_changing`, so an engagement capped at
    #: `read_only` never runs one — the ceiling is applied at
    #: dispatch, to the task, so it covers a proof however it was
    #: asked for.
    "poc": "state_changing",
    #: Narrower than `nuclei` -- only the CVEs already matched to
    #: something on the host -- but confirming a CVE means sending
    #: the thing that triggers it, which is the same act.
    "nuclei_confirm": "state_changing",
    #: nuclei in DAST / fuzzing mode. This is the most active thing in the
    #: nuclei family: the fuzzing templates mutate request parameters and
    #: send attack payloads -- SQLi, XSS, SSTI, command injection. It is an
    #: injection technique by definition, so it is state_changing and an
    #: engagement capped at read_only never runs one.
    "nuclei_dast": "state_changing",
    #: The Ghost's own checks (ghost/internal/tasks/webcheck.go). None is
    #: meant to change anything, but each sends requests the application
    #: was not built to get, and says so by its class: an unknown parameter
    #: can switch something on, a page opened in a browser runs its own
    #: script, a forged token asks to be let in, and a null session is a
    #: sign-in. GraphQL sends queries only, never a mutation.
    "params": "state_changing",
    "xss": "state_changing",
    "jwt_active": "state_changing",
    "graphql": "state_changing",
    "smb_shares": "state_changing",
    #: A recorded browser flow: a signup CREATES an account on the
    #: application, and a replay SUBMITS a credential -- something at the
    #: far end moves either way. Declared with its sibling in
    #: `app/browserkinds.py`, which the test asserts covers every browser
    #: kind, and which `routers/agents.SCOPED_KINDS` reads off TASK_KINDS.
    "browser_record": "state_changing",
    "browser_replay": "state_changing",

    #: Source code analysis: reads source files, writes nothing to the
    #: target. The repo is cloned locally and analysed in-process; no
    #: network traffic reaches the client's estate (except the initial
    #: git fetch, which is a GET).
    "semgrep": "read_only",
    "trufflehog": "read_only",
    "osv": "read_only",

    # ---- not pointed at the client at all ------------------------
    #: Installs a tool on the ghost's own host. Nothing leaves it.
    "install": "internal",

    # ---- destructive ---------------------------------------------
    #: An operator's command, run as the ghost, inside the client's
    #: estate. There is no way to classify what it will do, and
    #: "unknown" at the top of the range is the only honest place to
    #: put it: a ceiling that does not stop the unbounded thing is
    #: not a ceiling.
    "shell": "destructive",
}

#: Worst first is wrong here -- the order is what "at most" means.
RANK: dict[str, int] = {
    "internal": 0,
    "read_only": 1,
    "state_changing": 2,
    "destructive": 3,
}

#: How each one reads in a sentence.
LABEL: dict[str, str] = {
    "internal": "does not touch the client",
    "read_only": "read-only",
    "state_changing": "state-changing",
    "destructive": "destructive",
}

#: What a project allows when it has not said. Permissive, which is a
#: deliberate choice and not an oversight: this setting arrived after
#: engagements were already running, and a default that silently
#: stopped a live scan would be a worse failure than the one it
#: prevents. A project that wants the ceiling sets it.
DEFAULT_CEILING = "destructive"


def missing(kinds) -> list[str]:
    """Kinds with no classification. -> sorted, for an assertion.

    A kind absent from `IMPACT` is a kind the ceiling cannot apply
    to, and it would be absent silently. The test suite fails the
    build on a non-empty answer, so adding a runner forces a
    decision about what it does to a client.
    """
    return sorted(k for k in kinds if k not in IMPACT)


def impact_of(kind: str) -> str:
    """What this kind does to the target.

    An unknown kind answers `destructive`, not `read_only`. A kind
    nobody classified is a kind nobody thought about, and guessing
    downward turns the oversight into permission.
    """
    return IMPACT.get((kind or "").strip(), "destructive")


# ---------------------------------------------------------- skill tiers
#: A skill's `roe_tier` says how its PROCEDURE -- and the Ghost tasks it
#: would queue -- may be driven, orthogonally to `max_impact` (which bounds
#: the individual task kinds). `recon` may run automatically; `active` is
#: queued only once a human confirms the plan, the way an active probe
#: already is; `operator-go` is never queued by the agent at all -- it is
#: written up for a person to run (the "operator-run write probe" pattern).
#: Scope and `max_impact` still apply ON TOP: a tier can only ever restrict
#: what a task does, never widen it.
SKILL_TIER_GATE = {
    "recon": "auto",            # may be queued without asking
    "active": "confirm",        # queued only after the plan-confirm
    "operator-go": "operator",  # never auto-queued; drafted for a human
}
#: The safest reading of a tier nobody set, or one this tool does not
#: recognise: a person runs it. The same rule `impact_of` follows -- an
#: unclassified thing is the most restrictive, so an omission cannot open
#: the gate.
SKILL_TIER_UNKNOWN = "operator"


def skill_gate(roe_tier: str | None) -> str:
    """How a skill of this tier may be driven: 'auto' | 'confirm' | 'operator'.

    An unset or unrecognised tier answers 'operator' -- a person runs it --
    rather than guessing downward into 'auto'.
    """
    return SKILL_TIER_GATE.get((roe_tier or "").strip(), SKILL_TIER_UNKNOWN)


def may_autoqueue(roe_tier: str | None) -> bool:
    """May the agent queue this skill's Ghost tasks on its own?

    True ONLY for a `recon` skill. `active` waits for the plan-confirm,
    `operator-go` is never queued by the agent, and an unknown tier is
    treated as `operator-go`. This is the rule the campaign orchestrator
    (feat 3.2) must consult before it queues anything a skill names -- the
    gate that keeps an `operator-go` skill from ever auto-running.
    """
    return skill_gate(roe_tier) == "auto"


def impact_refusal(kind: str, ceiling: str | None) -> str | None:
    """-> why the ceiling refuses this kind, or None."""
    ceiling = (ceiling or DEFAULT_CEILING).strip() or DEFAULT_CEILING
    if ceiling not in RANK:
        # A value nothing recognises is not permission. Treated as
        # the strictest setting rather than ignored, so a typo in a
        # project's config cannot open the gate.
        return (f"this project's technique ceiling is set to {ceiling!r}, "
                f"which is not a value this tool knows; nothing will run "
                f"until it is corrected")
    mine = impact_of(kind)
    if RANK[mine] <= RANK[ceiling]:
        return None
    return (f"a {kind} task is {LABEL[mine]}, and this engagement permits "
            f"at most {LABEL[ceiling]} techniques")


def window_refusal(starts_at: datetime | None, ends_at: datetime | None,
                   now: datetime | None = None) -> str | None:
    """-> why the engagement's dates refuse this, or None.

    Both ends are optional and NULL means unbounded, which is what
    every project had before these columns existed.

    The comparison is in UTC because the columns are. An engagement
    window written in a client's local time is a conversion the
    operator makes when they type it, once, rather than something
    this re-derives per task from a timezone nobody recorded.
    """
    now = now or datetime.now(UTC)
    if starts_at is not None:
        s = starts_at if starts_at.tzinfo else starts_at.replace(tzinfo=UTC)
        if now < s:
            return (f"this engagement has not started: authorisation runs "
                    f"from {s:%Y-%m-%d %H:%M} UTC")
    if ends_at is not None:
        e = ends_at if ends_at.tzinfo else ends_at.replace(tzinfo=UTC)
        if now > e:
            return (f"this engagement ended at {e:%Y-%m-%d %H:%M} UTC; "
                    f"authorisation to test has expired")
    return None


def refusal(project, kind: str, now: datetime | None = None) -> str | None:
    """Everything the rules of engagement say about one task. -> why not.

    The dates are checked first. "The engagement is over" is the
    more useful sentence of the two when both apply, and an operator
    who reads only the technique ceiling will go and change it.
    """
    why = window_refusal(getattr(project, "engagement_starts_at", None),
                         getattr(project, "engagement_ends_at", None), now)
    if why:
        return why
    return impact_refusal(kind, getattr(project, "max_impact", None))


def secret_validation_refusal(project) -> str | None:
    """Why this engagement does not permit validating found secrets.

    -> None when it does. Validating sends a credential found on the
    client's estate to the service that issued it -- a request to a
    third party, logged against the credential's owner -- so it is an
    authorisation of its own (`Project.validate_secrets`) rather than
    a technique under `max_impact`, which is about the client's
    systems.

    A missing attribute reads as NOT permitted. A row that cannot say
    whether the engagement allows it has not allowed it.
    """
    if bool(getattr(project, "validate_secrets", False)):
        return None
    return ("this engagement's rules of engagement do not permit "
            "validating discovered secrets against their providers "
            "(Project settings -> Rules of engagement)")
