"""The `/oddjob` slash command -- the operator's console in the channel.

Transport lives in `slack_socket` (it ACKs the envelope and hands the
payload here); every DECISION is in this module, so the whole surface can
be driven in a test with a plain dict and no websocket -- the same split
`slackchat` keeps for the @mention path.

**One command, `/oddjob`, with subcommands.** Replies are EPHEMERAL (only
the caller sees them, `response_type` left at Slack's default) so an
engagement channel does not fill with query output. The exception is
`question`, which is a conversation: it posts the question into the
channel and threads the agent's answer under it, exactly like a mention.

**Authorization is the same two gates the mention path uses**
(`slackchat.authorise`): the CHANNEL decides which engagement is in play,
the caller's linked Oddjob user decides what they may do, and a caller
whose Slack account is not linked is told to link it. On top of that:

    get_target / get_vulns / get_vuln_by_id / get_ghosts (reads)  readonly
    verbosity / pause_operations / resume_operations             user
    get_ghosts autoscale_* (writes)                              admin
    add_user                                                     admin + the
                                                                site write
                                                                switch
    question                                                    any role, and
                                                                the answer
                                                                switch

Nothing here reads a credential value or runs a scanner: the slash
command is a console over what Oddjob already knows plus the few controls
(pause, autoscale, membership) the mention path already exposes as tools.
"""
from __future__ import annotations

import html
import logging
import re

import httpx

from . import redact
from .db import SessionLocal

log = logging.getLogger("oddjob.slackcmd")

#: One place the help text lives, shown for `help`, no subcommand, or an
#: unknown one. Kept terse: it is posted into a chat, not a manual.
HELP = (
    "*`/oddjob` — the engagement console for this channel.*\n"
    "• `question <text>` — ask the agent; answer threads in the channel\n"
    "• `get_target <host>` — what Oddjob knows about one host\n"
    "• `get_vulns <severity>` — findings at a severity "
    "(critical/high/medium/low/info)\n"
    "• `vuln <id>` — one finding, posted to the channel so people can "
    "discuss it in its thread (`get_vuln_by_id` still works)\n"
    "• `vulns <host|ip|target-id>` — every finding on a target, one "
    "thread reply each, worst first\n"
    "• `health [all]` — this instance and this project's Ghosts "
    "(`all`: every project, site admins)\n"
    "• `tasks [queue [kind] | running | failed [hours] | ghost <name>]` — "
    "this project's Ghost tasks\n"
    "• `report` — list report types · `report <type> "
    "[tp|all|severity>=high|<ids>] [title…]` — draft a report into a thread "
    "(`tp`, the default, uses confirmed true positives) · `report file <number>` "
    "— post a report's PDF\n"
    "• `audit ips [since]` · `audit events [since] [action]` · "
    "`audit actor <user> [since]` — who did what, and Ghost IP history "
    "(`since`: `24h`, `7d`, or a date)\n"
    "• `get_ghosts <function>` — `autoscale_detail` · `autoscale enable|disable`"
    " · `autoscale_min <n>` · `autoscale_max <n>` · `get_ips`"
    " (add a cloud name to pick one)\n"
    "• `pause_operations` / `resume_operations` — stop/start this "
    "project's Ghosts taking new work\n"
    "• `verbosity [debug|default|validated_only]` — how much this channel hears\n"
    "• `add_user <@slack|handle> <email> [role]` — grant someone access\n"
    "_Reads need read-only; pause and verbosity need user; autoscale and "
    "add_user need admin._")


# ====================================================================
# Posting back
# ====================================================================
async def _respond(response_url: str, text: str, *, in_channel: bool = False
                   ) -> None:
    """Answer the slash command through its `response_url`.

    Ephemeral by default -- a query result is for the person who asked,
    not the room. Never raises: a console that 500s the websocket worker
    because Slack was briefly unreachable is worse than a dropped reply.
    """
    if not response_url:
        return
    body = {"response_type": "in_channel" if in_channel else "ephemeral",
            "text": text}
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            await client.post(response_url, json=body)
    except Exception as e:                           # noqa: BLE001
        log.warning("slack slash-command response failed: %s", e)


# ====================================================================
# Links back into the UI
# ====================================================================
def _ui_vuln(base: str | None, code: str | None, vuln_id: int) -> str | None:
    from .slack import finding_link
    return finding_link(base, code, vuln_id)


def _ui_target(base: str | None, code: str | None, host: str) -> str | None:
    if not base or not code or not host:
        return None
    return f"{base.rstrip('/')}/projects/{code.upper()}/targets/{host}"


def _ui_ghosts(base: str | None, code: str | None) -> str | None:
    if not base or not code:
        return None
    return f"{base.rstrip('/')}/projects/{code.upper()}/ghosts"


def _need(role: str | None, level: str) -> bool:
    """True when `role` is at least `level` on this project."""
    from .models import ROLE_ORDER
    return ROLE_ORDER.get(role or "", -1) >= ROLE_ORDER.get(level, 99)


# ====================================================================
# Entry point
# ====================================================================
async def on_command(payload: dict, bot_token: str, bot_user_id: str | None,
                     cfg: dict) -> None:
    """One `/oddjob` invocation, start to posted reply.

    `cfg` is read fresh by the socket per invocation, so a toggle in the
    UI takes effect without waiting for the socket to rotate.
    """
    text = (payload.get("text") or "").strip()
    response_url = payload.get("response_url") or ""
    channel_id = payload.get("channel_id") or ""
    channel_name = payload.get("channel_name") or ""
    user_id = payload.get("user_id") or ""

    sub, _, rest = text.partition(" ")
    sub = sub.strip().lower()
    rest = rest.strip()

    if not sub or sub in ("help", "?", "-h", "--help"):
        await _respond(response_url, HELP)
        return

    known = {"question", "get_target", "get_vulns", "get_vuln_by_id",
             "vuln", "vulns",
             "get_ghosts", "pause_operations", "resume_operations",
             "verbosity", "add_user", "health", "tasks", "audit", "report"}
    if sub not in known:
        await _respond(response_url,
                       f"Unknown subcommand `{sub}`.\n\n{HELP}")
        return

    from .slack import workspace_key
    from .slackchat import authorise

    async with SessionLocal() as session:
        authz = await authorise(
            session, cfg, workspace_key=workspace_key(bot_token),
            channel_id=channel_id, channel_name=channel_name,
            slack_user_id=user_id)
        if not authz.ok:
            await _respond(response_url, authz.refusal)
            return

        base = cfg.get("site.base_url")
        try:
            if sub == "question":
                await _cmd_question(session, authz, rest, cfg=cfg,
                                    bot_token=bot_token, bot_user_id=bot_user_id,
                                    channel_id=channel_id, user_id=user_id,
                                    response_url=response_url)
            elif sub == "get_target":
                await _respond(response_url,
                               await _cmd_get_target(session, authz, rest, base))
            elif sub == "get_vulns":
                await _respond(response_url,
                               await _cmd_get_vulns(session, authz, rest, base))
            elif sub in ("vuln", "get_vuln_by_id"):
                await _cmd_vuln_thread(session, authz, rest, base,
                                       bot_token=bot_token, channel_id=channel_id,
                                       user_id=user_id, response_url=response_url)
            elif sub == "vulns":
                await _cmd_vulns_thread(session, authz, rest, base,
                                        bot_token=bot_token, channel_id=channel_id,
                                        user_id=user_id, response_url=response_url)
            elif sub == "get_ghosts":
                await _respond(response_url,
                               await _cmd_get_ghosts(session, authz, rest, cfg,
                                                     base))
            elif sub in ("pause_operations", "resume_operations"):
                await _respond(response_url,
                               await _cmd_pause(session, authz,
                                                resume=(sub == "resume_operations")))
            elif sub == "verbosity":
                await _respond(response_url,
                               await _cmd_verbosity(session, authz, rest, cfg))
            elif sub == "report":
                await _cmd_report(session, authz, rest, base, bot_token=bot_token,
                                  channel_id=channel_id, user_id=user_id,
                                  response_url=response_url)
            elif sub == "audit":
                await _respond(response_url,
                               await _cmd_audit(session, authz, rest,
                                                bot_token=bot_token))
            elif sub == "tasks":
                await _respond(response_url,
                               await _cmd_tasks(session, authz, rest, base))
            elif sub == "health":
                await _respond(response_url,
                               await _cmd_health(session, authz, rest, base))
            elif sub == "add_user":
                await _respond(response_url,
                               await _cmd_add_user(session, authz, rest,
                                                   bot_token=bot_token))
        except Exception:                            # noqa: BLE001
            log.exception("slack /oddjob %s failed", sub)
            await _respond(response_url,
                           ":warning: Something went wrong running that. The "
                           "error is in Oddjob's log.")


# ====================================================================
# question -- reuses the whole mention path
# ====================================================================
async def _cmd_question(session, authz, rest, *, cfg, bot_token, bot_user_id,
                        channel_id, user_id, response_url) -> None:
    """Ask the agent, and thread the answer under the question.

    Delegates to `slackchat.handle`, so the identity, confinement, tool
    set, model and multi-ask guarantee are exactly the mention path's --
    there is no second agent implementation to drift. The answer-questions
    switch is checked here because `handle` does not (the socket checks it
    for mentions before `handle` is ever reached)."""
    q = rest.strip()
    if not q:
        await _respond(response_url, "_Usage:_ `/oddjob question <your "
                                     "question>`")
        return
    if not bool(cfg.get("slack.answer_questions", False)):
        await _respond(response_url, "Answering questions from Slack is "
                                     "switched off for this install "
                                     "(Site Config → Slack).")
        return

    from . import slack
    from .slackchat import Incoming, handle, sanitise_outgoing

    # A visible root for the thread, so the answer has somewhere to hang
    # and the room sees what was asked. Ephemeral would thread under
    # nothing.
    head = await slack.post(bot_token, channel_id,
                            f":question: <@{user_id}> asked: {sanitise_outgoing(q)}")
    thread = head.ts or None
    inc = Incoming(channel=channel_id, ts=head.ts or "",
                   thread_ts=head.ts or "", user=user_id, text=q,
                   history=[{"user": user_id, "text": q}])
    answer = await handle(inc, bot_token, bot_user_id, cfg)
    if answer:
        await slack.post(bot_token, channel_id, sanitise_outgoing(answer),
                         thread_ts=thread)
    # Nothing ephemeral: the thread carries the whole exchange.


# ====================================================================
# get_target
# ====================================================================
async def _cmd_get_target(session, authz, rest, base) -> str:
    from sqlalchemy import func, select

    from .models import Service, Target, Vuln, WebAddress
    from .targetshare import in_project

    host = rest.strip().split()[0] if rest.strip() else ""
    if not host:
        return "_Usage:_ `/oddjob get_target <hostname>`"
    pr = authz.project
    t = (await session.execute(
        select(Target).where(in_project(pr.id), Target.host == host))
    ).scalar_one_or_none()
    if t is None:
        return (f"No target `{host}` in *{pr.code}*. (The host must already "
                f"be in the engagement.)")

    # `Target.addresses` is a selectin relationship, so it is already
    # loaded with the row -- no lazy IO on this async session.
    ips = sorted(t.ip_addresses)
    ports = (await session.execute(
        select(Service.port, Service.protocol, Service.name)
        .where(Service.target_id == t.id)
        .order_by(Service.port))).all()
    nweb = await session.scalar(select(func.count()).select_from(WebAddress)
                                .where(WebAddress.target_id == t.id))
    nvuln = await session.scalar(select(func.count()).select_from(Vuln)
                                 .where(Vuln.target_id == t.id))

    if t.alive is None:
        scanned = "never probed"
    elif t.alive:
        scanned = "alive"
    else:
        scanned = "probed, no response"

    lines = [f"*{host}* · _{t.kind}_ in *{pr.code}*"]
    lines.append(f"*IPs:* {', '.join(f'`{a}`' for a in ips) if ips else '_none resolved_'}")
    lines.append(f"*Scanned:* {scanned}")
    if ports:
        shown = ", ".join(
            f"`{p}/{proto}`" + (f" {name}" if name else "")
            for p, proto, name in ports[:20])
        more = f" (+{len(ports) - 20} more)" if len(ports) > 20 else ""
        lines.append(f"*Open ports:* {shown}{more}")
    else:
        lines.append("*Open ports:* _none recorded_")
    lines.append(f"*Web enum:* {nweb or 0} captured exchange(s)")
    lines.append(f"*Findings:* {nvuln or 0}")
    link = _ui_target(base, pr.code, host)
    if link:
        lines.append(f"<{link}|open {host} in Oddjob>")
    return "\n".join(lines)


# ====================================================================
# get_vulns
# ====================================================================
#: What the words map to. `info` is spelled a couple of ways people reach
#: for; everything else is the stored value.
_SEV_ALIASES = {"crit": "critical", "critical": "critical", "high": "high",
                "med": "medium", "medium": "medium", "low": "low",
                "info": "info", "informational": "info", "none": "info"}


async def _cmd_get_vulns(session, authz, rest, base) -> str:
    from sqlalchemy import select

    from .models import Target, Vuln
    from .targetshare import in_project

    want = rest.strip().split()[0].lower() if rest.strip() else ""
    sev = _SEV_ALIASES.get(want)
    if sev is None:
        return ("_Usage:_ `/oddjob get_vulns <severity>` — one of "
                "critical, high, medium, low, info.")
    pr = authz.project
    rows = (await session.execute(
        select(Vuln.id, Vuln.title, Vuln.severity, Vuln.triage, Target.host)
        .join(Target, Target.id == Vuln.target_id)
        .where(in_project(pr.id), Vuln.severity == sev)
        .order_by(Vuln.id.desc()).limit(60))).all()
    if not rows:
        return f"No *{sev}* findings in *{pr.code}*."

    # triage -> a short TP/FP tag. The three non-default states are the
    # ones worth a word; `needs_investigating` is the quiet default.
    tag = {"true_positive": "TP", "false_positive": "FP",
           "verified_benign": "benign"}
    lines = [f"*{sev.upper()} findings in {pr.code}* "
             f"({len(rows)}{'+' if len(rows) == 60 else ''}):"]
    for vid, title, _sev, triage, host in rows:
        link = _ui_vuln(base, pr.code, vid)
        head = f"<{link}|#{vid}>" if link else f"#{vid}"
        t = tag.get(triage)
        suffix = f" · {t}" if t else ""
        lines.append(f"{head} `{host}` — {title[:90]}{suffix}")
    return "\n".join(lines)


# ====================================================================
# get_vuln_by_id
# ====================================================================
async def _cmd_get_vuln_by_id(session, authz, rest, base) -> str:
    from sqlalchemy import select

    from .models import Poc, Target, Vuln
    from .targetshare import in_project

    raw = rest.strip().split()[0] if rest.strip() else ""
    raw = raw.lstrip("#")
    if not raw.isdigit():
        return "_Usage:_ `/oddjob get_vuln_by_id <id>`"
    vid = int(raw)
    pr = authz.project
    row = (await session.execute(
        select(Vuln, Target.host)
        .join(Target, Target.id == Vuln.target_id)
        .where(in_project(pr.id), Vuln.id == vid))).first()
    if row is None:
        return f"No finding `#{vid}` in *{pr.code}* (or it is not yours to see)."
    v, host = row

    triage_label = {"true_positive": "true positive",
                    "false_positive": "false positive",
                    "verified_benign": "verified benign",
                    "needs_investigating": "needs investigating"}
    where = "/".join(x for x in (str(v.port) if v.port else None,
                                 v.protocol) if x)
    lines = [f"*#{v.id} — {v.title}*",
             f"*Severity:* {v.severity.upper()} · *Host:* `{host}`"
             + (f" · *Port:* `{where}`" if where else ""),
             f"*Status:* {v.status} · *Triage:* "
             f"{triage_label.get(v.triage, v.triage)}"]

    npoc = await session.scalar(
        select(Poc.id).where(Poc.vuln_id == v.id).limit(1))
    if npoc is not None:
        from . import pocwork
        poc = (await session.execute(
            select(Poc).where(Poc.vuln_id == v.id)
            .order_by(Poc.id.desc()).limit(1))).scalar_one()
        lines.append(f"*PoC:* {pocwork.availability(poc)}")
    if v.description:
        d = v.description.strip()
        lines.append(d[:1500] + ("\n…(truncated — see Oddjob)"
                                 if len(d) > 1500 else ""))
    from .slackchat import sanitise_outgoing

    # Posted to the channel: stored finding text must not ping anyone.
    out = sanitise_outgoing("\n".join(lines))
    link = _ui_vuln(base, pr.code, v.id)
    if link:
        out += f"\n<{link}|open #{v.id} in Oddjob>"
    return out


# ====================================================================
# pause_operations / resume_operations
# ====================================================================
async def _cmd_pause(session, authz, *, resume: bool) -> str:
    from datetime import UTC, datetime

    from sqlalchemy import select

    from . import audit
    from .events import broker
    from .models import Agent

    if not _need(authz.role, "user"):
        return "Pausing operations needs the *user* role on this project."
    pr = authz.project
    # This project's live Ghosts only: a running fleet, not the disabled
    # or retired rows. Scoped to the one engagement the channel owns, so a
    # pause in one client's channel never reaches another's Ghosts.
    agents = (await session.execute(
        select(Agent).where(
            Agent.project_id == pr.id, Agent.status != "disabled",
            Agent.retired_at.is_(None)))).scalars().all()
    now = datetime.now(UTC)
    changed = 0
    for a in agents:
        if resume and a.paused_at is not None:
            a.paused_at = None
            changed += 1
        elif not resume and a.paused_at is None:
            a.paused_at = now
            changed += 1
    if changed:
        await audit.record(
            session, "ui", "ghost.pause", user=authz.user,
            project_code=pr.code,
            detail=(f"via slack: {'resumed' if resume else 'paused'} "
                    f"{changed} of {len(agents)} live ghost(s)"))
    await session.commit()
    await broker.publish("agents", action="pause", project=pr.code)
    verb = "resumed" if resume else "paused"
    if not agents:
        return f"*{pr.code}* has no live Ghosts to {verb.rstrip('d')}."
    return (f"{verb.capitalize()} *{changed}* of {len(agents)} live Ghost(s) "
            f"in *{pr.code}*. "
            + ("They will take new work again."
               if resume else "They will finish current tasks but take no new "
                              "work until resumed."))


# ====================================================================
# verbosity
# ====================================================================
async def _cmd_verbosity(session, authz, rest, cfg) -> str:
    from .models import SLACK_VERBOSITY_LEVELS

    pr = authz.project
    want = rest.strip().split()[0].lower() if rest.strip() else ""
    site_default = (cfg.get("slack.verbosity") or "debug")
    if not want:
        cur = pr.slack_verbosity or f"{site_default} (site default)"
        cur = cur.replace("quality", "validated_only")        # retired level
        return (f"*{pr.code}* verbosity: *{cur}*\n"
                f"Set with `/oddjob verbosity <{'|'.join(SLACK_VERBOSITY_LEVELS)}>`"
                f".\n_debug_ = everything · _default_ = findings, new users, "
                f"permission changes · _validated_only_ = only findings a person confirmed as true "
                f"positive. Questions and commands are answered at every level.")
    if not _need(authz.role, "user"):
        return "Changing verbosity needs the *user* role on this project."
    want = "validated_only" if want == "quality" else want   # retired level
    if want not in SLACK_VERBOSITY_LEVELS:
        return (f"`{want}` is not a level. Choose one of "
                f"{', '.join(SLACK_VERBOSITY_LEVELS)}.")
    pr.slack_verbosity = want
    await session.commit()
    return (f"*{pr.code}* verbosity set to *{want}*. "
            f"This channel now hears "
            + {"debug": "everything.",
               "default": "findings, new users and permission changes.",
               "validated_only": "only findings a person confirmed as true "
                                 "positive (once each). Mentions, thread "
                                 "replies and commands still work."}[want])


# ====================================================================
# get_ghosts
# ====================================================================
_PROVIDER_WORDS = {"aws": "aws", "digitalocean": "digitalocean",
                   "do": "digitalocean", "gcp": "gcp", "azure": "azure"}


async def _cmd_get_ghosts(session, authz, rest, cfg, base) -> str:
    fn, _, arg = rest.strip().partition(" ")
    fn = fn.strip().lower()
    # A cloud may be named anywhere after the function: `autoscale on gcp`.
    words = arg.split()
    named = [w for w in words if w.lower() in _PROVIDER_WORDS]
    provider = _PROVIDER_WORDS[named[0].lower()] if named else None
    if len(named) > 1:
        return "_Name one cloud provider at a time._"
    arg = " ".join(w for w in words if w not in named)
    if not fn:
        return ("_Usage:_ `/oddjob get_ghosts <function>` — "
                "`autoscale_detail`, `autoscale enable|disable`, "
                "`autoscale_min <n>`, `autoscale_max <n>`, `get_ips`. "
                "Add `aws`, `digitalocean`, `gcp` or `azure` to pick a cloud.")
    if fn == "get_ips":
        return await _ghosts_get_ips(session, authz)
    if fn == "autoscale_detail":
        return await _ghosts_autoscale_detail(session, authz, base, provider)
    if fn in ("autoscale_min", "autoscale_max"):
        return await _ghosts_autoscale_bound(session, authz, cfg, fn, arg,
                                             provider)
    if fn == "autoscale":
        a = arg.lower()
        if a in ("enable", "enabled", "on"):
            return await _ghosts_autoscale_toggle(session, authz, cfg, True,
                                                  provider)
        if a in ("disable", "disabled", "off"):
            return await _ghosts_autoscale_toggle(session, authz, cfg, False,
                                                  provider)
        return "_Usage:_ `/oddjob get_ghosts autoscale enable|disable`"
    return (f"Unknown ghosts function `{fn}`. Try `autoscale_detail`, "
            f"`autoscale enable|disable`, `autoscale_min <n>`, "
            f"`autoscale_max <n>`, `get_ips`.")


async def _ghosts_get_ips(session, authz) -> str:
    from . import ghostip

    pr = authz.project
    rows = await ghostip.history_for_project(session, pr.id)
    if not rows:
        return f"No recorded Ghost IPs for *{pr.code}* yet."
    out = ["Ghost Name,Ghost IP,IP Allocated,IP Released"]
    for r in rows:
        alloc = r.allocated_at.isoformat() if r.allocated_at else ""
        released = r.released_at.isoformat() if r.released_at else "active"
        # Names/IPs do not contain commas, but be safe about it.
        name = (r.ghost_name or "").replace(",", " ")
        out.append(f"{name},{r.ip or ''},{alloc},{released}")
    body = "\n".join(out)
    if len(body) > 3500:
        body = body[:3500] + "\n… (truncated — export from Oddjob for the rest)"
    return f"*Ghost IPs for {pr.code}* ({len(rows)} row(s)):\n```\n{body}\n```"


async def _ghosts_autoscale_detail(session, authz, base, provider=None) -> str:
    from sqlalchemy import func, select

    from . import cloudaws
    from .models import Agent

    pr = authz.project
    acct = await cloudaws.effective_account(session, pr.id, provider)
    if acct is None:
        return (f"*{pr.code}* has no {provider + ' ' if provider else ''}"
                "cloud account configured.")
    from . import autoscale_policy
    policy, source = await autoscale_policy.resolve(session, pr.id)
    if policy is not None:
        v = await autoscale_policy.view(session, pr)
        lines = [f"*Autoscale for {pr.code}* ({source} policy)",
                 f"*Enabled:* {'yes' if v['enabled'] else 'no'} · *Mode:* {v['mode']}",
                 f"*Min:* {v['min']} · *Max:* "
                 f"{v['max'] if v['max'] is not None else 'account ceilings'}"]
        for c in v["clouds"]:
            if provider and c["provider"] != provider:
                continue
            lines.append(
                f"*{c['name']}:* " + (
                    f"{c['actual']}"
                    + (f" of {c['target']} ({c['share']}%)"
                       if c["target"] is not None else "") + " Ghost(s)"
                    + (f", {c['behind'] or c['blocked']}"
                       if c["behind"] or c["blocked"] else "")
                    if c["enabled"] else c["note"]))
        link = _ui_ghosts(base, pr.code)
        return "\n".join(lines + ([f"<{link}|open Ghosts in Oddjob>"] if link else []))
    live = await session.scalar(
        select(func.count()).select_from(Agent).where(
            Agent.cloud_account_id == acct.id,
            Agent.cloud_state.in_(("provisioning", "running", "cycling"))))
    scope = "site" if acct.project_id is None else "project"
    on = bool(acct.autoscale_enabled)
    mx = acct.autoscale_max if acct.autoscale_max is not None \
        else "account ceiling"
    lines = [f"*Autoscale for {pr.code}* (account scope: _{scope}_)",
             *([] if acct.provider == "aws" else [f"*Provider:* {acct.provider}"]),
             f"*Enabled:* {'yes' if on else 'no'}",
             f"*Min:* {acct.autoscale_min} · *Max:* {mx}",
             f"*Live instances:* {int(live or 0)}",
             f"*Region:* {acct.region} · *Type:* {acct.instance_type}"]
    link = _ui_ghosts(base, pr.code)
    if link:
        lines.append(f"<{link}|open Ghosts in Oddjob>")
    return "\n".join(lines)


async def _ghosts_autoscale_toggle(session, authz, cfg, enabled: bool,
                                   provider: str | None = None) -> str:
    if not _need(authz.role, "admin"):
        return "Changing autoscaling needs the *admin* role on this project."
    own, err = await _apply_autoscale(session, authz, cfg, enabled=enabled,
                                      provider=provider)
    if err:
        return err
    if not enabled and provider is None:
        # "Off" means off: every other provider still scaling this project
        # is turned off too, not only the one edited above.
        from . import autoscale_policy, cloudaws
        policy, _ = await autoscale_policy.resolve(session, authz.project.id)
        for other in ([] if policy is not None else
                      await cloudaws.effective_accounts(session, authz.project.id)):
            if other.provider != own.provider and other.autoscale_enabled:
                _, err = await _apply_autoscale(
                    session, authz, cfg, enabled=False, provider=other.provider)
                if err:
                    return err
    return (f"Autoscaling *{'enabled' if enabled else 'disabled'}* for "
            f"*{authz.project.code}* (min={own.autoscale_min}, "
            f"max={own.autoscale_max if own.autoscale_max is not None else 'account ceiling'})."
            + ("" if own.server_url or not enabled else
               " ⚠️ No server URL is set, so the unattended floor cannot "
               "launch — set one on the Ghosts page."))


async def _ghosts_autoscale_bound(session, authz, cfg, which, arg,
                                  provider: str | None = None) -> str:
    if not _need(authz.role, "admin"):
        return "Changing autoscaling needs the *admin* role on this project."
    if not arg.strip().isdigit():
        return f"_Usage:_ `/oddjob get_ghosts {which} <whole number>`"
    n = int(arg.strip())
    if which == "autoscale_min":
        own, err = await _apply_autoscale(session, authz, cfg, amin=n,
                                          provider=provider)
    else:
        own, err = await _apply_autoscale(session, authz, cfg, amax=n,
                                          provider=provider)
    if err:
        return err
    return (f"*{authz.project.code}* autoscale min={own.autoscale_min}, "
            f"max={own.autoscale_max if own.autoscale_max is not None else 'account ceiling'} "
            f"(enabled: {'yes' if own.autoscale_enabled else 'no'}).")


async def _apply_policy(session, authz, cfg, *, enabled, amin, amax, provider):
    """`_apply_autoscale` for a project with an autoscaling policy: the whole
    fleet's settings, or with `provider` that cloud's part in it."""
    from types import SimpleNamespace

    from . import audit, autoscale, autoscale_policy, cloudaws
    from .events import broker
    pr = authz.project
    if provider and await cloudaws.effective_account(session, pr.id, provider) is None:
        return None, f"*{pr.code}* has no {provider} cloud account configured."
    if amin is not None and not 1 <= amin <= 100:
        return None, "Minimum must be from 1 to 100."
    if amax is not None and not 2 <= amax <= 400:
        return None, "Maximum must be from 2 to 400."
    base = (cfg.get("site.base_url") or "").strip().rstrip("/")
    base = base if base.startswith(("http://", "https://")) else None
    try:
        policy, detail = await autoscale_policy.simple_change(
            session, pr.id, enabled=enabled, amin=amin,
            amax="keep" if amax is None else amax, provider=provider,
            server_url=base)
    except autoscale_policy.PolicyError as e:
        await session.rollback()
        return None, f"Not changed: {e}."
    await audit.record(session, "ui", "cloud.autoscale_policy", user=authz.user,
                       project_code=pr.code, detail=f"via slack: {detail}")
    await session.commit()
    await broker.publish("agents", action="cloud", project=pr.code)
    if policy.enabled:
        autoscale.wake()
    clouds = [c for c in await autoscale_policy.clouds_of(session, pr.id, policy)
              if c.enabled]
    return SimpleNamespace(
        provider=provider, autoscale_enabled=policy.enabled,
        autoscale_min=policy.min_ghosts, autoscale_max=policy.max_ghosts,
        server_url=policy.server_url or (
            all(c.account.server_url for c in clouds) or None)), None


async def _apply_autoscale(session, authz, cfg, *, enabled=None, amin=None,
                           amax=None, provider: str | None = None):
    """Turn autoscaling on/off or set a bound for THIS project. -> (own, err).

    Mirrors `routers/cloud.set_autoscale`: it clones the site account into
    a project override on the first change (one project's autoscaling must
    not change another's), holds the strict min<max rule, pins a server URL
    so the unattended floor can launch, audits with a slack-sourced detail,
    and wakes the cloud loop on a real off->on. The one difference is the
    pinned URL: the router infers it from the HTTP request, which a slash
    command does not have, so it uses the configured `site.base_url`.
    """
    from . import audit, autoscale_policy, cloudaws
    from .events import broker
    from .routers.cloud import _clone_account

    pr = authz.project
    policy, _ = await autoscale_policy.resolve(session, pr.id)
    if policy is not None:
        return await _apply_policy(session, authz, cfg, enabled=enabled,
                                   amin=amin, amax=amax, provider=provider)
    eff = await cloudaws.effective_account(session, pr.id, provider)
    if eff is None:
        return None, (f"*{pr.code}* has no {provider + ' ' if provider else ''}"
                      "cloud account configured.")
    own = await cloudaws.project_account(session, pr.id, eff.provider)
    cloned = own is None
    if own is None:
        own = _clone_account(eff, pr.id)
        session.add(own)

    new_min = own.autoscale_min if amin is None else amin
    new_max = own.autoscale_max if amax is None else amax
    if new_min < 1:
        return None, "Minimum must be at least 1."
    if new_max is not None and new_max <= new_min:
        return None, (f"Maximum ({new_max}) must be greater than minimum "
                      f"({new_min}).")

    was_on = bool(own.autoscale_enabled)
    if enabled is not None:
        own.autoscale_enabled = enabled
    own.autoscale_min = new_min
    own.autoscale_max = new_max

    base = (cfg.get("site.base_url") or "").strip()
    pinned = False
    if own.autoscale_enabled and not own.server_url \
            and base.startswith(("http://", "https://")):
        own.server_url = base.rstrip("/")
        pinned = True

    await audit.record(
        session, "ui", "cloud.autoscale", user=authz.user,
        project_code=pr.code,
        detail=(f"via slack: autoscaling "
                f"{'on' if own.autoscale_enabled else 'off'} "
                f"min={own.autoscale_min} "
                f"max={own.autoscale_max if own.autoscale_max is not None else 'account ceiling'}"
                + (" (created project override from the site account)"
                   if cloned else "")
                + (f" (pinned server_url={own.server_url})" if pinned else "")))
    await session.commit()
    await session.refresh(own)
    await broker.publish("agents", action="cloud", project=pr.code)
    if own.autoscale_enabled and not was_on:
        from . import autoscale
        autoscale.wake()
    return own, None


# ====================================================================
# add_user
# ====================================================================
async def _cmd_add_user(session, authz, rest, *, bot_token) -> str:
    """Grant someone access to this engagement, and link their Slack id.

    Admin-gated and behind the site write switch, exactly like the
    membership tool on the mention path -- the grant itself goes through
    `slackchat.apply_grant`, which audits and announces, so a permission
    change made from chat is as findable as one made in the UI. The role
    defaults to `user`.
    """
    from sqlalchemy import select

    from . import slack
    from .models import ROLES, User, UserSlackIdentity
    from .security import hash_password
    from .slackchat import apply_grant

    if not authz.members:
        return ("Adding users from Slack is switched off for this install "
                "(it needs the site write switch).")
    if not authz.project_admin:
        return "Adding a user needs *admin* on this project."

    parts = rest.split()
    if len(parts) < 2:
        return ("_Usage:_ `/oddjob add_user <@slack|handle> <email> [role]`")
    handle_raw, email = parts[0], parts[1]
    role = parts[2].lower() if len(parts) >= 3 else "user"
    if role not in ROLES:
        return f"`{role}` is not a role. One of {', '.join(ROLES)}."
    if "@" not in email or "." not in email.split("@")[-1]:
        return f"`{email}` does not look like an email address."

    # Strip a Slack mention wrapper (<@U123|name> or <@U123>) down to the id
    # or handle a person typed.
    handle = handle_raw.strip().lstrip("@")
    if handle.startswith("<") and handle.endswith(">"):
        handle = handle[1:-1].split("|")[-1].lstrip("@")

    pr = authz.project
    email = email.strip().lower()

    # Find or create the Oddjob user by email -- the email is the identity
    # that outlives any one engagement, so a second grant re-uses the same
    # account rather than making a duplicate.
    target = (await session.execute(
        select(User).where(User.email == email))).scalar_one_or_none()
    created_user = False
    if target is None:
        # The same username derivation the UI's invite uses, collision
        # resolved the same way, so an account made from chat is
        # indistinguishable from one made on the form.
        import secrets as _secrets

        from .routers.auth import _free_username, username_from_email
        uname = username_from_email(email)
        clash = (await session.execute(
            select(User).where(User.username == uname))).scalar_one_or_none()
        if clash is not None:
            uname = await _free_username(session, uname) or uname
        # No usable password: the account exists so it can be granted and
        # can sign in through SSO / a reset, not so it can be logged into
        # with a secret typed in a chat message.
        target = User(username=uname, email=email,
                      password_hash=hash_password(_secrets.token_urlsafe(24)))
        session.add(target)
        await session.flush()
        created_user = True

    grant = await apply_grant(session, pr, target, role, actor=authz.user,
                              channel=authz.channel,
                              slack_user_id=authz.slack_user_id)

    # Best-effort Slack identity link, so the person can then use the bot
    # themselves. Confirmed here because an admin naming them is the
    # authority the self-serve `/slack/me` flow otherwise supplies; a
    # lookup miss is not fatal to the grant that already happened.
    linked = ""
    try:
        from datetime import UTC, datetime
        uid, _why = await slack.find_user(bot_token, handle, email)
        if uid:
            wk = slack.workspace_key(bot_token)
            exists = (await session.execute(
                select(UserSlackIdentity).where(
                    UserSlackIdentity.user_id == target.id,
                    UserSlackIdentity.workspace_key == wk))
            ).scalar_one_or_none()
            if exists is None:
                session.add(UserSlackIdentity(
                    user_id=target.id, workspace_key=wk, handle=handle,
                    slack_user_id=uid, confirmed_at=datetime.now(UTC)))
                await session.commit()
                linked = " Slack account linked."
            elif exists.slack_user_id == uid:
                linked = " Slack account already linked."
        else:
            linked = " (Could not match a Slack account to link — they can " \
                     "link it themselves later.)"
    except Exception as e:                           # noqa: BLE001
        log.warning("add_user slack link failed: %s", e)

    was = grant.get("was")
    how = "created and granted" if created_user else (
        "re-roled" if was else "granted")
    return (f"*{target.username}* ({email}) {how} *{role}* on "
            f"*{pr.code}*.{linked}")


# ====================================================================
# health -- the instance and this project's Ghosts (#5)
# ====================================================================
#: A heartbeat older than this is flagged on the ghost's row, the same
#: line the fleet page draws between online and offline.
HEALTH_STALE_BEAT_MINUTES = 10
#: Rows listed before "and N more"; Slack messages are not a table.
HEALTH_MAX_ROWS = 25


def _age_text(seconds: float | None) -> str:
    if seconds is None:
        return "never"
    s = int(seconds)
    if s < 90:
        return f"{s}s"
    if s < 90 * 60:
        return f"{s // 60}m"
    if s < 48 * 3600:
        return f"{s // 3600}h"
    return f"{s // 86400}d"


async def _health_instance(session) -> tuple[str, bool]:
    """(version/uptime/database line, database reachable)."""
    import time
    from datetime import UTC, datetime

    from sqlalchemy import select

    from .routers.health import STARTED_AT
    from .version import VERSION

    up = (datetime.now(UTC) - STARTED_AT).total_seconds()
    ok = True
    try:
        t0 = time.perf_counter()
        await session.execute(select(1))
        db = f"ok ({(time.perf_counter() - t0) * 1000:.1f} ms)"
    except Exception as e:                           # noqa: BLE001
        db = f":red_circle: unreachable ({type(e).__name__})"
        ok = False
    return f"*Oddjob* `{VERSION}` · up {_age_text(up)} · database {db}", ok


async def _health_ghost_rows(session, project_id: int):
    """(agent, state, running, queued) for every non-retired ghost."""
    from sqlalchemy import func, select

    from .models import Agent, AgentTask
    from .routers.agents import _stale

    agents = (await session.execute(
        select(Agent).where(Agent.project_id == project_id,
                            Agent.retired_at.is_(None))
        .order_by(Agent.name))).scalars().all()
    counts: dict[tuple[int, str], int] = {
        (aid, st): int(n) for aid, st, n in (await session.execute(
            select(AgentTask.agent_id, AgentTask.status, func.count())
            .where(AgentTask.project_id == project_id,
                   AgentTask.agent_id.is_not(None),
                   AgentTask.status.in_(("queued", "claimed", "running")))
            .group_by(AgentTask.agent_id, AgentTask.status))).all()}
    rows = []
    for a in agents:
        running = counts.get((a.id, "claimed"), 0) + counts.get((a.id, "running"), 0)
        queued = counts.get((a.id, "queued"), 0)
        rows.append((a, _stale(a, running), running, queued))
    return rows


async def _cmd_health(session, authz, rest, base) -> str:
    """`/oddjob health [all]`: is the instance up, and are the ghosts?

    Read-only access to the channel's project is enough for that project.
    `all` lists every project's ghost counts and needs site admin.
    """
    from datetime import UTC, datetime

    from sqlalchemy import func, select

    from .autoscale import _is_stale
    from .models import AgentTask
    from .security import is_site_admin_member

    if not _need(authz.role, "readonly"):
        return "You need at least read-only access to this project."
    arg = rest.strip().lower()
    if arg not in ("", "all"):
        return "_Usage:_ `/oddjob health` or `/oddjob health all` (site admins)."

    line, db_ok = await _health_instance(session)
    if not db_ok:
        # Querying on would raise and lose the diagnosis.
        return f"{line}\nBacklog and Ghost data unavailable."
    lines = [line]
    now = datetime.now(UTC)

    if arg == "all":
        if not await is_site_admin_member(session, authz.user.id):
            return "`health all` is for site admins. Try `/oddjob health`."
        from .models import Project
        backlog = int(await session.scalar(
            select(func.count()).select_from(AgentTask)
            .where(AgentTask.status == "queued")) or 0)
        lines.append(f"*Task backlog (all projects):* {backlog} queued")
        projects = (await session.execute(
            select(Project).order_by(Project.code))).scalars().all()
        for pr in projects:
            rows = await _health_ghost_rows(session, pr.id)
            if not rows:
                lines.append(f"• *{pr.code}*: 0 ghost(s)")
                continue
            by: dict[str, int] = {}
            for _a, st, _r, _q in rows:
                by[st] = by.get(st, 0) + 1
            summary = " · ".join(f"{n} {st}" for st, n in sorted(by.items()))
            lines.append(f"• *{pr.code}*: {len(rows)} ghost(s): {summary}")
        return "\n".join(lines)

    pr = authz.project
    backlog = int(await session.scalar(
        select(func.count()).select_from(AgentTask)
        .where(AgentTask.project_id == pr.id, AgentTask.status == "queued")) or 0)
    lines.append(f"*Task backlog ({pr.code}):* {backlog} queued")
    rows = await _health_ghost_rows(session, pr.id)
    if not rows:
        lines.append(f"*{pr.code}* has no Ghosts enrolled.")
    else:
        by: dict[str, int] = {}
        for _a, st, _r, _q in rows:
            by[st] = by.get(st, 0) + 1
        lines.append(f"*Ghosts ({pr.code}):* " + " · ".join(
            f"{n} {st}" for st, n in sorted(by.items())))
        for a, st, running, queued in rows[:HEALTH_MAX_ROWS]:
            seen = a.last_seen
            if seen is not None and seen.tzinfo is None:
                seen = seen.replace(tzinfo=UTC)
            age = (now - seen).total_seconds() if seen else None
            flags = []
            if _is_stale(a.version):
                flags.append(":warning: stale version")
            if age is not None and age > HEALTH_STALE_BEAT_MINUTES * 60:
                flags.append(f":warning: no heartbeat for {_age_text(age)}")
            row = (f"• `{a.name}` · {st} · {a.version or 'unknown version'} · "
                   f"beat {_age_text(age)} ago · {running} running / {queued} queued · "
                   f"egress IP {a.outbound_ip or 'unknown'}")
            if flags:
                row += " · " + " · ".join(flags)
            lines.append(row)
        if len(rows) > HEALTH_MAX_ROWS:
            lines.append(f"_…and {len(rows) - HEALTH_MAX_ROWS} more._")
    link = _ui_ghosts(base, pr.code)
    if link:
        lines.append(f"<{link}|open Ghosts in Oddjob>")
    return "\n".join(lines)


# ====================================================================
# vuln / vulns -- posted to the channel as a thread (#6)
# ====================================================================
#: Findings posted as thread replies before "more in Oddjob".
VULNS_THREAD_PAGE = 20
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_TRIAGE_RANK = {"true_positive": 0, "needs_investigating": 1,
                "verified_benign": 2, "false_positive": 3}


async def _post_or_reply(bot_token, channel_id, response_url, text, *,
                         thread_ts=None):
    """Post to the channel; if that fails, at least answer the asker."""
    from . import slack
    posted = await slack.post(bot_token, channel_id, text, thread_ts=thread_ts)
    if not posted.ok and thread_ts is None:
        await _respond(response_url, text + "\n_(could not post to the channel: "
                       f"{posted.error})_")
    return posted


#: A `response_url` takes five replies; long text is truncated by Slack.
_REPLY_CHARS = 30_000


async def _respond_batched(response_url: str, lead: str, blocks: list[str],
                           off) -> None:
    """Privately deliver what could not be posted, in as few replies as fit."""
    chunks = [lead]
    for block in blocks:
        if len(chunks[-1]) + len(block) + 2 > _REPLY_CHARS:
            chunks.append(block)
        else:
            chunks[-1] += "\n\n" + block
    for chunk in chunks[:5]:
        if await off():
            return
        await _respond(response_url, chunk)


async def _cmd_vuln_thread(session, authz, rest, base, *, bot_token,
                           channel_id, user_id, response_url) -> None:
    """`/oddjob vuln <id>`: the finding as a channel message, so the room
    can discuss it in its thread (replies there reach the bot)."""
    text = await _cmd_get_vuln_by_id(session, authz, rest, base)
    if not text.startswith("*#"):
        # Usage or not-found: for the asker only, nothing to discuss.
        await _respond(response_url, text)
        return
    await _post_or_reply(bot_token, channel_id, response_url,
                         f"<@{user_id}> looked up:\n{text}")


async def _cmd_vulns_thread(session, authz, rest, base, *, bot_token,
                            channel_id, user_id, response_url) -> None:
    """`/oddjob vulns <host|ip|target-id>`: a parent message with the count,
    then one thread reply per finding, worst severity first, true
    positives before the rest."""
    from sqlalchemy import select

    from . import slack
    from .addresses import normalise_address, targets_sharing
    from .models import Target, Vuln
    from .targetshare import in_project

    key = rest.strip().split()[0] if rest.strip() else ""
    if not key:
        await _respond(response_url, "_Usage:_ `/oddjob vulns <host|ip|target-id>`")
        return
    pr = authz.project
    q = select(Target).where(in_project(pr.id))
    ip = None if key.isdigit() else normalise_address(key)
    q = q.where(Target.id == int(key)) if key.isdigit() else \
        q.where(Target.host == (ip or key.lower()))
    found = {t.id: t for t in (await session.execute(q)).scalars()}
    if ip:
        # A named target keeps its addresses apart from `host`.
        found.update({t.id: t for t in await targets_sharing(session, pr.id, ip)})
    if not found:
        await _respond(response_url,
                       f"No target `{key}` in *{pr.code}* (or it is not yours to see).")
        return
    if len(found) > 1:
        names = [f"• `{t.id}` — `{t.host}`" for t in
                 sorted(found.values(), key=lambda t: t.host)]
        more = [f"_…and {len(names) - 20} more._"] if len(names) > 20 else []
        await _respond(response_url, "\n".join(
            [f"{len(names)} targets answer at `{key}`. Run `/oddjob vulns <target-id>`:",
             *names[:20], *more]))
        return
    target = next(iter(found.values()))
    vulns = (await session.execute(
        select(Vuln.id, Vuln.severity, Vuln.triage)
        .where(Vuln.target_id == target.id))).all()
    if not vulns:
        await _respond(response_url, f"`{target.host}` has no findings in *{pr.code}*.")
        return
    vulns.sort(key=lambda r: (_SEV_RANK.get(r.severity, 9),
                              _TRIAGE_RANK.get(r.triage, 9), r.id))
    summary = f"*{len(vulns)} finding(s) on `{target.host}`* ({pr.code})"
    details = [await _cmd_get_vuln_by_id(session, authz, str(r.id), base)
               for r in vulns[:VULNS_THREAD_PAGE]]
    if len(vulns) > VULNS_THREAD_PAGE:
        link = _ui_target(base, pr.code, target.host)
        details.append(f"_…and {len(vulns) - VULNS_THREAD_PAGE} more_"
                       + (f" — <{link}|open in Oddjob>" if link else "."))
    project_id = pr.id

    async def off() -> bool:                 # asked before every message
        return await slack.stored_off(session, project_id)

    if await off():
        return
    head = await slack.post(
        bot_token, channel_id,
        f"<@{user_id}> asked: {summary}. Details in the thread; reply there "
        "to ask about them.")
    if not head.ok:
        await _respond_batched(
            response_url, f"{summary}\n_(could not post to the channel: {head.error})_",
            details, off)
        return
    for i, text in enumerate(details):
        if await off():
            return
        posted = await slack.post(bot_token, channel_id, text, thread_ts=head.ts)
        if not posted.ok:
            await _respond_batched(
                response_url,
                f"{summary}\n_(could not post to the thread: {posted.error}. These "
                "were not posted there.)_", details[i:], off)
            return


# ====================================================================
# tasks -- the project's ghost task queue (#7)
# ====================================================================
#: Rows listed before "and N more". Slack messages are not a table.
TASKS_MAX_ROWS = 25
_TASKS_USAGE = ("_Usage:_ `/oddjob tasks` · `tasks queue [kind]` · `tasks running` · "
                "`tasks failed [hours]` · `tasks ghost <name>`")


def _task_subject(kind: str, args: str | None) -> str:
    """The target a task was sent at, read from its JSON args."""
    import json

    from . import browserkinds
    try:
        a = json.loads(args or "{}")
    except (TypeError, ValueError):
        return "?"
    if not isinstance(a, dict):
        return "?"
    cut = redact.sensitive(kind, a)
    a = redact.args(browserkinds.task_args(kind, a))  # replay URLs: origin only
    if cut:
        a = redact.origins(a)
    one = next((a[k] for k in ("target", "domain", "url", "dest_url", "host")
                if a.get(k)), None)
    targets = a.get("targets") or a.get("domains") or a.get("urls") \
        or ([one] if one else [])
    if not targets:
        return "-"
    first = str(targets[0])[:80]
    return first + (f" (+{len(targets) - 1})" if len(targets) > 1 else "")


def _task_age(dt, now) -> str:
    from datetime import UTC
    if dt is None:
        return "?"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return _age_text((now - dt).total_seconds())


async def _task_page(session, where, order, *extra):
    """-> (total, first page). Result bodies run to megabytes: never load them."""
    from sqlalchemy import func, select
    from sqlalchemy.orm import load_only

    from .models import AgentTask as T

    total = int(await session.scalar(
        select(func.count()).select_from(T).where(*where)) or 0)
    q = (select(T, *extra).where(*where).order_by(*order).limit(TASKS_MAX_ROWS)
         .options(load_only(T.kind, T.args, T.agent_id, T.priority, T.status,
                            T.created_at, T.claimed_at, T.started_at,
                            T.finished_at, raiseload=True)))
    return total, (await session.execute(q)).all()


def _cap(lines: list[str], rows: int) -> list[str]:
    if rows > TASKS_MAX_ROWS:
        lines.append(f"_…and {rows - TASKS_MAX_ROWS} more; see the Ghosts page._")
    return lines


async def _cmd_tasks(session, authz, rest, base) -> str:
    """`/oddjob tasks …`: read-only views of the channel project's queue."""
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import func, select

    from .models import Agent, AgentTask
    from .tasking import NOT_TESTED
    from .taskqueue import level_name, queue_order

    if not _need(authz.role, "readonly"):
        return "You need at least read-only access to this project."
    pr = authz.project
    now = datetime.now(UTC)
    words = rest.split()
    view = words[0].lower() if words else ""
    names = dict((await session.execute(
        select(Agent.id, Agent.name).where(Agent.project_id == pr.id))).all())

    def row(t) -> str:
        who = names.get(t.agent_id, "pool") if t.agent_id else "pool"
        return f"`#{t.id}` · {t.kind} · {_task_subject(t.kind, t.args)} · {who}"

    if view == "":
        day = now - timedelta(hours=24)
        counts = dict((await session.execute(
            select(AgentTask.status, func.count())
            .where(AgentTask.project_id == pr.id,
                   AgentTask.status.in_(("queued", "claimed", "running")))
            .group_by(AgentTask.status))).all())
        recent = dict((await session.execute(
            select(AgentTask.status, func.count())
            .where(AgentTask.project_id == pr.id, AgentTask.finished_at >= day,
                   AgentTask.status.in_(("done", "failed", "cancelled",
                                         NOT_TESTED)))
            .group_by(AgentTask.status))).all())
        kinds = (await session.execute(
            select(AgentTask.kind, func.count())
            .where(AgentTask.project_id == pr.id, AgentTask.status == "queued")
            .group_by(AgentTask.kind).order_by(func.count().desc()).limit(8))).all()
        oldest = await session.scalar(
            select(func.min(AgentTask.created_at))
            .where(AgentTask.project_id == pr.id, AgentTask.status == "queued"))
        running = counts.get("claimed", 0) + counts.get("running", 0)
        lines = [f"*Tasks for {pr.code}*",
                 f"*Queued:* {counts.get('queued', 0)} · *Running:* {running}",
                 f"*Last 24 h:* {recent.get('done', 0)} done · "
                 f"{recent.get('failed', 0)} failed · {recent.get('cancelled', 0)} cancelled"
                 + (f" · {recent[NOT_TESTED]} not tested" if recent.get(NOT_TESTED)
                    else "")]
        if kinds:
            lines.append("*Queued by kind:* " + " · ".join(f"{k} {n}" for k, n in kinds))
        if oldest is not None:
            lines.append(f"*Oldest queued:* {_task_age(oldest, now)} old")
        link = _ui_ghosts(base, pr.code)
        if link:
            lines.append(f"<{link}|open Ghosts in Oddjob>")
        return "\n".join(lines)

    if view == "queue":
        kind = words[1].lower() if len(words) > 1 else None
        ids = [o[0] for o in await queue_order(session, pr.id)]
        if kind and ids:
            of_kind = set((await session.execute(select(AgentTask.id).where(
                AgentTask.project_id == pr.id, AgentTask.status == "queued",
                AgentTask.kind == kind))).scalars())
            ids = [i for i in ids if i in of_kind]
        if not ids:
            return f"Nothing queued in *{pr.code}*" + (f" of kind `{kind}`." if kind else ".")
        _, page = await _task_page(
            session, [AgentTask.id.in_(ids[:TASKS_MAX_ROWS])], [])
        tasks = {r[0].id: r[0] for r in page}
        lines = [f"*Queued in {pr.code}*" + (f" (`{kind}`)" if kind else "")
                 + f": {len(ids)}, in dispatch order"]
        lines += [f"• {row(t)} · {level_name(t.priority)} · {_task_age(t.created_at, now)} old"
                  for t in (tasks[i] for i in ids[:TASKS_MAX_ROWS] if i in tasks)]
        return "\n".join(_cap(lines, len(ids)))

    if view == "running":
        total, page = await _task_page(
            session, [AgentTask.project_id == pr.id,
                      AgentTask.status.in_(("claimed", "running"))],
            [AgentTask.claimed_at, AgentTask.id])
        if not total:
            return f"Nothing running in *{pr.code}*."
        lines = [f"*Running in {pr.code}:* {total}"]
        lines += [f"• {row(t)} · started {_task_age(t.started_at or t.claimed_at, now)} ago"
                  for (t,) in page]
        return "\n".join(_cap(lines, total))

    if view == "failed":
        hours = 24
        if len(words) > 1:
            if not words[1].isdigit() or not 1 <= int(words[1]) <= 24 * 30:
                return "_Usage:_ `/oddjob tasks failed [hours]` (1–720)."
            hours = int(words[1])
        # Only the end of the error is shown, so only the end is fetched.
        tail = func.right(func.coalesce(
            func.nullif(AgentTask.error, ""), AgentTask.stderr, ""), 2000)
        total, page = await _task_page(
            session, [AgentTask.project_id == pr.id, AgentTask.status == "failed",
                      AgentTask.finished_at >= now - timedelta(hours=hours)],
            [AgentTask.finished_at.desc()], tail)
        if not total:
            return f"No failed tasks in *{pr.code}* in the last {hours} h."
        lines = [f"*Failed in {pr.code}, last {hours} h:* {total}"]
        for t, text in page:
            if redact.sensitive(t.kind, t.args):
                text = f"{redact.MASK} see the task in Oddjob"
            err = text.strip().splitlines()
            last = err[-1][:160] if err else "no error recorded"
            lines.append(f"• {row(t)} · {_task_age(t.finished_at, now)} ago · _{last}_")
        return "\n".join(_cap(lines, total))

    if view == "ghost":
        # Ghost names may hold spaces and need not be unique.
        name = rest.split(maxsplit=1)[1].strip() if len(words) > 1 else ""
        if not name:
            return "_Usage:_ `/oddjob tasks ghost <name>`"
        ids = list((await session.execute(
            select(Agent.id).where(Agent.project_id == pr.id, Agent.name == name)
            .order_by(Agent.id))).scalars())
        if not ids:
            return f"No Ghost `{name}` in *{pr.code}*."
        total, page = await _task_page(
            session, [AgentTask.agent_id.in_(ids),
                      AgentTask.status.in_(("queued", "claimed", "running"))],
            [AgentTask.status.desc(), AgentTask.id])
        shared = (f" ({len(ids)} Ghosts share this name: "
                  f"{', '.join(f'ghost {i}' for i in ids)})") if len(ids) > 1 else ""
        if not total:
            return f"`{name}` has nothing queued or running{shared}."
        lines = [f"*{name}:* {total} queued or running{shared}"]
        lines += [f"• {row(t)} · {t.status}"
                  + (f" · ghost {t.agent_id}" if len(ids) > 1 else "")
                  for (t,) in page]
        return "\n".join(_cap(lines, total))

    return _TASKS_USAGE


# ====================================================================
# audit -- ghost IP history and project audit events (#9)
# ====================================================================
AUDIT_MAX_ROWS = 40
_AUDIT_USAGE = ("_Usage:_ `/oddjob audit ips [since]` · `audit events [since] [action]` · "
                "`audit actor <user> [since]`. `since` is `24h`, `7d`, `30m` or a date "
                "like `2026-12-01`.")


def parse_since(word: str | None, now):
    """`24h` / `7d` / `30m` / an ISO date -> an aware datetime, or None if
    `word` is not a since-expression (so it can be a filter instead)."""
    from datetime import UTC, datetime, timedelta
    if not word:
        return None
    m = re.fullmatch(r"(\d{1,4})([mhd])", word.lower())
    if m:
        n, unit = int(m.group(1)), m.group(2)
        return now - {"m": timedelta(minutes=n), "h": timedelta(hours=n),
                      "d": timedelta(days=n)}[unit]
    try:
        dt = datetime.fromisoformat(word)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _csv_block(header: str, rows: list[str], total: int) -> str:
    body = "\n".join([header, *rows[:AUDIT_MAX_ROWS]])
    more = (f"\n_…{total - AUDIT_MAX_ROWS} more; narrow `since` or export "
            "from Oddjob._") if total > AUDIT_MAX_ROWS else ""
    return f"```\n{body}\n```{more}"


async def _cmd_audit(session, authz, rest, *, bot_token: str = "") -> str:
    """`/oddjob audit …` for the channel's project.

    `ips` needs read-only access. `events` and `actor` reveal who did
    what, so they need project admin. Audit events are kept for the
    audit retention window (`audit.DEFAULT_RETAIN_DAYS` unless configured);
    Ghost IP history is durable.
    """
    import csv
    import io
    from datetime import UTC, datetime

    from sqlalchemy import select

    from . import ghostip
    from .audit import DEFAULT_RETAIN_DAYS
    from .models import AuditEvent

    pr = authz.project
    now = datetime.now(UTC)
    words = rest.split()
    view = words[0].lower() if words else ""

    def csv_row(*values) -> str:
        buf = io.StringIO()
        csv.writer(buf, lineterminator="").writerow(
            str(v if v is not None else "").replace("`", "'") for v in values)
        return buf.getvalue()

    if view == "ips":
        if not _need(authz.role, "readonly"):
            return "You need at least read-only access to this project."
        since = parse_since(words[1], now) if len(words) > 1 else None
        if len(words) > 1 and since is None:
            return _AUDIT_USAGE
        rows = await ghostip.history_for_project(session, pr.id)
        if since is not None:
            rows = [r for r in rows if r.released_at is None
                    or (r.released_at if r.released_at.tzinfo else
                        r.released_at.replace(tzinfo=UTC)) >= since]
        if not rows:
            return f"No Ghost IPs recorded for *{pr.code}*" + (" in that window." if since else ".")
        lines = [csv_row(r.ghost_name, r.ip,
                         r.allocated_at.isoformat() if r.allocated_at else "",
                         r.released_at.isoformat() if r.released_at else "active")
                 for r in rows]
        return (f"*Ghost IPs for {pr.code}* ({len(rows)}):\n"
                + _csv_block("ghost,ip,allocated_at,released_at", lines, len(rows)))

    if view in ("events", "actor"):
        if not authz.project_admin and not _need(authz.role, "admin"):
            return "`audit events` and `audit actor` need project admin."
        rest_words = words[1:]
        actor = None
        if view == "actor":
            if not rest_words:
                return _AUDIT_USAGE
            actor = rest_words.pop(0)
            mention = re.match(r"<@([A-Z0-9]+)[|>]", actor)
            if mention:
                # A display label may hold spaces and spill into later words.
                while ">" not in actor and rest_words:
                    actor = rest_words.pop(0)
                from .slack import workspace_key
                from .slackchat import resolve_actor
                user = await resolve_actor(session, workspace_key(bot_token),
                                           mention[1])
                if user is None:
                    return "That Slack user is not linked to an Oddjob account."
                actor = user.username
            else:
                actor = actor.lstrip("@")
        since = None
        action = None
        for w in rest_words:
            t = parse_since(w, now)
            if t is not None and since is None:
                since = t
            elif action is None and view == "events":
                action = w
            else:
                return _AUDIT_USAGE
        # A code can be reused after a delete, and audit rows outlive their
        # project: nothing older than this one is its history.
        q = (select(AuditEvent).where(AuditEvent.project_code == pr.code,
                                      AuditEvent.at >= pr.created_at)
             .order_by(AuditEvent.at.desc(), AuditEvent.id.desc()))
        if since is not None:
            q = q.where(AuditEvent.at >= since)
        if actor:
            q = q.where(AuditEvent.username == actor)
        if action:
            q = q.where(AuditEvent.action.startswith(action))
        else:
            # Raw HTTP request lines drown the decisions people made.
            q = q.where(AuditEvent.action != "request")
        from sqlalchemy import func
        total = int(await session.scalar(
            select(func.count()).select_from(q.order_by(None).subquery())) or 0)
        events = (await session.execute(q.limit(AUDIT_MAX_ROWS))).scalars().all()
        if not events:
            who = f" by `{actor}`" if actor else ""
            return (f"No audit events{who} for *{pr.code}* in that window. Events are "
                    f"kept {DEFAULT_RETAIN_DAYS} days by default.")
        lines = [csv_row(e.at.isoformat(timespec="seconds"), e.username, e.source,
                         e.action, (e.detail or "")[:120]) for e in events]
        title = f"*Audit for {pr.code}*" + (f" by `{actor}`" if actor else "") + \
            (f", action `{action}*`" if action else "") + f" ({total}, newest first):\n"
        return title + _csv_block("at,user,source,action,detail", lines, total)

    return _AUDIT_USAGE


# ====================================================================
# report -- draft a report from Slack into a thread (#8, slice 1)
# ====================================================================
_REPORT_USAGE = ("_Usage:_ `/oddjob report` lists report types · "
                 "`/oddjob report <type> [tp|all|severity>=high|<id>,<id>…] "
                 "[title…]` drafts one. "
                 "`tp` (default) = findings triaged true positive; `all` = every "
                 "finding not dismissed; `severity>=high` = those of at least that "
                 "severity; or a comma list of finding ids. "
                 "`/oddjob report file <number>` posts a report's PDF.")

_AT_LEAST = re.compile(r"severity>=(critical|high|medium|low|info)")


async def _report_types(session, project_id: int) -> list[tuple[str, str, int]]:
    """(slug, name, latest revision id) usable by this project: its own
    report types and the built-in starters, not archived."""
    from sqlalchemy import func, or_, select

    from .models import ReportPack, ReportPackRevision
    latest = (select(ReportPackRevision.pack_id,
                     func.max(ReportPackRevision.id).label("rid"))
              .group_by(ReportPackRevision.pack_id).subquery())
    rows = (await session.execute(
        select(ReportPack.slug, ReportPack.name, latest.c.rid)
        .join(latest, latest.c.pack_id == ReportPack.id)
        .where(ReportPack.archived_at.is_(None),
               or_(ReportPack.project_id == project_id,
                   (ReportPack.project_id.is_(None)) & ReportPack.builtin.is_(True)))
        .order_by(ReportPack.project_id.is_(None), ReportPack.slug))).all()
    seen, out = set(), []
    for slug, name, rid in rows:
        # A project's own type shadows a starter with the same slug.
        if slug not in seen:
            seen.add(slug)
            out.append((slug, name, rid))
    return out


async def _report_finding_ids(session, project_id: int, pick: str) -> list[int] | str:
    """The findings a `report` draws on, or an error line."""
    from sqlalchemy import select

    from .models import DISMISSED_TRIAGE, SEVERITIES, Target, Vuln
    from .reports.drafting import MAX_FINDINGS
    from .targetshare import in_project
    least = _AT_LEAST.fullmatch(pick)
    if pick in ("tp", "all") or least:
        q = (select(Vuln.id).join(Target, Target.id == Vuln.target_id)
             .where(in_project(project_id)))
        if pick == "tp":
            q = q.where(Vuln.triage == "true_positive")
        else:
            q = q.where(Vuln.triage.is_(None) | Vuln.triage.notin_(DISMISSED_TRIAGE))
        if least:
            q = q.where(Vuln.severity.in_(
                SEVERITIES[:SEVERITIES.index(least[1]) + 1]))
        ids = list((await session.execute(
            q.order_by(Vuln.id).limit(MAX_FINDINGS + 1))).scalars())
        if len(ids) > MAX_FINDINGS:
            return (f"More than {MAX_FINDINGS} findings match `{pick}`; a draft takes at "
                    f"most {MAX_FINDINGS}. Pass the ids to use instead.")
        if not ids:
            return ("No findings are triaged true positive yet." if pick == "tp"
                    else f"No open findings match `{pick}`." if least
                    else "No open findings to draft from.")
        return ids
    try:
        ids = [int(x) for x in pick.split(",")]
    except ValueError:
        return _REPORT_USAGE
    if not ids or len(ids) > MAX_FINDINGS:
        return f"Give between 1 and {MAX_FINDINGS} finding ids."
    return ids


NOT_OURS = ("Reports are only posted in the project's own Slack channel, and this is "
            "not it.")


async def send_report_file(session, project, user_id: int, report_id: int, *,
                           bot_token: str, channel: str, thread: str | None,
                           comment: str) -> str | None:
    """Upload a report's current revision as a PDF. -> why not, or None when sent.

    Checked at the last moment, because drafting took a while: the report is
    this project's, the channel is too, and Slack is on.
    """
    from fastapi import HTTPException

    from . import slack
    from .models import Report, User
    from .routers.reports import export_pdf

    report = await session.get(Report, report_id)
    if report is None or report.project_id != project.id:
        return "that report is not this project's"
    if not await slack.owns_channel(session, project, bot_token, channel):
        return NOT_OURS
    try:
        name, data = await export_pdf(session, await session.get(User, user_id),
                                      report_id, to="to the project's Slack channel")
    except HTTPException as e:
        return (e.detail if isinstance(e.detail, str) else
                str((e.detail or {}).get("error") or "it could not be exported"))
    if await slack.stored_off(session, project.id):
        return slack.DISABLED
    sent = await slack.upload(bot_token, channel, thread, name, data, comment)
    return None if sent.ok else (sent.error or "Slack refused it")


async def _cmd_report_file(session, authz, number: str, *, bot_token, channel_id,
                           user_id, response_url) -> None:
    """`/oddjob report file <number>`: the PDF, for anyone who may read it."""
    from sqlalchemy import select

    from .models import Report
    report = None
    if number.isdigit() and int(number) < 2**31:
        report = (await session.execute(select(Report).where(
            Report.project_id == authz.project.id,
            Report.number == int(number)))).scalar_one_or_none()
    if report is None:
        await _respond(response_url, "Which report? Give its number, as in "
                                     "`/oddjob report file 3`.")
        return
    why = await send_report_file(
        session, authz.project, authz.user.id, report.id, bot_token=bot_token,
        channel=channel_id, thread=None,
        comment=f"<@{user_id}> asked for report #{number}, revision {report.revision}.")
    if why:
        await _respond(response_url, f"The file was not sent: {why}.".replace("..", "."))


def report_summary(detail, base: str | None, code: str) -> str:
    """The thread reply for a finished draft: sections, size and lint."""
    from .slackchat import sanitise_outgoing

    heads = [m.group(1).strip() for m in
             re.finditer(r"^#{1,2}\s+(.+)$", detail.markdown or "", re.M)][:15]
    lines = [f"*Draft ready:* {detail.title} (report #{detail.number or detail.id})"]
    if heads:
        lines.append("*Sections:* " + " · ".join(heads))
    lines.append(f"*Length:* {len(detail.markdown or ''):,} characters · "
                 f"*Lint:* {detail.lint_errors} error(s), {detail.lint_warnings} warning(s)")
    for issue in (detail.lint or {}).get("findings", [])[:5]:
        msg = issue.get("message") if isinstance(issue, dict) else str(issue)
        if msg:
            lines.append(f"• {str(msg)[:200]}")
    out = sanitise_outgoing("\n".join(lines))
    if base:
        out += f"\n<{base.rstrip('/')}/projects/{code.upper()}/reports|open Reports in Oddjob>"
    return out


async def _link_report_thread(session, channel: str, thread: str, report_id: int) -> bool:
    """Remember which report this thread drafted. -> stored? The draft is
    already saved, so a failure here only means replies will not edit it."""
    from .models import SlackReportThread
    try:
        session.add(SlackReportThread(channel=channel, thread_ts=thread,
                                      report_id=report_id))
        await session.commit()
        return True
    except Exception as e:                                # noqa: BLE001
        await session.rollback()
        log.warning("could not link report %s to its slack thread: %s",
                    report_id, type(e).__name__)
        return False


async def _cmd_report(session, authz, rest, base, *, bot_token, channel_id,
                      user_id, response_url) -> None:
    """`/oddjob report …`: list types, or draft one and post it in a thread.

    The draft goes through `reports_draft.create_draft`, the same path as
    the UI and MCP (same scope checks, budget, lint and audit; no
    transaction held across the model call). Slice 1 of #8: the summary
    is posted, not the file.
    """
    from fastapi import HTTPException

    from .routers.reports_draft import DraftReport, create_draft
    from .slackchat import sanitise_outgoing

    pr = authz.project
    words = rest.split()
    types = await _report_types(session, pr.id)
    if not words:
        if not types:
            await _respond(response_url, f"No report types are available to *{pr.code}*.")
            return
        await _respond(response_url, f"*Report types for {pr.code}:*\n" + "\n".join(
            f"• `{slug}` — {name}" for slug, name, _ in types) + "\n" + _REPORT_USAGE)
        return
    if words[0].lower() == "file":
        await _cmd_report_file(session, authz, words[1] if len(words) > 1 else "",
                               bot_token=bot_token, channel_id=channel_id,
                               user_id=user_id, response_url=response_url)
        return
    if not _need(authz.role, "user"):
        await _respond(response_url, "Drafting a report needs the *user* role on this project.")
        return
    from .slack import owns_channel
    if not await owns_channel(session, pr, bot_token, channel_id):
        await _respond(response_url, NOT_OURS)
        return
    slug = words[0].lower()
    match = next((t for t in types if t[0] == slug), None)
    if match is None:
        await _respond(response_url, f"No report type `{slug}`. Run `/oddjob report` "
                                     "for the list.")
        return
    # Slack sends `>` as `&gt;`.
    pick = html.unescape(words[1]).lower() if len(words) > 1 else "tp"
    title_words = words[2:]
    # Anything starting with a digit is an id list (and is validated as
    # one); otherwise the second word already belongs to the title.
    if (pick not in ("tp", "all") and not pick[:1].isdigit()
            and not pick.startswith("severity>")):
        pick, title_words = "tp", words[1:]
    ids = await _report_finding_ids(session, pr.id, pick)
    if isinstance(ids, str):
        await _respond(response_url, ids)
        return
    title = " ".join(title_words)[:200] or f"{match[1]} — {pr.code}"
    asker = authz.user.id
    parent = await _post_or_reply(
        bot_token, channel_id, response_url,
        f"<@{user_id}> is drafting a *{sanitise_outgoing(match[1])}* report "
        f"from {len(ids)} finding(s)… the result will be in this thread.")
    thread = parent.ts if parent.ok else None
    project_id = pr.id
    drafted = None
    try:
        detail = await create_draft(
            DraftReport(pack_revision_id=match[2], title=title, finding_ids=ids),
            pr.id, asker, session)
        text = report_summary(detail, base, pr.code)
        if thread and await _link_report_thread(session, channel_id, thread, detail.id):
            text += ("\n_Reply in this thread with what to change "
                     "(e.g. \"make the summary shorter\") and I will save a new revision._")
            drafted = detail.id
    except HTTPException as e:
        text = sanitise_outgoing(f"Could not draft the report: {e.detail}")
    except Exception as e:                                # noqa: BLE001
        log.exception("slack report draft failed")
        text = f"Could not draft the report ({type(e).__name__})."
    from .slack import stored_off
    if await stored_off(session, project_id):    # switched off while drafting
        return
    if thread:
        if drafted is not None:
            # The summary goes with the file; without one it is a plain reply.
            why = await send_report_file(
                session, pr, asker, drafted, bot_token=bot_token, channel=channel_id,
                thread=thread, comment=text)
            if why is None:
                return
            text += no_file(why)
            if await stored_off(session, project_id):
                return
        posted = await _post_or_reply(bot_token, channel_id, response_url, text,
                                      thread_ts=thread)
        if not posted.ok:
            await _respond(response_url,
                           f"{text}\n_(could not post to the thread: {posted.error})_")
    else:
        await _respond(response_url, text)


def no_file(why: str) -> str:
    return f"\n_No file attached: {why.rstrip('.')}._"


async def report_thread_reply(session, authz, report_id: int, text: str,
                              base: str | None) -> str:
    """A reply in a report's draft thread: an edit request -> a new revision."""
    from fastapi import HTTPException

    from .routers.reports import request_review
    from .routers.reports_draft import revise_report

    request = re.sub(r"<@[A-Z0-9]+>", "", text or "").strip()
    if not request or request.lower() in ("help", "?"):
        return ("Reply with what to change in this draft (for example \"tighten the "
                "summary\" or \"put the high-severity items first\"); each reply "
                "saves a new revision. Reply `file` for the PDF, or `final` to "
                "ask for review.")
    if not _need(authz.role, "user"):
        return "Editing a report needs the *user* role on this project."
    try:
        if request.lower().strip(" .!`*_") == "final":
            from .models import User

            user = await session.get(User, authz.user.id)
            out = await request_review(session, user, report_id)
            if out.review_state == "approved":
                return f"Revision {out.revision} is already approved."
            return (f"Revision {out.revision} is marked for review. "
                    "A reviewer approves it in Oddjob.")
        detail = await revise_report(report_id, request, authz.user.id, session)
    except HTTPException as e:
        detail_text = e.detail if isinstance(e.detail, str) else (
            e.detail.get("error") if isinstance(e.detail, dict) else str(e.detail))
        return f"Could not revise the report: {detail_text}"
    lines = [f"*Revision {detail.revision} saved* — {request[:150]}",
             f"*Length:* {len(detail.markdown or ''):,} characters · *Lint:* "
             f"{detail.lint_errors} error(s), {detail.lint_warnings} warning(s)"]
    if base:
        lines.append(f"<{base.rstrip('/')}/projects/{authz.project.code.upper()}/reports"
                     "|open Reports in Oddjob>")
    return "\n".join(lines)
