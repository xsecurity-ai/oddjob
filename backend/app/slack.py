"""Posting engagement events to Slack.

The configuration for this already existed — a bot token, a channel
prefix, a per-project override — but nothing ever sent a message. This
is the part that does.

**What gets posted is deliberately narrow.** An engagement channel that
carries every event becomes a channel nobody reads, and the one message
that mattered scrolls past. Four kinds of thing go to Slack:

  findings      `HIGH on web01.acme.example: SQL injection`, with the
                port, protocol and detail in the thread rather than the
                channel — the one-liner is what gets scanned, the
                thread is what gets read.
  engagement    started, stopped, imports beginning and ending, reports
                requested and delivered.
  membership    somebody added to the engagement, removed from it, or
                given a different role. Posted ONE PER EVENT, the
                moment it happens.
  targets       `3 new targets added and 1 targets modified`, posted on
                a five-minute timer and never per target. See `Digest`.

Everything else — a service discovered, a port closing, a target marked
alive — stays in the timeline, which is where that level of detail
belongs.

**Why those last two are treated so differently.** It looks inconsistent
and it is not. Targets arrive in HUNDREDS: one Nessus file, one Kitchen
Sink lookup walking an estate back to its registrable domains, one
auto-resolution pass, and the channel has a thousand messages in it and
is dead — which costs you the FINDINGS posts too, because nobody is
reading any more. So targets are counted and summarised. Membership
changes are the opposite in every respect: rare, always a deliberate
human act, and each one is an access-control fact. Somebody being added
to an engagement, or promoted to admin on it, is precisely the event a
security team wants on a screen rather than only in a table. A missed
target count is an inconvenience; a missed promotion is an audit gap.

**Failure is never fatal.** A finding that exists in the database but
did not reach Slack is a notification problem; refusing to record the
finding because Slack is down would be a data problem. Every call here
swallows its errors and reports them through the return value.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from . import holding, timeline
from .models import Vuln
from .targetshare import in_project

log = logging.getLogger("oddjob.slack")

#: Overridable so a test can point the whole app at a fake Slack. The
#: alternative is asserting on the strings this module formats, which
#: passes just as happily when nothing ever calls it.
API = os.environ.get("ODDJOB_SLACK_API") or "https://slack.com/api"
TIMEOUT = 15.0


# ------------------------------------------------------- channel names
#: Slack accepts lowercase letters, digits, hyphen and underscore, up to
#: 80 characters. Anything else is rejected at creation time, so the
#: name is cleaned here rather than discovered to be invalid later.
#: `frontend/src/components/NewProjectDialog.tsx` mirrors this so the
#: preview shown while typing is the name that will actually be used.
_CHANNEL_OK = re.compile(r"[^a-z0-9_-]+")


def normalise_channel(raw: str | None) -> str | None:
    """A Slack-legal channel name, or None for empty input."""
    if raw is None:
        return None
    v = raw.strip().lstrip("#").lower()
    v = _CHANNEL_OK.sub("-", v)
    v = re.sub(r"-{2,}", "-", v).strip("-")
    return v[:80] or None


def channel_for(code: str, prefix: str, explicit: str | None = None) -> str | None:
    """The channel a project should use.

    An explicit name wins; otherwise the site prefix plus the project
    code. Normalised either way, because a name the user typed and one
    we derived are equally capable of being illegal.
    """
    if explicit and explicit.strip():
        return normalise_channel(explicit)
    return normalise_channel(f"{prefix}{code}")



@dataclass
class Posted:
    """What happened. `ts` is Slack's message id, needed for threading."""
    ok: bool
    ts: str | None = None
    channel: str | None = None
    error: str | None = None
    #: `ensure_channel` only. True when THIS call made the channel, as
    #: opposed to finding one that was already there. Both are `ok` --
    #: the channel existing is the outcome either way -- but only one of
    #: them is a new room with nobody in it, and a welcome posted into a
    #: channel with months of history reads as a bot that lost its place.
    created: bool = False


#: The error every Slack call returns while Slack is switched off.
DISABLED = "slack_disabled"


async def enabled(session=None) -> bool:
    """Is Slack switched on for this install (setting `slack.enabled`)?

    Read from the database on every call rather than cached: Slack calls
    are rare, and a switch that takes a minute to bite is one an
    operator turns off during an incident and then watches post anyway.
    """
    from .routers.settings import load_all
    if session is not None:
        return bool((await load_all(session)).get("slack.enabled", True))
    from .db import SessionLocal
    async with SessionLocal() as s:
        return bool((await load_all(s)).get("slack.enabled", True))


async def _call(token: str, method: str, payload: dict, *, form: bool = False) -> dict:
    # The one chokepoint every Slack API request goes through -- site
    # bot and engagement tokens alike -- so the off switch is enforced
    # here and cannot be missed by a caller that forgot to ask.
    if not await enabled():
        return {"ok": False, "error": DISABLED}
    async with httpx.AsyncClient(timeout=TIMEOUT) as c:
        r = await c.post(f"{API}/{method}",
                         headers={"Authorization": f"Bearer {token}"} | (
                             {} if form else
                             {"Content-Type": "application/json; charset=utf-8"}),
                         **({"data": payload} if form else {"json": payload}))
        # Slack answers 200 with {"ok": false, "error": "..."} for most
        # failures, so the status code alone proves nothing.
        try:
            return r.json()
        except ValueError:
            return {"ok": False, "error": f"non-JSON reply ({r.status_code})"}


async def call(token: str, method: str, payload: dict) -> dict:
    """One Slack API call, as a dict. Never raises.

    The inbound half (`slackchat.py`) needs `auth.test`,
    `conversations.info` and `conversations.replies`, none of which has
    a wrapper here and none of which deserves one — they are reads with
    no formatting to do. This is `_call` with its exceptions turned into
    the same `{"ok": false, "error": …}` shape Slack itself returns for
    a refusal, so one branch handles both.
    """
    try:
        return await _call(token, method, payload)
    except Exception as e:                       # noqa: BLE001
        return {"ok": False, "error": f"{type(e).__name__}: {e}"[:300]}


async def post(token: str | None, channel: str | None, text: str,
               thread_ts: str | None = None,
               blocks: list[dict[str, Any]] | None = None) -> Posted:
    """Send one message. Never raises."""
    if not token or not channel:
        # Not recorded: nothing was attempted, and writing a failure
        # here would make an unconfigured install look broken rather
        # than unconfigured.
        return Posted(ok=False, error="slack is not configured")
    # Slack fetches a link to show a preview of it. What is posted can hold
    # text a target or a model wrote, and a fetched URL can carry data out.
    payload: dict[str, Any] = {"channel": channel, "text": text,
                               "unfurl_links": False, "unfurl_media": False}
    if thread_ts:
        payload["thread_ts"] = thread_ts
    if blocks:
        payload["blocks"] = blocks
    # Recorded here rather than at the call sites. There are ten of
    # them, and the one that gets forgotten is the one whose silence
    # nobody notices.
    from . import servicehealth
    where = f"#{channel}" if not str(channel).startswith("#") else str(channel)
    try:
        d = await _call(token, "chat.postMessage", payload)
    except Exception as e:                       # noqa: BLE001
        log.warning("slack post failed: %s", e)
        err = f"{type(e).__name__}: {e}"[:300]
        await servicehealth.note("slack", False, f"post to {where}", err)
        return Posted(ok=False, error=err)
    if not d.get("ok"):
        err = str(d.get("error"))[:300]
        await servicehealth.note("slack", False, f"post to {where}", err)
        return Posted(ok=False, error=err)
    # The text itself is never recorded: a finding's title can name a
    # client's host, and every site admin can read the health page.
    await servicehealth.note("slack", True, f"post to {where}")
    return Posted(ok=True, ts=d.get("ts"), channel=d.get("channel"))


#: What a workspace admin has to do before a file can be sent.
NEEDS_FILES = ("the Slack app may not send files yet: a workspace admin adds the "
               "`files:write` bot scope to it and reinstalls it")


async def owns_channel(session, project, token: str, channel: str) -> bool:
    """Is this channel, in this token's workspace, where the project's own
    messages go? Read as stored now, so a switch thrown or a channel changed
    while a report was being written counts."""
    from .slackchat import channel_name, project_for_channel
    if token not in {t for t, _ in await destinations_now(session, project)}:
        return False
    # Asked of Slack: a private channel's name is not in a slash command.
    found, _why = await project_for_channel(session, channel,
                                            await channel_name(token, channel))
    return found is not None and found.id == project.id


def _upload_host_ok(url: str) -> bool:
    """Slack says where to send the bytes; only Slack's own host is believed."""
    from urllib.parse import urlsplit
    u, api = urlsplit(url), urlsplit(API)
    if u.scheme == api.scheme and u.netloc == api.netloc:
        return True
    host = (u.hostname or "").lower()
    return u.scheme == "https" and u.port in (None, 443) and (
        host == "slack.com" or host.endswith(".slack.com"))


async def upload(token: str, channel: str, thread_ts: str | None, filename: str,
                 data: bytes, comment: str = "") -> Posted:
    """Send one file into a thread. Never raises, and never logs its name.

    The caller has checked the channel with `owns_channel`. Three requests: ask
    for an address, send the bytes there, then share the file. Nothing is
    visible in Slack until the last one.
    """
    if not token or not channel:
        return Posted(ok=False, error="slack is not configured")

    def refused(answer: dict) -> Posted:
        error = str(answer.get("error"))[:300]
        return Posted(ok=False, error=NEEDS_FILES if error == "missing_scope" else error)

    try:
        # This method reads a form, not JSON.
        where = await _call(token, "files.getUploadURLExternal",
                            {"filename": filename, "length": str(len(data))}, form=True)
        if not where.get("ok"):
            return refused(where)
        url = str(where.get("upload_url") or "")
        if not _upload_host_ok(url):
            return Posted(ok=False, error="Slack gave an upload address that is not Slack's")
        # Asked again: the switch may have been thrown since the first request.
        if not await enabled():
            return Posted(ok=False, error=DISABLED)
        async with httpx.AsyncClient(timeout=60) as c:
            sent = await c.post(url, content=data,
                                headers={"Content-Type": "application/octet-stream"})
        if sent.status_code != 200:
            return Posted(ok=False, error=f"the upload was refused ({sent.status_code})")
        payload: dict[str, Any] = {
            "files": [{"id": where.get("file_id"), "title": filename}],
            "channel_id": channel}
        if thread_ts:
            payload["thread_ts"] = thread_ts
        if comment:
            payload["initial_comment"] = comment
        done = await _call(token, "files.completeUploadExternal", payload)
        if not done.get("ok"):
            return refused(done)
    except Exception as e:                       # noqa: BLE001
        # Its type only: the text can carry the upload address.
        log.warning("slack upload failed: %s", type(e).__name__)
        return Posted(ok=False, error=type(e).__name__)
    return Posted(ok=True, channel=channel)


#: One page is 1000 channels and a busy workspace has more. Bounded so
#: a paging bug cannot turn a status check into an unbounded crawl of
#: someone's workspace; 20 pages is 20,000 channels.
_LIST_PAGES = 20


async def list_channels(token: str) -> tuple[dict[str, str] | None, str]:
    """Every channel the token can see, as {name: id}. -> (map, error).

    `None` for the map means the question could not be put — a bad
    token, a rate limit, Slack being down. That is categorically
    different from an empty map, which means the workspace answered and
    has no channels we can see, and callers must not collapse the two:
    one says a channel is absent, the other says we do not know.

    Private channels are only listed where the bot is a member, so a
    name missing from this map is "not visible to this bot" rather than
    "does not exist in the workspace". For the purpose it is put to —
    will a post to this name arrive — those amount to the same thing.
    """
    out: dict[str, str] = {}
    try:
        cursor = ""
        for _ in range(_LIST_PAGES):
            args: dict[str, Any] = {
                "types": "public_channel,private_channel",
                "limit": 1000, "exclude_archived": True}
            if cursor:
                args["cursor"] = cursor
            d = await _call(token, "conversations.list", args)
            if not d.get("ok"):
                return None, str(d.get("error") or "slack refused the listing")[:300]
            for ch in d.get("channels") or []:
                if ch.get("name"):
                    out[str(ch["name"])] = str(ch.get("id") or "")
            cursor = ((d.get("response_metadata") or {}).get("next_cursor") or "")
            if not cursor:
                break
        return out, ""
    except Exception as e:                       # noqa: BLE001
        return None, f"{type(e).__name__}: {e}"[:300]


async def ensure_channel(token: str, name: str, private: bool) -> Posted:
    """Create the channel if it is not there, and return its id.

    `name_taken` is a success: the channel existing is the outcome we
    wanted, and the id comes back from a lookup.
    """
    try:
        d = await _call(token, "conversations.create",
                        {"name": name, "is_private": bool(private)})
        if d.get("ok"):
            return Posted(ok=True, created=True,
                          channel=(d.get("channel") or {}).get("id"))
        if d.get("error") != "name_taken":
            return Posted(ok=False, error=str(d.get("error"))[:300])
        # Already exists: find it. Paginated, because the name we want
        # is as likely to be on page two as page one and reporting
        # "could not be found" for a channel that is plainly there is
        # the kind of answer that gets the tool distrusted.
        found, err = await list_channels(token)
        if found is None:
            return Posted(ok=False, error=err)
        if name in found:
            return Posted(ok=True, channel=found[name])
        return Posted(ok=False, error="channel exists but could not be found")
    except Exception as e:                       # noqa: BLE001
        return Posted(ok=False, error=f"{type(e).__name__}: {e}"[:300])


# ----------------------------------------------------------- messages
#: Rendered with Slack's own severity coloring convention. Kept as
#: emoji rather than attachment colors because a one-line message in a
#: busy channel is scanned, not read, and the shape of the line is what
#: carries the severity.
SEVERITY_MARK = {
    "critical": ":rotating_light:",
    "high": ":red_circle:",
    "medium": ":large_orange_circle:",
    "low": ":large_blue_circle:",
    "info": ":white_circle:",
}


async def find_user(token: str, handle: str,
                    email: str | None = None) -> tuple[str | None, str]:
    """Resolve a Slack handle to a user id. -> (id, detail).

    Email first when we have one: `users.lookupByEmail` is an exact
    match and cheap. A handle has to be matched against the member
    list, because Slack has no lookup-by-handle, and the thing people
    type is sometimes the display name and sometimes the username.

    Returns a reason rather than raising. Not finding someone is an
    ordinary outcome -- they may simply not be in the workspace yet --
    and it is the operator's problem to see, not an exception.
    """
    want = (handle or "").strip().lstrip("@").lower()
    if email:
        try:
            d = await _call(token, "users.lookupByEmail", {"email": email})
            if d.get("ok") and d.get("user", {}).get("id"):
                return d["user"]["id"], f"matched on email {email}"
        except Exception as e:                   # noqa: BLE001
            log.warning("slack lookupByEmail failed: %s", e)
    if not want:
        return None, "no handle given"

    cursor, scanned = "", 0
    while True:
        payload = {"limit": 200}
        if cursor:
            payload["cursor"] = cursor
        try:
            d = await _call(token, "users.list", payload)
        except Exception as e:                   # noqa: BLE001
            return None, f"could not read the member list: {e}"
        if not d.get("ok"):
            return None, f"could not read the member list: {d.get('error')}"
        for m in d.get("members", []):
            if m.get("deleted") or m.get("is_bot"):
                continue
            prof = m.get("profile") or {}
            names = {str(m.get("name") or "").lower(),
                     str(prof.get("display_name") or "").lower(),
                     str(prof.get("display_name_normalized") or "").lower(),
                     str(prof.get("real_name") or "").lower()}
            if want in {n for n in names if n}:
                return m.get("id"), f"matched @{want} in the workspace"
            scanned += 1
        cursor = (d.get("response_metadata") or {}).get("next_cursor") or ""
        if not cursor:
            break
    return None, (f"no member matching @{want} in this workspace "
                  f"(checked {scanned}) — they may need to be invited to "
                  f"the workspace first")


#: C public, G legacy private, D a DM. The `conversations.*` family resolves
#: ids ONLY: handed a name it answers `channel_not_found`, which reads as "your
#: channel is missing" and sends you looking for the wrong thing entirely.
#: `targets_for` deals in NAMES, because a name is what a human configures and
#: what `chat.postMessage` happens to accept, so the translation belongs here --
#: at the one call that cannot work without an id.
CHANNEL_ID_RE = re.compile(r"^[CGD][A-Z0-9]{6,}$")


async def resolve_channel(token: str, channel: str) -> tuple[str | None, str]:
    """An id for `channel`, which may already be one. -> (id, error)."""
    name = (channel or "").strip().lstrip("#")
    if not name:
        return None, "no channel configured"
    if CHANNEL_ID_RE.match(name):
        return name, ""
    found, err = await list_channels(token)
    if found is None:
        return None, err
    cid = found.get(name)
    if not cid:
        # Deliberately Slack's own word: it is what the caller would have
        # seen anyway, and it is accurate -- no channel by that name here.
        return None, "channel_not_found"
    return cid, ""


async def invite_to_channel(token: str, channel: str,
                            user_id: str) -> Posted:
    """Add one person to one channel.

    `channel` may be a name or an id; `conversations.invite` accepts an
    id only, so a name is resolved first.

    `already_in_channel` is a success: the state we wanted is the
    state we have, and reporting it as an error would make a repeat
    confirmation look broken.
    """
    cid, rerr = await resolve_channel(token, channel)
    if not cid:
        return Posted(ok=False, error=rerr[:300])
    try:
        d = await _call(token, "conversations.invite",
                        {"channel": cid, "users": user_id})
    except Exception as e:                       # noqa: BLE001
        return Posted(ok=False, error=f"{type(e).__name__}: {e}"[:300])
    if d.get("ok"):
        return Posted(ok=True, channel=cid)
    err = str(d.get("error") or "")
    if err in ("already_in_channel", "cant_invite_self"):
        return Posted(ok=True, channel=cid)
    return Posted(ok=False, error=err[:300])


#: One model answer, two renderers. The agent writes ordinary
#: (GitHub-flavored) Markdown; Slack renders mrkdwn, a different dialect, so
#: `**bold**`, `# headings` and `[text](url)` arrive as literal punctuation and
#: the answer reads as noise. Convert the handful the model actually emits.
#: House-authored lines (finding_line, the subcommand tables) are already
#: mrkdwn and never pass through here -- only the free-text agent answer does.
_MD_CODE = re.compile(r"```.*?```|`[^`]*`", re.S)
_MD_LINK = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
_MD_BOLD_STAR = re.compile(r"\*\*([^\n*]+?)\*\*")
_MD_BOLD_US = re.compile(r"__([^\n_]+?)__")
_MD_HEADING = re.compile(r"(?m)^[ \t]{0,3}#{1,6}[ \t]+(.*?)[ \t]*#*[ \t]*$")
_MD_STRIKE = re.compile(r"~~([^\n~]+?)~~")
_MD_BULLET = re.compile(r"(?m)^([ \t]*)[-*+][ \t]+")


def to_mrkdwn(text: str) -> str:
    """Normalise a model's Markdown answer into Slack mrkdwn.

    Code spans and fenced blocks are pulled out first so nothing inside
    them is rewritten -- Slack renders ``` and `code` natively and a
    URL or an asterisk in a sample must survive verbatim. Then, on what
    is left: links become `<url|text>`, `**x**`/`__x__` become `*x*`
    (Slack bold is a single asterisk), `#` headings become a bold line,
    `~~x~~` becomes `~x~`, and list markers become real bullets.

    Deliberately narrow. Single-`*` and single-`_` are left alone:
    `_italic_` is already Slack italic, and a lone `*` is too ambiguous
    to touch without eating a real one. Idempotent on text that is
    already mrkdwn, because none of these patterns match it.
    """
    if not text:
        return text
    stash: list[str] = []

    def _hide(m: re.Match) -> str:
        stash.append(m.group(0))
        return f"\x00{len(stash) - 1}\x00"

    out = _MD_CODE.sub(_hide, text)
    out = _MD_LINK.sub(r"<\2|\1>", out)
    out = _MD_BOLD_STAR.sub(r"*\1*", out)
    out = _MD_BOLD_US.sub(r"*\1*", out)
    out = _MD_HEADING.sub(r"*\1*", out)
    out = _MD_STRIKE.sub(r"~\1~", out)
    out = _MD_BULLET.sub(r"\1• ", out)
    return re.sub(r"\x00(\d+)\x00", lambda m: stash[int(m.group(1))], out)


def finding_line(severity: str, host: str, title: str) -> str:
    """`$severity on $host: $title` — the channel message."""
    sev = (severity or "info").lower()
    return (f"{SEVERITY_MARK.get(sev, '')} *{sev.upper()}* on `{host}`: {title}"
            .strip())


def finding_link(base: str | None, project_code: str | None,
                 vuln_id: int | None) -> str | None:
    """A pasted link to the finding.

    The thread says where it is and what it says; this is where to GO.
    `?finding=` on top of the project's vulns view opens the detail
    pane directly, which is the address the UI itself navigates to --
    so a link pasted here lands exactly where clicking through would.

    Without a base URL there is no absolute address to give and a
    relative one resolves against whatever page Slack happens to be on,
    so nothing at all: the thread still says where it is.
    """
    if not base or vuln_id is None or not project_code:
        return None
    return f"{base.rstrip('/')}/projects/{project_code.upper()}" \
           f"/vulns?finding={vuln_id}"


def finding_thread(port: int | None, protocol: str | None,
                   detail: str | None, url: str | None = None,
                   link: str | None = None) -> str:
    """The reply under it: where it is and what it says.

    Truncated, because a scanner's detail paragraph can be thousands of
    characters and Slack silently drops a message over 40,000 — a
    finding that fails to post because it was too long is the one you
    most wanted to see.
    """
    bits = []
    where = "/".join(x for x in (str(port) if port else None, protocol) if x)
    if where:
        bits.append(f"*Port:* `{where}`")
    if url:
        bits.append(f"*URL:* {url}")
    if detail:
        d = detail.strip()
        bits.append(d[:2800] + ("\n…(truncated — see Oddjob for the rest)"
                                if len(d) > 2800 else ""))
    if link:
        # Last, so the thing to click on is the last thing read.
        bits.append(f"*Oddjob:* <{link}|open this finding>")
    return "\n".join(bits) or "_No further detail was recorded._"


def engagement_started(name: str) -> str:
    return f":green_circle: Engagement started. *{name}*"


#: How many scope lines go in the welcome before it is summarised. A
#: channel opener that is four screens of CIDRs is one nobody reads,
#: and the full list is one click away in Oddjob.
WELCOME_SCOPE_LIMIT = 12

#: The same rule for agents. A deployment with twenty scanners does not
#: need all twenty named in a channel opener; the count is the fact and
#: the list is the color.
WELCOME_AGENT_LIMIT = 6


async def welcome(session, project, token: str) -> str:
    """The first message in a channel that was just created.

    Answers the three things somebody added to a new engagement channel
    asks immediately: what is this, who do I ask, and where do I go.

    Admins are @-mentioned when we know their Slack id IN THIS
    WORKSPACE -- identities are per workspace, so the id that works in
    the site workspace is meaningless in a client's. Anyone we cannot
    resolve is named in plain text rather than silently dropped: "who
    is the admin" must still be answerable, and a half-list that looks
    complete is worse than one that is visibly plain.
    """
    from sqlalchemy import func, select

    from .models import Agent, ProjectACL, ProjectScope, Target, User, UserSlackIdentity, Vuln
    from .routers.settings import load_all
    from .scope import entry_label

    lines = [f":wave: *{project.codename or project.name}* "
             f"(`{project.code}`) — engagement channel"]
    if project.client:
        lines.append(f"*Client:* {project.client}")
    # Only when it says something the header did not. The header
    # already carries the codename and the code, and an engagement
    # whose name is one of those printed itself twice.
    if project.name and project.name not in (project.codename, project.code):
        lines.append(f"*Engagement:* {project.name}")

    # ---- who to ask -------------------------------------------------
    key = workspace_key(token)
    admin_ids = [a.user_id for a in (await session.execute(
        select(ProjectACL).where(ProjectACL.project_id == project.id,
                                 ProjectACL.role == "admin",
                                 ProjectACL.user_id.is_not(None)))).scalars()]
    who: list[str] = []
    if admin_ids:
        users = {u.id: u for u in (await session.execute(
            select(User).where(User.id.in_(admin_ids)))).scalars()}
        idents = {i.user_id: i for i in (await session.execute(
            select(UserSlackIdentity).where(
                UserSlackIdentity.user_id.in_(admin_ids),
                UserSlackIdentity.workspace_key == key))).scalars()}
        for uid in admin_ids:
            u = users.get(uid)
            if not u:
                continue
            sid = (idents.get(uid) or None) and idents[uid].slack_user_id
            who.append(f"<@{sid}>" if sid else u.username)
    lines.append("*Admins:* " + (", ".join(who) if who
                                 else "none assigned yet"))

    # ---- what is in play --------------------------------------------
    rows = list((await session.execute(
        select(ProjectScope).where(ProjectScope.project_id == project.id)
        .order_by(ProjectScope.included.desc(), ProjectScope.kind,
                  ProjectScope.value))).scalars())
    inc = [r for r in rows if r.included]
    exc = [r for r in rows if not r.included]
    if not rows:
        # Said out loud rather than omitted. An absent scope section
        # reads as "not shown here"; this has to read as "nothing is
        # authorised yet", which is a different and more urgent fact.
        lines.append("*Scope:* none defined yet — nothing is in scope "
                     "until it is added in Oddjob.")
    else:
        head = f"*Scope:* {len(inc)} included"
        if exc:
            head += f", {len(exc)} excluded"
        lines.append(head)
        for r in inc[:WELCOME_SCOPE_LIMIT]:
            # `entry_label`, so a row that covers a whole zone says so
            # here. This post is the channel's standing answer to "what
            # is in scope", and it is read far more often than the UI.
            lines.append(
                f"• `{entry_label(r.kind, r.value, r.include_subdomains)}`")
        if len(inc) > WELCOME_SCOPE_LIMIT:
            lines.append(f"• …and {len(inc) - WELCOME_SCOPE_LIMIT} more")
        if exc:
            lines.append("• _excluded:_ " + ", ".join(
                f"`{entry_label(r.kind, r.value, r.include_subdomains)}`"
                for r in exc[:3])
                + (f" and {len(exc) - 3} more" if len(exc) > 3 else ""))

    # ---- what is already on record -----------------------------------
    # A channel opened for an engagement that has been running for weeks
    # is the normal case, not the exception, and "4,319 targets already"
    # is the difference between somebody starting work and somebody
    # starting it again from the beginning.
    n_targets = int((await session.execute(
        select(func.count()).select_from(Target)
        .where(in_project(project.id)))).scalar_one())
    if not n_targets:
        lines.append("*Targets:* none yet.")
    else:
        alive = int((await session.execute(
            select(func.count()).select_from(Target)
            .where(in_project(project.id),
                   Target.alive.is_(True)))).scalar_one())
        n_vulns = int((await session.execute(
            select(func.count()).select_from(Vuln)
            .join(Target, Vuln.target_id == Target.id)
            .where(in_project(project.id)))).scalar_one())
        bits = [f"{n_targets:,} on record"]
        if alive:
            bits.append(f"{alive:,} confirmed up")
        if n_vulns:
            bits.append(f"{n_vulns:,} finding{'' if n_vulns == 1 else 's'}")
        lines.append("*Targets:* " + ", ".join(bits) + ".")

    # ---- what will do the scanning ------------------------------------
    agents = list((await session.execute(
        select(Agent).where(Agent.project_id == project.id)
        .order_by(Agent.priority, Agent.id))).scalars())
    live = [a for a in agents if a.status == "online"]
    if not agents:
        # Stated, not omitted. Somebody reading this needs to know that
        # nothing can be scanned yet, which is not the same as nothing
        # having been scanned.
        lines.append("*Ghost:* no agents enrolled — nothing can run until "
                     "one is.")
    else:
        mode = (project.ghost_mode or "mesh").lower()
        how = {"mesh": "load-balanced across all of them",
               "primary": "one at a time, next in line takes over",
               "geo": "routed by region"}.get(mode, mode)
        lines.append(f"*Ghost:* {len(live)} of {len(agents)} online · "
                     f"`{mode}` — {how}")
        for a in agents[:WELCOME_AGENT_LIMIT]:
            mark = {"online": ":large_green_circle:",
                    "disabled": ":no_entry:"}.get(a.status, ":white_circle:")
            extra = []
            if a.connection_mode == "call_in":
                extra.append("call-in")
            if mode == "geo":
                # The one mode where a missing region is a misconfiguration
                # rather than a detail: an agent serving no region is one
                # that will never be given work.
                extra.append(f"regions {a.regions}" if a.regions
                             else "_no regions set_")
            lines.append(f"• {mark} `{a.name}`"
                         + (f" — {', '.join(extra)}" if extra else ""))
        if len(agents) > WELCOME_AGENT_LIMIT:
            lines.append(f"• …and {len(agents) - WELCOME_AGENT_LIMIT} more")

    # ---- where to go -------------------------------------------------
    cfg = await load_all(session)
    base = str(cfg.get("site.base_url") or "").strip().rstrip("/")
    if base:
        lines.append(f"*Oddjob:* {base}/projects/{project.code}")
    else:
        # Without a base URL there is no link to give. Say so, rather
        # than emitting a relative path that resolves to nothing.
        lines.append("*Oddjob:* set `site.base_url` in site config to "
                     "get a link here.")
    return "\n".join(lines)


async def disabled_now(session, project) -> bool:
    """The stored switch: a long request keeps the instance it loaded, and
    must fall silent when the switch is thrown under it."""
    off = getattr(project, "slack_disabled", False)
    if getattr(project, "id", None) is None:
        return off
    from sqlalchemy import select

    from .models import Project
    stored = await session.scalar(
        select(Project.slack_disabled).where(Project.id == project.id))
    return off if stored is None else stored


async def destinations_now(session, project) -> list[tuple[str, str]]:
    """`targets_for` as stored now, for work that waited on Slack.

    Over the caller's connection (a second session can exhaust the pool), with
    `populate_existing` so nothing already loaded is believed.
    """
    from sqlalchemy import select

    from .models import Project, Setting
    await session.execute(select(Setting).execution_options(populate_existing=True))
    now = (await session.execute(
        select(Project).where(Project.id == project.id)
        .execution_options(populate_existing=True))).scalar_one_or_none()
    return [] if now is None else sorted(await targets_for(session, now))


async def stored_off(session, project_id: int) -> bool:
    """The switch as stored now, for work that took a while."""
    from sqlalchemy import select

    from .models import Project
    return bool(await session.scalar(
        select(Project.slack_disabled).where(Project.id == project_id)))


async def opened(session, project, token: str, channel: str | None,
                 *, created: bool) -> list[Posted]:
    """Say the right thing in the right workspace after ensure_channel.

    Not `announce`, which fans the SAME text out to every destination.
    A Slack user id is meaningful only in the workspace it came from, so
    a welcome full of `<@U…>` mentions posted into a SECOND workspace
    renders as dead text naming strangers. The opener therefore goes to
    the one workspace whose channel was just made, and every other
    destination gets the one-liner it has always had.
    """
    results: list[Posted] = []
    line = engagement_started(project.codename or project.code)
    text = await welcome(session, project, token) if created and channel else line
    if await disabled_now(session, project):     # switched off while we worked
        return results
    results.append(await post(token, channel, text))
    for tok, ch in await targets_for(session, project):
        if tok != token:
            if await disabled_now(session, project):
                break
            results.append(await post(tok, ch, line))
    return results


def engagement_stopped(name: str) -> str:
    return f":black_circle: Engagement stopped. *{name}*"


def import_started(kind: str, filename: str) -> str:
    return f":inbox_tray: Importing `{kind}` from file `{filename}` started."


def import_completed(kind: str, filename: str, summary: str = "") -> str:
    s = f":inbox_tray: Import `{kind}` from file `{filename}` completed."
    return f"{s} {summary}".strip()


def user_joined(username: str, role: str) -> str:
    return f":bust_in_silhouette: User `{username}` joined the engagement as `{role}`."


def user_removed(username: str) -> str:
    return f":bust_in_silhouette: User `{username}` was removed from engagement."


def user_role_changed(username: str, old: str, new: str) -> str:
    """A role moved on an existing member.

    Both roles, always. "User `alice`'s role is now `admin`" does not say
    whether somebody was promoted or demoted, and those are not remotely
    the same event — one widens access and the other narrows it. The
    direction is in the words AND in the arrow, so the line is right
    whichever of the two a reader takes in first.

    The ordering comes from ROLE_ORDER, which is the same ranking the
    authorisation checks use, so "promoted" here means promoted there.
    An unrecognised role — one renamed in the model without this being
    updated — falls back to the neutral wording rather than guessing a
    direction, because a line that says "demoted" about a promotion is
    worse than one that says neither.
    """
    from .models import ROLE_ORDER
    a, b = ROLE_ORDER.get(old, -1), ROLE_ORDER.get(new, -1)
    if a < 0 or b < 0:
        return (f":key: User `{username}` role changed from `{old}` "
                f"to `{new}` on this engagement.")
    if b > a:
        return (f":arrow_up: User `{username}` was promoted from `{old}` "
                f"to `{new}` on this engagement.")
    return (f":arrow_down: User `{username}` was demoted from `{old}` "
            f"to `{new}` on this engagement.")


async def announce_membership(session, project, username: str, *,
                              was: str | None, now: str | None) -> list[Posted]:
    """Somebody's access to this engagement changed. Say which way.

    One entry point for all three transitions, because three separate
    call sites each deciding for themselves is how `routers/auth.py` came
    to announce a ROLE CHANGE as though somebody had just joined: its
    grant endpoint re-uses the same row for a re-grant, and the announce
    underneath it only ever knew the word "joined".

      was=None            they were not on the engagement -> joined
      now=None            they are not on it any more     -> removed
      otherwise           the role moved                  -> promoted/demoted

    A role re-granted to the value it already held says nothing: saving a
    form without changing it is not an access-control event, and a
    channel that announces non-events teaches people to skim past the
    ones that matter.

    **Never gated on a Slack handle.** Whether this person has mapped a
    Slack identity is a question about the CHANNEL's convenience, not
    about whether the access change happened, and somebody added to an
    engagement before they have ever opened Slack is the normal case on
    day one of a job. The username is the message; a mention would only
    ever have been a courtesy on top of it.

    Never raises: `announce` already swallows everything, and this adds
    no call that could fail on its own.
    """
    if was == now:
        return []
    if was is None and now is not None:
        return await announce(session, project, user_joined(username, now),
                              category="membership")
    if now is None:
        return await announce(session, project, user_removed(username),
                              category="membership")
    return await announce(session, project, user_role_changed(username, was, now),
                          category="membership")


def report_requested(report_type: str) -> str:
    return f":page_facing_up: Report requested for `{report_type}`."


def report_generated(report_type: str, pdf: str | None, docx: str | None) -> str:
    links = []
    if pdf:
        links.append(f"<{pdf}|PDF>")
    if docx:
        links.append(f"<{docx}|DOCX>")
    tail = (" Download " + " or ".join(links)) if links else ""
    return f":page_facing_up: Report generated for `{report_type}`.{tail}"


# --------------------------------------------------------- dispatch
async def targets_for(session, project) -> list[tuple[str, str]]:
    """Where a project's notifications go: a list of (token, channel).

    `slack_delivery` decides. "site" uses the site-wide bot, "override"
    uses the engagement's own token — engagements frequently run in the
    customer's workspace — and "both" sends to each, because an
    engagement can need to be visible to the customer AND stay on the
    internal record.

    Returns an empty list when nothing is configured, which is the
    normal state for a deployment that does not use Slack and must not
    produce errors because of it.
    """
    from .routers.settings import load_all
    cfg = await load_all(session)
    if not cfg.get("slack.enabled", True) or await disabled_now(session, project):
        return []
    site_token = str(cfg.get("slack.bot_token") or "").strip()
    prefix = str(cfg.get("slack.channel_prefix") or "eng-")

    channel = (project.slack_channel or "").strip()
    if not channel:
        # Named after the operation when there is one — that is what the
        # channels are actually called — and the code otherwise.
        base = (project.codename or project.code or "").lower()
        channel = (prefix + base).strip("-")

    delivery = (project.slack_delivery or "site").lower()
    own = (project.slack_token or "").strip()
    out: list[tuple[str, str]] = []
    if delivery in ("site", "both") and site_token:
        out.append((site_token, channel))
    if delivery in ("override", "both") and own:
        out.append((own, channel))
    return out


def workspace_key(token: str) -> str:
    """A stable identifier for "the same Slack", from its bot token.

    A digest, never the token: this is used as a lookup key and lands
    in a table, and a second copy of a live credential sitting in a
    column people join on would be indefensible. Two engagements
    sharing a token are the same workspace, which is the question being
    asked; the same workspace reached by two different tokens reads as
    two, which costs one extra prompt and never leaks an identity
    across a boundary it should not cross.
    """
    return hashlib.sha256((token or "").strip().encode()).hexdigest()[:32]


# ------------------------------------------- does the channel exist?
#: What `refresh_channels` writes, and what the API reports.
CHANNEL_PRESENT = "present"
CHANNEL_MISSING = "missing"
CHANNEL_UNKNOWN = "unknown"
#: No token resolves, so there is nothing to look in.
CHANNEL_NO_TOKEN = "no_token"


async def refresh_channels(session, projects) -> dict[int, str]:
    """Ask each workspace which of our channels exist. -> {project_id: state}.

    Grouped by token, so a deployment with fifty engagements on one
    bot makes one listing call and not fifty. Commits.

    A project set to deliver to two workspaces has to have the channel
    in both: a post that reaches half its destinations is not a working
    notification, and showing it as working is how someone comes to
    believe the client was told something they were not.

    Nothing here raises. Slack being unreachable leaves the previous
    answer in place with the reason recorded, which is why the stored
    state has an "unknown" and not just a boolean.
    """
    from .models import utcnow

    # token -> the projects posting through it, and where.
    by_token: dict[str, list[tuple[Any, str]]] = {}
    no_token: list[Any] = []
    for pr in projects:
        dests = await targets_for(session, pr)
        if not dests:
            no_token.append(pr)
            continue
        for tok, ch in dests:
            by_token.setdefault(tok, []).append((pr, ch))

    listings: dict[str, tuple[dict[str, str] | None, str]] = {}
    for tok in by_token:
        listings[tok] = await list_channels(tok)

    # The listing took a while. An answer about a bot or channel that is no
    # longer the destination must not be stored: it would undo whoever
    # forgot it. Read in a session of its own, so nothing held here is stale.
    # Re-read over this same connection (a second session can exhaust the
    # pool); `populate_existing` so nothing already loaded is believed.
    stale = set()
    for pr in projects:
        if pr in no_token:
            continue
        asked = [(tok, ch) for tok, rows in by_token.items()
                 for p, ch in rows if p is pr]
        if await destinations_now(session, pr) != sorted(asked):
            stale.add(pr.id)

    #: project id -> (state, id, error). Worst outcome across the
    #: project's destinations wins, missing being worse than unknown
    #: because it is actionable and unknown is not.
    verdict: dict[int, tuple[str, str | None, str]] = {}
    for tok, rows in by_token.items():
        found, err = listings[tok]
        for pr, ch in rows:
            if found is None:
                cur = (CHANNEL_UNKNOWN, None, err)
            elif ch in found:
                cur = (CHANNEL_PRESENT, found[ch] or None, "")
            else:
                cur = (CHANNEL_MISSING, None,
                       f"#{ch} is not in the workspace, or the bot is not in it")
            prev = verdict.get(pr.id)
            if prev is None or _worse(cur[0], prev[0]):
                verdict[pr.id] = cur
            elif cur[0] == CHANNEL_PRESENT and prev[0] == CHANNEL_PRESENT:
                verdict[pr.id] = prev

    out: dict[int, str] = {}
    for pr in projects:
        if pr in no_token:
            # Not recorded as a check: there was no workspace to ask, so
            # stamping checked_at would claim a lookup that never
            # happened. The absent token is the finding.
            out[pr.id] = CHANNEL_NO_TOKEN
            continue
        if pr.id in stale:
            out[pr.id] = CHANNEL_UNKNOWN
            continue
        state, cid, err = verdict.get(
            pr.id, (CHANNEL_UNKNOWN, None, "no destination resolved"))
        out[pr.id] = state
        if state == CHANNEL_UNKNOWN and pr.slack_channel_checked_at is not None:
            # Could not look this time. Keep what was last known rather
            # than overwriting a real answer with an absence of one, and
            # record why the refresh did not land.
            pr.slack_channel_error = err
            continue
        pr.slack_channel_id = cid
        pr.slack_channel_checked_at = utcnow()
        pr.slack_channel_error = err
    await session.commit()
    return out


_RANK = {CHANNEL_PRESENT: 0, CHANNEL_UNKNOWN: 1, CHANNEL_MISSING: 2}


def _worse(a: str, b: str) -> bool:
    return _RANK.get(a, 1) > _RANK.get(b, 1)


def channel_state(pr) -> str:
    """The stored answer for one project, without asking Slack."""
    if pr.slack_channel_id:
        return CHANNEL_PRESENT
    if pr.slack_channel_checked_at is None:
        return CHANNEL_UNKNOWN
    # Looked, and did not find it. An error that is not "missing" means
    # the look itself failed, which is still unknown.
    if (pr.slack_channel_error or "").startswith("#"):
        return CHANNEL_MISSING
    return CHANNEL_MISSING if not pr.slack_channel_error else CHANNEL_UNKNOWN


# ------------------------------------------------- verbosity filter
#
# How much a channel is told. Three levels (models.SLACK_VERBOSITY_LEVELS),
# resolved per project against a site default, applied as a gate on every
# announcer. The levels and categories are the operator's words:
#
#   debug    everything -- the behaviour before this existed, so an
#            install that never sets it keeps sending exactly as before.
#   default  findings as they are recorded, plus membership and permission
#            changes. No ghost lifecycle, no imports/digests.
#   validated_only  only findings a person triaged as true positive.
#
# `announce_finding` is gated here too but calls this directly, because it
# posts through `post` rather than through `announce` (it threads a detail
# line under its head, which `announce` has no shape for).


def _effective_verbosity(level_raw: str | None, site: str | None) -> str:
    """A project's stored level, resolved against the site default.

    The project's own choice wins; else the site default; else `debug`,
    which is the pre-setting behaviour -- so nothing goes quiet by
    surprise on upgrade.
    """
    from .models import SLACK_VERBOSITY_LEVELS
    # "quality" meant verified findings only. Verification is gone and triage
    # covers it, so a stored "quality" is read as `validated_only`.
    lvl, site = ((v or "").strip().lower() for v in (level_raw, site))
    lvl, site = ("validated_only" if v == "quality" else v for v in (lvl, site))
    if lvl in SLACK_VERBOSITY_LEVELS:
        return lvl
    return site if site in SLACK_VERBOSITY_LEVELS else "debug"


async def _verbosity_for(session, project, cfg: dict | None = None) -> str:
    """The effective level for one project. Reads the site default once."""
    raw = getattr(project, "slack_verbosity", None)
    site = None
    if cfg is not None:
        site = cfg.get("slack.verbosity")
    else:
        try:
            from .routers.settings import load_all
            site = (await load_all(session)).get("slack.verbosity")
        except Exception as e:                   # noqa: BLE001
            log.debug("could not read the site verbosity default: %s", e)
    return _effective_verbosity(raw, site)


def _verbosity_allows(level: str, category: str, *,
                      triage_transition: bool = False) -> bool:
    """Whether a `category` message is sent at this `level`.

    `category` is one of finding | membership | ghost | other.

    `validated_only` (#11) hears one thing: a finding a PERSON triaged as
    true positive (`triage_transition`). Nothing else, at any category,
    and no other level hears that line. This only gates what Oddjob
    announces; mentions, thread replies and slash commands are answered
    at every level.
    """
    if level == "validated_only":
        return category == "finding" and triage_transition
    if triage_transition:
        return False
    if category == "finding":
        return True
    if category == "membership":
        return level in ("debug", "default")
    # ghost, other, and anything unrecognised: the loudest level only.
    return level == "debug"


async def announce(session, project, text: str,
                   thread: str | None = None, *,
                   category: str = "other") -> list[Posted]:
    """Post one line to every destination the project has. Never raises.

    `category` drives the verbosity filter: membership and ghost lines
    flow through here and are gated by it, and a plain `announce` (an
    import, a digest, an engagement boundary) is `other` -- sent only at
    `debug`.
    """
    try:
        if not _verbosity_allows(await _verbosity_for(session, project),
                                 category):
            return []
        dests = await targets_for(session, project)
    except Exception as e:                       # noqa: BLE001
        log.warning("could not resolve slack destinations: %s", e)
        return []
    sent: list[Posted] = []
    for tok, ch in dests:
        if sent and await disabled_now(session, project):   # thrown mid-send
            break
        sent.append(await post(tok, ch, text, thread_ts=thread))
    return sent


# ------------------------------------------------- the target digest
def target_digest(added: int, modified: int) -> str:
    """`3 new targets added and 1 targets modified`.

    The wording is the operator's, verbatim, including the plural on a
    count of one. That is not an oversight left in: the line is fixed so
    it is greppable, so it looks identical every time it appears, and so
    the rule a reader has to learn is one sentence rather than one
    sentence with inflections. A channel of near-identical lines is read
    by its NUMBERS, and numbers are what change.

    **No hostnames.** Not because naming a host in Slack is forbidden —
    `finding_line` has always done it, and `welcome` prints the scope —
    but because here it would buy nothing. A sample of five names out of
    three hundred is not actionable, and the full list is one click away
    in Oddjob. So the single highest-volume notification in the system
    carries no client data at all, which is a pleasant place to end up.
    """
    return (f":round_pushpin: `{added}` new targets added and "
            f"`{modified}` targets modified.")


def port_digest(ports: int, hosts: int) -> str:
    """`Found 12 new open ports on 3 targets`.

    Both numbers, because they answer different questions: twelve
    ports on one host is a host worth looking at, and twelve across
    twelve hosts is a sweep finishing. One figure would hide whichever
    of those it is.
    """
    return (f":mag: Found `{ports}` new open port"
            f"{'' if ports == 1 else 's'} on `{hosts}` target"
            f"{'' if hosts == 1 else 's'}.")


#: How often the digest runs. The operator's number.
DIGEST_SECS = 300

#: A way to switch the timer off without unwiring it. Two callers:
#: a deployment that wants findings and membership in the channel but
#: not a target count, and the test runner, whose suites would otherwise
#: have a second process ticking the same watermarks they are driving by
#: hand. `tick()` itself is unaffected — only the loop that calls it.
DIGEST_ENABLED = os.environ.get("ODDJOB_SLACK_DIGEST", "1") not in ("0", "false", "no")

#: A little after start, so a restart does not fire a digest into the
#: channel while the process is still coming up. Same reasoning as the
#: vulnfeed loop in `main.py`.
DIGEST_WARMUP = 45

#: The furthest back one digest will ever look. Reached only when Slack
#: has been refusing posts for a day, because the watermark does not
#: advance over a failed post (see `_tick_project`). Without the clamp a
#: week-long outage would end in one query across a week of events and a
#: message whose numbers nobody can place. With it, the loss is bounded,
#: logged, and never silent.
DIGEST_MAX_LOOKBACK = timedelta(hours=24)

#: Where the window boundary lives, one row per project in `settings`.
#:
#: In the DATABASE and not in memory, because the live deployment updates
#: itself now and a restart is routine: an in-memory boundary would make
#: every redeploy either lose a window or replay one, with no way to tell
#: which from the channel. These keys are deliberately outside
#: `settings_spec.SPEC`, so `load_all` never surfaces them, the settings
#: screen never shows them and `PATCH /api/settings` rejects them as
#: unknown — it is private bookkeeping that happens to live in a table
#: that already exists, not a knob.
WATERMARK_PREFIX = "slack.target_digest."


async def _watermark(session, project_id: int) -> datetime | None:
    """When this project's last digest window ended. None = never run."""
    from .models import Setting
    row = await session.get(Setting, f"{WATERMARK_PREFIX}{project_id}")
    if row is None or not (row.value or "").strip():
        return None
    try:
        at = datetime.fromisoformat(row.value.strip())
    except ValueError:
        # A hand-edited or corrupted row. Treated as "never run", which
        # re-anchors the clock at now and skips one window rather than
        # replaying the whole engagement into the channel.
        log.warning("slack digest: unreadable watermark for project %s", project_id)
        return None
    return at if at.tzinfo else at.replace(tzinfo=UTC)


async def _set_watermark(session, project_id: int, when: datetime) -> None:
    from .models import Setting
    key = f"{WATERMARK_PREFIX}{project_id}"
    row = await session.get(Setting, key)
    if row is None:
        session.add(Setting(key=key, value=when.isoformat()))
    else:
        row.value = when.isoformat()
    await session.commit()


async def _tick_project(session, project, now: datetime) -> str:
    """One project, one window. -> what happened, for the log and tests.

    The watermark advances AFTER the post, never before. The two ways
    that can go wrong are not equal: advancing first and then failing to
    post loses a window silently, and nobody can tell from the channel
    that it happened. Advancing afterwards means a process killed between
    the post and the commit replays one window — a repeated digest, which
    is visibly a repeat and harms nothing. At-least-once is the right
    side to err on for a notification.
    """
    mark = await _watermark(session, project.id)
    if mark is None:
        # First sight of this project. Anchor the clock and say nothing:
        # a deployment that has been running for months must not greet a
        # newly configured channel with a count of its entire history.
        await _set_watermark(session, project.id, now)
        return "anchored"

    start = mark
    if now - start > DIGEST_MAX_LOOKBACK:
        start = now - DIGEST_MAX_LOOKBACK
        log.warning("slack digest: %s was %s behind; window clamped to %s",
                    project.code, now - mark, DIGEST_MAX_LOOKBACK)
    if start >= now:
        # Clock went backwards, or two ticks landed on the same instant.
        return "nothing to cover"

    added, modified, capped = await timeline.target_activity(
        session, project.id, start, now)
    ports, port_hosts, port_capped = await timeline.port_activity(
        session, project.id, start, now)
    if capped or port_capped:
        # Said out loud. A number quietly capped is a number that lies,
        # and the whole value of this line is that it can be trusted.
        log.warning("slack digest: %s hit the row cap; the counts are a "
                    "floor, not a total", project.code)

    if added + modified + ports == 0:
        # The operator's rule, and the most important one here: silence
        # means nothing happened. A channel that posts "0 and 0" every
        # five minutes is a channel people mute, and a muted channel does
        # not carry findings either.
        await _set_watermark(session, project.id, now)
        return "quiet"

    try:
        dests = await targets_for(session, project)
    except Exception as e:                       # noqa: BLE001
        # Could not find out where this project posts. That is not the
        # same as "it posts nowhere", so the window is held rather than
        # consumed, and the next tick will cover it along with its own.
        log.warning("slack digest: could not resolve destinations for %s: %s",
                    project.code, e)
        return "undeliverable"
    if not dests:
        # Slack is simply not configured for this engagement. Quietly
        # nothing — and the watermark still moves, or an unconfigured
        # project would accumulate a window forever and then post a
        # month of history the day somebody switches Slack on.
        await _set_watermark(session, project.id, now)
        return "unconfigured"

    # One post, not two. Both lines are the same five-minute window,
    # and a channel that gets two messages a tick is one people mute
    # twice as fast. Each line appears only when its own numbers are
    # non-zero, so a quiet half stays quiet.
    lines = []
    if added + modified:
        lines.append(target_digest(added, modified))
    if ports:
        lines.append(port_digest(ports, port_hosts))
    text = "\n".join(lines)
    results = []
    for tok, ch in dests:
        if results and await disabled_now(session, project):   # thrown mid-send
            break
        results.append(await post(tok, ch, text))
    if not any(r.ok for r in results):
        # Slack was down. Hold the window; next tick re-counts this one
        # plus the new one and the numbers simply come out larger. This
        # is the restart/outage guarantee: nothing is lost, and nothing
        # is counted twice, because the boundary only ever moves over
        # ground that was actually delivered.
        return "failed"
    await _set_watermark(session, project.id, now)
    return f"posted {added}/{modified}/{ports}"


class Digest:
    """The five-minute target digest. One loop for the whole deployment.

    A `Worker` in the same shape as `slack_socket.Worker`, started and
    stopped from `main.py`'s lifespan alongside the other background
    loops, rather than a timer thread of its own. That matters for one
    concrete reason: it owns its session. Every tick opens a session from
    `SessionLocal`, finishes with it and closes it, so the digest can
    never be mid-query on a session that a request handler is also using
    — which is exactly what a thread bolted on beside the existing
    scheduler would eventually do.

    Nothing here can fail a target write. It does not share a transaction
    with one, it does not run inside one, and it only ever reads.
    """

    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        #: For the health page and for tests: what the last tick did.
        self.last: str | None = None
        self.ticks = 0

    def start(self) -> None:
        if not DIGEST_ENABLED:
            # Off by configuration. Said in the log rather than silently
            # not happening, because "the digest stopped posting" is
            # otherwise indistinguishable from "nothing is being added".
            log.info("slack digest: disabled by ODDJOB_SLACK_DIGEST")
            return
        if self.task is None or self.task.done():
            self.task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self.task and not self.task.done():
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass

    async def tick(self, now: datetime | None = None) -> dict[str, str]:
        """One pass over every project. -> {project code: what happened}.

        Public and parameterised on `now` so a test can drive a window
        without waiting five minutes for one. A loop that can only be
        observed by watching it is a loop nobody tests.
        """
        from sqlalchemy import select as _select

        from .db import SessionLocal
        from .models import Project

        at = now or datetime.now(UTC)
        out: dict[str, str] = {}
        async with SessionLocal() as session:
            projects = list((await session.execute(
                _select(Project).order_by(Project.id))).scalars())
            for pr in projects:
                try:
                    out[pr.code] = await _tick_project(session, pr, at)
                except Exception as e:           # noqa: BLE001
                    # One project's bad row must not cost every other
                    # project its digest, and must not kill the loop.
                    log.warning("slack digest: %s failed: %s", pr.code, e)
                    out[pr.code] = f"error: {type(e).__name__}"
        self.ticks += 1
        return out

    async def _loop(self) -> None:
        await asyncio.sleep(DIGEST_WARMUP)
        while True:
            try:
                res = await self.tick()
                self.last = ", ".join(f"{k}: {v}" for k, v in res.items()) or "no projects"
            except asyncio.CancelledError:
                raise
            except Exception as e:               # noqa: BLE001
                # Never fatal. Losing a digest costs a notification;
                # losing the process costs the engagement.
                self.last = f"{type(e).__name__}: {e}"[:300]
                log.warning("slack digest: tick failed: %s", e)
            await asyncio.sleep(DIGEST_SECS)


digest = Digest()


# ------------------------------------------------- ghost lifecycle
def _ghost_where(country: str | None, ip: str | None) -> str:
    """`JP · 192.0.2.18`, and what is honestly known when it is not.

    A ghost that has never connected has no address at all, which is
    NOT the same as an address that failed to geolocate. The first is
    "it has not arrived yet"; the second is "it is here and MaxMind
    does not place it". Collapsing them would make a ghost that is up
    but unlocatable read as one that never started -- and the whole
    point of these lines is to tell an operator which of their
    scanners just appeared or vanished, and from where.
    """
    if not ip:
        return "no address yet"
    return f"{country or 'country unknown'} · `{ip}`"


def ghost_created(name: str, country: str | None, ip: str | None) -> str:
    """A ghost has been enrolled. It has usually not connected yet."""
    return f":new: Ghost `{name}` enrolled — {_ghost_where(country, ip)}."


def ghost_offline(name: str, country: str | None, ip: str | None,
                  quiet_for: int | None = None) -> str:
    """It stopped answering. Nobody chose this, which is why it matters."""
    how_long = f" after {quiet_for}m quiet" if quiet_for else ""
    return (f":red_circle: Ghost `{name}` went offline{how_long} — "
            f"{_ghost_where(country, ip)}.")


def ghost_online(name: str, country: str | None, ip: str | None,
                 first_time: bool = False) -> str:
    """It is answering again.

    `first_time` is not a nicety. A ghost enrolled an hour ago and
    starting for the first time has not "come back" from anywhere, and
    saying so would have an operator hunting an outage that never
    happened. It is also the first moment its address is known at all --
    the enrolment line could only say "no address yet" -- so this is
    where the country and IP first appear for a new scanner.
    """
    what = "came online" if first_time else "is back online"
    return (f":large_green_circle: Ghost `{name}` {what} — "
            f"{_ghost_where(country, ip)}.")


def ghost_retired(name: str, country: str | None, ip: str | None) -> str:
    """It said goodbye. Distinct from offline: this one was deliberate."""
    return f":wave: Ghost `{name}` terminated — {_ghost_where(country, ip)}."


async def announce_ghost(session, project, line_for, *, name: str,
                         ip: str | None, **kw) -> list[Posted]:
    """One lifecycle line, with the country resolved from the address.

    Never raises and never blocks the thing that triggered it: a ghost
    dying is already bad news and a Slack outage must not turn it into
    a failed request as well. The geolocation is best-effort for the
    same reason -- an unresolvable address still produces a line that
    names the ghost and its IP, which is most of the value.
    """
    country = None
    if ip:
        try:
            from . import geoip
            country = (await geoip.locate(ip)).country
        except Exception as e:                   # noqa: BLE001
            log.debug("ghost geolocation failed for %s: %s", name, e)
    try:
        return await announce(session, project, line_for(name, country, ip, **kw),
                              category="ghost")
    except Exception as e:                       # noqa: BLE001
        log.warning("could not announce ghost %s: %s", name, e)
        return []


async def hears_triage(session, project) -> bool:
    """Would this project's channel be told of a human-confirmed finding?"""
    from .routers.settings import load_all
    level = await _verbosity_for(session, project, await load_all(session))
    return _verbosity_allows(level, "finding", triage_transition=True)


async def announce_finding(session, project, *, severity: str, host: str,
                           title: str, port=None, protocol=None,
                           detail=None, url=None, vuln_id=None,
                           triage_transition: bool = False) -> list[Posted]:
    """The one-liner in the channel, the detail in its thread.


    """
    # A candidate is not a finding yet: it is announced when published.
    if vuln_id is not None:
        v = await session.get(Vuln, vuln_id, execution_options=holding.SEE)
        if v is not None and holding.is_held(v):
            return []
    # One settings read, used for both the gate's site default and the
    # link's base URL.
    cfg: dict = {}
    try:
        from .routers.settings import load_all
        cfg = await load_all(session)
    except Exception as e:                   # noqa: BLE001
        log.debug("could not read site settings for a finding: %s", e)
    if not _verbosity_allows(await _verbosity_for(session, project, cfg),
                             "finding",
                             triage_transition=triage_transition):
        return []
    link = finding_link(cfg.get("site.base_url"),
                        getattr(project, "code", None), vuln_id)
    results = []
    for tok, ch in await targets_for(session, project):
        # Checked before every message: the switch can be thrown mid-send.
        if results and await disabled_now(session, project):
            break
        head = await post(tok, ch, finding_line(severity, host, title))
        results.append(head)
        if head.ok and head.ts and not await disabled_now(session, project):
            results.append(await post(
                tok, head.channel or ch,
                finding_thread(port, protocol, detail, url, link),
                thread_ts=head.ts))
    return results
