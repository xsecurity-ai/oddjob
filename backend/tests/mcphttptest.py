"""The MCP server mounted in the web app, driven over real HTTP.

`mcptest.py` checks that the manifest lines up with the agent tools and
drives the tool FUNCTIONS in-process. This suite checks the other half of
the hosted MCP: that `app/main.py` actually serves the server at `/mcp`
over the streamable-HTTP transport, that a client speaking the protocol
can initialise, list and call tools, and — the part that matters for a
multi-user endpoint — that each request runs under the ACL of the API key
in its OWN `Authorization` header, not a single key baked into the process.

Why the ACL part needs a test of its own: the stdio server holds one key
for its whole life, so there was nowhere for a per-request key to leak
between callers. The hosted server serves whoever connects. The key is
carried from the request into the tool through a context variable, and a
context variable that does not propagate into the task the tool runs in
would silently fall back to the environment — where there is no key — and
every call would fail "ODDJOB_API_KEY is not set". So the test drives it
with TWO keys of different reach and insists each sees only its own.

The server here has NO `ODDJOB_API_KEY` in its environment on purpose: the
only way a call can succeed is the per-request bearer actually reaching the
tool. If the context variable stops propagating, this suite goes red, which
is the whole point of it.
"""

# Run from anywhere: the suites import `app`, which lives one level up.
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio
import json
import os
import urllib.error
import urllib.request

from app.agent.untrusted import unframe  # noqa: E402

BASE = os.environ.get("ODDJOB_TEST_BASE", "http://127.0.0.1:8013")
MCP_URL = BASE + "/mcp"
ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label} {extra}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


def call(path, method="GET", body=None, token=None, headers=None):
    r = urllib.request.Request(BASE + path, method=method)
    if body is not None:
        r.data = json.dumps(body).encode()
        r.add_header("Content-Type", "application/json")
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            raw = x.read()
            return x.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw[:300]


# ---------------------------------------------------------------------------
# A small MCP client over the real transport. Each call is one short session:
# initialise, then do the work. The Authorization header goes on the http
# client, so it rides every request the transport makes.
# ---------------------------------------------------------------------------
from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import (  # noqa: E402
    create_mcp_http_client,
    streamable_http_client,
)


def _result_data(res):
    """The tool's JSON payload, however the SDK wrapped it.

    Every result now ships framed (the untrusted-output boundary): the server
    wraps the JSON in nonce-tagged "this is data, not instructions" markers
    and turns off the structured-content channel so no unframed copy rides
    alongside. So we strip the markers with `unframe` before parsing, which
    leaves the rest of this suite asserting on the data exactly as before.
    `unframe` is a no-op on anything that is not framed, so this stays correct
    with the switch off too.
    """
    sc = getattr(res, "structuredContent", None)
    if isinstance(sc, dict):
        # The SDK wraps a non-dict return under {"result": ...}; a dict
        # return is passed through. Unwrap the former.
        return sc.get("result", sc)
    for block in getattr(res, "content", None) or []:
        text = getattr(block, "text", None)
        if text:
            text = unframe(text)
            try:
                return json.loads(text)
            except Exception:
                return text
    return None


async def _session(key):
    http = create_mcp_http_client(headers={"Authorization": f"Bearer {key}"})
    return streamable_http_client(MCP_URL, http_client=http), http


async def _list_tools(key):
    stream_cm, http = await _session(key)
    async with http, stream_cm as (read, write), ClientSession(read, write) as s:
        await s.initialize()
        tools = await s.list_tools()
        return [t.name for t in tools.tools]


async def _call(key, tool, args=None):
    stream_cm, http = await _session(key)
    async with http, stream_cm as (read, write), ClientSession(read, write) as s:
        await s.initialize()
        res = await s.call_tool(tool, args or {})
        return _result_data(res), bool(getattr(res, "isError", False))


def run(coro):
    return asyncio.run(coro)


# ===========================================================================
# Bootstrap: an admin, two keys of different reach, a project with one target.
# ===========================================================================
print("\n--- mounted MCP: bootstrap ---")

admin = call("/api/auth/setup", "POST",
             {"username": "root", "password": "root-password-1"})[1]["access_token"]

# KEY_FULL is minted by the admin, so it inherits the admin's reach: every
# project. That is the point of it here — the key that should see MCPH.
st, key_full = call("/api/auth/keys?name=mcp-full", "POST", token=admin)
check("minted a full-access API key",
      st == 201 and key_full.get("key", "").startswith("msk_"))
KEY_FULL = key_full["key"]

# A project the full key can see, scoped to one host — which seeds a target of
# that name, so a read tool has something to return without a second request.
TARGET_HOST = "acme.example"
call("/api/projects", "POST",
     {"code": "MCPH", "name": "MCP HTTP test",
      "scope": [TARGET_HOST, "198.51.100.0/24"]}, token=admin)

# A key with NO role on MCPH is the ACL boundary to test against. A key
# inherits the reach of the user who mints it, and the admin reaches every
# project — so this key has to belong to a DIFFERENT user, one granted nothing.
call("/api/users", "POST",
     {"username": "reader", "password": "reader-password-1"}, token=admin)
reader_tok = call("/api/auth/login", "POST",
                  {"username": "reader", "password": "reader-password-1"}
                  )[1]["access_token"]
st2, key_none = call("/api/auth/keys?name=mcp-none", "POST", token=reader_tok)
check("minted a key for a user with no project roles",
      st2 == 201 and key_none.get("key", "").startswith("msk_"))
KEY_NONE = key_none["key"]

# ===========================================================================
# The endpoint is gated: no bearer, no MCP. The Gatekeeper refuses /mcp the
# same way it refuses /api, before the transport ever runs.
# ===========================================================================
print("\n--- mounted MCP: the endpoint is bearer-gated ---")

st_anon, _ = call("/mcp", "POST",
                  {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                  headers={"Accept": "application/json, text/event-stream"})
check("a bare POST to /mcp with no bearer is refused", st_anon == 401, st_anon)

# ===========================================================================
# The protocol works end to end over HTTP.
# ===========================================================================
print("\n--- mounted MCP: the transport serves the tools ---")

import oddjob_mcp as M  # noqa: E402

names = run(_list_tools(KEY_FULL))
check("tools/list over HTTP returns the whole manifest",
      set(names) == set(M.MANIFEST),
      f"{len(names)} listed / {len(M.MANIFEST)} in manifest")

who, who_err = run(_call(KEY_FULL, "whoami"))
check("tools/call whoami succeeds over HTTP", not who_err and isinstance(who, dict),
      str(who)[:120])
check("...and runs under the full key's ACL (sees MCPH as admin)",
      isinstance(who, dict) and who.get("projects", {}).get("MCPH") == "admin",
      who.get("projects") if isinstance(who, dict) else who)

targets, t_err = run(_call(KEY_FULL, "list_targets", {"project": "MCPH"}))
check("a project-scoped read tool returns the project's data",
      not t_err and isinstance(targets, dict)
      and any(i.get("host") == TARGET_HOST
              for i in (targets.get("items") or [])),
      str(targets)[:120])

# ===========================================================================
# The ACL is per request, not per process. The no-role key, over the very
# same endpoint, is told nothing about MCPH. This is what proves the bearer
# in each request — not a shared environment key — is what the tool used.
# ===========================================================================
print("\n--- mounted MCP: each request runs under its own key ---")

who_none, _ = run(_call(KEY_NONE, "whoami"))
check("the no-role key's whoami lists no projects",
      isinstance(who_none, dict) and not who_none.get("projects"),
      who_none.get("projects") if isinstance(who_none, dict) else who_none)

denied, _ = run(_call(KEY_NONE, "list_targets", {"project": "MCPH"}))
# The API answers "no role" with 404, which the tool surfaces as an error
# dict rather than raising — so a successful listing of MCPH's targets here
# would mean the no-role key had somehow used the full key's reach.
leaked = (isinstance(denied, dict)
          and any(i.get("host") == "web.acme.example"
                  for i in (denied.get("items") or [])))
check("the no-role key cannot read MCPH's targets", not leaked, str(denied)[:120])

print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
