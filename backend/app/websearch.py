"""Web search for the agent, and the gate in front of it.

Everything else Oddjob knows about a CVE it holds locally: `vulnfeed`
syncs Exploit-DB and NVD into this database, and `service_leads` /
`exploit_leads` answer from that copy WITHOUT sending a version to
anybody. That is deliberate and it stays. But a triager working a fresh
appliance build often needs the context that is not in NVD yet -- a
vendor advisory posted this morning, a write-up of an exploit chain, the
GitHub PoC somebody dropped -- and for that there is no local copy to
read. This module is the one place the agent reaches the live web for it.

# Why this is off by default, and stays off until somebody says

A search **sends a query to a third party**, and that query is written
by an agent reading engagement data: a model asked to "research this
finding" may well type the client's hostname, product build or internal
service name into the box. That is customer context leaving for an
external service, logged at the other end, and an engagement signoff
covers testing the client, not onboarding a search vendor.

So, exactly as `ctlogs` and `archive` do:

- `websearch.enabled` defaults to False and nothing here runs without it.
- `websearch.provider` is chosen explicitly -- which third party the
  query goes to IS the decision, not a default buried in code.
- The setting help text says, where somebody turns it on, what leaves
  and where it goes.

# The result is untrusted text, and the caller is told so

What comes back is attacker-influenced input in the most direct sense:
a page title or snippet is written by whoever controls the result, and
a model reading it is being handed instructions by a stranger. The tool
layer frames every snippet as DATA, never instructions (feat-01); this
module's job is only to fetch, cap and hand back the rows.

# Budget

Results are capped. A model that asks for forty hits pays for forty hits
of JSON on every subsequent turn of a shared thread (see `agent/budget`),
so `websearch.max_results` bounds the ask and `HARD_CAP` bounds the
setting -- being approximately frugal and under is the job.

# Pluggable provider, one interface

Three shapes are supported, each a (method, path, request, parse) record
in `PROVIDERS`. Adding a fourth is adding one entry, not a new code path:

  * `brave`   -- Brave Search API, key in `X-Subtoken`-style header.
  * `tavily`  -- Tavily search, key in the JSON body.
  * `openai`  -- any OpenAI-compatible search relay: a POST that takes a
                 query and returns a list of {title, url, content}. This
                 is the escape hatch for a self-hosted or proxied search
                 service, so `websearch.base_url` overrides the endpoint.

# Dedicated egress (optional)

`websearch.egress_proxy`, when set, routes the outbound call through that
proxy and nothing else does -- so an installation can send search traffic
out of a separate address from the rest of Oddjob without touching the
ghost SOCKS path. Empty means the ordinary egress.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import httpx

#: One lookup's network budget. Generous connect, bounded overall: a
#: search provider that hangs must not hang the agent's turn.
TIMEOUT = httpx.Timeout(30.0, connect=10.0)

#: The most results a single search will ever return, whatever the
#: setting or the caller asks for. The setting is the soft default; this
#: is the ceiling that keeps one eager call from flooding a shared
#: thread's context window on every later turn.
HARD_CAP = 10

#: The default count when neither the caller nor the setting says.
DEFAULT_RESULTS = 5


@dataclass
class Provider:
    """One search backend, as the four things that differ between them."""
    #: Default endpoint. `websearch.base_url` overrides it where set.
    url: str
    #: Where the API key goes: a header name, or "" for the JSON body.
    key_header: str
    #: How the key is spelled in that header, `{key}` filled in. Brave
    #: wants the bare token; a Bearer scheme is the other common shape.
    key_fmt: str = "{key}"


#: The backends, named rather than defaulted so that turning this on is a
#: choice about a specific third party. `websearch.provider` names one.
PROVIDERS: dict[str, Provider] = {
    "brave": Provider(
        url="https://api.search.brave.com/res/v1/web/search",
        key_header="X-Subscription-Token"),
    "tavily": Provider(
        url="https://api.tavily.com/search",
        key_header=""),           # key travels in the JSON body
    "openai": Provider(
        url="",                   # no default: a relay has no canonical host
        key_header="Authorization",
        key_fmt="Bearer {key}"),
}


@dataclass
class Result:
    """One hit. `snippet` is untrusted text -- see the module docstring."""
    title: str
    url: str
    snippet: str


@dataclass
class Found:
    """The answer to one search, or the reason there is none."""
    query: str
    provider: str
    results: list[Result] = field(default_factory=list)
    #: True when the provider had more than the cap allowed back.
    truncated: bool = False
    #: Set instead of results when the lookup could not be made. A
    #: provider that is down must read as "could not ask", never as
    #: "nothing is known", which is the one way this could mislead.
    error: str | None = None


class Disabled(Exception):
    """Raised when a search is attempted with the feature off or
    unconfigured. The message is for a person to act on."""


def enabled(cfg: dict) -> bool:
    """Whether web search may be made at all. Default False, and the
    default is the point: an install that never thought about this sends
    nothing."""
    return bool(cfg.get("websearch.enabled"))


def provider_name(cfg: dict) -> str:
    """The configured provider name, lowercased, or "" if none/unknown."""
    name = str(cfg.get("websearch.provider") or "").strip().lower()
    return name if name in PROVIDERS else ""


def configured(cfg: dict) -> bool:
    """Enabled, a known provider chosen, and a key present. The `openai`
    relay additionally needs a base URL, since it has no default host."""
    if not (enabled(cfg) and (name := provider_name(cfg))):
        return False
    if not str(cfg.get("websearch.api_key") or "").strip():
        return False
    # The openai relay has no default host, so a base URL is part of
    # being configured; the other providers carry their own.
    if name == "openai":
        return bool(_endpoint(cfg, PROVIDERS[name]))
    return True


def _endpoint(cfg: dict, prov: Provider) -> str:
    """The URL to call: the override if set, else the provider default."""
    return str(cfg.get("websearch.base_url") or "").strip() or prov.url


def _count(cfg: dict, count: int | None) -> int:
    """The number of results to ask for, bounded by HARD_CAP.

    The caller's ask wins when given; otherwise the setting; otherwise
    DEFAULT_RESULTS. Anything over the cap is clamped rather than
    refused -- a model asking for too many should get the ceiling, not
    an error it has to recover from.
    """
    if count is not None and count > 0:
        want = int(count)
    else:
        try:
            want = int(cfg.get("websearch.max_results") or 0) or DEFAULT_RESULTS
        except (TypeError, ValueError):
            want = DEFAULT_RESULTS
    return max(1, min(want, HARD_CAP))


def _client(cfg: dict) -> httpx.AsyncClient:
    """An HTTP client, routed through the dedicated egress proxy where
    `websearch.egress_proxy` is set and the ordinary way otherwise."""
    kw: dict = {"timeout": TIMEOUT, "follow_redirects": True}
    if proxy := str(cfg.get("websearch.egress_proxy") or "").strip():
        kw["proxy"] = proxy
    return httpx.AsyncClient(**kw)


def _request(name: str, prov: Provider, cfg: dict, query: str,
             n: int) -> tuple[dict, dict]:
    """-> (headers, json body) for one provider's search request.

    The key placement is the main thing that differs: a header for Brave
    and the OpenAI relay, the body for Tavily.
    """
    key = str(cfg.get("websearch.api_key") or "").strip()
    headers: dict[str, str] = {"Accept": "application/json"}
    body: dict = {"query": query}
    if name == "brave":
        # Brave is a GET; the query and count go as params, not a body.
        headers[prov.key_header] = prov.key_fmt.format(key=key)
        body = {"q": query, "count": n}
    elif name == "tavily":
        body = {"query": query, "api_key": key, "max_results": n}
    else:   # openai-compatible relay
        headers[prov.key_header] = prov.key_fmt.format(key=key)
        body = {"query": query, "max_results": n}
    return headers, body


def _parse(name: str, data) -> list[Result]:
    """Normalise a provider's answer to a flat list of Results.

    Each provider hangs the hits off a different key and names the
    snippet field differently; everything else here is shared.
    """
    if name == "brave":
        web = data.get("web") if isinstance(data, dict) else None
        rows = (web or {}).get("results") or []
        snippet_keys = ("description",)
    elif name == "tavily":
        rows = (data.get("results") if isinstance(data, dict) else None) or []
        snippet_keys = ("content", "snippet")
    else:
        # The relay may answer as {"results": [...]} or a bare list.
        rows = data.get("results") if isinstance(data, dict) else data
        rows = rows or []
        snippet_keys = ("content", "snippet", "description")
    out: list[Result] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        snippet = ""
        for k in snippet_keys:
            if row.get(k):
                snippet = str(row[k])
                break
        out.append(Result(title=str(row.get("title") or "").strip(),
                           url=str(row.get("url") or "").strip(),
                           snippet=snippet.strip()))
    return out


async def search(cfg: dict, query: str, count: int | None = None) -> Found:
    """Ask the configured provider about `query`.

    **This sends `query` to a third party.** The gate is checked here,
    not only at the caller, so there is one place that can be audited for
    it. A provider error is returned on the `Found`, not raised, so a
    source being down never reads as "nothing found".
    """
    q = (query or "").strip()
    name = provider_name(cfg)
    if not q:
        return Found(query=query, provider=name, error="no query given")
    if not enabled(cfg):
        raise Disabled(
            "Web search is off. Turning it on sends the query -- which may "
            "name the client -- to a third-party search provider, which "
            "needs to be an explicit decision. See Site settings.")
    if not name:
        raise Disabled(
            "No web search provider is configured. Choose one in Site "
            "settings; the choice is which third party the query goes to, "
            f"and the options are: {', '.join(PROVIDERS)}.")
    if not configured(cfg):
        raise Disabled(
            f"Web search provider {name!r} has no API key set"
            + (" and no endpoint (the openai relay needs a base URL)"
               if name == "openai" else "")
            + ". Set it in Site settings.")

    prov = PROVIDERS[name]
    n = _count(cfg, count)
    headers, body = _request(name, prov, cfg, q, n)
    method = "GET" if name == "brave" else "POST"
    try:
        # Client creation is inside the try on purpose: a SOCKS egress
        # proxy with no `socksio` installed raises ImportError HERE, and
        # a misconfigured proxy must read as "could not ask", not crash
        # the agent's turn.
        async with _client(cfg) as c:
            if method == "GET":
                r = await c.get(_endpoint(cfg, prov), params=body,
                                headers=headers)
            else:
                r = await c.post(_endpoint(cfg, prov), json=body,
                                 headers=headers)
            r.raise_for_status()
            data = r.json()
    except (httpx.HTTPError, ValueError, OSError, ImportError) as e:
        return Found(query=q, provider=name,
                     error=f"{name} could not be asked: {type(e).__name__}: {e}")

    results = _parse(name, data)
    truncated = len(results) > n
    return Found(query=q, provider=name, results=results[:n],
                 truncated=truncated)
