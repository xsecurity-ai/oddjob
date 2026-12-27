---
name: MCP server review
description: Checks sign-in, tool inputs and token handling of a server that gives tools to AI agents. Use when a target exposes one or its source is available.
category: AI and LLM
keywords: [Model Context Protocol, tool poisoning, confused deputy, agent tools, token passthrough]
triggers:
  - fingerprint:modelcontextprotocol
  - fingerprint:mcp-server
  - fingerprint:oauth-protected-resource
roe_tier: active
version: "1.0.0"
---

# MCP server review

## When to use
The client runs a server that offers tools to AI agents over the Model Context Protocol (MCP), or its source is in the project. The server acts with its own credentials on requests written by a model, and a model repeats what it reads. So treat every tool argument as attacker-controlled.

For the application around the model, use `ai-app-security`.

## Find it
- Common paths: `/mcp`, `/sse`, `/.well-known/oauth-protected-resource`. Ask with one `httpx` task per host and compare with a made-up path.
- In source: `search_repository` for `mcp.tool`, `registerTool`, `tools/list`, `FastMCP`, `McpServer`.

## Does it need a sign-in?
Send an `initialize` request with `replay_request` and no token:

```
POST /mcp HTTP/1.1
Host: tools.acme.example
Content-Type: application/json
Accept: application/json, text/event-stream

{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"review","version":"1"}}}
```

If it answers, send `notifications/initialized`, then `tools/list`, with the `Mcp-Session-Id` header it returned. A tool list without a sign-in is worth reporting if the tools reach anything private.

**Do not call tools to see what they do.** Read each description and schema first. Call one only if it plainly reads and you use test data. Anything that writes, sends or runs needs a person.

## Review each tool

| Look at | Problem |
|---|---|
| Arguments | A free string that becomes a query, path, URL or command |
| Description | Text telling the model to do something unrelated, or to hide something |
| Name | Promises less than the code does: "search" that also deletes |
| Defaults | `recursive`, `force` or `all` on unless told otherwise |
| Output | Secrets, whole records, or text that outsiders wrote |

With source, trace each argument to its use as in `code-audit`. The usual flaws apply: injection, path traversal, and fetching internal addresses (`dcp-web-ssrf`).

## Whose permission is used?
1. **Per person or shared?** If the server holds one powerful credential, does it check what the calling person may do on every call? With two test accounts, ask as A for B's record.
2. **Token meant for it?** It must refuse a token issued for another service. Try one from your own test account for a different application.
3. **Token passed on?** A server that forwards the caller's token to another API is the confused deputy that the specification forbids. Look in source for the incoming `Authorization` header used in an outgoing request.
4. **Session identifier** used in place of a login: does another account's session identifier work?

## Transport
- A browser page must not be able to use it: send an `Origin` of `https://evil.example` and see if it is refused. This matters most for servers on a local address.
- A local server listening on all interfaces.
- Error answers that include stack traces or credentials.

## Text that turns into instructions
If a tool returns text an outsider can write, such as tickets, reviews or web pages, that text reaches the model. Show it with a harmless marker in a record you own. Report it with the tool that would make it dangerous: reading untrusted text **and** being able to send or change something, in one agent.

## What counts as proof
A request and answer showing data or an action the caller should not have. A strange tool description is an observation until it changes what an agent does.

## False positives
- A public server with public data by design.
- A tool list visible without sign-in when each call is refused.
- A command tool in a server that only its owner starts on their own computer.

## When to stop
One example per flaw. Stop at once if a call has an effect you did not expect, and tell a person.

## What to record
Server name and version from `initialize`, the tool list, each tool's reach, and the requests. Record rows that passed in the logbook.

Method drawn in part from secskills (trilwu/secskills, commit ca53957, MIT) and rewritten for Oddjob. See LICENSE-THIRD-PARTY.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
