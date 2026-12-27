# Native desktop recorder and trace contract

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · **Recorder contract** · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

The frontend embeds noVNC, the server relays the desktop over the sealed Ghost
BROWSER stream, and the Linux Ghost runs headed Chromium on a private Xvfb
display with x11vnc over a local socketpair. Chrome's normal address bar, tabs,
and other chrome are visible. **Only the startup tab is recorded:** the Ghost
attaches CDP to that page target; other tabs and popups are outside the trace.
Keep the login in the startup tab. See the [operator guide](credentials-recorder.md)
for installation and workflow. This document describes the implementation;
it does not establish live deployment or acceptance.

## Start a recording

`POST /api/credentials/accounts/record?project=CODE` requires project `user`
access. Example body:

```json
{
  "origin": "https://app.acme.example",
  "kind": "signin",
  "label": "Test account",
  "account_id": 12,
  "allow_invalid_tls": false
}
```

`kind` is `signup` (default) or `signin`. `label` is optional at start, at most
200 characters, and required by save unless a nonblank label was supplied at
start. Omit `account_id` to create an account on save. An existing account must
be active and belong to the same project and origin; a separate sign-in
recording may target an account created by signup. Start requires an in-scope
HTTP(S) origin, a configured report-blob key, and a suitable Ghost.

`allow_invalid_tls` is strictly boolean. If omitted, it defaults to `false`
for a new account or inherits the selected account's setting. An explicit
setting on the recording does not change an existing account's stored policy.
The job's value reaches the Ghost through the heartbeat's browser spec. A new
native account inherits the recording's setting; updating an existing account's
setting uses the certificate PATCH endpoint. Replay reads the account's policy
when planning; the flag applies to that application's origin, including fresh
validation, cookie verification, and protected visits. It does not widen scope.

The response includes `job`, `token`, `origin`, `agent_id`, `kind`, `label`,
`allow_invalid_tls`, `ws_path`, and `desktop_ws_path`. The token is issued at
start; put it in the first frame of each socket, never in the URL.

## Control socket

Open the returned `ws_path` (`/api/credentials/live?project=CODE&job=N`) with the
Oddjob session cookie and send `{"t":"auth","token":"…"}`. The server checks
project access, job ownership, and the token before opening the relay. Frames
are JSON in both directions.

| Server frame | Meaning |
| --- | --- |
| `{"t":"hello","job":7,"origin":"…","project":"CODE","kind":"signin"}` | Authorization succeeded; the relay is open. Viewer path comes from the POST response. |
| `{"t":"attached","agent":3}` | The Ghost attached its BROWSER stream. |
| `{"t":"slow","detail":"…"}` | The Ghost stream has not attached within the initial wait. |
| `{"t":"desktop_ready","viewer":"desktop"}` | The Ghost announced the native desktop. This does not establish that noVNC has connected. |
| `{"t":"trace","events":25,"dropped":0}` | Running counts only, sent on the first accepted event and then at multiples of 25 accepted events. |
| `{"t":"finish_ack"}` | The server accepted `finish`. Neither a completed trace nor a committed save is implied. |
| `{"t":"trace_end","events":42,"dropped":0}` | Final collection counts; contents are not sent. |
| `{"t":"saved","recording_id":7,"account_id":12,"label":"…","kind":"signin","has_trace":true}` | Save committed. `recording_id` identifies the job and its trace; `account_id` identifies the account. `kind` is the saved account's kind. |
| `{"t":"error","detail":"…","status":409}` | A refusal or failure. `status` is optional; protocol/auth refusals can close the socket. |
| `{"t":"bye","reason":"stopped"}` | Stop accepted. A `bye` can also report that the browser stream ended. |

The native client sends these commands:

- `{"t":"finish"}` requests the Ghost's final trace snapshot. Keep the control
  socket open; the Ghost finalizes once and sends `trace_end`. A failed write
  to a disconnected Ghost without a completed trace returns an error.
- `{"t":"save","label":"…","kind":"signin"}` requests persistence. It can
  follow `finish` immediately without waiting for either acknowledgement.
  `kind` and `account_id` may be omitted; if provided, they must match the job's
  selection. A label can override the start label. An optional `target_id`
  is checked in the selected project.
- `{"t":"stop"}` discards an uncommitted recording, asks the Ghost to stop,
  and gets `bye`. There is no server `stop` JSON frame on the control socket.
  Legacy controls are compatibility paths; a native desktop is driven over RFB.

The socket loop runs save in a separate task. For a native recording that is
finishing, save waits up to 15 seconds for trace completion **before** taking
its lock or the job row lock. Collection can therefore deliver `trace_end`
while save is waiting. Save then takes the recording lock, locks and re-reads
the job, resolves the project and user, and checks that the job is still open
and the trace complete and nonempty. Account changes, the sealed trace, and the
job's completion commit together. After the commit the server asks the Ghost
to stop and sends `saved`. A correctable save refusal rolls back and leaves the
control socket available; it does not reopen a native viewer. Stop or loss of
the control socket cancels any uncommitted save and tears down the relay. It
cannot undo a commit whose `saved` acknowledgement did not reach the client.
An abandoned job may still appear in metadata with no saved trace.

## Viewer socket and Ghost relay

Open the returned `desktop_ws_path`
(`/api/credentials/desktop?project=CODE&job=N&viewer=desktop`) after the control
relay exists. Send the same `auth` frame with the Oddjob cookie. A pre-attach
refusal sends a JSON `error` and closes the socket. On acceptance the server
sends `{"t":"ready","job":7,"origin":"…","viewer":"desktop"}` and then
requests `rfb_open` from the Ghost. **After `ready`, application messages are
binary RFB only.** A startup failure after `ready` closes with a WebSocket code
and reason; it does not send JSON into the RFB stream.

Load noVNC before opening this socket. Set `binaryType` to `arraybuffer` and
hand the open socket synchronously to noVNC on `ready`, before the first RFB
bytes arrive. x11vnc uses RFB `None` inside this already authenticated relay;
there is no public VNC listener or arbitrary Ghost, host, or port parameter.
The first accepted viewer consumes the attachment, even if the RFB handshake
later fails. A second attachment to that job is refused (`1008`). The control
socket is independent; if it remains open and enough trace was captured, the
operator can finish the recording after losing the viewer.

The Ghost receives the desired job and origin through heartbeat, starts the
isolated browser, and announces its BROWSER stream. There is no separate
native `start` command. The encrypted, job- and Ghost-bound stream carries
newline-delimited JSON:

| Direction | Messages |
| --- | --- |
| Server → Ghost | `{"a":"rfb_open"}`, `{"a":"rfb","data":"<base64>"}`, `{"a":"finish"}`, `{"a":"stop"}` |
| Ghost → server | `{"t":"desktop_ready"}`, `{"t":"rfb","data":"<base64>"}`, `{"t":"trace","event":{…}}`, `{"t":"trace_end","facts":{…},"cookies":[…]}`, `{"t":"error","detail":"…"}` |

Only complete lines are parsed; DATA chunk boundaries do not delimit messages.
The relay has a 4 MiB carry-buffer limit and bounded control and RFB queues.
Framing errors or queue overflow end the relay rather than skipping bytes in a
stateful stream. RFB bytes are routed only to the viewer. The Ghost's `finish`
snapshots the recording tab, collects origin cookies, and gives outstanding
HTTP body reads a bounded grace period before emitting `trace_end`. Stop or
stream teardown closes the Ghost session.

## Trace contents, caps, and access

The trace can include sensitive form values (including passwords and one-time
codes), headers, bodies, page text and selectors, and origin cookies. Trusted
click and input events come from the startup tab's top document. Other event
kinds are `navigation`, `http`, `page`, and `error`. HTTP events can include
method, URL, status, headers, MIME type, and bounded request and response bodies;
page events can include the location, title, and candidate selectors. The
capture is bounded and subject to observation and filtering, so it is not a
complete HTTP archive.

- The Ghost limits its trace to 2,000 events and bounds individual values and
  HTTP data before transfer. For example, input values are clipped to 512 bytes
  (16 for MFA-marked inputs) before adding a truncation marker; request and
  response body capture is bounded at 2,048 and 4,096 bytes respectively before
  server normalization.
- The server accepts up to 2,000 events **and at most 512 KiB of accumulated
  event JSON** (serialized event size plus one byte per accepted event).
  It clips event strings at 2,048 characters before appending a truncation
  marker, scrubs NULs, and bounds nested lists and maps. The final cookie jar is
  accepted only if it has at most 100 entries and its serialized envelope is
  at most 256 KiB. The **1 MiB** limit is the final document trim threshold,
  not the amount of event data a recording can retain. `dropped` counts the
  server's cap-driven event omissions and final trim, not every field clipped
  or event missed by the Ghost.
- The completed document is sealed with the existing report-blob key and AAD
  `oddjob-recording-trace:<job id>`. The job stores its size, event and omission
  counts, timestamp, and seal metadata. The final facts (including the stored
  `facts.judged` field) and cookies are evidence only: they do not authenticate
  the account or create a usable session. A native save for a new account
  leaves `flow = NULL` and the account `unrecorded`. Re-recording an existing
  account does not change its active flow or session.
  Legacy step saves follow a different path.

| API under `/api/credentials/accounts` | Project role | Result |
| --- | --- | --- |
| `GET /recordings?project=CODE&q=&limit=` | `readonly` | `{items, returned}` with metadata only, including trace counts, account label, and validation state. |
| `GET /recordings/{id}?project=CODE` | `user` | Metadata and the decrypted `trace` (`events`, `facts`, `cookies`, `dropped`); `Cache-Control: no-store`. A successful read is audited as `testaccount.trace.read`. |
| `PATCH /{account_id}/tls?project=CODE` | `user` | Accepts a strict boolean `allow_invalid_tls`; returns account metadata. Changes are audited as `testaccount.tls`. |
| `POST /recordings/{id}/review?project=CODE` | `user` | Ask the configured model for a read-only draft, from structural interaction and HTTP metadata; no raw trace data or application requests. |
| `POST /recordings/{id}/signin?project=CODE` | `user` | Stage a proposed sign-in and queue fresh validation. |

`list_test_recordings` lists metadata. In a private MCP session,
`get_test_recording` gives zero-based `i` indices and indicates one-time inputs
without returning the raw cookie jar through the tool. Treat the trace as
sensitive. Shared web and Slack chats do not offer the raw trace tool. The
explicit UI review uses the configured agent provider with no general tools or
application writes. Draft actions are references into the saved evidence.

## Derive and validate a sign-in

A derive request contains `steps` referencing indexed events from a **sign-in**
trace, or `{ "auto": true }` to derive the steps automatically. A recording
already linked to an account uses that account and its label by default. A signup trace is refused
for derivation and never replayed. An account originally created by signup can
receive a runnable flow derived from a **different sign-in recording**. A saved
sign-in already linked to an active same-origin sign-in account uses that
account by default.

| Step shape | Effect |
| --- | --- |
| `{"navigation": i}` | Navigate to an observed HTTP(S) URL on the account origin. The flow must start with observed navigation; derivation can insert one from the trace. |
| `{"fill": i, "name":"login.password"}` | Use the observed input selector and seal its captured value under the supplied name. One-time inputs and missing values cannot be recurring fills. |
| `{"click": i}` | Use the selector from an observed click. |
| `{"human": i}` | Use an observed input as a human checkpoint, without replaying its one-time value. |
| `{"page": i, "selector":"#who"}` or `{"check": i, "selector":"#who"}` | Check the recorded page's exact URL and an observed selector candidate. Either accepts `marker_index` instead of `selector` to select an observed candidate by ordinal. `page` waits then navigates to the URL; `check` waits but does not reload. At least one proving check is required. |

The candidate and its sealed values are staged with a `browser_replay` task
with `force_fresh: true` and `recording_id`. It carries no held-session grant.
The sealed result promotes the candidate, along with a new session, only after
a fresh replay verifies a cookie-backed private marker against an anonymous
control. Other verdicts preserve the existing flow, secret values and session.
A recording's validation is `none`, `pending`, `passed`, `failed` or `unknown`.
Follow `replay_task_id` for its attempt rather than conflating it with the active
flow's validation. Normal renewal can verify a held
session or replay the sign-in; a protected visit uses a verified session and
returns bounded page facts without disclosing session material to the caller.
