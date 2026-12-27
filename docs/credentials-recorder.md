# Record and renew test accounts

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · **Test accounts** · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

**Credentials → Provisioned test accounts** lists accounts the engagement created
or was given. Captured credentials are still listed separately above it.

## Record in Chromium

1. Select the engagement and choose **Record an account**, or **Record sign-in**
   on an existing account. **Sign in** is the default; choose **Sign up** only
   to create an account in the application. Enter the HTTP(S) origin and an
   account name, or select an existing account. For an existing account, the
   origin and certificate setting come from that account.
2. Leave **Accept an invalid TLS certificate from this origin** off for normal
   certificate verification. Turn it on only for an authorized test origin
   where you expect an invalid certificate, such as a staging site with a
   self-signed certificate. This accepts certificates Chromium would otherwise
   reject, including one for the wrong host. It does not widen origin scope or
   change TLS across the engagement. The account's **Certificate** switch
   shows its stored setting and restores verification when switched off.
   The UI enables changes for active accounts when you have project write
   access. A recording already open keeps the setting it started with.
3. Choose **Open browser**. The desktop may open automatically once the Ghost
   attaches; otherwise choose **Open desktop**. The dialog displays a real
   headed Chromium window, including its tabs and address bar. Click the viewer
   to focus it, then navigate, click, type, and scroll directly in Chromium.
   **Keep the login in the startup tab.** The recorder attaches to that tab
   only; actions and traffic in other tabs or popups do not appear in its
   trace. The trace panel shows counts, including server-reported omissions,
   without showing trace contents.
4. Complete the sign-up or sign-in, then choose **Finish recording**. Keep the
   dialog open while the Ghost sends the final trace. The success receipt shows
   the recording ID, purpose, and persisted event and omission counts. Choose
   **Open recordings** to see the saved entry for the account, or **Done** to
   return to the account list; the saved notice remains available there.
   **Cancel** abandons an unfinished recording. One desktop can attach per
   recording. After that desktop disconnects, its RFB session cannot be resumed:
   finish if you captured enough, or cancel and start a new recording.

## Inspect saved recordings

Every account row has a **Recordings** control. The history shows the purpose,
timestamp, trace counts, and validation result for each saved recording. Use
**Older recordings** to page through the account's history. A saved trace is
separate from the account's reusable sign-in flow, extracted reusable fields,
and current session.

A saved trace records what the browser observed, such as navigations, clicks,
form inputs, and bounded same-origin HTTP request and response data. It can
contain passwords, tokens, and other sensitive application data. The trace is
sealed using the report-blob encryption key. List results show metadata;
reading a trace is an explicit, audited operation for authorized project users.
Choose **View trace** to load it. Switch between **Interactions** and **HTTP
traffic**, then **Reveal details** on the relevant event. Copy only what you
need: the browser may deny clipboard operations, in which case visible text can
be selected manually. Closing the viewer discards its copy of the trace.
Treat the returned trace as sensitive and keep it out of ordinary task output,
notes, findings, and unapproved model contexts.

## Derive, validate, and renew a sign-in

A saved sign-in has two ways to prepare a test:

- **Prepare and test sign-in** chooses a sequence from recorded browser
  evidence without using a model. Confirm **Queue fresh sign-in test** to
  send the recorded credentials to the application. If the evidence is
  ambiguous, nothing is queued.
- **Review with agent** asks the configured project or site model to suggest
  a better sequence. It receives event indices, structural button, field and
  marker hints, and HTTP method/status/resource metadata. It does not receive
  URLs, selectors, field values, headers, response bodies, or cookies. Review
  never contacts the application. Inspect the draft's evidence references and
  either discard it or select **Test reviewed sign-in** and confirm the send.
  An unavailable provider does not produce a draft; use automatic preparation
  or an authorized MCP client instead.

In a private MCP session, project users can find a recording with
`list_test_recordings`, read its full event and HTTP evidence with
`get_test_recording`, and supply observed event references with
`save_test_signin_flow`. The raw trace tool is not available in shared web or
Slack chat. Keep MCP tool output private. A signup is never replayed; capture
an ordinary sign-in separately for an account created through signup.

Both preparation paths and the MCP write queue the same fresh-browser
validation. It does not use the account's retained cookie jar. A newly recorded
trace, a draft, and a queued test leave the working flow, sealed values and
session unchanged. Only a cookie-backed sign-in whose expected marker does not
also match the anonymous control promotes the proposed flow. The history shows
its task and verdict. An application denial, MFA, a cancelled test, or an
inconclusive result does not replace the last working version. While the test
is running, another browser replay for that account waits. Recording history
can be inspected without sending credentials.

An administrator deleting an account also deletes its sealed values, sessions
and linked recording traces. Non-sensitive recording history may remain.

Once a reusable sign-in exists and renewal is available, **Renew** queues a normal Ghost task. It may
verify the retained session first and replay sign-in if that session no longer
works. The **Session** column shows observed cookie expiry where available; the
application may invalidate the session sooner. An authorized agent can use
`get_test_session` to request verification or renewal and optionally visit a
protected path such as `/private/files`. Use a plain same-origin path without
query parameters or fragments. The bounded visit reports page facts and
structural counts, without handing the agent cookies or passwords. The visit
ends with the task.

## Host requirements and limits

Use the [normal Ghost binary installation on a Linux host](../ghost/README.md#binary) with
Chromium, Xvfb, x11vnc, xauth, and bubblewrap available to the Ghost. For the
native file chooser the host also needs GTK's icon themes and MIME database.
The host
must permit bubblewrap's user namespaces under the Ghost's launch context. On
hosts that already provide a suitable `chrome` AppArmor profile, the display
launcher can use `GHOST_DISPLAY_PREFIX="aa-exec -p chrome --"`; the recorder
requires isolation and has no unisolated fallback. Native recording with a
Docker-hosted Ghost is **untested**. The engagement must have an enrolled,
reachable Ghost with its tunnel connected, in-scope application origin, and a
configured report-blob encryption key.

The desktop WebSocket is scoped to the project, job, and recording operator. It
uses the Oddjob session cookie and an owner token in the first message, then
hands the authenticated socket to noVNC for binary RFB. It is not a general VNC
endpoint. Plain HTTP carries the viewer and its input without transport TLS at
the browser layer; the UI warns on an insecure browser context. That is separate
from certificate verification on the application Chromium visits.

Recording and replay are single-origin and assume cookie-backed sessions.
Cross-origin SSO, passkeys, storage-only sessions, and unattended MFA are out of
scope. Trace size limits, unstable page controls, and a missing or ambiguous
private marker can prevent a usable flow. The headed browser runs on an isolated
X display with an ephemeral profile and a restricted filesystem, and its
application traffic is subject to the recording's origin gate.
