# Scanners and tools

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · **Scanners and tools** · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

What a [Ghost](../ghost/README.md) runs, and the task arguments that change it.
You set them in the task dialog, in `task_ghost`'s `args` or over the API.

| Runs as a program | Built into the Ghost |
|---|---|
| nmap, masscan, nuclei, Chromium | amass, httpx, katana, gobuster, dnsx, virtual-host discovery, TLS checks, DNS and reverse lookups, [Oddjob's own checks](#oddjobs-own-checks) |

A Ghost installs missing programs at startup, from a fixed list that the server
checks too. It tells Oddjob what it could not get, and is not offered work that
needs it. A task addressed to that Ghost by name fails at once with the reason.

## nmap: which NSE scripts run

A scan with version detection (`-sV`) also runs NSE scripts. `scripts` chooses
which:

| `scripts` | Adds |
|---|---|
| `curated` (default) | Oddjob's set: `default`, `safe`, `vuln`, TLS and SMB checks, `smtp-open-relay`, and `mysql-empty-password` and `ms-sql-empty-password`, **which try to log in** |
| `banner` | `--script banner` only |
| `none` | nothing |

In a scan the assistant or an MCP client asks for, the checks that try a login are left
out: both `empty-password` scripts, `mysql-vuln-cve2012-2122` and `snmp-*`. The task's
summary says so. A scan you start and standing orders run them.

Use `none` or `banner` when the rules of engagement say "version or banner only".
With either, `aggressive` and an `extra` containing `--script`, `-sC` or `-A` are
refused.

- `aggressive` adds `-O -A`. Without raw sockets it adds only `-sC`, and the task
  says that OS detection was skipped.
- The **nmap new hosts** standing order sets `aggressive` on its TCP scans. Turn
  that off with `nmap_aggressive`.
- A `udp` task without `ports` scans the 100 most common UDP ports.

## IPv6 targets

Write an address as `2001:db8::1`, `[2001:db8::1]:8443` or
`https://[2001:db8::1]/`. A Ghost [without working IPv6](ghosts.md#ipv6) leaves
such targets out and lists them as `NOT TESTED`; if nothing is left, the task
fails.

| Tool | |
|---|---|
| nmap | IPv6 targets run as a second scan, with `-6` |
| masscan | It sends IPv4 only. IPv6 targets get a connect scan at the same rate: no UDP, and no large ranges |
| vhost | An IPv6 address needs `domain` |
| Script proofs | The network limits cover both families. `POC_HOST` has no brackets, so build an address from `POC_URL` |
| Callbacks | `{{callback_host}}` is the Ghost's IPv6 address when every target is one |

## httpx

It records everything one exchange can show: status, title, server, technologies,
hashes, certificate, CDN and redirects, with the request and response.

| Argument | Default | |
|---|---|---|
| `fingerprint` | `true` | Favicon hash and JARM |
| `http2` | `true` | One extra request |
| `follow_redirects` | `host` | `none`, or `all`, **which can leave the scope** |
| `pipeline`, `vhost` | `false` | More traffic |
| `max_body`, `body_budget` | 1 MB, 32 MB | Per response, and per task |
| `threads`, `rate`, `timeout_s` | `50`, `150` a second, `10` | |
| `extra` | | More httpx flags, from the list below. Another one is refused when you queue the task. |

Options that contact third parties, or every name in a certificate, are never on
by default.

Flags `extra` takes:

- **Which answers to keep:** `-mc`, `-fc` (status), `-ml`, `-fl` (length), `-ms`,
  `-fs` (text), `-mr`, `-fe` (regex). The task says how many answers they removed.
- **What to ask:** `-ports`, `-path`, `-x`, `-sni`, `-vhost`, `-pipeline`, `-pa`,
  `-tls-probe`, `-csp-probe`, `-asn`, `-nf`, `-nfs`, `-ldp`.
- **How:** `-threads`, `-rl`, `-timeout`, `-retries`, `-maxr`, `-maxhr`, `-fr`.
- **What to take out:** `-er`, `-ep`, `-hash`.

Flags for output that is always on, such as `-title`, are accepted and change
nothing. Headers go in `headers`, not `-H`.

A task names every target it got no answer from, and why. One that ends with no
result and nothing filtered out is `failed`, not `done`.

## gobuster and virtual hosts

`gobuster` asks for paths from a wordlist, and `vhost` for host names. Many sites
answer a name that does not exist with something other than `404`: a login page,
a `403`, or their home page. Before the wordlist, the Ghost asks for a few random
names (at most 20 requests, inside the task's rate, timeout and headers) and
learns what "not found" looks like there. Answers that match are left out.

- The filter is the narrowest that works: where the redirect goes, or the page's
  text with the path, tokens and times removed, or status and length together.
  It never hides a whole status code.
- `not_found_filter` in the output, and the task's summary, say what was left
  out and how many answers matched.
- Redirects are followed on the same host only. One to another host is itself
  the answer.
- A site's certificate is not checked unless the task sets `verify_tls`, which
  makes an invalid one an error. TLS 1.0 and 1.1 are used only when the site
  offers nothing newer.

When a real page could not be told from a missing one, the task ends as **not
tested**, with the reason. That is not a failure, and it is not "nothing found".
It happens when:

- the answers to random names have nothing in common;
- everything is refused, or sent to another host;
- the home page looks like the "not found" page, and no path differed from it;
- the site starts to answer everything the same way during the run. The Ghost
  stops, and what it found before that is kept and imported.

A task that is not tested is not retried by itself. Standing orders leave the URL
alone for 7 days, then may try it again. To run it again sooner, use
**Retry** on the task, or `retry_ghost_task`. The web discovery dialog,
`GET /api/targets/web-pending` (`not_tested`) and the `scan_coverage` tool list
these URLs.

An older Ghost still reports such a site as failed, with an error that contains
`for non existing urls`. After updating the Ghosts, queue those tasks again with
`POST /api/ghosts/tasks/retry` or `retry_ghost_tasks`, passing `kind` `gobuster`
and `error_contains` `for non existing urls`.

## amass

| Argument | Default | |
|---|---|---|
| `mode` | `passive` | `active` sends traffic to the target's own systems |
| `recursive` | `true` | Follow what the sources turn up |
| `max_dns_queries` | `20000` | In flight at once |
| `resolvers` | eight public ones | Named on purpose: a host's own resolver may give internal answers |
| `resolvers_qps` | `100` | For each resolver |
| `timeout_seconds` | `2700` | A run that is cut off still reports what it found |

Add API keys for passive sources under **Site Config → Amass data sources**.

## screenshot

It captures a page in headless Chromium. The image includes Chromium. The Ghost
does not install a browser, so a host without one is not offered these tasks.

- A browser runs the page's JavaScript, so this counts as **state-changing** and
  a read-only project refuses it. The same goes for `nmap`, `nuclei` and `katana`.
- Allow 512 MB for each task.

## browse

It runs one short script of steps in a new headless Chromium, for a page that needs
JavaScript, a form or a multi-step flow. The assistant and MCP queue it with
`browse_page` and read it with `browse_result`; the route is `POST /api/web/browse`.
The ordinary task route refuses the kind.

| Step | Fields |
|---|---|
| `goto` | `url`, a full URL |
| `click` | `selector` |
| `type`, `select` | `selector`, `value` |
| `press` | `key`, a named key such as `Enter` |
| `wait_for` | `selector` or `text`, `timeout_ms` |
| `read` | `selector`, or the whole page |
| `links`, `forms`, `screenshot` | none |

A selector is CSS, or `text=Save` for a control by its exact text. There is no step
for JavaScript, files or browser flags. A script has at most 25 steps, 120 seconds,
150 requests and 3 screenshots, and stops at the first step that fails.

The answer has each step, the last page's address, title, text and controls with
selectors for the next script, console errors and the requests the page made.
Up to 60 exchanges are saved under **Web** with the source `browse:<who>`, and
screenshots with them, one for each URL.

- **One origin.** A script stays on the scheme, host and port of its URL. Redirects,
  frames, scripts, images and new windows elsewhere are blocked and listed.
- **Read-only scripts send only GET and HEAD.** With `click`, `type`, `select` or
  `press` a script can send anything, so for a model it
  [waits for a person](reference-agent.md#the-server-stops-it).
- **It never signs in.** It does not type into a password or code field, and a
  request that carries one is not sent. The project's stored sign-in and headers are
  not used either.
- A browser runs the page's JavaScript, so it counts as **state-changing**, like
  `screenshot`. Requests go out one at a time at the project's rate, so a page with
  many files can take its whole time under a quiet noise profile.
- It needs a Ghost from 0.22.1 with Chromium and a direct connection. An older one, or
  one that goes out through `HTTP_PROXY`, is not given these tasks.
- Allow 512 MB for each task. A task that failed is not sent to another Ghost.
- Certificates are not checked. Content inside frames and shadow DOM is not read.

## Oddjob's own checks

| Kind | What it checks | What it sends |
|---|---|---|
| `params` | Parameters a page accepts that nothing links to | Up to 150 GET requests a page |
| `xss` | Whether a parameter's value runs as script | GET requests with a harmless marker, then the page in a browser |
| `jwt` | What a captured JSON Web Token says of itself: algorithm, expiry, missing claims | Nothing |
| `jwt_active` | Whether the page the token was used on checks its signature | Read-only requests with unsigned copies of it |
| `graphql` | Schema, field suggestions, batching, alias and depth limits | A few small queries, never a mutation |
| `smb_shares` | File shares a sign-in without a user name can list | One SMB 2 or 3 session a host. SMB 1 is not supported. |

Each target ends as found, not found or could not test, with the reason. The
timeline keeps the three apart. A finding is filed only when the check saw it
happen.

| Argument | For | |
|---|---|---|
| `targets` | all | Full URLs. `smb_shares` takes a host or `host:port`. |
| `rps` | all but `jwt` | Requests a second, at most `10`. Default: the project's noise profile. |
| `max_requests` | all but `jwt` | For each target |
| `web_id` | `jwt`, `jwt_active` | The captured request that holds the token. Its URL is the one target. |

- **Tokens are not stored on a task.** A token in the arguments is refused.
  Oddjob reads it from the captured request when a Ghost takes the task.
- **Certificates are checked first.** If a host's certificate is not valid, the
  other checks go on without the project's stored sign-in and headers, and the
  result says so. `jwt_active` stops there: it never sends a token to a host that
  cannot prove its name.
- **`xss` needs a direct connection.** On a Ghost that goes out through
  `HTTP_PROXY` or `HTTPS_PROXY`, its browser would show another source address,
  so the Ghost is not offered the kind. The other web checks use that proxy.
- `xss` lets its browser reach the page's own origin only, by GET and HEAD.
- None of them guesses a password or a key, opens a file or writes.

### Run them as things are found

Five standing orders queue these checks. All are off by default. The kitchen sink
does not turn them on.

| Order | Field | Runs when |
|---|---|---|
| **Find hidden parameters** | `auto_params` | a crawl finds a page |
| **Check GraphQL endpoints** | `auto_graphql` | a GraphQL address is seen |
| **List Windows file shares** | `auto_shares` | port 445 is open |
| **Confirm script injection** | `auto_xss` | a page has parameters |
| **Check web tokens** | `auto_jwt`: `off`, `passive`, `active` | a captured request or answer holds a token. `passive` runs `jwt`; `active` adds `jwt_active`. |

- The same page, endpoint, kind of token or host is checked once. A page that
  gains a parameter is checked for script injection again.
- At most 50 tasks of a kind wait, and 500 start in a day, for each project.
- All but `jwt` need an impact ceiling of **state-changing** or higher.
- A target that could not be tested is not tried again by itself.

## The live browser

For recording a sign-in, an operator can drive a real Chromium window on the
Ghost. It runs on a private display inside a bubblewrap sandbox, and there is no
way to turn the sandbox off. To use it, see
[Test accounts](credentials-recorder.md).

It needs a Ghost installed directly on Linux. The Docker image lacks the packages
and is untested for this. On Ubuntu 24.04:

```bash
sudo apt-get install -y xvfb x11vnc xauth bubblewrap
export GHOST_BROWSER=/path/to/chrome      # or have Chromium on PATH
```

Ubuntu 24.04 blocks the namespaces that bubblewrap needs. The Ghost uses the
distribution's `chrome` AppArmor profile when there is one, or set
`GHOST_DISPLAY_PREFIX="aa-exec -p chrome --"`.

To check a host, from `ghost/`:

```bash
CHROME=/path/to/chrome go test ./internal/desktop ./internal/shell
```
