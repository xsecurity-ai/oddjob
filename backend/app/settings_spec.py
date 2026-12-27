"""Declarative site-configuration spec.

The API serves this to the UI, which renders the form from it. Adding a
setting means adding one entry here — no new endpoint, no new form field, no
migration.
"""
from __future__ import annotations

from .amassargs import spec_entries as _amass_spec_entries

SPEC = [
    # ---------------------------------------------------------------- site
    {"key": "site.name", "group": "Site", "label": "Site name",
     "type": "text", "default": "Oddjob"},
    {"key": "site.base_url", "group": "Site", "label": "Base URL",
     "type": "text", "default": "http://127.0.0.1:8000",
     "help": "The canonical address of this deployment, e.g. "
             "https://oddjob.corp.example. Links in emails are built from "
             "it — a wrong value makes magic-link sign-in unusable, because "
             "the link goes somewhere the recipient cannot reach. It also "
             "drives the security headers: serving it over https turns on "
             "HSTS and marks cookies Secure."},
    {"key": "site.extra_origins", "group": "Site",
     "label": "Additional allowed origins", "type": "text", "default": "",
     "help": "Comma separated. Only needed when a browser loads the UI from "
             "somewhere other than the base URL — a separate dev server, or "
             "a second hostname. Each one is permitted to send credentialed "
             "requests, so keep the list short."},
    {"key": "site.hsts_days", "group": "Site",
     "label": "HSTS max-age (days)", "type": "number", "default": 365,
     "help": "Only sent when the base URL is https. 0 disables it. A browser "
             "that has seen this header refuses to talk to the host over "
             "http for that long, which is the point and also why it is not "
             "something to switch on casually behind a proxy you do not "
             "control."},
    {"key": "site.frame_ancestors", "group": "Site",
     "label": "Allow framing by", "type": "text", "default": "",
     "help": "Empty means nothing may frame this app, which is the right "
             "answer unless you are embedding it. Set an origin to permit "
             "one."},
    {"key": "vulnfeed.enabled", "group": "Site",
     "label": "Keep exploit and CVE data current", "type": "bool",
     "default": False,
     "help": "Syncs Exploit-DB and NVD into this database daily, so a "
             "version can be matched against public exploits WITHOUT "
             "sending that version to anybody. Off by default because the "
             "first NVD sync fetches about 290,000 records and some "
             "deployments have no outbound internet at all."},
    {"key": "vulnfeed.nvd_api_key", "group": "Site",
     "label": "NVD API key", "type": "secret",
     "help": "Optional, and free from nvd.nist.gov. Without one NVD allows "
             "5 requests per 30 seconds, which makes a first sync take "
             "hours; with one it allows 50."},
    # --------------------------------------------------------- geoip
    {"key": "geoip.enabled", "group": "Site",
     "label": "Geolocate addresses (MaxMind GeoLite2)", "type": "bool",
     "default": False,
     "help": "Looks up which country, city and network an address belongs "
             "to, using databases this installation downloads with your own "
             "MaxMind licence key. Lookups are LOCAL — no address from the "
             "engagement is ever sent to MaxMind. The only outbound request "
             "is for the database files themselves, which carry no addresses "
             "with them. Needs a free GeoLite2 account."},
    {"key": "geoip.account_id", "group": "Site",
     "label": "MaxMind account ID", "type": "text", "default": "",
     "help": "The numeric account id from your MaxMind account page, e.g. "
             "123456. Used with the licence key as HTTP basic auth on the "
             "download."},
    {"key": "geoip.license_key", "group": "Site",
     "label": "MaxMind licence key", "type": "secret",
     "help": "From your MaxMind account. Stored here rather than in a file "
             "on the host, and never written to a log or an audit entry."},
    {"key": "geoip.editions", "group": "Site",
     "label": "GeoLite2 editions", "type": "text",
     "default": "GeoLite2-ASN GeoLite2-City GeoLite2-Country",
     "help": "Space or comma separated, matching the EditionIDs line in "
             "MaxMind's own GeoIP.conf. City answers country too and is "
             "27 MB against Country's 3 MB, so an installation that only "
             "wants a country code can drop it."},
    # ------------------------------------------------- socks proxy
    # The only listener in this product that carries somebody else's
    # traffic. Off, bound to loopback, and saying so where it is
    # switched on rather than in a docstring nobody opens.
    {"key": "proxy.enabled", "group": "Site",
     "label": "SOCKS5 proxy through ghosts", "type": "bool",
     "default": False,
     "help": "Lets an operator point a browser at Oddjob and have the "
             "requests come out of a Ghost — inside the estate, from the "
             "address the client already sees. READ THIS BEFORE ENABLING: "
             "this is a proxy INTO a client's network. Every connection "
             "needs a per-ghost credential, is ruled on by the scope gate "
             "and is recorded, and each ghost must be switched on "
             "separately — but if a credential leaks, whoever has it "
             "reaches whatever that ghost reaches. Off until somebody "
             "decides otherwise."},
    {"key": "proxy.bind", "group": "Site",
     "label": "Proxy listen address", "type": "text",
     "default": "0.0.0.0",
     "help": "Which interface the listener binds INSIDE the container — "
             "not on the host. That distinction is the whole of this "
             "setting and it reads backwards: 127.0.0.1 here is the "
             "CONTAINER's loopback, and Docker forwards a published port "
             "to the container's bridge address, so a published 8443 "
             "finds nothing listening and every connection is reset. "
             "That is exactly what happened: the port looked open on the "
             "host, `ss` showed it LISTEN, and nothing answered. "
             "0.0.0.0 is therefore the default for a containerised "
             "deployment, and it does NOT publish anything — what the "
             "outside can reach is decided by the ports mapping in "
             "docker-compose.yml, which binds the host's 127.0.0.1 "
             "unless PROXY_BIND_ADDRESS says otherwise. Running Oddjob "
             "directly on a host rather than in a container is the case "
             "where 127.0.0.1 here means what it looks like it means."},
    {"key": "proxy.port", "group": "Site",
     "label": "Proxy port", "type": "number", "default": 8443,
     "help": "Not 443. A browser pointed at a SOCKS proxy speaks raw "
             "SOCKS5 — no TLS, no SNI — and nginx routes 443 by SNI, so "
             "there is nothing for it to match on and the two cannot "
             "share a port without a demuxer nginx does not have. This "
             "port carries SOCKS5 and plain CONNECT, the second for an "
             "nginx in front that has already removed the TLS. CONNECT "
             "inside TLS has its own port, below."},
    {"key": "proxy.tls_port", "group": "Site",
     "label": "Proxy TLS port", "type": "number", "default": 8444,
     "help": "A SECOND port, which answers CONNECT inside TLS. Only "
             "listens when a certificate is configured below. It is "
             "separate from the plain port rather than sharing it, and "
             "that is not a preference: telling SOCKS and TLS apart "
             "means reading the first byte, and a TLS handshake cannot "
             "survive having its first byte read by anything else — the "
             "ClientHello is incomplete and the handshake hangs for "
             "ever. Here asyncio wraps the socket from byte zero."},
    {"key": "proxy.tls_cert", "group": "Site",
     "label": "Proxy TLS certificate", "type": "text", "default": "",
     "help": "Path, inside the container, to a certificate for this "
             "host. Setting it turns on CONNECT-over-TLS on the "
             "proxy TLS port, which is what lets a browser be pointed straight at "
             "Oddjob instead of through an SSH tunnel: the credential "
             "then travels inside TLS instead of in clear, which is "
             "what SOCKS5 cannot offer. It must be a certificate the "
             "browser already trusts — there is no click-through for a "
             "proxy the way there is for a page. Empty means SOCKS "
             "only, reachable through a tunnel."},
    {"key": "proxy.tls_key", "group": "Site",
     "label": "Proxy TLS key", "type": "text", "default": "",
     "help": "Path, inside the container, to the private key for the "
             "certificate above. Both must be set or neither does "
             "anything."},
    # ----------------------------------------- certificate transparency
    # The one source here that SENDS something. Everything else in
    # this file either stays local (geoip looks up a database this
    # host downloaded) or fetches a feed that carries no engagement
    # data with it (NVD). A CT query names the client.
    #
    # So the help text says what leaves, where it goes, and who has
    # to agree first -- in the place somebody turns it on, not in a
    # module docstring they will never open.
    {"key": "ct.enabled", "group": "Site",
     "label": "Certificate Transparency lookups", "type": "bool",
     "default": False,
     "help": "Finds hostnames from public certificate logs — including "
             "hosts that never resolved publicly and long-dead hosts whose "
             "infrastructure is still up, which nothing else here can see. "
             "READ THIS BEFORE ENABLING: unlike every other source in "
             "Oddjob, a lookup SENDS THE CLIENT'S DOMAIN NAME to a third "
             "party, which logs it. That is customer data leaving for an "
             "external service, so it needs the same approval any other "
             "vendor would — an engagement signoff covers testing the "
             "client, not onboarding a supplier. Off until somebody "
             "decides otherwise."},
    {"key": "ct.source", "group": "Site",
     "label": "Certificate Transparency source", "type": "text",
     "default": "",
     "help": "Which third party the domain is sent to. Deliberately has no "
             "default: choosing it IS the decision. Currently supported: "
             "crt.sh, certspotter — or both, comma-separated "
             "(\"crt.sh,certspotter\"), which asks each and merges what "
             "they find. Names found are reported for a person to rule on and "
             "are never turned into targets on their own — a shared or "
             "wildcard certificate names other people's hosts, and a name "
             "in a log is not evidence anybody agreed to be scanned."},
    {"key": "ct.certspotter_key", "group": "Site",
     "label": "Cert Spotter API key", "type": "secret",
     "default": "",
     "help": "Optional. Cert Spotter answers without a key at a low hourly "
             "rate; a key from sslmate.com raises it. Only used when "
             "certspotter is a Certificate Transparency source."},
    {"key": "archive.enabled", "group": "Site",
     "label": "Archived-URL lookups", "type": "bool",
     "default": False,
     "help": "Finds paths a site used to serve, from public web archives — "
             "the admin panel that was unlinked rather than deleted, the "
             "API version nobody retired. gobuster guesses paths, katana "
             "follows links and httpx confirms them; all three need the "
             "path to be reachable now, so none of them can see these. "
             "READ THIS BEFORE ENABLING: like Certificate Transparency, a "
             "lookup SENDS THE CLIENT'S DOMAIN NAME to a third party, "
             "which logs it. That is customer data leaving for an external "
             "service and needs the same approval any other vendor would — "
             "an engagement signoff covers testing the client, not "
             "onboarding a supplier. Off until somebody decides "
             "otherwise."},
    {"key": "archive.source", "group": "Site",
     "label": "Archive source", "type": "text", "default": "",
     "help": "Which third party the domain is sent to. Deliberately has no "
             "default: choosing it IS the decision. Currently supported: "
             "web.archive.org, urlscan.io. URLs found are reported for a "
             "person to rule on and are never crawled on their own — an "
             "archive records what a crawler saw, not what anybody "
             "authorised, and a path that existed in 2019 may be gone."},
    # ------------------------------------------------- agent web search
    # The one source here that lets the AGENT reach the live web. Like CT
    # and the archive lookups it SENDS a query to a third party, and the
    # query is written by a model reading engagement data -- so it carries
    # the same warning, in the same place, and is off until somebody
    # decides otherwise. What comes back is untrusted text; the agent tool
    # frames every snippet as data rather than instructions.
    {"key": "websearch.enabled", "group": "Site",
     "label": "Let the agent search the web", "type": "bool",
     "default": False,
     "help": "Gives the in-product agent (and MCP callers) a tool to "
             "research CVEs, exploits and vendor advisories mid-triage, "
             "backed by a search provider you configure below. READ THIS "
             "BEFORE ENABLING: a search SENDS A QUERY to a third-party "
             "provider, and the query is written by a model reading this "
             "engagement's data -- it may name the client's hosts or "
             "software. That is customer context leaving for an external "
             "service, which needs the same approval any other vendor "
             "would. Off until somebody decides otherwise. Everything "
             "Oddjob matches against local Exploit-DB/NVD still needs none "
             "of this."},
    {"key": "websearch.provider", "group": "Site",
     "label": "Search provider", "type": "select",
     "options": ["brave", "tavily", "openai"], "default": "brave",
     "help": "Which third party the query is sent to. brave = Brave Search "
             "API, tavily = Tavily, openai = any OpenAI-compatible search "
             "relay (a POST taking a query, returning title/url/content), "
             "for a self-hosted or proxied service -- set its address in "
             "Search endpoint below."},
    {"key": "websearch.api_key", "group": "Site",
     "label": "Search API key", "type": "secret",
     "help": "The key for the chosen provider. Stored here rather than in "
             "a file on the host, write-only like every other secret, and "
             "never written to a log or an audit entry."},
    {"key": "websearch.base_url", "group": "Site",
     "label": "Search endpoint (optional)", "type": "text", "default": "",
     "help": "Overrides the provider's default URL. REQUIRED for the "
             "openai relay, which has no canonical host; optional for "
             "brave and tavily, e.g. to point at a cache or regional "
             "endpoint."},
    {"key": "websearch.max_results", "group": "Site",
     "label": "Results per search", "type": "number", "default": 5,
     "help": "How many hits one search returns. Kept small on purpose: the "
             "agent re-sends every tool result on every later turn of a "
             "shared thread, so a large page is paid for again and again. "
             "Capped at 10 whatever is set here."},
    {"key": "websearch.egress_proxy", "group": "Site",
     "label": "Search egress proxy (optional)", "type": "text",
     "default": "",
     "help": "A proxy URL (http://host:port or socks5://host:port) that "
             "ONLY the search tool's outbound calls go through, so search "
             "traffic can leave from a different address than the rest of "
             "Oddjob. Empty means the ordinary egress."},
    {"key": "report.blob_key", "group": "Site", "type": "secret",
     "label": "Report attachment encryption key",
     "help": "AES-256-GCM key for report attachments, as 64 hex characters or "
             "base64 for 32 bytes. SUPPLIED BY YOU and never generated here: a "
             "key this tool invented would sit beside the data it protects, and "
             "a key you lose makes every stored attachment unreadable. Only used "
             "when ODDJOB_REPORT_KEY is not set in the environment (the "
             "environment wins, so a container can be given one without it "
             "reaching the database). EMPTY MEANS ATTACHMENTS ARE STORED PLAIN, "
             "and the Reports screen says so on every file it shows."},
    {"key": "audit.retain_days", "group": "Site",
     "label": "Audit retention (days)", "type": "number", "default": 7,
     "help": "How long /audit/<type>/<format> keeps entries, where type is "
             "ui, backend, middleware or ghost. This table grows with "
             "traffic rather than with the engagement, so it is swept at "
             "startup and once a day. 0 or less is treated as the default "
             "rather than as 'keep nothing' — a window of zero would "
             "delete the entry recording the change that set it."},
    {"key": "tasks.output_retain_days", "group": "Site",
     "label": "Task output retention (days)", "type": "number", "default": 14,
     "help": "How long a finished task keeps its raw body — the scanner "
             "stdout, stderr and the parsed import result. These TOAST into "
             "gigabytes (the largest thing in the database), so they are "
             "dropped from done/cancelled tasks past this window; the task "
             "row, its status and summary stay. Failed tasks are exempt — "
             "their output is the only account of how they failed. Swept at "
             "startup and once a day. 0 or less is treated as the default "
             "(14) rather than 'keep nothing'."},
    {"key": "trash.retention_days", "group": "Site",
     "label": "Trash retention (days)", "type": "number", "default": 30,
     "min": 0, "max": 365,
     "help": "How long a deleted target, finding or report can be restored, "
             "from 0 to 365 days. A project can set its own. 0 keeps nothing: "
             "a delete is permanent at once. Lowering it removes what is now "
             "too old at the next hourly purge, after you confirm. The items "
             "hold everything the record held, secrets and captured traffic "
             "included."},
    {"key": "events.retain_days", "group": "Site",
     "label": "Activity event retention (days)", "type": "number",
     "default": 0,
     "help": "The per-target activity feed grows with traffic, not with the "
             "engagement. Set a window to prune events older than it. "
             "0 (the default) keeps them for ever — deleting activity "
             "history is a deliberate choice, not something a deploy makes."},
    {"key": "agent_debug_logs.retain_days", "group": "Site",
     "label": "Ghost debug-log retention (days)", "type": "number",
     "default": 0,
     "help": "Ghost debug lines accumulate a row per event. Set a window to "
             "prune older ones; 0 (the default) keeps them for ever."},
    {"key": "task_resource_samples.retain_days", "group": "Site",
     "label": "Task resource-sample retention (days)", "type": "number",
     "default": 0,
     "help": "Per-task CPU/RAM samples. Set a window to prune older ones; "
             "0 (the default) keeps them for ever."},

    {"key": "llm_call_contents.retain_days", "group": "Site",
     "label": "Model prompt and reply retention (days)", "type": "number",
     "default": 30,
     "help": "What each model call was sent and answered, with credentials "
             "masked, for Agent, Usage. Older text is deleted at startup and "
             "once a day; the usage row and its token counts stay. 0 records "
             "none and deletes what is there at the next sweep."},

    # ------------------------------------------------------------ identity
    {"key": "auth.allow_self_registration", "group": "Identity",
     "label": "Allow self-registration", "type": "bool", "default": False,
     "help": "Off: only an administrator creates accounts. Google sign-in is "
             "governed separately below."},
    {"key": "auth.google_enabled", "group": "Identity", "label": "Google SSO enabled",
     "type": "bool", "default": False,
     "help": "Cannot be switched on until Test passes — otherwise the sign-in "
             "button appears for everyone and fails for everyone."},
    {"key": "auth.google_client_id", "group": "Identity", "label": "OAuth client ID",
     "type": "text", "default": "",
     "help": "From the Google Cloud console. Falls back to "
             "ODDJOB_GOOGLE_CLIENT_ID when left empty."},
    {"key": "auth.google_client_secret", "group": "Identity",
     "label": "OAuth client secret", "type": "secret",
     "help": "Falls back to ODDJOB_GOOGLE_CLIENT_SECRET when never set."},
    {"key": "auth.google_domains", "group": "Identity",
     "label": "Allowed email domains", "type": "text", "default": "",
     "help": "Comma separated, e.g. acme.example. EMPTY MEANS ANY GOOGLE "
             "ACCOUNT CAN REGISTER — they join no groups and see nothing, but "
             "they do get an account."},
    {"key": "auth.google_redirect_uri", "group": "Identity",
     "label": "OAuth redirect URI", "type": "text",
     "default": "http://127.0.0.1:8000/api/auth/google/callback",
     "help": "Must match exactly what is registered in the Google console."},

    # ---------------------------------------------------------------- smtp
    {"key": "smtp.host", "group": "Email (SMTP)", "label": "Host", "type": "text", "default": ""},
    {"key": "smtp.port", "group": "Email (SMTP)", "label": "Port", "type": "number",
     "default": 587},
    {"key": "smtp.security", "group": "Email (SMTP)", "label": "Security", "type": "select",
     "options": ["starttls", "tls", "none"], "default": "starttls"},
    {"key": "smtp.username", "group": "Email (SMTP)", "label": "Username",
     "type": "text", "default": ""},
    {"key": "smtp.password", "group": "Email (SMTP)", "label": "Password", "type": "secret"},
    {"key": "smtp.from_address", "group": "Email (SMTP)", "label": "From address",
     "type": "text", "default": "", "help": "Used for invitations and magic sign-in links."},

    # ------------------------------------------------------------- database
    {"key": "db.external_url", "group": "Database",
     "label": "Customer Postgres connection string", "type": "dsn",
     "help": "postgresql://user:password@host:5432/dbname — or the libpq "
             "keyword form. The password is masked everywhere it is shown; "
             "the host, user and database stay visible so you can see what "
             "you are pointed at. Test must pass before it can be saved."},
    {"key": "db.external_note", "group": "Database", "label": "Note",
     "type": "text", "default": "",
     "help": "Free text — whose database this is, who to ask, ticket number."},

    # ---------------------------------------------------------------- agent
    {"key": "agent.poc_approval", "group": "Agent",
     "label": "Proof scripts: what runs without approval", "type": "select",
     "options": ["read_only", "all"],
     "option_labels": {
         "read_only": "Read-only runs automatically, anything else needs approval",
         "all": "Every script needs approval"},
     "default": "read_only",
     "help": "Scripts the model writes to validate findings. 'Read-only' means "
             "the server can see the script only reads (GET, HEAD, OPTIONS, "
             "TLS handshakes); anything else, and anything it cannot follow, "
             "waits in Waiting Approvals. This check is a safety net, not a "
             "guarantee. Scripts carrying a credential and scripts sent over "
             "the API or MCP always need approval. A project with 'Auto-approve "
             "agentic testing' on does not ask, whatever is chosen here."},
    {"key": "agent.poc_approval_days", "group": "Agent",
     "label": "Proof scripts: days to wait for an approval", "type": "number",
     "default": 7,
     "help": "After this long the finding is published as 'could not "
             "validate: needs approval'."},

    {"key": "agent.max_parallel_jobs", "group": "Agent",
     "label": "Maximum parallel agent tasks", "type": "number", "default": 6,
     "help": "AI jobs running at once, across every project and kind. One of "
             "them is kept for chat. The rest wait in AI, Tasks."},
    {"key": "agent.token_limit", "group": "Agent",
     "label": "Token limit per 30 days, whole site (0 for none)",
     "type": "number", "default": 0,
     "help": "Once used, no more AI work starts until it is raised or time passes."},
    {"key": "agent.cost_limit", "group": "Agent",
     "label": "Cost limit per 30 days, whole site (0 for none)",
     "type": "number", "default": 0,
     "help": "Counted from the prices set on named model connections."},

    {"key": "agent.provider", "group": "Agent", "label": "Provider",
     "type": "select", "options": ["anthropic", "openai", "local"],
     "default": "anthropic",
     "help": "Only the selected provider's settings are shown. 'local' is "
             "any server speaking the OpenAI chat-completions API — Ollama, "
             "LM Studio, llama.cpp, vLLM, LocalAI."},

    {"key": "agent.anthropic_token", "group": "Agent",
     "label": "Anthropic API key or OAuth token", "type": "secret",
     "show_if": {"agent.provider": "anthropic"},
     "help": "An sk-ant-… API key, or an sk-ant-oat…/OAuth token from "
             "`claude setup-token`. The token type is detected from its "
             "prefix and the right auth header is used — they are not "
             "interchangeable."},
    {"key": "agent.anthropic_model", "group": "Agent", "label": "Anthropic model",
     "type": "text", "default": "claude-sonnet-5-5",
     "show_if": {"agent.provider": "anthropic"}},

    {"key": "agent.openai_token", "group": "Agent", "label": "OpenAI API key",
     "type": "secret", "show_if": {"agent.provider": "openai"},
     "help": "sk-… from platform.openai.com."},
    {"key": "agent.openai_model", "group": "Agent", "label": "OpenAI model",
     "type": "text", "default": "gpt-4o",
     "show_if": {"agent.provider": "openai"}},

    {"key": "agent.local_base_url", "group": "Agent", "label": "Local server URL",
     "type": "text", "default": "http://localhost:11434/v1",
     "show_if": {"agent.provider": "local"},
     "help": "Ollama http://localhost:11434/v1 · LM Studio "
             "http://localhost:1234/v1 · llama.cpp http://localhost:8080/v1 · "
             "vLLM http://localhost:8000/v1. The server reaches this, not "
             "your browser, so it must be reachable from wherever Oddjob runs."},
    {"key": "agent.local_model", "group": "Agent", "label": "Local model",
     "type": "text", "default": "qwen3",
     "show_if": {"agent.provider": "local"},
     "help": "The name the server knows it by — `ollama list` shows yours. "
             "Pick one with tool-calling support, or the agent can answer "
             "but never look anything up."},
    {"key": "agent.local_token", "group": "Agent",
     "label": "API key (optional)", "type": "secret",
     "show_if": {"agent.provider": "local"},
     "help": "Most local servers need none. Set it if yours is behind a "
             "proxy that wants a bearer token."},
    # ---- per-task model routing (feat-0.2) ------------------------------
    # Which model runs which task. Empty = use the provider's model above.
    # Drafting (triage/remediation/poc) suits a cheap model; deciding
    # (planning/validation) wants the strongest. A blank routes to the
    # default, so a deployment that configures nothing behaves as before.
    # See app/agent/modelroute.py.
    {"key": "agent.model.triage", "group": "Agent",
     "label": "Triage model (optional)", "type": "text", "default": "",
     "help": "Model for triage/classification drafting. Empty uses the "
             "provider model above. A cheap model is usually enough here."},
    {"key": "agent.model.remediation", "group": "Agent",
     "label": "Remediation model (optional)", "type": "text", "default": "",
     "help": "Model for remediation-text drafting. Empty uses the provider "
             "model above."},
    {"key": "agent.model.poc", "group": "Agent",
     "label": "PoC model (optional)", "type": "text", "default": "",
     "help": "Model for PoC-template drafting. Empty uses the provider model "
             "above."},
    {"key": "agent.model.planning", "group": "Agent",
     "label": "Planning model (optional)", "type": "text", "default": "",
     "help": "Model for campaign planning. Empty uses the provider model "
             "above. The strongest model you have is worth it here."},
    {"key": "agent.model.validation", "group": "Agent",
     "label": "Validation model (optional)", "type": "text", "default": "",
     "help": "Model for proof / evidence judgement. Empty uses the provider "
             "model above. The strongest model you have is worth it here."},
    {"key": "agent.max_steps", "group": "Agent",
     "label": "Maximum tool calls per message", "type": "number", "default": 12,
     "help": "A hard stop on the agent's tool loop. Without one a confused "
             "model can spend an afternoon and a lot of money going in circles."},
    {"key": "agent.context_tokens", "group": "Agent",
     "label": "Context window (tokens, 0 for no limit)", "type": "number",
     "default": 0,
     "help": "The thread is re-sent whole on every message, tool results "
             "and all, so a long conversation eventually exceeds what the "
             "model will accept and the agent stops answering for everyone "
             "on the project. Set this a little under your model's window "
             "and Oddjob sheds the oldest tool output to fit, saying so in "
             "the thread. 131072 is common for a local model; leave it at "
             "0 for a hosted one with room to spare."},
    # ---- per-task LLM budgets (feat-02) ---------------------------------
    # Enforced against feat-08's accounting: the cap is a ceiling on the
    # SUM of what this engagement has already spent, read from the call
    # log, so a restart cannot forget it. 0 is "no limit" everywhere,
    # like max_steps and context_tokens above. Each also reads an
    # ODDJOB_*_BUDGET environment variable when left at 0 here, for a
    # deployment that sets limits from the container -- see
    # app/agent/taskbudget.py.
    {"key": "agent.task_token_budget", "group": "Agent",
     "label": "Task token budget (0 for no limit)", "type": "number",
     "default": 0,
     "help": "A ceiling on the TOTAL tokens this engagement's agent may "
             "spend -- every call charged to the project, summed from the "
             "call log. Once it is reached the agent refuses to start a new "
             "run and says why. 0 is no limit. Needs the call log (feat-08), "
             "which records every call already."},
    {"key": "agent.task_turn_budget", "group": "Agent",
     "label": "Task turn budget (0 for no limit)", "type": "number",
     "default": 0,
     "help": "The same ceiling, counted in turns (model round-trips) rather "
             "than tokens, for a model whose token cost is hard to predict. "
             "As the task nears it, each run is handed fewer steps so it "
             "wraps up inside what is left rather than being cut off."},
    {"key": "agent.run_token_budget", "group": "Agent",
     "label": "Per-run token budget (0 for no limit)", "type": "number",
     "default": 0,
     "help": "The most one answer may cost, so a single confused question "
             "cannot eat the whole task budget in one loop. It also sets the "
             "headroom a run needs to begin: if the task budget left is "
             "below this, no run starts, because one that must stop halfway "
             "spends tokens for a cut-off answer."},
    {"key": "agent.run_turn_budget", "group": "Agent",
     "label": "Per-run turn budget (0 for no limit)", "type": "number",
     "default": 0,
     "help": "A per-run step ceiling on top of ‘Maximum tool calls per "
             "message’ above, expressed as a budget so it reads with the "
             "others. The run's actual ceiling is the lowest of this, that "
             "setting, and whatever the task budget has left."},
    {"key": "agent.auto_remediation", "group": "Agent",
     "label": "Write remediation for findings that have none", "type": "bool",
     "default": True,
     "help": "One finding at a time, worst first, in the background. Does "
             "nothing until an agent is configured. Existing remediation "
             "from a scanner is never overwritten."},
    {"key": "agent.auto_cvss", "group": "Agent",
     "label": "Suggest CVSS 3.1 vectors for true positives", "type": "bool",
     "default": True,
     "help": "One finding at a time, in the background, for true positives "
             "with no vector. The model picks the vector and Oddjob works "
             "out the score. Marked as a suggestion until a person saves "
             "it; a saved vector is never replaced. Does nothing until an "
             "agent is configured."},
    {"key": "agent.auto_vendor", "group": "Agent",
     "label": "Look up the vendor of software that has none", "type": "bool",
     "default": True,
     "help": "Sends product names to the configured model, in batches, in the "
             "background. Does nothing until an agent is configured."},
    {"key": "agent.remediation_min_severity", "group": "Agent",
     "label": "Lowest severity to write remediation for", "type": "select",
     "options": ["critical", "high", "medium", "low", "info"], "default": "low",
     "help": "Informational entries are usually coverage records — writing "
             "remediation for \u201cswept this /24\u201d is nonsense, and on a "
             "real estate they are most of the backlog."},
    {"key": "agent.remediation_delay", "group": "Agent",
     "label": "Seconds between findings", "type": "number", "default": 2,
     "help": "A deliberate pause so a long backlog does not saturate a "
             "shared model server or a rate-limited API."},

    {"key": "agent.allow_writes", "group": "Agent",
     "label": "Let the agent change data", "type": "bool", "default": False,
     "help": "Off: the agent can read the project and answer questions but "
             "cannot create, edit or delete anything. Turn it on only when "
             "you want it filing findings and adding targets on your behalf."},

    {"key": "agent.source_code", "group": "Agent",
     "label": "Repository source code and models", "type": "select",
     "options": ["configured", "local", "never"], "default": "configured",
     "help": "Which models may read files of the repositories pulled into a "
             "project, and programs decompiled in it. Configured: the model set "
             "above, wherever it runs, and MCP clients. Local: only the local "
             "provider. Never: no model; "
             "people can still browse. Findings quote file names and may quote "
             "a line, and are not covered by this."},

    {"key": "agent.egress_enforce", "group": "Agent",
     "label": "Scope on agent-directed external requests", "type": "select",
     "options": ["enforce", "warn"], "default": "enforce",
     "help": "When a tool the agent runs reaches an external destination -- a "
             "URL to fetch, a host to dial -- its destination is checked "
             "against this project's scope at the tool chokepoint. Enforce: an "
             "out-of-scope destination, or one that cannot be confirmed in "
             "scope, is refused and the request is not sent. Warn: the same "
             "ruling is recorded in the audit log but the request proceeds -- "
             "useful to see what would be stopped before switching enforce on. "
             "Either way every decision is audited."},

    # --------------------------------------------------------------- slack
    {"key": "slack.enabled", "group": "Slack", "label": "Slack enabled",
     "type": "bool", "default": True,
     "help": "Off stops ALL Slack traffic from this install: no notifications, "
             "no channels created, no answering in chat -- for the site-wide "
             "bot and every engagement's own token alike. Tokens and channel "
             "settings are kept, so turning it back on resumes where it was."},
    {"key": "slack.verbosity", "group": "Slack", "label": "Channel verbosity",
     "type": "select", "options": ["debug", "default", "validated_only"],
     "default": "debug",
     "help": "How much every engagement's channel is told, unless a project "
             "sets its own level (Project settings, or the /oddjob verbosity "
             "slash command). debug: everything -- the behaviour before this "
             "setting existed, so leaving it here changes nothing. default: "
             "findings, new users, and permission changes. validated_only: only "
             "findings a person triaged as true positive, once each. A "
             "project with its own level "
             "ignores this."},
    {"key": "slack.bot_token", "group": "Slack", "label": "Bot token", "type": "secret",
     "help": "xoxb-… Used to create a channel per engagement and to post. "
             "Must start with xoxb- (an xapp- app-level token here breaks "
             "every command)."},
    {"key": "slack.channel_prefix", "group": "Slack", "label": "Channel prefix",
     "type": "text", "default": "eng-",
     "help": "A new project FALCON-1 would get #eng-falcon-1."},
    {"key": "slack.default_private", "group": "Slack",
     "label": "New channels are private by default", "type": "bool", "default": True,
     "help": "Engagement channels carry findings and credentials, so the safe "
             "default is private. A project may override this individually."},
    {"key": "slack.auto_create_channel", "group": "Slack",
     "label": "Create a channel per new project", "type": "bool", "default": False},
    {"key": "slack.inbound_mode", "group": "Slack", "label": "How Slack reaches Oddjob",
     "type": "select", "options": ["socket", "http"], "default": "socket",
     "help": "socket: Oddjob opens a websocket to Slack (needs the app-level "
             "token below; nothing is exposed to the internet). http: Slack "
             "calls this server's Request URLs (/api/slack/events and "
             "/api/slack/commands), verified with the signing secret — one "
             "token (the bot token) instead of two, but the server must be "
             "reachable by Slack over public HTTPS. In the Slack app: turn "
             "Socket Mode off and set the Event Subscriptions and slash "
             "command Request URLs."},
    {"key": "slack.signing_secret", "group": "Slack", "label": "Signing secret",
     "type": "secret",
     "help": "From the Slack app's Basic Information page. Used only in http "
             "mode, to verify each request came from Slack. It grants no API "
             "access."},
    {"key": "slack.app_token", "group": "Slack", "label": "App-level token",
     "type": "secret",
     "help": "xapp-… with connections:write. socket mode only: the bot opens "
             "a websocket to Slack, so nothing has to be exposed to the "
             "internet. Not needed in http mode."},
    {"key": "slack.answer_questions", "group": "Slack",
     "label": "Answer questions when mentioned", "type": "bool", "default": False,
     "help": "The bot replies in-thread when someone @-mentions it, using the "
             "agent and only the data of the engagement that channel belongs "
             "to. Mentions only — reading every message would send the "
             "channel's whole conversation to a model. The sender must be a "
             "Slack account linked to an Oddjob user with access to that "
             "engagement; anyone else is told to link their account and "
             "nothing runs for them."},
    {"key": "slack.chat_follow_threads", "group": "Slack",
     "label": "Follow up in threads it is already in", "type": "bool",
     "default": True,
     "help": "In a thread the bot was @-mentioned into, a reply needs no "
             "second mention — which is how a conversation reads. Still "
             "mentions only everywhere else, and still silent when the reply "
             "@-mentions somebody other than the bot. Off makes every single "
             "message require a mention."},
    {"key": "slack.chat_write_projects", "group": "Slack",
     "label": "Engagements the bot may change data on, from Slack",
     "type": "text", "default": "",
     "help": "Project codes, comma separated. EMPTY MEANS NONE, which is the "
             "intended state. Adding a target from a chat message is a scope "
             "decision with packets at the end of it, and filing a finding "
             "writes the record a client reads — so those stay off per "
             "engagement until somebody names it here, even with "
             "“Let the agent change data” on. Managing who is ON an "
             "engagement is governed separately: it follows that switch, and "
             "changing anyone's role additionally requires the person who "
             "sent the message to hold admin on that engagement."},
    # -------------------------------------------------------- repositories
    {"key": "repos.max_mb", "group": "Repositories",
     "label": "Largest repository (MB)", "type": "number", "default": 500,
     "help": "Applies to what is downloaded and to the unpacked files. A "
             "repository over it is refused, not cut short."},
    {"key": "repos.quota_gb", "group": "Repositories",
     "label": "Disk space for all repositories (GB)", "type": "number",
     "default": 10,
     "help": "Copies are kept on this server's data volume, not in the "
             "database. Over this total, new pulls are refused until "
             "something is deleted."},
    {"key": "repos.max_files", "group": "Repositories",
     "label": "Most files in one repository", "type": "number",
     "default": 50000},
    {"key": "repos.max_file_mb", "group": "Repositories",
     "label": "Largest single file (MB)", "type": "number", "default": 5,
     "help": "A larger file is left out of the copy and counted, so the page "
             "says how many are missing."},
    {"key": "repos.repull_hours", "group": "Repositories",
     "label": "Hours between automatic pulls", "type": "number", "default": 24,
     "help": "For projects with the Scan repositories standing order on."},
    {"key": "repos.review_tokens", "group": "Repositories",
     "label": "AI source checks: tokens per run", "type": "number", "default": 2_000_000,
     "help": "A run stops at this many and says what it did not read. A person "
             "can choose another number for one run."},
    {"key": "repos.review_parallel", "group": "Repositories",
     "label": "AI source checks: conversations at once", "type": "number", "default": 2,
     "help": "1 to 8. A local model answers more slowly with more."},
    {"key": "repos.osv_lookup", "group": "Repositories",
     "label": "Check dependencies against osv.dev", "type": "bool",
     "default": True,
     "help": "Sends the names and versions of a repository's dependencies to "
             "osv.dev, and nothing else: no code, project or client name. "
             "Off lists dependencies without checking them."},
    # ------------------------------------------------------------ binaries
    {"key": "binaries.max_mb", "group": "Binaries",
     "label": "Largest program file (MB)", "type": "number", "default": 100,
     "help": "For programs uploaded for Ghidra to read. At most 500."},
    {"key": "binaries.quota_gb", "group": "Binaries",
     "label": "Space for all program files (GB)", "type": "number", "default": 5,
     "help": "They are kept in the database. Over this total, new ones are "
             "refused until something is deleted."},
    {"key": "binaries.minutes", "group": "Binaries",
     "label": "Longest analysis (minutes)", "type": "number", "default": 30,
     "help": "5 to 240. Functions Ghidra did not reach in time are counted, and "
             "the rest is kept."},
]

# Per-source amass API keys, one write-only secret each. Generated from
# amass v4's own keyed data-source list rather than hand-listed here, so
# the settings form and the ghost that consumes the keys cannot drift.
SPEC += _amass_spec_entries()

for _s in SPEC:
    # Which Test button, if any, governs this field. Drives the UI grouping
    # and is the single place the gate and the form agree on.
    if _s["key"].startswith("smtp."):
        _s.setdefault("gate", "smtp")
    elif _s["key"] == "db.external_url":
        _s.setdefault("gate", "postgres")
    elif _s["key"].startswith("agent."):
        pass          # no live test: a model call costs money, so it is
                      # exercised by the chat itself, not by a save gate
    elif _s["key"] in ("auth.google_client_id", "auth.google_client_secret",
                       "auth.google_redirect_uri", "auth.google_enabled"):
        _s.setdefault("gate", "google")

BY_KEY = {s["key"]: s for s in SPEC}
#: What limits the models, or keeps the record of what they did: only a person
#: signed in to the UI changes these.
PERSON_ONLY = {"agent.allow_writes", "agent.egress_enforce",
               "slack.chat_write_projects", "audit.retain_days",
               "agent.poc_approval", "agent.poc_approval_days",
               "trash.retention_days", "agent.max_parallel_jobs",
               "agent.token_limit", "agent.cost_limit"}
SECRET_KEYS = {s["key"] for s in SPEC if s["type"] == "secret"}
GROUPS = list(dict.fromkeys(s["group"] for s in SPEC))
