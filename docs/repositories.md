# Repositories

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · **Repositories** · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Source code in a project: under **Services > Repositories**, one record per
repository, with a copy that can be browsed, searched and scanned. It comes
from GitHub, GitLab, Bitbucket, Azure DevOps, any https or ssh git server, an
exposed `.git` directory, or an uploaded zip or tar.

**Being able to read a repository is not permission to.** A repository on a
host in the project's scope counts as authorized. Hosts everybody shares, such
as github.com, never do. For anything else a signed-in person must confirm that
the engagement is authorized to read it, and their name and the time are kept.
An API key or the assistant cannot confirm. An unconfirmed repository can be
recorded but not pulled, and the question is asked again at each pull, scan and
file read, so removing scope takes effect at once.

**Pulling** takes the latest commit of the default branch unless a branch, tag,
commit or full history is chosen. A Ghost does it when one is online, otherwise
the server; the dialog names the address the provider will see. ssh addresses
and exposed `.git` directories need a Ghost. The server connects over https
only, never to a private or link-local address, and checks each redirect.
Ghosts may reach private addresses, but not themselves or a metadata service.
Pulling again compares with the last copy; every finding keeps the commit it
was read at.

**Credentials** are an access token, a deploy key, or one already stored in the
project. They are sealed with the deployment's key, only ever used to read, and
never put in an address, argument list, log or task. A Ghost asks for one over
its own channel while its task runs. An ssh host key is remembered on the first
pull and must match afterwards. Credentials are bound to their host: one is
sent to the server it was given for and to no other, and is forgotten when the
repository's address is changed to another host. Only a signed-in person sets a
credential or changes an address.

**The content is hostile until shown otherwise.** Nothing in a repository is
run: no git binary, hook, filter, submodule, large-file download, build or
install step. Links and special files are left out, paths are checked, and
sizes are capped while unpacking. What was left out is counted on the page.

| Scan | Reads | Notes |
|---|---|---|
| Code patterns (semgrep rules, with opengrep) | the copy | |
| Secrets (trufflehog) | the copy, and earlier commits after a full pull | go to the usual secret handling and verification |
| Vulnerable dependencies (OSV) | lock files and manifests | sends package names and versions to osv.dev; `repos.osv_lookup` turns it off |

Findings carry file, line and commit, and go through normal triage. They are
published without a script proof, because code has no host to run one against;
leaked secrets are still checked with their issuer first. When a
later pull changes the code under a finding that has a verdict, the verdict is
kept and the finding is marked "code changed, check again". Routes, hosts and
API descriptions found in the code are listed as **suggestions**. They can be
linked to a target or queued, and never become targets by themselves.

**Storage.** Copies are files in `backend/data/repos` (`ODDJOB_REPO_DIR` moves
them), which is on the same volume as the signing key in the compose file.
Limits are under Site Config, Repositories: size of one repository, total size,
files, and size of one file. **A database backup does not contain them.** After
restoring one, pull each repository again; uploaded archives have to be uploaded
again. Copies are a client's source and often hold secrets, so treat that
volume as you treat the database. Deleting a repository or its project deletes
the copy at once: a repository does not go to the [trash](trash.md), because its
copy and credential should not outlive the delete. Findings are kept when only
the repository is deleted, and can be restored from the trash without it.

**Scan repositories** is a standing order, off by default. Each pull is then
followed by all three scans, and repositories that have been pulled once are
pulled again on a schedule (`repos.repull_hours`, 24), scanning only changed
files. Uploads and exposed `.git` directories are never pulled by themselves.

**AI source checks** have a model read the copy for one kind of flaw at a time,
on the repository's AI checks tab. 172 checks are built in
(`backend/app/repos/checks/catalog`), and an admin can switch each off for a
project, add others, or have one drafted from a finding. A draft has the names,
hosts and paths of the engagement taken out, belongs to that project, and does
not run until a person has read and saved it.

1. File names and patterns decide which checks apply and which lines they start
   from. No model is asked. Every skipped check says why.
2. The page shows checks, files, conversations and about how many tokens. A
   signed-in person starts the run; an API key or the assistant can only ask for
   the estimate. The token count is a rough guess, and the token limit is what
   actually stops a run.
3. Each batch of up to five files is one conversation with tools that read and
   search the copy, and nothing else. A report whose quote is not at that line of
   the file is refused.
4. Reports on the same line are merged, and a second conversation reads the code
   again and tries to disprove each one. Only what it confirms becomes a finding,
   with a CVSS 3.1 vector and a suggested fix nobody has tested. What it disproves
   or cannot settle stays on the page with the reason, and a person can file it.

"Confirmed in code" is not proof on a live target; that takes Test from source
or a proof. The page says how many files were read out of the total, and which
checks reached the limit or got no answer. Files that a check has read and that
have not changed are not read again. A paused run continues where it was, also
after a restart. More passes find more and cost that many times as much; how many
passes saw a report is shown, and a report from one pass counts like any other.

A finding that a later run does not report is listed as "not seen this time" and
stays open, because a model can miss what it found before. It is only marked
fixed when its line is gone and a new reading of it says that the flaw is too.

The standing order **AI source checks**, off by default and separate from Scan
repositories, reads the files each pull changed. It needs an earlier run that a
person started, keeps that run's token limit, and waits for a person when the
changes would need more.

**Test from source** starts an AI task on a linked host. The task is
given the code map, can read that one repository, and tests what it finds on
the host through a Ghost. Nothing else about such tasks changes: agentic testing
must be on, the host's scans must be over, and approvals apply.

**Which models may read source code** is `agent.source_code`: the configured
model wherever it runs (the default, named in the dialog before a task
starts), local models only, or none. Text from a repository reaches a model
inside the untrusted-data frame with stored credentials masked. The assistant
and MCP clients can list, add, pull, scan and delete repositories and read
files; they cannot confirm that one is authorized, and take no credential. The
first pull of a repository and every delete wait for a person's approval unless
a site admin turned that off on the Tools page. A model may record a repository
on a code hosting site such as github.com, which then waits for a person to
authorize it. The site itself is never added to scope or tested.

Reading files needs write access to the project, because source code contains
credentials and a reader's view of a finding is redacted for that reason.
