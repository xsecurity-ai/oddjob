# Local development

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | **Local development** · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

Read [CONTEXT.md](../CONTEXT.md) for how the code is organized, and
[CLAUDE.md](../CLAUDE.md) for the rules that keep it working. Both are for people
as well as agents.

You need [uv](https://docs.astral.sh/uv/), Node 22 or newer and Docker. Go 1.27 is
needed only for the Ghost.

## Run it from source

**1. The database**, on `127.0.0.1:5433`:

```bash
cp .env.example .env                 # set POSTGRES_PASSWORD
docker compose up -d db
```

**2. The API**, on `127.0.0.1:8000`. It also serves the built UI if there is one.
Repeat the `alembic` line after you pull:

```bash
cd backend
export ODDJOB_DATABASE_URL=postgresql://oddjob:PASSWORD@127.0.0.1:5433/oddjob
uv run alembic upgrade head
uv run uvicorn app.main:app --reload
```

**3. The UI**, on `localhost:5173`, with hot reload and `/api` passed to the API:

```bash
cd frontend
npm ci
npm run dev
```

Open <http://localhost:5173> and create the first account. The API's own
documentation is at <http://127.0.0.1:8000/docs> once you are signed in.

**4. A Ghost**, if you need one. Enroll it from the Ghosts page, then:

```bash
cd ghost
go run ./cmd/ghost run --server http://127.0.0.1:8000 --enroll ghost_...
make release                         # all platforms, so the UI can offer them
```

A test Ghost scans for real. Give the project a scope you are allowed to scan.

## Install the hooks

```bash
uv tool install pre-commit
pre-commit install
pre-commit run --all-files           # the whole tree
```

They run the linters CI runs, with the same configuration, and only for the
languages you changed:

| Hook | Needs |
|---|---|
| ruff | uv |
| gofmt, golangci-lint | Go |
| ESLint | Node |
| hadolint, TruffleHog | Docker |
| secrets and client data, version | nothing |

When a commit changes shipped source, a hook raises the patch number in `VERSION`,
once per branch. Documentation and tests do not count. Leave it alone otherwise:
see [versions](upgrading.md#versions-and-releases).

## Change the database

After you edit `backend/app/models.py`, generate a migration against a database
**built only from the migrations**. A development database that has drifted hides
changes from Alembic.

```bash
docker compose exec db createdb -U oddjob scratch
cd backend
export ODDJOB_DATABASE_URL=postgresql://oddjob:PASSWORD@127.0.0.1:5433/scratch
uv run alembic upgrade head
uv run alembic revision --autogenerate -m "what changed"
uv run alembic upgrade head && uv run alembic check
uv run python runtests.py migrationtest
```

Read what it generated. A new `NOT NULL` column needs a `server_default`, because
`default=` applies only in Python. Index every foreign key you delete through. The
[migration rules](../CLAUDE.md#migrations) have the rest.

If another branch adds a migration first, set your `down_revision` to the new head
after you rebase. `uv run alembic heads` must print one line.

The Docker image upgrades the database before it starts the app. From source, run
`alembic upgrade head` yourself, or let the app do it at startup.

After that the app refuses to start if a table or column in the models is missing.

**The first migration is a baseline**: the whole schema, generated from the
migrations it replaced, whose revisions are in `backend/alembic/squashed.txt`. A
database at one of those, or with tables and no recorded revision, is refused and
left as it is. To upgrade it, start the last image from before the baseline once.

To list what a live database has that the baseline lacks, such as a column added by
hand, compare a dump of its schema. The script reads the file and connects to
nothing:

```bash
pg_dump --schema-only --no-owner --no-privileges -d "$URL" > live.sql
scripts/compare_schema.py live.sql
```

To replace the migrations with a new baseline, first make sure every database is at
the current head:

```bash
cd backend && uv run python ../scripts/squash_migrations.py --from origin/main
```

It checks that both ways build the same database, and that upgrading one at the
current head changes nothing.

**Alembic owns the transaction, at startup too.** A migration that builds an
index `CONCURRENTLY` steps outside its transaction with `autocommit_block()`,
which only works when Alembic opened it. `init_db` therefore hands Alembic a
connection with no transaction open. Such a block commits what ran before it,
so an upgrade that fails later resumes from that point on the next start.

## Add a setting

Add one entry to `backend/app/settings_spec.py`. The form, the API and the storage
follow from it. Use a project column for something each engagement decides.

## Add an MCP tool

Oddjob has two sets of tools: the MCP server's (`backend/oddjob_mcp.py`) and the
in-app agent's (`backend/app/agent/tools.py`). They differ in transport and
authorization, so they share a definition and not an implementation.

1. Write the MCP tool with `@tool(agent_equivalent="name")`, or `None` with a
   reason if the agent should not have it.
2. If the agent has a tool that MCP should not, add it to `AGENT_ONLY` with the
   reason.
3. Add the MCP tool to the table in [MCP](mcp.md#tools).
4. Run `uv run python runtests.py mcptest`. It fails if any of these disagree.

An MCP tool calls the HTTP API, never the database. That is what applies the
caller's permissions.

## Name a skill or a tool

A skill is `backend/skills/<slug>/SKILL.md`. Its name and description are
read by people on the Skills page and by the model when it picks one, so
`tests/labelstest.py` holds every shipped skill to this:

- **Name**: sentence case, 2 to 6 plain words, acronyms spelled as usual
  (LLM, SSRF, OAuth, AD CS). No dashes as punctuation, and no filler such as
  "playbook", "hunting", "operator", "overview" or "methodology". No two are
  the same: when two skills share a topic, say how they differ, as in
  "SQL injection (web)" and "SQL injection (source code)".
- **Description**: one or two plain sentences, 60 to 180 characters. First what
  it does, then when to use it. It must match what the body covers, and it
  does not repeat the name. American spelling.
- **`category`**: one label from `CATEGORIES` in `app/skills.py`.
- **`keywords`**: search terms the text leaves out, such as other names for
  the same thing. They only help a search. `triggers` are different: they
  match a skill to a host by its fingerprint.
- The first heading of the body is the name.
- The slug never changes. Threads, triggers and saved settings refer to it.

**Steps only a person does.** The agent never tries a default or guessed
password, sprays one, or brute-forces a login, code or community string. A
skill may explain such a step to a person, behind this exact line, directly
above it (as a comment inside a code block):

```
PERSON ONLY: this step is done by a person, and only where the engagement's rules explicitly allow it. The agent never runs it.
```

The line covers the rest of its section. Where it does not fit, in a table row
or a list, mark the mention "(person only)" and put the line where the step is
described. The skill is then `operator-go`. `tests/labelstest.py` fails a
shipped skill that has such a step without the line. Cracking a hash or a token
already in hand is offline and needs no line.

A search returns the skills that contain every word asked for, in the slug,
name, category, description, triggers or keywords.

A tool follows the same rule for its `title`, with a one-sentence `summary`,
both written beside it in `Tool(...)` or, for a tool only MCP has, in
`@tool(...)`. The page shows those. `description` is written for the model
and stays as long as it needs to be.

## Change the documentation

Every page has the same table of contents, written by a script. After adding or
renaming a page or a heading:

```bash
scripts/docs_toc.py            # rewrite the tables, report broken links
scripts/docs_toc.py --check    # what the test runs
```

New pages go in the `PAGES` list in that script. Keep a page short and lead with
the task.

## Open a pull request

1. Branch from `main`. It is protected, so everything goes through a pull request.
2. Run the [tests](testing.md) for what you changed.
3. Say what changed and how you checked it. Follow the
   [rules on client data](CONTRIBUTING.md#never-include-client-data).

Merging to `main` publishes the `develop` images, and installs that follow that
tag update themselves.
