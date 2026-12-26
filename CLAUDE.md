# Working on Oddjob

Rules for anyone changing this code, human or agent. Each one was learned by
getting it wrong. For how the system fits together, read [CONTEXT.md](CONTEXT.md)
first. For setup, hooks and pull requests, see
[Local development](docs/development.md).

## Commands

```bash
docker compose up -d db                               # Postgres on 127.0.0.1:5433
export ODDJOB_DATABASE_URL=postgresql://oddjob:PASSWORD@127.0.0.1:5433/oddjob
cd backend  && uv run alembic upgrade head            # first run, and after a pull
cd backend  && uv run uvicorn app.main:app --reload   # API, and the built UI
cd frontend && npm ci && npm run dev                  # UI with hot reload

cd frontend && npm run build                          # the backend suites need dist/
cd backend  && uv run python runtests.py              # every suite (needs Docker)
cd backend  && uv run python runtests.py webtest      # one suite
cd backend  && uv run ruff check .
cd frontend && npx tsc --noEmit && npm run lint && npm run test:logic
cd ghost    && go vet ./... && go test ./...
pre-commit run --all-files                            # what CI lints
scripts/docs_toc.py                                   # after changing a doc
```

Run the suite for what you touched while you work, and all of them before you open
a pull request. [Unit tests](docs/testing.md) has the details.

## Where things are

| Path | What |
|---|---|
| `backend/app/` | The API. `routers/` holds HTTP, `models.py` tables, `importers/` file formats, `agent/` the AI |
| `backend/oddjob_mcp.py` | The MCP server |
| `backend/alembic/versions/` | Migrations |
| `backend/tests/`, `backend/runtests.py` | Suites and their runner |
| `backend/skills/` | Skills the agents can load |
| `frontend/src/` | The React app: `views/`, `components/`, `lib/` |
| `ghost/` | The Go agent |
| `deploy/`, `docker/`, `.github/` | Install files, images, CI |
| `docs/` | User documentation |

## Keep client data out

**This repository is public**, and the tool holds client engagement data. Never
commit:

- a database, `.secret`, `pg.env`, `.env`, a key or scanner output;
- a client or deployment detail: host names, addresses, contacts, project names,
  paths from captures, measurements or findings. That includes tests, comments,
  screenshots, commit messages, issues and pull requests.

Use `*.acme.example`, RFC 5737 addresses and `2001:db8::/32`. Write fixtures from
scratch, not by trimming a real capture. The checks catch the shapes of common
credentials. They cannot tell that a host name is a client's, so read your diff.
Never print a suspected secret.

## Say what is true

- **Found, absent and could not determine are three answers.** A failed lookup is a
  fact about the tool, not the target. Turning the third into the second is how a
  finding gets missed.
- Say when something was verified, and say when it was not.
- Comments explain *why*, above all where the obvious approach failed.
- American spelling: "color".

## Database

- **PostgreSQL only.** Do not add dialect branches.
- **Remove NUL bytes from captured text** before you store it. PostgreSQL refuses
  them, and HTTP responses contain them.
- **An index entry is limited to about 2.7 KB.** Longer text fails on insert, not on
  query. Index a hash, as `url_hash` does.
- **Index every foreign key you delete through.** Without one, each deleted parent
  scans the whole child table.
- **Never list fields by hand.** Derive them from the schema. Hand-written lists
  have twice dropped a column that was stored correctly.
- **Select a project's targets with `targetshare.in_project`**, not `project_id`, or
  shared targets go missing.

### Migrations

- **`default=` is Python only.** A new `NOT NULL` column needs `server_default`, or
  add it as nullable, fill it, then set `NOT NULL`.
- **Autogenerate against a database built from the migrations**, never your
  development one, or a column added by hand never reaches a migration. Delete any
  `server_default` changes it invents.
- **Avoid `batch_alter_table`.** It was for SQLite. Use `op.add_column` and similar.
- The first migration is a generated baseline that holds the whole schema. A comment
  that names an older revision means one it replaced: look in the git history.
- Never edit a revision that is on `main`. Keep one head: after a rebase, point
  `down_revision` at the new one.

The commands are in
[Change the database](docs/development.md#change-the-database).

### Never point tests at real data

`ODDJOB_DATABASE_URL` is exported in the shell you run the app from.
`runtests.py` removes it first and sets it only to databases it has just created.
Keep it that way, and never run a suite file directly with it set.

## Backend

- **One process, one event loop.** A loop over many rows, a parse or a hash that
  does not await stops every request and Ghost. Use `asyncio.to_thread`, or
  `cooperate.Slicer` for a long pass. Bound background work, and do not load whole
  tables.
- **Do not hold a transaction across a slow await**, such as a model call. Call
  `db.release(session)` first.
- **Filter by access in the query.** A project the caller cannot see is a `404`.
- **Anything that sends traffic passes the gates:** scope, countries, rules of
  engagement and approvals. Do not add a path around them.
- **Never return a secret.** Report whether it is set. Use `redact` on text for a
  person, a log or a model.
- **Text from a target is untrusted.** Wrap it with `agent/untrusted.py` before a
  model sees it.
- **Declare literal routes before `/{id}` ones**, or `/tasks/resources` is read as
  an ID and answers `422`.
- **A background worker** handles one subject at a time, records a failure and moves
  on, and survives any single error. A crashed one fails silently.
- **A setting is one entry** in `settings_spec.py`.

### Two tool surfaces

The MCP server and the in-app agent have separate tools that must agree. A new MCP
tool declares `@tool(agent_equivalent=…)`. An agent-only tool goes in `AGENT_ONLY`
with a reason. Add MCP tools to the table in [MCP](docs/mcp.md#tools). `mcptest`
fails otherwise. MCP tools call the HTTP API, never the database.

No tool may approve an action or turn on auto-approval.

## Data

- **A web row is one captured exchange**, not one URL. Uniqueness is
  `(target_id, exchange_hash)`. The UI groups by URL.
- **Only open ports are recorded.** `open|filtered` is not evidence.
- **Targets are `host`, `mobile` or `cloud`.** A blank address means "unresolved"
  on a host and "nothing to resolve" on an app. An ARN is not a host name, so each
  kind validates differently.
- **Imports are strict by default.** They write only to hosts the project has and
  report the rest.
- **A tool that did not look at a field does not clear it.** Compromised is never
  cleared by an import.

## Frontend

- **No hook after an early return.** It typechecks and blanks the page.
- **A table needs a flex column parent with a definite height.** In a plain block,
  `DataTable` clips its last rows with no scrollbar.
- **Use `DataTable`, not the MUI grid.** The free DataGrid throws above 100 rows a
  page, so ours sorts, filters and pages outside it.
- **For rows that expand, pass `renderDetail`.** The detail is a sibling of the row,
  because a cell cannot be wider than its column. Only the open one is mounted.
- **Views stay `lazy()` in `App.tsx`.** One ordinary import puts a view back in the
  first download. `ViewBoundary` handles a tab left open across a deploy.

`npm run test:logic` and `bundle.check.mjs` catch most of these.

## Versions

The version is in `VERSION` and nowhere else. A pre-commit hook raises the patch
number once per branch when shipped source changes. Do not bump it by hand unless
you are making a minor or major release. See
[versions](docs/upgrading.md#versions-and-releases).

## Documentation

One page per topic, short, task first. A new setting, route or tool is not done
until its page says so:

| Change | Page |
|---|---|
| Site setting | [Configuration](docs/configuration.md) |
| Environment variable | [Environment variables](docs/environment.md) |
| Cloud API call | [Cloud permissions](docs/cloud-permissions.md) |
| Ghost task, tool or flag | [Ghost tools](docs/ghost-tools.md), [Advanced Ghosts](docs/ghosts.md) |
| MCP tool | [MCP](docs/mcp.md) |
| Behavior of a feature | The matching [reference](docs/reference.md) page |
| Table, module or flow | [CONTEXT.md](CONTEXT.md) |

Do not document what is not on `main`. Tables of contents are generated: edit
`PAGES` in `scripts/docs_toc.py`, not the pages.
