# Unit tests

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [AI work queue](ai-queue.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · **Unit tests** · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Binaries](binaries.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Trash](trash.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

## Backend

Docker must be running, and the UI must be built once, because some suites check
that the API serves it:

```bash
cd frontend && npm ci && npm run build && cd ..
cd backend
uv run python runtests.py                    # every suite
uv run python runtests.py mcptest webtest    # some, by name
uv run python runtests.py -j 3               # how many at once; default half the cores
uv run python runtests.py --shard 1/4 -j 3   # a quarter, as CI does
uv run ruff check .
```

`runtests.py` starts a throwaway PostgreSQL container and removes it afterwards.
The migrations run once, into a template database, and each suite gets its own
copy, port and server. To use a PostgreSQL server you already have, set
`ODDJOB_TEST_PG` to an admin URL.

Suites run side by side, except those in `SERIAL`, which run one at a time at the
end.

It deletes `ODDJOB_DATABASE_URL` from its environment first, so it cannot reach
your real data. **Never run a suite file directly with that variable set.**

### Add a suite

- `backend/tests/test_*.py` is found automatically and run with pytest. A skipped
  test counts as a failure.
- Any other name must be added to `SUITES` in `runtests.py`. These are scripts
  that drive a real server, at the address in `ODDJOB_TEST_BASE`.
- To touch the database directly, use `tests/_pg.py`.
- Extra server environment for one suite goes in `SUITE_ENV`.
- If it asserts on elapsed time, event-loop lag or memory, add it to `SERIAL`.
- If it takes over half a minute, add it to `SECONDS`, which balances CI's shards.
- A server is started only for a suite that names `ODDJOB_TEST_BASE` or one of the
  other `ODDJOB_TEST_*` addresses.

Write fixtures from scratch, with `*.acme.example`, `192.0.2.0/24` and
`2001:db8::/32`. Never trim one down from a real scan.

## Frontend

```bash
cd frontend
npx tsc --noEmit
npm run lint
npm run test:logic                           # logic, rendering, hooks, tables, contrast
node test/run.mjs logic render               # some, by name
npm run build && npm run test:bundle         # needs the build
```

| Check | Catches |
|---|---|
| `hooks.check.mjs` | A React hook after an early return, which blanks the page |
| `table.scroll.check.mjs` | A table that cannot scroll to its last row |
| `theme.contrast.check.mjs` | A theme with unreadable text |
| `bundle.check.mjs` | A view pulled back into the first download |

## Ghost

```bash
cd ghost
go vet ./...
go test ./...
go test -race ./...    # as CI does
```

## Documentation

```bash
scripts/docs_toc.py --check
```

`backend/tests/test_docs.py` runs the same check. `mcptest` compares
[the tool table](mcp.md#tools) with the code, and `test_cloud_policy.py` compares
the [AWS policy](cloud-permissions.md#aws) with the calls Oddjob makes.

## What CI runs

All of the above on every pull request, except that Ghost jobs run only when
`ghost/` changed. It also:

- applies every migration and checks for drift;
- builds the images and starts the stack;
- scans for secrets.

To measure the agent rather than the code, see
[Agent evals](../backend/evals/README.md).
