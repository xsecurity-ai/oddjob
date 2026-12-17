# Working on Oddjob

Notes for Claude. Everything here was learned by getting it wrong first.

## Run and test

```bash
docker compose up -d db                               # Postgres, 127.0.0.1:5433
export ODDJOB_DATABASE_URL=postgresql://oddjob:<pw>@127.0.0.1:5433/oddjob
cd backend  && uv run uvicorn app.main:app --reload   # API, serves the built UI
cd frontend && npm run dev                            # UI, /api proxied

cd backend  && uv run python runtests.py              # all suites
cd backend  && uv run python runtests.py webtest      # one, by name
cd frontend && npx tsc --noEmit && node test/hooks.check.mjs \
                                && node test/table.scroll.check.mjs
cd frontend && npm run build && node test/bundle.check.mjs   # needs dist/
```

Backend suites live in `backend/tests/`; `runtests.py` stays at the
backend root because it is the command you type. Each suite gets its own
server, port and Postgres database (`CREATE DATABASE`, `alembic upgrade
head`, run, `DROP`). The server is `ODDJOB_TEST_PG` (an admin URL) if
set, otherwise a throwaway `postgres:18-alpine` container runtests starts
and removes — so Docker has to be running. A suite that pokes its
database directly uses `tests/_pg.py`, not a driver of its own.

**The backend suite needs `frontend/dist` to exist.** It asserts the
sign-in page, the SPA routes and the favicons are served. Without a
build, nine assertions 404 and the failure looks like an auth bug.

## This repository is public

It builds a tool that holds client engagement data. Never commit:

- a database, `.secret`, `pg.env`, `.env`, keys, scanner output
- **client or deployment details** — hostnames, IP ranges, contacts,
  project names, measurements, paths from captures, and findings, even
  in tests, screenshots, or comments. Write synthetic fixtures from
  scratch. Use `*.acme.example`, RFC 5737 addresses, and `2001:db8::/32`
  for examples. Keep actual addresses and paths in deployment config.

The automated checks catch common credential and artifact shapes. They
cannot tell whether a hostname, comment, or fixture came from a client;
review those before staging. Never print a suspected secret in scan output.

## Things that will bite

**Postgres only. SQLite support was removed** because it forgave what
Postgres does not — it ignored `VARCHAR` lengths and stored NUL bytes in
text, so a `String(2048)` held an 8,221-character URL for months.
Captured HTTP responses contain NUL; scrub them. Do not add a dialect
branch: there is one engine, and the tests run on it. Old migrations
still carry dead `if sqlite:` branches — leave them, production has run
those revisions.

**A Postgres btree entry caps near 2.7 KB.** Long text cannot be
indexed at all — the INSERT fails, not the query. `url` is unbounded
`Text` with a `url_hash` carrying the index and the uniqueness.

**Index every foreign key you delete through.** `web_addresses.service_id`
had none; deleting 46,811 services sequentially scanned 294,251 rows per
delete and did not finish in ten minutes.

**Alembic: `default=` is Python-side.** Adding a `NOT NULL` column needs
`server_default`, or the migration fails on a populated table. Adding
one with no default at all fails outright — add nullable, backfill, then
set `NOT NULL`.

**Autogenerate diffs against whatever `ODDJOB_DATABASE_URL` points at.**
Generate against a fresh database built from the migrations, never the
dev one, or a column added out of band never reaches a migration. Strip
any phantom `server_default` round-trips it proposes.

**Never hand-list fields.** `_out` in the projects router and the tuples
in `bulk.py` both silently dropped a column that was being stored
correctly (`codename`, `remediation`). Derive them from the schema.

**`ODDJOB_DATABASE_URL` is exported in the shell you run the app from**,
so it will point your tests at production if nothing strips it.
`runtests.py` deletes it from its own environment first thing, and only
ever sets it again to a database it has just `CREATE`d; keep it that way.
Never run a suite directly with the production URL exported.

**React hooks after an early return** blank the page at runtime and
typecheck fine. `test/hooks.check.mjs` catches it.

**Every table must be able to scroll to its last row.** `DataTable`
is a flex child -- `flex: 1; min-height: 0; overflow: hidden` -- and
the grid inside it does the scrolling. Put one in a plain block
parent and all of that stops at once: `flex` is ignored, the Paper
sizes to its content, and `overflow: hidden` clips the rest of the
rows away with no scrollbar to reach them. It looks correct and is
simply missing its tail, which is why it shipped twice. Wrap one in
`display: 'flex', flexDirection: 'column'` and a parent with a
definite height. `test/table.scroll.check.mjs` catches the shape.

**The app is split into chunks and has to stay split.** It shipped as
one 1,581 KB file: sixteen views, a terminal emulator and every
dialog, downloaded before the sign-in page could render. Views are
`lazy()` in `App.tsx`; one ordinary `import` of a view undoes it and
nothing else notices. `test/bundle.check.mjs` reads `dist/` after a
build and fails if a view is back in the entry chunk.

A lazy chunk introduces one failure the eager build could not have:
a tab open across a deploy asks for hashed filenames the server has
replaced. `ViewBoundary` catches that and says to reload, which is
the only thing that fixes it.

**The MIT DataGrid throws above 100 rows a page.** Paging, sorting and
filtering are all done outside it; the grid gets `pageSize: -1` and one
finished page of rows. That is why `DataTable`/`TableGrid` are ours.

**Master-detail IS supported now — pass `renderDetail`.** It was not,
and this file said so. The Vulns rollups are what made it worth
having: "the same style table" and "expands" were both the
requirement, and a hand-rolled list beside the real tables is neither.

The detail renders as a SIBLING of the row, never a cell inside it —
a row is one CSS grid, so a cell cannot be wider than its own track.
Only the open row's detail is mounted: several hundred rows each
holding a hidden list is how a page stops scrolling.

## How the data is shaped

- A web row is one **captured exchange** — `sha256(method, url, request,
  response)` — not one URL. The same endpoint probed ten ways is ten
  pieces of evidence. The UI groups them back under the URL.
- **Only open ports are recorded.** One `-sU` sweep produced 42,890
  `open|filtered` rows against 13 genuinely open ports.
- Targets are `host`, `mobile` or `cloud`. A blank IP means "unresolved"
  on a host and "nothing to resolve" on an app. Cloud identifiers are
  not hostnames — an ARN fails every DNS rule — so they validate
  differently.
- Imports are **strict by default**: they write only to hosts the
  project already has and report the rest for a decision. The file is
  held server-side so answering costs no second upload.

## House style

Say what is true. A failed lookup is a fact about the tool, not about
the target — "found", "absent" and "could not determine" are three
different answers and collapsing the third into the second is how a
finding gets missed. Comments explain *why*, especially where the
obvious thing was tried and did not work. When something is verified,
say so plainly; when it is not, say that instead.
