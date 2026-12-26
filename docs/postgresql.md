# PostgreSQL setup

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · **PostgreSQL setup** · [Upgrading and releases](upgrading.md) · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

PostgreSQL is the only database Oddjob runs on. CI and the Compose file use
version 18.

## Use the bundled database

`docker compose up -d` starts it and connects the app. `docker compose up -d db`
starts only the database, on `127.0.0.1:5433`, for a source checkout. The data is
in the `pgdata` volume.

If nothing on the host needs `psql`, delete the `ports:` block of the `db`
service. The app reaches it over the Compose network.

## Use your own server

Create a role and an empty database that the role owns:

```sql
CREATE ROLE oddjob LOGIN PASSWORD 'a-long-random-password';
CREATE DATABASE oddjob OWNER oddjob;
```

Set `ODDJOB_DATABASE_URL` for the app and restart it. In Compose, use an
[override file](configuration.md#set-a-variable-compose-does-not-pass).

```bash
export ODDJOB_DATABASE_URL='postgresql://oddjob:PASSWORD@db.example.com:5432/oddjob'
```

The app applies its migrations at startup. One of them creates the `pg_trgm`
extension. The owner of the database may do that, provided the server has the
standard contrib package; if not, have an administrator run
`CREATE EXTENSION pg_trgm` first.

**Site Config → Database** can test a connection string: it reports the server
version, whether the schema is populated and whether the user may create tables,
and it writes nothing. It cannot switch databases, because the settings are
stored in the database. That is why the URL is an environment variable.

The app opens up to 30 connections: `ODDJOB_POOL_SIZE` (10) plus
`ODDJOB_POOL_OVERFLOW` (20). Leave room for them in `max_connections`.

## Move the data to another server

Stop the app, then dump the old database and restore it into an empty one. Use
`pg_restore` from PostgreSQL 18 or newer:

```bash
docker compose stop app
docker compose exec -T db pg_dump -U oddjob -Fc oddjob > oddjob.dump
pg_restore --no-owner -d 'postgresql://oddjob:PASSWORD@db.example.com:5432/oddjob' oddjob.dump
```

Then point `ODDJOB_DATABASE_URL` at the new server and start the app. Keep the same
`ODDJOB_SECRET`, or everybody is signed out and stored cloud credentials cannot be
read.

Do not use `backend/pgcopy.py`. It fails on the current schema as soon as there is a
target to copy.

## Back up

```bash
docker compose exec -T db pg_dump -U oddjob -Fc oddjob > oddjob.dump
docker compose exec -T db pg_restore -U oddjob -d oddjob --clean --if-exists < oddjob.dump
```

The second command restores, over the current data. Stop the app first.

Also keep these, apart from the dump:

- the `secret` volume, or your `ODDJOB_SECRET`: stored cloud credentials cannot
  be read without it;
- any [encryption keys](configuration.md#encryption-keys) you set.

A backup is as sensitive as the engagement in it.

## Tune it

PostgreSQL's own defaults suit a very small machine, so the Compose file sets
better ones. Raise them in `.env` when the host has memory to spare:

| Variable | Default | What it is |
|---|---|---|
| `POSTGRES_SHARED_BUFFERS` | `1GB` | PostgreSQL's cache. About a quarter of the memory you give it. |
| `POSTGRES_EFFECTIVE_CACHE` | `3GB` | A hint about the OS cache, not an allocation. About three quarters. |
| `POSTGRES_WORK_MEM` | `16MB` | Per sort step, per connection. |
| `POSTGRES_MAINTENANCE_WORK_MEM` | `256MB` | Index builds and `VACUUM`. |
| `POSTGRES_SHM` | `1gb` | `/dev/shm`. Docker's 64 MB makes parallel scans fail. |
| `POSTGRES_RANDOM_PAGE_COST` | `1.1` | Right for SSDs. Use about `4` on spinning disks. |
| `POSTGRES_TOAST_COMPRESSION` | `lz4` | Compression of new large values. |
| `POSTGRES_MAX_WAL_SIZE` | `4GB` | Fewer checkpoints during a bulk import. |
| `POSTGRES_WAL_COMPRESSION` | `lz4` | Compression of full-page writes. |
| `POSTGRES_AUTOVACUUM_SCALE` | `0.05` | Vacuum once 5% of a table is dead rows. |
| `POSTGRES_AUTOANALYZE_SCALE` | `0.02` | The same, for statistics. |

An override file that sets `command:` on the `db` service replaces all of these.
Repeat every `-c` line from `docker-compose.yml` in it.

To see whether the cache is large enough, look for a hit ratio above 99%:

```sql
SELECT round(100.0 * sum(heap_blks_hit)
       / nullif(sum(heap_blks_hit) + sum(heap_blks_read), 0), 2) AS cache_hit_pct
FROM pg_statio_user_tables;
```

## Upgrade from PostgreSQL 17

Do this **before** you pull a version whose `db` image is PostgreSQL 18.
PostgreSQL will not start on another major version's files ("database files are
incompatible with server").

```bash
./deploy/pg17-to-18.sh            # dry run: dump and verify, change nothing
./deploy/pg17-to-18.sh --commit   # dump, replace the volume, restore
```

The script stops if the dump looks incomplete. It leaves the dump in `deploy/`;
delete it once you have confirmed that the app works.

**Maintainers:** a new digest for the `db` image can be a new major version.
Check before you merge it:

```bash
docker run --rm --entrypoint /usr/bin/postgres IMAGE@DIGEST --version
```
