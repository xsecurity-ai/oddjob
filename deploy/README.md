# Putting Oddjob on a host people can reach

Oddjob holds findings, credentials and captured traffic including
session cookies. It has **no rate limiting, no brute-force lockout and
no WAF of its own** — see [SECURITY.md](../SECURITY.md). On a laptop
bound to loopback that is fine. On something with a public DNS name it
is not, and the proxy in this directory is what makes up the
difference.

Read this before exposing it, not after.

---

## What ends up where

```
    internet                  the host                  containers
   ─────────┐
            │  :443 TLS   ┌─────────┐   127.0.0.1:8000  ┌──────────┐
   browser ─┼────────────►│  nginx  ├──────────────────►│  oddjob  │
            │             └─────────┘                   └────┬─────┘
   ghosts  ─┘              rate limits                       │ db:5432
                           TLS                          ┌────▼─────┐
                                                        │ postgres │
                                                        └──────────┘
```

**Postgres is never published.** Not to the internet, not to the LAN.
The compose file binds it to `127.0.0.1` so a `psql` on the host works
and nothing else can reach it. If you do not need that, delete the
`ports:` block from the `db` service entirely — the app reaches it over
the compose network either way.

---

## 1. The stack

```bash
cp .env.example .env
# POSTGRES_PASSWORD: generate it, do not choose it
#   openssl rand -base64 30
# BIND_ADDRESS stays 127.0.0.1 — nginx is the only thing that should
# reach the app directly.
docker compose up -d
curl -s localhost:8000/api/auth/setup-required     # {"setup_required":true}
```

## 2. TLS and the proxy

Put any host-specific Compose values, including a nondefault `PROXY_TLS_PORT`,
in the Compose directory's untracked `.env`.

```bash
cp deploy/nginx/oddjob.conf        /etc/nginx/sites-available/oddjob
cp deploy/nginx/oddjob-proxy.conf  /etc/nginx/snippets/
sed -i 's/oddjob.example.com/YOUR-HOST/g' /etc/nginx/sites-available/oddjob
ln -s /etc/nginx/sites-available/oddjob /etc/nginx/sites-enabled/

certbot --nginx -d YOUR-HOST
nginx -t && systemctl reload nginx
```

If you also use `nginx/oddjob-connect.conf`, set `ssl_certificate` and
`ssl_certificate_key` to your local certificate and key paths before installing it.

## 3. The step everyone forgets

In **Site Config → `site.base_url`**, set `https://YOUR-HOST`.

This is not cosmetic. It decides:

- whether the session cookie carries **Secure** — leave it `http://`
  behind TLS and the cookie ships without it;
- whether **HSTS** is sent at all;
- what host **magic sign-in links** point at. Wrong here and you email
  somebody a link to `127.0.0.1`.

## 4. Create the admin account immediately

The first visit to a fresh install creates the first account with no
authentication, because there is nobody to authenticate as yet. Between
`docker compose up` and that first visit, anyone who reaches the host
can claim it.

Do it before the DNS record exists, or over an SSH tunnel:

```bash
ssh -L 8000:127.0.0.1:8000 you@host     # then open localhost:8000
```

---

## Checks worth running once it is up

```bash
# Postgres must not answer from anywhere but the host itself.
nmap -Pn -p 5432,5433 YOUR-HOST          # expect filtered/closed

# The app must not be reachable except through nginx.
curl -m 5 http://YOUR-HOST:8000/         # expect a timeout or refusal

# Sign-in is rate limited. The seventh attempt in a minute is a 429.
for i in $(seq 1 8); do
  curl -s -o /dev/null -w "%{http_code} " -X POST \
    -H 'Content-Type: application/json' \
    -d '{"username":"x","password":"y"}' https://YOUR-HOST/api/auth/login
done; echo

# TLS, HSTS and the Secure cookie.
curl -sI https://YOUR-HOST/ | grep -i strict-transport-security
```

Expect the login loop to read `401 401 401 401 401 401 429 429`. If it
is `401` all the way, the limit is not applied and the install is a
password-guessing target.

---

## Ghosts

Ghosts reach Oddjob over the same public name, and nothing about them
needs to change beyond `GHOST_SERVER=https://YOUR-HOST`. They are
deliberately **not** inside the login rate-limit zone: a fleet
heartbeats every few seconds and submits results in bursts after a long
scan, and throttling that drops findings from work that has already run
against someone's estate. They authenticate with a signed agent key
rather than a password, so they are not the brute-force surface.

One result is capped at `ODDJOB_MAX_RESULT_BYTES` (default 256 MiB),
counted as it streams in. A result over it is not stored or imported:
its task is failed with the reason on it, so somebody narrows the task
rather than wondering where the crawl went. Keep nginx's
`client_max_body_size` above the cap (it is 512m here), or nginx answers
413 first and the task is never told why.

## Tuning the database for the box it is on

`docker-compose.yml` sets four Postgres memory parameters, because
Postgres itself does not: its defaults assume a machine that might
have 256 MB of RAM, and nothing ever revisits them.

On the reference deployment, left at the defaults, that meant
`shared_buffers=128MB` against an 8.9 GB database — a **20.8% cache
hit ratio** and **678 TB read from disk**, while the container used
250 MB of the 30 GB available to it. A healthy instance sits above
99%.

The shipped values suit a small VPS. Raise them with environment
variables if the host has room:

| variable | default | what it is |
|---|---|---|
| `POSTGRES_SHARED_BUFFERS` | `1GB` | Postgres' own cache. About a quarter of the RAM you will give it. |
| `POSTGRES_EFFECTIVE_CACHE` | `3GB` | A **hint** about the OS page cache, not an allocation. Roughly three quarters. |
| `POSTGRES_WORK_MEM` | `16MB` | Per sort **node** per connection — not per query. A big value times a deep plan times the pool is a real number. |
| `POSTGRES_MAINTENANCE_WORK_MEM` | `256MB` | Index builds and `VACUUM`. Only a few run at once. |
| `POSTGRES_SHM` | `1gb` | Not tuning. Docker gives a container 64 MB of `/dev/shm`, and a parallel sequential scan fails with "could not resize shared memory segment" when it needs more. |
| `POSTGRES_RANDOM_PAGE_COST` | `1.1` | Postgres defaults to `4`, which assumes a **spinning disk**. On SSD/NVMe that tells the planner an index scan is four times dearer than it is, so it picks sequential scans over indexes that would win. Raise it towards 4 only if you really are on rust. |
| `POSTGRES_TOAST_COMPRESSION` | `lz4` | 75% of the reference database is TOAST — scanner output and captured HTTP bodies. lz4 is much faster to compress and decompress than the default `pglz` at a similar ratio. Applies to newly written data; existing values stay readable. |
| `POSTGRES_MAX_WAL_SIZE` | `4GB` | At the 1 GB default a bulk import checkpoints every few seconds, and each checkpoint makes the next write of every page a full-page write into the WAL. |
| `POSTGRES_WAL_COMPRESSION` | `lz4` | Compresses those full-page writes. |
| `POSTGRES_AUTOVACUUM_SCALE` | `0.05` | The default `0.2` waits for a fifth of a table to be dead. On 200,000 rows that is 40,000 dead rows, and the reference box sat at 12–16% dead across its largest tables. |
| `POSTGRES_AUTOANALYZE_SCALE` | `0.02` | The same, for statistics. |

```bash
# in .env, for a 32 GB host
POSTGRES_SHARED_BUFFERS=2GB
POSTGRES_EFFECTIVE_CACHE=6GB
POSTGRES_MAINTENANCE_WORK_MEM=512MB
```

**If you keep a `docker-compose.override.yaml` that sets `command:`
on the db service, it replaces the tuning rather than adding to it.**
Compose replaces sequences wholesale. An override that loads
`pg_stat_statements` must repeat every `-c` line from
`docker-compose.yml`, or the database quietly goes back to the
defaults — which is exactly how the reference deployment did.

Whether any of this is working is one query:

```sql
select round(100.0*sum(heap_blks_hit)
             /nullif(sum(heap_blks_hit)+sum(heap_blks_read),0), 2) as cache_hit_pct
from pg_statio_user_tables;
```

## Upgrading an existing install to PostgreSQL 18

**Do this before pulling, or the database will not start.** The `db`
service moved to Chainguard's image, which is PostgreSQL 18. Postgres
refuses to start against a data directory written by a different major:

```
FATAL:  database files are incompatible with server
DETAIL: The data directory was initialized by PostgreSQL version 17,
        which is not compatible with this version 18.6.
```

There is no in-place upgrade. The data comes out as SQL, the volume is
destroyed, and the data goes back in:

```bash
./deploy/pg17-to-18.sh            # dry run: dump and verify, change nothing
./deploy/pg17-to-18.sh --commit   # actually do it
```

The dry run is worth doing first — it dumps, checks the dump is complete,
and stops. It refuses to go further on a dump that is suspiciously small,
has too few tables, or lacks the completion marker, because the failure
that matters is destroying a volume on the strength of a dump that was
empty because the password was wrong.

The dump is written to `deploy/` and **is not deleted**, whatever happens.
If the restore goes wrong it is the only copy of the engagement. Delete it
yourself once the application is confirmed working.

A fresh install needs none of this — there is no volume to migrate.

### When Dependabot bumps the db digest

Check the major version before merging it. Every other digest bump in this
repository is safe to take on faith; this one can stop the database,
because Chainguard's free tier publishes only the mutable `latest` and a
digest is the only thing that says which major you are about to run.

```bash
docker run --rm --entrypoint /usr/bin/postgres IMAGE@DIGEST --version
```

## Updating itself

`deploy/docker-compose.autoupdate.yaml` pulls and restarts Oddjob when the tag
it runs moves:

```bash
docker compose -f docker-compose.yml -f deploy/docker-compose.autoupdate.yaml up -d
```

It needs `ODDJOB_IMAGE` to name a **published** tag. A locally built
`oddjob:local` has no upstream digest to compare against, so auto-update
silently does nothing — which is the state a host is in by default, without any
sign that it is.

**The entrypoint runs `alembic upgrade head` before serving, so this means
migrations apply unattended**, on whatever schedule the tag moves. On
`:develop` that is every merge to main, against a database holding findings,
captured traffic and credentials. `:nightly` gives the same automation with a
night of soak; a semver tag gives it only when somebody decides. Choose by how
much you would mind a bad migration at 3am.

The watchtower it adds is **scoped** (`WATCHTOWER_SCOPE=oddjob`), so it only
touches Oddjob and any unscoped watchtower already on the host leaves Oddjob
alone. Tightening an existing host-wide watchtower instead would speed up
updates for every other container too — a media server restarting mid-stream
because an unrelated `:latest` moved.

## Which image to run

CI publishes to Docker Hub as `cr0n1cx/oddjob` and `cr0n1cx/ghost`, both
`linux/amd64` and `linux/arm64`:

| tag | moves | what it is |
|---|---|---|
| `develop` | every merge to main | what main currently is |
| `nightly` | 03:17 UTC | what a promotion draws from |
| `vX.Y.Z`, `latest` | on promotion | a release, by hand |
| `buildcache-<arch>` | every build | the layer cache. Not a runnable image |

To pin to one exact build, use the digest rather than a name:

```bash
docker buildx imagetools inspect cr0n1cx/oddjob:develop \
  --format '{{json .Manifest.Digest}}'
```

`develop-<sha>`, `nightly-<date>` and `src-<key>` were written on
every run until 0.1.43. Nothing resolved them — not the workflows,
not this deployment — so they were a row in the registry listing
rather than a pin, and a digest is a better one anyway. The fact
`src-<key>` recorded, which source a given image was built from, is
stamped on the image itself as `ai.xsecurity.source-key`.

`develop` and `nightly` are the same bytes whenever the source has not
changed between them — the scheduled run retags rather than rebuilds,
so there is no second build that merely ought to match.

**Run an immutable tag in anything you care about.** `develop` moves
under you, which is the point of it and the reason not to pin
production to it:

```bash
# what is :develop right now
docker buildx imagetools inspect cr0n1cx/oddjob:develop \
  --format '{{json .Manifest.Digest}}'
```

A promotion is `Actions → promote → Run workflow`, choosing `minor` or
`major`. It retags by digest and never rebuilds, so the version number
lands on bytes somebody has actually run.

## What this still does not give you

- **No IP allowlist.** If only your team should reach it, say so in
  nginx (`allow`/`deny`) or put it behind a VPN. A login form is a
  thinner boundary than not being reachable at all.
- **No audit of the proxy itself.** nginx's access log is the only
  record of requests that never reached the app, including the ones the
  rate limiter turned away.
- **No backups.** `pgdata` is a Docker volume. Losing it loses the
  engagement.

## Observability (optional)

Oddjob can export OpenTelemetry traces and metrics over OTLP — request
latency, DB-query and upstream spans, RED metrics, process CPU/memory/IO,
and an event-loop-lag gauge that names the single-worker stalls latency
alone hides. It is **off unless `OTEL_EXPORTER_OTLP_ENDPOINT` is set** and
ships nothing until you point it at Grafana Cloud or any OTLP backend. See
[`docs/observability.md`](../docs/observability.md).
