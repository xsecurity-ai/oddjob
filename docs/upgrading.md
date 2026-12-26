# Upgrading and releases

<!-- toc: written by scripts/docs_toc.py -->

| | Documentation |
|---|---|
| **Start** | [Overview](../README.md) · [Full setup](setup.md) · [Configuration](configuration.md) · [Environment variables](environment.md) · [PostgreSQL setup](postgresql.md) · **Upgrading and releases** · [Deployment files](../deploy/README.md) · [Security](../SECURITY.md) |
| **Ghosts** | [What a Ghost is](../ghost/README.md) · [Advanced Ghost configuration](ghosts.md) · [Scanners and tools](ghost-tools.md) · [Browse through a Ghost](ghost-proxy.md) · [Ghost traffic](ghost-traffic.md) · [Cloud permissions (AWS, GCP, Azure, DigitalOcean)](cloud-permissions.md) · [Cloud Ghosts](cloud-ghosts.md) |
| **AI** | [Agentic usage](agentic.md) · [MCP setup and usage](mcp.md) |
| **Develop** | [Local development](development.md) · [Unit tests](testing.md) · [Agent evals](../backend/evals/README.md) · [Bugs and feature requests](CONTRIBUTING.md) |
| **Reference** | [Reference](reference.md) · [Importing](reference-importing.md) · [Software and CVEs](reference-software.md) · [Repositories](repositories.md) · [Agent and Slack](reference-agent.md) · [Web UI](reference-ui.md) · [Test accounts](credentials-recorder.md) · [Recorder contract](credentials-desktop-contract.md) · [Observability](observability.md) · [Performance](performance.md) |

<!-- /toc -->

## Upgrade

Take a [backup](postgresql.md#back-up) first. Migrations run when the app starts.

```bash
git pull
docker compose up -d --build                    # an image you build yourself
docker compose pull && docker compose up -d     # a published image
```

If your database volume is still PostgreSQL 17,
[move it to 18](postgresql.md#upgrade-from-postgresql-17) before you pull.

## Choose an image

CI publishes `cr0n1cx/oddjob` and `cr0n1cx/ghost` to Docker Hub, for
`linux/amd64` and `linux/arm64`. Set `ODDJOB_IMAGE` in `.env` to use one.

| Tag | Moves |
|---|---|
| `develop` | on every merge to `main` |
| `nightly` | daily at 03:17 UTC |
| `X.Y.Z`, `vX.Y.Z`, `latest` | when a maintainer promotes a release |

No release has been promoted yet, so only `develop` and `nightly` exist today.
Tags move. To pin an exact build, use its digest:

```bash
docker buildx imagetools inspect cr0n1cx/oddjob:nightly --format '{{json .Manifest.Digest}}'
```

`buildcache-*` tags are CI's layer cache and do not run.

## Update automatically

```bash
docker compose -f docker-compose.yml -f deploy/docker-compose.autoupdate.yaml up -d
```

This adds a watchtower that checks every five minutes and touches only Oddjob.
Know what you are choosing:

- `ODDJOB_IMAGE` must name a published tag. With a locally built image the
  overlay does nothing, silently.
- **Migrations run unattended.** On `develop` that is after every merge.
  `nightly` has had time to soak.
- It mounts the Docker socket, which amounts to root on that host.

Ghosts have [their own overlay](ghosts.md#keep-it-current).

## Versions and releases

`VERSION` at the repository root holds one semver triple. The API, the image
label and every Ghost read it. **Site health** shows Oddjob's version and every
version the Ghosts are running.

- **Patch:** the pre-commit hook raises it once per branch when shipped source
  changes.
- **Minor and major:** the **bump-version** workflow commits the new number to
  `main`.
- **Release:** the **promote** workflow retags a published image by digest as
  `X.Y.Z` and `vX.Y.Z`, and as `latest` when it is the highest release. Then it
  pushes the matching git tag. It never rebuilds.

A local build adds `-dev-<time of the last commit>`:

```bash
scripts/version.sh              # 0.0.1-dev-1759900000
scripts/version.sh --release    # 0.0.1
ODDJOB_RELEASE=1 make release   # in ghost/: binaries with the bare version
```
