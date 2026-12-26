---
name: Grafana and Prometheus exposure
description: Tests exposed Grafana, Prometheus, Alertmanager and exporters for data leaks, SSRF and known CVEs. Use when a monitoring service answers without sign-in.
category: Platforms and frameworks
keywords: [observability, Loki, Tempo, Jaeger, "node_exporter", CVE-2021-43798, CVE-2024-9264, CVE-2025-4123, PromQL, data source proxy]
triggers:
  - fingerprint:grafana
  - fingerprint:prometheus
  - fingerprint:alertmanager
roe_tier: operator-go
ghost_tasks:
  - httpx
version: "1.0.0"
---

# Grafana and Prometheus exposure

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
A host serves Grafana (usually 3000), Prometheus (9090), Alertmanager (9093), an exporter (9100 and similar), Loki (3100) or Jaeger (16686). The open page is only the start: what matters is the data or network access it gives.

## Identify
Read the version and the sign-in state first. These are plain reads.

```
GET /api/health                  # Grafana version and commit
GET /api/frontend/settings       # Grafana build, sign-in options, data source types
GET /api/datasources             # Grafana: 200 without a session means anonymous access is too broad
GET /api/v1/status/buildinfo     # Prometheus version
GET /api/v1/targets              # Prometheus: 200 means no authentication
GET /api/v2/status               # Alertmanager: 200 means no authentication
```

Register the exact version with `register_software` and look it up with `get_cve` and `search_exploits`. Do not try default or guessed passwords.

## What to test
### Prometheus and Alertmanager
- Both ship without authentication, so reachability is the flaw. Pair it with the sensitive data it exposes.
- `/api/v1/status/config` shows scrape settings. Fields typed as secrets appear as `<secret>`; do not report those as leaked. User names and credentials written inside a target URL are not masked.
- `/api/v1/targets` and the queries `up`, `kube_pod_info`, `node_uname_info` and `*_build_info` give internal hosts, cluster layout and exact versions. Take a small sample, not a bulk export.
- Alertmanager accepts new silences without authentication in a default install. Report that from the open API and the version. Never create or change a silence: it hides real alerts from the customer.

### Grafana data source proxy
- A proxied path is joined to the base URL of the selected data source. Appending a metadata path to an ordinary Prometheus source only reaches Prometheus; that is not SSRF.
- Reaching another host needs permission to create or edit a data source. With an account that has it, and with the operator's approval, add one uniquely named source that points at an agreed canary, read it once, then delete it.
- Contact points and webhooks are a second outbound path. Point them only at a callback address you control.

### Known Grafana flaws
| CVE | Affected | Condition |
|---|---|---|
| CVE-2021-43798 | 8.0.0-beta1 to 8.3.0 | File read through a plugin static path, no sign-in needed |
| CVE-2024-9264 | 11.0 to 11.2 | SQL Expressions; only when the `duckdb` binary is in the server's PATH |
| CVE-2025-4123 | Check the advisory for the branch | Open redirect to script execution; SSRF only with the image renderer plugin |
| CVE-2021-39226 | Check the advisory for the branch | Unauthenticated snapshot access; view only, never call the delete path |

For the file read, request one harmless file such as `/etc/hostname`. Stop there: `grafana.ini`, `grafana.db` and service account tokens hold live secrets and need separate approval.

### Logs and traces
Loki, Tempo and Jaeger can hold request headers, tokens and personal data. Query a narrow time range, confirm the class of data, and redact it.

## Verify
- SSRF: the body of the canary returned through Grafana, not only a delay.
- CVE: version match plus one harmless result. A version match alone is a lead.
- Secrets found on the way: file them with `add_secret_finding`. Do not sign in with them.

## False positives
- The service is meant to be public, or holds only demonstration data.
- A sign-in proxy protects the real entry point and you tested around it from a trusted network.
- CVE-2024-9264 where `duckdb` is not installed, which is the default.
- A vendor backport fixed the flaw without a new major version.
