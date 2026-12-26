---
name: Cloud and Kubernetes audit
description: Checks an account or cluster for public exposure, broad permissions and secrets, using read calls only. Use when a cluster is exposed or read access is granted.
category: Cloud and containers
triggers:
  - port:6443
  - port:10250
  - port:2379
  - fingerprint:kubernetes
  - fingerprint:aws
roe_tier: active
ghost_tasks:
  - nmap
  - httpx
version: "1.0.0"
---

# Cloud and Kubernetes audit

## When to use
A cluster endpoint is exposed, or the client granted read access to an account.

## Steps
1. Check whether the API server, kubelet, etcd or dashboard answers without authentication.
2. With supplied credentials, list public storage, security groups open to the world and unused keys.
3. In a cluster, review role bindings, privileged pods, host mounts and service account tokens.
4. Look for secrets in environment variables, config maps and images.
5. Use read calls only; creating or changing resources needs written approval.

## Evidence and reporting
Keep the command and output, with account identifiers masked. State what the identity can reach.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
