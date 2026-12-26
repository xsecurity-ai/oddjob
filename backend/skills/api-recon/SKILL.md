---
name: API endpoint discovery
description: Finds the routes, methods, parameters and authentication of an HTTP API. Use when a host serves JSON or a front end calls a backend.
category: API
triggers:
  - fingerprint:swagger
  - fingerprint:openapi
  - fingerprint:graphql
roe_tier: active
ghost_tasks:
  - httpx
  - katana
  - graphql
version: "1.0.0"
---

# API endpoint discovery

## When to use
A host serves JSON, has an API path, or a front end calls a backend.

## Steps
1. Request common description paths: openapi.json, swagger.json, api-docs, graphql, .well-known.
2. Crawl the front end and read its script bundles and source maps for routes.
3. For each route record method, parameters, content type and whether it answers without authentication.
4. Compare API versions; old versions often skip newer checks.
5. Add what you find to the target as services and web entries.

## Evidence and reporting
Keep the request and response for each route. Discovery alone is not a finding unless the description or route exposes data it should not.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
