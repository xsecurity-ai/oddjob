---
name: API endpoint discovery
description: Finds the routes, methods, parameters and authentication of an HTTP API. Use when a host serves JSON or a front end calls a backend.
category: API
keywords: [OpenAPI, Swagger, GraphQL introspection, source map, shadow API]
triggers:
  - fingerprint:swagger
  - fingerprint:openapi
  - fingerprint:graphql
roe_tier: active
ghost_tasks:
  - httpx
  - katana
  - graphql
version: "2.0.0"
---

# API endpoint discovery

## When to use
A host serves JSON, has an API path, or a front end calls a backend. The result is a list of routes with method, parameters and who may call them. `api-security` then tests that list.

## Start with what is already stored
1. `logbook_check` for the host, so you do not repeat a crawl.
2. `list_web_urls` for addresses already crawled, and `list_web_addresses` for live web services.
3. `search_web_assets` in `text` mode for route strings in stored scripts. Try `/api/`, `/v1/`, `/graphql`, `baseURL`, `axios.create`, `fetch(` and `sourceMappingURL`.
4. `get_web_asset` on each script that matches, in parts of up to 20,000 characters. Note routes, parameter names and header names near each call.

A route that appears only in an administrator's script is worth more than ten in the public one.

## Look for a published description
Queue one `httpx` task per host rather than many single requests:

```
task_ghost(kind="httpx", targets="https://api.acme.example",
  args={"extra": "-path /openapi.json,/swagger.json,/v3/api-docs,/v2/api-docs,/api-docs,/swagger/v1/swagger.json,/.well-known/openid-configuration,/graphql -mc 200,401,403"})
```

- Compare each answer with one for a path that cannot exist, such as `/oddjob-none.json`. Many sites answer 200 to everything.
- For a real description, read `servers`, `securitySchemes`, and each operation's `security`. An operation with `security: []` is declared public.
- For GraphQL, queue the `graphql` task with the full URL. If introspection is off, take operation names from the scripts.
- For SOAP, ask for `?wsdl`. For gRPC, use `dcp-api-grpc`.

If source is in the project, `get_repository` returns its code map: routes, hosts and API descriptions. This is better than any crawl.

## Crawl
Queue `katana` for the front end. Add `params` on a full URL only for routes that take input and only after the crawl, since it sends many requests.

## Fill in the table
For each route, send one unauthenticated request with `replay_request` and record:

| Column | How to fill it |
|---|---|
| Method and path | Replace values with names: `/orders/{id}` |
| Parameters | From the description, script or captured request |
| Sign-in needed | 401 or 403 against the normal answer |
| Identifier | Number, UUID, email address or slug |
| Risk | Reads other people's data, changes state, takes a URL or file |

Use only GET, HEAD and OPTIONS here. A route known only as POST or DELETE goes in the table untested.

## Older versions and forgotten hosts
- For `/v3/orders`, ask for `/v2/orders` and `/v1/orders`. An older version that answers may lack a later check.
- Compare names such as `api`, `api-dev` and `m` in `list_web_addresses`. Check scope before touching a host you just learned about.

## What counts as proof
- A route exists when its answer differs from the made-up path in status, length or error text.
- A 405 with an `Allow` header proves the path, not that a method is open.

## False positives
- The front end's index page returned for every path.
- A gateway's own 401 for paths the backend does not have.
- Example routes in a bundled library's documentation.
- A public description of a public API. This is not a finding.

## When to stop
Stop when two sources in a row add no new route, when answers turn to 429 or 503, or when a firewall page appears. Log it and slow down.

## What to record
- `record_fact` with the route table for the host, so another agent can use it.
- `add_logbook_entry` with what you asked for and what was missing.
- `add_finding` only when a route or description exposes data it should not. Quote the request and response.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
