---
name: NestJS application testing
description: Tests guards, validation pipes, serializers, gateways and message handlers in NestJS. Use when errors carry statusCode and message, or you have Nest source.
category: Platforms and frameworks
keywords: [Node.js, TypeScript, UseGuards, ValidationPipe, Mongoose, TypeORM, Prisma, Passport, microservices, Kafka, NATS]
triggers:
  - fingerprint:nestjs
roe_tier: active
ghost_tasks:
  - httpx
version: "1.0.0"
---

# NestJS application testing

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
Error bodies look like `{"statusCode":404,"message":"Cannot GET /x","error":"Not Found"}`, Swagger is served at `/api` or `/api-json`, or you have the source.

## Identify
- Fetch `/api-json`, `/api-docs-json` and `/swagger-json` for routes, input shapes and security schemes.
- With source, map guards at three levels: global, controller and method. Note every `@Public()` and `@SkipThrottle()`.
- Note whether it runs on Express or Fastify; query parsing and schema checks differ.

## What to test
### Guards
- A method without the guard its neighbors have is the most common flaw. Request each route signed out, as a user and as an administrator.
- A guard that reads metadata under one key while the decorator writes another sees nothing, and often allows the request.
- Guards written for HTTP may not work for WebSocket or message handlers. Try the same action over each transport.
- An older API version can remain registered without the newer guard.

### Validation
- `whitelist: true` removes unknown fields. Without it, they reach the handler: add `role` to your own test record.
- Nested objects need both `@ValidateNested()` and `@Type()`, or they are not checked.
- Implicit type conversion can turn strings into booleans or numbers.
- Check that `:id` parameters are parsed before they reach a query.

### Responses and caching
- `@Exclude()` works only when the serializer interceptor is active. Look for password hashes and internal fields.
- `CacheInterceptor` with no user in the key can serve one user's response to another. Compare two test accounts with a unique query string.

### Queries
- Mongoose: send an object such as `{"$ne": null}` where a string is expected, against a search field or your own record.
- TypeORM and Prisma: in source, look for `query()`, `$queryRawUnsafe` and strings joined into a query.
- Generated CRUD endpoints may accept `join`, `filter` and `select` for fields that should stay private.

### Gateways and messages
- A WebSocket gateway needs its own guard and a check for each room.
- Handlers marked `@MessagePattern` or `@EventPattern` often trust the network. If the broker is reachable, report that. Do not publish messages to a live queue without approval.

## Verify
Show paired requests that differ in identity or transport. With source, name the method and the missing decorator.

## False positives
- Unknown fields accepted and then removed.
- `@Public()` on health or sign-in routes.
- A guard applied globally that you missed in the controller.
