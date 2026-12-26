---
name: Spring Boot application testing
description: Tests Actuator, filter chain order, method security, entity binding and expression injection in Spring Boot. Use when error pages or headers show Spring.
category: Platforms and frameworks
keywords: [Spring Security, SpEL, Jackson, heapdump, H2 console, Spring Data REST, WebFlux, Java, JSESSIONID, Thymeleaf]
triggers:
  - "fingerprint:spring boot"
  - "fingerprint:whitelabel error page"
roe_tier: active
ghost_tasks:
  - httpx
version: "1.0.0"
---

# Spring Boot application testing

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
A host shows the "Whitelabel Error Page", `X-Application-Context`, `/actuator` or other Spring signs, or you have its source.

## Identify
- Request `/actuator`, `/actuator/health`, `/actuator/mappings` and `/v3/api-docs` with GET. Find the context path and management port before you trust a 404.
- Never call an Actuator operation that writes, such as `shutdown`, `loggers` or `refresh`.
- With source, resolve versions from the build file, whether the app uses MVC or WebFlux, and the active profile.

## What to test
### Actuator and consoles
- Only a few endpoints are exposed by default, so a longer list means someone changed it.
- `/env` may mask values. Look at the response before you claim a leak.
- `/heapdump` contains live memory. Confirm it with a HEAD request or the first bytes; do not download the dump without approval.
- `/h2-console` outside development exposes a database console. Report that it is reachable and do not sign in.

### Authorization
- The first matching rule wins, so an early `permitAll()` or a wide pattern hides later rules.
- A path that no filter chain matches has no Spring Security at all.
- `@PreAuthorize` needs method security to be enabled, and does not apply to private methods or calls within the same class.
- `hasRole("ADMIN")` checks for `ROLE_ADMIN`; look for mismatched names.
- Compare path forms: trailing slash, `;` parameters, encoded slash and letter case. A bypass needs the protected response.

### Requests and data
- A JPA entity used as a request body accepts every field with a setter. Add one, such as `role`, to your own test record and read it back.
- Spring Data REST publishes repositories with write verbs. Test them as a low-privilege user on your own records.
- `csrf().disable()` matters only where the browser sends a session cookie by itself.
- `allowedOriginPatterns("*")` with credentials reflects any origin. Prove a cross-origin read.
- Error pages: try `?trace=true` for stack traces.

### Expression injection
Input that is parsed as SpEL, a Thymeleaf view name or a validation message template can be evaluated. Send `${7*7}` and `#{7*7}` and look for `49`. Stop at arithmetic unless the operator approves more.

### Deserialization
With source, find `@JsonTypeInfo(use = Id.CLASS)`, `activateDefaultTyping` and session stores that use Java serialization, then trace whether you control the type name. Send no gadget chain without approval.

### Sessions
Compare the session identifier before and after sign-in, and replay a request after logout with your test account.

## Verify
Compare identities or paths for the same action. A vulnerable version in a build file is a lead until its conditions hold in the running app.

## False positives
- 401 or 403 from Actuator for one user says nothing about other roles or the management port.
- CSRF switched off on an API that uses only bearer tokens.
- Jackson type information with no input that reaches it.
