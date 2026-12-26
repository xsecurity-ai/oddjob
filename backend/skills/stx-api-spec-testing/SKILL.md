---
name: API testing from a specification
description: Works through every operation in an OpenAPI, Swagger or Postman file so none is missed. Use when you have an API description and permission to test it.
category: API
keywords: [coverage, collection, contract, endpoint inventory, BOLA, BFLA]
roe_tier: active
ghost_tasks:
  - httpx
version: "1.0.0"
---

# API testing from a specification

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
You have a specification file and a base URL in scope. To find a specification, use `api-recon`. For the tests behind each authorization check, use `api-security`. This skill covers the order of work and proof that nothing was skipped.

## Prepare
1. Check that every server URL in the file is in scope. A specification can name staging or third-party hosts that are not.
2. List each operation: method, path, parameters, body and declared authentication. Resolve `$ref` and `allOf` so that no field is hidden.
3. In a Postman collection, treat saved variables and examples as possible live secrets. File real ones with `add_secret_finding`; use your own test account.
4. Mark operations that delete, pay, send messages or affect other people. Leave them for the operator.

## Work through the list
1. Send one valid request for each operation as a permitted test user, and keep the response as the baseline.
2. Test in order of risk: object reads and writes, exports, administrator actions, then the rest.
3. For each operation, compare the baseline with:
   - no token, where the file says one is needed
   - the second test user's token on the first user's test object
   - a lower role on a privileged operation
   - fields that appear in responses but not in the request body
   - wrong types and boundary values for each parameter
4. Ask with OPTIONS which other methods a path accepts. Specifications often leave out write operations.
5. Compare responses with the declared shape. Extra fields can be a data leak.

## Track coverage
Keep a table of operation, roles tested, result and reason for anything skipped. Add a log book entry when you stop, so that the next person continues from there.

## Verify
Keep the exact request and response. For authorization, show the same request with two tokens.

## False positives
- An operation in the file that is not deployed.
- A missing token accepted on a route that is public by design, where only the file is wrong.
- Status 200 with an error in the body.
