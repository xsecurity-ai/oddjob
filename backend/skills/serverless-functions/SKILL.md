---
name: Serverless function testing
description: Tests cloud functions for missing sign-in, unsafe event input and excess permissions. Use when a target runs Lambda, Azure Functions or Cloud Functions.
category: Cloud and containers
keywords: [Lambda, function URL, API Gateway, Azure Functions, Cloud Run, event injection]
triggers:
  - fingerprint:lambda-url
  - fingerprint:execute-api
  - fingerprint:cloudfunctions.net
roe_tier: active
ghost_tasks:
  - httpx
version: "1.0.0"
---

# Serverless function testing

## When to use
A host, script or repository points to cloud functions. The server is not the prize; the function's cloud permissions are. Work from outside first, then from source or given read access.

## Recognize one

| Sign | Service |
|---|---|
| `*.lambda-url.<region>.on.aws` | AWS function address |
| `*.execute-api.<region>.amazonaws.com/<stage>` | AWS API Gateway |
| `*.azurewebsites.net/api/<name>` | Azure Functions |
| `*.cloudfunctions.net`, `*.run.app` | Google Cloud |
| `x-amzn-requestid`, `{"message":"Missing Authentication Token"}` | AWS, often a path that does not exist |

Check that each host belongs to the client and is in scope. Names on shared cloud domains are easy to mistake: a script on the client's site that calls it is good evidence.

Find more with `search_web_assets` for those names, and with `find_by_technology`.

## From outside
1. **Sign-in per route.** Request each known route without a session. Gateways set this per route and method, so one may be open beside ten closed ones.
2. **Around the gateway.** If a function has both a gateway route and its own address, does its own address skip the sign-in, the firewall or the rate limit?
3. **Other stages.** For `/prod/orders`, try `/dev/orders`, `/test/orders` and `/v1/orders`.
4. **Azure keys.** A `code=` value in an address or script is a function key. Record it masked and tell a person.
5. **Trust in headers.** If the function reads an identity from a header the gateway normally sets, send that header to the function's own address.
6. **Errors.** One malformed body often returns a stack trace with file paths, library names or variables.

Then test authorization as for any API: see `api-security`. Keep request counts low: each call costs money and may start other work.

## Event input
Not all input arrives by HTTP. With source, list each trigger and ask who can write to it:

| Trigger | What an outsider may control |
|---|---|
| File upload | Object name (URL-encoded) and contents |
| Queue or topic message | Whole body, if any public route feeds it |
| Email received | Sender, subject, attachments |
| Database change | Fields a user saved |
| Webhook | Everything, until the signature is checked |

Trace these to commands, paths, queries and outgoing requests as in `code-audit`. A name such as `a;id.png` or `../../x` matters when code passes it to a shell or a path. Test live only with a file you may upload and a harmless marker.

## Permissions
From source (`serverless.yml`, `template.yaml`, Terraform) or given read access, look for:
- wildcards: `Action: "*"`, `Resource: "*"`, or a project-wide editor role
- the right to pass a role, change functions, or read all secrets
- one role shared by many functions
- `AuthType: NONE`, `authLevel: anonymous`, or `allUsers` as invoker
- secrets written as plain environment variables
- a public resource policy without a source condition

A person with given access can read the live settings:

```
aws lambda get-policy --function-name NAME
aws lambda get-function-url-config --function-name NAME
gcloud functions get-iam-policy NAME
az functionapp config access-restriction show -g GROUP -n NAME
```

## If a flaw exposes the function's credentials
Stop there. Show the variable **names** and that a value is present. Using the credentials needs a person's explicit approval; `dcp-cloud-aws-iam-enum` then covers read-only steps.

## False positives
- "Missing Authentication Token" from AWS usually means no such route.
- An open function that serves public data.
- A wide role on a function no outsider can reach. Report it as hardening.

## When to stop
Stop on any sign that a call started real work, such as an email or an order. Do not send bursts to show missing limits.

## What to record
Function address, trigger, route, whether sign-in was needed, role and its reach, and the requests used.

Method drawn from secskills (trilwu/secskills, commit ca53957, MIT) and rewritten for Oddjob. See LICENSE-THIRD-PARTY.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
