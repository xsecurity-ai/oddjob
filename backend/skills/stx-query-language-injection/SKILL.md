---
name: Search and filter expression injection
description: Tests search, filter and selector fields that build JSONPath, OData, Lucene, Cypher or similar expressions. Use when a filter is not plain SQL or NoSQL.
category: Web
keywords: [JMESPath, XPath, LDAP, Elasticsearch, Neo4j, graph query, query DSL, expression injection, boolean oracle]
roe_tier: active
version: "1.0.0"
---

# Search and filter expression injection

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
A field filters or looks up records, and the back end may insert it into an expression. For SQL, MongoDB operators, LDAP or XPath alone, the existing skills go deeper: `dcp-web-sqli`, `dcp-web-nosqli`, `dcp-web-ldapi`, `dcp-web-xpath-xslt`.

## Set a baseline
For each search, filter, sort, tenant or role field:
1. Record a value that matches a known test record, and one that matches nothing.
2. Keep every other field, the session, paging and order the same.
3. Compare which records return, not only the status or length.

## Paired test
Send a pair that is always true and always false, closed to fit the expression around it. For JSONPath with a field `status` and the known value `active`:

```text
active' || @.status == @.status || 'active      true: returns more
active' && @.status != @.status && 'active      false: returns nothing
```

Repeat with double quotes. Injection makes the first return more and the second less. A lone quote that causes an error shows only that a parser was reached.

Test every field on its own. A safe `name` field says nothing about `status` beside it.

## Fit the language
| Language | Signs | How to vary |
|---|---|---|
| JSONPath, JMESPath | `$`, `@`, brackets, backticks | Close the comparison, add a condition, close it again |
| OData | `$filter`, `eq`, `and`, single quotes | Close the string and add a true or false clause |
| Lucene, Elasticsearch | `field:value`, `AND`, `OR` | Close the term and compare a wide and a contradictory clause |
| Cypher | `MATCH`, `WHERE`, quotes | Close the string and add a condition; never add a write clause |

Change one thing at a time. Prefer reads, avoid expressions that match everything on a large data set, and keep the page size small.

## Is it a security boundary?
Extra results matter when the filter was enforcing a tenant, owner or role. Show that your test user received a record that the normal interface refuses, ideally one owned by your second test account.

## Verify
Keep both baselines, the true and false pair, and a repeat of each. If you have only an error message, record it as a lead.

## False positives
- Documented search syntax or wildcards.
- Results that change with ranking, paging or new data.
- An empty reply caused by a hidden parser error; confirm with a valid false condition.
