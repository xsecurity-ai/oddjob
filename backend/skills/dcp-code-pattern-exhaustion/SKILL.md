---
name: Repeated flaw search
description: Turns one confirmed flaw into a search for the same root cause across the codebase. Use right after confirming any source-code vulnerability.
category: Source code review
keywords: [variant analysis, root cause, opengrep rule, semgrep rule]
roe_tier: operator-go
version: "1.1.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Repeated flaw search

When you find a vulnerability, you have found a PATTERN. The same developer
who wrote one broken auth check likely wrote twenty. The same framework that
misses one guard has a systemic design gap. One root cause → multiple CVEs.

Real-world examples:
- Parse Server: 4 advisories from guard bypass patterns (prototype chain,
  falsy-value guard, protected-field bypass, complexity validator)
- zrok: 3 advisories from access control (symlink traversal, broken ownership,
  reflected XSS in callback)
- AVideo: 3 advisories from deployment config (SSRF, exposed installer,
  memcached session leak)

## The Exhaustion Loop

### 0. State the cause, then match it exactly

1. Write why the code is wrong, not what it does: "this handler looks up a record by an identifier from the request and never compares its owner".
2. List where the same mistake could hide: sibling functions, other types of record, another language's client, an older API version, jobs that skip the route layer.
3. Search for the known case first. With the repository in Oddjob, `search_repository` finds exact text in any case. If your words do not find the flaw you already have, you have misread it. Stop and read again.
4. Widen **one part at a time**: first the variable, then the function, then the module, then similar functions. Read every new hit before the next step.
5. When more than half of the new hits are noise, go back one step. That is the widest useful search.

Search the whole repository, not only the module where the first one was. Try the empty, missing and very large value on each candidate, not just the normal one.

### 1. Classify the root cause

Starting points for a person with a local copy. `search_repository` does not read patterns, so there search the plain words:

| Root Cause | Search Pattern |
|---|---|
| Missing auth/authz check | `grep -rn 'def handle_\|router\.\(get\|post\|put\|delete\)' \| grep -v 'auth\|permission\|require\|middleware'` |
| Unvalidated path parameter | `grep -rn 'req\.params\|request\.args\|ctx\.params' \| grep -v 'sanitize\|validate\|path\.resolve\|path\.normalize'` |
| SQL string interpolation | `grep -rn 'f"SELECT\|f"INSERT\|f"UPDATE\|query(.*\+.*\|query(.*\$\{' --include='*.py' --include='*.ts' --include='*.js'` |
| shell: true with user input | `grep -rn 'shell:\s*true\|shell=True\|os\.system\|subprocess\.call.*shell' --include='*.py' --include='*.ts' --include='*.js'` |
| Missing ownership validation | `grep -rn 'delete\|update\|modify' --include='*.py' --include='*.ts' \| grep -v 'owner\|author\|created_by\|user_id.*=='` |
| Default-open feature flag | `grep -rn 'enabled.*=.*false\|feature.*disabled\|trust.*=.*true' --include='*.ts' --include='*.py'` |
| Unsafe deserialization | `grep -rn 'pickle\.loads\|yaml\.load\|yaml\.unsafe\|unserialize\|JSON\.parse.*reviver\|eval(' --include='*.py' --include='*.js' --include='*.php'` |
| Type confusion in guard | `grep -rn 'typeof.*==\|instanceof\|is_array\|Array\.isArray' --include='*.ts' --include='*.js' --include='*.php'` |
| Missing CSRF/state check | `grep -rn 'state=\|csrf\|nonce' --include='*.py' --include='*.ts' \| grep -v 'verify\|validate\|check'` |
| Prototype pollution | `grep -rn 'Object\.assign\|merge(\|extend(\|deepMerge\|_.merge\|lodash' --include='*.js' --include='*.ts'` |

When words are not enough, a person can write a rule. Oddjob runs opengrep with its own rules only, so this runs elsewhere and its result is imported:

```yaml
rules:
  - id: order-lookup-without-owner
    languages: [python]
    severity: ERROR
    message: Order is loaded by a request value with no owner check
    patterns:
      - pattern: Order.get($ID)
      - pattern-not-inside: |
          ...
          require_owner(...)
          ...
```

```bash
opengrep scan --config rule.yml --sarif -o variants.sarif ./src
```

Test a rule on two small files first: one with the flaw, which it must report, and one with the fix, which it must not. Use `mode: taint` with sources, sinks and sanitizers when the value travels through variables. Import the result with `import_report(content, fmt="sarif")`.

### 2. Enumerate all instances

Run the search. For EACH hit:
1. Check: is this the SAME pattern as the confirmed vuln?
2. Check: is there a mitigation the original instance lacked?
3. Check: is this in test/fixture/example code? (reject if so)

Record each with `triage_findings` or `add_finding`, and name the original finding's number in the note.

### 3. Prioritize by impact

Not all instances are equal. Prioritize:
- **Unauthenticated endpoints** over authenticated ones
- **Write/delete operations** over read-only
- **Production code paths** over admin/debug routes
- **External-facing** over internal-only

### 4. Verify each instance

Feed each top candidate to the verifier with a separate positive and baseline
command. Persist the a negative control result beside the candidate;
only a result with ``validated=true`` becomes a separate operational finding.

### 5. Exhaustion criteria

Stop the pattern search when:
- All instances have been checked (grep returns no unchecked matches)
- Remaining instances have proper mitigations in place
- The pattern no longer applies (different framework version, different code path)
- You've hit 10+ findings from the same pattern (diminishing returns on signal)

Record with `record_fact`: the cause, each search you ran, how many hits it gave, how many were real, and what you did not search. The next person can then continue instead of starting over.
