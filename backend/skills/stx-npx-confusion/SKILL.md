---
name: Package runner name confusion (npx)
description: Finds npx, bunx and dlx commands that could fetch an unintended public package. Use when reviewing CI files, setup scripts or MCP and agent configs.
category: Supply chain
keywords: [npm exec, pnpm dlx, yarn dlx, deno, scoped package, bin name, command squatting, ".mcp.json", postinstall]
roe_tier: recon
version: "1.0.0"
---

# Package runner name confusion (npx)

> Adapted from Strix (usestrix/strix, commit 1435efc, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorized testing host: Ghosts run only their own task kinds. Check the log book first, and record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement: no password guessing, no default credentials, nothing destructive.

## When to use
You have source, CI files, documentation or agent configuration that starts tools with `npx`, `npm exec`, `bunx`, `pnpm dlx`, `yarn dlx` or `deno run npm:`. For private package names missing from a public registry, use `dcp-exploit-dep-confusion`.

## Boundary
Reading and registry lookups only. Never publish or reserve the name, and do not run the command to see what happens: it can execute a stranger's code.

## How it goes wrong
A package and its command can have different names. `@acme/tooling` may provide the command `acme-tool`. Inside the project, `npx acme-tool` finds the installed command. Elsewhere, npm treats `acme-tool` as a public package name, downloads it and runs it.

| Runner | Behavior |
|---|---|
| `npx`, `npm exec` | Looks for an installed command, then fetches a package with that name |
| `bunx` | Looks for an installed package, then fetches |
| `pnpm dlx`, `yarn dlx` | Always fetches the named package; there is no local step to miss |
| `deno run npm:` | Fetches exactly what is named; check the name and version |

## Find the commands
```bash
rg -n -g '!node_modules' \
  -e '\b(npx|npm\s+exec|bunx|pnpx|pnpm\s+dlx|yarn\s+dlx)\s+\S+' \
  -e '\bdeno\s+run\b.*\bnpm:' \
  -e '"command"\s*:\s*"(npx|bunx|pnpx|pnpm|yarn|deno)"' .
```

Include CI workflows, hooks, dev container files, README setup steps and `.mcp.json`. A `-y` flag removes the prompt before download.

## Check each one
1. Which package was intended? Read `package.json` for `bin` names and dependencies.
2. Is the command installed in every place it runs? Check the CI checkout, a setup step before install, and an agent's working directory.
3. Which registry would answer? Read `.npmrc` and scope settings.
4. Who owns the public name? Use `npm view <name> name maintainers --json` against that registry. First look up a package you know exists and a random name, so that you can tell "missing" from "blocked".
5. What rights would the code have: CI secrets, a release token or a developer's machine?

A 404 means that the name is absent, not that it can be registered. npm refuses names too similar to existing ones and holds some back.

## Verify
Report only the full chain: the command, a place where it is not installed, the public name it selects, who owns that name, and what the process could reach. Say clearly that you did not register the name.

## False positives
- The command is installed everywhere it runs.
- `npx --package @acme/tooling@1.2.3 acme-tool` already names the package.
- The public package is the one intended.
- 401, 403, 429 or a proxy error read as "missing".

## Fix to recommend
Install the tool as a locked dependency and run it from a package script. Where a runner is needed, name the package and exact version with `--package`, and use `--no` or `--no-install` when a download is not wanted.
