---
name: Dependency risk review
description: Sorts vulnerable packages by whether an attacker can reach the flaw, and notes risky ones. Use after a dependency scan returns a long list.
category: Supply chain
keywords: [OSV, SBOM, lockfile, reachability, install script, abandoned package, typosquatting]
roe_tier: recon
version: "1.0.0"
---

# Dependency risk review

## When to use
`scan_repository` with `osv` returned many packages, or a client asks which dependencies are risky. For claiming an unregistered internal package name, use `dcp-exploit-dep-confusion`.

## Part one: known flaws
Most reported packages cannot be exploited in a given application. Find those that can.

1. `scan_repository(repository_id, scan="osv")`, then `get_repository` for the list.
2. Note where the version came from. A lockfile shows what is installed. A range in a manifest is a guess: say so.
3. Put each in a group:

| Group | Do |
|---|---|
| Ships and used at run time | Continue |
| Build or test only | Low, unless the pipeline handles outside input |
| Only pulled in by another package | Check whether that package uses the affected part |

4. For each that ships, `get_cve` for the affected function and condition. No CVE number? Read the advisory's own page with `web_research`.
5. `search_repository` for the import, then for the affected function.
6. If it is called, trace the argument to an entry point as in `code-audit`.

| Result | Say |
|---|---|
| Called with attacker-controlled input | Reachable: `add_finding` with the path |
| Called with fixed input | Not reachable today; upgrade |
| Never called | Not reachable; group into one upgrade note |
| Cannot tell | Say which step is unknown |

Order by reachability, then known exploitation, then score. One upgrade often clears many entries: say which.

## Part two: packages that could turn bad
Check direct dependencies, and any that run code during install.

| Sign | How to check |
|---|---|
| Install script | `search_repository` for `postinstall`, `preinstall`, `hasInstallScript` in the lockfile |
| Fetched from an address, not the registry | `git+`, `http`, `github:` in manifest or lockfile |
| Not pinned | `*`, `latest`, or no lockfile in the repository |
| No integrity hash | Lockfile entries without `integrity` or `--hash` |
| Archived or deprecated | Registry page or repository, by `web_research` |
| Very few people can publish | Registry page. Repository contributors are **not** the same people |
| Name close to a popular one | Compare letter by letter |

Facts about a package must come from its registry or repository, with the date. If you cannot get one, write "not known". Not known is neither risky nor safe. Do not fill gaps from memory.

A private package name does not belong in a web search. It tells outsiders about the client.

## Bundled copies
Scanners read manifests, not copied files. Look in `vendor/`, `third_party/` and `static/`, and at version comments in scripts. `list_web_assets` shows what the live site serves, which may differ from the repository.

## What counts as proof
For a flaw: installed version, affected function, and the path from input. A live check needs the rules of engagement to allow it and must be harmless. For a risky package: the dated fact and its source.

## False positives
- A flaw in a feature that needs a setting this application does not use.
- A distribution package with the fix backported.
- A server-only flaw in a package used in the browser, or the reverse.
- An advisory withdrawn later.

## When to stop
Trace every critical and high entry that ships. For the rest, group by upgrade. State how many you traced and how many you did not.

## What to record
One finding per reachable flaw. One combined note for the others, with package, version, where the version came from and the upgrade. Use `register_software` for bundled products seen on a live host.

Stay inside the project scope and rules of engagement. A scanner match is a
lead until you have reproduced it.
