---
name: "Web Application Reconnaissance — Hub"
description: "Web application enumeration hub — directory/file fuzzing, vhost discovery, API enumeration, CMS scanning, WAF detection, auth surface mapping, cookie audit."
roe_tier: active
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Web Application Reconnaissance — Hub

Sub-skills under this directory:

| Sub-skill | Path | When to load |
|---|---|---|
| Discovery | get_skill("dcp-recon-web-recon-discovery") | directory/file fuzzing, vhost, JS analysis |
| API enumeration | get_skill("dcp-recon-web-recon-api-enumeration") | REST/GraphQL/parameter fuzzing |
| CMS scanning | get_skill("dcp-recon-web-recon-cms-scanning") | WordPress/Joomla/Drupal detected |
| WAF detection | get_skill("dcp-recon-web-recon-waf-detection") | proxy/CDN suspected |
| Auth mapping | get_skill("dcp-recon-web-recon-auth-mapping") | login flow analysis |
| Cookie audit | get_skill("dcp-recon-web-recon-cookie-audit") | sink behind session, race-condition recon |

## Tag-Driven Fast Paths

When the orchestrator passes challenge tags, skip straight to the matching sub-skill:

| Tag | First action | Sub-skill to load |
|-----|-------------|-------------------|
| `sqli` | Fire a single error-triggering payload on every form/param | get_skill("dcp-web-sqli") recon section |
| `ssti` | Probe every reflection point with `{{7*7}}` | get_skill("dcp-web-ssti") recon section |
| `lfi` | Path-traversal probe on every file/path param | discovery.md |
| `idor` | Enumerate object IDs on every user-data endpoint | api-enumeration.md |
| `auth` | Map the full auth flow before other recon | auth-mapping.md |

## HTTP Request Deduplication Pattern

When iterating parameters (IDs, pages, paths), always deduplicate via `recon/probed.txt` to avoid re-probing the same URLs after context summarization:

```bash
URL="http://<TARGET>/api/resource/$ID"
if grep -Fxq "$URL" recon/probed.txt 2>/dev/null; then
  echo "SKIP: $URL"
else
  echo "$URL" >> recon/probed.txt
  curl -sS "$URL" -o /tmp/probe.html -w '%{http_code}\n'
  head -10 /tmp/probe.html
fi
```

**Resume rule**: Before any scan loop, check `tail -1 recon/probed.txt` to find the last probed item and continue from there — not from the beginning.

**Stop rule**: If 5 consecutive probes return the same status code + same response size (±50 bytes), stop that enumeration axis and pivot to a different surface.

## Output files

```
./
├── ffuf_<target>_dirs.json         # Directory fuzzing results
├── ffuf_<target>_vhosts.json       # Virtual host discovery
├── ffuf_<target>_api.json          # API endpoint fuzzing
├── web_sensitive_<target>.txt      # Sensitive file check results
├── js_endpoints_<target>.txt       # Extracted JS endpoints
├── wpscan_<target>.json            # WordPress scan (if applicable)
└── web_recon_<target>_summary.md   # Consolidated web findings
```
