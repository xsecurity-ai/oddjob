---
name: WAF and proxy identification
description: Identifies Cloudflare, Akamai, AWS WAF and other filters, and signs of stacked proxies. Use before active web testing or when requests are blocked.
category: Reconnaissance
keywords: [web application firewall, fingerprinting, Imperva]
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# WAF and proxy identification

## Tooling

```bash
# wafw00f
wafw00f https://<target>

# Manual detection via response patterns
curl -s "https://<target>/?id=1' OR '1'='1" -I | grep -iE '(server|x-cdn|cf-ray|x-sucuri|x-aws)'
```

## Known WAF Indicators

| WAF | Signal |
|-----|--------|
| Cloudflare | `CF-RAY` header, `__cfduid` cookie |
| AWS WAF | `x-amzn-requestid` header |
| Akamai | `AkamaiGHost` server header |
| Imperva | `X-CDN` header, `incap_ses` cookie |
| Sucuri | `X-Sucuri-ID` header |
| F5 BIG-IP | `BIGipServer` cookie |

## Multi-Proxy / Smuggling Signal

If the response chain shows TWO different `Server:` strings on subsequent requests, or a CDN front in front of an origin server with different framing, **note this in the handoff under "Frontend stack"** — it is the recognition signal for HTTP request smuggling routing in exploit.
