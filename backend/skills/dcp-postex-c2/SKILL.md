---
name: "Command & Control (C2) Knowledge Base"
description: "Command & Control (C2) Knowledge Base"
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# Command & Control (C2) Knowledge Base

C2 infrastructure enables persistent, covert communication between the operator and implants deployed on target systems. Proper C2 setup minimizes detection, ensures operational resilience through redirectors, and provides the foundation for all post-exploitation activity.

## MITRE ATT&CK Mapping

| Technique ID | Name | C2 Relevance |
|-------------|------|--------------|
| T1071.001 | Application Layer Protocol: Web Protocols | HTTPS-based C2 channels |
| T1071.004 | Application Layer Protocol: DNS | DNS-based C2 channels |
| T1573.002 | Encrypted Channel: Asymmetric Cryptography | mTLS, AES-encrypted payloads |
| T1090.002 | Proxy: External Proxy | Redirectors, CDN fronting |
| T1105 | Ingress Tool Transfer | Upload/download via implant |
| T1572 | Protocol Tunneling | DNS tunneling, port forwarding |

## 1. C2 Channel Types

|---------|------|---------|-------|----------|
| DNS | 53 | Very High (rarely blocked) | Slow | Fallback / restricted networks |
| mTLS | Custom | High (mutual auth) | Fast | High-security sessions |
| WireGuard | 51820 | Medium | Fast | Tunneled access, pivoting |

### Multi-Channel Strategy
```
Fallback:  DNS (53)     — survives proxy/firewall restrictions
Pivot:     mTLS (8888)  — internal movement after initial foothold
Tunnel:    WireGuard    — full network tunnel through implant
```

## 2. Implant Modes

|------|----------|-------|----------------|
| Beacon | Long-term persistence, low-and-slow | High (periodic check-ins) | Low (sleep + jitter delay) |
| Session | Active exploitation, interactive ops | Low (persistent connection) | Immediate |
| Stager | Initial delivery, size-constrained | Medium (small footprint) | Delayed (downloads full implant) |

### Jitter Recommendations
| Environment | Sleep Interval | Jitter % | Rationale |
|-------------|---------------|----------|-----------|
| Initial access | 60-120s | 50-70% | Avoid pattern detection |
| Active operation window | 5-15s | 20-30% | Responsiveness needed |

### Output Formats
| Format | Use Case | Delivery Method |
|--------|----------|-----------------|
| EXE | Direct execution | Phishing, file share, web exploit |
| Shared Library (DLL/SO) | DLL sideloading, hijacking | Planted in app directory |
| Shellcode | Custom loaders, injection | Process injection, custom dropper |
| Service | Windows service persistence | sc.exe, registry modification |

## 5. Detection Signatures

|-----------|---------|-----------------|
| Default HTTP headers | Framework-specific header combos | Use custom C2 profiles |
| Default URI patterns | Known C2 URI paths | Configure custom URI paths |
| Beacon interval regularity | Exact N-second intervals with no variance | Always set jitter >= 30% |
| DNS TXT record patterns | Base64-encoded TXT responses > 255 bytes | Fragment data, short polling |
| DNS subdomain length | Unusually long subdomain labels | Reduce payload per query |
| mTLS certificate anomalies | Self-signed certs, unusual CN/SAN | Use legitimate CA-signed certificates |
| JA3/JA3S fingerprints | TLS client hello unique to implant | Process injection into browser |
| Payload staging traffic | Large download immediately after connect | Use stageless payloads |

## 6. Decision Gate

### C2 Established — Next Steps

```
C2 Active (implant callback confirmed)
│
├──→ Credential Access
│    - hashdump, Mimikatz, Rubeus
│    - Kerberoasting, AS-REP roasting
│    - LSASS dump, SAM extraction
│
├──→ Lateral Movement
│    - PsExec, WMI, WinRM
│    - DCOM, SMB, RDP
│    - Pass-the-Hash, Pass-the-Ticket
│
│    - New loader, re-encode payload
│    - Switch C2 channel (HTTPS→DNS)
│
└──→ Persistence (if needed)
     - Scheduled tasks, services
     - Registry run keys
     - DLL hijacking
```

### Pre-Lateral-Movement Checklist
- [ ] Stable C2 callback with appropriate jitter
- [ ] Host situational awareness complete (users, AV, domain info)
- [ ] Credentials or tokens obtained for target account
- [ ] Pivot infrastructure configured (SOCKS/port forward)
- [ ] Backup C2 channel available (DNS fallback)

## 7. Tools & Resources

| Tool | Purpose |
|------|---------|
| Sliver | Open-source C2 (BishopFox) — `c2-sliver` skill |
| NGINX | Redirector reverse proxy |
| Certbot | Let's Encrypt SSL certs |
| socat | Simple port redirection/relay |
| Cobalt Strike | Commercial C2 (reference only) |
| Mythic | Modular C2 platform |

## 8. Output Files

```
post-exploit/c2/
├── implants/                    # Generated implant binaries
│   ├── win_beacon.exe
│   ├── lin_https
│   ├── shellcode.bin
│   └── stager.bin
├── profiles/                    # Custom C2 profiles
├── certs/                       # SSL certificates
├── loot/                        # Exfiltrated files
└── c2_operations_log.md         # Timestamped operator actions
```
