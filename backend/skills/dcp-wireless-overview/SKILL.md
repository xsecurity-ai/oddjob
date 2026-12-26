---
name: "802.11 Wireless Attack Suite — Operator Index"
description: "Top-level index for the 802.11 wireless attack suite. Routes the WirelessOperator to the correct leaf skill based on the target AP's crypto column (PSK / SAE / MGT / WPS) and engagement posture. BLE, Zigbee, Z-Wave, LoRaWAN, and sub-GHz live under iot/ by design — link provided below to prevent duplication."
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# 802.11 Wireless Attack Suite — Operator Index

> Verify the configured hardware mode and authorized wireless scope
> before using a leaf skill. This index maps the target's crypto mode
> to the applicable techniques.

## Playbook table

| Leaf skill | Crypto column / trigger | Primary MITRE | Status |
|---|---|---|---|
| get_skill("dcp-wireless-wpa2-psk") | `WPA2 PSK`, `WPA PSK` | T1040, T1110.001 | shipped |
| get_skill("dcp-wireless-wpa3-sae") | `WPA3 SAE`, `WPA2 WPA3` transition mode | T1557, T1040 | shipped |
| get_skill("dcp-wireless-wpa-enterprise-eap") | `MGT`, `WPA-Enterprise`, `802.1X` | T1557, T1110.001 | shipped |
| get_skill("dcp-wireless-wps-pixie-dust") | WPS column non-empty, `WPS` flag in wash | T1110.001, T1040 | shipped |
| get_skill("dcp-wireless-evil-twin-karma") | Open / PSK, PNL probe leakage, captive portal | T1557, T1556 | shipped |
| get_skill("dcp-wireless-deauth-pmf") | Any target needing client reconnect or 802.11w posture finding | T1498, T1040 | shipped |
| get_skill("dcp-wireless-krack-fragattacks") | Legacy / embedded supplicant, key-reinstallation / fragmentation test | T1557, T1040 | shipped |

> BLE GATT, Zigbee Touchlink, Z-Wave, LoRaWAN, and sub-GHz attacks
> are scoped to `standard/iot/`. Cross-reference that suite when the
> objective targets non-802.11 RF.

## Hardware mode pointer

Leaf skills require the configured mode and its actual hardware access:

```
mode = plan/roe.json:machine_enforcement.wireless.mode
  "in_sandbox"  → USB passthrough, monitor mode inside Kali
  "dropbox"     → ssh <dropbox> -- '<cmd>' for every wireless op
  "none"        → refuse, return outcome=blocked
```

## Crypto-mode decision tree

```
airodump-ng --write-interval 1 --output-format csv ...
Read the ENC/CIPHER/AUTH columns:

  ENC=WPA2, AUTH=PSK          → wpa2-psk
  ENC=WPA3, AUTH=SAE          → wpa3-sae
  ENC=WPA2+WPA3, AUTH=SAE+PSK → wpa3-sae (transition-mode downgrade path)
  AUTH=MGT / 802.1X            → wpa-enterprise-eap
  WPS column non-empty          → wps-pixie-dust (run in parallel with PSK path)
  Open / no credential needed  → evil-twin-karma (KARMA/portal capture)

After selecting the primary leaf, always check:
  - deauth-pmf: needed if Path B (four-way) is chosen OR as standalone PMF finding
  - krack-fragattacks: applicable when target is legacy/embedded/poor-patch-cadence
```

## KG node contract

All wireless leaf skills use the same node types:

| Node kind | Typical props |
|---|---|
| `Network` | ssid, bssid, channel, crypto, pmf_state |
| `Host` | mac, oui, last_seen_bssid |
| `Credential` | secret_type, ssid, bssid, psk/eap_identity/eap_challenge |
| `Finding` | title, cve_ids (if applicable), severity, remediation |
