---
name: "IoT / Embedded Operator Skill Catalog"
description: "Use when the engagement target is IoT, embedded Linux, RTOS, or any device reachable via UART/JTAG/SWD or by extracting its firmware. Covers firmware acquisition, binwalk extraction, filesystem mounting, default-credential hunting, bootloader attacks, wireless protocol sidebands (BLE, Zigbee, Z-Wave, LoRaWAN, sub-GHz)."
roe_tier: operator-go
version: "1.0.0"
---

> Ported from Decepticon v2.2.2 (BitterSecurity, Apache-2.0) and modified for Oddjob. See LICENSE-THIRD-PARTY. Commands here are run by the operator from an authorised testing host: Ghosts run only their own task kinds. Record results in Oddjob (add_finding, add_logbook_entry). Stay inside scope and the rules of engagement.

# IoT / Embedded Operator Skill Catalog

This catalog covers the surface area between hardware reconnaissance and
runtime exploitation of IoT and embedded targets. Wireless sidebands
(BLE / Zigbee / Z-Wave / LoRaWAN / sub-GHz) live alongside firmware-level
attacks because IoT engagements routinely chain across both.

## Playbooks

| Skill | Use for |
|---|---|
| get_skill("dcp-iot-firmware-acquisition") | Vendor portals, OTA capture, SPI flash dump, eMMC chip-off |
| get_skill("dcp-iot-binwalk-extract") | binwalk + firmware-mod-kit extraction; squashfs / jffs2 mount |
| get_skill("dcp-iot-hardcoded-creds") | Strings, shadow, busybox httpd, telnet logs |
| get_skill("dcp-iot-bootloader-uboot") | U-Boot console interrupt; environment variables; secure-boot bypass |
| get_skill("dcp-iot-dev-mem") | /dev/mem, /dev/kmem, MTD writes on embedded Linux |
| get_skill("dcp-iot-ble-gatt") | GATT enumeration, characteristic read/write without auth, pairing downgrade |
| get_skill("dcp-iot-zigbee-touchlink") | Touchlink commissioning abuse, well-known transport key, ZCL command abuse |
| get_skill("dcp-iot-z-wave") | S0 derivation flaw, S2 ECDH analysis, replay on unauthenticated nodes |
| get_skill("dcp-iot-lorawan-otaa") | OTAA join, frame-counter replay, downlink injection |
| get_skill("dcp-iot-sub-ghz") | 433/868/915 MHz capture + replay (HackRF, Flipper Zero, RTL-SDR) |

## Workflow

1. **Inventory hardware**: photograph PCB; identify SoC, flash, debug pads
   (UART = 4-pin pattern; JTAG = TAP; SWD = 2-pin SWDIO/SWCLK).
2. **Acquire firmware**: vendor update portal first; OTA proxy capture
   second; SPI flash dump third; eMMC chip-off last.
3. **Extract**: `binwalk -eM <fw.bin>`, then mount squashfs / jffs2 / ubifs.
4. **Triage**: search strings for credentials, AWS keys, MQTT topics, hardcoded
   IPs; identify backdoor accounts (busybox /etc/passwd, telnet/SSH stanzas).
5. **Wireless co-channels**: if the device speaks BLE / Zigbee / Z-Wave /
   LoRaWAN, capture commissioning, replay, attempt key extraction.
6. **Cloud-IoT**: if the device backhauls to a vendor cloud, pivot to the
   mobile companion app and the cloud API.

## Safety

IoT engagements often touch consumer devices that the operator owns but
that have shared cloud accounts (vendor telemetry). RoE must enumerate
which clouds may be probed. ConOps `blue_team` field should declare the
vendor IR contact when in scope so a fail-safe trip can be reported.
