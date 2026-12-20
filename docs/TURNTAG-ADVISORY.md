# TURNTAG / STRUVITE advisory watch

## Purpose

The scheduled public threat-watch report includes a curated, read-only summary of Dragos's public TURNTAG research. The summary is a triage aid, not a detection engine or blocklist.

## Reported activity

Dragos published its TURNTAG research on 2026-12-09 and attributes the activity to the group it tracks as STRUVITE. TURNTAG was reported against internet-exposed Rockwell Automation CompactLogix programmable logic controllers (PLCs). The wider STRUVITE campaign also involved attacks on MicroLogix controllers using separate tooling; AEGIS deliberately keeps that distinction explicit.

The reported TURNTAG behavior includes reading controller tags, writing altered values, and later reading those tags back. Reported changes affected process values and alarm or bypass-related settings.

Primary source: [Dragos — TURNTAG ICS Malware: What Asset Owners Should Do](https://www.dragos.com/blog/turntag-ics-malware-struvite).

## Defensive review guidance

- Inventory Rockwell PLCs and confirm that controllers are not directly exposed to the public internet.
- Restrict required remote access to approved VPN or jump-host paths.
- Review unexpected EtherNet/IP/CIP sessions and unauthorized controller tag writes.
- Compare critical controller values with a trusted engineering baseline.
- Treat TCP/44818 as a protocol-monitoring and network-boundary consideration, not a port to block indiscriminately; legitimate OT operations may require it.

## Explicit limitations and safety boundaries

- The public Dragos article reviewed for this summary does not provide a validated IP, domain, file hash, or filename blocklist. No speculative indicators or signatures are invented.
- AEGIS does not scan the user's router, phones, TVs, or any industrial network through this feature.
- AEGIS does not inspect live PLC traffic, identify device models, or determine whether any asset is exposed.
- The report is advisory-only. It does not create firewall rules, block traffic, isolate devices, change controller settings, or trigger production actions.
- The scheduled job retrieves public CISA KEV and OSV data as before; this curated TURNTAG section is static context and does not constitute a live TURNTAG feed.
- A negative report is not proof that a network or device is safe.

## AEGIS core values

- Protect life: prioritize safe operation of physical processes.
- Prevent harm: avoid speculative blocking that could interrupt legitimate control systems.
- Act responsibly: preserve uncertainty, use trusted sources, and require qualified human review before any operational change.
