# Windows and IIS read-only telemetry connector

## Purpose and scope

This optional PowerShell collector reports a small set of normalized security event
categories from a Windows host to AEGIS. Use it only on systems you own or are
explicitly authorized to monitor. It is a prototype integration, not an EDR agent,
not a complete IIS monitor, and not a substitute for Microsoft Defender, Windows
Event Forwarding, a SIEM, backups, patch management, or incident response.

The script reads selected Windows Event Log records from the previous five minutes.
It does not enable auditing, change Windows settings, install a service, create a
scheduled task, scan the network, execute commands, quarantine files, block traffic,
or modify the host. It does not read IIS request bodies or upload raw IIS logs.

## Event mappings

| Windows source | Local observation | AEGIS category |
| --- | --- | --- |
| Security 4625 | Failed logon | `auth_failure` |
| Security 4720, 4728, 4732, 4756 | Account created or member added to a security-enabled group | `identity_privilege_change` |
| Security 1102 | Security audit log cleared | `security_control_disabled` |
| System 7045 | New service installed | `unauthorized_config_change` |
| Windows Defender Operational 1116 | Antimalware detection | `malware_detected` |
| Security 4688 | Selected suspicious child process of IIS worker `w3wp.exe` | `web_server_process_anomaly` |

Account and group-change events are intentionally broad: approved identity administration can trigger them. The collector omits account and group names, so an operator must investigate in the source system. The connector does not infer that every new account or group change is malicious.

These are signals, not proof of compromise. Legitimate administration can install
services or launch tools from an IIS worker context. AEGIS creates advisory alerts
that require human review and do not take automatic action. Event 4688 collection
requires the relevant Windows process-creation auditing to already be enabled; this
connector does not enable it. Access to Security and Defender logs may require
specific Windows event-log read permissions.

## Data minimization

Only these fields are sent: opaque event ID, configured source ID, configured sector,
opaque asset reference, normalized event category, and UTC event timestamp. The
collector deliberately omits usernames, source/destination IP addresses, process
names, executable paths, command lines, file paths, event messages, and raw XML.
It has a per-run cap of 200 transmitted events. The collector queries a five-minute
window; run it no more frequently than needed and account for the overlap using
source-scoped event deduplication.

Use a non-identifying asset reference. Do not use a person's name, hostname, email,
patient identifier, or other sensitive value as the asset reference.

## Configuration

Before use, an AEGIS operator must configure a distinct source token for the chosen
source ID in the API environment variable `AEGIS_MONITOR_SOURCE_KEYS`, alongside
the existing `AEGIS_API_KEY`. The JSON mapping must associate the exact source ID
with a random token of at least 32 characters. The Windows operator must receive
that source token and the API key through an approved local secret-management
mechanism. Never commit them, paste them into a ticket, put them in the script, or
place them in command-line arguments.

On the Windows host, configure these process environment values through the
organization's approved secret store or managed execution environment:

- `AEGIS_API_KEY`: existing AEGIS service bearer credential (at least 32 chars).
- `AEGIS_MONITOR_SOURCE_TOKEN`: source-specific token (at least 32 chars).
- `AEGIS_ASSET_REF`: opaque reference, 2–64 allowed characters.
- `AEGIS_MONITOR_SOURCE_ID`: optional; defaults to `windows-iis-collector`.
- `AEGIS_SECTOR`: optional; defaults to `other`; must be a supported sector.

The script sends HTTPS only to the fixed AEGIS API host. It must not be pointed at
an arbitrary URL. Do not run it until the AEGIS API has the matching event categories
deployed and the source credential is configured. This PR is not deployed, and no
Windows host has been connected by this change.

## Safe evaluation

1. Review the script and this document with the Windows system owner.
2. Use a disposable test Windows/IIS host with synthetic events first.
3. Confirm the host clock is synchronized and the five-minute collection window is
   appropriate; verify no sensitive event fields leave the host.
4. Confirm the AEGIS API accepts only the configured global and source-specific
   credentials, rejects invalid credentials, and returns advisory-only alerts.
5. Confirm expected false positives and event volume before considering a limited
   pilot. Keep a human operator responsible for investigation and response.
6. Do not use on government, healthcare, utility, or other third-party systems
   without explicit written authorization and the system owner's review.

The script is a manually invoked sample. This PR does not register a scheduled task,
install a Windows service, configure endpoint auditing, create credentials, or
connect any live host. Continuous collection, durable delivery/retry, health
monitoring, alert notification, and production hardening are not implemented.
