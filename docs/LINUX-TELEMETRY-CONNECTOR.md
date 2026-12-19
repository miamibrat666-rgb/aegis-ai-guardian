# Linux read-only telemetry connector

## Purpose and limits

`scripts/aegis-linux-telemetry.py` is a manually invoked, read-only sample for Linux
hosts that use systemd-journald. It reads a recent five-minute journal window and
reports a few normalized security categories to the fixed AEGIS API endpoint.
It is not an EDR, SIEM, malware scanner, host intrusion prevention system, or complete
Linux security monitor. It does not patch, quarantine, block, kill processes, change
configuration, create users, install services, schedule itself, scan networks, or
execute commands from log data.

Use only on systems you own or are explicitly authorized to monitor. Never connect
government, customer, healthcare, utility, or other third-party hosts without written
authorization and system-owner approval.

## Event mappings

| Journal source | Local pattern | AEGIS category |
| --- | --- | --- |
| `sshd` / `ssh` | Failed password, invalid user, authentication failure | `auth_failure` |
| `sudo` / `su` | Authentication failure or incorrect password | `auth_failure` |
| `clamd` / `clamav` / `freshclam` | Detection message containing FOUND or infected | `malware_detected` |
| `auditd` / `systemd` | Selected audit daemon stop messages | `security_control_disabled` |

These patterns are deliberately narrow and may miss events depending on Linux
distribution, logging configuration, language, daemon version, and journal fields.
They can also produce false positives. They do not establish compromise.

### Optional auditd-based web-process and critical-file signals

The collector can also recognize three locally configured auditd keys:

- `aegis_web_exec`: the system owner may scope an audit rule to execve activity
  under the numeric effective UID used by the web-server worker account. The
  collector reports only selected shell/interpreter/network utility executable
  basenames (for example, bash, python, curl, or nc) as
  `web_server_process_anomaly`. It does not send the executable name, path,
  command line, UID, or raw audit message. This is a heuristic, not proof of a
  web shell or malicious activity.
- `aegis_identity_change`: the system owner may scope audit rules to identity and
  privilege files such as `/etc/passwd`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers`,
  and explicitly approved files under `/etc/sudoers.d`. Matching events are reported
  as `identity_privilege_change`. The file paths and raw records remain local; legitimate
  account administration can trigger the signal.
- `aegis_critical_file_watch`: the system owner may scope audit rules to an
  explicit allowlist of critical configuration files. Matching audit events are
  reported as `unauthorized_config_change`; the file path and raw record remain
  local. Legitimate administrative changes can trigger this alert.

These audit keys are labels in the host's audit policy; this collector does not
create, enable, or change auditd rules. An authorized Linux administrator must
design and review narrow rules for the distribution and service account, test
their performance impact, and configure them separately. Do not install broad
rules or monitor files/processes outside the system owner's approved scope.

This prototype still does not reconstruct full process ancestry, inspect web
requests, detect web shells directly, correlate network flows, identify lateral
movement, or assess package vulnerabilities. Use dedicated endpoint/network
security tools for those functions.

## Data minimization and transport

The collector sends only an opaque event ID derived from a journal cursor, configured
source ID, configured sector, opaque asset reference, normalized event category,
and UTC timestamp. It does not transmit raw journal messages, usernames, IP
addresses, command lines, process arguments, file paths, or full journal records.
It caps processing at 200 journal records/events per run and uses a fixed HTTPS
endpoint. The API key and source token are read from environment variables; supply
them through an approved local secret store or managed execution environment. Never
commit secrets or place them in command-line arguments.

## Requirements and configuration

- Linux host using systemd-journald and Python 3.10+.
- Read permission for the relevant journal records; access may require membership in
  an approved journal-reading group or elevated privileges. Do not run as root unless
  the system owner determines it is necessary.
- Configure `AEGIS_API_KEY` and a source-specific
  `AEGIS_MONITOR_SOURCE_TOKEN`, each at least 32 characters.
- Configure `AEGIS_ASSET_REF` as a non-identifying opaque reference (2–64 safe
  characters). Do not use a hostname, person's name, email, patient identifier, or
  other sensitive identifier.
- Optional `AEGIS_MONITOR_SOURCE_ID` defaults to `linux-journal-collector`.
- Optional `AEGIS_SECTOR` defaults to `other` and must be a supported AEGIS sector.
- The API must already accept the event categories and the exact source ID must be
  mapped to the source token in `AEGIS_MONITOR_SOURCE_KEYS`.

Example invocation after an administrator has securely configured the environment:

```sh
python3 scripts/aegis-linux-telemetry.py
```

Do not put secrets directly in shell history or the command line.

## Safe evaluation

1. Review the script with the Linux system owner and security administrator.
2. Use a disposable test VM with synthetic journal entries first.
3. Verify that only the six normalized fields are transmitted and that invalid
   credentials are rejected.
4. Verify AEGIS creates advisory alerts with `requires_human_review=true` and
   `automatic_action=false`.
5. Check event volume, false positives, journal permissions, and time synchronization.
6. Keep a human operator responsible for investigation and response.

This PR adds code and contract tests only. It does not configure credentials, enable
audit rules, connect a live Linux host, install a service, create a timer, change
Render settings, or deploy production. There is no durable queue/retry, checkpoint
state, health heartbeat, alert notification, or production support commitment.
