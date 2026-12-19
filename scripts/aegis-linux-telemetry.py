#!/usr/bin/env python3
"""Read-only Linux security telemetry collector for authorized hosts.

Reads recent systemd journal metadata and reports normalized AEGIS events.
No shell commands are executed; journalctl is invoked with a fixed argument list.
Raw messages, usernames, IP addresses, command lines, and file paths are never sent.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

ENDPOINT = "https://aegis-ai-guardian-api.onrender.com/v1/monitor/events"
MAX_RECORDS = 200
MAX_BODY = 1024 * 1024
# Audit keys are labels an administrator may configure in existing, approved auditd
# rules. This collector never installs or changes those rules.
WEB_EXEC_AUDIT_KEY = "aegis_web_exec"
CRITICAL_FILE_AUDIT_KEY = "aegis_critical_file_watch"
IDENTITY_CHANGE_AUDIT_KEY = "aegis_identity_change"
SUSPICIOUS_WEB_CHILDREN = {
    "sh", "bash", "dash", "zsh", "python", "python3", "perl", "php",
    "nc", "ncat", "netcat", "socat", "curl", "wget", "busybox", "base64",
}
ALLOWED_SECTORS = {
    "electricity", "water", "healthcare", "telecommunications",
    "transportation", "fuel", "emergency_services", "cloud_support", "other",
}


def required_env(name: str, minimum: int = 2) -> str:
    value = os.environ.get(name, "")
    if len(value) < minimum:
        raise ValueError(f"{name} must be configured through an approved secret store")
    return value


def classify(record: dict) -> str | None:
    """Return a coarse category; never return or transmit the source log message."""
    ident = str(record.get("SYSLOG_IDENTIFIER", "")).lower()
    message = str(record.get("MESSAGE", "")).lower()

    if ident in {"sshd", "ssh"} and (
        "failed password" in message or "invalid user" in message
        or "authentication failure" in message
    ):
        return "auth_failure"

    if ident in {"clamd", "clamav", "freshclam"} and (
        "found" in message or "infected" in message
    ):
        return "malware_detected"

    if ident in {"auditd", "systemd"} and (
        "auditd.service: stopped" in message
        or "audit daemon is stopping" in message
        or "auditd.service: deactivated successfully" in message
    ):
        return "security_control_disabled"

    if ident in {"sudo", "su"} and (
        "authentication failure" in message or "incorrect password" in message
    ):
        return "auth_failure"

    if ident == "auditd":
        # The system owner must scope this audit key to the web service account's
        # execve events. Process details are evaluated locally and never transmitted.
        if WEB_EXEC_AUDIT_KEY in message:
            executable = re.search(r'\bexe="([^"]+)"', message)
            comm = re.search(r'\bcomm="([^"]+)"', message)
            candidate = executable.group(1) if executable else (
                comm.group(1) if comm else ""
            )
            if candidate.rsplit("/", 1)[-1].lower() in SUSPICIOUS_WEB_CHILDREN:
                return "web_server_process_anomaly"

        # The system owner may scope this key to identity and privilege files such as
        # /etc/passwd, /etc/group, /etc/gshadow, /etc/sudoers, and approved sudoers.d files.
        if IDENTITY_CHANGE_AUDIT_KEY in message:
            return "identity_privilege_change"

        # The system owner must scope this key to approved critical config paths.
        if CRITICAL_FILE_AUDIT_KEY in message:
            return "unauthorized_config_change"

    return None


def journal_records() -> list[dict]:
    # Fixed, read-only command and arguments. No shell, user input, or command interpolation.
    result = subprocess.run(
        ["journalctl", "--since", "5 minutes ago", "--output=json",
         "--no-pager", "--quiet"],
        check=False, capture_output=True, text=True, timeout=15,
    )
    if result.returncode not in (0, 1):
        raise RuntimeError("journalctl could not read the recent journal")
    records = []
    for line in result.stdout.splitlines()[:MAX_RECORDS]:
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            records.append(item)
    return records


def event_timestamp(record: dict) -> str:
    raw = record.get("__REALTIME_TIMESTAMP")
    try:
        seconds = int(raw) / 1_000_000
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return datetime.now(timezone.utc).isoformat()


def post_event(payload: dict, api_key: str, source_token: str) -> None:
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        ENDPOINT, data=data, method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "X-AEGIS-Source-Token": source_token,
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        if response.status < 200 or response.status >= 300:
            raise RuntimeError("AEGIS rejected a normalized event")


def main() -> int:
    api_key = required_env("AEGIS_API_KEY", 32)
    source_token = required_env("AEGIS_MONITOR_SOURCE_TOKEN", 32)
    source_id = os.environ.get("AEGIS_MONITOR_SOURCE_ID", "linux-journal-collector")
    asset_ref = required_env("AEGIS_ASSET_REF")
    sector = os.environ.get("AEGIS_SECTOR", "other")

    if not re.fullmatch(r"[A-Za-z0-9._:-]{2,64}", source_id):
        raise ValueError("AEGIS_MONITOR_SOURCE_ID has invalid characters")
    if not re.fullmatch(r"[A-Za-z0-9._:-]{2,64}", asset_ref):
        raise ValueError("AEGIS_ASSET_REF must be an opaque non-identifying reference")
    if sector not in ALLOWED_SECTORS:
        raise ValueError("AEGIS_SECTOR is not supported")

    sent = 0
    for record in journal_records():
        event_type = classify(record)
        if event_type is None:
            continue
        # Cursor is a journal-local opaque event reference; no source log contents leave host.
        cursor = str(record.get("__CURSOR", ""))
        identity = cursor or str(record.get("__REALTIME_TIMESTAMP", "")) + str(record.get("SYSLOG_IDENTIFIER", ""))
        event_id = "lnx-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:48]
        payload = {
            "event_id": event_id,
            "source_id": source_id,
            "sector": sector,
            "asset_ref": asset_ref,
            "event_type": event_type,
            "occurred_at": event_timestamp(record),
        }
        post_event(payload, api_key, source_token)
        sent += 1
        if sent >= MAX_RECORDS:
            break

    print(f"AEGIS Linux collector finished. Normalized events sent: {sent}.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, RuntimeError, urllib.error.URLError, TimeoutError) as exc:
        print(f"AEGIS Linux collector stopped safely: {exc}", file=sys.stderr)
        raise SystemExit(2)
