"""Layered runtime security posture checks for the AEGIS API.

This module validates secret separation and security configuration without
returning or logging secret values. It does not replace host-level controls.
"""
import json
import os
import re
from typing import Mapping

MIN_SECRET_LENGTH = 32
_SOURCE_ID = re.compile(r"^[A-Za-z0-9._:-]{2,64}$")


def inspect_security_configuration(environ: Mapping[str, str] | None = None) -> dict:
    """Return a safe, value-free report of configured defensive layers."""
    env = os.environ if environ is None else environ
    api_key = env.get("AEGIS_API_KEY", "")
    repair_one = env.get("AEGIS_REPAIR_APPROVER_ONE_TOKEN", "")
    repair_two = env.get("AEGIS_REPAIR_APPROVER_TWO_TOKEN", "")
    source_raw = env.get("AEGIS_MONITOR_SOURCE_KEYS", "")
    allowed_raw = env.get(
        "AEGIS_ALLOWED_HOSTS",
        "aegis-ai-guardian-api.onrender.com,localhost,127.0.0.1,testserver",
    )
    checks = {}

    checks["api_key_configured"] = (
        "pass" if isinstance(api_key, str) and len(api_key) >= MIN_SECRET_LENGTH else "fail"
    )

    hosts = [item.strip() for item in allowed_raw.split(",") if item.strip()]
    checks["trusted_hosts"] = (
        "pass" if hosts and "*" not in hosts and all("/" not in host for host in hosts) else "fail"
    )

    source_keys = {}
    if not source_raw:
        checks["source_credentials"] = "not_configured"
    else:
        try:
            parsed = json.loads(source_raw)
        except (TypeError, json.JSONDecodeError):
            parsed = None
        valid_sources = (
            isinstance(parsed, dict)
            and bool(parsed)
            and all(
                isinstance(source_id, str)
                and _SOURCE_ID.fullmatch(source_id)
                and isinstance(token, str)
                and len(token) >= MIN_SECRET_LENGTH
                for source_id, token in parsed.items()
            )
        )
        if valid_sources:
            source_keys = parsed
            checks["source_credentials"] = "pass"
        else:
            checks["source_credentials"] = "fail"

    if not repair_one and not repair_two:
        checks["two_person_repair_approval"] = "not_configured"
    elif (
        isinstance(repair_one, str)
        and isinstance(repair_two, str)
        and len(repair_one) >= MIN_SECRET_LENGTH
        and len(repair_two) >= MIN_SECRET_LENGTH
        and repair_one != repair_two
    ):
        checks["two_person_repair_approval"] = "pass"
    else:
        checks["two_person_repair_approval"] = "fail"

    configured_secrets = [
        secret for secret in [api_key, repair_one, repair_two, *source_keys.values()]
        if isinstance(secret, str) and secret
    ]
    checks["credential_separation"] = (
        "pass" if len(configured_secrets) == len(set(configured_secrets)) else "fail"
    )

    required = ("api_key_configured", "trusted_hosts", "credential_separation")
    ready = all(checks[name] == "pass" for name in required)
    if checks["source_credentials"] == "fail":
        ready = False
    if checks["two_person_repair_approval"] == "fail":
        ready = False

    return {
        "overall": "ready" if ready else "attention_required",
        "checks": checks,
        "notes": [
            "Only statuses are returned; secret values are never exposed.",
            "Two-person repair is disabled until two distinct approver tokens are configured.",
            "Readiness does not establish independent security certification or production suitability.",
        ],
    }


def credentials_are_separated(environ: Mapping[str, str] | None = None) -> bool:
    """Fail closed when any configured API, repair, or source secrets are reused."""
    return inspect_security_configuration(environ)["checks"]["credential_separation"] == "pass"
