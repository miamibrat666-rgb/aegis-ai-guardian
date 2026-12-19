import json

from aegis.security_layers import inspect_security_configuration


def base_env():
    return {
        "AEGIS_API_KEY": "a" * 40,
        "AEGIS_ALLOWED_HOSTS": "api.example.test,localhost",
    }


def test_safe_posture_passes_without_optional_connectors_or_repair():
    report = inspect_security_configuration(base_env())
    assert report["overall"] == "ready"
    assert report["checks"]["api_key_configured"] == "pass"
    assert report["checks"]["trusted_hosts"] == "pass"
    assert report["checks"]["source_credentials"] == "not_configured"
    assert report["checks"]["two_person_repair_approval"] == "not_configured"


def test_short_api_key_fails_closed():
    env = base_env()
    env["AEGIS_API_KEY"] = "short"
    report = inspect_security_configuration(env)
    assert report["overall"] == "attention_required"
    assert report["checks"]["api_key_configured"] == "fail"


def test_wildcard_host_is_rejected():
    env = base_env()
    env["AEGIS_ALLOWED_HOSTS"] = "*"
    assert inspect_security_configuration(env)["checks"]["trusted_hosts"] == "fail"


def test_malformed_source_credentials_are_reported():
    env = base_env()
    env["AEGIS_MONITOR_SOURCE_KEYS"] = "{not-json"
    report = inspect_security_configuration(env)
    assert report["checks"]["source_credentials"] == "fail"
    assert report["overall"] == "attention_required"


def test_source_credentials_must_be_long_and_unique():
    env = base_env()
    env["AEGIS_MONITOR_SOURCE_KEYS"] = json.dumps({
        "linux-agent": "b" * 40,
        "windows-agent": "b" * 40,
    })
    report = inspect_security_configuration(env)
    assert report["checks"]["source_credentials"] == "pass"
    assert report["checks"]["credential_separation"] == "fail"
    assert report["overall"] == "attention_required"


def test_two_person_repair_requires_two_distinct_credentials():
    env = base_env()
    env["AEGIS_REPAIR_APPROVER_ONE_TOKEN"] = "c" * 40
    env["AEGIS_REPAIR_APPROVER_TWO_TOKEN"] = "d" * 40
    report = inspect_security_configuration(env)
    assert report["checks"]["two_person_repair_approval"] == "pass"
    assert report["overall"] == "ready"


def test_same_repair_approver_token_is_rejected():
    env = base_env()
    env["AEGIS_REPAIR_APPROVER_ONE_TOKEN"] = "c" * 40
    env["AEGIS_REPAIR_APPROVER_TWO_TOKEN"] = "c" * 40
    report = inspect_security_configuration(env)
    assert report["checks"]["two_person_repair_approval"] == "fail"
    assert report["overall"] == "attention_required"


def test_repair_approver_cannot_reuse_api_credential():
    env = base_env()
    env["AEGIS_REPAIR_APPROVER_ONE_TOKEN"] = "a" * 40
    env["AEGIS_REPAIR_APPROVER_TWO_TOKEN"] = "d" * 40
    report = inspect_security_configuration(env)
    assert report["checks"]["credential_separation"] == "fail"
    assert report["overall"] == "attention_required"
