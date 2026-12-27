from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from aegis import api
from aegis.monitor import EventType, MonitorEvent, ReadOnlyMonitor


def _event(event_id, event_type="auth_failure", occurred_at=None):
    return MonitorEvent(
        event_id=event_id,
        source_id="connector-a",
        sector="electricity",
        asset_ref="asset-ref-01",
        event_type=event_type,
        occurred_at=occurred_at or datetime.now(timezone.utc),
    )


def test_repeated_authentication_failures_create_high_alert():
    monitor = ReadOnlyMonitor()
    now = datetime.now(timezone.utc)
    results = [
        monitor.ingest(_event(f"auth-fail-{i:02d}", occurred_at=now), now=now)
        for i in range(5)
    ]
    assert all(result["accepted"] for result in results)
    alert = results[-1]["alert"]
    assert alert["severity"] == "HIGH"
    assert alert["category"] == "repeated_authentication_failures"
    assert alert["requires_human_review"] is True
    assert alert["automatic_action"] is False


def test_malware_detection_creates_high_advisory():
    result = ReadOnlyMonitor().ingest(_event("malware-001", "malware_detected"))
    assert result["alert"]["severity"] == "HIGH"
    assert result["alert"]["automatic_action"] is False


def test_safety_alarm_creates_critical_alert_without_action():
    result = ReadOnlyMonitor().ingest(_event("safety-001", "safety_system_alarm"))
    assert result["alert"]["severity"] == "CRITICAL"
    assert result["alert"]["confidence"] == 0.99
    assert result["alert"]["requires_human_review"] is True
    assert result["alert"]["automatic_action"] is False


def test_duplicate_event_is_not_processed_twice():
    monitor = ReadOnlyMonitor()
    event = _event("duplicate-001", "malware_detected")
    first = monitor.ingest(event)
    second = monitor.ingest(event)
    assert first["accepted"] is True
    assert second == {"accepted": False, "duplicate": True, "alert": None}
    assert monitor.list_alerts()["count"] == 1


def test_same_event_id_from_different_sources_is_not_suppressed():
    monitor = ReadOnlyMonitor()
    first_event = _event("shared-event-001", "malware_detected")
    second_event = first_event.model_copy(update={
        "source_id": "connector-b",
        "asset_ref": "asset-ref-02",
    })

    first = monitor.ingest(first_event)
    second = monitor.ingest(second_event)

    assert first["accepted"] is True
    assert second["accepted"] is True
    assert first["alert"]["alert_id"] != second["alert"]["alert_id"]
    assert monitor.list_alerts()["count"] == 2


def test_rejects_naive_timestamp():
    with pytest.raises(ValueError):
        _event("naive-001", occurred_at=datetime.now())


def test_rejects_old_event():
    monitor = ReadOnlyMonitor()
    old = datetime.now(timezone.utc) - timedelta(hours=25)
    with pytest.raises(ValueError, match="older"):
        monitor.ingest(_event("old-event-001", occurred_at=old))


def test_alert_listing_is_bounded_and_advisory_only():
    monitor = ReadOnlyMonitor()
    monitor.ingest(_event("config-001", "unauthorized_config_change"))
    result = monitor.list_alerts(limit=1)
    assert result["retention"] == "in_memory_only"
    assert result["automatic_actions"] is False
    assert result["items"][0]["severity"] == "CRITICAL"


def test_monitor_api_requires_bearer_token(monkeypatch):
    monkeypatch.delenv("AEGIS_API_KEY", raising=False)
    client = TestClient(api.app)
    response = client.get("/v1/monitor/alerts")
    assert response.status_code == 503


def test_monitor_api_ingests_and_lists_alerts(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "m" * 40)
    monkeypatch.setenv("AEGIS_MONITOR_SOURCE_KEYS", '{"connector-a":"' + "p" * 40 + '"}')
    monkeypatch.setattr(api, "_monitor", ReadOnlyMonitor())
    client = TestClient(api.app)
    headers = {"Authorization": "Bearer " + "m" * 40, "X-AEGIS-Source-Token": "p" * 40}
    event = {
        "event_id": "api-malware-001",
        "source_id": "connector-a",
        "sector": "healthcare",
        "asset_ref": "asset-ref-02",
        "event_type": "malware_detected",
        "occurred_at": datetime.now(timezone.utc).isoformat(),
    }
    posted = client.post("/v1/monitor/events", json=event, headers=headers)
    assert posted.status_code == 200
    assert posted.json()["alert"]["severity"] == "HIGH"
    listed = client.get("/v1/monitor/alerts", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["count"] == 1
    assert listed.json()["automatic_actions"] is False


def test_monitor_api_rejects_missing_source_credential(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "r" * 40)
    monkeypatch.delenv("AEGIS_MONITOR_SOURCE_KEYS", raising=False)
    client = TestClient(api.app)
    event = {
        "event_id": "api-source-auth-001",
        "source_id": "connector-a",
        "sector": "water",
        "asset_ref": "asset-ref-04",
        "event_type": "telemetry_gap",
        "occurred_at": datetime.now(timezone.utc).isoformat(),
    }
    response = client.post(
        "/v1/monitor/events", json=event,
        headers={"Authorization": "Bearer " + "r" * 40},
    )
    assert response.status_code == 503


def test_monitor_api_rejects_wrong_source_credential(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "t" * 40)
    monkeypatch.setenv("AEGIS_MONITOR_SOURCE_KEYS", '{"connector-a":"' + "u" * 40 + '"}')
    client = TestClient(api.app)
    event = {
        "event_id": "api-source-auth-002",
        "source_id": "connector-a",
        "sector": "water",
        "asset_ref": "asset-ref-05",
        "event_type": "telemetry_gap",
        "occurred_at": datetime.now(timezone.utc).isoformat(),
    }
    response = client.post(
        "/v1/monitor/events", json=event,
        headers={
            "Authorization": "Bearer " + "t" * 40,
            "X-AEGIS-Source-Token": "wrong",
        },
    )
    assert response.status_code == 401


def test_monitor_api_rejects_raw_log_fields(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "n" * 40)
    monkeypatch.setenv("AEGIS_MONITOR_SOURCE_KEYS", '{"connector-a":"' + "q" * 40 + '"}')
    monkeypatch.setattr(api, "_monitor", ReadOnlyMonitor())
    client = TestClient(api.app)
    event = {
        "event_id": "api-extra-001",
        "source_id": "connector-a",
        "sector": "water",
        "asset_ref": "asset-ref-03",
        "event_type": "telemetry_gap",
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "raw_log": "do not store this",
    }
    response = client.post(
        "/v1/monitor/events",
        json=event,
        headers={"Authorization": "Bearer " + "n" * 40, "X-AEGIS-Source-Token": "q" * 40},
    )
    assert response.status_code == 422


@pytest.mark.parametrize(
    ("event_type", "severity", "category"),
    [
        ("web_shell_detected", "CRITICAL", "web_shell_detection"),
        ("credential_material_exposure", "CRITICAL", "credential_material_exposure"),
        ("suspicious_outbound_traffic", "HIGH", "suspicious_outbound_traffic"),
        ("security_control_disabled", "HIGH", "security_control_disabled"),
        ("high_volume_automated_activity", "HIGH", "high_volume_automated_activity"),
    ],
)
def test_current_government_threat_patterns_create_advisory_only_alerts(event_type, severity, category):
    result = ReadOnlyMonitor().ingest(_event("threat-pattern-001", event_type))
    alert = result["alert"]
    assert alert["severity"] == severity
    assert alert["category"] == category
    assert alert["requires_human_review"] is True
    assert alert["automatic_action"] is False


def test_identity_privilege_change_creates_human_review_advisory():
    alert = ReadOnlyMonitor().ingest(_event("identity-change-001", "identity_privilege_change"))["alert"]
    assert alert["severity"] == "HIGH"
    assert alert["category"] == "identity_privilege_change"
    assert alert["requires_human_review"] is True
    assert alert["automatic_action"] is False


def test_new_threat_event_types_reject_unrecognized_values():
    with pytest.raises(ValueError):
        _event("unknown-threat-001", "remote_command_execution")


@pytest.mark.parametrize(
    ("event_type", "severity", "category"),
    [
        ("web_server_process_anomaly", "CRITICAL", "web_server_process_anomaly"),
        ("unpatched_critical_asset", "CRITICAL", "unpatched_critical_asset"),
        ("lateral_movement_indicator", "HIGH", "lateral_movement_indicator"),
    ],
)
def test_iis_worm_and_exploited_asset_indicators_are_advisory(event_type, severity, category):
    alert = ReadOnlyMonitor().ingest(_event("iis-worm-pattern-001", event_type))["alert"]
    assert alert["severity"] == severity
    assert alert["category"] == category
    assert alert["requires_human_review"] is True
    assert alert["automatic_action"] is False
