"""Synthetic, in-process adversary exercises for AEGIS defensive monitoring.

These tests never open sockets, scan hosts, generate attack traffic, or touch production.
"""
from datetime import datetime, timedelta, timezone

from aegis.monitor import EventType, MonitorEvent, ReadOnlyMonitor, Sector


def make_event(event_id, event_type, now, source_id="lab-source", asset_ref="lab-host"):
    return MonitorEvent(
        event_id=event_id,
        source_id=source_id,
        sector=Sector.CLOUD_SUPPORT,
        asset_ref=asset_ref,
        event_type=event_type,
        occurred_at=now,
    )


def test_repeated_synthetic_auth_failures_raise_advisory_only():
    monitor = ReadOnlyMonitor()
    now = datetime.now(timezone.utc)
    results = [
        monitor.ingest(
            make_event(
                f"auth-{index:04d}",
                EventType.AUTH_FAILURE,
                now - timedelta(seconds=index),
            ),
            now=now,
        )
        for index in range(1, 6)
    ]

    alert = results[-1]["alert"]
    assert alert is not None
    assert alert["category"] == "repeated_authentication_failures"
    assert alert["severity"] == "HIGH"
    assert alert["requires_human_review"] is True
    assert alert["automatic_action"] is False


def test_synthetic_configuration_tampering_is_critical_but_not_actionable():
    monitor = ReadOnlyMonitor()
    now = datetime.now(timezone.utc)
    result = monitor.ingest(
        make_event("config-0001", EventType.UNAUTHORIZED_CONFIG_CHANGE, now),
        now=now,
    )

    alert = result["alert"]
    assert alert is not None
    assert alert["severity"] == "CRITICAL"
    assert alert["category"] == "unauthorized_configuration_change"
    assert alert["automatic_action"] is False
    assert alert["requires_human_review"] is True


def test_duplicate_event_is_rejected_without_suppressing_other_sources():
    monitor = ReadOnlyMonitor()
    now = datetime.now(timezone.utc)
    event = make_event("shared-0001", EventType.MALWARE_DETECTED, now)

    first = monitor.ingest(event, now=now)
    duplicate = monitor.ingest(event, now=now)
    independent_source = monitor.ingest(
        make_event(
            "shared-0001",
            EventType.MALWARE_DETECTED,
            now,
            source_id="other-lab-source",
        ),
        now=now,
    )

    assert first["accepted"] is True
    assert duplicate["duplicate"] is True
    assert independent_source["accepted"] is True
    assert independent_source["alert"] is not None


def test_future_dated_synthetic_event_is_rejected():
    monitor = ReadOnlyMonitor()
    now = datetime.now(timezone.utc)
    event = make_event(
        "future-0001",
        EventType.MALWARE_DETECTED,
        now + timedelta(minutes=5),
    )

    try:
        monitor.ingest(event, now=now)
    except ValueError as exc:
        assert "future" in str(exc)
    else:
        raise AssertionError("future-dated event should be rejected")
