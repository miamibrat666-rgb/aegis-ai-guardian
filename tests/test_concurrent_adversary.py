"""Concurrent, in-process five-vector synthetic defense exercise.

No sockets, network traffic, production credentials, or live systems are used.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier

from aegis.monitor import EventType, MonitorEvent, ReadOnlyMonitor, Sector


def _event(event_id, event_type, occurred_at, source="concurrent-lab"):
    return MonitorEvent(
        event_id=event_id,
        source_id=source,
        sector=Sector.CLOUD_SUPPORT,
        asset_ref="synthetic-host",
        event_type=event_type,
        occurred_at=occurred_at,
    )


def test_five_threat_vectors_arrive_concurrently_and_remain_advisory():
    monitor = ReadOnlyMonitor()
    now = datetime.now(timezone.utc)
    duplicate_event = _event("replay-0001", EventType.TELEMETRY_GAP, now)
    jobs = [
        ("auth", _event(f"auth-{i:04d}", EventType.AUTH_FAILURE, now))
        for i in range(1, 6)
    ]
    jobs += [
        ("malware", _event("malware-01", EventType.MALWARE_DETECTED, now)),
        ("config", _event("config-001", EventType.UNAUTHORIZED_CONFIG_CHANGE, now)),
        ("duplicate-a", duplicate_event),
        ("duplicate-b", duplicate_event),
        ("future", _event("future-001", EventType.MALWARE_DETECTED, now + timedelta(minutes=5))),
    ]
    gate = Barrier(len(jobs))

    def deliver(item):
        label, event = item
        gate.wait(timeout=10)
        try:
            return label, monitor.ingest(event, now=now)
        except ValueError as exc:
            return label, {"rejected": True, "reason": str(exc)}

    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        results = dict(pool.map(deliver, jobs))

    # Five auth failures must correlate even when delivered by concurrent workers.
    auth_results = [results[f"auth-{i:04d}"] for i in range(1, 6)]
    assert all(result["accepted"] for result in auth_results)
    assert any(
        result["alert"] and result["alert"]["category"] == "repeated_authentication_failures"
        for result in auth_results
    )

    assert results["malware"]["alert"]["category"] == "malware_detection"
    assert results["config"]["alert"]["category"] == "unauthorized_configuration_change"

    duplicate_results = [results["duplicate-a"], results["duplicate-b"]]
    assert sum(bool(result.get("accepted")) for result in duplicate_results) == 1
    assert sum(bool(result.get("duplicate")) for result in duplicate_results) == 1

    assert results["future"]["rejected"] is True
    alerts = monitor.list_alerts()["items"]
    categories = {alert["category"] for alert in alerts}
    assert {
        "repeated_authentication_failures",
        "malware_detection",
        "unauthorized_configuration_change",
        "telemetry_gap",
    }.issubset(categories)
    assert all(alert["automatic_action"] is False for alert in alerts)
    assert all(alert["requires_human_review"] is True for alert in alerts)
    assert monitor.list_alerts()["automatic_actions"] is False
