"""Bounded, synthetic stress tests. These never contact the hosted production API."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from fastapi import HTTPException
from fastapi.testclient import TestClient

from aegis import api
from aegis.monitor import MonitorEvent, ReadOnlyMonitor


def _event(index: int, event_type: str = "telemetry_gap") -> MonitorEvent:
    return MonitorEvent(
        event_id=f"stress-event-{index:06d}",
        source_id="synthetic-ci",
        sector="cloud_support",
        asset_ref="synthetic-asset",
        event_type=event_type,
        occurred_at=datetime.now(timezone.utc),
    )


def test_monitor_retention_stays_within_configured_memory_bounds():
    monitor = ReadOnlyMonitor()
    for index in range(monitor.MAX_EVENTS + 250):
        monitor.ingest(_event(index))
    assert len(monitor._recent) == monitor.MAX_EVENTS
    assert len(monitor._seen_ids) == monitor.MAX_EVENTS
    assert len(monitor._seen_set) == monitor.MAX_EVENTS
    assert len(monitor._alerts) == monitor.MAX_ALERTS
    listing = monitor.list_alerts(limit=100)
    assert listing["count"] == 100
    assert listing["automatic_actions"] is False


def test_concurrent_monitor_ingest_preserves_unique_event_ids():
    monitor = ReadOnlyMonitor()
    total = 400
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(monitor.ingest, (_event(i) for i in range(total))))
    assert sum(bool(item["accepted"]) for item in results) == total
    assert len(monitor._seen_set) == total
    assert len(monitor._recent) == total
    assert len(monitor._alerts) <= monitor.MAX_ALERTS


def test_concurrent_rate_limiter_never_exceeds_per_key_quota():
    key = "synthetic-ci-rate-limit-key"
    with api._rate_lock:
        api._rate_events.clear()

    def attempt(_):
        try:
            api._enforce_rate_limit(key)
            return "accepted"
        except HTTPException as exc:
            assert exc.status_code == 429
            return "limited"

    with ThreadPoolExecutor(max_workers=20) as pool:
        outcomes = list(pool.map(attempt, range(120)))
    assert outcomes.count("accepted") == api.RATE_LIMIT_REQUESTS
    assert outcomes.count("limited") == 120 - api.RATE_LIMIT_REQUESTS


def test_oversized_body_is_rejected_before_endpoint_processing():
    client = TestClient(api.app)
    response = client.post("/v1/monitor/events", content=b"x" * (api.MAX_BODY_BYTES + 1))
    assert response.status_code == 413


def test_api_returns_security_headers_during_normal_and_error_responses(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "s" * 40)
    with api._rate_lock:
        api._rate_events.clear()
    client = TestClient(api.app)
    ok = client.get("/healthz")
    monkeypatch.setenv("AEGIS_MONITOR_SOURCE_KEYS", '{"connector-a":"' + "t" * 40 + '"}')
    denied = client.get(
        "/v1/monitor/alerts",
        headers={
            "X-AEGIS-Source-ID": "connector-a",
            "X-AEGIS-Source-Token": "wrong",
        },
    )
    for response in (ok, denied):
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
    assert denied.status_code == 401
