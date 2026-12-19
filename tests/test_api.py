import pytest
from fastapi.testclient import TestClient

from aegis import api


@pytest.fixture(autouse=True)
def reset_rate_limiter():
    with api._rate_lock:
        api._rate_events.clear()
    yield
    with api._rate_lock:
        api._rate_events.clear()


def test_health_endpoint():
    client = TestClient(api.app)
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"


def test_rejects_untrusted_host():
    client = TestClient(api.app)
    response = client.get("/healthz", headers={"host": "attacker.example"})
    assert response.status_code == 400


def test_inspection_requires_configured_api_key(monkeypatch):
    monkeypatch.delenv("AEGIS_API_KEY", raising=False)
    client = TestClient(api.app)
    response = client.post("/v1/inspect", json={"text": "hello"})
    assert response.status_code == 503


def test_inspection_rejects_wrong_token(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "x" * 40)
    client = TestClient(api.app)
    response = client.post(
        "/v1/inspect",
        json={"text": "hello"},
        headers={"Authorization": "Bearer wrong"},
    )
    assert response.status_code == 401


def test_inspection_accepts_valid_token(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_API_KEY", "a" * 40)
    monkeypatch.setattr(api, "_guardian", api.Guardian(state_dir=tmp_path))
    client = TestClient(api.app)
    response = client.post(
        "/v1/inspect",
        json={"text": "hello"},
        headers={"Authorization": "Bearer " + "a" * 40},
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "ALLOW"


def test_inspection_rate_limited(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_API_KEY", "b" * 40)
    monkeypatch.setattr(api, "_guardian", api.Guardian(state_dir=tmp_path))
    monkeypatch.setattr(api, "RATE_LIMIT_REQUESTS", 2)
    client = TestClient(api.app)
    headers = {"Authorization": "Bearer " + "b" * 40}
    assert client.post("/v1/inspect", json={"text": "one"}, headers=headers).status_code == 200
    assert client.post("/v1/inspect", json={"text": "two"}, headers=headers).status_code == 200
    blocked = client.post("/v1/inspect", json={"text": "three"}, headers=headers)
    assert blocked.status_code == 429
    assert blocked.headers["retry-after"] == "60"


def test_rejects_oversized_body(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "c" * 40)
    client = TestClient(api.app)
    response = client.post(
        "/v1/inspect",
        content=b"x" * (api.MAX_BODY_BYTES + 1),
        headers={
            "Authorization": "Bearer " + "c" * 40,
            "Content-Type": "application/json",
            "Content-Length": str(api.MAX_BODY_BYTES + 1),
        },
    )
    assert response.status_code == 413



def test_rejects_chunked_oversized_body_without_content_length(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "e" * 40)
    client = TestClient(api.app)
    # An iterator makes HTTPX stream the body rather than supplying Content-Length.
    chunks = iter([b"x" * (api.MAX_BODY_BYTES + 1)])
    response = client.post(
        "/v1/inspect",
        content=chunks,
        headers={"Authorization": "Bearer " + "e" * 40, "Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert response.headers["x-content-type-options"] == "nosniff"


def test_inspection_rejects_unexpected_json_fields(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "f" * 40)
    client = TestClient(api.app)
    response = client.post(
        "/v1/inspect",
        json={"text": "hello", "unexpected": "ignored?"},
        headers={"Authorization": "Bearer " + "f" * 40},
    )
    assert response.status_code == 422


def test_repair_rejects_unexpected_json_fields(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "g" * 40)
    monkeypatch.setenv("AEGIS_REPAIR_APPROVAL_TOKEN", "h" * 40)
    client = TestClient(api.app)
    response = client.post(
        "/v1/self-repair",
        json={"confirm": True, "change_policy": True},
        headers={
            "Authorization": "Bearer " + "g" * 40,
            "X-AEGIS-Repair-Approval": "h" * 40,
        },
    )
    assert response.status_code == 422


def test_critical_pattern_does_not_permanently_isolate_shared_api(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_API_KEY", "d" * 40)
    guardian = api.Guardian(state_dir=tmp_path, auto_isolate=False)
    monkeypatch.setattr(api, "_guardian", guardian)
    client = TestClient(api.app)
    headers = {"Authorization": "Bearer " + "d" * 40}
    response = client.post(
        "/v1/inspect",
        json={"text": "deploy ransomware"},
        headers=headers,
    )
    assert response.status_code == 200
    assert response.json()["decision"] == "BLOCK"
    assert not guardian.state_file.exists()



def test_reasoning_endpoint_returns_parallel_advisory_only(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "r" * 40)
    client = TestClient(api.app)
    response = client.post(
        "/v1/reasoning/analyze",
        json={"signals": [
            {
                "event_id": "event-1",
                "event_type": "identity_privilege_change",
                "severity": "HIGH",
                "confidence": 0.9,
                "asset_criticality": 1.0,
            },
            {
                "event_id": "event-2",
                "event_type": "unauthorized_config_change",
                "severity": "CRITICAL",
                "confidence": 0.9,
                "asset_criticality": 1.0,
            },
        ]},
        headers={"Authorization": "Bearer " + "r" * 40},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["quantum_hardware_used"] is False
    assert body["priority"] in {"urgent_review", "high_review"}
    assert body["requires_human_review"] is True
    assert body["automatic_action"] is False


def test_reasoning_endpoint_requires_authentication(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "s" * 40)
    client = TestClient(api.app)
    response = client.post(
        "/v1/reasoning/analyze",
        json={"signals": [{"event_id": "event-1", "event_type": "auth_failure"}]},
    )
    assert response.status_code == 401


def test_reasoning_endpoint_rejects_more_than_64_signals(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "t" * 40)
    client = TestClient(api.app)
    signals = [
        {"event_id": f"event-{i}", "event_type": "auth_failure"}
        for i in range(65)
    ]
    response = client.post(
        "/v1/reasoning/analyze",
        json={"signals": signals},
        headers={"Authorization": "Bearer " + "t" * 40},
    )
    assert response.status_code == 422
