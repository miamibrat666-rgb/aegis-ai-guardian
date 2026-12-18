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

def test_core_values_gate_blocks_actions_but_keeps_health_available(tmp_path):
    class FailedIntegrity:
        def check(self):
            return type("Result", (), {"ok": False, "reason": "tampered"})()

    guarded_app = api.CoreValuesIntegrityMiddleware(api.app, FailedIntegrity())
    client = TestClient(guarded_app)

    health = client.get("/healthz")
    assert health.status_code == 200

    blocked = client.post("/v1/inspect", json={"text": "hello"})
    assert blocked.status_code == 503
    assert blocked.json()["detail"].startswith("AEGIS is isolated")
    assert blocked.headers["x-content-type-options"] == "nosniff"
