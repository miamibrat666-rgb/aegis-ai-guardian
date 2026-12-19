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


def test_health_endpoint(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "z" * 40)
    client = TestClient(api.app)
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["permissions-policy"] == "camera=(), microphone=(), geolocation=()"
    assert response.headers["cross-origin-resource-policy"] == "same-origin"
    assert response.headers["strict-transport-security"].startswith("max-age=31536000")


def test_health_endpoint_reports_degraded_security_posture(monkeypatch):
    monkeypatch.delenv("AEGIS_API_KEY", raising=False)
    client = TestClient(api.app)
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "degraded"
    assert "checks" not in response.json()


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
    monkeypatch.setenv("AEGIS_REPAIR_APPROVER_ONE_TOKEN", "h" * 40)
    monkeypatch.setenv("AEGIS_REPAIR_APPROVER_TWO_TOKEN", "i" * 40)
    client = TestClient(api.app)
    response = client.post(
        "/v1/self-repair",
        json={"confirm": True, "change_policy": True},
        headers={
            "Authorization": "Bearer " + "g" * 40,
            "X-AEGIS-Repair-Approver-One": "h" * 40,
            "X-AEGIS-Repair-Approver-Two": "i" * 40,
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



def test_security_posture_requires_auth_and_returns_no_secret_values(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "j" * 40)
    client = TestClient(api.app)
    assert client.get("/v1/security/posture").status_code == 401
    response = client.get(
        "/v1/security/posture",
        headers={"Authorization": "Bearer " + "j" * 40},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["checks"]["api_key_configured"] == "pass"
    assert "j" * 20 not in str(body)


def test_reused_api_and_source_credential_fails_closed(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "k" * 40)
    monkeypatch.setenv("AEGIS_MONITOR_SOURCE_KEYS", '{"linux-agent":"' + "k" * 40 + '"}')
    client = TestClient(api.app)
    response = client.post(
        "/v1/inspect",
        json={"text": "hello"},
        headers={"Authorization": "Bearer " + "k" * 40},
    )
    assert response.status_code == 503



def test_diagnostics_remain_available_to_explain_bad_security_posture(monkeypatch):
    monkeypatch.setenv("AEGIS_API_KEY", "m" * 40)
    monkeypatch.setenv("AEGIS_MONITOR_SOURCE_KEYS", "{invalid")
    client = TestClient(api.app)
    headers = {"Authorization": "Bearer " + "m" * 40}
    protected = client.post("/v1/inspect", json={"text": "hello"}, headers=headers)
    assert protected.status_code == 503
    diagnostic = client.get("/v1/security/posture", headers=headers)
    assert diagnostic.status_code == 200
    assert diagnostic.json()["checks"]["source_credentials"] == "fail"


def test_self_repair_requires_both_approvers(monkeypatch, tmp_path):
    monkeypatch.setenv("AEGIS_API_KEY", "n" * 40)
    monkeypatch.setenv("AEGIS_REPAIR_APPROVER_ONE_TOKEN", "o" * 40)
    monkeypatch.delenv("AEGIS_REPAIR_APPROVER_TWO_TOKEN", raising=False)
    monkeypatch.setenv("AEGIS_STATE_DIR", str(tmp_path / "runtime"))
    client = TestClient(api.app)
    response = client.post(
        "/v1/self-repair",
        json={"confirm": True},
        headers={
            "Authorization": "Bearer " + "n" * 40,
            "X-AEGIS-Repair-Approver-One": "o" * 40,
            "X-AEGIS-Repair-Approver-Two": "p" * 40,
        },
    )
    assert response.status_code == 503
