import hashlib
import hmac
import json
import time

from fastapi.testclient import TestClient

from aegis import api


def _signed_request(secret, payload, nonce):
    body = json.dumps(payload, separators=(",", ":")).encode()
    timestamp = str(int(time.time()))
    message = timestamp.encode() + b"." + nonce.encode() + b"." + body
    signature = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return body, {
        "X-AEGIS-Node": "node-alpha",
        "Authorization": "Bearer " + secret,
        "X-AEGIS-Timestamp": timestamp,
        "X-AEGIS-Nonce": nonce,
        "X-AEGIS-Signature": signature,
        "Content-Type": "application/json",
    }


def test_network_status_is_non_sensitive(monkeypatch):
    monkeypatch.setenv("AEGIS_NETWORK_NODES", json.dumps({"node-alpha": "s" * 40}))
    response = TestClient(api.app).get("/v1/network/status")
    assert response.status_code == 200
    assert response.json()["configured_member_nodes"] == 1
    assert response.json()["durability"] == "memory_only"
    assert response.json()["automatic_remote_actions"] is False


def test_network_advisory_requires_configured_node(monkeypatch):
    monkeypatch.delenv("AEGIS_NETWORK_NODES", raising=False)
    response = TestClient(api.app).get(
        "/v1/network/advisories",
        headers={"X-AEGIS-Node": "node-alpha", "Authorization": "Bearer " + "x" * 40},
    )
    assert response.status_code == 401


def test_network_accepts_signed_advisory_and_marks_unverified(monkeypatch):
    secret = "a" * 40
    monkeypatch.setenv("AEGIS_NETWORK_NODES", json.dumps({"node-alpha": secret}))
    now = int(time.time())
    payload = {
        "category": "cybersecurity",
        "confidence": 0.7,
        "scope": "synthetic-test-environment",
        "summary": "Synthetic test alert: simulated compromised test service.",
        "issued_at": now,
        "expires_at": now + 300,
        "evidence_ref": "test-case-001",
        "recommended_actions": ["Review local service logs"],
    }
    body, headers = _signed_request(secret, payload, "uniqueNonce0000001")
    client = TestClient(api.app)
    posted = client.post("/v1/network/advisories", content=body, headers=headers)
    assert posted.status_code == 200
    assert posted.json()["status"] == "unverified"
    listed = client.get("/v1/network/advisories", headers={
        "X-AEGIS-Node": "node-alpha", "Authorization": "Bearer " + secret,
    })
    assert listed.status_code == 200
    assert listed.json()["count"] == 1
    assert listed.json()["items"][0]["source_node"] == "node-alpha"
    assert listed.json()["items"][0]["status"] == "unverified"


def test_network_rejects_replayed_nonce(monkeypatch):
    secret = "b" * 40
    monkeypatch.setenv("AEGIS_NETWORK_NODES", json.dumps({"node-alpha": secret}))
    now = int(time.time())
    payload = {
        "category": "other", "confidence": 0.2, "scope": "test",
        "summary": "Synthetic replay test.", "issued_at": now, "expires_at": now + 60,
    }
    body, headers = _signed_request(secret, payload, "replayNonce0000001")
    client = TestClient(api.app)
    assert client.post("/v1/network/advisories", content=body, headers=headers).status_code == 200
    replay = client.post("/v1/network/advisories", content=body, headers=headers)
    assert replay.status_code == 409


def test_network_rejects_bad_signature(monkeypatch):
    secret = "c" * 40
    monkeypatch.setenv("AEGIS_NETWORK_NODES", json.dumps({"node-alpha": secret}))
    now = int(time.time())
    payload = {
        "category": "other", "confidence": 0.2, "scope": "test",
        "summary": "Synthetic signature test.", "issued_at": now, "expires_at": now + 60,
    }
    body, headers = _signed_request(secret, payload, "badSignatureNonce001")
    headers["X-AEGIS-Signature"] = "0" * 64
    response = TestClient(api.app).post("/v1/network/advisories", content=body, headers=headers)
    assert response.status_code == 401


def test_network_rejects_expired_advisory(monkeypatch):
    secret = "d" * 40
    monkeypatch.setenv("AEGIS_NETWORK_NODES", json.dumps({"node-alpha": secret}))
    now = int(time.time())
    payload = {
        "category": "other", "confidence": 0.2, "scope": "test",
        "summary": "Expired test alert.", "issued_at": now, "expires_at": now - 1,
    }
    body, headers = _signed_request(secret, payload, "expiredNonce0000001")
    response = TestClient(api.app).post("/v1/network/advisories", content=body, headers=headers)
    assert response.status_code == 422


def test_network_rejects_unknown_fields(monkeypatch):
    secret = "e" * 40
    monkeypatch.setenv("AEGIS_NETWORK_NODES", json.dumps({"node-alpha": secret}))
    now = int(time.time())
    payload = {
        "category": "other", "confidence": 0.2, "scope": "test",
        "summary": "Unknown field test.", "issued_at": now, "expires_at": now + 60,
        "remote_command": "do not execute",
    }
    body, headers = _signed_request(secret, payload, "unknownFieldsNonce01")
    response = TestClient(api.app).post("/v1/network/advisories", content=body, headers=headers)
    assert response.status_code == 422
