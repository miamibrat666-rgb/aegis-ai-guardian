import json
import time

import httpx
import pytest

from aegis.network_client import fetch_advisories, submit_advisory


def test_submit_advisory_signs_request_and_uses_https(monkeypatch):
    captured = {}

    def handler(request):
        captured["request"] = request
        return httpx.Response(200, json={"accepted": True, "status": "unverified"})

    monkeypatch.setattr(httpx, "post", lambda *a, **kw: httpx.Client(transport=httpx.MockTransport(handler)).post(*a, **kw))
    now = int(time.time())
    result = submit_advisory("https://coordinator.example", "node-a", "x" * 40, {
        "category": "other", "confidence": 0.5, "scope": "synthetic-test",
        "summary": "Synthetic test alert.", "issued_at": now, "expires_at": now + 60,
    })
    request = captured["request"]
    assert result["accepted"] is True
    assert request.headers["X-AEGIS-Node"] == "node-a"
    assert len(request.headers["X-AEGIS-Signature"]) == 64
    assert request.headers["X-AEGIS-Nonce"]


def test_fetch_advisories_uses_node_credentials(monkeypatch):
    captured = {}

    def handler(request):
        captured["request"] = request
        return httpx.Response(200, json={"items": [], "count": 0})

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: httpx.Client(transport=httpx.MockTransport(handler)).get(*a, **kw))
    result = fetch_advisories("https://coordinator.example", "node-b", "y" * 40, since=10, limit=20)
    assert result["count"] == 0
    assert captured["request"].headers["X-AEGIS-Node"] == "node-b"
    assert "since=10" in str(captured["request"].url)


def test_client_refuses_plain_http_for_nonlocal_hosts():
    with pytest.raises(ValueError):
        submit_advisory("http://coordinator.example", "node-a", "z" * 40, {})


def test_client_rejects_short_node_secret():
    with pytest.raises(ValueError):
        fetch_advisories("https://coordinator.example", "node-a", "short")
