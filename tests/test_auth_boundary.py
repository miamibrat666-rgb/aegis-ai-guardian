"""Regression tests for the boundary between browser identity and API authorization."""

import pytest
from fastapi.testclient import TestClient

from aegis import api


@pytest.mark.parametrize(
    ("method", "path", "kwargs"),
    [
        ("post", "/v1/inspect", {"json": {"text": "ordinary test input"}}),
        ("get", "/v1/self-check", {}),
        ("post", "/v1/self-repair", {"json": {"confirm": True}}),
        ("get", "/v1/monitor/alerts", {}),
        ("get", "/v1/threat-intel/kev", {}),
        ("post", "/v1/threat-intel/osv", {"json": {"packages": [{"purl": "pkg:pypi/requests@2.31.0"}]}}),
    ],
)
def test_supabase_browser_session_alone_never_authorizes_service_api(
    monkeypatch, method, path, kwargs
):
    """A valid-looking browser cookie is identity, not a service credential."""
    monkeypatch.setenv("AEGIS_API_KEY", "test-service-key-that-is-longer-than-32-characters")
    client = TestClient(api.app, base_url="https://testserver")
    client.cookies.set("aegis_access_token", "synthetic-browser-access-token")
    client.cookies.set("aegis_refresh_token", "synthetic-browser-refresh-token")

    response = getattr(client, method)(path, **kwargs)

    assert response.status_code == 401
    assert response.json()["detail"] == "Valid bearer token required."


def test_browser_session_alone_never_authorizes_federation_node_api(monkeypatch):
    """Federation requires its own configured node identity and bearer secret."""
    import json

    monkeypatch.setenv(
        "AEGIS_NETWORK_NODES",
        json.dumps({"synthetic-node": "node-secret-that-is-longer-than-32-characters"}),
    )
    client = TestClient(api.app, base_url="https://testserver")
    client.cookies.set("aegis_access_token", "synthetic-browser-access-token")
    client.cookies.set("aegis_refresh_token", "synthetic-browser-refresh-token")

    response = client.get(
        "/v1/network/advisories",
        headers={"X-AEGIS-Node": "synthetic-node"},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Valid participating-node credentials required."
