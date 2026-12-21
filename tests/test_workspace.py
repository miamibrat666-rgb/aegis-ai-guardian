import pytest
from fastapi.testclient import TestClient
from fastapi import HTTPException

from aegis import api
from aegis import workspace


USER_A = "11111111-1111-4111-8111-111111111111"
USER_B = "22222222-2222-4222-8222-222222222222"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    # The app's TrustedHostMiddleware allowlist includes testserver by default.
    # Use that approved host rather than triggering middleware's 400 response.
    return TestClient(api.app, base_url="https://testserver")


def test_workspace_requires_signed_in_cookie(client):
    response = client.get("/workspace/settings")
    assert response.status_code == 401


def test_workspace_get_scopes_database_query_to_verified_user(client, monkeypatch):
    calls = []
    monkeypatch.setattr(workspace, "_verified_user", lambda token: {"id": USER_A})

    def fake_request(method, path, token, payload=None, *, prefer=None):
        calls.append((method, path, token, payload, prefer))
        return [{"settings": {"theme": "dark"}}]

    monkeypatch.setattr(workspace, "_request_supabase", fake_request)
    client.cookies.set("aegis_access_token", "synthetic-access-token")

    response = client.get("/workspace/settings")

    assert response.status_code == 200
    assert response.json() == {"settings": {"theme": "dark"}}
    assert calls == [("GET", "/rest/v1/aegis_user_workspaces?select=settings&user_id=eq." + USER_A,
                      "synthetic-access-token", None, None)]
    assert USER_B not in calls[0][1]


def test_workspace_update_uses_verified_subject_and_same_origin(client, monkeypatch):
    calls = []
    monkeypatch.setattr(workspace, "_verified_user", lambda token: {"id": USER_A})

    def fake_request(method, path, token, payload=None, *, prefer=None):
        calls.append((method, path, token, payload, prefer))
        return [{"settings": {"display_name": "Aegis"}}]

    monkeypatch.setattr(workspace, "_request_supabase", fake_request)
    client.cookies.set("aegis_access_token", "synthetic-access-token")

    response = client.put(
        "/workspace/settings",
        json={"settings": {"display_name": "Aegis"}},
        headers={"Origin": "https://testserver"},
    )

    assert response.status_code == 200
    assert response.json() == {"settings": {"display_name": "Aegis"}}
    assert calls[0][0] == "POST"
    assert calls[0][2] == "synthetic-access-token"
    assert calls[0][3] == {"user_id": USER_A, "settings": {"display_name": "Aegis"}}
    assert calls[0][4] == "resolution=merge-duplicates,return=representation"


def test_workspace_update_rejects_cross_origin_request(client, monkeypatch):
    monkeypatch.setattr(workspace, "_verified_user", lambda token: {"id": USER_A})
    client.cookies.set("aegis_access_token", "synthetic-access-token")
    response = client.put(
        "/workspace/settings",
        json={"settings": {"theme": "dark"}},
        headers={"Origin": "https://attacker.example"},
    )
    assert response.status_code == 403


def test_workspace_update_rejects_client_selected_user_id(client, monkeypatch):
    monkeypatch.setattr(workspace, "_verified_user", lambda token: {"id": USER_A})
    client.cookies.set("aegis_access_token", "synthetic-access-token")
    response = client.put(
        "/workspace/settings",
        json={"user_id": USER_B, "settings": {"theme": "dark"}},
        headers={"Origin": "https://testserver"},
    )
    assert response.status_code == 422


def test_workspace_database_policy_denial_fails_closed(client, monkeypatch):
    monkeypatch.setattr(workspace, "_verified_user", lambda token: {"id": USER_A})

    def denied(*args, **kwargs):
        raise HTTPException(status_code=403, detail="policy denied")

    monkeypatch.setattr(workspace, "_request_supabase", denied)
    client.cookies.set("aegis_access_token", "synthetic-access-token")
    response = client.get("/workspace/settings")
    assert response.status_code == 403


def test_workspace_settings_are_bounded_json_objects():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        workspace.WorkspaceSettingsUpdate(settings={"payload": "x" * 17_000})
    with pytest.raises(ValidationError):
        workspace.WorkspaceSettingsUpdate(settings={"not_finite": float("nan")})


def test_workspace_rejects_non_uuid_identity_subject(client, monkeypatch):
    monkeypatch.setattr(workspace, "_verified_user", lambda token: {"id": "not-a-uuid"})
    client.cookies.set("aegis_access_token", "synthetic-access-token")
    response = client.get("/workspace/settings")
    assert response.status_code == 401
