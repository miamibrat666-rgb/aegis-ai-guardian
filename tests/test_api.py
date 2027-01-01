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




def test_default_state_dir_is_user_scoped_and_configurable(monkeypatch, tmp_path):
    monkeypatch.delenv("AEGIS_STATE_DIR", raising=False)
    monkeypatch.setattr(api.Path, "home", lambda: tmp_path)
    assert api._state_dir() == str(tmp_path / ".local" / "state" / "aegis-state")
    configured = tmp_path / "persistent-aegis"
    monkeypatch.setenv("AEGIS_STATE_DIR", str(configured))
    assert api._state_dir() == str(configured)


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



def test_avatar_profile_route_serves_approved_static_preview():
    client = TestClient(api.app)
    response = client.get("/avatar-profile")
    assert response.status_code == 200
    assert "AEGIS AI Guardian" in response.text
    assert "data:image/webp;base64," in response.text
    assert "does not authenticate users" in response.text
    assert "img-src data:" in response.headers["content-security-policy"]
    assert response.headers["x-frame-options"] == "DENY"



def test_voice_preview_serves_local_speech_ui_with_restrictive_csp():
    client = TestClient(api.app)
    response = client.get("/voice-preview")
    assert response.status_code == 200
    assert 'id="speakButton"' in response.text
    assert "speechSynthesis" in response.text
    assert "getUserMedia" not in response.text
    csp = response.headers["content-security-policy"]
    assert "connect-src 'none'" in csp
    assert "script-src 'unsafe-inline'" in csp
    assert response.headers["x-frame-options"] == "DENY"


def test_project_home_redirects_to_login():
    client = TestClient(api.app)
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 307
    assert response.headers["location"] == "/login"


def test_login_page_serves_supabase_auth_form():
    client = TestClient(api.app)
    response = client.get("/login")
    assert response.status_code == 200
    assert "AEGIS AI Guardian" in response.text
    assert "data:image/webp;base64," in response.text
    assert "Supabase authentication connection" in response.text
    assert "form-action 'self'" in response.headers["content-security-policy"]
    assert "connect-src 'self'" in response.headers["content-security-policy"]
    assert 'id="auth-form"' in response.text
    assert "credentials: 'same-origin'" in response.text
    assert response.headers["cache-control"] == "no-store"


def test_supabase_login_requires_configuration(monkeypatch):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_PUBLISHABLE_KEY", raising=False)
    client = TestClient(api.app, base_url="https://testserver")
    response = client.post(
        "/auth/login",
        json={"email": "person@example.com", "password": "a-very-long-test-password"},
    )
    assert response.status_code == 503


def test_supabase_login_sets_secure_httponly_cookies(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    monkeypatch.setattr(api, "_supabase_auth_request", lambda *args, **kwargs: {
        "access_token": "test-access-token",
        "refresh_token": "test-refresh-token",
        "expires_in": 3600,
    })
    client = TestClient(api.app, base_url="https://testserver")
    response = client.post(
        "/auth/login",
        json={"email": "person@example.com", "password": "a-very-long-test-password"},
    )
    assert response.status_code == 200
    assert response.json() == {"status": "signed_in"}
    assert "test-access-token" not in response.text
    cookies = response.headers.get_list("set-cookie")
    assert any("aegis_access_token=" in item and "HttpOnly" in item and "Secure" in item for item in cookies)
    assert any("aegis_refresh_token=" in item and "HttpOnly" in item and "Secure" in item for item in cookies)


def test_supabase_session_requires_cookie():
    client = TestClient(api.app, base_url="https://testserver")
    response = client.get("/auth/session")
    assert response.status_code == 401


def test_supabase_session_validates_token_with_auth_service(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    calls = []
    def fake_auth_request(method, path, payload=None, access_token=None):
        calls.append((method, path, access_token))
        return {"id": "user-123", "email": "person@example.com"}
    monkeypatch.setattr(api, "_supabase_auth_request", fake_auth_request)
    client = TestClient(api.app, base_url="https://testserver")
    client.cookies.set("aegis_access_token", "valid-access-token")
    response = client.get("/auth/session")
    assert response.status_code == 200
    assert response.json() == {"signed_in": True, "email": "person@example.com"}
    assert calls == [("GET", "/auth/v1/user", "valid-access-token")]


def test_auth_credentials_reject_short_password(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    client = TestClient(api.app)
    response = client.post(
        "/auth/login",
        json={"email": "person@example.com", "password": "short"},
    )
    assert response.status_code == 422


def test_auth_login_rejects_invalid_email():
    client = TestClient(api.app)
    response = client.post(
        "/auth/login",
        json={"email": "not-an-email", "password": "a-very-long-test-password"},
    )
    assert response.status_code == 422


def test_signup_requires_strong_new_password(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    client = TestClient(api.app)
    response = client.post(
        "/auth/signup",
        json={"email": "person@example.com", "password": "only-six"},
    )
    assert response.status_code == 422


def test_supabase_password_recovery_validates_token_before_update(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    calls = []
    def fake_auth_request(method, path, payload=None, access_token=None):
        calls.append((method, path, payload, access_token))
        return {"id": "user-123", "email": "person@example.com"}
    monkeypatch.setattr(api, "_supabase_auth_request", fake_auth_request)
    client = TestClient(api.app, base_url="https://testserver")
    response = client.post(
        "/auth/recovery/complete",
        json={"access_token": "recovery-access-token-1234567890", "password": "a-new-strong-password"},
    )
    assert response.status_code == 200
    assert response.json() == {"status": "password_updated"}
    assert calls[0] == ("GET", "/auth/v1/user", None, "recovery-access-token-1234567890")
    assert calls[1] == ("PUT", "/auth/v1/user", {"password": "a-new-strong-password"}, "recovery-access-token-1234567890")



def test_logout_revokes_supabase_session_and_clears_both_cookies(monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")
    calls = []

    def fake_auth_request(method, path, payload=None, access_token=None):
        calls.append((method, path, access_token))
        return {}

    monkeypatch.setattr(api, "_supabase_auth_request", fake_auth_request)
    client = TestClient(api.app, base_url="https://testserver")
    client.cookies.set("aegis_access_token", "valid-access-token")
    client.cookies.set("aegis_refresh_token", "valid-refresh-token")

    response = client.post("/auth/logout")

    assert response.status_code == 200
    assert response.json() == {"status": "signed_out"}
    assert calls == [("POST", "/auth/v1/logout", "valid-access-token")]
    set_cookie = response.headers.get_list("set-cookie")
    assert any("aegis_access_token" in value and "Max-Age=0" in value for value in set_cookie)
    assert any("aegis_refresh_token" in value and "Max-Age=0" in value for value in set_cookie)
    assert "valid-access-token" not in response.text
    assert "valid-refresh-token" not in response.text
    # TestClient does not consistently apply Max-Age=0 Set-Cookie headers to
    # its cookie jar; the response headers above are the server-side contract.
    client.cookies.clear()
    assert client.get("/auth/session").status_code == 401


def test_logout_clears_local_cookies_even_if_supabase_revoke_fails(monkeypatch):
    from fastapi import HTTPException

    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.co")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test")

    def failed_revoke(*args, **kwargs):
        raise HTTPException(status_code=502, detail="temporary upstream failure")

    monkeypatch.setattr(api, "_supabase_auth_request", failed_revoke)
    client = TestClient(api.app, base_url="https://testserver")
    client.cookies.set("aegis_access_token", "valid-access-token")
    client.cookies.set("aegis_refresh_token", "valid-refresh-token")

    response = client.post("/auth/logout")

    assert response.status_code == 200
    assert response.json() == {"status": "signed_out"}
    assert any("aegis_access_token" in value and "Max-Age=0" in value
               for value in response.headers.get_list("set-cookie"))
    assert any("aegis_refresh_token" in value and "Max-Age=0" in value
               for value in response.headers.get_list("set-cookie"))
    assert client.get("/auth/session").status_code == 401
