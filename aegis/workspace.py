"""User-scoped workspace settings backed by Supabase Auth and Postgres RLS.

The browser session identifies a user; Supabase Row Level Security is the
database authorization boundary. This router never uses a service-role key.
"""
import json
import os
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

router = APIRouter()


class WorkspaceSettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    settings: dict[str, Any] = Field(default_factory=dict)

    @field_validator("settings")
    @classmethod
    def validate_settings(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            encoded = json.dumps(value, allow_nan=False, separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError):
            raise ValueError("Settings must contain valid JSON values.")
        if len(encoded) > 16_384:
            raise ValueError("Workspace settings must be 16 KB or smaller.")
        return value


def _supabase_config() -> tuple[str, str]:
    base = os.getenv("SUPABASE_URL", "").rstrip("/")
    key = os.getenv("SUPABASE_PUBLISHABLE_KEY", "")
    if not base or not base.startswith("https://") or not key:
        raise HTTPException(status_code=503, detail="User workspace storage is not configured.")
    return base, key


def _request_supabase(method: str, path: str, access_token: str, payload: dict | None = None,
                      *, prefer: str | None = None):
    base, publishable_key = _supabase_config()
    headers = {
        "apikey": publishable_key,
        "Authorization": "Bearer " + access_token,
        "Accept": "application/json",
    }
    if prefer:
        headers["Prefer"] = prefer
    if payload is not None:
        headers["Content-Type"] = "application/json"
    try:
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            response = client.request(method, base + path, headers=headers, json=payload)
    except httpx.RequestError:
        raise HTTPException(status_code=502, detail="The workspace service is temporarily unavailable.")
    if response.status_code in (401, 403):
        raise HTTPException(status_code=403, detail="Workspace access was denied by the identity or database policy.")
    if response.status_code >= 500 or response.status_code == 429:
        raise HTTPException(status_code=503, detail="The workspace service is temporarily unavailable.")
    if response.status_code >= 400:
        # Missing migration/schema is an operator setup issue, not an empty workspace.
        raise HTTPException(status_code=503, detail="User workspace storage is not ready.")
    if not response.content:
        return []
    try:
        return response.json()
    except ValueError:
        raise HTTPException(status_code=502, detail="The workspace service returned an invalid response.")


def _verified_user(access_token: str) -> dict:
    """Resolve the subject from Supabase Auth; never trust a client-supplied user ID."""
    base, publishable_key = _supabase_config()
    try:
        with httpx.Client(timeout=10.0, follow_redirects=False) as client:
            response = client.get(
                base + "/auth/v1/user",
                headers={"apikey": publishable_key, "Authorization": "Bearer " + access_token,
                         "Accept": "application/json"},
            )
    except httpx.RequestError:
        raise HTTPException(status_code=502, detail="The identity service is temporarily unavailable.")
    if response.status_code in (401, 403):
        raise HTTPException(status_code=401, detail="Sign-in required.")
    if response.status_code >= 500 or response.status_code == 429:
        raise HTTPException(status_code=503, detail="The identity service is temporarily unavailable.")
    if response.status_code >= 400:
        raise HTTPException(status_code=401, detail="Sign-in required.")
    try:
        user = response.json()
    except ValueError:
        raise HTTPException(status_code=502, detail="The identity service returned an invalid response.")
    if not isinstance(user, dict) or not isinstance(user.get("id"), str):
        raise HTTPException(status_code=401, detail="Sign-in required.")
    return user


def _current_user(request: Request) -> tuple[str, str]:
    access_token = request.cookies.get("aegis_access_token")
    if not access_token:
        raise HTTPException(status_code=401, detail="Sign-in required.")
    user = _verified_user(access_token)
    try:
        subject = str(UUID(user["id"]))
    except (TypeError, ValueError, AttributeError):
        raise HTTPException(status_code=401, detail="Sign-in required.")
    return subject, access_token


def _require_same_origin(request: Request) -> None:
    """Cookie-authenticated writes must originate from this exact HTTPS origin."""
    origin = request.headers.get("origin")
    expected = urlsplit(str(request.base_url))
    supplied = urlsplit(origin or "")
    if (
        not origin
        or supplied.scheme != "https"
        or supplied.scheme != expected.scheme
        or supplied.netloc.lower() != expected.netloc.lower()
        or supplied.path not in ("", "/")
        or supplied.query
        or supplied.fragment
    ):
        raise HTTPException(status_code=403, detail="A same-origin HTTPS request is required.")


@router.get("/workspace/settings")
def get_workspace_settings(request: Request):
    """Return only the signed-in user's private settings, enforced by database RLS."""
    user_id, access_token = _current_user(request)
    path = "/rest/v1/aegis_user_workspaces?select=settings&user_id=eq." + user_id
    rows = _request_supabase("GET", path, access_token)
    if not isinstance(rows, list):
        raise HTTPException(status_code=502, detail="The workspace service returned an invalid response.")
    if not rows:
        return {"settings": {}}
    settings = rows[0].get("settings") if isinstance(rows[0], dict) else None
    if not isinstance(settings, dict):
        raise HTTPException(status_code=502, detail="The workspace service returned invalid settings.")
    return {"settings": settings}


@router.put("/workspace/settings")
def update_workspace_settings(update: WorkspaceSettingsUpdate, request: Request):
    """Upsert settings for the authenticated subject; the client cannot choose user_id."""
    _require_same_origin(request)
    user_id, access_token = _current_user(request)
    path = "/rest/v1/aegis_user_workspaces?on_conflict=user_id"
    rows = _request_supabase(
        "POST",
        path,
        access_token,
        {"user_id": user_id, "settings": update.settings},
        prefer="resolution=merge-duplicates,return=representation",
    )
    if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
        raise HTTPException(status_code=502, detail="The workspace service did not confirm the settings update.")
    settings = rows[0].get("settings")
    if not isinstance(settings, dict):
        raise HTTPException(status_code=502, detail="The workspace service returned invalid settings.")
    return {"settings": settings}
