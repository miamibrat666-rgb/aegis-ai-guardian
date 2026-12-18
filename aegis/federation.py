"""Small, opt-in advisory exchange for independently operated AEGIS nodes.

This is an in-memory pilot coordinator, not a trusted global threat database.
"""
import hashlib
import hmac
import json
import os
import re
import threading
import time
import uuid
from typing import Literal, Optional

from fastapi import APIRouter, Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .federation_storage import PostgresFederationStore

router = APIRouter()
_lock = threading.Lock()
_advisories = []
_seen_nonces = {}
_MAX_ADVISORIES = 2000
_MAX_NONCES = 10000
_MAX_TTL_SECONDS = 24 * 60 * 60
_CLOCK_SKEW_SECONDS = 300
_NONCE_TTL_SECONDS = 600


def _database_store():
    """Return durable storage when configured; otherwise use local test memory."""
    if os.getenv("DATABASE_URL"):
        return PostgresFederationStore()
    return None


class AdvisorySubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")
    category: Literal["cybersecurity", "physical_safety", "ai_misuse", "service_compromise", "other"]
    confidence: float = Field(ge=0.0, le=1.0)
    scope: str = Field(min_length=1, max_length=160)
    summary: str = Field(min_length=1, max_length=500)
    issued_at: int = Field(gt=0)
    expires_at: int = Field(gt=0)
    evidence_ref: Optional[str] = Field(default=None, max_length=160)
    recommended_actions: list[str] = Field(default_factory=list, max_length=5)

    @field_validator("scope", "summary")
    @classmethod
    def strip_text(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value

    @field_validator("recommended_actions")
    @classmethod
    def validate_actions(cls, values):
        cleaned = [value.strip() for value in values]
        if any(not value or len(value) > 160 for value in cleaned):
            raise ValueError("each action must contain 1 to 160 characters")
        return cleaned


def _node_secret(node_id: str, authorization: Optional[str]) -> str:
    raw = os.getenv("AEGIS_NETWORK_NODES", "")
    try:
        nodes = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        nodes = {}
    secret = nodes.get(node_id) if isinstance(nodes, dict) else None
    scheme, separator, supplied = (authorization or "").partition(" ")
    if (
        not isinstance(secret, str)
        or len(secret) < 32
        or not separator
        or scheme.lower() != "bearer"
        or not hmac.compare_digest(supplied, secret)
    ):
        raise HTTPException(status_code=401, detail="Valid participating-node credentials required.")
    return secret


def _verify_signature(node_id: str, secret: str, body: bytes, timestamp: Optional[str],
                      nonce: Optional[str], signature: Optional[str]) -> None:
    try:
        sent_at = int(timestamp or "")
    except ValueError:
        raise HTTPException(status_code=401, detail="Signed request timestamp required.")
    now = int(time.time())
    if abs(now - sent_at) > _CLOCK_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail="Signed request timestamp is outside the allowed window.")
    if not nonce or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", nonce):
        raise HTTPException(status_code=401, detail="A unique request nonce is required.")
    message = str(sent_at).encode() + b"." + nonce.encode() + b"." + body
    expected = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    if not signature or not hmac.compare_digest(signature.lower(), expected):
        raise HTTPException(status_code=401, detail="Invalid request signature.")

    store = _database_store()
    if store is not None:
        try:
            consumed = store.consume_nonce(node_id, nonce, _NONCE_TTL_SECONDS)
        except Exception:
            raise HTTPException(status_code=503, detail="Durable replay protection is temporarily unavailable.")
        if not consumed:
            raise HTTPException(status_code=409, detail="Request nonce has already been used.")
    else:
        now_float = time.time()
        with _lock:
            expired = [key for key, expiry in _seen_nonces.items() if expiry <= now_float]
            for key in expired:
                _seen_nonces.pop(key, None)
            nonce_key = (node_id, nonce)
            if nonce_key in _seen_nonces:
                raise HTTPException(status_code=409, detail="Request nonce has already been used.")
            if len(_seen_nonces) >= _MAX_NONCES:
                raise HTTPException(status_code=503, detail="Replay-protection capacity reached.")
            _seen_nonces[nonce_key] = now_float + _NONCE_TTL_SECONDS


@router.post("/v1/network/advisories")
async def submit_advisory(
    request: Request,
    node_id: str = Header(alias="X-AEGIS-Node", min_length=1, max_length=80),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
    signature_timestamp: Optional[str] = Header(default=None, alias="X-AEGIS-Timestamp"),
    signature_nonce: Optional[str] = Header(default=None, alias="X-AEGIS-Nonce"),
    signature: Optional[str] = Header(default=None, alias="X-AEGIS-Signature"),
):
    """Accept a signed, short-lived advisory from a configured member node."""
    secret = _node_secret(node_id, authorization)
    body = await request.body()
    _verify_signature(node_id, secret, body, signature_timestamp, signature_nonce, signature)
    try:
        payload = AdvisorySubmission.model_validate_json(body)
    except Exception:
        raise HTTPException(status_code=422, detail="Invalid advisory payload.")
    now = int(time.time())
    if abs(payload.issued_at - now) > _CLOCK_SKEW_SECONDS:
        raise HTTPException(status_code=422, detail="Advisory issue time is outside the allowed window.")
    if payload.expires_at <= now or payload.expires_at - now > _MAX_TTL_SECONDS:
        raise HTTPException(status_code=422, detail="Advisory expiry must be within the next 24 hours.")
    if payload.evidence_ref and len(payload.evidence_ref.strip()) == 0:
        raise HTTPException(status_code=422, detail="Evidence reference must not be blank.")
    record = {
        "advisory_id": str(uuid.uuid4()),
        "source_node": node_id,
        "category": payload.category,
        "confidence": payload.confidence,
        "scope": payload.scope,
        "summary": payload.summary,
        "issued_at": payload.issued_at,
        "expires_at": payload.expires_at,
        "evidence_ref": payload.evidence_ref,
        "recommended_actions": payload.recommended_actions,
        "status": "unverified",
        "received_at": now,
    }
    store = _database_store()
    if store is not None:
        try:
            store.save_advisory(record)
        except Exception:
            raise HTTPException(status_code=503, detail="Durable advisory storage is temporarily unavailable.")
    else:
        with _lock:
            _advisories.append(record)
            if len(_advisories) > _MAX_ADVISORIES:
                del _advisories[:-_MAX_ADVISORIES]
    return {"accepted": True, "status": "unverified", "advisory_id": record["advisory_id"]}


@router.get("/v1/network/advisories")
def list_advisories(
    node_id: str = Header(alias="X-AEGIS-Node", min_length=1, max_length=80),
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
    since: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
):
    """Fetch active advisories; recipients must independently validate them."""
    _node_secret(node_id, authorization)
    now = int(time.time())
    store = _database_store()
    if store is not None:
        try:
            active = store.list_advisories(since, limit, now)
        except Exception:
            raise HTTPException(status_code=503, detail="Durable advisory storage is temporarily unavailable.")
    else:
        with _lock:
            active = [
                item.copy() for item in _advisories
                if item["expires_at"] > now and item["received_at"] > since
            ]
        active.sort(key=lambda item: (item["received_at"], item["advisory_id"]))
        active = active[-limit:]
    return {
        "items": active,
        "count": len(active),
        "notice": "Advisories are unverified signals, not proof, commands, or authorization to act.",
    }


@router.get("/v1/network/status")
def network_status():
    """Public, non-sensitive capability status."""
    raw = os.getenv("AEGIS_NETWORK_NODES", "")
    try:
        nodes = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        nodes = {}
    count = sum(1 for value in nodes.values() if isinstance(value, str) and len(value) >= 32) if isinstance(nodes, dict) else 0
    store = _database_store()
    if store is not None:
        try:
            active = store.active_count(int(time.time()))
            mode = "postgresql_persistent_coordinator"
            durability = "postgresql"
            database_status = "connected"
        except Exception:
            active = None
            mode = "postgresql_persistent_coordinator"
            durability = "postgresql_configured_unavailable"
            database_status = "unavailable"
    else:
        with _lock:
            active = sum(1 for item in _advisories if item["expires_at"] > int(time.time()))
        mode = "experimental_in_memory_coordinator"
        durability = "memory_only"
        database_status = "not_configured"
    return {
        "mode": mode,
        "configured_member_nodes": count,
        "active_advisories": active,
        "durability": durability,
        "database_status": database_status,
        "automatic_remote_actions": False,
    }
