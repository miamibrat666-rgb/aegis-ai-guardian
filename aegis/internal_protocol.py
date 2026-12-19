"""Versioned authenticated AEGIS internal message envelope.

This reference format provides integrity/authentication, not encryption.
It deliberately accepts a small JSON subset to reduce parser ambiguity.
Callers must enforce durable atomic nonce consumption at the receiving boundary.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any

PROTOCOL_VERSION = 1
DOMAIN = b"AEGIS-INTERNAL-PROTOCOL-V1\\x00"
MAX_ENVELOPE_BYTES = 64 * 1024
MAX_CLOCK_SKEW_SECONDS = 300
MAX_ALLOWED_CLOCK_SKEW_SECONDS = 86_400
MAX_JSON_DEPTH = 32
MAX_SAFE_INTEGER = (2**53) - 1
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{22,128}$")
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_MESSAGE_TYPE_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


class ProtocolError(ValueError):
    """Raised when an AEGIS envelope is malformed or unauthenticated."""


def generate_nonce() -> str:
    """Return a URL-safe nonce with 256 bits of randomness."""
    return secrets.token_urlsafe(32)


def _validate_json_value(value: Any, *, depth: int = 0) -> None:
    """Accept only unambiguous JSON values with bounded nesting and safe integers."""
    if depth > MAX_JSON_DEPTH:
        raise ProtocolError("Message nesting exceeds the depth limit.")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ProtocolError("Message contains invalid Unicode.") from exc
        return
    if isinstance(value, int):
        if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise ProtocolError("Integer is outside the interoperable safe range.")
        return
    if isinstance(value, float):
        raise ProtocolError("Floating-point values are not supported; use integer units or strings.")
    if isinstance(value, list):
        for item in value:
            _validate_json_value(item, depth=depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ProtocolError("JSON object keys must be strings.")
            _validate_json_value(key, depth=depth + 1)
            _validate_json_value(item, depth=depth + 1)
        return
    raise ProtocolError("Message contains a value outside the supported JSON subset.")


def _canonical(value: Any) -> bytes:
    try:
        _validate_json_value(value)
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except ProtocolError:
        raise
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise ProtocolError("Message is not valid canonical JSON data.") from exc


def _validate_fields(key_id: str, nonce: str, message_type: str) -> None:
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise ProtocolError("Invalid key identifier.")
    if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
        raise ProtocolError("Invalid nonce.")
    if not isinstance(message_type, str) or not _MESSAGE_TYPE_RE.fullmatch(message_type):
        raise ProtocolError("Invalid message type.")


def _validate_timestamp(timestamp: Any) -> None:
    if (isinstance(timestamp, bool) or not isinstance(timestamp, int)
            or timestamp <= 0 or timestamp > MAX_SAFE_INTEGER):
        raise ProtocolError("Invalid timestamp.")


def sign_message(
    payload: dict,
    *,
    key_id: str,
    secret: bytes,
    nonce: str,
    message_type: str,
    timestamp: int | None = None,
) -> dict:
    """Build an authenticated envelope; caller owns key storage and nonce generation."""
    _validate_fields(key_id, nonce, message_type)
    if not isinstance(payload, dict):
        raise ProtocolError("Payload must be a JSON object.")
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ProtocolError("Protocol key must contain at least 32 bytes.")
    sent_at = int(time.time()) if timestamp is None else timestamp
    _validate_timestamp(sent_at)
    unsigned = {
        "version": PROTOCOL_VERSION,
        "key_id": key_id,
        "message_type": message_type,
        "timestamp": sent_at,
        "nonce": nonce,
        "payload": payload,
    }
    body = _canonical(unsigned)
    signature = hmac.new(secret, DOMAIN + body, hashlib.sha256).hexdigest()
    envelope = {**unsigned, "signature": signature}
    if len(_canonical(envelope)) > MAX_ENVELOPE_BYTES:
        raise ProtocolError("Envelope exceeds the size limit.")
    return envelope


def verify_message(
    envelope: dict,
    *,
    key_lookup,
    now: int | None = None,
    max_clock_skew: int = MAX_CLOCK_SKEW_SECONDS,
) -> dict:
    """Authenticate and validate an envelope; caller MUST atomically consume its nonce."""
    if not isinstance(envelope, dict) or set(envelope) != {
        "version", "key_id", "message_type", "timestamp", "nonce", "payload", "signature"
    }:
        raise ProtocolError("Envelope fields are missing or unknown.")
    if type(envelope["version"]) is not int or envelope["version"] != PROTOCOL_VERSION:
        raise ProtocolError("Unsupported protocol version.")
    _validate_fields(envelope["key_id"], envelope["nonce"], envelope["message_type"])
    if not isinstance(envelope["payload"], dict):
        raise ProtocolError("Payload must be a JSON object.")
    timestamp = envelope["timestamp"]
    _validate_timestamp(timestamp)
    current = int(time.time()) if now is None else now
    _validate_timestamp(current)
    if (isinstance(max_clock_skew, bool) or not isinstance(max_clock_skew, int)
            or not 0 <= max_clock_skew <= MAX_ALLOWED_CLOCK_SKEW_SECONDS):
        raise ProtocolError("Invalid clock-skew configuration.")
    if abs(current - timestamp) > max_clock_skew:
        raise ProtocolError("Message timestamp is outside the accepted window.")
    signature = envelope["signature"]
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature):
        raise ProtocolError("Invalid signature encoding.")
    unsigned = {k: envelope[k] for k in (
        "version", "key_id", "message_type", "timestamp", "nonce", "payload"
    )}
    body = _canonical(unsigned)
    if len(_canonical(envelope)) > MAX_ENVELOPE_BYTES:
        raise ProtocolError("Envelope exceeds the size limit.")
    if not callable(key_lookup):
        raise ProtocolError("A key lookup function is required.")
    secret = key_lookup(envelope["key_id"])
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ProtocolError("Unknown or invalid signing key.")
    expected = hmac.new(secret, DOMAIN + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise ProtocolError("Message authentication failed.")
    return unsigned
