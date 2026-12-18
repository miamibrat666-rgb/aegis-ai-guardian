"""Client helpers for an AEGIS member node to exchange signed advisories."""
import hashlib
import hmac
import json
import secrets
import time
from urllib.parse import urlparse

import httpx


def _validate_base_url(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1"}:
        raise ValueError("AEGIS network connections must use HTTPS.")
    if not parsed.netloc:
        raise ValueError("A valid AEGIS coordinator URL is required.")
    return base_url.rstrip("/")


def _headers(node_id: str, node_secret: str, body: bytes = b"") -> dict:
    if not node_id or len(node_id) > 80 or len(node_secret) < 32:
        raise ValueError("A node ID and a unique secret of at least 32 characters are required.")
    timestamp = str(int(time.time()))
    nonce = secrets.token_urlsafe(24)
    message = timestamp.encode() + b"." + nonce.encode() + b"." + body
    signature = hmac.new(node_secret.encode(), message, hashlib.sha256).hexdigest()
    return {
        "X-AEGIS-Node": node_id,
        "Authorization": "Bearer " + node_secret,
        "X-AEGIS-Timestamp": timestamp,
        "X-AEGIS-Nonce": nonce,
        "X-AEGIS-Signature": signature,
        "Content-Type": "application/json",
    }


def submit_advisory(base_url: str, node_id: str, node_secret: str, advisory: dict,
                    timeout: float = 10.0) -> dict:
    """Submit one advisory. Never include raw prompts or personal data in advisory."""
    url = _validate_base_url(base_url)
    body = json.dumps(advisory, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    response = httpx.post(
        url + "/v1/network/advisories",
        content=body,
        headers=_headers(node_id, node_secret, body),
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()


def fetch_advisories(base_url: str, node_id: str, node_secret: str, since: int = 0,
                     limit: int = 50, timeout: float = 10.0) -> dict:
    """Fetch advisory signals for local independent validation."""
    url = _validate_base_url(base_url)
    headers = {
        "X-AEGIS-Node": node_id,
        "Authorization": "Bearer " + node_secret,
    }
    if not node_id or len(node_id) > 80 or len(node_secret) < 32:
        raise ValueError("A node ID and a unique secret of at least 32 characters are required.")
    response = httpx.get(
        url + "/v1/network/advisories",
        params={"since": since, "limit": limit},
        headers=headers,
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()
