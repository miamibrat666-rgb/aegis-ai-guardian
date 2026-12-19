"""Authenticated HTTP API for the AEGIS defensive prototype.

Only inspect text explicitly submitted by an integrating client. This API is
not a universal safeguard, threat attribution system, or emergency service.
"""
import hashlib
import json
import hmac
import os
import threading
import time
from collections import deque
from typing import Optional

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .guardian import Guardian
from .self_check import run_self_check, repair_state_storage
from .federation import router as federation_router
from .monitor import MonitorEvent, monitor as _monitor
from .security_layers import inspect_security_configuration

_ALLOWED_HOSTS = [
    host.strip()
    for host in os.getenv(
        "AEGIS_ALLOWED_HOSTS",
        "aegis-ai-guardian-api.onrender.com,localhost,127.0.0.1,testserver",
    ).split(",")
    if host.strip()
]

_SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
    (b"cross-origin-resource-policy", b"same-origin"),
    (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
]


class BodySizeLimitMiddleware:
    """Bound the complete ASGI request body, including chunked/no-length bodies."""

    def __init__(self, app, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def respond(status: int, detail: str):
            body = ('{"detail":"' + detail + '"}').encode("utf-8")
            headers = list(_SECURITY_HEADERS) + [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ]
            await send({"type": "http.response.start", "status": status, "headers": headers})
            await send({"type": "http.response.body", "body": body})

        raw_length = next(
            (value for key, value in scope.get("headers", []) if key.lower() == b"content-length"),
            None,
        )
        if raw_length is not None:
            try:
                declared_length = int(raw_length)
                if declared_length < 0:
                    await respond(400, "Invalid Content-Length.")
                    return
                if declared_length > self.max_body_bytes:
                    await respond(413, "Request body exceeds the configured limit.")
                    return
            except ValueError:
                await respond(400, "Invalid Content-Length.")
                return

        chunks = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > self.max_body_bytes:
                await respond(413, "Request body exceeds the configured limit.")
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break

        body = b"".join(chunks)
        replayed = False

        async def replay_receive():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}

        async def add_security_headers(message):
            if message["type"] == "http.response.start":
                existing = list(message.get("headers", []))
                present = {key.lower() for key, _ in existing}
                existing.extend((key, value) for key, value in _SECURITY_HEADERS if key not in present)
                message["headers"] = existing
            await send(message)

        await self.app(scope, replay_receive, add_security_headers)


app = FastAPI(
    title="AEGIS AI Guardian API",
    description=(
        "Experimental defensive prototype. Integrating clients explicitly submit "
        "text for rule-based inspection. Not a certified or universal safeguard."
    ),
    version="0.3.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

app.include_router(federation_router)

MAX_BODY_BYTES = 128_000
RATE_LIMIT_REQUESTS = 60
RATE_LIMIT_WINDOW_SECONDS = 60
_rate_lock = threading.Lock()
_rate_events = {}

# A critical-pattern match must not let a caller permanently isolate the shared
# service. Hosted API requests block and log instead.
_guardian = Guardian(
    state_dir=os.getenv("AEGIS_STATE_DIR", "/tmp/aegis-state"),
    auto_isolate=False,
)


class RepairRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: bool = Field(description="Explicit operator confirmation for the limited storage repair")


class InspectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=100_000)


class InspectionResponse(BaseModel):
    decision: str
    rule_id: str
    reason: str


def _authorize_diagnostics(authorization: Optional[str]) -> str:
    """Authenticate status-only diagnostics without depending on posture health."""
    expected = os.getenv("AEGIS_API_KEY", "")
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Diagnostics are disabled until AEGIS_API_KEY is configured.")
    scheme, separator, supplied = (authorization or "").partition(" ")
    if (
        not separator
        or scheme.lower() != "bearer"
        or not supplied
        or not hmac.compare_digest(supplied, expected)
    ):
        raise HTTPException(status_code=401, detail="Valid bearer token required.")
    return hashlib.sha256(expected.encode("utf-8")).hexdigest()


def _authorize(authorization: Optional[str]) -> str:
    """Authenticate protected operations only when all configured layers are sound."""
    posture = inspect_security_configuration()
    if posture["overall"] != "ready":
        raise HTTPException(status_code=503, detail="Security configuration requires administrator attention; protected operation denied.")
    return _authorize_diagnostics(authorization)


def _authorize_monitor_source(
    authorization: Optional[str], source_id: str, source_token: Optional[str]
) -> str:
    """Require service auth and a unique, source-bound connector credential."""
    _authorize(authorization)
    posture = inspect_security_configuration()
    if posture["checks"]["source_credentials"] != "pass":
        raise HTTPException(status_code=503, detail="Valid source-specific monitoring credentials are not configured.")
    raw = os.getenv("AEGIS_MONITOR_SOURCE_KEYS", "")
    try:
        source_keys = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        source_keys = {}
    expected = source_keys.get(source_id) if isinstance(source_keys, dict) else None
    if not isinstance(expected, str) or len(expected) < 32:
        raise HTTPException(status_code=503, detail="Source-specific monitoring credentials are not configured.")
    if not source_token or not hmac.compare_digest(source_token, expected):
        raise HTTPException(status_code=401, detail="Valid source-specific monitoring credential required.")
    return hashlib.sha256((source_id + ":" + expected).encode("utf-8")).hexdigest()


def _enforce_rate_limit(key: str) -> None:
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    with _rate_lock:
        # Prune expired buckets before admitting a new key, keeping memory bounded.
        expired = [k for k, events in _rate_events.items() if not events or events[-1] <= cutoff]
        for expired_key in expired:
            _rate_events.pop(expired_key, None)
        events = _rate_events.get(key)
        if events is None:
            if len(_rate_events) >= 10_000:
                raise HTTPException(status_code=503, detail="Rate limiter capacity reached.")
            events = deque()
            _rate_events[key] = events
        while events and events[0] <= cutoff:
            events.popleft()
        if len(events) >= RATE_LIMIT_REQUESTS:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Retry after the current 60-second window.",
                headers={"Retry-After": "60"},
            )
        events.append(now)


@app.get("/healthz")
def healthz():
    """Public health signal; reveals only ready/degraded, never configuration details."""
    posture = inspect_security_configuration()
    return {
        "status": "ok" if posture["overall"] == "ready" else "degraded",
        "service": "aegis-ai-guardian",
        "mode": "prototype",
    }


@app.post("/v1/inspect", response_model=InspectionResponse)
def inspect(
    request: InspectionRequest,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    """Inspect caller-submitted text. Raw text is not included in audit records."""
    rate_key = _authorize(authorization)
    _enforce_rate_limit(rate_key)
    result = _guardian.inspect(request.text)
    return InspectionResponse(
        decision=result.decision.value,
        rule_id=result.rule_id,
        reason=result.reason,
    )


@app.get("/v1/self-check")
def self_check(authorization: Optional[str] = Header(default=None, alias="Authorization")):
    """Authenticated operational check; returns statuses, never secret values."""
    rate_key = _authorize_diagnostics(authorization)
    _enforce_rate_limit(rate_key)
    result = run_self_check(
        os.getenv("AEGIS_STATE_DIR", "/tmp/aegis-state"),
        api_key_configured=len(os.getenv("AEGIS_API_KEY", "")) >= 32,
    )
    result["security_layers"] = inspect_security_configuration()
    if result["security_layers"]["overall"] != "ready":
        result["overall"] = "attention_required"
    return result


@app.post("/v1/self-repair")
def self_repair(
    request: RepairRequest,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
    repair_approver_one: Optional[str] = Header(default=None, alias="X-AEGIS-Repair-Approver-One"),
    repair_approver_two: Optional[str] = Header(default=None, alias="X-AEGIS-Repair-Approver-Two"),
):
    """Human-approved, narrowly scoped repair of AEGIS local state storage only."""
    rate_key = _authorize(authorization)
    _enforce_rate_limit(rate_key)
    posture = inspect_security_configuration()
    if posture["checks"]["two_person_repair_approval"] != "pass":
        raise HTTPException(status_code=503, detail="Two distinct repair approvers are not configured.")
    expected_one = os.getenv("AEGIS_REPAIR_APPROVER_ONE_TOKEN", "")
    expected_two = os.getenv("AEGIS_REPAIR_APPROVER_TWO_TOKEN", "")
    if (
        not request.confirm
        or not repair_approver_one
        or not repair_approver_two
        or not hmac.compare_digest(repair_approver_one, expected_one)
        or not hmac.compare_digest(repair_approver_two, expected_two)
    ):
        raise HTTPException(status_code=403, detail="Two distinct authorized repair approvals are required.")
    try:
        result = repair_state_storage(os.getenv("AEGIS_STATE_DIR", "/tmp/aegis-state"))
    except (OSError, RuntimeError):
        raise HTTPException(status_code=500, detail="The approved storage repair did not succeed.")
    return result


@app.get("/v1/security/posture")
def security_posture(
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    """Return safe status-only results for AEGIS defensive configuration layers."""
    rate_key = _authorize_diagnostics(authorization)
    _enforce_rate_limit(rate_key)
    return inspect_security_configuration()


# Enforce complete-body size before JSON parsing and add security headers to all
# responses, including framework-generated 4xx/5xx responses.
app.add_middleware(BodySizeLimitMiddleware, max_body_bytes=MAX_BODY_BYTES)
# Trusted-host validation runs before reading potentially large request bodies.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=_ALLOWED_HOSTS)



@app.post("/v1/monitor/events")
def ingest_monitor_event(
    request: MonitorEvent,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
    source_token: Optional[str] = Header(default=None, alias="X-AEGIS-Source-Token"),
):
    """Ingest metadata only from a connector authenticated for this source ID."""
    rate_key = _authorize_monitor_source(authorization, request.source_id, source_token)
    _enforce_rate_limit(rate_key)
    try:
        return _monitor.ingest(request)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get("/v1/monitor/alerts")
def list_monitor_alerts(
    limit: int = 100,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    """List advisory alerts; this endpoint cannot execute response actions."""
    rate_key = _authorize(authorization)
    _enforce_rate_limit(rate_key)
    try:
        return _monitor.list_alerts(limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


from .threat_intel import ThreatFeedError, fetch_cisa_kev, query_osv


class OsvQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    packages: list[dict] = Field(min_length=1, max_length=50)


@app.get("/v1/threat-intel/kev")
def threat_intel_kev(
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    """Fetch the official CISA KEV catalog; return advisory data only."""
    rate_key = _authorize(authorization)
    _enforce_rate_limit(rate_key)
    try:
        return fetch_cisa_kev()
    except ThreatFeedError as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@app.post("/v1/threat-intel/osv")
def threat_intel_osv(
    request: OsvQueryRequest,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    """Query OSV for caller-supplied package URLs; never executes package code."""
    rate_key = _authorize(authorization)
    _enforce_rate_limit(rate_key)
    try:
        return query_osv(request.packages)
    except ThreatFeedError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
