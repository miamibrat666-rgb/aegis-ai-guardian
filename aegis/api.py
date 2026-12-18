"""Authenticated HTTP API for the AEGIS defensive prototype.

This service only inspects text explicitly submitted by an integrating client.
It does not monitor unrelated systems, determine guilt, or contact authorities.
"""
import hmac
import os
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .guardian import Guardian

app = FastAPI(
    title="AEGIS AI Guardian API",
    description=(
        "Experimental defensive prototype. Integrating clients explicitly submit "
        "text for rule-based inspection. Not a certified or universal safeguard."
    ),
    version="0.1.0",
)

_state_dir = Path(os.getenv("AEGIS_STATE_DIR", "/tmp/aegis-state"))
_guardian = Guardian(state_dir=_state_dir, auto_isolate=True)


class InspectionRequest(BaseModel):
    text: str = Field(min_length=1, max_length=100_000)


class InspectionResponse(BaseModel):
    decision: str
    rule_id: str
    reason: str


def _authorize(authorization: Optional[str]) -> None:
    expected = os.getenv("AEGIS_API_KEY", "")
    if len(expected) < 32:
        raise HTTPException(
            status_code=503,
            detail="Inspection is disabled until an administrator configures AEGIS_API_KEY.",
        )
    scheme, _, supplied = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Valid bearer token required.")


@app.get("/healthz")
def healthz():
    """Non-sensitive health check; does not expose configuration or secrets."""
    return {"status": "ok", "service": "aegis-ai-guardian", "mode": "prototype"}


@app.post("/v1/inspect", response_model=InspectionResponse)
def inspect(
    request: InspectionRequest,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    """Inspect caller-submitted text. Raw text is not included in AEGIS audit records."""
    _authorize(authorization)
    result = _guardian.inspect(request.text)
    return InspectionResponse(
        decision=result.decision.value,
        rule_id=result.rule_id,
        reason=result.reason,
    )
