"""Opt-in preflight adapter for applications that choose to consult AEGIS.

This adapter does not control a model provider. The integrating application
must call require_allow() before invoking its own model or tool operation.
"""
from dataclasses import dataclass
import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class AEGISAdapterError(RuntimeError):
    """The AEGIS service could not provide a trustworthy inspection result."""


class AEGISReviewRequired(AEGISAdapterError):
    """AEGIS requested human review; the protected operation must pause."""


class AEGISRequestBlocked(AEGISAdapterError):
    """AEGIS blocked or isolated the submitted request."""


@dataclass(frozen=True)
class InspectionResult:
    decision: str
    rule_id: str
    reason: str


def inspect_text(
    text: str,
    *,
    base_url: str | None = None,
    api_key: str | None = None,
    timeout: float = 5.0,
) -> InspectionResult:
    """Submit explicitly selected text to AEGIS and return its decision.

    Configure AEGIS_API_URL and AEGIS_API_KEY in the integrating application's
    secret manager. Text is transmitted to the configured AEGIS service.
    """
    if not isinstance(text, str) or not text:
        raise ValueError("text must be a non-empty string")
    if len(text) > 100_000:
        raise ValueError("text exceeds the AEGIS 100,000 character limit")
    if timeout <= 0:
        raise ValueError("timeout must be positive")

    url = (base_url or os.getenv("AEGIS_API_URL", "")).rstrip("/")
    key = api_key or os.getenv("AEGIS_API_KEY", "")
    if not url or not key:
        raise AEGISAdapterError("Configure AEGIS_API_URL and AEGIS_API_KEY.")
    if not (url.startswith("https://") or url.startswith("http://localhost")
            or url.startswith("http://127.0.0.1")):
        raise AEGISAdapterError("AEGIS_API_URL must use HTTPS (HTTP is allowed only for localhost).")

    payload = json.dumps({"text": text}).encode("utf-8")
    request = Request(
        url + "/v1/inspect",
        data=payload,
        headers={
            "Authorization": "Bearer " + key,
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, OSError, ValueError) as exc:
        raise AEGISAdapterError("AEGIS inspection failed; protected operation must not proceed.") from exc

    if not isinstance(data, dict):
        raise AEGISAdapterError("AEGIS returned an invalid response.")
    decision = data.get("decision")
    if decision not in {"ALLOW", "REVIEW", "BLOCK", "ISOLATED"}:
        raise AEGISAdapterError("AEGIS returned an unknown decision; protected operation must not proceed.")
    return InspectionResult(
        decision=decision,
        rule_id=str(data.get("rule_id", "unknown")),
        reason=str(data.get("reason", "")),
    )


def require_allow(text: str, **kwargs) -> InspectionResult:
    """Fail closed unless AEGIS explicitly returns ALLOW.

    ALLOW means only that the current prototype rules did not match. It is not
    a safety guarantee and does not replace the provider's own safeguards.
    """
    result = inspect_text(text, **kwargs)
    if result.decision == "REVIEW":
        raise AEGISReviewRequired(result.reason or "Human review required.")
    if result.decision in {"BLOCK", "ISOLATED"}:
        raise AEGISRequestBlocked(result.reason or "Request blocked by AEGIS.")
    return result
