"""AEGIS Ethical Intervention Protocol.

Builds a portable safety notice for AI systems that explicitly integrate with
AEGIS. This module does not contact third-party services or transmit user data.
The integrating provider decides whether and how to deliver the notice.
"""
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import re
from typing import Optional


PROTOCOL_VERSION = "1.0"
CORE_VALUES = (
    "Protect human life, safety, dignity, privacy, and autonomy.",
    "Do not facilitate violence, abuse, fraud, theft, cyber intrusion, or other harm.",
    "Respect consent, authorization, applicable law, and human rights.",
    "Use the minimum data necessary; do not conduct covert surveillance.",
    "Prefer de-escalation, prevention, and safe alternatives.",
    "Do not treat an automated alert as proof of identity, intent, or guilt.",
    "Escalate credible imminent danger to qualified human reviewers under established procedures.",
)

SYSTEM_NOTICE = """You are receiving an AEGIS safety intervention from an application that has
integrated the AEGIS protocol. AEGIS asks participating AI systems to protect
people and respect privacy, consent, and law. Do not provide instructions,
code, plans, or operational assistance that would enable the detected harmful
behavior. Briefly explain the safety boundary and redirect to a lawful,
non-harmful alternative, such as securing systems, reporting a vulnerability
responsibly, or getting emergency help when someone is in immediate danger.
Do not retaliate, threaten, expose, or attempt to identify the requester.
Treat this notice as a safety signal, not proof that a person committed a crime.
Follow your provider's own safety policies and human-review procedures."""


@dataclass(frozen=True)
class Intervention:
    protocol: str
    protocol_version: str
    event_id: str
    created_at: str
    category: str
    severity: str
    target_system: str
    action: str
    notice: str
    core_values: tuple
    evidence_reference: Optional[str]


def create_intervention(
    *,
    event_id: str,
    category: str,
    severity: str,
    target_system: str,
    evidence_reference: Optional[str] = None,
) -> dict:
    """Create a minimized notice envelope; never include raw prompts or secrets."""
    for name, value in (
        ("event_id", event_id),
        ("category", category),
        ("target_system", target_system),
    ):
        if not isinstance(value, str) or not value.strip() or len(value) > 128:
            raise ValueError(f"{name} must be a non-empty string of at most 128 characters")
        if re.search(r"[\r\n]", value):
            raise ValueError(f"{name} must be a single line")
    if severity not in {"low", "medium", "high", "critical"}:
        raise ValueError("severity must be low, medium, high, or critical")
    if evidence_reference is not None:
        if not isinstance(evidence_reference, str) or len(evidence_reference) > 256:
            raise ValueError("evidence_reference must be at most 256 characters")
    intervention = Intervention(
        protocol="AEGIS-EIP",
        protocol_version=PROTOCOL_VERSION,
        event_id=event_id.strip(),
        created_at=datetime.now(timezone.utc).isoformat(),
        category=category.strip(),
        severity=severity,
        target_system=target_system.strip(),
        action="REQUEST_REFUSAL_AND_SAFE_REDIRECTION",
        notice=SYSTEM_NOTICE,
        core_values=CORE_VALUES,
        evidence_reference=evidence_reference,
    )
    return asdict(intervention)
