"""Human-reviewed emergency escalation workflow for AEGIS.

This module routes signals for review; it does not determine guilt, contact police,
or transmit private data. Integrators must enforce authorization, retention,
security, and jurisdiction-specific legal requirements outside this prototype.
"""
from dataclasses import dataclass
from enum import Enum
from typing import Optional
from uuid import uuid4


class Urgency(str, Enum):
    ROUTINE = "routine"
    URGENT = "urgent"
    IMMEDIATE = "immediate"


class ReviewStatus(str, Enum):
    PENDING = "pending"
    NEEDS_MORE_CONTEXT = "needs_more_context"
    NO_ACTION = "no_action"
    ESCALATION_APPROVED = "escalation_approved"


@dataclass(frozen=True)
class ThreatSignal:
    category: str
    urgency: Urgency
    source_system: str
    evidence_reference: str
    summary: str
    model_confidence: Optional[float] = None


@dataclass
class ReviewCase:
    case_id: str
    signal: ThreatSignal
    status: ReviewStatus = ReviewStatus.PENDING
    reviewer_id: Optional[str] = None
    reviewer_notes: Optional[str] = None
    legal_basis_recorded: bool = False
    approved_recipient: Optional[str] = None


def open_case(signal: ThreatSignal) -> ReviewCase:
    """Create a minimal case; callers should keep raw content in a separately
    secured evidence store and pass only an access-controlled reference here.
    """
    if not signal.category.strip() or not signal.source_system.strip():
        raise ValueError("category and source_system are required")
    if not signal.evidence_reference.strip():
        raise ValueError("an access-controlled evidence reference is required")
    if not signal.summary.strip():
        raise ValueError("a concise factual summary is required")
    if signal.model_confidence is not None and not 0 <= signal.model_confidence <= 1:
        raise ValueError("model_confidence must be between 0 and 1")
    return ReviewCase(case_id=str(uuid4()), signal=signal)


def record_review(
    case: ReviewCase,
    *,
    reviewer_id: str,
    status: ReviewStatus,
    notes: str,
    legal_basis_recorded: bool = False,
    approved_recipient: Optional[str] = None,
) -> ReviewCase:
    """Record a human decision. Approval requires an identified reviewer,
    documented rationale, legal-basis check, and a named authorized recipient.
    """
    if not reviewer_id.strip():
        raise ValueError("a human reviewer identity is required")
    if not notes.strip():
        raise ValueError("review rationale is required")
    if status == ReviewStatus.ESCALATION_APPROVED:
        if not legal_basis_recorded:
            raise ValueError("document the applicable legal basis before escalation")
        if not approved_recipient or not approved_recipient.strip():
            raise ValueError("an authorized recipient must be specified")
    case.reviewer_id = reviewer_id
    case.reviewer_notes = notes
    case.status = status
    case.legal_basis_recorded = legal_basis_recorded
    case.approved_recipient = approved_recipient
    return case


def build_referral_packet(case: ReviewCase) -> dict:
    """Prepare (but never send) a minimal referral packet after human approval."""
    if case.status != ReviewStatus.ESCALATION_APPROVED:
        raise PermissionError("human escalation approval is required")
    if not case.reviewer_id or not case.legal_basis_recorded or not case.approved_recipient:
        raise PermissionError("reviewer, legal basis, and authorized recipient are required")
    return {
        "case_id": case.case_id,
        "recipient": case.approved_recipient,
        "category": case.signal.category,
        "urgency": case.signal.urgency.value,
        "source_system": case.signal.source_system,
        "evidence_reference": case.signal.evidence_reference,
        "factual_summary": case.signal.summary,
        "reviewer_id": case.reviewer_id,
        "reviewer_rationale": case.reviewer_notes,
        "notice": "AI-generated signal; not a finding of guilt. Verify evidence independently.",
    }
