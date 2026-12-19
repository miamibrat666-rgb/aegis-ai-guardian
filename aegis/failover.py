"""Human-approved failover policy for the five-layer AEGIS design.

This module only evaluates evidence and produces a proposal. It does not
switch traffic, copy state, revoke credentials, or control infrastructure.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable


class Layer(str, Enum):
    PRIMARY = "primary"
    HOT_STANDBY = "hot_standby"
    WARM_STANDBY = "warm_standby"
    DISASTER_RECOVERY = "disaster_recovery"
    LAST_RESORT = "last_resort"


LAYER_ORDER = (
    Layer.PRIMARY,
    Layer.HOT_STANDBY,
    Layer.WARM_STANDBY,
    Layer.DISASTER_RECOVERY,
    Layer.LAST_RESORT,
)


class Health(str, Enum):
    HEALTHY = "healthy"
    UNAVAILABLE = "unavailable"
    SUSPECTED_COMPROMISE = "suspected_compromise"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class NodeEvidence:
    layer: Layer
    node_id: str
    failure_domain: str
    health: Health
    integrity_verified: bool
    core_values_verified: bool
    isolated_from_suspect: bool
    backup_age_seconds: int = 0


@dataclass(frozen=True)
class Approval:
    approver_id: str
    candidate_node_id: str


@dataclass(frozen=True)
class FailoverDecision:
    approved_for_activation: bool
    current_node_id: str
    proposed_node_id: str | None
    reasons: tuple[str, ...]


def evaluate_failover(
    evidence: Iterable[NodeEvidence],
    approvals: Iterable[Approval] = (),
    *,
    max_backup_age_seconds: int = 86_400,
) -> FailoverDecision:
    """Evaluate a proposed next-layer takeover; never performs the takeover."""
    nodes = tuple(evidence)
    votes = tuple(approvals)
    by_layer = {node.layer: node for node in nodes}

    if len(nodes) != len(LAYER_ORDER) or len(by_layer) != len(LAYER_ORDER):
        return FailoverDecision(False, "", None, ("exactly five unique recovery layers are required",))
    if any(not node.node_id.strip() or not node.failure_domain.strip() for node in nodes):
        return FailoverDecision(False, "", None, ("node IDs and failure domains must be non-empty",))
    if len({node.node_id for node in nodes}) != len(nodes):
        return FailoverDecision(False, "", None, ("each layer must have a distinct node identity",))
    if len({node.failure_domain for node in nodes}) != len(nodes):
        return FailoverDecision(False, "", None, ("recovery layers must use independent failure domains",))
    if max_backup_age_seconds < 0:
        return FailoverDecision(False, "", None, ("backup freshness limit must not be negative",))

    current = by_layer[Layer.PRIMARY]
    if current.health is Health.HEALTHY and current.integrity_verified:
        return FailoverDecision(False, current.node_id, None, ("primary is healthy and integrity-verified; no takeover is justified",))

    reasons: list[str] = []
    candidate = None
    for layer in LAYER_ORDER[1:]:
        node = by_layer[layer]
        if node.health is Health.HEALTHY and node.integrity_verified and node.core_values_verified and node.isolated_from_suspect:
            if layer in (Layer.DISASTER_RECOVERY, Layer.LAST_RESORT) and node.backup_age_seconds > max_backup_age_seconds:
                reasons.append(f"{layer.value} rejected: recovery copy is too old")
                continue
            candidate = node
            break
        reasons.append(f"{layer.value} rejected: health, integrity, core-values, or isolation evidence is insufficient")

    if candidate is None:
        return FailoverDecision(False, current.node_id, None, tuple(reasons + ["no eligible standby; remain isolated and escalate to human incident response"]))

    matching = {vote.approver_id.strip() for vote in votes if vote.approver_id.strip() and vote.candidate_node_id == candidate.node_id}
    if len(matching) < 2:
        return FailoverDecision(False, current.node_id, candidate.node_id, tuple(reasons + ["two distinct human approvals for this exact candidate are required"]))

    return FailoverDecision(
        False,
        current.node_id,
        candidate.node_id,
        tuple(reasons + ["two approvals recorded; activation remains a separate human-controlled operational step"]),
    )
