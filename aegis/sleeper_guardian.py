"""Dormant last-resort guardian policy.

This is a pure decision module: it emits a bounded containment/recovery plan.
It does not execute commands, change network controls, alter cloud services,
or take control of third-party/critical systems. Authentication of attestations
must be provided by an independently reviewed caller.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable


class SleeperState(str, Enum):
    DORMANT = "dormant"
    ALERT_ONLY = "alert_only"
    WAKE_RESTRICTED = "wake_restricted"
    BLOCKED = "blocked"


@dataclass(frozen=True)
class LayerFailureAttestation:
    layer_id: str
    failure_confirmed: bool
    independently_authenticated: bool
    evidence_reference: str


@dataclass(frozen=True)
class SleeperIntegrity:
    own_integrity_verified: bool
    core_values_verified: bool
    recovery_snapshot_verified: bool
    isolated_control_channel_verified: bool


@dataclass(frozen=True)
class SleeperPlan:
    state: SleeperState
    actions: tuple[str, ...]
    reason: str


def evaluate_sleeper_wake(
    attestations: Iterable[LayerFailureAttestation],
    integrity: SleeperIntegrity,
) -> SleeperPlan:
    """Wake only on five distinct authenticated failure attestations.

    Authentication/signature verification is an upstream responsibility. This
    function requires the caller to mark each attestation authenticated and
    binds the decision to five unique layer IDs with evidence references.
    """
    reports = tuple(attestations)
    ids = [item.layer_id.strip() for item in reports]
    if len(reports) != 5 or len(set(ids)) != 5 or any(not value for value in ids):
        return SleeperPlan(SleeperState.DORMANT, (), "exactly five distinct layer attestations are required")
    if any(not item.evidence_reference.strip() for item in reports):
        return SleeperPlan(SleeperState.DORMANT, (), "each layer failure must include an auditable evidence reference")
    if not all(item.independently_authenticated for item in reports):
        return SleeperPlan(SleeperState.ALERT_ONLY, ("raise_security_alert",), "one or more failure attestations are not independently authenticated")
    if not all(item.failure_confirmed for item in reports):
        return SleeperPlan(SleeperState.ALERT_ONLY, ("raise_security_alert",), "not all five layers are confirmed failed or untrusted")

    if not integrity.own_integrity_verified or not integrity.core_values_verified:
        return SleeperPlan(SleeperState.BLOCKED, ("raise_security_alert",), "sleeper integrity or immutable core-values verification failed")
    if not integrity.recovery_snapshot_verified or not integrity.isolated_control_channel_verified:
        return SleeperPlan(SleeperState.BLOCKED, ("raise_security_alert",), "clean recovery snapshot or isolated control channel is not verified")

    return SleeperPlan(
        SleeperState.WAKE_RESTRICTED,
        (
            "raise_critical_security_alert",
            "freeze_new_AEGIS_deployments",
            "isolate_suspected_compromised_AEGIS_nodes",
            "preserve_tamper_evident_audit_evidence",
            "protect_verified_immutable_backups",
            "start_clean_room_recovery_assessment",
            "require_two_human_approvals_before_service_restoration",
        ),
        "all five layers are independently reported compromised or unavailable; sleeper integrity and recovery prerequisites passed",
    )
