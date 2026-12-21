"""Local, advisory resilience state model for the AEGIS prototype.

This module evaluates operator-supplied health signals only. It does not probe
networks, control devices, switch infrastructure, or enforce quarantine. The
Sleeper Guardian is a fail-safe state recommendation requiring an integrating
enforcement layer and human-approved recovery.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Tuple


LAYER_NAMES: Tuple[str, ...] = (
    "edge_gateway",
    "identity_access",
    "policy_engine",
    "telemetry_audit",
    "recovery_guard",
)


@dataclass(frozen=True)
class LayerHealth:
    """One explicitly reported protection-layer health signal."""

    name: str
    healthy: bool
    checked_at: datetime

    def __post_init__(self):
        if self.name not in LAYER_NAMES:
            raise ValueError("unknown AEGIS protection layer")
        if self.checked_at.tzinfo is None or self.checked_at.utcoffset() is None:
            raise ValueError("checked_at must be timezone-aware")


@dataclass(frozen=True)
class ResilienceStatus:
    mode: str
    healthy_layers: Tuple[str, ...]
    failed_layers: Tuple[str, ...]
    active_layer: str | None
    sleeper_guardian_awake: bool
    recommended_response: str
    automatic_action: bool = False
    requires_human_review: bool = True


def evaluate_resilience(
    reports: Iterable[LayerHealth],
    *,
    now: datetime | None = None,
    max_signal_age_seconds: int = 120,
) -> ResilienceStatus:
    """Evaluate five health signals without taking operational action.

    Missing, duplicate, stale, or future-dated signals count as unhealthy.
    A healthy layer is selected deterministically as the current logical
    protection path. If all five are unhealthy, Sleeper Guardian wakes in the
    model and recommends isolating only the AEGIS-integrated gateway. This
    function itself never performs that isolation.
    """
    if max_signal_age_seconds < 1:
        raise ValueError("max_signal_age_seconds must be positive")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must be timezone-aware")

    by_name = {}
    duplicates = set()
    for report in reports:
        if report.name in by_name:
            duplicates.add(report.name)
        else:
            by_name[report.name] = report

    healthy = []
    failed = []
    for name in LAYER_NAMES:
        report = by_name.get(name)
        valid = report is not None and name not in duplicates
        if valid:
            age = (current - report.checked_at).total_seconds()
            valid = 0 <= age <= max_signal_age_seconds and report.healthy
        (healthy if valid else failed).append(name)

    if not failed:
        return ResilienceStatus(
            mode="normal",
            healthy_layers=tuple(healthy),
            failed_layers=(),
            active_layer=healthy[0],
            sleeper_guardian_awake=False,
            recommended_response="continue_with_health_monitoring",
        )

    if healthy:
        return ResilienceStatus(
            mode="degraded",
            healthy_layers=tuple(healthy),
            failed_layers=tuple(failed),
            active_layer=healthy[0],
            sleeper_guardian_awake=False,
            recommended_response="use_healthy_layer_and_alert_operator",
        )

    return ResilienceStatus(
        mode="emergency",
        healthy_layers=(),
        failed_layers=tuple(failed),
        active_layer=None,
        sleeper_guardian_awake=True,
        recommended_response="recommend_isolating_aegis_gateway_and_alert_operator",
    )
