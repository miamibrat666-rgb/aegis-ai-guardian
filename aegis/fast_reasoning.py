"""Bounded quantum-inspired threat reasoning for AEGIS.

This is classical deterministic computation: it explores independent defensive
hypotheses from one bounded evidence set. It does not use quantum hardware,
autonomous agents, or network access, and it never performs a response action.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

MAX_SIGNALS = 64
SEVERITY_WEIGHT = {"LOW": 0.20, "MEDIUM": 0.45, "HIGH": 0.75, "CRITICAL": 1.0}
FAMILY_RULES = {
    "identity": {"auth_failure", "identity_privilege_change", "credential_material_exposure"},
    "malware": {"malware_detected", "web_shell_detected", "web_server_process_anomaly"},
    "integrity": {"unauthorized_config_change", "security_control_disabled"},
    "network": {"suspicious_outbound_traffic", "lateral_movement_indicator"},
    "exposure": {"unpatched_critical_asset"},
}
KNOWN_EVENT_TYPES = frozenset().union(*FAMILY_RULES.values())


@dataclass(frozen=True)
class Signal:
    event_id: str
    event_type: str
    severity: str = "MEDIUM"
    confidence: float = 0.5
    asset_criticality: float = 0.5


@dataclass(frozen=True)
class Hypothesis:
    family: str
    score: float
    supporting_events: int
    event_ids: tuple[str, ...]


def _score_family(item: tuple[str, tuple[Signal, ...]]) -> Hypothesis:
    family, signals = item
    # Independent corroborating events raise confidence but cannot exceed 1.
    weighted = [
        SEVERITY_WEIGHT.get(s.severity.upper(), 0.0)
        * min(max(s.confidence, 0.0), 1.0)
        * min(max(s.asset_criticality, 0.0), 1.0)
        for s in signals
    ]
    if not weighted:
        return Hypothesis(family, 0.0, 0, ())
    strongest = max(weighted)
    corroboration = min(0.20, 0.05 * max(0, len(weighted) - 1))
    score = min(1.0, strongest + corroboration)
    return Hypothesis(
        family=family,
        score=round(score, 4),
        supporting_events=len(signals),
        event_ids=tuple(sorted(s.event_id for s in signals[:MAX_SIGNALS])),
    )


def analyze(signals: Iterable[Signal]) -> dict:
    """Score bounded threat hypotheses in one pass; produce advisory only."""
    bounded = []
    seen = set()
    for signal in signals:
        if len(bounded) >= MAX_SIGNALS:
            break
        if not isinstance(signal, Signal):
            continue
        if not isinstance(signal.event_id, str) or not signal.event_id or signal.event_id in seen:
            continue
        if signal.event_type not in KNOWN_EVENT_TYPES:
            continue
        if not isinstance(signal.severity, str) or signal.severity.upper() not in SEVERITY_WEIGHT:
            continue
        if not (0.0 <= signal.confidence <= 1.0 and 0.0 <= signal.asset_criticality <= 1.0):
            continue
        seen.add(signal.event_id)
        bounded.append(signal)

    grouped = {family: [] for family in FAMILY_RULES}
    for signal in bounded:
        for family, event_types in FAMILY_RULES.items():
            if signal.event_type in event_types:
                grouped[family].append(signal)
    # Fan out independent hypotheses from one bounded pass; no remote model calls.
    hypotheses = tuple(
        _score_family((family, tuple(grouped[family])))
        for family in FAMILY_RULES
    )

    ordered = sorted(hypotheses, key=lambda h: (-h.score, h.family))
    top = ordered[0] if ordered else Hypothesis("none", 0.0, 0, ())
    if top.score >= 0.80:
        priority = "urgent_review"
    elif top.score >= 0.55:
        priority = "high_review"
    elif top.score >= 0.30:
        priority = "review"
    else:
        priority = "low_review"

    return {
        "engine": "classical_multi_hypothesis_fast_path",
        "quantum_hardware_used": False,
        "signals_considered": len(bounded),
        "hypotheses": [
            {
                "family": h.family,
                "score": h.score,
                "supporting_events": h.supporting_events,
                "event_ids": list(h.event_ids),
            }
            for h in ordered
        ],
        "priority": priority,
        "requires_human_review": True,
        "automatic_action": False,
    }
