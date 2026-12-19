import pytest

from aegis.fast_reasoning import Signal, analyze


def test_parallel_reasoning_prioritizes_high_confidence_critical_asset():
    result = analyze([
        Signal("evt-1", "identity_privilege_change", "HIGH", 0.95, 1.0),
        Signal("evt-2", "unauthorized_config_change", "CRITICAL", 0.90, 1.0),
        Signal("evt-3", "auth_failure", "MEDIUM", 0.70, 0.8),
    ])
    assert result["engine"] == "classical_parallel_hypothesis_scoring"
    assert result["quantum_hardware_used"] is False
    assert result["priority"] in {"urgent_review", "high_review"}
    assert result["requires_human_review"] is True
    assert result["automatic_action"] is False
    assert result["hypotheses"][0]["family"] in {"integrity", "identity"}


def test_reasoning_is_deterministic_and_order_independent():
    signals = [
        Signal("evt-a", "malware_detected", "HIGH", 0.8, 0.9),
        Signal("evt-b", "security_control_disabled", "CRITICAL", 0.9, 1.0),
    ]
    assert analyze(signals) == analyze(list(reversed(signals)))


def test_reasoning_bounds_input_and_deduplicates_events():
    signals = [Signal("same", "auth_failure", "HIGH", 0.8, 0.8)]
    signals.extend(
        Signal(f"evt-{i}", "auth_failure", "HIGH", 0.8, 0.8)
        for i in range(100)
    )
    result = analyze(signals)
    assert result["signals_considered"] == 64
    assert result["hypotheses"][0]["supporting_events"] == 64


def test_invalid_or_unknown_signals_are_ignored():
    result = analyze([
        Signal("bad-confidence", "auth_failure", "HIGH", 2.0, 0.5),
        Signal("bad-severity", "auth_failure", "UNKNOWN", 0.5, 0.5),
        Signal("unknown-family", "not-a-known-event", "HIGH", 0.9, 0.9),
    ])
    assert result["signals_considered"] == 0
    assert result["priority"] == "low_review"
    assert result["automatic_action"] is False


def test_duplicate_event_ids_do_not_inflate_scores():
    result = analyze([
        Signal("same", "malware_detected", "HIGH", 0.9, 1.0),
        Signal("same", "malware_detected", "HIGH", 0.9, 1.0),
    ])
    assert result["signals_considered"] == 1
    assert result["hypotheses"][0]["supporting_events"] == 1
