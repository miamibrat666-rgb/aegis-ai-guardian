from datetime import datetime, timedelta, timezone

import pytest

from aegis.resilience import LAYER_NAMES, LayerHealth, evaluate_resilience


NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def reports(healthy_names):
    return [
        LayerHealth(name, name in healthy_names, NOW)
        for name in LAYER_NAMES
    ]


def test_all_five_layers_healthy_selects_primary_logical_path():
    result = evaluate_resilience(reports(set(LAYER_NAMES)), now=NOW)
    assert result.mode == "normal"
    assert result.active_layer == LAYER_NAMES[0]
    assert result.sleeper_guardian_awake is False
    assert result.automatic_action is False


def test_one_failed_layer_uses_another_healthy_layer():
    healthy = set(LAYER_NAMES[1:])
    result = evaluate_resilience(reports(healthy), now=NOW)
    assert result.mode == "degraded"
    assert result.active_layer == LAYER_NAMES[1]
    assert result.failed_layers == (LAYER_NAMES[0],)
    assert result.sleeper_guardian_awake is False


def test_all_failed_layers_wake_sleeper_without_executing_actions():
    result = evaluate_resilience(reports(set()), now=NOW)
    assert result.mode == "emergency"
    assert result.sleeper_guardian_awake is True
    assert result.active_layer is None
    assert len(result.failed_layers) == 5
    assert result.automatic_action is False
    assert result.requires_human_review is True
    assert "recommend_isolating_aegis_gateway" in result.recommended_response


def test_missing_and_stale_signals_fail_closed():
    partial = [LayerHealth(LAYER_NAMES[0], True, NOW - timedelta(minutes=5))]
    result = evaluate_resilience(partial, now=NOW)
    assert result.mode == "emergency"
    assert len(result.failed_layers) == 5


def test_duplicate_signal_is_treated_as_unhealthy():
    items = reports(set(LAYER_NAMES))
    items.append(LayerHealth(LAYER_NAMES[0], True, NOW))
    result = evaluate_resilience(items, now=NOW)
    assert LAYER_NAMES[0] in result.failed_layers
    assert result.mode == "degraded"


def test_naive_timestamps_are_rejected():
    with pytest.raises(ValueError, match="timezone-aware"):
        LayerHealth(LAYER_NAMES[0], True, datetime(2026, 1, 1))


def test_future_dated_signal_is_unhealthy():
    items = reports(set(LAYER_NAMES))
    items[0] = LayerHealth(LAYER_NAMES[0], True, NOW + timedelta(seconds=1))
    result = evaluate_resilience(items, now=NOW)
    assert result.mode == "degraded"
    assert LAYER_NAMES[0] in result.failed_layers
