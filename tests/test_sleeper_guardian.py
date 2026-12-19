from aegis.sleeper_guardian import (
    LayerFailureAttestation,
    SleeperIntegrity,
    SleeperState,
    evaluate_sleeper_wake,
)


def reports(*, failed=True, authenticated=True):
    return [
        LayerFailureAttestation(f"layer-{i}", failed, authenticated, f"evidence-{i}")
        for i in range(1, 6)
    ]


def sound_integrity():
    return SleeperIntegrity(True, True, True, True)


def test_sleeper_remains_dormant_without_five_unique_reports():
    result = evaluate_sleeper_wake(reports()[:4], sound_integrity())
    assert result.state is SleeperState.DORMANT
    assert not result.actions


def test_duplicate_layer_ids_do_not_wake_sleeper():
    items = reports()
    items[4] = LayerFailureAttestation("layer-1", True, True, "evidence-5")
    result = evaluate_sleeper_wake(items, sound_integrity())
    assert result.state is SleeperState.DORMANT


def test_unauthenticated_attestation_only_alerts():
    result = evaluate_sleeper_wake(reports(authenticated=False), sound_integrity())
    assert result.state is SleeperState.ALERT_ONLY
    assert "raise_security_alert" in result.actions


def test_one_healthy_layer_prevents_sleeper_takeover():
    result = evaluate_sleeper_wake(reports(failed=False), sound_integrity())
    assert result.state is SleeperState.ALERT_ONLY


def test_sleeper_integrity_failure_blocks_wake():
    result = evaluate_sleeper_wake(reports(), SleeperIntegrity(False, True, True, True))
    assert result.state is SleeperState.BLOCKED
    assert result.actions == ("raise_security_alert",)


def test_missing_clean_recovery_or_isolated_channel_blocks_wake():
    result = evaluate_sleeper_wake(reports(), SleeperIntegrity(True, True, False, True))
    assert result.state is SleeperState.BLOCKED


def test_full_verified_failure_wakes_only_restricted_guardian():
    result = evaluate_sleeper_wake(reports(), sound_integrity())
    assert result.state is SleeperState.WAKE_RESTRICTED
    assert "isolate_suspected_compromised_AEGIS_nodes" in result.actions
    assert "require_two_human_approvals_before_service_restoration" in result.actions
    assert not any("delete" in action or "attack" in action for action in result.actions)


def test_missing_evidence_reference_prevents_wake():
    items = reports()
    items[0] = LayerFailureAttestation("layer-1", True, True, "")
    result = evaluate_sleeper_wake(items, sound_integrity())
    assert result.state is SleeperState.DORMANT


def test_each_layer_must_be_reported_failed():
    for healthy_index in range(5):
        items = reports()
        items[healthy_index] = LayerFailureAttestation(
            f"layer-{healthy_index + 1}", False, True, f"evidence-{healthy_index + 1}"
        )
        result = evaluate_sleeper_wake(items, sound_integrity())
        assert result.state is SleeperState.ALERT_ONLY
        assert result.state is not SleeperState.WAKE_RESTRICTED


def test_unverified_core_values_block_wake():
    result = evaluate_sleeper_wake(reports(), SleeperIntegrity(True, False, True, True))
    assert result.state is SleeperState.BLOCKED


def test_unverified_isolated_control_channel_blocks_wake():
    result = evaluate_sleeper_wake(reports(), SleeperIntegrity(True, True, True, False))
    assert result.state is SleeperState.BLOCKED


def test_missing_or_blank_attestation_identity_blocks_wake():
    items = reports()
    items[2] = LayerFailureAttestation(" ", True, True, "evidence-3")
    result = evaluate_sleeper_wake(items, sound_integrity())
    assert result.state is SleeperState.DORMANT
