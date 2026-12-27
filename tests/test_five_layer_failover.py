from aegis.failover import (
    Approval,
    Health,
    Layer,
    NodeEvidence,
    evaluate_failover,
)


def fleet(primary_health=Health.UNAVAILABLE, *, bad_candidate=None, stale_dr=False):
    nodes = []
    for index, layer in enumerate((
        Layer.PRIMARY, Layer.HOT_STANDBY, Layer.WARM_STANDBY,
        Layer.DISASTER_RECOVERY, Layer.LAST_RESORT,
    )):
        healthy = layer is not bad_candidate
        nodes.append(NodeEvidence(
            layer=layer,
            node_id=f"node-{index}",
            failure_domain=f"domain-{index}",
            health=(primary_health if layer is Layer.PRIMARY else (Health.HEALTHY if healthy else Health.UNKNOWN)),
            integrity_verified=(layer is Layer.PRIMARY or healthy),
            core_values_verified=(layer is Layer.PRIMARY or healthy),
            isolated_from_suspect=(layer is Layer.PRIMARY or healthy),
            backup_age_seconds=(100_000 if stale_dr and layer is Layer.DISASTER_RECOVERY else 60),
        ))
    return nodes


def test_no_takeover_when_primary_is_healthy():
    result = evaluate_failover(fleet(Health.HEALTHY))
    assert not result.approved_for_activation
    assert result.proposed_node_id is None


def test_candidate_requires_two_distinct_human_approvals_but_never_auto_activates():
    nodes = fleet()
    candidate = "node-1"
    pending = evaluate_failover(nodes)
    assert not pending.approved_for_activation
    assert pending.proposed_node_id == candidate
    approved = evaluate_failover(nodes, [
        Approval("operator-a", candidate),
        Approval("operator-b", candidate),
    ])
    assert not approved.approved_for_activation
    assert approved.proposed_node_id == candidate
    assert "separate human-controlled operational step" in approved.reasons[-1]


def test_same_person_cannot_supply_two_approvals():
    candidate = "node-1"
    result = evaluate_failover(fleet(), [
        Approval("operator-a", candidate),
        Approval("operator-a", candidate),
    ])
    assert "two distinct human approvals" in result.reasons[-1]


def test_unhealthy_or_unverified_standby_is_skipped():
    result = evaluate_failover(fleet(bad_candidate=Layer.HOT_STANDBY))
    assert result.proposed_node_id == "node-2"


def test_stale_disaster_recovery_copy_is_skipped():
    nodes = fleet(stale_dr=True)
    nodes[1] = NodeEvidence(Layer.HOT_STANDBY, "node-1", "domain-1", Health.UNKNOWN, False, False, False, 60)
    nodes[2] = NodeEvidence(Layer.WARM_STANDBY, "node-2", "domain-2", Health.UNKNOWN, False, False, False, 60)
    result = evaluate_failover(nodes)
    assert result.proposed_node_id == "node-4"
    assert "disaster_recovery rejected: recovery copy is too old" in result.reasons


def test_duplicate_failure_domain_blocks_all_failover():
    nodes = fleet()
    nodes[-1] = NodeEvidence(**{**nodes[-1].__dict__, "failure_domain": nodes[0].failure_domain})
    result = evaluate_failover(nodes)
    assert result.proposed_node_id is None
    assert "independent failure domains" in result.reasons[0]


def test_missing_layer_blocks_failover():
    result = evaluate_failover(fleet()[:-1])
    assert result.proposed_node_id is None
    assert "exactly five unique recovery layers" in result.reasons[0]


def test_approvals_for_different_candidate_do_not_count():
    result = evaluate_failover(fleet(), [
        Approval("operator-a", "node-2"),
        Approval("operator-b", "node-2"),
    ])
    assert result.proposed_node_id == "node-1"
    assert "two distinct human approvals" in result.reasons[-1]
