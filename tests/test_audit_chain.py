import copy

import pytest

from aegis.audit_chain import (
    GENESIS_HASH, AuditChainError, create_entry, verify_chain,
)


def make_chain():
    first = create_entry(
        sequence=1, occurred_at="2026-12-18T12:00:00+00:00",
        event_type="monitor_alert_created", outcome="recorded",
        actor_ref="connector-01", object_ref="alert-123", request_id="req-1",
    )
    second = create_entry(
        sequence=2, occurred_at="2026-12-18T12:01:00Z",
        event_type="operator_reviewed", outcome="approved",
        actor_ref="operator-01", object_ref="alert-123",
        previous_hash=first["entry_hash"],
    )
    return [first, second]


def test_valid_chain_verifies_and_links_predecessors():
    chain = make_chain()
    assert chain[0]["previous_hash"] == GENESIS_HASH
    assert chain[1]["previous_hash"] == chain[0]["entry_hash"]
    assert verify_chain(chain) == {
        "valid": True, "checked": 2, "failure_index": None, "reason": None,
    }


def test_tampered_metadata_is_detected():
    chain = make_chain()
    chain[0]["outcome"] = "altered"
    result = verify_chain(chain)
    assert result["valid"] is False
    assert result["failure_index"] == 0
    assert result["reason"] == "entry_hash_mismatch"


def test_removed_or_reordered_record_is_detected():
    chain = make_chain()
    result = verify_chain(chain[1:])
    assert result["valid"] is False
    assert result["reason"] == "sequence_mismatch"
    result = verify_chain(list(reversed(chain)))
    assert result["valid"] is False


def test_invalid_identifiers_and_naive_timestamps_are_rejected():
    with pytest.raises(AuditChainError):
        create_entry(sequence=1, occurred_at="2026-12-18T12:00:00",
                     event_type="test", outcome="ok")
    with pytest.raises(AuditChainError):
        create_entry(sequence=1, occurred_at="2026-12-18T12:00:00Z",
                     event_type="raw user data", outcome="ok")
    with pytest.raises(AuditChainError):
        create_entry(sequence=0, occurred_at="2026-12-18T12:00:00Z",
                     event_type="test", outcome="ok")


def test_input_is_not_mutated_and_bad_hash_is_rejected():
    chain = make_chain()
    original = copy.deepcopy(chain)
    chain[1]["entry_hash"] = "f" * 64
    result = verify_chain(chain)
    assert result["valid"] is False
    assert result["reason"] == "entry_hash_mismatch"
    assert original[0]["entry_hash"] == make_chain()[0]["entry_hash"]


def test_unexpected_fields_are_rejected():
    chain = make_chain()
    chain[0]["unhashed_extra"] = "must not be ignored"
    result = verify_chain(chain)
    assert result["valid"] is False
    assert result["reason"] == "unexpected_record_fields"
