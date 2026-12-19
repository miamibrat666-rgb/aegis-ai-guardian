import copy

import pytest

from aegis.internal_protocol import (
    MAX_ENVELOPE_BYTES,
    PROTOCOL_VERSION,
    ProtocolError,
    generate_nonce,
    sign_message,
    verify_message,
)


KEY = b"k" * 32
NONCE = "0123456789abcdefghijklmn"


def _key_lookup(key_id):
    return KEY if key_id == "test-key-1" else None


def _signed(payload=None):
    return sign_message(
        {"ok": True} if payload is None else payload,
        key_id="test-key-1", secret=KEY, nonce=NONCE,
        message_type="health.signal", timestamp=1_800_000_000,
    )


def test_signed_message_round_trip_and_generated_nonce():
    nonce = generate_nonce()
    assert len(nonce) >= 22
    assert nonce != generate_nonce()
    envelope = sign_message(
        {"decision": "review", "sequence": 3},
        key_id="test-key-1", secret=KEY, nonce=nonce,
        message_type="guardian.decision", timestamp=1_800_000_000,
    )
    verified = verify_message(envelope, key_lookup=_key_lookup, now=1_800_000_001)
    assert verified["payload"]["decision"] == "review"
    assert verified["version"] == PROTOCOL_VERSION


def test_tampering_and_wrong_key_are_rejected():
    envelope = _signed({"decision": "review"})
    changed = copy.deepcopy(envelope)
    changed["payload"]["decision"] = "allow"
    with pytest.raises(ProtocolError):
        verify_message(changed, key_lookup=_key_lookup, now=1_800_000_000)
    with pytest.raises(ProtocolError):
        verify_message(envelope, key_lookup=lambda _: b"x" * 32, now=1_800_000_000)


def test_unknown_fields_and_versions_are_rejected_including_boolean_version():
    envelope = _signed()
    with pytest.raises(ProtocolError):
        verify_message({**envelope, "execute": True}, key_lookup=_key_lookup, now=1_800_000_000)
    for version in (999, True, 1.0):
        with pytest.raises(ProtocolError):
            verify_message({**envelope, "version": version}, key_lookup=_key_lookup, now=1_800_000_000)


@pytest.mark.parametrize("timestamp", [True, False, 0, -1, 1.0, 2**60])
def test_invalid_timestamps_are_rejected(timestamp):
    with pytest.raises(ProtocolError):
        sign_message({}, key_id="test-key-1", secret=KEY, nonce=NONCE,
                     message_type="health.signal", timestamp=timestamp)


def test_invalid_clock_configuration_is_rejected():
    envelope = _signed()
    for skew in (-1, True, 1.5, 86_401):
        with pytest.raises(ProtocolError):
            verify_message(envelope, key_lookup=_key_lookup, now=1_800_000_000,
                           max_clock_skew=skew)


@pytest.mark.parametrize("payload", [
    {"float": 1.25},
    {"nan": float("nan")},
    {1: "non-string key"},
    {"large": 2**60},
    {"surrogate": "\ud800"},
])
def test_ambiguous_or_nonportable_json_values_are_rejected(payload):
    with pytest.raises(ProtocolError):
        sign_message(payload, key_id="test-key-1", secret=KEY, nonce=NONCE,
                     message_type="health.signal", timestamp=1_800_000_000)


def test_excessive_nesting_and_oversized_envelopes_are_rejected():
    deeply_nested = {}
    cursor = deeply_nested
    for _ in range(40):
        cursor["nested"] = {}
        cursor = cursor["nested"]
    with pytest.raises(ProtocolError):
        sign_message(deeply_nested, key_id="test-key-1", secret=KEY, nonce=NONCE,
                     message_type="health.signal", timestamp=1_800_000_000)
    with pytest.raises(ProtocolError):
        sign_message({"data": "x" * MAX_ENVELOPE_BYTES}, key_id="test-key-1",
                     secret=KEY, nonce=NONCE, message_type="health.signal",
                     timestamp=1_800_000_000)


def test_malformed_envelopes_and_missing_key_lookup_are_rejected():
    envelope = _signed()
    with pytest.raises(ProtocolError):
        verify_message({**envelope, "signature": "not-hex"}, key_lookup=_key_lookup,
                       now=1_800_000_000)
    with pytest.raises(ProtocolError):
        verify_message(envelope, key_lookup=None, now=1_800_000_000)
    with pytest.raises(ProtocolError):
        sign_message({}, key_id="test-key-1", secret=b"short", nonce=NONCE,
                     message_type="health.signal", timestamp=1_800_000_000)
    with pytest.raises(ProtocolError):
        sign_message({}, key_id="test-key-1", secret=KEY, nonce="short",
                     message_type="health.signal", timestamp=1_800_000_000)


def test_timestamp_window_is_enforced():
    envelope = _signed()
    with pytest.raises(ProtocolError):
        verify_message(envelope, key_lookup=_key_lookup, now=1_800_001_000)
