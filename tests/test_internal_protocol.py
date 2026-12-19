import copy

import pytest

from aegis.internal_protocol import (
    PROTOCOL_VERSION, ProtocolError, sign_message, verify_message,
)


KEY = b"k" * 32
NONCE = "0123456789abcdefghijklmn"


def _key_lookup(key_id):
    return KEY if key_id == "test-key-1" else None


def test_signed_message_round_trip():
    envelope = sign_message(
        {"decision": "review", "sequence": 3},
        key_id="test-key-1", secret=KEY, nonce=NONCE,
        message_type="guardian.decision", timestamp=1_800_000_000,
    )
    verified = verify_message(envelope, key_lookup=_key_lookup, now=1_800_000_001)
    assert verified["payload"]["decision"] == "review"
    assert verified["version"] == PROTOCOL_VERSION


def test_tampering_is_rejected():
    envelope = sign_message(
        {"decision": "review"}, key_id="test-key-1", secret=KEY,
        nonce=NONCE, message_type="guardian.decision", timestamp=1_800_000_000,
    )
    changed = copy.deepcopy(envelope)
    changed["payload"]["decision"] = "allow"
    with pytest.raises(ProtocolError):
        verify_message(changed, key_lookup=_key_lookup, now=1_800_000_001)


def test_unknown_fields_and_versions_are_rejected():
    envelope = sign_message(
        {"ok": True}, key_id="test-key-1", secret=KEY, nonce=NONCE,
        message_type="health.signal", timestamp=1_800_000_000,
    )
    extra = {**envelope, "execute": True}
    with pytest.raises(ProtocolError):
        verify_message(extra, key_lookup=_key_lookup, now=1_800_000_000)
    future = {**envelope, "version": 999}
    with pytest.raises(ProtocolError):
        verify_message(future, key_lookup=_key_lookup, now=1_800_000_000)


def test_wrong_key_and_expired_timestamp_are_rejected():
    envelope = sign_message(
        {"ok": True}, key_id="test-key-1", secret=KEY, nonce=NONCE,
        message_type="health.signal", timestamp=1_800_000_000,
    )
    with pytest.raises(ProtocolError):
        verify_message(envelope, key_lookup=lambda _: b"x" * 32, now=1_800_000_000)
    with pytest.raises(ProtocolError):
        verify_message(envelope, key_lookup=_key_lookup, now=1_800_001_000)


def test_weak_keys_and_malformed_envelopes_are_rejected():
    with pytest.raises(ProtocolError):
        sign_message({}, key_id="test-key-1", secret=b"short", nonce=NONCE,
                     message_type="health.signal", timestamp=1_800_000_000)
    with pytest.raises(ProtocolError):
        sign_message({}, key_id="test-key-1", secret=KEY, nonce="short",
                     message_type="health.signal", timestamp=1_800_000_000)
