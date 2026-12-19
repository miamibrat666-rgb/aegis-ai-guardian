"""Canonical hash-chain helpers for metadata-only AEGIS audit records.

This module verifies records; it is not a storage backend or a substitute for
independent backups and externally anchored checkpoints.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import hmac
import json
import re
from typing import Any, Iterable, Mapping

GENESIS_HASH = "0" * 64
_HEX_256 = re.compile(r"^[0-9a-f]{64}$")
_TOKEN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


class AuditChainError(ValueError):
    """An audit-chain record is malformed or cannot be safely serialized."""


def _aware_timestamp(value: str) -> str:
    if not isinstance(value, str):
        raise AuditChainError("occurred_at must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AuditChainError("occurred_at must be an ISO-8601 string") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise AuditChainError("occurred_at must include a timezone")
    return parsed.isoformat()


def _optional_ref(value: str | None, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise AuditChainError(f"{field} must be a short opaque identifier")
    return value


def _canonical_bytes(payload: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(
            dict(payload), sort_keys=True, separators=(",", ":"),
            ensure_ascii=True, allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise AuditChainError("record is not canonically serializable") from exc


def entry_digest(payload: Mapping[str, Any]) -> str:
    """Return SHA-256 over the canonical, hash-excluded record payload."""
    return hashlib.sha256(_canonical_bytes(payload)).hexdigest()


def create_entry(
    *, sequence: int, occurred_at: str, event_type: str, outcome: str,
    actor_ref: str | None = None, object_ref: str | None = None,
    request_id: str | None = None, previous_hash: str = GENESIS_HASH,
) -> dict:
    """Create a metadata-only chain entry; callers must persist it transactionally."""
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise AuditChainError("sequence must be a positive integer")
    if not isinstance(event_type, str) or not _TOKEN.fullmatch(event_type):
        raise AuditChainError("event_type must be a short controlled identifier")
    if not isinstance(outcome, str) or not _TOKEN.fullmatch(outcome):
        raise AuditChainError("outcome must be a short controlled identifier")
    if not isinstance(previous_hash, str) or not _HEX_256.fullmatch(previous_hash):
        raise AuditChainError("previous_hash must be a lowercase SHA-256 digest")
    payload = {
        "sequence": sequence,
        "occurred_at": _aware_timestamp(occurred_at),
        "actor_ref": _optional_ref(actor_ref, "actor_ref"),
        "event_type": event_type,
        "object_ref": _optional_ref(object_ref, "object_ref"),
        "outcome": outcome,
        "request_id": _optional_ref(request_id, "request_id"),
        "previous_hash": previous_hash,
    }
    return {**payload, "entry_hash": entry_digest(payload)}


def verify_chain(entries: Iterable[Mapping[str, Any]]) -> dict:
    """Verify sequence, predecessor links, and entry hashes without mutating input."""
    expected_sequence = 1
    expected_previous = GENESIS_HASH
    checked = 0
    for index, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            return {"valid": False, "checked": checked, "failure_index": index,
                    "reason": "record_not_mapping"}
        expected_keys = {
            "sequence", "occurred_at", "actor_ref", "event_type", "object_ref",
            "outcome", "request_id", "previous_hash", "entry_hash",
        }
        if set(entry.keys()) != expected_keys:
            return {"valid": False, "checked": checked, "failure_index": index,
                    "reason": "unexpected_record_fields"}
        payload = {key: entry.get(key) for key in (
            "sequence", "occurred_at", "actor_ref", "event_type", "object_ref",
            "outcome", "request_id", "previous_hash",
        )}
        if payload["sequence"] != expected_sequence:
            return {"valid": False, "checked": checked, "failure_index": index,
                    "reason": "sequence_mismatch"}
        if payload["previous_hash"] != expected_previous:
            return {"valid": False, "checked": checked, "failure_index": index,
                    "reason": "predecessor_mismatch"}
        supplied_hash = entry.get("entry_hash")
        if not isinstance(supplied_hash, str) or not _HEX_256.fullmatch(supplied_hash):
            return {"valid": False, "checked": checked, "failure_index": index,
                    "reason": "invalid_entry_hash"}
        try:
            # Revalidate fields and canonical representation, not just the digest.
            rebuilt = create_entry(
                sequence=payload["sequence"], occurred_at=payload["occurred_at"],
                actor_ref=payload["actor_ref"], event_type=payload["event_type"],
                object_ref=payload["object_ref"], outcome=payload["outcome"],
                request_id=payload["request_id"], previous_hash=payload["previous_hash"],
            )
        except (AuditChainError, TypeError):
            return {"valid": False, "checked": checked, "failure_index": index,
                    "reason": "invalid_record"}
        if not hmac.compare_digest(rebuilt["entry_hash"], supplied_hash):
            return {"valid": False, "checked": checked, "failure_index": index,
                    "reason": "entry_hash_mismatch"}
        checked += 1
        expected_sequence += 1
        expected_previous = supplied_hash
    return {"valid": True, "checked": checked, "failure_index": None, "reason": None}
