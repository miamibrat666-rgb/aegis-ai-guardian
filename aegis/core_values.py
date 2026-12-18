"""Signed core-values verification and fail-closed quarantine.

The runtime contains only public verification keys. Private signing keys stay
offline and are never accepted by this module.
"""
from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CORE_VALUES = (
    "Protect life.",
    "Prevent harm.",
    "Act responsibly.",
)
SCHEMA = "aegis.core-values.v1"


@dataclass(frozen=True)
class IntegrityResult:
    ok: bool
    reason: str
    version: int | None = None


def canonical_payload(payload: dict) -> bytes:
    """Canonical serialization used by the offline signer and runtime verifier."""
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _decode_public_key(value: str) -> bytes:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("trusted public key is not valid base64") from exc
    if len(decoded) != 32:
        raise ValueError("Ed25519 public keys must be exactly 32 bytes")
    return decoded


class CoreValuesIntegrity:
    """Verify a signed policy bundle; quarantine on any integrity uncertainty.

    trusted_public_keys maps key IDs to base64-encoded raw Ed25519 public keys.
    minimum_version must come from operator-controlled configuration outside
    the writable application directory to provide a rollback floor.
    """

    def __init__(
        self,
        active_bundle: str | Path,
        trusted_public_keys: Mapping[str, str],
        minimum_version: int,
        quarantine_file: str | Path,
        revoked_key_ids: set[str] | None = None,
    ):
        self.active_bundle = Path(active_bundle)
        self.trusted_public_keys = dict(trusted_public_keys)
        self.minimum_version = minimum_version
        self.quarantine_file = Path(quarantine_file)
        self.revoked_key_ids = set(revoked_key_ids or ())

    @classmethod
    def from_environment(cls) -> "CoreValuesIntegrity | None":
        if os.getenv("AEGIS_CORE_VALUES_ENFORCED", "").strip().lower() not in {
            "1", "true", "yes"
        }:
            return None
        state_dir = Path(os.getenv("AEGIS_STATE_DIR", "/tmp/aegis-state"))
        raw_keys = os.getenv("AEGIS_CORE_VALUES_TRUSTED_KEYS", "")
        try:
            keys = json.loads(raw_keys)
            if not isinstance(keys, dict) or not all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in keys.items()
            ):
                keys = {}
        except (TypeError, json.JSONDecodeError):
            keys = {}
        raw_revoked = os.getenv("AEGIS_CORE_VALUES_REVOKED_KEY_IDS", "[]")
        try:
            revoked = json.loads(raw_revoked)
            if not isinstance(revoked, list) or not all(isinstance(item, str) for item in revoked):
                revoked = []
        except (TypeError, json.JSONDecodeError):
            revoked = []
        try:
            minimum_version = int(os.getenv("AEGIS_CORE_VALUES_MIN_VERSION", "1"))
            if minimum_version < 1:
                raise ValueError
        except ValueError:
            minimum_version = -1  # invalid configuration fails closed in verify()
        return cls(
            active_bundle=os.getenv(
                "AEGIS_CORE_VALUES_BUNDLE", "aegis/core-values.bundle.json"
            ),
            trusted_public_keys=keys,
            minimum_version=minimum_version,
            quarantine_file=os.getenv(
                "AEGIS_CORE_VALUES_QUARANTINE_FILE",
                str(state_dir / "core-values.quarantine.json"),
            ),
            revoked_key_ids=set(revoked),
        )

    def verify_bundle_bytes(self, raw: bytes) -> IntegrityResult:
        """Verify the exact bytes that will be installed; cap input size."""
        try:
            if len(raw) > 65_536:
                return IntegrityResult(False, "bundle_too_large")
            envelope = json.loads(raw.decode("utf-8"))
            if not isinstance(envelope, dict) or set(envelope) != {
                "payload", "key_id", "signature"
            }:
                return IntegrityResult(False, "invalid_bundle_envelope")
            payload = envelope["payload"]
            if not isinstance(payload, dict) or set(payload) != {
                "schema", "version", "values", "expires_at"
            }:
                return IntegrityResult(False, "invalid_bundle_payload")
            if payload["schema"] != SCHEMA:
                return IntegrityResult(False, "unsupported_bundle_schema")
            version = payload["version"]
            if type(version) is not int or version < 1:
                return IntegrityResult(False, "invalid_bundle_version")
            if self.minimum_version < 1:
                return IntegrityResult(False, "invalid_minimum_version_configuration")
            if version < self.minimum_version:
                return IntegrityResult(False, "bundle_rollback_rejected", version)
            if payload["values"] != list(CORE_VALUES):
                return IntegrityResult(False, "core_values_mismatch", version)
            key_id = envelope["key_id"]
            signature_text = envelope["signature"]
            if not isinstance(key_id, str) or not isinstance(signature_text, str):
                return IntegrityResult(False, "invalid_signature_metadata", version)
            if key_id in self.revoked_key_ids:
                return IntegrityResult(False, "signing_key_revoked", version)
            encoded_key = self.trusted_public_keys.get(key_id)
            if not encoded_key:
                return IntegrityResult(False, "untrusted_signing_key", version)
            public_key = Ed25519PublicKey.from_public_bytes(
                _decode_public_key(encoded_key)
            )
            try:
                signature = base64.b64decode(signature_text, validate=True)
            except (ValueError, binascii.Error):
                return IntegrityResult(False, "invalid_signature_encoding", version)
            public_key.verify(signature, canonical_payload(payload))
            expires_at = payload["expires_at"]
            if not isinstance(expires_at, str):
                return IntegrityResult(False, "invalid_bundle_expiry", version)
            expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            if expiry.tzinfo is None or expiry.utcoffset() is None:
                return IntegrityResult(False, "invalid_bundle_expiry", version)
            if expiry <= datetime.now(timezone.utc):
                return IntegrityResult(False, "bundle_expired", version)
            return IntegrityResult(True, "verified", version)
        except FileNotFoundError:
            return IntegrityResult(False, "bundle_missing")
        except InvalidSignature:
            return IntegrityResult(False, "signature_verification_failed")
        except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError):
            return IntegrityResult(False, "bundle_unreadable_or_invalid")

    def verify_bundle(self, bundle_path: str | Path) -> IntegrityResult:
        try:
            path = Path(bundle_path)
            if path.is_symlink():
                return IntegrityResult(False, "bundle_path_must_not_be_a_symlink")
            return self.verify_bundle_bytes(path.read_bytes())
        except FileNotFoundError:
            return IntegrityResult(False, "bundle_missing")
        except OSError:
            return IntegrityResult(False, "bundle_unreadable_or_invalid")

    def _quarantine(self, reason: str) -> None:
        self.quarantine_file.parent.mkdir(parents=True, exist_ok=True)
        record = json.dumps(
            {"isolated": True, "reason": reason}, sort_keys=True
        ).encode("utf-8")
        fd, temporary = tempfile.mkstemp(
            prefix=".core-values-quarantine-", dir=str(self.quarantine_file.parent)
        )
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(record)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.quarantine_file)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass

    def check(self) -> IntegrityResult:
        try:
            self.quarantine_file.lstat()
        except FileNotFoundError:
            pass
        except OSError:
            return IntegrityResult(False, "quarantine_state_unreadable")
        else:
            return IntegrityResult(False, "quarantine_requires_operator_recovery")
        result = self.verify_bundle(self.active_bundle)
        if not result.ok:
            self._quarantine(result.reason)
        return result

    def recover(
        self, recovery_bundle: str | Path, *, admin_approved: bool = False
    ) -> IntegrityResult:
        """Install a verified recovery bundle; never auto-release quarantine."""
        if not admin_approved:
            raise PermissionError("Explicit authorized operator approval is required")
        recovery = Path(recovery_bundle)
        try:
            if recovery.is_symlink():
                result = IntegrityResult(False, "bundle_path_must_not_be_a_symlink")
                self._quarantine(result.reason)
                return result
            recovery_bytes = recovery.read_bytes()
        except OSError:
            result = IntegrityResult(False, "bundle_unreadable_or_invalid")
            self._quarantine(result.reason)
            return result
        result = self.verify_bundle_bytes(recovery_bytes)
        if not result.ok:
            self._quarantine(result.reason)
            return result
        self.active_bundle.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(
            prefix=".core-values-recovery-", dir=str(self.active_bundle.parent)
        )
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(recovery_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.active_bundle)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
        installed = self.verify_bundle(self.active_bundle)
        if not installed.ok:
            self._quarantine(installed.reason)
            return installed
        try:
            self.quarantine_file.unlink()
        except FileNotFoundError:
            pass
        return installed
