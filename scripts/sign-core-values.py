#!/usr/bin/env python3
"""Offline signer for the fixed AEGIS core-values bundle.

Keep the Ed25519 private key on an offline trusted workstation. This script
never writes or prints the private key; it prints the public key for pinning.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from datetime import datetime, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from aegis.core_values import CORE_VALUES, SCHEMA, canonical_payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-key", required=True, help="Offline Ed25519 PEM private-key path")
    parser.add_argument("--key-id", required=True, help="Stable identifier for the trusted public key")
    parser.add_argument("--version", required=True, type=int, help="Monotonically increasing policy version")
    parser.add_argument("--expires-at", required=True, help="Expiry timestamp in ISO-8601 with timezone, e.g. 2027-12-31T23:59:59+00:00")
    parser.add_argument("--output", required=True, help="Output signed bundle JSON path")
    args = parser.parse_args()
    if args.version < 1 or not args.key_id.strip():
        parser.error("version must be >= 1 and key-id must not be blank")
    try:
        expiry = datetime.fromisoformat(args.expires_at.replace("Z", "+00:00"))
        if expiry.tzinfo is None or expiry.utcoffset() is None or expiry <= datetime.now(timezone.utc):
            raise ValueError
    except ValueError:
        parser.error("expires-at must be a future ISO-8601 timestamp with timezone")

    key_path = Path(args.private_key)
    if key_path.is_symlink():
        parser.error("private-key path must not be a symlink")
    if os.name == "posix" and stat.S_IMODE(key_path.stat().st_mode) & 0o077:
        parser.error("private-key permissions must be owner-only (chmod 600)")
    private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        parser.error("private key must be Ed25519")

    payload = {
        "schema": SCHEMA,
        "version": args.version,
        "values": list(CORE_VALUES),
        "expires_at": expiry.isoformat(),
    }
    signature = private_key.sign(canonical_payload(payload))
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    envelope = {
        "payload": payload,
        "key_id": args.key_id,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    output = Path(args.output)
    if output.is_symlink():
        parser.error("output path must not be a symlink")
    output.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".core-values-bundle-", dir=str(output.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(envelope, stream, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, output)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
    print("Trusted public key (base64 raw Ed25519):")
    print(base64.b64encode(public_key).decode("ascii"))
    print(f"Signed core-values bundle written to: {output}")


if __name__ == "__main__":
    main()
