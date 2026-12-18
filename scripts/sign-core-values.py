#!/usr/bin/env python3
"""Offline signer for the fixed AEGIS core-values bundle.

Keep the Ed25519 private key on an offline trusted workstation. This script
never writes or prints the private key; it prints the public key for pinning.
"""
import argparse
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis.core_values import CORE_VALUES, SCHEMA, canonical_payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--private-key", required=True, help="Offline Ed25519 PEM private-key path")
    parser.add_argument("--key-id", required=True, help="Stable identifier for the trusted public key")
    parser.add_argument("--version", required=True, type=int, help="Monotonically increasing policy version")
    parser.add_argument("--output", required=True, help="Output signed bundle JSON path")
    args = parser.parse_args()
    if args.version < 1 or not args.key_id.strip():
        parser.error("version must be >= 1 and key-id must not be blank")

    key_path = Path(args.private_key)
    if key_path.is_symlink():
        parser.error("private-key path must not be a symlink")
    private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        parser.error("private key must be Ed25519")

    payload = {
        "schema": SCHEMA,
        "version": args.version,
        "values": list(CORE_VALUES),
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
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(envelope, sort_keys=True, indent=2) + "\\n", encoding="utf-8")
    try:
        output.chmod(0o644)
    except OSError:
        pass
    print("Trusted public key (base64 raw Ed25519):")
    print(base64.b64encode(public_key).decode("ascii"))
    print(f"Signed core-values bundle written to: {output}")


if __name__ == "__main__":
    main()
