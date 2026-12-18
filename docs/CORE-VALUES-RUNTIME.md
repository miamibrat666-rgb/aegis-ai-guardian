# Runtime Core-Values Integrity Gate

## What is implemented

The runtime now has an Ed25519 signed-policy verifier in `aegis/core_values.py`.

- The signed bundle must contain exactly the three approved values: Protect life; Prevent harm; Act responsibly.
- The verifier checks the bundle schema, exact values, key ID, Ed25519 signature, and operator-configured minimum version.
- Any missing, malformed, unsigned, modified, untrusted, or rollback bundle is rejected and creates a quarantine marker.
- When wired into the Guardian, a failed check returns `ISOLATED` instead of `ALLOW`.
- Recovery accepts only a signed bundle that passes the same checks, requires explicit operator approval, atomically replaces the active bundle, verifies it again, and only then clears the quarantine marker.
- The runtime contains public keys only. The signing private key must remain offline and outside the repository and application host.

## Configuration

The feature is opt-in until an operator provisions a key pair, signs the initial bundle, configures a protected quarantine location, and validates the deployment.

Set these environment variables on the host:

- `AEGIS_CORE_VALUES_ENFORCED=true`
- `AEGIS_CORE_VALUES_BUNDLE`: path to the active signed JSON bundle.
- `AEGIS_CORE_VALUES_TRUSTED_KEYS`: JSON object mapping key IDs to base64-encoded 32-byte Ed25519 public keys.
- `AEGIS_CORE_VALUES_MIN_VERSION`: operator-controlled integer rollback floor.
- `AEGIS_CORE_VALUES_REVOKED_KEY_IDS`: JSON array of revoked key IDs, for example `["old-root-key"]`.
- `AEGIS_CORE_VALUES_QUARANTINE_FILE`: path for the persistent quarantine marker; protect it from the application account where practical.
- `AEGIS_STATE_DIR`: existing AEGIS state directory (used as the default quarantine parent only).

If enforcement is enabled but configuration or the bundle is invalid, AEGIS fails closed. Do not enable it on a live service until the signed bundle, key, persistent paths, and rollback floor have been provisioned and tested.

## Offline key and bundle provisioning

Use an offline trusted workstation. Generate an Ed25519 key pair with OpenSSL (do not put the private key in Git, CI, Render environment variables, or the running service):

```sh
umask 077
openssl genpkey -algorithm ED25519 -out aegis-core-values-private.pem
chmod 600 aegis-core-values-private.pem
```

From a trusted offline checkout of the repository, sign the fixed core values and print the raw public key in the runtime-ready base64 format:

```sh
python scripts/sign-core-values.py --private-key aegis-core-values-private.pem --key-id aegis-root-2026 --version 1 --expires-at 2027-12-31T23:59:59+00:00 --output aegis/core-values.bundle.json
```

The command prints the public key as base64. Pin that value in the host environment as the value for `AEGIS_CORE_VALUES_TRUSTED_KEYS`, for example `{"aegis-root-2026":"<printed-public-key>"}`. Copy only the signed bundle and public key to the runtime host. Never copy, paste, or upload the private key to GitHub, ChatGPT, CI, Render, or the running service.

A signed bundle has this structure:

```json
{
  "payload": {
    "schema": "aegis.core-values.v1",
    "version": 1,
    "values": [
      "Protect life.",
      "Prevent harm.",
      "Act responsibly."
    ]
  },
  "key_id": "aegis-root-2026",
  "signature": "<base64 Ed25519 signature over canonical JSON payload>"
}
```

Canonical payload bytes are UTF-8 JSON with sorted keys, no insignificant whitespace, and non-ASCII characters preserved. The signature covers the entire payload object. The runtime rejects expired bundles and any key ID listed in `AEGIS_CORE_VALUES_REVOKED_KEY_IDS`; it also rejects versions below the operator-controlled floor. The runtime never signs bundles.

## Safe recovery

Call `CoreValuesIntegrity.recover(path, admin_approved=True)` only from a controlled operator recovery process after independent authorization. The boolean is only an in-process guard; it is not authentication or proof of two distinct approvers. The function refuses recovery without the explicit flag, rejects invalid signatures, expired/revoked keys, and versions below the configured floor, writes the verified recovery bundle atomically, verifies the installed file again, and clears quarantine only after successful verification.

This module does not expose a public recovery endpoint and does not autonomously release isolation. Production recovery should be wrapped in the project's two-person approval and backup/restore controls before any live deployment.

## Important limits

This is application-level policy-bundle integrity, not hardware root of trust or verified boot. A host administrator/root attacker, compromised deployment pipeline, compromised signing key, or attacker able to alter the host's environment variables and trust configuration can defeat this layer. A local quarantine file is not tamper-proof against host root; place it on protected persistent storage and add an external append-only audit/monotonic-state service for stronger assurance. The minimum version is intentionally operator-configured rather than silently advanced by the app.

The feature remains disabled unless explicitly enabled. This avoids unexpectedly taking the existing hosted prototype offline before its operator has provisioned the signing material. No Render settings, secrets, client machines, or production systems are changed by this code proposal.
