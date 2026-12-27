# AEGIS authenticated internal protocol

Status: experimental reference implementation in a draft PR. It is not enabled in production and does not replace the current federation wire format.

## Design goal

Provide a versioned message envelope with integrity and shared-key authenticity. The format is documented and reviewable; security relies on cryptographic keys, not on hiding a private language.

## Version 1 envelope

Fields are exactly: `version`, `key_id`, `message_type`, `timestamp`, `nonce`, `payload`, and `signature`. The signature is HMAC-SHA-256 over a domain-separated canonical representation of the preceding fields.

The reference implementation deliberately accepts a restricted JSON subset:
- Object keys must be strings.
- Values may be objects, arrays, strings, booleans, null, and safe integers only.
- Floating-point values are rejected; represent quantities as integer base units or strings.
- Integers are limited to the interoperable safe range (-(2^53-1) through 2^53-1).
- Nesting is limited to 32 levels, and the complete serialized envelope is limited to 64 KiB.
- Unknown envelope fields and unsupported versions are rejected. Version is checked as an integer, not merely by equality.

The Python canonical representation sorts keys, uses compact separators, emits UTF-8, and does not normalize Unicode. This is a constrained Python reference encoding, **not yet a cross-language canonicalization standard**. Do not implement an independent parser in another language and assume byte-for-byte compatibility. Before cross-language use, adopt a maintained RFC 8785 JSON Canonicalization Scheme implementation in each supported language and pass shared published test vectors, or define and independently review an equivalent standard.

## Security properties and limits

- HMAC provides integrity and shared-key authenticity when keys remain secret.
- HMAC is not encryption and does not provide non-repudiation.
- This envelope does not prevent replay. The receiving boundary must atomically consume (key_id, nonce) in durable shared storage and reject duplicates. The helper only validates the nonce shape.
- A valid signature is not authorization. Enforce sender identity, allowed message types, payload schemas, tenant/node scope, and least privilege at each receiver.
- Use TLS in transit. If payload confidentiality beyond transport TLS is required, use a maintained authenticated-encryption implementation; never invent a cipher.
- The protocol cannot protect a compromised endpoint, stolen key, malicious authorized operator, or compromised build/deployment pipeline. It cannot make AEGIS unbreakable or impossible to reverse engineer.


## Experimental durable replay ledger

The feature branch also contains `aegis/replay_store.py`, an isolated SQLite replay ledger:
- Uses a database uniqueness constraint on `(key_id, nonce)` and `BEGIN IMMEDIATE` to serialize duplicate consumption.
- Rejects in-memory SQLite paths and requires retention longer than the protocol's maximum accepted clock skew.
- Includes restart-persistence and concurrent-duplicate tests.
- Must be called **only after** message signature, timestamp, sender identity, and authorization checks succeed. A successful `verify_message` call alone does not consume the nonce.
- Storage errors raise an error; callers must fail closed and must not process the message.

This implementation is appropriate only for a single service instance with a verified persistent local disk. It is not a shared multi-instance database, and SQLite on an ephemeral container filesystem is not durable. For multiple instances, use a transactional shared database with a unique constraint and atomic insert, then run equivalent restart, failover, and concurrency tests. The ledger is not wired into production routes and does not make the current deployment replay-safe.

## Key management requirements before production use

- Generate independent random keys per service, tenant, or node.
- Store keys in an approved secret manager; never embed them in source, client code, logs, or payloads.
- Implement active/retiring/revoked key states, bounded rotation overlap, immediate revocation, and audit trails before production integration.
- Never reuse keys across unrelated services. Prefer reviewed asymmetric signatures such as Ed25519 for federation where verifiers must not gain signing authority.
- Keep key lookup local and fail closed for unknown or revoked key IDs.

## Required tests and independent review

- Parser/canonicalization edge cases, malformed Unicode, nested and oversized inputs, numeric boundary cases, and cross-language test vectors.
- Tampering, signature encoding, unknown key, timestamp-window, downgrade, and key-rotation/revocation tests.
- Durable replay-ledger uniqueness and concurrent duplicate-consumption tests against the actual shared database.
- Independent cryptographic review of the implementation, key lifecycle, and operational threat model.
- Full CI and explicit human approval. Automated test success is not an independent security review.

## Safety invariants

This is not a hidden command language. It must not obscure actions from authorized reviewers, bypass AEGIS core values, or permit self-modification or self-approval. Signed messages must never independently authorize policy changes, secret disclosure, remote commands, or control of OT/SCADA, medical devices, vehicles, relays, or physical systems. Critical infrastructure integrations remain read-only by default.

## Rollout

The module remains isolated and is not wired into production routes. Do not merge for production use or deploy until independent review, interoperability strategy and tests, durable atomic replay storage, key rotation/revocation design, full CI, and explicit human approval are complete.
