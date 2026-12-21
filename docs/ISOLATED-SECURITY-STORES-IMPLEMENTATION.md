# Isolated security-store implementation status

Date: 2026-12-19

## Implemented on this feature branch

- `aegis/credential_store.py`: SQLite-backed registry for high-entropy per-client bearer tokens, storing only SHA-256 token digests, enforcing explicit scopes and expiry, and supporting revocation. Issued tokens are returned once and must be delivered through an approved secret channel.
- `aegis/monitor_store.py`: SQLite-backed primitives for transactional event deduplication, source-scoped alert retrieval, atomic replay-nonce consumption, and shared fixed-window rate-limit counters.
- `tests/test_security_stores.py`: synthetic tests for scope enforcement, expiry, revocation after reopening, plaintext-token absence, source isolation, restart persistence, concurrent duplicate nonce attempts, nonce expiry, and rate-limit enforcement.

Both stores require a persistent file path, use SQLite WAL and FULL synchronous mode, and attempt restrictive database-file permissions. Storage exceptions fail closed by raising typed errors. No volatile fallback is provided.

## Deliberate limits

These are isolated building blocks, not production integrations:
- `aegis/api.py` still uses its existing shared `AEGIS_API_KEY` and in-process rate limiter.
- `aegis/monitor.py` still uses its existing in-memory event/alert engine.
- The new stores are not wired into API routes, federation, or production startup.
- SQLite is suitable only for a verified persistent single-instance deployment. It is not a shared multi-instance database.
- No Render disk/database, staging service, secret rotation, client cutover, or production configuration was changed.
- No cross-language interoperability, backup/restore drill, full-disk simulation, independent crypto review, or penetration test has been completed.

## Required next gates

1. Run the complete repository test suite on this exact branch head and fix all failures.
2. Add an integration adapter with fail-closed storage behavior and preserve the existing API contract until client inventory is complete.
3. Run synthetic multi-process and failure-injection tests on an isolated staging environment.
4. Verify persistent storage, permissions, backups, restoration, and recovery objectives.
5. Obtain independent security review and service-owner approval.
6. Only then plan any production migration, with explicit human approval, client compatibility, backups, and rollback.

## Safety

Monitoring remains advisory and read-only. No automatic containment, shutdown, account action, infrastructure command, or attacker attribution is implemented. No production change or paid resource was made.
