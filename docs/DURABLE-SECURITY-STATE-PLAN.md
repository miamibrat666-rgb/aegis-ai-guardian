# Durable security state — architecture and rollout plan

Status: design-only proposal. No database, persistent disk, secret, migration, backup, or production configuration is created or changed by this document.

## 1. Problem statement

The current API keeps security-critical state in process memory:
- monitor events, alert history, and duplicate-event identifiers;
- federation replay-protection nonces and received advisories;
- API rate-limit windows.

The Guardian's local state directory defaults to `/tmp/aegis-state`. A process restart can erase this data, and separate service instances do not share it. In particular, a lost federation nonce ledger can permit a previously accepted signed request to be replayed after restart while its timestamp remains inside the accepted clock-skew window.

## 2. Storage choices

### Local development and isolated tests
- Use temporary SQLite databases created under the test's temporary directory.
- Enable foreign keys, WAL where supported, bounded busy timeout, and explicit transactions.
- Tests must prove restart persistence and concurrent uniqueness behavior.
- Never use a developer's real state file in tests.

### Single-instance deployment with explicitly provisioned persistent storage
- SQLite may be considered only when the hosting provider guarantees a durable mounted disk, the service is constrained to one writer/instance, and backup/restore is verified.
- A local filesystem path on an ephemeral container is not durable storage.
- Do not configure this mode on the current free Render service without confirming an approved persistent disk and its cost.

### Multi-instance or horizontally scaled deployment
- Use a managed transactional PostgreSQL database with TLS, least-privilege credentials, network restrictions, automated backups, and tested restore.
- Use database uniqueness constraints and transactions for replay protection and idempotency.
- All instances must share the same authoritative store.
- Do not claim multi-instance correctness while any security state remains process-local.

No database vendor or paid plan is selected in this proposal. Cost and availability must be checked and approved before provisioning.

## 3. Required logical records

### Federation replay ledger
- Primary/unique key: (node_id, nonce).
- Store accepted_at and expires_at; never store the shared secret.
- Insert nonce in the same transaction as the accepted advisory.
- A unique constraint must reject concurrent duplicate submissions.
- Retain entries beyond the maximum accepted timestamp skew plus operational margin.
- Expired-record cleanup must not race with verification.

### Monitoring events and alerts
- Unique event key: (source_id, event_id).
- Store only normalized metadata and opaque references already allowed by the event schema.
- Alert rows retain source_id as an authorization scope.
- Query authorization must filter by authenticated source at the database query boundary, not after returning a global result set.
- Keep monitoring read-only; no commands, automatic isolation, failover, or control actions.

### Federation advisories
- Persist as unverified signals with source node, issue/expiry timestamps, and minimal submitted metadata.
- Retrieval must exclude expired advisories and preserve unverified status until independently validated.
- Advisory text must never be interpreted as a command or policy update.

### Rate-limit state
- Use an atomic shared fixed-window or token-bucket implementation keyed by credential/identity digest and route.
- Define bounded key cardinality and expiry.
- Fail closed or apply a documented conservative fallback when the store is unavailable; do not silently revert to per-process limits while advertising global enforcement.

### Audit events
- Record security-relevant metadata: event type, timestamp, actor/source identifier, decision, correlation ID, and integrity metadata.
- Never store bearer tokens, HMAC secrets, raw prompts, full request bodies, personal data, or unnecessary infrastructure details.
- A hash chain can detect some tampering but is not tamper-proof if an attacker controls both the database and signing key. Anchor checkpoints outside the database or use a separately controlled append-only destination before making stronger claims.

## 4. Security and operational requirements

- Use versioned, reviewed schema migrations; migration execution is a release operation, never an automatic application startup side effect.
- Database roles must be least-privilege and separate runtime access from migration administration.
- Encrypt transport; rely on provider-managed encryption at rest only after verifying the provider's controls and contract.
- Store credentials only in the secret manager/environment, never in source, logs, migration files, or client bundles.
- Define retention and deletion periods for each record type.
- Monitor connection exhaustion, storage capacity, backup age, restore success, and migration status without exposing sensitive details.
- Backups must be encrypted and access-controlled. A backup is not considered verified until a restore drill succeeds.
- Test database outage, partial commit, concurrent duplicate nonce, clock skew, process restart, and multi-instance race scenarios.
- Use synthetic data only in development and security tests.

## 5. Safe migration sequence

1. Approve an explicit zero/low-cost or funded hosting plan and identify the accountable database owner.
2. Add a storage interface with explicit transaction boundaries and an in-memory test implementation.
3. Implement SQLite/PostgreSQL adapters with identical behavioral tests; do not select a production backend implicitly.
4. Run isolated tests for crash/restart, duplicate replay, idempotency, concurrent writes, retention, and restore.
5. Deploy to a separate staging environment with synthetic data only.
6. Back up current state where feasible; document that current in-memory state may not be exportable and must not be represented as durable.
7. Run schema migration as an approved operator action; verify schema and backup restore.
8. Enable durable storage using an explicit feature flag and health check. If required state storage is unavailable, disable affected stateful endpoints rather than silently falling back to volatile memory.
9. Observe staging and complete independent security review.
10. Require two-person approval and explicit release approval before production rollout; retain rollback and restore instructions.

## 6. Acceptance criteria

- A nonce accepted before process restart remains rejected after restart and across instances.
- Two concurrent submissions of the same nonce produce exactly one accepted result.
- Event idempotency survives restart and is scoped by source.
- Source A cannot retrieve source B alerts, including through database query paths.
- Rate limits are shared across instances and bounded in storage.
- Advisory records remain explicitly unverified until a separate validation process changes their status.
- No raw prompts, credentials, or unnecessary personal data appear in persistence or audit records.
- Database unavailability never causes a silent downgrade to claiming durable/global protection.
- Backup restore drill, migration rollback, and data-retention tests pass.
- Human approval, independent review, and explicit production authorization are recorded.

## 7. Out of scope

This design does not authorize or implement active scanning of production networks, OT/SCADA interaction, automatic response, self-modification, self-approval, or autonomous deployment. It does not make AEGIS certified or production-ready.
