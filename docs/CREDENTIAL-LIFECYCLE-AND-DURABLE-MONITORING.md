# AEGIS credential lifecycle and durable monitoring design

**Status: design proposal only. No runtime behavior, secrets, Render settings, or production data are changed by this document.**

## Goals
1. Replace long-lived shared credentials with independently revocable identities and narrowly scoped permissions.
2. Preserve security events and advisory alerts across restarts without allowing one source to read another source's data.
3. Fail closed when loss of security state could permit replay or bypass abuse controls.
4. Keep monitoring read-only and all consequential response actions human-authorized.

## 1. Credential lifecycle

### Current limitation
The API currently authenticates inspection requests with one `AEGIS_API_KEY`. Monitor ingestion additionally uses source-specific tokens. This does not provide a complete identity lifecycle, tenant roles, scoped token operations, or a demonstrated rotation/revocation workflow.

### Target model
- Give each integrating client a unique opaque client ID and independently generated high-entropy credential.
- Store only a one-way verifier or keyed digest where feasible; never store or log plaintext credentials.
- Keep secret values in the hosting provider's secret store. Never commit them or include them in diagnostics.
- Scope each credential to explicit operations (`inspect:submit`, `monitor:event:write`, `monitor:alerts:read`) and its own source/tenant.
- Record owner, creation date, expiry/rotation policy, last-used metadata, and revocation status for every credential.
- Support a short overlap during rotation: verify the replacement before revoking the old credential.
- Make revocation effective across all instances; do not rely on process-local authorization caches.
- Rate-limit failed authentication by credential identity without logging the credential.
- Use a mature identity provider with phishing-resistant MFA for human operators. Service credentials are not human identity or MFA.
- Require accountable human approval for administrative credential issuance and revocation.

### Rotation and incident procedure
1. Identify the affected credential by non-secret ID only.
2. Create a replacement with equal or narrower permissions.
3. Deliver it through an approved secret-management channel.
4. Verify use by the intended client.
5. Revoke the old credential centrally.
6. Confirm revocation across all running instances and record the result.
7. If compromise is suspected, follow the human-led incident procedure; preserve evidence and do not retaliate or erase it.

Do not expose credential values in API responses, logs, pull requests, issue comments, or test output. Do not rotate production secrets until the service owner approves a maintenance window and client impact is assessed.

## 2. Durable monitoring and replay state

### Current limitation
The current monitor stores events, deduplication IDs, and alerts in bounded in-memory collections. They are lost on restart and are not shared across workers or instances. The current API rate limiter is also process-local. These are not durable or distributed controls.

### Storage choices
- Local development and isolated tests: SQLite in a temporary test directory.
- Single production instance: SQLite only if a persistent disk is explicitly provisioned, mounted, permission-checked, backed up, and restore-tested. The current service configuration must first be verified.
- Multiple instances or workers: managed PostgreSQL or another supported transactional shared datastore. Do not use per-instance SQLite files as a shared replay ledger or global rate limiter.

No database, persistent disk, paid resource, or production configuration is provisioned by this design.

### Required records
- Normalized metadata events (no raw logs, secrets, patient data, or unnecessary personal data).
- Advisory alerts and their source/tenant scope.
- Idempotency/replay keys with expiry.
- Credential IDs, scopes, status, and lifecycle audit events (never credential values).
- Distributed rate-limit counters/buckets.
- Storage health, backup, restore, and migration audit events.

Apply versioned schemas and migrations, explicit retention, bounded quotas, access controls, indexes, and documented deletion behavior. Store timestamps in UTC and validate every record before persistence.

### Transaction and failure rules
- Authenticate the source and authorize the operation before accepting an event.
- Persist the event, deduplication key, and resulting alert atomically where possible.
- Enforce uniqueness for source/event IDs and protocol key-ID/nonce pairs using database constraints.
- Use transactions and uniqueness constraints, not read-then-write checks in application memory.
- Treat storage outage, full disk, failed migration, or uncertain commit as a security-relevant failure. Never silently fall back to volatile state and claim durability.
- For authenticated message replay protection: verify signature, authorize sender, atomically consume nonce, then process. Fail closed if the nonce ledger is unavailable.
- Persistence must never trigger shutdown, isolation, account revocation, or physical control actions automatically.

### Integrity, backup, and recovery
- Restrict database file and directory permissions; use encrypted storage and provider-supported secret management where available.
- For SQLite, validate persistent mount identity and permissions at startup; use an appropriate synchronous durability setting; monitor WAL growth and checkpoint health.
- For PostgreSQL, use TLS, least-privilege roles, managed backups, and tested point-in-time recovery where available.
- Export protected logs to an independently administered off-host destination when available. Hash chaining can make tampering detectable but does not make records immutable if an attacker controls both data and keys.
- Define retention, backup frequency, recovery-point and recovery-time objectives with the service owner.
- Restore drills must run in isolation and verify record counts, integrity, and access isolation.

## 3. Distributed abuse controls
Replace the process-local limiter only after a shared backend and outage policy are tested. Define limits by authenticated client/source identity and endpoint class. Bound key cardinality and storage growth. Provider edge controls are an additional layer, not a substitute for application authorization.

During datastore failure, sensitive operations must fail closed rather than bypass limits or replay checks. Health endpoints may remain available without revealing configuration or secret state.

## 4. Staged implementation and acceptance tests

### Stage A — inventory and compatibility (no production mutation)
- Inventory current clients and required API operations.
- Identify credential owners and existing rotation/revocation procedures without retrieving or displaying secret values.
- Verify actual Render instance count, persistent storage, environment-variable names, and deployment behavior.
- Establish staging and synthetic client fixtures.
**Gate:** client owners and compatibility requirements are documented; no unknown production consumer is silently broken.

### Stage B — credential service in isolation
- Implement client identity, scoped authorization, verifier storage, expiry, rotation, and revocation in a separate feature branch.
- Test wrong, expired, revoked, under-scoped, and cross-tenant credentials.
- Test overlapping rotation, immediate revocation, concurrent requests, multi-instance revocation visibility, and secret-free logs.
**Gate:** tests pass and an independent reviewer examines the authentication design.

### Stage C — durable monitor repository in isolation
- Introduce a storage interface and transactional implementation with versioned migrations.
- Test restart persistence, duplicate-event races, source isolation, retention, full-disk behavior, corrupted database, unavailable database, and failed migrations.
- Test atomic nonce consumption and distributed rate limits with concurrent synthetic clients.
- Test backups and restore from a clean environment.
**Gate:** no silent volatile fallback; fail-closed behavior and recovery are demonstrated.

### Stage D — staging compatibility
- Migrate synthetic clients first.
- Verify existing clients and monitor-source access behavior.
- Run synthetic concurrency and failure tests across multiple workers/instances.
- Review privacy, retention, operating costs, and rollback.
**Gate:** service owner approves staged rollout and rollback plan.

### Stage E — production change (separate approval)
Production configuration changes, secret rotation, database provisioning, migrations, client cutover, and deployment each require explicit human authorization and a maintenance plan. Confirm backups and rollback before any change. Verify health and access isolation afterward.

## 5. Release blockers
Do not claim these controls are active or production-ready until credential ownership/scope/rotation/revocation/recovery, cross-tenant isolation, durable storage, restart and concurrency behavior, backup restoration, staging compatibility, independent review, and accountable human approval are evidenced.

## 6. Safety and governance
- Protect life; prevent harm; act responsibly.
- No unauthorized access, hacking back, covert surveillance, attacker tracking, or evidence erasure.
- No autonomous accusations, legal referrals, or consequential remediation.
- Critical-infrastructure telemetry remains read-only; no commands to OT/SCADA, relays, medical devices, vehicles, or industrial equipment.
- No self-approval, autonomous merge/deploy, or unapproved paid resources.

## Review record
- Prepared: 2026-12-19.
- Related threat review: `docs/AI-ENABLED-THREAT-REVIEW-2026-12.md` (PR #40).
- Current code inspected: `aegis/api.py`, `aegis/monitor.py`.
- Change type: design and acceptance criteria only.
- Not performed: production inspection, credential access/rotation, database or disk provisioning, active scanning, penetration testing, or deployment.