# Durable storage and connector identity — implementation plan

## Status

This change introduces a reviewed PostgreSQL schema foundation only. It is
**not wired into the running API**, no database has been provisioned, no
credentials have been issued, and no production data has been migrated.
The existing in-memory monitor remains the active implementation until the
application repository, migration runner, connector authentication, and
recovery tests are implemented and independently reviewed.

## Security model

- Every telemetry source receives its own random bearer credential and stable
  `source_id`; no shared fleet-wide connector key.
- Generate at least 256 bits of randomness. Show the raw token once, store only
  its SHA-256 digest in `aegis_connector_credentials.token_hash`, and never log it.
- Support independent disable/revocation, expiry, rotation overlap, and a
  least-privilege scope limited to telemetry ingestion and permitted alert reads.
- Bind the authenticated credential's `source_id` to the submitted event.
  Reject a body `source_id` that differs from the authenticated identity.
- Keep the existing operator/admin credential separate from connector tokens.
  Never accept connector credentials for administrative operations.
- Rate-limit by authenticated source identity using atomic shared database
  counters (or a separately reviewed distributed limiter), not process memory.
- Do not use a single fallback master token for all connectors.

## Data handling

The schema stores normalized event metadata only: opaque event and asset
references, sector, event type, timestamps, alert classification, and
operational audit metadata. It intentionally has no raw-log, free-text
telemetry, patient-record, credential-plaintext, or control-command columns.
Apply a documented retention schedule and purge policy before production use.
Backups must be encrypted, access-controlled, and restore-tested.

## Tables

- `aegis_connectors`: source identity and enablement.
- `aegis_connector_credentials`: individually revocable token digests.
- `aegis_monitor_events`: durable idempotency key `(source_id,event_id)`.
- `aegis_monitor_alerts`: durable human-review-only advisories.
- `aegis_rate_limit_windows`: shared per-source counters.
- `aegis_alert_outbox`: retryable alert-delivery work; no actuation.
- `aegis_audit_events`: metadata-only operational audit trail.
- `aegis_schema_migrations`: applied schema version.

## Required implementation sequence

1. Add a migration runner with checksum/version validation and a non-superuser
   application role. The migration owner must not be the runtime role.
2. Implement a PostgreSQL repository with transactionally atomic event insert,
   deduplication, correlation, alert insert, and outbox insert.
3. Implement constant-time-safe credential verification, source binding,
   independent revocation/expiry, rotation, and per-source scopes.
4. Add atomic cross-instance rate limiting and idempotent alert delivery leases.
5. Add tests for concurrent duplicate events, concurrent counters, credential
   revocation/expiry, cross-source spoofing, transaction rollback, restart
   recovery, and multi-worker consistency.
6. Add encrypted backup/restore drills, retention enforcement, monitoring,
   incident runbooks, and an independent security review.
7. Run measured load and failure testing in an isolated staging environment.
   Only then propose a controlled production migration with rollback plan.

## Database privileges

Do not run the API as the database owner or superuser. Create a dedicated
runtime role with only the required SELECT/INSERT/UPDATE privileges on the
specific tables. Restrict credential-table access to the authentication path.
Make audit rows append-only for the runtime role. Keep migrations in a
separate deployment identity. Do not expose the database externally to the
public internet when same-region private networking is available.

## Critical infrastructure boundary

AEGIS remains advisory and read-only. This schema does not authorize network
scanning, OT protocol connections, PLC/RTU/SCADA writes, isolation, shutdown,
failover, or any control-plane action. All alerts require accountable human
review and established facility procedures.

## Deployment and cost gate

No Render database was created as part of this change. A durable production
database requires a plan decision, budget approval, backup/retention settings,
and region confirmation. Render's free database tier is not an appropriate
assumption for durable production records. Do not set `AEGIS_DATABASE_URL`
or switch the API to persistent mode until the database is provisioned,
migrations and restore tests pass, and a reviewed cutover plan is approved.

## Acceptance criteria

- [ ] Migration applies cleanly to a fresh supported PostgreSQL instance.
- [ ] Runtime role cannot create/drop schema or read plaintext credentials.
- [ ] Two independent connectors authenticate with distinct credentials.
- [ ] Revoking one connector does not affect another.
- [ ] A connector cannot submit events as another source.
- [ ] Concurrent duplicate event submissions produce one durable event/alert.
- [ ] Events, alerts, and rate limits survive API restart and multiple instances.
- [ ] Backup restore and retention tests pass.
- [ ] Independent security and privacy review completed.
- [ ] No critical-infrastructure control path is introduced.
