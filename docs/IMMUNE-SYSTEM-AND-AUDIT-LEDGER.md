# Digital immune system and tamper-evident audit ledger

## Scope and status

This release adds deterministic hash-chain construction/verification helpers and
a PostgreSQL schema migration for an append-only audit ledger. **The API does not
yet write to this ledger.** No database has been provisioned, no migration has
been applied, and no Render configuration or production service has changed.
The existing self-check remains a limited operational check, not endpoint
protection or autonomous incident response.

## Audit record design

- Store only opaque actor/object/request references, controlled event types,
  outcomes, timestamps, sequence numbers, and SHA-256 hashes.
- Never store passwords, API keys, bearer tokens, raw prompts, message bodies,
  patient information, full raw logs, or arbitrary free text.
- Each entry hashes a canonical JSON representation and includes the previous
  entry hash. The first record links to a 64-character zero genesis hash.
- Sequence, predecessor, and digest checks detect accidental edits, deletion,
  insertion, and reordering when a trusted checkpoint is available.
- Database triggers reject ordinary UPDATE and DELETE operations. Runtime
  database roles must not own the table, schema, or trigger function.

## Important integrity limitation

A hash chain stored only in one database is **tamper-evident, not tamper-proof**.
A database owner or superuser could rewrite the full chain and recompute hashes.
Before production use, periodically export signed chain-head checkpoints to an
independent, access-controlled location and protect backups with separate
credentials. Restore drills must verify the chain against an independently
retained checkpoint. Do not claim non-repudiation or legal evidentiary integrity
without a separately designed key-management, signing, retention, and review
process.

## Digital immune-system workflow

1. Run authenticated, non-invasive self-checks for API configuration and local
   state-storage readiness.
2. Normalize authorized security telemetry to metadata-only events.
3. Correlate signals and label severity/confidence as advisory estimates.
4. Record accepted events, alert decisions, operator reviews, and approved
   changes in the audit ledger.
5. Notify accountable operators through separately configured channels.
6. Recommend a documented response; require a human to authorize consequential
   containment, restoration, or configuration changes.
7. Verify recovery and record the result.

A missing feed, unavailable database, or telemetry gap must be reported as
unknown/attention-required, never silently interpreted as healthy. No automated
network probing, retaliation, surveillance, OT commands, or self-modification
is introduced.

## Persistence and deployment requirements

The helper module is pure Python and the migration is schema-only. The hosted
service currently uses process-local monitor state and its configured
filesystem may be ephemeral. A database-backed repository must be implemented
and tested before describing these records as durable. That work requires:
transactional sequence allocation and append, one writer lock/serialization
strategy, permission separation, backup/restore, retention controls, alert
delivery outbox, multi-instance tests, and a reviewed migration/rollback plan.

Do not create paid infrastructure or configure a database URL without a
separately approved budget and deployment plan.

## Acceptance criteria before production

- [ ] Full regression suite and dependency audit pass in the ghost environment.
- [ ] PostgreSQL migration tested on a disposable isolated database.
- [ ] Concurrent appends cannot fork or duplicate sequence numbers.
- [ ] Tampering, deletion, insertion, and reordering are detected.
- [ ] Runtime role cannot update/delete ledger rows or disable triggers.
- [ ] Independent chain-head checkpoints and encrypted backups are tested.
- [ ] Restart, multi-worker, restore, and retention tests pass.
- [ ] Privacy, threat-model, and independent security reviews are complete.
- [ ] Human approval and rollback plan are documented.
