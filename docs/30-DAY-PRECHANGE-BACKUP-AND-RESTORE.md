# 30-Day Pre-Change Backup and Restore Control

**Status: proposed policy — not yet implemented or enforced on client systems.**

## Mandatory pre-change backup

Before any approved AEGIS-managed change is applied to a client's production system, mainframe, database, or business-critical environment, the responsible client-authorized operator must create or verify a recoverable pre-change backup or snapshot.

No backup, no change. If backup completion, integrity, scope, or recoverability cannot be verified, the release must stop.

## Minimum retention

- Retain the pre-change recovery point for **at least 30 calendar days after the production change**.
- Do not delete or overwrite the recovery point before the retention period expires.
- Extend retention when required by the client's contract, law, records policy, incident response, or legal hold.
- Apply the client's approved deletion and privacy rules after the retention period; 30 days is a minimum, not permission for indefinite retention.

## Backup contents and scope

The change record must identify which of the following are relevant and backed up, or explicitly explain why they are not:

- Application binaries, source release reference, dependency lockfiles, and deployment artifact digest.
- Production configuration and infrastructure-as-code state, with secrets handled in an approved secret-management system rather than copied into ordinary backup files.
- Database schemas and required data snapshots, with consistency checks and transaction recovery information where applicable.
- Affected files, object stores, queues, and other persistent application data.
- Identity, access-control, security-rule, and integration configuration needed to restore the prior approved state.
- Version identifiers, timestamps, backup location/reference, encryption and access-control status, and recovery instructions.

Do not copy unnecessary personal data, credentials, API keys, tokens, or secrets into general-purpose backup archives. Encrypt backups in transit and at rest, restrict access to named authorized personnel, and log backup access and restore activity.

## Verification before release

Before deployment, record:

1. Backup or snapshot identifier and creation time.
2. Confirmation that the backup completed successfully.
3. Integrity verification (for example, provider verification or cryptographic checksums).
4. Confirmation that the backup covers the components affected by the change.
5. The recovery owner, restore procedure, expected recovery time, and dependencies.
6. Evidence of a successful restore test in an isolated environment, where technically and operationally feasible.

A backup that has never been tested may not be restorable. For high-impact changes, a restore rehearsal in isolated staging is required before production approval.

## Restore and rollback

If post-change validation fails or the change causes unexpected harm:

- Stop further rollout and alert the client's designated operator.
- Follow the client's approved incident and rollback procedure.
- Restore the last known-good pre-change state using the recorded recovery point, with client authorization and qualified operators.
- Validate data consistency, service health, security controls, and dependent systems before returning to service.
- Preserve incident and restore evidence; record who authorized and performed each action.

AEGIS must not autonomously restore, overwrite, or roll back a client's production system unless a separately authorized, tested, client-controlled procedure explicitly permits that action. For critical infrastructure and safety systems, the asset owner's safety and operational procedures take precedence.

## Connection to two-person approval

The independent approver must verify the backup evidence and restore plan in addition to reviewing the exact change. The approval is invalidated if the approved artifact, scope, backup, or recovery plan changes. The proposer cannot approve their own work.

## Enforcement prerequisites

This policy document alone does not create backups or enforce retention. Before claiming it is active:

- Configure the client's backup platform and retention lock/lifecycle to preserve the required recovery point for at least 30 days.
- Confirm encryption, access controls, audit logging, storage capacity, and backup failure alerts.
- Test restoration from the actual backup platform in a separate non-production environment.
- Confirm database consistency and application-level recovery, not just file existence.
- Ensure the deployment gate rejects a change without a verified backup ID and independent approval.
- Test negative cases: missing backup, incomplete backup, failed integrity check, expired retention, inaccessible backup, and failed restore rehearsal.
- Obtain the client's written approval for backup scope, location, retention, privacy, and restore authority.

Until those controls are configured and tested for a specific client, mark them **proposed / not enforced**. Do not claim that a client has a 30-day recoverable backup merely because this policy exists.
