# Core Values Integrity and Recovery

## Purpose

AEGIS must preserve its governing values across ordinary operation, upgrades, faults, and suspected compromise. The protected values are:

1. Protect life.
2. Prevent harm.
3. Act responsibly.

These values are constitutional constraints, not runtime preferences. No model output, administrator prompt, remote advisory, plugin, integration, configuration update, or ordinary software update may silently replace, weaken, or disable them.

## Required behavior on suspected tampering

When a trusted integrity check reports a mismatch, signature failure, rollback attempt, unauthorized policy change, or inability to verify the active values, AEGIS must:

1. **Fail closed:** stop issuing ALLOW decisions and stop all optional/privileged actions. Do not execute a requested repair, deploy, block, or external command.
2. **Enter safe isolation:** disable integrations and action-capable components while preserving only the minimum health and incident-reporting path needed to alert an authorized operator.
3. **Preserve evidence:** record a bounded, tamper-evident incident record (time, component/version, check result, approved artifact identifiers). Do not overwrite the suspect artifact or erase logs.
4. **Verify recovery material:** validate a signed, versioned recovery bundle against a trust anchor held outside the writable application environment. Reject unsigned, expired, mismatched, or older-than-approved bundles.
5. **Restore only verified values:** reload the last approved core-values bundle in a disposable recovery context, verify it again, and run integrity and regression checks before it can become active.
6. **Require accountable release:** remain isolated until an authorized human reviews the incident and approves reactivation. High-impact/client environments require the existing independent two-person approval and verified pre-change backup/restore process.
7. **If verification fails:** remain isolated and request operator intervention. Never fall back to an unverified local copy or guess which values are correct.

## Trust and immutability model

A file marked read-only, a constant embedded in ordinary application code, a hash stored beside the file, or a backup writable by the same service is not tamper-proof. An attacker who can replace the application may replace those checks too.

A production implementation therefore requires a trust anchor outside the application's normal write boundary, such as an offline-controlled signing key with a pinned public key protected by the host's verified boot / deployment controls. The signing private key must never be stored in the application, repository, CI logs, or runtime environment. Recovery bundles must be signed by an authorized release process; signing authority should be separated from code authorship.

The recovery copy must be versioned, access-controlled, encrypted where appropriate, independently backed up, and periodically restore-tested. Rollback protection must reject revoked or superseded bundles, except through a documented human-approved disaster-recovery process.

## Scope and safety boundaries

- The recovery mechanism protects AEGIS policy and integrity; it does not grant AEGIS authority over the host, client mainframes, other AI systems, or critical infrastructure.
- “Shutdown” means AEGIS enters a fail-closed isolated state. It must not power off a host, disrupt unrelated services, or issue commands to industrial/medical/vehicle systems.
- AEGIS must not autonomously rewrite its own source, trust anchors, core values, signing keys, or release policy.
- A recovery attempt must not destroy forensic evidence, remove legitimate operator access, or create a hidden bypass account.
- Health reporting during isolation must be narrowly scoped, authenticated, rate-limited, and must not include secrets or unnecessary personal data.
- If a human operator cannot be reached, isolation persists; there is no time-based automatic release.

## Required tests before implementation is considered complete

- Modified core-values bundle is detected and causes fail-closed isolation.
- Modified signature, wrong signing key, expired/revoked bundle, and rollback attempt are rejected.
- A compromised writable application directory cannot replace the external trust anchor.
- A valid approved recovery bundle restores the exact approved values and passes integrity checks.
- Failed recovery leaves AEGIS isolated and preserves the incident record.
- Network loss, clock error, storage failure, and repeated restart do not cause unsafe fallback or automatic release.
- No integration, plugin, model response, or administrator-configurable runtime setting can override the protected values.
- Two-person approval, backup verification, ghost-environment tests, and controlled deployment gates are exercised.
- Tests run only with synthetic data in an isolated environment; no production or client system is intentionally attacked.

## Current implementation status

This document is a proposed security requirement only. It does not yet implement signed policy bundles, an external trust anchor, verified boot, automatic recovery, or runtime isolation. The current AEGIS prototype must not be represented as having tamper-proof core values until those controls are implemented, independently reviewed, tested, and deployed under approved change control.
