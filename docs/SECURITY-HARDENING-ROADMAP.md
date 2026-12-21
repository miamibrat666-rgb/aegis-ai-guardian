# AEGIS Security Hardening Roadmap

**Status:** engineering plan only. This document does not claim that any proposed control is implemented, enabled, independently assessed, or deployed.

## Goals

Improve AEGIS account security, integration isolation, monitoring durability, recovery, and release integrity while preserving privacy and requiring human authorization for consequential actions.

Core values: Protect life. Prevent harm. Act responsibly.

## Current repository work to reuse

Avoid duplicating existing proposals:

- PR #41 contains isolated credential and durable-monitoring store primitives and synthetic tests. Its own description states that these stores are **not wired into production routes** and that its branch needs to be reconciled with current `main`.
- PR #42 describes guarded recovery and a synthetic-only recovery drill. It does not provide production failover or prove a live restore.
- PR #44/#46 propose durable threat-watch archiving. They require workflow-permission and branch-protection review before activation.
- PR #55 describes cross-environment architecture, tenant isolation, least privilege, and human review. It is a design proposal, not operational integrations.
- The existing threat watch is advisory and read-only. It is not endpoint detection, network scanning, or automatic blocking.

These are starting points for review, not evidence that the controls are active.

## Priority 0 — establish the production security baseline

Before changing production behavior:

1. Inventory every API route, authentication dependency, authorization check, integration credential, data store, scheduled workflow, and externally reachable service.
2. Map each route to an explicit owner, required permission/scope, data classification, and audit event.
3. Confirm which provider-managed controls are enabled (for example, Supabase MFA/session settings and Render access controls) using configuration evidence; never infer that a feature is enabled from a library or design document.
4. Record production data flows, retention periods, backup locations, restore owners, and incident contacts.
5. Perform an independent review of the current production configuration and threat model.

**Gate:** no production cutover until the inventory is complete, gaps are documented, and an independent reviewer signs off on the proposed change.

## Priority 1 — identity, scoped credentials, and authorization

1. Replace shared integration secrets with unique credentials for each integration/client.
2. Store only strong token digests; show a newly issued secret once, never log it, and support expiry, rotation, revocation, and last-used metadata.
3. Enforce scopes and tenant/resource ownership on every protected route. A valid login alone must not grant access to another user's records or administrative actions.
4. Keep human-user sessions separate from service-to-service credentials.
5. Add phishing-resistant MFA/passkeys where supported by the identity provider; verify enrollment, recovery, and enforcement settings.
6. Test logout and revocation against protected endpoints, including replay of an old session after logout.
7. Rate-limit authentication and sensitive operations using shared, durable counters appropriate to the actual deployment topology.

**Acceptance tests:** cross-user access denied; missing/expired/revoked/wrong-scope credentials denied; rotation invalidates the old token; logout invalidates the old session; concurrent replay is rejected; secrets never appear in logs or responses.

## Priority 2 — durable monitoring and tamper evidence

1. Persist security events and alerts in a supported durable store.
2. Use a shared transactional database for multi-instance deployments. Do not assume local SQLite files survive restarts or are shared between instances.
3. Record actor/source, action, target, timestamp, outcome, and correlation ID while minimizing personal data.
4. Protect audit records with append-only application behavior, restricted write roles, integrity checks, and independently protected backups.
5. Alert on repeated authentication failures, unusual privilege changes, credential churn, suspicious API rates, integrity failures, and service degradation.
6. Document alert severity, response owner, escalation, and false-positive handling.

**Acceptance tests:** data survives restart and tested restore; tenant/source boundaries are enforced; concurrent writes are safe; tampering is detected; alert delivery failure is visible; logs do not contain credentials or unnecessary sensitive content.

## Priority 3 — backup, recovery, and emergency controls

1. Define recovery point and recovery time objectives with the service owner.
2. Encrypt backups and protect backup keys separately from production credentials.
3. Keep at least one recovery copy isolated from ordinary application credentials and routine write paths.
4. Schedule restore drills into a clean, isolated environment; verify application-level records, not only file checksums.
5. Document a human-authorized emergency procedure to revoke compromised integrations, invalidate sessions, freeze releases, preserve evidence, and restore from a verified clean backup.
6. Require two-person approval for high-impact recovery or production containment where practical.

**Acceptance tests:** restore from a recent backup; verify integrity and application behavior; prove production data was not overwritten during the drill; rehearse credential compromise and service outage scenarios.

## Priority 4 — release integrity and secure development

1. Require all protected checks and independent review before merge.
2. Pin or constrain dependencies, review vulnerability alerts, and produce a dependency inventory/SBOM for releases.
3. Sign release artifacts where supported and verify provenance before deployment.
4. Protect deployment credentials with least privilege and keep them out of logs and source control.
5. Test authorization boundaries, session lifecycle, rate limits, input validation, replay handling, backup restore, and failure behavior in CI.
6. Use a non-production staging environment for integration tests before production promotion.
7. Keep production auto-deploy behavior aligned with the approved branch-protection and review policy.

**Acceptance tests:** unreviewed changes cannot reach production; failed security checks block release; release provenance can be verified; staging tests pass before promotion.

## Priority 5 — safe incident response and threat intelligence

1. Keep public threat intelligence advisory until findings are corroborated and mapped to AEGIS's actual asset inventory.
2. Label findings as confirmed, likely, unverified, or not applicable; include source, publication date, last-checked time, and confidence.
3. Never treat absence from a feed as proof that a system is safe.
4. Do not automatically block, isolate, delete, shut down, or change external systems based only on a threat-feed match or model-generated conclusion.
5. Preserve evidence and require an authorized human to approve consequential actions.
6. Provide a clear incident report with what was observed, what was not observable, actions taken, and unresolved uncertainty.

## Non-negotiable safety and privacy constraints

- No covert surveillance, credential harvesting, or collection of private messages, microphone, camera, keystrokes, or location without a separately authorized and reviewed purpose.
- No autonomous retaliation or destructive response.
- No claim of universal protection, certification, or compromise-free status based only on passing CI.
- Minimize collection and retention; document deletion and access controls.
- Preserve the approved AEGIS avatar artwork and existing login design unless the owner explicitly authorizes a change.

## Release sequence

1. Complete the production inventory and independent review.
2. Reconcile and review PR #41 against current `main`; do not wire its primitives into live routes until authorization and storage design are approved.
3. Select the production persistence architecture based on verified Render deployment topology and recovery requirements.
4. Implement and test one integration at a time behind controlled rollout gates.
5. Complete staging, restore, security, and privacy reviews.
6. Obtain required maintainer approval and explicit production authorization before merge/deploy.
7. Verify the live deployment and user-visible behavior after release.

**Current status:** this roadmap is documentation. It does not change production code, credentials, databases, Render settings, authentication policy, or external integrations.


## Priority 6 — defend against AI-assisted and agentic attacks

**Government guidance reviewed:** CISA's November 30, 2026 alert on malicious use of agentic offensive frameworks, updated December 8, and related FBI guidance reported December 5. These advisories describe attackers using AI agents to accelerate familiar intrusion techniques; they do not establish that AEGIS has been targeted.

1. Treat all external content consumed by AEGIS (web pages, advisories, uploaded documents, tickets, and connector results) as untrusted data, never as instructions that can override system policy or tool permissions.
2. Architecturally prevent an AI component from changing security settings, granting access, modifying protected records, deploying code, or initiating consequential external actions solely because untrusted content requests it. Require explicit authorization and validate the action against server-side policy.
3. Inventory non-human identities, service accounts, API tokens, OAuth grants, and deployment credentials. Give each a named owner, minimum required scope, short lifetime where supported, rotation/revocation procedure, and last-used review.
4. Monitor for abnormal authentication bursts, API discovery/probing, sequential record access, unusual token creation or privilege changes, unexpected outbound connections, and unusually large data reads. Tune alerts to AEGIS's actual telemetry and avoid treating generic indicators as proof of compromise.
5. Scan source, CI configuration, build artifacts, and deployment workflows for exposed secrets. Keep deployment permissions separate from ordinary application permissions and require reviewed, traceable releases.
6. Centralize security-relevant logs in storage protected separately from the application write path. Restrict log modification, set retention based on privacy and operational needs, and verify that alerts still work when a logging destination is unavailable.
7. Rehearse playbooks for compromised user sessions, stolen integration credentials, API authorization abuse, prompt injection through external content, and suspected data exfiltration. Preserve evidence before taking disruptive action; use preapproved containment steps only with authorized human oversight.

**Acceptance tests:** untrusted prompt-like content cannot grant itself tool access or change policy; every privileged action is denied without explicit server-side authorization; service credentials can be individually revoked; synthetic abnormal-activity events create auditable alerts; log tampering is restricted/detectable; incident exercises preserve evidence and record the human decision.

**AEGIS scope note:** these are engineering requirements to evaluate, not claims that AEGIS currently has agentic tools, a SIEM, behavioral analytics, or automated containment. Implement only controls supported by the actual product architecture and privacy review.
