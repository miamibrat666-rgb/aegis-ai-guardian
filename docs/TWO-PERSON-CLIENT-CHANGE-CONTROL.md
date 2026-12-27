# Two-Person Control for Client Production Changes

**Status: proposed policy — not yet enforced on any client system.**

## Mandatory rule

No AEGIS-managed change may be applied to a client's production environment, mainframe, or other business-critical system unless two distinct, individually authenticated people participate:

1. **Change proposer / implementer** prepares the change, records its purpose and scope, tests it in an isolated non-production environment, and submits the evidence.
2. **Independent approver** reviews the exact change and evidence, verifies the client authorization and rollback plan, and explicitly approves or rejects the release.

The proposer must never approve their own change. The approver must be authorized by the client to approve that class of change. Shared accounts, shared approval credentials, verbal-only approval, and self-approval are prohibited.

## Changes covered

This control applies to application code, infrastructure-as-code, dependencies, AI models or prompts, security policies, firewall and identity rules, configuration, integrations, scheduled jobs, database schemas and migrations, data-handling rules, deployment pipelines, and any administrative action that could affect client production.

It applies whether the change is made by a person, AEGIS, an AI agent, a plugin, a CI/CD workflow, or a vendor.

## Required release evidence

Every change request must include:

- Unique change/ticket ID, client/system/environment, proposer identity, and timestamp.
- Exact source commit, artifact digest, configuration diff, and intended effect.
- Risk/impact assessment, affected services and dependencies.
- Successful isolated test results and applicable security scans.
- Independent reviewer's identity and explicit approval tied to that exact commit/artifact.
- Client-approved maintenance window where required.
- Backup/snapshot status, tested rollback steps, monitoring plan, and named operator.
- Final deployment result and post-change validation evidence.

Any material change to the approved commit, artifact, configuration, scope, or deployment plan invalidates the approval and requires a new review.

## Release sequence

1. Proposer creates a pull request/change request; direct production edits are prohibited.
2. Automated tests, dependency/security checks, and isolated-environment tests must pass.
3. A different authorized reviewer examines the change and evidence. The reviewer may request changes or reject it.
4. A protected release gate verifies the independent approval and required checks.
5. Deployment occurs through a restricted release identity/process, within the approved scope and window.
6. The operator validates health and safety checks, records the outcome, and rolls back if acceptance criteria fail.
7. Audit records are retained under the client's approved retention and privacy policy.

## Fail-closed conditions

Do not deploy if the second person is unavailable; identities cannot be verified; approval is missing or stale; tests fail; the artifact differs from the approved artifact; the client has not authorized the change; backups or rollback are unavailable; or monitoring indicates unexpected impact.

There is no single-person emergency bypass. For urgent incidents, use the client's documented emergency change process while preserving two-person approval, evidence, and post-change review.

## Critical infrastructure and safety systems

For OT/ICS, medical, transportation, energy, water, or other safety-critical environments, this policy is only a governance baseline. AEGIS remains read-only by default and must not issue control commands or modify PLC/RTU/SCADA, relays, medical devices, vehicles, or safety systems. Any authorized operational change requires the asset owner's separate safety procedures, qualified personnel, and explicit written authorization.

## Enforcement prerequisites

This document alone does not enforce the rule. Before claiming it is active for a client or repository:

- Configure GitHub branch protection/rulesets to require pull requests, at least one approval from someone other than the author, required status checks, stale-approval dismissal, and no ordinary bypass.
- Restrict who can approve and who can deploy; use separate named accounts and least privilege.
- Require the deployment pipeline to verify the approved commit/artifact and approval record. Do not rely on a checkbox or an editable PR comment as proof.
- Disable direct production edits and standing production write credentials where technically feasible.
- Configure equivalent controls in the client's own change-management and mainframe release systems.
- Test the gate with negative cases: author self-approval, missing approval, changed commit after approval, failed tests, wrong artifact, and unauthorized deploy identity must all be rejected.
- Have the client system owner and independent security reviewer approve the control design before production use.

Until those controls are configured and tested, mark the control **proposed / not enforced**. AEGIS must not claim that a client's mainframe is protected by this policy merely because this document exists.
