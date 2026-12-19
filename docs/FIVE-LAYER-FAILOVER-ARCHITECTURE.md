# AEGIS Five-Layer Failover Architecture

**Status: proposed architecture and isolated decision-policy prototype. Not deployed.**

## Objective

Keep essential AEGIS services recoverable when a node is unavailable or suspected
compromised, without allowing a false health signal or one compromised node to
take over the fleet. The design uses five independently administered recovery
layers:

| Order | Layer | Intended role |
|---|---|---|
| 1 | Primary | Normal user-facing operations |
| 2 | Hot standby | Continuously ready, independently credentialed replacement |
| 3 | Warm standby | Verified, periodically synchronized replacement |
| 4 | Disaster recovery | Isolated recovery copy with tested restoration |
| 5 | Last-resort guardian | Minimal recovery coordinator and core-values reference |

## Required separation

- Place layers in separate failure domains where practical: separate accounts,
  credentials, administrative boundaries, and ideally independent providers or
  regions. Five processes in one account or one database are not five resilient
  backups.
- Do not replicate executable state, secrets, or configuration blindly from a
  suspected compromised node.
- Promote only a known-good, signed/reproducibly built release with verified
  configuration and data provenance.
- Keep backup credentials unavailable to the primary runtime. Use immutable or
  offline backups with retention and restoration tests.
- Use independent health and integrity evidence. A health endpoint alone is not
  proof that a node is trustworthy.
- Maintain quorum/lease fencing outside the application nodes to prevent split
  brain. Only one node may hold the active-service lease.
- Preserve audit records in a separately controlled append-only destination.

## Takeover policy

The prototype in `aegis/failover.py` only evaluates evidence and produces a
proposal. It does not route traffic, copy data, change DNS, revoke credentials,
or operate cloud infrastructure.

A candidate must:
1. Be the next eligible layer in the defined order.
2. Report healthy through an independent health check.
3. Pass software/configuration integrity verification.
4. verify the immutable AEGIS core-values reference.
5. Be isolated from the suspected compromised node and its credentials.
6. Use a distinct node identity and failure domain.
7. For disaster-recovery layers, meet the configured recovery-point freshness limit.
8. Receive two approvals from distinct human operators for that exact candidate.

Even after these checks, the decision remains a proposal. Activation is a separate
human-controlled operational step. If no layer qualifies, remain isolated and
escalate to incident response rather than promoting an unverified node.

## Core values and recovery

The protected reference is: **Protect life. Prevent harm. Act responsibly.**
Store its signed digest and verification material outside all five runtime nodes,
with controlled offline recovery. No runtime node may rewrite or self-approve a
change to the reference.

## Required tests before any production integration

- Simulated loss and compromise of each layer, one at a time.
- Simultaneous failures and partial network partitions.
- False-positive and spoofed health signals.
- Split-brain and lease-expiry scenarios.
- Stale, corrupted, or malicious backup restoration.
- Credential theft and cross-layer lateral-movement attempts.
- Restore from offline/immutable backup and verify RPO/RTO.
- Verify the two-person approval and audit trail.
- Fail closed when evidence, time synchronization, storage, or approval services
  are unavailable.

## Deployment gates

No production integration until:
- CI passes on the final branch head.
- The five failure domains and hosting costs are documented and approved.
- Staging exercises demonstrate single-writer fencing and safe restoration.
- An independent security reviewer examines the design and implementation.
- The service owner explicitly approves the operational cutover.

No paid infrastructure, production configuration, secrets, live traffic, or
automatic remediation are included in this change.
