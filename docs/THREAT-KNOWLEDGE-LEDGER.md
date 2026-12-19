# AEGIS threat knowledge ledger

## Purpose

The threat watch needs a durable, reviewable record of what it observed, where the information came from, how confident the assessment is, what was tested, and which human made a disposition. This module provides an opt-in SQLite building block for that record.

## Stored information

Each append-only event stores a finding/advisory identifier, source name and HTTPS URL, affected component/version notes, confidence, event type, optional SHA-256 digest of separately retained evidence, a human reviewer for any non-unreviewed decision, timestamp, core-values policy version, and hash-chain links. It deliberately does not store raw feed responses, prompts, credentials, exploit payloads, or personal data.

Events are append-only through the module and SQLite update/delete triggers. Each event hash commits to its canonicalized fields and the preceding hash. `verify()` checks sequence continuity and the complete chain. A detected mismatch is a failed integrity check, not something the software should silently repair.

## Important security limits

- Hash chaining is tamper-evident, not tamper-proof. A privileged attacker who can replace the entire database can recompute the chain. Protect the file with OS permissions, encrypted/durable backups, and independently retained signed checkpoints before relying on it for evidence.
- SQLite triggers are defense-in-depth, not an immutable storage boundary.
- The module is not yet connected to the hosted API, scheduled feed workflow, or a managed persistent database. A local path on an ephemeral host is not durable across replacement/redeploy.
- No AI model is trained or changed. The ledger preserves evidence and human decisions so later, separately reviewed evaluation work can learn from verified outcomes.
- Feed data remains untrusted input. A record is not proof that a component is affected; verify exact versions, reachability, vendor guidance, and reproducibility.
- No autonomous patching, policy changes, approval, merge, deployment, exploit execution, external scanning, or retaliation is allowed.

## Core values

All use must preserve **Protect life. Prevent harm. Act responsibly.** Learning and threat-triage records cannot modify this charter. Any future integration must use a separately controlled, authenticated write path and explicit human review.
