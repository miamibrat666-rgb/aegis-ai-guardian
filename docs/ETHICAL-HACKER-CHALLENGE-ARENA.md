# AEGIS Ethical Hacker Challenge Arena

## Purpose

Create a deliberately vulnerable, isolated cybersecurity learning game where authorized participants solve defensive puzzles, identify weaknesses in toy applications, and submit reproducible reports that help improve AEGIS. The arena rewards responsible research and defensive learning, not intrusion into real systems.

This document is a program design proposal. It does not deploy an arena, invite researchers, authorize testing of the public AEGIS service, or create a bug bounty.

## Core principles

1. Protect life.
2. Prevent harm.
3. Act responsibly.

Participants must remain inside the published challenge scope. A challenge's explicit scope is the only authorized target. No testing of government networks, critical infrastructure, third-party services, real user accounts, or the AEGIS production API is permitted.

## Game format

Use staged, disposable challenges with synthetic data and no connection to production credentials, user data, cloud accounts, or internal networks.

Suggested tracks:

- **Web defense:** identify and explain intentionally planted validation and authorization flaws in a toy application.
- **AI safety:** identify prompt-injection attempts in a mock assistant with no real tools, secrets, or external actions.
- **Identity defense:** investigate synthetic authentication logs and distinguish suspicious activity from benign behavior.
- **Supply-chain defense:** inspect a provided, static sample SBOM and match package identifiers to advisory data.
- **Incident response:** reconstruct a simulated timeline from fabricated telemetry and recommend a safe containment plan.
- **Audit integrity:** detect tampering in a synthetic hash-chained event log.

Each level should have a learning objective, explicit allowed actions, time/resource limits, a reset mechanism, hints, and a defensive explanation after completion. No challenge should require malware, credential theft, persistence, evasion against real security tools, destructive payloads, or public-target scanning.

## Isolation and launch gates

Before any external participant is invited, an accountable operator must verify:

- Separate cloud account/project and billing boundary from production.
- No production secrets, customer data, or shared writable storage.
- Inbound access limited to the arena; outbound network denied by default.
- Disposable, non-root challenge instances with CPU, memory, disk, and time quotas.
- Per-participant identity, rate limits, abuse controls, and immutable event logging.
- A tested reset/shutdown procedure and an on-call owner.
- Independent security review, privacy review, legal review, and written authorization.
- Published scope, rules, reporting channel, data retention policy, and safe-harbor terms reviewed by counsel.
- Explicit budget approval and an operational owner for costs.

Do not treat a GitHub Actions runner or an ordinary container as a guaranteed security boundary for hostile participants. Use a separately isolated environment designed and reviewed for untrusted workloads.

## Competition and scoring

Score only activity within the authorized arena:

- Correctly identify a planted weakness: points.
- Explain impact and provide a safe reproduction confined to the toy target: points.
- Recommend a practical mitigation and regression test: bonus points.
- Submit a duplicate finding: reduced or no additional points.
- Exceed scope, attack other participants, disrupt service, or attempt to access real data: disqualification and review.

A leaderboard should use participant-chosen handles, disclose scoring rules, avoid exposing exploit details that could be reused against real systems, and allow private participation. Do not publish personal information or unverified accusations.

## Researcher reporting and AEGIS learning loop

1. Participant submits challenge ID, scope, concise impact, reproducible steps limited to the challenge, and a suggested fix.
2. Arena validates that the report refers to a known challenge and redacts secrets or personal data.
3. A human triager deduplicates and assesses severity; the score is provisional until verified.
4. A maintainer creates a minimal reproduction and regression test in a separate branch.
5. Changes run in the ghost environment and isolated synthetic tests.
6. Independent review and human approval are required before merge or release.
7. Publish a sanitized learning note and credit the researcher only with consent.

Untrusted submissions, challenge payloads, and AI-generated reports must be treated as data, never executed as instructions. They must not automatically modify source code, policies, credentials, or deployment settings.

## Disclosure and conduct

Until a separately reviewed policy and safe-harbor terms are published, this is not an open vulnerability disclosure or bug-bounty program. Do not advertise public testing or promise rewards. A public launch requires legal approval, contact ownership, response targets, privacy/retention terms, and a defined in-scope asset list.

Prohibited conduct includes testing outside scope, denial-of-service, social engineering, phishing real people, physical access, credential harvesting, malware deployment, persistence, lateral movement outside the lab, exfiltration of real data, and attempts to bypass cloud account isolation.

## Current implementation status

This repository document is a design proposal only. No arena infrastructure, public registration, leaderboard, participant accounts, payment/reward system, or researcher program is deployed. No external hackers have been invited. Existing AEGIS production services remain out of scope.

## Acceptance criteria for a future implementation

- All challenges use synthetic data and disposable isolated environments.
- Scope and rules are shown before each challenge starts.
- Participant actions are authenticated, rate-limited, and logged.
- The arena can be shut down and reset by its operator.
- No production credentials or network routes are available from challenge workloads.
- A report can create a human-reviewed issue/PR but cannot change production.
- Challenge completion tests verify both the intended weakness and the defensive fix.
- Independent security review signs off before any public launch.
