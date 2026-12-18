# AEGIS Isolated Defender Challenge Lab

## Purpose

Give AEGIS a repeatable way to learn from adversarial behavior without exposing the production API, website, credentials, users, or third-party systems. The first implementation is a synthetic, in-process exercise against the existing read-only monitoring engine.

This is a defensive test harness, not an internet-facing honeypot and not permission to attack any system.

## Current scope

The tests in `tests/test_defense_exercise.py` create synthetic telemetry records in memory and assert that AEGIS:

- detects a burst of authentication failures;
- raises a critical advisory for a reported unauthorized configuration change;
- rejects duplicate events without allowing one source to suppress another source's event;
- rejects future-dated telemetry;
- keeps alerts advisory-only, with human review required and automatic action disabled.

The tests do not open sockets, scan addresses, send traffic, exploit software, execute malware, collect real credentials, or contact production services.

## Three-stage program

### Stage 1 — Synthetic exercises (current)

Run the tests in CI on every pull request. Use fake source IDs, fake asset references, and fixed test data. Never put personal information, real hostnames, secrets, or production event payloads in fixtures.

### Stage 2 — Private isolated lab (requires separate approval)

Before any live decoy is created, provision a separate environment with all of these controls:

- separate cloud project/account and billing boundary from production;
- no production credentials, databases, network routes, or shared writable storage;
- inbound access limited to a deliberately chosen test scope;
- outbound network egress denied by default, with only explicitly reviewed exceptions;
- disposable instances, non-root execution, read-only base image where practical, resource and time limits;
- centralized security logs that exclude secrets and unnecessary personal data;
- a documented shutdown procedure, owner, contact, and incident response plan;
- independent review of the threat model and cloud configuration.

Do not deploy Stage 2 until a human operator has reviewed the architecture, accepted the cost, and verified the isolation controls. A public IP alone is not a safe isolation boundary.

### Stage 3 — External researcher program (separate approval)

Do not invite the public to attack AEGIS until the owner has published a clear vulnerability disclosure policy with:
- exact in-scope assets and test windows;
- explicit prohibited techniques and rate limits;
- a reporting contact and expected response process;
- privacy and data-retention terms;
- a safe-harbor statement reviewed by qualified counsel;
- an operational owner able to monitor and shut down the exercise.

Until those items are approved, no public bug-bounty or penetration-testing invitation is authorized. Researchers must not test third-party services, production infrastructure, denial-of-service, social engineering, credential theft, persistence, or destructive actions.

## Response principles

1. Detect and preserve only the minimum metadata needed for investigation.
2. Treat every alert as a signal to validate, not proof of malicious intent.
3. Notify an accountable human; do not retaliate, hack back, or automatically accuse anyone.
4. Do not automatically isolate, shut down, reconfigure, or modify production systems.
5. Reproduce findings in the isolated lab, add regression tests, obtain independent review, and follow the existing release gate before production promotion.
6. Maintain a rollback plan and record the approved change, reviewer, test results, and deployment identity.

## Known limitations

- The current monitoring engine is process-local and in-memory; records may be lost on restart.
- Synthetic tests validate selected detection rules only. They do not establish resistance to real attackers or production capacity.
- This document does not provision infrastructure, configure network isolation, create a public test target, or change Render settings.
- No certification or independent security assessment is implied.

## Release decision

Stage 1 may run in ordinary CI because it is synthetic and local. Stage 2 and Stage 3 require separate explicit human approval and verification. A passing test suite is necessary but not sufficient for public exposure or production deployment.
