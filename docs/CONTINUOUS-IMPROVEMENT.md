# Continuous Learning and Improvement

## Purpose

AEGIS should improve from verified evidence over time without turning production into an uncontrolled experiment. This document defines a continuous-improvement loop for the prototype.

## The learning loop

1. **Observe responsibly.** Accept only feedback, incident metadata, evaluation results, and security reports that the operator is authorized to provide. Minimize collection; do not retain raw prompts, personal data, credentials, or unrelated visitor/device data by default.
2. **Triage.** Classify each finding by impact, confidence, reproducibility, affected component, and whether it concerns safety, security, privacy, reliability, accessibility, or usability. Mark unverified reports as unverified.
3. **Turn lessons into tests.** Reproduce the issue with synthetic or properly sanitized fixtures. Add a regression test that fails before the fix and passes after it. Keep a record of false positives and false negatives where measurable.
4. **Propose a change.** A maintainer creates a branch and pull request describing the evidence, risk, expected behavior, test coverage, data/privacy impact, rollback plan, and affected integrations.
5. **Verify independently.** Run the full test suite, dependency vulnerability audit, static/security checks, and isolated stress tests as applicable. High-risk changes require independent review and staging validation.
6. **Human approval and controlled release.** A human maintainer approves and merges. Deploy through the normal release process, monitor health, and retain a rollback path.
7. **Review outcomes.** Compare post-release behavior with the stated success criteria. Revert or revise changes that regress safety, reliability, privacy, or fairness.

## What may run automatically

- Scheduled CI tests and dependency vulnerability checks.
- Deterministic evaluation of approved synthetic test cases.
- Creation of reports/artifacts and notifications about failed checks.
- Detection of regressions and preparation of proposed changes in a review branch, if a future workflow is separately implemented and permission-scoped.

## What must not happen autonomously

- AEGIS must not rewrite or weaken its own safety policy, authentication, access controls, or release gates.
- AEGIS must not merge or deploy its own code or rules.
- AEGIS must not grant itself permissions, issue credentials, or change secrets.
- AEGIS must not train on private user content or security telemetry without explicit, informed authorization and a documented retention/legal basis.
- AEGIS must not test against third-party systems or production operational technology without written authorization and an approved test plan.
- AEGIS must not issue commands to PLCs, RTUs, relays, medical devices, vehicles, or other safety-critical equipment.

## Evidence and quality metrics

For each improvement, record:
- Finding identifier, date, source category, confidence, and owner.
- Reproduction steps using synthetic/sanitized data.
- Before/after test result and affected version.
- Severity, likelihood, and residual risk.
- Privacy/data minimization assessment.
- Human reviewer and approval record.
- Deployment, monitoring, and rollback outcome.

Track trends rather than optimizing a single score: regression rate, escaped defects, false-positive/false-negative rates, time to triage and remediate, dependency vulnerabilities, test coverage of critical paths, availability, and privacy incidents. Metrics must not reward excessive data collection or indiscriminate blocking.

## Current implementation

The repository workflow added alongside this document runs the existing test suite and a scheduled dependency audit weekly, as well as on manual request and pull requests. It reports results through GitHub Actions. It does **not** autonomously change source code, train a model, modify live rules, or deploy releases.

This is a continuous assurance foundation, not proof that AEGIS is always correct or that it learns from every live event. The current service still needs an authorized, privacy-preserving feedback intake, durable evidence store, human triage process, and independent assessment before it can claim a complete operational learning program.
