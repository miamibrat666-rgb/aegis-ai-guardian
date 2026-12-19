# Quantum-Inspired Reasoning and Fast Threat Prioritization

## What this is

The AEGIS reasoning prototype uses a classical, bounded multi-hypothesis
algorithm inspired by the idea of evaluating several possibilities against the
same evidence. It is **not a quantum computer, quantum neural network, or
quantum advantage**. It runs on ordinary Python infrastructure.

## How it works

1. Accept up to 64 normalized security signals from an authenticated caller.
2. Validate event type, severity, confidence, asset criticality, and unique event
   identifiers. Invalid or duplicate signals are ignored or rejected at the API
   boundary.
3. In one bounded pass, group signals into independent defensive hypotheses:
   identity, malware, integrity, network, and exposure.
4. Score each hypothesis using severity, caller-supplied confidence, asset
   criticality, and a small bounded corroboration factor.
5. Return an ordered advisory with supporting event identifiers and a review
   priority.

The algorithm is deterministic for the same evidence set, bounded to 64
signals, and does not fetch external data or call an AI model. The endpoint
`POST /v1/reasoning/analyze` requires the existing API bearer credential.

## Safety properties

- It is advisory only: `automatic_action=false` on every result.
- Every result requires human review.
- It does not block users, isolate devices, change firewall rules, run commands,
  attribute an attacker, or control industrial/medical/critical systems.
- It does not receive raw log bodies, passwords, API keys, or arbitrary command
  text; callers submit only normalized signal metadata.
- It does not claim that a high score proves malicious activity. False positives
  and missing telemetry remain possible.

## Performance and limitations

The implementation is designed for low overhead: a strict input cap, a single
grouping pass, fixed scoring rules, and no network or model inference. This
design avoids expensive remote calls, but actual latency and throughput must be
measured in a representative staging environment before any performance claim
or capacity target is made. It is not guaranteed to outperform every existing
path, and it does not create quantum speedup.

## Verification

Synthetic tests cover score ordering, deterministic output, duplicate handling,
input bounds, invalid values, API authentication, API input limits, and the
advisory-only contract. CI results must pass before the proposal is considered
verified. Independent review and controlled deployment remain required.
