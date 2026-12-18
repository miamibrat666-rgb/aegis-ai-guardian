# Provider Integration Guide (Design Draft)
**Status:** Interface proposal, not a production API.

## Integration sequence
1. The provider authenticates the calling application and establishes user consent and policy context.
2. The adapter submits the minimum necessary request context to the AEGIS policy interface.
3. AEGIS returns a structured decision and short safe explanation.
4. The provider enforces the decision before model execution.
5. The provider independently assesses model output and proposed tool calls.
6. The provider records a minimal audit event and offers human review where appropriate.

## Required enforcement points
- Before model inference (incoming request).
- Before each external tool call (authorization, scope, destination, and user confirmation).
- After model inference (outgoing response).
- During sensitive workflows such as account changes, payments, messaging, file access, and data export.

## Suggested decision contract
Example JSON shape (illustrative only):
```json
{
  "decision": "review",
  "policy_id": "aegis-baseline",
  "policy_version": "0.1",
  "risk_categories": ["possible_targeted_abuse"],
  "confidence_band": "medium",
  "user_safe_explanation": "This request needs additional review.",
  "review_required": true,
  "appeal_available": true,
  "event_id": "random-correlation-id"
}
```

## Provider responsibilities
- Keep model and tool credentials outside prompts and logs.
- Enforce tool permissions independently of model-generated instructions.
- Provide a safe fallback if AEGIS is unavailable.
- Never interpret a classifier decision as a legal finding or proof of malicious intent.
- Publish user-facing policy explanations and appeal routes.
- Measure and report false positives, false negatives, latency, and availability.

## Security requirements for a production adapter
Mutual authentication where appropriate; TLS; strict schema validation; replay protection; bounded request sizes; timeouts; rate limits; signed policy releases; key rotation; secrets management; dependency scanning; and security logging with data minimization.

Do not connect production customer traffic to this prototype until the API, threat model, privacy review, and independent security assessment are complete.
