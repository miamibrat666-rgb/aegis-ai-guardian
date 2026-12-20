# Five-Layer Resilience and Sleeper Guardian

**Status:** Prototype state model; not an active production failover system.

## Five logical protection layers

1. **Edge gateway** — the AEGIS integration boundary; rate limits and request-size controls.
2. **Identity and access** — authenticated callers, source-bound credentials, and least privilege.
3. **Policy engine** — deterministic inspection and safe decision handling.
4. **Telemetry and audit** — bounded, privacy-minimized event signals and advisory alerts.
5. **Recovery guard** — health evaluation, state-integrity checks, and operator-controlled recovery.

These are five logical control domains, not five independent servers, power supplies, networks, or geographically separate backups. A failure in one does not automatically transfer traffic to another physical system today.

## Current implementation

`aegis.resilience.evaluate_resilience` evaluates five operator-supplied health reports. Missing, duplicate, stale, future-dated, or unhealthy reports fail closed. When at least one layer reports healthy, the model selects a deterministic logical path and reports normal/degraded status.

When all five are unhealthy, the Sleeper Guardian state becomes `emergency`. It recommends isolating only the AEGIS-integrated gateway and alerting an operator. The code does **not** perform isolation, block a router, shut down devices, contact emergency services, or secure unrelated systems. The returned `automatic_action` remains false.

## Recovery and approval

- Preserve the last known-good policy and release.
- Alert the responsible operator through an independently configured channel.
- Keep unrelated home devices and network services under their normal controls.
- Diagnose the failed layer using read-only evidence.
- Require an authorized human to approve restoration.
- Re-run health checks and regression tests before returning to normal mode.

No self-modifying policy, autonomous credential changes, or automatic production deployment is permitted.

## Home-network monitoring plan

The Netgear RS700, phones, and televisions are **not connected** to AEGIS by this prototype. A future connector must be installed on a user-controlled device, use documented router/device APIs, collect only necessary metadata, authenticate each source separately, and default to read-only operation. No packet interception, password collection, device blocking, firmware changes, or router configuration changes without a separate explicit authorization and reviewed plan.

## Validation required before production claims

- Independent failure domains and actual redundant infrastructure.
- Authenticated, freshness-protected health reporting from each deployed layer.
- Tests for partial outages, correlated failures, spoofed/stale signals, and recovery.
- External alert delivery and durable, access-controlled evidence storage.
- Staging failover exercises and an independently reviewed rollback plan.
- Independent security assessment.

Passing unit tests for this state model proves only the model's decision logic. It does not prove that five operational defenses exist or that a real network can fail over.
