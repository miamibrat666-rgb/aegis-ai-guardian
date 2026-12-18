# AEGIS Read-Only Critical-Infrastructure Monitoring Engine

## Status

This is an experimental, read-only alerting prototype. It is not a certified
industrial-control security product, safety system, emergency service, or
production-ready critical-infrastructure defense platform.

The engine accepts normalized event metadata submitted by an operator-authorized
telemetry connector. It does not connect directly to OT/ICS networks, PLCs, RTUs,
SCADA, protection relays, medical devices, vehicles, or physical equipment.

## Endpoints

Both endpoints require the existing AEGIS API Bearer key.

- `POST /v1/monitor/events`: submit one normalized event.
- `GET /v1/monitor/alerts?limit=100`: list recent advisory alerts (limit 1–100).

Example event:

```json
{
  "event_id": "event-2026-0001",
  "source_id": "authorized-connector-01",
  "sector": "water",
  "asset_ref": "opaque-asset-reference",
  "event_type": "malware_detected",
  "occurred_at": "2026-12-18T12:00:00Z"
}
```

Allowed sectors: `electricity`, `water`, `healthcare`,
`telecommunications`, `transportation`, `fuel`, `emergency_services`,
`cloud_support`, and `other`.

Allowed event types: `auth_failure`, `malware_detected`,
`unauthorized_config_change`, `unexpected_service_account_use`,
`telemetry_gap`, and `safety_system_alarm`.

The API rejects unknown fields. Do not send raw logs, names, IP addresses,
credentials, patient data, facility diagrams, process values, or other sensitive
records. Use opaque references and keep detailed evidence in the owner's
authorized local security system.

## Initial alert rules

| Event pattern | Alert severity | Meaning |
| --- | --- | --- |
| Five authentication failures for the same source and asset within five minutes | HIGH | Potential repeated authentication attack |
| Malware detection | HIGH | A source reported a malware detection |
| Unexpected service-account use | HIGH | A source reported unexpected service-account use |
| Unauthorized configuration change | CRITICAL | Requires urgent operator review |
| Safety-system alarm | CRITICAL | Follow the facility's established emergency procedures |
| Telemetry gap | ELEVATED | Security visibility may be reduced |

These are deterministic example rules, not a trained detection model. Severity
and confidence are triage hints, not proof of compromise or attribution. A lack
of alerts does not establish that a facility is safe.

## Safety and operational boundaries

- Read-only event intake and advisory output only.
- No network scanning, probing, packet injection, exploitation, or OT discovery.
- No commands, blocking, isolation, shutdown, failover, configuration changes,
  or actuation of any equipment.
- Every alert requires accountable human review.
- Critical alerts instruct operators to follow their own approved procedures;
  AEGIS does not replace those procedures.
- AEGIS is not a dependency for facility operation. If it is unavailable,
  local controls and monitoring must continue independently.

## Prototype limitations

- Alerts, deduplication state, and correlation windows are in memory only.
  Restarting or redeploying the service clears them.
- The API currently uses the shared AEGIS API key. A production deployment
  requires separate per-connector identities, scoped credentials, rotation,
  revocation, and source authorization.
- There is no durable event queue, notification delivery, SLA, high availability,
  independent audit store, or tested incident-response integration.
- A single service instance and free hosting tier are not appropriate for
  safety-critical availability requirements.
- The current correlation is intentionally narrow and may miss attacks or
  generate false positives.

## Required gates before any real facility pilot

1. Written authorization from the asset owner and named system operator.
2. OT/IT asset and data-flow inventory, threat model, and hazard analysis by
   qualified sector-specific engineers.
3. A one-way or brokered telemetry path where practical; no direct OT control
   path and no inbound AEGIS route into operational networks.
4. Per-source authentication, least privilege, key rotation, audit controls,
   retention policy, and privacy/security review.
5. Offline replay tests with synthetic events, false-positive/false-negative
   evaluation, load tests, failure-mode tests, and independent security review.
6. Human escalation, rollback, and incident procedures approved by the owner.
7. A separately approved pilot with continuous operator oversight.

Until those gates are met, use only synthetic data or non-production logs from
systems the operator is authorized to monitor.
