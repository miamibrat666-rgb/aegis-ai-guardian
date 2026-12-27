# Defensive request evidence and network-path limits

## Status

Proposal only. This document does not enable collection, change the hosted API,
create a database, or alter Render settings. Implementation requires independent
security/privacy review and an approved retention/access policy.

## Purpose and scope

Collect proportionate security evidence for HTTP requests that reach AEGIS
services owned or explicitly administered by the operator. The purpose is
incident detection, rate-limit tuning, and defensive investigation.

This is not a system for identifying people, deanonymizing visitors, following
them across unrelated networks, or retaliating against suspected attackers.

## What AEGIS can reliably observe

For each request reaching an authorized AEGIS service, a future implementation
may record:

- UTC timestamp and a server-generated request/correlation ID.
- Direct TCP peer IP observed by the application or trusted hosting edge.
- HTTP method, normalized route template (for example, `/v1/monitor/events`),
  response status, response duration, and request size.
- A bounded security outcome such as authentication failure, rate limit,
  rejected input, or successful authorized request.
- A privacy-preserving keyed digest of the IP for short-term correlation, where
  operationally useful; keep raw IP access separately restricted.

Do not record request bodies, authorization headers, API keys, source tokens,
cookies, full query strings, passwords, patient data, or arbitrary submitted
text. Avoid user-agent and referrer collection unless a documented incident
need justifies it.

## Trusted proxy handling

- Never trust arbitrary `X-Forwarded-For`, `Forwarded`, or similar headers.
- Configure an explicit allowlist of hosting proxy addresses or use the
  hosting provider's authenticated request-log facility.
- Derive the client address only from a verified trusted-proxy chain.
- If the proxy chain cannot be validated, record the direct peer address and
  mark client IP as unknown; do not guess.
- Normalize IPv4/IPv6 and reject malformed values.

## "Route" evidence: what it means

AEGIS can record the sequence of HTTP routes requested on its own service,
correlated by a short-lived request/session identifier where appropriate.
It cannot normally see every router, ISP hop, VPN, proxy, or device between a
remote client and the service. Traceroute-style probing of suspected sources
is out of scope and would not reliably identify an attacker.

## Detection and response

- Correlate repeated authentication failures, unusual route sequences,
  bursts, malformed requests, and rate-limit events.
- Treat IP reputation, geolocation, ASN, and hosting-provider labels as weak
  context only; never use them alone to label a person or block an essential
  service.
- Generate advisory alerts with evidence, confidence, and uncertainty.
- Keep automated response disabled. Any block, account suspension, disclosure,
  or external report requires an authorized human and an established procedure.
- Preserve an incident evidence export only when an operator explicitly
  requests it and records the purpose.

## Privacy and evidence safeguards

Before implementation, approve:
- A documented purpose and privacy notice for the service.
- A short default raw-IP retention period (proposed maximum 14 days), subject
  to legal/privacy review and incident-preservation exceptions.
- Longer-lived aggregate counts or keyed pseudonymous digests only where needed.
- Role-based access, encryption in transit/at rest, access auditing, and
  tamper-evident storage.
- A documented deletion process and incident legal-hold procedure.
- Clock synchronization and integrity checks for timestamps and exported logs.

IP addresses may be personal data. Access must be limited to authorized
operators; do not publish raw addresses in dashboards, issues, or public reports.

## Current implementation gap

The current `aegis/api.py` does not add application-level request evidence
middleware. The existing `aegis/monitor.py` accepts normalized security events
but does not contain client IP or HTTP request-path fields. Its event and alert
storage is bounded and in-memory. The earlier PostgreSQL migration is a schema
foundation only and is not wired into the running API.

The hosting provider may have edge/request logs, but their availability,
retention, and exact fields must be checked in the provider dashboard. Do not
claim AEGIS currently records attacker IPs or network paths.

## Acceptance criteria for a future implementation

- Trusted-proxy tests cover spoofed and malformed forwarding headers.
- Tests prove secrets, bodies, query strings, cookies, and tokens never enter
  evidence records.
- IPv4 and IPv6 handling is tested.
- Request correlation cannot be forged by clients.
- Retention expiry, restricted access, deletion, and audit logging are tested.
- Multi-instance persistence and backup/restore are tested in isolated staging.
- Independent security/privacy review approves the design.
- No scanning, traceroute, exploit traffic, retaliation, or OT control is added.
- Production activation requires a separate reviewed change and human approval.
