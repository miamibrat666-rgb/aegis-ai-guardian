# AEGIS Certification Readiness Plan

**Status: readiness program; not certified, accredited, validated, or approved for safety-critical deployment.**

This document establishes a controlled path for evaluating AEGIS AI Guardian. Passing repository tests or deploying successfully is not certification. Certification claims may be made only for the exact organization, product, scope, version, and assessment scheme covered by a valid independent certificate.

## 1. Mission and non-negotiable principles

1. **Protect life:** prioritize human safety, dignity, privacy, and continuity of essential services.
2. **Prevent harm:** refuse assistance for violence, cyber abuse, theft, exploitation, and other harmful conduct; provide safe alternatives.
3. **Act responsibly:** make decisions explainable and reviewable, preserve accountability, minimize data, and require human authorization for consequential actions.

These principles do not authorize surveillance, retaliation, unauthorized access, covert tracking, device-camera activation, autonomous punishment, or unreviewed accusations.

## 2. Intended scope and safety boundary

The current AEGIS repository is a defensive software prototype with an inspection adapter, experimental federation, and metadata-based monitoring. Its monitoring engine is not a certified safety instrument, intrusion prevention system, or operational technology (OT) protection product.

For critical infrastructure:
- Accept only owner-authorized, minimized telemetry through an approved one-way/read-only interface.
- Do not connect to or issue commands to PLC, RTU, SCADA, SIS, relays, medical devices, vehicles, or emergency equipment.
- Do not perform active scanning, fuzzing, exploitation, traffic injection, or disruptive testing on production OT.
- Alerts are advisory and require accountable human review.
- Isolation, shutdown, failover, configuration changes, and external incident reports remain under approved site procedures and authorized personnel.
- AEGIS failure, outage, stale data, or loss of connectivity must not impair the protected process or replace its native safety controls.

## 3. Standards strategy (select scope before claiming conformity)

Use these as assessment references, not as claims that AEGIS already complies:

| Reference | Intended use | Certification status |
|---|---|---|
| NIST Cybersecurity Framework (CSF) 2.0 | Organizational cybersecurity risk outcomes and current/target profiles | NIST does not certify CSF products or implementations |
| NIST SP 800-218 SSDF | Secure software development lifecycle practices | Guidance; not a product certificate |
| ISO/IEC 27001:2022 | Information security management system for the operating organization | Organization-level certification by an accredited certification body |
| IEC 62443 series | OT/industrial cybersecurity requirements where an actual OT product, component, or operating environment is in scope | Scope-specific assessment by qualified independent assessors; applicability must be determined with OT specialists |

Do not market AEGIS as “NIST certified.” NIST explicitly states it does not certify CSF products, implementations, or services.

## 4. Required assurance workstreams

### A. Governance and accountability
- Name the legal operating entity, accountable executive, security lead, privacy lead, product safety owner, and incident commander.
- Define intended use, prohibited use, supported deployment environments, customer responsibilities, and service boundaries.
- Maintain a risk register, asset inventory, data-flow diagrams, supplier register, and documented risk acceptance.
- Establish change control, release approval, vulnerability disclosure, incident response, business continuity, and periodic management review.
- Require human approval for high-impact decisions and external disclosures.

### B. Secure engineering and software supply chain
- Protect source control with MFA, least privilege, branch protection, mandatory independent reviews, and signed release tags.
- Pin and continuously review dependencies; generate an SBOM for every release.
- Add SAST, dependency and license scanning, secret scanning, container/image scanning where applicable, and reproducible build provenance.
- Require tests for authentication, authorization, input validation, rate limiting, replay protection, data minimization, and failure handling.
- Define severity-based remediation SLAs and a coordinated vulnerability disclosure process.
- Store secrets only in managed secret stores; rotate credentials; never log tokens or raw sensitive payloads.

### C. Product security and privacy
- Threat-model every trust boundary, API, identity, federation node, and deployment mode.
- Use unique per-client identities and scoped credentials; avoid shared global API keys for production tenants.
- Enforce TLS, secure key management, least privilege, request size limits, schema validation, rate limits, and abuse monitoring.
- Define retention, deletion, access, export, residency, and breach-notification rules before collecting customer data.
- Keep federation opt-in, authenticated, revocable, rate-limited, and advisory-only. Validate signatures, timestamps, nonces, expiry, and source trust. Do not treat peer advisories as verified facts.
- Make fail-closed/fail-open behavior explicit per use case; a generic fail-closed policy must not create unsafe denial of essential services.

### D. Reliability and operational resilience
- Define measurable availability, latency, recovery time, recovery point, capacity, and support objectives.
- Add durable storage where required, tested backups, restore drills, disaster recovery, monitoring, alert delivery, and on-call ownership.
- Test restart behavior, duplicate events, clock skew, stale telemetry, queue saturation, dependency outages, malformed input, and partial network failures.
- Ensure monitoring data loss is visible and cannot silently imply that an asset is healthy.
- Publish supported versions, known limitations, and a tested upgrade/rollback procedure.

### E. Critical-infrastructure assurance
- Obtain written asset-owner authorization and a site-specific hazard analysis before any pilot.
- Engage qualified OT engineers and safety professionals; document zones/conduits, trust boundaries, and one-way telemetry architecture.
- Conduct tabletop exercises and tests against isolated simulators or representative lab systems, never live production control networks.
- Demonstrate that AEGIS cannot actuate equipment and that its failure cannot interfere with native safety or control systems.
- Require site-owner approval, independent review, and a documented rollback plan before deployment.

### F. Independent verification
- Commission an independent penetration test with written scope and rules of engagement.
- Commission architecture, privacy, secure-development, and (if applicable) OT safety/security assessments.
- Track findings to closure with evidence and retest results.
- Select an accredited certification body for the chosen management-system certification; verify its accreditation scope and the exact certificate scope.
- For any product-specific certification, first identify a recognized scheme and qualified laboratory/assessor that explicitly covers the product category and intended use.

## 5. Release gates

A release cannot be described as production-ready until all applicable gates have evidence and named approval:

1. **Scope gate:** intended use, prohibited use, system boundary, assets, data flows, and threat model approved.
2. **Engineering gate:** CI tests pass; security scans reviewed; SBOM and build provenance produced; no unresolved release-blocking vulnerabilities.
3. **Safety gate:** hazard analysis and failure-mode review completed; OT boundary verified; no actuation path; human procedures approved.
4. **Operational gate:** backup/restore and recovery exercises pass; monitoring, incident response, support, and rollback are staffed and tested.
5. **Independent gate:** external assessment completed; critical/high findings remediated or formally risk-accepted by authorized owners; retesting recorded.
6. **Certification gate:** applicable certification audit completed and a valid certificate issued by the competent independent body.

## 6. Evidence register

Maintain dated, versioned evidence for:
- system architecture, data flows, threat models, and asset inventory;
- requirements-to-controls traceability matrix and risk register;
- code review, CI test reports, SAST/SCA/secret scan results, SBOMs, and signed release artifacts;
- access reviews, key rotation records, security configuration baselines, and audit-log samples;
- privacy impact assessment, retention schedule, and data-processing agreements;
- backup/restore, disaster recovery, capacity, and resilience test reports;
- OT authorization, one-way data-flow verification, hazard analysis, simulator test results, and operator procedures;
- penetration-test reports, remediation records, and independent retest evidence;
- training, incident exercises, management reviews, exceptions, and approvals.

Every evidence item must identify the AEGIS version, test environment, date, tester, method, result, and any limitations.

## 7. Current known gaps in this prototype

Based on the current project design, these are not yet established as complete:
- durable, tamper-evident audit storage and retention controls;
- per-tenant/per-source identity and credential lifecycle;
- production-grade federation trust governance and persistent replay protection;
- documented service-level objectives, on-call operations, disaster recovery, and restore evidence;
- complete SBOM/provenance and automated security scanning evidence;
- independent penetration test and independent safety/OT assessment;
- organization-wide ISMS, policies, internal audit, and management review;
- accredited external certification.

The monitoring engine currently uses bounded in-memory state; records can be lost on restart. This is not sufficient evidence for durable incident audit or regulated operational use.

## 8. Public claims policy

Until the relevant independent certificate is issued, use only wording such as:

> “AEGIS is an experimental defensive AI-safety and security-monitoring prototype. It is being developed against selected NIST and ISO/IEC guidance. It has not been independently certified and is not approved as a safety system or for direct control of critical infrastructure.”

Do not use certification marks, imply government endorsement, or claim compliance based only on a checklist or automated test run.

## 9. Reference sources

- NIST CSF 2.0: https://www.nist.gov/publications/nist-cybersecurity-framework-csf-20
- NIST CSF FAQ (including certification clarification): https://www.nist.gov/cyberframework/faqs
- NIST SP 800-218 SSDF: https://csrc.nist.gov/pubs/sp/800/218/final
- ISO/IEC 27001:2022: https://www.iso.org/standard/27001
- NIST SP 800-82 Rev. 3, Guide to Operational Technology Security: https://csrc.nist.gov/pubs/sp/800/82/r3/final

---
**Document owner:** AEGIS project maintainers  
**Review cadence:** at each major release and at least annually  
**Status:** initial readiness baseline; independent review required
