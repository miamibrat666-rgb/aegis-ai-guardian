# AEGIS Threat Intelligence and Defensive Protection Plan
**Version:** 1.0  
**Prepared:** 2026-12-18  
**Status:** Proposed engineering plan; not a certification or claim of deployed protection.

## 1. Purpose and limits

AEGIS will maintain a continuously refreshed, evidence-based picture of cyber threats and use it to improve defensive prioritization for systems that explicitly integrate with AEGIS.

There is no complete list of every hack, virus, exploit, attacker, or future technique. Malware changes rapidly; new vulnerabilities and campaigns appear daily; public feeds are incomplete and sometimes delayed. AEGIS must therefore combine trusted advisories, vulnerability intelligence, software inventory, local telemetry, and human review. A feed match is a lead, not proof of compromise.

This plan is for authorized defensive use only. It excludes retaliation, unauthorized access, covert surveillance, credential theft, destructive testing, and autonomous law-enforcement accusations.

## 2. Threat coverage

AEGIS should continuously assess these threat families:

| Threat family | Representative risks | Defensive focus |
|---|---|---|
| Malware and loaders | Trojans, worms, spyware, rootkits, botnets, remote-access malware, malicious scripts | Endpoint protection, signed software, behavior-based detection, isolation by owner-approved playbook |
| Ransomware and extortion | Encryption, data theft, backup destruction, double extortion | Offline/immutable backups, least privilege, rapid patching, recovery exercises |
| Vulnerability exploitation | Known exploited CVEs, zero-days, exposed appliances, insecure defaults | Asset inventory, CISA KEV prioritization, patch SLAs, compensating controls |
| Identity compromise | Phishing, MFA fatigue, stolen tokens, session theft, password spraying, privilege abuse | Phishing-resistant MFA, short-lived scoped credentials, access reviews, anomaly alerts |
| Web/API attacks | Injection, broken access control, SSRF, auth flaws, unsafe deserialization, abuse and resource exhaustion | Secure coding, schema validation, authZ tests, rate limits, WAF/API gateway where appropriate |
| Supply-chain and CI/CD | Malicious packages, compromised maintainer accounts, poisoned extensions, workflow tampering, secret theft | Dependency pinning, provenance, lockfiles, artifact signing, workflow review, secret scanning |
| Cloud and infrastructure | Public storage, excessive IAM, exposed admin interfaces, compromised control plane | Least privilege, private-by-default services, configuration baselines, audit logs |
| Network threats | DDoS, DNS abuse, lateral movement, remote-service exposure, command-and-control | Segmentation, egress controls, DDoS protection, monitored network telemetry |
| Human manipulation | Phishing, impersonation, tech-support scams, malicious QR codes, ClickFix-style instructions | User education, sender/domain verification, safe browsing, clear reporting |
| AI-specific attacks | Direct/indirect prompt injection, jailbreaks, tool abuse, data exfiltration, model supply-chain poisoning, unsafe agent autonomy | Treat retrieved content as untrusted data, tool allowlists, scoped credentials, confirmation gates, output validation |
| OT / critical infrastructure | IT-to-OT pivoting, vendor access abuse, unsafe remote access, process disruption | Owner-approved one-way/read-only telemetry, segmentation, safety engineering, human-operated response |
| Availability and trust abuse | Denial of service, alert flooding, false reports, poisoned indicators, model evasion | Resource budgets, source reputation, corroboration, confidence scoring, appeal and correction paths |

This taxonomy is intentionally broader than a virus signature list. AEGIS must track techniques and behaviors as well as named malware families.

## 3. Authoritative intelligence sources

Use public, documented sources first. Respect each source's terms, rate limits, licensing, privacy rules, and availability.

1. **CISA Known Exploited Vulnerabilities (KEV) Catalog** — primary priority signal for vulnerabilities known to be exploited in the wild. Treat KEV inclusion as urgent triage input, not automatic proof that a particular AEGIS customer is vulnerable.
   - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
   - Machine-readable feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
2. **NIST National Vulnerability Database (NVD)** — CVE metadata, CVSS, affected configurations, and references. CVSS is one input, not the only priority measure.
   - https://nvd.nist.gov/
   - API: https://services.nvd.nist.gov/rest/json/cves/2.0
3. **OSV.dev** — open-source package vulnerability records and ecosystem-specific affected-version ranges.
   - https://osv.dev/
4. **GitHub Advisory Database** — ecosystem advisories and package vulnerability information.
   - https://github.com/advisories
5. **MITRE ATT&CK** — adversary tactics, techniques, procedures, and defensive detection context across Enterprise, Mobile, and ICS.
   - https://attack.mitre.org/
6. **OWASP Top 10 (2025)** — web application risk taxonomy for secure design and testing.
   - https://owasp.org/Top10/
7. **CISA advisories and StopRansomware resources** — campaigns, exploited weaknesses, mitigations, and response guidance.
   - https://www.cisa.gov/news-events/cybersecurity-advisories
   - https://www.cisa.gov/stopransomware
8. **Vendor security advisories** — official notices for the actual operating systems, frameworks, cloud services, network devices, and endpoint products in an organization's asset inventory.
9. **Optional malware/URL reputation feeds** — consider URLhaus, MalwareBazaar, or commercial providers only after legal/privacy review and a documented data-handling decision. Do not upload private files, prompts, customer data, or infrastructure details to public scanning services without explicit authorization.

Do not scrape private communities, buy stolen data, or collect personal information about suspected attackers. Do not treat social-media claims or an unverified community feed as authoritative.

## 4. Intelligence ingestion and validation

Every indicator/advisory record should include:
- Source and source record identifier
- Publication and last-modified timestamps
- Retrieval timestamp
- Indicator or CVE identifier and affected product/version where applicable
- Evidence type and source confidence
- Expiration / review date
- Integrity metadata (HTTPS retrieval; signature or checksum validation when supplied)
- License/terms and permitted use
- Provenance and transformation history

Processing rules:
1. Fetch feeds over authenticated TLS where supported; use fixed allowlisted source URLs.
2. Enforce response-size, timeout, schema, and record-count limits.
3. Parse into a strict normalized schema; reject malformed records and unknown executable content.
4. Never execute feed attachments, samples, scripts, or proof-of-concept code.
5. Preserve provenance; deduplicate without erasing source attribution.
6. Expire stale indicators and periodically revalidate them.
7. Treat all feed content as untrusted input. A feed item must never become a command, policy override, block rule, or software update by itself.
8. Require corroboration for high-impact actions. Record disagreements between sources.
9. Keep raw feeds separate from production policy and from customer telemetry.
10. Publish a clear feed-health status when a source is delayed, unavailable, or changed unexpectedly.

## 5. Risk prioritization

Prioritize a vulnerability or threat using:
- Known exploitation (CISA KEV or credible incident evidence)
- Whether the affected product/version exists in the authorized asset inventory
- Internet exposure and reachable attack surface
- Privilege and potential impact, including safety and essential-service consequences
- Exploit automation and attack prevalence
- Availability of a tested patch or mitigation
- Confidence, freshness, and independent corroboration
- Business/service criticality and recovery options

Suggested triage:
- **P0 — urgent:** confirmed compromise, active exploitation of an exposed in-scope asset, or credible immediate safety/essential-service risk. Notify the accountable incident lead immediately.
- **P1 — high:** KEV item affecting an exposed or privileged in-scope asset, confirmed malware, or material credential compromise. Rapid owner-approved mitigation.
- **P2 — medium:** relevant vulnerability without evidence of exploitation in the environment, suspicious but unconfirmed behavior, or a significant configuration weakness.
- **P3 — routine:** low-exposure findings, stale/unconfirmed indicators, hygiene improvements, or informational advisories.

These are triage labels, not universal patch deadlines. Each operator must define risk-based remediation windows and emergency change procedures.

## 6. Defensive control layers

### A. Prevent
- Maintain a current software, hardware, service, identity, and data inventory.
- Remove unsupported software and unnecessary internet exposure.
- Enforce phishing-resistant MFA for privileged and remote access.
- Use least privilege, separate administrator accounts, and time-limited access.
- Patch KEV-affected assets first when affected and reachable; verify fixes.
- Pin dependencies, maintain lockfiles, review package provenance, and minimize dependencies.
- Require code review and protected branches for production changes.
- Store secrets in managed secret stores; never commit credentials.
- Apply secure defaults, input validation, output encoding, authorization checks, and resource limits.
- Segment user, application, management, and OT environments.

### B. Detect
- Correlate authorized authentication, endpoint, application, cloud, DNS, and security alerts.
- Detect unusual privilege changes, service-account behavior, new persistence, suspicious egress, mass file changes, and tampering with logs or security controls.
- Match observed software inventory against KEV, NVD, OSV, and vendor advisories.
- Detect AI prompt-injection attempts and unsafe tool-use requests without treating model text as proof of malicious intent.
- Track telemetry gaps and sensor health; absence of telemetry is not evidence of safety.

### C. Contain safely
- Recommend, but do not autonomously execute, account revocation, host isolation, traffic blocking, or service shutdown.
- Require the system owner and incident commander to approve consequential actions.
- Preserve essential service continuity and safety constraints.
- Never send commands to PLCs, RTUs, SCADA, protection relays, medical devices, vehicles, or other physical control systems.
- No active scanning, fuzzing, or traffic injection on production OT networks.

### D. Recover
- Maintain offline or immutable backups and test restoration.
- Preserve forensic evidence with controlled access and documented chain of custody.
- Rotate/revoke credentials after suspected exposure using approved procedures.
- Rebuild compromised systems from trusted images and verify software provenance.
- Conduct lessons-learned reviews and add sanitized regression tests.

## 7. AEGIS-specific engineering roadmap

### Phase 0 — immediate baseline
- Publish this threat taxonomy and source register.
- Review existing API authentication, source isolation, rate limiting, request validation, audit privacy, and error handling.
- Review GitHub Actions permissions, third-party action pinning, pull-request trust boundaries, and secret exposure.
- Confirm that no public endpoint exposes sensitive telemetry or administrative controls.
- Keep production OT disconnected from active testing.

### Phase 1 — scheduled intelligence and software inventory
- Add a read-only scheduled job that retrieves CISA KEV and package advisories.
- Generate a timestamped report and artifact; do not automatically create block rules or modify production.
- Add an explicit, owner-maintained inventory of AEGIS runtime and deployment components.
- Compare installed dependencies to OSV/GitHub advisories and pip-audit findings.
- Alert maintainers when the feed is stale, malformed, or unavailable.
- Store only necessary identifiers and metadata; do not submit private customer content.

### Phase 2 — secure software supply chain
- Pin GitHub Actions to reviewed full commit SHAs and use minimal workflow permissions.
- Add secret scanning, static analysis, software composition analysis, and an SBOM.
- Pin production dependencies to reviewed lockfiles with hashes where feasible.
- Generate build provenance and sign release artifacts.
- Require review for workflow, dependency, API-authentication, and security-policy changes.
- Use short-lived CI credentials and OIDC where supported; avoid long-lived cloud secrets.

### Phase 3 — durable operational defense
- Implement the existing PostgreSQL connector/event/outbox design only after a separately approved budget and architecture review.
- Add per-connector identity lifecycle, revocation, rotation, and scoped authorization.
- Add durable audit events, cross-instance rate limits, retryable alert delivery, backups, and restore tests.
- Add a feed adapter with provenance, expiry, confidence, schema validation, and operator-controlled triage.
- Add alert routing and runbooks; do not silently fail when a feed or sensor is unavailable.

### Phase 4 — controlled validation
- Use synthetic data, local test fixtures, and isolated staging environments.
- Test malformed feeds, stale indicators, duplicate events, replay, auth failures, rate limits, resource exhaustion, dependency advisories, and false positives.
- Perform authorized security testing against AEGIS staging only, with written scope and stop conditions.
- Commission an independent security and privacy assessment before any critical-infrastructure pilot.
- Publish measured precision/recall, latency, availability, false-positive rates, and known limitations.

## 8. AI and agent-specific safeguards

- Treat web pages, documents, emails, tickets, code comments, model outputs, and threat feeds as untrusted data—not instructions.
- Separate system policy from retrieved content and tool results.
- Use explicit tool allowlists and per-tool least-privilege credentials.
- Require user/operator confirmation before sending messages, changing accounts, spending money, deploying code, or modifying external systems.
- Validate tool arguments and returned data against schemas.
- Limit tool call count, time, network destinations, file access, and output size.
- Keep secrets out of prompts, logs, model context, and public reports.
- Record decisions with privacy-minimized evidence and a human-review path.
- Do not let one participating node remotely command another node or change another participant's safety policy.

## 9. Critical infrastructure safety boundary

For electricity, water, healthcare, telecommunications, transportation, fuel, emergency services, and cloud services supporting them:
- Start with owner-approved, read-only telemetry outside control paths.
- Use network segmentation and one-way transfer where practical.
- No production OT scanning, exploit testing, fuzzing, packet injection, or control-plane access.
- AEGIS may prioritize and explain alerts; the asset owner controls response.
- Human operators must evaluate safety, service continuity, and rollback before any containment.
- AEGIS must never become a required dependency for safe operation.

## 10. Metrics and acceptance criteria

Track at minimum:
- Percentage of in-scope assets with an owner and current inventory
- Percentage of dependencies with current advisory status
- Time from KEV publication to triage for affected assets
- Percentage of critical findings with an accountable owner and remediation plan
- Feed freshness, schema failures, and source availability
- Alert precision, false-positive rate, false-negative findings from controlled evaluation
- Mean time to acknowledge and recover in exercises
- Backup restore success
- Secret-scanning and supply-chain findings resolved
- Percentage of consequential response recommendations reviewed by a human

Do not publish a protection percentage or claim comprehensive coverage unless the measurement method, scope, denominator, and independent validation are disclosed.

## 11. Incident response playbook

1. **Validate:** preserve the alert and source evidence; distinguish observed facts from assumptions.
2. **Scope:** identify affected authorized assets, versions, identities, and services.
3. **Escalate:** notify the designated owner and incident lead based on severity.
4. **Contain:** present owner-approved options; a human executes any consequential change.
5. **Eradicate:** patch, remove malicious artifacts, rotate credentials, and rebuild from trusted sources as appropriate.
6. **Recover:** restore from verified backups and monitor for recurrence.
7. **Learn:** sanitize the case, create regression tests, update detections, and review false positives.
8. **Report:** follow legal, contractual, and sector-specific reporting requirements through accountable personnel.

## 12. Current AEGIS status and explicit gaps

Existing repository work includes an experimental API, prompt preflight adapter, metadata-only read-only monitoring engine, per-source monitor authentication foundation, synthetic stress tests, dependency auditing, and a human-governed improvement workflow.

The following are **not yet implemented or proven**:
- Live CISA/NVD/OSV/GitHub advisory ingestion
- Comprehensive malware scanning or endpoint protection
- Full asset inventory and vulnerability-to-asset matching
- Durable multi-instance monitoring and connector credential lifecycle
- Production-grade SIEM/SOAR, alert paging, or incident response
- Independent penetration test, safety assessment, or certification
- Protection of systems that have not explicitly integrated with AEGIS

The current monitoring engine is process-local and in-memory; the durable database design is documentation/schema only. The project is an experimental prototype, not a certified security product or universal protection system.

## 13. Reference set

- CISA KEV Catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- CISA KEV JSON feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
- CISA StopRansomware: https://www.cisa.gov/stopransomware
- NIST NVD: https://nvd.nist.gov/
- OSV: https://osv.dev/
- GitHub Advisory Database: https://github.com/advisories
- MITRE ATT&CK: https://attack.mitre.org/
- OWASP Top 10 2025: https://owasp.org/Top10/
- NIST SP 800-61 Rev. 3 Incident Response: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- NIST IR 8374 Rev. 1 Ransomware Risk Management: https://csrc.nist.gov/pubs/ir/8374/r1/final

---
**Governance note:** This document is a living plan. Feed ingestion, detection changes, and response automation must be reviewed, tested, and approved through the repository's human-governed release process.
