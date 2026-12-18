# Read-only threat intelligence feeds

AEGIS exposes two authenticated, on-demand intelligence lookups:

- `GET /v1/threat-intel/kev` retrieves the official CISA Known Exploited Vulnerabilities (KEV) JSON catalog from a fixed HTTPS URL. It returns validated CVE metadata and the source catalog release metadata.
- `POST /v1/threat-intel/osv` queries the OSV batch API for up to 50 caller-supplied package URLs (PURLs). Example request body: `{"packages":[{"purl":"pkg:pypi/requests@2.31.0"}]}`.

Both endpoints require the existing AEGIS bearer API key and use the API's rate limiter. The OSV endpoint accepts package identifiers, not arbitrary URLs. Neither endpoint accepts a caller-controlled feed URL, follows redirects, downloads package artifacts, runs malware, installs software, or executes feed-provided content.

## Trust and safety controls

- Fixed HTTPS upstream endpoints; redirects disabled.
- Bounded HTTP timeouts and response size, plus a maximum catalog/package count.
- Schema validation, strict CVE/vulnerability identifier checks, text length bounds, and control-character removal.
- No arbitrary URLs, shell commands, code execution, automatic blocking, remediation, or OT control.
- Results are advisory only and explicitly mark human review as required and automatic actions as false.
- Upstream failures return an error; AEGIS does not invent a clean bill of health or treat a failed feed as an empty feed.
- Feed responses are not persisted. Calls are on demand, not a background scheduler.

## Operator workflow

1. Maintain an authorized software inventory and query OSV with package URLs from that inventory.
2. Review CISA KEV entries for products actually present in the environment.
3. Verify applicability against vendor advisories, installed versions, exposure, and compensating controls.
4. Prioritize remediation using exploit evidence, asset criticality, and operational risk.
5. Have the system owner approve changes using established change-control and recovery procedures.

Do not treat a KEV match or OSV result alone as proof that a specific installation is vulnerable. This feature is a read-only intelligence connector, not an endpoint protection product, vulnerability scanner, SIEM, or certified security control.

## Current limitations

There is no scheduled polling, local inventory database, durable feed cache, signature verification beyond HTTPS transport, alert pipeline, or automatic matching against deployed assets. Add those only with explicit data-governance, availability, and operator-approval design. For critical infrastructure, use approved one-way telemetry and keep control systems outside AEGIS's command path.
