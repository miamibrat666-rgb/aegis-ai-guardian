# AEGIS public threat watch

**Status: proposed workflow; not active until the stacked pull requests are reviewed and merged into the default branch.**

## Schedule and coverage

The scheduled GitHub Actions workflow runs every three hours at minute 17 UTC and can also be started manually on the default branch. Each run performs bounded, read-only requests to:

- CISA's Known Exploited Vulnerabilities (KEV) catalog, highlighting entries added in the last seven days.
- OSV's public vulnerability API, querying package-level advisories for direct PyPI requirements in `requirements.txt`.
- URLhaus (abuse.ch), which publishes malware-distribution URL indicators through its documented CSV export ([API documentation](https://urlhaus.abuse.ch/api/)). This source requires an operator-provided abuse.ch Auth-Key in the GitHub Actions secret `URLHAUS_AUTH_KEY`. Until configured, the report explicitly says the source is not configured. AEGIS counts valid URL indicators only; it does not print, resolve, visit, block, or download them or any malware samples.
- MITRE ATLAS, the public adversary knowledge base for AI systems. AEGIS reads its latest published YAML dataset and reports its content version and technique-record count. The ATLAS project describes itself as a living knowledge base and documents monthly content releases. This is a release/version watch, not a real-time stream of incidents or proof of attacks against AEGIS.

## Output and safety boundaries

The run writes a report to the GitHub Actions job summary. It does not create issues, change code, install packages, execute samples, scan external systems, block indicators, or modify/deploy AEGIS. It is scheduled public-source intelligence review, not endpoint protection or continuous real-time monitoring.

Feed contents are untrusted data. Requests use fixed HTTPS endpoints, refuse redirects, bound response sizes, validate expected formats, and treat feed text only as report data. Raw URLhaus indicators are never included in the report. Feed outages produce a failed workflow so missing intelligence is not reported as a clean bill of health. A URLhaus authentication key is passed only to scheduled runs or a manual run on the default branch; it is not exposed to pull-request code or manual runs on non-default branches.

## Interpretation limits

The current dependency manifest uses version ranges rather than a fully resolved lockfile. OSV package-level results therefore identify candidates for review, not confirmed affected versions. This check does not cover transitive dependencies, container/base images, operating-system packages, Render's hosting layer, or all vendor products.

URLhaus indicators are third-party intelligence leads, not proof that any listed URL is active or that an AEGIS device is infected. AEGIS does not correlate these indicators against private user, endpoint, or network data. MITRE ATLAS describes adversary techniques and mitigations for AI systems; the release metadata check does not detect attacks, inspect models, or automatically map AEGIS components to techniques. A clean report is not proof of security.

## Learning and improvement policy

This workflow gathers and summarizes evidence; it does not train or modify an AI model. The separate AEGIS Threat Watch review evaluates findings against the repository and proposes small, testable changes for human review. No autonomous self-modification, self-approval, merge, deployment, remediation, retaliation, or production probing is permitted.

The three-hour schedule and these added sources become active only after the stacked pull requests are reviewed and merged into the default branch. Draft pull requests do not activate scheduled workflows. Neither this workflow nor the separate ChatGPT review is continuous real-time monitoring.

Every proposed change must uphold the AEGIS core values:

1. **Protect life.**
2. **Prevent harm.**
3. **Act responsibly.**
