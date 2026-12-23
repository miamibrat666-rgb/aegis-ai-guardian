# AEGIS public threat watch

**Status: proposed workflow; not active until merged into the repository's default branch.**

## Schedule and coverage

The scheduled GitHub Actions workflow runs every three hours at minute 17 UTC and can also be started manually. Each run performs bounded, read-only requests to:

- CISA's Known Exploited Vulnerabilities (KEV) catalog, highlighting entries added in the last seven days.
- OSV's public vulnerability API, querying package-level advisories for direct PyPI requirements in `requirements.txt`.

The current workflow does **not** ingest a dedicated malware-intelligence feed or an AI-specific threat feed, and it does not detect malware on devices or inspect deployed systems. AI-enabled attacks may appear in general public reporting, but they are not a separately monitored source in this workflow. Those capabilities require a separately reviewed source list, scope, and tests before being represented as covered.

## Output and safety boundaries

The run writes a report to the GitHub Actions job summary. It does not create issues, change code, install packages, execute samples, scan external systems, or modify/deploy AEGIS. It is scheduled public-source intelligence review, not endpoint protection or continuous real-time monitoring.

Feed contents are untrusted data. The script uses fixed HTTPS endpoints, refuses redirects, bounds response sizes and record counts, validates expected schemas, and treats feed text only as report data. Feed outages produce a failed workflow so missing intelligence is not reported as a clean bill of health.

## Interpretation limits

The current dependency manifest uses version ranges rather than a fully resolved lockfile. OSV package-level results therefore identify candidates for review, not confirmed affected versions. This check does not yet cover transitive dependencies, container/base images, operating-system packages, Render's hosting layer, or all vendor products. A clean report is not proof of security.

## Learning and improvement policy

This workflow gathers and summarizes evidence; it does not train or modify an AI model. The separate AEGIS Threat Watch review evaluates findings against the repository and proposes small, testable changes for human review. No autonomous self-modification, self-approval, merge, deployment, remediation, retaliation, or production probing is permitted.

The three-hour workflow schedule begins only after this change is merged into the default branch. A draft pull request does not run scheduled workflows. The existing ChatGPT review is separate; neither mechanism is continuous real-time monitoring.

Every proposed change must uphold the AEGIS core values:

1. **Protect life.**
2. **Prevent harm.**
3. **Act responsibly.**
