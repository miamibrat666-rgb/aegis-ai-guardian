# AEGIS public threat watch

**Status: proposed workflow; not active until merged into the repository's default branch.**

## What it checks

The scheduled GitHub Actions workflow runs every six hours and can also be started manually. It performs read-only requests to:

- CISA's Known Exploited Vulnerabilities (KEV) catalog, highlighting entries added in the last seven days.
- OSV's public vulnerability API, querying package-level advisories for direct PyPI requirements in `requirements.txt`.

The run writes a report to the GitHub Actions job summary. It does not create issues, change code, install packages, execute samples, scan external systems, or modify/deploy AEGIS.

## Interpretation limits

The current dependency manifest uses version ranges rather than a fully resolved lockfile. OSV package-level results therefore identify candidates for review, not confirmed affected versions. This check does not yet cover transitive dependencies, container/base images, operating-system packages, Render's hosting layer, or all vendor products. A clean report is not proof of security.

Feed contents are untrusted data. The script uses fixed HTTPS endpoints, refuses redirects, bounds response sizes and record counts, validates expected schemas, and treats feed text only as report data. Feed outages produce a failed workflow so missing intelligence is not reported as a clean bill of health.

## Learning and improvement policy

This workflow gathers and summarizes evidence; it does not train or modify an AI model. The separate AEGIS Threat Watch review evaluates findings against the repository and proposes small, testable changes for human review. No autonomous self-modification, self-approval, merge, deployment, remediation, retaliation, or production probing is permitted.

Every proposed change must uphold the AEGIS core values:

1. **Protect life.**
2. **Prevent harm.**
3. **Act responsibly.**

The six-hour workflow schedule begins only after this change is merged into the default branch. A draft pull request does not run scheduled workflows. The existing ChatGPT review is daily because the current automation plan does not support hourly scheduling; neither mechanism is continuous real-time monitoring.
