# Software inventory and vulnerability correlation

The authenticated endpoint `POST /v1/threat-intel/inventory` accepts an explicitly supplied list of 1–50 package URLs (PURLs), queries the fixed OSV batch API, fetches the fixed CISA Known Exploited Vulnerabilities catalog, and correlates CVE identifiers returned by OSV with CISA KEV entries.

Example request:

```json
{
  "packages": [
    {"purl": "pkg:pypi/requests@2.31.0"},
    {"purl": "pkg:npm/lodash@4.17.20"}
  ]
}
```

The endpoint requires the existing AEGIS bearer API key. It uses existing bounded HTTP clients, feed schema validation, request-body limits, and the API rate limiter. Package items must contain only a PURL. No arbitrary URL or command fields are accepted.

## Triage behavior

- An OSV finding whose CVE identifier or alias appears in CISA KEV is marked `known_exploited` and `high_review`.
- If the matching KEV entry also reports known ransomware campaign use, it is marked `urgent_review`.
- Other OSV findings are marked `review`.
- All findings remain advisory. No blocking, patching, package installation, device discovery, or automatic remediation occurs.

## Important limitations

The endpoint only assesses package identifiers explicitly submitted by an authorized operator. It is not an SBOM parser, endpoint scanner, software inventory agent, vulnerability scanner, or proof of exploitability. It does not infer whether vendor backports or deployment-specific mitigations are present. Operators must verify affected versions and vendor guidance before making changes.

The OSV and CISA feeds are fetched on demand. If either feed fails, the request fails rather than returning a misleading clean report. Feed results are not persisted. The endpoint does not create an asset inventory or retain package data.

For a production pilot, add signed SBOM ingestion, durable asset ownership and inventory storage, feed freshness tracking, independent review, and an approved remediation/change-management process. Do not connect this feature to production OT control paths.
