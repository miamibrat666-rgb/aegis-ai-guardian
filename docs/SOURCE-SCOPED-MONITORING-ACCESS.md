# Source-scoped monitoring access

Status: proposed runtime change in draft PR. This does not replace the shared service credential or establish a complete human identity provider.

## Problem

Before this change, monitoring ingestion required both the service bearer key and a source-specific connector token, but `GET /v1/monitor/alerts` required only the shared service key and returned alerts from every configured source. A connector holding the service credential could therefore read other sources' alert metadata.

## Change

- Require `X-AEGIS-Source-ID` and `X-AEGIS-Source-Token` on alert listing.
- Validate the source identifier against the same bounded character set used by event metadata.
- Require the existing service bearer credential plus the source-specific token.
- Filter returned alerts to the authenticated source.
- Rate-limit by the source credential digest, not only the shared service key.
- Keep alert output advisory-only; no response action or OT command is introduced.

## Compatibility and deployment

This is a breaking API change for clients calling `GET /v1/monitor/alerts`: they must send both source headers in addition to Authorization. Existing event-ingestion clients already use the source token. Do not deploy until every legitimate alert reader has been identified and updated, and a staging compatibility test is complete.

## Remaining identity work

The service still uses a shared `AEGIS_API_KEY` as a second gate. This PR does not provide OIDC/OAuth user identities, tenant lifecycle, token rotation/revocation API, or role-based administrative access. Those require a separately reviewed identity-provider integration and operator-managed secret migration.

## Tests

Synthetic tests cover source A/B isolation, wrong source token rejection, and missing source identity. No real customer or infrastructure telemetry is used.

## Safety boundaries

Monitoring remains read-only. Alerts never authorize commands, shutdown, isolation, failover, configuration changes, or other physical/industrial actions. Human review and approved facility procedures remain mandatory.
