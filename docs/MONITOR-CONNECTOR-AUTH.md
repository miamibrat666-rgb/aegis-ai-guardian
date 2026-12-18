# Source-bound monitoring connector authentication

The monitoring ingestion endpoint requires two credentials:

1. The existing service-level `AEGIS_API_KEY` bearer token.
2. A per-source token supplied in `X-AEGIS-Source-Token`.

Configure `AEGIS_MONITOR_SOURCE_KEYS` as a JSON object mapping each authorized `source_id` to a unique, high-entropy random token of at least 32 characters. Example shape (use generated secrets; these example values are placeholders):

```json
{
  "connector-a": "<unique-random-secret-at-least-32-characters>",
  "connector-b": "<different-unique-random-secret-at-least-32-characters>"
}
```

Each connector must send its own token. A connector token is bound to the `source_id` in the normalized event. Unknown sources and incorrect tokens are rejected. Rate-limit buckets are derived per source credential rather than shared across all connectors.

Do not put real tokens in source control, issue comments, logs, or chat. Configure them only in the deployment secret manager. Rotate by replacing the token for that source and updating that connector together. Keep the service-level API key requirement as a separate outer gate.

If no valid source map is configured, monitoring ingestion returns a service-unavailable response rather than accepting a shared-key-only event. The alerts listing remains service-authenticated and read-only.

This is an initial single-process environment-variable implementation, not a full credential lifecycle system. It does not provide durable rotation history, independent secret storage, distributed rate limiting, or per-connector audit retention. PR #8's durable connector schema remains unimplemented and must not be described as active.
