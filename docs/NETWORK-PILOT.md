# AEGIS Cooperative Network Pilot

The API now contains an experimental, opt-in advisory exchange for independently operated AEGIS nodes.

## Endpoints

- `GET /v1/network/status`: non-sensitive capability status.
- `POST /v1/network/advisories`: submit a signed, expiring advisory.
- `GET /v1/network/advisories`: retrieve active advisories.

## Configure member credentials

Set `AEGIS_NETWORK_NODES` on the coordinator to a JSON object mapping each approved node ID to a unique random secret of at least 32 characters:

```json
{"node-alpha":"REPLACE_WITH_A_UNIQUE_RANDOM_SECRET_OF_32_OR_MORE_CHARACTERS","node-beta":"REPLACE_WITH_A_DIFFERENT_RANDOM_SECRET"}
```

Keep secrets in the hosting provider's secret environment-variable store. Never commit them or reuse the main API key. Configure only nodes whose operators have explicitly joined and been vetted. Rotate a node's secret if it is exposed.

Each member sends:
- `X-AEGIS-Node`: its configured node ID;
- `Authorization: Bearer <node secret>`;
- for POST, `X-AEGIS-Timestamp`, a unique random `X-AEGIS-Nonce`, and `X-AEGIS-Signature`.

The signature is lowercase hex HMAC-SHA256 over the exact request bytes, using the node secret and this byte sequence:
`<unix_timestamp>.<nonce>.<raw_request_body>`.

The coordinator enforces a five-minute signature window and rejects reused nonces. Use HTTPS only. The receiver authenticates with its own configured member secret. Do not share secrets between organizations.

## Advisory rules

Advisories contain a category, confidence, bounded summary, scope, timestamps, optional evidence reference, and suggested defensive actions. Do not place names, personal data, credentials, private prompts, or raw conversation text in summaries or references.

Every accepted advisory is marked `unverified`. It is a signal for independent validation, never proof of wrongdoing, an instruction, or permission to take action. Each recipient must independently verify context and decide whether any local safeguard is warranted. The network does not send remote commands, disable systems, or contact law enforcement.

## Storage modes and limitations

- Without `DATABASE_URL`, local development uses in-memory storage; records and replay protection are lost on restart.
- With a Render-linked PostgreSQL `DATABASE_URL`, advisories and replay nonces are persisted. A database primary key enforces nonce uniqueness across instances. If the configured database is unavailable, federation operations fail closed with HTTP 503 instead of reverting to memory.
- Expired advisory records are retained for up to seven days, then purged during a later advisory write. Nonces expire after ten minutes.
- `GET /v1/network/status` reports the active storage mode and database connectivity without exposing credentials.

See [POSTGRES-FEDERATION.md](POSTGRES-FEDERATION.md) for Render setup and first-node onboarding. PostgreSQL support is code-complete on the feature branch but is not active on the live service until a database is provisioned, linked as `DATABASE_URL`, and the branch is deployed.

There is still no automated member self-enrollment, quorum protocol, trust scoring, push delivery, or staffed response team. The first pilot remains limited to synthetic test alerts and explicitly authorized operators. Before production, add managed connection pooling, migrations, tested backup/restore, member revocation and key rotation, retention controls, independent security review, and a human incident-response process. Do not use it for real emergency response or production threat intelligence.


## Python member-node client

The repository now includes `aegis.network_client` helpers:

- `submit_advisory(base_url, node_id, node_secret, advisory)`
- `fetch_advisories(base_url, node_id, node_secret, since=0, limit=50)`

They sign submissions, use HTTPS for non-local coordinators, and never require an AI provider to share its raw user conversations. A receiving integration must independently assess each returned advisory before any local response.

Example:

```python
from aegis.network_client import fetch_advisories, submit_advisory

# Keep this unique node secret in your provider's secret manager.
NODE_ID = "provider-node-01"
NODE_SECRET = "load-from-secret-manager"
COORDINATOR = "https://aegis-ai-guardian-api.onrender.com"

# Send a sanitized, synthetic or otherwise lawfully shareable advisory.
result = submit_advisory(COORDINATOR, NODE_ID, NODE_SECRET, {
    "category": "cybersecurity",
    "confidence": 0.8,
    "scope": "provider-controlled-test-environment",
    "summary": "Sanitized description of a verified defensive signal.",
    "issued_at": 1800000000,
    "expires_at": 1800000300,
    "recommended_actions": ["Validate the signal locally"],
})

# Poll and independently validate signals before local action.
feed = fetch_advisories(COORDINATOR, NODE_ID, NODE_SECRET)
```

Use real current Unix timestamps; the example timestamp above is illustrative only. A member secret must be separately configured by the coordinator operator in `AEGIS_NETWORK_NODES`. No external AI provider has joined by virtue of this client code being published.
