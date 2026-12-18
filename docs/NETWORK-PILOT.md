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

## Current limitations

This pilot stores advisories and replay-protection nonces in process memory. They are lost on restart or free-tier sleep, and separate instances do not share state. There is no durable database, member self-enrollment, quorum protocol, trust scoring, push delivery, or staffed response team. Do not use it for real emergency response or production threat intelligence.

The first pilot is suitable only for synthetic test alerts and a small number of explicitly authorized nodes. Before production, add durable storage with transactional nonce uniqueness, multi-instance coordination, key management, member revocation, audit retention/deletion controls, independent security review, and a human incident-response process.
