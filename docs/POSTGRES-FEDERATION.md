# Durable AEGIS Federation Storage

## What this adds

When the API has a Render-linked PostgreSQL database exposed as `DATABASE_URL`, the federation coordinator stores advisories and replay-protection nonces in PostgreSQL. Nonce uniqueness is enforced by a database primary key, so separate API instances share replay protection. If the database is configured but unavailable, federation writes and reads fail closed with HTTP 503; they do not silently fall back to volatile memory.

Without `DATABASE_URL`, local development and tests retain the original in-memory mode. The public status endpoint identifies the active mode and reports database availability without exposing connection details.

Advisory payloads remain minimized and marked `unverified`. Expired advisory records are retained for up to seven days, then purged during a subsequent advisory write. Replay nonces are deleted after their ten-minute protection window.

## Render setup

1. Create a Managed PostgreSQL database in the same Render workspace and **Virginia** region as `aegis-ai-guardian-api`.
2. Choose a paid plan appropriate for a continuously operated pilot. Do not use a temporary free database for a service intended to preserve security event records.
3. Link the database to the API service using Render's database connection integration, exposing the **internal** connection string as `DATABASE_URL`. Keep the database and service in the same region; do not paste the connection URL into source control, issues, chat, or logs.
4. Deploy the branch after review/merge. The API creates the two required tables and indexes on first database use.
5. Check `GET /v1/network/status`. Expected fields include `durability: "postgresql"` and `database_status: "connected"`.
6. Confirm that a synthetic advisory remains available after an API restart, and that a repeated signed nonce is rejected even when sent to a different API instance.

The Render database connection string is a credential. Store it only in Render's secret environment configuration. Prefer the internal URL for services in the same region.

## First pilot member

Do not invent an external organization or enroll an AI provider without its operator's explicit consent. The first participant should be a separately operated test client under an identified human owner. Create a unique random secret (at least 32 characters) for that node, store it in the operator's secret manager, and add the corresponding node ID/secret mapping to `AEGIS_NETWORK_NODES` in Render. Never reuse `AEGIS_API_KEY` or another organization's credential.

Before using real alerts, run synthetic tests for:
- valid signed submission and retrieval;
- invalid signature;
- expired timestamp and advisory;
- replayed nonce, including across two API instances;
- unknown/removed node credentials;
- database outage (must fail closed);
- advisory expiry and seven-day retention cleanup.

A coordinator credential entry is not proof that a provider has joined. Participation must be separately agreed and documented. The network distributes advisory data only; it never sends remote commands or takes action on member systems.

## Operational limits

This is a small pilot implementation, not a production security platform. Before real-world incident use, add managed connection pooling, migrations, tested backup/restore, monitoring and alerting, member enrollment/revocation workflows, key rotation procedures, rate limits on federation endpoints, audit and retention policy review, independent penetration testing, and an accountable human response team. The existing Render free web-service tier may sleep while idle and is not suitable for emergency service.
