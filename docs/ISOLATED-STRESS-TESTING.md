# Isolated AEGIS stress testing

## Scope

This suite runs only in GitHub Actions against synthetic data and the in-process FastAPI test client. It does not send requests to Render, scan networks, contact external AI providers, or interact with operational technology.

## Current stress checks

- Concurrent event ingestion with unique synthetic event identifiers.
- Bounded monitor retention (2,000 recent events / deduplication IDs and 500 alerts).
- Concurrent rate-limit enforcement (60 accepted requests per key per 60-second window).
- Oversized request-body rejection at the configured 128,000-byte limit.
- Security headers on successful and authorization-error responses.

## Run locally

```bash
pip install -r requirements.txt
pytest -q
```

## Interpretation and limits

A passing run establishes only that these bounded functional/concurrency assertions passed in that CI environment. It is not a production capacity benchmark, penetration test, certification, proof against denial-of-service, or evidence of safety for operational technology. The rate limiter and monitor are process-local and in-memory; multiple workers do not share their state. No production load or active security testing is authorized by this suite.

Before any production pilot, add an independently reviewed load profile, durable shared rate limiting, persistent/auditable event storage, operational monitoring, incident procedures, and a qualified security assessment. Any critical-infrastructure integration remains one-way/read-only telemetry with human-reviewed advisories and no control-plane commands.
