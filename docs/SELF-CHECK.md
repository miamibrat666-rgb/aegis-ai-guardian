# AEGIS Self-Check Safety Net

The authenticated web API exposes two operational endpoints:

- `GET /v1/self-check`: checks whether the configured state directory is writable,
  whether a sufficiently long API key is configured, and whether the Python runtime
  is available. It returns statuses only; it never returns secret values.
- `POST /v1/self-repair`: after a separate operator approval, recreates/checks
  only the configured AEGIS state directory and verifies that it is writable.

Both endpoints require the ordinary bearer API key. The repair endpoint additionally
requires the separate `AEGIS_REPAIR_APPROVAL_TOKEN` environment variable (at least
32 characters), the `X-AEGIS-Repair-Approval` header, and JSON body
`{"confirm": true}`.

## Example

```bash
curl -H "Authorization: Bearer $AEGIS_API_KEY" \
  https://aegis-ai-guardian-api.onrender.com/v1/self-check
```

A repair must be explicitly approved by an authorized operator:

```bash
curl -X POST \
  -H "Authorization: Bearer $AEGIS_API_KEY" \
  -H "X-AEGIS-Repair-Approval: $AEGIS_REPAIR_APPROVAL_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"confirm": true}' \
  https://aegis-ai-guardian-api.onrender.com/v1/self-repair
```

## Safety boundaries

Self-repair is deliberately limited to making AEGIS's local state directory
available and writable. It cannot change safety policies, disable authentication,
rotate or reveal secrets, edit source code, deploy releases, delete audit records,
or modify another system. Missing secrets and runtime incompatibilities require
operator action. Never place API keys in a public webpage or browser storage.

This is an initial operational watchdog, not an independent security auditor.
It does not prove that the host, dependencies, or application are uncompromised.
Before production, add independent monitoring, signed releases, backups, external
alerting, and a reviewed recovery process.
