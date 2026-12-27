# AEGIS API security baseline

This is a defensive prototype, not a certified security product. It inspects only
text explicitly submitted by an authorized integrating client.

## Controls in the API

- Bearer authentication is mandatory; the server refuses inspection unless
  `AEGIS_API_KEY` is configured with at least 32 characters.
- The key is compared with a constant-time comparison. Rate-limit state stores
  only a SHA-256 identifier, never the raw key.
- A per-key in-memory limit allows 60 inspection requests per 60 seconds.
- A streaming ASGI middleware caps the complete request body at 128 KB, including chunked requests without `Content-Length`; trusted-host validation runs before body buffering.
- JSON request models reject unknown fields, and submitted text is limited to 100,000 characters.
- Trusted Host middleware rejects unexpected Host headers. Set
  `AEGIS_ALLOWED_HOSTS` to a comma-separated allowlist when using a custom domain.
- Security response headers disable content sniffing, framing, and caching.
- API documentation routes are disabled in the public service.
- The hosted API does not automatically isolate the entire shared service when
  a critical pattern matches. It returns a BLOCK decision instead, preventing
  one caller from trivially causing a persistent service-wide denial of service.
- Raw submitted text is not written to the AEGIS audit log; the prototype stores
  a text hash and decision metadata.

## Important limitations before public or emergency use

- The in-memory rate limiter resets on restart and is not shared across multiple
  instances. It is a prototype control, not an adequate distributed abuse barrier;
  add a shared Redis/Valkey limiter and upstream edge rate limits before scaling.
- All clients currently share one API key. Issue individual client credentials,
  support rotation/revocation, and audit access before onboarding multiple users.
- TLS is provided by the hosting platform; never send API keys over plain HTTP.
- Do not place secrets in Git, browser JavaScript, mobile apps, public issue
  reports, or chat. Browser/mobile clients should call through a trusted backend.
- The self-check endpoint is an operational smoke check, not an independent auditor.
  The repair endpoint only checks/creates the configured state directory and requires
  a separate operator token plus explicit confirmation. It cannot rewrite policies.
- Add independent penetration testing, dependency scanning, backup/restore
  drills, external alerting, and a documented incident-response process before production.
- A pattern match is not proof of intent or identity. Human review is required
  for serious escalations. This API does not automatically contact law enforcement.
- The free hosting tier may sleep or be unavailable. It is not suitable for
  emergency response or safety-critical reliance.

## Operator setup

In the Render service environment, set `AEGIS_API_KEY` to a randomly generated
secret with at least 32 characters. Keep it private and rotate it if exposed.
For a custom hostname, set `AEGIS_ALLOWED_HOSTS` to include that exact host.


## Government-threat coverage update (advisory event types)

The read-only monitor accepts additional normalized event categories reported by
an authorized endpoint, identity, network, or application security connector:

- `web_shell_detected`: possible web-shell persistence on a web server.
- `credential_material_exposure`: possible exposure of application keys, machine keys,
  tokens, or other credential material. Do not submit the secret itself.
- `suspicious_outbound_traffic`: unusual egress that may warrant exfiltration review.
- `security_control_disabled`: endpoint protection, logging, or another security control
  reported disabled or tampered with.
- `high_volume_automated_activity`: bursts of automation that may indicate agentic intrusion.

These categories improve alert vocabulary and correlation; they do not detect these
conditions by themselves. A separately authorized telemetry connector must make the
observation and submit only bounded metadata. AEGIS does not scan IIS, inspect machines,
collect memory, ingest raw logs, identify an attacker, block traffic, rotate credentials,
or execute containment. Alerts remain advisory, require human review, and set
`automatic_action=false`. Test with synthetic events only.


Additional current-campaign categories include `web_server_process_anomaly`
(for suspicious web-server worker behavior), `unpatched_critical_asset` (from an
approved vulnerability inventory source), and `lateral_movement_indicator`.
They are advisory indicators, not proof of compromise. AEGIS does not determine
whether a specific IIS/.NET server is vulnerable unless an authorized inventory
connector supplies that finding. Operators must use vendor patch guidance and
approved incident-response procedures; AEGIS does not patch or reboot systems.
