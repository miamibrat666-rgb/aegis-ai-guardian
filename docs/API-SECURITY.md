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
  two distinct approver credentials plus explicit confirmation. It cannot rewrite policies.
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


## Layered self-protection proposal

The runtime adds defense-in-depth checks that fail closed when configured
credentials are reused or malformed:

1. **Identity boundary:** protected API routes require the service bearer
   credential; monitoring connectors additionally require a unique source token.
2. **Credential separation:** the API key, each connector token, and each
   repair-approver token must be distinct. Reuse causes protected API access to
   fail closed. Secrets are compared in memory and are never returned by the
   posture endpoint.
3. **Request boundary:** the API enforces a complete-body size limit, strict
   request models, trusted-host validation, and security response headers.
4. **Visibility:** authenticated `GET /v1/security/posture` reports only
   configuration statuses, never secret values. The authenticated self-check
   includes this report.
5. **Two-person recovery:** the limited local state-storage repair now requires
   two separately configured approver credentials, sent in
   `X-AEGIS-Repair-Approver-One` and `X-AEGIS-Repair-Approver-Two`. The
   approver tokens must be distinct from each other, the API key, and connector
   tokens. The former single `AEGIS_REPAIR_APPROVAL_TOKEN` is not accepted.
   Until both new credentials are configured, repair remains disabled. Distinct tokens alone do not prove two distinct human identities; production also needs a real identity provider and an approval audit.
6. **Response isolation:** API responses add Permissions-Policy and
   Cross-Origin-Resource-Policy headers. These apply to the API origin only;
   they do not configure the separate static website or the user's device.
   Cross-origin resource sharing remains unconfigured/denied by default.

### Configuration

- `AEGIS_API_KEY`: at least 32 characters.
- `AEGIS_MONITOR_SOURCE_KEYS`: optional JSON object mapping each source ID to
  its own unique token of at least 32 characters.
- `AEGIS_REPAIR_APPROVER_ONE_TOKEN` and
  `AEGIS_REPAIR_APPROVER_TWO_TOKEN`: two distinct tokens, each at least 32
  characters, held by different authorized people. Never reuse the API key or
  a connector token.
- `AEGIS_ALLOWED_HOSTS`: explicit comma-separated host allowlist; do not use
  wildcard hosts.

The public `/healthz` endpoint reports only `ok` or `degraded`, without exposing configuration details. Authenticated `/v1/self-check` and `/v1/security/posture` remain available for diagnosis during a degraded security posture; other protected operations fail closed.

The new checks are application-layer safeguards, not a hardware root of trust.
They do not protect a compromised hosting account, host administrator, runtime,
deployment pipeline, or secret store. They do not replace upstream WAF/DDoS
controls, distributed rate limiting, phishing-resistant human authentication,
independent backups, audit storage, or a security assessment. The free-host
prototype remains unsuitable for safety-critical or emergency reliance.
