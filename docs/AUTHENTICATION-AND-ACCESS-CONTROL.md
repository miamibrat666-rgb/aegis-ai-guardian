# AEGIS Authentication and Access-Control Baseline

**Status: proposed security baseline; not yet implemented or enforced.**

## Decision

Use phishing-resistant FIDO2/WebAuthn passkeys as the preferred human authentication method. Require user verification (device PIN or biometric) and verify the WebAuthn user-verification flag server-side. For privileged administrators and production approvers, prefer hardware security keys with a separately registered backup key. Do not treat SMS codes, email links, or manually entered OTPs as phishing-resistant equivalents.

This follows NIST SP 800-63B-4 and OWASP Passkey Security / Multifactor Authentication guidance. A passkey implementation is only as strong as its enrollment, recovery, session, and authorization lifecycle.

## Current AEGIS state

- The public FastAPI service currently authenticates API requests with one configured `AEGIS_API_KEY` bearer secret.
- Monitoring events additionally require a source-specific `X-AEGIS-Source-Token`.
- Federation nodes use configured node credentials and signed, timestamped, nonce-protected submissions.
- The static website has no user account, administrator console, passkey enrollment, or interactive login.
- The API key is machine-to-machine service authentication, not a human login or a complete identity system.
- There is no configured identity provider, user directory, durable session store, or credential lifecycle service in the current deployment.

Do not claim passkeys or MFA are active until the identity provider, relying-party verification, enrollment, recovery, and enforcement have been deployed and tested.

## Required target architecture

### 1. Human identity and passkeys

- Integrate a dedicated OpenID Connect (OIDC) identity provider; do not write a custom password or WebAuthn cryptographic implementation.
- Require FIDO2/WebAuthn passkeys with user verification for all administrator and production-approval accounts.
- Prefer device-bound hardware security keys for privileged roles; register at least two independently stored keys per administrator.
- If synced passkeys are permitted for ordinary users, explain their account-sync dependency and retain stronger hardware-key requirements for privileged operators.
- Disable password-only login for privileged roles. Any temporary exception must be explicitly time-limited, narrowly scoped, monitored, and approved.
- Enforce phishing-resistant MFA at the identity provider, not merely a frontend prompt.

### 2. OIDC token validation at the API

The API gateway must validate access tokens server-side:
- Signature using the issuer's published JWKS; allow only explicitly approved asymmetric algorithms.
- Exact issuer and API audience.
- Expiration and not-before claims, plus required subject and authorized role/scope claims.
- Key rotation and bounded JWKS caching.
- Reject unsigned tokens, algorithm confusion, wrong issuer/audience, expired tokens, and tokens missing required authorization claims.
- Never accept an ID token as an API access token.
- Do not put tokens in URLs, browser localStorage, logs, or error messages.

### 3. Machine-to-machine identity

- Keep service-to-service identity separate from human accounts.
- Replace the single shared API key over time with unique, scoped credentials per integration/client.
- Store only verifier hashes for opaque credentials; show secrets once at issuance.
- Support immediate revocation, rotation, expiry, least-privilege scopes, and per-credential rate limits.
- Prefer workload identity or mutually authenticated TLS where the hosting environment supports it.
- Preserve source-bound monitoring authentication; do not let one connector impersonate another.
- Never use a human administrator's passkey or session as a machine credential.

### 4. Sessions and browser security

- Use server-managed sessions or short-lived access tokens with refresh-token rotation and reuse detection.
- Browser session cookies must be Secure, HttpOnly, and SameSite; use CSRF protection for state-changing browser requests.
- Rotate session identifiers after authentication and privilege changes; revoke sessions on logout, credential removal, suspected compromise, and account disablement.
- Require fresh passkey user verification for sensitive actions, credential enrollment/removal, recovery changes, and production approval.
- Apply a restrictive Content Security Policy and prevent token exposure to client-side scripts.
- Never store bearer secrets or long-lived refresh tokens in localStorage.

### 5. Abuse resistance and recovery

- Rate-limit by account, credential, and network source; use progressive delays and risk signals.
- Avoid permanent account lockouts that attackers can weaponize for denial of service.
- Use generic login and recovery errors to prevent account enumeration.
- Notify users of new passkey enrollment, recovery changes, new sessions, and credential revocation.
- Recovery must not be weaker than normal authentication: require a second pre-registered hardware key or a high-assurance, independently reviewed recovery process.
- Provide single-use recovery codes only as a controlled fallback; store verifier hashes and require rotation after use.
- Do not use SMS, security questions, or email-only recovery as a substitute for phishing-resistant authentication.

### 6. Authorization and production safety

- Enforce role-based access control and least privilege on every protected API operation.
- Separate read-only analyst, operator, security administrator, and production approver permissions.
- Require two distinct authenticated people for client/mainframe production changes, with fresh passkey verification from both.
- Bind approvals to exact artifact/configuration digests; any change invalidates prior approval.
- Require verified backup/restore evidence and the isolated release gate before production promotion.
- Critical infrastructure remains read-only by default; authentication does not grant permission to issue OT/ICS control commands.

### 7. Audit and monitoring

Record security-relevant events such as successful/failed authentication, passkey enrollment/removal, recovery, session revocation, role changes, approval decisions, and credential rotation. Use opaque account/credential references; never log passwords, private keys, raw tokens, recovery codes, or full authorization headers. Protect audit records against modification and restrict access.

## Rollout gates

1. Select and approve an OIDC provider that supports WebAuthn/passkeys, hardware security keys, user verification enforcement, account recovery controls, and audit events. Confirm cost, data residency, availability, and terms before creating an account or enabling billing.
2. Define verified administrator identities and separate roles; no public self-registration.
3. Provision durable storage and secret management for user mapping, credential references, sessions, and revocation state. Do not rely on process-local memory for production authentication.
4. Implement and independently review OIDC/JWKS validation, authorization middleware, session/CSRF controls, and machine-credential lifecycle.
5. Test negative cases in an isolated environment: phishing-origin mismatch, invalid challenge, replay, expired/wrong-audience token, wrong issuer, revoked credential, missing user verification, account enumeration, CSRF, session fixation, token reuse, and recovery abuse.
6. Migrate service clients individually. Keep old machine credentials only during a documented, time-limited migration window; revoke them after verification.
7. Require independent review, successful ghost-environment checks, verified backup/restore, two-person approval, and explicit human production authorization before deployment.

## Standards and references

- NIST SP 800-63B-4, Digital Identity Guidelines: Authentication and Authenticator Management: https://csrc.nist.gov/pubs/sp/800/63/b/4/final
- OWASP Passkey Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html
- OWASP Multifactor Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet
- OWASP Authentication Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html

## Explicit limitations

This document is a target design, not a certification or deployed control. It does not create user accounts, configure an identity provider, enable passkeys, change Render settings, issue/revoke credentials, or alter production behavior. No provider has been selected and no paid service may be provisioned without explicit budget approval.


## Zero-cost provider assessment (December 2026)

The operator has required a hard $0 monthly budget. Do not start a paid trial, enter a payment method, create billable resources, or silently upgrade a plan.

Options reviewed against the current public plan/documentation:

- **Auth0 Free:** currently advertises $0, up to 25,000 monthly active users, and passkeys/passwordless authentication. However, its pricing places Pro MFA in paid plans, and free-plan behavior does not establish that AEGIS can enforce passkey-only login for privileged administrators. Treat it as a prototype candidate only, not as meeting the required privileged-login assurance without a verified tenant-level enforcement test.
- **Supabase Free:** currently advertises 50,000 monthly active users and basic MFA, but its passkey feature is explicitly experimental. Free projects may pause after a week of inactivity, so it is not an appropriate unqualified production identity dependency.
- **Keycloak:** open-source and supports WebAuthn/passkeys with configurable passwordless policies. The software license has no subscription fee, but a continuously available, securely maintained host and durable storage are still required. A free license does not mean free reliable hosting.

### Zero-cost decision

Do not connect a provider or change production login yet. Use **Keycloak as the first isolated development/evaluation candidate** because it provides control over WebAuthn passwordless policy without tying AEGIS to a paid identity subscription. This is not approval to deploy it publicly. First prove it can enforce user-verified passkeys, privileged-role policy, secure recovery, and OIDC access-token validation in a disposable local/CI environment. If a continuously available $0 host cannot be verified, keep it in test only and do not represent AEGIS as having production passkey login.

Auth0 Free and Supabase Free remain alternatives only if a test proves that their exact free-tier controls meet the privileged passkey-only requirement and the plan remains $0. Do not weaken the privileged authentication policy merely to fit a provider's free tier.

Official references:
- Auth0 pricing and included passkeys: https://auth0.com/pricing and https://auth0.com/faq
- Supabase passkeys (experimental): https://supabase.com/docs/guides/auth/passkeys
- Supabase free-tier limits: https://supabase.com/pricing
- Keycloak passkey support: https://www.keycloak.org/docs/latest/server_admin/

No account, tenant, provider, database, or hosting service has been created or connected. This assessment is a proposal; all production rollout gates above still apply.
