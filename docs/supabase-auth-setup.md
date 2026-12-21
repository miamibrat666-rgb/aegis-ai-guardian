# Supabase Auth setup for AEGIS

AEGIS uses Supabase Auth for email/password identity. The browser talks only to same-origin AEGIS routes. AEGIS keeps Supabase access and refresh tokens in Secure, HttpOnly, SameSite=Lax cookies; JavaScript never receives either token.

## Render environment

After reviewing and merging the authentication pull request, configure these two environment variables on the `aegis-ai-guardian-api` Render service:

- `SUPABASE_URL`: the Supabase project URL.
- `SUPABASE_PUBLISHABLE_KEY`: the project's publishable key (`sb_publishable_...`).

Do not configure or expose a Supabase secret key for this login flow. Do not put any secret key in Git, browser code, logs, or chat. The backend validates access tokens against Supabase Auth's `/auth/v1/user` endpoint using the publishable key.

## Supabase dashboard

1. Enable Email sign-in under Authentication providers.
2. Set the Site URL to `https://aegis-ai-guardian-api.onrender.com`.
3. Add `https://aegis-ai-guardian-api.onrender.com/login` to the allowed redirect URLs so password recovery can return to AEGIS.
4. Choose whether email confirmation is required. AEGIS displays a verification message when Supabase does not issue a session immediately after signup.
5. Configure SMTP/custom email delivery before relying on production signup or password recovery; the provider's default email limits may not suit a live application.

## Security behavior and current limits

- Passwords are submitted over HTTPS directly from the AEGIS page to its backend, then forwarded to Supabase Auth. AEGIS does not store or log passwords.
- Session tokens are placed in Secure, HttpOnly cookies and are not returned to browser JavaScript.
- The backend checks the session with Supabase Auth and refreshes expired access tokens using the refresh token.
- Password reset links must use the allow-listed redirect above. The recovery page reads the short-lived recovery token from the URL fragment, removes it from the address bar, validates it with Supabase Auth, and submits the new password over HTTPS; the token is never stored in browser storage.
- Authentication is not the same as authorization. This change signs users in, but it does not yet create a protected AEGIS dashboard or user-specific permissions for every existing API endpoint. Do not treat a successful sign-in as proof that all AEGIS services are protected.
- Configure and test this in a preview/staging deployment before enabling it for production users. Keep the existing service API-key controls until a separately reviewed authorization migration is complete.
