# AEGIS user-scoped workspace authorization

## Scope

This first workspace slice provides private user settings only. It does not
convert the operational service API into a browser API, expose monitoring
records, grant administrative roles, or authorize actions on behalf of users.

## Identity and authorization flow

1. The browser sends its Secure, HttpOnly AEGIS access cookie.
2. AEGIS asks Supabase Auth `/auth/v1/user` to validate that token and obtains
   the immutable Supabase subject ID. A client-supplied user ID is never trusted.
3. AEGIS forwards the user's access token and the public publishable key to
   Supabase PostgREST. It never uses a Supabase service-role/secret key.
4. PostgreSQL Row Level Security (RLS) checks `auth.uid() = user_id` for
   SELECT, INSERT, and UPDATE. The API's user filter is defense in depth; RLS
   is the database authorization boundary.
5. Cookie-authenticated writes require an exact same-origin HTTPS Origin.

## Supabase setup required

Apply `supabase/migrations/20261221000100_user_workspaces.sql` to the intended
Supabase project before using the endpoints. The migration creates one
settings row per Auth user, enables RLS, grants only SELECT/INSERT/UPDATE to
authenticated users, and installs an updated-at trigger. Anonymous users
receive no table privileges. Deleting an Auth user cascades deletion of that
user's workspace row.

The migration is not automatically applied by this application or by Render.
Verify the policies and grants in a non-production Supabase project first.

## API

- `GET /workspace/settings`: return the authenticated user's settings, or
  an empty object if no row exists.
- `PUT /workspace/settings`: create/update only the authenticated user's
  settings. The request accepts a `settings` object (maximum 16 KB); it does
  not accept a `user_id`.

Expired access cookies return 401. The browser should call `GET /auth/session`
first to refresh its session, then retry. This route intentionally does not
silently refresh credentials while performing a data write.

## Boundaries and limitations

- Existing `/v1/*` service endpoints continue to require their existing
  service-specific bearer credentials. A browser login is not a service key.
- Federation endpoints continue to require participating-node credentials.
- This is not a full dashboard, role/administrator system, organization
  membership model, or authorization layer for existing monitoring history.
- The workspace currently stores settings only, not secrets, raw prompts,
  credentials, or security-event records.
- Production enablement requires the Supabase migration to be applied and
  verified, CI to pass, independent review, and a staging test with two
  separate accounts proving neither can read or overwrite the other's row.
