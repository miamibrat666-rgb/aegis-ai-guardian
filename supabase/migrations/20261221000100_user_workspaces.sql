-- AEGIS private per-user workspace settings.
-- Apply this migration in Supabase before enabling the workspace routes.
create table if not exists public.aegis_user_workspaces (
    user_id uuid primary key references auth.users (id) on delete cascade,
    settings jsonb not null default '{}'::jsonb
        check (jsonb_typeof(settings) = 'object'),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

alter table public.aegis_user_workspaces enable row level security;

revoke all on table public.aegis_user_workspaces from anon, authenticated;
grant select, insert, update on table public.aegis_user_workspaces to authenticated;

drop policy if exists "Users can read their own AEGIS workspace" on public.aegis_user_workspaces;
create policy "Users can read their own AEGIS workspace"
    on public.aegis_user_workspaces
    for select to authenticated
    using ((select auth.uid()) = user_id);

drop policy if exists "Users can create their own AEGIS workspace" on public.aegis_user_workspaces;
create policy "Users can create their own AEGIS workspace"
    on public.aegis_user_workspaces
    for insert to authenticated
    with check ((select auth.uid()) = user_id);

drop policy if exists "Users can update their own AEGIS workspace" on public.aegis_user_workspaces;
create policy "Users can update their own AEGIS workspace"
    on public.aegis_user_workspaces
    for update to authenticated
    using ((select auth.uid()) = user_id)
    with check ((select auth.uid()) = user_id);

create or replace function public.aegis_set_workspace_updated_at()
returns trigger
language plpgsql
set search_path = pg_catalog
as $$
begin
    new.updated_at = now();
    return new;
end;
$$;

revoke all on function public.aegis_set_workspace_updated_at() from public;

drop trigger if exists aegis_user_workspaces_updated_at on public.aegis_user_workspaces;
create trigger aegis_user_workspaces_updated_at
    before update on public.aegis_user_workspaces
    for each row execute function public.aegis_set_workspace_updated_at();
