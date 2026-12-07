-- PHISHGUARD Stage 3 schema.
-- User-owned requests should use the caller's Supabase JWT (Authorization: Bearer)
-- so auth.uid() activates RLS. A server secret/service key bypasses RLS; if used
-- for an administrative operation, every query must still constrain user_id.
-- Raw submitted URLs, messages, screenshots, OCR text, and QR payloads have no
-- columns here and must not be copied into report_data.

create table if not exists public.profiles (
    id uuid primary key references auth.users(id) on delete cascade,
    display_name text,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create table if not exists public.analysis_reports (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null references auth.users(id) on delete cascade,
    analysis_type text not null check (analysis_type in ('url', 'message', 'screenshot')),
    classification text not null,
    risk_level text not null check (risk_level in ('low', 'guarded', 'medium', 'high', 'critical', 'inconclusive', 'needs_review')),
    risk_score smallint check (risk_score between 0 and 100),
    model_version text not null default '',
    summary jsonb not null default '{}'::jsonb,
    report_data jsonb not null default '{}'::jsonb,
    report_schema_version integer not null default 1 check (report_schema_version > 0),
    created_at timestamptz not null default now(),
    expires_at timestamptz not null
);

create index if not exists analysis_reports_user_created_idx
    on public.analysis_reports (user_id, created_at desc);
create index if not exists analysis_reports_expiry_idx
    on public.analysis_reports (expires_at);

alter table public.profiles enable row level security;
alter table public.analysis_reports enable row level security;

grant select, update on public.profiles to authenticated;
grant select, insert, delete on public.analysis_reports to authenticated;

drop policy if exists profiles_select_own on public.profiles;
create policy profiles_select_own on public.profiles
    for select to authenticated using ((select auth.uid()) = id);
drop policy if exists profiles_update_own on public.profiles;
create policy profiles_update_own on public.profiles
    for update to authenticated using ((select auth.uid()) = id)
    with check ((select auth.uid()) = id);

drop policy if exists reports_select_own on public.analysis_reports;
create policy reports_select_own on public.analysis_reports
    for select to authenticated using ((select auth.uid()) = user_id);
drop policy if exists reports_insert_own on public.analysis_reports;
create policy reports_insert_own on public.analysis_reports
    for insert to authenticated with check ((select auth.uid()) = user_id);
drop policy if exists reports_delete_own on public.analysis_reports;
create policy reports_delete_own on public.analysis_reports
    for delete to authenticated using ((select auth.uid()) = user_id);

-- No separate history table: the History API projects compact fields from
-- analysis_reports. Expiry is enforced by API reads and should also be purged
-- periodically with a scheduled database job in a later operations stage.
