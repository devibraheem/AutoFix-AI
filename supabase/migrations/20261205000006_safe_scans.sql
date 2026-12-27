-- AutoFix AI Phase 10: Safe Scan (read-only inspection of any public URL). One row per inspection; the report is stored as JSON.
-- Users read and delete their own rows (RLS); rows are written by the backend only (service role), after the URL passed the public-internet guard.

create table public.safe_scans (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  url text not null,
  final_url text,
  status text not null check (status in ('completed','unreachable')),
  level text check (level in ('no_strong_risk_signals','some_concerns','multiple_risk_signals')),
  report jsonb not null,
  created_at timestamptz not null default now()
);
create index safe_scans_owner_created_idx on public.safe_scans(owner_id, created_at desc);

alter table public.safe_scans enable row level security;
create policy safe_scans_select_own on public.safe_scans for select to authenticated using (owner_id = auth.uid());
create policy safe_scans_delete_own on public.safe_scans for delete to authenticated using (owner_id = auth.uid());
