-- AutoFix AI Phase 8: product API support (live progress, idempotency, Android workers, APK ownership, retention).
-- Every user-owned table keeps owner_id + RLS (owner can only see/modify own rows). android_workers is platform state: read-only for users.

alter table public.profiles add column if not exists retention_days integer not null default 90 check (retention_days between 7 and 365);

alter table public.scans add column if not exists error text;
alter table public.scans add column if not exists idempotency_key text;
alter table public.scans add column if not exists request jsonb not null default '{}';        -- validated request (no secrets)
alter table public.scans add column if not exists progress jsonb not null default '{}';       -- {"agents": [...], "current_step": ...}
alter table public.scans add column if not exists counts jsonb;                               -- null until results exist
alter table public.scans add column if not exists queue_task_id text;
alter table public.scans add column if not exists report jsonb;                               -- final normalized report (private, owner-scoped)
create unique index if not exists scans_idempotency_idx on public.scans(owner_id, idempotency_key) where idempotency_key is not null;

alter table public.agent_runs add column if not exists findings_count integer;
alter table public.agent_runs add column if not exists detail text;
alter table public.agent_runs drop constraint if exists agent_runs_status_check;
alter table public.agent_runs add constraint agent_runs_status_check check (status in ('unavailable','idle','queued','running','succeeded','failed','skipped'));

alter table public.repairs add column if not exists scan_id uuid references public.scans(id) on delete cascade;
alter table public.repairs add column if not exists suggestion text;
alter table public.repairs add column if not exists approved_by_developer boolean not null default false;
alter table public.repairs add column if not exists security_change_approved boolean not null default false;
alter table public.repairs add column if not exists decided_at timestamptz;
create index if not exists repairs_scan_idx on public.repairs(scan_id);

create table if not exists public.scan_events (
  id bigint generated always as identity primary key,
  owner_id uuid not null references public.profiles(id) on delete cascade,
  scan_id uuid not null references public.scans(id) on delete cascade,
  seq integer not null,
  ts timestamptz not null default now(),
  agent_id text,
  type text not null,
  message text not null default '',
  unique (scan_id, seq)
);
create index if not exists scan_events_scan_idx on public.scan_events(scan_id, seq);
create index if not exists scan_events_owner_idx on public.scan_events(owner_id);

create table if not exists public.apks (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  sha256 text not null check (length(sha256) = 64),
  package text not null,
  version text,
  storage_path text not null,               -- path inside the private 'apks' bucket: <owner>/<sha256>.apk
  info jsonb not null default '{}',
  created_at timestamptz not null default now(),
  unique (owner_id, sha256)
);
create index if not exists apks_owner_idx on public.apks(owner_id);

create table if not exists public.android_workers (
  worker_id text primary key,
  last_seen timestamptz not null default now(),
  android_version text,
  device_model text,
  device_kind text,
  device_state text,
  environment jsonb not null default '{}',
  current_scan_id uuid references public.scans(id) on delete set null,
  current_phase text
);

-- RLS
alter table public.scan_events enable row level security;
alter table public.apks enable row level security;
alter table public.android_workers enable row level security;
do $$
declare t text;
begin
  foreach t in array array['scan_events','apks'] loop
    execute format('create policy "%1$s_select_own" on public.%1$I for select to authenticated using (owner_id = auth.uid())', t);
  end loop;
  -- scan_events are written by the backend only; users may read but not forge them. apks rows are written by the backend (it validates the file).
end $$;
create policy apks_delete_own on public.apks for delete to authenticated using (owner_id = auth.uid());
create policy android_workers_read on public.android_workers for select to authenticated using (true);

-- Users cannot forge findings/agent_runs/evidence/reports/validation rows: those come from the backend (service role). Reads stay owner-scoped.
do $$
declare t text;
begin
  foreach t in array array['agent_runs','findings','evidence','validation_tests','reports','verification_runs'] loop
    execute format('drop policy if exists "%1$s_insert_own" on public.%1$I', t);
    execute format('drop policy if exists "%1$s_update_own" on public.%1$I', t);
  end loop;
end $$;
