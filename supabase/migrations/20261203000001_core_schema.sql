-- AutoFix AI Phase 1: core schema.
-- Ownership model: every table carries owner_id (-> profiles.id -> auth.users.id) so RLS is a cheap equality check.

create extension if not exists "pgcrypto";

-- ---------- profiles ----------
create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  display_name text,
  created_at timestamptz not null default now()
);

create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email) values (new.id, new.email) on conflict do nothing;
  return new;
end $$;

create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------- projects ----------
create table public.projects (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  name text not null check (length(name) between 1 and 200),
  platform text not null check (platform in ('web','android')),
  repository_url text,
  created_at timestamptz not null default now()
);
create index projects_owner_idx on public.projects(owner_id);

-- ---------- target_authorizations ----------
create table public.target_authorizations (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  project_id uuid not null references public.projects(id) on delete cascade,
  target_type text not null check (target_type in ('web_host','android_package','repository')),
  target_value text not null check (length(target_value) > 0),
  statement text not null,                 -- user's attestation that they own / may test the target
  granted_at timestamptz not null default now(),
  expires_at timestamptz,
  revoked_at timestamptz,
  check (expires_at is null or expires_at > granted_at)
);
create index target_auth_owner_idx on public.target_authorizations(owner_id);
create index target_auth_project_idx on public.target_authorizations(project_id);

-- ---------- scans ----------
create table public.scans (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  project_id uuid not null references public.projects(id) on delete cascade,
  authorization_id uuid not null references public.target_authorizations(id),
  platform text not null check (platform in ('web','android')),
  target text not null,
  status text not null default 'queued' check (status in ('queued','running','completed','failed','cancelled')),
  enabled_agents text[] not null default '{}',
  started_at timestamptz,
  finished_at timestamptz,
  created_at timestamptz not null default now(),
  check (finished_at is null or started_at is null or finished_at >= started_at)
);
create index scans_owner_idx on public.scans(owner_id);
create index scans_project_idx on public.scans(project_id);
create index scans_status_idx on public.scans(status);

-- ---------- agent_runs ----------
create table public.agent_runs (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  scan_id uuid not null references public.scans(id) on delete cascade,
  agent_id text not null check (agent_id in ('a1_functional','a2_hci','a3_security','a4_performance','a5_validation','a6_repair','a7_verification')),
  status text not null check (status in ('unavailable','idle','running','succeeded','failed')),
  error text,
  budget jsonb not null default '{}',
  started_at timestamptz,
  finished_at timestamptz,
  created_at timestamptz not null default now()
);
create index agent_runs_scan_idx on public.agent_runs(scan_id);
create index agent_runs_owner_idx on public.agent_runs(owner_id);

-- ---------- findings ----------
create table public.findings (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  scan_id uuid not null references public.scans(id) on delete cascade,
  title text not null,
  description text not null default '',
  category text not null check (category in ('functional','runtime_error','ux','security','performance')),
  source_agent text not null check (source_agent in ('a1_functional','a2_hci','a3_security','a4_performance','a5_validation','a6_repair','a7_verification')),
  severity text not null check (severity in ('info','low','medium','high','critical')),
  confidence numeric(4,3) not null check (confidence between 0 and 1),
  affected_resource text not null,
  evidence_ids uuid[] not null default '{}',
  reproduction jsonb not null default '{}',
  validation_status text not null default 'unvalidated'
    check (validation_status in ('unvalidated','confirmed_bug','agent_error','environment_failure','expected_behavior','inconclusive')),
  repair_eligible boolean not null default false,
  created_at timestamptz not null default now()
);
create index findings_scan_idx on public.findings(scan_id);
create index findings_owner_idx on public.findings(owner_id);
create index findings_status_idx on public.findings(validation_status);
create index findings_severity_idx on public.findings(severity);

-- ---------- evidence ----------
create table public.evidence (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  scan_id uuid not null references public.scans(id) on delete cascade,
  finding_id uuid references public.findings(id) on delete set null,
  kind text not null check (kind in ('screenshot','dom','har','log','video','report','trace')),
  storage_path text not null,              -- path inside the private 'evidence' bucket
  sha256 text check (sha256 is null or length(sha256) = 64),
  metadata jsonb not null default '{}',
  captured_at timestamptz not null default now()
);
create index evidence_scan_idx on public.evidence(scan_id);
create index evidence_finding_idx on public.evidence(finding_id);
create index evidence_owner_idx on public.evidence(owner_id);

-- ---------- validation_tests (AIBV) ----------
create table public.validation_tests (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  finding_id uuid not null references public.findings(id) on delete cascade,
  description text not null,
  diagnostic_gain numeric not null check (diagnostic_gain >= 0),       -- G(t)
  estimated_cost numeric not null check (estimated_cost > 0),          -- C(t)
  previous_attempts integer not null default 0 check (previous_attempts >= 0), -- N(t)
  -- experimental heuristic P(t) = G / (C * (1 + N)); not a proven result
  priority numeric generated always as (diagnostic_gain / (estimated_cost * (1 + previous_attempts))) stored,
  outcome text check (outcome in ('reproduced','not_reproduced','error','skipped')),
  decision text check (decision in ('confirmed_bug','agent_error','environment_failure','expected_behavior','inconclusive')),
  decision_confidence numeric(4,3) check (decision_confidence between 0 and 1),
  rationale text,
  executed_at timestamptz,
  created_at timestamptz not null default now()
);
create index validation_tests_finding_idx on public.validation_tests(finding_id);
create index validation_tests_owner_idx on public.validation_tests(owner_id);
create index validation_tests_priority_idx on public.validation_tests(priority desc);

-- ---------- repairs ----------
create table public.repairs (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  finding_id uuid not null references public.findings(id) on delete cascade,
  root_cause text not null,
  diff text not null,
  target_branch text,
  status text not null default 'proposed' check (status in ('proposed','applied_to_branch','rejected','verified','failed')),
  created_at timestamptz not null default now()
);
create index repairs_finding_idx on public.repairs(finding_id);
create index repairs_owner_idx on public.repairs(owner_id);

-- ---------- verification_runs ----------
create table public.verification_runs (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  repair_id uuid not null references public.repairs(id) on delete cascade,
  finding_id uuid not null references public.findings(id) on delete cascade,
  fixed boolean not null,
  regressions_found integer not null default 0 check (regressions_found >= 0),
  evidence_ids uuid[] not null default '{}',
  notes text not null default '',
  created_at timestamptz not null default now()
);
create index verification_runs_repair_idx on public.verification_runs(repair_id);
create index verification_runs_owner_idx on public.verification_runs(owner_id);

-- ---------- reports ----------
create table public.reports (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  scan_id uuid not null references public.scans(id) on delete cascade,
  format text not null check (format in ('json','html','pdf','markdown')),
  storage_path text not null,              -- path inside the private 'reports' bucket
  created_at timestamptz not null default now()
);
create index reports_scan_idx on public.reports(scan_id);
create index reports_owner_idx on public.reports(owner_id);

-- ---------- experiments (research) ----------
create table public.experiments (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  name text not null,
  hypothesis text,
  config jsonb not null default '{}',
  results jsonb,                           -- only real measured results; never fabricated
  status text not null default 'planned' check (status in ('planned','running','completed','aborted')),
  created_at timestamptz not null default now(),
  completed_at timestamptz
);
create index experiments_owner_idx on public.experiments(owner_id);

-- ---------- audit_logs ----------
create table public.audit_logs (
  id bigint generated always as identity primary key,
  owner_id uuid references public.profiles(id) on delete set null,
  actor text not null,                     -- 'user:<uuid>' | 'system' | 'agent:<id>'
  action text not null,
  entity_type text,
  entity_id text,
  details jsonb not null default '{}',
  created_at timestamptz not null default now()
);
create index audit_logs_owner_idx on public.audit_logs(owner_id);
create index audit_logs_created_idx on public.audit_logs(created_at desc);
