-- AutoFix AI Phase 9: real repair runs (A6 patch proposal + A7 independent verification) behind the Repair Center.
-- `repairs` keeps owner_id + RLS. Users read their own rows; every state change is written by the backend after an ownership check.

alter table public.repairs drop constraint if exists repairs_status_check;
alter table public.repairs add constraint repairs_status_check check (status in (
  'proposed','applied_to_branch','rejected','verified','failed',
  'queued','running','awaiting_approval','approved','branch_published','pull_request_created',
  'suggestions_only','manual_review_required','uncertain','ineligible','cancelled'));

alter table public.repairs add column if not exists run_id text;
alter table public.repairs add column if not exists source jsonb;            -- {kind, path|repo, base_branch}: no secrets (the GitHub token only lives in backend env)
alter table public.repairs add column if not exists app_spec jsonb;          -- build/test/start commands requested for verification
alter table public.repairs add column if not exists reason text;             -- why the run ended in this state (honest, human readable)
alter table public.repairs add column if not exists report jsonb;            -- sanitized engine report: attempts, baseline, verification, limitations
alter table public.repairs add column if not exists explanation text;
alter table public.repairs add column if not exists original_code text;
alter table public.repairs add column if not exists modified_code text;
alter table public.repairs add column if not exists changed_files text[] not null default '{}';
alter table public.repairs add column if not exists base_branch text;
alter table public.repairs add column if not exists base_commit text;
alter table public.repairs add column if not exists repair_branch text;
alter table public.repairs add column if not exists patch_commit text;
alter table public.repairs add column if not exists workspace_path text;     -- temporary clone kept on the worker host while awaiting approval; removed on reject/publish/purge
alter table public.repairs add column if not exists publication jsonb;
alter table public.repairs add column if not exists attestation boolean not null default false;
alter table public.repairs add column if not exists started_at timestamptz;
alter table public.repairs add column if not exists finished_at timestamptz;
create index if not exists repairs_status_idx on public.repairs(status);

alter table public.verification_runs add column if not exists scan_id uuid references public.scans(id) on delete cascade;
alter table public.verification_runs add column if not exists verdict text;
alter table public.verification_runs add column if not exists details jsonb;
