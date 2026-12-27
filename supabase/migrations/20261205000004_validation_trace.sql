-- AIBV traces store the engine's own vocabulary (decisions, per-test outcomes) and the full candidate list, so the research dashboard shows real values.
alter table public.validation_tests drop constraint if exists validation_tests_outcome_check;
alter table public.validation_tests drop constraint if exists validation_tests_decision_check;
alter table public.validation_tests add column if not exists test_id text;
alter table public.validation_tests add column if not exists scan_id uuid references public.scans(id) on delete cascade;
alter table public.validation_tests add column if not exists trace jsonb;      -- candidates, hypotheses before/after, details of this step
alter table public.validation_tests add column if not exists phase text;
alter table public.validation_tests add column if not exists seq integer;
create index if not exists validation_tests_scan_idx on public.validation_tests(scan_id);
-- one summary row per finding decision lives in scans.report; per-step rows are what this table holds.
