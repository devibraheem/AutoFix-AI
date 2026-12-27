-- AutoFix AI Phase A (scalable crawling): a crawl is a saved job, so it can stop (server restart, time budget, user) and CONTINUE later from where it stopped.
-- crawl_jobs: one row per crawl (status, counters for the live dashboard, the waiting list of addresses = `state`).
-- crawl_pages: one row per page already read (compact parsed copy), appended as the crawl goes; nothing is re-fetched on resume.
-- Users read their own rows (RLS); rows are written by the backend only (service role).

create table public.crawl_jobs (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references public.profiles(id) on delete cascade,
  url text not null,
  status text not null default 'running' check (status in ('running','completed','partial','stopped','interrupted','failed')),
  counters jsonb not null default '{}'::jsonb,
  state jsonb not null default '{}'::jsonb,
  pages_saved integer not null default 0,
  segments integer not null default 1,
  safe_scan_id uuid references public.safe_scans(id) on delete set null,
  error text,
  heartbeat_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index crawl_jobs_owner_idx on public.crawl_jobs(owner_id, created_at desc);

create table public.crawl_pages (
  id bigint generated always as identity primary key,
  job_id uuid not null references public.crawl_jobs(id) on delete cascade,
  owner_id uuid not null references public.profiles(id) on delete cascade,
  data jsonb not null,
  created_at timestamptz not null default now()
);
create index crawl_pages_job_idx on public.crawl_pages(job_id, id);

alter table public.crawl_jobs enable row level security;
alter table public.crawl_pages enable row level security;
create policy crawl_jobs_select_own on public.crawl_jobs for select to authenticated using (owner_id = auth.uid());
create policy crawl_jobs_delete_own on public.crawl_jobs for delete to authenticated using (owner_id = auth.uid());
create policy crawl_pages_select_own on public.crawl_pages for select to authenticated using (owner_id = auth.uid());
