-- AutoFix AI: one unified scan. Every scan is a safe_scans row (read-only level, any public URL).
-- When the user attests authorization and the server policy allows the host, the same scan also gets a `scans` row
-- (orchestrator + A1..A5). The authorization trigger on `scans` is NOT changed: a scans row still needs an active authorization.
alter table public.safe_scans
  add column if not exists scan_id uuid references public.scans(id) on delete set null;
create index if not exists safe_scans_scan_idx on public.safe_scans(scan_id);
