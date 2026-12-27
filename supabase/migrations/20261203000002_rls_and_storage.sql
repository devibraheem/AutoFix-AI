-- AutoFix AI Phase 1: Row Level Security + private storage policies.
-- Users may only see/modify their own rows. The backend uses the service-role key
-- (bypasses RLS) and must enforce ownership itself when acting for a user.

do $$
declare t text;
begin
  foreach t in array array[
    'projects','target_authorizations','scans','agent_runs','findings','evidence',
    'validation_tests','repairs','verification_runs','reports','experiments'
  ] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('create policy "%1$s_select_own" on public.%1$I for select to authenticated using (owner_id = auth.uid())', t);
    execute format('create policy "%1$s_insert_own" on public.%1$I for insert to authenticated with check (owner_id = auth.uid())', t);
    execute format('create policy "%1$s_update_own" on public.%1$I for update to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid())', t);
    execute format('create policy "%1$s_delete_own" on public.%1$I for delete to authenticated using (owner_id = auth.uid())', t);
  end loop;
end $$;

-- profiles: read/update own row only (rows are created by trigger)
alter table public.profiles enable row level security;
create policy profiles_select_own on public.profiles for select to authenticated using (id = auth.uid());
create policy profiles_update_own on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- audit_logs: users can read their own entries; no client writes (append-only, written by service role)
alter table public.audit_logs enable row level security;
create policy audit_logs_select_own on public.audit_logs for select to authenticated using (owner_id = auth.uid());

-- Scans must reference an authorization of the same owner/project that is active.
create or replace function public.enforce_scan_authorization() returns trigger
language plpgsql security definer set search_path = public as $$
declare a public.target_authorizations;
begin
  select * into a from public.target_authorizations where id = new.authorization_id;
  if a.id is null or a.owner_id <> new.owner_id or a.project_id <> new.project_id then
    raise exception 'authorization does not belong to this owner/project';
  end if;
  if a.revoked_at is not null or (a.expires_at is not null and a.expires_at < now()) then
    raise exception 'authorization is revoked or expired';
  end if;
  return new;
end $$;
create trigger scans_require_authorization before insert on public.scans
  for each row execute function public.enforce_scan_authorization();

-- ---------- private storage buckets ----------
insert into storage.buckets (id, name, public) values
  ('evidence','evidence',false),
  ('apks','apks',false),
  ('reports','reports',false)
on conflict (id) do update set public = false;

-- Object path convention: <owner_uuid>/<scan_uuid>/<file>. First folder must equal auth.uid().
do $$
declare b text;
begin
  foreach b in array array['evidence','apks','reports'] loop
    execute format('create policy "%1$s_select_own" on storage.objects for select to authenticated using (bucket_id = %2$L and (storage.foldername(name))[1] = auth.uid()::text)', b, b);
    execute format('create policy "%1$s_insert_own" on storage.objects for insert to authenticated with check (bucket_id = %2$L and (storage.foldername(name))[1] = auth.uid()::text)', b, b);
    execute format('create policy "%1$s_update_own" on storage.objects for update to authenticated using (bucket_id = %2$L and (storage.foldername(name))[1] = auth.uid()::text)', b, b);
    execute format('create policy "%1$s_delete_own" on storage.objects for delete to authenticated using (bucket_id = %2$L and (storage.foldername(name))[1] = auth.uid()::text)', b, b);
  end loop;
end $$;
