-- Phase 2 Migration 006: Spec Watcher Hardening & Public pgmq Send RPC
-- Remediates SEC-P2-04 and SEC-P2-06 (forward-only migration).

set search_path = public, extensions, pg_catalog;

-- ---------------------------------------------------------------------------
-- 1. Enforce private storage bucket even if bucket pre-existed (SEC-P2-06)
-- ---------------------------------------------------------------------------
do $$
begin
  if exists (
    select 1
      from information_schema.tables
     where table_schema = 'storage'
       and table_name = 'buckets'
  ) then
    insert into storage.buckets (id, name, public)
    values ('noesis_patchwire_snapshots', 'noesis_patchwire_snapshots', false)
    on conflict (id) do update
      set public = false;
  end if;
end
$$;

-- ---------------------------------------------------------------------------
-- 2. Harden search_path on fanout function (omit pg_temp)
-- ---------------------------------------------------------------------------
alter function public.noesis_patchwire_fanout_breaking_change(uuid)
  set search_path = public, pgmq, extensions;

-- ---------------------------------------------------------------------------
-- 3. Public wrapper RPC for spec-watch Edge Function -> pgmq.send (SEC-P2-04)
--    Validates queue_name = 'noesis_patchwire_jobs'; callable only by
--    service_role / noesis_worker.
-- ---------------------------------------------------------------------------
create or replace function public.noesis_patchwire_pgmq_send(
  queue_name text,
  msg jsonb
)
returns setof bigint
language plpgsql
security definer
set search_path = public, pgmq, extensions
as $$
begin
  if queue_name <> 'noesis_patchwire_jobs' then
    raise exception 'Unsupported queue name: %', queue_name
      using errcode = '42501';
  end if;

  return query select * from pgmq.send(queue_name, msg);
end;
$$;

alter function public.noesis_patchwire_pgmq_send(text, jsonb) owner to postgres;
revoke all on function public.noesis_patchwire_pgmq_send(text, jsonb) from public;

do $$
declare
  r text;
begin
  foreach r in array array['anon', 'authenticated', 'noesis_app'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format(
        'revoke all on function public.noesis_patchwire_pgmq_send(text, jsonb) from %I',
        r
      );
    end if;
  end loop;

  foreach r in array array['service_role', 'noesis_worker'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format(
        'grant execute on function public.noesis_patchwire_pgmq_send(text, jsonb) to %I',
        r
      );
    end if;
  end loop;
end
$$;

