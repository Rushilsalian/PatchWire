-- Phase 2 Migration 005: Spec Watcher Vendor Seed, Snapshot Storage, Idempotency, Fan-Out, and pg_cron Schedule
-- Forward-only migration per GEMINI.md and docs/PRD.md.
-- Shared Supabase safe: strictly scoped to noesis_patchwire_* objects; never touches sibling noesis_* objects.

set search_path = public, extensions, pg_catalog;

-- ---------------------------------------------------------------------------
-- 1. Seed MVP Vendor: Stripe (ADR-001)
--    30-minute poll_interval_min keeps worst-case detection latency < 1 hour.
-- ---------------------------------------------------------------------------
insert into public.noesis_patchwire_vendors (
  slug,
  name,
  spec_url,
  changelog_url,
  spec_format,
  poll_interval_min
)
values (
  'stripe',
  'Stripe',
  'https://raw.githubusercontent.com/stripe/openapi/master/latest/openapi.spec3.json',
  'https://stripe.com/docs/changelog',
  'openapi',
  30
)
on conflict (slug) do update
  set name = excluded.name,
      spec_url = excluded.spec_url,
      changelog_url = excluded.changelog_url,
      spec_format = excluded.spec_format,
      poll_interval_min = excluded.poll_interval_min;

-- ---------------------------------------------------------------------------
-- 2. Private Storage Bucket & Scoped RLS Policies (noesis_patchwire_snapshots)
--    Guarded for minimal Postgres environments without Supabase Storage.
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
    on conflict (id) do nothing;
  end if;

  if exists (
    select 1
      from information_schema.tables
     where table_schema = 'storage'
       and table_name = 'objects'
  ) then
    begin
      if exists (select 1 from pg_roles where rolname = 'anon') then
        drop policy if exists noesis_patchwire_snapshots_deny_anon on storage.objects;
        create policy noesis_patchwire_snapshots_deny_anon
          on storage.objects
          as restrictive
          for all
          to anon
          using (bucket_id is distinct from 'noesis_patchwire_snapshots')
          with check (bucket_id is distinct from 'noesis_patchwire_snapshots');
      end if;

      if exists (select 1 from pg_roles where rolname = 'authenticated') then
        drop policy if exists noesis_patchwire_snapshots_deny_authenticated on storage.objects;
        create policy noesis_patchwire_snapshots_deny_authenticated
          on storage.objects
          as restrictive
          for all
          to authenticated
          using (bucket_id is distinct from 'noesis_patchwire_snapshots')
          with check (bucket_id is distinct from 'noesis_patchwire_snapshots');
      end if;
    exception
      when insufficient_privilege then
        raise notice 'storage.objects policy skipped due to table ownership (bucket public=false still enforced): %', sqlerrm;
    end;
  end if;
end
$$;

-- ---------------------------------------------------------------------------
-- 3. Idempotency Unique Indexes (scans & changes) and Grant Verification
-- ---------------------------------------------------------------------------
create unique index if not exists uq_noesis_patchwire_scans_repo_change
  on public.noesis_patchwire_scans (repo_id, change_id);

create unique index if not exists uq_noesis_patchwire_changes_dedupe
  on public.noesis_patchwire_changes (
    vendor_id,
    to_snapshot_id,
    kind,
    coalesce(method, ''),
    coalesce(path, ''),
    (detail->>'reason'),
    coalesce(detail->>'location', ''),
    coalesce(detail->>'entryId', '')
  );

grant select on
  public.noesis_patchwire_vendors,
  public.noesis_patchwire_spec_snapshots,
  public.noesis_patchwire_changes,
  public.noesis_patchwire_doc_chunks
  to noesis_app;

grant select, insert on
  public.noesis_patchwire_scans,
  public.noesis_patchwire_audit_log
  to noesis_worker;

-- ---------------------------------------------------------------------------
-- 4. Breaking Change Fan-Out Function (idempotent per (repo_id, change_id))
-- ---------------------------------------------------------------------------
create or replace function public.noesis_patchwire_fanout_breaking_change(
  p_change_id uuid
)
returns int
language plpgsql
security definer
set search_path = public, pgmq, extensions, pg_temp
as $$
declare
  v_vendor_id uuid;
  v_kind text;
  v_repo record;
  v_scan_id uuid;
  v_enqueued int := 0;
begin
  select c.vendor_id, c.kind
    into v_vendor_id, v_kind
    from public.noesis_patchwire_changes c
   where c.id = p_change_id;

  if not found or v_kind <> 'breaking' then
    return 0;
  end if;

  for v_repo in
    select r.id as repo_id, r.org_id
      from public.noesis_patchwire_repo_vendors rv
      join public.noesis_patchwire_repos r on r.id = rv.repo_id
      join public.noesis_patchwire_installations i
        on i.id = r.installation_id
       and i.org_id = r.org_id
     where rv.vendor_id = v_vendor_id
       and r.enabled = true
       and i.status = 'active'
     order by r.org_id, r.id
  loop
    v_scan_id := null;

    insert into public.noesis_patchwire_scans (
      org_id,
      repo_id,
      change_id,
      status
    )
    values (
      v_repo.org_id,
      v_repo.repo_id,
      p_change_id,
      'queued'
    )
    on conflict (repo_id, change_id) do nothing
    returning id into v_scan_id;

    if v_scan_id is not null then
      perform pgmq.send(
        'noesis_patchwire_jobs',
        jsonb_build_object(
          'type', 'scan_repo',
          'orgId', v_repo.org_id::text,
          'repoId', v_repo.repo_id::text,
          'changeId', p_change_id::text,
          'scanId', v_scan_id::text
        )
      );
      v_enqueued := v_enqueued + 1;
    end if;
  end loop;

  insert into public.noesis_patchwire_audit_log (
    org_id,
    actor_user_id,
    action,
    target_type,
    target_id,
    meta
  )
  values (
    null,
    null,
    'worker.fanout',
    'change',
    p_change_id::text,
    jsonb_build_object(
      'vendor_id', v_vendor_id::text,
      'enqueued', v_enqueued
    )
  );

  return v_enqueued;
end;
$$;

alter function public.noesis_patchwire_fanout_breaking_change(uuid) owner to postgres;
revoke all on function public.noesis_patchwire_fanout_breaking_change(uuid) from public;

do $$
declare
  r text;
begin
  foreach r in array array['anon', 'authenticated', 'noesis_app'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format(
        'revoke all on function public.noesis_patchwire_fanout_breaking_change(uuid) from %I',
        r
      );
    end if;
  end loop;
end
$$;

grant execute on function public.noesis_patchwire_fanout_breaking_change(uuid) to noesis_worker;

-- ---------------------------------------------------------------------------
-- 5. pg_cron + pg_net Trigger Helper & 30-Minute Schedule
--    Reads noesis_patchwire_supabase_url and noesis_patchwire_cron_secret
--    from vault.decrypted_secrets; fails safe with NOTICE if not provisioned.
-- ---------------------------------------------------------------------------
create or replace function public.noesis_patchwire_trigger_spec_watch()
returns bigint
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_base text;
  v_secret text;
  v_request_id bigint;
begin
  if pg_catalog.to_regclass('vault.decrypted_secrets') is null then
    raise notice 'noesis_patchwire_trigger_spec_watch: vault.decrypted_secrets not available; skipping.';
    return null;
  end if;

  select ds.decrypted_secret
    into v_base
    from vault.decrypted_secrets ds
   where ds.name = 'noesis_patchwire_supabase_url'
   limit 1;

  select ds.decrypted_secret
    into v_secret
    from vault.decrypted_secrets ds
   where ds.name = 'noesis_patchwire_cron_secret'
   limit 1;

  if v_base is null or v_base = '' or v_secret is null or v_secret = '' then
    raise notice 'noesis_patchwire_trigger_spec_watch: missing vault secrets (noesis_patchwire_supabase_url / noesis_patchwire_cron_secret); skipping.';
    return null;
  end if;

  if not exists (
    select 1
      from pg_catalog.pg_proc p
      join pg_catalog.pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'net'
       and p.proname = 'http_post'
  ) then
    raise notice 'noesis_patchwire_trigger_spec_watch: net.http_post not available; skipping.';
    return null;
  end if;

  select net.http_post(
    url := pg_catalog.rtrim(v_base, '/') || '/functions/v1/spec-watch',
    headers := pg_catalog.jsonb_build_object(
      'Content-Type', 'application/json',
      'x-patchwire-cron-secret', v_secret
    ),
    body := '{}'::jsonb
  )
  into v_request_id;

  return v_request_id;
end;
$$;

alter function public.noesis_patchwire_trigger_spec_watch() owner to postgres;
revoke all on function public.noesis_patchwire_trigger_spec_watch() from public;

do $$
declare
  r text;
begin
  foreach r in array array['anon', 'authenticated', 'noesis_app'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format(
        'revoke all on function public.noesis_patchwire_trigger_spec_watch() from %I',
        r
      );
    end if;
  end loop;
end
$$;

do $$
declare
  v_job_id bigint;
begin
  if exists (select 1 from pg_namespace where nspname = 'cron')
     and to_regclass('cron.job') is not null then
    for v_job_id in
      select jobid
        from cron.job
       where jobname = 'noesis_patchwire_spec_watch_cron'
    loop
      perform cron.unschedule(v_job_id);
    end loop;

    perform cron.schedule(
      'noesis_patchwire_spec_watch_cron',
      '*/30 * * * *',
      $cron$select public.noesis_patchwire_trigger_spec_watch();$cron$
    );
  else
    raise notice 'pg_cron schema/cron.job not available; skipping noesis_patchwire_spec_watch_cron schedule.';
  end if;
exception
  when undefined_table or undefined_function or insufficient_privilege then
    raise notice 'pg_cron unavailable or insufficient privilege (%); skipping noesis_patchwire_spec_watch_cron schedule.', sqlerrm;
end
$$;
