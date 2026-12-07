-- Phase 1 Migration 003: RLS Enforcement, Least-Privilege Grants, and Auth RPCs

set search_path = public, extensions, pg_catalog;

-- ---------------------------------------------------------------------------
-- 1. Enable AND Force RLS on every noesis_patchwire_* table in public
-- ---------------------------------------------------------------------------
do $$
declare
  t text;
begin
  for t in
    select tablename
      from pg_tables
     where schemaname = 'public'
       and tablename like 'noesis_patchwire\_%'
  loop
    execute format('alter table public.%I enable row level security', t);
    execute format('alter table public.%I force row level security', t);
  end loop;
end
$$;

-- ---------------------------------------------------------------------------
-- 2. Revoke ALL from PUBLIC, anon, authenticated ONLY on noesis_patchwire_* objects
--    (preserves any sibling app objects on a shared Supabase database).
-- ---------------------------------------------------------------------------
do $$
declare
  obj record;
  r text;
begin
  for obj in
    select tablename as name
      from pg_tables
     where schemaname = 'public'
       and tablename like 'noesis\_patchwire\_%' escape '\'
  loop
    execute format('revoke all on table public.%I from public', obj.name);
    foreach r in array array['anon', 'authenticated'] loop
      if exists (select 1 from pg_roles where rolname = r) then
        execute format('revoke all on table public.%I from %I', obj.name, r);
      end if;
    end loop;
  end loop;

  for obj in
    select c.relname as name
      from pg_class c
      join pg_namespace n on n.oid = c.relnamespace
     where n.nspname = 'public'
       and c.relkind = 'S'
       and c.relname like 'noesis\_patchwire\_%' escape '\'
  loop
    execute format('revoke all on sequence public.%I from public', obj.name);
    foreach r in array array['anon', 'authenticated'] loop
      if exists (select 1 from pg_roles where rolname = r) then
        execute format('revoke all on sequence public.%I from %I', obj.name, r);
      end if;
    end loop;
  end loop;

  for obj in
    select p.oid::regprocedure as sig
      from pg_proc p
      join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'public'
       and p.proname like 'noesis\_patchwire\_%' escape '\'
  loop
    execute format('revoke all on function %s from public', obj.sig);
    foreach r in array array['anon', 'authenticated'] loop
      if exists (select 1 from pg_roles where rolname = r) then
        execute format('revoke all on function %s from %I', obj.sig, r);
      end if;
    end loop;
  end loop;
end
$$;

-- ---------------------------------------------------------------------------
-- 3. Global Tables (read-only for noesis_app, read/write for noesis_worker)
-- ---------------------------------------------------------------------------
grant select on
  public.noesis_patchwire_vendors,
  public.noesis_patchwire_spec_snapshots,
  public.noesis_patchwire_changes,
  public.noesis_patchwire_doc_chunks
  to noesis_app;

grant select, insert, update, delete on
  public.noesis_patchwire_vendors,
  public.noesis_patchwire_spec_snapshots,
  public.noesis_patchwire_changes,
  public.noesis_patchwire_doc_chunks
  to noesis_worker;

do $$
declare
  t text;
begin
  foreach t in array array[
    'noesis_patchwire_vendors',
    'noesis_patchwire_spec_snapshots',
    'noesis_patchwire_changes',
    'noesis_patchwire_doc_chunks'
  ] loop
    execute format('create policy global_select_app on public.%I for select to noesis_app using (true)', t);
    execute format('create policy global_select_worker on public.%I for select to noesis_worker using (true)', t);
    execute format('create policy global_insert_worker on public.%I for insert to noesis_worker with check (true)', t);
    execute format('create policy global_update_worker on public.%I for update to noesis_worker using (true) with check (true)', t);
    execute format('create policy global_delete_worker on public.%I for delete to noesis_worker using (true)', t);
  end loop;
end
$$;

-- ---------------------------------------------------------------------------
-- 4. Direct Tenant Tables with org_id (noesis_app and noesis_worker)
-- ---------------------------------------------------------------------------
grant select, insert, update, delete on
  public.noesis_patchwire_memberships,
  public.noesis_patchwire_installations,
  public.noesis_patchwire_repos,
  public.noesis_patchwire_scans,
  public.noesis_patchwire_fix_runs,
  public.noesis_patchwire_pull_requests
  to noesis_app, noesis_worker;

do $$
declare
  t text;
begin
  foreach t in array array[
    'noesis_patchwire_memberships',
    'noesis_patchwire_installations',
    'noesis_patchwire_repos',
    'noesis_patchwire_scans',
    'noesis_patchwire_fix_runs',
    'noesis_patchwire_pull_requests'
  ] loop
    execute format(
      'create policy org_select on public.%I for select to noesis_app, noesis_worker using (org_id = nullif(current_setting(''app.org_id'', true), '''')::uuid)',
      t
    );
    execute format(
      'create policy org_insert on public.%I for insert to noesis_app, noesis_worker with check (org_id = nullif(current_setting(''app.org_id'', true), '''')::uuid)',
      t
    );
    execute format(
      'create policy org_update on public.%I for update to noesis_app, noesis_worker using (org_id = nullif(current_setting(''app.org_id'', true), '''')::uuid) with check (org_id = nullif(current_setting(''app.org_id'', true), '''')::uuid)',
      t
    );
    execute format(
      'create policy org_delete on public.%I for delete to noesis_app, noesis_worker using (org_id = nullif(current_setting(''app.org_id'', true), '''')::uuid)',
      t
    );
  end loop;
end
$$;

-- ---------------------------------------------------------------------------
-- 5. noesis_patchwire_orgs (SELECT & UPDATE by app.org_id; no direct INSERT/DELETE)
-- ---------------------------------------------------------------------------
grant select, update on public.noesis_patchwire_orgs to noesis_app;
grant select on public.noesis_patchwire_orgs to noesis_worker;

create policy orgs_select on public.noesis_patchwire_orgs
  for select to noesis_app, noesis_worker
  using (id = nullif(current_setting('app.org_id', true), '')::uuid);

create policy orgs_update on public.noesis_patchwire_orgs
  for update to noesis_app
  using (id = nullif(current_setting('app.org_id', true), '')::uuid)
  with check (id = nullif(current_setting('app.org_id', true), '')::uuid);

-- ---------------------------------------------------------------------------
-- 6. noesis_patchwire_users (self or same-org member SELECT; self UPDATE; no direct INSERT/DELETE)
-- ---------------------------------------------------------------------------
grant select, update on public.noesis_patchwire_users to noesis_app;
grant select on public.noesis_patchwire_users to noesis_worker;

create policy users_select on public.noesis_patchwire_users
  for select to noesis_app, noesis_worker
  using (
    id = nullif(current_setting('app.user_id', true), '')::uuid
    or exists (
      select 1
        from public.noesis_patchwire_memberships m
       where m.user_id = noesis_patchwire_users.id
         and m.org_id = nullif(current_setting('app.org_id', true), '')::uuid
    )
  );

create policy users_update_self on public.noesis_patchwire_users
  for update to noesis_app
  using (id = nullif(current_setting('app.user_id', true), '')::uuid)
  with check (id = nullif(current_setting('app.user_id', true), '')::uuid);

-- ---------------------------------------------------------------------------
-- 7. noesis_patchwire_sessions (org_id + user_id scoped SELECT/UPDATE/DELETE; no direct INSERT)
-- ---------------------------------------------------------------------------
grant select, update, delete on public.noesis_patchwire_sessions to noesis_app;

create policy sessions_select on public.noesis_patchwire_sessions
  for select to noesis_app
  using (
    org_id = nullif(current_setting('app.org_id', true), '')::uuid
    and user_id = nullif(current_setting('app.user_id', true), '')::uuid
  );

create policy sessions_update on public.noesis_patchwire_sessions
  for update to noesis_app
  using (
    org_id = nullif(current_setting('app.org_id', true), '')::uuid
    and user_id = nullif(current_setting('app.user_id', true), '')::uuid
  )
  with check (
    org_id = nullif(current_setting('app.org_id', true), '')::uuid
    and user_id = nullif(current_setting('app.user_id', true), '')::uuid
  );

create policy sessions_delete on public.noesis_patchwire_sessions
  for delete to noesis_app
  using (
    org_id = nullif(current_setting('app.org_id', true), '')::uuid
    and user_id = nullif(current_setting('app.user_id', true), '')::uuid
  );

-- ---------------------------------------------------------------------------
-- 8. noesis_patchwire_audit_log (append-only; no UPDATE/DELETE)
-- ---------------------------------------------------------------------------
grant select, insert on public.noesis_patchwire_audit_log to noesis_app, noesis_worker;

create policy audit_select_app on public.noesis_patchwire_audit_log
  for select to noesis_app
  using (org_id = nullif(current_setting('app.org_id', true), '')::uuid);

create policy audit_insert_app on public.noesis_patchwire_audit_log
  for insert to noesis_app
  with check (org_id = nullif(current_setting('app.org_id', true), '')::uuid);

create policy audit_select_worker on public.noesis_patchwire_audit_log
  for select to noesis_worker
  using (org_id = nullif(current_setting('app.org_id', true), '')::uuid);

create policy audit_insert_worker on public.noesis_patchwire_audit_log
  for insert to noesis_worker
  with check (true);

-- ---------------------------------------------------------------------------
-- 9. noesis_patchwire_repo_vendors (no org_id column; scoped via join to repos)
-- ---------------------------------------------------------------------------
grant select, insert, update, delete on public.noesis_patchwire_repo_vendors to noesis_app, noesis_worker;

create policy repo_vendors_select on public.noesis_patchwire_repo_vendors
  for select to noesis_app, noesis_worker
  using (
    exists (
      select 1
        from public.noesis_patchwire_repos r
       where r.id = noesis_patchwire_repo_vendors.repo_id
         and r.org_id = nullif(current_setting('app.org_id', true), '')::uuid
    )
  );

create policy repo_vendors_insert on public.noesis_patchwire_repo_vendors
  for insert to noesis_app, noesis_worker
  with check (
    exists (
      select 1
        from public.noesis_patchwire_repos r
       where r.id = noesis_patchwire_repo_vendors.repo_id
         and r.org_id = nullif(current_setting('app.org_id', true), '')::uuid
    )
  );

create policy repo_vendors_update on public.noesis_patchwire_repo_vendors
  for update to noesis_app, noesis_worker
  using (
    exists (
      select 1
        from public.noesis_patchwire_repos r
       where r.id = noesis_patchwire_repo_vendors.repo_id
         and r.org_id = nullif(current_setting('app.org_id', true), '')::uuid
    )
  )
  with check (
    exists (
      select 1
        from public.noesis_patchwire_repos r
       where r.id = noesis_patchwire_repo_vendors.repo_id
         and r.org_id = nullif(current_setting('app.org_id', true), '')::uuid
    )
  );

create policy repo_vendors_delete on public.noesis_patchwire_repo_vendors
  for delete to noesis_app, noesis_worker
  using (
    exists (
      select 1
        from public.noesis_patchwire_repos r
       where r.id = noesis_patchwire_repo_vendors.repo_id
         and r.org_id = nullif(current_setting('app.org_id', true), '')::uuid
    )
  );

-- ---------------------------------------------------------------------------
-- 10. noesis_patchwire_auth_otps (no direct table privileges; deny-all policy)
-- ---------------------------------------------------------------------------
-- No grants to noesis_app, noesis_worker, anon, authenticated, or PUBLIC.
create policy auth_otps_deny_all on public.noesis_patchwire_auth_otps
  for all to public
  using (false)
  with check (false);

-- ---------------------------------------------------------------------------
-- 11. Narrow SECURITY DEFINER Auth RPCs (owned by postgres, locked search_path)
-- ---------------------------------------------------------------------------

-- 11.1 Count recent OTP requests by email and IP for rate limiting
create or replace function public.noesis_patchwire_auth_count_recent_otps(
  p_email citext,
  p_ip inet,
  p_since timestamptz
)
returns table(email_count int, ip_count int)
language sql
security definer
set search_path = public, extensions, pg_temp
as $$
  select
    coalesce(count(*) filter (where o.email = p_email), 0)::int as email_count,
    coalesce(count(*) filter (where p_ip is not null and o.ip = p_ip), 0)::int as ip_count
  from public.noesis_patchwire_auth_otps o
  where o.created_at >= p_since
    and (o.email = p_email or (p_ip is not null and o.ip = p_ip));
$$;

-- 11.2 Create OTP record and write auth.otp.sent audit log
create or replace function public.noesis_patchwire_auth_create_otp(
  p_email citext,
  p_code_hash text,
  p_ip inet,
  p_expires_at timestamptz
)
returns uuid
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_otp_id uuid;
  v_user_id uuid;
  v_org_id uuid;
begin
  insert into public.noesis_patchwire_auth_otps as o (
    email, purpose, code_hash, ip, expires_at
  ) values (
    p_email, 'login', p_code_hash, p_ip, p_expires_at
  )
  returning o.id into v_otp_id;

  select u.id into v_user_id
    from public.noesis_patchwire_users u
   where u.email = p_email
   limit 1;

  if v_user_id is not null then
    select m.org_id into v_org_id
      from public.noesis_patchwire_memberships m
     where m.user_id = v_user_id
     order by m.created_at asc
     limit 1;
  end if;

  insert into public.noesis_patchwire_audit_log (
    org_id, actor_user_id, action, target_type, target_id, meta
  ) values (
    v_org_id,
    v_user_id,
    'auth.otp.sent',
    'auth_otp',
    v_otp_id::text,
    jsonb_strip_nulls(jsonb_build_object('ip', host(p_ip)))
  );

  return v_otp_id;
end;
$$;

-- 11.3 Fetch latest OTP row for email (only hash & verification metadata)
create or replace function public.noesis_patchwire_auth_get_latest_otp(
  p_email citext
)
returns table(
  id uuid,
  code_hash text,
  attempts int,
  expires_at timestamptz,
  consumed_at timestamptz
)
language sql
security definer
set search_path = public, extensions, pg_temp
as $$
  select o.id, o.code_hash, o.attempts, o.expires_at, o.consumed_at
    from public.noesis_patchwire_auth_otps o
   where o.email = p_email
     and o.purpose = 'login'
   order by o.created_at desc, o.id desc
   limit 1;
$$;

-- 11.4 Increment failed OTP attempt count and log auth.otp.failed
create or replace function public.noesis_patchwire_auth_increment_otp_attempts(
  p_otp_id uuid
)
returns int
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_attempts int;
  v_email citext;
  v_user_id uuid;
  v_org_id uuid;
begin
  update public.noesis_patchwire_auth_otps o
     set attempts = o.attempts + 1
   where o.id = p_otp_id
  returning o.attempts, o.email into v_attempts, v_email;

  if v_attempts is null then
    return null;
  end if;

  select u.id into v_user_id
    from public.noesis_patchwire_users u
   where u.email = v_email
   limit 1;

  if v_user_id is not null then
    select m.org_id into v_org_id
      from public.noesis_patchwire_memberships m
     where m.user_id = v_user_id
     order by m.created_at asc
     limit 1;
  end if;

  insert into public.noesis_patchwire_audit_log (
    org_id, actor_user_id, action, target_type, target_id, meta
  ) values (
    v_org_id,
    v_user_id,
    'auth.otp.failed',
    'auth_otp',
    p_otp_id::text,
    jsonb_build_object('attempts', v_attempts)
  );

  return v_attempts;
end;
$$;

-- 11.5 Atomically consume OTP, upsert user, ensure first org/membership, create session
create or replace function public.noesis_patchwire_auth_consume_otp_and_login(
  p_otp_id uuid,
  p_email citext,
  p_refresh_hash text,
  p_user_agent text,
  p_ip inet,
  p_session_expires_at timestamptz
)
returns table(
  user_id uuid,
  email text,
  name text,
  user_status text,
  org_id uuid,
  org_name text,
  org_slug text,
  org_plan text,
  role text,
  session_id uuid,
  family_id uuid
)
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
#variable_conflict use_column
declare
  v_consumed_id uuid;
  v_user_id uuid;
  v_email text;
  v_name text;
  v_user_status text;
  v_org_id uuid;
  v_org_name text;
  v_org_slug text;
  v_org_plan text;
  v_role text;
  v_session_id uuid;
  v_family_id uuid;
  v_local text;
  v_base_slug text;
begin
  update public.noesis_patchwire_auth_otps o
     set consumed_at = now()
   where o.id = p_otp_id
     and o.email = p_email
     and o.consumed_at is null
     and o.expires_at > now()
     and o.attempts < 5
  returning o.id into v_consumed_id;

  if v_consumed_id is null then
    return;
  end if;

  insert into public.noesis_patchwire_users as u (email, last_login_at)
  values (p_email, now())
  on conflict (email) do update
    set last_login_at = case
      when u.status = 'active' then now()
      else u.last_login_at
    end
  returning
    u.id,
    u.email::text,
    u.name,
    u.status
  into v_user_id, v_email, v_name, v_user_status;

  if v_user_status <> 'active' then
    return query select
      v_user_id,
      v_email,
      v_name,
      v_user_status,
      null::uuid,
      null::text,
      null::text,
      null::text,
      null::text,
      null::uuid,
      null::uuid;
    return;
  end if;

  select o.id, o.name, o.slug, o.plan, m.role
    into v_org_id, v_org_name, v_org_slug, v_org_plan, v_role
    from public.noesis_patchwire_memberships m
    join public.noesis_patchwire_orgs o on o.id = m.org_id
   where m.user_id = v_user_id
   order by m.created_at asc, o.created_at asc
   limit 1;

  if v_org_id is null then
    v_local := split_part(v_email, '@', 1);
    v_org_name := coalesce(nullif(v_local, ''), 'Personal') || '''s Org';
    v_base_slug := trim(both '-' from regexp_replace(lower(coalesce(nullif(v_local, ''), 'org')), '[^a-z0-9]+', '-', 'g'));
    if v_base_slug = '' then
      v_base_slug := 'org';
    end if;
    v_org_slug := left(v_base_slug, 40) || '-' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 8);

    insert into public.noesis_patchwire_orgs as org (name, slug, plan)
    values (v_org_name, v_org_slug, 'free')
    returning org.id, org.name, org.slug, org.plan
    into v_org_id, v_org_name, v_org_slug, v_org_plan;

    insert into public.noesis_patchwire_memberships (org_id, user_id, role)
    values (v_org_id, v_user_id, 'owner');

    v_role := 'owner';
  end if;

  v_family_id := gen_random_uuid();

  insert into public.noesis_patchwire_sessions as s (
    user_id, org_id, family_id, refresh_hash, user_agent, ip, expires_at
  ) values (
    v_user_id, v_org_id, v_family_id, p_refresh_hash, p_user_agent, p_ip, p_session_expires_at
  )
  returning s.id into v_session_id;

  insert into public.noesis_patchwire_audit_log (
    org_id, actor_user_id, action, target_type, target_id, meta
  ) values (
    v_org_id,
    v_user_id,
    'auth.otp.verified',
    'session',
    v_session_id::text,
    jsonb_strip_nulls(
      jsonb_build_object(
        'otp_id', p_otp_id::text,
        'family_id', v_family_id::text,
        'ip', host(p_ip)
      )
    )
  );

  return query select
    v_user_id,
    v_email,
    v_name,
    v_user_status,
    v_org_id,
    v_org_name,
    v_org_slug,
    v_org_plan,
    v_role,
    v_session_id,
    v_family_id;
end;
$$;

-- 11.6 Rotate refresh session atomically with reuse detection & family revocation
create or replace function public.noesis_patchwire_auth_rotate_session(
  p_refresh_hash text,
  p_new_refresh_hash text,
  p_user_agent text,
  p_ip inet,
  p_new_expires_at timestamptz
)
returns table(
  outcome text,
  user_id uuid,
  email text,
  name text,
  user_status text,
  org_id uuid,
  org_name text,
  org_slug text,
  org_plan text,
  role text,
  session_id uuid,
  family_id uuid
)
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
#variable_conflict use_column
declare
  v_sess record;
  v_user_email text;
  v_user_name text;
  v_user_status text;
  v_org_name text;
  v_org_slug text;
  v_org_plan text;
  v_role text;
  v_new_session_id uuid;
begin
  select s.*
    into v_sess
    from public.noesis_patchwire_sessions s
   where s.refresh_hash = p_refresh_hash
   for update;

  if not found then
    return query select
      'not_found'::text,
      null::uuid, null::text, null::text, null::text,
      null::uuid, null::text, null::text, null::text, null::text,
      null::uuid, null::uuid;
    return;
  end if;

  if v_sess.revoked_at is not null then
    update public.noesis_patchwire_sessions s
       set revoked_at = now()
     where s.family_id = v_sess.family_id
       and s.revoked_at is null;

    insert into public.noesis_patchwire_audit_log (
      org_id, actor_user_id, action, target_type, target_id, meta
    ) values (
      v_sess.org_id,
      v_sess.user_id,
      'auth.session.reuse_detected',
      'session_family',
      v_sess.family_id::text,
      jsonb_strip_nulls(
        jsonb_build_object(
          'reused_session_id', v_sess.id::text,
          'ip', host(p_ip)
        )
      )
    );

    return query select
      'reused'::text,
      v_sess.user_id, null::text, null::text, null::text,
      v_sess.org_id, null::text, null::text, null::text, null::text,
      v_sess.id, v_sess.family_id;
    return;
  end if;

  if v_sess.expires_at <= now() then
    return query select
      'expired'::text,
      v_sess.user_id, null::text, null::text, null::text,
      v_sess.org_id, null::text, null::text, null::text, null::text,
      v_sess.id, v_sess.family_id;
    return;
  end if;

  select u.email::text, u.name, u.status, o.name, o.slug, o.plan, m.role
    into v_user_email, v_user_name, v_user_status, v_org_name, v_org_slug, v_org_plan, v_role
    from public.noesis_patchwire_users u
    join public.noesis_patchwire_memberships m on m.user_id = u.id and m.org_id = v_sess.org_id
    join public.noesis_patchwire_orgs o on o.id = m.org_id
   where u.id = v_sess.user_id;

  if not found or v_user_status <> 'active' then
    update public.noesis_patchwire_sessions s
       set revoked_at = now()
     where s.id = v_sess.id
       and s.revoked_at is null;

    return query select
      'not_found'::text,
      v_sess.user_id, v_user_email, v_user_name, v_user_status,
      v_sess.org_id, null::text, null::text, null::text, null::text,
      null::uuid, v_sess.family_id;
    return;
  end if;

  update public.noesis_patchwire_sessions s
     set revoked_at = now()
   where s.id = v_sess.id;

  insert into public.noesis_patchwire_sessions as s (
    user_id, org_id, family_id, rotated_from, refresh_hash, user_agent, ip, expires_at
  ) values (
    v_sess.user_id,
    v_sess.org_id,
    v_sess.family_id,
    v_sess.id,
    p_new_refresh_hash,
    p_user_agent,
    p_ip,
    p_new_expires_at
  )
  returning s.id into v_new_session_id;

  insert into public.noesis_patchwire_audit_log (
    org_id, actor_user_id, action, target_type, target_id, meta
  ) values (
    v_sess.org_id,
    v_sess.user_id,
    'auth.session.refreshed',
    'session',
    v_new_session_id::text,
    jsonb_strip_nulls(
      jsonb_build_object(
        'rotated_from', v_sess.id::text,
        'family_id', v_sess.family_id::text,
        'ip', host(p_ip)
      )
    )
  );

  return query select
    'ok'::text,
    v_sess.user_id,
    v_user_email,
    v_user_name,
    v_user_status,
    v_sess.org_id,
    v_org_name,
    v_org_slug,
    v_org_plan,
    v_role,
    v_new_session_id,
    v_sess.family_id;
end;
$$;

-- 11.7 Revoke entire session family on logout and log auth.session.logged_out
create or replace function public.noesis_patchwire_auth_revoke_family(
  p_session_id uuid,
  p_user_id uuid,
  p_org_id uuid
)
returns void
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_family_id uuid;
begin
  select s.family_id
    into v_family_id
    from public.noesis_patchwire_sessions s
   where s.id = p_session_id
     and s.user_id = p_user_id
     and s.org_id = p_org_id;

  if v_family_id is null then
    return;
  end if;

  update public.noesis_patchwire_sessions s
     set revoked_at = now()
   where s.family_id = v_family_id
     and s.user_id = p_user_id
     and s.org_id = p_org_id
     and s.revoked_at is null;

  insert into public.noesis_patchwire_audit_log (
    org_id, actor_user_id, action, target_type, target_id, meta
  ) values (
    p_org_id,
    p_user_id,
    'auth.session.logged_out',
    'session_family',
    v_family_id::text,
    jsonb_build_object('session_id', p_session_id::text)
  );
end;
$$;

-- 11.8 Check whether an access JWT's session id is still active and unrevoked
create or replace function public.noesis_patchwire_auth_check_session(
  p_session_id uuid,
  p_user_id uuid,
  p_org_id uuid
)
returns boolean
language sql
security definer
set search_path = public, extensions, pg_temp
as $$
  select exists (
    select 1
      from public.noesis_patchwire_sessions s
     where s.id = p_session_id
       and s.user_id = p_user_id
       and s.org_id = p_org_id
       and s.revoked_at is null
       and s.expires_at > now()
  );
$$;

-- Ensure postgres ownership and least-privilege EXECUTE grants for auth RPCs
alter function public.noesis_patchwire_auth_count_recent_otps(citext, inet, timestamptz) owner to postgres;
alter function public.noesis_patchwire_auth_create_otp(citext, text, inet, timestamptz) owner to postgres;
alter function public.noesis_patchwire_auth_get_latest_otp(citext) owner to postgres;
alter function public.noesis_patchwire_auth_increment_otp_attempts(uuid) owner to postgres;
alter function public.noesis_patchwire_auth_consume_otp_and_login(uuid, citext, text, text, inet, timestamptz) owner to postgres;
alter function public.noesis_patchwire_auth_rotate_session(text, text, text, inet, timestamptz) owner to postgres;
alter function public.noesis_patchwire_auth_revoke_family(uuid, uuid, uuid) owner to postgres;
alter function public.noesis_patchwire_auth_check_session(uuid, uuid, uuid) owner to postgres;

revoke all on function public.noesis_patchwire_auth_count_recent_otps(citext, inet, timestamptz) from public;
revoke all on function public.noesis_patchwire_auth_create_otp(citext, text, inet, timestamptz) from public;
revoke all on function public.noesis_patchwire_auth_get_latest_otp(citext) from public;
revoke all on function public.noesis_patchwire_auth_increment_otp_attempts(uuid) from public;
revoke all on function public.noesis_patchwire_auth_consume_otp_and_login(uuid, citext, text, text, inet, timestamptz) from public;
revoke all on function public.noesis_patchwire_auth_rotate_session(text, text, text, inet, timestamptz) from public;
revoke all on function public.noesis_patchwire_auth_revoke_family(uuid, uuid, uuid) from public;
revoke all on function public.noesis_patchwire_auth_check_session(uuid, uuid, uuid) from public;

do $$
declare
  r text;
begin
  foreach r in array array['anon', 'authenticated'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format('revoke all on function public.noesis_patchwire_auth_count_recent_otps(citext, inet, timestamptz) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_create_otp(citext, text, inet, timestamptz) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_get_latest_otp(citext) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_increment_otp_attempts(uuid) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_consume_otp_and_login(uuid, citext, text, text, inet, timestamptz) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_rotate_session(text, text, text, inet, timestamptz) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_revoke_family(uuid, uuid, uuid) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_check_session(uuid, uuid, uuid) from %I', r);
    end if;
  end loop;
end
$$;

grant execute on function public.noesis_patchwire_auth_count_recent_otps(citext, inet, timestamptz) to noesis_app;
grant execute on function public.noesis_patchwire_auth_create_otp(citext, text, inet, timestamptz) to noesis_app;
grant execute on function public.noesis_patchwire_auth_get_latest_otp(citext) to noesis_app;
grant execute on function public.noesis_patchwire_auth_increment_otp_attempts(uuid) to noesis_app;
grant execute on function public.noesis_patchwire_auth_consume_otp_and_login(uuid, citext, text, text, inet, timestamptz) to noesis_app;
grant execute on function public.noesis_patchwire_auth_rotate_session(text, text, text, inet, timestamptz) to noesis_app;
grant execute on function public.noesis_patchwire_auth_revoke_family(uuid, uuid, uuid) to noesis_app;
grant execute on function public.noesis_patchwire_auth_check_session(uuid, uuid, uuid) to noesis_app;

-- ---------------------------------------------------------------------------
-- 12. pgmq Grants for noesis_worker
-- ---------------------------------------------------------------------------
do $$
begin
  if exists (select 1 from pg_namespace where nspname = 'pgmq') then
    grant usage on schema pgmq to noesis_worker;
    begin
      grant execute on all functions in schema pgmq to noesis_worker;
    exception when insufficient_privilege then
      null;
    end;
    begin
      grant select, insert, update, delete on table pgmq.q_noesis_patchwire_jobs to noesis_worker;
      grant select, insert, update, delete on table pgmq.a_noesis_patchwire_jobs to noesis_worker;
      grant select, insert, update, delete on table pgmq.meta to noesis_worker;
    exception when undefined_table or insufficient_privilege then
      null;
    end;
    begin
      grant usage, select, update on all sequences in schema pgmq to noesis_worker;
    exception when insufficient_privilege then
      null;
    end;
  end if;
end
$$;
