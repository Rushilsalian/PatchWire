-- Phase 1 Migration 004: Security Review Remediation & Auth Hardening
-- Remediates SEC-P1-01 through SEC-P1-08 (forward-only migration).

set search_path = public, extensions, pg_catalog;

-- ---------------------------------------------------------------------------
-- 1. SEC-P1-03: Remove hardcoded dev passwords from migration-provisioned roles
--    Local dev environments restore LOGIN + dev passwords via supabase/seed.sql.
--    Staging/production must provision vault-managed credentials out-of-band.
-- ---------------------------------------------------------------------------
alter role noesis_app with password null nologin;
alter role noesis_worker with password null nologin;

-- ---------------------------------------------------------------------------
-- 2. SEC-P1-08: Composite (org_id, id) tenant foreign keys
--    Prevents cross-org parent UUID references even on privileged/buggy writes.
-- ---------------------------------------------------------------------------
alter table public.noesis_patchwire_installations
  add constraint uq_noesis_patchwire_installations_org_id_id unique (org_id, id);

alter table public.noesis_patchwire_repos
  add constraint uq_noesis_patchwire_repos_org_id_id unique (org_id, id);

alter table public.noesis_patchwire_scans
  add constraint uq_noesis_patchwire_scans_org_id_id unique (org_id, id);

alter table public.noesis_patchwire_fix_runs
  add constraint uq_noesis_patchwire_fix_runs_org_id_id unique (org_id, id);

alter table public.noesis_patchwire_repos
  drop constraint if exists noesis_patchwire_repos_installation_id_fkey,
  add constraint fk_noesis_patchwire_repos_org_installation
    foreign key (org_id, installation_id)
    references public.noesis_patchwire_installations(org_id, id)
    on delete cascade;

alter table public.noesis_patchwire_scans
  drop constraint if exists noesis_patchwire_scans_repo_id_fkey,
  add constraint fk_noesis_patchwire_scans_org_repo
    foreign key (org_id, repo_id)
    references public.noesis_patchwire_repos(org_id, id)
    on delete cascade;

alter table public.noesis_patchwire_fix_runs
  drop constraint if exists noesis_patchwire_fix_runs_scan_id_fkey,
  add constraint fk_noesis_patchwire_fix_runs_org_scan
    foreign key (org_id, scan_id)
    references public.noesis_patchwire_scans(org_id, id)
    on delete cascade;

alter table public.noesis_patchwire_pull_requests
  drop constraint if exists noesis_patchwire_pull_requests_fix_run_id_fkey,
  add constraint fk_noesis_patchwire_pull_requests_org_fix_run
    foreign key (org_id, fix_run_id)
    references public.noesis_patchwire_fix_runs(org_id, id),
  drop constraint if exists noesis_patchwire_pull_requests_repo_id_fkey,
  add constraint fk_noesis_patchwire_pull_requests_org_repo
    foreign key (org_id, repo_id)
    references public.noesis_patchwire_repos(org_id, id)
    on delete cascade;

-- ---------------------------------------------------------------------------
-- 3. SEC-P1-02: Atomic OTP request rate-limit check + insert under advisory locks
-- ---------------------------------------------------------------------------
create or replace function public.noesis_patchwire_auth_request_otp(
  p_email citext,
  p_code_hash text,
  p_ip inet,
  p_since timestamptz,
  p_expires_at timestamptz,
  p_email_limit int default 3,
  p_ip_limit int default 20
)
returns table(
  allowed boolean,
  reason text,
  retry_after_seconds int,
  otp_id uuid
)
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
#variable_conflict use_column
declare
  v_email_count int;
  v_email_oldest timestamptz;
  v_ip_count int;
  v_ip_oldest timestamptz;
  v_retry int;
  v_otp_id uuid;
  v_user_id uuid;
  v_org_id uuid;
begin
  perform pg_advisory_xact_lock(hashtext('otp-req-email:' || lower(p_email::text)));
  if p_ip is not null then
    perform pg_advisory_xact_lock(hashtext('otp-req-ip:' || host(p_ip)));
  end if;

  select count(*)::int, min(o.created_at)
    into v_email_count, v_email_oldest
    from public.noesis_patchwire_auth_otps o
   where o.created_at >= p_since
     and o.email = p_email;

  if v_email_count >= p_email_limit then
    v_retry := greatest(
      1,
      coalesce(ceil(extract(epoch from (v_email_oldest + interval '1 hour' - now())))::int, 1)
    );
    return query select false, 'email_limit'::text, v_retry, null::uuid;
    return;
  end if;

  if p_ip is not null then
    select count(*)::int, min(o.created_at)
      into v_ip_count, v_ip_oldest
      from public.noesis_patchwire_auth_otps o
     where o.created_at >= p_since
       and o.ip is not null
       and host(o.ip) = host(p_ip);

    if v_ip_count >= p_ip_limit then
      v_retry := greatest(
        1,
        coalesce(ceil(extract(epoch from (v_ip_oldest + interval '1 hour' - now())))::int, 1)
      );
      return query select false, 'ip_limit'::text, v_retry, null::uuid;
      return;
    end if;
  end if;

  -- Supersede any prior unconsumed login OTPs for this email
  update public.noesis_patchwire_auth_otps o
     set consumed_at = now()
   where o.email = p_email
     and o.purpose = 'login'
     and o.consumed_at is null;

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

  return query select true, null::text, null::int, v_otp_id;
end;
$$;

-- ---------------------------------------------------------------------------
-- 4. SEC-P1-01 + SEC-P1-06 + SEC-P1-07: Atomic OTP verification & login
--    Single advisory-locked tx, FOR UPDATE row lock, constant-time byte XOR,
--    attempt increment, and uniform failure audit logging.
-- ---------------------------------------------------------------------------
create or replace function public.noesis_patchwire_auth_verify_otp_and_login(
  p_email citext,
  p_code_hash text,
  p_refresh_hash text,
  p_user_agent text,
  p_ip inet,
  p_session_expires_at timestamptz,
  p_max_attempts int default 5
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
  v_otp record;
  v_expected bytea;
  v_actual bytea;
  v_diff int;
  v_i int;
  v_new_attempts int;
  v_user_id uuid;
  v_user_email text;
  v_user_name text;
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
  perform pg_advisory_xact_lock(hashtext('otp-verify:' || lower(p_email::text)));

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

  select o.id, o.code_hash, o.attempts, o.expires_at, o.consumed_at
    into v_otp
    from public.noesis_patchwire_auth_otps o
   where o.email = p_email
     and o.purpose = 'login'
   order by o.created_at desc, o.id desc
   limit 1
     for update;

  if not found or v_otp.consumed_at is not null or v_otp.expires_at <= now() then
    insert into public.noesis_patchwire_audit_log (
      org_id, actor_user_id, action, target_type, target_id, meta
    ) values (
      v_org_id,
      v_user_id,
      'auth.otp.failed',
      'auth_otp',
      case when found then v_otp.id::text else null end,
      jsonb_strip_nulls(jsonb_build_object('reason', 'not_found_or_expired', 'ip', host(p_ip)))
    );

    return query select
      'invalid'::text,
      null::uuid, null::text, null::text, null::text,
      null::uuid, null::text, null::text, null::text, null::text,
      null::uuid, null::uuid;
    return;
  end if;

  if v_otp.attempts >= p_max_attempts then
    insert into public.noesis_patchwire_audit_log (
      org_id, actor_user_id, action, target_type, target_id, meta
    ) values (
      v_org_id,
      v_user_id,
      'auth.otp.failed',
      'auth_otp',
      v_otp.id::text,
      jsonb_strip_nulls(jsonb_build_object('reason', 'max_attempts', 'attempts', v_otp.attempts, 'ip', host(p_ip)))
    );

    return query select
      'invalid'::text,
      null::uuid, null::text, null::text, null::text,
      null::uuid, null::text, null::text, null::text, null::text,
      null::uuid, null::uuid;
    return;
  end if;

  begin
    v_expected := decode(coalesce(v_otp.code_hash, ''), 'hex');
  exception when invalid_parameter_value then
    v_expected := '\x'::bytea;
  end;

  begin
    v_actual := decode(coalesce(p_code_hash, ''), 'hex');
  exception when invalid_parameter_value then
    v_actual := '\x'::bytea;
  end;

  if octet_length(v_expected) = 0 or octet_length(v_expected) <> octet_length(v_actual) then
    v_diff := 1;
  else
    v_diff := 0;
    for v_i in 0..(octet_length(v_expected) - 1) loop
      v_diff := v_diff | (get_byte(v_expected, v_i) # get_byte(v_actual, v_i));
    end loop;
  end if;

  if v_diff <> 0 then
    update public.noesis_patchwire_auth_otps o
       set attempts = o.attempts + 1
     where o.id = v_otp.id
    returning o.attempts into v_new_attempts;

    insert into public.noesis_patchwire_audit_log (
      org_id, actor_user_id, action, target_type, target_id, meta
    ) values (
      v_org_id,
      v_user_id,
      'auth.otp.failed',
      'auth_otp',
      v_otp.id::text,
      jsonb_strip_nulls(jsonb_build_object('reason', 'invalid_code', 'attempts', v_new_attempts, 'ip', host(p_ip)))
    );

    return query select
      'invalid'::text,
      null::uuid, null::text, null::text, null::text,
      null::uuid, null::text, null::text, null::text, null::text,
      null::uuid, null::uuid;
    return;
  end if;

  update public.noesis_patchwire_auth_otps o
     set consumed_at = now()
   where o.id = v_otp.id;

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
  into v_user_id, v_user_email, v_user_name, v_user_status;

  if v_user_status <> 'active' then
    insert into public.noesis_patchwire_audit_log (
      org_id, actor_user_id, action, target_type, target_id, meta
    ) values (
      v_org_id,
      v_user_id,
      'auth.otp.failed',
      'auth_otp',
      v_otp.id::text,
      jsonb_strip_nulls(jsonb_build_object('reason', 'user_disabled', 'ip', host(p_ip)))
    );

    return query select
      'invalid'::text,
      null::uuid, null::text, null::text, null::text,
      null::uuid, null::text, null::text, null::text, null::text,
      null::uuid, null::uuid;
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
    v_local := split_part(v_user_email, '@', 1);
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
        'otp_id', v_otp.id::text,
        'family_id', v_family_id::text,
        'ip', host(p_ip)
      )
    )
  );

  return query select
    'ok'::text,
    v_user_id,
    v_user_email,
    v_user_name,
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

-- ---------------------------------------------------------------------------
-- 5. SEC-P1-06: Mark OTP consumed and audit-log SMTP delivery failures
-- ---------------------------------------------------------------------------
create or replace function public.noesis_patchwire_auth_mark_otp_delivery_failed(
  p_otp_id uuid,
  p_ip inet default null
)
returns void
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_email citext;
  v_user_id uuid;
  v_org_id uuid;
begin
  update public.noesis_patchwire_auth_otps o
     set consumed_at = coalesce(o.consumed_at, now())
   where o.id = p_otp_id
  returning o.email into v_email;

  if v_email is not null then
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
  end if;

  insert into public.noesis_patchwire_audit_log (
    org_id, actor_user_id, action, target_type, target_id, meta
  ) values (
    v_org_id,
    v_user_id,
    'auth.otp.delivery_failed',
    'auth_otp',
    p_otp_id::text,
    jsonb_strip_nulls(jsonb_build_object('ip', host(p_ip)))
  );
end;
$$;

-- ---------------------------------------------------------------------------
-- 6. SEC-P1-04: Live user status + active membership/role session checks
-- ---------------------------------------------------------------------------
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
      join public.noesis_patchwire_users u on u.id = s.user_id
      join public.noesis_patchwire_memberships m on m.org_id = s.org_id and m.user_id = s.user_id
     where s.id = p_session_id
       and s.user_id = p_user_id
       and s.org_id = p_org_id
       and s.revoked_at is null
       and s.expires_at > now()
       and u.status = 'active'
  );
$$;

create or replace function public.noesis_patchwire_auth_get_active_session(
  p_session_id uuid,
  p_user_id uuid,
  p_org_id uuid
)
returns table(active boolean, role text)
language sql
security definer
set search_path = public, extensions, pg_temp
as $$
  select
    coalesce(found.active, false) as active,
    found.role as role
  from (select 1) as dummy
  left join lateral (
    select true as active, m.role as role
      from public.noesis_patchwire_sessions s
      join public.noesis_patchwire_users u on u.id = s.user_id
      join public.noesis_patchwire_memberships m on m.org_id = s.org_id and m.user_id = s.user_id
     where s.id = p_session_id
       and s.user_id = p_user_id
       and s.org_id = p_org_id
       and s.revoked_at is null
       and s.expires_at > now()
       and u.status = 'active'
     limit 1
  ) as found on true;
$$;

-- ---------------------------------------------------------------------------
-- 7. SEC-P1-05: Revoke session family by refresh hash on logout
-- ---------------------------------------------------------------------------
create or replace function public.noesis_patchwire_auth_revoke_by_refresh_hash(
  p_refresh_hash text
)
returns boolean
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_sess record;
begin
  select s.id, s.family_id, s.user_id, s.org_id
    into v_sess
    from public.noesis_patchwire_sessions s
   where s.refresh_hash = p_refresh_hash
   limit 1;

  if not found then
    return false;
  end if;

  update public.noesis_patchwire_sessions s
     set revoked_at = now()
   where s.family_id = v_sess.family_id
     and s.user_id = v_sess.user_id
     and s.org_id = v_sess.org_id
     and s.revoked_at is null;

  insert into public.noesis_patchwire_audit_log (
    org_id, actor_user_id, action, target_type, target_id, meta
  ) values (
    v_sess.org_id,
    v_sess.user_id,
    'auth.session.logged_out',
    'session_family',
    v_sess.family_id::text,
    jsonb_build_object('session_id', v_sess.id::text, 'via', 'refresh_token')
  );

  return true;
end;
$$;

-- ---------------------------------------------------------------------------
-- 8. Ownership & Least-Privilege EXECUTE Grants for New/Updated Auth RPCs
-- ---------------------------------------------------------------------------
alter function public.noesis_patchwire_auth_request_otp(citext, text, inet, timestamptz, timestamptz, int, int) owner to postgres;
alter function public.noesis_patchwire_auth_verify_otp_and_login(citext, text, text, text, inet, timestamptz, int) owner to postgres;
alter function public.noesis_patchwire_auth_mark_otp_delivery_failed(uuid, inet) owner to postgres;
alter function public.noesis_patchwire_auth_check_session(uuid, uuid, uuid) owner to postgres;
alter function public.noesis_patchwire_auth_get_active_session(uuid, uuid, uuid) owner to postgres;
alter function public.noesis_patchwire_auth_revoke_by_refresh_hash(text) owner to postgres;

revoke all on function public.noesis_patchwire_auth_request_otp(citext, text, inet, timestamptz, timestamptz, int, int) from public;
revoke all on function public.noesis_patchwire_auth_verify_otp_and_login(citext, text, text, text, inet, timestamptz, int) from public;
revoke all on function public.noesis_patchwire_auth_mark_otp_delivery_failed(uuid, inet) from public;
revoke all on function public.noesis_patchwire_auth_check_session(uuid, uuid, uuid) from public;
revoke all on function public.noesis_patchwire_auth_get_active_session(uuid, uuid, uuid) from public;
revoke all on function public.noesis_patchwire_auth_revoke_by_refresh_hash(text) from public;

do $$
declare
  r text;
begin
  foreach r in array array['anon', 'authenticated'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format('revoke all on function public.noesis_patchwire_auth_request_otp(citext, text, inet, timestamptz, timestamptz, int, int) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_verify_otp_and_login(citext, text, text, text, inet, timestamptz, int) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_mark_otp_delivery_failed(uuid, inet) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_check_session(uuid, uuid, uuid) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_get_active_session(uuid, uuid, uuid) from %I', r);
      execute format('revoke all on function public.noesis_patchwire_auth_revoke_by_refresh_hash(text) from %I', r);
    end if;
  end loop;
end
$$;

grant execute on function public.noesis_patchwire_auth_request_otp(citext, text, inet, timestamptz, timestamptz, int, int) to noesis_app;
grant execute on function public.noesis_patchwire_auth_verify_otp_and_login(citext, text, text, text, inet, timestamptz, int) to noesis_app;
grant execute on function public.noesis_patchwire_auth_mark_otp_delivery_failed(uuid, inet) to noesis_app;
grant execute on function public.noesis_patchwire_auth_check_session(uuid, uuid, uuid) to noesis_app;
grant execute on function public.noesis_patchwire_auth_get_active_session(uuid, uuid, uuid) to noesis_app;
grant execute on function public.noesis_patchwire_auth_revoke_by_refresh_hash(text) to noesis_app;
