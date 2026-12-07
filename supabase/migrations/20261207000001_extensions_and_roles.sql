-- Phase 1 Migration 001: Extensions, Roles, and Default Privilege Lockdown
-- Forward-only migration per GEMINI.md and docs/PRD.md.

-- ---------------------------------------------------------------------------
-- 1. Required Postgres Extensions
-- ---------------------------------------------------------------------------
create extension if not exists citext;
create extension if not exists vector;
create extension if not exists pg_cron;
create extension if not exists pg_net;
create extension if not exists pgmq;

-- ---------------------------------------------------------------------------
-- 2. Application & Worker Database Roles (no BYPASSRLS, no SUPERUSER)
-- ---------------------------------------------------------------------------
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'noesis_app') then
    create role noesis_app
      login
      password 'noesis_app_dev'
      nosuperuser
      nocreatedb
      nocreaterole
      nobypassrls
      noinherit;
  end if;

  if not exists (select 1 from pg_roles where rolname = 'noesis_worker') then
    create role noesis_worker
      login
      password 'noesis_worker_dev'
      nosuperuser
      nocreatedb
      nocreaterole
      nobypassrls
      noinherit;
  end if;
end
$$;

-- ---------------------------------------------------------------------------
-- 3. Schema & Default Privilege Lockdown
--    Deny PUBLIC, anon, and authenticated on public schema objects by default.
-- ---------------------------------------------------------------------------
revoke all on schema public from public;
revoke all on all tables in schema public from public;
revoke all on all sequences in schema public from public;
revoke all on all functions in schema public from public;

alter default privileges in schema public revoke all on tables from public;
alter default privileges in schema public revoke all on sequences from public;
alter default privileges in schema public revoke all on functions from public;

do $$
declare
  r text;
begin
  foreach r in array array['anon', 'authenticated'] loop
    if exists (select 1 from pg_roles where rolname = r) then
      execute format('revoke all on schema public from %I', r);
      execute format('revoke all on all tables in schema public from %I', r);
      execute format('revoke all on all sequences in schema public from %I', r);
      execute format('revoke all on all functions in schema public from %I', r);
      execute format('alter default privileges in schema public revoke all on tables from %I', r);
      execute format('alter default privileges in schema public revoke all on sequences from %I', r);
      execute format('alter default privileges in schema public revoke all on functions from %I', r);
    end if;
  end loop;
end
$$;

-- Grant minimal schema USAGE to runtime roles (table/function grants applied in 003)
grant usage on schema public to noesis_app, noesis_worker;

do $$
begin
  if exists (select 1 from pg_namespace where nspname = 'extensions') then
    grant usage on schema extensions to noesis_app, noesis_worker;
  end if;
end
$$;
