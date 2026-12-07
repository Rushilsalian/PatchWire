-- Phase 1 Migration 001: Extensions, Roles, and Schema Usage
-- Forward-only migration per GEMINI.md and docs/PRD.md.
-- Shared Supabase safe: never alters/revokes non-Patchwire objects in public.

-- ---------------------------------------------------------------------------
-- 1. Required Postgres Extensions
-- ---------------------------------------------------------------------------
create extension if not exists citext with schema extensions;
create extension if not exists vector with schema extensions;
create extension if not exists pg_cron with schema pg_catalog;
create extension if not exists pg_net with schema extensions;
create extension if not exists pgmq;

-- ---------------------------------------------------------------------------
-- 2. Application & Worker Database Roles (no BYPASSRLS, no SUPERUSER, NOLOGIN)
--    Passwords are set out-of-band in production or via seed.sql in dev/test.
-- ---------------------------------------------------------------------------
do $$
begin
  if not exists (select 1 from pg_roles where rolname = 'noesis_app') then
    create role noesis_app
      nologin
      nosuperuser
      nocreatedb
      nocreaterole
      nobypassrls
      noinherit;
  end if;

  if not exists (select 1 from pg_roles where rolname = 'noesis_worker') then
    create role noesis_worker
      nologin
      nosuperuser
      nocreatedb
      nocreaterole
      nobypassrls
      noinherit;
  end if;
end
$$;

-- ---------------------------------------------------------------------------
-- 3. Minimal Schema USAGE for Runtime Roles
--    Per-object revocations for anon/authenticated/PUBLIC are scoped strictly
--    to noesis_patchwire_* objects in Migration 003 so shared-project tables
--    (e.g. Noesis) in public remain unaffected.
-- ---------------------------------------------------------------------------
grant usage on schema public to noesis_app, noesis_worker;

do $$
begin
  if exists (select 1 from pg_namespace where nspname = 'extensions') then
    grant usage on schema extensions to noesis_app, noesis_worker;
  end if;
end
$$;
