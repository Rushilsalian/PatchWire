-- Phase 1 Migration 002: Patchwire Core Schema & pgmq Queue
-- Matches docs/PRD.md Data Model (all 16 noesis_patchwire_* tables in public).

set search_path = public, extensions, pg_catalog;

-- ---------------------------------------------------------------------------
-- Identity & Tenancy
-- ---------------------------------------------------------------------------
create table public.noesis_patchwire_users (
  id uuid primary key default gen_random_uuid(),
  email citext not null unique,
  name text,
  status text not null default 'active' check (status in ('active', 'disabled')),
  created_at timestamptz not null default now(),
  last_login_at timestamptz
);

create table public.noesis_patchwire_orgs (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  slug text not null unique,
  plan text not null default 'free' check (plan in ('free', 'team', 'business')),
  created_at timestamptz not null default now()
);

create table public.noesis_patchwire_memberships (
  org_id uuid not null references public.noesis_patchwire_orgs(id) on delete cascade,
  user_id uuid not null references public.noesis_patchwire_users(id) on delete cascade,
  role text not null check (role in ('owner', 'admin', 'member', 'viewer')),
  created_at timestamptz not null default now(),
  primary key (org_id, user_id)
);

create table public.noesis_patchwire_auth_otps (
  id uuid primary key default gen_random_uuid(),
  email citext not null,
  purpose text not null default 'login',
  code_hash text not null,
  attempts int not null default 0,
  ip inet,
  expires_at timestamptz not null,
  consumed_at timestamptz,
  created_at timestamptz not null default now()
);

create index on public.noesis_patchwire_auth_otps (email, created_at desc);
create index on public.noesis_patchwire_auth_otps (ip, created_at desc);

create table public.noesis_patchwire_sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.noesis_patchwire_users(id) on delete cascade,
  org_id uuid not null references public.noesis_patchwire_orgs(id) on delete cascade,
  family_id uuid not null,
  rotated_from uuid,
  refresh_hash text not null unique,
  user_agent text,
  ip inet,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

create index on public.noesis_patchwire_sessions (family_id);
create index on public.noesis_patchwire_sessions (user_id, org_id);

create table public.noesis_patchwire_audit_log (
  id bigint generated always as identity primary key,
  org_id uuid,
  actor_user_id uuid,
  action text not null,
  target_type text,
  target_id text,
  meta jsonb not null default '{}',
  created_at timestamptz not null default now()
);

create index on public.noesis_patchwire_audit_log (org_id, created_at desc);

-- ---------------------------------------------------------------------------
-- Vendors, Specs, and Changes (global, no customer data)
-- ---------------------------------------------------------------------------
create table public.noesis_patchwire_vendors (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  name text not null,
  spec_url text,
  changelog_url text,
  spec_format text not null default 'openapi' check (spec_format in ('openapi', 'changelog_only')),
  poll_interval_min int not null default 60,
  etag text,
  last_polled_at timestamptz
);

create table public.noesis_patchwire_spec_snapshots (
  id uuid primary key default gen_random_uuid(),
  vendor_id uuid not null references public.noesis_patchwire_vendors(id) on delete cascade,
  version_label text,
  content_hash text not null,
  storage_path text not null,
  fetched_at timestamptz not null default now(),
  unique (vendor_id, content_hash)
);

create table public.noesis_patchwire_changes (
  id uuid primary key default gen_random_uuid(),
  vendor_id uuid not null references public.noesis_patchwire_vendors(id) on delete cascade,
  from_snapshot_id uuid references public.noesis_patchwire_spec_snapshots(id),
  to_snapshot_id uuid not null references public.noesis_patchwire_spec_snapshots(id),
  kind text not null check (kind in ('breaking', 'deprecation', 'additive')),
  method text,
  path text,
  operation_id text,
  detail jsonb not null default '{}',
  detected_at timestamptz not null default now()
);

create index on public.noesis_patchwire_changes (vendor_id, detected_at desc);

create table public.noesis_patchwire_doc_chunks (
  id uuid primary key default gen_random_uuid(),
  vendor_id uuid not null references public.noesis_patchwire_vendors(id) on delete cascade,
  change_id uuid references public.noesis_patchwire_changes(id) on delete set null,
  source_url text not null,
  content text not null,
  embedding vector(384) not null,
  created_at timestamptz not null default now()
);

create index on public.noesis_patchwire_doc_chunks using hnsw (embedding vector_cosine_ops);

-- ---------------------------------------------------------------------------
-- Customer Repos, Scans, Fixes, and PRs (tenant-scoped)
-- ---------------------------------------------------------------------------
create table public.noesis_patchwire_installations (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.noesis_patchwire_orgs(id) on delete cascade,
  github_installation_id bigint not null unique,
  account_login text not null,
  status text not null default 'active' check (status in ('active', 'suspended', 'removed')),
  created_at timestamptz not null default now()
);

create table public.noesis_patchwire_repos (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.noesis_patchwire_orgs(id) on delete cascade,
  installation_id uuid not null references public.noesis_patchwire_installations(id) on delete cascade,
  github_repo_id bigint not null unique,
  full_name text not null,
  default_branch text not null default 'main',
  enabled boolean not null default true
);

create table public.noesis_patchwire_repo_vendors (
  repo_id uuid not null references public.noesis_patchwire_repos(id) on delete cascade,
  vendor_id uuid not null references public.noesis_patchwire_vendors(id) on delete cascade,
  detected_via text not null check (detected_via in ('sdk_import', 'api_host', 'env_var', 'manual')),
  sdk_package text,
  primary key (repo_id, vendor_id)
);

create table public.noesis_patchwire_scans (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.noesis_patchwire_orgs(id) on delete cascade,
  repo_id uuid not null references public.noesis_patchwire_repos(id) on delete cascade,
  change_id uuid not null references public.noesis_patchwire_changes(id),
  status text not null default 'queued' check (status in ('queued', 'running', 'done', 'failed')),
  call_sites jsonb not null default '[]',
  error text,
  started_at timestamptz,
  finished_at timestamptz
);

create table public.noesis_patchwire_fix_runs (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.noesis_patchwire_orgs(id) on delete cascade,
  scan_id uuid not null references public.noesis_patchwire_scans(id) on delete cascade,
  status text not null default 'queued' check (status in ('queued', 'running', 'verified', 'failed')),
  model text,
  confidence numeric(4,3),
  verify jsonb not null default '{}',
  patch_path text,
  tokens_in int,
  tokens_out int,
  cost_usd numeric(10,4),
  created_at timestamptz not null default now()
);

create table public.noesis_patchwire_pull_requests (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.noesis_patchwire_orgs(id) on delete cascade,
  fix_run_id uuid not null references public.noesis_patchwire_fix_runs(id),
  repo_id uuid not null references public.noesis_patchwire_repos(id) on delete cascade,
  github_pr_number int not null,
  url text not null,
  state text not null default 'open' check (state in ('open', 'merged', 'closed')),
  human_edited boolean,
  opened_at timestamptz not null default now(),
  merged_at timestamptz,
  closed_at timestamptz,
  unique (repo_id, github_pr_number)
);

-- ---------------------------------------------------------------------------
-- Job Queue (pgmq)
-- ---------------------------------------------------------------------------
select pgmq.create('noesis_patchwire_jobs');
